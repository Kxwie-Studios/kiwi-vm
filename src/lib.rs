pub mod compiler;
pub mod frontend;
pub mod mba;
pub mod policy;

#[allow(dead_code)]
pub(crate) mod generated {
    include!(concat!(env!("OUT_DIR"), "/generated_vm.rs"));
}

pub use crate::generated::VM_BUILD_ID;

use crate::compiler::{
    advance_keystream, compute_program_mac, reseed_block_keystream, CompiledProgram,
};
use crate::generated::*;
use crate::mba::{
    ct_eq, ct_ge, ct_select, encoded_cmpeq_v0, encoded_cmpeq_v1, encoded_cmpeq_v2,
    encoded_cmpge_v0, encoded_cmpge_v1, encoded_is_nonzero_blinded, encoded_is_zero_blinded,
    encoded_mba_add, encoded_mba_add_v1, encoded_mba_add_v2, encoded_mba_bit_and,
    encoded_mba_bit_or, encoded_mba_mul, encoded_mba_sub, encoded_mba_sub_v1, encoded_mba_sub_v2,
    encoded_mba_xor, encoded_mba_xor_v1, encoded_mba_xor_v2, encoded_rotl_v0, encoded_rotl_v1,
    encoded_rotl_v2, encoded_sbox_mix, encoded_select, encoded_shr, mba_add, mba_sub, mba_xor,
    quad_decode_blinded, quad_encode_from_blinded, EncDomain, EncWord,
};
use std::collections::hash_map::RandomState;
use std::hash::{BuildHasher, Hasher};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use thiserror::Error;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

#[derive(Debug, Error)]
pub enum VmError {
    #[error("{}", if cfg!(debug_assertions) { "bytecode authentication failed" } else { "e1" })]
    InvalidMac,
    #[error("{}", if cfg!(debug_assertions) { "build identifier mismatch" } else { "e2" })]
    BuildMismatch,
    #[error("{}", if cfg!(debug_assertions) { "unexpected end of bytecode stream" } else { "e3" })]
    TruncatedBytecode,
    #[error("{}", if cfg!(debug_assertions) { "virtual stack overflow or underflow" } else { "e4" })]
    StackFault,
    #[error("{}", if cfg!(debug_assertions) { "execution step limit exceeded" } else { "e5" })]
    StepLimitExceeded,
    #[error("{}", if cfg!(debug_assertions) { "program halted without finalizing proof" } else { "e6" })]
    MissingProof,
}

#[derive(Debug, Clone, Default)]
pub struct ExecutionContext<'a> {
    pub challenge_nonce: u64,
    pub hwid_binding: &'a [u8],
    pub policy_digest: &'a [u8],
    pub runtime_flags: u64,
}

impl<'a> ExecutionContext<'a> {
    pub fn digest(&self) -> [u8; 32] {
        let mut salt = [0u8; 24];
        salt[0..8].copy_from_slice(&VM_BUILD_ID.to_le_bytes());
        salt[8..16].copy_from_slice(&self.challenge_nonce.to_le_bytes());
        salt[16..24].copy_from_slice(&self.runtime_flags.to_le_bytes());
        let key = Zeroizing::new(vm_wb_derive_key(vm_dom_ctx(), &salt));
        let mut h = blake3::Hasher::new_keyed(&key);
        h.update(&VM_BUILD_ID.to_le_bytes());
        h.update(&self.challenge_nonce.to_le_bytes());
        h.update(&(self.hwid_binding.len() as u64).to_le_bytes());
        h.update(self.hwid_binding);
        h.update(&(self.policy_digest.len() as u64).to_le_bytes());
        h.update(self.policy_digest);
        h.update(&self.runtime_flags.to_le_bytes());
        let out = *h.finalize().as_bytes();
        scrub_hasher(&mut h);
        out
    }
}

#[derive(Debug, Clone, Copy)]
pub struct VmConfig {
    pub max_steps: usize,
    pub max_cycles: Option<u64>,
    pub strict_inputs: bool,
    pub verify_handler_baseline: bool,
    pub code_bounds: Option<(usize, usize)>,
    pub mac_recheck_interval: usize,
}

impl Default for VmConfig {
    fn default() -> Self {
        Self {
            max_steps: 8192,
            max_cycles: None,
            strict_inputs: false,
            verify_handler_baseline: true,
            code_bounds: None,
            mac_recheck_interval: 128,
        }
    }
}

pub fn dual_program_digest(prog_a: &CompiledProgram, prog_b: &CompiledProgram) -> [u8; 32] {
    let da = prog_a.digest();
    let db = prog_b.digest();
    let mut salt = [0u8; 16];
    salt[0..8].copy_from_slice(&da[0..8]);
    salt[8..16].copy_from_slice(&db[0..8]);
    let key = Zeroizing::new(vm_wb_derive_key(vm_dom_dual(), &salt));
    let mut h = blake3::Hasher::new_keyed(&key);
    h.update(&da);
    h.update(&db);
    let out = *h.finalize().as_bytes();
    scrub_hasher(&mut h);
    out
}

#[inline(always)]
fn scrub_hasher(h: &mut blake3::Hasher) {
    h.reset();
    h.update(&[0u8; 64]);
    h.reset();
    h.zeroize();
}

#[inline(never)]
fn ct_bytes32_diff(a: &[u8; 32], b: &[u8; 32]) -> u64 {
    let mut acc = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        acc |= core::hint::black_box(x ^ y);
    }
    core::hint::black_box(acc as u64)
}

#[inline(never)]
fn compute_proof_seal(
    program_digest: &[u8; 32],
    context_digest: &[u8; 32],
    key: &[u8; 32],
    poison: u64,
) -> [u8; 32] {
    let mut salt = [0u8; 16];
    salt[0..8].copy_from_slice(&program_digest[0..8]);
    salt[8..16].copy_from_slice(&context_digest[0..8]);
    let seal_key = Zeroizing::new(vm_wb_derive_key(vm_dom_seal(), &salt));
    let mut h = blake3::Hasher::new_keyed(&seal_key);
    h.update(&VM_BUILD_ID.to_le_bytes());
    h.update(program_digest);
    h.update(context_digest);
    h.update(key);
    h.update(&poison.to_le_bytes());
    let out = *h.finalize().as_bytes();
    scrub_hasher(&mut h);
    out
}

#[inline(always)]
fn mod_inv_u64_runtime(a: u64) -> u64 {
    let odd = a | 1;
    let mut inv = 1u64;
    for _ in 0..6 {
        inv = inv.wrapping_mul(2u64.wrapping_sub(odd.wrapping_mul(inv)));
    }
    inv
}

#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct ExecutionProof {
    key: [u8; 32],
    invariant_poison_accumulator: u64,
    proof_seal: [u8; 32],
    program_digest: [u8; 32],
    context_digest: [u8; 32],
}

impl core::fmt::Debug for ExecutionProof {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ExecutionProof")
            .field("is_clean", &self.is_clean())
            .field("seal_valid", &self.verify_seal())
            .field("key", &"[REDACTED]")
            .finish()
    }
}

impl ExecutionProof {
    #[inline(never)]
    fn new_sealed(
        key: [u8; 32],
        invariant_poison_accumulator: u64,
        program_digest: [u8; 32],
        context_digest: [u8; 32],
    ) -> Self {
        let proof_seal = compute_proof_seal(
            &program_digest,
            &context_digest,
            &key,
            invariant_poison_accumulator,
        );
        Self {
            key,
            invariant_poison_accumulator,
            proof_seal,
            program_digest,
            context_digest,
        }
    }

    #[inline(never)]
    fn seal_diff(&self) -> u64 {
        let expected = compute_proof_seal(
            &self.program_digest,
            &self.context_digest,
            &self.key,
            self.invariant_poison_accumulator,
        );
        ct_bytes32_diff(&expected, &self.proof_seal)
    }

    #[inline(never)]
    pub fn verify_seal(&self) -> bool {
        ct_eq(self.seal_diff(), 0) == 1
    }

    pub fn key(&self) -> &[u8; 32] {
        &self.key
    }

    pub fn poison_accumulator(&self) -> u64 {
        self.invariant_poison_accumulator
    }

    #[cfg(any(test, feature = "test-tamper"))]
    #[doc(hidden)]
    pub fn tamper_for_test(&mut self, key: Option<[u8; 32]>, poison: Option<u64>) {
        if let Some(k) = key {
            self.key = k;
        }
        if let Some(p) = poison {
            self.invariant_poison_accumulator = p;
        }
    }

    pub fn program_digest(&self) -> [u8; 32] {
        self.program_digest
    }

    pub fn context_digest(&self) -> [u8; 32] {
        self.context_digest
    }

    #[inline(never)]
    pub fn is_clean(&self) -> bool {
        let seal_bad = self.seal_diff();
        let any_bad = core::hint::black_box(self.invariant_poison_accumulator | seal_bad);
        ct_eq(any_bad, 0) == 1
    }

    #[inline(never)]
    fn diffusion_internal(
        &self,
        expected_program_digest: Option<&[u8; 32]>,
        expected_ctx: Option<&ExecutionContext<'_>>,
    ) -> Zeroizing<[u8; 32]> {
        let seal_bad = self.seal_diff();
        let prog_bad = match expected_program_digest {
            Some(exp) => ct_bytes32_diff(&self.program_digest, exp),
            None => 0,
        };
        let (ctx_bad, exp_ctx_digest) = match expected_ctx {
            Some(ctx) => {
                let d = ctx.digest();
                (ct_bytes32_diff(&self.context_digest, &d), d)
            }
            None => (0, self.context_digest),
        };

        let any_bad = core::hint::black_box(
            self.invariant_poison_accumulator | seal_bad | prog_bad | ctx_bad,
        );

        let mut salt = [0u8; 16];
        salt[0..8].copy_from_slice(&self.program_digest[0..8]);
        salt[8..16].copy_from_slice(&self.context_digest[0..8]);
        let poison_key = Zeroizing::new(vm_wb_derive_key(vm_dom_poison(), &salt));
        let mut h = blake3::Hasher::new_keyed(&poison_key);
        h.update(&self.key);
        h.update(&self.invariant_poison_accumulator.to_le_bytes());
        h.update(&self.proof_seal);
        h.update(&self.program_digest);
        h.update(&self.context_digest);
        if let Some(exp) = expected_program_digest {
            h.update(exp);
        }
        h.update(&exp_ctx_digest);
        h.update(&any_bad.to_le_bytes());
        let raw = Zeroizing::new(*h.finalize().as_bytes());
        scrub_hasher(&mut h);

        let is_clean = ct_eq(any_bad, 0);
        let byte_mask = core::hint::black_box(is_clean.wrapping_sub(1) & 0xFF) as u8;
        let mut out = Zeroizing::new([0u8; 32]);
        for (o, &r) in out.iter_mut().zip(raw.iter()) {
            *o = core::hint::black_box(r & byte_mask);
        }
        out
    }

    #[inline(never)]
    pub fn poison_diffusion_key(&self) -> [u8; 32] {
        let diff = self.diffusion_internal(None, None);
        *diff
    }

    #[inline(never)]
    pub fn poison_diffusion_key_bound(
        &self,
        expected_program_digest: &[u8; 32],
        expected_ctx: &ExecutionContext<'_>,
    ) -> [u8; 32] {
        let diff = self.diffusion_internal(Some(expected_program_digest), Some(expected_ctx));
        *diff
    }

    #[inline(never)]
    pub fn unmask_secret(
        &self,
        masked_secret: &[u8; 32],
        expected_program_digest: Option<&[u8; 32]>,
        expected_ctx: Option<&ExecutionContext<'_>>,
    ) -> Zeroizing<[u8; 32]> {
        let diff = self.diffusion_internal(expected_program_digest, expected_ctx);
        let mut out = Zeroizing::new([0u8; 32]);
        for lane in 0..4 {
            let off = lane * 8;
            let s_word = u64::from_le_bytes(masked_secret[off..off + 8].try_into().unwrap());
            let d_word = u64::from_le_bytes(diff[off..off + 8].try_into().unwrap());
            let unmasked = vm_inline_mba_xor_0(s_word, d_word);
            out[off..off + 8].copy_from_slice(&unmasked.to_le_bytes());
        }
        out
    }

    #[inline(never)]
    pub fn derive_release_key(
        &self,
        domain: &[u8],
        expected_program_digest: &[u8; 32],
        expected_ctx: &ExecutionContext<'_>,
    ) -> Zeroizing<[u8; 32]> {
        let diff = self.diffusion_internal(Some(expected_program_digest), Some(expected_ctx));
        let exp_ctx = expected_ctx.digest();
        let rel_key = Zeroizing::new(vm_wb_derive_key(vm_dom_release(), domain));
        let mut h = blake3::Hasher::new_keyed(&rel_key);
        h.update(&(domain.len() as u64).to_le_bytes());
        h.update(domain);
        h.update(&self.key);
        h.update(&self.proof_seal);
        h.update(&self.program_digest);
        h.update(&self.context_digest);
        h.update(expected_program_digest);
        h.update(&exp_ctx);
        h.update(&*diff);
        let out = Zeroizing::new(*h.finalize().as_bytes());
        scrub_hasher(&mut h);
        out
    }

    #[inline(never)]
    pub fn seal_secret_to_proof(
        &self,
        plaintext_secret: &[u8; 32],
        domain: &[u8],
        expected_program_digest: &[u8; 32],
        expected_ctx: &ExecutionContext<'_>,
    ) -> [u8; 32] {
        let k = self.derive_release_key(domain, expected_program_digest, expected_ctx);
        let mut out = [0u8; 32];
        for lane in 0..4 {
            let off = lane * 8;
            let p_word = u64::from_le_bytes(plaintext_secret[off..off + 8].try_into().unwrap());
            let k_word = u64::from_le_bytes(k[off..off + 8].try_into().unwrap());
            out[off..off + 8].copy_from_slice(&vm_inline_mba_xor_1(p_word, k_word).to_le_bytes());
        }
        out
    }

    #[inline(never)]
    pub fn unseal_secret_with_proof(
        &self,
        sealed_secret: &[u8; 32],
        domain: &[u8],
        expected_program_digest: &[u8; 32],
        expected_ctx: &ExecutionContext<'_>,
    ) -> Zeroizing<[u8; 32]> {
        let k = self.derive_release_key(domain, expected_program_digest, expected_ctx);
        let mut out = Zeroizing::new([0u8; 32]);
        for lane in 0..4 {
            let off = lane * 8;
            let s_word = u64::from_le_bytes(sealed_secret[off..off + 8].try_into().unwrap());
            let k_word = u64::from_le_bytes(k[off..off + 8].try_into().unwrap());
            out[off..off + 8].copy_from_slice(&vm_inline_mba_xor_2(s_word, k_word).to_le_bytes());
        }
        out
    }

    #[inline(never)]
    pub fn challenge_commitment(&self, challenge_nonce: u64, binding_id: &str) -> String {
        let mut salt = Vec::with_capacity(8 + binding_id.len());
        salt.extend_from_slice(&challenge_nonce.to_le_bytes());
        salt.extend_from_slice(binding_id.as_bytes());
        let commit_key = Zeroizing::new(vm_wb_derive_key(vm_dom_commit(), &salt));
        let diff = Zeroizing::new(self.poison_diffusion_key());
        let mut h = blake3::Hasher::new_keyed(&commit_key);
        h.update(&self.key);
        h.update(&challenge_nonce.to_le_bytes());
        h.update(&(binding_id.len() as u64).to_le_bytes());
        h.update(binding_id.as_bytes());
        h.update(&self.program_digest);
        h.update(&self.context_digest);
        h.update(&*diff);
        let hex = h.finalize().to_hex().to_string();
        scrub_hasher(&mut h);
        hex
    }

    #[inline(never)]
    pub fn challenge_commitment_bound(
        &self,
        challenge_nonce: u64,
        binding_id: &str,
        expected_program_digest: &[u8; 32],
        expected_ctx: &ExecutionContext<'_>,
    ) -> String {
        let mut salt = Vec::with_capacity(8 + binding_id.len());
        salt.extend_from_slice(&challenge_nonce.to_le_bytes());
        salt.extend_from_slice(binding_id.as_bytes());
        let commit_key = Zeroizing::new(vm_wb_derive_key(vm_dom_commit(), &salt));
        let diff = self.diffusion_internal(Some(expected_program_digest), Some(expected_ctx));
        let exp_ctx = expected_ctx.digest();
        let mut h = blake3::Hasher::new_keyed(&commit_key);
        h.update(&self.key);
        h.update(&challenge_nonce.to_le_bytes());
        h.update(&(binding_id.len() as u64).to_le_bytes());
        h.update(binding_id.as_bytes());
        h.update(&self.program_digest);
        h.update(&self.context_digest);
        h.update(expected_program_digest);
        h.update(&exp_ctx);
        h.update(&*diff);
        let hex = h.finalize().to_hex().to_string();
        scrub_hasher(&mut h);
        hex
    }
}

#[derive(Clone, Copy, Default, Zeroize)]
struct CallFrameEnc {
    ret_pc: u64,
    ks_s0: u64,
    ks_s1: u64,
    prev_cipher: u64,
}

#[derive(Zeroize, ZeroizeOnDrop)]
struct KeyVault {
    reg_keys_m: [u64; 16],
    reg_mul_m: [u64; 16],
    reg_inv_m: [u64; 16],
    reg_add_m: [u64; 16],
    reg_quad_m: [u64; 16],
    reg_vault_key: u64,
    vram_keys_m: [u64; 64],
    vram_vault_key: u64,
    stack_slot_keys: [u64; 32],
    stack_key: u64,
    call_stack_keys: [u64; 16],
    call_stack_key: u64,
}

const INTERLOCK_SLOTS: usize = 32;
const INTERLOCK_STRIDE: u64 = 8;

#[repr(align(64))]
struct InterlockLane {
    epoch: AtomicU64,
    final_ready: AtomicBool,
    final_token: AtomicU64,
    done: AtomicBool,
    tokens: [AtomicU64; INTERLOCK_SLOTS],
}

impl InterlockLane {
    fn new() -> Self {
        Self {
            epoch: AtomicU64::new(0),
            final_ready: AtomicBool::new(false),
            final_token: AtomicU64::new(0),
            done: AtomicBool::new(false),
            tokens: core::array::from_fn(|_| AtomicU64::new(0)),
        }
    }
}

struct InterlockState {
    lanes: [InterlockLane; 2],
}

impl InterlockState {
    fn new() -> Self {
        Self {
            lanes: [InterlockLane::new(), InterlockLane::new()],
        }
    }
}

struct InterlockPeer {
    lane: usize,
    shared: Arc<InterlockState>,
    next_epoch: u64,
    exchanges: u64,
    finalized_sync: bool,
}

impl InterlockPeer {
    fn new(lane: usize, shared: Arc<InterlockState>) -> Self {
        Self {
            lane,
            shared,
            next_epoch: 1,
            exchanges: 0,
            finalized_sync: false,
        }
    }

    fn step_sync(&mut self, state_acc: &mut u64, trace: &mut blake3::Hasher) -> u64 {
        if self.next_epoch >= INTERLOCK_SLOTS as u64 {
            return 0;
        }
        let e = self.next_epoch;
        self.next_epoch += 1;
        let me = self.lane;
        let other = me ^ 1;
        let my_tok = vm_sbox_arx64(
            *state_acc,
            (e << 16) ^ ((me as u64).wrapping_add(1)).wrapping_mul(vm_reg_step_mul()),
        );
        self.shared.lanes[me].tokens[e as usize].store(my_tok, Ordering::Release);
        self.shared.lanes[me].epoch.store(e, Ordering::Release);

        let mut deadline: Option<Instant> = None;
        let mut spins = 0u32;
        loop {
            let peer = &self.shared.lanes[other];
            if peer.epoch.load(Ordering::Acquire) >= e {
                let ptok = peer.tokens[e as usize].load(Ordering::Acquire);
                *state_acc = vm_sbox_arx64(*state_acc, ptok);
                trace.update(&ptok.to_le_bytes());
                self.exchanges += 1;
                return 0;
            }
            if peer.final_ready.load(Ordering::Acquire) {
                if peer.epoch.load(Ordering::Acquire) >= e {
                    let ptok = peer.tokens[e as usize].load(Ordering::Acquire);
                    *state_acc = vm_sbox_arx64(*state_acc, ptok);
                    trace.update(&ptok.to_le_bytes());
                    self.exchanges += 1;
                }
                return 0;
            }
            if peer.done.load(Ordering::Acquire) {
                if peer.epoch.load(Ordering::Acquire) >= e {
                    let ptok = peer.tokens[e as usize].load(Ordering::Acquire);
                    *state_acc = vm_sbox_arx64(*state_acc, ptok);
                    trace.update(&ptok.to_le_bytes());
                    self.exchanges += 1;
                    return 0;
                }
                return u64::from(!peer.final_ready.load(Ordering::Acquire));
            }
            spins = spins.wrapping_add(1);
            if spins < 2048 {
                std::hint::spin_loop();
            } else {
                let dl = *deadline.get_or_insert_with(|| Instant::now() + Duration::from_secs(5));
                if (spins & 127) == 0 && Instant::now() >= dl {
                    return 1;
                }
                std::thread::yield_now();
            }
        }
    }

    fn finalize_sync(&mut self, state_acc: &mut u64, trace: &mut blake3::Hasher) -> u64 {
        if self.finalized_sync {
            return 0;
        }
        self.finalized_sync = true;
        let me = self.lane;
        let other = me ^ 1;
        let my_ftok = vm_sbox_arx64(*state_acc, vm_dom_interlock() ^ ((me as u64) + 1));
        self.shared.lanes[me]
            .final_token
            .store(my_ftok, Ordering::Release);
        self.shared.lanes[me]
            .final_ready
            .store(true, Ordering::Release);

        let mut deadline: Option<Instant> = None;
        let mut spins = 0u32;
        loop {
            let peer = &self.shared.lanes[other];
            if peer.final_ready.load(Ordering::Acquire) {
                let pftok = peer.final_token.load(Ordering::Acquire);
                *state_acc = vm_sbox_arx64(*state_acc, pftok);
                trace.update(&pftok.to_le_bytes());
                self.exchanges += 1;
                return 0;
            }
            if peer.done.load(Ordering::Acquire) {
                if peer.final_ready.load(Ordering::Acquire) {
                    let pftok = peer.final_token.load(Ordering::Acquire);
                    *state_acc = vm_sbox_arx64(*state_acc, pftok);
                    trace.update(&pftok.to_le_bytes());
                    self.exchanges += 1;
                    return 0;
                }
                return 1;
            }
            spins = spins.wrapping_add(1);
            if spins < 2048 {
                std::hint::spin_loop();
            } else {
                let dl = *deadline.get_or_insert_with(|| Instant::now() + Duration::from_secs(5));
                if (spins & 127) == 0 && Instant::now() >= dl {
                    return 1;
                }
                std::thread::yield_now();
            }
        }
    }
}

impl Drop for InterlockPeer {
    fn drop(&mut self) {
        self.shared.lanes[self.lane]
            .done
            .store(true, Ordering::Release);
    }
}

struct VmCtx<'a> {
    regs_enc: [u64; 16],
    vault_ptr_enc: usize,
    vault_ptr_mask: usize,
    vram_enc: [u64; 64],
    vram_addr_mul: u8,
    vram_addr_add: u8,
    stack_enc: [u64; 32],
    sp: usize,
    call_stack_enc: [CallFrameEnc; 16],
    csp: usize,
    poison_sticky: u64,
    poison_mix: u64,
    decoy_acc: u64,
    state_acc: u64,
    interlock: Option<InterlockPeer>,
    pc: usize,
    ks_s0: u64,
    ks_s1: u64,
    prev_cipher: u8,
    tweak_s0: u64,
    tweak_s1: u64,
    stream_nonce: u64,
    ciphertext: &'a [u8],
    inputs: &'a [u64],
    prog_mac: [u8; 32],
    ctx_tweak: [u8; 32],
    handler_baseline: [u8; 32],
    code_bounds: Option<(usize, usize)>,
    strict_inputs: bool,
    verify_handler_baseline: bool,
    max_cycles: Option<u64>,
    start_cycles: u64,
    last_burst_cycles: u64,
    stall_strikes: u32,
    trace: blake3::Hasher,
    finalized: bool,
    finalized_key: Option<[u8; 32]>,
    finalized_poison: u64,
    exec_ops: u64,
    halted: bool,
    clean_halt: bool,
}

impl<'a> Drop for VmCtx<'a> {
    fn drop(&mut self) {
        let raw_ptr = core::hint::black_box(self.vault_ptr_enc ^ self.vault_ptr_mask);
        if raw_ptr != 0 {
            unsafe {
                (&mut *(raw_ptr as *mut KeyVault)).zeroize();
            }
        }
        self.vault_ptr_enc.zeroize();
        self.vault_ptr_mask.zeroize();
        self.regs_enc.zeroize();
        self.vram_enc.zeroize();
        self.vram_addr_mul.zeroize();
        self.vram_addr_add.zeroize();
        self.stack_enc.zeroize();
        self.call_stack_enc.zeroize();
        self.sp.zeroize();
        self.csp.zeroize();
        self.poison_sticky.zeroize();
        self.poison_mix.zeroize();
        self.decoy_acc.zeroize();
        self.state_acc.zeroize();
        self.interlock = None;
        self.pc.zeroize();
        self.ks_s0.zeroize();
        self.ks_s1.zeroize();
        self.prev_cipher.zeroize();
        self.tweak_s0.zeroize();
        self.tweak_s1.zeroize();
        self.stream_nonce.zeroize();
        self.prog_mac.zeroize();
        self.ctx_tweak.zeroize();
        self.handler_baseline.zeroize();
        self.start_cycles.zeroize();
        self.last_burst_cycles.zeroize();
        self.stall_strikes.zeroize();
        self.finalized_key.zeroize();
        self.finalized_poison.zeroize();
        self.exec_ops.zeroize();
        scrub_hasher(&mut self.trace);
    }
}

impl<'a> VmCtx<'a> {
    #[inline(always)]
    fn vault(&self) -> &KeyVault {
        let raw = core::hint::black_box(self.vault_ptr_enc ^ self.vault_ptr_mask);
        unsafe { &*(raw as *const KeyVault) }
    }

    #[inline(always)]
    fn vault_mut(&mut self) -> &mut KeyVault {
        let raw = core::hint::black_box(self.vault_ptr_enc ^ self.vault_ptr_mask);
        unsafe { &mut *(raw as *mut KeyVault) }
    }

    #[inline(always)]
    fn r_idx(logical: u8) -> usize {
        vm_reg_perm(logical as usize)
    }

    #[inline(always)]
    fn slot_vault_salt(i: usize) -> u64 {
        ((i as u64).wrapping_add(1)).wrapping_mul(vm_reg_step_mul())
            ^ vm_reg_file_seed().rotate_left(((i * 3) & 63) as u32)
    }

    #[inline(always)]
    fn vram_slot_salt(phys: usize) -> u64 {
        ((phys as u64).wrapping_add(1)).wrapping_mul(vm_reg_step_weyl())
            ^ vm_mba_mask_c().rotate_left((phys & 63) as u32)
    }

    #[inline(always)]
    fn rotate_reg_vault(&mut self) {
        let pc_mix =
            (self.pc as u64).wrapping_mul(vm_reg_step_mul()) ^ self.tweak_s0 ^ self.state_acc;
        let old_pm = self.vault_ptr_mask;
        let new_pm = old_pm
            .rotate_left(13)
            .wrapping_add((pc_mix ^ vm_reg_step_weyl()) as usize)
            | 1;
        self.vault_ptr_enc ^= old_pm ^ new_pm;
        self.vault_ptr_mask = new_pm;

        let v = self.vault_mut();
        let old_vk = v.reg_vault_key;
        let new_vk = old_vk
            .rotate_left(VM_REG_STEP_ROT)
            .wrapping_add(vm_reg_step_weyl() ^ pc_mix);
        let d0 = old_vk ^ new_vk;
        let d1 = old_vk.rotate_left(13) ^ new_vk.rotate_left(13);
        let d2 = old_vk.rotate_left(29) ^ new_vk.rotate_left(29);
        let d3 = old_vk.rotate_left(47) ^ new_vk.rotate_left(47);
        let d4 = old_vk.rotate_right(7) ^ new_vk.rotate_right(7);
        for i in 0..16 {
            v.reg_keys_m[i] ^= d0;
            v.reg_mul_m[i] ^= d1;
            v.reg_inv_m[i] ^= d2;
            v.reg_add_m[i] ^= d3;
            v.reg_quad_m[i] ^= d4;
        }
        v.reg_vault_key = new_vk;
    }

    #[inline(always)]
    fn read_enc_word(&self, logical: u8) -> EncWord {
        let i = Self::r_idx(logical);
        let salt = Self::slot_vault_salt(i);
        let v = self.vault();
        let vk = v.reg_vault_key;
        EncWord {
            val: self.regs_enc[i],
            k: v.reg_keys_m[i] ^ vk ^ salt,
            a1: v.reg_mul_m[i] ^ vk.rotate_left(13) ^ salt.rotate_left(7),
            a1_inv: v.reg_inv_m[i] ^ vk.rotate_left(29) ^ salt.rotate_left(17),
            a0: v.reg_add_m[i] ^ vk.rotate_left(47) ^ salt.rotate_left(23),
            a2: v.reg_quad_m[i] ^ vk.rotate_right(7) ^ salt.rotate_right(11),
        }
    }

    #[inline(always)]
    fn prepare_dst_domain(&mut self, logical: u8) -> (usize, EncDomain) {
        let i = Self::r_idx(logical);
        let salt = Self::slot_vault_salt(i);
        let step_mul = vm_reg_step_mul();
        let step_weyl = vm_reg_step_weyl();
        let mix = (self.pc as u64).wrapping_mul(step_mul)
            ^ self.exec_ops.rotate_left(9)
            ^ self.tweak_s0
            ^ self.state_acc;

        let v = self.vault_mut();
        let vk = v.reg_vault_key;
        let cur_k = v.reg_keys_m[i] ^ vk ^ salt;
        let cur_a1 = v.reg_mul_m[i] ^ vk.rotate_left(13) ^ salt.rotate_left(7);
        let cur_a0 = v.reg_add_m[i] ^ vk.rotate_left(47) ^ salt.rotate_left(23);
        let cur_a2 = v.reg_quad_m[i] ^ vk.rotate_right(7) ^ salt.rotate_right(11);

        let next_k = cur_k
            .rotate_left(VM_REG_STEP_ROT)
            .wrapping_add(step_weyl ^ mix);
        let next_a0 = cur_a0
            .wrapping_add(next_k.rotate_right(11))
            .wrapping_add(step_weyl);
        let next_a1 = (cur_a1.wrapping_mul(step_mul) ^ (next_k << 1)) | 1;
        let next_a1_inv = mod_inv_u64_runtime(next_a1);
        let next_a2 = ((cur_a2
            .wrapping_add(next_k.rotate_left(5))
            .wrapping_mul(step_mul))
            & !3)
            | 4;

        v.reg_keys_m[i] = next_k ^ vk ^ salt;
        v.reg_mul_m[i] = next_a1 ^ vk.rotate_left(13) ^ salt.rotate_left(7);
        v.reg_inv_m[i] = next_a1_inv ^ vk.rotate_left(29) ^ salt.rotate_left(17);
        v.reg_add_m[i] = next_a0 ^ vk.rotate_left(47) ^ salt.rotate_left(23);
        v.reg_quad_m[i] = next_a2 ^ vk.rotate_right(7) ^ salt.rotate_right(11);

        (
            i,
            EncDomain {
                k: next_k,
                a0: next_a0,
                a1: next_a1,
                a2: next_a2,
            },
        )
    }

    #[inline(always)]
    fn get_reg(&self, logical: u8) -> u64 {
        let w = self.read_enc_word(logical);
        quad_decode_blinded(w, 0)
    }

    #[inline(always)]
    fn set_reg(&mut self, logical: u8, val: u64) {
        let (dst_idx, dst_dom) = self.prepare_dst_domain(logical);
        let b = self.tweak_s1 ^ vm_mba_mask_a();
        self.regs_enc[dst_idx] = quad_encode_from_blinded(val.wrapping_add(b), b, dst_dom);
    }

    #[inline(always)]
    fn vram_phys(&self, addr: u64) -> usize {
        ((addr as u8)
            .wrapping_mul(self.vram_addr_mul)
            .wrapping_add(self.vram_addr_add)
            & 63) as usize
    }

    #[inline(always)]
    fn vram_store(&mut self, addr: u64, val: u64) {
        let phys = self.vram_phys(addr);
        let salt = Self::vram_slot_salt(phys);
        let tweak_mix =
            vm_reg_step_weyl() ^ self.tweak_s0 ^ (self.pc as u64).wrapping_mul(vm_reg_step_mul());
        let exec_mix = vm_reg_step_mul() ^ self.exec_ops ^ self.tweak_s1;
        let v = self.vault_mut();
        let old_vk = v.vram_vault_key;
        let new_vk = old_vk.rotate_left(11).wrapping_add(tweak_mix);
        let dv = old_vk ^ new_vk;
        for slot in &mut v.vram_keys_m {
            *slot ^= dv;
        }
        v.vram_vault_key = new_vk;

        let cur_k = v.vram_keys_m[phys] ^ new_vk ^ salt;
        let next_k = cur_k.rotate_left(17).wrapping_add(exec_mix);
        v.vram_keys_m[phys] = next_k ^ new_vk ^ salt;
        self.vram_enc[phys] = core::hint::black_box(vm_poly2_encode(val) ^ next_k);
    }

    #[inline(always)]
    fn vram_load(&self, addr: u64) -> u64 {
        let phys = self.vram_phys(addr);
        let salt = Self::vram_slot_salt(phys);
        let v = self.vault();
        let k = v.vram_keys_m[phys] ^ v.vram_vault_key ^ salt;
        vm_poly2_decode(core::hint::black_box(self.vram_enc[phys] ^ k))
    }

    #[inline(always)]
    fn record_poison(&mut self, failed_flag: u64, raw_delta: u64) {
        let f = core::hint::black_box((failed_flag | failed_flag.wrapping_neg()) >> 63);
        let nz_delta = raw_delta | 1;
        let delta = ct_select(f, nz_delta, 0);
        let pc_mix = (self.pc as u64).wrapping_mul(vm_reg_step_mul())
            ^ self.exec_ops.rotate_left(17)
            ^ vm_trace_salt();
        let step_mix = delta ^ ct_select(f, pc_mix, 0);
        self.poison_sticky = core::hint::black_box(self.poison_sticky | delta);
        let mixed = self
            .poison_mix
            .rotate_left(13)
            .wrapping_add(step_mix)
            .wrapping_mul(vm_reg_step_mul())
            ^ step_mix.rotate_right(7);
        self.poison_mix = core::hint::black_box(ct_select(f, mixed, self.poison_mix));
        self.trace.update(&delta.to_le_bytes());
    }

    #[inline(always)]
    fn finalize_poison_word(&self) -> u64 {
        let is_clean = ct_eq(self.poison_sticky, 0);
        let combined = (self.poison_sticky ^ self.poison_mix.rotate_left(13)) | 1;
        core::hint::black_box(ct_select(is_clean, 0, combined))
    }

    #[inline(always)]
    fn begin_op(&mut self) {
        let post_fin = u64::from(self.finalized);
        let tag = (vm_trace_salt() ^ (self.pc as u64).rotate_left(11) ^ self.exec_ops) | 1;
        self.record_poison(post_fin, tag);
        self.exec_ops = self.exec_ops.wrapping_add(1);
        self.state_acc = vm_sbox_arx64(
            self.state_acc,
            (self.pc as u64).wrapping_mul(vm_reg_step_mul()) ^ self.exec_ops ^ self.tweak_s0,
        );
        if (self.exec_ops % INTERLOCK_STRIDE) == 0 {
            let sync_fail = if let Some(ref mut peer) = self.interlock {
                peer.step_sync(&mut self.state_acc, &mut self.trace)
            } else {
                0
            };
            if sync_fail != 0 {
                let sync_tag = (vm_dom_interlock() ^ (self.pc as u64).rotate_left(7)) | 1;
                self.record_poison(1, sync_tag);
            }
        }
        self.rotate_reg_vault();
    }

    #[inline(always)]
    fn check_cycle_budget(&mut self) {
        if let Some(budget) = self.max_cycles {
            let now = read_cycle_counter();
            let elapsed = now.saturating_sub(self.start_cycles);
            let exceeded = ct_ge(elapsed, budget);
            let tag = (vm_mba_mask_b() ^ (self.pc as u64).wrapping_mul(vm_reg_step_mul())) | 1;
            self.record_poison(exceeded, tag);
        }
    }

    #[inline(always)]
    fn check_burst_timing(&mut self) {
        let now = read_cycle_counter();
        let delta = now.saturating_sub(self.last_burst_cycles);
        self.last_burst_cycles = now;
        if let Some(budget) = self.max_cycles {
            let elapsed = now.saturating_sub(self.start_cycles);
            let burst_cap = (budget >> 1).max(1);
            let over = ct_ge(elapsed, budget) | ct_ge(delta, burst_cap);
            let tag = (vm_mba_mask_b() ^ (self.pc as u64).wrapping_mul(vm_reg_step_weyl())) | 1;
            self.record_poison(over, tag);
        } else if self.verify_handler_baseline {
            const TRACE_STALL_CYCLES: u64 = 2_500_000_000;
            if delta > TRACE_STALL_CYCLES {
                self.stall_strikes = self.stall_strikes.saturating_add(1);
                if self.stall_strikes >= 2 {
                    let tag = (vm_mba_mask_c() ^ (self.pc as u64).rotate_left(9)) | 1;
                    self.record_poison(1, tag);
                }
            } else {
                self.stall_strikes = 0;
            }
        }
    }

    #[inline(always)]
    fn pc_mask(&self) -> u32 {
        ((vm_imm_xor_mask() >> 32) as u32) ^ (self.stream_nonce.rotate_left(13) as u32)
    }

    #[inline(always)]
    fn lid_mask(&self) -> u32 {
        (vm_imm_xor_mask() as u32) ^ (self.stream_nonce as u32)
    }

    #[inline(always)]
    fn mix_block_tweak(&mut self, block_pc: u64, label_id: u32, prev_cipher: u8) {
        let lid_m = (label_id as u64).wrapping_mul(vm_reg_step_mul()) ^ vm_trace_salt();
        self.tweak_s0 =
            self.tweak_s0.rotate_left(13) ^ block_pc.wrapping_mul(vm_reg_step_weyl()) ^ lid_m;
        self.tweak_s1 = self.tweak_s1.wrapping_add(lid_m.rotate_right(17))
            ^ (prev_cipher as u64).wrapping_mul(vm_reg_step_mul());
    }

    #[inline(always)]
    fn read_byte(&mut self) -> Result<u8, VmError> {
        let c = *self
            .ciphertext
            .get(self.pc)
            .ok_or(VmError::TruncatedBytecode)?;
        let ks = advance_keystream(
            &mut self.ks_s0,
            &mut self.ks_s1,
            self.pc as u64,
            self.prev_cipher,
        );
        self.prev_cipher = c;
        self.pc += 1;
        Ok(c ^ ks)
    }

    #[inline(always)]
    fn read_reg(&mut self) -> Result<u8, VmError> {
        let pos = self.pc as u8;
        let raw = self.read_byte()?;
        Ok((raw ^ (pos.wrapping_mul(vm_reg_op_mask_salt()) & 0x0F)) & 0x0F)
    }

    #[inline(always)]
    fn read_u32(&mut self) -> Result<u32, VmError> {
        let mut buf = [0u8; 4];
        for slot in &mut buf {
            *slot = self.read_byte()?;
        }
        Ok(u32::from_le_bytes(buf))
    }

    #[inline(always)]
    fn read_u64(&mut self) -> Result<u64, VmError> {
        let mut buf = [0u8; 8];
        for slot in &mut buf {
            *slot = self.read_byte()?;
        }
        Ok(u64::from_le_bytes(buf))
    }

    #[inline(always)]
    fn jump_to_label(&mut self, target_pc: usize, label_id: u32) -> Result<(), VmError> {
        if target_pc >= self.ciphertext.len() {
            let tag = (vm_trace_salt() ^ (target_pc as u64) ^ (label_id as u64)) | 1;
            self.record_poison(1, tag);
            return Err(VmError::TruncatedBytecode);
        }
        let (ns0, ns1, np) = reseed_block_keystream(self.stream_nonce, target_pc as u64, label_id);
        self.pc = target_pc;
        self.ks_s0 = ns0;
        self.ks_s1 = ns1;
        self.prev_cipher = np;
        self.mix_block_tweak(target_pc as u64, label_id, np);
        Ok(())
    }
}

#[inline(always)]
pub(crate) fn read_cycle_counter() -> u64 {
    #[cfg(target_arch = "x86_64")]
    {
        unsafe {
            core::arch::x86_64::_mm_lfence();
            core::arch::x86_64::_rdtsc()
        }
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        static EPOCH: std::sync::OnceLock<std::time::Instant> = std::sync::OnceLock::new();
        let start = EPOCH.get_or_init(std::time::Instant::now);
        start.elapsed().as_nanos() as u64
    }
}

type HandlerFn = fn(&mut VmCtx<'_>) -> Result<(), VmError>;

#[inline(never)]
fn h_trap_poison(ctx: &mut VmCtx<'_>) -> Result<(), VmError> {
    ctx.begin_op();
    let tag = (vm_trace_salt()
        ^ (ctx.pc as u64).wrapping_mul(vm_reg_step_weyl())
        ^ ctx.exec_ops.rotate_left(11))
        | 1;
    ctx.record_poison(1, tag);
    ctx.halted = true;
    Ok(())
}

#[inline(never)]
fn h_nop_noise(ctx: &mut VmCtx<'_>) -> Result<(), VmError> {
    if ctx.finalized {
        let tag = (vm_trace_salt() ^ (ctx.pc as u64).rotate_left(5)) | 1;
        ctx.record_poison(1, tag);
    }
    let noise = ctx.read_u64()?;
    ctx.decoy_acc = ctx.decoy_acc.rotate_left(5) ^ core::hint::black_box(noise);
    Ok(())
}

#[inline(never)]
fn h_load_imm_a(ctx: &mut VmCtx<'_>) -> Result<(), VmError> {
    ctx.begin_op();
    let dst = ctx.read_reg()?;
    let imm_pc = ctx.pc as u64;
    let enc0 = ctx.read_u64()?;
    let enc1 = ctx.read_u64()?;
    let s0 = enc0
        ^ vm_imm_xor_mask()
        ^ ctx.stream_nonce.rotate_left(VM_IMM_ROT)
        ^ imm_pc.wrapping_mul(vm_reg_step_mul());
    let s1 = enc1
        ^ vm_mba_mask_a()
        ^ ctx.stream_nonce.rotate_right(VM_IMM_ROT)
        ^ imm_pc.wrapping_mul(vm_reg_step_weyl());
    let (dst_idx, dom) = ctx.prepare_dst_domain(dst);
    let b_out = ctx.tweak_s0 ^ imm_pc ^ vm_mba_mask_c();
    let blinded = vm_inline_mba_add_0(s0.wrapping_add(b_out), s1);
    ctx.regs_enc[dst_idx] = quad_encode_from_blinded(blinded, b_out, dom);
    Ok(())
}

#[inline(never)]
fn h_load_imm_b(ctx: &mut VmCtx<'_>) -> Result<(), VmError> {
    ctx.begin_op();
    let imm_pc = ctx.pc as u64;
    let enc0 = ctx.read_u64()?;
    let dst = ctx.read_reg()?;
    let enc1 = ctx.read_u64()?;
    let s0 = enc0
        ^ vm_imm_xor_mask()
        ^ ctx.stream_nonce.rotate_left(VM_IMM_ROT)
        ^ imm_pc.wrapping_mul(vm_reg_step_mul());
    let s1 = enc1
        ^ vm_mba_mask_b()
        ^ ctx.stream_nonce.rotate_right(VM_IMM_ROT)
        ^ imm_pc.wrapping_mul(vm_reg_step_weyl());
    let (dst_idx, dom) = ctx.prepare_dst_domain(dst);
    let b_out = ctx.tweak_s1 ^ imm_pc ^ vm_mba_mask_a();
    let blinded = vm_wb_xor_to_add_blind(s0, s1, b_out);
    ctx.decoy_acc = ctx.decoy_acc.wrapping_add(enc0 ^ enc1);
    ctx.regs_enc[dst_idx] = quad_encode_from_blinded(blinded, b_out, dom);
    Ok(())
}

#[inline(never)]
fn h_load_imm_c(ctx: &mut VmCtx<'_>) -> Result<(), VmError> {
    ctx.begin_op();
    let imm_pc = ctx.pc as u64;
    let enc1 = ctx.read_u64()?;
    let enc0 = ctx.read_u64()?;
    let dst = ctx.read_reg()?;
    let s1 = enc1
        ^ vm_mba_mask_c()
        ^ ctx.stream_nonce.rotate_right(VM_IMM_ROT)
        ^ imm_pc.wrapping_mul(vm_reg_step_weyl());
    let s0 = enc0
        ^ vm_imm_xor_mask()
        ^ ctx.stream_nonce.rotate_left(VM_IMM_ROT)
        ^ imm_pc.wrapping_mul(vm_reg_step_mul());
    let (dst_idx, dom) = ctx.prepare_dst_domain(dst);
    let b_out = ctx.tweak_s0.wrapping_add(ctx.tweak_s1) ^ imm_pc;
    let blinded = vm_inline_mba_sub_0(s0.wrapping_add(b_out), s1);
    ctx.decoy_acc ^= enc1.rotate_left(9);
    ctx.regs_enc[dst_idx] = quad_encode_from_blinded(blinded, b_out, dom);
    Ok(())
}

#[inline(never)]
fn h_load_imm_lo32(ctx: &mut VmCtx<'_>) -> Result<(), VmError> {
    ctx.begin_op();
    let dst = ctx.read_reg()?;
    let pc1 = ctx.pc as u64;
    let enc_lo = ctx.read_u32()?;
    let enc_salt = ctx.read_u32()?;
    let lo_masked = enc_lo
        ^ (vm_imm_xor_mask() as u32)
        ^ (ctx.stream_nonce.rotate_left(VM_IMM_ROT) as u32)
        ^ (pc1.wrapping_mul(vm_reg_step_mul()) as u32);
    let salt = enc_salt
        ^ ((vm_imm_xor_mask() >> 32) as u32)
        ^ (ctx.stream_nonce.rotate_right(VM_IMM_ROT) as u32)
        ^ (pc1.wrapping_mul(vm_reg_step_weyl()) as u32);
    let packed = ((salt as u64) << 32) | (lo_masked as u64);
    ctx.set_reg(dst, packed);
    Ok(())
}

#[inline(never)]
fn h_load_imm_hi32_mix(ctx: &mut VmCtx<'_>) -> Result<(), VmError> {
    ctx.begin_op();
    let dst = ctx.read_reg()?;
    let pc2 = ctx.pc as u64;
    let enc_hi = ctx.read_u32()?;
    let enc_fix = ctx.read_u32()?;
    let hi_masked = enc_hi
        ^ (vm_mba_mask_a() as u32)
        ^ (ctx.stream_nonce.rotate_left(VM_IMM_ROT) as u32)
        ^ (pc2.wrapping_mul(vm_reg_step_mul()) as u32);
    let xor_fix = enc_fix
        ^ ((vm_mba_mask_a() >> 32) as u32)
        ^ (ctx.stream_nonce.rotate_right(VM_IMM_ROT) as u32)
        ^ (pc2.wrapping_mul(vm_reg_step_weyl()) as u32);
    let cur = ctx.get_reg(dst);
    let lo = (cur as u32) ^ xor_fix;
    let hi = hi_masked ^ ((cur >> 32) as u32);
    ctx.set_reg(dst, ((hi as u64) << 32) | (lo as u64));
    Ok(())
}

#[inline(never)]
fn h_load_input(ctx: &mut VmCtx<'_>) -> Result<(), VmError> {
    ctx.begin_op();
    let dst = ctx.read_reg()?;
    let slot_pc = ctx.pc as u8;
    let raw_slot = ctx.read_byte()?;
    let slot = (raw_slot ^ slot_pc.wrapping_mul(vm_reg_op_mask_salt()) ^ (vm_imm_xor_mask() as u8))
        as usize;
    let in_bounds = slot < ctx.inputs.len();
    let val = if in_bounds { ctx.inputs[slot] } else { 0 };

    let empty_fail = u64::from(ctx.inputs.is_empty());
    let strict_oob = u64::from(!in_bounds && ctx.strict_inputs);
    let oob_fail = empty_fail | strict_oob;
    let oob_tag = (vm_trace_salt()
        ^ ((slot as u64).wrapping_add(1)).wrapping_mul(vm_reg_step_mul())
        ^ (ctx.pc as u64))
        | 1;
    ctx.record_poison(oob_fail, oob_tag);
    ctx.state_acc = vm_sbox_arx64(
        ctx.state_acc,
        val ^ ((slot as u64).wrapping_add(1)).wrapping_mul(vm_reg_step_weyl()),
    );
    ctx.set_reg(dst, val);
    Ok(())
}

#[inline(never)]
fn h_mba_add_a(ctx: &mut VmCtx<'_>) -> Result<(), VmError> {
    ctx.begin_op();
    let d = ctx.read_reg()?;
    let l = ctx.read_reg()?;
    let r = ctx.read_reg()?;
    let wl = ctx.read_enc_word(l);
    let wr = ctx.read_enc_word(r);
    let (dst_idx, dom) = ctx.prepare_dst_domain(d);
    let salt = ctx.tweak_s0 ^ ctx.exec_ops.wrapping_mul(vm_reg_step_mul());
    ctx.regs_enc[dst_idx] = encoded_mba_add(wl, wr, dom, salt);
    Ok(())
}

#[inline(never)]
fn h_mba_add_b(ctx: &mut VmCtx<'_>) -> Result<(), VmError> {
    ctx.begin_op();
    let l = ctx.read_reg()?;
    let d = ctx.read_reg()?;
    let r = ctx.read_reg()?;
    let wr = ctx.read_enc_word(r);
    let wl = ctx.read_enc_word(l);
    let (dst_idx, dom) = ctx.prepare_dst_domain(d);
    let salt = ctx.tweak_s1.rotate_left(7) ^ ctx.exec_ops;
    ctx.decoy_acc = ctx.decoy_acc.wrapping_add(salt);
    ctx.regs_enc[dst_idx] = encoded_mba_add_v1(wl, wr, dom, salt);
    Ok(())
}

#[inline(never)]
fn h_mba_add_c(ctx: &mut VmCtx<'_>) -> Result<(), VmError> {
    ctx.begin_op();
    let r = ctx.read_reg()?;
    let l = ctx.read_reg()?;
    let d = ctx.read_reg()?;
    let wl = ctx.read_enc_word(l);
    let wr = ctx.read_enc_word(r);
    let (dst_idx, dom) = ctx.prepare_dst_domain(d);
    let salt = (ctx.tweak_s0 ^ ctx.tweak_s1).rotate_right(11);
    ctx.decoy_acc ^= salt.rotate_left(3);
    ctx.regs_enc[dst_idx] = encoded_mba_add_v2(wl, wr, dom, salt);
    Ok(())
}

#[inline(never)]
fn h_mba_sub_a(ctx: &mut VmCtx<'_>) -> Result<(), VmError> {
    ctx.begin_op();
    let d = ctx.read_reg()?;
    let l = ctx.read_reg()?;
    let r = ctx.read_reg()?;
    let wl = ctx.read_enc_word(l);
    let wr = ctx.read_enc_word(r);
    let (dst_idx, dom) = ctx.prepare_dst_domain(d);
    let salt = ctx.tweak_s0 ^ ctx.exec_ops.wrapping_mul(vm_reg_step_weyl());
    ctx.regs_enc[dst_idx] = encoded_mba_sub(wl, wr, dom, salt);
    Ok(())
}

#[inline(never)]
fn h_mba_sub_b(ctx: &mut VmCtx<'_>) -> Result<(), VmError> {
    ctx.begin_op();
    let l = ctx.read_reg()?;
    let d = ctx.read_reg()?;
    let r = ctx.read_reg()?;
    let wr = ctx.read_enc_word(r);
    let wl = ctx.read_enc_word(l);
    let (dst_idx, dom) = ctx.prepare_dst_domain(d);
    let salt = ctx.tweak_s1 ^ (ctx.pc as u64).rotate_left(13);
    ctx.decoy_acc = ctx.decoy_acc.wrapping_sub(salt);
    ctx.regs_enc[dst_idx] = encoded_mba_sub_v1(wl, wr, dom, salt);
    Ok(())
}

#[inline(never)]
fn h_mba_sub_c(ctx: &mut VmCtx<'_>) -> Result<(), VmError> {
    ctx.begin_op();
    let r = ctx.read_reg()?;
    let l = ctx.read_reg()?;
    let d = ctx.read_reg()?;
    let wl = ctx.read_enc_word(l);
    let wr = ctx.read_enc_word(r);
    let (dst_idx, dom) = ctx.prepare_dst_domain(d);
    let salt = ctx.tweak_s0.wrapping_add(ctx.tweak_s1);
    ctx.decoy_acc ^= salt;
    ctx.regs_enc[dst_idx] = encoded_mba_sub_v2(wl, wr, dom, salt);
    Ok(())
}

#[inline(never)]
fn h_mba_xor_a(ctx: &mut VmCtx<'_>) -> Result<(), VmError> {
    ctx.begin_op();
    let d = ctx.read_reg()?;
    let l = ctx.read_reg()?;
    let r = ctx.read_reg()?;
    let wl = ctx.read_enc_word(l);
    let wr = ctx.read_enc_word(r);
    let (dst_idx, dom) = ctx.prepare_dst_domain(d);
    let salt = ctx.tweak_s0 ^ ctx.exec_ops.rotate_left(5);
    ctx.regs_enc[dst_idx] = encoded_mba_xor(wl, wr, dom, salt);
    Ok(())
}

#[inline(never)]
fn h_mba_xor_b(ctx: &mut VmCtx<'_>) -> Result<(), VmError> {
    ctx.begin_op();
    let l = ctx.read_reg()?;
    let r = ctx.read_reg()?;
    let d = ctx.read_reg()?;
    let wl = ctx.read_enc_word(l);
    let wr = ctx.read_enc_word(r);
    let (dst_idx, dom) = ctx.prepare_dst_domain(d);
    let salt = ctx.tweak_s1 ^ ctx.exec_ops.wrapping_mul(vm_reg_step_mul());
    ctx.decoy_acc = ctx.decoy_acc.rotate_right(7) ^ salt;
    ctx.regs_enc[dst_idx] = encoded_mba_xor_v1(wl, wr, dom, salt);
    Ok(())
}

#[inline(never)]
fn h_mba_xor_c(ctx: &mut VmCtx<'_>) -> Result<(), VmError> {
    ctx.begin_op();
    let r = ctx.read_reg()?;
    let d = ctx.read_reg()?;
    let l = ctx.read_reg()?;
    let wr = ctx.read_enc_word(r);
    let wl = ctx.read_enc_word(l);
    let (dst_idx, dom) = ctx.prepare_dst_domain(d);
    let salt = ctx.tweak_s0.rotate_right(17) ^ ctx.tweak_s1;
    ctx.decoy_acc = ctx.decoy_acc.wrapping_add(salt ^ (ctx.pc as u64));
    ctx.regs_enc[dst_idx] = encoded_mba_xor_v2(wl, wr, dom, salt);
    Ok(())
}

#[inline(never)]
fn h_mba_mul(ctx: &mut VmCtx<'_>) -> Result<(), VmError> {
    ctx.begin_op();
    let d = ctx.read_reg()?;
    let l = ctx.read_reg()?;
    let r = ctx.read_reg()?;
    let wl = ctx.read_enc_word(l);
    let wr = ctx.read_enc_word(r);
    let (dst_idx, dom) = ctx.prepare_dst_domain(d);
    let salt = ctx.tweak_s0 ^ ctx.exec_ops.rotate_left(11);
    ctx.regs_enc[dst_idx] = encoded_mba_mul(wl, wr, dom, salt);
    Ok(())
}

#[inline(never)]
fn h_bit_and(ctx: &mut VmCtx<'_>) -> Result<(), VmError> {
    ctx.begin_op();
    let d = ctx.read_reg()?;
    let l = ctx.read_reg()?;
    let r = ctx.read_reg()?;
    let wl = ctx.read_enc_word(l);
    let wr = ctx.read_enc_word(r);
    let (dst_idx, dom) = ctx.prepare_dst_domain(d);
    let salt = ctx.tweak_s1 ^ ctx.exec_ops;
    ctx.regs_enc[dst_idx] = encoded_mba_bit_and(wl, wr, dom, salt);
    Ok(())
}

#[inline(never)]
fn h_bit_or(ctx: &mut VmCtx<'_>) -> Result<(), VmError> {
    ctx.begin_op();
    let d = ctx.read_reg()?;
    let l = ctx.read_reg()?;
    let r = ctx.read_reg()?;
    let wl = ctx.read_enc_word(l);
    let wr = ctx.read_enc_word(r);
    let (dst_idx, dom) = ctx.prepare_dst_domain(d);
    let salt = ctx.tweak_s0 ^ ctx.tweak_s1.rotate_left(3);
    ctx.regs_enc[dst_idx] = encoded_mba_bit_or(wl, wr, dom, salt);
    Ok(())
}

#[inline(never)]
fn h_rotl_a(ctx: &mut VmCtx<'_>) -> Result<(), VmError> {
    ctx.begin_op();
    let d = ctx.read_reg()?;
    let s = ctx.read_reg()?;
    let bits = (ctx.read_byte()? & 63) as u32;
    let ws = ctx.read_enc_word(s);
    let (dst_idx, dom) = ctx.prepare_dst_domain(d);
    let salt = ctx.tweak_s0 ^ ctx.exec_ops.rotate_left(7);
    ctx.regs_enc[dst_idx] = encoded_rotl_v0(ws, bits, dom, salt);
    Ok(())
}

#[inline(never)]
fn h_rotl_b(ctx: &mut VmCtx<'_>) -> Result<(), VmError> {
    ctx.begin_op();
    let s = ctx.read_reg()?;
    let bp = ctx.pc as u8;
    let raw_b = ctx.read_byte()?;
    let bits = ((raw_b ^ (bp.wrapping_mul(vm_reg_op_mask_salt()) & 63)) & 63) as u32;
    let d = ctx.read_reg()?;
    let ws = ctx.read_enc_word(s);
    let (dst_idx, dom) = ctx.prepare_dst_domain(d);
    let salt = ctx.tweak_s1 ^ (ctx.pc as u64).rotate_right(5);
    ctx.decoy_acc ^= salt.rotate_left(1);
    ctx.regs_enc[dst_idx] = encoded_rotl_v1(ws, bits, dom, salt);
    Ok(())
}

#[inline(never)]
fn h_rotl_c(ctx: &mut VmCtx<'_>) -> Result<(), VmError> {
    ctx.begin_op();
    let bp = ctx.pc as u8;
    let raw_b = ctx.read_byte()?;
    let bits = ((raw_b ^ (bp.wrapping_mul(vm_reg_op_mask_salt()) & 63)) & 63) as u32;
    let d = ctx.read_reg()?;
    let s = ctx.read_reg()?;
    let ws = ctx.read_enc_word(s);
    let (dst_idx, dom) = ctx.prepare_dst_domain(d);
    let salt = ctx.tweak_s0.wrapping_add(ctx.tweak_s1) ^ (bits as u64);
    ctx.decoy_acc = ctx.decoy_acc.wrapping_add(bits as u64);
    ctx.regs_enc[dst_idx] = encoded_rotl_v2(ws, bits, dom, salt);
    Ok(())
}

#[inline(never)]
fn h_shr(ctx: &mut VmCtx<'_>) -> Result<(), VmError> {
    ctx.begin_op();
    let d = ctx.read_reg()?;
    let s = ctx.read_reg()?;
    let bits = (ctx.read_byte()? & 63) as u32;
    let ws = ctx.read_enc_word(s);
    let (dst_idx, dom) = ctx.prepare_dst_domain(d);
    let salt = ctx.tweak_s1 ^ ctx.exec_ops.wrapping_mul(vm_reg_step_mul());
    ctx.regs_enc[dst_idx] = encoded_shr(ws, bits, dom, salt);
    Ok(())
}

#[inline(never)]
fn h_cmpeq_a(ctx: &mut VmCtx<'_>) -> Result<(), VmError> {
    ctx.begin_op();
    let d = ctx.read_reg()?;
    let l = ctx.read_reg()?;
    let r = ctx.read_reg()?;
    let wl = ctx.read_enc_word(l);
    let wr = ctx.read_enc_word(r);
    let (dst_idx, dom) = ctx.prepare_dst_domain(d);
    let salt = ctx.tweak_s0 ^ ctx.exec_ops;
    ctx.regs_enc[dst_idx] = encoded_cmpeq_v0(wl, wr, dom, salt);
    Ok(())
}

#[inline(never)]
fn h_cmpeq_b(ctx: &mut VmCtx<'_>) -> Result<(), VmError> {
    ctx.begin_op();
    let l = ctx.read_reg()?;
    let r = ctx.read_reg()?;
    let d = ctx.read_reg()?;
    let wl = ctx.read_enc_word(l);
    let wr = ctx.read_enc_word(r);
    let (dst_idx, dom) = ctx.prepare_dst_domain(d);
    let salt = ctx.tweak_s1 ^ (ctx.pc as u64);
    ctx.decoy_acc ^= salt;
    ctx.regs_enc[dst_idx] = encoded_cmpeq_v1(wl, wr, dom, salt);
    Ok(())
}

#[inline(never)]
fn h_cmpeq_c(ctx: &mut VmCtx<'_>) -> Result<(), VmError> {
    ctx.begin_op();
    let r = ctx.read_reg()?;
    let d = ctx.read_reg()?;
    let l = ctx.read_reg()?;
    let wr = ctx.read_enc_word(r);
    let wl = ctx.read_enc_word(l);
    let (dst_idx, dom) = ctx.prepare_dst_domain(d);
    let salt = ctx.tweak_s0.wrapping_add(ctx.exec_ops);
    ctx.decoy_acc = ctx.decoy_acc.rotate_left(3) ^ salt;
    ctx.regs_enc[dst_idx] = encoded_cmpeq_v2(wl, wr, dom, salt);
    Ok(())
}

#[inline(never)]
fn h_cmpge(ctx: &mut VmCtx<'_>) -> Result<(), VmError> {
    ctx.begin_op();
    let d = ctx.read_reg()?;
    let l = ctx.read_reg()?;
    let r = ctx.read_reg()?;
    let wl = ctx.read_enc_word(l);
    let wr = ctx.read_enc_word(r);
    let (dst_idx, dom) = ctx.prepare_dst_domain(d);
    let salt = ctx.tweak_s0 ^ ctx.exec_ops.rotate_left(3);
    ctx.regs_enc[dst_idx] = encoded_cmpge_v0(wl, wr, dom, salt);
    Ok(())
}

#[inline(never)]
fn h_cmpge_alt(ctx: &mut VmCtx<'_>) -> Result<(), VmError> {
    ctx.begin_op();
    let l = ctx.read_reg()?;
    let d = ctx.read_reg()?;
    let r = ctx.read_reg()?;
    let wl = ctx.read_enc_word(l);
    let wr = ctx.read_enc_word(r);
    let (dst_idx, dom) = ctx.prepare_dst_domain(d);
    let salt = ctx.tweak_s1 ^ (ctx.pc as u64).rotate_right(9);
    ctx.regs_enc[dst_idx] = encoded_cmpge_v1(wl, wr, dom, salt);
    Ok(())
}

#[inline(never)]
fn h_fold_trace(ctx: &mut VmCtx<'_>) -> Result<(), VmError> {
    ctx.begin_op();
    let r = ctx.read_reg()?;
    let v = ctx.get_reg(r);
    ctx.trace.update(&v.to_le_bytes());
    ctx.tweak_s0 = ctx.tweak_s0.rotate_left(11) ^ v.wrapping_mul(vm_reg_step_mul());
    ctx.tweak_s1 = ctx
        .tweak_s1
        .wrapping_add(v.rotate_right(19) ^ vm_trace_salt());
    ctx.state_acc = vm_sbox_arx64(ctx.state_acc, v ^ ctx.tweak_s0);
    Ok(())
}

#[inline(never)]
fn h_assert_zero_a(ctx: &mut VmCtx<'_>) -> Result<(), VmError> {
    ctx.begin_op();
    let r = ctx.read_reg()?;
    let tag_pc = ctx.pc as u64;
    let tag = ctx.read_u64()?
        ^ vm_imm_xor_mask()
        ^ ctx.stream_nonce.rotate_left(VM_IMM_ROT)
        ^ tag_pc.wrapping_mul(vm_reg_step_mul());
    let wr = ctx.read_enc_word(r);
    let failed = encoded_is_nonzero_blinded(wr, ctx.tweak_s0 ^ tag_pc);
    ctx.record_poison(failed, tag);
    Ok(())
}

#[inline(never)]
fn h_assert_zero_b(ctx: &mut VmCtx<'_>) -> Result<(), VmError> {
    ctx.begin_op();
    let tag_pc = ctx.pc as u64;
    let enc_tag = ctx.read_u64()?;
    let r = ctx.read_reg()?;
    let tag = enc_tag
        ^ vm_imm_xor_mask()
        ^ ctx.stream_nonce.rotate_left(VM_IMM_ROT)
        ^ tag_pc.wrapping_mul(vm_reg_step_mul());
    let wr = ctx.read_enc_word(r);
    let nz = encoded_is_zero_blinded(wr, ctx.tweak_s1 ^ tag_pc) ^ 1;
    ctx.decoy_acc ^= enc_tag;
    ctx.record_poison(nz, tag);
    Ok(())
}

#[inline(never)]
fn h_assert_zero_c(ctx: &mut VmCtx<'_>) -> Result<(), VmError> {
    ctx.begin_op();
    let r = ctx.read_reg()?;
    let tag_pc = ctx.pc as u64;
    let tag = ctx.read_u64()?
        ^ vm_mba_mask_a()
        ^ ctx.stream_nonce.rotate_right(VM_IMM_ROT)
        ^ tag_pc.wrapping_mul(vm_reg_step_weyl());
    let v = core::hint::black_box(ctx.get_reg(r));
    let d = vm_bijection(v) ^ vm_bij_at_zero();
    let failed = (d | d.wrapping_neg()) >> 63;
    ctx.decoy_acc = ctx.decoy_acc.wrapping_add(d);
    ctx.record_poison(failed, tag);
    Ok(())
}

#[inline(never)]
fn h_assert_nonzero_a(ctx: &mut VmCtx<'_>) -> Result<(), VmError> {
    ctx.begin_op();
    let r = ctx.read_reg()?;
    let tag_pc = ctx.pc as u64;
    let tag = ctx.read_u64()?
        ^ vm_imm_xor_mask()
        ^ ctx.stream_nonce.rotate_left(VM_IMM_ROT)
        ^ tag_pc.wrapping_mul(vm_reg_step_mul());
    let wr = ctx.read_enc_word(r);
    let failed = encoded_is_zero_blinded(wr, ctx.tweak_s0 ^ tag_pc);
    ctx.record_poison(failed, tag);
    Ok(())
}

#[inline(never)]
fn h_assert_nonzero_b(ctx: &mut VmCtx<'_>) -> Result<(), VmError> {
    ctx.begin_op();
    let tag_pc = ctx.pc as u64;
    let enc_tag = ctx.read_u64()?;
    let r = ctx.read_reg()?;
    let tag = enc_tag
        ^ vm_imm_xor_mask()
        ^ ctx.stream_nonce.rotate_left(VM_IMM_ROT)
        ^ tag_pc.wrapping_mul(vm_reg_step_mul());
    let wr = ctx.read_enc_word(r);
    let is_zero = encoded_is_nonzero_blinded(wr, ctx.tweak_s1 ^ tag_pc) ^ 1;
    ctx.decoy_acc ^= enc_tag.rotate_left(5);
    ctx.record_poison(is_zero, tag);
    Ok(())
}

#[inline(never)]
fn h_assert_nonzero_c(ctx: &mut VmCtx<'_>) -> Result<(), VmError> {
    ctx.begin_op();
    let r = ctx.read_reg()?;
    let tag_pc = ctx.pc as u64;
    let tag = ctx.read_u64()?
        ^ vm_mba_mask_b()
        ^ ctx.stream_nonce.rotate_right(VM_IMM_ROT)
        ^ tag_pc.wrapping_mul(vm_reg_step_weyl());
    let v = core::hint::black_box(ctx.get_reg(r));
    let d = vm_bijection(v) ^ vm_bij_at_zero();
    let failed = ((d | d.wrapping_neg()) >> 63) ^ 1;
    ctx.decoy_acc ^= d;
    ctx.record_poison(failed, tag);
    Ok(())
}

#[inline(never)]
fn h_select(ctx: &mut VmCtx<'_>) -> Result<(), VmError> {
    ctx.begin_op();
    let d = ctx.read_reg()?;
    let c = ctx.read_reg()?;
    let a = ctx.read_reg()?;
    let b = ctx.read_reg()?;
    let wc = ctx.read_enc_word(c);
    let wa = ctx.read_enc_word(a);
    let wb = ctx.read_enc_word(b);
    let (dst_idx, dom) = ctx.prepare_dst_domain(d);
    let salt = ctx.tweak_s0 ^ ctx.exec_ops.wrapping_mul(vm_reg_step_weyl());
    ctx.regs_enc[dst_idx] = encoded_select(wc, wa, wb, dom, salt);
    Ok(())
}

#[inline(never)]
fn h_mix_sbox(ctx: &mut VmCtx<'_>) -> Result<(), VmError> {
    ctx.begin_op();
    let d = ctx.read_reg()?;
    let s = ctx.read_reg()?;
    let ws = ctx.read_enc_word(s);
    let (dst_idx, dom) = ctx.prepare_dst_domain(d);
    let salt = ctx.tweak_s1 ^ ctx.exec_ops;
    ctx.regs_enc[dst_idx] = encoded_sbox_mix(ws, dom, salt);
    Ok(())
}

#[inline(never)]
fn h_push(ctx: &mut VmCtx<'_>) -> Result<(), VmError> {
    ctx.begin_op();
    let s = ctx.read_reg()?;
    if ctx.sp >= ctx.stack_enc.len() {
        return Err(VmError::StackFault);
    }
    let ws = ctx.read_enc_word(s);
    let slot = ctx.sp;
    let pc_mix = vm_reg_step_weyl() ^ (ctx.pc as u64).wrapping_mul(vm_reg_step_mul());
    let next_k = {
        let v = ctx.vault_mut();
        v.stack_key = v.stack_key.rotate_left(7).wrapping_add(vm_reg_step_mul());
        let nk = v.stack_slot_keys[slot]
            .rotate_left(13)
            .wrapping_add(pc_mix ^ v.stack_key);
        v.stack_slot_keys[slot] = nk;
        nk
    };
    let b = ctx.tweak_s0 ^ next_k.rotate_right(7);
    let z = quad_decode_blinded(ws, b);
    ctx.stack_enc[slot] = vm_wb_add_to_xor_blind(z, b, next_k);
    ctx.sp += 1;
    Ok(())
}

#[inline(never)]
fn h_pop(ctx: &mut VmCtx<'_>) -> Result<(), VmError> {
    ctx.begin_op();
    let d = ctx.read_reg()?;
    if ctx.sp == 0 {
        return Err(VmError::StackFault);
    }
    ctx.sp -= 1;
    let slot = ctx.sp;
    let enc_slot = ctx.stack_enc[slot];
    let (slot_k, scrub_k) = {
        let v = ctx.vault_mut();
        let k = v.stack_slot_keys[slot];
        let sk = k.rotate_right(9).wrapping_add(vm_reg_step_weyl());
        v.stack_slot_keys[slot] = sk;
        (k, sk)
    };
    ctx.stack_enc[slot] = scrub_k;
    let (dst_idx, dom) = ctx.prepare_dst_domain(d);
    let b_out = ctx.tweak_s1 ^ scrub_k;
    let blinded = vm_wb_xor_to_add_blind(enc_slot, slot_k, b_out);
    ctx.regs_enc[dst_idx] = quad_encode_from_blinded(blinded, b_out, dom);
    Ok(())
}

#[inline(never)]
fn h_load_mem(ctx: &mut VmCtx<'_>) -> Result<(), VmError> {
    ctx.begin_op();
    let dst = ctx.read_reg()?;
    let addr_reg = ctx.read_reg()?;
    let addr = ctx.get_reg(addr_reg);
    let val = ctx.vram_load(addr);
    ctx.set_reg(dst, val);
    Ok(())
}

#[inline(never)]
fn h_store_mem(ctx: &mut VmCtx<'_>) -> Result<(), VmError> {
    ctx.begin_op();
    let addr_reg = ctx.read_reg()?;
    let src = ctx.read_reg()?;
    let addr = ctx.get_reg(addr_reg);
    let val = ctx.get_reg(src);
    ctx.vram_store(addr, val);
    Ok(())
}

#[inline(never)]
fn h_jmp_reg(ctx: &mut VmCtx<'_>) -> Result<(), VmError> {
    ctx.begin_op();
    let target_reg = ctx.read_reg()?;
    let label_reg = ctx.read_reg()?;
    let raw_target = ctx.get_reg(target_reg);
    let raw_label = ctx.get_reg(label_reg);
    let target_u64 = raw_target ^ (ctx.pc_mask() as u64);
    let lid = raw_label as u32;
    if target_u64 >= (ctx.ciphertext.len() as u64) {
        let tag = (vm_trace_salt() ^ target_u64 ^ (lid as u64)) | 1;
        ctx.record_poison(1, tag);
        return Err(VmError::TruncatedBytecode);
    }
    ctx.jump_to_label(target_u64 as usize, lid)
}

#[inline(never)]
fn h_fused_add_xor(ctx: &mut VmCtx<'_>) -> Result<(), VmError> {
    ctx.begin_op();
    let d1 = ctx.read_reg()?;
    let l1 = ctx.read_reg()?;
    let r1 = ctx.read_reg()?;
    let d2 = ctx.read_reg()?;
    let l2 = ctx.read_reg()?;
    let r2 = ctx.read_reg()?;

    let wl1 = ctx.read_enc_word(l1);
    let wr1 = ctx.read_enc_word(r1);
    let (idx1, dom1) = ctx.prepare_dst_domain(d1);
    let salt1 = ctx.tweak_s0 ^ ctx.exec_ops;
    ctx.regs_enc[idx1] = encoded_mba_add(wl1, wr1, dom1, salt1);

    let wl2 = ctx.read_enc_word(l2);
    let wr2 = ctx.read_enc_word(r2);
    let (idx2, dom2) = ctx.prepare_dst_domain(d2);
    let salt2 = ctx.tweak_s1 ^ salt1.rotate_left(9);
    ctx.regs_enc[idx2] = encoded_mba_xor(wl2, wr2, dom2, salt2);
    Ok(())
}

#[inline(never)]
fn h_fused_add_rotl(ctx: &mut VmCtx<'_>) -> Result<(), VmError> {
    ctx.begin_op();
    let d1 = ctx.read_reg()?;
    let l1 = ctx.read_reg()?;
    let r1 = ctx.read_reg()?;
    let d2 = ctx.read_reg()?;
    let s2 = ctx.read_reg()?;
    let bits = (ctx.read_byte()? & 63) as u32;

    let wl1 = ctx.read_enc_word(l1);
    let wr1 = ctx.read_enc_word(r1);
    let (idx1, dom1) = ctx.prepare_dst_domain(d1);
    let salt1 = ctx.tweak_s0.rotate_left(5) ^ ctx.exec_ops;
    ctx.regs_enc[idx1] = encoded_mba_add_v1(wl1, wr1, dom1, salt1);

    let ws2 = ctx.read_enc_word(s2);
    let (idx2, dom2) = ctx.prepare_dst_domain(d2);
    ctx.regs_enc[idx2] = encoded_rotl_v0(ws2, bits, dom2, ctx.tweak_s1 ^ salt1);
    Ok(())
}

#[inline(never)]
fn h_fused_xor_rotl(ctx: &mut VmCtx<'_>) -> Result<(), VmError> {
    ctx.begin_op();
    let d1 = ctx.read_reg()?;
    let l1 = ctx.read_reg()?;
    let r1 = ctx.read_reg()?;
    let d2 = ctx.read_reg()?;
    let s2 = ctx.read_reg()?;
    let bits = (ctx.read_byte()? & 63) as u32;

    let wl1 = ctx.read_enc_word(l1);
    let wr1 = ctx.read_enc_word(r1);
    let (idx1, dom1) = ctx.prepare_dst_domain(d1);
    let salt1 = ctx.tweak_s1.rotate_right(7) ^ ctx.exec_ops;
    ctx.regs_enc[idx1] = encoded_mba_xor_v1(wl1, wr1, dom1, salt1);

    let ws2 = ctx.read_enc_word(s2);
    let (idx2, dom2) = ctx.prepare_dst_domain(d2);
    ctx.regs_enc[idx2] = encoded_rotl_v1(ws2, bits, dom2, ctx.tweak_s0 ^ salt1);
    Ok(())
}

#[inline(never)]
fn h_fused_cmpeq_assert_nz(ctx: &mut VmCtx<'_>) -> Result<(), VmError> {
    ctx.begin_op();
    let d1 = ctx.read_reg()?;
    let l1 = ctx.read_reg()?;
    let r1 = ctx.read_reg()?;
    let r2 = ctx.read_reg()?;
    let tag_pc = ctx.pc as u64;
    let tag = ctx.read_u64()?
        ^ vm_imm_xor_mask()
        ^ ctx.stream_nonce.rotate_left(VM_IMM_ROT)
        ^ tag_pc.wrapping_mul(vm_reg_step_mul());

    let wl1 = ctx.read_enc_word(l1);
    let wr1 = ctx.read_enc_word(r1);
    let (idx1, dom1) = ctx.prepare_dst_domain(d1);
    let salt1 = ctx.tweak_s0 ^ tag_pc;
    ctx.regs_enc[idx1] = encoded_cmpeq_v0(wl1, wr1, dom1, salt1);

    let wr2 = ctx.read_enc_word(r2);
    let failed = encoded_is_zero_blinded(wr2, ctx.tweak_s1 ^ tag_pc);
    ctx.record_poison(failed, tag);
    Ok(())
}

#[inline(never)]
fn h_fused_load_imm_add(ctx: &mut VmCtx<'_>) -> Result<(), VmError> {
    ctx.begin_op();
    let d1 = ctx.read_reg()?;
    let imm_pc = ctx.pc as u64;
    let enc0 = ctx.read_u64()?;
    let enc1 = ctx.read_u64()?;
    let d2 = ctx.read_reg()?;
    let l2 = ctx.read_reg()?;
    let r2 = ctx.read_reg()?;

    let s0 = enc0
        ^ vm_imm_xor_mask()
        ^ ctx.stream_nonce.rotate_left(VM_IMM_ROT)
        ^ imm_pc.wrapping_mul(vm_reg_step_mul());
    let s1 = enc1
        ^ vm_mba_mask_a()
        ^ ctx.stream_nonce.rotate_right(VM_IMM_ROT)
        ^ imm_pc.wrapping_mul(vm_reg_step_weyl());
    let (idx1, dom1) = ctx.prepare_dst_domain(d1);
    let b_out = ctx.tweak_s0 ^ imm_pc ^ vm_mba_mask_b();
    let blinded = vm_inline_mba_add_0(s0.wrapping_add(b_out), s1);
    ctx.regs_enc[idx1] = quad_encode_from_blinded(blinded, b_out, dom1);

    let wl2 = ctx.read_enc_word(l2);
    let wr2 = ctx.read_enc_word(r2);
    let (idx2, dom2) = ctx.prepare_dst_domain(d2);
    let salt2 = ctx.tweak_s0 ^ imm_pc;
    ctx.regs_enc[idx2] = encoded_mba_add_v2(wl2, wr2, dom2, salt2);
    Ok(())
}

#[inline(never)]
fn h_fused_load_imm_xor(ctx: &mut VmCtx<'_>) -> Result<(), VmError> {
    ctx.begin_op();
    let d1 = ctx.read_reg()?;
    let imm_pc = ctx.pc as u64;
    let enc0 = ctx.read_u64()?;
    let enc1 = ctx.read_u64()?;
    let d2 = ctx.read_reg()?;
    let l2 = ctx.read_reg()?;
    let r2 = ctx.read_reg()?;

    let s0 = enc0
        ^ vm_imm_xor_mask()
        ^ ctx.stream_nonce.rotate_left(VM_IMM_ROT)
        ^ imm_pc.wrapping_mul(vm_reg_step_mul());
    let s1 = enc1
        ^ vm_mba_mask_a()
        ^ ctx.stream_nonce.rotate_right(VM_IMM_ROT)
        ^ imm_pc.wrapping_mul(vm_reg_step_weyl());
    let (idx1, dom1) = ctx.prepare_dst_domain(d1);
    let b_out = ctx.tweak_s1 ^ imm_pc ^ vm_mba_mask_c();
    let blinded = vm_inline_mba_add_1(s0.wrapping_add(b_out), s1);
    ctx.regs_enc[idx1] = quad_encode_from_blinded(blinded, b_out, dom1);

    let wl2 = ctx.read_enc_word(l2);
    let wr2 = ctx.read_enc_word(r2);
    let (idx2, dom2) = ctx.prepare_dst_domain(d2);
    let salt2 = ctx.tweak_s1 ^ imm_pc;
    ctx.regs_enc[idx2] = encoded_mba_xor_v2(wl2, wr2, dom2, salt2);
    Ok(())
}

#[inline(never)]
fn h_fused_xor_add(ctx: &mut VmCtx<'_>) -> Result<(), VmError> {
    ctx.begin_op();
    let d1 = ctx.read_reg()?;
    let l1 = ctx.read_reg()?;
    let r1 = ctx.read_reg()?;
    let d2 = ctx.read_reg()?;
    let l2 = ctx.read_reg()?;
    let r2 = ctx.read_reg()?;

    let wl1 = ctx.read_enc_word(l1);
    let wr1 = ctx.read_enc_word(r1);
    let (idx1, dom1) = ctx.prepare_dst_domain(d1);
    let salt1 = ctx.tweak_s1 ^ ctx.exec_ops.rotate_left(5);
    ctx.regs_enc[idx1] = encoded_mba_xor_v2(wl1, wr1, dom1, salt1);

    let wl2 = ctx.read_enc_word(l2);
    let wr2 = ctx.read_enc_word(r2);
    let (idx2, dom2) = ctx.prepare_dst_domain(d2);
    let salt2 = ctx.tweak_s0 ^ salt1.rotate_right(11);
    ctx.regs_enc[idx2] = encoded_mba_add_v1(wl2, wr2, dom2, salt2);
    Ok(())
}

#[inline(never)]
fn h_fused_sbox_add(ctx: &mut VmCtx<'_>) -> Result<(), VmError> {
    ctx.begin_op();
    let d1 = ctx.read_reg()?;
    let s1 = ctx.read_reg()?;
    let d2 = ctx.read_reg()?;
    let l2 = ctx.read_reg()?;
    let r2 = ctx.read_reg()?;

    let ws1 = ctx.read_enc_word(s1);
    let (idx1, dom1) = ctx.prepare_dst_domain(d1);
    let salt1 = ctx.tweak_s0 ^ ctx.exec_ops;
    ctx.regs_enc[idx1] = encoded_sbox_mix(ws1, dom1, salt1);

    let wl2 = ctx.read_enc_word(l2);
    let wr2 = ctx.read_enc_word(r2);
    let (idx2, dom2) = ctx.prepare_dst_domain(d2);
    let salt2 = ctx.tweak_s1 ^ salt1.rotate_left(13);
    ctx.regs_enc[idx2] = encoded_mba_add_v2(wl2, wr2, dom2, salt2);
    Ok(())
}

#[inline(never)]
fn h_block_sync(ctx: &mut VmCtx<'_>) -> Result<(), VmError> {
    let lid = ctx.read_u32()? ^ ctx.lid_mask();
    let block_pc = ctx.pc as u64;
    let (ns0, ns1, np) = reseed_block_keystream(ctx.stream_nonce, block_pc, lid);
    ctx.ks_s0 = ns0;
    ctx.ks_s1 = ns1;
    ctx.prev_cipher = np;
    ctx.mix_block_tweak(block_pc, lid, np);
    Ok(())
}

#[inline(never)]
fn h_jmp(ctx: &mut VmCtx<'_>) -> Result<(), VmError> {
    let target_pc = (ctx.read_u32()? ^ ctx.pc_mask()) as usize;
    let lid = ctx.read_u32()? ^ ctx.lid_mask();
    if ctx.finalized {
        if target_pc <= ctx.pc {
            let tag = (vm_trace_salt() ^ (ctx.pc as u64).rotate_left(11) ^ ctx.exec_ops) | 1;
            ctx.record_poison(1, tag);
        }
        ctx.exec_ops = ctx.exec_ops.wrapping_add(1);
        ctx.rotate_reg_vault();
    } else {
        ctx.begin_op();
    }
    ctx.jump_to_label(target_pc, lid)
}

#[inline(never)]
fn h_jz(ctx: &mut VmCtx<'_>) -> Result<(), VmError> {
    ctx.begin_op();
    let cond = ctx.read_reg()?;
    let target_pc = (ctx.read_u32()? ^ ctx.pc_mask()) as usize;
    let lid = ctx.read_u32()? ^ ctx.lid_mask();
    let wc = ctx.read_enc_word(cond);
    if encoded_is_zero_blinded(wc, ctx.tweak_s0 ^ (target_pc as u64)) == 1 {
        ctx.jump_to_label(target_pc, lid)?;
    }
    Ok(())
}

#[inline(never)]
fn h_jnz(ctx: &mut VmCtx<'_>) -> Result<(), VmError> {
    ctx.begin_op();
    let cond = ctx.read_reg()?;
    let target_pc = (ctx.read_u32()? ^ ctx.pc_mask()) as usize;
    let lid = ctx.read_u32()? ^ ctx.lid_mask();
    let wc = ctx.read_enc_word(cond);
    if encoded_is_nonzero_blinded(wc, ctx.tweak_s1 ^ (target_pc as u64)) == 1 {
        ctx.jump_to_label(target_pc, lid)?;
    }
    Ok(())
}

#[inline(never)]
fn h_opaque_skip(ctx: &mut VmCtx<'_>) -> Result<(), VmError> {
    ctx.begin_op();
    let probe = ctx.read_reg()?;
    let target_pc = (ctx.read_u32()? ^ ctx.pc_mask()) as usize;
    let lid = ctx.read_u32()? ^ ctx.lid_mask();
    let x = core::hint::black_box(ctx.regs_enc[VmCtx::r_idx(probe)] ^ ctx.tweak_s0);
    let diff = vm_pred_twin_diff(x);
    let ok = (diff | diff.wrapping_neg()) >> 63;
    let failed = ok ^ 1;
    let tag = (vm_mba_mask_c()
        ^ (ctx.pc as u64).rotate_left(17)
        ^ ctx.exec_ops.wrapping_mul(vm_reg_step_weyl()))
        | 1;
    ctx.record_poison(failed, tag);
    if ct_eq(ok, 1) == 1 {
        ctx.jump_to_label(target_pc, lid)?;
    }
    Ok(())
}

#[inline(never)]
fn h_call(ctx: &mut VmCtx<'_>) -> Result<(), VmError> {
    ctx.begin_op();
    let target_pc = (ctx.read_u32()? ^ ctx.pc_mask()) as usize;
    let lid = ctx.read_u32()? ^ ctx.lid_mask();
    if ctx.csp >= ctx.call_stack_enc.len() {
        return Err(VmError::StackFault);
    }
    let slot = ctx.csp;
    let pc_mix = vm_reg_step_weyl() ^ (ctx.pc as u64).wrapping_mul(vm_reg_step_mul());
    let (k0, k1, k2, k3) = {
        let v = ctx.vault_mut();
        let k0 = v.call_stack_keys[slot].rotate_left(11).wrapping_add(pc_mix);
        let k1 = k0.wrapping_mul(vm_reg_step_mul()).rotate_left(7);
        let k2 = k1.wrapping_add(vm_reg_step_weyl()).rotate_right(13);
        let k3 = k2 ^ v.call_stack_key;
        v.call_stack_keys[slot] = k0;
        (k0, k1, k2, k3)
    };
    ctx.call_stack_enc[slot] = CallFrameEnc {
        ret_pc: (ctx.pc as u64) ^ k0,
        ks_s0: ctx.ks_s0 ^ k1,
        ks_s1: ctx.ks_s1 ^ k2,
        prev_cipher: (ctx.prev_cipher as u64) ^ k3,
    };
    ctx.csp += 1;
    ctx.jump_to_label(target_pc, lid)
}

#[inline(never)]
fn h_ret(ctx: &mut VmCtx<'_>) -> Result<(), VmError> {
    ctx.begin_op();
    if ctx.csp == 0 {
        return Err(VmError::StackFault);
    }
    ctx.csp -= 1;
    let slot = ctx.csp;
    let frame = ctx.call_stack_enc[slot];
    let (k0, k1, k2, k3, nk, nk1, nk2, nk3) = {
        let v = ctx.vault_mut();
        let k0 = v.call_stack_keys[slot];
        let k1 = k0.wrapping_mul(vm_reg_step_mul()).rotate_left(7);
        let k2 = k1.wrapping_add(vm_reg_step_weyl()).rotate_right(13);
        let k3 = k2 ^ v.call_stack_key;
        let nk = k0.rotate_right(9).wrapping_add(vm_reg_step_weyl());
        let nk1 = nk.wrapping_mul(vm_reg_step_mul()).rotate_left(7);
        let nk2 = nk1.wrapping_add(vm_reg_step_weyl()).rotate_right(13);
        let nk3 = nk2 ^ v.call_stack_key;
        v.call_stack_keys[slot] = nk;
        (k0, k1, k2, k3, nk, nk1, nk2, nk3)
    };
    let ret_pc = (frame.ret_pc ^ k0) as usize;
    let saved_s0 = frame.ks_s0 ^ k1;
    let saved_s1 = frame.ks_s1 ^ k2;
    let saved_prev = ((frame.prev_cipher ^ k3) & 0xFF) as u8;

    ctx.call_stack_enc[slot] = CallFrameEnc {
        ret_pc: nk,
        ks_s0: nk1,
        ks_s1: nk2,
        prev_cipher: nk3,
    };

    if ret_pc > ctx.ciphertext.len() {
        let tag = (vm_trace_salt() ^ (ret_pc as u64)) | 1;
        ctx.record_poison(1, tag);
        return Err(VmError::TruncatedBytecode);
    }
    ctx.pc = ret_pc;
    ctx.ks_s0 = saved_s0;
    ctx.ks_s1 = saved_s1;
    ctx.prev_cipher = saved_prev;
    Ok(())
}

fn monitored_code_targets() -> [usize; 79] {
    [
        h_verify_self as *const () as usize,
        h_nop_noise as *const () as usize,
        h_assert_zero_a as *const () as usize,
        h_assert_zero_b as *const () as usize,
        h_assert_zero_c as *const () as usize,
        h_assert_nonzero_a as *const () as usize,
        h_assert_nonzero_b as *const () as usize,
        h_assert_nonzero_c as *const () as usize,
        h_cmpeq_a as *const () as usize,
        h_cmpeq_b as *const () as usize,
        h_cmpeq_c as *const () as usize,
        h_cmpge as *const () as usize,
        h_cmpge_alt as *const () as usize,
        h_load_input as *const () as usize,
        h_load_imm_a as *const () as usize,
        h_load_imm_b as *const () as usize,
        h_load_imm_c as *const () as usize,
        h_load_imm_lo32 as *const () as usize,
        h_load_imm_hi32_mix as *const () as usize,
        h_mba_add_a as *const () as usize,
        h_mba_add_b as *const () as usize,
        h_mba_add_c as *const () as usize,
        h_mba_sub_a as *const () as usize,
        h_mba_sub_b as *const () as usize,
        h_mba_sub_c as *const () as usize,
        h_mba_xor_a as *const () as usize,
        h_mba_xor_b as *const () as usize,
        h_mba_xor_c as *const () as usize,
        h_mba_mul as *const () as usize,
        h_bit_and as *const () as usize,
        h_bit_or as *const () as usize,
        h_rotl_a as *const () as usize,
        h_rotl_b as *const () as usize,
        h_rotl_c as *const () as usize,
        h_shr as *const () as usize,
        h_select as *const () as usize,
        h_mix_sbox as *const () as usize,
        h_push as *const () as usize,
        h_pop as *const () as usize,
        h_load_mem as *const () as usize,
        h_store_mem as *const () as usize,
        h_jmp_reg as *const () as usize,
        h_fused_add_xor as *const () as usize,
        h_fused_add_rotl as *const () as usize,
        h_fused_xor_rotl as *const () as usize,
        h_fused_cmpeq_assert_nz as *const () as usize,
        h_fused_load_imm_add as *const () as usize,
        h_fused_load_imm_xor as *const () as usize,
        h_fused_xor_add as *const () as usize,
        h_fused_sbox_add as *const () as usize,
        h_fold_trace as *const () as usize,
        h_opaque_guard as *const () as usize,
        h_opaque_skip as *const () as usize,
        h_block_sync as *const () as usize,
        h_jmp as *const () as usize,
        h_jz as *const () as usize,
        h_jnz as *const () as usize,
        h_call as *const () as usize,
        h_ret as *const () as usize,
        h_finalize_proof as *const () as usize,
        h_halt as *const () as usize,
        h_trap_poison as *const () as usize,
        KiwiVm::execute as *const () as usize,
        KiwiVm::execute_bound as *const () as usize,
        KiwiVm::execute_internal as *const () as usize,
        KiwiVm::execute_dual_internal as *const () as usize,
        vm_advance_keystream as *const () as usize,
        compute_program_mac as *const () as usize,
        vm_wb_derive_key as *const () as usize,
        mba_add as *const () as usize,
        mba_sub as *const () as usize,
        mba_xor as *const () as usize,
        ct_eq as *const () as usize,
        ct_ge as *const () as usize,
        ct_select as *const () as usize,
        vm_gen_mba_add as *const () as usize,
        vm_gen_mba_sub as *const () as usize,
        vm_gen_mba_xor as *const () as usize,
        vm_gen_nonlinear_zero as *const () as usize,
    ]
}

fn monitored_proof_targets() -> [usize; 10] {
    [
        ExecutionProof::is_clean as *const () as usize,
        ExecutionProof::verify_seal as *const () as usize,
        ExecutionProof::seal_diff as *const () as usize,
        ExecutionProof::diffusion_internal as *const () as usize,
        ExecutionProof::poison_diffusion_key as *const () as usize,
        ExecutionProof::poison_diffusion_key_bound as *const () as usize,
        ExecutionProof::unmask_secret as *const () as usize,
        ExecutionProof::derive_release_key as *const () as usize,
        ExecutionProof::challenge_commitment as *const () as usize,
        ExecutionProof::challenge_commitment_bound as *const () as usize,
    ]
}

#[cfg(target_arch = "x86_64")]
fn x86_64_modrm_len(b: &[u8]) -> Option<usize> {
    let m = *b.first()?;
    let mod_bits = m >> 6;
    let rm = m & 7;
    if mod_bits == 3 {
        return Some(1);
    }
    let has_sib = rm == 4;
    let sib_base = if has_sib { *b.get(1)? & 7 } else { 0 };
    let base_len = 1 + usize::from(has_sib);
    let disp_len = match mod_bits {
        0 => {
            if rm == 5 || (has_sib && sib_base == 5) {
                4
            } else {
                0
            }
        }
        1 => 1,
        2 => 4,
        _ => 0,
    };
    let total = base_len + disp_len;
    if b.len() >= total {
        Some(total)
    } else {
        None
    }
}

#[cfg(target_arch = "x86_64")]
fn x86_64_insn_len(b: &[u8]) -> Option<usize> {
    let mut i = 0usize;
    let mut has_66 = false;
    let mut has_rex_w = false;

    while i < b.len() {
        match b[i] {
            0x66 => {
                has_66 = true;
                i += 1;
            }
            0x26 | 0x2E | 0x36 | 0x3E | 0x64 | 0x65 | 0x67 | 0xF0 | 0xF2 | 0xF3 => {
                i += 1;
            }
            _ => break,
        }
    }

    if i < b.len() {
        match b[i] {
            0xC5 => {
                let opcode_idx = i + 2;
                let op = *b.get(opcode_idx)?;
                let mlen = x86_64_modrm_len(&b[opcode_idx + 1..])?;
                let imm = usize::from(matches!(op, 0x70..=0x73 | 0xC2 | 0xC4 | 0xC5 | 0xC6));
                let total = opcode_idx + 1 + mlen + imm;
                return (total <= b.len()).then_some(total);
            }
            0xC4 => {
                let p1 = *b.get(i + 1)?;
                let map = p1 & 0x1F;
                let opcode_idx = i + 3;
                let op = *b.get(opcode_idx)?;
                let mlen = x86_64_modrm_len(&b[opcode_idx + 1..])?;
                let imm = usize::from(
                    map == 3 || (map == 1 && matches!(op, 0x70..=0x73 | 0xC2 | 0xC4 | 0xC5 | 0xC6)),
                );
                let total = opcode_idx + 1 + mlen + imm;
                return (total <= b.len()).then_some(total);
            }
            0x62 => {
                let p1 = *b.get(i + 1)?;
                let map = p1 & 0x03;
                let opcode_idx = i + 4;
                let _op = *b.get(opcode_idx)?;
                let mlen = x86_64_modrm_len(&b[opcode_idx + 1..])?;
                let imm = usize::from(map == 3);
                let total = opcode_idx + 1 + mlen + imm;
                return (total <= b.len()).then_some(total);
            }
            _ => {}
        }
    }

    if i < b.len() && (0x40..=0x4F).contains(&b[i]) {
        has_rex_w = (b[i] & 0x08) != 0;
        i += 1;
    }

    let op = *b.get(i)?;
    i += 1;

    let body = match op {
        0x50..=0x5F
        | 0x90..=0x99
        | 0x9C..=0x9F
        | 0xA4..=0xA7
        | 0xAA..=0xAF
        | 0xC3
        | 0xC9
        | 0xCC
        | 0xF8..=0xFD => 0,
        0x04
        | 0x0C
        | 0x14
        | 0x1C
        | 0x24
        | 0x2C
        | 0x34
        | 0x3C
        | 0x6A
        | 0x70..=0x7F
        | 0xA8
        | 0xB0..=0xB7
        | 0xCD
        | 0xE0..=0xE3
        | 0xEB => 1,
        0xC2 => 2,
        0xC8 => 3,
        0x05 | 0x0D | 0x15 | 0x1D | 0x25 | 0x2D | 0x35 | 0x3D | 0x68 | 0xA9 | 0xE8 | 0xE9 => {
            if has_66 {
                2
            } else {
                4
            }
        }
        0xA0..=0xA3 => 8,
        0xB8..=0xBF => {
            if has_rex_w {
                8
            } else if has_66 {
                2
            } else {
                4
            }
        }
        0x00..=0x03
        | 0x08..=0x0B
        | 0x10..=0x13
        | 0x18..=0x1B
        | 0x20..=0x23
        | 0x28..=0x2B
        | 0x30..=0x33
        | 0x38..=0x3B
        | 0x63
        | 0x84..=0x8E
        | 0x8F
        | 0xD0..=0xD3
        | 0xFE
        | 0xFF => x86_64_modrm_len(&b[i..])?,
        0x6B | 0x80 | 0x82 | 0x83 | 0xC0 | 0xC1 | 0xC6 => x86_64_modrm_len(&b[i..])? + 1,
        0x69 | 0x81 | 0xC7 => x86_64_modrm_len(&b[i..])? + if has_66 { 2 } else { 4 },
        0xF6 => {
            let reg = (*b.get(i)? >> 3) & 7;
            x86_64_modrm_len(&b[i..])? + usize::from(reg <= 1)
        }
        0xF7 => {
            let reg = (*b.get(i)? >> 3) & 7;
            let imm = if reg <= 1 {
                if has_66 {
                    2
                } else {
                    4
                }
            } else {
                0
            };
            x86_64_modrm_len(&b[i..])? + imm
        }
        0x0F => {
            let op2 = *b.get(i)?;
            i += 1;
            match op2 {
                0x05 | 0x0B | 0x31 | 0x77 | 0xA2 | 0xC8..=0xCF => 0,
                0x80..=0x8F => 4,
                0x38 => {
                    let _op3 = *b.get(i)?;
                    i += 1;
                    x86_64_modrm_len(&b[i..])?
                }
                0x3A => {
                    let _op3 = *b.get(i)?;
                    i += 1;
                    x86_64_modrm_len(&b[i..])? + 1
                }
                0x0D
                | 0x10..=0x1F
                | 0x28..=0x2F
                | 0x40..=0x4F
                | 0x50..=0x6F
                | 0x74..=0x76
                | 0x7E
                | 0x7F
                | 0x90..=0x9F
                | 0xA3
                | 0xA5
                | 0xAB
                | 0xAD
                | 0xAE
                | 0xAF
                | 0xB0..=0xB1
                | 0xB6..=0xB9
                | 0xBB..=0xBF
                | 0xC0..=0xC1
                | 0xC7
                | 0xD0..=0xFE => x86_64_modrm_len(&b[i..])?,
                0x70..=0x73 | 0xA4 | 0xAC | 0xBA | 0xC2 | 0xC4..=0xC6 => {
                    x86_64_modrm_len(&b[i..])? + 1
                }
                _ => return None,
            }
        }
        _ => return None,
    };

    let total = i + body;
    if total <= b.len() {
        Some(total)
    } else {
        None
    }
}

#[cfg(target_arch = "x86_64")]
fn is_x64_abs_trampoline(w: &[u8], pos: usize) -> bool {
    if pos + 11 < w.len() && w[pos] == 0x48 {
        if w[pos + 1] == 0xB8 && w[pos + 10] == 0xFF && (w[pos + 11] == 0xE0 || w[pos + 11] == 0xD0)
        {
            return true;
        }
        if w[pos + 1] == 0xB9 && w[pos + 10] == 0xFF && (w[pos + 11] == 0xE1 || w[pos + 11] == 0xD1)
        {
            return true;
        }
    }
    if pos + 12 < w.len() && w[pos] == 0x49 && w[pos + 10] == 0x41 && w[pos + 11] == 0xFF {
        if w[pos + 1] == 0xBA && (w[pos + 12] == 0xE2 || w[pos + 12] == 0xD2) {
            return true;
        }
        if w[pos + 1] == 0xBB && (w[pos + 12] == 0xE3 || w[pos + 12] == 0xD3) {
            return true;
        }
    }
    false
}

#[cfg(target_arch = "x86_64")]
fn inspect_x64_body(
    w: &[u8],
    target: usize,
    code_bounds: Option<(usize, usize)>,
    hasher: Option<&mut blake3::Hasher>,
) -> u64 {
    let win_len = w.len();
    if win_len == 0 {
        return if code_bounds.is_some() { 1 } else { 0 };
    }
    let mut bp_detected = 0u64;
    if w[0] == 0xCC || w[0] == 0xC3 {
        bp_detected |= 1;
    }
    if win_len >= 2 && w[0] == 0xFF && w[1] == 0x25 {
        bp_detected |= 1;
    }
    if w[0] == 0xE9 && win_len >= 5 {
        let rel = i32::from_le_bytes([w[1], w[2], w[3], w[4]]) as isize;
        let dst = ((target as isize).wrapping_add(5).wrapping_add(rel)) as usize;
        if let Some((lo, hi)) = code_bounds {
            if dst < lo || dst >= hi {
                bp_detected |= 1;
            }
        } else if rel.unsigned_abs() > 32 * 1024 * 1024 {
            bp_detected |= 1;
        }
    }

    let has_endbr64 = win_len >= 4
        && w[0] == 0xF3
        && w[1] == 0x0F
        && w[2] == 0x1E
        && (w[3] == 0xFA || w[3] == 0xFB);

    let mut insn_offs = [0usize; 128];
    let mut n_offs = 0usize;
    let mut pos = 0usize;
    let mut scanned_end = 0usize;

    while pos < win_len {
        if n_offs < insn_offs.len() {
            insn_offs[n_offs] = pos;
            n_offs += 1;
        }
        let b0 = w[pos];
        if b0 == 0xCC {
            bp_detected |= 1;
        }
        if pos + 1 < win_len && b0 == 0xCD && w[pos + 1] == 0x03 {
            bp_detected |= 1;
        }
        if pos == 0 && pos + 1 < win_len && b0 == 0x0F && w[pos + 1] == 0x0B {
            bp_detected |= 1;
        }
        if pos + 1 < win_len && b0 == 0xFF && w[pos + 1] == 0x25 {
            if pos == 0 || (has_endbr64 && pos == 4) {
                bp_detected |= 1;
            }
            scanned_end = (pos + 6).min(win_len);
            break;
        }
        if is_x64_abs_trampoline(w, pos) {
            bp_detected |= 1;
        }
        if pos + 5 < win_len && b0 == 0x68 && w[pos + 5] == 0xC3 {
            bp_detected |= 1;
        }
        if b0 == 0xC3 {
            scanned_end = pos + 1;
            break;
        }
        if b0 == 0xC2 {
            scanned_end = (pos + 3).min(win_len);
            break;
        }
        if b0 == 0xEB {
            scanned_end = (pos + 2).min(win_len);
            break;
        }
        if b0 == 0xE9 {
            if pos + 4 < win_len {
                let rel =
                    i32::from_le_bytes([w[pos + 1], w[pos + 2], w[pos + 3], w[pos + 4]]) as isize;
                let dst = ((target.wrapping_add(pos) as isize)
                    .wrapping_add(5)
                    .wrapping_add(rel)) as usize;
                if let Some((lo, hi)) = code_bounds {
                    if dst < lo || dst >= hi {
                        bp_detected |= 1;
                    }
                } else if rel.unsigned_abs() > 32 * 1024 * 1024 {
                    bp_detected |= 1;
                }
            }
            scanned_end = (pos + 5).min(win_len);
            break;
        }
        match x86_64_insn_len(&w[pos..]) {
            Some(n) if n > 0 && pos + n <= win_len => {
                pos += n;
                scanned_end = pos;
            }
            _ => {
                let fallback_end = (pos + 32).min(win_len);
                let mut scan = pos + 1;
                while scan < fallback_end {
                    if is_x64_abs_trampoline(w, scan) {
                        bp_detected |= 1;
                    }
                    scan += 1;
                }
                scanned_end = pos.max(win_len.min(32));
                break;
            }
        }
    }

    if let Some(h) = hasher {
        let body_len = scanned_end.max(win_len.min(32)).min(win_len);
        let prologue_end = body_len.min(48);
        h.update(&w[..prologue_end]);
        if body_len > 48 && n_offs > 1 {
            let mid_target = body_len / 2;
            let mid_start = insn_offs[..n_offs]
                .iter()
                .copied()
                .find(|&off| off >= mid_target)
                .unwrap_or(prologue_end);
            let mid_end = (mid_start + 64).min(body_len);
            if mid_start < mid_end {
                h.update(&w[mid_start..mid_end]);
            }
        }
        if body_len > 96 && n_offs > 2 {
            let tail_target = body_len.saturating_sub(48);
            let tail_start = insn_offs[..n_offs]
                .iter()
                .copied()
                .find(|&off| off >= tail_target)
                .unwrap_or(tail_target);
            if tail_start < body_len {
                h.update(&w[tail_start..body_len]);
            }
        }
    }

    bp_detected
}

#[cfg(all(test, target_arch = "x86_64"))]
fn inspect_x64_window(w: &[u8], target: usize, code_bounds: Option<(usize, usize)>) -> u64 {
    inspect_x64_body(w, target, code_bounds, None)
}

fn inspect_code_target(
    addr: usize,
    code_bounds: Option<(usize, usize)>,
    hasher: &mut blake3::Hasher,
) -> u64 {
    if let Some((lo, hi)) = code_bounds {
        if addr < lo || addr >= hi {
            return 1;
        }
    }

    #[cfg(target_arch = "x86_64")]
    {
        let head_page_rem = 4096usize - (addr & 0xFFF);
        let head_len = match code_bounds {
            Some((_, hi)) => (hi - addr).min(5),
            None => head_page_rem.min(5),
        };
        if head_len == 0 {
            return if code_bounds.is_some() { 1 } else { 0 };
        }
        let ptr = addr as *const u8;
        let head = unsafe { core::slice::from_raw_parts(ptr, head_len) };
        let mut target = addr;
        if head_len == 5 && head[0] == 0xE9 {
            hasher.update(head);
            let rel = i32::from_le_bytes([head[1], head[2], head[3], head[4]]) as isize;
            let resolved = ((addr as isize).wrapping_add(5).wrapping_add(rel)) as usize;
            if let Some((lo, hi)) = code_bounds {
                if resolved < lo || resolved >= hi {
                    return 1;
                }
            } else if rel.unsigned_abs() > 32 * 1024 * 1024 {
                return 1;
            }
            target = resolved;
        } else {
            hasher.update(&[0u8; 5]);
        }

        let target_page_rem = 4096usize - (target & 0xFFF);
        let win_len = match code_bounds {
            Some((_, hi)) => (hi.saturating_sub(target)).min(256),
            None => target_page_rem.min(256),
        };
        if win_len == 0 {
            return if code_bounds.is_some() { 1 } else { 0 };
        }
        let w = unsafe { core::slice::from_raw_parts(target as *const u8, win_len) };
        inspect_x64_body(w, target, code_bounds, Some(hasher))
    }

    #[cfg(target_arch = "aarch64")]
    {
        let mut bp_detected = 0u64;
        let page_rem = 4096usize - (addr & 0xFFF);
        let win_len = match code_bounds {
            Some((_, hi)) => (hi.saturating_sub(addr)).min(256),
            None => page_rem.min(256),
        };
        if win_len < 4 {
            return if code_bounds.is_some() { 1 } else { 0 };
        }
        let ptr = addr as *const u8;
        let w = unsafe { core::slice::from_raw_parts(ptr, win_len) };
        let mut body_len = 0usize;
        for chunk in w.chunks_exact(4) {
            let insn = u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
            body_len += 4;
            if (insn & 0xFFE0_001F) == 0xD420_0000 {
                bp_detected |= 1;
            }
            if insn == 0xD65F_03C0 {
                break;
            }
        }
        let prologue_end = body_len.min(48);
        hasher.update(&w[..prologue_end]);
        if body_len > 48 {
            let mid = (body_len / 2) & !3;
            let mid_end = (mid + 64).min(body_len);
            hasher.update(&w[mid..mid_end]);
        }
        if body_len > 96 {
            let tail = body_len.saturating_sub(48) & !3;
            hasher.update(&w[tail..body_len]);
        }
        bp_detected
    }

    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        let win_len = match code_bounds {
            Some((_, hi)) => (hi.saturating_sub(addr)).min(64),
            None => 64,
        };
        let ptr = addr as *const u8;
        let w = unsafe { core::slice::from_raw_parts(ptr, win_len) };
        hasher.update(w);
        0
    }
}

fn compute_handler_baseline_and_scan(code_bounds: Option<(usize, usize)>) -> ([u8; 32], u64) {
    let bkey = Zeroizing::new(vm_wb_derive_key(
        vm_dom_baseline(),
        &VM_BUILD_ID.to_le_bytes(),
    ));
    let mut h = blake3::Hasher::new_keyed(&bkey);
    let mut bp_detected = 0u64;
    for addr in monitored_code_targets() {
        bp_detected |= inspect_code_target(addr, code_bounds, &mut h);
    }
    for addr in monitored_proof_targets() {
        bp_detected |= inspect_code_target(addr, code_bounds, &mut h);
    }
    let digest = *h.finalize().as_bytes();
    scrub_hasher(&mut h);
    (digest, bp_detected)
}

#[inline(never)]
fn h_verify_self(ctx: &mut VmCtx<'_>) -> Result<(), VmError> {
    ctx.begin_op();
    let self_hash = blake3::hash(ctx.ciphertext);
    ctx.trace.update(self_hash.as_bytes());

    let detected = if ctx.verify_handler_baseline {
        let (live_baseline, bp_detected) = compute_handler_baseline_and_scan(ctx.code_bounds);
        ctx.trace.update(&live_baseline);
        let baseline_bad = ct_bytes32_diff(&live_baseline, &ctx.handler_baseline);
        core::hint::black_box(bp_detected | baseline_bad)
    } else {
        0
    };
    let verify_tag = (vm_trace_salt()
        ^ (ctx.pc as u64).rotate_left(19)
        ^ ctx.exec_ops.wrapping_mul(vm_reg_step_mul()))
        | 1;
    ctx.record_poison(detected, verify_tag);
    Ok(())
}

#[inline(never)]
fn h_opaque_guard(ctx: &mut VmCtx<'_>) -> Result<(), VmError> {
    ctx.begin_op();
    let r = ctx.read_reg()?;
    let x = core::hint::black_box(ctx.regs_enc[VmCtx::r_idx(r)] ^ ctx.tweak_s0);
    let diff = vm_pred_twin_diff(x);
    let ok = (diff | diff.wrapping_neg()) >> 63;
    let failed = ok ^ 1;
    let og_tag = (vm_mba_mask_c()
        ^ (ctx.pc as u64).rotate_left(23)
        ^ ctx.exec_ops.wrapping_mul(vm_reg_step_weyl()))
        | 1;
    ctx.record_poison(failed, og_tag);
    ctx.trace.update(&ok.to_le_bytes());
    Ok(())
}

#[inline(never)]
fn h_finalize_proof(ctx: &mut VmCtx<'_>) -> Result<(), VmError> {
    ctx.begin_op();
    let mode_pos = ctx.pc as u8;
    let mode = ctx.read_byte()? ^ mode_pos.wrapping_mul(vm_reg_op_mask_salt());
    let exp_pc = ctx.pc as u64;
    let expected_ops = ctx.read_u64()?
        ^ vm_imm_xor_mask()
        ^ ctx.stream_nonce.rotate_right(VM_IMM_ROT)
        ^ exp_pc.wrapping_mul(vm_reg_step_weyl());
    ctx.trace.update(&ctx.exec_ops.to_le_bytes());

    let is_exact = ct_eq(mode as u64, 0);
    let is_cf = ct_eq(mode as u64, 1);
    let eq_ok = ct_eq(ctx.exec_ops, expected_ops);
    let ge_ok = ct_ge(ctx.exec_ops, expected_ops);
    let ops_ok = ct_select(is_exact, eq_ok, ct_select(is_cf, ge_ok, 0));
    let ops_failed = ops_ok ^ 1;
    let skip_tag = (vm_reg_step_weyl() ^ (ctx.pc as u64).rotate_left(13)) | 1;
    ctx.record_poison(ops_failed, skip_tag);

    let live_mac = compute_program_mac(VM_BUILD_ID, ctx.stream_nonce, ctx.ciphertext);
    let mac_bad = ct_bytes32_diff(&live_mac, &ctx.prog_mac);
    let mac_tag = (vm_trace_salt() ^ ctx.exec_ops.rotate_left(7)) | 1;
    ctx.record_poison(mac_bad, mac_tag);

    ctx.check_cycle_budget();

    let fin_sync_fail = if let Some(ref mut peer) = ctx.interlock {
        peer.finalize_sync(&mut ctx.state_acc, &mut ctx.trace)
    } else {
        0
    };
    if fin_sync_fail != 0 {
        let fin_sync_tag = (vm_dom_interlock() ^ ctx.exec_ops.rotate_left(11)) | 1;
        ctx.record_poison(1, fin_sync_tag);
    }

    let mut tweak_buf = [0u8; 24];
    tweak_buf[0..8].copy_from_slice(&ctx.tweak_s0.to_le_bytes());
    tweak_buf[8..16].copy_from_slice(&ctx.tweak_s1.to_le_bytes());
    tweak_buf[16..24].copy_from_slice(&ctx.state_acc.to_le_bytes());
    let tweak_commit = Zeroizing::new(vm_wb_derive_key(vm_dom_trace() ^ ctx.tweak_s0, &tweak_buf));
    ctx.trace.update(&ctx.tweak_s0.to_le_bytes());
    ctx.trace.update(&ctx.tweak_s1.to_le_bytes());
    ctx.trace.update(&ctx.state_acc.to_le_bytes());
    ctx.trace.update(&*tweak_commit);
    let final_poison = ctx.finalize_poison_word();
    ctx.trace.update(&final_poison.to_le_bytes());
    ctx.finalized = true;
    ctx.finalized_poison = final_poison;
    ctx.finalized_key = Some(*ctx.trace.finalize().as_bytes());
    Ok(())
}

#[inline(never)]
fn h_halt(ctx: &mut VmCtx<'_>) -> Result<(), VmError> {
    ctx.halted = true;
    ctx.clean_halt = true;
    Ok(())
}

#[inline(always)]
pub(crate) fn mask_handler_t0(f: HandlerFn, slot: usize, runtime_mask: usize) -> usize {
    (f as usize) ^ runtime_mask ^ (slot.wrapping_mul(vm_slot_salt_mul_t0()) ^ vm_ptr_mask_t0())
}

#[inline(always)]
pub(crate) fn mask_handler_t1(f: HandlerFn, slot: usize, runtime_mask: usize) -> usize {
    (f as usize).wrapping_add(slot.wrapping_mul(vm_slot_salt_mul_t1()))
        ^ runtime_mask.rotate_left(7)
        ^ vm_ptr_mask_t1()
}

#[inline(always)]
pub(crate) fn mask_handler_t2(f: HandlerFn, slot: usize, runtime_mask: usize) -> usize {
    ((f as usize) ^ vm_ptr_mask_t2()).wrapping_sub(slot.wrapping_mul(vm_slot_salt_mul_t2()))
        ^ runtime_mask.rotate_right(11)
}

#[inline(always)]
pub(crate) fn mask_handler_t3(f: HandlerFn, slot: usize, runtime_mask: usize) -> usize {
    (f as usize)
        ^ runtime_mask.rotate_left(19)
        ^ (slot.rotate_left(5).wrapping_mul(vm_slot_salt_mul_t3()) ^ vm_ptr_mask_t3())
}

#[inline(always)]
unsafe fn unmask_handler_t0(encoded: usize, slot: usize, runtime_mask: usize) -> HandlerFn {
    let raw =
        encoded ^ runtime_mask ^ (slot.wrapping_mul(vm_slot_salt_mul_t0()) ^ vm_ptr_mask_t0());
    core::mem::transmute::<usize, HandlerFn>(raw)
}

#[inline(always)]
unsafe fn unmask_handler_t1(encoded: usize, slot: usize, runtime_mask: usize) -> HandlerFn {
    let raw = (encoded ^ runtime_mask.rotate_left(7) ^ vm_ptr_mask_t1())
        .wrapping_sub(slot.wrapping_mul(vm_slot_salt_mul_t1()));
    core::mem::transmute::<usize, HandlerFn>(raw)
}

#[inline(always)]
unsafe fn unmask_handler_t2(encoded: usize, slot: usize, runtime_mask: usize) -> HandlerFn {
    let raw = (encoded ^ runtime_mask.rotate_right(11))
        .wrapping_add(slot.wrapping_mul(vm_slot_salt_mul_t2()))
        ^ vm_ptr_mask_t2();
    core::mem::transmute::<usize, HandlerFn>(raw)
}

#[inline(always)]
unsafe fn unmask_handler_t3(encoded: usize, slot: usize, runtime_mask: usize) -> HandlerFn {
    let raw = encoded
        ^ runtime_mask.rotate_left(19)
        ^ (slot.rotate_left(5).wrapping_mul(vm_slot_salt_mul_t3()) ^ vm_ptr_mask_t3());
    core::mem::transmute::<usize, HandlerFn>(raw)
}

fn generate_runtime_ptr_mask() -> usize {
    let mut stack_anchor = 0u8;
    let stack_addr = core::hint::black_box(&mut stack_anchor as *mut u8) as usize;
    let mut hasher = RandomState::new().build_hasher();
    hasher.write_usize(stack_addr);
    let tsc = read_cycle_counter();
    hasher.write_u64(tsc);
    let rand_word = hasher.finish() as usize;
    (stack_addr.rotate_left(13)
        ^ rand_word.wrapping_mul(vm_slot_salt_mul_t0())
        ^ (tsc as usize).rotate_right(7)
        ^ vm_ptr_mask_t0())
        | 1
}

pub struct KiwiVm {
    dispatch_tables: [[usize; 256]; 4],
    runtime_ptr_mask: usize,
    config: VmConfig,
    handler_baseline: [u8; 32],
    initial_bp_detected: u64,
}

impl Drop for KiwiVm {
    fn drop(&mut self) {
        for tbl in &mut self.dispatch_tables {
            tbl.zeroize();
        }
        self.runtime_ptr_mask.zeroize();
        self.handler_baseline.zeroize();
        self.initial_bp_detected.zeroize();
    }
}

impl KiwiVm {
    pub fn new() -> Self {
        Self::with_config(VmConfig::default())
    }

    pub fn with_config(config: VmConfig) -> Self {
        let runtime_ptr_mask = generate_runtime_ptr_mask();
        let (handler_baseline, initial_bp_detected) = if config.verify_handler_baseline {
            compute_handler_baseline_and_scan(config.code_bounds)
        } else {
            ([0u8; 32], 0)
        };
        let dispatch_tables = [
            vm_build_dispatch_table_0(runtime_ptr_mask),
            vm_build_dispatch_table_1(runtime_ptr_mask),
            vm_build_dispatch_table_2(runtime_ptr_mask),
            vm_build_dispatch_table_3(runtime_ptr_mask),
        ];
        Self {
            dispatch_tables,
            runtime_ptr_mask,
            config,
            handler_baseline,
            initial_bp_detected,
        }
    }

    pub fn build_id(&self) -> u64 {
        VM_BUILD_ID
    }

    #[inline(never)]
    pub fn execute(
        &mut self,
        prog: &CompiledProgram,
        inputs: &[u64],
    ) -> Result<ExecutionProof, VmError> {
        let default_ctx = ExecutionContext::default();
        self.execute_internal(prog, inputs, &default_ctx, self.config.strict_inputs)
    }

    #[inline(never)]
    pub fn execute_bound(
        &mut self,
        prog: &CompiledProgram,
        inputs: &[u64],
        ctx: &ExecutionContext<'_>,
    ) -> Result<ExecutionProof, VmError> {
        self.execute_internal(prog, inputs, ctx, true)
    }

    #[inline(always)]
    fn step_preflight(
        ctx: &mut VmCtx<'_>,
        steps: &mut usize,
        max_steps: usize,
        mac_recheck_interval: usize,
        next_mac_recheck: &mut usize,
    ) -> Result<u8, VmError> {
        *steps += 1;
        if *steps > max_steps {
            return Err(VmError::StepLimitExceeded);
        }
        if (*steps & 7) == 0 {
            ctx.check_cycle_budget();
        }
        if mac_recheck_interval > 0 && *steps >= *next_mac_recheck {
            *next_mac_recheck = steps.saturating_add(mac_recheck_interval);
            let live_mac = compute_program_mac(VM_BUILD_ID, ctx.stream_nonce, ctx.ciphertext);
            let live_diff = ct_bytes32_diff(&live_mac, &ctx.prog_mac);
            let live_tag = (vm_trace_salt() ^ (*steps as u64).wrapping_mul(vm_reg_step_weyl())) | 1;
            ctx.record_poison(live_diff, live_tag);
        }
        let op_pc = ctx.pc as u64;
        let op = ctx.read_byte()?;
        let tk = advance_keystream(
            &mut ctx.tweak_s0,
            &mut ctx.tweak_s1,
            op_pc ^ ctx.exec_ops,
            op,
        );
        ctx.tweak_s0 ^= (tk as u64).wrapping_mul(vm_reg_step_mul()) ^ ctx.poison_mix;
        ctx.trace.update(&[op]);
        ctx.trace.update(&op_pc.to_le_bytes());
        Ok(op)
    }

    #[inline(never)]
    fn execute_internal(
        &self,
        prog: &CompiledProgram,
        inputs: &[u64],
        exec_ctx: &ExecutionContext<'_>,
        strict_inputs: bool,
    ) -> Result<ExecutionProof, VmError> {
        self.execute_with_interlock(prog, inputs, exec_ctx, strict_inputs, None)
    }

    #[inline(never)]
    fn execute_with_interlock(
        &self,
        prog: &CompiledProgram,
        inputs: &[u64],
        exec_ctx: &ExecutionContext<'_>,
        strict_inputs: bool,
        interlock: Option<InterlockPeer>,
    ) -> Result<ExecutionProof, VmError> {
        if prog.build_id != VM_BUILD_ID {
            return Err(VmError::BuildMismatch);
        }

        let program_digest = prog.digest();
        let ctx_tweak = exec_ctx.digest();

        let expected_mac = compute_program_mac(prog.build_id, prog.stream_nonce, &prog.ciphertext);
        let mut mac_diff = 0u8;
        let mut mac_xor_bytes = [0u8; 32];
        let mut mac_xor_lo = 0u64;
        let mut mac_xor_hi = 0u64;
        for i in 0..32 {
            let d = core::hint::black_box(expected_mac[i] ^ prog.mac[i]);
            mac_xor_bytes[i] = d;
            mac_diff |= d;
            if i < 8 {
                mac_xor_lo |= (d as u64) << (i * 8);
            } else if i < 16 {
                mac_xor_hi |= (d as u64) << ((i - 8) * 8);
            } else {
                mac_xor_lo ^= (d as u64) << ((i & 7) * 8);
            }
        }
        let mac_diff = core::hint::black_box(mac_diff);

        let mut trace_salt = [0u8; 16];
        trace_salt[0..8].copy_from_slice(&prog.stream_nonce.to_le_bytes());
        trace_salt[8..16].copy_from_slice(&ctx_tweak[0..8]);
        let trace_key = Zeroizing::new(vm_wb_derive_key(vm_dom_trace(), &trace_salt));
        let mut trace = blake3::Hasher::new_keyed(&trace_key);
        trace.update(&vm_trace_salt().to_le_bytes());
        trace.update(&prog.stream_nonce.to_le_bytes());
        trace.update(&program_digest);
        trace.update(&ctx_tweak);
        trace.update(&mac_xor_bytes);

        let ctx_lo = u64::from_le_bytes(ctx_tweak[0..8].try_into().unwrap());
        let ctx_hi = u64::from_le_bytes(ctx_tweak[8..16].try_into().unwrap());

        let step_mul = vm_reg_step_mul();
        let step_weyl = vm_reg_step_weyl();
        let mut state_acc = vm_sbox_arx64(ctx_lo ^ prog.stream_nonce, ctx_hi ^ VM_BUILD_ID);
        for (idx, &inp) in inputs.iter().enumerate() {
            state_acc = vm_sbox_arx64(
                state_acc,
                inp ^ ((idx as u64).wrapping_add(1)).wrapping_mul(step_mul),
            );
        }
        for r in 0..4u64 {
            state_acc = vm_sbox_arx64(
                state_acc,
                step_weyl.wrapping_mul(r.wrapping_add(1)) ^ vm_trace_salt(),
            );
        }
        let mut k_seed = vm_reg_file_seed()
            ^ prog.stream_nonce
            ^ (self.runtime_ptr_mask as u64)
            ^ ctx_lo
            ^ ctx_hi.rotate_left(17)
            ^ state_acc;
        let reg_vault_key = k_seed.rotate_left(23) ^ vm_mba_mask_a();
        let mut reg_keys_m = [0u64; 16];
        let mut reg_mul_m = [0u64; 16];
        let mut reg_inv_m = [0u64; 16];
        let mut reg_add_m = [0u64; 16];
        let mut reg_quad_m = [0u64; 16];
        let mut regs_enc = [0u64; 16];
        let mut i = 0usize;
        loop {
            let slot = i & 15;
            let salt = VmCtx::slot_vault_salt(slot);
            k_seed = k_seed.wrapping_mul(step_mul).wrapping_add(step_weyl);
            let k = k_seed;
            k_seed = k_seed.wrapping_mul(step_mul).wrapping_add(step_weyl);
            let a0 = k_seed;
            k_seed = k_seed.wrapping_mul(step_mul).wrapping_add(step_weyl);
            let a1 = k_seed | 1;
            let a1_inv = mod_inv_u64_runtime(a1);
            k_seed = k_seed.wrapping_mul(step_mul).wrapping_add(step_weyl);
            let a2 = (k_seed & !3) | 4;
            reg_keys_m[slot] = k ^ reg_vault_key ^ salt;
            reg_mul_m[slot] = a1 ^ reg_vault_key.rotate_left(13) ^ salt.rotate_left(7);
            reg_inv_m[slot] = a1_inv ^ reg_vault_key.rotate_left(29) ^ salt.rotate_left(17);
            reg_add_m[slot] = a0 ^ reg_vault_key.rotate_left(47) ^ salt.rotate_left(23);
            reg_quad_m[slot] = a2 ^ reg_vault_key.rotate_right(7) ^ salt.rotate_right(11);
            regs_enc[slot] = a0 ^ k;
            i += 1;
            if i == 16 {
                break;
            }
        }

        let vram_vault_key = k_seed.rotate_right(17) ^ vm_mba_mask_b();
        let vram_addr_mul = ((k_seed & 0x3F) as u8) | 1;
        let vram_addr_add = ((k_seed >> 8) & 0x3F) as u8;
        let mut vram_keys_m = [0u64; 64];
        let mut vram_enc = [0u64; 64];
        let zero_poly2 = vm_poly2_encode(0);
        let mut vk_s = vram_vault_key;
        let mut vi = 0usize;
        loop {
            let slot = vi & 63;
            vk_s = vk_s.wrapping_mul(step_mul).wrapping_add(step_weyl);
            let salt = VmCtx::vram_slot_salt(slot);
            vram_keys_m[slot] = vk_s ^ vram_vault_key ^ salt;
            vram_enc[slot] = zero_poly2 ^ vk_s;
            vi += 1;
            if vi == 64 {
                break;
            }
        }

        let stack_key = vk_s.rotate_left(VM_IV_ROT) ^ vm_trace_salt();
        let mut stack_slot_keys = [0u64; 32];
        let mut stack_enc = [0u64; 32];
        let mut sk = stack_key;
        for (k_slot, e_slot) in stack_slot_keys.iter_mut().zip(stack_enc.iter_mut()) {
            sk = sk.wrapping_mul(step_mul).wrapping_add(step_weyl);
            *k_slot = sk;
            *e_slot = sk;
        }

        let call_stack_key = sk.rotate_right(13) ^ vm_mba_mask_a();
        let mut call_stack_keys = [0u64; 16];
        let mut call_stack_enc = [CallFrameEnc::default(); 16];
        let mut ck = call_stack_key;
        for (k_slot, e_slot) in call_stack_keys.iter_mut().zip(call_stack_enc.iter_mut()) {
            ck = ck.wrapping_mul(step_mul).wrapping_add(step_weyl);
            let ck1 = ck.wrapping_mul(step_mul).rotate_left(7);
            let ck2 = ck1.wrapping_add(step_weyl).rotate_right(13);
            let ck3 = ck2 ^ call_stack_key;
            *k_slot = ck;
            *e_slot = CallFrameEnc {
                ret_pc: ck,
                ks_s0: ck1,
                ks_s1: ck2,
                prev_cipher: ck3,
            };
        }

        let (init_s0, init_s1, init_prev) = vm_init_keystream(prog.stream_nonce);
        let ks_s0 = init_s0 ^ mac_xor_lo;
        let ks_s1 = init_s1 ^ mac_xor_hi;
        let tweak_s0 = vm_keystream_iv0() ^ ctx_lo ^ prog.stream_nonce;
        let tweak_s1 = vm_keystream_iv1() ^ ctx_hi ^ VM_BUILD_ID;
        let start_cycles = read_cycle_counter();

        let mut vault = KeyVault {
            reg_keys_m,
            reg_mul_m,
            reg_inv_m,
            reg_add_m,
            reg_quad_m,
            reg_vault_key,
            vram_keys_m,
            vram_vault_key,
            stack_slot_keys,
            stack_key,
            call_stack_keys,
            call_stack_key,
        };
        let vault_ptr_mask = (self.runtime_ptr_mask
            ^ (prog.stream_nonce as usize).rotate_left(7)
            ^ (vm_mba_mask_c() as usize))
            | 1;
        let vault_ptr_enc = (&mut vault as *mut KeyVault as usize) ^ vault_ptr_mask;

        let mut ctx = VmCtx {
            regs_enc,
            vault_ptr_enc,
            vault_ptr_mask,
            vram_enc,
            vram_addr_mul,
            vram_addr_add,
            stack_enc,
            sp: 0,
            call_stack_enc,
            csp: 0,
            poison_sticky: 0,
            poison_mix: 0,
            decoy_acc: 0,
            state_acc,
            interlock,
            pc: 0,
            ks_s0,
            ks_s1,
            prev_cipher: init_prev,
            tweak_s0,
            tweak_s1,
            stream_nonce: prog.stream_nonce,
            ciphertext: &prog.ciphertext,
            inputs,
            prog_mac: prog.mac,
            ctx_tweak,
            handler_baseline: self.handler_baseline,
            code_bounds: self.config.code_bounds,
            strict_inputs,
            verify_handler_baseline: self.config.verify_handler_baseline,
            max_cycles: self.config.max_cycles,
            start_cycles,
            last_burst_cycles: start_cycles,
            stall_strikes: 0,
            trace,
            finalized: false,
            finalized_key: None,
            finalized_poison: 0,
            exec_ops: 0,
            halted: false,
            clean_halt: false,
        };

        ctx.record_poison(mac_diff as u64, mac_xor_lo ^ mac_xor_hi ^ vm_trace_salt());
        let init_bp_tag = (vm_trace_salt() ^ (self.runtime_ptr_mask as u64).rotate_left(13)) | 1;
        ctx.record_poison(self.initial_bp_detected, init_bp_tag);
        if core::hint::black_box(mac_diff) != 0 {
            return Err(VmError::InvalidMac);
        }

        let mut steps = 0usize;
        let max_steps = self.config.max_steps;
        let mac_recheck_interval = self.config.mac_recheck_interval;
        let mut next_mac_recheck = mac_recheck_interval;
        let rt_mask = self.runtime_ptr_mask;

        macro_rules! dispatch_site {
            ($site:expr, $t_a:tt, $t_b:tt, $t_c:tt, $t_d:tt) => {{
                let op = Self::step_preflight(
                    &mut ctx,
                    &mut steps,
                    max_steps,
                    mac_recheck_interval,
                    &mut next_mac_recheck,
                )?;
                let tbl = ((ctx.tweak_s0 ^ ctx.exec_ops ^ ($site as u64)) & 3) as usize;
                match tbl {
                    $t_a => {
                        let slot = vm_dispatch_slot_t0(op);
                        let enc = core::hint::black_box(self.dispatch_tables[0][slot]);
                        let h = unsafe { unmask_handler_t0(enc, slot, rt_mask) };
                        ctx.decoy_acc ^= (slot as u64).wrapping_add($site as u64);
                        h(&mut ctx)?;
                    }
                    $t_b => {
                        let slot = vm_dispatch_slot_t1(op);
                        let enc = core::hint::black_box(self.dispatch_tables[1][slot]);
                        let h = unsafe { unmask_handler_t1(enc, slot, rt_mask) };
                        ctx.decoy_acc = ctx
                            .decoy_acc
                            .wrapping_add((slot as u64) | (($site as u64) + 1));
                        h(&mut ctx)?;
                    }
                    $t_c => {
                        let slot = vm_dispatch_slot_t2(op);
                        let enc = core::hint::black_box(self.dispatch_tables[2][slot]);
                        let h = unsafe { unmask_handler_t2(enc, slot, rt_mask) };
                        ctx.decoy_acc =
                            ctx.decoy_acc.rotate_left((($site & 7) + 1) as u32) ^ (slot as u64);
                        h(&mut ctx)?;
                    }
                    _ => {
                        let slot = vm_dispatch_slot_t3(op);
                        let enc = core::hint::black_box(self.dispatch_tables[3][slot]);
                        let h = unsafe { unmask_handler_t3(enc, slot, rt_mask) };
                        ctx.decoy_acc = ctx
                            .decoy_acc
                            .wrapping_sub((slot as u64) ^ (0x5A + ($site as u64)));
                        h(&mut ctx)?;
                    }
                }
            }};
        }

        while !ctx.halted && ctx.pc < ctx.ciphertext.len() {
            let mut burst = 4usize + (((ctx.tweak_s0 ^ ctx.tweak_s1) >> 5) & 3) as usize;
            loop {
                dispatch_site!(0usize, 0, 1, 2, 3);
                burst -= 1;
                if burst == 0 || ctx.halted || ctx.pc >= ctx.ciphertext.len() {
                    break;
                }
                dispatch_site!(1usize, 1, 2, 3, 0);
                burst -= 1;
                if burst == 0 || ctx.halted || ctx.pc >= ctx.ciphertext.len() {
                    break;
                }
                dispatch_site!(2usize, 2, 3, 0, 1);
                burst -= 1;
                if burst == 0 || ctx.halted || ctx.pc >= ctx.ciphertext.len() {
                    break;
                }
                dispatch_site!(3usize, 3, 0, 1, 2);
                burst -= 1;
                if burst == 0 || ctx.halted || ctx.pc >= ctx.ciphertext.len() {
                    break;
                }
            }
            ctx.check_burst_timing();
        }

        if !ctx.clean_halt {
            let eof_tag = (vm_trace_salt() ^ (ctx.pc as u64).rotate_left(15) ^ ctx.exec_ops) | 1;
            ctx.record_poison(1, eof_tag);
        }

        let mut key = ctx.finalized_key.ok_or(VmError::MissingProof)?;
        let final_poison = ctx.finalize_poison_word();
        if final_poison != ctx.finalized_poison {
            let tkey = Zeroizing::new(vm_wb_derive_key(vm_dom_trace(), &trace_salt));
            let mut rh = blake3::Hasher::new_keyed(&tkey);
            rh.update(&key);
            rh.update(&final_poison.to_le_bytes());
            rh.update(&ctx.exec_ops.to_le_bytes());
            rh.update(&(ctx.pc as u64).to_le_bytes());
            key = *rh.finalize().as_bytes();
            scrub_hasher(&mut rh);
        }

        Ok(ExecutionProof::new_sealed(
            key,
            final_poison,
            program_digest,
            ctx_tweak,
        ))
    }

    pub fn execute_dual(
        &mut self,
        prog_a: &CompiledProgram,
        prog_b: &CompiledProgram,
        inputs: &[u64],
    ) -> Result<ExecutionProof, VmError> {
        let default_ctx = ExecutionContext::default();
        self.execute_dual_internal(
            prog_a,
            prog_b,
            inputs,
            &default_ctx,
            self.config.strict_inputs,
        )
    }

    pub fn execute_dual_bound(
        &mut self,
        prog_a: &CompiledProgram,
        prog_b: &CompiledProgram,
        inputs: &[u64],
        ctx: &ExecutionContext<'_>,
    ) -> Result<ExecutionProof, VmError> {
        self.execute_dual_internal(prog_a, prog_b, inputs, ctx, true)
    }

    #[inline(never)]
    fn execute_dual_internal(
        &mut self,
        prog_a: &CompiledProgram,
        prog_b: &CompiledProgram,
        inputs: &[u64],
        ctx: &ExecutionContext<'_>,
        strict_inputs: bool,
    ) -> Result<ExecutionProof, VmError> {
        let pa = self.execute_internal(prog_a, inputs, ctx, strict_inputs)?;
        let pb = self.execute_internal(prog_b, inputs, ctx, strict_inputs)?;

        let dual_prog_digest = dual_program_digest(prog_a, prog_b);
        let ctx_digest = ctx.digest();

        let seal_err = pa.seal_diff() | pb.seal_diff();
        let raw_or = pa.invariant_poison_accumulator | pb.invariant_poison_accumulator | seal_err;
        let raw_mix = pa.invariant_poison_accumulator.rotate_left(17)
            ^ pb.invariant_poison_accumulator
                .wrapping_mul(vm_reg_step_mul())
            ^ seal_err.wrapping_mul(vm_reg_step_weyl());
        let combined_poison = ct_select(ct_eq(raw_or, 0), 0, (raw_or ^ raw_mix) | 1);

        let mut dual_salt = [0u8; 16];
        dual_salt[0..8].copy_from_slice(&dual_prog_digest[0..8]);
        dual_salt[8..16].copy_from_slice(&ctx_digest[0..8]);
        let dual_key = Zeroizing::new(vm_wb_derive_key(vm_dom_dual(), &dual_salt));
        let mut h = blake3::Hasher::new_keyed(&dual_key);
        h.update(&pa.key);
        h.update(&pb.key);
        h.update(&combined_poison.to_le_bytes());
        h.update(&dual_prog_digest);
        h.update(&ctx_digest);
        let key = *h.finalize().as_bytes();
        scrub_hasher(&mut h);

        Ok(ExecutionProof::new_sealed(
            key,
            combined_poison,
            dual_prog_digest,
            ctx_digest,
        ))
    }

    pub fn execute_interlocked(
        &mut self,
        prog_a: &CompiledProgram,
        prog_b: &CompiledProgram,
        inputs: &[u64],
    ) -> Result<ExecutionProof, VmError> {
        let default_ctx = ExecutionContext::default();
        self.execute_interlocked_internal(
            prog_a,
            prog_b,
            inputs,
            &default_ctx,
            self.config.strict_inputs,
        )
    }

    pub fn execute_interlocked_bound(
        &mut self,
        prog_a: &CompiledProgram,
        prog_b: &CompiledProgram,
        inputs: &[u64],
        ctx: &ExecutionContext<'_>,
    ) -> Result<ExecutionProof, VmError> {
        self.execute_interlocked_internal(prog_a, prog_b, inputs, ctx, true)
    }

    #[inline(never)]
    fn execute_interlocked_internal(
        &self,
        prog_a: &CompiledProgram,
        prog_b: &CompiledProgram,
        inputs: &[u64],
        ctx: &ExecutionContext<'_>,
        strict_inputs: bool,
    ) -> Result<ExecutionProof, VmError> {
        let shared = Arc::new(InterlockState::new());
        let peer_a = InterlockPeer::new(0, Arc::clone(&shared));
        let peer_b = InterlockPeer::new(1, Arc::clone(&shared));

        let (res_a, res_b) = std::thread::scope(|s| {
            let handle_b = s.spawn(|| {
                self.execute_with_interlock(prog_b, inputs, ctx, strict_inputs, Some(peer_b))
            });
            let ra = self.execute_with_interlock(prog_a, inputs, ctx, strict_inputs, Some(peer_a));
            let rb = handle_b.join().unwrap_or(Err(VmError::MissingProof));
            (ra, rb)
        });

        let pa = res_a?;
        let pb = res_b?;

        let dual_prog_digest = dual_program_digest(prog_a, prog_b);
        let ctx_digest = ctx.digest();

        let seal_err = pa.seal_diff() | pb.seal_diff();
        let raw_or = pa.invariant_poison_accumulator | pb.invariant_poison_accumulator | seal_err;
        let raw_mix = pa.invariant_poison_accumulator.rotate_left(17)
            ^ pb.invariant_poison_accumulator
                .wrapping_mul(vm_reg_step_mul())
            ^ seal_err.wrapping_mul(vm_reg_step_weyl());
        let combined_poison = ct_select(ct_eq(raw_or, 0), 0, (raw_or ^ raw_mix) | 1);

        let mut dual_salt = [0u8; 16];
        dual_salt[0..8].copy_from_slice(&dual_prog_digest[0..8]);
        dual_salt[8..16].copy_from_slice(&ctx_digest[0..8]);
        let dual_key = Zeroizing::new(vm_wb_derive_key(vm_dom_interlock(), &dual_salt));
        let mut h = blake3::Hasher::new_keyed(&dual_key);
        h.update(&pa.key);
        h.update(&pb.key);
        h.update(&combined_poison.to_le_bytes());
        h.update(&dual_prog_digest);
        h.update(&ctx_digest);
        let key = *h.finalize().as_bytes();
        scrub_hasher(&mut h);

        Ok(ExecutionProof::new_sealed(
            key,
            combined_poison,
            dual_prog_digest,
            ctx_digest,
        ))
    }
}

impl Default for KiwiVm {
    fn default() -> Self {
        Self::new()
    }
}

#[macro_export]
macro_rules! __kiwi_vm_stmt {
    ($ops:ident; load_input($dst:expr, $slot:expr)) => {
        $ops.push($crate::compiler::IrOp::LoadInput {
            dst: $dst,
            slot: $slot,
        });
    };
    ($ops:ident; load_imm($dst:expr, $imm:expr)) => {
        $ops.push($crate::compiler::IrOp::LoadImm {
            dst: $dst,
            imm: $imm,
        });
    };
    ($ops:ident; load_label($dst:expr, $label:expr)) => {
        $ops.push($crate::compiler::IrOp::LoadLabel {
            dst: $dst,
            label: $label,
        });
    };
    ($ops:ident; load_mem($dst:expr, $addr:expr)) => {
        $ops.push($crate::compiler::IrOp::LoadMem {
            dst: $dst,
            addr: $addr,
        });
    };
    ($ops:ident; store_mem($addr:expr, $src:expr)) => {
        $ops.push($crate::compiler::IrOp::StoreMem {
            addr: $addr,
            src: $src,
        });
    };
    ($ops:ident; add($dst:expr, $lhs:expr, $rhs:expr)) => {
        $ops.push($crate::compiler::IrOp::MbaAdd {
            dst: $dst,
            lhs: $lhs,
            rhs: $rhs,
        });
    };
    ($ops:ident; sub($dst:expr, $lhs:expr, $rhs:expr)) => {
        $ops.push($crate::compiler::IrOp::MbaSub {
            dst: $dst,
            lhs: $lhs,
            rhs: $rhs,
        });
    };
    ($ops:ident; xor($dst:expr, $lhs:expr, $rhs:expr)) => {
        $ops.push($crate::compiler::IrOp::MbaXor {
            dst: $dst,
            lhs: $lhs,
            rhs: $rhs,
        });
    };
    ($ops:ident; mul($dst:expr, $lhs:expr, $rhs:expr)) => {
        $ops.push($crate::compiler::IrOp::MbaMul {
            dst: $dst,
            lhs: $lhs,
            rhs: $rhs,
        });
    };
    ($ops:ident; bit_and($dst:expr, $lhs:expr, $rhs:expr)) => {
        $ops.push($crate::compiler::IrOp::BitAnd {
            dst: $dst,
            lhs: $lhs,
            rhs: $rhs,
        });
    };
    ($ops:ident; bit_or($dst:expr, $lhs:expr, $rhs:expr)) => {
        $ops.push($crate::compiler::IrOp::BitOr {
            dst: $dst,
            lhs: $lhs,
            rhs: $rhs,
        });
    };
    ($ops:ident; rotl($dst:expr, $src:expr, $bits:expr)) => {
        $ops.push($crate::compiler::IrOp::Rotl {
            dst: $dst,
            src: $src,
            bits: $bits,
        });
    };
    ($ops:ident; shr($dst:expr, $src:expr, $bits:expr)) => {
        $ops.push($crate::compiler::IrOp::Shr {
            dst: $dst,
            src: $src,
            bits: $bits,
        });
    };
    ($ops:ident; cmp_eq($dst:expr, $lhs:expr, $rhs:expr)) => {
        $ops.push($crate::compiler::IrOp::CmpEq {
            dst: $dst,
            lhs: $lhs,
            rhs: $rhs,
        });
    };
    ($ops:ident; cmp_ge($dst:expr, $lhs:expr, $rhs:expr)) => {
        $ops.push($crate::compiler::IrOp::CmpGe {
            dst: $dst,
            lhs: $lhs,
            rhs: $rhs,
        });
    };
    ($ops:ident; select($dst:expr, $cond:expr, $t:expr, $f:expr)) => {
        $ops.push($crate::compiler::IrOp::Select {
            dst: $dst,
            cond: $cond,
            a: $t,
            b: $f,
        });
    };
    ($ops:ident; mix_sbox($dst:expr, $src:expr)) => {
        $ops.push($crate::compiler::IrOp::MixSbox {
            dst: $dst,
            src: $src,
        });
    };
    ($ops:ident; push($src:expr)) => {
        $ops.push($crate::compiler::IrOp::Push { src: $src });
    };
    ($ops:ident; pop($dst:expr)) => {
        $ops.push($crate::compiler::IrOp::Pop { dst: $dst });
    };
    ($ops:ident; assert_zero($reg:expr, $tag:expr)) => {
        $ops.push($crate::compiler::IrOp::AssertZero {
            reg: $reg,
            poison_tag: $tag,
        });
    };
    ($ops:ident; assert_nonzero($reg:expr, $tag:expr)) => {
        $ops.push($crate::compiler::IrOp::AssertNonZero {
            reg: $reg,
            poison_tag: $tag,
        });
    };
    ($ops:ident; fold($reg:expr)) => {
        $ops.push($crate::compiler::IrOp::FoldTrace { reg: $reg });
    };
    ($ops:ident; verify_self) => {
        $ops.push($crate::compiler::IrOp::VerifySelf);
    };
    ($ops:ident; opaque_guard($reg:expr)) => {
        $ops.push($crate::compiler::IrOp::OpaqueGuard { reg: $reg });
    };
    ($ops:ident; label($id:expr)) => {
        $ops.push($crate::compiler::IrOp::Label($id));
    };
    ($ops:ident; jmp($id:expr)) => {
        $ops.push($crate::compiler::IrOp::Jmp { label: $id });
    };
    ($ops:ident; jz($reg:expr, $id:expr)) => {
        $ops.push($crate::compiler::IrOp::Jz {
            cond: $reg,
            label: $id,
        });
    };
    ($ops:ident; jnz($reg:expr, $id:expr)) => {
        $ops.push($crate::compiler::IrOp::Jnz {
            cond: $reg,
            label: $id,
        });
    };
    ($ops:ident; jmp_reg($target_reg:expr, $label_reg:expr)) => {
        $ops.push($crate::compiler::IrOp::JmpReg {
            target_reg: $target_reg,
            label_reg: $label_reg,
        });
    };
    ($ops:ident; call($id:expr)) => {
        $ops.push($crate::compiler::IrOp::Call { label: $id });
    };
    ($ops:ident; ret) => {
        $ops.push($crate::compiler::IrOp::Ret);
    };
    ($ops:ident; trap) => {
        $ops.push($crate::compiler::IrOp::Trap);
    };
    ($ops:ident; finalize) => {
        $ops.push($crate::compiler::IrOp::FinalizeProof);
    };
    ($ops:ident; halt) => {
        $ops.push($crate::compiler::IrOp::Halt);
    };
}

#[macro_export]
macro_rules! kiwi_vm_policy {
    (nonce: $nonce:expr; $($op:ident $(($($arg:expr),* $(,)?))?);+ $(;)?) => {{
        let mut ops = ::std::vec::Vec::new();
        $(
            $crate::__kiwi_vm_stmt!(ops; $op $(($($arg),*))?);
        )+
        $crate::compiler::compile(&ops, $nonce)
    }};
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::build_entitlement_policy;

    fn sample_inputs(
        tier: u64,
        req: u64,
        dbg: u64,
        pe_lo: u64,
        exp_pe_lo: u64,
        now: u64,
        exp: u64,
    ) -> [u64; 14] {
        [
            tier,
            req,
            dbg,
            pe_lo,
            0xAABB_CCDD_EEFF_0011,
            exp_pe_lo,
            0xAABB_CCDD_EEFF_0011,
            now,
            exp,
            0x0102_0304_0506_0708,
            0x5566_7788_99AA_BBCC,
            0x1122_3344_5566_7788,
            0x5566_7788_99AA_BBCC,
            0x1122_3344_5566_7788,
        ]
    }

    #[test]
    fn clean_execution_is_deterministic_and_clean() {
        let prog = build_entitlement_policy(0x5555_AAAA_1234_9876);
        let inputs = sample_inputs(1, 1, 0, 0x1111, 0x1111, 1_700_000_000, 1_700_000_900);

        let p1 = KiwiVm::new().execute(&prog, &inputs).unwrap();
        let p2 = KiwiVm::new().execute(&prog, &inputs).unwrap();

        assert!(p1.is_clean());
        assert!(p1.verify_seal());
        assert_eq!(p1.key, p2.key);
    }

    #[test]
    fn polymorphic_compilations_produce_distinct_bytecodes() {
        let a = build_entitlement_policy(0x1111_2222_3333_4444);
        let b = build_entitlement_policy(0x9999_8888_7777_6666);
        assert_ne!(a.ciphertext, b.ciphertext);
    }

    #[test]
    fn violation_silently_diverges_derived_key() {
        let prog = build_entitlement_policy(0x7777_8888_9999_0001);
        let clean_in = sample_inputs(1, 1, 0, 0x1111, 0x1111, 1_700_000_000, 1_700_000_900);
        let free_in = sample_inputs(0, 1, 0, 0x1111, 0x1111, 1_700_000_000, 1_700_000_900);
        let dbg_in = sample_inputs(1, 1, 0x04, 0x1111, 0x1111, 1_700_000_000, 1_700_000_900);
        let pe_tamper_in = sample_inputs(1, 1, 0, 0x1112, 0x1111, 1_700_000_000, 1_700_000_900);
        let expired_in = sample_inputs(1, 1, 0, 0x1111, 0x1111, 1_700_001_000, 1_700_000_900);

        let clean = KiwiVm::new().execute(&prog, &clean_in).unwrap();
        for bad in [free_in, dbg_in, pe_tamper_in, expired_in] {
            let p = KiwiVm::new().execute(&prog, &bad).unwrap();
            assert!(!p.is_clean());
            assert_ne!(p.key, clean.key);
        }
    }

    #[test]
    fn bytecode_bitflip_rejected() {
        let mut prog = build_entitlement_policy(0xDEAD_BEEF);
        prog.ciphertext[3] ^= 0x01;
        let inputs = sample_inputs(1, 1, 0, 0x1111, 0x1111, 1_700_000_000, 1_700_000_900);
        assert!(matches!(
            KiwiVm::new().execute(&prog, &inputs),
            Err(VmError::InvalidMac)
        ));
    }

    #[test]
    fn rdata_tamper_triggers_poison_diffusion() {
        let prog = build_entitlement_policy(0x4242_1337_8899_AABB);
        let clean_14: [u64; 14] = [
            1,
            1,
            0,
            0x1111,
            0x2222,
            0x1111,
            0x2222,
            1_700_000_000,
            1_700_000_900,
            0x999,
            0xAAAA,
            0xBBBB,
            0xAAAA,
            0xBBBB,
        ];
        let mut bad_rdata = clean_14;
        bad_rdata[10] ^= 1;

        let clean = KiwiVm::new().execute(&prog, &clean_14).unwrap();
        let bad = KiwiVm::new().execute(&prog, &bad_rdata).unwrap();

        assert!(clean.is_clean());
        assert_eq!(clean.poison_diffusion_key(), [0u8; 32]);
        assert!(!bad.is_clean());
        assert_ne!(bad.poison_diffusion_key(), [0u8; 32]);
        assert_ne!(clean.key, bad.key);
    }

    #[test]
    fn dual_precompiled_polymorphic_attestation_works() {
        let (pa, pb) = crate::policy::precompiled_entitlement_policy_pair();
        assert_ne!(pa.ciphertext, pb.ciphertext);
        assert_ne!(pa.stream_nonce, pb.stream_nonce);

        let clean_14: [u64; 14] = [
            1,
            1,
            0,
            0x1111,
            0x2222,
            0x1111,
            0x2222,
            1_700_000_000,
            1_700_000_900,
            0x777,
            0xAAAA,
            0xBBBB,
            0xAAAA,
            0xBBBB,
        ];
        let mut bad_dbg = clean_14;
        bad_dbg[2] = 1 << 19;

        let mut vm = KiwiVm::new();
        let ok = vm.execute_dual(&pa, &pb, &clean_14).unwrap();
        let bad = vm.execute_dual(&pa, &pb, &bad_dbg).unwrap();
        assert!(ok.is_clean());
        assert_eq!(ok.poison_diffusion_key(), [0u8; 32]);
        assert!(!bad.is_clean());
        assert_ne!(bad.poison_diffusion_key(), [0u8; 32]);
        assert_ne!(ok.key(), bad.key());
    }

    #[test]
    fn policy_builder_handles_loops_branches_vram_spills_and_sealed_payload() {
        use crate::frontend::{
            seal_payload_with_policy, unseal_payload_with_policy, PolicyBuilder, SealError,
        };

        let mut b = PolicyBuilder::new();
        let tier = b.def_input("tier", 0).unwrap();
        let req = b.def_input("req", 1).unwrap();
        let dbg = b.def_input("dbg", 2).unwrap();
        let rounds = b.def_input("rounds", 3).unwrap();

        let ok_tier = b.ge(tier, req).unwrap();
        b.assert_nonzero(ok_tier, 0x101);
        b.assert_zero(dbg, 0x202);
        b.verify_self();

        let acc = b.def_const("acc", 0x1357_9BDF_2468_ACE0).unwrap();
        let one = b.def_const("one", 1).unwrap();
        let salt = b.def_const("salt", 0x517C_C1B7_2722_0A95).unwrap();
        let ctr = b.def_var("ctr", rounds).unwrap();

        for i in 0..10u64 {
            let sp = b.def_const(&format!("spill_{i}"), i ^ 0xA5A5).unwrap();
            b.xor_into(acc, acc, sp);
        }

        b.while_nonzero(ctr, |bb| {
            let mixed = bb.sbox(acc)?;
            bb.add_into(acc, mixed, salt);
            bb.sub_into(ctr, ctr, one);
            Ok(())
        })
        .unwrap();

        let zero_check = b.eq(ctr, dbg).unwrap();
        b.if_else(
            zero_check,
            |bb| {
                bb.fold(acc);
                bb.opaque_guard(acc);
                Ok(())
            },
            |bb| {
                bb.assert_zero(one, 0x303);
                Ok(())
            },
        )
        .unwrap();

        let prog = b.compile(0xBEEF_CAFE_2026_0001).unwrap();
        let digest = prog.digest();
        let ctx = ExecutionContext {
            challenge_nonce: 0x7777_8888,
            hwid_binding: b"frontend-hwid",
            policy_digest: &digest,
            runtime_flags: 0,
        };

        let mut vm = KiwiVm::new();
        let clean_proof = vm.execute_bound(&prog, &[2, 1, 0, 5], &ctx).unwrap();
        assert!(clean_proof.is_clean());

        let sealed = seal_payload_with_policy(
            &clean_proof,
            b"secret-feature-v1",
            &digest,
            &ctx,
            [0x42u8; 16],
            b"feature-aad",
            b"CONFIDENTIAL_DECRYPTED_LICENSE_BLOB",
        );
        let opened = unseal_payload_with_policy(
            &clean_proof,
            b"secret-feature-v1",
            &digest,
            &ctx,
            b"feature-aad",
            &sealed,
        )
        .unwrap();
        assert_eq!(&*opened, b"CONFIDENTIAL_DECRYPTED_LICENSE_BLOB");

        let tampered_proof = vm.execute_bound(&prog, &[2, 1, 1, 5], &ctx).unwrap();
        assert!(!tampered_proof.is_clean());
        assert_eq!(
            unseal_payload_with_policy(
                &tampered_proof,
                b"secret-feature-v1",
                &digest,
                &ctx,
                b"feature-aad",
                &sealed,
            ),
            Err(SealError::InvalidTag)
        );
    }

    #[test]
    fn kiwi_vm_policy_macro_compiles_and_executes() {
        let prog = kiwi_vm_policy!(
            nonce: 0x55AA_1337_0001;
            load_input(0, 0);
            load_imm(1, 10);
            cmp_ge(2, 0, 1);
            assert_nonzero(2, 0xA101_0000_0000_0001);
            verify_self;
            fold(0);
            finalize;
            halt;
        );
        let mut vm = KiwiVm::new();
        let ok = vm.execute(&prog, &[12]).unwrap();
        let bad = vm.execute(&prog, &[4]).unwrap();
        assert!(ok.is_clean());
        assert_eq!(ok.poison_accumulator(), 0);
        assert!(!bad.is_clean());
        assert_ne!(bad.poison_accumulator(), 0);
        assert_ne!(ok.key(), bad.key());
    }

    #[test]
    fn kiwi_vm_policy_macro_supports_select_control_flow_call_ret_and_vram() {
        const L_HELPER: u32 = 10;
        const L_SKIP: u32 = 20;
        const L_DONE: u32 = 30;
        const L_INDIRECT: u32 = 40;

        let prog = kiwi_vm_policy!(
            nonce: 0x55AA_2000_0002;
            load_input(0, 0);
            load_input(1, 1);
            load_imm(2, 100);
            load_imm(3, 200);
            select(4, 0, 2, 3);
            load_imm(5, 7);
            store_mem(5, 4);
            load_mem(6, 5);
            call(L_HELPER);
            jz(0, L_SKIP);
            jnz(0, L_INDIRECT);
            label(L_SKIP);
            cmp_eq(8, 7, 1);
            assert_nonzero(8, 0xB201_0000_0000_0001);
            jmp(L_DONE);
            label(L_INDIRECT);
            load_label(9, L_DONE);
            load_imm(10, L_DONE as u64);
            cmp_eq(8, 7, 1);
            assert_nonzero(8, 0xB201_0000_0000_0002);
            jmp_reg(9, 10);
            label(L_HELPER);
            load_imm(11, 5);
            add(7, 6, 11);
            ret;
            label(L_DONE);
            fold(7);
            verify_self;
            finalize;
            halt;
        );

        let mut vm = KiwiVm::new();
        let ok_t = vm.execute(&prog, &[1, 105]).unwrap();
        let ok_f = vm.execute(&prog, &[0, 205]).unwrap();
        let bad = vm.execute(&prog, &[1, 999]).unwrap();
        assert!(ok_t.is_clean());
        assert!(ok_f.is_clean());
        assert!(!bad.is_clean());
        assert_ne!(ok_t.key(), ok_f.key());
        assert_ne!(ok_t.key(), bad.key());
    }

    #[test]
    fn whitebox_key_derivation_is_domain_and_salt_sensitive() {
        let k1 = vm_wb_derive_key(vm_dom_mac(), b"salt-a");
        let k2 = vm_wb_derive_key(vm_dom_mac(), b"salt-b");
        let k3 = vm_wb_derive_key(vm_dom_seal(), b"salt-a");
        let k1_again = vm_wb_derive_key(vm_dom_mac(), b"salt-a");
        assert_eq!(k1, k1_again);
        assert_ne!(k1, [0u8; 32]);
        assert_ne!(k1, k2);
        assert_ne!(k1, k3);
        assert_ne!(k2, k3);
    }

    #[test]
    fn multi_table_dispatch_tables_are_distinct_and_consistent() {
        let vm = KiwiVm::new();
        assert_ne!(vm.dispatch_tables[0], vm.dispatch_tables[1]);
        assert_ne!(vm.dispatch_tables[1], vm.dispatch_tables[2]);
        assert_ne!(vm.dispatch_tables[2], vm.dispatch_tables[3]);
    }

    #[test]
    fn execution_proof_private_fields_resist_in_memory_forgery() {
        let prog = build_entitlement_policy(0xC200_1111);
        let clean_in = sample_inputs(1, 1, 0, 0xAAAA, 0xAAAA, 1_760_000_000, 1_760_000_900);
        let bad_in = sample_inputs(1, 1, 0x10, 0xAAAA, 0xAAAA, 1_760_000_000, 1_760_000_900);
        let mut vm = KiwiVm::new();
        let clean = vm.execute(&prog, &clean_in).unwrap();
        let poisoned = vm.execute(&prog, &bad_in).unwrap();

        let mut forged_zero = poisoned.clone();
        forged_zero.invariant_poison_accumulator = 0;
        assert!(!forged_zero.verify_seal());
        assert!(!forged_zero.is_clean());
        assert_ne!(forged_zero.poison_diffusion_key(), [0u8; 32]);

        let mut mutated_key = clean.clone();
        mutated_key.key[0] ^= 0x01;
        assert!(!mutated_key.verify_seal());
        assert!(!mutated_key.is_clean());
        assert_ne!(mutated_key.poison_diffusion_key(), [0u8; 32]);

        let mut spliced = poisoned.clone();
        spliced.key = clean.key;
        spliced.invariant_poison_accumulator = 0;
        assert!(!spliced.verify_seal());
        assert!(!spliced.is_clean());
        assert_ne!(spliced.poison_diffusion_key(), [0u8; 32]);
    }

    #[cfg(target_arch = "x86_64")]
    #[test]
    fn inspect_x64_window_handles_pic_tailcall_midbody_bp_and_short_page_tail() {
        let pic_tailcall: [u8; 16] = [
            0x48, 0x83, 0xEC, 0x28, 0x48, 0x83, 0xC4, 0x28, 0xFF, 0x25, 0x10, 0x00, 0x00, 0x00,
            0x90, 0x90,
        ];
        assert_eq!(inspect_x64_window(&pic_tailcall, 0x1000, None), 0);

        let entry_iat_hook: [u8; 8] = [0xFF, 0x25, 0x00, 0x00, 0x00, 0x00, 0x90, 0x90];
        assert_eq!(inspect_x64_window(&entry_iat_hook, 0x1000, None), 1);

        let endbr_iat_hook: [u8; 12] = [
            0xF3, 0x0F, 0x1E, 0xFA, 0xFF, 0x25, 0x00, 0x00, 0x00, 0x00, 0x90, 0x90,
        ];
        assert_eq!(inspect_x64_window(&endbr_iat_hook, 0x1000, None), 1);

        let short_bp: [u8; 3] = [0xCC, 0x90, 0x90];
        assert_eq!(inspect_x64_window(&short_bp, 0x1FFD, None), 1);

        let mut mid_body = [0x90u8; 128];
        mid_body[127] = 0xC3;
        let mut h_clean = blake3::Hasher::new();
        assert_eq!(
            inspect_x64_body(&mid_body, 0x2000, None, Some(&mut h_clean)),
            0
        );

        let mut patched_tail = mid_body;
        patched_tail[110] = 0xCC;
        let mut h_bp = blake3::Hasher::new();
        assert_eq!(
            inspect_x64_body(&patched_tail, 0x2000, None, Some(&mut h_bp)),
            1
        );
        assert_ne!(h_clean.finalize().as_bytes(), h_bp.finalize().as_bytes());
    }
}
