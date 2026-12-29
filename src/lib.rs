pub mod compiler;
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
    ct_eq, ct_ge, ct_select, mba_add, mba_add_alt, mba_bit_and, mba_bit_or, mba_mul,
    mba_opaque_true, mba_sub, mba_xor, mba_xor_alt,
};
use std::collections::hash_map::RandomState;
use std::hash::{BuildHasher, Hasher};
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
        let key = vm_ctx_key();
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
            mac_recheck_interval: 64,
        }
    }
}

pub fn dual_program_digest(prog_a: &CompiledProgram, prog_b: &CompiledProgram) -> [u8; 32] {
    let key = vm_dual_key();
    let da = prog_a.digest();
    let db = prog_b.digest();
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
    let seal_key = vm_seal_key();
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

        let poison_key = vm_poison_key();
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
            let unmasked = mba_xor(s_word, d_word);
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
        let rel_key = vm_release_key();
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
            out[off..off + 8].copy_from_slice(&mba_xor(p_word, k_word).to_le_bytes());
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
            out[off..off + 8].copy_from_slice(&mba_xor(s_word, k_word).to_le_bytes());
        }
        out
    }

    #[inline(never)]
    pub fn challenge_commitment(&self, challenge_nonce: u64, binding_id: &str) -> String {
        let commit_key = vm_commit_key();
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
        let commit_key = vm_commit_key();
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

struct VmCtx<'a> {
    regs_enc: [u64; 16],
    reg_keys: [u64; 16],
    reg_mul: [u64; 16],
    reg_inv: [u64; 16],
    reg_add: [u64; 16],
    stack_enc: [u64; 32],
    stack_slot_keys: [u64; 32],
    stack_key: u64,
    sp: usize,
    call_stack_enc: [CallFrameEnc; 16],
    call_stack_keys: [u64; 16],
    call_stack_key: u64,
    csp: usize,
    poison_sticky: u64,
    poison_mix: u64,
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
        self.regs_enc.zeroize();
        self.reg_keys.zeroize();
        self.reg_mul.zeroize();
        self.reg_inv.zeroize();
        self.reg_add.zeroize();
        self.stack_enc.zeroize();
        self.stack_slot_keys.zeroize();
        self.stack_key.zeroize();
        self.call_stack_enc.zeroize();
        self.call_stack_keys.zeroize();
        self.call_stack_key.zeroize();
        self.sp.zeroize();
        self.csp.zeroize();
        self.poison_sticky.zeroize();
        self.poison_mix.zeroize();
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
        self.finalized_key.zeroize();
        self.finalized_poison.zeroize();
        self.exec_ops.zeroize();
        scrub_hasher(&mut self.trace);
    }
}

impl<'a> VmCtx<'a> {
    #[inline(always)]
    fn r_idx(logical: u8) -> usize {
        vm_reg_perm(logical as usize)
    }

    #[inline(always)]
    fn get_reg(&self, logical: u8) -> u64 {
        let i = Self::r_idx(logical);
        let unxored = core::hint::black_box(self.regs_enc[i] ^ self.reg_keys[i]);
        core::hint::black_box(
            unxored
                .wrapping_sub(self.reg_add[i])
                .wrapping_mul(self.reg_inv[i]),
        )
    }

    #[inline(always)]
    fn set_reg(&mut self, logical: u8, val: u64) {
        let i = Self::r_idx(logical);
        let step_mul = vm_reg_step_mul();
        let step_weyl = vm_reg_step_weyl();
        let mix = (self.pc as u64).wrapping_mul(step_mul) ^ self.exec_ops.rotate_left(9);
        let next_k = self.reg_keys[i]
            .rotate_left(VM_REG_STEP_ROT)
            .wrapping_add(step_weyl ^ mix);
        let next_add = self.reg_add[i]
            .wrapping_add(next_k.rotate_right(11))
            .wrapping_add(step_weyl);
        let next_mul = (self.reg_mul[i].wrapping_mul(step_mul) ^ (next_k << 1)) | 1;
        let next_inv = mod_inv_u64_runtime(next_mul);
        self.reg_keys[i] = next_k;
        self.reg_add[i] = next_add;
        self.reg_mul[i] = next_mul;
        self.reg_inv[i] = next_inv;
        self.regs_enc[i] =
            core::hint::black_box(val.wrapping_mul(next_mul).wrapping_add(next_add) ^ next_k);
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
    }

    #[inline(always)]
    fn check_cycle_budget(&mut self) {
        if let Some(budget) = self.max_cycles {
            let elapsed = read_cycle_counter().saturating_sub(self.start_cycles);
            let exceeded = ct_ge(elapsed, budget);
            let tag = (vm_mba_mask_b() ^ (self.pc as u64).wrapping_mul(vm_reg_step_mul())) | 1;
            self.record_poison(exceeded, tag);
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
    core::hint::black_box(noise);
    Ok(())
}

#[inline(never)]
fn h_load_imm(ctx: &mut VmCtx<'_>) -> Result<(), VmError> {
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
    let val = mba_add(s0, s1);
    ctx.set_reg(dst, val);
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
    ctx.set_reg(dst, val);
    Ok(())
}

#[inline(never)]
fn h_mba_add(ctx: &mut VmCtx<'_>) -> Result<(), VmError> {
    ctx.begin_op();
    let d = ctx.read_reg()?;
    let l = ctx.read_reg()?;
    let r = ctx.read_reg()?;
    let out = mba_add(ctx.get_reg(l), ctx.get_reg(r));
    ctx.set_reg(d, out);
    Ok(())
}

#[inline(never)]
fn h_mba_add_alt(ctx: &mut VmCtx<'_>) -> Result<(), VmError> {
    ctx.begin_op();
    let d = ctx.read_reg()?;
    let l = ctx.read_reg()?;
    let r = ctx.read_reg()?;
    let out = mba_add_alt(ctx.get_reg(l), ctx.get_reg(r));
    ctx.set_reg(d, out);
    Ok(())
}

#[inline(never)]
fn h_mba_sub(ctx: &mut VmCtx<'_>) -> Result<(), VmError> {
    ctx.begin_op();
    let d = ctx.read_reg()?;
    let l = ctx.read_reg()?;
    let r = ctx.read_reg()?;
    let out = mba_sub(ctx.get_reg(l), ctx.get_reg(r));
    ctx.set_reg(d, out);
    Ok(())
}

#[inline(never)]
fn h_mba_xor(ctx: &mut VmCtx<'_>) -> Result<(), VmError> {
    ctx.begin_op();
    let d = ctx.read_reg()?;
    let l = ctx.read_reg()?;
    let r = ctx.read_reg()?;
    let out = mba_xor(ctx.get_reg(l), ctx.get_reg(r));
    ctx.set_reg(d, out);
    Ok(())
}

#[inline(never)]
fn h_mba_xor_alt(ctx: &mut VmCtx<'_>) -> Result<(), VmError> {
    ctx.begin_op();
    let d = ctx.read_reg()?;
    let l = ctx.read_reg()?;
    let r = ctx.read_reg()?;
    let out = mba_xor_alt(ctx.get_reg(l), ctx.get_reg(r));
    ctx.set_reg(d, out);
    Ok(())
}

#[inline(never)]
fn h_mba_mul(ctx: &mut VmCtx<'_>) -> Result<(), VmError> {
    ctx.begin_op();
    let d = ctx.read_reg()?;
    let l = ctx.read_reg()?;
    let r = ctx.read_reg()?;
    let out = mba_mul(ctx.get_reg(l), ctx.get_reg(r));
    ctx.set_reg(d, out);
    Ok(())
}

#[inline(never)]
fn h_bit_and(ctx: &mut VmCtx<'_>) -> Result<(), VmError> {
    ctx.begin_op();
    let d = ctx.read_reg()?;
    let l = ctx.read_reg()?;
    let r = ctx.read_reg()?;
    let out = mba_bit_and(ctx.get_reg(l), ctx.get_reg(r));
    ctx.set_reg(d, out);
    Ok(())
}

#[inline(never)]
fn h_bit_or(ctx: &mut VmCtx<'_>) -> Result<(), VmError> {
    ctx.begin_op();
    let d = ctx.read_reg()?;
    let l = ctx.read_reg()?;
    let r = ctx.read_reg()?;
    let out = mba_bit_or(ctx.get_reg(l), ctx.get_reg(r));
    ctx.set_reg(d, out);
    Ok(())
}

#[inline(never)]
fn h_rotl(ctx: &mut VmCtx<'_>) -> Result<(), VmError> {
    ctx.begin_op();
    let d = ctx.read_reg()?;
    let s = ctx.read_reg()?;
    let bits = (ctx.read_byte()? & 63) as u32;
    let out = core::hint::black_box(ctx.get_reg(s).rotate_left(bits));
    ctx.set_reg(d, out);
    Ok(())
}

#[inline(never)]
fn h_shr(ctx: &mut VmCtx<'_>) -> Result<(), VmError> {
    ctx.begin_op();
    let d = ctx.read_reg()?;
    let s = ctx.read_reg()?;
    let bits = (ctx.read_byte()? & 63) as u32;
    let out = core::hint::black_box(ctx.get_reg(s).wrapping_shr(bits));
    ctx.set_reg(d, out);
    Ok(())
}

#[inline(never)]
fn h_cmpeq(ctx: &mut VmCtx<'_>) -> Result<(), VmError> {
    ctx.begin_op();
    let d = ctx.read_reg()?;
    let l = ctx.read_reg()?;
    let r = ctx.read_reg()?;
    let out = ct_eq(ctx.get_reg(l), ctx.get_reg(r));
    ctx.set_reg(d, out);
    Ok(())
}

#[inline(never)]
fn h_cmpeq_alt(ctx: &mut VmCtx<'_>) -> Result<(), VmError> {
    ctx.begin_op();
    let d = ctx.read_reg()?;
    let l = ctx.read_reg()?;
    let r = ctx.read_reg()?;
    let diff = mba_xor_alt(ctx.get_reg(l), ctx.get_reg(r));
    let nonzero = ((diff | diff.wrapping_neg()) >> 63) & 1;
    ctx.set_reg(d, core::hint::black_box(nonzero ^ 1));
    Ok(())
}

#[inline(never)]
fn h_cmpge(ctx: &mut VmCtx<'_>) -> Result<(), VmError> {
    ctx.begin_op();
    let d = ctx.read_reg()?;
    let l = ctx.read_reg()?;
    let r = ctx.read_reg()?;
    let out = ct_ge(ctx.get_reg(l), ctx.get_reg(r));
    ctx.set_reg(d, out);
    Ok(())
}

#[inline(never)]
fn h_cmpge_alt(ctx: &mut VmCtx<'_>) -> Result<(), VmError> {
    ctx.begin_op();
    let d = ctx.read_reg()?;
    let l = ctx.read_reg()?;
    let r = ctx.read_reg()?;
    let a = core::hint::black_box(ctx.get_reg(l));
    let b = core::hint::black_box(ctx.get_reg(r));
    let lt = ((a ^ ((a ^ b) | (a.wrapping_sub(b) ^ b))) >> 63) & 1;
    ctx.set_reg(d, core::hint::black_box(lt ^ 1));
    Ok(())
}

#[inline(never)]
fn h_fold_trace(ctx: &mut VmCtx<'_>) -> Result<(), VmError> {
    ctx.begin_op();
    let r = ctx.read_reg()?;
    let v = ctx.get_reg(r);
    ctx.trace.update(&v.to_le_bytes());
    Ok(())
}

#[inline(never)]
fn h_assert_zero(ctx: &mut VmCtx<'_>) -> Result<(), VmError> {
    ctx.begin_op();
    let r = ctx.read_reg()?;
    let tag_pc = ctx.pc as u64;
    let tag = ctx.read_u64()?
        ^ vm_imm_xor_mask()
        ^ ctx.stream_nonce.rotate_left(VM_IMM_ROT)
        ^ tag_pc.wrapping_mul(vm_reg_step_mul());
    let failed = ct_eq(ctx.get_reg(r), 0) ^ 1;
    ctx.record_poison(failed, tag);
    Ok(())
}

#[inline(never)]
fn h_assert_zero_alt(ctx: &mut VmCtx<'_>) -> Result<(), VmError> {
    ctx.begin_op();
    let r = ctx.read_reg()?;
    let tag_pc = ctx.pc as u64;
    let tag = ctx.read_u64()?
        ^ vm_imm_xor_mask()
        ^ ctx.stream_nonce.rotate_left(VM_IMM_ROT)
        ^ tag_pc.wrapping_mul(vm_reg_step_mul());
    let v = core::hint::black_box(ctx.get_reg(r));
    let nz = ((v | v.wrapping_neg()) >> 63) & 1;
    ctx.record_poison(nz, tag);
    Ok(())
}

#[inline(never)]
fn h_assert_nonzero(ctx: &mut VmCtx<'_>) -> Result<(), VmError> {
    ctx.begin_op();
    let r = ctx.read_reg()?;
    let tag_pc = ctx.pc as u64;
    let tag = ctx.read_u64()?
        ^ vm_imm_xor_mask()
        ^ ctx.stream_nonce.rotate_left(VM_IMM_ROT)
        ^ tag_pc.wrapping_mul(vm_reg_step_mul());
    let failed = ct_eq(ctx.get_reg(r), 0);
    ctx.record_poison(failed, tag);
    Ok(())
}

#[inline(never)]
fn h_assert_nonzero_alt(ctx: &mut VmCtx<'_>) -> Result<(), VmError> {
    ctx.begin_op();
    let r = ctx.read_reg()?;
    let tag_pc = ctx.pc as u64;
    let tag = ctx.read_u64()?
        ^ vm_imm_xor_mask()
        ^ ctx.stream_nonce.rotate_left(VM_IMM_ROT)
        ^ tag_pc.wrapping_mul(vm_reg_step_mul());
    let v = core::hint::black_box(ctx.get_reg(r));
    let is_zero = (((v | v.wrapping_neg()) >> 63) & 1) ^ 1;
    ctx.record_poison(is_zero, tag);
    Ok(())
}

#[inline(never)]
fn h_select(ctx: &mut VmCtx<'_>) -> Result<(), VmError> {
    ctx.begin_op();
    let d = ctx.read_reg()?;
    let c = ctx.read_reg()?;
    let a = ctx.read_reg()?;
    let b = ctx.read_reg()?;
    let out = ct_select(ctx.get_reg(c), ctx.get_reg(a), ctx.get_reg(b));
    ctx.set_reg(d, out);
    Ok(())
}

#[inline(never)]
fn h_mix_sbox(ctx: &mut VmCtx<'_>) -> Result<(), VmError> {
    ctx.begin_op();
    let d = ctx.read_reg()?;
    let s = ctx.read_reg()?;
    let mut bytes = ctx.get_reg(s).to_le_bytes();
    for b in &mut bytes {
        *b = vm_sbox_lookup(*b);
    }
    ctx.set_reg(d, u64::from_le_bytes(bytes));
    Ok(())
}

#[inline(never)]
fn h_push(ctx: &mut VmCtx<'_>) -> Result<(), VmError> {
    ctx.begin_op();
    let s = ctx.read_reg()?;
    if ctx.sp >= ctx.stack_enc.len() {
        return Err(VmError::StackFault);
    }
    let v = ctx.get_reg(s);
    let slot = ctx.sp;
    let next_k = ctx.stack_slot_keys[slot]
        .rotate_left(13)
        .wrapping_add(vm_reg_step_weyl() ^ (ctx.pc as u64).wrapping_mul(vm_reg_step_mul()));
    ctx.stack_slot_keys[slot] = next_k;
    ctx.stack_enc[slot] = core::hint::black_box(v ^ next_k);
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
    let v = core::hint::black_box(ctx.stack_enc[slot] ^ ctx.stack_slot_keys[slot]);
    let scrub_k = ctx.stack_slot_keys[slot]
        .rotate_right(9)
        .wrapping_add(vm_reg_step_weyl());
    ctx.stack_slot_keys[slot] = scrub_k;
    ctx.stack_enc[slot] = scrub_k;
    ctx.set_reg(d, v);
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
    if ct_eq(ctx.get_reg(cond), 0) == 1 {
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
    if ct_eq(ctx.get_reg(cond), 0) == 0 {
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
    let ok = mba_opaque_true(ctx.get_reg(probe));
    let failed = ct_eq(ok, 1) ^ 1;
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
    let k0 = ctx.call_stack_keys[slot]
        .rotate_left(11)
        .wrapping_add(vm_reg_step_weyl() ^ (ctx.pc as u64).wrapping_mul(vm_reg_step_mul()));
    let k1 = k0.wrapping_mul(vm_reg_step_mul()).rotate_left(7);
    let k2 = k1.wrapping_add(vm_reg_step_weyl()).rotate_right(13);
    let k3 = k2 ^ ctx.call_stack_key;
    ctx.call_stack_keys[slot] = k0;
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
    let k0 = ctx.call_stack_keys[slot];
    let k1 = k0.wrapping_mul(vm_reg_step_mul()).rotate_left(7);
    let k2 = k1.wrapping_add(vm_reg_step_weyl()).rotate_right(13);
    let k3 = k2 ^ ctx.call_stack_key;
    let frame = ctx.call_stack_enc[slot];
    let ret_pc = (frame.ret_pc ^ k0) as usize;
    let saved_s0 = frame.ks_s0 ^ k1;
    let saved_s1 = frame.ks_s1 ^ k2;
    let saved_prev = ((frame.prev_cipher ^ k3) & 0xFF) as u8;

    let nk = k0.rotate_right(9).wrapping_add(vm_reg_step_weyl());
    let nk1 = nk.wrapping_mul(vm_reg_step_mul()).rotate_left(7);
    let nk2 = nk1.wrapping_add(vm_reg_step_weyl()).rotate_right(13);
    let nk3 = nk2 ^ ctx.call_stack_key;
    ctx.call_stack_keys[slot] = nk;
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

fn monitored_code_targets() -> [usize; 53] {
    [
        h_verify_self as *const () as usize,
        h_assert_zero as *const () as usize,
        h_assert_zero_alt as *const () as usize,
        h_assert_nonzero as *const () as usize,
        h_assert_nonzero_alt as *const () as usize,
        h_cmpeq as *const () as usize,
        h_cmpeq_alt as *const () as usize,
        h_cmpge as *const () as usize,
        h_cmpge_alt as *const () as usize,
        h_load_input as *const () as usize,
        h_load_imm as *const () as usize,
        h_mba_add as *const () as usize,
        h_mba_add_alt as *const () as usize,
        h_mba_sub as *const () as usize,
        h_mba_xor as *const () as usize,
        h_mba_xor_alt as *const () as usize,
        h_mba_mul as *const () as usize,
        h_bit_and as *const () as usize,
        h_bit_or as *const () as usize,
        h_rotl as *const () as usize,
        h_shr as *const () as usize,
        h_select as *const () as usize,
        h_mix_sbox as *const () as usize,
        h_push as *const () as usize,
        h_pop as *const () as usize,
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
        mba_add as *const () as usize,
        mba_sub as *const () as usize,
        mba_xor as *const () as usize,
        ct_eq as *const () as usize,
        ct_ge as *const () as usize,
        ct_select as *const () as usize,
        vm_gen_mba_add as *const () as usize,
        vm_gen_mba_add_alt as *const () as usize,
        vm_gen_mba_sub as *const () as usize,
        vm_gen_mba_xor as *const () as usize,
        vm_gen_mba_xor_alt as *const () as usize,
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
                let _op = *b.get(opcode_idx)?;
                let mlen = x86_64_modrm_len(&b[opcode_idx + 1..])?;
                let imm = usize::from(map == 3);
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
        | 0x90
        | 0x98
        | 0x99
        | 0x9C
        | 0x9D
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
                0x10..=0x17
                | 0x1E
                | 0x1F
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
                | 0xB6
                | 0xB7
                | 0xBC
                | 0xBD
                | 0xBE
                | 0xBF
                | 0xC1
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
fn inspect_x64_window(w: &[u8], target: usize, code_bounds: Option<(usize, usize)>) -> u64 {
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

    let mut pos = 0usize;
    while pos < win_len {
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
            break;
        }
        if is_x64_abs_trampoline(w, pos) {
            bp_detected |= 1;
        }
        if pos + 5 < win_len && b0 == 0x68 && w[pos + 5] == 0xC3 {
            bp_detected |= 1;
        }
        if b0 == 0xC3 || b0 == 0xC2 || b0 == 0xEB {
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
            break;
        }
        match x86_64_insn_len(&w[pos..]) {
            Some(n) if n > 0 && pos + n <= win_len => pos += n,
            _ => {
                pos += 1;
                while pos < win_len {
                    if is_x64_abs_trampoline(w, pos) {
                        bp_detected |= 1;
                    }
                    if pos + 1 < win_len && w[pos] == 0xCD && w[pos + 1] == 0x03 {
                        bp_detected |= 1;
                    }
                    if pos + 5 < win_len && w[pos] == 0x68 && w[pos + 5] == 0xC3 {
                        bp_detected |= 1;
                    }
                    pos += 1;
                }
                break;
            }
        }
    }
    bp_detected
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
            Some((_, hi)) => (hi.saturating_sub(target)).min(32),
            None => target_page_rem.min(32),
        };
        if win_len == 0 {
            return if code_bounds.is_some() { 1 } else { 0 };
        }
        let w = unsafe { core::slice::from_raw_parts(target as *const u8, win_len) };
        hasher.update(w);
        inspect_x64_window(w, target, code_bounds)
    }

    #[cfg(target_arch = "aarch64")]
    {
        let mut bp_detected = 0u64;
        let page_rem = 4096usize - (addr & 0xFFF);
        let win_len = match code_bounds {
            Some((_, hi)) => (hi.saturating_sub(addr)).min(32),
            None => page_rem.min(32),
        };
        if win_len < 4 {
            return if code_bounds.is_some() { 1 } else { 0 };
        }
        let ptr = addr as *const u8;
        let w = unsafe { core::slice::from_raw_parts(ptr, win_len) };
        hasher.update(w);
        for chunk in w.chunks_exact(4) {
            let insn = u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
            if (insn & 0xFFE0_001F) == 0xD420_0000 {
                bp_detected |= 1;
            }
            if insn == 0xD65F_03C0 {
                break;
            }
        }
        bp_detected
    }

    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        let win_len = match code_bounds {
            Some((_, hi)) => (hi.saturating_sub(addr)).min(32),
            None => 32,
        };
        let ptr = addr as *const u8;
        let w = unsafe { core::slice::from_raw_parts(ptr, win_len) };
        hasher.update(w);
        0
    }
}

fn compute_handler_baseline_and_scan(code_bounds: Option<(usize, usize)>) -> ([u8; 32], u64) {
    let bkey = vm_baseline_key();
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
    let ok = mba_opaque_true(ctx.get_reg(r));
    let failed = ct_eq(ok, 1) ^ 1;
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

    ctx.trace.update(&ctx.tweak_s0.to_le_bytes());
    ctx.trace.update(&ctx.tweak_s1.to_le_bytes());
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
fn slot_ptr_salt(slot: usize) -> usize {
    slot.wrapping_mul(vm_slot_salt_mul()) ^ vm_ptr_mask()
}

#[inline(always)]
fn mask_handler(f: HandlerFn, slot: usize, runtime_mask: usize) -> usize {
    (f as usize) ^ runtime_mask ^ slot_ptr_salt(slot)
}

#[inline(always)]
unsafe fn unmask_handler(encoded: usize, slot: usize, runtime_mask: usize) -> HandlerFn {
    let raw = encoded ^ runtime_mask ^ slot_ptr_salt(slot);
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
        ^ rand_word.wrapping_mul(vm_slot_salt_mul())
        ^ (tsc as usize).rotate_right(7)
        ^ vm_ptr_mask())
        | 1
}

fn handler_entry(index: usize) -> (u8, HandlerFn) {
    match index {
        0 => (op_nop_noise(), h_nop_noise),
        1 => (op_load_imm(), h_load_imm),
        2 => (op_load_input(), h_load_input),
        3 => (op_mba_add(), h_mba_add),
        4 => (op_mba_sub(), h_mba_sub),
        5 => (op_mba_xor(), h_mba_xor),
        6 => (op_rotl(), h_rotl),
        7 => (op_cmpeq(), h_cmpeq),
        8 => (op_cmpge(), h_cmpge),
        9 => (op_fold_trace(), h_fold_trace),
        10 => (op_assert_zero(), h_assert_zero),
        11 => (op_assert_nonzero(), h_assert_nonzero),
        12 => (op_select(), h_select),
        13 => (op_mix_sbox(), h_mix_sbox),
        14 => (op_push(), h_push),
        15 => (op_pop(), h_pop),
        16 => (op_verify_self(), h_verify_self),
        17 => (op_opaque_guard(), h_opaque_guard),
        18 => (op_finalize_proof(), h_finalize_proof),
        19 => (op_halt(), h_halt),
        20 => (op_mba_add_b(), h_mba_add_alt),
        21 => (op_mba_xor_b(), h_mba_xor_alt),
        22 => (op_cmpeq_b(), h_cmpeq_alt),
        23 => (op_cmpge_b(), h_cmpge_alt),
        24 => (op_assert_zero_b(), h_assert_zero_alt),
        25 => (op_assert_nonzero_b(), h_assert_nonzero_alt),
        26 => (op_block_sync(), h_block_sync),
        27 => (op_jmp(), h_jmp),
        28 => (op_jz(), h_jz),
        29 => (op_jnz(), h_jnz),
        30 => (op_call(), h_call),
        31 => (op_ret(), h_ret),
        32 => (op_mba_mul(), h_mba_mul),
        33 => (op_bit_and(), h_bit_and),
        34 => (op_bit_or(), h_bit_or),
        35 => (op_shr(), h_shr),
        36 => (op_trap(), h_trap_poison),
        37 => (op_opaque_skip(), h_opaque_skip),
        _ => (0, h_trap_poison),
    }
}

fn build_masked_dispatch_table(runtime_mask: usize) -> [usize; 256] {
    let mut tbl = [0usize; 256];
    for (slot, entry) in tbl.iter_mut().enumerate() {
        *entry = mask_handler(h_trap_poison, slot, runtime_mask);
    }
    let dxor = vm_dispatch_xor();
    for i in 0..VM_OP_COUNT {
        let idx = vm_dispatch_init_order(i);
        let (op, f) = handler_entry(idx);
        let slot = (op ^ dxor) as usize;
        tbl[slot] = mask_handler(f, slot, runtime_mask);
    }
    tbl
}

pub struct KiwiVm {
    dispatch_masked: [usize; 256],
    runtime_ptr_mask: usize,
    config: VmConfig,
    handler_baseline: [u8; 32],
    initial_bp_detected: u64,
}

impl Drop for KiwiVm {
    fn drop(&mut self) {
        self.dispatch_masked.zeroize();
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
        Self {
            dispatch_masked: build_masked_dispatch_table(runtime_ptr_mask),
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

    #[inline(never)]
    fn execute_internal(
        &mut self,
        prog: &CompiledProgram,
        inputs: &[u64],
        exec_ctx: &ExecutionContext<'_>,
        strict_inputs: bool,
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

        let trace_key = vm_trace_key();
        let mut trace = blake3::Hasher::new_keyed(&trace_key);
        trace.update(&vm_trace_salt().to_le_bytes());
        trace.update(&prog.stream_nonce.to_le_bytes());
        trace.update(&program_digest);
        trace.update(&ctx_tweak);
        trace.update(&mac_xor_bytes);

        let ctx_lo = u64::from_le_bytes(ctx_tweak[0..8].try_into().unwrap());
        let ctx_hi = u64::from_le_bytes(ctx_tweak[8..16].try_into().unwrap());

        let mut reg_keys = [0u64; 16];
        let mut reg_mul = [1u64; 16];
        let mut reg_inv = [1u64; 16];
        let mut reg_add = [0u64; 16];
        let mut regs_enc = [0u64; 16];
        let step_mul = vm_reg_step_mul();
        let step_weyl = vm_reg_step_weyl();
        let mut k_seed = vm_reg_file_seed()
            ^ prog.stream_nonce
            ^ (self.runtime_ptr_mask as u64)
            ^ ctx_lo
            ^ ctx_hi.rotate_left(17);
        for i in 0..16 {
            k_seed = k_seed.wrapping_mul(step_mul).wrapping_add(step_weyl);
            let k = k_seed;
            k_seed = k_seed.wrapping_mul(step_mul).wrapping_add(step_weyl);
            let a = k_seed;
            k_seed = k_seed.wrapping_mul(step_mul).wrapping_add(step_weyl);
            let m = k_seed | 1;
            let inv = mod_inv_u64_runtime(m);
            reg_keys[i] = k;
            reg_add[i] = a;
            reg_mul[i] = m;
            reg_inv[i] = inv;
            regs_enc[i] = a ^ k;
        }

        let stack_key = k_seed.rotate_left(VM_IV_ROT) ^ vm_trace_salt();
        let mut stack_slot_keys = [0u64; 32];
        let mut stack_enc = [0u64; 32];
        let mut sk = stack_key;
        for i in 0..32 {
            sk = sk.wrapping_mul(step_mul).wrapping_add(step_weyl);
            stack_slot_keys[i] = sk;
            stack_enc[i] = sk;
        }

        let call_stack_key = sk.rotate_right(13) ^ vm_mba_mask_a();
        let mut call_stack_keys = [0u64; 16];
        let mut call_stack_enc = [CallFrameEnc::default(); 16];
        let mut ck = call_stack_key;
        for i in 0..16 {
            ck = ck.wrapping_mul(step_mul).wrapping_add(step_weyl);
            let ck1 = ck.wrapping_mul(step_mul).rotate_left(7);
            let ck2 = ck1.wrapping_add(step_weyl).rotate_right(13);
            let ck3 = ck2 ^ call_stack_key;
            call_stack_keys[i] = ck;
            call_stack_enc[i] = CallFrameEnc {
                ret_pc: ck,
                ks_s0: ck1,
                ks_s1: ck2,
                prev_cipher: ck3,
            };
        }

        let ks_s0 = (vm_keystream_iv0() ^ prog.stream_nonce.rotate_left(VM_IV_ROT)) ^ mac_xor_lo;
        let ks_s1 = (vm_keystream_iv1() ^ prog.stream_nonce.rotate_right(VM_IV_ROT1)) ^ mac_xor_hi;
        let tweak_s0 = vm_keystream_iv0() ^ ctx_lo ^ prog.stream_nonce;
        let tweak_s1 = vm_keystream_iv1() ^ ctx_hi ^ VM_BUILD_ID;

        let mut ctx = VmCtx {
            regs_enc,
            reg_keys,
            reg_mul,
            reg_inv,
            reg_add,
            stack_enc,
            stack_slot_keys,
            stack_key,
            sp: 0,
            call_stack_enc,
            call_stack_keys,
            call_stack_key,
            csp: 0,
            poison_sticky: 0,
            poison_mix: 0,
            pc: 0,
            ks_s0,
            ks_s1,
            prev_cipher: (VM_BUILD_ID & 0xFF) as u8,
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
            start_cycles: read_cycle_counter(),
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
        let dxor = vm_dispatch_xor();

        while !ctx.halted && ctx.pc < ctx.ciphertext.len() {
            steps += 1;
            if steps > max_steps {
                return Err(VmError::StepLimitExceeded);
            }
            if (steps & 7) == 0 {
                ctx.check_cycle_budget();
            }
            if mac_recheck_interval > 0 && steps >= next_mac_recheck {
                next_mac_recheck = steps.saturating_add(mac_recheck_interval);
                let live_mac = compute_program_mac(VM_BUILD_ID, ctx.stream_nonce, ctx.ciphertext);
                let live_diff = ct_bytes32_diff(&live_mac, &ctx.prog_mac);
                let live_tag =
                    (vm_trace_salt() ^ (steps as u64).wrapping_mul(vm_reg_step_weyl())) | 1;
                ctx.record_poison(live_diff, live_tag);
            }
            let op_pc = ctx.pc as u64;
            let op = ctx.read_byte()?;
            let _ = advance_keystream(&mut ctx.tweak_s0, &mut ctx.tweak_s1, op_pc, op);
            ctx.trace.update(&[op]);
            ctx.trace.update(&op_pc.to_le_bytes());

            let slot = (op ^ dxor) as usize;
            let encoded = core::hint::black_box(self.dispatch_masked[slot]);
            let handler = unsafe { unmask_handler(encoded, slot, self.runtime_ptr_mask) };
            handler(&mut ctx)?;
        }

        if !ctx.clean_halt {
            let eof_tag = (vm_trace_salt() ^ (ctx.pc as u64).rotate_left(15) ^ ctx.exec_ops) | 1;
            ctx.record_poison(1, eof_tag);
        }

        let mut key = ctx.finalized_key.ok_or(VmError::MissingProof)?;
        let final_poison = ctx.finalize_poison_word();
        if final_poison != ctx.finalized_poison {
            let tkey = vm_trace_key();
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

        let dual_key = vm_dual_key();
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
            if_true: $t,
            if_false: $f,
        });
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
        $ops.push($crate::compiler::IrOp::Jmp($id));
    };
    ($ops:ident; jz($reg:expr, $id:expr)) => {
        $ops.push($crate::compiler::IrOp::Jz {
            reg: $reg,
            label: $id,
        });
    };
    ($ops:ident; jnz($reg:expr, $id:expr)) => {
        $ops.push($crate::compiler::IrOp::Jnz {
            reg: $reg,
            label: $id,
        });
    };
    ($ops:ident; call($id:expr)) => {
        $ops.push($crate::compiler::IrOp::Call($id));
    };
    ($ops:ident; ret) => {
        $ops.push($crate::compiler::IrOp::Ret);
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
    fn inspect_x64_window_handles_pic_tailcall_and_short_page_tail() {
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
    }
}
