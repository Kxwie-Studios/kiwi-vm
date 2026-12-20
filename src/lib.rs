pub mod compiler;
pub mod mba;
pub mod policy;

#[allow(dead_code)]
pub(crate) mod generated {
    include!(concat!(env!("OUT_DIR"), "/generated_vm.rs"));
}

use crate::compiler::{advance_keystream, compute_program_mac, CompiledProgram};
use crate::generated::*;
use crate::mba::{ct_eq, ct_ge, ct_select, mba_add, mba_opaque_true, mba_sub, mba_xor};
use thiserror::Error;
use zeroize::{Zeroize, ZeroizeOnDrop};

#[derive(Debug, Error)]
pub enum VmError {
    #[error("bytecode authentication failed")]
    InvalidMac,
    #[error("build identifier mismatch")]
    BuildMismatch,
    #[error("unexpected end of bytecode stream")]
    TruncatedBytecode,
    #[error("virtual stack overflow or underflow")]
    StackFault,
    #[error("execution step limit exceeded")]
    StepLimitExceeded,
    #[error("program halted without finalizing proof")]
    MissingProof,
}

#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct ExecutionProof {
    pub key: [u8; 32],
    pub invariant_poison_accumulator: u64,
}

impl ExecutionProof {
    pub fn is_clean(&self) -> bool {
        self.invariant_poison_accumulator == 0
    }

    pub fn poison_diffusion_key(&self) -> [u8; 32] {
        let tag = vm_tag_poison();
        let mut h = blake3::Hasher::new();
        h.update(&*tag);
        h.update(&self.key);
        h.update(&self.invariant_poison_accumulator.to_le_bytes());
        let raw = *h.finalize().as_bytes();
        let is_zero = ct_eq(self.invariant_poison_accumulator, 0);
        let byte_mask = (is_zero.wrapping_sub(1) & 0xFF) as u8;
        let mut out = [0u8; 32];
        for (o, &r) in out.iter_mut().zip(raw.iter()) {
            *o = r & byte_mask;
        }
        out
    }

    pub fn challenge_commitment(&self, challenge_nonce: u64, binding_id: &str) -> String {
        let tag = vm_tag_commit();
        let diff = self.poison_diffusion_key();
        let mut h = blake3::Hasher::new();
        h.update(&*tag);
        h.update(&self.key);
        h.update(&challenge_nonce.to_le_bytes());
        h.update(binding_id.as_bytes());
        h.update(&diff);
        h.finalize().to_hex().to_string()
    }
}

struct VmCtx<'a> {
    regs_enc: [u64; 16],
    reg_keys: [u64; 16],
    stack_enc: [u64; 32],
    stack_key: u64,
    sp: usize,
    poison: u64,
    pc: usize,
    ks_state: u64,
    prev_cipher: u8,
    stream_nonce: u64,
    ciphertext: &'a [u8],
    inputs: &'a [u64],
    trace: blake3::Hasher,
    finalized_key: Option<[u8; 32]>,
    exec_ops: u64,
    halted: bool,
}

impl<'a> Drop for VmCtx<'a> {
    fn drop(&mut self) {
        self.regs_enc.zeroize();
        self.reg_keys.zeroize();
        self.stack_enc.zeroize();
        self.stack_key.zeroize();
        self.poison.zeroize();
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
        core::hint::black_box(self.regs_enc[i] ^ self.reg_keys[i])
    }

    #[inline(always)]
    fn set_reg(&mut self, logical: u8, val: u64) {
        let i = Self::r_idx(logical);
        let next_k = self.reg_keys[i]
            .rotate_left(VM_REG_STEP_ROT)
            .wrapping_add(vm_reg_step_weyl() ^ (self.pc as u64));
        self.reg_keys[i] = next_k;
        self.regs_enc[i] = core::hint::black_box(val ^ next_k);
    }

    #[inline(always)]
    fn read_byte(&mut self) -> Result<u8, VmError> {
        let c = *self.ciphertext.get(self.pc).ok_or(VmError::TruncatedBytecode)?;
        let ks = advance_keystream(&mut self.ks_state, self.pc as u64, self.prev_cipher);
        self.prev_cipher = c;
        self.pc += 1;
        Ok(c ^ ks)
    }

    #[inline(always)]
    fn read_reg(&mut self) -> Result<u8, VmError> {
        let pos = self.pc as u8;
        let raw = self.read_byte()?;
        Ok((raw ^ (pos.wrapping_mul(VM_REG_OP_MASK_SALT) & 0x0F)) & 0x0F)
    }

    #[inline(always)]
    fn read_u64(&mut self) -> Result<u64, VmError> {
        let mut buf = [0u8; 8];
        for slot in &mut buf {
            *slot = self.read_byte()?;
        }
        Ok(u64::from_le_bytes(buf))
    }
}

type HandlerFn = fn(&mut VmCtx<'_>) -> Result<(), VmError>;

fn h_trap_poison(ctx: &mut VmCtx<'_>) -> Result<(), VmError> {
    let tag = vm_trace_salt() ^ (ctx.pc as u64).wrapping_mul(vm_reg_step_weyl()) | 1;
    ctx.poison = mba_xor(ctx.poison, tag);
    ctx.trace.update(&tag.to_le_bytes());
    ctx.halted = true;
    Ok(())
}

fn h_nop_noise(ctx: &mut VmCtx<'_>) -> Result<(), VmError> {
    let noise = ctx.read_u64()?;
    core::hint::black_box(noise);
    Ok(())
}

fn h_load_imm(ctx: &mut VmCtx<'_>) -> Result<(), VmError> {
    let dst = ctx.read_reg()?;
    let masked = ctx.read_u64()?;
    let val = masked ^ vm_imm_xor_mask() ^ ctx.stream_nonce.rotate_left(VM_IMM_ROT);
    ctx.set_reg(dst, val);
    Ok(())
}

fn h_load_input(ctx: &mut VmCtx<'_>) -> Result<(), VmError> {
    let dst = ctx.read_reg()?;
    let slot = ctx.read_byte()? as usize;
    let val = ctx.inputs.get(slot).copied().unwrap_or(0);
    ctx.set_reg(dst, val);
    Ok(())
}

fn h_mba_add(ctx: &mut VmCtx<'_>) -> Result<(), VmError> {
    let d = ctx.read_reg()?;
    let l = ctx.read_reg()?;
    let r = ctx.read_reg()?;
    let out = mba_add(ctx.get_reg(l), ctx.get_reg(r));
    ctx.set_reg(d, out);
    Ok(())
}

#[inline(never)]
fn h_mba_add_alt(ctx: &mut VmCtx<'_>) -> Result<(), VmError> {
    let d = ctx.read_reg()?;
    let l = ctx.read_reg()?;
    let r = ctx.read_reg()?;
    let a = core::hint::black_box(ctx.get_reg(l));
    let b = core::hint::black_box(ctx.get_reg(r));
    let out = (a | b).wrapping_add(a & b);
    ctx.set_reg(d, out);
    Ok(())
}

fn h_mba_sub(ctx: &mut VmCtx<'_>) -> Result<(), VmError> {
    let d = ctx.read_reg()?;
    let l = ctx.read_reg()?;
    let r = ctx.read_reg()?;
    let out = mba_sub(ctx.get_reg(l), ctx.get_reg(r));
    ctx.set_reg(d, out);
    Ok(())
}

fn h_mba_xor(ctx: &mut VmCtx<'_>) -> Result<(), VmError> {
    let d = ctx.read_reg()?;
    let l = ctx.read_reg()?;
    let r = ctx.read_reg()?;
    let out = mba_xor(ctx.get_reg(l), ctx.get_reg(r));
    ctx.set_reg(d, out);
    Ok(())
}

#[inline(never)]
fn h_mba_xor_alt(ctx: &mut VmCtx<'_>) -> Result<(), VmError> {
    let d = ctx.read_reg()?;
    let l = ctx.read_reg()?;
    let r = ctx.read_reg()?;
    let a = core::hint::black_box(ctx.get_reg(l));
    let b = core::hint::black_box(ctx.get_reg(r));
    let out = (a | b).wrapping_sub(a & b);
    ctx.set_reg(d, out);
    Ok(())
}

fn h_rotl(ctx: &mut VmCtx<'_>) -> Result<(), VmError> {
    let d = ctx.read_reg()?;
    let s = ctx.read_reg()?;
    let bits = (ctx.read_byte()? & 63) as u32;
    let out = ctx.get_reg(s).rotate_left(bits);
    ctx.set_reg(d, out);
    Ok(())
}

fn h_cmpeq(ctx: &mut VmCtx<'_>) -> Result<(), VmError> {
    let d = ctx.read_reg()?;
    let l = ctx.read_reg()?;
    let r = ctx.read_reg()?;
    let out = ct_eq(ctx.get_reg(l), ctx.get_reg(r));
    ctx.set_reg(d, out);
    Ok(())
}

#[inline(never)]
fn h_cmpeq_alt(ctx: &mut VmCtx<'_>) -> Result<(), VmError> {
    let d = ctx.read_reg()?;
    let l = ctx.read_reg()?;
    let r = ctx.read_reg()?;
    let diff = mba_xor(ctx.get_reg(l), ctx.get_reg(r));
    let nonzero = ((diff | diff.wrapping_neg()) >> 63) & 1;
    ctx.set_reg(d, core::hint::black_box(nonzero ^ 1));
    Ok(())
}

fn h_cmpge(ctx: &mut VmCtx<'_>) -> Result<(), VmError> {
    let d = ctx.read_reg()?;
    let l = ctx.read_reg()?;
    let r = ctx.read_reg()?;
    let out = ct_ge(ctx.get_reg(l), ctx.get_reg(r));
    ctx.set_reg(d, out);
    Ok(())
}

#[inline(never)]
fn h_cmpge_alt(ctx: &mut VmCtx<'_>) -> Result<(), VmError> {
    let d = ctx.read_reg()?;
    let l = ctx.read_reg()?;
    let r = ctx.read_reg()?;
    let a = core::hint::black_box(ctx.get_reg(l));
    let b = core::hint::black_box(ctx.get_reg(r));
    let (_, borrow) = a.overflowing_sub(b);
    ctx.set_reg(d, u64::from(!borrow));
    Ok(())
}

fn h_fold_trace(ctx: &mut VmCtx<'_>) -> Result<(), VmError> {
    let r = ctx.read_reg()?;
    let v = ctx.get_reg(r);
    ctx.trace.update(&v.to_le_bytes());
    Ok(())
}

fn h_assert_zero(ctx: &mut VmCtx<'_>) -> Result<(), VmError> {
    let r = ctx.read_reg()?;
    let tag = ctx.read_u64()? ^ vm_imm_xor_mask();
    let failed = ct_eq(ctx.get_reg(r), 0) ^ 1;
    let delta = ct_select(failed, tag, 0);
    ctx.poison = mba_xor(ctx.poison, delta);
    ctx.trace.update(&delta.to_le_bytes());
    Ok(())
}

#[inline(never)]
fn h_assert_zero_alt(ctx: &mut VmCtx<'_>) -> Result<(), VmError> {
    let r = ctx.read_reg()?;
    let tag = ctx.read_u64()? ^ vm_imm_xor_mask();
    let v = core::hint::black_box(ctx.get_reg(r));
    let nz = ((v | v.wrapping_neg()) >> 63) & 1;
    let mask = 0u64.wrapping_sub(nz);
    let delta = tag & mask;
    ctx.poison = (ctx.poison | delta).wrapping_sub(ctx.poison & delta);
    ctx.trace.update(&delta.to_le_bytes());
    Ok(())
}

fn h_assert_nonzero(ctx: &mut VmCtx<'_>) -> Result<(), VmError> {
    let r = ctx.read_reg()?;
    let tag = ctx.read_u64()? ^ vm_imm_xor_mask();
    let failed = ct_eq(ctx.get_reg(r), 0);
    let delta = ct_select(failed, tag, 0);
    ctx.poison = mba_xor(ctx.poison, delta);
    ctx.trace.update(&delta.to_le_bytes());
    Ok(())
}

#[inline(never)]
fn h_assert_nonzero_alt(ctx: &mut VmCtx<'_>) -> Result<(), VmError> {
    let r = ctx.read_reg()?;
    let tag = ctx.read_u64()? ^ vm_imm_xor_mask();
    let v = core::hint::black_box(ctx.get_reg(r));
    let is_zero = (((v | v.wrapping_neg()) >> 63) & 1) ^ 1;
    let mask = 0u64.wrapping_sub(is_zero);
    let delta = tag & mask;
    ctx.poison = (ctx.poison | delta).wrapping_sub(ctx.poison & delta);
    ctx.trace.update(&delta.to_le_bytes());
    Ok(())
}

fn h_select(ctx: &mut VmCtx<'_>) -> Result<(), VmError> {
    let d = ctx.read_reg()?;
    let c = ctx.read_reg()?;
    let a = ctx.read_reg()?;
    let b = ctx.read_reg()?;
    let out = ct_select(ctx.get_reg(c), ctx.get_reg(a), ctx.get_reg(b));
    ctx.set_reg(d, out);
    Ok(())
}

fn h_mix_sbox(ctx: &mut VmCtx<'_>) -> Result<(), VmError> {
    let d = ctx.read_reg()?;
    let s = ctx.read_reg()?;
    let mut bytes = ctx.get_reg(s).to_le_bytes();
    for b in &mut bytes {
        *b = vm_sbox_lookup(*b);
    }
    ctx.set_reg(d, u64::from_le_bytes(bytes));
    Ok(())
}

fn h_push(ctx: &mut VmCtx<'_>) -> Result<(), VmError> {
    let s = ctx.read_reg()?;
    if ctx.sp >= ctx.stack_enc.len() {
        return Err(VmError::StackFault);
    }
    let v = ctx.get_reg(s);
    ctx.stack_enc[ctx.sp] = v ^ ctx.stack_key.rotate_left((ctx.sp as u32) & 31);
    ctx.sp += 1;
    Ok(())
}

fn h_pop(ctx: &mut VmCtx<'_>) -> Result<(), VmError> {
    let d = ctx.read_reg()?;
    if ctx.sp == 0 {
        return Err(VmError::StackFault);
    }
    ctx.sp -= 1;
    let v = ctx.stack_enc[ctx.sp] ^ ctx.stack_key.rotate_left((ctx.sp as u32) & 31);
    ctx.stack_enc[ctx.sp] = 0;
    ctx.set_reg(d, v);
    Ok(())
}

fn h_verify_self(ctx: &mut VmCtx<'_>) -> Result<(), VmError> {
    let self_hash = blake3::hash(ctx.ciphertext);
    ctx.trace.update(self_hash.as_bytes());

    #[cfg(target_arch = "x86_64")]
    {
        let critical_handlers: [usize; 12] = [
            h_assert_zero as *const () as usize,
            h_assert_zero_alt as *const () as usize,
            h_assert_nonzero as *const () as usize,
            h_assert_nonzero_alt as *const () as usize,
            h_cmpeq as *const () as usize,
            h_cmpeq_alt as *const () as usize,
            h_cmpge as *const () as usize,
            h_cmpge_alt as *const () as usize,
            h_load_input as *const () as usize,
            h_opaque_guard as *const () as usize,
            h_finalize_proof as *const () as usize,
            h_trap_poison as *const () as usize,
        ];
        let mut bp_detected = 0u64;
        for addr in critical_handlers {
            let ptr = addr as *const u8;
            let slice = unsafe { core::slice::from_raw_parts(ptr, 8) };
            ctx.trace.update(slice);
            let b0 = slice[0];
            let b1 = slice[1];
            let far_rel32_jmp = b0 == 0xE9
                && (i32::from_le_bytes([slice[1], slice[2], slice[3], slice[4]]) as isize)
                    .unsigned_abs()
                    > 32 * 1024 * 1024;
            if b0 == 0xCC || (b0 == 0xFF && b1 == 0x25) || far_rel32_jmp {
                bp_detected |= 1;
            }
        }
        let bp_delta = ct_select(bp_detected, vm_trace_salt() | 1, 0);
        ctx.poison = mba_xor(ctx.poison, bp_delta);
    }
    Ok(())
}

fn h_opaque_guard(ctx: &mut VmCtx<'_>) -> Result<(), VmError> {
    let r = ctx.read_reg()?;
    let ok = mba_opaque_true(ctx.get_reg(r));
    let delta = ct_select(ct_eq(ok, 1), 0, vm_mba_mask_c() | 1);
    ctx.poison = mba_xor(ctx.poison, delta);
    ctx.trace.update(&ok.to_le_bytes());
    Ok(())
}

fn h_finalize_proof(ctx: &mut VmCtx<'_>) -> Result<(), VmError> {
    let expected_ops = ctx.read_u64()? ^ vm_imm_xor_mask();
    ctx.trace.update(&ctx.exec_ops.to_le_bytes());
    let enough_ops = ct_ge(ctx.exec_ops, expected_ops);
    let skip_delta = ct_select(enough_ops, 0, vm_reg_step_weyl() | 1);
    ctx.poison = mba_xor(ctx.poison, skip_delta);
    ctx.trace.update(&ctx.poison.to_le_bytes());
    ctx.finalized_key = Some(*ctx.trace.finalize().as_bytes());
    Ok(())
}

fn h_halt(ctx: &mut VmCtx<'_>) -> Result<(), VmError> {
    ctx.halted = true;
    Ok(())
}

#[inline(always)]
fn slot_ptr_salt(slot: usize) -> usize {
    slot.wrapping_mul(VM_SLOT_SALT_MUL) ^ VM_PTR_MASK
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
    let stack_addr = (&0u8 as *const u8) as usize;
    #[cfg(target_arch = "x86_64")]
    let tsc = unsafe { core::arch::x86_64::_rdtsc() as usize };
    #[cfg(not(target_arch = "x86_64"))]
    let tsc = vm_reg_step_mul() as usize;
    (stack_addr.rotate_left(13) ^ tsc.wrapping_mul(VM_SLOT_SALT_MUL) ^ VM_PTR_MASK) | 1
}

fn handler_entry(index: usize) -> (u8, HandlerFn) {
    match index {
        0 => (OP_NOP_NOISE, h_nop_noise),
        1 => (OP_LOAD_IMM, h_load_imm),
        2 => (OP_LOAD_INPUT, h_load_input),
        3 => (OP_MBA_ADD, h_mba_add),
        4 => (OP_MBA_SUB, h_mba_sub),
        5 => (OP_MBA_XOR, h_mba_xor),
        6 => (OP_ROTL, h_rotl),
        7 => (OP_CMPEQ, h_cmpeq),
        8 => (OP_CMPGE, h_cmpge),
        9 => (OP_FOLD_TRACE, h_fold_trace),
        10 => (OP_ASSERT_ZERO, h_assert_zero),
        11 => (OP_ASSERT_NONZERO, h_assert_nonzero),
        12 => (OP_SELECT, h_select),
        13 => (OP_MIX_SBOX, h_mix_sbox),
        14 => (OP_PUSH, h_push),
        15 => (OP_POP, h_pop),
        16 => (OP_VERIFY_SELF, h_verify_self),
        17 => (OP_OPAQUE_GUARD, h_opaque_guard),
        18 => (OP_FINALIZE_PROOF, h_finalize_proof),
        19 => (OP_HALT, h_halt),
        20 => (OP_MBA_ADD_B, h_mba_add_alt),
        21 => (OP_MBA_XOR_B, h_mba_xor_alt),
        22 => (OP_CMPEQ_B, h_cmpeq_alt),
        23 => (OP_CMPGE_B, h_cmpge_alt),
        24 => (OP_ASSERT_ZERO_B, h_assert_zero_alt),
        25 => (OP_ASSERT_NONZERO_B, h_assert_nonzero_alt),
        _ => (0, h_trap_poison),
    }
}

fn build_masked_dispatch_table(runtime_mask: usize) -> [usize; 256] {
    let mut tbl = [0usize; 256];
    for (slot, entry) in tbl.iter_mut().enumerate() {
        *entry = mask_handler(h_trap_poison, slot, runtime_mask);
    }
    for &idx in &VM_DISPATCH_INIT_ORDER {
        let (op, f) = handler_entry(idx);
        let slot = (op ^ VM_DISPATCH_XOR) as usize;
        tbl[slot] = mask_handler(f, slot, runtime_mask);
    }
    tbl
}

pub struct KiwiVm {
    dispatch_masked: [usize; 256],
    runtime_ptr_mask: usize,
}

impl Drop for KiwiVm {
    fn drop(&mut self) {
        self.dispatch_masked.zeroize();
        self.runtime_ptr_mask.zeroize();
    }
}

impl KiwiVm {
    pub fn new() -> Self {
        let runtime_ptr_mask = generate_runtime_ptr_mask();
        Self {
            dispatch_masked: build_masked_dispatch_table(runtime_ptr_mask),
            runtime_ptr_mask,
        }
    }

    pub fn build_id(&self) -> u64 {
        VM_BUILD_ID
    }

    pub fn execute(
        &mut self,
        prog: &CompiledProgram,
        inputs: &[u64],
    ) -> Result<ExecutionProof, VmError> {
        if prog.build_id != VM_BUILD_ID {
            return Err(VmError::BuildMismatch);
        }

        let expected_mac = compute_program_mac(prog.build_id, prog.stream_nonce, &prog.ciphertext);
        let mut mac_diff = 0u8;
        for (&a, &b) in expected_mac.iter().zip(prog.mac.iter()) {
            mac_diff |= a ^ b;
        }
        if mac_diff != 0 {
            return Err(VmError::InvalidMac);
        }

        let trace_tag = vm_tag_trace();
        let mut trace = blake3::Hasher::new();
        trace.update(&*trace_tag);
        trace.update(&vm_trace_salt().to_le_bytes());
        trace.update(&prog.stream_nonce.to_le_bytes());

        let mut reg_keys = [0u64; 16];
        let mut regs_enc = [0u64; 16];
        let step_mul = vm_reg_step_mul();
        let step_weyl = vm_reg_step_weyl();
        let mut k_seed = vm_reg_file_seed() ^ prog.stream_nonce ^ (self.runtime_ptr_mask as u64);
        for i in 0..16 {
            k_seed = k_seed.wrapping_mul(step_mul).wrapping_add(step_weyl);
            reg_keys[i] = k_seed;
            regs_enc[i] = k_seed;
        }
        let stack_key = k_seed.rotate_left(VM_IV_ROT) ^ vm_trace_salt();

        let mut ctx = VmCtx {
            regs_enc,
            reg_keys,
            stack_enc: [0u64; 32],
            stack_key,
            sp: 0,
            poison: 0,
            pc: 0,
            ks_state: vm_keystream_iv() ^ prog.stream_nonce.rotate_left(VM_IV_ROT),
            prev_cipher: (VM_BUILD_ID & 0xFF) as u8,
            stream_nonce: prog.stream_nonce,
            ciphertext: &prog.ciphertext,
            inputs,
            trace,
            finalized_key: None,
            exec_ops: 0,
            halted: false,
        };

        let mut steps = 0usize;
        const MAX_STEPS: usize = 8192;

        while !ctx.halted && ctx.pc < ctx.ciphertext.len() {
            steps += 1;
            if steps > MAX_STEPS {
                return Err(VmError::StepLimitExceeded);
            }
            let op_pc = ctx.pc as u64;
            let op = ctx.read_byte()?;
            if op != OP_NOP_NOISE {
                ctx.exec_ops = ctx.exec_ops.wrapping_add(1);
            }
            ctx.trace.update(&[op]);
            ctx.trace.update(&op_pc.to_le_bytes());

            let slot = (op ^ VM_DISPATCH_XOR) as usize;
            let encoded = core::hint::black_box(self.dispatch_masked[slot]);
            let handler = unsafe { unmask_handler(encoded, slot, self.runtime_ptr_mask) };
            handler(&mut ctx)?;
        }

        let key = ctx.finalized_key.ok_or(VmError::MissingProof)?;
        Ok(ExecutionProof {
            key,
            invariant_poison_accumulator: ctx.poison,
        })
    }

    pub fn execute_dual(
        &mut self,
        prog_a: &CompiledProgram,
        prog_b: &CompiledProgram,
        inputs: &[u64],
    ) -> Result<ExecutionProof, VmError> {
        let pa = self.execute(prog_a, inputs)?;
        let pb = self.execute(prog_b, inputs)?;
        let dual_tag = vm_tag_dual();
        let mut h = blake3::Hasher::new();
        h.update(&*dual_tag);
        h.update(&pa.key);
        h.update(&pb.key);
        let combined_poison = pa.invariant_poison_accumulator | pb.invariant_poison_accumulator;
        h.update(&combined_poison.to_le_bytes());
        Ok(ExecutionProof {
            key: *h.finalize().as_bytes(),
            invariant_poison_accumulator: combined_poison,
        })
    }
}

impl Default for KiwiVm {
    fn default() -> Self {
        Self::new()
    }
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
    ) -> [u64; 10] {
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
        ]
    }

    #[test]
    fn clean_execution_is_deterministic_and_clean() {
        let prog = build_entitlement_policy(0x5555_AAAA_1234_9876);
        let inputs = sample_inputs(1, 1, 0, 0x1111, 0x1111, 1_700_000_000, 1_700_000_900);

        let p1 = KiwiVm::new().execute(&prog, &inputs).unwrap();
        let p2 = KiwiVm::new().execute(&prog, &inputs).unwrap();

        assert!(p1.is_clean());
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
            1, 1, 0, 0x1111, 0x2222, 0x1111, 0x2222, 1_700_000_000, 1_700_000_900, 0x999,
            0xAAAA, 0xBBBB, 0xAAAA, 0xBBBB,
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
            1, 1, 0, 0x1111, 0x2222, 0x1111, 0x2222, 1_700_000_000, 1_700_000_900, 0x777,
            0xAAAA, 0xBBBB, 0xAAAA, 0xBBBB,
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
        assert_ne!(ok.key, bad.key);
    }
}
