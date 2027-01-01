use crate::compiler::{try_compile, CompileError, CompiledProgram, IrOp};
use crate::{ExecutionContext, ExecutionProof};
use std::collections::BTreeMap;
use thiserror::Error;
use zeroize::{Zeroize, Zeroizing};

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum FrontendError {
    #[error("undefined variable '{0}'")]
    UndefinedVar(String),
    #[error("duplicate variable '{0}'")]
    DuplicateVar(String),
    #[error("register/vram spill capacity exceeded")]
    SpillOverflow,
    #[error("invalid shift amount {0}")]
    InvalidShift(u8),
    #[error("empty policy body")]
    EmptyBody,
    #[error("compiler error: {0}")]
    Compile(#[from] CompileError),
}

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum SealError {
    #[error("sealed payload authentication failed")]
    InvalidTag,
    #[error("truncated sealed payload")]
    Truncated,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VarId(usize);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Storage {
    Reg(u8),
    Vram(u64),
}

pub struct PolicyBuilder {
    ops: Vec<IrOp>,
    vars: Vec<Storage>,
    names: BTreeMap<String, VarId>,
    next_reg: u8,
    next_vram: u64,
    next_label: u32,
}

impl Default for PolicyBuilder {
    fn default() -> Self {
        Self::new()
    }
}

impl PolicyBuilder {
    const MAX_USER_REGS: u8 = 12;
    const SCRATCH_A: u8 = 12;
    const SCRATCH_B: u8 = 13;
    const SCRATCH_C: u8 = 14;
    const SCRATCH_ADDR: u8 = 15;
    const MAX_VRAM_SLOTS: u64 = 64;

    pub fn new() -> Self {
        Self {
            ops: Vec::new(),
            vars: Vec::new(),
            names: BTreeMap::new(),
            next_reg: 0,
            next_vram: 0,
            next_label: 1,
        }
    }

    fn alloc_storage(&mut self) -> Result<Storage, FrontendError> {
        if self.next_reg < Self::MAX_USER_REGS {
            let r = self.next_reg;
            self.next_reg += 1;
            Ok(Storage::Reg(r))
        } else if self.next_vram < Self::MAX_VRAM_SLOTS {
            let slot = self.next_vram;
            self.next_vram += 1;
            Ok(Storage::Vram(slot))
        } else {
            Err(FrontendError::SpillOverflow)
        }
    }

    fn fresh_label(&mut self) -> u32 {
        let id = self.next_label;
        self.next_label = self.next_label.wrapping_add(1).max(1);
        id
    }

    fn read_var_into(&mut self, v: VarId, scratch: u8) -> u8 {
        match self.vars[v.0] {
            Storage::Reg(r) => r,
            Storage::Vram(slot) => {
                self.ops.push(IrOp::LoadImm {
                    dst: Self::SCRATCH_ADDR,
                    imm: slot,
                });
                self.ops.push(IrOp::LoadMem {
                    dst: scratch,
                    addr: Self::SCRATCH_ADDR,
                });
                scratch
            }
        }
    }

    fn write_var_from(&mut self, v: VarId, src_reg: u8) {
        match self.vars[v.0] {
            Storage::Reg(r) => {
                if r != src_reg {
                    self.ops.push(IrOp::LoadImm {
                        dst: Self::SCRATCH_ADDR,
                        imm: 0,
                    });
                    self.ops.push(IrOp::MbaXor {
                        dst: r,
                        lhs: src_reg,
                        rhs: Self::SCRATCH_ADDR,
                    });
                }
            }
            Storage::Vram(slot) => {
                self.ops.push(IrOp::LoadImm {
                    dst: Self::SCRATCH_ADDR,
                    imm: slot,
                });
                self.ops.push(IrOp::StoreMem {
                    addr: Self::SCRATCH_ADDR,
                    src: src_reg,
                });
            }
        }
    }

    fn target_reg_for(&self, v: VarId, scratch: u8) -> u8 {
        match self.vars[v.0] {
            Storage::Reg(r) => r,
            Storage::Vram(_) => scratch,
        }
    }

    pub fn def_const(&mut self, name: &str, imm: u64) -> Result<VarId, FrontendError> {
        if self.names.contains_key(name) {
            return Err(FrontendError::DuplicateVar(name.to_string()));
        }
        let st = self.alloc_storage()?;
        let id = VarId(self.vars.len());
        self.vars.push(st);
        self.names.insert(name.to_string(), id);
        let dst = self.target_reg_for(id, Self::SCRATCH_A);
        self.ops.push(IrOp::LoadImm { dst, imm });
        self.write_var_from(id, dst);
        Ok(id)
    }

    pub fn def_input(&mut self, name: &str, slot: u8) -> Result<VarId, FrontendError> {
        if self.names.contains_key(name) {
            return Err(FrontendError::DuplicateVar(name.to_string()));
        }
        let st = self.alloc_storage()?;
        let id = VarId(self.vars.len());
        self.vars.push(st);
        self.names.insert(name.to_string(), id);
        let dst = self.target_reg_for(id, Self::SCRATCH_A);
        self.ops.push(IrOp::LoadInput { dst, slot });
        self.write_var_from(id, dst);
        Ok(id)
    }

    pub fn def_var(&mut self, name: &str, init: VarId) -> Result<VarId, FrontendError> {
        if self.names.contains_key(name) {
            return Err(FrontendError::DuplicateVar(name.to_string()));
        }
        let st = self.alloc_storage()?;
        let id = VarId(self.vars.len());
        self.vars.push(st);
        self.names.insert(name.to_string(), id);
        let r = self.read_var_into(init, Self::SCRATCH_A);
        self.write_var_from(id, r);
        Ok(id)
    }

    pub fn var(&self, name: &str) -> Result<VarId, FrontendError> {
        self.names
            .get(name)
            .copied()
            .ok_or_else(|| FrontendError::UndefinedVar(name.to_string()))
    }

    pub fn assign(&mut self, dst: VarId, src: VarId) {
        let r = self.read_var_into(src, Self::SCRATCH_A);
        self.write_var_from(dst, r);
    }

    pub fn set_const(&mut self, dst: VarId, imm: u64) {
        let r = self.target_reg_for(dst, Self::SCRATCH_A);
        self.ops.push(IrOp::LoadImm { dst: r, imm });
        self.write_var_from(dst, r);
    }

    fn emit_bin(
        &mut self,
        lhs: VarId,
        rhs: VarId,
        ctor: impl FnOnce(u8, u8, u8) -> IrOp,
    ) -> Result<VarId, FrontendError> {
        let st = self.alloc_storage()?;
        let out = VarId(self.vars.len());
        self.vars.push(st);
        let rl = self.read_var_into(lhs, Self::SCRATCH_A);
        let rr = self.read_var_into(rhs, Self::SCRATCH_B);
        let rd = self.target_reg_for(out, Self::SCRATCH_C);
        self.ops.push(ctor(rd, rl, rr));
        self.write_var_from(out, rd);
        Ok(out)
    }

    pub fn add(&mut self, lhs: VarId, rhs: VarId) -> Result<VarId, FrontendError> {
        self.emit_bin(lhs, rhs, |dst, lhs, rhs| IrOp::MbaAdd { dst, lhs, rhs })
    }

    pub fn sub(&mut self, lhs: VarId, rhs: VarId) -> Result<VarId, FrontendError> {
        self.emit_bin(lhs, rhs, |dst, lhs, rhs| IrOp::MbaSub { dst, lhs, rhs })
    }

    pub fn mul(&mut self, lhs: VarId, rhs: VarId) -> Result<VarId, FrontendError> {
        self.emit_bin(lhs, rhs, |dst, lhs, rhs| IrOp::MbaMul { dst, lhs, rhs })
    }

    pub fn xor(&mut self, lhs: VarId, rhs: VarId) -> Result<VarId, FrontendError> {
        self.emit_bin(lhs, rhs, |dst, lhs, rhs| IrOp::MbaXor { dst, lhs, rhs })
    }

    pub fn bit_and(&mut self, lhs: VarId, rhs: VarId) -> Result<VarId, FrontendError> {
        self.emit_bin(lhs, rhs, |dst, lhs, rhs| IrOp::BitAnd { dst, lhs, rhs })
    }

    pub fn bit_or(&mut self, lhs: VarId, rhs: VarId) -> Result<VarId, FrontendError> {
        self.emit_bin(lhs, rhs, |dst, lhs, rhs| IrOp::BitOr { dst, lhs, rhs })
    }

    pub fn eq(&mut self, lhs: VarId, rhs: VarId) -> Result<VarId, FrontendError> {
        self.emit_bin(lhs, rhs, |dst, lhs, rhs| IrOp::CmpEq { dst, lhs, rhs })
    }

    pub fn ge(&mut self, lhs: VarId, rhs: VarId) -> Result<VarId, FrontendError> {
        self.emit_bin(lhs, rhs, |dst, lhs, rhs| IrOp::CmpGe { dst, lhs, rhs })
    }

    pub fn add_into(&mut self, dst: VarId, lhs: VarId, rhs: VarId) {
        let rl = self.read_var_into(lhs, Self::SCRATCH_A);
        let rr = self.read_var_into(rhs, Self::SCRATCH_B);
        let rd = self.target_reg_for(dst, Self::SCRATCH_C);
        self.ops.push(IrOp::MbaAdd {
            dst: rd,
            lhs: rl,
            rhs: rr,
        });
        self.write_var_from(dst, rd);
    }

    pub fn sub_into(&mut self, dst: VarId, lhs: VarId, rhs: VarId) {
        let rl = self.read_var_into(lhs, Self::SCRATCH_A);
        let rr = self.read_var_into(rhs, Self::SCRATCH_B);
        let rd = self.target_reg_for(dst, Self::SCRATCH_C);
        self.ops.push(IrOp::MbaSub {
            dst: rd,
            lhs: rl,
            rhs: rr,
        });
        self.write_var_from(dst, rd);
    }

    pub fn xor_into(&mut self, dst: VarId, lhs: VarId, rhs: VarId) {
        let rl = self.read_var_into(lhs, Self::SCRATCH_A);
        let rr = self.read_var_into(rhs, Self::SCRATCH_B);
        let rd = self.target_reg_for(dst, Self::SCRATCH_C);
        self.ops.push(IrOp::MbaXor {
            dst: rd,
            lhs: rl,
            rhs: rr,
        });
        self.write_var_from(dst, rd);
    }

    pub fn mul_into(&mut self, dst: VarId, lhs: VarId, rhs: VarId) {
        let rl = self.read_var_into(lhs, Self::SCRATCH_A);
        let rr = self.read_var_into(rhs, Self::SCRATCH_B);
        let rd = self.target_reg_for(dst, Self::SCRATCH_C);
        self.ops.push(IrOp::MbaMul {
            dst: rd,
            lhs: rl,
            rhs: rr,
        });
        self.write_var_from(dst, rd);
    }

    pub fn rotl(&mut self, src: VarId, bits: u8) -> Result<VarId, FrontendError> {
        if bits >= 64 {
            return Err(FrontendError::InvalidShift(bits));
        }
        let st = self.alloc_storage()?;
        let out = VarId(self.vars.len());
        self.vars.push(st);
        let rs = self.read_var_into(src, Self::SCRATCH_A);
        let rd = self.target_reg_for(out, Self::SCRATCH_C);
        self.ops.push(IrOp::Rotl {
            dst: rd,
            src: rs,
            bits,
        });
        self.write_var_from(out, rd);
        Ok(out)
    }

    pub fn shr(&mut self, src: VarId, bits: u8) -> Result<VarId, FrontendError> {
        if bits >= 64 {
            return Err(FrontendError::InvalidShift(bits));
        }
        let st = self.alloc_storage()?;
        let out = VarId(self.vars.len());
        self.vars.push(st);
        let rs = self.read_var_into(src, Self::SCRATCH_A);
        let rd = self.target_reg_for(out, Self::SCRATCH_C);
        self.ops.push(IrOp::Shr {
            dst: rd,
            src: rs,
            bits,
        });
        self.write_var_from(out, rd);
        Ok(out)
    }

    pub fn sbox(&mut self, src: VarId) -> Result<VarId, FrontendError> {
        let st = self.alloc_storage()?;
        let out = VarId(self.vars.len());
        self.vars.push(st);
        let rs = self.read_var_into(src, Self::SCRATCH_A);
        let rd = self.target_reg_for(out, Self::SCRATCH_C);
        self.ops.push(IrOp::MixSbox { dst: rd, src: rs });
        self.write_var_from(out, rd);
        Ok(out)
    }

    pub fn select(&mut self, cond: VarId, a: VarId, b: VarId) -> Result<VarId, FrontendError> {
        let st = self.alloc_storage()?;
        let out = VarId(self.vars.len());
        self.vars.push(st);
        let rc = self.read_var_into(cond, Self::SCRATCH_A);
        let ra = self.read_var_into(a, Self::SCRATCH_B);
        let rb = self.read_var_into(b, Self::SCRATCH_C);
        let rd = match self.vars[out.0] {
            Storage::Reg(r) => r,
            Storage::Vram(_) => Self::SCRATCH_C,
        };
        self.ops.push(IrOp::Select {
            dst: rd,
            cond: rc,
            a: ra,
            b: rb,
        });
        self.write_var_from(out, rd);
        Ok(out)
    }

    pub fn if_else<F1, F2>(
        &mut self,
        cond: VarId,
        then_fn: F1,
        else_fn: F2,
    ) -> Result<(), FrontendError>
    where
        F1: FnOnce(&mut Self) -> Result<(), FrontendError>,
        F2: FnOnce(&mut Self) -> Result<(), FrontendError>,
    {
        let lbl_else = self.fresh_label();
        let lbl_end = self.fresh_label();
        let rc = self.read_var_into(cond, Self::SCRATCH_A);
        self.ops.push(IrOp::Jz {
            cond: rc,
            label: lbl_else,
        });
        then_fn(self)?;
        self.ops.push(IrOp::Jmp { label: lbl_end });
        self.ops.push(IrOp::Label(lbl_else));
        else_fn(self)?;
        self.ops.push(IrOp::Label(lbl_end));
        Ok(())
    }

    pub fn while_nonzero<F>(&mut self, cond_var: VarId, body: F) -> Result<(), FrontendError>
    where
        F: FnOnce(&mut Self) -> Result<(), FrontendError>,
    {
        let lbl_hdr = self.fresh_label();
        let lbl_end = self.fresh_label();
        self.ops.push(IrOp::Label(lbl_hdr));
        let rc = self.read_var_into(cond_var, Self::SCRATCH_A);
        self.ops.push(IrOp::Jz {
            cond: rc,
            label: lbl_end,
        });
        body(self)?;
        self.ops.push(IrOp::Jmp { label: lbl_hdr });
        self.ops.push(IrOp::Label(lbl_end));
        Ok(())
    }

    pub fn fold(&mut self, v: VarId) {
        let r = self.read_var_into(v, Self::SCRATCH_A);
        self.ops.push(IrOp::FoldTrace { reg: r });
    }

    pub fn opaque_guard(&mut self, v: VarId) {
        let r = self.read_var_into(v, Self::SCRATCH_A);
        self.ops.push(IrOp::OpaqueGuard { reg: r });
    }

    pub fn assert_zero(&mut self, v: VarId, poison_tag: u64) {
        let r = self.read_var_into(v, Self::SCRATCH_A);
        self.ops.push(IrOp::AssertZero { reg: r, poison_tag });
    }

    pub fn assert_nonzero(&mut self, v: VarId, poison_tag: u64) {
        let r = self.read_var_into(v, Self::SCRATCH_A);
        self.ops.push(IrOp::AssertNonZero { reg: r, poison_tag });
    }

    pub fn verify_self(&mut self) {
        self.ops.push(IrOp::VerifySelf);
    }

    pub fn compile(mut self, stream_nonce: u64) -> Result<CompiledProgram, FrontendError> {
        if self.ops.is_empty() {
            return Err(FrontendError::EmptyBody);
        }
        self.ops.push(IrOp::FinalizeProof);
        self.ops.push(IrOp::Halt);
        Ok(try_compile(&self.ops, stream_nonce)?)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SealedPayload {
    pub nonce: [u8; 16],
    pub ciphertext: Vec<u8>,
    pub tag: [u8; 32],
}

fn derive_stream_and_mac_keys(
    release_key: &[u8; 32],
    nonce: &[u8; 16],
    aad: &[u8],
) -> (Zeroizing<[u8; 32]>, Zeroizing<[u8; 32]>) {
    let mut enc_h = blake3::Hasher::new_keyed(release_key);
    enc_h.update(b"kiwi-vm-seal-enc-v1");
    enc_h.update(nonce);
    enc_h.update(aad);
    let enc_key = Zeroizing::new(*enc_h.finalize().as_bytes());
    enc_h.reset();

    let mut mac_h = blake3::Hasher::new_keyed(release_key);
    mac_h.update(b"kiwi-vm-seal-mac-v1");
    mac_h.update(nonce);
    mac_h.update(aad);
    let mac_key = Zeroizing::new(*mac_h.finalize().as_bytes());
    mac_h.reset();
    (enc_key, mac_key)
}

fn apply_blake3_xof(key: &[u8; 32], nonce: &[u8; 16], input: &[u8]) -> Vec<u8> {
    let mut xof = blake3::Hasher::new_keyed(key);
    xof.update(nonce);
    let mut reader = xof.finalize_xof();
    let mut ks = Zeroizing::new(vec![0u8; input.len()]);
    reader.fill(&mut ks);
    let mut out = vec![0u8; input.len()];
    for i in 0..input.len() {
        out[i] = input[i] ^ ks[i];
    }
    out
}

pub fn seal_payload_with_policy(
    proof: &ExecutionProof,
    domain: &[u8],
    expected_program_digest: &[u8; 32],
    expected_ctx: &ExecutionContext<'_>,
    nonce: [u8; 16],
    aad: &[u8],
    plaintext: &[u8],
) -> SealedPayload {
    let rk = proof.derive_release_key(domain, expected_program_digest, expected_ctx);
    let (enc_key, mac_key) = derive_stream_and_mac_keys(&rk, &nonce, aad);
    let ciphertext = apply_blake3_xof(&enc_key, &nonce, plaintext);
    let mut th = blake3::Hasher::new_keyed(&mac_key);
    th.update(&(aad.len() as u64).to_le_bytes());
    th.update(aad);
    th.update(&(ciphertext.len() as u64).to_le_bytes());
    th.update(&ciphertext);
    let tag = *th.finalize().as_bytes();
    th.reset();
    SealedPayload {
        nonce,
        ciphertext,
        tag,
    }
}

pub fn unseal_payload_with_policy(
    proof: &ExecutionProof,
    domain: &[u8],
    expected_program_digest: &[u8; 32],
    expected_ctx: &ExecutionContext<'_>,
    aad: &[u8],
    sealed: &SealedPayload,
) -> Result<Zeroizing<Vec<u8>>, SealError> {
    let rk = proof.derive_release_key(domain, expected_program_digest, expected_ctx);
    let (enc_key, mac_key) = derive_stream_and_mac_keys(&rk, &sealed.nonce, aad);
    let mut th = blake3::Hasher::new_keyed(&mac_key);
    th.update(&(aad.len() as u64).to_le_bytes());
    th.update(aad);
    th.update(&(sealed.ciphertext.len() as u64).to_le_bytes());
    th.update(&sealed.ciphertext);
    let expected_tag = *th.finalize().as_bytes();
    th.reset();
    let mut diff = 0u8;
    for (&a, &b) in expected_tag.iter().zip(sealed.tag.iter()) {
        diff |= a ^ b;
    }
    if diff != 0 {
        return Err(SealError::InvalidTag);
    }
    let mut pt = apply_blake3_xof(&enc_key, &sealed.nonce, &sealed.ciphertext);
    let out = Zeroizing::new(std::mem::take(&mut pt));
    pt.zeroize();
    Ok(out)
}
