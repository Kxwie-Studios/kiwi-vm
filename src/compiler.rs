use crate::generated::*;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy)]
pub enum IrOp {
    NopNoise(u64),
    LoadImm { dst: u8, imm: u64 },
    LoadInput { dst: u8, slot: u8 },
    MbaAdd { dst: u8, lhs: u8, rhs: u8 },
    MbaSub { dst: u8, lhs: u8, rhs: u8 },
    MbaXor { dst: u8, lhs: u8, rhs: u8 },
    Rotl { dst: u8, src: u8, bits: u8 },
    CmpEq { dst: u8, lhs: u8, rhs: u8 },
    CmpGe { dst: u8, lhs: u8, rhs: u8 },
    FoldTrace { reg: u8 },
    AssertZero { reg: u8, poison_tag: u64 },
    AssertNonZero { reg: u8, poison_tag: u64 },
    Select { dst: u8, cond: u8, a: u8, b: u8 },
    MixSbox { dst: u8, src: u8 },
    Push { src: u8 },
    Pop { dst: u8 },
    VerifySelf,
    OpaqueGuard { reg: u8 },
    FinalizeProof,
    Halt,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompiledProgram {
    pub build_id: u64,
    pub stream_nonce: u64,
    pub ciphertext: Vec<u8>,
    pub mac: [u8; 32],
}

#[inline]
pub(crate) fn advance_keystream(state: &mut u64, pc: u64, cipher_feedback: u8) -> u8 {
    let mixed = state
        .wrapping_add(0x9E37_79B9_7F4A_7C15)
        .wrapping_add(pc.rotate_left(13))
        ^ ((cipher_feedback as u64).wrapping_mul(0xBF58_476D_1CE4_E5B9));
    let mut z = mixed;
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    *state = z ^ (z >> 31);
    (*state & 0xFF) as u8
}

struct CompileRng(u64);

impl CompileRng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }
}

pub fn compile(ops: &[IrOp], stream_nonce: u64) -> CompiledProgram {
    let mut rng = CompileRng(stream_nonce ^ VM_BUILD_ID ^ 0xA5A5_5A5A_1234_5678);
    let mut plain = Vec::with_capacity(ops.len() * 16);
    let mut emitted_non_nop: u64 = 0;

    for (idx, &op) in ops.iter().enumerate() {
        if !matches!(op, IrOp::Halt | IrOp::FinalizeProof) && (rng.next() & 3) == 0 {
            plain.push(OP_NOP_NOISE);
            plain.extend_from_slice(&rng.next().to_le_bytes());
        }
        if idx > 0 && idx % 5 == 0 && !matches!(op, IrOp::Halt) {
            plain.push(OP_OPAQUE_GUARD);
            plain.push((rng.next() & 0x0F) as u8);
            emitted_non_nop += 1;
        }

        match op {
            IrOp::NopNoise(junk) => {
                plain.push(OP_NOP_NOISE);
                plain.extend_from_slice(&junk.to_le_bytes());
            }
            IrOp::LoadImm { dst, imm } => {
                plain.push(OP_LOAD_IMM);
                plain.push(dst & 0x0F);
                let masked = imm ^ vm_imm_xor_mask() ^ stream_nonce.rotate_left(7);
                plain.extend_from_slice(&masked.to_le_bytes());
                emitted_non_nop += 1;
            }
            IrOp::LoadInput { dst, slot } => {
                plain.push(OP_LOAD_INPUT);
                plain.push(dst & 0x0F);
                plain.push(slot);
                emitted_non_nop += 1;
            }
            IrOp::MbaAdd { dst, lhs, rhs } => {
                plain.push(if (rng.next() & 1) == 1 { OP_MBA_ADD_B } else { OP_MBA_ADD });
                plain.push(dst & 0x0F);
                plain.push(lhs & 0x0F);
                plain.push(rhs & 0x0F);
                emitted_non_nop += 1;
            }
            IrOp::MbaSub { dst, lhs, rhs } => {
                plain.push(OP_MBA_SUB);
                plain.push(dst & 0x0F);
                plain.push(lhs & 0x0F);
                plain.push(rhs & 0x0F);
                emitted_non_nop += 1;
            }
            IrOp::MbaXor { dst, lhs, rhs } => {
                plain.push(if (rng.next() & 1) == 1 { OP_MBA_XOR_B } else { OP_MBA_XOR });
                plain.push(dst & 0x0F);
                plain.push(lhs & 0x0F);
                plain.push(rhs & 0x0F);
                emitted_non_nop += 1;
            }
            IrOp::Rotl { dst, src, bits } => {
                plain.push(OP_ROTL);
                plain.push(dst & 0x0F);
                plain.push(src & 0x0F);
                plain.push(bits & 63);
                emitted_non_nop += 1;
            }
            IrOp::CmpEq { dst, lhs, rhs } => {
                plain.push(if (rng.next() & 1) == 1 { OP_CMPEQ_B } else { OP_CMPEQ });
                plain.push(dst & 0x0F);
                plain.push(lhs & 0x0F);
                plain.push(rhs & 0x0F);
                emitted_non_nop += 1;
            }
            IrOp::CmpGe { dst, lhs, rhs } => {
                plain.push(if (rng.next() & 1) == 1 { OP_CMPGE_B } else { OP_CMPGE });
                plain.push(dst & 0x0F);
                plain.push(lhs & 0x0F);
                plain.push(rhs & 0x0F);
                emitted_non_nop += 1;
            }
            IrOp::FoldTrace { reg } => {
                plain.push(OP_FOLD_TRACE);
                plain.push(reg & 0x0F);
                emitted_non_nop += 1;
            }
            IrOp::AssertZero { reg, poison_tag } => {
                plain.push(if (rng.next() & 1) == 1 { OP_ASSERT_ZERO_B } else { OP_ASSERT_ZERO });
                plain.push(reg & 0x0F);
                plain.extend_from_slice(&(poison_tag ^ vm_imm_xor_mask()).to_le_bytes());
                emitted_non_nop += 1;
            }
            IrOp::AssertNonZero { reg, poison_tag } => {
                plain.push(if (rng.next() & 1) == 1 {
                    OP_ASSERT_NONZERO_B
                } else {
                    OP_ASSERT_NONZERO
                });
                plain.push(reg & 0x0F);
                plain.extend_from_slice(&(poison_tag ^ vm_imm_xor_mask()).to_le_bytes());
                emitted_non_nop += 1;
            }
            IrOp::Select { dst, cond, a, b } => {
                plain.push(OP_SELECT);
                plain.push(dst & 0x0F);
                plain.push(cond & 0x0F);
                plain.push(a & 0x0F);
                plain.push(b & 0x0F);
                emitted_non_nop += 1;
            }
            IrOp::MixSbox { dst, src } => {
                plain.push(OP_MIX_SBOX);
                plain.push(dst & 0x0F);
                plain.push(src & 0x0F);
                emitted_non_nop += 1;
            }
            IrOp::Push { src } => {
                plain.push(OP_PUSH);
                plain.push(src & 0x0F);
                emitted_non_nop += 1;
            }
            IrOp::Pop { dst } => {
                plain.push(OP_POP);
                plain.push(dst & 0x0F);
                emitted_non_nop += 1;
            }
            IrOp::VerifySelf => {
                plain.push(OP_VERIFY_SELF);
                emitted_non_nop += 1;
            }
            IrOp::OpaqueGuard { reg } => {
                plain.push(OP_OPAQUE_GUARD);
                plain.push(reg & 0x0F);
                emitted_non_nop += 1;
            }
            IrOp::FinalizeProof => {
                emitted_non_nop += 1;
                plain.push(OP_FINALIZE_PROOF);
                plain.extend_from_slice(&(emitted_non_nop ^ vm_imm_xor_mask()).to_le_bytes());
            }
            IrOp::Halt => {
                plain.push(OP_HALT);
            }
        }
    }

    let mut state = vm_keystream_iv() ^ stream_nonce.rotate_left(19);
    let mut prev_cipher = (VM_BUILD_ID & 0xFF) as u8;
    let mut ciphertext = Vec::with_capacity(plain.len());

    for (pc, &p) in plain.iter().enumerate() {
        let ks = advance_keystream(&mut state, pc as u64, prev_cipher);
        let c = p ^ ks;
        ciphertext.push(c);
        prev_cipher = c;
    }

    let mac = compute_program_mac(VM_BUILD_ID, stream_nonce, &ciphertext);

    CompiledProgram {
        build_id: VM_BUILD_ID,
        stream_nonce,
        ciphertext,
        mac,
    }
}

pub(crate) fn compute_program_mac(build_id: u64, stream_nonce: u64, ciphertext: &[u8]) -> [u8; 32] {
    let tag = vm_tag_program_mac();
    let mut hasher = blake3::Hasher::new();
    hasher.update(&*tag);
    hasher.update(&build_id.to_le_bytes());
    hasher.update(&vm_trace_salt().to_le_bytes());
    hasher.update(&stream_nonce.to_le_bytes());
    hasher.update(ciphertext);
    *hasher.finalize().as_bytes()
}
