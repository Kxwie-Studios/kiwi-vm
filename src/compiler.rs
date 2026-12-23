use crate::generated::*;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use zeroize::{Zeroize, Zeroizing};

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
    Label(u32),
    Jmp { label: u32 },
    Jz { cond: u8, label: u32 },
    Jnz { cond: u8, label: u32 },
    Call { label: u32 },
    Ret,
    MbaMul { dst: u8, lhs: u8, rhs: u8 },
    BitAnd { dst: u8, lhs: u8, rhs: u8 },
    BitOr { dst: u8, lhs: u8, rhs: u8 },
    Shr { dst: u8, src: u8, bits: u8 },
    Trap,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompiledProgram {
    pub build_id: u64,
    pub stream_nonce: u64,
    pub ciphertext: Vec<u8>,
    pub mac: [u8; 32],
}

impl CompiledProgram {
    pub fn digest(&self) -> [u8; 32] {
        let key = vm_prog_digest_key();
        let mut h = blake3::Hasher::new_keyed(&key);
        h.update(&self.build_id.to_le_bytes());
        h.update(&self.stream_nonce.to_le_bytes());
        h.update(&(self.ciphertext.len() as u64).to_le_bytes());
        h.update(&self.ciphertext);
        h.update(&self.mac);
        let out = *h.finalize().as_bytes();
        h.reset();
        h.zeroize();
        out
    }
}

#[inline]
pub(crate) fn advance_keystream(s0: &mut u64, s1: &mut u64, pc: u64, cipher_feedback: u8) -> u8 {
    vm_advance_keystream(s0, s1, pc, cipher_feedback)
}

#[inline]
pub(crate) fn reseed_block_keystream(
    stream_nonce: u64,
    block_pc: u64,
    label_id: u32,
) -> (u64, u64, u8) {
    vm_reseed_block_keystream(stream_nonce, block_pc, label_id)
}

#[inline]
fn encode_reg(reg: u8, pc: usize) -> u8 {
    (reg & 0x0F) ^ ((pc as u8).wrapping_mul(vm_reg_op_mask_salt()) & 0x0F)
}

struct CompileRng {
    state: u64,
    weyl: u64,
    m1: u64,
    m2: u64,
}

impl CompileRng {
    fn new(seed: u64) -> Self {
        Self {
            state: seed,
            weyl: vm_compile_rng_weyl(),
            m1: vm_compile_rng_m1(),
            m2: vm_compile_rng_m2(),
        }
    }

    fn next(&mut self) -> u64 {
        self.state = self.state.wrapping_add(self.weyl);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(self.m1);
        z = (z ^ (z >> 27)).wrapping_mul(self.m2);
        z ^ (z >> 31)
    }
}

pub fn compile(ops: &[IrOp], stream_nonce: u64) -> CompiledProgram {
    let has_control_flow = ops.iter().any(|op| {
        matches!(
            op,
            IrOp::Label(_)
                | IrOp::Jmp { .. }
                | IrOp::Jz { .. }
                | IrOp::Jnz { .. }
                | IrOp::Call { .. }
                | IrOp::Ret
        )
    });
    compile_with_dead_paths(ops, stream_nonce, has_control_flow)
}

pub fn compile_with_dead_paths(
    ops: &[IrOp],
    stream_nonce: u64,
    inject_dead_paths: bool,
) -> CompiledProgram {
    let mut rng = CompileRng::new(stream_nonce ^ VM_BUILD_ID ^ vm_compile_rng_salt());
    let mut plain: Zeroizing<Vec<u8>> = Zeroizing::new(Vec::with_capacity(ops.len() * 24));
    let mut emitted_non_nop: u64 = 0;

    let has_user_cf = ops.iter().any(|op| {
        matches!(
            op,
            IrOp::Label(_)
                | IrOp::Jmp { .. }
                | IrOp::Jz { .. }
                | IrOp::Jnz { .. }
                | IrOp::Call { .. }
                | IrOp::Ret
        )
    });

    let mut used_labels: BTreeSet<u32> = BTreeSet::new();
    for &op in ops {
        match op {
            IrOp::Label(l)
            | IrOp::Jmp { label: l }
            | IrOp::Jz { label: l, .. }
            | IrOp::Jnz { label: l, .. }
            | IrOp::Call { label: l } => {
                used_labels.insert(l);
            }
            _ => {}
        }
    }
    let mut next_synth_label: u32 = 0xE000_0001;
    let alloc_synth_label = |used: &mut BTreeSet<u32>, cursor: &mut u32| -> u32 {
        while used.contains(cursor) {
            *cursor = cursor.wrapping_add(1);
        }
        let lid = *cursor;
        used.insert(lid);
        *cursor = cursor.wrapping_add(1);
        lid
    };

    let imm_xor_mask = vm_imm_xor_mask();
    let mba_mask_a = vm_mba_mask_a();
    let reg_step_mul = vm_reg_step_mul();
    let reg_step_weyl = vm_reg_step_weyl();
    let pc_mask = ((imm_xor_mask >> 32) as u32) ^ (stream_nonce.rotate_left(13) as u32);
    let lid_mask = (imm_xor_mask as u32) ^ (stream_nonce as u32);

    let mut label_to_block_pc: BTreeMap<u32, usize> = BTreeMap::new();
    let mut block_pc_to_label: BTreeMap<usize, u32> = BTreeMap::new();
    let mut fixups: Vec<(usize, u32)> = Vec::new();
    let mut seen_finalize = false;

    let push_reg = |buf: &mut Vec<u8>, r: u8| {
        let pc = buf.len();
        buf.push(encode_reg(r, pc));
    };

    for (idx, &op) in ops.iter().enumerate() {
        let allow_inject = !seen_finalize
            && !matches!(op, IrOp::Halt | IrOp::FinalizeProof | IrOp::Label(_) | IrOp::Ret);

        if allow_inject && (rng.next() & 3) == 0 {
            plain.push(op_nop_noise());
            plain.extend_from_slice(&rng.next().to_le_bytes());
        }
        if !seen_finalize
            && idx > 0
            && idx % 5 == 0
            && !matches!(op, IrOp::Halt | IrOp::Label(_) | IrOp::Ret)
        {
            plain.push(op_opaque_guard());
            push_reg(&mut plain, (rng.next() & 0x0F) as u8);
            emitted_non_nop += 1;
        }
        if inject_dead_paths
            && allow_inject
            && ops.len() >= 6
            && idx > 1
            && (idx == 3 || idx % 11 == 0)
        {
            let lid = alloc_synth_label(&mut used_labels, &mut next_synth_label);
            let probe = (rng.next() & 0x0F) as u8;
            plain.push(op_opaque_skip());
            push_reg(&mut plain, probe);
            let fixup_pos = plain.len();
            plain.extend_from_slice(&[0u8; 4]);
            plain.extend_from_slice(&(lid ^ lid_mask).to_le_bytes());
            emitted_non_nop += 1;

            // Decoy dead-path instructions (never executed unless attacker tampers).
            plain.push(op_assert_nonzero());
            push_reg(&mut plain, probe);
            plain.extend_from_slice(&((rng.next() | 1) ^ imm_xor_mask).to_le_bytes());
            plain.push(op_trap());

            // Reseed label immediately after the decoy block.
            plain.push(op_block_sync());
            plain.extend_from_slice(&(lid ^ lid_mask).to_le_bytes());
            let block_pc = plain.len();
            label_to_block_pc.insert(lid, block_pc);
            block_pc_to_label.insert(block_pc, lid);
            let encoded_pc = ((block_pc as u32) ^ pc_mask).to_le_bytes();
            plain[fixup_pos..fixup_pos + 4].copy_from_slice(&encoded_pc);
        }

        match op {
            IrOp::NopNoise(junk) => {
                plain.push(op_nop_noise());
                plain.extend_from_slice(&junk.to_le_bytes());
            }
            IrOp::LoadImm { dst, imm } => {
                plain.push(op_load_imm());
                push_reg(&mut plain, dst);
                let imm_pc = plain.len() as u64;
                let s0 = rng.next();
                let s1 = imm.wrapping_sub(s0);
                let enc0 = s0
                    ^ imm_xor_mask
                    ^ stream_nonce.rotate_left(VM_IMM_ROT)
                    ^ imm_pc.wrapping_mul(reg_step_mul);
                let enc1 = s1
                    ^ mba_mask_a
                    ^ stream_nonce.rotate_right(VM_IMM_ROT)
                    ^ imm_pc.wrapping_mul(reg_step_weyl);
                plain.extend_from_slice(&enc0.to_le_bytes());
                plain.extend_from_slice(&enc1.to_le_bytes());
                emitted_non_nop += 1;
            }
            IrOp::LoadInput { dst, slot } => {
                plain.push(op_load_input());
                push_reg(&mut plain, dst);
                plain.push(slot);
                emitted_non_nop += 1;
            }
            IrOp::MbaAdd { dst, lhs, rhs } => {
                plain.push(if (rng.next() & 1) == 1 {
                    op_mba_add_b()
                } else {
                    op_mba_add()
                });
                push_reg(&mut plain, dst);
                push_reg(&mut plain, lhs);
                push_reg(&mut plain, rhs);
                emitted_non_nop += 1;
            }
            IrOp::MbaSub { dst, lhs, rhs } => {
                plain.push(op_mba_sub());
                push_reg(&mut plain, dst);
                push_reg(&mut plain, lhs);
                push_reg(&mut plain, rhs);
                emitted_non_nop += 1;
            }
            IrOp::MbaXor { dst, lhs, rhs } => {
                plain.push(if (rng.next() & 1) == 1 {
                    op_mba_xor_b()
                } else {
                    op_mba_xor()
                });
                push_reg(&mut plain, dst);
                push_reg(&mut plain, lhs);
                push_reg(&mut plain, rhs);
                emitted_non_nop += 1;
            }
            IrOp::MbaMul { dst, lhs, rhs } => {
                plain.push(op_mba_mul());
                push_reg(&mut plain, dst);
                push_reg(&mut plain, lhs);
                push_reg(&mut plain, rhs);
                emitted_non_nop += 1;
            }
            IrOp::BitAnd { dst, lhs, rhs } => {
                plain.push(op_bit_and());
                push_reg(&mut plain, dst);
                push_reg(&mut plain, lhs);
                push_reg(&mut plain, rhs);
                emitted_non_nop += 1;
            }
            IrOp::BitOr { dst, lhs, rhs } => {
                plain.push(op_bit_or());
                push_reg(&mut plain, dst);
                push_reg(&mut plain, lhs);
                push_reg(&mut plain, rhs);
                emitted_non_nop += 1;
            }
            IrOp::Rotl { dst, src, bits } => {
                plain.push(op_rotl());
                push_reg(&mut plain, dst);
                push_reg(&mut plain, src);
                plain.push(bits & 63);
                emitted_non_nop += 1;
            }
            IrOp::Shr { dst, src, bits } => {
                plain.push(op_shr());
                push_reg(&mut plain, dst);
                push_reg(&mut plain, src);
                plain.push(bits & 63);
                emitted_non_nop += 1;
            }
            IrOp::CmpEq { dst, lhs, rhs } => {
                plain.push(if (rng.next() & 1) == 1 {
                    op_cmpeq_b()
                } else {
                    op_cmpeq()
                });
                push_reg(&mut plain, dst);
                push_reg(&mut plain, lhs);
                push_reg(&mut plain, rhs);
                emitted_non_nop += 1;
            }
            IrOp::CmpGe { dst, lhs, rhs } => {
                plain.push(if (rng.next() & 1) == 1 {
                    op_cmpge_b()
                } else {
                    op_cmpge()
                });
                push_reg(&mut plain, dst);
                push_reg(&mut plain, lhs);
                push_reg(&mut plain, rhs);
                emitted_non_nop += 1;
            }
            IrOp::FoldTrace { reg } => {
                plain.push(op_fold_trace());
                push_reg(&mut plain, reg);
                emitted_non_nop += 1;
            }
            IrOp::AssertZero { reg, poison_tag } => {
                plain.push(if (rng.next() & 1) == 1 {
                    op_assert_zero_b()
                } else {
                    op_assert_zero()
                });
                push_reg(&mut plain, reg);
                plain.extend_from_slice(&(poison_tag ^ imm_xor_mask).to_le_bytes());
                emitted_non_nop += 1;
            }
            IrOp::AssertNonZero { reg, poison_tag } => {
                plain.push(if (rng.next() & 1) == 1 {
                    op_assert_nonzero_b()
                } else {
                    op_assert_nonzero()
                });
                push_reg(&mut plain, reg);
                plain.extend_from_slice(&(poison_tag ^ imm_xor_mask).to_le_bytes());
                emitted_non_nop += 1;
            }
            IrOp::Select { dst, cond, a, b } => {
                plain.push(op_select());
                push_reg(&mut plain, dst);
                push_reg(&mut plain, cond);
                push_reg(&mut plain, a);
                push_reg(&mut plain, b);
                emitted_non_nop += 1;
            }
            IrOp::MixSbox { dst, src } => {
                plain.push(op_mix_sbox());
                push_reg(&mut plain, dst);
                push_reg(&mut plain, src);
                emitted_non_nop += 1;
            }
            IrOp::Push { src } => {
                plain.push(op_push());
                push_reg(&mut plain, src);
                emitted_non_nop += 1;
            }
            IrOp::Pop { dst } => {
                plain.push(op_pop());
                push_reg(&mut plain, dst);
                emitted_non_nop += 1;
            }
            IrOp::VerifySelf => {
                plain.push(op_verify_self());
                emitted_non_nop += 1;
            }
            IrOp::OpaqueGuard { reg } => {
                plain.push(op_opaque_guard());
                push_reg(&mut plain, reg);
                emitted_non_nop += 1;
            }
            IrOp::Label(label_id) => {
                plain.push(op_block_sync());
                plain.extend_from_slice(&(label_id ^ lid_mask).to_le_bytes());
                let block_pc = plain.len();
                let prev = label_to_block_pc.insert(label_id, block_pc);
                assert!(prev.is_none(), "duplicate VM Label({label_id})");
                block_pc_to_label.insert(block_pc, label_id);
            }
            IrOp::Jmp { label } => {
                plain.push(op_jmp());
                let fixup_pos = plain.len();
                plain.extend_from_slice(&[0u8; 4]);
                plain.extend_from_slice(&(label ^ lid_mask).to_le_bytes());
                fixups.push((fixup_pos, label));
                emitted_non_nop += 1;
            }
            IrOp::Jz { cond, label } => {
                plain.push(op_jz());
                push_reg(&mut plain, cond);
                let fixup_pos = plain.len();
                plain.extend_from_slice(&[0u8; 4]);
                plain.extend_from_slice(&(label ^ lid_mask).to_le_bytes());
                fixups.push((fixup_pos, label));
                emitted_non_nop += 1;
            }
            IrOp::Jnz { cond, label } => {
                plain.push(op_jnz());
                push_reg(&mut plain, cond);
                let fixup_pos = plain.len();
                plain.extend_from_slice(&[0u8; 4]);
                plain.extend_from_slice(&(label ^ lid_mask).to_le_bytes());
                fixups.push((fixup_pos, label));
                emitted_non_nop += 1;
            }
            IrOp::Call { label } => {
                plain.push(op_call());
                let fixup_pos = plain.len();
                plain.extend_from_slice(&[0u8; 4]);
                plain.extend_from_slice(&(label ^ lid_mask).to_le_bytes());
                fixups.push((fixup_pos, label));
                emitted_non_nop += 1;
            }
            IrOp::Ret => {
                plain.push(op_ret());
                emitted_non_nop += 1;
            }
            IrOp::Trap => {
                plain.push(op_trap());
                emitted_non_nop += 1;
            }
            IrOp::FinalizeProof => {
                seen_finalize = true;
                emitted_non_nop += 1;
                plain.push(op_finalize_proof());
                let mode_pc = plain.len() as u8;
                let mode_byte = if has_user_cf { 1u8 } else { 0u8 };
                plain.push(mode_byte ^ mode_pc.wrapping_mul(vm_reg_op_mask_salt()));
                let expected = if has_user_cf { 1u64 } else { emitted_non_nop };
                plain.extend_from_slice(&(expected ^ imm_xor_mask).to_le_bytes());
            }
            IrOp::Halt => {
                plain.push(op_halt());
            }
        }
    }

    // Pass 2: patch forward and backward label target PCs.
    for (fixup_pos, label_id) in fixups {
        let target_pc = *label_to_block_pc
            .get(&label_id)
            .unwrap_or_else(|| panic!("undefined VM Label({label_id})"));
        let encoded_pc = ((target_pc as u32) ^ pc_mask).to_le_bytes();
        plain[fixup_pos..fixup_pos + 4].copy_from_slice(&encoded_pc);
    }

    // Encrypt with 128-bit dual-lane ARX keystream, reseeding deterministically
    // at every Label block boundary so branches/calls decrypt cleanly.
    let mut ks_s0 = vm_keystream_iv0() ^ stream_nonce.rotate_left(VM_IV_ROT);
    let mut ks_s1 = vm_keystream_iv1() ^ stream_nonce.rotate_right(VM_IV_ROT1);
    let mut prev_cipher = (VM_BUILD_ID & 0xFF) as u8;
    let mut ciphertext = Vec::with_capacity(plain.len());

    for (pc, &p) in plain.iter().enumerate() {
        if let Some(&lid) = block_pc_to_label.get(&pc) {
            let (ns0, ns1, np) = reseed_block_keystream(stream_nonce, pc as u64, lid);
            ks_s0 = ns0;
            ks_s1 = ns1;
            prev_cipher = np;
        }
        let ks = advance_keystream(&mut ks_s0, &mut ks_s1, pc as u64, prev_cipher);
        let c = p ^ ks;
        ciphertext.push(c);
        prev_cipher = c;
    }

    ks_s0.zeroize();
    ks_s1.zeroize();
    prev_cipher.zeroize();

    let mac = compute_program_mac(VM_BUILD_ID, stream_nonce, &ciphertext);

    CompiledProgram {
        build_id: VM_BUILD_ID,
        stream_nonce,
        ciphertext,
        mac,
    }
}

pub(crate) fn compute_program_mac(build_id: u64, stream_nonce: u64, ciphertext: &[u8]) -> [u8; 32] {
    let key = vm_mac_key();
    let mut hasher = blake3::Hasher::new_keyed(&key);
    hasher.update(&build_id.to_le_bytes());
    hasher.update(&stream_nonce.to_le_bytes());
    hasher.update(&(ciphertext.len() as u64).to_le_bytes());
    hasher.update(ciphertext);
    let out = *hasher.finalize().as_bytes();
    hasher.reset();
    hasher.zeroize();
    out
}
