use crate::generated::*;
use serde::{Deserialize, Serialize};
use std::cmp::Reverse;
use std::collections::hash_map::RandomState;
use std::collections::{BTreeMap, BTreeSet, BinaryHeap};
use std::hash::{BuildHasher, Hasher};
use thiserror::Error;
use zeroize::{Zeroize, Zeroizing};

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum CompileError {
    #[error("program is empty")]
    EmptyProgram,
    #[error("invalid virtual register r{reg} at op {op_index} (must be < 16)")]
    InvalidRegister { op_index: usize, reg: u8 },
    #[error("invalid shift amount {bits} at op {op_index} (must be < 64)")]
    InvalidShift { op_index: usize, bits: u8 },
    #[error("duplicate VM label {label}")]
    DuplicateLabel { label: u32 },
    #[error("undefined VM label {label}")]
    UndefinedLabel { label: u32 },
    #[error("trailing VM label {label} has no following instruction")]
    LabelAtEndOfProgram { label: u32 },
}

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
    LoadMem { dst: u8, addr: u8 },
    StoreMem { addr: u8, src: u8 },
    JmpReg { target_reg: u8, label_reg: u8 },
    LoadLabel { dst: u8, label: u32 },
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
        let mut salt = [0u8; 16];
        salt[0..8].copy_from_slice(&self.build_id.to_le_bytes());
        salt[8..16].copy_from_slice(&self.stream_nonce.to_le_bytes());
        let key = Zeroizing::new(vm_wb_derive_key(vm_dom_prog_digest(), &salt));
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
fn encode_reg(reg: u8, pc: usize, chaff: u8) -> u8 {
    let lo = (reg & 0x0F) ^ ((pc as u8).wrapping_mul(vm_reg_op_mask_salt()) & 0x0F);
    (chaff & 0xF0) | lo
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

fn generate_stream_nonce() -> u64 {
    let mut stack_probe = 0u64;
    let stack_addr = core::hint::black_box(&mut stack_probe as *mut u64) as usize as u64;
    let mut h1 = RandomState::new().build_hasher();
    let mut h2 = RandomState::new().build_hasher();
    h1.write_u64(stack_addr);
    h1.write_u64(VM_BUILD_ID);
    h2.write_u64(crate::read_cycle_counter());
    h2.write_u32(std::process::id());
    (h1.finish() ^ h2.finish().rotate_left(29) ^ vm_compile_rng_salt()) | 1
}

fn validate_ops(ops: &[IrOp]) -> Result<BTreeMap<u32, usize>, CompileError> {
    if ops.is_empty() {
        return Err(CompileError::EmptyProgram);
    }

    let check_reg = |op_index: usize, reg: u8| -> Result<(), CompileError> {
        if reg < 16 {
            Ok(())
        } else {
            Err(CompileError::InvalidRegister { op_index, reg })
        }
    };

    let mut label_to_ir_idx: BTreeMap<u32, usize> = BTreeMap::new();
    let mut referenced: Vec<u32> = Vec::new();

    for (idx, &op) in ops.iter().enumerate() {
        match op {
            IrOp::NopNoise(_)
            | IrOp::VerifySelf
            | IrOp::FinalizeProof
            | IrOp::Halt
            | IrOp::Ret
            | IrOp::Trap => {}
            IrOp::LoadImm { dst, .. } | IrOp::LoadInput { dst, .. } | IrOp::Pop { dst } => {
                check_reg(idx, dst)?
            }
            IrOp::FoldTrace { reg }
            | IrOp::AssertZero { reg, .. }
            | IrOp::AssertNonZero { reg, .. }
            | IrOp::OpaqueGuard { reg } => check_reg(idx, reg)?,
            IrOp::Push { src } => check_reg(idx, src)?,
            IrOp::MixSbox { dst, src }
            | IrOp::LoadMem { dst, addr: src }
            | IrOp::StoreMem { addr: dst, src }
            | IrOp::JmpReg {
                target_reg: dst,
                label_reg: src,
            } => {
                check_reg(idx, dst)?;
                check_reg(idx, src)?;
            }
            IrOp::Rotl { dst, src, bits } | IrOp::Shr { dst, src, bits } => {
                check_reg(idx, dst)?;
                check_reg(idx, src)?;
                if bits >= 64 {
                    return Err(CompileError::InvalidShift {
                        op_index: idx,
                        bits,
                    });
                }
            }
            IrOp::MbaAdd { dst, lhs, rhs }
            | IrOp::MbaSub { dst, lhs, rhs }
            | IrOp::MbaXor { dst, lhs, rhs }
            | IrOp::MbaMul { dst, lhs, rhs }
            | IrOp::BitAnd { dst, lhs, rhs }
            | IrOp::BitOr { dst, lhs, rhs }
            | IrOp::CmpEq { dst, lhs, rhs }
            | IrOp::CmpGe { dst, lhs, rhs } => {
                check_reg(idx, dst)?;
                check_reg(idx, lhs)?;
                check_reg(idx, rhs)?;
            }
            IrOp::Select { dst, cond, a, b } => {
                check_reg(idx, dst)?;
                check_reg(idx, cond)?;
                check_reg(idx, a)?;
                check_reg(idx, b)?;
            }
            IrOp::Label(label) => {
                if label_to_ir_idx.insert(label, idx).is_some() {
                    return Err(CompileError::DuplicateLabel { label });
                }
                if idx + 1 >= ops.len() {
                    return Err(CompileError::LabelAtEndOfProgram { label });
                }
            }
            IrOp::Jmp { label } | IrOp::Call { label } => {
                referenced.push(label);
            }
            IrOp::LoadLabel { dst, label } => {
                check_reg(idx, dst)?;
                referenced.push(label);
            }
            IrOp::Jz { cond, label } | IrOp::Jnz { cond, label } => {
                check_reg(idx, cond)?;
                referenced.push(label);
            }
        }
    }

    for label in referenced {
        if !label_to_ir_idx.contains_key(&label) {
            return Err(CompileError::UndefinedLabel { label });
        }
    }

    Ok(label_to_ir_idx)
}

fn compute_subroutine_min_cost(
    start: usize,
    ops: &[IrOp],
    label_to_ir_idx: &BTreeMap<u32, usize>,
    indirect_targets: &[usize],
    node_cost: &[u64],
) -> Option<u64> {
    let n = ops.len();
    let mut dist = vec![u64::MAX; n];
    let mut heap: BinaryHeap<Reverse<(u64, usize)>> = BinaryHeap::new();
    dist[start] = node_cost[start];
    heap.push(Reverse((node_cost[start], start)));

    while let Some(Reverse((d, u))) = heap.pop() {
        if d > dist[u] {
            continue;
        }
        if matches!(ops[u], IrOp::Ret) {
            return Some(d);
        }
        let relax = |v: usize,
                     extra: u64,
                     dist: &mut [u64],
                     heap: &mut BinaryHeap<Reverse<(u64, usize)>>| {
            let nd = d.saturating_add(extra).saturating_add(node_cost[v]);
            if nd < dist[v] {
                dist[v] = nd;
                heap.push(Reverse((nd, v)));
            }
        };
        match ops[u] {
            IrOp::Halt | IrOp::Trap | IrOp::Ret => {}
            IrOp::Jmp { label } => {
                if let Some(&t) = label_to_ir_idx.get(&label) {
                    relax(t, 0, &mut dist, &mut heap);
                }
            }
            IrOp::JmpReg { .. } => {
                for &t in indirect_targets {
                    relax(t, 0, &mut dist, &mut heap);
                }
            }
            IrOp::Jz { label, .. } | IrOp::Jnz { label, .. } => {
                if let Some(&t) = label_to_ir_idx.get(&label) {
                    relax(t, 0, &mut dist, &mut heap);
                }
                if u + 1 < n {
                    relax(u + 1, 0, &mut dist, &mut heap);
                }
            }
            IrOp::Call { .. } => {
                if u + 1 < n {
                    relax(u + 1, 0, &mut dist, &mut heap);
                }
            }
            _ => {
                if u + 1 < n {
                    relax(u + 1, 0, &mut dist, &mut heap);
                }
            }
        }
    }
    None
}

fn compute_cfv_min_steps(
    ops: &[IrOp],
    label_to_ir_idx: &BTreeMap<u32, usize>,
    node_cost: &[u64],
) -> Vec<Option<u64>> {
    let n = ops.len();
    let mut load_label_targets: Vec<usize> = ops
        .iter()
        .filter_map(|op| match op {
            IrOp::LoadLabel { label, .. } => label_to_ir_idx.get(label).copied(),
            _ => None,
        })
        .collect();
    load_label_targets.sort_unstable();
    load_label_targets.dedup();
    let indirect_targets: Vec<usize> = if load_label_targets.is_empty() {
        label_to_ir_idx.values().copied().collect()
    } else {
        load_label_targets
    };

    let mut sub_cache: BTreeMap<usize, Option<u64>> = BTreeMap::new();
    for &op in ops {
        if let IrOp::Call { label } = op {
            if let Some(&t) = label_to_ir_idx.get(&label) {
                sub_cache.entry(t).or_insert_with(|| {
                    compute_subroutine_min_cost(
                        t,
                        ops,
                        label_to_ir_idx,
                        &indirect_targets,
                        node_cost,
                    )
                });
            }
        }
    }

    let mut dist = vec![u64::MAX; n];
    let mut heap: BinaryHeap<Reverse<(u64, usize)>> = BinaryHeap::new();
    dist[0] = node_cost[0];
    heap.push(Reverse((node_cost[0], 0)));

    while let Some(Reverse((d, u))) = heap.pop() {
        if d > dist[u] {
            continue;
        }
        let relax = |v: usize,
                     extra: u64,
                     dist: &mut [u64],
                     heap: &mut BinaryHeap<Reverse<(u64, usize)>>| {
            let nd = d.saturating_add(extra).saturating_add(node_cost[v]);
            if nd < dist[v] {
                dist[v] = nd;
                heap.push(Reverse((nd, v)));
            }
        };
        match ops[u] {
            IrOp::Halt | IrOp::Trap | IrOp::Ret => {}
            IrOp::Jmp { label } => {
                if let Some(&t) = label_to_ir_idx.get(&label) {
                    relax(t, 0, &mut dist, &mut heap);
                }
            }
            IrOp::JmpReg { .. } => {
                for &t in &indirect_targets {
                    relax(t, 0, &mut dist, &mut heap);
                }
            }
            IrOp::Jz { label, .. } | IrOp::Jnz { label, .. } => {
                if let Some(&t) = label_to_ir_idx.get(&label) {
                    relax(t, 0, &mut dist, &mut heap);
                }
                if u + 1 < n {
                    relax(u + 1, 0, &mut dist, &mut heap);
                }
            }
            IrOp::Call { label } => {
                if let Some(&t) = label_to_ir_idx.get(&label) {
                    relax(t, 0, &mut dist, &mut heap);
                    if u + 1 < n {
                        if let Some(sub_cost) = sub_cache.get(&t).copied().flatten() {
                            relax(u + 1, sub_cost, &mut dist, &mut heap);
                        }
                    }
                }
            }
            _ => {
                if u + 1 < n {
                    relax(u + 1, 0, &mut dist, &mut heap);
                }
            }
        }
    }

    dist.into_iter()
        .map(|d| if d == u64::MAX { None } else { Some(d) })
        .collect()
}

pub fn compile(ops: &[IrOp], stream_nonce: u64) -> CompiledProgram {
    try_compile(ops, stream_nonce).expect("invalid kiwi-vm IR program")
}

pub fn compile_with_random_nonce(ops: &[IrOp]) -> CompiledProgram {
    try_compile_with_random_nonce(ops).expect("invalid kiwi-vm IR program")
}

pub fn try_compile_with_random_nonce(ops: &[IrOp]) -> Result<CompiledProgram, CompileError> {
    try_compile(ops, generate_stream_nonce())
}

pub fn try_compile(ops: &[IrOp], stream_nonce: u64) -> Result<CompiledProgram, CompileError> {
    let has_control_flow = ops.iter().any(|op| {
        matches!(
            op,
            IrOp::Label(_)
                | IrOp::Jmp { .. }
                | IrOp::Jz { .. }
                | IrOp::Jnz { .. }
                | IrOp::Call { .. }
                | IrOp::Ret
                | IrOp::JmpReg { .. }
        )
    });
    try_compile_with_dead_paths(ops, stream_nonce, has_control_flow)
}

pub fn compile_with_dead_paths(
    ops: &[IrOp],
    stream_nonce: u64,
    inject_dead_paths: bool,
) -> CompiledProgram {
    try_compile_with_dead_paths(ops, stream_nonce, inject_dead_paths)
        .expect("invalid kiwi-vm IR program")
}

pub fn try_compile_with_dead_paths(
    ops: &[IrOp],
    stream_nonce: u64,
    inject_dead_paths: bool,
) -> Result<CompiledProgram, CompileError> {
    let label_to_ir_idx = validate_ops(ops)?;

    let mut rng = CompileRng::new(stream_nonce ^ VM_BUILD_ID ^ vm_compile_rng_salt());
    let mut plain: Zeroizing<Vec<u8>> = Zeroizing::new(Vec::with_capacity(ops.len() * 24));
    let mut emitted_non_nop: u64 = 0;
    let mut node_cost: Vec<u64> = vec![0; ops.len()];

    let has_user_cf = ops.iter().any(|op| {
        matches!(
            op,
            IrOp::Label(_)
                | IrOp::Jmp { .. }
                | IrOp::Jz { .. }
                | IrOp::Jnz { .. }
                | IrOp::Call { .. }
                | IrOp::Ret
                | IrOp::JmpReg { .. }
        )
    });

    let mut used_labels: BTreeSet<u32> = label_to_ir_idx.keys().copied().collect();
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
    let mba_mask_b = vm_mba_mask_b();
    let mba_mask_c = vm_mba_mask_c();
    let reg_step_mul = vm_reg_step_mul();
    let reg_step_weyl = vm_reg_step_weyl();
    let reg_salt = vm_reg_op_mask_salt();
    let pc_mask = ((imm_xor_mask >> 32) as u32) ^ (stream_nonce.rotate_left(13) as u32);
    let lid_mask = (imm_xor_mask as u32) ^ (stream_nonce as u32);

    let mut label_to_block_pc: BTreeMap<u32, usize> = BTreeMap::new();
    let mut block_pc_to_label: BTreeMap<usize, u32> = BTreeMap::new();
    let mut fixups: Vec<(usize, u32)> = Vec::new();
    let mut label_imm_fixups: Vec<(usize, u64, u32, u64)> = Vec::new();
    let mut finalize_fixups: Vec<(usize, usize, u64)> = Vec::new();
    let mut seen_finalize = false;

    let push_reg = |buf: &mut Vec<u8>, r: u8| {
        let pc = buf.len();
        let chaff = ((pc as u64).wrapping_mul(reg_step_mul) ^ stream_nonce ^ imm_xor_mask)
            .rotate_right(11) as u8;
        buf.push(encode_reg(r, pc, chaff));
    };

    let mut idx = 0usize;
    while idx < ops.len() {
        let op = ops[idx];
        let allow_inject = !seen_finalize
            && !matches!(
                op,
                IrOp::Halt | IrOp::FinalizeProof | IrOp::Label(_) | IrOp::Ret
            );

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
            node_cost[idx] += 1;
        }
        if inject_dead_paths
            && allow_inject
            && ops.len() >= 6
            && idx > 1
            && (idx == 3 || idx % 11 == 0)
        {
            let lid = alloc_synth_label(&mut used_labels, &mut next_synth_label);
            let probe = (rng.next() & 0x0F) as u8;
            let tmp1 = (probe + 1) & 0x0F;
            let tmp2 = (probe + 2) & 0x0F;
            plain.push(op_opaque_skip());
            push_reg(&mut plain, probe);
            let fixup_pos = plain.len();
            plain.extend_from_slice(&[0u8; 4]);
            plain.extend_from_slice(&(lid ^ lid_mask).to_le_bytes());
            emitted_non_nop += 1;
            node_cost[idx] += 1;

            match rng.next() % 3 {
                0 => {
                    plain.push(op_mba_add());
                    push_reg(&mut plain, tmp1);
                    push_reg(&mut plain, probe);
                    push_reg(&mut plain, tmp2);

                    plain.push(op_mba_xor());
                    push_reg(&mut plain, tmp2);
                    push_reg(&mut plain, tmp1);
                    push_reg(&mut plain, probe);

                    plain.push(op_rotl());
                    push_reg(&mut plain, tmp2);
                    push_reg(&mut plain, tmp2);
                    plain.push(((rng.next() & 63) as u8).max(1));

                    plain.push(op_assert_nonzero());
                    push_reg(&mut plain, tmp2);
                    let d_tag_pc = plain.len() as u64;
                    let d_enc_tag = (rng.next() | 1)
                        ^ imm_xor_mask
                        ^ stream_nonce.rotate_left(VM_IMM_ROT)
                        ^ d_tag_pc.wrapping_mul(reg_step_mul);
                    plain.extend_from_slice(&d_enc_tag.to_le_bytes());
                    plain.push(op_trap());
                }
                1 => {
                    let scratch_slot = 48u64 + (rng.next() & 15);
                    plain.push(op_load_imm());
                    push_reg(&mut plain, tmp1);
                    let imm_pc = plain.len() as u64;
                    let s0 = rng.next();
                    let s1 = scratch_slot.wrapping_sub(s0);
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

                    plain.push(op_store_mem());
                    push_reg(&mut plain, tmp1);
                    push_reg(&mut plain, probe);

                    plain.push(op_load_mem());
                    push_reg(&mut plain, tmp2);
                    push_reg(&mut plain, tmp1);

                    plain.push(op_assert_zero());
                    push_reg(&mut plain, tmp2);
                    let d_tag_pc = plain.len() as u64;
                    let d_enc_tag = (rng.next() | 1)
                        ^ imm_xor_mask
                        ^ stream_nonce.rotate_left(VM_IMM_ROT)
                        ^ d_tag_pc.wrapping_mul(reg_step_mul);
                    plain.extend_from_slice(&d_enc_tag.to_le_bytes());
                    plain.push(op_trap());
                }
                _ => {
                    plain.push(op_push());
                    push_reg(&mut plain, probe);

                    plain.push(op_mix_sbox());
                    push_reg(&mut plain, tmp1);
                    push_reg(&mut plain, probe);

                    plain.push(op_mba_sub());
                    push_reg(&mut plain, tmp1);
                    push_reg(&mut plain, tmp1);
                    push_reg(&mut plain, probe);

                    plain.push(op_pop());
                    push_reg(&mut plain, tmp2);

                    plain.push(op_fold_trace());
                    push_reg(&mut plain, tmp2);
                    plain.push(op_trap());
                }
            }

            plain.push(op_block_sync());
            plain.extend_from_slice(&(lid ^ lid_mask).to_le_bytes());
            let block_pc = plain.len();
            label_to_block_pc.insert(lid, block_pc);
            block_pc_to_label.insert(block_pc, lid);
            let encoded_pc = ((block_pc as u32) ^ pc_mask).to_le_bytes();
            plain[fixup_pos..fixup_pos + 4].copy_from_slice(&encoded_pc);
        }

        if !seen_finalize && idx + 1 < ops.len() {
            let fused = match (op, ops[idx + 1]) {
                (
                    IrOp::MbaAdd {
                        dst: d1,
                        lhs: l1,
                        rhs: r1,
                    },
                    IrOp::MbaXor {
                        dst: d2,
                        lhs: l2,
                        rhs: r2,
                    },
                ) => {
                    plain.push(op_fused_add_xor());
                    for r in [d1, l1, r1, d2, l2, r2] {
                        push_reg(&mut plain, r);
                    }
                    true
                }
                (
                    IrOp::MbaAdd {
                        dst: d1,
                        lhs: l1,
                        rhs: r1,
                    },
                    IrOp::Rotl {
                        dst: d2,
                        src: s2,
                        bits,
                    },
                ) => {
                    plain.push(op_fused_add_rotl());
                    for r in [d1, l1, r1, d2, s2] {
                        push_reg(&mut plain, r);
                    }
                    plain.push(bits & 63);
                    true
                }
                (
                    IrOp::MbaXor {
                        dst: d1,
                        lhs: l1,
                        rhs: r1,
                    },
                    IrOp::Rotl {
                        dst: d2,
                        src: s2,
                        bits,
                    },
                ) => {
                    plain.push(op_fused_xor_rotl());
                    for r in [d1, l1, r1, d2, s2] {
                        push_reg(&mut plain, r);
                    }
                    plain.push(bits & 63);
                    true
                }
                (
                    IrOp::CmpEq {
                        dst: d1,
                        lhs: l1,
                        rhs: r1,
                    },
                    IrOp::AssertNonZero {
                        reg: r2,
                        poison_tag,
                    },
                ) => {
                    plain.push(op_fused_cmpeq_assert_nz());
                    for r in [d1, l1, r1, r2] {
                        push_reg(&mut plain, r);
                    }
                    let tag_pc = plain.len() as u64;
                    let enc_tag = poison_tag
                        ^ imm_xor_mask
                        ^ stream_nonce.rotate_left(VM_IMM_ROT)
                        ^ tag_pc.wrapping_mul(reg_step_mul);
                    plain.extend_from_slice(&enc_tag.to_le_bytes());
                    true
                }
                (
                    IrOp::LoadImm { dst: d1, imm },
                    IrOp::MbaAdd {
                        dst: d2,
                        lhs: l2,
                        rhs: r2,
                    },
                ) => {
                    plain.push(op_fused_load_imm_add());
                    push_reg(&mut plain, d1);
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
                    for r in [d2, l2, r2] {
                        push_reg(&mut plain, r);
                    }
                    true
                }
                (
                    IrOp::LoadImm { dst: d1, imm },
                    IrOp::MbaXor {
                        dst: d2,
                        lhs: l2,
                        rhs: r2,
                    },
                ) => {
                    plain.push(op_fused_load_imm_xor());
                    push_reg(&mut plain, d1);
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
                    for r in [d2, l2, r2] {
                        push_reg(&mut plain, r);
                    }
                    true
                }
                (
                    IrOp::MbaXor {
                        dst: d1,
                        lhs: l1,
                        rhs: r1,
                    },
                    IrOp::MbaAdd {
                        dst: d2,
                        lhs: l2,
                        rhs: r2,
                    },
                ) => {
                    plain.push(op_fused_xor_add());
                    for r in [d1, l1, r1, d2, l2, r2] {
                        push_reg(&mut plain, r);
                    }
                    true
                }
                (
                    IrOp::MixSbox { dst: d1, src: s1 },
                    IrOp::MbaAdd {
                        dst: d2,
                        lhs: l2,
                        rhs: r2,
                    },
                ) => {
                    plain.push(op_fused_sbox_add());
                    for r in [d1, s1, d2, l2, r2] {
                        push_reg(&mut plain, r);
                    }
                    true
                }
                _ => false,
            };
            if fused {
                emitted_non_nop += 1;
                node_cost[idx] += 1;
                node_cost[idx + 1] = 0;
                idx += 2;
                continue;
            }
        }

        let clone_sel = (rng.next() % 3) as u8;

        match op {
            IrOp::NopNoise(junk) => {
                plain.push(op_nop_noise());
                plain.extend_from_slice(&junk.to_le_bytes());
            }
            IrOp::LoadImm { dst, imm } => {
                if !seen_finalize && (rng.next() & 1) == 1 {
                    let lo_raw = imm as u32;
                    let hi_raw = (imm >> 32) as u32;
                    let salt = rng.next() as u32;
                    let xor_fix = rng.next() as u32;

                    plain.push(op_load_imm_lo32());
                    push_reg(&mut plain, dst);
                    let pc1 = plain.len() as u64;
                    let enc_lo = (lo_raw ^ xor_fix)
                        ^ (imm_xor_mask as u32)
                        ^ (stream_nonce.rotate_left(VM_IMM_ROT) as u32)
                        ^ (pc1.wrapping_mul(reg_step_mul) as u32);
                    let enc_salt = salt
                        ^ ((imm_xor_mask >> 32) as u32)
                        ^ (stream_nonce.rotate_right(VM_IMM_ROT) as u32)
                        ^ (pc1.wrapping_mul(reg_step_weyl) as u32);
                    plain.extend_from_slice(&enc_lo.to_le_bytes());
                    plain.extend_from_slice(&enc_salt.to_le_bytes());

                    if (rng.next() & 1) == 0 {
                        plain.push(op_nop_noise());
                        plain.extend_from_slice(&rng.next().to_le_bytes());
                    }

                    plain.push(op_load_imm_hi32_mix());
                    push_reg(&mut plain, dst);
                    let pc2 = plain.len() as u64;
                    let enc_hi = (hi_raw ^ salt)
                        ^ (mba_mask_a as u32)
                        ^ (stream_nonce.rotate_left(VM_IMM_ROT) as u32)
                        ^ (pc2.wrapping_mul(reg_step_mul) as u32);
                    let enc_fix = xor_fix
                        ^ ((mba_mask_a >> 32) as u32)
                        ^ (stream_nonce.rotate_right(VM_IMM_ROT) as u32)
                        ^ (pc2.wrapping_mul(reg_step_weyl) as u32);
                    plain.extend_from_slice(&enc_hi.to_le_bytes());
                    plain.extend_from_slice(&enc_fix.to_le_bytes());

                    emitted_non_nop += 2;
                    node_cost[idx] += 2;
                } else {
                    match clone_sel {
                        0 => {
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
                        }
                        1 => {
                            plain.push(op_load_imm_b());
                            let imm_pc = plain.len() as u64;
                            let s0 = rng.next();
                            let s1 = imm ^ s0;
                            let enc0 = s0
                                ^ imm_xor_mask
                                ^ stream_nonce.rotate_left(VM_IMM_ROT)
                                ^ imm_pc.wrapping_mul(reg_step_mul);
                            let enc1 = s1
                                ^ mba_mask_b
                                ^ stream_nonce.rotate_right(VM_IMM_ROT)
                                ^ imm_pc.wrapping_mul(reg_step_weyl);
                            plain.extend_from_slice(&enc0.to_le_bytes());
                            push_reg(&mut plain, dst);
                            plain.extend_from_slice(&enc1.to_le_bytes());
                        }
                        _ => {
                            plain.push(op_load_imm_c());
                            let imm_pc = plain.len() as u64;
                            let s1 = rng.next();
                            let s0 = imm.wrapping_add(s1);
                            let enc1 = s1
                                ^ mba_mask_c
                                ^ stream_nonce.rotate_right(VM_IMM_ROT)
                                ^ imm_pc.wrapping_mul(reg_step_weyl);
                            let enc0 = s0
                                ^ imm_xor_mask
                                ^ stream_nonce.rotate_left(VM_IMM_ROT)
                                ^ imm_pc.wrapping_mul(reg_step_mul);
                            plain.extend_from_slice(&enc1.to_le_bytes());
                            plain.extend_from_slice(&enc0.to_le_bytes());
                            push_reg(&mut plain, dst);
                        }
                    }
                    emitted_non_nop += 1;
                    node_cost[idx] += 1;
                }
            }
            IrOp::LoadLabel { dst, label } => {
                plain.push(op_load_imm());
                push_reg(&mut plain, dst);
                let enc_pos = plain.len();
                let imm_pc = enc_pos as u64;
                let s0 = rng.next();
                plain.extend_from_slice(&[0u8; 16]);
                label_imm_fixups.push((enc_pos, imm_pc, label, s0));
                emitted_non_nop += 1;
                node_cost[idx] += 1;
            }
            IrOp::LoadInput { dst, slot } => {
                plain.push(op_load_input());
                push_reg(&mut plain, dst);
                let slot_pc = plain.len() as u8;
                let masked_slot = slot ^ slot_pc.wrapping_mul(reg_salt) ^ (imm_xor_mask as u8);
                plain.push(masked_slot);
                emitted_non_nop += 1;
                node_cost[idx] += 1;
            }
            IrOp::MbaAdd { dst, lhs, rhs } => {
                let (opc, order) = match clone_sel {
                    0 => (op_mba_add(), [dst, lhs, rhs]),
                    1 => (op_mba_add_b(), [lhs, dst, rhs]),
                    _ => (op_mba_add_c(), [rhs, lhs, dst]),
                };
                plain.push(opc);
                for r in order {
                    push_reg(&mut plain, r);
                }
                emitted_non_nop += 1;
                node_cost[idx] += 1;
            }
            IrOp::MbaSub { dst, lhs, rhs } => {
                let (opc, order) = match clone_sel {
                    0 => (op_mba_sub(), [dst, lhs, rhs]),
                    1 => (op_mba_sub_b(), [lhs, dst, rhs]),
                    _ => (op_mba_sub_c(), [rhs, lhs, dst]),
                };
                plain.push(opc);
                for r in order {
                    push_reg(&mut plain, r);
                }
                emitted_non_nop += 1;
                node_cost[idx] += 1;
            }
            IrOp::MbaXor { dst, lhs, rhs } => {
                let (opc, order) = match clone_sel {
                    0 => (op_mba_xor(), [dst, lhs, rhs]),
                    1 => (op_mba_xor_b(), [lhs, rhs, dst]),
                    _ => (op_mba_xor_c(), [rhs, dst, lhs]),
                };
                plain.push(opc);
                for r in order {
                    push_reg(&mut plain, r);
                }
                emitted_non_nop += 1;
                node_cost[idx] += 1;
            }
            IrOp::MbaMul { dst, lhs, rhs } => {
                plain.push(op_mba_mul());
                for r in [dst, lhs, rhs] {
                    push_reg(&mut plain, r);
                }
                emitted_non_nop += 1;
                node_cost[idx] += 1;
            }
            IrOp::BitAnd { dst, lhs, rhs } => {
                plain.push(op_bit_and());
                for r in [dst, lhs, rhs] {
                    push_reg(&mut plain, r);
                }
                emitted_non_nop += 1;
                node_cost[idx] += 1;
            }
            IrOp::BitOr { dst, lhs, rhs } => {
                plain.push(op_bit_or());
                for r in [dst, lhs, rhs] {
                    push_reg(&mut plain, r);
                }
                emitted_non_nop += 1;
                node_cost[idx] += 1;
            }
            IrOp::Rotl { dst, src, bits } => {
                match clone_sel {
                    0 => {
                        plain.push(op_rotl());
                        push_reg(&mut plain, dst);
                        push_reg(&mut plain, src);
                        plain.push(bits & 63);
                    }
                    1 => {
                        plain.push(op_rotl_b());
                        push_reg(&mut plain, src);
                        let bp = plain.len() as u8;
                        plain.push((bits & 63) ^ (bp.wrapping_mul(reg_salt) & 63));
                        push_reg(&mut plain, dst);
                    }
                    _ => {
                        plain.push(op_rotl_c());
                        let bp = plain.len() as u8;
                        plain.push((bits & 63) ^ (bp.wrapping_mul(reg_salt) & 63));
                        push_reg(&mut plain, dst);
                        push_reg(&mut plain, src);
                    }
                }
                emitted_non_nop += 1;
                node_cost[idx] += 1;
            }
            IrOp::Shr { dst, src, bits } => {
                plain.push(op_shr());
                push_reg(&mut plain, dst);
                push_reg(&mut plain, src);
                plain.push(bits & 63);
                emitted_non_nop += 1;
                node_cost[idx] += 1;
            }
            IrOp::CmpEq { dst, lhs, rhs } => {
                let (opc, order) = match clone_sel {
                    0 => (op_cmpeq(), [dst, lhs, rhs]),
                    1 => (op_cmpeq_b(), [lhs, rhs, dst]),
                    _ => (op_cmpeq_c(), [rhs, dst, lhs]),
                };
                plain.push(opc);
                for r in order {
                    push_reg(&mut plain, r);
                }
                emitted_non_nop += 1;
                node_cost[idx] += 1;
            }
            IrOp::CmpGe { dst, lhs, rhs } => {
                let (opc, order) = if (rng.next() & 1) == 1 {
                    (op_cmpge_b(), [lhs, dst, rhs])
                } else {
                    (op_cmpge(), [dst, lhs, rhs])
                };
                plain.push(opc);
                for r in order {
                    push_reg(&mut plain, r);
                }
                emitted_non_nop += 1;
                node_cost[idx] += 1;
            }
            IrOp::FoldTrace { reg } => {
                plain.push(op_fold_trace());
                push_reg(&mut plain, reg);
                emitted_non_nop += 1;
                node_cost[idx] += 1;
            }
            IrOp::AssertZero { reg, poison_tag } => {
                match clone_sel {
                    0 => {
                        plain.push(op_assert_zero());
                        push_reg(&mut plain, reg);
                        let tag_pc = plain.len() as u64;
                        let enc_tag = poison_tag
                            ^ imm_xor_mask
                            ^ stream_nonce.rotate_left(VM_IMM_ROT)
                            ^ tag_pc.wrapping_mul(reg_step_mul);
                        plain.extend_from_slice(&enc_tag.to_le_bytes());
                    }
                    1 => {
                        plain.push(op_assert_zero_b());
                        let tag_pc = plain.len() as u64;
                        let enc_tag = poison_tag
                            ^ imm_xor_mask
                            ^ stream_nonce.rotate_left(VM_IMM_ROT)
                            ^ tag_pc.wrapping_mul(reg_step_mul);
                        plain.extend_from_slice(&enc_tag.to_le_bytes());
                        push_reg(&mut plain, reg);
                    }
                    _ => {
                        plain.push(op_assert_zero_c());
                        push_reg(&mut plain, reg);
                        let tag_pc = plain.len() as u64;
                        let enc_tag = poison_tag
                            ^ mba_mask_a
                            ^ stream_nonce.rotate_right(VM_IMM_ROT)
                            ^ tag_pc.wrapping_mul(reg_step_weyl);
                        plain.extend_from_slice(&enc_tag.to_le_bytes());
                    }
                }
                emitted_non_nop += 1;
                node_cost[idx] += 1;
            }
            IrOp::AssertNonZero { reg, poison_tag } => {
                match clone_sel {
                    0 => {
                        plain.push(op_assert_nonzero());
                        push_reg(&mut plain, reg);
                        let tag_pc = plain.len() as u64;
                        let enc_tag = poison_tag
                            ^ imm_xor_mask
                            ^ stream_nonce.rotate_left(VM_IMM_ROT)
                            ^ tag_pc.wrapping_mul(reg_step_mul);
                        plain.extend_from_slice(&enc_tag.to_le_bytes());
                    }
                    1 => {
                        plain.push(op_assert_nonzero_b());
                        let tag_pc = plain.len() as u64;
                        let enc_tag = poison_tag
                            ^ imm_xor_mask
                            ^ stream_nonce.rotate_left(VM_IMM_ROT)
                            ^ tag_pc.wrapping_mul(reg_step_mul);
                        plain.extend_from_slice(&enc_tag.to_le_bytes());
                        push_reg(&mut plain, reg);
                    }
                    _ => {
                        plain.push(op_assert_nonzero_c());
                        push_reg(&mut plain, reg);
                        let tag_pc = plain.len() as u64;
                        let enc_tag = poison_tag
                            ^ mba_mask_b
                            ^ stream_nonce.rotate_right(VM_IMM_ROT)
                            ^ tag_pc.wrapping_mul(reg_step_weyl);
                        plain.extend_from_slice(&enc_tag.to_le_bytes());
                    }
                }
                emitted_non_nop += 1;
                node_cost[idx] += 1;
            }
            IrOp::Select { dst, cond, a, b } => {
                plain.push(op_select());
                for r in [dst, cond, a, b] {
                    push_reg(&mut plain, r);
                }
                emitted_non_nop += 1;
                node_cost[idx] += 1;
            }
            IrOp::MixSbox { dst, src } => {
                plain.push(op_mix_sbox());
                push_reg(&mut plain, dst);
                push_reg(&mut plain, src);
                emitted_non_nop += 1;
                node_cost[idx] += 1;
            }
            IrOp::Push { src } => {
                plain.push(op_push());
                push_reg(&mut plain, src);
                emitted_non_nop += 1;
                node_cost[idx] += 1;
            }
            IrOp::Pop { dst } => {
                plain.push(op_pop());
                push_reg(&mut plain, dst);
                emitted_non_nop += 1;
                node_cost[idx] += 1;
            }
            IrOp::LoadMem { dst, addr } => {
                plain.push(op_load_mem());
                push_reg(&mut plain, dst);
                push_reg(&mut plain, addr);
                emitted_non_nop += 1;
                node_cost[idx] += 1;
            }
            IrOp::StoreMem { addr, src } => {
                plain.push(op_store_mem());
                push_reg(&mut plain, addr);
                push_reg(&mut plain, src);
                emitted_non_nop += 1;
                node_cost[idx] += 1;
            }
            IrOp::JmpReg {
                target_reg,
                label_reg,
            } => {
                plain.push(op_jmp_reg());
                push_reg(&mut plain, target_reg);
                push_reg(&mut plain, label_reg);
                emitted_non_nop += 1;
                node_cost[idx] += 1;
            }
            IrOp::VerifySelf => {
                plain.push(op_verify_self());
                emitted_non_nop += 1;
                node_cost[idx] += 1;
            }
            IrOp::OpaqueGuard { reg } => {
                plain.push(op_opaque_guard());
                push_reg(&mut plain, reg);
                emitted_non_nop += 1;
                node_cost[idx] += 1;
            }
            IrOp::Label(label_id) => {
                plain.push(op_block_sync());
                plain.extend_from_slice(&(label_id ^ lid_mask).to_le_bytes());
                let block_pc = plain.len();
                label_to_block_pc.insert(label_id, block_pc);
                block_pc_to_label.insert(block_pc, label_id);
            }
            IrOp::Jmp { label } => {
                plain.push(op_jmp());
                let fixup_pos = plain.len();
                plain.extend_from_slice(&[0u8; 4]);
                plain.extend_from_slice(&(label ^ lid_mask).to_le_bytes());
                fixups.push((fixup_pos, label));
                emitted_non_nop += 1;
                node_cost[idx] += 1;
            }
            IrOp::Jz { cond, label } => {
                plain.push(op_jz());
                push_reg(&mut plain, cond);
                let fixup_pos = plain.len();
                plain.extend_from_slice(&[0u8; 4]);
                plain.extend_from_slice(&(label ^ lid_mask).to_le_bytes());
                fixups.push((fixup_pos, label));
                emitted_non_nop += 1;
                node_cost[idx] += 1;
            }
            IrOp::Jnz { cond, label } => {
                plain.push(op_jnz());
                push_reg(&mut plain, cond);
                let fixup_pos = plain.len();
                plain.extend_from_slice(&[0u8; 4]);
                plain.extend_from_slice(&(label ^ lid_mask).to_le_bytes());
                fixups.push((fixup_pos, label));
                emitted_non_nop += 1;
                node_cost[idx] += 1;
            }
            IrOp::Call { label } => {
                plain.push(op_call());
                let fixup_pos = plain.len();
                plain.extend_from_slice(&[0u8; 4]);
                plain.extend_from_slice(&(label ^ lid_mask).to_le_bytes());
                fixups.push((fixup_pos, label));
                emitted_non_nop += 1;
                node_cost[idx] += 1;
            }
            IrOp::Ret => {
                plain.push(op_ret());
                emitted_non_nop += 1;
                node_cost[idx] += 1;
            }
            IrOp::Trap => {
                plain.push(op_trap());
                emitted_non_nop += 1;
                node_cost[idx] += 1;
            }
            IrOp::FinalizeProof => {
                seen_finalize = true;
                emitted_non_nop += 1;
                node_cost[idx] += 1;
                plain.push(op_finalize_proof());
                let mode_pc = plain.len() as u8;
                let mode_byte = if has_user_cf { 1u8 } else { 0u8 };
                plain.push(mode_byte ^ mode_pc.wrapping_mul(reg_salt));
                let exp_pos = plain.len();
                plain.extend_from_slice(&[0u8; 8]);
                finalize_fixups.push((exp_pos, idx, emitted_non_nop));
            }
            IrOp::Halt => {
                plain.push(op_halt());
            }
        }
        idx += 1;
    }

    for (fixup_pos, label_id) in fixups {
        let target_pc = *label_to_block_pc
            .get(&label_id)
            .ok_or(CompileError::UndefinedLabel { label: label_id })?;
        let encoded_pc = ((target_pc as u32) ^ pc_mask).to_le_bytes();
        plain[fixup_pos..fixup_pos + 4].copy_from_slice(&encoded_pc);
    }

    for (enc_pos, imm_pc, label_id, s0) in label_imm_fixups {
        let target_pc = *label_to_block_pc
            .get(&label_id)
            .ok_or(CompileError::UndefinedLabel { label: label_id })?;
        let encoded_target = (target_pc as u64) ^ (pc_mask as u64);
        let s1 = encoded_target.wrapping_sub(s0);
        let enc0 = s0
            ^ imm_xor_mask
            ^ stream_nonce.rotate_left(VM_IMM_ROT)
            ^ imm_pc.wrapping_mul(reg_step_mul);
        let enc1 = s1
            ^ mba_mask_a
            ^ stream_nonce.rotate_right(VM_IMM_ROT)
            ^ imm_pc.wrapping_mul(reg_step_weyl);
        plain[enc_pos..enc_pos + 8].copy_from_slice(&enc0.to_le_bytes());
        plain[enc_pos + 8..enc_pos + 16].copy_from_slice(&enc1.to_le_bytes());
    }

    let cfv_min = if has_user_cf {
        Some(compute_cfv_min_steps(ops, &label_to_ir_idx, &node_cost))
    } else {
        None
    };

    for (exp_pos, ir_idx, straight_ops) in finalize_fixups {
        let expected = match &cfv_min {
            Some(dists) => dists.get(ir_idx).copied().flatten().unwrap_or(1).max(1),
            None => straight_ops,
        };
        let enc_exp = expected
            ^ imm_xor_mask
            ^ stream_nonce.rotate_right(VM_IMM_ROT)
            ^ (exp_pos as u64).wrapping_mul(reg_step_weyl);
        plain[exp_pos..exp_pos + 8].copy_from_slice(&enc_exp.to_le_bytes());
    }

    let (mut ks_s0, mut ks_s1, mut prev_cipher) = vm_init_keystream(stream_nonce);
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

    Ok(CompiledProgram {
        build_id: VM_BUILD_ID,
        stream_nonce,
        ciphertext,
        mac,
    })
}

#[inline(never)]
pub(crate) fn compute_program_mac(build_id: u64, stream_nonce: u64, ciphertext: &[u8]) -> [u8; 32] {
    let mut salt = [0u8; 16];
    salt[0..8].copy_from_slice(&build_id.to_le_bytes());
    salt[8..16].copy_from_slice(&stream_nonce.to_le_bytes());
    let key = Zeroizing::new(vm_wb_derive_key(vm_dom_mac(), &salt));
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
