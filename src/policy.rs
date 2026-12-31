use crate::compiler::{compile_with_dead_paths, CompiledProgram, IrOp};
use crate::generated::{
    precompiled_policy_b_nonce, precompiled_policy_nonce, precompiled_policy_v2_b_nonce,
    precompiled_policy_v2_nonce, vm_dom_policy_tag, vm_trace_salt, vm_wb_derive_key,
    PRECOMPILED_POLICY_B_CIPHERTEXT, PRECOMPILED_POLICY_B_MAC, PRECOMPILED_POLICY_CIPHERTEXT,
    PRECOMPILED_POLICY_MAC, PRECOMPILED_POLICY_V2_B_CIPHERTEXT, PRECOMPILED_POLICY_V2_B_MAC,
    PRECOMPILED_POLICY_V2_CIPHERTEXT, PRECOMPILED_POLICY_V2_MAC, VM_BUILD_ID,
};
use zeroize::{Zeroize, Zeroizing};

pub fn precompiled_entitlement_policy() -> CompiledProgram {
    CompiledProgram {
        build_id: VM_BUILD_ID,
        stream_nonce: precompiled_policy_nonce(),
        ciphertext: PRECOMPILED_POLICY_CIPHERTEXT.to_vec(),
        mac: PRECOMPILED_POLICY_MAC,
    }
}

pub fn precompiled_entitlement_policy_pair() -> (CompiledProgram, CompiledProgram) {
    (
        precompiled_entitlement_policy(),
        CompiledProgram {
            build_id: VM_BUILD_ID,
            stream_nonce: precompiled_policy_b_nonce(),
            ciphertext: PRECOMPILED_POLICY_B_CIPHERTEXT.to_vec(),
            mac: PRECOMPILED_POLICY_B_MAC,
        },
    )
}

pub fn precompiled_entitlement_policy_v2() -> CompiledProgram {
    CompiledProgram {
        build_id: VM_BUILD_ID,
        stream_nonce: precompiled_policy_v2_nonce(),
        ciphertext: PRECOMPILED_POLICY_V2_CIPHERTEXT.to_vec(),
        mac: PRECOMPILED_POLICY_V2_MAC,
    }
}

pub fn precompiled_entitlement_policy_v2_pair() -> (CompiledProgram, CompiledProgram) {
    (
        precompiled_entitlement_policy_v2(),
        CompiledProgram {
            build_id: VM_BUILD_ID,
            stream_nonce: precompiled_policy_v2_b_nonce(),
            ciphertext: PRECOMPILED_POLICY_V2_B_CIPHERTEXT.to_vec(),
            mac: PRECOMPILED_POLICY_V2_B_MAC,
        },
    )
}

pub const SLOT_TIER_CODE: u8 = 0;
pub const SLOT_REQUIRED_TIER: u8 = 1;
pub const SLOT_DEBUG_MASK: u8 = 2;
pub const SLOT_PE_HASH_LO: u8 = 3;
pub const SLOT_PE_HASH_HI: u8 = 4;
pub const SLOT_EXPECTED_PE_LO: u8 = 5;
pub const SLOT_EXPECTED_PE_HI: u8 = 6;
pub const SLOT_NOW_EPOCH: u8 = 7;
pub const SLOT_TOKEN_EXP: u8 = 8;
pub const SLOT_SESSION_NONCE: u8 = 9;
pub const SLOT_RDATA_HASH_LO: u8 = 10;
pub const SLOT_RDATA_HASH_HI: u8 = 11;
pub const SLOT_EXPECTED_RDATA_LO: u8 = 12;
pub const SLOT_EXPECTED_RDATA_HI: u8 = 13;

pub const ENTITLEMENT_V2_SLOTS: usize = 30;
pub const V2_SLOT_TIER_CODE: u8 = 0;
pub const V2_SLOT_REQUIRED_TIER: u8 = 1;
pub const V2_SLOT_DEBUG_MASK: u8 = 2;
pub const V2_SLOT_TEXT_W0: u8 = 3;
pub const V2_SLOT_EXPECTED_TEXT_W0: u8 = 7;
pub const V2_SLOT_RDATA_W0: u8 = 11;
pub const V2_SLOT_EXPECTED_RDATA_W0: u8 = 15;
pub const V2_SLOT_STRUCT_W0: u8 = 19;
pub const V2_SLOT_EXPECTED_STRUCT_W0: u8 = 23;
pub const V2_SLOT_NOW_EPOCH: u8 = 27;
pub const V2_SLOT_TOKEN_EXP: u8 = 28;
pub const V2_SLOT_SESSION_NONCE: u8 = 29;

fn bytes32_to_words(b: &[u8; 32]) -> [u64; 4] {
    [
        u64::from_le_bytes(b[0..8].try_into().unwrap()),
        u64::from_le_bytes(b[8..16].try_into().unwrap()),
        u64::from_le_bytes(b[16..24].try_into().unwrap()),
        u64::from_le_bytes(b[24..32].try_into().unwrap()),
    ]
}

#[allow(clippy::too_many_arguments)]
pub fn pack_entitlement_v2_inputs(
    tier_code: u64,
    required_tier: u64,
    debug_mask: u64,
    text_hash: &[u8; 32],
    expected_text_hash: &[u8; 32],
    rdata_hash: &[u8; 32],
    expected_rdata_hash: &[u8; 32],
    structural_hash: &[u8; 32],
    expected_structural_hash: &[u8; 32],
    now_epoch: u64,
    token_exp: u64,
    session_nonce: u64,
) -> [u64; ENTITLEMENT_V2_SLOTS] {
    let tw = bytes32_to_words(text_hash);
    let etw = bytes32_to_words(expected_text_hash);
    let rw = bytes32_to_words(rdata_hash);
    let erw = bytes32_to_words(expected_rdata_hash);
    let sw = bytes32_to_words(structural_hash);
    let esw = bytes32_to_words(expected_structural_hash);
    [
        tier_code,
        required_tier,
        debug_mask,
        tw[0],
        tw[1],
        tw[2],
        tw[3],
        etw[0],
        etw[1],
        etw[2],
        etw[3],
        rw[0],
        rw[1],
        rw[2],
        rw[3],
        erw[0],
        erw[1],
        erw[2],
        erw[3],
        sw[0],
        sw[1],
        sw[2],
        sw[3],
        esw[0],
        esw[1],
        esw[2],
        esw[3],
        now_epoch,
        token_exp,
        session_nonce,
    ]
}

fn derive_policy_tag(stream_nonce: u64, idx: u64) -> u64 {
    let tag_key = Zeroizing::new(vm_wb_derive_key(
        vm_dom_policy_tag(),
        &stream_nonce.to_le_bytes(),
    ));
    let tag_base = vm_trace_salt() ^ stream_nonce;
    let mut h = blake3::Hasher::new_keyed(&tag_key);
    h.update(&tag_base.to_le_bytes());
    h.update(&idx.to_le_bytes());
    let out = u64::from_le_bytes(h.finalize().as_bytes()[0..8].try_into().unwrap()) | 1;
    h.reset();
    h.zeroize();
    out
}

pub fn entitlement_policy_ir(stream_nonce: u64) -> Vec<IrOp> {
    use IrOp::*;
    let derive_tag = |idx: u64| derive_policy_tag(stream_nonce, idx);

    vec![
        VerifySelf,
        LoadInput {
            dst: 0,
            slot: SLOT_TIER_CODE,
        },
        LoadInput {
            dst: 1,
            slot: SLOT_REQUIRED_TIER,
        },
        LoadInput {
            dst: 2,
            slot: SLOT_DEBUG_MASK,
        },
        LoadInput {
            dst: 3,
            slot: SLOT_PE_HASH_LO,
        },
        LoadInput {
            dst: 4,
            slot: SLOT_PE_HASH_HI,
        },
        LoadInput {
            dst: 5,
            slot: SLOT_EXPECTED_PE_LO,
        },
        LoadInput {
            dst: 6,
            slot: SLOT_EXPECTED_PE_HI,
        },
        LoadInput {
            dst: 7,
            slot: SLOT_NOW_EPOCH,
        },
        LoadInput {
            dst: 8,
            slot: SLOT_TOKEN_EXP,
        },
        LoadInput {
            dst: 9,
            slot: SLOT_SESSION_NONCE,
        },
        Push { src: 9 },
        OpaqueGuard { reg: 3 },
        BitOr {
            dst: 10,
            lhs: 3,
            rhs: 4,
        },
        AssertNonZero {
            reg: 10,
            poison_tag: derive_tag(6),
        },
        LoadImm { dst: 11, imm: 1 },
        CmpGe {
            dst: 12,
            lhs: 7,
            rhs: 11,
        },
        AssertNonZero {
            reg: 12,
            poison_tag: derive_tag(7),
        },
        CmpGe {
            dst: 10,
            lhs: 0,
            rhs: 1,
        },
        AssertNonZero {
            reg: 10,
            poison_tag: derive_tag(1),
        },
        AssertZero {
            reg: 2,
            poison_tag: derive_tag(2),
        },
        CmpEq {
            dst: 11,
            lhs: 3,
            rhs: 5,
        },
        CmpEq {
            dst: 12,
            lhs: 4,
            rhs: 6,
        },
        MbaAdd {
            dst: 13,
            lhs: 11,
            rhs: 12,
        },
        LoadImm { dst: 14, imm: 2 },
        CmpEq {
            dst: 15,
            lhs: 13,
            rhs: 14,
        },
        AssertNonZero {
            reg: 15,
            poison_tag: derive_tag(3),
        },
        CmpGe {
            dst: 11,
            lhs: 8,
            rhs: 7,
        },
        AssertNonZero {
            reg: 11,
            poison_tag: derive_tag(4),
        },
        LoadInput {
            dst: 5,
            slot: SLOT_RDATA_HASH_LO,
        },
        LoadInput {
            dst: 6,
            slot: SLOT_RDATA_HASH_HI,
        },
        LoadInput {
            dst: 10,
            slot: SLOT_EXPECTED_RDATA_LO,
        },
        LoadInput {
            dst: 11,
            slot: SLOT_EXPECTED_RDATA_HI,
        },
        CmpEq {
            dst: 12,
            lhs: 5,
            rhs: 10,
        },
        CmpEq {
            dst: 13,
            lhs: 6,
            rhs: 11,
        },
        MbaAdd {
            dst: 15,
            lhs: 12,
            rhs: 13,
        },
        CmpEq {
            dst: 15,
            lhs: 15,
            rhs: 14,
        },
        AssertNonZero {
            reg: 15,
            poison_tag: derive_tag(5),
        },
        FoldTrace { reg: 5 },
        FoldTrace { reg: 6 },
        Pop { dst: 14 },
        MbaXor {
            dst: 12,
            lhs: 3,
            rhs: 14,
        },
        Rotl {
            dst: 12,
            src: 12,
            bits: 17,
        },
        MixSbox { dst: 12, src: 12 },
        MbaAdd {
            dst: 13,
            lhs: 12,
            rhs: 4,
        },
        MbaXor {
            dst: 13,
            lhs: 13,
            rhs: 0,
        },
        FoldTrace { reg: 12 },
        FoldTrace { reg: 13 },
        FoldTrace { reg: 14 },
        VerifySelf,
        FinalizeProof,
        Halt,
    ]
}

pub fn entitlement_policy_v2_ir(stream_nonce: u64) -> Vec<IrOp> {
    use IrOp::*;
    let derive_tag = |idx: u64| derive_policy_tag(stream_nonce, idx + 100);

    let mut ops = vec![
        VerifySelf,
        LoadInput {
            dst: 0,
            slot: V2_SLOT_TIER_CODE,
        },
        LoadInput {
            dst: 1,
            slot: V2_SLOT_REQUIRED_TIER,
        },
        LoadInput {
            dst: 2,
            slot: V2_SLOT_DEBUG_MASK,
        },
        LoadInput {
            dst: 7,
            slot: V2_SLOT_NOW_EPOCH,
        },
        LoadInput {
            dst: 8,
            slot: V2_SLOT_TOKEN_EXP,
        },
        LoadInput {
            dst: 9,
            slot: V2_SLOT_SESSION_NONCE,
        },
        Push { src: 9 },
        OpaqueGuard { reg: 7 },
        LoadImm { dst: 11, imm: 1 },
        CmpGe {
            dst: 12,
            lhs: 7,
            rhs: 11,
        },
        AssertNonZero {
            reg: 12,
            poison_tag: derive_tag(1),
        },
        CmpGe {
            dst: 10,
            lhs: 0,
            rhs: 1,
        },
        AssertNonZero {
            reg: 10,
            poison_tag: derive_tag(2),
        },
        AssertZero {
            reg: 2,
            poison_tag: derive_tag(3),
        },
        CmpGe {
            dst: 11,
            lhs: 8,
            rhs: 7,
        },
        AssertNonZero {
            reg: 11,
            poison_tag: derive_tag(4),
        },
    ];

    for (base_a, base_e, tag_nz, tag_eq) in [
        (V2_SLOT_TEXT_W0, V2_SLOT_EXPECTED_TEXT_W0, 5u64, 6u64),
        (V2_SLOT_RDATA_W0, V2_SLOT_EXPECTED_RDATA_W0, 7u64, 8u64),
        (V2_SLOT_STRUCT_W0, V2_SLOT_EXPECTED_STRUCT_W0, 9u64, 10u64),
    ] {
        ops.extend([
            LoadInput {
                dst: 3,
                slot: base_a,
            },
            LoadInput {
                dst: 4,
                slot: base_a + 1,
            },
            LoadInput {
                dst: 5,
                slot: base_a + 2,
            },
            LoadInput {
                dst: 6,
                slot: base_a + 3,
            },
            BitOr {
                dst: 10,
                lhs: 3,
                rhs: 4,
            },
            BitOr {
                dst: 11,
                lhs: 5,
                rhs: 6,
            },
            BitOr {
                dst: 10,
                lhs: 10,
                rhs: 11,
            },
            AssertNonZero {
                reg: 10,
                poison_tag: derive_tag(tag_nz),
            },
            LoadInput {
                dst: 10,
                slot: base_e,
            },
            LoadInput {
                dst: 11,
                slot: base_e + 1,
            },
            LoadInput {
                dst: 12,
                slot: base_e + 2,
            },
            LoadInput {
                dst: 13,
                slot: base_e + 3,
            },
            CmpEq {
                dst: 10,
                lhs: 3,
                rhs: 10,
            },
            CmpEq {
                dst: 11,
                lhs: 4,
                rhs: 11,
            },
            CmpEq {
                dst: 12,
                lhs: 5,
                rhs: 12,
            },
            CmpEq {
                dst: 13,
                lhs: 6,
                rhs: 13,
            },
            MbaAdd {
                dst: 10,
                lhs: 10,
                rhs: 11,
            },
            MbaAdd {
                dst: 12,
                lhs: 12,
                rhs: 13,
            },
            MbaAdd {
                dst: 14,
                lhs: 10,
                rhs: 12,
            },
            LoadImm { dst: 15, imm: 4 },
            CmpEq {
                dst: 14,
                lhs: 14,
                rhs: 15,
            },
            AssertNonZero {
                reg: 14,
                poison_tag: derive_tag(tag_eq),
            },
            FoldTrace { reg: 3 },
            FoldTrace { reg: 4 },
            FoldTrace { reg: 5 },
            FoldTrace { reg: 6 },
        ]);
    }

    ops.extend([
        Pop { dst: 14 },
        LoadInput {
            dst: 3,
            slot: V2_SLOT_TEXT_W0,
        },
        LoadInput {
            dst: 4,
            slot: V2_SLOT_STRUCT_W0,
        },
        MbaXor {
            dst: 12,
            lhs: 3,
            rhs: 14,
        },
        Rotl {
            dst: 12,
            src: 12,
            bits: 17,
        },
        MixSbox { dst: 12, src: 12 },
        MbaAdd {
            dst: 13,
            lhs: 12,
            rhs: 4,
        },
        MbaXor {
            dst: 13,
            lhs: 13,
            rhs: 0,
        },
        FoldTrace { reg: 12 },
        FoldTrace { reg: 13 },
        FoldTrace { reg: 14 },
        VerifySelf,
        FinalizeProof,
        Halt,
    ]);

    ops
}

pub fn build_entitlement_policy(stream_nonce: u64) -> CompiledProgram {
    let program = entitlement_policy_ir(stream_nonce);
    compile_with_dead_paths(&program, stream_nonce, true)
}

pub fn build_entitlement_policy_v2(stream_nonce: u64) -> CompiledProgram {
    let program = entitlement_policy_v2_ir(stream_nonce);
    compile_with_dead_paths(&program, stream_nonce, true)
}
