use crate::compiler::{compile_with_dead_paths, CompiledProgram, IrOp};
use crate::generated::{
    precompiled_policy_b_nonce, precompiled_policy_nonce, vm_policy_tag_key, vm_trace_salt,
    PRECOMPILED_POLICY_B_CIPHERTEXT, PRECOMPILED_POLICY_B_MAC, PRECOMPILED_POLICY_CIPHERTEXT,
    PRECOMPILED_POLICY_MAC, VM_BUILD_ID,
};
use zeroize::Zeroize;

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

pub fn entitlement_policy_ir(stream_nonce: u64) -> Vec<IrOp> {
    use IrOp::*;
    let tag_key = vm_policy_tag_key();
    let tag_base = vm_trace_salt() ^ stream_nonce;
    let derive_tag = |idx: u64| -> u64 {
        let mut h = blake3::Hasher::new_keyed(&tag_key);
        h.update(&tag_base.to_le_bytes());
        h.update(&idx.to_le_bytes());
        let out = u64::from_le_bytes(h.finalize().as_bytes()[0..8].try_into().unwrap()) | 1;
        h.reset();
        h.zeroize();
        out
    };

    vec![
        VerifySelf,
        LoadInput { dst: 0, slot: SLOT_TIER_CODE },
        LoadInput { dst: 1, slot: SLOT_REQUIRED_TIER },
        LoadInput { dst: 2, slot: SLOT_DEBUG_MASK },
        LoadInput { dst: 3, slot: SLOT_PE_HASH_LO },
        LoadInput { dst: 4, slot: SLOT_PE_HASH_HI },
        LoadInput { dst: 5, slot: SLOT_EXPECTED_PE_LO },
        LoadInput { dst: 6, slot: SLOT_EXPECTED_PE_HI },
        LoadInput { dst: 7, slot: SLOT_NOW_EPOCH },
        LoadInput { dst: 8, slot: SLOT_TOKEN_EXP },
        LoadInput { dst: 9, slot: SLOT_SESSION_NONCE },
        Push { src: 9 },
        OpaqueGuard { reg: 3 },
        // Non-zero invariants: (pe_lo | pe_hi) != 0 and now_epoch >= 1
        // Prevents empty-input or all-zero input policy bypasses.
        BitOr { dst: 10, lhs: 3, rhs: 4 },
        AssertNonZero { reg: 10, poison_tag: derive_tag(6) },
        LoadImm { dst: 11, imm: 1 },
        CmpGe { dst: 12, lhs: 7, rhs: 11 },
        AssertNonZero { reg: 12, poison_tag: derive_tag(7) },
        // Tier check
        CmpGe { dst: 10, lhs: 0, rhs: 1 },
        AssertNonZero { reg: 10, poison_tag: derive_tag(1) },
        // Anti-debug check
        AssertZero { reg: 2, poison_tag: derive_tag(2) },
        // PE .text hash match
        CmpEq { dst: 11, lhs: 3, rhs: 5 },
        CmpEq { dst: 12, lhs: 4, rhs: 6 },
        MbaAdd { dst: 13, lhs: 11, rhs: 12 },
        LoadImm { dst: 14, imm: 2 },
        CmpEq { dst: 15, lhs: 13, rhs: 14 },
        AssertNonZero { reg: 15, poison_tag: derive_tag(3) },
        // Token expiry check
        CmpGe { dst: 11, lhs: 8, rhs: 7 },
        AssertNonZero { reg: 11, poison_tag: derive_tag(4) },
        // PE .rdata hash match
        LoadInput { dst: 5, slot: SLOT_RDATA_HASH_LO },
        LoadInput { dst: 6, slot: SLOT_RDATA_HASH_HI },
        LoadInput { dst: 10, slot: SLOT_EXPECTED_RDATA_LO },
        LoadInput { dst: 11, slot: SLOT_EXPECTED_RDATA_HI },
        CmpEq { dst: 12, lhs: 5, rhs: 10 },
        CmpEq { dst: 13, lhs: 6, rhs: 11 },
        MbaAdd { dst: 15, lhs: 12, rhs: 13 },
        CmpEq { dst: 15, lhs: 15, rhs: 14 },
        AssertNonZero { reg: 15, poison_tag: derive_tag(5) },
        FoldTrace { reg: 5 },
        FoldTrace { reg: 6 },
        Pop { dst: 14 },
        MbaXor { dst: 12, lhs: 3, rhs: 14 },
        Rotl { dst: 12, src: 12, bits: 17 },
        MixSbox { dst: 12, src: 12 },
        MbaAdd { dst: 13, lhs: 12, rhs: 4 },
        MbaXor { dst: 13, lhs: 13, rhs: 0 },
        FoldTrace { reg: 12 },
        FoldTrace { reg: 13 },
        FoldTrace { reg: 14 },
        VerifySelf,
        FinalizeProof,
        Halt,
    ]
}

pub fn build_entitlement_policy(stream_nonce: u64) -> CompiledProgram {
    let program = entitlement_policy_ir(stream_nonce);
    compile_with_dead_paths(&program, stream_nonce, true)
}
