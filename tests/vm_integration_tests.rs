use kiwi_vm::compiler::{compile, CompiledProgram, IrOp};
use kiwi_vm::mba::{ct_eq, ct_ge, ct_select, mba_add, mba_opaque_true, mba_sub, mba_xor};
use kiwi_vm::policy::{build_entitlement_policy, precompiled_entitlement_policy_pair};
use kiwi_vm::{KiwiVm, VmError};

#[test]
fn short_custom_program_executes_cleanly_and_poisons_on_assertion_failure() {
    use IrOp::*;
    let prog = compile(
        &[
            LoadInput { dst: 0, slot: 0 },
            LoadImm { dst: 1, imm: 42 },
            CmpEq { dst: 2, lhs: 0, rhs: 1 },
            AssertNonZero { reg: 2, poison_tag: 0x1234_5678_9ABC_DEF0 },
            FoldTrace { reg: 0 },
            FinalizeProof,
            Halt,
        ],
        0xCAFE_1234,
    );

    let mut vm = KiwiVm::new();
    let ok = vm.execute(&prog, &[42]).unwrap();
    let bad = vm.execute(&prog, &[41]).unwrap();

    assert!(ok.is_clean());
    assert_eq!(ok.poison_diffusion_key(), [0u8; 32]);
    assert!(!bad.is_clean());
    assert_ne!(bad.poison_diffusion_key(), [0u8; 32]);
    assert_ne!(ok.key, bad.key);
}

#[test]
fn compiled_program_json_roundtrip_preserves_execution() {
    let orig = build_entitlement_policy(0x9876_5432_10FE_DCBA);
    let json = serde_json::to_string(&orig).unwrap();
    let decoded: CompiledProgram = serde_json::from_str(&json).unwrap();
    assert_eq!(orig, decoded);

    let inputs = [
        1u64, 1, 0, 0xAAAA, 0xBBBB, 0xAAAA, 0xBBBB, 1_760_000_000, 1_760_000_900, 0x42,
        0xCCCC, 0xDDDD, 0xCCCC, 0xDDDD,
    ];
    let mut vm = KiwiVm::new();
    let p1 = vm.execute(&orig, &inputs).unwrap();
    let p2 = vm.execute(&decoded, &inputs).unwrap();
    assert!(p1.is_clean());
    assert_eq!(p1.key, p2.key);
}

#[test]
fn replay_truncation_and_missing_finalize_are_rejected() {
    let mut vm = KiwiVm::new();
    let inputs = [
        1u64, 1, 0, 0x10, 0x20, 0x10, 0x20, 1_760_000_000, 1_760_000_900, 0x99,
        0x30, 0x40, 0x30, 0x40,
    ];

    let mut wrong_build = build_entitlement_policy(0x1111);
    wrong_build.build_id ^= 1;
    assert!(matches!(vm.execute(&wrong_build, &inputs), Err(VmError::BuildMismatch)));

    let mut truncated = build_entitlement_policy(0x2222);
    truncated.ciphertext.truncate(10);
    assert!(matches!(vm.execute(&truncated, &inputs), Err(VmError::InvalidMac)));

    let no_finalize = compile(&[IrOp::LoadImm { dst: 0, imm: 1 }, IrOp::Halt], 0x3333);
    assert!(matches!(vm.execute(&no_finalize, &inputs), Err(VmError::MissingProof)));
}

#[test]
fn stack_underflow_and_overflow_return_stack_fault() {
    let mut vm = KiwiVm::new();
    let underflow = compile(&[IrOp::Pop { dst: 0 }, IrOp::FinalizeProof, IrOp::Halt], 0x4444);
    assert!(matches!(vm.execute(&underflow, &[]), Err(VmError::StackFault)));

    let mut ops = vec![IrOp::LoadImm { dst: 0, imm: 7 }];
    for _ in 0..33 {
        ops.push(IrOp::Push { src: 0 });
    }
    ops.push(IrOp::FinalizeProof);
    ops.push(IrOp::Halt);
    let overflow = compile(&ops, 0x5555);
    assert!(matches!(vm.execute(&overflow, &[]), Err(VmError::StackFault)));
}

#[test]
fn challenge_commitment_diverges_on_poison_or_binding_mismatch() {
    let (pa, pb) = precompiled_entitlement_policy_pair();
    let clean_in = [
        1u64, 1, 0, 0x11, 0x22, 0x11, 0x22, 1_760_000_000, 1_760_000_900, 0xABCD,
        0x33, 0x44, 0x33, 0x44,
    ];
    let mut bad_in = clean_in;
    bad_in[2] = 1 << 5;

    let mut vm = KiwiVm::new();
    let clean = vm.execute_dual(&pa, &pb, &clean_in).unwrap();
    let poisoned = vm.execute_dual(&pa, &pb, &bad_in).unwrap();

    let c_clean = clean.challenge_commitment(77, "node-a");
    let c_other_node = clean.challenge_commitment(77, "node-b");
    let c_poisoned = poisoned.challenge_commitment(77, "node-a");

    assert_eq!(c_clean.len(), 64);
    assert_ne!(c_clean, c_other_node);
    assert_ne!(c_clean, c_poisoned);
}

#[test]
fn mba_primitives_match_native_ops_across_pseudo_random_space() {
    let mut s = 0x1234_5678_9ABC_DEF1u64;
    let mut next = || {
        s = s.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        s
    };

    for _ in 0..512 {
        let a = next();
        let b = next();
        assert_eq!(mba_add(a, b), a.wrapping_add(b));
        assert_eq!(mba_sub(a, b), a.wrapping_sub(b));
        assert_eq!(mba_xor(a, b), a ^ b);
        assert_eq!(ct_eq(a, b), u64::from(a == b));
        assert_eq!(ct_eq(a, a), 1);
        assert_eq!(ct_ge(a, b), u64::from(a >= b));
        assert_eq!(ct_select(a & 1, a, b), if (a & 1) != 0 { a } else { b });
        assert_eq!(mba_opaque_true(a), 1);
    }
}
