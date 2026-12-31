use kiwi_vm::compiler::{
    compile, compile_with_dead_paths, compile_with_random_nonce, try_compile, CompileError,
    CompiledProgram, IrOp,
};
use kiwi_vm::mba::{
    ct_eq, ct_ge, ct_select, mba_add, mba_mul, mba_opaque_true, mba_poly_decode, mba_poly_encode,
    mba_sub, mba_xor,
};
use kiwi_vm::policy::{
    build_entitlement_policy, build_entitlement_policy_v2, entitlement_policy_ir,
    pack_entitlement_v2_inputs, precompiled_entitlement_policy,
    precompiled_entitlement_policy_pair, precompiled_entitlement_policy_v2_pair,
};
use kiwi_vm::{dual_program_digest, ExecutionContext, KiwiVm, VmConfig, VmError, VM_BUILD_ID};

#[test]
fn short_custom_program_executes_cleanly_and_poisons_on_assertion_failure() {
    use IrOp::*;
    let prog = compile(
        &[
            LoadInput { dst: 0, slot: 0 },
            LoadImm { dst: 1, imm: 42 },
            CmpEq {
                dst: 2,
                lhs: 0,
                rhs: 1,
            },
            AssertNonZero {
                reg: 2,
                poison_tag: 0x1234_5678_9ABC_DEF0,
            },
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
    assert!(ok.verify_seal());
    assert_eq!(ok.poison_diffusion_key(), [0u8; 32]);
    assert!(!bad.is_clean());
    assert!(bad.verify_seal());
    assert_ne!(bad.poison_diffusion_key(), [0u8; 32]);
    assert_ne!(ok.key(), bad.key());
}

#[test]
fn full_isa_custom_program_roundtrips_through_masked_operands() {
    use IrOp::*;
    let prog = compile(
        &[
            LoadInput { dst: 0, slot: 0 },
            LoadInput { dst: 1, slot: 1 },
            MbaAdd {
                dst: 2,
                lhs: 0,
                rhs: 1,
            },
            MbaSub {
                dst: 3,
                lhs: 2,
                rhs: 1,
            },
            CmpEq {
                dst: 4,
                lhs: 3,
                rhs: 0,
            },
            AssertNonZero {
                reg: 4,
                poison_tag: 0x1111_2222_3333_4445,
            },
            Select {
                dst: 5,
                cond: 4,
                a: 2,
                b: 1,
            },
            Push { src: 5 },
            Pop { dst: 6 },
            Rotl {
                dst: 7,
                src: 6,
                bits: 13,
            },
            MixSbox { dst: 8, src: 7 },
            MbaXor {
                dst: 9,
                lhs: 8,
                rhs: 0,
            },
            FoldTrace { reg: 9 },
            VerifySelf,
            FinalizeProof,
            Halt,
        ],
        0xBEEF_9988,
    );

    let mut vm = KiwiVm::new();
    let p1 = vm.execute(&prog, &[100, 250]).unwrap();
    let p2 = vm.execute(&prog, &[100, 251]).unwrap();
    assert!(p1.is_clean());
    assert!(p2.is_clean());
    assert_ne!(p1.key(), p2.key());
}

#[test]
fn precompiled_shuffled_policies_catch_every_individual_violation() {
    let (pa, pb) = precompiled_entitlement_policy_pair();
    let clean = [
        1u64,
        1,
        0,
        0xAAAA,
        0xBBBB,
        0xAAAA,
        0xBBBB,
        1_760_000_000,
        1_760_000_900,
        0x1337,
        0xCCCC,
        0xDDDD,
        0xCCCC,
        0xDDDD,
    ];
    let mut vm = KiwiVm::new();
    let ok = vm.execute_dual(&pa, &pb, &clean).unwrap();
    assert!(ok.is_clean());

    let mut bad_tier = clean;
    bad_tier[0] = 0;
    let mut bad_dbg = clean;
    bad_dbg[2] = 1;
    let mut bad_text = clean;
    bad_text[3] ^= 1;
    let mut bad_exp = clean;
    bad_exp[7] = clean[8] + 1;
    let mut bad_rdata = clean;
    bad_rdata[11] ^= 1;

    for bad_in in [bad_tier, bad_dbg, bad_text, bad_exp, bad_rdata] {
        let p = vm.execute_dual(&pa, &pb, &bad_in).unwrap();
        assert!(!p.is_clean());
        assert_ne!(p.poison_diffusion_key(), [0u8; 32]);
        assert_ne!(p.key(), ok.key());
    }
}

#[test]
fn compiled_program_json_roundtrip_preserves_execution() {
    let orig = build_entitlement_policy(0x9876_5432_10FE_DCBA);
    let json = serde_json::to_string(&orig).unwrap();
    let decoded: CompiledProgram = serde_json::from_str(&json).unwrap();
    assert_eq!(orig, decoded);

    let inputs = [
        1u64,
        1,
        0,
        0xAAAA,
        0xBBBB,
        0xAAAA,
        0xBBBB,
        1_760_000_000,
        1_760_000_900,
        0x42,
        0xCCCC,
        0xDDDD,
        0xCCCC,
        0xDDDD,
    ];
    let mut vm = KiwiVm::new();
    let p1 = vm.execute(&orig, &inputs).unwrap();
    let p2 = vm.execute(&decoded, &inputs).unwrap();
    assert!(p1.is_clean());
    assert_eq!(p1.key(), p2.key());
}

#[test]
fn replay_truncation_and_missing_finalize_are_rejected() {
    let mut vm = KiwiVm::new();
    let inputs = [
        1u64,
        1,
        0,
        0x10,
        0x20,
        0x10,
        0x20,
        1_760_000_000,
        1_760_000_900,
        0x99,
        0x30,
        0x40,
        0x30,
        0x40,
    ];

    let mut wrong_build = build_entitlement_policy(0x1111);
    wrong_build.build_id ^= 1;
    assert!(matches!(
        vm.execute(&wrong_build, &inputs),
        Err(VmError::BuildMismatch)
    ));

    let mut truncated = build_entitlement_policy(0x2222);
    truncated.ciphertext.truncate(10);
    assert!(matches!(
        vm.execute(&truncated, &inputs),
        Err(VmError::InvalidMac)
    ));

    let no_finalize = compile(&[IrOp::LoadImm { dst: 0, imm: 1 }, IrOp::Halt], 0x3333);
    assert!(matches!(
        vm.execute(&no_finalize, &inputs),
        Err(VmError::MissingProof)
    ));
}

#[test]
fn stack_underflow_and_overflow_return_stack_fault() {
    let mut vm = KiwiVm::new();
    let underflow = compile(
        &[IrOp::Pop { dst: 0 }, IrOp::FinalizeProof, IrOp::Halt],
        0x4444,
    );
    assert!(matches!(
        vm.execute(&underflow, &[]),
        Err(VmError::StackFault)
    ));

    let mut ops = vec![IrOp::LoadImm { dst: 0, imm: 7 }];
    for _ in 0..33 {
        ops.push(IrOp::Push { src: 0 });
    }
    ops.push(IrOp::FinalizeProof);
    ops.push(IrOp::Halt);
    let overflow = compile(&ops, 0x5555);
    assert!(matches!(
        vm.execute(&overflow, &[]),
        Err(VmError::StackFault)
    ));
}

#[test]
fn challenge_commitment_diverges_on_poison_or_binding_mismatch() {
    let (pa, pb) = precompiled_entitlement_policy_pair();
    let clean_in = [
        1u64,
        1,
        0,
        0x11,
        0x22,
        0x11,
        0x22,
        1_760_000_000,
        1_760_000_900,
        0xABCD,
        0x33,
        0x44,
        0x33,
        0x44,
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
        s = s
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        s
    };

    for &edge in &[
        0u64,
        1,
        2,
        3,
        7,
        u64::MAX,
        u64::MAX - 1,
        0x8000_0000_0000_0000,
        0x7FFF_FFFF_FFFF_FFFF,
    ] {
        assert_eq!(mba_poly_decode(mba_poly_encode(edge)), edge);
    }

    for _ in 0..512 {
        let a = next();
        let b = next();
        assert_eq!(mba_poly_decode(mba_poly_encode(a)), a);
        assert_eq!(mba_poly_decode(mba_poly_encode(b)), b);
        assert_eq!(mba_add(a, b), a.wrapping_add(b));
        assert_eq!(mba_sub(a, b), a.wrapping_sub(b));
        assert_eq!(mba_xor(a, b), a ^ b);
        assert_eq!(mba_mul(a, b), a.wrapping_mul(b));
        assert_eq!(ct_eq(a, b), u64::from(a == b));
        assert_eq!(ct_eq(a, a), 1);
        assert_eq!(ct_ge(a, b), u64::from(a >= b));
        assert_eq!(ct_select(a & 1, a, b), if (a & 1) != 0 { a } else { b });
        assert_eq!(mba_opaque_true(a), 1);
    }
}

#[test]
fn redteam_c1_repeated_identical_assertions_and_zero_tag_never_self_cancel() {
    use IrOp::*;
    let same_tag = 0xDEAD_BEEF_CAFE_BABEu64;

    let double_nz = compile(
        &[
            LoadInput { dst: 0, slot: 0 },
            AssertNonZero {
                reg: 0,
                poison_tag: same_tag,
            },
            AssertNonZero {
                reg: 0,
                poison_tag: same_tag,
            },
            VerifySelf,
            VerifySelf,
            OpaqueGuard { reg: 0 },
            OpaqueGuard { reg: 0 },
            FinalizeProof,
            Halt,
        ],
        0xC100_0001,
    );

    let quad_z = compile(
        &[
            LoadInput { dst: 0, slot: 0 },
            AssertZero {
                reg: 0,
                poison_tag: same_tag,
            },
            AssertZero {
                reg: 0,
                poison_tag: same_tag,
            },
            AssertZero {
                reg: 0,
                poison_tag: same_tag,
            },
            AssertZero {
                reg: 0,
                poison_tag: same_tag,
            },
            FinalizeProof,
            Halt,
        ],
        0xC100_0002,
    );

    let zero_tag_prog = compile(
        &[
            LoadInput { dst: 0, slot: 0 },
            AssertNonZero {
                reg: 0,
                poison_tag: 0,
            },
            FinalizeProof,
            Halt,
        ],
        0xC100_0003,
    );

    let mut vm = KiwiVm::new();
    let p_double = vm.execute(&double_nz, &[0]).unwrap();
    assert!(!p_double.is_clean());
    assert_ne!(p_double.poison_accumulator(), 0);
    assert_ne!(p_double.poison_diffusion_key(), [0u8; 32]);

    let p_quad = vm.execute(&quad_z, &[1]).unwrap();
    assert!(!p_quad.is_clean());
    assert_ne!(p_quad.poison_accumulator(), 0);
    assert_ne!(p_quad.poison_diffusion_key(), [0u8; 32]);

    let p_zero_tag = vm.execute(&zero_tag_prog, &[0]).unwrap();
    assert!(!p_zero_tag.is_clean());
    assert_ne!(p_zero_tag.poison_accumulator(), 0);
    assert_ne!(p_zero_tag.poison_diffusion_key(), [0u8; 32]);
}

#[cfg(feature = "test-tamper")]
#[test]
fn redteam_c2_proof_memory_tampering_breaks_seal_and_emits_poison() {
    let prog = build_entitlement_policy(0xC200_1111);
    let clean_in = [
        1u64,
        1,
        0,
        0xAAAA,
        0xBBBB,
        0xAAAA,
        0xBBBB,
        1_760_000_000,
        1_760_000_900,
        0x77,
        0xCCCC,
        0xDDDD,
        0xCCCC,
        0xDDDD,
    ];
    let mut bad_in = clean_in;
    bad_in[2] = 0x10;

    let mut vm = KiwiVm::new();
    let clean = vm.execute(&prog, &clean_in).unwrap();
    let poisoned = vm.execute(&prog, &bad_in).unwrap();

    assert!(clean.verify_seal());
    assert!(clean.is_clean());
    assert!(poisoned.verify_seal());
    assert!(!poisoned.is_clean());

    let mut forged_zero = poisoned.clone();
    forged_zero.tamper_for_test(None, Some(0));
    assert!(!forged_zero.verify_seal());
    assert!(!forged_zero.is_clean());
    assert_ne!(forged_zero.poison_diffusion_key(), [0u8; 32]);

    let mut mutated_key = clean.clone();
    let mut mk = *clean.key();
    mk[0] ^= 0x01;
    mutated_key.tamper_for_test(Some(mk), None);
    assert!(!mutated_key.verify_seal());
    assert!(!mutated_key.is_clean());
    assert_ne!(mutated_key.poison_diffusion_key(), [0u8; 32]);

    let mut spliced = poisoned.clone();
    spliced.tamper_for_test(Some(*clean.key()), Some(0));
    assert!(!spliced.verify_seal());
    assert!(!spliced.is_clean());
    assert_ne!(spliced.poison_diffusion_key(), [0u8; 32]);
}

#[test]
fn redteam_c2_bound_execution_rejects_cross_context_and_cross_program_replay() {
    let (pa, pb) = precompiled_entitlement_policy_pair();
    let clean_in = [
        1u64,
        1,
        0,
        0x1111,
        0x2222,
        0x1111,
        0x2222,
        1_760_000_000,
        1_760_000_900,
        0xBEEF,
        0x3333,
        0x4444,
        0x3333,
        0x4444,
    ];
    let ctx = ExecutionContext {
        challenge_nonce: 0x0123_4567_89AB_CDEF,
        hwid_binding: b"hwid-machine-alpha-01",
        policy_digest: b"policy-v2-sha256-digest",
        runtime_flags: 0x5A,
    };

    let mut vm = KiwiVm::new();
    let single_proof = vm.execute_bound(&pa, &clean_in, &ctx).unwrap();
    let dual_proof = vm.execute_dual_bound(&pa, &pb, &clean_in, &ctx).unwrap();

    let pa_digest = pa.digest();
    let pb_digest = pb.digest();
    let dual_digest = dual_program_digest(&pa, &pb);

    assert!(single_proof.is_clean());
    assert_eq!(single_proof.program_digest(), pa_digest);
    assert_eq!(single_proof.context_digest(), ctx.digest());
    assert_eq!(
        single_proof.poison_diffusion_key_bound(&pa_digest, &ctx),
        [0u8; 32]
    );

    assert!(dual_proof.is_clean());
    assert_eq!(dual_proof.program_digest(), dual_digest);
    assert_eq!(dual_proof.context_digest(), ctx.digest());
    assert_eq!(
        dual_proof.poison_diffusion_key_bound(&dual_digest, &ctx),
        [0u8; 32]
    );

    assert_ne!(
        single_proof.poison_diffusion_key_bound(&pb_digest, &ctx),
        [0u8; 32]
    );
    assert_ne!(
        single_proof.poison_diffusion_key_bound(&dual_digest, &ctx),
        [0u8; 32]
    );
    assert_ne!(
        dual_proof.poison_diffusion_key_bound(&pa_digest, &ctx),
        [0u8; 32]
    );

    let wrong_nonce = ExecutionContext {
        challenge_nonce: ctx.challenge_nonce ^ 1,
        ..ctx
    };
    let wrong_hwid = ExecutionContext {
        hwid_binding: b"hwid-machine-beta-02",
        ..ctx
    };
    let wrong_policy = ExecutionContext {
        policy_digest: b"policy-v1-stale",
        ..ctx
    };
    let wrong_flags = ExecutionContext {
        runtime_flags: ctx.runtime_flags ^ 1,
        ..ctx
    };

    for bad_ctx in [&wrong_nonce, &wrong_hwid, &wrong_policy, &wrong_flags] {
        assert_ne!(
            single_proof.poison_diffusion_key_bound(&pa_digest, bad_ctx),
            [0u8; 32]
        );
        assert_ne!(
            dual_proof.poison_diffusion_key_bound(&dual_digest, bad_ctx),
            [0u8; 32]
        );
    }

    let other_proof = vm.execute_bound(&pa, &clean_in, &wrong_nonce).unwrap();
    assert!(other_proof.is_clean());
    assert_ne!(other_proof.key(), single_proof.key());

    let secret = [0xA5u8; 32];
    let recovered = dual_proof.unmask_secret(&secret, Some(&dual_digest), Some(&ctx));
    assert_eq!(*recovered, secret);

    let scrambled_replay = dual_proof.unmask_secret(&secret, Some(&dual_digest), Some(&wrong_hwid));
    assert_ne!(*scrambled_replay, secret);

    let scrambled_prog = dual_proof.unmask_secret(&secret, Some(&pa_digest), Some(&ctx));
    assert_ne!(*scrambled_prog, secret);

    #[cfg(feature = "test-tamper")]
    {
        let mut tampered = dual_proof.clone();
        let mut tk = *dual_proof.key();
        tk[7] ^= 0x80;
        tampered.tamper_for_test(Some(tk), None);
        let scrambled_tamper = tampered.unmask_secret(&secret, Some(&dual_digest), Some(&ctx));
        assert_ne!(*scrambled_tamper, secret);
    }
}

#[test]
fn redteam_c3_empty_and_all_zero_inputs_always_fail_entitlement_policies() {
    let built = build_entitlement_policy(0xC300_2222);
    let pre = precompiled_entitlement_policy();
    let (pa, pb) = precompiled_entitlement_policy_pair();
    let zeros = [0u64; 14];
    let short_10 = [
        1u64,
        1,
        0,
        0x1111,
        0x2222,
        0x1111,
        0x2222,
        1_760_000_000,
        1_760_000_900,
        0x99,
    ];

    let mut vm = KiwiVm::new();

    for p in [
        vm.execute(&built, &[]).unwrap(),
        vm.execute(&pre, &[]).unwrap(),
        vm.execute_dual(&pa, &pb, &[]).unwrap(),
    ] {
        assert!(!p.is_clean());
        assert_ne!(p.poison_diffusion_key(), [0u8; 32]);
    }

    for p in [
        vm.execute(&built, &zeros).unwrap(),
        vm.execute(&pre, &zeros).unwrap(),
        vm.execute_dual(&pa, &pb, &zeros).unwrap(),
    ] {
        assert!(!p.is_clean());
        assert_ne!(p.poison_diffusion_key(), [0u8; 32]);
    }

    let legacy_ok = vm.execute(&built, &short_10).unwrap();
    assert!(legacy_ok.is_clean());

    let ctx = ExecutionContext::default();
    let strict_short = vm.execute_bound(&built, &short_10, &ctx).unwrap();
    assert!(!strict_short.is_clean());
    assert_ne!(strict_short.poison_diffusion_key(), [0u8; 32]);

    let ir = entitlement_policy_ir(0xC300_3333);
    assert!(!ir.is_empty());
}

#[test]
fn redteam_h4_control_flow_virtualization_alu_and_dead_paths_roundtrip() {
    use IrOp::*;

    const L_AFTER_HELPER: u32 = 1;
    const L_HELPER: u32 = 10;
    const L_LOOP: u32 = 11;
    const L_DONE: u32 = 12;

    let ir = [
        LoadInput { dst: 0, slot: 0 },
        LoadInput { dst: 1, slot: 1 },
        Call { label: L_HELPER },
        LoadImm { dst: 6, imm: 0xFF },
        LoadImm { dst: 7, imm: 0x100 },
        BitAnd {
            dst: 8,
            lhs: 2,
            rhs: 6,
        },
        BitOr {
            dst: 8,
            lhs: 8,
            rhs: 7,
        },
        Shr {
            dst: 8,
            src: 8,
            bits: 1,
        },
        CmpEq {
            dst: 9,
            lhs: 8,
            rhs: 1,
        },
        AssertNonZero {
            reg: 9,
            poison_tag: 0x7777_8889,
        },
        FoldTrace { reg: 8 },
        Jmp {
            label: L_AFTER_HELPER,
        },
        Label(L_HELPER),
        LoadImm { dst: 2, imm: 0 },
        LoadImm { dst: 3, imm: 1 },
        LoadImm { dst: 4, imm: 3 },
        Label(L_LOOP),
        Jz {
            cond: 0,
            label: L_DONE,
        },
        MbaMul {
            dst: 5,
            lhs: 0,
            rhs: 4,
        },
        MbaAdd {
            dst: 2,
            lhs: 2,
            rhs: 5,
        },
        MbaSub {
            dst: 0,
            lhs: 0,
            rhs: 3,
        },
        Jnz {
            cond: 0,
            label: L_LOOP,
        },
        Label(L_DONE),
        Ret,
        Label(L_AFTER_HELPER),
        VerifySelf,
        FinalizeProof,
        Halt,
    ];

    let prog_plain = compile_with_dead_paths(&ir, 0xCF00_0001, false);
    let prog_dead = compile_with_dead_paths(&ir, 0xCF00_0002, true);
    assert!(prog_dead.ciphertext.len() > prog_plain.ciphertext.len());

    let mut vm = KiwiVm::new();
    for prog in [&prog_plain, &prog_dead] {
        let ok = vm.execute(prog, &[5, 150]).unwrap();
        assert!(ok.is_clean());
        assert!(ok.verify_seal());

        let bad = vm.execute(prog, &[5, 151]).unwrap();
        assert!(!bad.is_clean());
        assert_ne!(bad.key(), ok.key());
    }

    let straight_dead = compile_with_dead_paths(
        &[
            LoadInput { dst: 0, slot: 0 },
            LoadImm { dst: 1, imm: 7 },
            MbaMul {
                dst: 2,
                lhs: 0,
                rhs: 1,
            },
            LoadImm { dst: 3, imm: 42 },
            CmpEq {
                dst: 4,
                lhs: 2,
                rhs: 3,
            },
            AssertNonZero {
                reg: 4,
                poison_tag: 0xAA55,
            },
            FoldTrace { reg: 2 },
            FinalizeProof,
            Halt,
        ],
        0xCF00_0003,
        true,
    );
    let p_ok = vm.execute(&straight_dead, &[6]).unwrap();
    assert!(p_ok.is_clean());
    let p_bad = vm.execute(&straight_dead, &[5]).unwrap();
    assert!(!p_bad.is_clean());
}

#[test]
fn redteam_h4_call_stack_faults_and_trap_behave_strictly() {
    use IrOp::*;
    let mut vm = KiwiVm::new();

    let ret_underflow = compile(&[Ret, FinalizeProof, Halt], 0xCF10_0001);
    assert!(matches!(
        vm.execute(&ret_underflow, &[]),
        Err(VmError::StackFault)
    ));

    let rec_overflow = compile(
        &[Label(1), Call { label: 1 }, FinalizeProof, Halt],
        0xCF10_0002,
    );
    assert!(matches!(
        vm.execute(&rec_overflow, &[]),
        Err(VmError::StackFault)
    ));

    let trap_prog = compile(&[Trap, FinalizeProof, Halt], 0xCF10_0003);
    assert!(matches!(
        vm.execute(&trap_prog, &[]),
        Err(VmError::MissingProof)
    ));
}

#[test]
fn redteam_m3_duplicate_finalize_trailing_ops_and_eof_without_halt_poison() {
    use IrOp::*;
    let mut vm = KiwiVm::new();

    let dup_fin = compile(
        &[
            LoadImm { dst: 0, imm: 1 },
            FinalizeProof,
            FinalizeProof,
            Halt,
        ],
        0xF100_0001,
    );
    let p_dup = vm.execute(&dup_fin, &[]).unwrap();
    assert!(!p_dup.is_clean());

    let trailing_op = compile(
        &[
            LoadImm { dst: 0, imm: 1 },
            FinalizeProof,
            LoadImm { dst: 1, imm: 2 },
            Halt,
        ],
        0xF100_0002,
    );
    let p_trail = vm.execute(&trailing_op, &[]).unwrap();
    assert!(!p_trail.is_clean());

    let no_halt = compile(&[LoadImm { dst: 0, imm: 1 }, FinalizeProof], 0xF100_0003);
    let p_eof = vm.execute(&no_halt, &[]).unwrap();
    assert!(!p_eof.is_clean());
}

#[test]
fn redteam_h4_opt_in_cycle_budget_silently_poisons_when_exceeded() {
    let prog = build_entitlement_policy(0xC7C1_0001);
    let clean_in = [
        1u64,
        1,
        0,
        0xAAAA,
        0xBBBB,
        0xAAAA,
        0xBBBB,
        1_760_000_000,
        1_760_000_900,
        0x42,
        0xCCCC,
        0xDDDD,
        0xCCCC,
        0xDDDD,
    ];
    let mut strict_budget_vm = KiwiVm::with_config(VmConfig {
        max_cycles: Some(1),
        ..VmConfig::default()
    });
    let poisoned = strict_budget_vm.execute(&prog, &clean_in).unwrap();
    assert!(!poisoned.is_clean());
    assert_ne!(poisoned.poison_diffusion_key(), [0u8; 32]);
}

#[test]
fn redteam_c4_build_id_is_never_raw_seed_or_secret_prefix() {
    assert_ne!(VM_BUILD_ID, 0);
    if let Some(raw) = option_env!("KIWI_VM_BUILD_SEED") {
        let trimmed = raw.trim().trim_start_matches("0x").trim_start_matches("0X");
        if !trimmed.is_empty() {
            let seed = u64::from_str_radix(trimmed, 16).expect("valid seed hex");
            assert_ne!(
                VM_BUILD_ID, seed,
                "VM_BUILD_ID must be derived one-way and never equal KIWI_VM_BUILD_SEED"
            );
        }
    }
    if let Some(secret) = option_env!("KIWI_VM_BUILD_SECRET") {
        if !secret.is_empty() {
            let h = blake3::hash(secret.as_bytes());
            let prefix = u64::from_le_bytes(h.as_bytes()[0..8].try_into().unwrap());
            assert_ne!(
                VM_BUILD_ID, prefix,
                "VM_BUILD_ID must never leak raw blake3(KIWI_VM_BUILD_SECRET)[0..8]"
            );
        }
    }
}

#[test]
fn v2_full_256bit_entitlement_policy_catches_upper_half_and_zero_digests() {
    let (pa, pb) = precompiled_entitlement_policy_v2_pair();
    let built = build_entitlement_policy_v2(0x7000_0001);
    let text = [0x11u8; 32];
    let rdata = [0x22u8; 32];
    let structural = [0x33u8; 32];
    let clean = pack_entitlement_v2_inputs(
        2,
        1,
        0,
        &text,
        &text,
        &rdata,
        &rdata,
        &structural,
        &structural,
        1_760_000_000,
        1_760_000_900,
        0xCAFE_BABE,
    );
    let ctx = ExecutionContext {
        challenge_nonce: 0x55AA_1234,
        hwid_binding: b"hwid-v2",
        policy_digest: b"policy-v2",
        runtime_flags: 0,
    };

    let mut vm = KiwiVm::new();
    let ok_dual = vm.execute_dual_bound(&pa, &pb, &clean, &ctx).unwrap();
    let ok_built = vm.execute_bound(&built, &clean, &ctx).unwrap();
    assert!(ok_dual.is_clean());
    assert!(ok_built.is_clean());

    let mut bad_text_hi = text;
    bad_text_hi[31] ^= 0x80;
    let mut bad_rdata_hi = rdata;
    bad_rdata_hi[24] ^= 0x01;
    let mut bad_struct_hi = structural;
    bad_struct_hi[20] ^= 0x40;
    let zero_hash = [0u8; 32];

    for bad in [
        pack_entitlement_v2_inputs(
            2,
            1,
            0,
            &bad_text_hi,
            &text,
            &rdata,
            &rdata,
            &structural,
            &structural,
            1_760_000_000,
            1_760_000_900,
            1,
        ),
        pack_entitlement_v2_inputs(
            2,
            1,
            0,
            &text,
            &text,
            &bad_rdata_hi,
            &rdata,
            &structural,
            &structural,
            1_760_000_000,
            1_760_000_900,
            1,
        ),
        pack_entitlement_v2_inputs(
            2,
            1,
            0,
            &text,
            &text,
            &rdata,
            &rdata,
            &bad_struct_hi,
            &structural,
            1_760_000_000,
            1_760_000_900,
            1,
        ),
        pack_entitlement_v2_inputs(
            2,
            1,
            0,
            &text,
            &text,
            &zero_hash,
            &zero_hash,
            &structural,
            &structural,
            1_760_000_000,
            1_760_000_900,
            1,
        ),
        pack_entitlement_v2_inputs(
            2,
            1,
            0,
            &text,
            &text,
            &rdata,
            &rdata,
            &zero_hash,
            &zero_hash,
            1_760_000_000,
            1_760_000_900,
            1,
        ),
    ] {
        let p = vm.execute_dual_bound(&pa, &pb, &bad, &ctx).unwrap();
        assert!(!p.is_clean());
        assert_ne!(p.key(), ok_dual.key());
    }
}

#[test]
fn derive_release_key_and_seal_unseal_bind_to_proof_and_redact_debug() {
    let (pa, pb) = precompiled_entitlement_policy_pair();
    let clean_in = [
        1u64,
        1,
        0,
        0xAAAA,
        0xBBBB,
        0xAAAA,
        0xBBBB,
        1_760_000_000,
        1_760_000_900,
        0x99,
        0xCCCC,
        0xDDDD,
        0xCCCC,
        0xDDDD,
    ];
    let mut bad_in = clean_in;
    bad_in[2] = 1;

    let ctx = ExecutionContext {
        challenge_nonce: 0xDEAD_1337,
        hwid_binding: b"node-1",
        policy_digest: b"pol-1",
        runtime_flags: 0,
    };
    let wrong_ctx = ExecutionContext {
        challenge_nonce: 0xDEAD_1338,
        ..ctx
    };
    let dual_digest = dual_program_digest(&pa, &pb);

    let mut vm = KiwiVm::new();
    let clean = vm.execute_dual_bound(&pa, &pb, &clean_in, &ctx).unwrap();
    let poisoned = vm.execute_dual_bound(&pa, &pb, &bad_in, &ctx).unwrap();

    let dbg_str = format!("{clean:?}");
    assert!(dbg_str.contains("[REDACTED]"));

    let secret = [0x5Cu8; 32];
    let sealed = clean.seal_secret_to_proof(&secret, b"envelope-key", &dual_digest, &ctx);
    assert_ne!(sealed, secret);

    let recovered = clean.unseal_secret_with_proof(&sealed, b"envelope-key", &dual_digest, &ctx);
    assert_eq!(*recovered, secret);

    let wrong_domain = clean.unseal_secret_with_proof(&sealed, b"other-domain", &dual_digest, &ctx);
    assert_ne!(*wrong_domain, secret);

    let wrong_ctx_out =
        clean.unseal_secret_with_proof(&sealed, b"envelope-key", &dual_digest, &wrong_ctx);
    assert_ne!(*wrong_ctx_out, secret);

    let poisoned_out =
        poisoned.unseal_secret_with_proof(&sealed, b"envelope-key", &dual_digest, &ctx);
    assert_ne!(*poisoned_out, secret);

    let c_ok = clean.challenge_commitment_bound(99, "node-1", &dual_digest, &ctx);
    let c_bad_ctx = clean.challenge_commitment_bound(99, "node-1", &dual_digest, &wrong_ctx);
    let c_poison = poisoned.challenge_commitment_bound(99, "node-1", &dual_digest, &ctx);
    assert_eq!(c_ok.len(), 64);
    assert_ne!(c_ok, c_bad_ctx);
    assert_ne!(c_ok, c_poison);
}

#[test]
fn try_compile_validates_ir_and_random_nonce_diverges() {
    use IrOp::*;
    assert_eq!(try_compile(&[], 1), Err(CompileError::EmptyProgram));
    assert_eq!(
        try_compile(&[LoadImm { dst: 16, imm: 1 }, FinalizeProof, Halt], 1),
        Err(CompileError::InvalidRegister {
            op_index: 0,
            reg: 16
        })
    );
    assert_eq!(
        try_compile(
            &[
                Rotl {
                    dst: 0,
                    src: 0,
                    bits: 64
                },
                FinalizeProof,
                Halt
            ],
            1
        ),
        Err(CompileError::InvalidShift {
            op_index: 0,
            bits: 64
        })
    );
    assert_eq!(
        try_compile(&[Label(1), LoadImm { dst: 0, imm: 1 }, Label(1), Halt], 1),
        Err(CompileError::DuplicateLabel { label: 1 })
    );
    assert_eq!(
        try_compile(&[Jmp { label: 7 }, Halt], 1),
        Err(CompileError::UndefinedLabel { label: 7 })
    );
    assert_eq!(
        try_compile(&[LoadImm { dst: 0, imm: 1 }, Label(9)], 1),
        Err(CompileError::LabelAtEndOfProgram { label: 9 })
    );

    let ir = [LoadImm { dst: 0, imm: 7 }, FinalizeProof, Halt];
    let p1 = compile_with_random_nonce(&ir);
    let p2 = compile_with_random_nonce(&ir);
    assert_ne!(p1.stream_nonce, p2.stream_nonce);
    let mut vm = KiwiVm::new();
    assert!(vm.execute(&p1, &[]).unwrap().is_clean());
    assert!(vm.execute(&p2, &[]).unwrap().is_clean());
}

#[test]
fn vm_config_code_bounds_and_mac_recheck_interval() {
    let prog = build_entitlement_policy(0x8888_1234);
    let clean_in = [
        1u64,
        1,
        0,
        0xAAAA,
        0xBBBB,
        0xAAAA,
        0xBBBB,
        1_760_000_000,
        1_760_000_900,
        0x42,
        0xCCCC,
        0xDDDD,
        0xCCCC,
        0xDDDD,
    ];

    let mut recheck_vm = KiwiVm::with_config(VmConfig {
        mac_recheck_interval: 1,
        ..VmConfig::default()
    });
    assert!(recheck_vm.execute(&prog, &clean_in).unwrap().is_clean());

    let mut oob_vm = KiwiVm::with_config(VmConfig {
        code_bounds: Some((1, 2)),
        ..VmConfig::default()
    });
    assert!(!oob_vm.execute(&prog, &clean_in).unwrap().is_clean());

    let mut xom_vm = KiwiVm::with_config(VmConfig {
        verify_handler_baseline: false,
        ..VmConfig::default()
    });
    assert!(xom_vm.execute(&prog, &clean_in).unwrap().is_clean());
}

#[test]
fn multi_branch_finalize_proof_converges_cleanly_on_shared_exit_label() {
    use IrOp::*;
    const L_ALT: u32 = 10;
    const L_EXIT: u32 = 20;
    let prog = compile(
        &[
            LoadInput { dst: 0, slot: 0 },
            Jz {
                cond: 0,
                label: L_ALT,
            },
            LoadImm { dst: 1, imm: 100 },
            FoldTrace { reg: 1 },
            FinalizeProof,
            Jmp { label: L_EXIT },
            Label(L_ALT),
            LoadImm { dst: 1, imm: 200 },
            FoldTrace { reg: 1 },
            FinalizeProof,
            Label(L_EXIT),
            Halt,
        ],
        0xCAFE_BEEF_1400,
    );
    let mut vm = KiwiVm::new();
    let p_a = vm.execute(&prog, &[1]).unwrap();
    let p_b = vm.execute(&prog, &[0]).unwrap();
    assert!(p_a.is_clean(), "branch A should be clean");
    assert!(p_b.is_clean(), "branch B should be clean");
    assert_ne!(p_a.key(), p_b.key());
}

#[test]
fn v2_encrypted_vram_load_store_rekeying_and_wraparound() {
    use IrOp::*;

    let mut ops = vec![
        LoadInput { dst: 0, slot: 0 },
        LoadInput { dst: 1, slot: 1 },
        LoadImm { dst: 2, imm: 0 },
        LoadMem { dst: 3, addr: 2 },
        AssertZero {
            reg: 3,
            poison_tag: 0x2001_0001,
        },
    ];

    for slot in 0u64..8 {
        ops.push(LoadImm { dst: 4, imm: slot });
        ops.push(LoadImm {
            dst: 5,
            imm: 0x1111_0000_0000_0000u64.wrapping_add(slot.wrapping_mul(0x1337)),
        });
        ops.push(MbaXor {
            dst: 6,
            lhs: 5,
            rhs: 0,
        });
        ops.push(StoreMem { addr: 4, src: 6 });
    }

    ops.push(LoadImm { dst: 4, imm: 3 });
    ops.push(StoreMem { addr: 4, src: 1 });

    ops.push(LoadImm { dst: 7, imm: 67 });
    ops.push(LoadMem { dst: 8, addr: 7 });
    ops.push(CmpEq {
        dst: 9,
        lhs: 8,
        rhs: 1,
    });
    ops.push(AssertNonZero {
        reg: 9,
        poison_tag: 0x2001_0002,
    });

    ops.push(LoadImm { dst: 10, imm: 5 });
    ops.push(LoadMem { dst: 11, addr: 10 });
    ops.push(LoadImm {
        dst: 12,
        imm: 0x1111_0000_0000_0000u64.wrapping_add(5 * 0x1337),
    });
    ops.push(MbaXor {
        dst: 12,
        lhs: 12,
        rhs: 0,
    });
    ops.push(CmpEq {
        dst: 13,
        lhs: 11,
        rhs: 12,
    });
    ops.push(AssertNonZero {
        reg: 13,
        poison_tag: 0x2001_0003,
    });

    ops.push(FoldTrace { reg: 8 });
    ops.push(FoldTrace { reg: 11 });
    ops.push(VerifySelf);
    ops.push(FinalizeProof);
    ops.push(Halt);

    let prog = compile(&ops, 0x2000_A001);
    let mut vm = KiwiVm::new();
    let p1 = vm
        .execute(&prog, &[0xDEAD_BEEF_CAFE_0001, 0x9988_7766_5544_3322])
        .unwrap();
    let p2 = vm
        .execute(&prog, &[0xDEAD_BEEF_CAFE_0002, 0x9988_7766_5544_3322])
        .unwrap();
    assert!(p1.is_clean());
    assert!(p2.is_clean());
    assert_ne!(p1.key(), p2.key());
}

#[test]
fn v2_indirect_jmp_reg_dispatches_via_vram_and_rejects_oob_targets() {
    use IrOp::*;

    const L_A: u32 = 100;
    const L_B: u32 = 200;
    const L_EXIT: u32 = 300;

    let prog = compile(
        &[
            LoadInput { dst: 0, slot: 0 },
            LoadInput { dst: 1, slot: 1 },
            LoadLabel { dst: 2, label: L_A },
            LoadLabel { dst: 3, label: L_B },
            LoadImm { dst: 4, imm: 10 },
            LoadImm { dst: 5, imm: 11 },
            StoreMem { addr: 4, src: 2 },
            StoreMem { addr: 5, src: 3 },
            LoadImm {
                dst: 6,
                imm: L_A as u64,
            },
            LoadImm {
                dst: 7,
                imm: L_B as u64,
            },
            Select {
                dst: 8,
                cond: 0,
                a: 4,
                b: 5,
            },
            Select {
                dst: 9,
                cond: 0,
                a: 6,
                b: 7,
            },
            LoadMem { dst: 10, addr: 8 },
            JmpReg {
                target_reg: 10,
                label_reg: 9,
            },
            Label(L_A),
            LoadImm {
                dst: 11,
                imm: 0xAA01,
            },
            Jmp { label: L_EXIT },
            Label(L_B),
            LoadImm {
                dst: 11,
                imm: 0xBB02,
            },
            Label(L_EXIT),
            CmpEq {
                dst: 12,
                lhs: 11,
                rhs: 1,
            },
            AssertNonZero {
                reg: 12,
                poison_tag: 0x2002_0001,
            },
            FoldTrace { reg: 11 },
            FinalizeProof,
            Halt,
        ],
        0x2000_B002,
    );

    let mut vm = KiwiVm::new();
    let pa = vm.execute(&prog, &[1, 0xAA01]).unwrap();
    let pb = vm.execute(&prog, &[0, 0xBB02]).unwrap();
    let bad = vm.execute(&prog, &[1, 0xBB02]).unwrap();
    assert!(pa.is_clean());
    assert!(pb.is_clean());
    assert!(!bad.is_clean());
    assert_ne!(pa.key(), pb.key());
    assert_ne!(pa.key(), bad.key());

    let oob_prog = compile(
        &[
            LoadImm {
                dst: 0,
                imm: 0xFFFF_FFFF_FFFF_0000,
            },
            LoadImm { dst: 1, imm: 1 },
            JmpReg {
                target_reg: 0,
                label_reg: 1,
            },
            Label(1),
            FinalizeProof,
            Halt,
        ],
        0x2000_B003,
    );
    assert!(matches!(
        vm.execute(&oob_prog, &[]),
        Err(VmError::TruncatedBytecode)
    ));
}

#[test]
fn v2_superinstruction_fusion_and_live_intermediates_match_semantics() {
    use IrOp::*;

    let ops = [
        LoadInput { dst: 0, slot: 0 },
        LoadInput { dst: 1, slot: 1 },
        LoadInput { dst: 2, slot: 2 },
        MbaAdd {
            dst: 3,
            lhs: 0,
            rhs: 1,
        },
        MbaXor {
            dst: 4,
            lhs: 3,
            rhs: 2,
        },
        MbaAdd {
            dst: 5,
            lhs: 3,
            rhs: 4,
        },
        Rotl {
            dst: 6,
            src: 5,
            bits: 11,
        },
        MbaXor {
            dst: 7,
            lhs: 6,
            rhs: 0,
        },
        Rotl {
            dst: 8,
            src: 7,
            bits: 7,
        },
        LoadImm {
            dst: 9,
            imm: 0x1234,
        },
        MbaAdd {
            dst: 10,
            lhs: 8,
            rhs: 9,
        },
        LoadImm {
            dst: 11,
            imm: 0x5678,
        },
        MbaXor {
            dst: 12,
            lhs: 10,
            rhs: 11,
        },
        LoadInput { dst: 13, slot: 3 },
        CmpEq {
            dst: 14,
            lhs: 12,
            rhs: 13,
        },
        AssertNonZero {
            reg: 14,
            poison_tag: 0x2003_0001,
        },
        FoldTrace { reg: 3 },
        FoldTrace { reg: 5 },
        FoldTrace { reg: 7 },
        FoldTrace { reg: 9 },
        FoldTrace { reg: 11 },
        FoldTrace { reg: 12 },
        FinalizeProof,
        Halt,
    ];

    let x = 0x1020_3040_5060_7080u64;
    let y = 0x0F1E_2D3C_4B5A_6978u64;
    let z = 0xCAFE_BABE_DEAD_BEEFu64;
    let r3 = x.wrapping_add(y);
    let r4 = r3 ^ z;
    let r5 = r3.wrapping_add(r4);
    let r6 = r5.rotate_left(11);
    let r7 = r6 ^ x;
    let r8 = r7.rotate_left(7);
    let r10 = r8.wrapping_add(0x1234);
    let expected = r10 ^ 0x5678;

    let mut vm = KiwiVm::new();
    for nonce in 0x2000_C000u64..0x2000_C010u64 {
        let prog = compile(&ops, nonce);
        let ok = vm.execute(&prog, &[x, y, z, expected]).unwrap();
        let bad = vm.execute(&prog, &[x, y, z, expected ^ 1]).unwrap();
        assert!(ok.is_clean());
        assert!(!bad.is_clean());
        assert_ne!(ok.key(), bad.key());
    }
}

#[test]
fn v2_handler_clones_split_load_imm_and_multi_table_burst_stress() {
    use IrOp::*;

    const L_LOOP: u32 = 1;
    const L_DONE: u32 = 2;

    let ops = [
        LoadInput { dst: 0, slot: 0 },
        LoadImm {
            dst: 1,
            imm: 0xDEAD_BEEF_CAFE_BABE,
        },
        LoadImm {
            dst: 2,
            imm: 0x0123_4567_89AB_CDEF,
        },
        LoadImm {
            dst: 3,
            imm: 0xFEDC_BA98_7654_3210,
        },
        LoadImm { dst: 4, imm: 1 },
        Label(L_LOOP),
        Jz {
            cond: 0,
            label: L_DONE,
        },
        MbaAdd {
            dst: 1,
            lhs: 1,
            rhs: 2,
        },
        MbaSub {
            dst: 2,
            lhs: 2,
            rhs: 3,
        },
        MbaXor {
            dst: 3,
            lhs: 3,
            rhs: 1,
        },
        Rotl {
            dst: 1,
            src: 1,
            bits: 13,
        },
        Rotl {
            dst: 2,
            src: 2,
            bits: 0,
        },
        Rotl {
            dst: 3,
            src: 3,
            bits: 63,
        },
        MbaSub {
            dst: 0,
            lhs: 0,
            rhs: 4,
        },
        Jnz {
            cond: 0,
            label: L_LOOP,
        },
        Label(L_DONE),
        LoadInput { dst: 5, slot: 1 },
        CmpEq {
            dst: 6,
            lhs: 1,
            rhs: 5,
        },
        AssertNonZero {
            reg: 6,
            poison_tag: 0x2004_0001,
        },
        AssertZero {
            reg: 0,
            poison_tag: 0x2004_0002,
        },
        FoldTrace { reg: 1 },
        FoldTrace { reg: 2 },
        FoldTrace { reg: 3 },
        VerifySelf,
        FinalizeProof,
        Halt,
    ];

    let iters = 40u64;
    let mut r1 = 0xDEAD_BEEF_CAFE_BABEu64;
    let mut r2 = 0x0123_4567_89AB_CDEFu64;
    let mut r3 = 0xFEDC_BA98_7654_3210u64;
    for _ in 0..iters {
        r1 = r1.wrapping_add(r2);
        r2 = r2.wrapping_sub(r3);
        r3 ^= r1;
        r1 = r1.rotate_left(13);
        r3 = r3.rotate_left(63);
    }

    let mut vm = KiwiVm::new();
    let mut distinct_lens = std::collections::BTreeSet::new();
    for nonce in 0x2000_D000u64..0x2000_D018u64 {
        let prog = compile(&ops, nonce);
        distinct_lens.insert(prog.ciphertext.len());
        let ok = vm.execute(&prog, &[iters, r1]).unwrap();
        let bad = vm.execute(&prog, &[iters, r1 ^ 1]).unwrap();
        assert!(ok.is_clean(), "clean execution failed for nonce {nonce:#x}");
        assert!(!bad.is_clean());
        assert_ne!(ok.key(), bad.key());
    }
    assert!(distinct_lens.len() > 1);
}

#[test]
fn v2_macro_control_flow_and_key_release_divergence() {
    const L_OK: u32 = 1;
    const L_FN: u32 = 2;

    let prog = kiwi_vm::kiwi_vm_policy!(
        nonce: 0x2000_E001;
        load_input(0, 0);
        load_input(1, 1);
        call(L_FN);
        cmp_eq(3, 2, 1);
        assert_nonzero(3, 0x2005_0001);
        select(4, 3, 2, 0);
        jmp(L_OK);
        label(L_FN);
        load_imm(5, 0x55AA);
        xor(2, 0, 5);
        ret;
        label(L_OK);
        fold(4);
        finalize;
        halt;
    );

    let ctx = ExecutionContext {
        challenge_nonce: 0x2026_1337,
        hwid_binding: b"v2-macro-hwid",
        policy_digest: b"v2-macro-policy",
        runtime_flags: 1,
    };
    let prog_digest = prog.digest();
    let mut vm = KiwiVm::new();
    let clean = vm
        .execute_bound(&prog, &[0x1234, 0x1234 ^ 0x55AA], &ctx)
        .unwrap();
    let bad = vm
        .execute_bound(&prog, &[0x1234, 0x1235 ^ 0x55AA], &ctx)
        .unwrap();

    assert!(clean.is_clean());
    assert!(!bad.is_clean());
    let k_clean = clean.derive_release_key(b"v2-release", &prog_digest, &ctx);
    let k_bad = bad.derive_release_key(b"v2-release", &prog_digest, &ctx);
    assert_ne!(*k_clean, *k_bad);
}

#[test]
fn v21_interlocked_concurrent_execution_is_deterministic_and_diverges_on_tamper() {
    let (pa, pb) = kiwi_vm::policy::precompiled_entitlement_policy_v2_pair();
    let hash_a = [0x11u8; 32];
    let hash_b = [0x22u8; 32];
    let hash_c = [0x33u8; 32];
    let clean_inputs = kiwi_vm::policy::pack_entitlement_v2_inputs(
        2,
        1,
        0,
        &hash_a,
        &hash_a,
        &hash_b,
        &hash_b,
        &hash_c,
        &hash_c,
        1_760_000_000,
        1_760_003_600,
        0xCAFE_BABE_1337,
    );
    let mut bad_inputs = clean_inputs;
    bad_inputs[2] = 0x40;

    let ctx = ExecutionContext {
        challenge_nonce: 0xCAFE_BABE_1337,
        hwid_binding: b"interlock-hwid-v21",
        policy_digest: b"interlock-policy-v21",
        runtime_flags: 0,
    };

    let mut vm = KiwiVm::new();
    let p1 = vm
        .execute_interlocked_bound(&pa, &pb, &clean_inputs, &ctx)
        .unwrap();
    let p2 = vm
        .execute_interlocked_bound(&pa, &pb, &clean_inputs, &ctx)
        .unwrap();
    let p_dual = vm
        .execute_dual_bound(&pa, &pb, &clean_inputs, &ctx)
        .unwrap();
    let p_bad = vm
        .execute_interlocked_bound(&pa, &pb, &bad_inputs, &ctx)
        .unwrap();

    assert!(p1.is_clean());
    assert!(p1.verify_seal());
    assert_eq!(p1.key(), p2.key());
    assert_eq!(p1.poison_diffusion_key(), [0u8; 32]);
    assert_ne!(p1.key(), p_dual.key());
    assert!(!p_bad.is_clean());
    assert_ne!(p1.key(), p_bad.key());
    assert_ne!(p_bad.poison_diffusion_key(), [0u8; 32]);

    let mut broken_b = pb.clone();
    broken_b.ciphertext[0] ^= 0xFF;
    assert!(matches!(
        vm.execute_interlocked_bound(&pa, &broken_b, &clean_inputs, &ctx),
        Err(VmError::InvalidMac)
    ));
}
