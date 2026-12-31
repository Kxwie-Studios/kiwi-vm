use kiwi_vm::policy::{
    entitlement_policy_v2_ir, pack_entitlement_v2_inputs, precompiled_entitlement_policy_v2_pair,
};
use kiwi_vm::{dual_program_digest, ExecutionContext, KiwiVm};
use std::hint::black_box;
use std::time::Instant;

fn main() {
    let (prog_a, prog_b) = precompiled_entitlement_policy_v2_pair();
    let ir_ops = entitlement_policy_v2_ir(prog_a.stream_nonce).len();
    let dual_digest = dual_program_digest(&prog_a, &prog_b);
    let text_digest = *blake3::hash(b"bench-text-section").as_bytes();
    let rdata_digest = *blake3::hash(b"bench-rdata-section").as_bytes();
    let pe_digest = *blake3::hash(b"bench-pe-structural").as_bytes();
    let inputs = pack_entitlement_v2_inputs(
        1,
        1,
        0,
        &text_digest,
        &text_digest,
        &rdata_digest,
        &rdata_digest,
        &pe_digest,
        &pe_digest,
        1_760_000_000,
        1_760_000_900,
        0xCAFE_BABE_1337_0001,
    );
    let ctx = ExecutionContext {
        challenge_nonce: 0x0123_4567_89AB_CDEF,
        hwid_binding: b"bench-hwid-001",
        policy_digest: &dual_digest,
        runtime_flags: 0x5A,
    };

    let mut vm = KiwiVm::new();
    for _ in 0..50 {
        let p = vm.execute_bound(&prog_a, &inputs, &ctx).unwrap();
        black_box(p.key());
    }

    let single_iters: u32 = 2_000;
    let t0 = Instant::now();
    let mut acc = 0u8;
    for _ in 0..single_iters {
        let p = vm.execute_bound(&prog_a, &inputs, &ctx).unwrap();
        acc ^= p.key()[0];
    }
    let single_elapsed = t0.elapsed().as_secs_f64();
    let single_us = single_elapsed * 1e6 / f64::from(single_iters);

    let dual_iters: u32 = 1_000;
    let t1 = Instant::now();
    for _ in 0..dual_iters {
        let p = vm
            .execute_dual_bound(&prog_a, &prog_b, &inputs, &ctx)
            .unwrap();
        let k = p.derive_release_key(b"bench-release", &dual_digest, &ctx);
        acc ^= k[0];
    }
    let dual_us = t1.elapsed().as_secs_f64() * 1e6 / f64::from(dual_iters);

    let interlock_iters: u32 = 500;
    let t2 = Instant::now();
    for _ in 0..interlock_iters {
        let p = vm
            .execute_interlocked_bound(&prog_a, &prog_b, &inputs, &ctx)
            .unwrap();
        let k = p.derive_release_key(b"bench-interlock", &dual_digest, &ctx);
        acc ^= k[0];
    }
    let interlock_us = t2.elapsed().as_secs_f64() * 1e6 / f64::from(interlock_iters);

    let mops = (ir_ops as f64 * f64::from(single_iters)) / (single_elapsed * 1e6);

    println!(
        "kiwi-vm v2.1 benchmark (acc=0x{acc:02x}, ir_ops={ir_ops}, bytecode={}B):",
        prog_a.ciphertext.len()
    );
    println!("  single v2 policy:       {single_us:.2} us/exec ({mops:.2} M VM ops/sec)");
    println!("  dual v2 + release:      {dual_us:.2} us/attestation");
    println!("  interlocked 2-thread:   {interlock_us:.2} us/attestation");
}
