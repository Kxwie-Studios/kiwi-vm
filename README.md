<div align="center">
  <img src="./logo.svg" width="80" height="80" alt="kiwi-vm logo" />
  <h1>kiwi-vm</h1>
  <p><strong>Rust bytecode VM and obfuscator with build-keyed polymorphism</strong></p>
  <p>
    <a href="https://github.com/Kxwie-Studios/kiwi-vm/releases/latest"><img src="https://img.shields.io/github/v/release/Kxwie-Studios/kiwi-vm?style=flat-square" alt="Release" /></a>
    <a href="https://github.com/Kxwie-Studios/kiwi-vm/actions"><img src="https://img.shields.io/github/actions/workflow/status/Kxwie-Studios/kiwi-vm/ci.yml?branch=main&style=flat-square" alt="CI" /></a>
    <a href="#build--test"><img src="https://img.shields.io/badge/Rust-1.80%2B-informational?style=flat-square" alt="Rust 1.80+" /></a>
    <a href="./LICENSE"><img src="https://img.shields.io/badge/license-MIT-lightgrey?style=flat-square" alt="License: MIT" /></a>
  </p>
  <p>
    Compiles policy and attestation logic into encrypted, build-unique bytecode executed on a multi-table polymorphic VM with encoded-domain Mixed Boolean-Arithmetic. Failed checks never branch to a patchable exit; tamper flags mix into a monotone ARX poison accumulator so derived keys silently diverge downstream.
  </p>
  <p>
    <a href="https://github.com/Kxwie-Studios/kiwi-vm/releases/latest">Releases</a> ·
    <a href="./CHANGELOG.md">Changelog</a> ·
    <a href="./SECURITY.md">Security</a> ·
    <a href="https://github.com/Kxwie-Studios/kiwi-shield">kiwi-shield</a>
  </p>
</div>

## Design

- **Private build-secret codegen (`build.rs`)**: Every build seeds a BLAKE3-backed RNG from `KIWI_VM_BUILD_SECRET` (plus optional `KIWI_VM_BUILD_SEED` or OS entropy, with `KIWI_VM_REQUIRE_SECRET=1` fail-closed enforcement in CI) to generate build-unique keystream topologies, opcode permutations, register permutations, S-boxes, whitebox T-boxes, 4 masked dispatch table builders, and precompiled policies.
- **Whitebox key derivation (`vm_wb_derive_key`)**: Replaces static 0-arg key getters with an 8-round 4-lane Feistel network using four build-generated 256-byte keyed S-boxes, a masked 64-bit T-box, and a quadratic polynomial round function bound to per-call domain tags and context salts.
- **Encoded-domain execution, S-box-ARX evolution & aliased-memory MBA (`src/mba.rs`, `src/lib.rs`)**: Virtual registers remain encoded as per-register quadratic permutation polynomials (`a0 + a1*x + a2*x^2 ^ k`) whose parameters stay masked against a `reg_vault_key` rotated on every op. A 64-bit `state_acc` seeded from live inputs and execution context steps through 3-share 256-byte S-box-ARX rounds (`vm_sbox_arx64`) on every instruction and input load, coupling register domain rotation to runtime path history. Core ALU and compare handlers operate directly between encoded domains through build-polymorphic 4-bit whitebox T-boxes and inline MBA helpers that bounce intermediates through a `black_box`-pinned stack `[AtomicU64; 4]` scratchpad.
- **Concurrent 2-thread interlocked execution (`execute_interlocked`, `execute_interlocked_bound`)**: Runs dual polymorphic policies on two concurrent OS threads via `std::thread::scope`, exchanging per-epoch S-box-ARX state tokens every 8 instructions and at finalization over atomic lockstep channels. Both lanes mix peer tokens into `state_acc` and the BLAKE3 trace deterministically; stalling or dropping a peer lane poisons the execution proof branchlessly.
- **Multi-table burst dispatch, handler cloning & superinstruction fusion (`src/compiler.rs`, `src/lib.rs`)**: Dispatches bursts across four unrolled sites selecting among four build-shuffled 256-slot masked tables via `(tweak_s0 ^ exec_ops ^ site) & 3`. Hot opcodes (`LoadImm`, `MbaAdd`, `MbaSub`, `MbaXor`, `Rotl`, `CmpEq`, `AssertZero`, `AssertNonZero`) have three structurally distinct clones with permuted operand decode orders; the compiler also fuses 6 common consecutive op pairs into superinstructions and randomly splits `LoadImm` into two 32-bit micro-ops.
- **Control-flow virtualization, encrypted VRAM & dead-path chaff**: Supports encrypted branches (`Label`, `Jmp`, `Jz`, `Jnz`), computed indirect jumps (`LoadLabel`, `JmpReg`), an encrypted 16-slot call stack (`Call`, `Ret`), a 64-slot affine-addressed encrypted virtual RAM (`LoadMem`, `StoreMem`) with rolling re-keying, and three randomized dead-path templates guarded by input-dependent bijection predicates.
- **Multi-window body integrity & anti-trace guard (`VerifySelf`, `FinalizeProof`)**: Scans up to 256 bytes per monitored target (page-clamped or bounded by `VmConfig::code_bounds`), hashes prologue, middle, and tail body windows across 87 handlers and core routines, runs periodic ciphertext MAC checks (`VmConfig::mac_recheck_interval`), checks burst stall timing when `verify_handler_baseline` is enabled, and binds rolling block tweaks into `FinalizeProof`.
- **Authenticated context-bound key release (`ExecutionProof`)**: Seals proofs with a keyed-BLAKE3 `proof_seal`, `program_digest`, and `ExecutionContext` (`execute_bound`, `execute_dual_bound`, `derive_release_key`, `seal_secret_to_proof`, `unseal_secret_with_proof`, `challenge_commitment_bound`, `poison_diffusion_key_bound`).
- **Structured high-level policy frontend & sealed payloads (`src/frontend.rs`)**: `PolicyBuilder` compiles named variables, conditionals (`if_nonzero` / `if_zero` / `if_eq` / `if_lt`), bounded `while_loop` constructs, and nested expressions with automatic 12-register allocation plus spill/reload into the 64-slot encrypted virtual RAM. `seal_payload_with_policy` / `unseal_payload_with_policy` bind arbitrary ciphertext blobs to both policy execution proofs and `ExecutionContext` using keyed BLAKE3 XOF+MAC so tampered runs silently fail decryption.
- **Full 256-bit v2 entitlement policies (`src/policy.rs`)**: Shuffled 30-slot precompiled policy pair checking full 256-bit `.text`, `.rdata`, and structural PE digests with non-zero invariants on all digests.

## Usage

Add `kiwi-vm` to `Cargo.toml`:

```toml
[dependencies]
kiwi-vm = { git = "https://github.com/Kxwie-Studios/kiwi-vm.git", tag = "v2.4.0" }
```

### Compiling and executing a custom policy

```rust
use kiwi_vm::{kiwi_vm_policy, KiwiVm};

let program = kiwi_vm_policy!(
    nonce: 0x1337_CAFE;
    load_input(0, 0);
    load_imm(1, 1);
    cmp_ge(2, 0, 1);
    assert_nonzero(2, 0xA101_55AA_9011_0001);
    fold(0);
    finalize;
    halt;
);

let mut vm = KiwiVm::new();
let proof = vm.execute(&program, &[1]).unwrap();
assert!(proof.is_clean());
assert_eq!(proof.poison_diffusion_key(), [0u8; 32]);
```

### Dual precompiled policy execution

```rust
use kiwi_vm::policy::precompiled_entitlement_policy_pair;
use kiwi_vm::KiwiVm;

let (prog_a, prog_b) = precompiled_entitlement_policy_pair();
let inputs = [
    1u64, 1, 0,
    0x1111, 0x2222, 0x1111, 0x2222,
    1_760_000_000, 1_760_000_900, 0xCAFE,
    0x3333, 0x4444, 0x3333, 0x4444,
];

let mut vm = KiwiVm::new();
let proof = vm.execute_dual(&prog_a, &prog_b, &inputs).unwrap();
let commitment = proof.challenge_commitment(42, "device-id");
assert!(proof.is_clean());
assert_eq!(commitment.len(), 64);
```

## Production Build Secret & Deterministic Builds

Set a private, high-entropy `KIWI_VM_BUILD_SECRET` in CI/release builds (never commit it to source control) so static signatures, keystream constants, T-boxes, MBA identities, and precompiled policy layouts cannot be derived from the public repository:

```powershell
$env:KIWI_VM_BUILD_SECRET = "<private-256-bit-hex-secret>"
$env:KIWI_VM_REQUIRE_SECRET = "1"
cargo build --release
```

Optionally pair with `KIWI_VM_BUILD_SEED` (64-bit hex) for reproducible builds under that secret.

## Benchmark

Measured with `cargo run --release --example bench` on Windows x86_64 (`109` IR ops, `842 B` encrypted v2 entitlement bytecode):

| Workload | Latency | Throughput |
| --- | --- | --- |
| Single v2 policy (`execute_bound`) | `133.00 us/exec` | `0.82 M VM ops/sec` |
| Dual v2 policy + `derive_release_key` | `281.04 us/attestation` | - |
| Interlocked 2-thread (`execute_interlocked_bound`) | `326.12 us/attestation` | - |

## Build & Test

Requires Rust stable (`1.80+`). Cross-platform with zero OS-specific dependencies.

```powershell
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
cargo test --all-targets
cargo test --release --features test-tamper
cargo run --release --example bench
```

## License

MIT, see [LICENSE](LICENSE).
