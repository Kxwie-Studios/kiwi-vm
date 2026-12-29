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
    Compiles policy and attestation logic into encrypted, build-unique bytecode executed on an indirect-threaded VM with Mixed Boolean-Arithmetic. Failed checks never branch to a patchable exit; tamper flags mix into an ARX poison accumulator so derived keys silently diverge downstream.
  </p>
  <p>
    <a href="https://github.com/Kxwie-Studios/kiwi-vm/releases/latest">Releases</a> ·
    <a href="./CHANGELOG.md">Changelog</a> ·
    <a href="./SECURITY.md">Security</a> ·
    <a href="https://github.com/Kxwie-Studios/kiwi-shield">kiwi-shield</a>
  </p>
</div>

## Design

- **Private build-secret codegen (`build.rs`)**: Every build derives a BLAKE3-backed RNG from `KIWI_VM_BUILD_SECRET` (plus optional `KIWI_VM_BUILD_SEED` or OS entropy, with `KIWI_VM_REQUIRE_SECRET=1` fail-closed enforcement in CI) and generates build-unique code for the 128-bit rolling keystream mixer (odd multipliers, Weyl constant, shift triple, feedback rotation, and 1 of 4 mixing topologies), opcode permutation, register permutation, 256-byte S-box, operand nibble mask, dispatch registration order, and 3-share masked keyed-BLAKE3 domain keys.
- **Heterogeneous 3-share constant reconstruction**: Build constants and domain keys are stored as `static` `.rodata` shares and reconstructed through `#[inline(never)]` randomly selected 3-share volatile XOR/rotate/modular-inverse formulas rather than uniform `ENC ^ PAD` pairs.
- **Polymorphic MBA & non-linear permutation polynomials (`src/mba.rs`)**: `build.rs` chooses among 4–6 term basis MBA identities with compiler optimization barriers, exact quadratic permutation polynomials mod 2^64 (`P(x) = a2*x^2 + a1*x + a0` with even `a2`, odd `a1`), dual modular-inverse affine transforms (`A * A^-1 ≡ 1 mod 2^64`), and exact power-of-two zero invariants mod 2^64.
- **Control-flow virtualization & dead-path chaff (`src/compiler.rs`)**: Supports encrypted virtual branches (`Label`, `Jmp`, `Jz`, `Jnz`), an encrypted 16-slot virtual call stack (`Call`, `Ret`), extended ALU ops (`MbaMul`, `BitAnd`, `BitOr`, `Shr`, `Trap`), optional bounded cycle budgets (`VmConfig`), and opaque dead-path bytecode interleaving (`compile_with_dead_paths`).
- **Shuffled precompiled dual policies**: Policy A and Policy B check entitlement/integrity invariants (including non-zero PE digest and valid epoch bounds) in independently shuffled orders with build-unique random poison tags and interleaved opaque guards.
- **Masked indirect-threaded dispatch (`src/lib.rs`)**: Active handlers (including cloned `_b` variants) are registered in shuffled order into a 256-entry pointer-masked table; all unused slots jump to a silent poison trap.
- **Self-check, execution-coupled MAC & monotone poison (`VerifySelf`, `FinalizeProof`)**: Uses a monotone sticky + ARX poison accumulator (preventing XOR self-cancellation), module-bounded ILT-aware 32-byte handler prologue hashing (`VmConfig::code_bounds`), periodic in-loop ciphertext MAC re-verification (`VmConfig::mac_recheck_interval`), and compile-time CFG shortest-path step verification.
- **Authenticated context-bound key release (`ExecutionProof`)**: Seals proofs with a private keyed-BLAKE3 `proof_seal`, `program_digest`, and `ExecutionContext` (`execute_bound`, `execute_dual_bound`, `derive_release_key`, `seal_secret_to_proof`, `unseal_secret_with_proof`, `challenge_commitment_bound`, `poison_diffusion_key_bound`).
- **Full 256-bit v2 entitlement policies (`src/policy.rs`)**: Shuffled 30-slot precompiled policy pair verifying full 256-bit `.text`, `.rdata`, and structural PE digests with non-zero invariants on all digests.

## Usage

Add `kiwi-vm` to `Cargo.toml`:

```toml
[dependencies]
kiwi-vm = { git = "https://github.com/Kxwie-Studios/kiwi-vm.git", tag = "v1.5.0" }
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

Set a private, high-entropy `KIWI_VM_BUILD_SECRET` in CI/release builds (never commit it to source control) so static signatures, keystream constants, MBA identities, and precompiled policy layouts cannot be derived from the public repository:

```powershell
$env:KIWI_VM_BUILD_SECRET = "<private-256-bit-hex-secret>"
$env:KIWI_VM_REQUIRE_SECRET = "1"
cargo build --release
```

Optionally pair with `KIWI_VM_BUILD_SEED` (64-bit hex) for reproducible builds under that secret.

## Benchmark

Measured with `cargo run --release --example bench` on Windows x86_64 (`109` IR ops, `818 B` encrypted v2 entitlement bytecode):

| Workload | Latency | Throughput |
| --- | --- | --- |
| Single v2 policy (`execute_bound`) | `49.4 us/exec` | `2.21 M VM ops/sec` |
| Dual v2 policy + `derive_release_key` | `102.8 us/attestation` | - |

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
