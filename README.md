# kiwi-vm

Indirect-threaded polymorphic bytecode virtual machine in Rust with private build-secret codegen, polymorphic Mixed Boolean-Arithmetic (MBA) primitives, and branchless cryptographic poison diffusion.

`kiwi-vm` compiles policy and attestation routines into authenticated, CFB-encrypted bytecode streams that execute against an encrypted virtual register file. Instead of returning a patchable boolean (`if !valid { exit(); }`), any violated invariant mixes non-zero poison into the execution trace so downstream derived keys silently diverge.

## Design

- **Private build-secret codegen (`build.rs`)**: Every build derives a BLAKE3-backed RNG from `KIWI_VM_BUILD_SECRET` (plus optional `KIWI_VM_BUILD_SEED` or OS entropy) and generates build-unique code for the keystream mixer (odd multipliers, Weyl constant, shift triple, feedback rotation, and 1 of 4 mixing topologies), opcode permutation, register permutation, 256-byte S-box, operand nibble mask, dispatch registration order, and domain tags.
- **Heterogeneous 3-share constant reconstruction**: Build constants are reconstructed through randomly selected 3-share volatile XOR/rotate/modular-inverse formulas rather than uniform `ENC ^ PAD` pairs.
- **Polymorphic MBA & non-linear zero invariants (`src/mba.rs`)**: `build.rs` chooses among distinct algebraic MBA identities, dual modular-inverse affine pairs (`A * A^-1 ≡ 1 mod 2^64`), and degree-2 number-theoretic zero invariants (`x*(x+1)&1`, quadratic residue mod 8, consecutive triple mod 3, odd squares mod 8).
- **Shuffled precompiled dual policies**: Policy A and Policy B check the 5 entitlement/integrity invariants in independently shuffled orders with build-unique random poison tags and interleaved opaque guards.
- **Masked indirect-threaded dispatch (`src/lib.rs`)**: 26 active handlers (including cloned `_b` variants) are registered in shuffled order into a 256-entry pointer-masked table; the remaining 230 slots jump to a silent poison trap.
- **Self-check & exact step integrity (`VerifySelf`, `FinalizeProof`)**: Folds encrypted bytecode and x86_64 handler prologue bytes into the BLAKE3 trace sponge and verifies the exact executed non-NOP op count.
- **Silent poison diffusion (`ExecutionProof::poison_diffusion_key`)**: Returns `[0u8; 32]` on a clean run and 256 bits of BLAKE3 entropy bound to the trace whenever any check fails.

## Usage

Add `kiwi-vm` to `Cargo.toml`:

```toml
[dependencies]
kiwi-vm = { git = "https://github.com/Kxwie-Studios/kiwi-vm.git", tag = "v1.1.0" }
```

### Compiling and executing a custom policy

```rust
use kiwi_vm::compiler::{compile, IrOp};
use kiwi_vm::KiwiVm;

let program = compile(
    &[
        IrOp::LoadInput { dst: 0, slot: 0 },
        IrOp::LoadImm { dst: 1, imm: 1 },
        IrOp::CmpGe { dst: 2, lhs: 0, rhs: 1 },
        IrOp::AssertNonZero { reg: 2, poison_tag: 0xA101_55AA_9011_0001 },
        IrOp::FoldTrace { reg: 0 },
        IrOp::FinalizeProof,
        IrOp::Halt,
    ],
    0x1337_CAFE,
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
cargo build --release
```

Optionally pair with `KIWI_VM_BUILD_SEED` (64-bit hex) for reproducible builds under that secret.

## Build & Test

Requires Rust stable (`1.80+`). Cross-platform with zero OS-specific dependencies.

```powershell
cargo clippy --all-targets -- -D warnings
cargo test --all-targets
cargo test --release
```

## License

MIT — see [LICENSE](LICENSE).
