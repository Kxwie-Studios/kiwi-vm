# kiwi-vm

Indirect-threaded polymorphic bytecode virtual machine in Rust with build-time ISA mutation, non-linear Mixed Boolean-Arithmetic (MBA) primitives, and branchless cryptographic poison diffusion.

`kiwi-vm` compiles policy and attestation routines into authenticated, CFB-encrypted bytecode streams that execute against an encrypted virtual register file. Instead of returning a patchable boolean (`if !valid { exit(); }`), any violated invariant mixes non-zero poison into the execution trace so downstream derived keys silently diverge.

## Design

- **Build-time polymorphic ISA (`build.rs`)**: Every build derives a fresh seed (`KIWI_VM_BUILD_SEED` for reproducible builds, or runtime entropy when unset) and shuffles the 256-entry opcode space, register permutation table, 256-byte S-box, keystream IV, MBA masks, modular-inverse polynomial pair (`A * A^-1 ≡ 1 mod 2^64`), and two independently mutated precompiled policy images.
- **Masked indirect-threaded dispatch (`src/lib.rs`)**: Active opcodes (26 handlers including dual cloned `_b` variants for arithmetic, comparison, and assertions) live in a 256-entry pointer-masked table; the remaining 230 slots jump to a silent poison trap.
- **Encrypted virtual registers & stack**: Logical register values are XOR-masked with rotating per-register keys on every write, and the virtual stack is masked and zeroized on drop.
- **Non-linear MBA & opaque predicates (`src/mba.rs`)**: Combines linear MBA identities with invertible 64-bit affine encodings and degree-2 number-theoretic zero invariants (`x*(x+1) & 1 == 0` and quadratic residue impossibility `x^2 ≠ 7*y^2 - 1 (mod 8)`).
- **Self-check & exact step integrity (`VerifySelf`, `FinalizeProof`)**: Folds the encrypted bytecode stream (plus x86_64 handler prologue bytes against `INT3` / `FF 25` / far `E9` hooks) into the BLAKE3 trace sponge and checks the executed non-NOP op count against the compiler-embedded total.
- **Silent poison diffusion (`ExecutionProof::poison_diffusion_key`)**: Returns `[0u8; 32]` on a clean run and 256 bits of BLAKE3 entropy bound to the execution trace whenever any assertion or self-check fails.

## Usage

Add `kiwi-vm` to `Cargo.toml`:

```toml
[dependencies]
kiwi-vm = { git = "https://github.com/Kxwie-Studios/kiwi-vm.git", tag = "v1.0.0" }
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

## Deterministic Builds

Set `KIWI_VM_BUILD_SEED` to a 64-bit hex string to reproduce the exact opcode layout, masks, and precompiled policies across machines:

```powershell
$env:KIWI_VM_BUILD_SEED = "0123456789abcdef"
cargo test --all-targets
```

## Build & Test

Requires Rust stable (`1.80+`). No platform-specific dependencies.

```powershell
cargo clippy --all-targets -- -D warnings
cargo test --all-targets
cargo test --release
```

## License

MIT — see [LICENSE](LICENSE).
