# Changelog

## v1.2.0

### Added
- Authenticated `ExecutionProof` sealing (`proof_seal`, `program_digest`, `context_digest`) with `ExecutionContext`, `VmConfig`, `execute_bound`, `execute_dual_bound`, `dual_program_digest`, `poison_diffusion_key_bound`, and `unmask_secret`.
- Control-flow virtualization (`Label`, `Jmp`, `Jz`, `Jnz`, `Call`, `Ret` with encrypted 16-slot call stack), extended ALU ops (`MbaMul`, `BitAnd`, `BitOr`, `Shr`, `Trap`), and opaque dead-path chaff injection (`compile_with_dead_paths`).
- Quadratic permutation polynomials mod 2^64 (`mba_poly_encode` / `mba_poly_decode`), 4–6 term basis MBA with optimization barriers, affine+XOR register encoding, and blinded immediates.
- 128-bit rolling keystream with execution-coupled keyed MAC and periodic in-loop bytecode MAC re-verification.
- `KIWI_VM_REQUIRE_SECRET=1` CI enforcement, 3-share masked keyed-BLAKE3 domain keys (zero plaintext `"kiwi-vm-*"` literals), and full `zeroize` feature coverage on `blake3` and internal VM contexts.

### Fixed
- Eliminated XOR poison self-cancellation via a monotone sticky + ARX poison accumulator.
- Hardened `LoadInput` against fail-open empty slice reads and added non-zero PE digest and valid epoch invariants to precompiled policies.
- Decoupled `VM_BUILD_ID` from the build seed, upgraded `VerifySelf` to ILT-aware 32-byte handler hashing, and fixed runtime pointer mask stack entropy.

## v1.1.0

### Added
- Private build-secret BLAKE3 code generation driven by `KIWI_VM_BUILD_SECRET` (with optional `KIWI_VM_BUILD_SEED` for deterministic builds), decoupling compiled ISA/keystream signatures from the public repository.
- Four selectable keystream mixing topologies with per-build odd multipliers, Weyl constants, shift triples, feedback rotations, and 256-byte S-boxes.
- Heterogeneous 3-share volatile constant reconstruction (XOR, rotate, and modular-inverse formulas).
- Polymorphic Mixed Boolean-Arithmetic (MBA) identities, dual modular-inverse affine transforms (`A * A^-1 ≡ 1 mod 2^64`), and exact power-of-two zero invariants mod 2^64.
- Masked operand nibbles and shuffled 256-entry indirect-threaded handler registration.
- Independently shuffled dual precompiled entitlement policies with build-unique poison tags and opaque guards.

## v1.0.0

- Initial standalone release extracted as a cross-platform Rust crate with CFB-encrypted bytecode, encrypted virtual register file, masked indirect-threaded dispatch, self-check/exact step verification, dual-policy execution, and BLAKE3 poison diffusion.
