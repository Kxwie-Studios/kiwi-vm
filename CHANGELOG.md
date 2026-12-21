# Changelog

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
