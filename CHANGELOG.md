# Changelog

## v2.4.0

### Added
- **Structured Policy Frontend (`src/frontend.rs`)**: Added `PolicyBuilder` compiling named variables, conditionals (`if_nonzero`, `if_zero`, `if_eq`, `if_lt`), bounded `while_loop` constructs, and arithmetic/bitwise expressions with automatic 12-register allocation plus spill/reload into the 64-slot encrypted virtual RAM.
- **Policy-Sealed Payloads (`src/frontend.rs`)**: Added `SealedPayload`, `seal_payload_with_policy`, and `unseal_payload_with_policy` binding arbitrary ciphertext blobs to both VM `ExecutionProof` and `ExecutionContext` with keyed BLAKE3 XOF+MAC so tampered runs silently fail decryption.

## v2.3.0

### Changed
- **Post-checked vault key init loops (`src/lib.rs`, `build.rs`)**: Replaced `for i in 0..16` and `for i in 0..64` key-initialization ranges with post-checked `loop` constructs so LLVM stops emitting redundant pre-header loop-bounds branches, dropping binary Z3 branch cracks in release `bench.exe` from `2/139` to `0/139` alongside `0/112` SiMBA/quadratic-polynomial collapses and `0` textbook constants.

## v2.2.0

### Changed
- **Zero-allocation stack-pinned `KeyVault` and aligned lockstep channels (`src/lib.rs`)**: Moved `KeyVault` from per-run `Box::new` heap allocation onto a stack-pinned slot accessed through the existing per-op rotating XOR-masked pointer and explicitly zeroized on drop, aligned `InterlockState` atomic lanes to 64-byte cache lines (`#[repr(align(64))]`) to eliminate false sharing between threads, sampled `Instant::now()` lazily every 16 ops instead of every op, and raised the default periodic `mac_recheck_interval` to 128 ops. Single v2 policy execution dropped from `187.9 us` (`p99 497.7 us`) to `148.4 us` (`p99 193.9 us`).

### Fixed
- **Exact 64-bit Hensel lifting in blinded quadratic decode (`src/mba.rs`)**: Fixed `quad_decode_blinded` to run all 5 Hensel lifting steps (`0..5`, skipping the redundant derivative update on the last iteration) so `a2 % 4 == 0` recovers all 64 bits exactly mod `2^64`.

## v2.1.0

### Added
- **Input-entangled S-box-ARX state evolution (`vm_sbox_arx64`, `state_acc`)**: Added a per-build 64-bit ARX + 3-share 256-byte S-box step (`vm_sbox_arx64` in `build.rs`) and a live `state_acc` accumulator on `VmCtx` seeded from `ExecutionContext`, `stream_nonce`, and all runtime `inputs` across 4 rounds at execution start. Every op (`begin_op`), `LoadInput`, and `FoldTrace` advances `state_acc` and feeds it into `rotate_reg_vault`, `prepare_dst_domain`, and `FinalizeProof`.
- **Concurrent 2-thread interlocked execution (`execute_interlocked`, `execute_interlocked_bound`)**: Added `InterlockState` and `InterlockPeer` channels backed by `std::thread::scope` and atomic per-epoch token slots so dual polymorphic policies exchange S-box-ARX digests every 8 ops and prior to finalization. Results stay deterministic across clean runs while aborting or stalling either thread silently poisons the proof.
- **Aliased stack-memory MBA bounces (`build.rs`)**: Updated all 9 generated `vm_inline_mba_*` helpers to bounce intermediates through a stack-local `[AtomicU64; 4]` scratchpad pinned behind `core::hint::black_box(&__kw_mem)` with dynamic slot indexing and per-build XOR masks, surviving `-O3` codegen into indexed x86_64 memory ops to break pure-SSA linear MBA simplifiers.
- **Benchmark coverage (`examples/bench.rs`)**: Added `execute_interlocked_bound` timing alongside single and dual v2 policy execution.

## v2.0.0

### Added
- **Encoded-domain execution, split `KeyVault`, and whitebox T-box MBA (`build.rs`, `src/mba.rs`, `src/lib.rs`)**: Virtual registers now stay encoded under per-register quadratic permutation polynomials (`a0 + a1*x + a2*x^2 ^ k`), with all per-register, VRAM, stack, and call-stack keys split out of `VmCtx` into a separate heap-allocated `KeyVault` behind a rolling XOR-masked pointer rotated on every op. ALU, shift/rotate, comparison, select, S-box, immediate load, and stack handlers (`MbaAdd`, `MbaSub`, `MbaXor`, `MbaMul`, `BitAnd`, `BitOr`, `Rotl`, `Shr`, `CmpEq`, `CmpGe`, `Select`, `MixSbox`, `LoadImm`, `Push`, `Pop`, `AssertZero`, `AssertNonZero`, `Jz`, `Jnz`) operate directly between encoded domains through build-polymorphic 4-bit whitebox T-boxes and inline MBA helpers without materializing plaintext operands or standalone `0`/`1` comparison bits.
- **Whitebox key derivation and whitebox-keyed block keystream (`vm_wb_derive_key`, `vm_init_keystream`, `vm_reseed_block_keystream`)**: Replaced all 0-arg static key getters and static block keystream seeds with an 8-round 4-lane whitebox Feistel network backed by four build-generated 256-byte keyed S-boxes, a masked 64-bit T-box, and a quadratic polynomial round function bound to per-call domain tags and context salts.
- **Multi-table burst dispatch, 3-way handler cloning, and superinstruction fusion (`build.rs`, `src/compiler.rs`, `src/lib.rs`)**: Replaced the sequential `handler_entry` table with four build-shuffled 256-slot masked dispatch tables selected dynamically by `(tweak_s0 ^ exec_ops ^ site) & 3` across four unrolled burst dispatch sites. Added 3 structurally distinct clones for `LoadImm`, `MbaAdd`, `MbaSub`, `MbaXor`, `Rotl`, `CmpEq`, `AssertZero`, and `AssertNonZero`, automatic compiler fusion for 8 consecutive op pairs (`Add+Xor`, `Add+Rotl`, `Xor+Rotl`, `CmpEq+AssertNonZero`, `LoadImm+Add`, `LoadImm+Xor`, `Xor+Add`, `MixSbox+Add`), and random 32-bit micro-op splitting for `LoadImm`.
- **Encrypted virtual RAM and computed indirect jumps**: Added `IrOp::LoadMem`, `IrOp::StoreMem`, `IrOp::LoadLabel`, and `IrOp::JmpReg` (plus matching `kiwi_vm_policy!` statements), backed by a 64-slot affine-addressed encrypted VRAM with rolling vault and per-write re-keying.
- **Asymmetric disguised-twin predicates, rolling block tweaks, and varied dead-path templates**: Replaced symmetric `f(x) ^ f(x ^ d)` predicates in `vm_gen_nonlinear_zero`, `mba_opaque_true`, `OpaqueGuard`, and `OpaqueSkip` with asymmetric disguised-twin degree-3 Rivest permutation polynomials (`P(x) != Q(x)`) and shifted 16-entry nibble S-box non-collision tables, coupled rolling block tweaks into `FinalizeProof`, and replaced the single dead-path pattern with 3 randomized templates.
- **Multi-window handler body integrity and anti-trace timing guard**: Expanded `inspect_code_target` to walk up to 256 bytes per function (page-bounded), hash prologue/middle/tail body windows across 89 monitored targets (including `vm_advance_keystream`, `compute_program_mac`, `vm_wb_derive_key`, `h_nop_noise`, and all cloned/fused handlers), and added a burst stall detector toggleable through `VmConfig::verify_handler_baseline`.

### Fixed
- **Declarative macro arms (`__kiwi_vm_stmt!`)**: Fixed `select`, `jmp`, `jz`, `jnz`, and `call` arms to match the `IrOp` field definitions (`a`/`b`, `cond`, and struct variants) and added unit and integration tests for macro control flow and VRAM ops.

## v1.5.0

### Added
- **Declarative `kiwi_vm_policy!` macro**: Compiles inline policy statements (`load_input`, `load_imm`, `add`, `cmp_ge`, `assert_nonzero`, `verify_self`, `fold`, `label`/`jmp`/`jz`/`jnz`/`call`/`ret`, `finalize`, `halt`) into an encrypted `CompiledProgram` without hand-writing `IrOp` arrays.
- **Reproducible benchmark (`examples/bench.rs`)**: Measures single v2 policy execution latency, VM instruction throughput, and dual v2 + `derive_release_key` attestation latency (`cargo run --release --example bench`).
- **Release workflow & formatting check**: Added `cargo fmt --all -- --check` and `--features test-tamper` coverage to `ci.yml`, plus `.github/workflows/release.yml` publishing `.crate`, `.sha256`, and benchmark output on tag pushes.

### Changed
- **Private `ExecutionProof` internals**: Made `ExecutionProof.key` and `ExecutionProof.invariant_poison_accumulator` private with read-only `key()` and `poison_accumulator()` accessors (plus an opt-in `test-tamper` feature for external adversarial test suites).
- **`.rodata`-backed split-share reconstruction (`build.rs`)**: Switched 3-share constants and tables from `const` + `#[inline(always)]` to `static` + `#[inline(never)]` (and non-forced inlining on byte tables) so `read_volatile` loads from `.rodata` without duplicating reconstruction code at every call site.

### Fixed
- **x86_64 prologue scanner (`inspect_code_target`)**: Inspects short page-tail windows (`head_len < 5`) instead of silently returning `0`, stops treating in-body PIC `FF 25` GOT/IAT tail-calls as hooks (still flags entry and post-`endbr64` `FF 25` detours), expands x86_64 instruction-length decoding, and scans past unknown opcodes for absolute trampolines and `int 3` stubs.

## v1.4.0

### Fixed
- Clamped x86_64 handler prologue reads to 4 KiB page boundaries when `code_bounds` is unset so code near page ends never faults across unmapped pages.
- Masked `LoadInput` slot indices with build-specific randomization and updated README header/branding.

## v1.3.0

### Added
- Full 256-bit v2 entitlement policies (`entitlement_policy_v2_ir`, `build_entitlement_policy_v2`, `precompiled_entitlement_policy_v2`, `precompiled_entitlement_policy_v2_pair`, `pack_entitlement_v2_inputs`) covering `.text`, `.rdata`, and `pe_structural_blake3` with non-zero invariants on all three digests.
- True cryptographic proof-bound key release (`ExecutionProof::derive_release_key`, `seal_secret_to_proof`, `unseal_secret_with_proof`, `challenge_commitment_bound`) and redacted `Debug` formatting on `ExecutionProof`.
- Fallible IR compiler (`try_compile`, `try_compile_with_dead_paths`, `CompileError`) with register, shift, and label validation, plus `compile_with_random_nonce` / `try_compile_with_random_nonce`.
- `VmConfig::code_bounds` (verified module bounds for near-`E9` inline-hook rejection) and `VmConfig::mac_recheck_interval` (periodic in-loop ciphertext MAC re-verification).

### Fixed
- Latched initial breakpoint/hook scan results from `KiwiVm::with_config` into execution poison state and honored `verify_handler_baseline: false` for XOM environments.
- Hardened x86_64 prologue inspection (`inspect_code_target`) to stop cleanly on `ret imm16` (`0xC2`), `jmp rel8` (`0xEB`), and in-bounds `jmp rel32` (`0xE9`), added VEX/EVEX/`0F 38`/`0F 3A`/`bswap`/`bsf`/`bsr` decoding, detected `r10`/`r11`/`rcx` hook trampolines, and expanded monitored targets to cover proof verification and generated MBA routines.
- Replaced trivial CFV `expected_ops = 1` floor with a compile-time CFG shortest-path step lower bound and blinded `AssertZero`/`AssertNonZero`/`FinalizeProof` immediates with PC- and nonce-coupled masks.
- Serialized x86_64 `_rdtsc()` with `_mm_lfence()` + `saturating_sub` and switched non-x86_64 cycle timing to monotonic `Instant`.

## v1.2.0

### Added
- Authenticated `ExecutionProof` sealing (`proof_seal`, `program_digest`, `context_digest`) with `ExecutionContext`, `VmConfig`, `execute_bound`, `execute_dual_bound`, `dual_program_digest`, `poison_diffusion_key_bound`, and `unmask_secret`.
- Control-flow virtualization (`Label`, `Jmp`, `Jz`, `Jnz`, `Call`, `Ret` with encrypted 16-slot call stack), extended ALU ops (`MbaMul`, `BitAnd`, `BitOr`, `Shr`, `Trap`), and opaque dead-path chaff injection (`compile_with_dead_paths`).
- Quadratic permutation polynomials mod 2^64 (`mba_poly_encode` / `mba_poly_decode`), 4-6 term basis MBA with optimization barriers, affine+XOR register encoding, and blinded immediates.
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
