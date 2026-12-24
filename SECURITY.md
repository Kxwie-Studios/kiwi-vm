# Security Policy

## Supported Versions

| Version | Supported |
| :--- | :--- |
| `1.3.x` | Yes |
| `< 1.3.0` | No |

## Deployment Requirements

Production binaries built with `kiwi-vm` must supply a private, high-entropy `KIWI_VM_BUILD_SECRET` at compile time (`KIWI_VM_REQUIRE_SECRET=1`, never committed to source control) so static opcode maps, keystream parameters, MBA identities, and policy layouts do not match public repository defaults.

## Reporting a Vulnerability

If you discover a VM soundness bug, proof forgery path, or cryptographic issue in `kiwi-vm`, report it privately via email at **lukas.seidl1304@icloud.com** rather than opening a public issue.

Include:
- Rust toolchain version (`rustc --version`) and target triple
- Minimal reproducible `IrOp` sequence or test case
- Expected vs. observed `ExecutionProof` / `derive_release_key()` output
