# FORGE

> **Status:** Phase 0 / Phase 1 Bootstrap (`VS-001`).  
> **Verified .NET 10 LTS Compatibility (L1–L4):** **0%** (runtime implementation has not yet started).

**FORGE** (provisional codename) is a clean-room, Rust-implemented software platform and managed CLR execution stack targeting Windows 11 x64 (`x86_64-pc-windows-msvc`), verified against **.NET 10 LTS** and **ECMA-335 6th Edition**.

## Architectural Highlights

- **Two Explicit Execution Planes:**
  - **Rust-Native Plane** (`crates/`, `platforms/`, `frameworks/`, `desktop/`): deterministic Rust systems code, isolated Windows 11 platform layer via `windows-rs` (`0.101.x`), and a planned custom Direct2D / DirectWrite Fluent 2 desktop UI engine (no WinUI 3, no `windows-reactor`).
  - **Managed CLR Plane — ForgeCLR** (`runtime/`): clean-room ECMA-335 / .NET 10 LTS runtime starting interpreter-first (Phases 0–6 correctness reference) followed by a custom Windows x64 JIT backend in Phase 7+ (custom IR, custom x64 machine code emitter, precise GC stack maps, Windows x64 SEH via `RtlAddFunctionTable`; no Cranelift).
- **Strict Boundaries:** Explicit C ABI / COM ABI / P/Invoke interop only; Rust ownership is never substituted for CLR GC; Rust `panic!` is never used for CLR exceptions; core runtime never depends on desktop UI.

## Current Workspace Contents

Only crates required by the active vertical slice (`VS-001`) exist in the workspace:

- [`crates/forge-foundation`](crates/forge-foundation) — `#![forbid(unsafe_code)]`, `#![deny(missing_docs)]` shared foundation crate defining structured errors (`ForgeError`, `ErrorDomain`, `ErrorCode`, `Result<T>`) and platform/runtime contracts (`ExecutionPlane`, `CompatibilityLevel`, `PlatformTarget`, `WorkspaceInfo`).

## Prerequisites

- **OS:** Windows 11 x64 (`x86_64-pc-windows-msvc`)
- **Rust:** `1.100.0` (pinned via `rust-toolchain.toml` with `rustfmt` and `clippy`)
- **Reference Runtime (for `VS-002..VS-007` / Phase 3+ inspection & differential testing):** `.NET 10 LTS` SDK

## Quick Verification

```powershell
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo test --workspace --doc
```

## Documentation Map

- [Project Vision](docs/PROJECT_VISION.md)
- [Architecture](docs/ARCHITECTURE.md)
- [Architecture Decision Records (ADR-001..ADR-005) & Risk Register](architecture/DECISIONS.md)
- [Crate Dependency Graph](architecture/diagrams/crate-dependency-graph.md)
- [Roadmap & Vertical Slices](docs/ROADMAP.md)
- [Compatibility Matrix (vs. .NET 10 LTS)](docs/COMPATIBILITY.md)
- [Dependencies Policy & Evaluations](docs/DEPENDENCIES.md)
- [Development Guide](docs/DEVELOPMENT.md)
- [Testing Strategy](docs/TESTING.md)
- [Specifications: Runtime](specifications/runtime/README.md) | [Platform](specifications/platform/README.md) | [Interop](specifications/interop/README.md)
- [Contributing](CONTRIBUTING.md) | [Security Policy](SECURITY.md) | [Agent Rules](AGENTS.md)

## License

Dual-licensed under **MIT** ([LICENSE-MIT](LICENSE-MIT)) or **Apache-2.0** ([LICENSE-APACHE](LICENSE-APACHE)), at your option. See [LICENSE](LICENSE).
