# FORGE Dependencies Policy & Evaluation Register

> **Last Updated:** 2026-12-26 (`VS-001`)

## 1. Dependency Governance Policy

1. **Minimal Workspace Footprint:** Add a crate to `[workspace.dependencies]` only when an existing workspace member requires it. Do not pre-add dependencies for unimplemented future phases.
2. **License Review:** Every runtime and build dependency MUST be reviewed for compatibility with FORGE's source-available, noncommercial distribution model (ADR-007). Dependencies and third-party components retain their own licenses; FORGE's license does not relicense them. Preserve all required notices and redistribution conditions. Strong copyleft (GPL/AGPL) dependencies remain prohibited by project policy.
3. **Architecture Alignment:** Dependencies MUST NOT violate accepted ADRs (especially ADR-004 and ADR-005) or leak platform-specific types outside `platforms/`.
4. **Clean-Room Rule for `.NET`:** `dotnet/runtime` may ONLY be used as an external behavioral reference and differential test oracle (installed `.NET 10 LTS` SDK / public ECMA-335 specification). Never vendor or translate `dotnet/runtime` source files into FORGE crates.
5. **Version Pinning & Supply Chain:** Keep `Cargo.lock` reviewed in PRs, restrict default features where practical, and avoid unmaintained crates.

## 2. Active Workspace Dependencies (`VS-001`)

| Crate | Version | License | Layer(s) | Purpose |
|---|---|---|---|---|
| `thiserror` | `2.0` | MIT OR Apache-2.0 | `crates/forge-foundation` | Ergonomic `std::error::Error` and `Display` derivations for `ForgeError`. |
| `serde` | `1.0` (`derive`) | MIT OR Apache-2.0 | `crates/forge-foundation` | Serialization/deserialization of structured diagnostics and platform/runtime contracts. |
| `serde_json` *(dev-only)* | `1.0` | MIT OR Apache-2.0 | `crates/forge-foundation` tests | JSON round-trip verification in unit and doc tests. |

## 3. Evaluated Dependencies for Future Phases (Not Yet Added to `Cargo.toml`)

| Dependency | Target Version / Scope | License | Planned Layer / Phase | Decision & Rationale |
|---|---|---|---|---|
| **`windows` (`windows-rs`)** | `0.101.x` | MIT OR Apache-2.0 | `platforms/` (Phase 2 / `VS-006`, Phases 7–9) | **Approved (ADR-004).** Official Microsoft Rust projections for Win32, COM, Direct2D, DirectWrite, DXGI, and Windows Composition. Strictly isolated behind `platforms/`. |
| **`tokio`** | `1.x` | MIT | `frameworks/` (Phase 8) | **Approved for Rust-native frameworks.** Mature multi-threaded async runtime for Rust-native services and I/O. MUST NOT be conflated with ForgeCLR managed thread pools. |
| **`hyper`** | `1.x` | MIT | `frameworks/` (Phase 8) | **Approved for Rust-native HTTP.** Low-level HTTP/1 and HTTP/2 engine for Rust-native service frameworks. |
| **`tower`** | `0.5.x` | MIT | `frameworks/` (Phase 8) | **Approved for Rust-native middleware.** Composable service/middleware traits pairing with `hyper` and `tokio`. |
| **`serde`** | `1.0` | MIT OR Apache-2.0 | `crates/`, `frameworks/`, `tools/` (Active) | **Approved & Active.** Standard Rust serialization framework for contracts, test reports, and configuration. |
| **`opentelemetry`** | Latest stable at Phase 8/11 | Apache-2.0 | `frameworks/`, `tools/` (Phase 8/11) | **Approved for observability.** Vendor-neutral traces, metrics, and structured telemetry for diagnostics and tooling. |
| **`dotnet/runtime` (`.NET 10 LTS` SDK)** | `.NET 10 LTS` | MIT (external tool only) | `tools/` differential harness (`VS-002..VS-007` / Phases 3–4) | **Approved as Reference Oracle Only (ADR-003).** Used exclusively as an external compiler (`csc`/`dotnet build`) and behavioral reference runtime for automated differential testing. Never linked or copied into FORGE crates. |

## 4. Explicitly Rejected Dependencies (Per Owner ADRs)

| Dependency / Stack | Rejected By | Reason for Rejection |
|---|---|---|
| **WinUI 3 / Windows App SDK** | **ADR-004** | Heavy XAML/WinRT packaging and activation coupling, lifecycle complexity for Rust-hosted apps, and opaque rendering internals. Replaced by a **custom Direct2D / DirectWrite rendering & Fluent 2 engine** over `windows-rs` (`0.101.x`). |
| **`windows-reactor`** | **ADR-004** | Third-party wrapper over WinUI/Windows UI that introduces abstraction lock-in and does not meet FORGE's requirement for direct ownership of the rendering pipeline. Replaced by the custom Direct2D / DirectWrite Fluent 2 engine. |
| **Cranelift (`cranelift-codegen`, etc.)** | **ADR-005** | Designed primarily for WebAssembly/general AOT rather than CLR-specific runtime requirements (precise moving-GC stack maps, CLR write barriers, tight Windows x64 SEH `RtlAddFunctionTable` exception-table alignment, and custom tiered JIT integration). Replaced by a **custom Windows x64 JIT backend** (custom IR + custom x64 emitter + precise GC stack maps + Windows x64 SEH). |
