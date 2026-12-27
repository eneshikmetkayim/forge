# FORGE Dependencies Policy & Evaluation Register

> **Last Updated:** 2026-12-28 (Security Audit Final Unified Wave — `F-14`/`F-17`/`F-18`/`F-10` Reconciliation)  
> **Third-Party Notices:** [THIRD_PARTY_NOTICES.txt](../THIRD_PARTY_NOTICES.txt) (`104` resolved third-party crates for `x86_64-pc-windows-msvc`, generated deterministically from `cargo metadata --offline --filter-platform x86_64-pc-windows-msvc --format-version 1`)

## 1. Dependency Governance Policy

1. **Minimal Workspace Footprint:** Add a crate to `[workspace.dependencies]` only when an existing workspace member requires it. Do not pre-add dependencies for unimplemented future phases.
2. **License Review:** Every runtime and build dependency MUST be reviewed for compatibility with FORGE's source-available, noncommercial distribution model (ADR-007). Dependencies and third-party components retain their own licenses; FORGE's license does not relicense them. Preserve all required notices and redistribution conditions. Strong copyleft (GPL/AGPL) dependencies remain prohibited by project policy.
3. **Architecture Alignment:** Dependencies MUST NOT violate accepted ADRs (especially ADR-004 and ADR-005) or leak platform-specific types outside `platforms/`.
4. **Clean-Room Rule for `.NET`:** `dotnet/runtime` may ONLY be used as an external behavioral reference and differential test oracle (installed `.NET 10 LTS` SDK / public ECMA-335 specification). Never vendor or translate `dotnet/runtime` source files into FORGE crates.
5. **Version Pinning & Supply Chain:** Keep `Cargo.lock` reviewed in PRs, restrict default features where practical, and avoid unmaintained crates.

## 2. Active Direct Workspace Dependencies (`[workspace.dependencies]`)

All **21** direct external crates declared in root [`Cargo.toml`](../Cargo.toml) are permissively licensed (zero copyleft/GPL/AGPL dependencies) and retain their original upstream licenses independently of FORGE's `PolyForm-Noncommercial-1.0.0` license.

| Crate | Declared Spec | Resolved Version (`Cargo.lock`) | License | Consuming Workspace Layer(s) | Purpose |
|---|---|---|---|---|---|
| `bytes` | `1.12` | `1.12.2` | `MIT` | `frameworks/forge-http` | Zero-copy byte buffers for Rust-native HTTP/1.1 & HTTP/2 payloads. |
| `getrandom` | `0.3` | `0.3.4` | `MIT OR Apache-2.0` | `crates/forge-foundation` | Operating-system CSPRNG entropy provider (`ProcessPrng` / `BCryptGenRandom` on Windows x64) with fail-closed error propagation. |
| `hmac` | `0.13` (`zeroize`) | `0.13.0` | `MIT OR Apache-2.0` | `crates/forge-security` *(dev in `runtime/forge-corelib`)* | Audited RustCrypto RFC 4231 HMAC-SHA256/384/512 signing, HS256 JWT verification, and independent `forge-corelib` cross-check (`F-17`). |
| `http` | `1.6` | `1.6.0` | `MIT OR Apache-2.0` | `frameworks/forge-http` | Typed HTTP request, response, method, status, and header primitives. |
| `http-body-util` | `0.1` | `0.1.5` | `MIT` | `frameworks/forge-http` | Composable streaming body utilities for `hyper` `1.x`. |
| `hyper` | `1.13` (`client`, `server`, `http1`, `http2`) | `1.13.1` | `MIT` | `frameworks/forge-http` | Rust-native HTTP/1.1 and HTTP/2 client/server transport engine. |
| `hyper-util` | `0.1` (`tokio`, `server-auto`, `server-graceful`, `http1`, `http2`) | `0.1.22` | `MIT` | `frameworks/forge-http` | Tokio I/O adapters and graceful HTTP/1+HTTP/2 server lifecycle integration. |
| `opentelemetry` | `0.33` (`trace`, `metrics`) | `0.33.1` | `Apache-2.0` | `crates/forge-telemetry` | Vendor-neutral distributed tracing and metrics APIs. |
| `opentelemetry_sdk` | `0.33` (`trace`, `metrics`, `testing`) | `0.33.1` | `Apache-2.0` | `crates/forge-telemetry` | OpenTelemetry SDK providers, exporters, and deterministic in-memory test pipelines. |
| `serde` | `1.0` (`derive`) | `1.0.230` | `MIT OR Apache-2.0` | `crates/`, `platforms/`, `runtime/forge-corelib`, `frameworks/`, `desktop/`, `tools/`, `benchmarks/`, `tests/`, `examples/` | Serialization and deserialization of structured diagnostics, contracts, config, and CLI JSON reports. |
| `serde_json` | `1.0` | `1.0.157` | `MIT OR Apache-2.0` | `crates/` *(dev in `forge-foundation`, `forge-telemetry`)*, `runtime/forge-corelib`, `frameworks/`, `tools/`, `benchmarks/`, `tests/`, `examples/` | JSON codec for CLI `--json` contracts, OpenAPI 3.1.0, config/web endpoints, and `System.Text.Json`. |
| `sha2` | `0.11` (`zeroize`) | `0.11.3` | `MIT OR Apache-2.0` | `crates/forge-security` *(dev in `runtime/forge-corelib`)* | Audited RustCrypto NIST FIPS 180-4 SHA-256/384/512 hashing (`forge-pack` `SHA256SUMS.txt`, `forge-security`, and `forge-corelib` cross-check `F-17`). |
| `subtle` | `2.6` | `2.6.1` | `BSD-3-Clause` | `crates/forge-security` | Constant-time byte comparison (`ct_eq_bytes`) preventing timing side channels in HMAC/JWT and bundle verification. |
| `thiserror` | `2.0` | `2.0.24` | `MIT OR Apache-2.0` | `crates/forge-foundation` | Ergonomic `std::error::Error` and `Display` derivations for `ForgeError`. |
| `tokio` | `1` (`rt-multi-thread`, `macros`, `net`, `sync`, `time`, `signal`) | `1.55.0` | `MIT` | `frameworks/` (`forge-hosting`, `forge-http`, `forge-web`, `forge-resilience`), `examples/` (`native-service`, `native-web`) | Multi-threaded async runtime strictly for the Rust-native application/service plane (never conflated with ForgeCLR). |
| `tower` | `0.5` (`util`) | `0.5.3` | `MIT` | `frameworks/` (`forge-http`, `forge-resilience`, `forge-web`) | Composable Rust-native service and middleware abstractions. |
| `tracing` | `0.1` | `0.1.45` | `MIT` | `crates/forge-logging`, `frameworks/` (`forge-hosting`, `forge-http`, `forge-web`), `examples/` (`native-service`, `native-web`) | Structured diagnostic spans and events across the Rust-native plane. |
| `tracing-subscriber` | `0.3` (`fmt`, `json`, `env-filter`) | `0.3.24` | `MIT` | `crates/forge-logging` *(dev in `forge-http`)* | Formatted/JSON log subscribers and `RUST_LOG`-style env filtering. |
| `windows` | `0.101` | `0.101.0` | `MIT OR Apache-2.0` | `platforms/forge-win32` *(strictly isolated)* | Official Microsoft Win32, COM, DWM, Direct2D, DirectWrite, UIA, W^X, and SEH projections per ADR-004 & ADR-005. |
| `windows-core` | `0.101` | `0.101.0` | `MIT OR Apache-2.0` | `platforms/forge-win32` *(strictly isolated)* | Core COM/HRESULT/interface runtime support for `windows-rs` (`0.101.x`). |
| `zeroize` | `1.9` (`derive`) | `1.9.2` | `Apache-2.0 OR MIT` | `crates/forge-security`, `runtime/forge-corelib` | Volatile memory zeroization on drop for `SecretString`/`SecretBytes`, MFA/KDF buffers, and `forge-corelib` HMAC/PBKDF2/HKDF/CSPRNG staging buffers (`F-18`). |

## 3. Complete Transitive Third-Party Inventory & External Reference Tooling

- **Complete Third-Party Notices ([`THIRD_PARTY_NOTICES.txt`](../THIRD_PARTY_NOTICES.txt)):** Lists all **104** resolved third-party crates (`name`, `version`, `license`, `repository`, `authors`) for target `x86_64-pc-windows-msvc` across `MIT`, `MIT OR Apache-2.0`, `Apache-2.0`, `Apache-2.0 OR MIT`, `Apache-2.0 / MIT`, `BSD-3-Clause` (`subtle`), `BSD-2-Clause OR Apache-2.0 OR MIT`, `(MIT OR Apache-2.0) AND Unicode-3.0`, and `Unlicense OR MIT` — with **zero** GPL/AGPL/copyleft crates. All third-party components retain their original permissive licenses and are **not** relicensed under `PolyForm-Noncommercial-1.0.0`.
- **Distribution Notice Requirement:** Every distributed portable release bundle created via `forge-pack bundle` MUST stage both the complete root [`LICENSE`](../LICENSE) (with exact `Required Notice:`) and [`THIRD_PARTY_NOTICES.txt`](../THIRD_PARTY_NOTICES.txt) via `--license-file LICENSE --third-party-notices THIRD_PARTY_NOTICES.txt --require-license`.
- **External Build/Test Reference Oracle (Not a Cargo Dependency):**
  - **`dotnet/runtime` / Microsoft `.NET 10 LTS` SDK (`10.0.405`, MIT — external tool only):** Approved strictly as an external C# compiler (`dotnet build`) and behavioral differential test oracle per **ADR-003**. Never linked, vendored, or translated into FORGE Rust crates.

## 4. Explicitly Rejected Dependencies (Per Owner ADRs)

| Dependency / Stack | Rejected By | Reason for Rejection |
|---|---|---|
| **WinUI 3 / Windows App SDK** | **ADR-004** | Heavy XAML/WinRT packaging and activation coupling, lifecycle complexity for Rust-hosted apps, and opaque rendering internals. Replaced by a **custom Direct2D / DirectWrite rendering & Fluent 2 engine** over `windows-rs` (`0.101.x`). |
| **`windows-reactor`** | **ADR-004** | Third-party wrapper over WinUI/Windows UI that introduces abstraction lock-in and does not meet FORGE's requirement for direct ownership of the rendering pipeline. Replaced by the custom Direct2D / DirectWrite Fluent 2 engine. |
| **Cranelift (`cranelift-codegen`, etc.)** | **ADR-005** | Designed primarily for WebAssembly/general AOT rather than CLR-specific runtime requirements (precise moving-GC stack maps, CLR write barriers, tight Windows x64 SEH `RtlAddFunctionTable` exception-table alignment, and custom tiered JIT integration). Replaced by a **custom Windows x64 JIT backend** (custom IR + custom x64 emitter + precise GC stack maps + Windows x64 SEH). |
