# Security Architecture & Policy — FORGE

> **Status:** Active Development (`0.1.0`, `eneshikmetkayim/forge` **Public** repository, **PolyForm Noncommercial 1.0.0**). FORGE is **not production-ready**, and **no independent external security audit has been completed**. All security claims in this repository are grounded strictly in internal automated tests, static/programmatic boundary scans, and differential verification against `.NET 10 LTS`.

## 1. Runtime Trust Model (Non-Sandbox)

- **Trusted Application Code by Default (`F-02`, `OD-01`):** `ForgeCLR` executes **trusted managed assemblies by default** and is **not** a process or security sandbox for untrusted/hostile code.
- **Configurable `PInvokePolicy`:** Hosts can restrict managed `[DllImport]` calls via `ExecutionConfig::with_pinvoke_policy(...)` (`PInvokePolicy::UnrestrictedTrusted` [default], `PInvokePolicy::Allowlist(...)`, or `PInvokePolicy::Disabled`) or `ExecutionConfig::restricted()`. Policy validation runs strictly before `LoadLibraryW` / `GetProcAddress`, normalizing module names and rejecting path-traversal/disallowed modules deterministically with `InvalidOperationException`.
- **Host Isolation Responsibility:** Any deployment running untrusted or multi-tenant workloads MUST enforce OS-level isolation (dedicated low-privilege OS process, Windows Job Objects, AppContainer, or VM/container boundary) outside `ForgeCLR`.

## 2. Security Boundaries & Implemented Controls

FORGE enforces strict architectural separation across three security boundaries:

### A. Rust-Native Plane (`crates/`, `platforms/`, `frameworks/`, `desktop/`, `tools/`)
- **Minimal `unsafe` Footprint:** **41 of 44** workspace crates enforce `#![forbid(unsafe_code)]`. All `unsafe` code is restricted to exactly **3 allowlisted crates** (`crates/forge-interop`, `platforms/forge-win32`, `runtime/forge-jit`) with 100% documented `// SAFETY:` / `# Safety` invariants verified continuously in CI (`workspace_unsafe_boundary_audit_passes` — `250 / 250` audited non-test `src/` `unsafe` sites, `0` violations; see [docs/SECURITY_AUDIT.md](SECURITY_AUDIT.md)).
- **No Panic-Driven DoS:** Workspace Clippy denies `unwrap_used`, `expect_used`, and `panic` across all 44 crates.
- **Windows Isolation:** All Windows OS FFI (`windows` / `windows-core` `0.101.x`) is isolated strictly inside `platforms/forge-win32` (verified by `forge audit --json`).
- **Fail-Closed OS CSPRNG (`F-14`, `F-15`):** `crates/forge-foundation` provides `fill_os_random_bytes` / `os_random_array` / `EntropySource` backed directly by `getrandom 0.3.4` (`ProcessPrng` / `BCryptGenRandom` on Windows x64). Every security-sensitive random generator (`forge-security` MFA recovery codes, `forge-auth` opaque refresh tokens, and `forge-corelib` `RandomNumberGenerator` + default `HMACSHA*` key constructors) delegates exclusively to this OS CSPRNG and **fails closed** with `ERR_OS_ENTROPY_FAILED` on entropy failure — zero fallback to `RandomState`, timestamps, counters, or hashes.
- **Secret Buffer Hygiene (`F-18`):** `crates/forge-security`, `frameworks/forge-auth`, and `runtime/forge-corelib` wrap secret-bearing Rust buffers (HMAC key blocks, `ipad`/`opad`, inner hashes, SHA compression buffers on keyed material, PBKDF2 `U`/`T`/scratch outputs, HKDF `PRK`/`T`/scratch outputs, TOTP/MFA keys, recovery-code generation buffers, and temporary CSPRNG staging slices) in `zeroize::Zeroizing` / `ZeroizeOnDrop`. `zeroize` issues volatile zero writes on drop to inhibit dead-store elimination of those Rust buffers; it is best-effort memory hygiene and does **not** claim elimination of CPU registers, OS swap/pagefile copies, or managed GC heap arrays.
- **MFA & Session Hardening (`F-15`, `F-16`):** `forge-security` uses RFC 4226/6238 TOTP/HOTP with `SHA-256` default, explicit deprecation/opt-in for legacy RFC 6238 `SHA-1` (`TotpAlgorithm::Sha1Legacy`), replay guards, and OS-CSPRNG salted recovery codes; `forge-auth` enforces `alg=HS256` pinning, `kid` rotation, constant-time verification (`subtle`), and `RefreshTokenStore` family rotation with replay-breach family revocation.

### B. Interop / FFI Boundary (Rust-Native ↔ Managed ForgeCLR ↔ Windows OS)
- **Zero Panic Unwinding Across FFI:** Rust panics MUST NEVER unwind across `extern "C"`, `extern "system"`, or `extern "win64"` boundaries. `forge-interop` wraps exports in `catch_ffi_unwind` / `catch_ffi_result`, `forge-win32` traps panics in `window_proc`, and `forge-jit` helpers record structured trap codes without unwinding.
- **Zero Managed Exception Leakage into Rust:** `ForgeCLR` exceptions are dispatched through `forge-eh`'s two-pass managed EH engine or returned as structured `ForgeError` values — never implemented with Rust `panic!`.
- **Explicit ABI Contracts:** Only `#[repr(C)]` structs, opaque handles, and COM/Win64 boundaries may cross FFI.

### C. Managed CLR Plane (`runtime/`)
- **Untrusted Assembly & Metadata Parsing:** PE32/PE32+ headers, ECMA-335 metadata tables, compressed integers, and CIL streams use checked bounds and checked arithmetic (verified against 2,400+ deterministic adversarial fuzz cases).
- **Loopback-Only Managed Networking (`F-01`):** Managed `TcpClient`, `HttpClient`, and `ClientWebSocket` share `forge_corelib::net` loopback validation (`validate_loopback_ip`, `resolve_validated_loopback_addrs`, `connect_validated_loopback_tcp`), rejecting non-loopback IPv4/IPv6 targets, mixed-DNS results, and non-loopback DNS rebinding.
- **Multi-Worker GC Safepoints (`F-03`):** Stop-the-world GC coordinates all active and parked-blocking managed worker threads via `GcSafepointCoordinator` so live worker roots are preserved and garbage is safely reclaimed under contention.
- **Unified Tier 0 / Tier 1 / Tier 2 Step Budgets (`F-05`):** `ExecutionConfig::with_max_steps(...)` enforces cumulative step accounting across Tier 0 interpreter frames and Tier 1/Tier 2 x64 JIT function entries and loop back-edges without extra FFI overhead or new `unsafe` code.
- **Configurable Byte-Oriented Resource Policy (`F-06`, `F-12`, `OD-03`):** `RuntimeResourcePolicy` enforces default limits of **`64 MiB`** managed heap bytes (`GcHeap` live-byte tracking), **`16 MiB`** temporary scratch buffers, **`1 MiB`** cryptographic RNG/KDF output, and **`4,194,304`** array elements, using fallible `Vec::try_reserve_exact` pre-allocation checks that throw `OutOfMemoryException` before OOM abort.
- **Explicit Rejection of Unsupported EH Filters (`F-07`):** ECMA-335 exception filter (`when`) clauses are explicitly **unsupported** and deterministically rejected with structured runtime error `535` rather than silently executing as `Catch` clauses.
- **W^X JIT Code Pages & Windows x64 SEH (ADR-005):** `platforms/forge-win32/src/jit_mem.rs` allocates `PAGE_READWRITE`, seals atomically to `PAGE_EXECUTE_READ` + `FlushInstructionCache` (zero RWX), registers `RUNTIME_FUNCTION` / `UNWIND_INFO` via `RtlAddFunctionTable`, and unregisters strictly before `VirtualFree`.
- **Independent Clean-Room Crypto Cross-Check (`F-17`):** `runtime/forge-corelib` clean-room SHA-256/384/512 and HMAC-SHA256/384/512 implementations are cross-checked byte-for-byte in `[dev-dependencies]` against audited RustCrypto `sha2` / `hmac` across block and key boundaries.

## 3. CI Isolation, Supply Chain & Release Hygiene (`F-04`, `F-09`, `F-11`)

- **Ephemeral PR CI Isolation (`F-04`):** Pull requests run exclusively on ephemeral GitHub-hosted `windows-latest` runners (`.github/workflows/ci.yml`, `Format, Lint, and Test (Windows x64)`) with `permissions: contents: read`, `persist-credentials: false`, and `--locked` Cargo commands. The self-hosted runner (`[self-hosted, windows, X64, forge-local]`) executes trusted `push` / `workflow_dispatch` jobs on `main` only.
- **Live `main` Branch Protection (`F-11`):** Direct pushes to `main` are blocked; pull requests require the passing `Format, Lint, and Test (Windows x64)` status check.
- **Locked Security & SBOM Pipeline (`F-09`):** `.github/workflows/security-verify.yml` runs on `main`, weekly schedule, and manual dispatch to verify `forge audit --json`, deterministic SPDX 2.3 SBOM generation, `workspace_unsafe_boundary_audit_passes`, adversarial runtime/reliability stress suites, cryptographic/parser suites, and reproducible `forge-pack stage --with-sbom` + `SHA256SUMS.txt` bundles.
- **Toolchain & Dependency Pinning:** Rust toolchain is pinned in `rust-toolchain.toml` (`1.100.0`). `Cargo.toml` and `Cargo.lock` changes are reviewed in PRs; all third-party crates retain their own permissive licenses documented in [docs/DEPENDENCIES.md](DEPENDENCIES.md) and [`THIRD_PARTY_NOTICES.txt`](../THIRD_PARTY_NOTICES.txt).

## 4. Vulnerability Reporting

See root [SECURITY.md](../SECURITY.md) for private vulnerability reporting instructions via GitHub Security Advisories on the public `eneshikmetkayim/forge` repository.
