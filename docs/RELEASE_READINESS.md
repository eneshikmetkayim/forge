# FORGE Release Readiness — Supported Windows 11 Matrix, Packaging E2E & Authenticode Evaluation

> **Last Verified:** 2026-12-28 (Security Audit Final Unified Wave — `F-01..F-18` & `OD-01..OD-04`, branch `security/audit-remediation-complete`, code commit `a8298bbabf07a34e68bbc9674bd62a002311fe2d`)  
> **Production-Readiness Posture:** **NOT production-ready.** Release tag `v0.1.0` has not been cut. This document strictly separates **implemented & locally/CI verified engineering controls** from **externally audited / production-ready release blockers** (Section 4.2).  
> **Canonical References:** [architecture/DECISIONS.md](../architecture/DECISIONS.md) (`ADR-001`–`ADR-007`), [SECURITY.md](../SECURITY.md), [docs/SECURITY.md](SECURITY.md), [docs/LICENSING.md](LICENSING.md), [docs/COMPATIBILITY.md](COMPATIBILITY.md), [docs/SECURITY_AUDIT.md](SECURITY_AUDIT.md)

---

## 1. Supported Windows 11 Configuration Matrix

### 1.1 Operating System & Architecture Matrix

| Dimension | Verified / Supported Target | Status | Notes & Evidence |
|---|---|---|---|
| **Primary Tested OS Build** | **Windows 11 Pro x64 — `10.0.26300.10253` (`26H2`)** | **Verified** | Empirical validation host (`AMD Ryzen 7 8845HS w/ Radeon 780M Graphics`, 8C/16T, ReFS Dev Drive / NTFS). |
| **Minimum Supported Windows 11 Baseline** | **Windows 11 21H2 (`10.0.22000.0`)** | **Target Minimum** | Enforced by `forge-pack` (`DEFAULT_MIN_WINDOWS_11_VERSION = "10.0.22000.0"`) and required for Windows 11 DWM corner preferences / backdrop APIs (`DwmSetWindowAttribute`). |
| **MSIX `MaxVersionTested` Target** | **Windows 11 24H2+ (`10.0.26100.0`)** | **Verified** | Matched against Windows 11 SDK `10.0.26100.0` (`MakeAppx.exe 10.0.26100.9457`). |
| **CPU Architecture: `x86_64` (`x86_64-pc-windows-msvc`)** | **64-bit x86-64 Windows** | **Supported & Verified** | Custom Windows x64 Tier 1 + Tier 2 JIT (`forge-jit`), PE32+ `RtlAddFunctionTable` SEH, Win64 `[DllImport]` P/Invoke, Direct2D/Fluent 2, and MSIX `ProcessorArchitecture="x64"`. |
| **CPU Architecture: `ARM64` (`aarch64-pc-windows-msvc`)** | **Windows 11 on ARM64** | **Unsupported / Untested** | Explicitly rejected by `forge-pack` MSIX validator (`validate_architecture`); custom JIT emits x86-64 machine code only and no ARM64 CI runner exists. |
| **CPU Architecture: `x86` (32-bit) / Non-Windows OS** | **32-bit Windows, Linux, macOS** | **Out of Scope / Unsupported** | FORGE targets native Windows 11 x64 (`ADR-004`, `ADR-005`). |

### 1.2 Runtime vs. Build/CI Prerequisites

| Prerequisite | End-User Execution (Portable / MSIX) | Contributor Build & Differential CI | Verified Host Version | Notes |
|---|---|---|---|---|
| **Windows 11 x64 Inbox OS APIs** (`kernel32`, `user32`, `dwmapi`, `d2d1`, `dwrite`, `uiautomationcore`, UCRT) | **Required** | **Required** | `10.0.26300.10253` (`26H2`) | All `windows-rs` (`0.101.x`) bindings are strictly isolated in `platforms/forge-win32`. |
| **Microsoft `.NET` Runtime / CoreCLR** | **Not Required (Zero `.NET` Runtime Needed)** | Optional (SDK includes runtime) | N/A for end users | `ForgeCLR` executes `.NET 10`-compiled PE32+ CIL assemblies independently in pure Rust + custom x64 JIT without hosting Microsoft's CLR. |
| **Microsoft `.NET 10 LTS SDK`** | **Not Required** | **Required for Differential Tests & C# Fixtures** | `10.0.405` | Used strictly to compile C# test fixtures and run automated differential parity tests against `.NET 10 LTS` (`ADR-003`). |
| **Rust Toolchain (`x86_64-pc-windows-msvc`)** | **Not Required** | **Required** | `1.100.0` (`rustc 1.100.0`, `cargo 1.100.0`) | Pinned in `rust-toolchain.toml` with `rustfmt` and `clippy`. |
| **Visual Studio 2022 / MSVC Build Tools (x64)** | **Not Required** | **Required** | MSVC x64 toolchain | Required for linking `x86_64-pc-windows-msvc` binaries. |
| **Windows 11 SDK (`MakeAppx.exe`, `signtool.exe`)** | **Not Required** | **Optional (Required for MSIX Packing & Signing)** | `10.0.26100.0` (`10.0.26100.9457`) | Installed under `C:\Program Files (x86)\Windows Kits\10\bin\10.0.26100.0\x64\` (not on default `PATH`). |

### 1.3 Graphics, Direct2D & DWM Composition Behavior

- **Direct2D / DirectWrite Hardware vs. WARP Software Fallback:** `platforms/forge-win32/src/direct2d.rs` creates `ID2D1HwndRenderTarget` with `D2D1_RENDER_TARGET_TYPE_DEFAULT` and `D2D1_FEATURE_LEVEL_DEFAULT`. Windows Direct2D automatically uses hardware GPU acceleration (DXGI/WDDM) when a capable GPU adapter is present, and seamlessly falls back to Microsoft's inbox **WARP** software rasterizer on headless runners, VMs, or remote sessions without hardware acceleration.
- **Windows 11 DWM Backdrops (`Mica` / `MicaAlt` / `Acrylic`):** Applied via `DwmSetWindowAttribute(DWMWA_SYSTEMBACKDROP_TYPE)` in `platforms/forge-win32/src/window.rs`. When DWM composition or backdrop policies are unavailable (e.g., RDP, older Windows 11 builds without `MicaAlt`, or user transparency settings disabled), the Fluent 2 desktop layer degrades cleanly to opaque Fluent 2 surface tokens without crashing or failing window creation.
- **No WinUI 3 / No Cranelift (`ADR-004`, `ADR-005`):** End-user deployments require neither the Windows App SDK / WinUI 3 runtime package nor any external JIT shared libraries.

---

## 2. Packaging & Installation Validation Evidence (`tools/forge-pack`)

`tools/forge-pack` sits at Layer 6 (`tools/`), enforces `#![forbid(unsafe_code)]` and `#![deny(missing_docs)]`, and reuses `crates/forge-security` (`sha256_hex`, `ct_eq_bytes`) for all cryptographic digest computation and constant-time comparison.

### 2.1 Verified Capabilities & Portable Bundle Layout

| Subcommand / API | Behavior & Security Controls |
|---|---|
| `forge-pack bundle` / `create_portable_bundle` | Recursively packages a staging directory into a byte-for-byte reproducible Stored ZIP (`<name>-<version>.zip`) with normalized forward-slash UTF-8 paths, lexicographical sorting, fixed DOS timestamp (`1980-01-01 00:00:00`), and IEEE 802.3 CRC-32; rejects symlinks, path traversal (`..`), absolute paths, drive letters, and control characters; supports `--license-file <path>`, `--third-party-notices <path>`, and `--require-license` to validate and stage the complete PolyForm Noncommercial 1.0.0 `LICENSE` (including exact `Required Notice:`) and `THIRD_PARTY_NOTICES.txt` before sealing; writes deterministic `SHA256SUMS.txt` containing both the archive SHA-256 and every `payload/<path>` SHA-256. |
| `forge-pack verify` / `verify_portable_bundle` | Validates `SHA256SUMS.txt` syntax, checks the archive's SHA-256 in constant time (`ct_eq_bytes`), parses & verifies ZIP EOCD/Central Directory/Local File Headers and every entry's IEEE CRC-32, and confirms exact 1:1 entry-set and SHA-256 parity. |
| `forge-pack extract` / `extract_portable_bundle` | **Atomic verify-then-extract:** runs full `verify_portable_bundle` **before** creating or writing any file in the destination directory; any 1-bit tamper in the ZIP or `SHA256SUMS.txt` aborts cleanly with `ERR_PACK_VERIFICATION_FAILED` and leaves the target extraction directory uncreated. |
| `forge-pack manifest` / `generate_appx_manifest` & `validate_appx_manifest` | Generates consistently 2-space indented, XML-escaped Windows 11 `AppxManifest.xml` and enforces stack-based XML well-formedness + strict schema checks (`Identity`, `Properties` with `DisplayName`/`PublisherDisplayName`/`Logo`, `Dependencies` with `TargetDeviceFamily Name="Windows.Desktop" MinVersion>="10.0.22000.0"`, `Resources`, `Applications` with `Executable`, `EntryPoint="Windows.FullTrustApplication"` for `runFullTrust`, `uap:VisualElements`, and `Capabilities`). |

Canonical portable bundle directory layout:

```text
<output-dir>/
├── <name>-<version>.zip          # Deterministic Stored ZIP (IEEE CRC-32, fixed DOS timestamp)
│   ├── AppxManifest.xml          # Validated Windows 11 MSIX manifest (optional in portable zip)
│   ├── LICENSE                   # Complete PolyForm Noncommercial 1.0.0 terms + exact Required Notice
│   ├── README.txt                # Bundle usage notes
│   ├── THIRD_PARTY_NOTICES.txt   # Complete resolved third-party crate license notices
│   └── bin/
│       └── <native-binary>.exe   # Self-contained native Windows 11 x64 executable
└── SHA256SUMS.txt                # `# FORGE-PACK SHA256SUMS v1` archive + sorted payload/* digests
```

### 2.2 Automated End-to-End Packaging & Install Tests (`tools/forge-pack/tests/pack_integration.rs`)

| Integration Test | What It Empirically Proves |
|---|---|
| `deterministic_bundle_reproducibility_and_raii_cleanup` | Two independent bundle runs yield identical ZIP bytes and `SHA256SUMS.txt`; RAII temp guard removes OS temp dirs on `Drop`. |
| `tamper_detection_rejects_single_bit_flip_in_zip_or_checksums` | Flipping 1 bit in the ZIP archive or 1 character in `SHA256SUMS.txt` fails verification with `ERR_PACK_VERIFICATION_FAILED`. |
| `cli_bundle_verify_and_manifest_end_to_end_json` | End-to-end CLI JSON contract for `bundle`, `verify`, `manifest`, and rejection of invalid CLI manifest flags. |
| `manifest_rejects_injection_and_malformed_specs` | Rejects 3-part versions, missing `CN=`, XML attribute injection, `..\` executable traversal, non-`.exe` entry points, and `arm64`. |
| `e2e_portable_bundle_real_binary_install_and_execute_outside_target` | Stages the **real compiled `forge-pack.exe`** native binary + `AppxManifest.xml` + `README.txt` and passes `--license-file LICENSE --third-party-notices THIRD_PARTY_NOTICES.txt --require-license` using the authoritative root `LICENSE` and `THIRD_PARTY_NOTICES.txt`; builds `forge-win11-x64-0.1.0.zip` + `SHA256SUMS.txt`; verifies 1-byte tamper blocks both `verify` and `extract` with zero files written; extracts cleanly via `forge-pack extract --json` to an OS temp directory **completely outside `target/`**; asserts byte-for-byte parity for `bin/forge-pack.exe`, `LICENSE`, and `THIRD_PARTY_NOTICES.txt`; and **executes the unpacked `bin/forge-pack.exe`** (`--version` and `verify --json`) directly from the unpacked directory. |
| `license_validation_accepts_root_license_and_rejects_truncated_or_altered_notice` | Validates the authoritative root `LICENSE` against `validate_license_notice` and proves truncated stubs, missing PolyForm Noncommercial 1.0.0 URL/terms, altered surname diacritics (`Kayım`), or omitted repository URL in `Required Notice:` are rejected with `ERR_PACK_INVALID_ARGUMENT`. |
| `bundle_rejects_missing_conflicting_or_invalid_license_and_notices` | Proves `--require-license`, `--license-file`, and `--third-party-notices` reject missing, truncated, conflicting, or empty notice files while cleanly deduplicating identical root `LICENSE` files. |
| `e2e_appx_manifest_schema_well_formedness_and_optional_makeappx_pack` | Verifies 2-space XML indentation, balanced tag nesting, `Identity`/`Properties`/`Dependencies`/`TargetDeviceFamily`/`Applications`/`Executable`/`EntryPoint="Windows.FullTrustApplication"` invariants, clean rejection of unbalanced/truncated/missing-`EntryPoint`/non-`Windows.Desktop` manifests, and — when Windows 11 SDK `MakeAppx.exe` is installed — runs **real `MakeAppx.exe pack`** in an isolated OS temp dir and asserts exit code `0` and valid PKZIP `.msix` output. |
| `workspace_unsafe_boundary_audit_passes` | Programmatically scans all 44 workspace crates to enforce `41/44` `#![forbid(unsafe_code)]`, the 3-crate allowlist, and 100% `// SAFETY:` documentation coverage. |

### 2.3 Empirical Windows 11 SDK `MakeAppx.exe` Probe Results

Probed on the Windows 11 x64 host (`10.0.26300.10253`):

- **Installed SDK Kits Discovered:** `10.0.14393.0`, `10.0.15063.0`, `10.0.16299.0`, `10.0.17134.0`, `10.0.26100.0`
- **Active Windows 11 `MakeAppx.exe` Path:** `C:\Program Files (x86)\Windows Kits\10\bin\10.0.26100.0\x64\makeappx.exe` *(also installed under `x86\` and `arm64\`; **not** on default `PATH`)*
- **Exact Binary Version:** `FileVersion = 10.0.26100.9457 (WinBuild.160101.0800)`, `ProductVersion = 10.0.26100.9457`
- **Empirical `MakeAppx.exe pack` Verification:**
  - Command: `makeappx.exe pack /d <temp-staging> /p <temp-out>\forge-probe.msix /o /v` using a `forge-pack`-generated `AppxManifest.xml`, the real compiled `forge-pack.exe`, and 1x1 valid PNG placeholder assets in an OS temp directory.
  - Result: **Exit code `0`** (`Package creation succeeded.`), producing a valid unsigned `.msix` archive (`326,791` bytes; PKZIP header verified; temp directory deleted cleanly after verification).
  - Automated repeat verification now runs automatically inside `e2e_appx_manifest_schema_well_formedness_and_optional_makeappx_pack` whenever `MakeAppx.exe` is present on the host, while still validating XML/schema deterministically on hosts without the Windows SDK.

### 2.4 Honest Current Packaging Limitations

1. **Unsigned MSIX Cannot Sideload Without Trusted Signature:** Windows 11 App Installer / `Add-AppxPackage` requires every `.msix` package to carry a valid Authenticode signature whose certificate `Subject` matches `AppxManifest.xml`'s `Publisher` attribute. Unsigned `.msix` creation via `MakeAppx.exe` is verified; signed MSIX installation is **pending Authenticode provisioning** (Section 3).
2. **Uncompressed (Stored) Portable ZIPs:** `forge-pack` intentionally writes Stored (method `0`) ZIP entries for zero-dependency pure-Rust simplicity and guaranteed cross-version determinism. Deflate compression is not yet implemented.
3. **Production Brand Visual Assets Pending:** Real high-DPI PNG brand assets (`StoreLogo.png`, `Square150x150Logo.png`, `Square44x44Logo.png`) are not yet authored in the repo; `MakeAppx.exe` E2E tests generate minimal synthetic 1x1 PNGs strictly in temporary directories.
4. **No `winget` / WiX / MSI Installer Yet:** Distribution currently targets portable ZIP + `SHA256SUMS.txt` and MSIX manifest/archive readiness.

---

## 3. Authenticode Code Signing Evaluation

### 3.1 Empirical `signtool.exe` Host Probe

Probed on the Windows 11 x64 host (`10.0.26300.10253`):

- **Exact Path:** `C:\Program Files (x86)\Windows Kits\10\bin\10.0.26100.0\x64\signtool.exe` *(also present under `x86\` and `arm64\`; **not** on default `PATH`)*
- **Exact Binary Version:** `FileVersion = 4.00 (WinBuild.160101.0800)`, `ProductVersion = 10.0.26100.9457`
- **Verified Capabilities (`signtool.exe /?`):** `sign`, `timestamp`, `verify`, `catdb`, `remove`, supporting SHA-256 embedded signatures (`/fd SHA256`) and RFC 3161 SHA-256 timestamping (`/tr <TSA-URL> /td SHA256`).
- **Current Repository Signing State:** **Unsigned (`NOT VERIFIED / PENDING`)** — no production code-signing certificate or signing workflow is provisioned yet.

### 3.2 Signing Architecture: Dev/CI vs. Production Options

| Environment / Tier | Flow & Artifact Trust | Recommended Mechanism |
|---|---|---|
| **Local Dev & Pull Request CI** | **Unsigned** portable ZIP + `SHA256SUMS.txt` + `MakeAppx.exe` structural validation. Zero signing secrets exposed to PRs. | `forge-pack bundle` / `verify` / `extract` / `manifest`. If a developer locally tests MSIX sideloading, they generate an ephemeral self-signed certificate strictly in OS temp / local user store (never inside the git working tree) and enable Windows Developer Mode. |
| **Production Option A (Recommended): Microsoft Azure Artifact Signing** *(formerly Azure Trusted Signing)* | **Immediate Windows SmartScreen trust** + Microsoft-managed short-lived (3-day) certificates backed by FIPS 140-2 Level 3 HSMs. | GitHub Actions authenticates to Azure via **OIDC Federated Identity** (zero `.pfx` files, zero static private keys) inside a protected `release` environment, invoking `azure/artifact-signing-action` or `signtool.exe` with `Azure.CodeSigning.Dlib` + RFC 3161 timestamping (`http://timestamp.acs.microsoft.com`). |
| **Production Option B: Cloud HSM / Hardware EV Code Signing Certificate** *(DigiCert KeyLocker, Sectigo, GlobalSign)* | Strong Windows SmartScreen reputation; FIPS 140-2 Level 3 key non-exportability. | Cloud KMS/HSM client (`smctl` / KSP) authenticated via short-lived OIDC or scoped CI credentials in a protected release environment, invoking `signtool.exe sign /fd SHA256 /tr <RFC3161-TSA> /td SHA256`. |

### 3.3 Mandatory Signing, Timestamping & Verification Parameters

When production signing is enabled for `.exe`, `.dll`, and `.msix` release artifacts:

1. **Digest Algorithm:** Strictly **SHA-256** (`/fd SHA256`); SHA-1 is forbidden.
2. **RFC 3161 Timestamping:** Mandatory on every signed artifact (`/tr <https-or-http-rfc3161-tsa> /td SHA256`) so signatures remain valid indefinitely after short-lived or annual certificate expiry.
3. **Post-Sign Verification Gate:** CI MUST execute `signtool.exe verify /pa /v <artifact>` on every signed binary and `.msix`, failing the release job if any signature or timestamp chain fails validation.
4. **Checksum Ordering:** `SHA256SUMS.txt` MUST be generated **after** Authenticode signing of `.exe` payloads (and separately over the final signed `.msix` / portable `.zip`), never before signing.

### 3.4 SmartScreen Reputation & MSIX `Publisher` CN Alignment

- **SmartScreen Reputation:** Unsigned binaries and newly issued standard OV certificates trigger Windows Defender SmartScreen warnings until download reputation builds. **Azure Artifact Signing** (Option A) is recommended specifically because Microsoft issues short-lived identities that establish SmartScreen trust cleanly for FORGE's source-available noncommercial Windows 11 distribution without shipping a physical USB HSM token.
- **Exact MSIX `Publisher` Subject Match Requirement:** Windows requires `<Identity Publisher="..." />` in `AppxManifest.xml` to match the Authenticode signing certificate's X.509 `Subject` Distinguished Name **character-for-character** (identical RDN order, keys, and punctuation — e.g., `CN=FORGE Project, O=FORGE Contributors, L=..., S=..., C=...`). If they differ even by whitespace or RDN ordering, `signtool.exe sign` on the `.msix` fails immediately (`0x8007000B` / `SignTool Error: An unexpected internal error has occurred` or `APPX_E_INVALID_SIP_CLIENT_DATA`). Release automation MUST source the `AppxManifest.xml` `Publisher` value from the exact certificate subject configured in the protected release environment.

### 3.5 Strict Key Hygiene & Repository Security Rules

- **Zero Private Keys in Git:** NEVER commit `.pfx`, `.p12`, `.pvk`, `.key`, private `.pem`, or certificate passphrases to this repository.
- **No Untrusted PR Access to Signing:** Signing credentials / Azure OIDC federation MUST be bound strictly to a protected GitHub `release` environment restricted to `main` / signed release tags with required repository owner approval.
- **Clean Temp Hygiene:** Any temporary self-signed or staging artifacts created during local verification MUST live exclusively in OS temporary directories and be deleted immediately upon completion.

---

## 4. Reproducible Release Acceptance Criteria Checklist

Every mandatory gate below MUST pass with zero warnings and zero errors before cutting `v0.1.0` or any future release tag.

### 4.1 Implemented & Locally/CI Verified Engineering Gates (Required for Every Release)

> **Scope Note:** All rows below represent **internal engineering verification** (local & CI). Passing these gates does **not** make FORGE production-ready or substitute for an independent external security audit or Authenticode code-signing (Section 4.2).

| # | Gate | Exact Verification Command | Required Pass Criterion | Current Status |
|---:|---|---|---|---|
| 1 | **Formatting** | `cargo fmt --all -- --check` | Exit `0`, zero formatting diffs | **Passing** |
| 2 | **Workspace Lints (Locked)** | `cargo clippy --workspace --all-targets --locked -- -D warnings` | Exit `0`, zero warnings across all 44 crates (enforces `missing_docs`, `unwrap_used`, `expect_used`, `panic`, `pedantic`) | **Passing** |
| 3 | **Unit & Integration Tests (Locked)** | `cargo test --workspace --locked` | Exit `0`, **`948` passing** (`874` unit/integration across `116` binaries + `74` doc tests across `40` targets, `0` failed, `0` ignored) | **Passing** |
| 4 | **Documentation Tests (Locked)** | `cargo test --workspace --doc --locked` | Exit `0`, **`74` passing**, `0` failed, `0` ignored | **Passing** |
| 5 | **6-Layer Acyclic Crate DAG, License & Windows Isolation (Locked)** | `cargo run --locked -p forge-cli -- audit --json` | `passed = true`, `6/6` checks (`LICENSE`, `THIRD_PARTY_NOTICES.txt`, `44` crates, `PolyForm-Noncommercial-1.0.0`, `windows-rs` isolated to `forge-win32`, `0` `runtime/* -> desktop/*` edges) | **Passing** |
| 6 | **Security & `unsafe` Boundary Audit (Locked)** | `cargo test --locked -p forge-pack --test pack_integration workspace_unsafe_boundary_audit_passes` | `41/44` `#![forbid(unsafe_code)]`, `3/44` allowlisted (`forge-interop`, `forge-win32`, `forge-jit`), `377` `.rs` files, **`250/250` (`100%`)** `// SAFETY:` / `# Safety` coverage, `0` violations, synchronized with [docs/SECURITY_AUDIT.md](SECURITY_AUDIT.md) | **Passing** |
| 7 | **Deterministic SPDX 2.3 SBOM & Packaging E2E (`F-09`)** | `cargo run --locked -p forge-pack -- sbom . --out target/sbom-check.spdx.json --json` + `cargo test --locked -p forge-pack` | Reproducible SPDX 2.3 SBOM (`165` packages, `516` relationships, `PolyForm-Noncommercial-1.0.0`), deterministic portable ZIP + `SHA256SUMS.txt` 1-bit tamper rejection, verified `extract` + native binary execution outside `target/`, `AppxManifest.xml` validation, and `MakeAppx.exe` pack round-trip | **Passing** |
| 8 | **Licensing & Third-Party Notice Bundle Gate** | `forge-pack stage --binary <exe> --output-dir <dist> --name <pkg> --version <semver> --license-file LICENSE --third-party-notices THIRD_PARTY_NOTICES.txt --with-sbom --sbom-workspace .` | Staged bundle contains validated root [`LICENSE`](../LICENSE) (PolyForm Noncommercial 1.0.0 + exact `Required Notice:`), [`THIRD_PARTY_NOTICES.txt`](../THIRD_PARTY_NOTICES.txt), deterministic SPDX 2.3 SBOM, and `SHA256SUMS.txt` per `ADR-007` and [docs/LICENSING.md](LICENSING.md) | **Passing** |
| 9 | **`.NET 10 LTS` Differential, Security & Fuzz Parity (Locked)** | `cargo test --locked -p forge-differential` (Debug & Release) | `100%` pass (`114` tests across `26` integration suites + lib) against pinned `.NET 10 LTS` (`10.0.405`), including `security_audit_track2a_suite` (`F-01..F-14`), 2,400+ adversarial fuzz cases with zero panics, and honest compatibility status synchronized with [docs/COMPATIBILITY.md](COMPATIBILITY.md) | **Passing** |
| 10 | **CI Isolation, Security Workflow & `main` Branch Protection (`F-04`, `F-09`, `F-11`)** | `.github/workflows/ci.yml` + `.github/workflows/security-verify.yml` + live GitHub `main` branch protection | Ephemeral `windows-latest` PR job (`Format, Lint, and Test (Windows x64)`) required on `main` (direct pushes blocked); self-hosted runner restricted strictly to trusted `main` pushes; locked `security-verify.yml` runs SBOM/bundle/adversarial/crypto checks | **Enforced** |
| 11 | **Git & Release Hygiene** | `git status --short` + branch/PR review | Clean working tree, no untracked build/temp artifacts, no secrets/keys in history, ADRs `001`–`007` unmodified, license metadata aligned with [docs/LICENSING.md](LICENSING.md), explicit owner approval before tagging | **Enforced** |

### 4.2 Remaining Blockers Before Production-Ready / Public Signed GA

In accordance with FORGE's strict honesty policy, FORGE remains **NOT production-ready**, and the following items remain **OPEN / BLOCKING** for a public signed Windows 11 GA release (while an unsigned developer-preview portable bundle with SPDX 2.3 SBOM and `SHA256SUMS.txt` is reproducible):

| Blocker / Gap | Scope Affected | Required Action to Close |
|---|---|---|
| **Authenticode Code-Signing Provisioning** | Signed `.exe` & `.msix` public distribution | Provision Microsoft Azure Artifact Signing (or HSM EV certificate) with GitHub Actions OIDC in a protected `release` environment, align `AppxManifest.xml` `Publisher`, sign with SHA-256 + RFC 3161 timestamp, and verify via `signtool.exe verify /pa /v`. |
| **Production MSIX Visual Assets** | Public `.msix` package | Author final brand PNG assets (`StoreLogo.png`, `Square150x150Logo.png`, `Square44x44Logo.png`) and wire into release packaging pipeline. |
| **External Third-Party Security Audit** | Production security assurance | Complete independent audit of the 3 `unsafe` boundary crates (`forge-interop`, `forge-win32`, `forge-jit`) and security-sensitive crates (`forge-security`, `forge-auth`, `forge-reflection`, `forge-threading`). |
| **Windows ARM64 Target (`aarch64-pc-windows-msvc`)** | ARM64 Windows 11 devices | Out of scope for initial `v0.1.0` x64 release; requires ARM64 JIT backend, SEH unwind emitter, and ARM64 CI runner. |
| **Full L3 / L4 `.NET 10 LTS` Parity** | Broad ecosystem `.NET` workloads | Tracked honestly in [docs/COMPATIBILITY.md](COMPATIBILITY.md); must not be claimed complete in `v0.1.0` release notes. |
