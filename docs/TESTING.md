# Testing Strategy — FORGE

> **Recorded Local Verification (Phase 15E Closure Sync — Combined Phase 15A–15D, base `origin/main` `1a9c78da8d92ee2fe8516a9dd1d03c8982586562`):** All **44 workspace crates** (`250` `.rs` files) pass formatting, strict Clippy (`-D warnings`), and **`565` automated tests** (`510` unit/integration across `77` test binaries + `55` doc tests across `40` targets, `0` failed, `0` ignored). Automated `.NET 10 LTS` (`10.0.405`) differential testing (2-way, 3-way JIT, 4-way Tier 2 JIT, 4-way Phase 14A IEEE-754 `float`/`double` SSE2 JIT, Phase 14C `IEnumerable`/LINQ/`Span`, Phase 15A custom `struct`/`Nullable<T>`/`decimal`/`DateTime`/rich `String`, Phase 15C collections/streams/`Encoding`/`Convert`/`Stopwatch`/`Regex`, BCL, threading, and Phase 13 E2E managed workloads), Phase 14B/15B Windows 11 platform & Fluent 2 desktop control tests (`phase14b_controls.rs`, `forge-windows`, `forge-ui-core`), Phase 14D/15D Rust-native web/data/security/auth/resilience/cache suites (`e2e_hardening_stack.rs`, RFC 5869 HKDF/PBKDF2/`PasswordHasher`, `Hs256KeyRing`/`ApiKeyRegistry`, `Bulkhead`/`ResiliencePipeline`, tagged `MemoryCache`), Phase 14E unified `forge build`/`forge test` CLI & 7-kernel Release `forge-bench` suites, adversarial fuzzing (2,400+ Phase 11A cases + Phase 13 adversarial EH/CIL/IR/JIT & concurrency/FFI stress suites in [docs/RELIABILITY.md](RELIABILITY.md)), and E2E packaging/licensing/install validation ([docs/RELEASE_READINESS.md](RELEASE_READINESS.md)) are active in CI. Honest L1–L4 compatibility posture is tracked in [docs/COMPATIBILITY.md](COMPATIBILITY.md) (L1 and L2 have verified partial subsets; L3 = `0%`; full L4 = `0%` with custom x64 Tier 1/Tier 2 integer & scalar SSE2 JIT subsets verified).

## 1. Testing Pyramid

1. **Unit & Integration Tests (`cargo test --workspace`):** Fast, deterministic tests verifying error taxonomy, contract invariants, metadata table decoders, signature parsers, CIL opcodes, CTS/GC/EH/threading/reflection/CoreLib semantics, custom x64 Tier 1/Tier 2 JIT compilation, Rust-native frameworks, Direct2D/Fluent 2 UI, packaging (`forge-pack`), and workspace `unsafe` boundary audits.
2. **Documentation Tests (`cargo test --workspace --doc`):** Executable examples in rustdoc comments ensuring public API documentation across workspace library crates never rots.
3. **Differential & E2E Workload Tests vs. `.NET 10 LTS` (Active — `VS-007` through Phase 15C, ADR-003 / ADR-005):**
   - Compile real `net10.0` C# test programs in Debug and Release configurations with the installed `.NET 10 LTS` SDK (`10.0.405`).
   - Execute each compiled assembly under both `dotnet` (`.NET 10 LTS` oracle) and ForgeCLR (Tier 0 interpreter, Tier 1 baseline x64 integer & SSE2 JIT, and Tier 2 optimizing x64 integer & SSE2 JIT).
   - Assert exact parity on exit code, stdout, stderr, and exception type/message where normative (`differential_suite`, `jit_differential_suite`, `jit_tier2_suite`, `float_double_diff_suite`, `enumerable_linq_span_diff_suite`, `value_types_bcl_diff_suite`, `collections_streams_regex_diff_suite`, `bcl_phase11b_suite`, `threading_phase11c_suite`, `e2e_managed_workloads_suite`).
   - Differential pass rates are the **sole** source of truth for managed runtime claims reported in [docs/COMPATIBILITY.md](COMPATIBILITY.md).
4. **Malformed Input, Adversarial Fuzz & Reliability Stress Testing (Active — `VS-002`, Phase 11A & Phase 13 `P13-04`):**
   - Feed truncated, corrupted, and adversarial PE/ECMA-335 binaries, EH tables, CIL verification/type-confusion sequences, and IR graphs into decoders, verifiers, optimizer, and Tier 1/2 JIT (`adversarial_fuzz_suite`, 2,400+ cases; `phase13_adversarial_runtime`, `phase13_reliability_stress`, and `phase13_ffi_stress`, scalable via `FORGE_STRESS_SCALE` — see [docs/RELIABILITY.md](RELIABILITY.md)).
   - Invariant: parsers, verifiers, and guardrails MUST return structured `ForgeError` (`ErrorDomain::Metadata`, `ErrorDomain::Cil`, or `ErrorDomain::Runtime`) and MUST NEVER panic or trigger UB.
5. **GC Stress, JIT Equivalence & Packaging E2E Testing (Active — Phases 5, 7, 12 & 13):**
   - Verify precise GC root tracking across interpreter frames and JIT shadow root stacks (`jit_diff_08`, `jit_diff_09`, `phase13_reliability_stress`), strict W^X (`PAGE_EXECUTE_READ`), Windows x64 SEH registration (`RtlLookupFunctionEntry`), and JIT-to-managed EH unwinding (`jit_diff_10`).
   - Compare Phase 7 custom Windows x64 Tier 1 & Tier 2 JIT output against both the Tier 0 interpreter and `.NET 10 LTS` (`jit_differential_suite`, `jit_tier2_suite`, `forge run --tier2`, and `benchmarks/forge-bench`).
   - Validate deterministic portable ZIP creation, `SHA256SUMS.txt` tamper rejection, verify-then-extract (`forge-pack extract`) & unpacked execution outside `target/`, Windows 11 `AppxManifest.xml` well-formedness, and live Windows 11 SDK `MakeAppx.exe` pack round-trips ([docs/RELEASE_READINESS.md](RELEASE_READINESS.md)).

## 2. Mandatory CI Verification Gate

Every push and pull request targeting `main` runs [`.github/workflows/ci.yml`](../.github/workflows/ci.yml) on the self-hosted Windows 11 x64 runner (`runs-on: [self-hosted, windows, X64]`, runner name `forge-win11-local`) with `RUSTFLAGS: "-D warnings"`:

| Check | Command | Gate Requirement |
|---|---|---|
| Formatting | `cargo fmt --all -- --check` | Zero diffs |
| Linting | `cargo clippy --workspace --all-targets -- -D warnings` | Zero warnings |
| Unit & Integration Tests | `cargo test --workspace` | 100% pass (`0` failed) |
| Doc Tests | `cargo test --workspace --doc` | 100% pass (`0` failed) |

## 3. Test Authoring Rules

- Keep tests deterministic (no wall-clock races, no flaky network calls, no hidden global state).
- Respect workspace Clippy lints (`unwrap_used = "deny"`, `expect_used = "deny"`, `panic = "deny"`)—prefer returning `Result<(), Box<dyn std::error::Error>>` with `?` in tests.
- Never silently skip failing differential tests; track known gaps explicitly in [docs/COMPATIBILITY.md](COMPATIBILITY.md).

## 4. Phase 13–15 Reproducible Verification Protocol & Baseline Record

### Verified Baseline & Toolchain

| Property | Verified Value |
|---|---|
| **Base `origin/main` Commit** | `1a9c78da8d92ee2fe8516a9dd1d03c8982586562` (post-PR #48, combining PR #45 Phase 15A value types/`Decimal`/`DateTime`/rich `String`, PR #46 Phase 15B Windows 11 theme/DPI/KnownFolders/`WindowManager`/`FileDialog`, PR #47 Phase 15C collections/streams/`Encoding`/`Regex`, and PR #48 Phase 15D HKDF/PBKDF2/`PasswordHasher`/JWT `kid` `KeyRing`/`ApiKeyRegistry`/`Bulkhead`/tagged `MemoryCache`) |
| **Verification Branch** | `phase-15/p15e-closure-sync` |
| **Verification Date** | `2026-12-27` |
| **Operating System** | Microsoft Windows 11 Pro (`Microsoft Windows NT 10.0.26300.0`, Build `26300`, x64) |
| **CPU** | AMD Ryzen 7 8845HS w/ Radeon 780M Graphics (`8` physical cores / `16` logical processors, `3801 MHz` max clock) |
| **Rust Compiler / Cargo** | `rustc 1.100.0 (0ef1bc386 2026-11-09)` / `cargo 1.100.0 (3acc79c0c 2026-11-05)` |
| **Reference `.NET` SDK / Runtime** | `.NET SDK 10.0.405` (`Commit 13555f31c6`), `Microsoft.NETCore.App 10.0.16` (`.NET 10 LTS`, `win-x64`) |
| **CI Runner Configuration** | `[self-hosted, windows, X64]` (`forge-win11-local`) via `.github/workflows/ci.yml` |

### Exact Reproduction Commands

Run from a clean checkout in PowerShell on Windows x64:

```powershell
# 1. Mandatory workspace verification gates
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo test --workspace --doc
cargo run --bin forge -- doctor

# 2. Independent Release benchmark reproduction (see benchmarks/RESULTS.md)
cargo run --release -p forge-bench -- --warmup 3 --iterations 25 --json
cargo run --release -p forge-bench -- --smoke --json
```

### Recorded Local Quality Gate Results (Phase 15E Closure Sync — Combined Phase 15A–15D)

| Gate | Command | Exit Code | Verified Result |
|---|---|---:|---|
| Format Check | `cargo fmt --all -- --check` | `0` | `0` formatting diffs |
| Clippy Lint | `cargo clippy --workspace --all-targets -- -D warnings` | `0` | `0` warnings, `0` errors across all 44 crates |
| Full Workspace Tests | `cargo test --workspace` | `0` | **`565` passed** (`510` unit/integration across `77` test binaries + `55` doc tests across `40` targets), `0` failed, `0` ignored |
| Workspace Doc Tests | `cargo test --workspace --doc` | `0` | **`55` passed** (across `40` doc-test targets), `0` failed, `0` ignored |
| Unsafe Boundary Audit | `cargo test -p forge-pack workspace_unsafe_boundary_audit_passes` | `0` | **`44` crates** (`41/44` `#![forbid(unsafe_code)]`, `250` `.rs` files, `249` audited `src/` `unsafe` sites, `0` violations) |
| Environment Doctor | `cargo run --bin forge -- doctor` | `0` | `READY`, prints `License: PolyForm-Noncommercial-1.0.0`, Rust `1.100.0`, `.NET 10.0.405` |

*(Historical progression: `P13-02` passed `432` tests = `380` unit/integration + `52` doc tests; `P13-03..P13-06` added `+19` tests to reach `451`; Phase 14A + licensing hardening added `+11` tests to reach `462`; Phases 14B–14F added `+45` unit/integration tests to reach `507`; Phases 15A–15D added `+55` unit/integration tests and `+3` KDF doc tests across `runtime/forge-{corelib,cts,gc,interpreter}`, `tests/differential/tests/{value_types_bcl_diff_suite,collections_streams_regex_diff_suite}.rs`, `platforms/forge-{win32,windows}`, `desktop/forge-ui-{core,fluent,d2d}`, `crates/forge-security`, and `frameworks/forge-{auth,resilience,cache}` to reach **`565`** passing tests.)*

### Verified GitHub Actions `main` CI Runs

Captured via `gh run list --branch main --limit 10 --json databaseId,number,headSha,status,conclusion,url`:

| Run # | Run ID | `main` Commit SHA | Runner | Status | Conclusion | URL |
|---:|---:|---|---|---|---|---|
| **96** | `52080943132` | `50ef705f8fbe22fa3c1a9ca88003b776eef6a401` (`Phase 15A`) | `forge-win11-local` (`[self-hosted, windows, X64]`) | `completed` | **`success`** | [Run 52080943132](https://github.com/eneshikmetkayim/forge/actions/runs/52080943132) |
| **94** | `52079962601` | `44be46f3ca072d35c636cdf14f41657865542dc0` (`Phase 14F`) | `forge-win11-local` (`[self-hosted, windows, X64]`) | `completed` | **`success`** | [Run 52079962601](https://github.com/eneshikmetkayim/forge/actions/runs/52079962601) |
| **92** | `52077615833` | `5a3af29f374442757aa82f3970733830fa5bfecb` (`Phase 14E`) | `forge-win11-local` (`[self-hosted, windows, X64]`) | `completed` | **`success`** | [Run 52077615833](https://github.com/eneshikmetkayim/forge/actions/runs/52077615833) |
| **90** | `52076344604` | `654eac7eb8a66c40723dc4cc4392749bbb57ce0c` (`Phase 14C`) | `forge-win11-local` (`[self-hosted, windows, X64]`) | `completed` | **`success`** | [Run 52076344604](https://github.com/eneshikmetkayim/forge/actions/runs/52076344604) |
| **88** | `52075059585` | `677151ed68de38904a00131b5de146aa2cecfe4f` (`Phase 14D`) | `forge-win11-local` (`[self-hosted, windows, X64]`) | `completed` | **`success`** | [Run 52075059585](https://github.com/eneshikmetkayim/forge/actions/runs/52075059585) |

See also [docs/RELIABILITY.md](RELIABILITY.md) for Phase 13 adversarial/stress suites (`FORGE_STRESS_SCALE`) and `cargo-fuzz` evaluation, and [docs/RELEASE_READINESS.md](RELEASE_READINESS.md) for Windows 11 packaging, `MakeAppx.exe`, and Authenticode readiness.
