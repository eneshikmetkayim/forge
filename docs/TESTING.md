# Testing Strategy — FORGE

> **Recorded Local Verification (Phase 17C — Post-Phase 16A–16D & Phase 17A Sync, base `origin/main` `c7ffd874d26b1d26819960a2584fcff7f4670f31`):** All **44 workspace crates** (`270` `.rs` files) pass formatting, strict Clippy (`-D warnings`), and **`624` automated tests** (`568` unit/integration across `81` test binaries + `56` doc tests across `40` targets, `0` failed, `0` ignored). Automated `.NET 10 LTS` (`10.0.405`) differential testing (`73` integration tests across `13` suites: 2-way, 3-way JIT, 4-way Tier 2 JIT, 4-way Phase 14A IEEE-754 `float`/`double` SSE2 JIT, 4-way Phase 16D `double[]`/`float[]` SSE2 arrays + native `Math.Sqrt`/`Abs`/`Min`/`Max` intrinsics + Tier 2 inlining/LICM/strength reduction, Phase 14C `IEnumerable`/LINQ/`Span`, Phase 15A custom `struct`/`Nullable<T>`/`decimal`/`DateTime`/rich `String`, Phase 15C collections/streams/`Encoding`/`Convert`/`Stopwatch`/`Regex`, Phase 16A `CancellationToken`/`TaskCompletionSource<T>`/`Task.Delay`/`Task.WhenAny`/`ValueTask<T>`/`SemaphoreSlim`/`Channel<T>`, BCL, threading, and Phase 13 E2E managed workloads), Phase 14B/15B/16C Windows 11 platform & Fluent 2 desktop/productivity control tests (`phase14b_controls.rs`, `phase16c_productivity_controls.rs`, `forge-windows`, `forge-ui-core`), Phase 14D/15D/16B/17A Rust-native hosting/DI/observability/web/data/OpenAPI/security/auth/resilience/cache suites (`phase_16b_e2e.rs`, `e2e_hardening_stack.rs`, OpenAPI 3.1 schema/document validation, `422 ValidationProblemDetails`, RFC 9110 `ETag`/`304`), Phase 14E/17A/17C unified `forge build`/`forge test`/`forge check`/`forge bench` CLI & 9-kernel Release `forge-bench` suites, adversarial fuzzing (2,400+ Phase 11A cases + Phase 13 adversarial EH/CIL/IR/JIT & concurrency/FFI stress suites in [docs/RELIABILITY.md](RELIABILITY.md)), and E2E packaging/licensing/install validation ([docs/RELEASE_READINESS.md](RELEASE_READINESS.md)) are active in CI. Honest L1–L4 compatibility posture is tracked in [docs/COMPATIBILITY.md](COMPATIBILITY.md) (L1 and L2 have verified partial subsets; L3 = `0%`; full L4 = `0%` with custom x64 Tier 1/Tier 2 integer & SSE2 array/intrinsic/inlining/LICM JIT subsets verified).

## 1. Testing Pyramid

1. **Unit & Integration Tests (`cargo test --workspace`):** Fast, deterministic tests verifying error taxonomy, contract invariants, metadata table decoders, signature parsers, CIL opcodes, CTS/GC/EH/threading/reflection/CoreLib semantics, custom x64 Tier 1/Tier 2 JIT compilation, Rust-native frameworks, Direct2D/Fluent 2 UI, packaging (`forge-pack`), and workspace `unsafe` boundary audits.
2. **Documentation Tests (`cargo test --workspace --doc`):** Executable examples in rustdoc comments ensuring public API documentation across workspace library crates never rots.
3. **Differential & E2E Workload Tests vs. `.NET 10 LTS` (Active — `VS-007` through Phase 16D, ADR-003 / ADR-005):**
   - Compile real `net10.0` C# test programs in Debug and Release configurations with the installed `.NET 10 LTS` SDK (`10.0.405`).
   - Execute each compiled assembly under both `dotnet` (`.NET 10 LTS` oracle) and ForgeCLR (Tier 0 interpreter, Tier 1 baseline x64 integer & SSE2 JIT, and Tier 2 optimizing x64 integer & SSE2 JIT).
   - Assert exact parity on exit code, stdout, stderr, and exception type/message where normative (`differential_suite`, `jit_differential_suite`, `jit_tier2_suite`, `float_double_diff_suite`, `jit_phase16d_opt_diff_suite`, `enumerable_linq_span_diff_suite`, `value_types_bcl_diff_suite`, `collections_streams_regex_diff_suite`, `async_concurrency_channels_diff_suite`, `bcl_phase11b_suite`, `threading_phase11c_suite`, `e2e_managed_workloads_suite`).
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

## 4. Phase 13–17 Reproducible Verification Protocol & Baseline Record

### Verified Baseline & Toolchain

| Property | Verified Value |
|---|---|
| **Base `origin/main` Commit** | `c7ffd874d26b1d26819960a2584fcff7f4670f31` (post-PR #54, combining PR #50 Phase 16B Generic Host/`OptionsMonitor`/Keyed DI/W3C/JSON logs, PR #51 Phase 16A `CancellationToken`/`TaskCompletionSource`/`SemaphoreSlim`/`Channel<T>`, PR #52 Phase 16C Fluent 2 productivity controls, PR #53 Phase 16D SSE2 arrays/intrinsics/inlining/LICM/strength reduction, and PR #54 Phase 17A OpenAPI 3.1 validation/`422 ProblemDetails`/`ETag`/`304`/`forge check`/`forge bench`) |
| **Verification Branch** | `phase-17/p17c-jit-bench-and-phase16-sync` |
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

# 2. Independent 9-kernel Release benchmark reproduction (see benchmarks/RESULTS.md)
cargo run --release -p forge-bench -- --warmup 3 --iterations 25 --json
cargo run --release -p forge-bench -- --smoke --json
```

### Recorded Local Quality Gate Results (Phase 17C — Combined Phase 16A–16D & Phase 17A)

| Gate | Command | Exit Code | Verified Result |
|---|---|---:|---|
| Format Check | `cargo fmt --all -- --check` | `0` | `0` formatting diffs |
| Clippy Lint | `cargo clippy --workspace --all-targets -- -D warnings` | `0` | `0` warnings, `0` errors across all 44 crates |
| Full Workspace Tests | `cargo test --workspace` | `0` | **`624` passed** (`568` unit/integration across `81` test binaries + `56` doc tests across `40` targets), `0` failed, `0` ignored |
| Workspace Doc Tests | `cargo test --workspace --doc` | `0` | **`56` passed** (across `40` doc-test targets), `0` failed, `0` ignored |
| Unsafe Boundary Audit | `cargo test -p forge-pack workspace_unsafe_boundary_audit_passes` | `0` | **`44` crates** (`41/44` `#![forbid(unsafe_code)]`, `270` `.rs` files, `249` audited `src/` `unsafe` sites, `0` violations) |
| 9-Kernel Release Bench | `cargo run --release -p forge-bench -- --warmup 3 --iterations 25 --json` | `0` | **9 / 9 kernels** bit-exact T0 == T1 == T2, W^X & SEH verified (`405.03x`–`1588.16x` int, `263.97x`–`301.71x` scalar `f64`, `10.87x` `array_dot_f64`, `579.49x` `sqrt_inlined_norm_f64`) |
| Environment Doctor | `cargo run --bin forge -- doctor` | `0` | `READY`, prints `License: PolyForm-Noncommercial-1.0.0`, Rust `1.100.0`, `.NET 10.0.405` |

*(Historical progression: `P13-02` passed `432` tests = `380` unit/integration + `52` doc tests; `P13-03..P13-06` added `+19` tests to reach `451`; Phase 14A + licensing hardening added `+11` tests to reach `462`; Phases 14B–14F added `+45` unit/integration tests to reach `507`; Phases 15A–15E added `+58` tests to reach `565`; Phases 16A–16D & 17A added `+58` unit/integration tests across `+4` new test binaries and `+1` doc test in `forge-web::ValidationProblemDetails` to reach **`624`** passing tests.)*

### Verified GitHub Actions `main` CI Runs

Captured via `gh run list --branch main --limit 10 --json databaseId,number,headSha,status,conclusion,url`:

| Run # | Run ID | `main` Commit SHA | Runner | Status | Conclusion | URL |
|---:|---:|---|---|---|---|---|
| **108** | `52090874221` | `483e80a04baf46b3a255924ad68d477419ddcefb` (`Phase 16A`) | `forge-win11-local` (`[self-hosted, windows, X64]`) | `completed` | **`success`** | [Run 52090874221](https://github.com/eneshikmetkayim/forge/actions/runs/52090874221) |
| **106** | `52090512910` | `0db4e7a9c45d8ca6df6ce4b8824a314c76f12424` (`Phase 16B`) | `forge-win11-local` (`[self-hosted, windows, X64]`) | `completed` | **`success`** | [Run 52090512910](https://github.com/eneshikmetkayim/forge/actions/runs/52090512910) |
| **104** | `52087805640` | `a09895b6cf392ca494a9e359ed4a3695b1601f24` (`Phase 15E`) | `forge-win11-local` (`[self-hosted, windows, X64]`) | `completed` | **`success`** | [Run 52087805640](https://github.com/eneshikmetkayim/forge/actions/runs/52087805640) |
| **102** | `52085145298` | `1a9c78da8d92ee2fe8516a9dd1d03c8982586562` (`Phase 15D`) | `forge-win11-local` (`[self-hosted, windows, X64]`) | `completed` | **`success`** | [Run 52085145298](https://github.com/eneshikmetkayim/forge/actions/runs/52085145298) |
| **100** | `52085029085` | `facb213f4c122876383404e873d80568aa5a35ae` (`Phase 15C`) | `forge-win11-local` (`[self-hosted, windows, X64]`) | `completed` | **`success`** | [Run 52085029085](https://github.com/eneshikmetkayim/forge/actions/runs/52085029085) |

*(At capture time on `2026-12-27`, subsequent `main` CI runs `#110` `9c739ce4` Phase 16C, `#112` `df27fdbb` Phase 16D, and `#114` `c7ffd874` Phase 17A were `in_progress`/`queued` on `forge-win11-local`; all four mandatory verification gates passed locally on the combined `c7ffd874` tree.)*

See also [docs/RELIABILITY.md](RELIABILITY.md) for Phase 13 adversarial/stress suites (`FORGE_STRESS_SCALE`) and `cargo-fuzz` evaluation, and [docs/RELEASE_READINESS.md](RELEASE_READINESS.md) for Windows 11 packaging, `MakeAppx.exe`, and Authenticode readiness.
