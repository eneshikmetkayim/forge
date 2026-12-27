# Testing Strategy — FORGE

> **Recorded Local Verification (Phase 14F Closure Sync — Combined Phase 14A–14E, base `origin/main` `5a3af29f374442757aa82f3970733830fa5bfecb`):** All **44 workspace crates** (`228` `.rs` files) pass formatting, strict Clippy (`-D warnings`), and **`507` automated tests** (`455` unit/integration across `75` test binaries + `52` doc tests across `40` targets, `0` failed, `0` ignored). Automated `.NET 10 LTS` (`10.0.405`) differential testing (2-way, 3-way JIT, 4-way Tier 2 JIT, 4-way Phase 14A IEEE-754 `float`/`double` SSE2 JIT, Phase 14C `IEnumerable`/LINQ/`Span`, BCL, threading, and Phase 13 E2E managed workloads), Phase 14B Fluent 2 desktop control tests (`phase14b_controls.rs`), Phase 14D Rust-native web/data hardening loopback E2E (`e2e_hardening_stack.rs`), Phase 14E unified `forge build`/`forge test` CLI & 7-kernel Release `forge-bench` suites, adversarial fuzzing (2,400+ Phase 11A cases + Phase 13 adversarial EH/CIL/IR/JIT & concurrency/FFI stress suites in [docs/RELIABILITY.md](RELIABILITY.md)), and E2E packaging/licensing/install validation ([docs/RELEASE_READINESS.md](RELEASE_READINESS.md)) are active in CI. Honest L1–L4 compatibility posture is tracked in [docs/COMPATIBILITY.md](COMPATIBILITY.md) (L1 and L2 have verified partial subsets; L3 = `0%`; full L4 = `0%` with custom x64 Tier 1/Tier 2 integer & scalar SSE2 JIT subsets verified).

## 1. Testing Pyramid

1. **Unit & Integration Tests (`cargo test --workspace`):** Fast, deterministic tests verifying error taxonomy, contract invariants, metadata table decoders, signature parsers, CIL opcodes, CTS/GC/EH/threading/reflection/CoreLib semantics, custom x64 Tier 1/Tier 2 JIT compilation, Rust-native frameworks, Direct2D/Fluent 2 UI, packaging (`forge-pack`), and workspace `unsafe` boundary audits.
2. **Documentation Tests (`cargo test --workspace --doc`):** Executable examples in rustdoc comments ensuring public API documentation across workspace library crates never rots.
3. **Differential & E2E Workload Tests vs. `.NET 10 LTS` (Active — `VS-007` through Phase 14E, ADR-003 / ADR-005):**
   - Compile real `net10.0` C# test programs in Debug and Release configurations with the installed `.NET 10 LTS` SDK (`10.0.405`).
   - Execute each compiled assembly under both `dotnet` (`.NET 10 LTS` oracle) and ForgeCLR (Tier 0 interpreter, Tier 1 baseline x64 integer & SSE2 JIT, and Tier 2 optimizing x64 integer & SSE2 JIT).
   - Assert exact parity on exit code, stdout, stderr, and exception type/message where normative (`differential_suite`, `jit_differential_suite`, `jit_tier2_suite`, `float_double_diff_suite`, `enumerable_linq_span_diff_suite`, `bcl_phase11b_suite`, `threading_phase11c_suite`, `e2e_managed_workloads_suite`).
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

## 4. Phase 13–14 Reproducible Verification Protocol & Baseline Record

### Verified Baseline & Toolchain

| Property | Verified Value |
|---|---|
| **Base `origin/main` Commit** | `5a3af29f374442757aa82f3970733830fa5bfecb` (post-PR #43, combining PR #38 Phase 14A IEEE-754 SSE2 JIT, PR #39 PolyForm licensing hardening, PR #40 Phase 14B Fluent 2 controls, PR #41 Phase 14D web/data hardening, PR #42 Phase 14C `IEnumerable`/LINQ/`Span`, and PR #43 Phase 14E 7-kernel SSE2 `forge-bench` + `forge build`/`forge test`) |
| **Verification Branch** | `phase-14/p14f-closure-sync` |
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

### Recorded Local Quality Gate Results (Phase 14F Closure Sync — Combined Phase 14A–14E)

| Gate | Command | Exit Code | Verified Result |
|---|---|---:|---|
| Format Check | `cargo fmt --all -- --check` | `0` | `0` formatting diffs |
| Clippy Lint | `cargo clippy --workspace --all-targets -- -D warnings` | `0` | `0` warnings, `0` errors across all 44 crates |
| Full Workspace Tests | `cargo test --workspace` | `0` | **`507` passed** (`455` unit/integration across `75` test binaries + `52` doc tests across `40` targets), `0` failed, `0` ignored |
| Workspace Doc Tests | `cargo test --workspace --doc` | `0` | **`52` passed** (across `40` doc-test targets), `0` failed, `0` ignored |
| 7-Kernel Release Bench | `cargo run --release -p forge-bench -- --warmup 3 --iterations 25 --json` | `0` | All 7 kernels (`4` integer + `3` IEEE-754 `f64` SSE2) bit-exact, W^X & SEH verified (see [benchmarks/RESULTS.md](../benchmarks/RESULTS.md)) |
| Environment Doctor | `cargo run --bin forge -- doctor` | `0` | `READY`, prints `License: PolyForm-Noncommercial-1.0.0`, Rust `1.100.0`, `.NET 10.0.405` |

*(Historical progression: `P13-02` passed `432` tests = `380` unit/integration + `52` doc tests; `P13-03..P13-06` added `+19` tests to reach `451`; Phase 14A + licensing hardening added `+11` tests to reach `462`; Phases 14B–14E added `+45` unit/integration tests across `desktop/forge-ui-fluent`, `frameworks/forge-{http,web,data}`, `examples/native-web`, `runtime/forge-{corelib,interpreter}`, `tests/differential/tests/enumerable_linq_span_diff_suite.rs`, `benchmarks/forge-bench`, and `tools/forge-cli` to reach **`507`** passing tests.)*

### Verified GitHub Actions `main` CI Runs

Captured via `gh run list --branch main --limit 8 --json databaseId,number,headSha,status,conclusion,url`:

| Run # | Run ID | `main` Commit SHA | Runner | Status | Conclusion | URL |
|---:|---:|---|---|---|---|---|
| **88** | `52075059585` | `677151ed68de38904a00131b5de146aa2cecfe4f` (`Phase 14D`) | `forge-win11-local` (`[self-hosted, windows, X64]`) | `completed` | **`success`** | [Run 52075059585](https://github.com/eneshikmetkayim/forge/actions/runs/52075059585) |
| **86** | `52072728894` | `5610680b7cafc8efa6ef605250232bcf1d286784` (`Phase 14B`) | `forge-win11-local` (`[self-hosted, windows, X64]`) | `completed` | **`success`** | [Run 52072728894](https://github.com/eneshikmetkayim/forge/actions/runs/52072728894) |
| **84** | `52072483686` | `8cbd87c2dfde38d0ea733413600071c133e72e55` (`Phase 14 Licensing Sync`) | `forge-win11-local` (`[self-hosted, windows, X64]`) | `completed` | **`success`** | [Run 52072483686](https://github.com/eneshikmetkayim/forge/actions/runs/52072483686) |
| **82** | `52069805674` | `692f3f037371d9a84928d3fdd116f19a01ec72a4` (`P13-06`) | `forge-win11-local` (`[self-hosted, windows, X64]`) | `completed` | **`success`** | [Run 52069805674](https://github.com/eneshikmetkayim/forge/actions/runs/52069805674) |
| **81** | `52069389267` | `b524aa7219b9e90ea10fed5c4571968d663b273e` (`Phase 14A`) | `forge-win11-local` (`[self-hosted, windows, X64]`) | `completed` | **`success`** | [Run 52069389267](https://github.com/eneshikmetkayim/forge/actions/runs/52069389267) |

See also [docs/RELIABILITY.md](RELIABILITY.md) for Phase 13 adversarial/stress suites (`FORGE_STRESS_SCALE`) and `cargo-fuzz` evaluation, and [docs/RELEASE_READINESS.md](RELEASE_READINESS.md) for Windows 11 packaging, `MakeAppx.exe`, and Authenticode readiness.
