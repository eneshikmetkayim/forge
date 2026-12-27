# Testing Strategy — FORGE

> **Recorded Local Verification (Phase 19B — Phases 17B–19A Closure Sync, base `origin/main` `eff0553510b0aa35165adc2f76a341f077f62e15`):** All **44 workspace crates** (`291` `.rs` files) pass formatting, strict Clippy (`-D warnings`), and **`689` automated tests** (`627` unit/integration across `85` test binaries + `62` doc tests across `40` targets, `0` failed, `0` ignored). Automated `.NET 10 LTS` (`10.0.405`) differential testing (`79` integration tests across `15` suites: 2-way, 3-way JIT, 4-way Tier 2 JIT, 4-way Phase 14A IEEE-754 `float`/`double` SSE2 JIT, 4-way Phase 16D/18D `double[]`/`float[]` SSE2 fast-path arrays + native `Math.Sqrt`/`Abs`/`Min`/`Max` intrinsics + Tier 2 inlining/LICM/strength reduction, Phase 14C `IEnumerable`/LINQ/`Span`, Phase 15A custom `struct`/`Nullable<T>`/`decimal`/`DateTime`/rich `String`, Phase 15C collections/streams/`Encoding`/`Convert`/`Stopwatch`/`Regex`, Phase 16A `CancellationToken`/`TaskCompletionSource<T>`/`Task.Delay`/`Task.WhenAny`/`ValueTask<T>`/`SemaphoreSlim`/`Channel<T>`, Phase 17B `BigInteger`/`JsonDocument`/`SHA256`/`HMACSHA256`/`Random`/`GZipStream`/`DeflateStream`, Phase 18A loopback TCP/`System.Uri`/`FileStream`/`BinaryReader`/`BinaryWriter`/`0x0C` `CustomAttribute`/`Activator`, BCL, threading, and Phase 13 E2E managed workloads), Phase 14B/15B/16C/18C Windows 11 platform & Fluent 2 desktop/productivity/interaction tests (`phase14b_controls.rs`, `phase16c_productivity_controls.rs`, `phase18c_interactions.rs`, `forge-windows`, `forge-ui-core`), Phase 14D/15D/16B/17A/18B/19A Rust-native hosting/DI/observability/web/data/OpenAPI/security/auth/resilience/cache suites (`phase_16b_e2e.rs`, `e2e_hardening_stack.rs`, `e2e_websocket_multipart_static.rs`, OpenAPI 3.1 schema/document validation, `422 ValidationProblemDetails`, RFC 9110 `ETag`/`304`, RFC 6455 WebSocket, RFC 7578 multipart, hardened `StaticFilesMiddleware`, `forge-data` `JOIN`/`GROUP BY`/`HAVING`/`IN`/`RowVersion`, `forge-security` `SealBox` EtM), Phase 14E/17A/17C/18C/19A/19B unified 11-command `forge` CLI (`forge build`/`test`/`check`/`bench`/`pack`), `forge-pack stage` & 9-kernel Release `forge-bench` suites, adversarial fuzzing (2,400+ Phase 11A cases + Phase 13 adversarial EH/CIL/IR/JIT & concurrency/FFI stress suites in [docs/RELIABILITY.md](RELIABILITY.md)), and E2E packaging/licensing/install validation ([docs/RELEASE_READINESS.md](RELEASE_READINESS.md)) are active in CI. Honest L1–L4 compatibility posture is tracked in [docs/COMPATIBILITY.md](COMPATIBILITY.md) (L1 and L2 have verified partial subsets; L3 = `0%`; full L4 = `0%` with custom x64 Tier 1/Tier 2 integer & fast-path SSE2 array/intrinsic/inlining/LICM JIT subsets verified).

## 1. Testing Pyramid

1. **Unit & Integration Tests (`cargo test --workspace`):** Fast, deterministic tests verifying error taxonomy, contract invariants, metadata table decoders, signature parsers, CIL opcodes, CTS/GC/EH/threading/reflection/CoreLib semantics, custom x64 Tier 1/Tier 2 JIT compilation, Rust-native frameworks, Direct2D/Fluent 2 UI, packaging (`forge-pack`), and workspace `unsafe` boundary audits.
2. **Documentation Tests (`cargo test --workspace --doc`):** Executable examples in rustdoc comments ensuring public API documentation across workspace library crates never rots.
3. **Differential & E2E Workload Tests vs. `.NET 10 LTS` (Active — `VS-007` through Phase 18D, ADR-003 / ADR-005):**
   - Compile real `net10.0` C# test programs in Debug and Release configurations with the installed `.NET 10 LTS` SDK (`10.0.405`).
   - Execute each compiled assembly under both `dotnet` (`.NET 10 LTS` oracle) and ForgeCLR (Tier 0 interpreter, Tier 1 baseline x64 integer & SSE2 JIT, and Tier 2 optimizing x64 integer & SSE2 JIT).
   - Assert exact parity on exit code, stdout, stderr, and exception type/message where normative (`differential_suite`, `jit_differential_suite`, `jit_tier2_suite`, `float_double_diff_suite`, `jit_phase16d_opt_diff_suite`, `enumerable_linq_span_diff_suite`, `value_types_bcl_diff_suite`, `collections_streams_regex_diff_suite`, `async_concurrency_channels_diff_suite`, `bigint_jsondoc_crypto_gzip_diff_suite`, `sockets_uri_binary_reflection_diff_suite`, `bcl_phase11b_suite`, `threading_phase11c_suite`, `e2e_managed_workloads_suite`).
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

## 4. Phase 13–19 Reproducible Verification Protocol & Baseline Record

### Verified Baseline & Toolchain

| Property | Verified Value |
|---|---|
| **Base `origin/main` Commit** | `eff0553510b0aa35165adc2f76a341f077f62e15` (post-PR #61, combining PR #55 Phase 17B `BigInteger`/`JsonDocument`/Crypto/`GZipStream`, PR #56 Phase 17C 9-kernel bench sync, PR #57 Phase 18B WebSocket/Multipart/`StaticFilesMiddleware`, PR #58 Phase 18A loopback TCP/`Uri`/`FileStream`/`0x0C` `CustomAttribute`, PR #59 Phase 18C Desktop interactions/`forge-pack stage`, PR #60 Phase 18D fast-path inline bounds-checked x64/SSE2 primitive arrays & L1-cached safepoint poll, and PR #61 Phase 19A `forge-data` `JOIN`/`GROUP BY`/`RowVersion`, `forge-security` `SealBox` EtM, and unified `forge pack` CLI) |
| **Verification Branch** | `phase-19/p19b-closure-sync` |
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

### Recorded Local Quality Gate Results (Phase 19B — Combined Phases 17B–19A)

| Gate | Command | Exit Code | Verified Result |
|---|---|---:|---|
| Format Check | `cargo fmt --all -- --check` | `0` | `0` formatting diffs |
| Clippy Lint | `cargo clippy --workspace --all-targets -- -D warnings` | `0` | `0` warnings, `0` errors across all 44 crates |
| Full Workspace Tests | `cargo test --workspace` | `0` | **`689` passed** (`627` unit/integration across `85` test binaries + `62` doc tests across `40` targets), `0` failed, `0` ignored |
| Workspace Doc Tests | `cargo test --workspace --doc` | `0` | **`62` passed** (across `40` doc-test targets), `0` failed, `0` ignored |
| Unsafe Boundary Audit | `cargo test -p forge-pack workspace_unsafe_boundary_audit_passes` | `0` | **`44` crates** (`41/44` `#![forbid(unsafe_code)]`, `291` `.rs` files, `250` audited `src/` `unsafe` sites, `0` violations) |
| 9-Kernel Release Bench | `cargo run --release -p forge-bench -- --warmup 3 --iterations 25 --json` | `0` | **9 / 9 kernels** bit-exact T0 == T1 == T2, W^X & SEH verified (`393.23x`–`2019.48x` int, `254.06x`–`305.64x` scalar `f64`, **`1113.71x`** `array_dot_f64` [`119.43x` vs T1], `618.44x` `sqrt_inlined_norm_f64`) |
| Environment Doctor | `cargo run --bin forge -- doctor` | `0` | `READY`, prints `License: PolyForm-Noncommercial-1.0.0`, Rust `1.100.0`, `.NET 10.0.405` |

*(Historical progression: `P13-02` passed `432` tests = `380` unit/integration + `52` doc tests; `P13-03..P13-06` added `+19` tests to reach `451`; Phase 14A + licensing hardening added `+11` tests to reach `462`; Phases 14B–14F added `+45` unit/integration tests to reach `507`; Phases 15A–15E added `+58` tests to reach `565`; Phases 16A–16D & 17A added `+59` tests to reach `624`; Phases 17B–19A added `+59` unit/integration tests across `+4` new test binaries and `+6` doc tests to reach **`689`** passing tests.)*

### Verified GitHub Actions `main` CI Runs

Captured via `gh run list --branch main --limit 10 --json databaseId,number,headSha,status,conclusion,url`:

| Run # | Run ID | `main` Commit SHA | Runner | Status | Conclusion | URL |
|---:|---:|---|---|---|---|---|
| **120** | `52101657276` | `4253f8018482e5bfe70fd31164708f0b5070b30e` (`Phase 18B`) | `forge-win11-local` (`[self-hosted, windows, X64]`) | `completed` | **`success`** | [Run 52101657276](https://github.com/eneshikmetkayim/forge/actions/runs/52101657276) |
| **118** | `52099231822` | `f54f43d94092ef33d3c91df603144f2ada0784a7` (`Phase 17C`) | `forge-win11-local` (`[self-hosted, windows, X64]`) | `completed` | **`success`** | [Run 52099231822](https://github.com/eneshikmetkayim/forge/actions/runs/52099231822) |
| **116** | `52098216298` | `d3cca249cce76e17b4079b19f3d5cf4c0257ec55` (`Phase 17B`) | `forge-win11-local` (`[self-hosted, windows, X64]`) | `completed` | **`success`** | [Run 52098216298](https://github.com/eneshikmetkayim/forge/actions/runs/52098216298) |
| **114** | `52095945863` | `c7ffd874d26b1d26819960a2584fcff7f4670f31` (`Phase 17A`) | `forge-win11-local` (`[self-hosted, windows, X64]`) | `completed` | **`success`** | [Run 52095945863](https://github.com/eneshikmetkayim/forge/actions/runs/52095945863) |
| **112** | `52094063431` | `df27fdbb5a3feacabe9edf398376b71fcf041bb3` (`Phase 16D`) | `forge-win11-local` (`[self-hosted, windows, X64]`) | `completed` | **`success`** | [Run 52094063431](https://github.com/eneshikmetkayim/forge/actions/runs/52094063431) |

*(At capture time on `2026-12-27`, subsequent `main` CI runs `#122` `e2a79f00` Phase 18A, `#124` `881517f9` Phase 18C, `#126` `869fbaa3` Phase 18D, and `#128` `eff05535` Phase 19A were `in_progress`/`queued` on `forge-win11-local`; all four mandatory verification gates passed locally on the combined `eff05535` tree.)*

See also [docs/RELIABILITY.md](RELIABILITY.md) for Phase 13 adversarial/stress suites (`FORGE_STRESS_SCALE`) and `cargo-fuzz` evaluation, and [docs/RELEASE_READINESS.md](RELEASE_READINESS.md) for Windows 11 packaging, `MakeAppx.exe`, and Authenticode readiness.
