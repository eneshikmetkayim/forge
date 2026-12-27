# Testing Strategy — FORGE

> **Recorded Local Verification (Phase 24C — Phases 23A–24B Closure Sync, base `origin/main` `5be974dfe1b214169fc63015a902b625b902f663`):** All **44 workspace crates** (`332` `.rs` files) pass formatting, strict Clippy (`-D warnings`), and **`814` automated tests** (`749` unit/integration across `99` test binaries + `65` doc tests across `40` targets, `0` failed, `0` ignored). Automated `.NET 10 LTS` (`10.0.405`) differential testing (`92` integration tests across `20` suites: 2-way, 3-way JIT, 4-way Tier 2 JIT, 4-way Phase 14A IEEE-754 `float`/`double` SSE2 JIT, 4-way Phase 16D/18D `double[]`/`float[]` SSE2 fast-path arrays + native `Math.Sqrt`/`Abs`/`Min`/`Max` intrinsics + Tier 2 inlining/LICM/strength reduction, 4-way Phase 21C Tier 2 dominator CSE + sound inductive BCE + `BitOperations` x64 `rol`/`ror`/`bsf`/`bsr` `jit_phase21c_bce_cse_bitops_diff_suite`, Phase 23A `System.Index`/`Range` + GC-traced `Memory<T>`/`ReadOnlyMemory<T>`/`ArraySegment<T>` + `ArrayPool<T>.Shared` + `System.Collections.Immutable` `modern_slicing_memory_immutable_diff_suite`, Phase 23C `DateOnly`/`TimeOnly`/`DateTimeOffset` + real OS-threaded `Parallel` + 4-way Tier 2 `long[]` `ArrayStorage::I64` fast-path/BCE `phase23c_datetime_parallel_jit_i64_diff_suite`, Phase 14C `IEnumerable`/LINQ/`Span`, Phase 15A custom `struct`/`Nullable<T>`/`decimal`/`DateTime`/rich `String`, Phase 15C collections/streams/`Encoding`/`Convert`/`Stopwatch`/`Regex`, Phase 16A `CancellationToken`/`TaskCompletionSource<T>`/`Task.Delay`/`Task.WhenAny`/`ValueTask<T>`/`SemaphoreSlim`/`Channel<T>`, Phase 17B `BigInteger`/`JsonDocument`/`SHA256`/`HMACSHA256`/`Random`/`GZipStream`/`DeflateStream`, Phase 18A loopback TCP/`System.Uri`/`FileStream`/`BinaryReader`/`BinaryWriter`/`0x0C` `CustomAttribute`/`Activator`, Phase 19C 2-project multi-assembly Capstone + symbolic `Enum` + `StringComparer` `multi_assembly_capstone_diff_suite`, Phase 20C `System.Xml.Linq` + `JsonSerializerOptions`/`Utf8JsonWriter` + `PriorityQueue` `xml_json_options_pq_diff_suite`, BCL, threading, and Phase 13 E2E managed workloads), Phase 14B/15B/16C/18C/20A/22A Windows 11 platform & Fluent 2 desktop/productivity/interaction/Settings & Inspector E2E tests (`phase14b_controls.rs`, `phase16c_productivity_controls.rs`, `phase18c_interactions.rs`, `phase20a_shell_platform.rs`, `phase20a_settings_shell.rs`, `phase22a_settings_inspector_e2e.rs`, `phase22a_d2d_uia_settings_e2e.rs`), Phase 14D/15D/16B/17A/18B/19A/20B/21A/21B/22B/23B/24A Rust-native hosting/DI/scheduler/observability/web/compression/WebSocket/data/WAL/indexes/`EXPLAIN`/migrations/OpenAPI/security/auth/resilience/cache suites (`phase_16b_e2e.rs`, `e2e_hardening_stack.rs`, `e2e_websocket_multipart_static.rs`, `e2e_http_client.rs`, `e2e_observability_and_ddl.rs`, `phase22b_wal_embedded_db.rs`, `phase23b_fullstack_production_e2e.rs`, `phase24a_indexes_explain_migrations.rs`), unified 13-command `forge` CLI (`forge info`/`audit`/`build`/`test`/`check`/`bench`/`pack`/`new --template native-web`), `forge-pack stage` & **11-kernel** Release `forge-bench` (`bench_integration.rs`) suites, adversarial fuzzing (2,400+ Phase 11A cases + Phase 13 adversarial EH/CIL/IR/JIT & concurrency/FFI stress suites in [docs/RELIABILITY.md](RELIABILITY.md)), and E2E packaging/licensing/install validation ([docs/RELEASE_READINESS.md](RELEASE_READINESS.md)) are active in CI. Honest L1–L4 compatibility posture is tracked in [docs/COMPATIBILITY.md](COMPATIBILITY.md) (L1 and L2 have verified partial subsets; L3 = `0%`; full L4 = `0%` with custom x64 Tier 1/Tier 2 integer & fast-path `double[]`/`long[]` array/BCE/CSE/BitOps/intrinsic/inlining/LICM JIT subsets verified).

## 1. Testing Pyramid

1. **Unit & Integration Tests (`cargo test --workspace`):** Fast, deterministic tests verifying error taxonomy, contract invariants, metadata table decoders, signature parsers, CIL opcodes, CTS/GC/EH/threading/reflection/CoreLib semantics, custom x64 Tier 1/Tier 2 JIT compilation, Rust-native frameworks, Direct2D/Fluent 2 UI, packaging (`forge-pack`), and workspace `unsafe` boundary audits.
2. **Documentation Tests (`cargo test --workspace --doc`):** Executable examples in rustdoc comments ensuring public API documentation across workspace library crates never rots.
3. **Differential & E2E Workload Tests vs. `.NET 10 LTS` (Active — `VS-007` through Phase 23C, ADR-003 / ADR-005):**
   - Compile real `net10.0` C# test programs in Debug and Release configurations with the installed `.NET 10 LTS` SDK (`10.0.405`).
   - Execute each compiled assembly under both `dotnet` (`.NET 10 LTS` oracle) and ForgeCLR (Tier 0 interpreter, Tier 1 baseline x64 integer & SSE2 JIT, and Tier 2 optimizing x64 integer & SSE2 JIT).
   - Assert exact parity on exit code, stdout, stderr, and exception type/message where normative (`differential_suite`, `jit_differential_suite`, `jit_tier2_suite`, `float_double_diff_suite`, `jit_phase16d_opt_diff_suite`, `jit_phase21c_bce_cse_bitops_diff_suite`, `modern_slicing_memory_immutable_diff_suite`, `phase23c_datetime_parallel_jit_i64_diff_suite`, `enumerable_linq_span_diff_suite`, `value_types_bcl_diff_suite`, `collections_streams_regex_diff_suite`, `async_concurrency_channels_diff_suite`, `bigint_jsondoc_crypto_gzip_diff_suite`, `sockets_uri_binary_reflection_diff_suite`, `multi_assembly_capstone_diff_suite`, `xml_json_options_pq_diff_suite`, `bcl_phase11b_suite`, `threading_phase11c_suite`, `e2e_managed_workloads_suite`).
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

## 4. Phase 13–24 Reproducible Verification Protocol & Baseline Record

### Verified Baseline & Toolchain

| Property | Verified Value |
|---|---|
| **Base `origin/main` Commit** | `5be974dfe1b214169fc63015a902b625b902f663` (post-PR #77, combining PR #72 Phase 23A `Index`/`Range`/`Memory<T>`/`ArrayPool`/`Immutable*`, PR #73 Phase 22C closure sync, PR #74 Phase 23B `forge-web` Gzip/Deflate `CompressionMiddleware`/`RequestIdMiddleware`/co-hosted WebSockets & full-stack E2E, PR #75 Phase 23C `DateOnly`/`TimeOnly`/`DateTimeOffset`, OS-threaded `Parallel`, and Tier 2 JIT `long[]` `ArrayStorage::I64` fast-path + BCE, PR #76 Phase 24A WAL-persisted B-Tree secondary indexes, `EXPLAIN` query planner, and checksum-verified `MigrationRunner`, and PR #77 Phase 24B 11-kernel `forge-bench` + upgraded `forge new --template native-web`) |
| **Verification Branch** | `phase-24/p24c-closure-sync` |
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
cargo run -p forge-cli -- audit --json
cargo run -p forge-cli -- doctor

# 2. Independent 11-kernel Release benchmark reproduction (see benchmarks/RESULTS.md)
cargo run --release -p forge-bench -- --warmup 3 --iterations 25 --json
cargo run --release -p forge-bench -- --smoke --json
```

### Recorded Local Quality Gate Results (Phase 24C — Combined Phases 23A–24B)

| Gate | Command | Exit Code | Verified Result |
|---|---|---:|---|
| Format Check | `cargo fmt --all -- --check` | `0` | `0` formatting diffs |
| Clippy Lint | `cargo clippy --workspace --all-targets -- -D warnings` | `0` | `0` warnings, `0` errors across all 44 crates |
| Full Workspace Tests | `cargo test --workspace` | `0` | **`814` passed** (`749` unit/integration across `99` test binaries + `65` doc tests across `40` targets), `0` failed, `0` ignored |
| Workspace Doc Tests | `cargo test --workspace --doc` | `0` | **`65` passed** (across `40` doc-test targets), `0` failed, `0` ignored |
| Unsafe Boundary Audit | `cargo test -p forge-pack workspace_unsafe_boundary_audit_passes` | `0` | **`44` crates** (`41/44` `#![forbid(unsafe_code)]`, `332` `.rs` files, `250` audited `src/` `unsafe` sites, `0` violations) |
| Workspace Policy Audit | `cargo run -p forge-cli -- audit --json` | `0` | `passed = true`, `44` crates, `149` normal / `13` dev-only internal edges, `6/6` policy checks passed |
| 11-Kernel Release Bench | `cargo run --release -p forge-bench -- --warmup 3 --iterations 25 --json` | `0` | **11 / 11 kernels** bit-exact T0 == T1 == T2, W^X & SEH verified (`425.43x`–`1099.20x` core int, `261.42x`–`307.71x` scalar `f64`, **`1190.10x`** `array_dot_f64` [`4` BCE, `1` CSE], `1228.90x` `sqrt_inlined_norm_f64`, **`4780.80x`** `array_mix_i64` [`88.99x` vs T1, `2` BCE, `1` CSE], **`4616.83x`** `bitops_hash_u64` [`5` CSE, `-71.8%` code size]) |
| Environment Doctor | `cargo run -p forge-cli -- doctor` | `0` | `READY`, prints `License: PolyForm-Noncommercial-1.0.0`, Rust `1.100.0`, `.NET 10.0.405` |

*(Historical progression: `P13-02` passed `432` tests = `380` unit/integration + `52` doc tests; `P13-03..P13-06` added `+19` tests to reach `451`; Phase 14A + licensing hardening added `+11` tests to reach `462`; Phases 14B–14F added `+45` unit/integration tests to reach `507`; Phases 15A–15E added `+58` tests to reach `565`; Phases 16A–16D & 17A added `+59` tests to reach `624`; Phases 17B–19A added `+65` tests to reach `689`; Phases 19C–22B added `+92` unit/integration tests across `+10` new test binaries and `+3` doc tests to reach `784`; Phases 23A–24B added `+30` unit/integration tests across `+4` new test binaries [`modern_slicing_memory_immutable_diff_suite`, `phase23c_datetime_parallel_jit_i64_diff_suite`, `phase23b_fullstack_production_e2e`, `phase24a_indexes_explain_migrations`] to reach **`814`** passing tests.)*

### Verified GitHub Actions `main` CI Runs

Captured via `gh run list --workflow ci.yml --branch main --limit 15 --json databaseId,number,headSha,status,conclusion,url`:

| Run # | Run ID | `main` Commit SHA | Runner | Status | Conclusion | URL |
|---:|---:|---|---|---|---|---|
| **142** | `52120581266` | `343456c084dc00abe2e28bd55555cfd4dc4f3464` (`Phase 21B`) | `forge-win11-local` (`[self-hosted, windows, X64]`) | `completed` | **`success`** | [Run 52120581266](https://github.com/eneshikmetkayim/forge/actions/runs/52120581266) |
| **140** | `52118359765` | `d55cdb57a585e99ea0b2d11fc3a600a410421c52` (`Phase 20C`) | `forge-win11-local` (`[self-hosted, windows, X64]`) | `completed` | **`success`** | [Run 52118359765](https://github.com/eneshikmetkayim/forge/actions/runs/52118359765) |
| **138** | `52117773779` | `5c6fd23d092885d981329806dcee85d3e2c5eda8` (`Phase 21A`) | `forge-win11-local` (`[self-hosted, windows, X64]`) | `completed` | **`success`** | [Run 52117773779](https://github.com/eneshikmetkayim/forge/actions/runs/52117773779) |
| **136** | `52114850632` | `ee669f8e46fc2a69af4b15b7c9bd654ab1b794d8` (`Phase 20B`) | `forge-win11-local` (`[self-hosted, windows, X64]`) | `completed` | **`success`** | [Run 52114850632](https://github.com/eneshikmetkayim/forge/actions/runs/52114850632) |
| **134** | `52114271643` | `30aae6491c25a7c2ffa50f7e9faa2d618bf21cea` (`Phase 19C`) | `forge-win11-local` (`[self-hosted, windows, X64]`) | `completed` | **`success`** | [Run 52114271643](https://github.com/eneshikmetkayim/forge/actions/runs/52114271643) |
| **132** | `52112182696` | `fd60b01f4777c8b4f5fd197c1d44636b15a4f204` (`Phase 20A`) | `forge-win11-local` (`[self-hosted, windows, X64]`) | `completed` | **`success`** | [Run 52112182696](https://github.com/eneshikmetkayim/forge/actions/runs/52112182696) |

*(At capture time on `2026-12-27`, subsequent `main` CI runs `#144` `04f4d624` Phase 21C, `#146` `e39b7263` Phase 22A, `#148` `67e16938` Phase 22B, `#150` `b8bafb56` Phase 23A, `#152` `afaada53` Phase 22C, `#154` `d6222a2c` Phase 23B, `#156` `3e32c0ed` Phase 23C, `#158` `2eb94aba` Phase 24A, and `#160` `5be974df` Phase 24B were `queued` on `forge-win11-local`; all four mandatory verification gates plus `forge audit --json`, `forge doctor`, and the 11-kernel Release `forge-bench` passed locally on the combined `5be974df` tree.)*

See also [docs/RELIABILITY.md](RELIABILITY.md) for Phase 13 adversarial/stress suites (`FORGE_STRESS_SCALE`) and `cargo-fuzz` evaluation, and [docs/RELEASE_READINESS.md](RELEASE_READINESS.md) for Windows 11 packaging, `MakeAppx.exe`, and Authenticode readiness.
