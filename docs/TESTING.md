# Testing Strategy — FORGE

> **Recorded Local Verification (Security Audit Final Unified Wave — `F-01..F-18`, branch `security/audit-remediation-complete`, code commit `a8298bbabf07a34e68bbc9674bd62a002311fe2d`, base `origin/main` `b3f5a9e`):** All **44 workspace crates** (`377` `.rs` files) pass formatting, strict locked Clippy (`--locked -- -D warnings`), and **`948` automated tests** (`874` unit/integration across `116` test binaries + `74` doc tests across `40` targets, `0` failed, `0` ignored). Automated `.NET 10 LTS` (`10.0.405`) differential testing (`112` integration tests across `26` suites + `2` library unit tests = `114` tests in `forge-differential`, including `phase28b_byte_jit_bce_and_io_random_diff_suite` and `security_audit_track2a_suite` covering `F-01..F-14`), workspace `unsafe` boundary verification (`250/250` audited non-test `src/` `unsafe` sites, `0` violations), `forge audit --json` (`6/6` passed), and deterministic SPDX 2.3 SBOM generation (`165` packages, `516` relationships) are active and enforced in CI. Honest L1–L4 compatibility posture is tracked in [docs/COMPATIBILITY.md](COMPATIBILITY.md) (L1 and L2 have verified selected subsets; L3 = `0%`; full L4 = `0%` with custom x64 Tier 1/Tier 2 JIT subsets verified).

## 1. Testing Pyramid

1. **Unit & Integration Tests (`cargo test --workspace`):** Fast, deterministic tests verifying error taxonomy, contract invariants, metadata table decoders, signature parsers, CIL opcodes, CTS/GC/EH/threading/reflection/CoreLib semantics, custom x64 Tier 1/Tier 2 JIT compilation, Rust-native frameworks, Direct2D/Fluent 2 UI, packaging (`forge-pack`), and workspace `unsafe` boundary audits.
2. **Documentation Tests (`cargo test --workspace --doc`):** Executable examples in rustdoc comments ensuring public API documentation across workspace library crates never rots.
3. **Differential & E2E Workload Tests vs. `.NET 10 LTS` (Active — `VS-007` through Phase 27C, ADR-003 / ADR-005):**
   - Compile real `net10.0` C# test programs in Debug and Release configurations with the installed `.NET 10 LTS` SDK (`10.0.405`).
   - Execute each compiled assembly under both `dotnet` (`.NET 10 LTS` oracle) and ForgeCLR (Tier 0 interpreter, Tier 1 baseline x64 integer & SSE2 JIT, and Tier 2 optimizing x64 integer & SSE2 JIT).
   - Assert exact parity on exit code, stdout, stderr, and exception type/message where normative (`differential_suite`, `jit_differential_suite`, `jit_tier2_suite`, `float_double_diff_suite`, `jit_phase16d_opt_diff_suite`, `jit_phase21c_bce_cse_bitops_diff_suite`, `modern_slicing_memory_immutable_diff_suite`, `phase23c_datetime_parallel_jit_i64_diff_suite`, `phase25a_zip_sorted_lazy_diff_suite`, `phase25c_numerics_crypto_jit_math_diff_suite`, `phase27a_dotnet10_collections_linq_searchvalues_diff_suite`, `phase27c_timer_activity_ws_concurrent_diff_suite`, `enumerable_linq_span_diff_suite`, `value_types_bcl_diff_suite`, `collections_streams_regex_diff_suite`, `async_concurrency_channels_diff_suite`, `bigint_jsondoc_crypto_gzip_diff_suite`, `sockets_uri_binary_reflection_diff_suite`, `multi_assembly_capstone_diff_suite`, `xml_json_options_pq_diff_suite`, `bcl_phase11b_suite`, `threading_phase11c_suite`, `e2e_managed_workloads_suite`).
   - Differential pass rates are the **sole** source of truth for managed runtime claims reported in [docs/COMPATIBILITY.md](COMPATIBILITY.md).
4. **Malformed Input, Adversarial Fuzz & Reliability Stress Testing (Active — `VS-002`, Phase 11A & Phase 13 `P13-04`):**
   - Feed truncated, corrupted, and adversarial PE/ECMA-335 binaries, EH tables, CIL verification/type-confusion sequences, and IR graphs into decoders, verifiers, optimizer, and Tier 1/2 JIT (`adversarial_fuzz_suite`, 2,400+ cases; `phase13_adversarial_runtime`, `phase13_reliability_stress`, and `phase13_ffi_stress`, scalable via `FORGE_STRESS_SCALE` — see [docs/RELIABILITY.md](RELIABILITY.md)).
   - Invariant: parsers, verifiers, and guardrails MUST return structured `ForgeError` (`ErrorDomain::Metadata`, `ErrorDomain::Cil`, or `ErrorDomain::Runtime`) and MUST NEVER panic or trigger UB.
5. **GC Stress, JIT Equivalence & Packaging E2E Testing (Active — Phases 5, 7, 12 & 13):**
   - Verify precise GC root tracking across interpreter frames and JIT shadow root stacks (`jit_diff_08`, `jit_diff_09`, `phase13_reliability_stress`), strict W^X (`PAGE_EXECUTE_READ`), Windows x64 SEH registration (`RtlLookupFunctionEntry`), and JIT-to-managed EH unwinding (`jit_diff_10`).
   - Compare Phase 7 custom Windows x64 Tier 1 & Tier 2 JIT output against both the Tier 0 interpreter and `.NET 10 LTS` (`jit_differential_suite`, `jit_tier2_suite`, `forge run --tier2`, and `benchmarks/forge-bench`).
   - Validate deterministic portable ZIP creation, `SHA256SUMS.txt` tamper rejection, verify-then-extract (`forge-pack extract`) & unpacked execution outside `target/`, Windows 11 `AppxManifest.xml` well-formedness, and live Windows 11 SDK `MakeAppx.exe` pack round-trips ([docs/RELEASE_READINESS.md](RELEASE_READINESS.md)).

## 2. Mandatory CI Verification Gate (`F-04`, `F-09`, `F-11`)

Pull requests targeting `main` run [`.github/workflows/ci.yml`](../.github/workflows/ci.yml) job **`Format, Lint, and Test (Windows x64)`** exclusively on **ephemeral GitHub-hosted `windows-latest`** runners (`permissions: contents: read`, `persist-credentials: false`, `RUSTFLAGS: "-D warnings"`) — required by live `main` branch protection (`F-11`). Trusted `push` and `workflow_dispatch` runs on `eneshikmetkayim/forge` `main` run on the dedicated self-hosted runner (`[self-hosted, windows, X64, forge-local]`). In addition, [`.github/workflows/security-verify.yml`](../.github/workflows/security-verify.yml) runs on `main`, weekly schedule (`0 6 * * 1`), and manual dispatch on `windows-latest` to enforce locked security, SBOM reproducibility, unsafe-boundary, adversarial stress, crypto/parser, and staged bundle checksum verification.

| Check | Command | Gate Requirement |
|---|---|---|
| Formatting | `cargo fmt --all -- --check` | Zero diffs |
| Linting (Locked) | `cargo clippy --workspace --all-targets --locked -- -D warnings` | Zero warnings |
| Unit & Integration Tests (Locked) | `cargo test --workspace --locked` | 100% pass (`0` failed, `0` ignored) |
| Doc Tests (Locked) | `cargo test --workspace --doc --locked` | 100% pass (`0` failed, `0` ignored) |
| Policy, License & DAG Audit (Locked) | `cargo run --locked -p forge-cli -- audit --json` | `passed = true` (`6/6` checks) |
| Deterministic SPDX 2.3 SBOM (Locked) | `cargo run --locked -p forge-pack -- sbom . --out target/sbom-check.spdx.json --json` | Reproducible SPDX 2.3 JSON (`165` packages, `516` relationships) |

## 3. Test Authoring Rules

- Keep tests deterministic (no wall-clock races, no flaky network calls, no hidden global state).
- Respect workspace Clippy lints (`unwrap_used = "deny"`, `expect_used = "deny"`, `panic = "deny"`)—prefer returning `Result<(), Box<dyn std::error::Error>>` with `?` in tests.
- Never silently skip failing differential tests; track known gaps explicitly in [docs/COMPATIBILITY.md](COMPATIBILITY.md).

## 4. Reproducible Verification Protocol & Latest Executed Baseline Record

### Verified Baseline & Toolchain

| Property | Verified Value |
|---|---|
| **Verified Branch & Code Commit** | `security/audit-remediation-complete` · code commit `a8298bbabf07a34e68bbc9674bd62a002311fe2d` (combining Track 1 `fad32ca`–`7b16cc6`, Track 2A `0644c9e`–`57403dd`, and Track 2B `a8298bb` on top of `origin/main` `b3f5a9e`) |
| **Verification Date** | `2026-12-28` |
| **Operating System** | Microsoft Windows 11 Pro (`Microsoft Windows NT 10.0.26300.0`, Build `26300`, x64) |
| **Rust Compiler / Cargo** | `rustc 1.100.0 (0ef1bc386 2026-11-09)` / `cargo 1.100.0 (3acc79c0c 2026-11-05)` |
| **Reference `.NET` SDK / Runtime** | `.NET SDK 10.0.405` (`.NET 10 LTS`, `win-x64`) |
| **CI Runner Configuration** | Ephemeral `windows-latest` for PRs (`Format, Lint, and Test (Windows x64)` — required by `main` branch protection) + `[self-hosted, windows, X64, forge-local]` for trusted `main` pushes + `windows-latest` for `.github/workflows/security-verify.yml` |

### Exact Reproduction Commands

Run from a clean checkout in PowerShell on Windows x64:

```powershell
# 1. Toolchain versions
rustc --version
cargo --version
dotnet --version

# 2. Mandatory locked workspace verification gates
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
cargo test --workspace --doc --locked
cargo run --locked -p forge-cli -- audit --json
cargo run --locked -p forge-pack -- sbom . --out target/sbom-check.spdx.json --json

# 3. Independent 11-kernel Release benchmark reproduction (see benchmarks/RESULTS.md)
cargo run --release --locked -p forge-bench -- --warmup 3 --iterations 25 --json
cargo run --release --locked -p forge-bench -- --smoke --json
```

### Recorded Local Quality Gate Results (Security Audit Final Unified Wave — `2026-12-28`)

| Gate | Command | Exit Code | Verified Result |
|---|---|---:|---|
| Format Check | `cargo fmt --all -- --check` | `0` | `0` formatting diffs |
| Clippy Lint (Locked) | `cargo clippy --workspace --all-targets --locked -- -D warnings` | `0` | `0` warnings, `0` errors across all 44 crates |
| Full Workspace Tests (Locked) | `cargo test --workspace --locked` | `0` | **`948` passed** (`874` unit/integration across `116` test binaries + `74` doc tests across `40` targets), `0` failed, `0` ignored |
| Workspace Doc Tests (Locked) | `cargo test --workspace --doc --locked` | `0` | **`74` passed** (across `40` doc-test targets), `0` failed, `0` ignored |
| Unsafe Boundary Audit (Locked) | `cargo test --locked -p forge-pack --test pack_integration workspace_unsafe_boundary_audit_passes` | `0` | **`44` crates** (`41/44` `#![forbid(unsafe_code)]`, `377` `.rs` files, `250/250` audited `src/` `unsafe` sites, `0` violations) |
| Workspace Policy Audit (Locked) | `cargo run --locked -p forge-cli -- audit --json` | `0` | `passed = true`, `44` crates, `149` normal / `13` dev-only internal edges, `6/6` policy checks passed |
| SPDX 2.3 SBOM Generation (Locked) | `cargo run --locked -p forge-pack -- sbom . --out target/sbom-check.spdx.json --json` | `0` | `SPDX-2.3`, `package_count = 165`, `relationship_count = 516`, `created = 2026-01-01T00:00:00Z` |

*(Historical progression: `P13-02` passed `432` tests; Phases 13–28C progressed to `914` tests [`842` unit/integration + `72` doc tests]; Phase 28B + Security Audit Tracks 1, 2A & 2B added `+32` unit/integration tests across `+2` new test binaries [`phase28b_byte_jit_bce_and_io_random_diff_suite`, `security_audit_track2a_suite`] and `+2` doc tests in `forge-foundation::entropy` to reach **`948`** passing tests [`874` unit/integration + `74` doc tests, `0` failed, `0` ignored].)*

### Verified GitHub Actions `main` CI Runs

Captured via `gh run list --workflow ci.yml --branch main --limit 25 --json databaseId,number,headSha,status,conclusion,url`:

| Run # | Run ID | `main` Commit SHA | Runner | Status | Conclusion | URL |
|---:|---:|---|---|---|---|---|
| **148** | `52125910422` | `67e1693861a7b57724c1909f8c4b39fde3e9c066` (`Phase 22B`) | `forge-win11-local` (`[self-hosted, windows, X64]`) | `completed` | **`success`** | [Run 52125910422](https://github.com/eneshikmetkayim/forge/actions/runs/52125910422) |
| **146** | `52123745609` | `e39b72633bec008588c86a3536839d06c06fc825` (`Phase 22A`) | `forge-win11-local` (`[self-hosted, windows, X64]`) | `completed` | **`success`** | [Run 52123745609](https://github.com/eneshikmetkayim/forge/actions/runs/52123745609) |
| **144** | `52122573495` | `04f4d624b62d478b0de56399c273c91b5deb2e7e` (`Phase 21C`) | `forge-win11-local` (`[self-hosted, windows, X64]`) | `completed` | **`success`** | [Run 52122573495](https://github.com/eneshikmetkayim/forge/actions/runs/52122573495) |
| **142** | `52120581266` | `343456c084dc00abe2e28bd55555cfd4dc4f3464` (`Phase 21B`) | `forge-win11-local` (`[self-hosted, windows, X64]`) | `completed` | **`success`** | [Run 52120581266](https://github.com/eneshikmetkayim/forge/actions/runs/52120581266) |
| **140** | `52118359765` | `d55cdb57a585e99ea0b2d11fc3a600a410421c52` (`Phase 20C`) | `forge-win11-local` (`[self-hosted, windows, X64]`) | `completed` | **`success`** | [Run 52118359765](https://github.com/eneshikmetkayim/forge/actions/runs/52118359765) |
| **138** | `52117773779` | `5c6fd23d092885d981329806dcee85d3e2c5eda8` (`Phase 21A`) | `forge-win11-local` (`[self-hosted, windows, X64]`) | `completed` | **`success`** | [Run 52117773779](https://github.com/eneshikmetkayim/forge/actions/runs/52117773779) |

*(At capture time on `2026-12-27`, subsequent `main` CI run `#154` was `in_progress` and runs `#156` through `#182` `dad8cc70` Phase 28A [PRs #72–#88] were `queued` on `forge-win11-local`; all four mandatory verification gates plus `forge audit --json`, `forge doctor`, and `workspace_unsafe_boundary_audit_passes` passed locally on the combined `dad8cc70` tree.)*

See also [docs/RELIABILITY.md](RELIABILITY.md) for Phase 13 adversarial/stress suites (`FORGE_STRESS_SCALE`) and `cargo-fuzz` evaluation, and [docs/RELEASE_READINESS.md](RELEASE_READINESS.md) for Windows 11 packaging, `MakeAppx.exe`, and Authenticode readiness.
