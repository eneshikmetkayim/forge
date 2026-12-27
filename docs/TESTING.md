# Testing Strategy — FORGE

> **Current Verification Status (Phase 13 / `P13-02` Baseline — `e50d6d808121fc9e0087c9f2e5ce43aa7fedc446`):** All **44 workspace crates** pass formatting, strict Clippy (`-D warnings`), and **`432` automated tests** (`380` unit/integration + `52` doc tests, `0` failed, `0` ignored). Automated `.NET 10 LTS` (`10.0.405`) differential testing (2-way, 3-way JIT, 4-way Tier 2 JIT, BCL, threading) and adversarial fuzzing (2,400+ cases) are active in CI. Honest L1–L4 compatibility posture is tracked in [docs/COMPATIBILITY.md](COMPATIBILITY.md) (L1 and L2 have verified partial subsets; L3 = `0%`; full L4 = `0%` with custom x64 Tier 1/Tier 2 JIT subsets verified).

## 1. Testing Pyramid

1. **Unit & Integration Tests (`cargo test --workspace`):** Fast, deterministic tests verifying error taxonomy, contract invariants, metadata table decoders, signature parsers, CIL opcodes, CTS/GC/EH/threading/reflection/CoreLib semantics, custom x64 Tier 1/Tier 2 JIT compilation, Rust-native frameworks, Direct2D/Fluent 2 UI, packaging (`forge-pack`), and workspace `unsafe` boundary audits.
2. **Documentation Tests (`cargo test --workspace --doc`):** Executable examples in rustdoc comments ensuring public API documentation across workspace library crates never rots.
3. **Differential Tests vs. `.NET 10 LTS` (Active — `VS-007` through Phase 11C, ADR-003 / ADR-005):**
   - Compile real `net10.0` C# test programs in Debug and Release configurations with the installed `.NET 10 LTS` SDK (`10.0.405`).
   - Execute each compiled assembly under both `dotnet` (`.NET 10 LTS` oracle) and ForgeCLR (Tier 0 interpreter, Tier 1 baseline x64 JIT, and Tier 2 optimizing x64 JIT).
   - Assert exact parity on exit code, stdout, stderr, and exception type/message where normative (`differential_suite`, `jit_differential_suite`, `jit_tier2_suite`, `bcl_phase11b_suite`, `threading_phase11c_suite`).
   - Differential pass rates are the **sole** source of truth for managed runtime claims reported in [docs/COMPATIBILITY.md](COMPATIBILITY.md).
4. **Malformed Input & Adversarial Fuzz Testing (Active — `VS-002` & Phase 11A):**
   - Feed truncated, corrupted, and adversarial PE/ECMA-335 binaries and bytecode streams into metadata, CIL, and runtime decoders (`adversarial_fuzz_suite`, 2,400+ cases).
   - Invariant: parsers and guardrails MUST return structured `ForgeError` (`ErrorDomain::Metadata`, `ErrorDomain::Cil`, or `ErrorDomain::Runtime`) and MUST NEVER panic or trigger UB.
5. **GC Stress & JIT Equivalence Testing (Active — Phases 5 & 7):**
   - Verify precise GC root tracking across interpreter frames and JIT shadow root stacks (`jit_diff_08`, `jit_diff_09`), strict W^X (`PAGE_EXECUTE_READ`), Windows x64 SEH registration (`RtlLookupFunctionEntry`), and JIT-to-managed EH unwinding (`jit_diff_10`).
   - Compare Phase 7 custom Windows x64 Tier 1 & Tier 2 JIT output against both the Tier 0 interpreter and `.NET 10 LTS` (`jit_differential_suite`, `jit_tier2_suite`, and `benchmarks/forge-bench`).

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

## 4. Phase 13 Reproducible Verification Protocol & Baseline Record

### Verified Baseline & Toolchain

| Property | Verified Value |
|---|---|
| **Verified `origin/main` Commit** | `e50d6d808121fc9e0087c9f2e5ce43aa7fedc446` (`Merge pull request #30` / `P13-01`) |
| **Verification Date** | `2026-12-27` |
| **Operating System** | Microsoft Windows 11 Pro (`Microsoft Windows NT 10.0.26300.0`, Build `26300`, x64) |
| **CPU** | AMD Ryzen 7 8845HS w/ Radeon 780M Graphics (`8` physical cores / `16` logical processors, `3801 MHz` max clock) |
| **Rust Compiler / Cargo** | `rustc 1.100.0 (0ef1bc386 2026-11-09)` / `cargo 1.100.0 (3acc79c0c 2026-11-05)` |
| **Reference `.NET` SDK / Runtime** | `.NET SDK 10.0.405` (`Commit 13555f31c6`), `Microsoft.NETCore.App 10.0.16` (`.NET 10 LTS`, `win-x64`) |
| **CI Runner Configuration** | `[self-hosted, windows, X64]` (`forge-win11-local`) via `.github/workflows/ci.yml` |

### Exact Reproduction Commands

Run from a clean checkout of `origin/main` in PowerShell on Windows x64:

```powershell
# 1. Mandatory workspace verification gates
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo test --workspace --doc

# 2. Independent Release benchmark reproduction (see benchmarks/RESULTS.md)
cargo run --release -p forge-bench -- --warmup 3 --iterations 25 --json
cargo run --release -p forge-bench -- --smoke --json
```

### Verified Local Quality Gate Results (`e50d6d808121fc9e0087c9f2e5ce43aa7fedc446`)

| Gate | Command | Exit Code | Verified Result |
|---|---|---:|---|
| Format Check | `cargo fmt --all -- --check` | `0` | `0` formatting diffs |
| Clippy Lint | `cargo clippy --workspace --all-targets -- -D warnings` | `0` | `0` warnings, `0` errors |
| Full Workspace Tests | `cargo test --workspace` | `0` | **`432` passed** (`380` unit/integration across `66` test binaries + `52` doc tests across `40` targets), `0` failed, `0` ignored |
| Workspace Doc Tests | `cargo test --workspace --doc` | `0` | **`52` passed** (across `40` doc-test targets), `0` failed, `0` ignored |

### Verified GitHub Actions `main` CI Runs

Captured via `gh run list --branch main --limit 5 --json databaseId,number,headSha,status,conclusion,url`:

| Run # | Run ID | `main` Commit SHA | Runner | Status | Conclusion | URL |
|---:|---:|---|---|---|---|---|
| **66** | `52056358010` | `e50d6d808121fc9e0087c9f2e5ce43aa7fedc446` | `forge-win11-local` (`[self-hosted, windows, X64]`) | `completed` | **`success`** | [Run 52056358010](https://github.com/eneshikmetkayim/forge/actions/runs/52056358010) |
| **62** | `52050987316` | `260a60cfc5b29c0a30b67d3ab02278101daca201` | `[self-hosted, windows, X64]` | `completed` | **`success`** | [Run 52050987316](https://github.com/eneshikmetkayim/forge/actions/runs/52050987316) |
| **60** | `52048070073` | `5ec273c49fbbf1de5a1daaf7cd8c5b81b204fa0d` | `[self-hosted, windows, X64]` | `completed` | **`success`** | [Run 52048070073](https://github.com/eneshikmetkayim/forge/actions/runs/52048070073) |
| **59** | `52018862554` | `38cb9c62168206d5034bcc4acc69917164d3abeb` | `[self-hosted, windows, X64]` | `completed` | **`success`** | [Run 52018862554](https://github.com/eneshikmetkayim/forge/actions/runs/52018862554) |
| **56** | `52006605813` | `77f7542821bca7243038788bff3d173c841ffa67` | `[self-hosted, windows, X64]` | `completed` | **`success`** | [Run 52006605813](https://github.com/eneshikmetkayim/forge/actions/runs/52006605813) |
