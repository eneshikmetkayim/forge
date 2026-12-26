# Testing Strategy — FORGE

> **Current Coverage Status (`VS-001`):** Unit tests and doc tests are active for `crates/forge-foundation`. `.NET 10 LTS` differential testing is scheduled for `VS-007` (currently 0% L1–L4 compatibility verified).

## 1. Testing Pyramid

1. **Unit Tests (`cargo test --workspace`):** Fast, deterministic tests verifying error taxonomy, contract invariants, serialization round-trips, and (in later slices) metadata table decoders, signature parsers, CIL opcodes, and GC/JIT invariants.
2. **Documentation Tests (`cargo test --workspace --doc`):** Executable examples in rustdoc comments ensuring public API documentation never rots.
3. **Differential Tests vs. `.NET 10 LTS` (Planned: `VS-007`, ADR-003):**
   - Compile C# test programs with the installed `.NET 10 LTS` SDK.
   - Execute each compiled assembly under both `dotnet` (`.NET 10 LTS` oracle) and ForgeCLR.
   - Assert exact parity on exit code, stdout, stderr, and exception type/message where normative.
   - Differential pass rates are the **sole** source of truth for percentages reported in `docs/COMPATIBILITY.md`.
4. **Malformed Input & Fuzz Testing (Planned: `VS-002` & Phase 11):**
   - Feed truncated, corrupted, and adversarial PE/ECMA-335 binaries into metadata and CIL decoders.
   - Invariant: parsers MUST return structured `ForgeError` (`ErrorDomain::Metadata` or `ErrorDomain::Cil`) and MUST NEVER panic or trigger UB.
5. **GC Stress & JIT Equivalence Testing (Planned: Phases 5 & 7):**
   - Force GC collections at every allocation safepoint to catch missing root/stack-map entries.
   - Compare Phase 7 custom Windows x64 JIT output against both the Phase 0–6 interpreter and `.NET 10 LTS`.

## 2. Mandatory CI Verification Gate

Every push and pull request runs `.github/workflows/ci.yml` on `windows-latest`:

| Check | Command | Gate Requirement |
|---|---|---|
| Formatting | `cargo fmt --all -- --check` | Zero diffs |
| Linting | `cargo clippy --workspace --all-targets -- -D warnings` | Zero warnings |
| Unit & Integration Tests | `cargo test --workspace` | 100% pass |
| Doc Tests | `cargo test --workspace --doc` | 100% pass |

## 3. Test Authoring Rules

- Keep tests deterministic (no wall-clock races, no flaky network calls, no hidden global state).
- Respect workspace Clippy lints (`unwrap_used = "deny"`, `expect_used = "deny"`, `panic = "deny"`)—prefer returning `Result<(), Box<dyn std::error::Error>>` with `?` in tests.
- Never silently skip failing differential tests; track known gaps explicitly in `docs/COMPATIBILITY.md`.
