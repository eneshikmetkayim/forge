# AGENTS.md — Repository Rules for AI Agents & Contributors

This file defines mandatory engineering, architectural, and workflow rules for all AI agents and human contributors working in the **FORGE** repository (`eneshikmetkayim/forge`).

## 1. Confirmed Architectural Decisions (Non-Negotiable)

All work MUST respect the accepted Architecture Decision Records in `architecture/DECISIONS.md`:

- **ADR-001 (Repository & GitHub):** Local `G:\Repos\forge` (ReFS Dev Drive), GitHub `eneshikmetkayim/forge` (currently Public; visibility transition recorded by ADR-006).
- **ADR-002 (Historical License):** Original dual **MIT / Apache-2.0** grant. Superseded prospectively by ADR-007; it remains valid for historical versions already distributed under those terms.
- **ADR-007 (Current License):** **PolyForm Noncommercial 1.0.0** (`LICENSE`, `docs/LICENSING.md`). FORGE is source-available, not OSI-approved open source. Noncommercial use and derivative projects are permitted under the license; commercial use of FORGE or FORGE-based products is not.
- **ADR-003 (Reference Runtime & First Vertical Slice):** Target reference runtime is **`.NET 10 LTS`** with **ECMA-335 6th Edition** as the normative specification. Vertical slices `VS-001..VS-007` are verified via automated differential testing against `.NET 10 LTS`.
- **ADR-004 (Windows 11 Native & Desktop UI Backend):** Use `windows-rs` (`0.101.x`) for Win32, COM, Direct2D, DirectWrite, DXGI, and Windows Composition. For the Phase 9 desktop UI framework, build a **custom Direct2D / DirectWrite rendering & Fluent 2 engine**. **DO NOT** introduce WinUI 3 or `windows-reactor`.
- **ADR-005 (ForgeCLR Execution & JIT Backend):** Interpreter-first (Phase 0–6 correctness reference). For Phase 7+ native JIT, build a **custom Windows x64 JIT backend** (custom IR + custom x64 machine code emitter + precise GC stack maps + Windows x64 SEH via `RtlAddFunctionTable`). **DO NOT** introduce Cranelift.

## 2. Fundamental Architectural Rules

1. **Strict Execution Plane Separation:** Rust-native execution (`crates/`, `frameworks/`, `platforms/`, `desktop/`) and managed CLR execution (`runtime/`) MUST remain separate execution environments.
2. **No Memory Model or Exception Conflation:** Never substitute Rust ownership for CLR garbage collection. Never use Rust `panic!` to implement CLR exception semantics.
3. **Explicit Interop Boundaries:** Never assume Rust ABI stability across interop boundaries. All crossings between Rust-native and managed or external code MUST use explicit C ABI, COM ABI, or P/Invoke boundaries without unwinding across FFI.
4. **Windows Isolation:** Windows-specific APIs and FFI bindings MUST be isolated behind `platforms/` crates.
5. **No Runtime-to-UI Coupling:** Core runtime crates (`runtime/`) MUST NOT depend on desktop UI crates (`desktop/`).
6. **Acyclic 6-Layer Crate Graph:** Dependencies across the 6 workspace layers (`crates` → `platforms` → `runtime` / `frameworks` → `desktop` / `tools`) MUST remain a strict DAG with zero circular dependencies. See `architecture/diagrams/crate-dependency-graph.md`.
7. **No Speculative Placeholder Crates:** Do NOT create empty or stub crates for future phases. Only add crates required by the active vertical slice.
8. **Honest Compatibility Reporting:** Never claim unimplemented .NET features or compatibility levels as completed. Use `docs/COMPATIBILITY.md` as the canonical compatibility matrix. L1 and L2 have verified, explicitly partial subsets; neither level is fully compatible. L3 is not started (0%). L4 remains 0% for full-level compatibility, although specific custom Tier 1/Tier 2 JIT subsets are verified. Only automated differential tests against the pinned `.NET 10 LTS` reference count as compatibility evidence.

## 3. Crate Boundaries & Safety Rules

- `crates/forge-foundation` is `#![forbid(unsafe_code)]` and `#![deny(missing_docs)]`. It defines shared error types and platform/runtime contracts only—no OS bindings, no CLR execution logic, no UI code.
- Any `unsafe` code introduced in later phases (e.g., `platforms/`, GC, JIT emitter, FFI shims) MUST live in dedicated boundary modules with explicit `// SAFETY:` comments documenting invariants.
- Workspace lints (`Cargo.toml`) are mandatory across all crates (`[lints] workspace = true`).

## 4. Multi-Agent Coordination Rules

- Work on a dedicated feature branch per task/vertical slice; never push directly to `main`.
- Keep pull requests scoped to the assigned vertical slice and deliverables.
- Do not modify accepted ADRs in `architecture/DECISIONS.md` without explicit owner approval (supersede with a new ADR instead).
- When reporting task status or compatibility metrics, cite exact verification command results and commit SHAs—never extrapolate or fabricate test outcomes.
- Do not merge PRs automatically unless explicitly instructed by the repository owner or coordinator.

## 5. Mandatory Verification Commands

Every change MUST pass all four checks with zero warnings and zero errors before pushing:

```powershell
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo test --workspace --doc
```
