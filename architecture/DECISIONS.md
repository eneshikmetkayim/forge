# Architecture Decision Records (ADRs) & Risk Register

This document records confirmed architectural decisions for **FORGE** and tracks core technical risks. Accepted ADRs are immutable governance records; changes require a superseding ADR approved by the repository owner.

---

## ADR-001 — Repository Layout & GitHub Hosting

- **Context:** FORGE is a Windows 11 x64-first Rust platform and clean-room CLR runtime requiring fast local incremental builds, Git worktree workflows for multi-agent development, and private upstream hosting during foundational phases.
- **Problem:** Where should the canonical local repository and remote GitHub repository live, and what visibility and filesystem configuration should be used?
- **Constraints:** Windows 11 x64 development workstation; heavy Rust + `.NET` differential test build I/O; private early-stage development before any public release.
- **Options:**
  1. Standard NTFS directory + public GitHub repository.
  2. ReFS Dev Drive (`G:\Repos\forge`) + private GitHub repository (`eneshikmetkayim/forge`).
  3. Multiple separate Git repositories per subsystem (`forge-clr`, `forge-ui`, `forge-platform`).
- **Trade-offs:** A single monorepo on a ReFS Dev Drive maximizes Rust/Cargo I/O throughput, enables atomic cross-crate refactors, and keeps ADRs/specs synchronized with code; private hosting avoids premature external expectations while compatibility is at 0%. Multi-repo would create version-skew overhead across tightly coupled vertical slices.
- **Recommendation:** Host the local canonical repository at `G:\Repos\forge` on a Windows ReFS Dev Drive and host the remote private monorepo at GitHub `eneshikmetkayim/forge`.
- **Decision owner:** Repository Owner (`eneshikmetkayim`)
- **Status:** Accepted (2026-12-26)

---

## ADR-002 — Dual MIT / Apache-2.0 Licensing

> **Historical decision.** Superseded prospectively by ADR-007 on 2026-12-27. This record remains to explain the original license choice; it does not describe the current license. Earlier grants remain valid for versions distributed under those terms.

- **Context:** FORGE is built in Rust and intends to interoperate cleanly with the broader Rust ecosystem, Windows SDK projections (`windows-rs`), and future enterprise or open-source consumers.
- **Problem:** Which software license model should govern the FORGE repository and all workspace crates?
- **Constraints:** Must align with Rust ecosystem conventions, provide explicit patent protection, avoid copyleft friction for embedded/runtime adoption, and be reflected consistently in `Cargo.toml` and root license files.
- **Options:**
  1. MIT only.
  2. Apache-2.0 only.
  3. Dual MIT / Apache-2.0 (`MIT OR Apache-2.0`) with `LICENSE-MIT`, `LICENSE-APACHE`, and root `LICENSE`.
  4. Proprietary / source-available license.
- **Trade-offs:** Dual `MIT OR Apache-2.0` is the standard Rust ecosystem license, combining MIT's simplicity with Apache-2.0's explicit patent grant while maximizing compatibility with upstream and downstream crates.
- **Recommendation:** Adopt dual **MIT / Apache-2.0** licensing across the workspace (`license = "MIT OR Apache-2.0"`), providing `LICENSE-MIT`, `LICENSE-APACHE`, and a root `LICENSE` file explaining dual licensing.
- **Decision owner:** Repository Owner (`eneshikmetkayim`)
- **Status:** Accepted (2026-12-26)

---

## ADR-003 — Reference Runtime (`.NET 10 LTS`) & First Vertical Slice (`VS-001..VS-007`)

- **Context:** Implementing a clean-room CLR runtime without a fixed normative specification and an automated behavioral oracle leads to silent semantic drift and unverifiable claims.
- **Problem:** Which .NET version and specification should serve as FORGE's behavioral ground truth, and how should initial delivery be sequenced?
- **Constraints:** Must target a Long-Term Support release with stable compiler/BCL behavior, use clean-room implementation (no code copied from `dotnet/runtime`), and deliver continuously testable vertical slices.
- **Options:**
  1. Target `.NET 8 LTS` or `.NET 9 STS`.
  2. Target `.NET 10 LTS` with **ECMA-335 6th Edition** as normative reference, executing an approved `VS-001..VS-007` vertical slice sequence verified by automated differential testing against `.NET 10 LTS`.
  3. Build isolated subsystems (GC, JIT, BCL) in parallel before integrating an executable pipeline.
- **Trade-offs:** Targeting `.NET 10 LTS` provides a modern, long-lived LTS oracle and avoids immediate migration churn. Executing `VS-001..VS-007` end-to-end proves workspace bootstrap, managed assembly inspection, CIL decoding, interpreter execution, running a minimal `.NET` SDK-produced managed console application without Microsoft's CLR, a Rust-native Windows 11 application over `windows-rs`, and differential testing against `.NET 10 LTS` early, preventing unintegrated architectural drift.
- **Recommendation:** Pin **`.NET 10 LTS`** (with **ECMA-335 6th Edition** as the normative specification) as the target reference runtime, and execute the full **`VS-001..VS-007`** vertical slice plan backed by automated differential testing against `.NET 10 LTS`.
- **Decision owner:** Repository Owner (`eneshikmetkayim`)
- **Status:** Accepted (2026-12-26)

---

## ADR-004 — Windows 11 Native Layer (`windows-rs`) & Custom Direct2D / DirectWrite Desktop UI Engine

- **Context:** FORGE targets Windows 11 x64 natively for both platform primitives (memory, threading, SEH, COM) and a future Phase 9 desktop UI framework (`desktop/`).
- **Problem:** Which Rust Windows binding crate and desktop UI rendering architecture should FORGE standardize on?
- **Constraints:** Must isolate Windows bindings behind `platforms/`, maintain full control over rendering, layout, text shaping, and frame pacing, and avoid fragile WinRT/XAML packaging or third-party UI wrapper lock-in.
- **Options:**
  1. Adopt WinUI 3 / Windows App SDK via WinRT bindings or `windows-reactor`.
  2. Adopt a cross-platform webview/Electron-style shell.
  3. Standardize on **`windows-rs` (`0.101.x`)** for Win32, COM, Direct2D, DirectWrite, DXGI, and Windows Composition, and build a **custom Direct2D / DirectWrite rendering & Fluent 2 engine** for Phase 9 desktop UI.
- **Trade-offs:** Building a custom Direct2D / DirectWrite / Fluent 2 engine requires greater engineering investment in Phase 9 (layout, input, accessibility, controls) than wrapping WinUI 3, but eliminates XAML activation/packaging fragility, avoids `windows-reactor` dependency risk, provides deterministic GPU-accelerated rendering, and keeps the entire UI stack idiomatic Rust.
- **Recommendation:** Use **`windows-rs` (`0.101.x`)** for Win32, COM, Direct2D, DirectWrite, DXGI, and Windows Composition inside `platforms/`, and build a **custom Direct2D / DirectWrite rendering & Fluent 2 engine** for Phase 9 desktop UI. Do **NOT** use WinUI 3 or `windows-reactor`.
- **Decision owner:** Repository Owner (`eneshikmetkayim`)
- **Status:** Accepted (2026-12-26)

---

## ADR-005 — ForgeCLR Interpreter-First Execution & Custom Windows x64 JIT Backend

- **Context:** A CLR execution engine must faithfully implement ECMA-335 semantics (stack typing, generics, exceptions, precise GC safepoints, write barriers) and eventually achieve native x64 throughput on Windows 11.
- **Problem:** How should ForgeCLR execute CIL during foundational phases, and what code-generation backend should power Phase 7+ native JIT compilation?
- **Constraints:** Must guarantee precise GC root tracking (including interior/managed pointers), integrate cleanly with Windows x64 Structured Exception Handling (`RtlAddFunctionTable` / `UNWIND_INFO`), and keep Phases 0–6 focused on semantic correctness.
- **Options:**
  1. Build a JIT immediately in Phase 3/4 without an interpreter.
  2. Interpreter-first, then adopt **Cranelift** as the Phase 7+ JIT backend.
  3. Interpreter-first (Phases 0–6 correctness reference), then build a **custom Windows x64 JIT backend** (custom IR + custom x64 machine code emitter + precise GC stack maps + Windows x64 SEH via `RtlAddFunctionTable`).
- **Trade-offs:** Cranelift accelerates initial code generation for WebAssembly-like targets, but its IR, safepoint/GC map model, and Windows x64 SEH emission create deep impedance mismatches with CLR managed pointers, write barriers, and exception-clause unwinding. A custom Windows x64 JIT demands disciplined compiler engineering in Phase 7+, but gives total control over IR semantics, precise GC stack maps, calling conventions, and `RtlAddFunctionTable` unwind records, while the Phases 0–6 interpreter provides an exact correctness oracle.
- **Recommendation:** Execute **interpreter-first** throughout Phases 0–6 as the correctness reference, and build a **custom Windows x64 JIT backend** (custom IR + custom x64 machine code emitter + precise GC stack maps + Windows x64 SEH via `RtlAddFunctionTable`) in Phase 7+. Do **NOT** use Cranelift.
- **Decision owner:** Repository Owner (`eneshikmetkayim`)
- **Status:** Accepted (2026-12-26)

---

## ADR-006 — Public GitHub Repository Visibility

- **Context:** ADR-001 originally selected private GitHub hosting during FORGE's foundational phase. The repository's live GitHub configuration is now verified as **Public** on the `main` branch (verified 2026-12-27).
- **Problem:** How should the accepted historical private-hosting decision in ADR-001 be reconciled with the repository's current public visibility without rewriting an accepted ADR?
- **Constraints:** Accepted ADRs (`ADR-001..ADR-005`) are immutable governance records and must not be retroactively edited; documentation and contributor guidance must accurately reflect live repository visibility and public-information hygiene; ADR-001's single-monorepo layout and canonical local ReFS Dev Drive path (`G:\Repos\forge`) must remain unchanged.
- **Options:**
  1. Retroactively edit ADR-001 to replace `Private` with `Public`.
  2. Revert the GitHub repository visibility back to `Private`.
  3. Record a superseding ADR (`ADR-006`) documenting **Public** visibility on GitHub `eneshikmetkayim/forge`, superseding ADR-001 **only** for the visibility attribute while preserving ADR-001 unchanged as the historical record.
- **Trade-offs:** Option 1 violates ADR immutability governance. Option 2 disrupts already-public hosting without governance benefit. Option 3 preserves full historical auditability, aligns contributor and security guidance with reality (all repository contents, issues, pull requests, commit metadata, and published artifacts are public; no secrets, credentials, or sensitive operational data may be committed; public compatibility and performance claims must follow the evidence policy in `docs/COMPATIBILITY.md` and `benchmarks/RESULTS.md`), and cleanly narrows the supersession to visibility only.
- **Recommendation:** Record and accept **Public** visibility for GitHub `eneshikmetkayim/forge` (verified 2026-12-27), superseding ADR-001 **only for the GitHub visibility attribute** while keeping ADR-001's single-monorepo structure and canonical local ReFS Dev Drive path (`G:\Repos\forge`) intact.
- **Decision owner:** Repository Owner (`eneshikmetkayim`)
- **Status:** Accepted by repository owner delegation for Phase 13 documentation reconciliation (2026-12-27)
- **Supersedes:** ADR-001 visibility attribute only (`Private` -> `Public`); all other ADR-001 decisions remain in force.

---

## ADR-007 — Source-Available Noncommercial Licensing

- **Context:** The repository owner wants FORGE's source code to remain publicly accessible, usable, modifiable, and redistributable for noncommercial purposes, while preventing commercial exploitation of FORGE and FORGE-based products.
- **Problem:** The original dual MIT / Apache-2.0 license permits commercial use and therefore does not express this policy.
- **Decision:** Adopt the **PolyForm Noncommercial License 1.0.0** for project-owned code in the current and future revisions, subject to the rights of existing contributors. Set the Cargo SPDX identifier to `PolyForm-Noncommercial-1.0.0`.
- **Allowed direction:** Personal, hobby, educational, research, and other noncommercial use, including making and sharing modifications and derivative projects for noncommercial purposes, subject to the full license terms.
- **Commercial restriction:** The project does not grant permission to sell, monetize, license, host for payment, or commercially offer FORGE or a product/service built on or incorporating FORGE. A paid application, SaaS, hosted service, or commercial component based on FORGE requires rights not granted by this license.
- **Classification:** FORGE is source-available under a noncommercial license. It is not OSI-approved open-source software because commercial fields of use are restricted.
- **No commercial grant:** The repository does not offer a commercial-use license under this policy. The PolyForm license reserves the licensor's legal ability to grant separate permissions, but no such permission is granted by this repository.
- **Legacy grants:** This decision supersedes ADR-002 prospectively. It does not revoke or retroactively alter rights already granted for code or copies released under the earlier MIT / Apache-2.0 terms. Those historical grants remain valid for recipients of those versions.
- **Contributor rights:** The new terms apply to contributions only where the contributor has authorized those terms. Existing contributions by other rights holders cannot be relicensed unilaterally; obtain their written permission or preserve their earlier license for that material.
- **Third-party components:** Dependencies and other third-party materials retain their own licenses and notices. FORGE's license does not relicense them.
- **Decision owner:** Repository Owner (`eneshikmetkayim`)
- **Status:** Accepted (2026-12-27), supersedes ADR-002 for future distributions of project-owned material only.

---

## Risk Register (`R-01..R-08`)

| ID | Risk | Severity | Likelihood | Mitigation Strategy |
|---|---|---|---|---|
| **R-01** | **ECMA-335 / `.NET 10 LTS` Semantic Drift** — Subtle divergence in overflow, boxing, type coercion, or exception dispatch order. | High | High | Interpreter-first correctness reference (ADR-005) + automated differential testing against `.NET 10 LTS` starting in `VS-007` (ADR-003). |
| **R-02** | **FFI / Execution-Plane Boundary Corruption** — Rust panics unwinding across FFI or Rust lifetimes conflated with managed GC references. | Critical | Medium | Strict architectural separation (`ExecutionPlane`), `extern "C"`/`"system"` catch-unwind shims, `#![forbid(unsafe_code)]` in `forge-foundation`, mandatory `// SAFETY:` audits. |
| **R-03** | **Malformed Metadata / Untrusted PE Vulnerabilities** — Out-of-bounds reads, integer overflows, or infinite recursion while parsing untrusted assemblies. | High | High | Checked arithmetic and bounds-checked slices in `VS-002`, zero `unwrap`/`expect`/`panic` in runtime parsers, fuzzing harness in Phase 11. |
| **R-04** | **Precise GC Root & Stack Map Bugs** — Missed managed references or unupdated interior pointers causing memory corruption during GC collection. | Critical | Medium | Explicit root registration in interpreter (Phases 4–5), GC stress mode (collect on every allocation), custom JIT stack-map verifier in Phase 7 (ADR-005). |
| **R-05** | **Windows x64 SEH / Unwind Table Mismatch** — Incorrect `UNWIND_INFO` or `RtlAddFunctionTable` registration breaking stack walks or exception handling in JIT code. | High | Medium | Strict Windows x64 ABI prologue/epilogue invariants in custom x64 emitter, dedicated unwind-table verification tests on Windows 11 x64. |
| **R-06** | **Custom Direct2D / Fluent 2 UI Scope Creep** — Re-implementing complex text layout, accessibility (UI Automation), and high-DPI rendering in Phase 9. | Medium | High | Delay `desktop/` until Phase 9; leverage DirectWrite for text shaping and Windows Composition for compositing via `windows-rs` (`0.101.x`); scope Fluent 2 controls incrementally. |
| **R-07** | **Workspace Crate Coupling / Layer Violations** — Windows types leaking into `runtime/` or circular crate dependencies forming as features grow. | Medium | Medium | Enforce 6-layer DAG (`architecture/diagrams/crate-dependency-graph.md`), isolate OS APIs in `platforms/`, reject speculative crates, review `Cargo.toml` diffs strictly. |
| **R-08** | **Premature Compatibility Claims / Toolchain Churn** — Unverified metrics eroding trust or Rust/SDK updates breaking builds. | Medium | Low | Pin Rust `1.100.0` in `rust-toolchain.toml`, require CI-verified differential numbers in `docs/COMPATIBILITY.md`, maintain strict CI gates on the self-hosted Windows 11 x64 runner (`[self-hosted, windows, X64]` / `forge-win11-local` in `.github/workflows/ci.yml`). |
