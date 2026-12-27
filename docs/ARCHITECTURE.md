# FORGE Architecture

> **Status:** Current workspace architecture at `main` baseline `260a60c` (2026-12-27).  
> **Workspace:** 44 Cargo crates across six architectural layers. This document describes the implemented repository shape; it does not imply full .NET compatibility. See [`docs/COMPATIBILITY.md`](COMPATIBILITY.md) for verified subset boundaries.

## 1. Dual Execution Plane Model

FORGE strictly separates two execution environments:

| Execution Plane | Workspace Directories | Memory Model | Error / Exception Model | Execution Engine |
|---|---|---|---|---|
| **Rust-Native Plane** | `crates/`, `platforms/`, `frameworks/`, `desktop/`, `tools/`, `benchmarks/`, `tests/`, `examples/` | Rust ownership, borrowing, RAII, explicit arena/allocator control | `Result<T, ForgeError>` (structured domain errors; no panic-driven control flow) | Ahead-of-time compiled Rust (`x86_64-pc-windows-msvc`) |
| **Managed CLR Plane (ForgeCLR)** | `runtime/` | Managed GC heap with precise root scanning & object headers (Phases 4–6+) | ECMA-335 structured exception handling (`try`/`catch`/`finally`/`fault` + Windows x64 SEH in JIT) | Interpreter-first (Phases 0–6), then custom Windows x64 JIT (Phase 7+) |

### Non-Negotiable Boundary Invariants

1. **No Ownership-for-GC Substitution:** Rust lifetimes and RAII cannot represent cyclic managed object graphs, finalization queues, weak references, or GC compaction. ForgeCLR manages its own heap and object layout.
2. **No `panic!`-for-CLR-Exception Substitution:** Rust panics represent unrecoverable logic/contract violations and MUST NEVER unwind across FFI boundaries or implement CIL `throw`/`catch`/`finally`.
3. **No Implicit Rust ABI Across Boundaries:** Rust's `extern "Rust"` layout and calling convention are unstable. Every boundary between Rust-native code, ForgeCLR, and Windows APIs uses explicit `extern "C"`, `extern "system"` (Win32/COM), or P/Invoke marshaling contracts.
4. **Windows Isolation Behind `platforms/`:** All Win32, COM, Direct2D, DirectWrite, DXGI, Windows Composition, virtual memory (`VirtualAlloc`/`VirtualProtect`), and SEH (`RtlAddFunctionTable`) calls live inside `platforms/` crates built on `windows-rs` (`0.101.x`).
5. **No Runtime-to-Desktop Coupling:** `runtime/` MUST NEVER depend on `desktop/`. ForgeCLR is a headless execution engine that can host CLI tools, services, or UI frameworks without linking graphics stacks.
6. **Strict Acyclic Workspace Graph:** No circular dependencies across workspace crates. See [`architecture/diagrams/crate-dependency-graph.md`](../architecture/diagrams/crate-dependency-graph.md).

## 2. Six-Layer Workspace Architecture

1. **`crates/` (Shared Core Foundations — 6 crates):** `forge-foundation`, `forge-config`, `forge-logging`, `forge-telemetry`, `forge-interop`, and `forge-security`. Shared contracts, configuration, diagnostics, security primitives, and explicit interop boundary types.
2. **`platforms/` (OS & Hardware Isolation — 2 crates):** `forge-win32` and `forge-windows`. Windows 11 x64 (`x86_64-pc-windows-msvc`) bindings and safe abstractions via `windows-rs` (`0.101.x`), including windowing, memory protection/executable pages, UI Automation, DWM, Direct2D/DirectWrite and SEH integration.
3. **`runtime/` (ForgeCLR — Managed Execution Plane — 13 crates):**
   - PE32/PE32+ & ECMA-335 CLI metadata reader (`BSJB`, tables, heaps, signatures)
   - Type system, assembly loader, and layout engine
   - CIL bytecode verifier and **correctness-reference interpreter** (Phases 0–6)
   - Managed heap and precise garbage collector
   - Minimal Base Class Library (BCL) & CoreLib intrinsics verified against `.NET 10 LTS`
   - **Custom Windows x64 JIT backend** (Phase 7+): custom SSA/CFG IR, custom x64 machine code emitter, precise GC stack maps, and Windows x64 SEH registration via `RtlAddFunctionTable` (per ADR-005; Cranelift is explicitly excluded)
4. **`frameworks/` (Rust-Native Application & Service Frameworks — 9 crates):** `forge-di`, `forge-hosting`, `forge-http`, `forge-web`, `forge-cache`, `forge-resilience`, `forge-data`, `forge-auth`, and `forge-openapi`. These are Rust-native DI, hosting, HTTP/web, cache, resilience, data, authentication, and OpenAPI components; they are not managed ASP.NET Core / EF Core implementations.
5. **`desktop/` (Custom Windows 11 Desktop UI Engine — 4 crates):**
   - Custom **Direct2D / DirectWrite** vector and text rendering pipeline
   - Custom **Fluent 2** design system, layout, input, accessibility, and Windows Composition integration over `windows-rs` (`0.101.x`)
   - Explicitly **does NOT** use WinUI 3 or `windows-reactor` (per ADR-004)
6. **`tools/` (CLI, Packaging, Differential Harness & Diagnostics — 10 Cargo crates including examples/tests/benchmarks):** The tools layer contains `forge-cli`, `forge-inspect`, `forge-pack`, and `forge-run`; the repository also has `forge-bench`, the `tests/differential` harness, and four native/UI/service examples. The workspace's 44 Cargo members are enumerated authoritatively in the root `Cargo.toml`.

## 3. ForgeCLR Execution Strategy (ADR-005)

```text
PE32+ Assembly (.dll/.exe)
  -> ECMA-335 Metadata Reader & Type Loader
  -> CIL Decoder & Verifier
  -> [Phases 0-6] Reference CIL Interpreter (exact ECMA-335 semantics, oracle-checked vs .NET 10 LTS)
  -> [Phase 7+]  Tiered Execution:
       Tier 0: Interpreter / fast baseline
       Tier 1: Custom IR -> Custom Windows x64 Baseline Emitter -> Precise GC Stack Maps + RtlAddFunctionTable SEH
       Tier 2: Multi-Pass SSA IR Optimizer -> Linear-Scan / Loop-Weighted Register Allocator -> Optimizing Windows x64 Emitter + UWOP_PUSH_NONVOL SEH
```

Starting interpreter-first decouples metadata loading, type layout, generics, exceptions, and GC correctness from x64 machine-code generation. Once L1–L2 semantics pass differential tests against `.NET 10 LTS`, the custom x64 JIT backend inherits a verified behavioral oracle and directly controls GC safepoints, write barriers, and Windows x64 unwind metadata.

## 4. Windows 11 Native & Desktop UI Strategy (ADR-004)

- All OS interaction goes through `platforms/` wrapping `windows-rs` (`0.101.x`).
- Graphics and text rendering target Direct2D, DirectWrite, DXGI swap chains, and Windows Composition directly.
- Avoiding WinUI 3 and `windows-reactor` eliminates XAML runtime packaging constraints, WinRT metadata activation fragility, and third-party Rust UI wrapper maintenance risk while granting deterministic frame scheduling and native Fluent 2 styling.

## 5. Current Implementation Footprint (baseline `260a60c`)

The current Cargo workspace contains **44 members**. The authoritative membership list is the `[workspace].members` array in the root `Cargo.toml`; do not maintain a second manually edited crate inventory here.

| Layer | Directory | Crate count | Current scope |
|---|---|---:|---|
| 1 | `crates/` | 6 | Foundation, config, logging, telemetry, interop, security |
| 2 | `platforms/` | 2 | Windows 11 Win32 boundary and safe Windows abstractions |
| 3 | `runtime/` | 13 | ForgeCLR PE/metadata/CIL, CTS, GC, EH, threading, CoreLib, reflection, interpreter, IR, JIT, runtime facade |
| 4 | `frameworks/` | 9 | Rust-native DI, hosting, HTTP/web, cache, resilience, data, auth, OpenAPI |
| 5 | `desktop/` | 4 | Custom Direct2D/DirectWrite Fluent 2 UI engine and accessibility |
| 6 | `tools/`, `benchmarks/`, `tests/`, `examples/` | 10 | CLI, inspection, packaging, execution, benchmark, differential harness, and examples |

### Compatibility boundary

A populated workspace is not equivalent to full platform or runtime compatibility. L1 and L2 contain verified but explicitly partial managed-runtime subsets; L3 is not started; full L4 compatibility is not achieved. Rust-native frameworks and desktop components do not count as managed CLR L3 compatibility. The canonical feature-by-feature evidence and unsupported areas are maintained in [`docs/COMPATIBILITY.md`](COMPATIBILITY.md).

### Source of truth

- Workspace membership and direct crate dependencies: root `Cargo.toml` and each member's `Cargo.toml`.
- Architectural invariants and accepted design constraints: `architecture/DECISIONS.md` and `AGENTS.md`.
- Verified managed-runtime feature coverage: `docs/COMPATIBILITY.md`.
- Current crate-level dependency visualization: [`architecture/diagrams/crate-dependency-graph.md`](../architecture/diagrams/crate-dependency-graph.md).

When this overview conflicts with Cargo manifests, manifests are authoritative for actual crate membership and direct dependencies.
