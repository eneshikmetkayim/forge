# FORGE Architecture

> **Status:** Phase 0 / Phase 1 Architectural Baseline (`VS-001`).  
> Only `crates/forge-foundation` exists in the workspace today; higher layers described below are architectural contracts to be implemented in subsequent vertical slices.

## 1. Dual Execution Plane Model

FORGE strictly separates two execution environments:

| Execution Plane | Workspace Directories | Memory Model | Error / Exception Model | Execution Engine |
|---|---|---|---|---|
| **Rust-Native Plane** | `crates/`, `platforms/`, `frameworks/`, `desktop/`, `tools/` | Rust ownership, borrowing, RAII, explicit arena/allocator control | `Result<T, ForgeError>` (structured domain errors; no panic-driven control flow) | Ahead-of-time compiled Rust (`x86_64-pc-windows-msvc`) |
| **Managed CLR Plane (ForgeCLR)** | `runtime/` | Managed GC heap with precise root scanning & object headers (Phases 4–6+) | ECMA-335 structured exception handling (`try`/`catch`/`finally`/`fault` + Windows x64 SEH in JIT) | Interpreter-first (Phases 0–6), then custom Windows x64 JIT (Phase 7+) |

### Non-Negotiable Boundary Invariants

1. **No Ownership-for-GC Substitution:** Rust lifetimes and RAII cannot represent cyclic managed object graphs, finalization queues, weak references, or GC compaction. ForgeCLR manages its own heap and object layout.
2. **No `panic!`-for-CLR-Exception Substitution:** Rust panics represent unrecoverable logic/contract violations and MUST NEVER unwind across FFI boundaries or implement CIL `throw`/`catch`/`finally`.
3. **No Implicit Rust ABI Across Boundaries:** Rust's `extern "Rust"` layout and calling convention are unstable. Every boundary between Rust-native code, ForgeCLR, and Windows APIs uses explicit `extern "C"`, `extern "system"` (Win32/COM), or P/Invoke marshaling contracts.
4. **Windows Isolation Behind `platforms/`:** All Win32, COM, Direct2D, DirectWrite, DXGI, Windows Composition, virtual memory (`VirtualAlloc`/`VirtualProtect`), and SEH (`RtlAddFunctionTable`) calls live inside `platforms/` crates built on `windows-rs` (`0.101.x`).
5. **No Runtime-to-Desktop Coupling:** `runtime/` MUST NEVER depend on `desktop/`. ForgeCLR is a headless execution engine that can host CLI tools, services, or UI frameworks without linking graphics stacks.
6. **Strict Acyclic Workspace Graph:** No circular dependencies across workspace crates. See [`architecture/diagrams/crate-dependency-graph.md`](../architecture/diagrams/crate-dependency-graph.md).

## 2. Six-Layer Workspace Architecture

1. **`crates/` (Shared Core Foundations):** Pure, `#![forbid(unsafe_code)]` foundational libraries independent of OS APIs and CLR execution. Currently contains only `crates/forge-foundation`.
2. **`platforms/` (OS & Hardware Isolation):** Windows 11 x64 (`x86_64-pc-windows-msvc`) abstractions via `windows-rs` (`0.101.x`): memory protection/executable pages, threading/synchronization, process/console I/O, SEH registration, Direct2D/DirectWrite/DXGI/Composition surfaces.
3. **`runtime/` (ForgeCLR — Managed Execution Plane):**
   - PE32/PE32+ & ECMA-335 CLI metadata reader (`BSJB`, tables, heaps, signatures)
   - Type system, assembly loader, and layout engine
   - CIL bytecode verifier and **correctness-reference interpreter** (Phases 0–6)
   - Managed heap and precise garbage collector
   - Minimal Base Class Library (BCL) & CoreLib intrinsics verified against `.NET 10 LTS`
   - **Custom Windows x64 JIT backend** (Phase 7+): custom SSA/CFG IR, custom x64 machine code emitter, precise GC stack maps, and Windows x64 SEH registration via `RtlAddFunctionTable` (per ADR-005; Cranelift is explicitly excluded)
4. **`frameworks/` (Rust-Native Application & Service Frameworks):** Async networking/HTTP (`tokio`, `hyper`, `tower`), structured telemetry (`opentelemetry`), and host bridges built on `crates/` and `platforms/`.
5. **`desktop/` (Custom Windows 11 Desktop UI Engine — Phase 9+):**
   - Custom **Direct2D / DirectWrite** vector and text rendering pipeline
   - Custom **Fluent 2** design system, layout, input, accessibility, and Windows Composition integration over `windows-rs` (`0.101.x`)
   - Explicitly **does NOT** use WinUI 3 or `windows-reactor` (per ADR-004)
6. **`tools/` (CLI, Differential Harness, Diagnostics):** Command-line runners, `.NET 10 LTS` differential test harness, metadata inspectors, and benchmark/profiler utilities.

## 3. ForgeCLR Execution Strategy (ADR-005)

```text
PE32+ Assembly (.dll/.exe)
  -> ECMA-335 Metadata Reader & Type Loader
  -> CIL Decoder & Verifier
  -> [Phases 0-6] Reference CIL Interpreter (exact ECMA-335 semantics, oracle-checked vs .NET 10 LTS)
  -> [Phase 7+]  Tiered Execution:
       Tier 0: Interpreter / fast baseline
       Tier 1: Custom IR -> Custom Windows x64 Emitter -> Precise GC Stack Maps + RtlAddFunctionTable SEH
```

Starting interpreter-first decouples metadata loading, type layout, generics, exceptions, and GC correctness from x64 machine-code generation. Once L1–L2 semantics pass differential tests against `.NET 10 LTS`, the custom x64 JIT backend inherits a verified behavioral oracle and directly controls GC safepoints, write barriers, and Windows x64 unwind metadata.

## 4. Windows 11 Native & Desktop UI Strategy (ADR-004)

- All OS interaction goes through `platforms/` wrapping `windows-rs` (`0.101.x`).
- Graphics and text rendering target Direct2D, DirectWrite, DXGI swap chains, and Windows Composition directly.
- Avoiding WinUI 3 and `windows-reactor` eliminates XAML runtime packaging constraints, WinRT metadata activation fragility, and third-party Rust UI wrapper maintenance risk while granting deterministic frame scheduling and native Fluent 2 styling.

## 5. Current Implementation Footprint (`VS-001`)

Currently implemented in the workspace:
- `crates/forge-foundation`: structured error taxonomy (`ForgeError`, `ErrorDomain`, `ErrorCode`, `Result<T>`) and architectural contracts (`ExecutionPlane`, `CompatibilityLevel`, `PlatformTarget`, `WorkspaceInfo`).

All other layers (`platforms/`, `runtime/`, `frameworks/`, `desktop/`, `tools/`) are intentionally absent until their respective vertical slices begin.
