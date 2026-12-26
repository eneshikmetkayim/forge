# FORGE Roadmap

> **Last Updated:** 2026-12-26  
> **Completed Initial Vertical Slice:** `VS-001..VS-007` (Phases 0–4 Initial Prototype Complete)  
> **Verified .NET 10 LTS Compatibility:** L1 CLI = **Prototype Subset Verified** *(not full L1)*; L2–L4 = **0% (Not Started)**

This roadmap tracks both the **approved initial vertical slices (`VS-001..VS-007`)** from ADR-003 and the **13-phase development roadmap (Phases 0–12)**. Statuses reflect only verified, merged, or actively in-progress work backed by automated CI tests.

## 1. Initial Vertical Slices (`VS-001..VS-007`, Approved via ADR-003)

| Slice | Name | Target Layer(s) | Scope (Master Specification) | Status |
|---|---|---|---|---|
| **VS-001** | Workspace bootstrap | Root, `crates/forge-foundation`, `docs/`, `architecture/`, `specifications/` | Create the foundational workspace without implementing unrelated frameworks. | **Completed** |
| **VS-002** | Managed assembly inspection | `runtime/` (`forge-pe`, `forge-metadata`), `tools/forge-inspect` | Read a C# compiler-produced PE file, identify the CLI header and extract assembly metadata. | **Completed** |
| **VS-003** | CIL decoding | `runtime/forge-cil`, `tools/forge-inspect` | Decode a small verified subset of CIL instructions with structured errors. | **Completed** |
| **VS-004** | Interpreter prototype | `runtime/forge-interpreter`, `runtime/forge-clr` | Execute a minimal managed method and return a result. | **Completed** |
| **VS-005** | Managed console application | `runtime/forge-clr`, `tools/forge-run`, `examples/managed-hello` | Execute a minimal application produced by Microsoft's .NET SDK without loading Microsoft's CLR. | **Completed** |
| **VS-006** | Windows native application | `platforms/` (`forge-win32`, `forge-windows`), `examples/native-window` | Create a Rust-native Windows 11 application using the selected Windows API backend (`windows-rs` + Win32/Direct2D per ADR-004). | **Completed** |
| **VS-007** | Differential test | `tests/differential` (`forge-differential`) | Execute equivalent test logic in Microsoft .NET (`.NET 10 LTS`) and ForgeCLR and compare observable behavior. | **Completed** |

## 2. Development Roadmap (Phases 0–12)

| Phase | Title | Focus & Vertical Slice Mapping | Status |
|---|---|---|---|
| **Phase 0** | Architecture Validation and Research | ADRs 001–005, risk register, 6-layer crate dependency DAG, runtime/platform/interop specification baselines, and honest compatibility matrix. | **Completed** |
| **Phase 1** | Repository Foundation | `VS-001`: Cargo workspace, pinned Rust `1.100.0` toolchain, strict lints, Windows CI, dual MIT/Apache-2.0 licenses, and `crates/forge-foundation`. | **Completed** |
| **Phase 2** | Windows Native Foundation | `VS-006`: Isolated `platforms/` layer on `windows-rs` (`0.101.x`) for Win32, COM, Direct2D, DirectWrite, DXGI, and Windows Composition (ADR-004). | **Initial Prototype Complete (`VS-006`)** |
| **Phase 3** | CLR Parsing and Metadata | `VS-002..VS-003`: PE32/PE32+ & CLI header inspection, ECMA-335 metadata tables/heaps, signature decoding, and verified CIL instruction decoding with structured errors. | **Initial Prototype Complete (`VS-002`/`VS-003`)** |
| **Phase 4** | Initial Managed Execution | `VS-004..VS-005`, `VS-007`: Correctness-first CIL interpreter prototype, running a minimal `.NET` SDK-produced managed console application without Microsoft's CLR, and `.NET 10 LTS` differential testing. | **Initial Prototype Complete (`VS-004`/`VS-005`/`VS-007`)** |
| **Phase 5** | Core Runtime and GC | Managed object model, value types, generics, interfaces, ECMA-335 structured exception handling (interpreter), precise garbage collector, and finalization. | Not Started |
| **Phase 6** | Core Library Compatibility | L1/L2 Base Class Library compatibility verified against `.NET 10 LTS`, managed threading, `async`/`await`, `Span<T>`, and explicit P/Invoke boundaries. | Not Started |
| **Phase 7** | Native JIT (Custom Windows x64 JIT per ADR-005) | Custom SSA/CFG IR, custom Windows x64 machine code emitter, W^X executable page management via `platforms/`, precise GC stack maps, and Windows x64 SEH via `RtlAddFunctionTable` (no Cranelift). | Not Started |
| **Phase 8** | Rust Native Application Framework | Rust-native async/service frameworks (`frameworks/`) built on `tokio`, `hyper`, `tower`, `serde`, and `opentelemetry` over `crates/` and `platforms/`. | Not Started |
| **Phase 9** | Fluent Desktop Framework (Custom Direct2D/DirectWrite Fluent 2 engine per ADR-004) | Custom Direct2D/DirectWrite rendering pipeline, Windows Composition integration, Fluent 2 design system, layout, input, and accessibility (no WinUI 3, no `windows-reactor`). | Not Started |
| **Phase 10** | Unified SDK and CLI | End-to-end FORGE developer CLI, project tooling, diagnostics, and unified Rust-native + ForgeCLR hosting workflows (`tools/`). | Not Started |
| **Phase 11** | Advanced Compatibility | L3/L4 compatibility expansion: ecosystem framework workloads, COM ABI interop, reflection/dynamic code, diagnostics, SIMD, and fuzzing/security hardening. | Not Started |
| **Phase 12** | Production Maturity | Tiered JIT optimization, startup/memory performance tuning, security audits across all `unsafe` boundaries, verified compatibility publication, and release readiness. | Not Started |
