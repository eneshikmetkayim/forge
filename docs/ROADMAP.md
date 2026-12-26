# FORGE Roadmap

> **Last Updated:** 2026-12-26  
> **Completed Vertical Slices & Phases:** `VS-001..VS-007`, **Phase 5A**, **Phase 5B**, **Phase 6A**, **Phase 7A**, **Phase 7B**, **Phase 8A**, **Phase 8B**, **Phase 9A**, and **Phase 9B** Verified  
> **Verified .NET 10 LTS Compatibility:** L1 CLI = **Substantial Core Subset Verified** *(not full L1)*; L2 Modern .NET = **Early CoreLib Subset Verified** *(not full L2)*; L3 = **0% (Not Started)**; L4 = **Early Native x64 Tiered JIT Subset Verified** *(not full L4)*

This roadmap tracks both the **approved initial vertical slices (`VS-001..VS-007`)** from ADR-003 and the **13-phase development roadmap (Phases 0–12)**. Statuses reflect only verified, merged, or actively in-progress work backed by automated CI tests.

## 1. Initial Vertical Slices (`VS-001..VS-007`, Approved via ADR-003)

| Slice | Name | Target Layer(s) | Scope (Master Specification) | Status |
|---|---|---|---|---|
| **VS-001** | Workspace bootstrap | Root, `crates/forge-foundation`, `docs/`, `architecture/`, `specifications/` | Create the foundational workspace without implementing unrelated frameworks. | **Completed** |
| **VS-002** | Managed assembly inspection | `runtime/` (`forge-pe`, `forge-metadata`), `tools/forge-inspect` | Read a C# compiler-produced PE file, identify the CLI header and extract assembly metadata. | **Completed** |
| **VS-003** | CIL decoding | `runtime/forge-cil`, `tools/forge-inspect` | Decode a verified subset of CIL instructions with structured errors. | **Completed** |
| **VS-004** | Interpreter prototype | `runtime/forge-interpreter`, `runtime/forge-clr` | Execute a managed method and return a result. | **Completed** |
| **VS-005** | Managed console application | `runtime/forge-clr`, `tools/forge-run`, `examples/managed-hello` | Execute an application produced by Microsoft's .NET SDK without loading Microsoft's CLR. | **Completed** |
| **VS-006** | Windows native application | `platforms/` (`forge-win32`, `forge-windows`), `examples/native-window` | Create a Rust-native Windows 11 application using the selected Windows API backend (`windows-rs` + Win32/Direct2D per ADR-004). | **Completed** |
| **VS-007** | Differential test | `tests/differential` (`forge-differential`) | Execute equivalent test logic in Microsoft .NET (`.NET 10 LTS`) and ForgeCLR and compare observable behavior. | **Completed** |

## 2. Development Roadmap (Phases 0–12)

| Phase | Title | Focus & Vertical Slice Mapping | Status |
|---|---|---|---|
| **Phase 0** | Architecture Validation and Research | ADRs 001–005, risk register, 6-layer crate dependency DAG, runtime/platform/interop specification baselines, and honest compatibility matrix. | **Completed** |
| **Phase 1** | Repository Foundation | `VS-001`: Cargo workspace, pinned Rust `1.100.0` toolchain, strict lints, Windows CI, dual MIT/Apache-2.0 licenses, and `crates/forge-foundation`. | **Completed** |
| **Phase 2** | Windows Native Foundation | `VS-006`: Isolated `platforms/` layer on `windows-rs` (`0.101.x`) for Win32, COM, Direct2D, DirectWrite, DXGI, clipboard/input, W^X executable memory, `RtlAddFunctionTable` SEH, and UIA boundaries (ADR-004, ADR-005). | **Completed (Core Win11 Plane)** |
| **Phase 3** | CLR Parsing and Metadata | `VS-002..VS-003`: PE32/PE32+ & CLI header inspection, ECMA-335 metadata tables/heaps (including `InterfaceImpl`, `TypeSpec`, `GenericParam`, `MethodSpec`), signature decoding, EH sections, and CIL instruction decoding. | **Completed (Core Subset)** |
| **Phase 4** | Initial Managed Execution | `VS-004..VS-005`, `VS-007`: Correctness-first CIL interpreter, running `.NET 10` SDK-produced managed console applications without Microsoft's CLR, and automated `.NET 10 LTS` differential testing. | **Completed** |
| **Phase 5** | Core Runtime and GC | **5A (Completed):** `forge-gc` precise non-moving mark-sweep GC, `forge-cts` object layout/VTables/statics/`.cctor`, 1D arrays, `callvirt`, `isinst`/`castclass`. **5B (Completed):** `forge-eh` two-pass managed EH (`try`/`catch`/`finally`/`fault`/`rethrow`), boxing/unboxing, delegates (`ldftn`/`ldvirtftn`), and closed generic classes/methods. Remaining for later increments: custom user `struct` value types, floating-point, finalization, EH `filter` clauses. | **Phase 5A & 5B Completed** |
| **Phase 6** | Core Library Compatibility | **6A (Completed):** `InterfaceImpl` metadata & polymorphic interface dispatch, `forge-threading` (`MonitorTable` re-entrant `lock`), `forge-corelib` (`String`, `StringBuilder`, `List<T>`, `Monitor`, `Math`, `Environment`, `Console`, `Object`), and 21 `.NET 10 LTS` differential suites. **6B+ (Not Started):** OS thread scheduler, `Task`/`async`/`await`, `Span<T>`, `System.IO`, `System.Net`, and explicit P/Invoke boundaries. | **Phase 6A Completed (6B+ Remaining)** |
| **Phase 7** | Native JIT (Custom Windows x64 JIT per ADR-005) | **7A (Completed):** Clean-room `forge-ir` SSA/CFG IR, custom Windows x64 baseline JIT (`forge-jit`, zero Cranelift), strict W^X (`PAGE_READWRITE -> PAGE_EXECUTE_READ`), PE32+ `UNWIND_INFO` registered via `RtlAddFunctionTable`, precise `GcStackMap` tables, and 3-way `.NET 10` differential parity. **7B (Completed):** Tiered Tier 0 -> Tier 1 hot-method promotion (`ExecutionMode::TieredJit`, `TieredConfig`, `JitCodeCache`, `TieredStats`), audited `extern "win64"` `JitHelperTable` & `JitRuntimeContext`, static field helpers (`LoadStatic*`/`StoreStatic*`) with `.cctor` pre-init, and live JIT-to-GC `SafepointPoll` root preservation & cyclic garbage reclamation verified by 7 3-way `.NET 10` differential tests. Remaining for later phases: JIT heap allocation/write barriers, JIT-to-managed EH unwinding, and Tier 2 optimizing JIT. | **Phase 7A & 7B Completed** |
| **Phase 8** | Rust Native Application Framework | **8A (Completed):** `forge-config`, `forge-logging`, `forge-di`, `forge-hosting`, and `examples/native-service`. **8B (Completed):** `forge-telemetry` (OpenTelemetry traces & metrics), `forge-http`, `forge-web`, and `examples/native-web` built on `tokio`, `hyper`, `tower`, `serde`, and `opentelemetry`. | **Phase 8A & 8B Completed** |
| **Phase 9** | Fluent Desktop Framework (Custom Direct2D/DirectWrite Fluent 2 engine per ADR-004) | **9A (Completed):** `forge-ui-core`, `forge-ui-fluent`, `forge-ui-d2d` custom Direct2D/DirectWrite rendering & Fluent 2 tokens, `examples/fluent-gallery`. **9B (Completed):** Interactive Fluent 2 controls, Win32 clipboard/input, and `forge-ui-accessibility` Windows UIA integration (no WinUI 3, no `windows-reactor`). | **Phase 9A & 9B Completed** |
| **Phase 10** | Unified SDK and CLI | End-to-end FORGE developer CLI (`tools/forge-cli`), project tooling, diagnostics, and unified Rust-native + ForgeCLR hosting workflows (`tools/`). | In Progress *(Parallel Track)* |
| **Phase 11** | Advanced Compatibility | L3/L4 compatibility expansion: JIT heap allocation/write barriers, JIT-to-managed EH unwinding, ecosystem framework workloads (`System.IO`/`System.Net`/`Task`), COM ABI interop, reflection/dynamic code, diagnostics, SIMD, and fuzzing/security hardening. | Not Started |
| **Phase 12** | Production Maturity | Tier 2 optimizing JIT, startup/memory performance tuning, security audits across all `unsafe` boundaries, verified compatibility publication, and release readiness. | Not Started |
