# FORGE Roadmap

> **Last Updated:** 2026-12-26  
> **Active Vertical Slice:** `VS-001` (Phase 0 / Phase 1 Bootstrap)  
> **Verified .NET 10 LTS Compatibility:** 0% across L1–L4

This roadmap tracks both the **13-phase long-term program (Phases 0–12)** and the **approved initial vertical slices (`VS-001..VS-007`)** from ADR-003. Statuses reflect only verified, merged, or actively in-progress work.

## 1. Initial Vertical Slices (`VS-001..VS-007`, Approved via ADR-003)

The first milestone sequence establishes an end-to-end verifiable pipeline from repository bootstrap to executing real C# / `.NET 10 LTS`-compiled assemblies through the ForgeCLR interpreter with automated differential testing against `.NET 10 LTS`.

| Slice | Name | Target Layer(s) | Scope & Exit Criteria | Status |
|---|---|---|---|---|
| **VS-001** | Workspace Bootstrap, `forge-foundation`, & Mandatory Phase 0/1 Docs | Root, `crates/forge-foundation`, `docs/`, `architecture/`, `specifications/` | Cargo workspace, pinned Rust `1.100.0`, dual MIT/Apache-2.0 licenses, CI on `windows-latest`, ADRs 001–005, honest specs, tested `forge-foundation` crate. | **In Progress** |
| **VS-002** | PE32/PE32+ & ECMA-335 Metadata Reader | `runtime/` | Parse real `.NET 10 LTS` assemblies (DOS/PE/CLI headers, `BSJB` metadata root, `#~`/`#-` tables, `#Strings`/`#Blob`/`#GUID`/`#US` heaps) with zero panics on malformed inputs. | Not Started |
| **VS-003** | Type System, Signatures & Assembly Loader | `runtime/` | Resolve TypeDef/TypeRef/MethodDef/Field/MemberRef tables, decode ECMA-335 II.23.2 signatures, compute primitive and struct field layouts. | Not Started |
| **VS-004** | CIL Bytecode Decoder & Core Stack Interpreter | `runtime/` | Decode core CIL opcodes, evaluation stack, locals, arguments, branches, arithmetic, calls; execute integer/control-flow methods end-to-end. | Not Started |
| **VS-005** | Minimal Managed Heap, Strings & CoreLib Intrinsics | `runtime/` | Managed object allocation, arrays, strings, `Console.WriteLine` host bridge, basic reference-type dispatch (`newobj`, `ldfld`, `stfld`, `callvirt`). | Not Started |
| **VS-006** | Managed Exception Handling (`try`/`catch`/`finally`) | `runtime/` | Parse CIL exception clauses (tiny/fat), execute two-pass ECMA-335 exception dispatch without Rust `panic!` unwinding. | Not Started |
| **VS-007** | Automated `.NET 10 LTS` Differential Test Harness & CLI Runner | `tools/` | Compile C# test corpus with `.NET 10 LTS` SDK, execute identically on `dotnet` and ForgeCLR CLI, assert identical stdout/stderr/exit codes in CI. | Not Started |

## 2. Long-Term Program Phases (Phases 0–12)

| Phase | Title | Focus | Status |
|---|---|---|---|
| **Phase 0** | Architecture, Governance & Specifications | ADRs 001–005, risk register, crate dependency DAG, runtime/platform/interop spec baselines, honest compatibility matrix. | **In Progress (`VS-001`)** |
| **Phase 1** | Repository Foundation & `forge-foundation` | Cargo workspace, Rust `1.100.0` toolchain pin, strict lints, Windows CI, `forge-foundation` errors & contracts. | **In Progress (`VS-001`)** |
| **Phase 2** | Metadata, Type System & Core CIL Interpreter | `VS-002..VS-004`: PE/ECMA-335 metadata reader, signature decoder, assembly loader, stack-based CIL interpreter. | Not Started |
| **Phase 3** | Managed Object Model, Exceptions & Differential Harness | `VS-005..VS-007`: Managed heap, strings/arrays, virtual dispatch, ECMA-335 exceptions, `.NET 10 LTS` differential harness. | Not Started |
| **Phase 4** | Generics, Interfaces, Delegates & Value-Type Semantics | Reified generics, variance, interface dispatch tables, boxing/unboxing, delegates, `Span<T>` / `ref` structs. | Not Started |
| **Phase 5** | Precise Garbage Collector & Finalization | Stop-the-world precise mark-sweep/generational GC, write barriers, GC handles, weak references, finalizer queue. | Not Started |
| **Phase 6** | L1/L2 BCL Coverage, Threading, `async`/`await` & P/Invoke | Managed threading primitives, task/state-machine support, explicit P/Invoke & COM interop boundaries, L1–L2 differential suite. | Not Started |
| **Phase 7** | Custom Windows x64 JIT Compiler (ADR-005) | Custom SSA IR, custom x64 machine code emitter, executable page management via `platforms/`, precise GC stack maps, `RtlAddFunctionTable` SEH. | Not Started |
| **Phase 8** | Windows 11 Native Platform & Rust Frameworks | `platforms/` Win32/COM/DXGI/Direct2D/DirectWrite/Composition crates (`windows-rs 0.101.x`) and Rust-native `frameworks/` (`tokio`/`hyper`/`tower`/`opentelemetry`). | Not Started |
| **Phase 9** | Custom Direct2D / DirectWrite Fluent 2 Desktop UI Engine (ADR-004) | Scene graph, layout engine, DirectWrite text shaping, Direct2D/Composition renderer, Fluent 2 controls, input & accessibility (no WinUI 3, no `windows-reactor`). | Not Started |
| **Phase 10** | L3 Framework Compatibility & Managed/Native Host Integration | Higher-level .NET library compatibility (collections, I/O, JSON, HTTP host bridges), managed-to-native C/COM interop ergonomics. | Not Started |
| **Phase 11** | Diagnostics, Profiling, Fuzzing & Security Hardening | Metadata/CIL fuzzers, JIT/GC stress tests, ETW/OpenTelemetry integration, memory-safety audits across all `unsafe` boundaries. | Not Started |
| **Phase 12** | Performance Tuning, Packaging & Release Readiness | Tiered JIT optimizations, startup latency & memory footprint tuning, verified compatibility publication, release engineering. | Not Started |
