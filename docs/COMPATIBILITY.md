# FORGE Compatibility Matrix (vs. `.NET 10 LTS` / ECMA-335 6th Edition)

> **Last Verified:** 2026-12-26 (`VS-001` Bootstrap)  
> **Reference Runtime:** `.NET 10 LTS` (normative specification: **ECMA-335 6th Edition**)  
> **Overall Verified Compatibility (L1–L4):** **0% (Not Yet Started)**

## Reporting Policy

1. Percentages in this document MUST represent **automated differential test pass rates** executed against `.NET 10 LTS` in CI.
2. Unimplemented features MUST be reported as `0%` / `Not Started` / `Unsupported`.
3. Passing unit tests on internal structures (such as `forge-foundation` contracts) do **not** count toward `.NET 10 LTS` runtime compatibility.

## Summary Matrix

| Level | Contract Enum | Scope Description | Verified Coverage | Status | Target Phase(s) |
|---|---|---|---:|---|---|
| **L1** | `CompatibilityLevel::L1Cli` | Core ECMA-335 CLI: PE32+ metadata, primitives, structs, classes, arrays, strings, core CIL opcodes, methods, exceptions, basic console I/O | **0%** | Not Started | Phases 2–3 (`VS-002..VS-007`) |
| **L2** | `CompatibilityLevel::L2ModernDotNet` | Modern `.NET 10 LTS` runtime semantics: reified generics, interfaces, delegates, precise GC, threading, `async`/`await` state machines, `Span<T>`/`byref`, core BCL, P/Invoke | **0%** | Not Started | Phases 4–6 |
| **L3** | `CompatibilityLevel::L3Framework` | Ecosystem framework workloads: `System.Collections.Generic`, `System.IO`, `System.Text.Json`, networking/HTTP, dependency injection & hosting patterns | **0%** | Not Started | Phases 8–10 |
| **L4** | `CompatibilityLevel::L4Advanced` | Advanced runtime features: reflection emit / dynamic methods, COM interop, native x64 tiered JIT parity, diagnostics/EventPipe, SIMD/hardware intrinsics | **0%** | Not Started | Phases 7, 10–12 |

## Subsystem Breakdown (Current Verified State)

| Subsystem | Normative Reference | Verified State | Notes |
|---|---|---|---|
| PE32/PE32+ & CLI Header Parser | ECMA-335 II.25 | **Not Started (0%)** | Scheduled for `VS-002` |
| Metadata Tables & Heaps (`#~`, `#Strings`, `#Blob`, `#GUID`, `#US`) | ECMA-335 II.22–II.24 | **Not Started (0%)** | Scheduled for `VS-002` |
| Type Loader & Signature Decoder | ECMA-335 II.23.2 | **Not Started (0%)** | Scheduled for `VS-003` |
| CIL Decoder & Reference Interpreter | ECMA-335 III | **Not Started (0%)** | Scheduled for `VS-004` |
| Managed Heap, Strings & Object Dispatch | ECMA-335 I.8, III.4 | **Not Started (0%)** | Scheduled for `VS-005` |
| Structured Exception Handling (Interpreter) | ECMA-335 I.12.4.2 | **Not Started (0%)** | Scheduled for `VS-006` |
| `.NET 10 LTS` Differential Harness | ADR-003 | **Not Started (0%)** | Scheduled for `VS-007` |
| Generics, Interfaces & Delegates | ECMA-335 I.8, II.9 | **Not Started (0%)** | Scheduled for Phase 4 |
| Precise Garbage Collector | ForgeCLR Spec | **Not Started (0%)** | Scheduled for Phase 5 |
| Custom Windows x64 JIT & `RtlAddFunctionTable` SEH | ADR-005 | **Not Started (0%)** | Scheduled for Phase 7 |
| P/Invoke & COM ABI Interop | ECMA-335 II.15.5 | **Not Started (0%)** | Scheduled for Phase 6 / 10 |

## Explicitly Unsupported / Out of Scope Areas

The following are **not supported** and are explicitly outside the current FORGE roadmap unless approved by a future ADR:

- Legacy **.NET Framework 1.x–4.x** (mscorlib 4.0 full framework, AppDomains, Code Access Security, .NET Remoting).
- **WinForms**, **WPF**, and **WinUI 3 / XAML** desktop UI frameworks (replaced by FORGE's custom Direct2D / DirectWrite Fluent 2 engine per ADR-004).
- **Mixed-mode C++/CLI** assemblies.
- **32-bit x86** or non-Windows x64 native JIT targets during initial phases.
- **Unverified claims** of binary compatibility with arbitrary NuGet packages before L3 differential gates pass.
