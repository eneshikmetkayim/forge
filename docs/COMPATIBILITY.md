# FORGE Compatibility Matrix (vs. `.NET 10 LTS` / ECMA-335 6th Edition)

> **Last Verified:** 2026-12-26 (`VS-001` Workspace Bootstrap)  
> **Reference Runtime:** `.NET 10 LTS` (normative specification: **ECMA-335 6th Edition**)  
> **Overall Verified Compatibility (L1–L4):** **0% (Not Yet Started)**

## Reporting Policy

1. Percentages in this document MUST represent **automated differential test pass rates** executed against `.NET 10 LTS` in CI.
2. Unimplemented features MUST be reported as `0%` / `Not Started` / `Unsupported`.
3. Passing unit tests on internal structures (such as `forge-foundation` contracts) do **not** count toward `.NET 10 LTS` runtime compatibility.

## Summary Matrix

| Level | Contract Enum | Scope Description | Verified Coverage | Status | Target Phase(s) |
|---|---|---|---:|---|---|
| **L1** | `CompatibilityLevel::L1Cli` | Core ECMA-335 CLI: PE32+ metadata inspection, CIL decoding, interpreter execution, minimal managed console apps, basic objects & exceptions | **0%** | Not Started | Phases 3–5 (`VS-002..VS-005`, `VS-007`) |
| **L2** | `CompatibilityLevel::L2ModernDotNet` | Modern `.NET 10 LTS` runtime semantics: reified generics, interfaces, delegates, precise GC, core BCL compatibility, threading, `async`/`await`, `Span<T>`, P/Invoke | **0%** | Not Started | Phases 5–6 |
| **L3** | `CompatibilityLevel::L3Framework` | Ecosystem framework workloads: `System.Collections.Generic`, `System.IO`, `System.Text.Json`, networking/HTTP, dependency injection & hosting patterns | **0%** | Not Started | Phases 6, 10–11 |
| **L4** | `CompatibilityLevel::L4Advanced` | Advanced runtime features: reflection emit / dynamic methods, COM interop, native x64 tiered JIT parity, diagnostics/EventPipe, SIMD/hardware intrinsics | **0%** | Not Started | Phases 7, 11–12 |

## Subsystem Breakdown (Current Verified State)

| Subsystem | Normative Reference | Verified State | Target Slice / Phase |
|---|---|---|---|
| Managed Assembly Inspection (PE32/PE32+, CLI Header, Metadata Tables/Heaps) | ECMA-335 II.22–II.25 | **Not Started (0%)** | `VS-002` (Phase 3) |
| CIL Instruction Decoding & Structured Errors | ECMA-335 III | **Not Started (0%)** | `VS-003` (Phase 3) |
| Reference Interpreter Prototype | ECMA-335 I.12, III | **Not Started (0%)** | `VS-004` (Phase 4) |
| Managed Console Application Execution (`.NET` SDK assembly without Microsoft CLR) | ECMA-335 / `.NET 10 LTS` | **Not Started (0%)** | `VS-005` (Phase 4) |
| `.NET 10 LTS` Differential Test Harness | ADR-003 | **Not Started (0%)** | `VS-007` (Phase 4) |
| Core Runtime, Managed Heap, Exceptions, Generics & Precise GC | ECMA-335 I.8, I.12.4.2 | **Not Started (0%)** | Phase 5 |
| Core Library Compatibility (L1/L2 BCL, Threading, `async`/`await`, P/Invoke) | `.NET 10 LTS` / ECMA-335 II.15.5 | **Not Started (0%)** | Phase 6 |
| Custom Windows x64 JIT & `RtlAddFunctionTable` SEH | ADR-005 | **Not Started (0%)** | Phase 7 |
| Advanced Compatibility (COM ABI Interop, Reflection Emit, Diagnostics, SIMD) | `.NET 10 LTS` / ECMA-335 | **Not Started (0%)** | Phase 11 |

## Explicitly Unsupported / Out of Scope Areas

The following are **not supported** and are explicitly outside the current FORGE roadmap unless approved by a future ADR:

- Legacy **.NET Framework 1.x–4.x** (mscorlib 4.0 full framework, AppDomains, Code Access Security, .NET Remoting).
- **WinForms**, **WPF**, and **WinUI 3 / XAML** desktop UI frameworks (replaced by FORGE's custom Direct2D / DirectWrite Fluent 2 engine per ADR-004).
- **Mixed-mode C++/CLI** assemblies.
- **32-bit x86** or non-Windows x64 native JIT targets during initial phases.
- **Unverified claims** of binary compatibility with arbitrary NuGet packages before L3 differential gates pass.
