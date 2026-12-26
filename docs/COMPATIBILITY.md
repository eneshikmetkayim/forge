# FORGE Compatibility Matrix (vs. `.NET 10 LTS` / ECMA-335 6th Edition)

> **Last Verified:** 2026-12-26 (`VS-001..VS-007` Initial Vertical Slice Complete)  
> **Reference Runtime:** Microsoft `.NET 10 LTS` SDK (`10.0.405`, normative specification: **ECMA-335 6th Edition**)  
> **Overall Verified Compatibility:** **L1 CLI = Prototype Subset Verified (NOT full L1)** | **L2 / L3 / L4 = 0% (Not Started)**

## Reporting Policy

1. Compatibility claims in this document MUST represent **automated test and differential verification results** executed against Microsoft `.NET 10 LTS` in CI.
2. Passing prototype subset differential tests MUST NEVER be overstated as full L1–L4 compatibility; unimplemented features remain explicitly reported as `0%` / `Not Started` / `Unsupported`.
3. Passing unit tests on internal structures (such as `forge-foundation` contracts) do **not** count toward `.NET 10 LTS` runtime compatibility.

## Summary Matrix

| Level | Contract Enum | Scope Description | Verified Coverage | Status | Target Phase(s) |
|---|---|---|---:|---|---|
| **L1** | `CompatibilityLevel::L1Cli` | Core ECMA-335 CLI: PE32+ metadata inspection, CIL decoding, interpreter execution, minimal managed console apps, basic objects & exceptions | **Prototype Subset Verified** *(not full L1)* | Initial Vertical Slice Verified (`VS-002..VS-005`, `VS-007`) | Phases 3–5 |
| **L2** | `CompatibilityLevel::L2ModernDotNet` | Modern `.NET 10 LTS` runtime semantics: reified generics, interfaces, delegates, precise GC, core BCL compatibility, threading, `async`/`await`, `Span<T>`, P/Invoke | **0%** | Not Started | Phases 5–6 |
| **L3** | `CompatibilityLevel::L3Framework` | Ecosystem framework workloads: `System.Collections.Generic`, `System.IO`, `System.Text.Json`, networking/HTTP, dependency injection & hosting patterns | **0%** | Not Started | Phases 6, 10–11 |
| **L4** | `CompatibilityLevel::L4Advanced` | Advanced runtime features: reflection emit / dynamic methods, COM interop, native x64 tiered JIT parity, diagnostics/EventPipe, SIMD/hardware intrinsics | **0%** | Not Started | Phases 7, 11–12 |

## Subsystem Breakdown (Current Verified State)

| Subsystem | Normative Reference | Verified State | Evidence / Automated Tests |
|---|---|---|---|
| Managed Assembly Inspection (PE32/PE32+, CLI Header, Metadata Tables/Heaps) | ECMA-335 II.22–II.25 | **Prototype Subset Verified** (`VS-002`) | `runtime/forge-pe`, `runtime/forge-metadata`, `tools/forge-inspect/tests/dotnet10_integration.rs` |
| CIL Instruction Decoding & Structured Errors | ECMA-335 III | **Prototype Subset Verified** (`VS-003`) | `runtime/forge-cil`, `tools/forge-inspect/tests/dotnet10_integration.rs` |
| Reference Interpreter Prototype | ECMA-335 I.12, III | **Prototype Subset Verified** (`VS-004`) | `runtime/forge-interpreter`, `runtime/forge-clr/tests/vs004_vs005_integration.rs` |
| Managed Console Application Execution (`.NET 10` SDK assembly without Microsoft CoreCLR) | ECMA-335 / `.NET 10 LTS` | **Prototype Subset Verified** (`VS-005`) | `runtime/forge-clr/tests/vs004_vs005_integration.rs`, `tools/forge-run/tests/cli_integration.rs` |
| Windows 11 Native Execution Plane (`windows-rs`, Direct2D/DirectWrite) | ADR-004 | **Initial Prototype Verified** (`VS-006`) | `platforms/forge-win32`, `platforms/forge-windows`, `examples/native-window/tests/smoke_test.rs` |
| `.NET 10 LTS` Differential Test Harness | ADR-003 | **Active & Verified** (`VS-007`) | `tests/differential/tests/differential_suite.rs` (`Debug` + `Release` parity across `dotnet`, `ForgeClrRuntime`, and `forge-run`) |
| Core Runtime, Managed Heap, Exceptions, Generics & Precise GC | ECMA-335 I.8, I.12.4.2 | **Not Started (0%)** | Phase 5 |
| Core Library Compatibility (L1/L2 BCL, Threading, `async`/`await`, P/Invoke) | `.NET 10 LTS` / ECMA-335 II.15.5 | **Not Started (0%)** | Phase 6 |
| Custom Windows x64 JIT & `RtlAddFunctionTable` SEH | ADR-005 | **Not Started (0%)** | Phase 7 |
| Advanced Compatibility (COM ABI Interop, Reflection Emit, Diagnostics, SIMD) | `.NET 10 LTS` / ECMA-335 | **Not Started (0%)** | Phase 11 |

## Verified Prototype Surface (`VS-002..VS-007`)

The following surface is verified end-to-end against Microsoft `.NET 10 LTS` (`10.0.405`) in both **Debug** and **Release** builds without hosting Microsoft's `CoreCLR`:

### 1. PE32 / PE32+ & ECMA-335 Metadata (`forge-pe`, `forge-metadata`, `forge-inspect`)
- **PE & CLI Structures:** DOS header (`MZ`), COFF header, Optional header (`PE32` `0x10B` and `PE32+` `0x20B`), section headers, checked RVA-to-file-offset translation, `IMAGE_COR20_HEADER` (CLI runtime header), `BSJB` metadata root, and named stream headers (`#~`, `#-`, `#Strings`, `#US`, `#Blob`, `#GUID`).
- **Metadata Heaps & Encodings:** `#Strings` (UTF-8), `#US` (UTF-16LE user strings), `#Blob`, `#GUID`, compressed unsigned integers (`ECMA-335` II.23.2), `MetadataToken`, coded indices (`TypeDefOrRef`, `ResolutionScope`, `MemberRefParent`).
- **Metadata Tables:** Exact `#~` / `#-` row-stride computation across all standard `ECMA-335` and Portable PDB tables (`0x00..=0x37`), with typed row accessors for:
  - `Module` (`0x00`), `TypeRef` (`0x01`), `TypeDef` (`0x02`), `Field` (`0x04`), `MethodDef` (`0x06`), `Param` (`0x08`), `MemberRef` (`0x0A`), `StandAloneSig` (`0x11`), `Assembly` (`0x20`), and `AssemblyRef` (`0x23`).
- **Method Bodies & Signatures:** `Tiny` and `Fat` method body headers (`max_stack`, `local_var_sig_token`, `init_locals`, raw `CIL` bytecode), plus `MethodSig`, `LocalVarSig`, `FieldSig`, and `ElementType` signature decoding.

### 2. Verified CIL Instruction Subset (`forge-cil`, `forge-interpreter`)
- **Stack & Constants:** `nop`, `dup`, `pop`, `ldnull`, `ldc.i4.m1`, `ldc.i4.0`..`ldc.i4.8`, `ldc.i4.s`, `ldc.i4`, `ldc.i8`, `ldstr`.
- **Arguments & Locals:** `ldarg.0`..`ldarg.3`, `ldarg.s`, `ldarg`, `starg.s`, `starg`, `ldloc.0`..`ldloc.3`, `ldloc.s`, `ldloc`, `stloc.0`..`stloc.3`, `stloc.s`, `stloc`.
- **Arithmetic & Bitwise (`int32` / `int64` / unsigned):** `add`, `sub`, `mul`, `div`, `div.un`, `rem`, `rem.un`, `neg`, `and`, `or`, `xor`, `not`, `shl`, `shr`, `shr.un`.
- **Comparisons (`0xFE` prefix):** `ceq`, `cgt`, `cgt.un`, `clt`, `clt.un`.
- **Conversions:** `conv.i4`, `conv.i8`, `conv.u4`, `conv.u8`.
- **Control Flow (short 1-byte and long 4-byte deltas):** `br`, `brfalse`, `brtrue`, `beq`, `bge`, `bgt`, `ble`, `blt`, `bne.un`, `bge.un`, `bgt.un`, `ble.un`, `blt.un`.
- **Calls & Return:** `call` (internal static non-generic `MethodDef` and supported external `MemberRef` host intrinsics), `ret`.
- **Explicitly Decoded & Rejected in Phase 4 (`ErrorDomain::Runtime`):** `callvirt`, `newobj`, `ldfld`, `stfld`, `ldsfld`, `stsfld`. All other opcodes return structured `ErrorDomain::Cil` diagnostics without panicking.

### 3. Verified Host Intrinsics (`forge-interpreter`, `forge-clr`)
- **`System.Console::WriteLine`** overloads: `()`, `(string)`, `(int32)`, `(uint32)`, `(int64)`, `(uint64)`, `(bool)` — emitting platform-native line endings (`\r\n` on Windows, matching `.NET 10 LTS` `System.Environment.NewLine`).
- **`System.Console::Write`** overloads: `(string)`, `(int32)`, `(uint32)`, `(int64)`, `(uint64)`, `(bool)`.
- **`System.String::Concat`** overloads: 2-, 3-, and 4-`string` concatenations (null-safe, matching `.NET` semantics).
- **Entry-Point Signatures:** `static void Main()`, `static int Main()`, `static void Main(string[] args)`, `static int Main(string[] args)` (empty managed `string[]` placeholder).

### 4. Automated Verification Suites
- **`tests/differential/tests/differential_suite.rs` (`forge-differential`):**
  - Positive differential corpus verified in **both Debug and Release** builds (`dotnet <dll>` vs in-process `ForgeClrRuntime` vs out-of-process `forge-run` CLI):
    1. `examples/managed-hello` (repository flagship C# `net10.0` console example)
    2. Arithmetic, bitwise, signed/unsigned (`int`/`long`/`uint`/`ulong`), and wrapping overflow with non-zero exit code parity
    3. Branching, comparisons, nested `if`/`else`, `for`/`while` loops (iterative Fibonacci, factorial, prime counter)
    4. Multi-level static method calls, 6-parameter argument passing, locals, recursive GCD & recursive Fibonacci
    5. Strings (`System.String::Concat` 2/3/4-arg & null handling) and `System.Console` formatting (`Write`/`WriteLine`)
  - Negative & boundary differential parity tests (`Debug` + `Release`):
    - Integer divide-by-zero (`DivideByZeroException` non-zero failure on `.NET 10` vs structured `ErrorDomain::Runtime` error and zero Rust panics on `ForgeCLR` and `forge-run`).
    - Unsupported BCL/CIL surfaces (`System.DateTime.UtcNow` and heap allocation `new object()` / `newobj`) execute on `.NET 10` and fail deterministically with structured `ErrorDomain::Runtime`/`ErrorDomain::Cil` errors naming the unsupported construct.
  - Independent dual-plane verification: executes `forge-native-window --smoke-test` (Rust-native Windows 11 Direct2D/DirectWrite) alongside `forge-run` (managed ForgeCLR) cleanly and independently.
- **`tools/forge-inspect/tests/dotnet10_integration.rs`:** Real `.NET 10` assembly inspection & CIL disassembly tests.
- **`runtime/forge-clr/tests/vs004_vs005_integration.rs` & `tools/forge-run/tests/cli_integration.rs`:** Direct method invocation, entry-point execution, custom `HostIo`, guardrail limits, and CLI exit-code propagation.
- **`examples/native-window/tests/smoke_test.rs`:** End-to-end Windows 11 native Direct2D/DirectWrite smoke test.

## Explicitly Unsupported / Not Yet Implemented

The following are **not yet implemented** in the current Phase 4 prototype (scheduled for Phase 5+):

- **No Garbage Collection Cycles Yet:** `ManagedHeap` is currently a bounded non-moving handle-table allocator without mark/sweep or generational collection (Phase 5).
- **No Managed Exception Handling (`try` / `catch` / `finally` / `throw` / `leave`):** Runtime faults return structured `ForgeError` values at the host boundary rather than unwinding ECMA-335 EH clauses (Phase 5).
- **No Heap Objects, Fields, Virtual Dispatch, Interfaces, Delegates, or Generics:** `newobj`, `callvirt`, `ldfld`/`stfld`, `ldsfld`/`stsfld`, instance methods (`HASTHIS`), generic types/methods, arrays (`newarr`/`ldlen`/`ldelem`/`stelem`), and boxing/unboxing are not implemented and fail explicitly with structured errors (Phase 5).
- **No Floating-Point (`float`/`double`), `decimal`, Managed Pointers (`byref`), or Arbitrary Value Types (`struct`):** Scheduled for Phase 5.
- **No General BCL (`System.IO`, `System.Collections.Generic`, `System.DateTime`, `System.Text.Json`, threading, `async`/`await`, `Span<T>`, P/Invoke):** Scheduled for Phase 6+.
- **No Native JIT Yet:** Execution is interpreter-only; the custom Windows x64 JIT backend with `RtlAddFunctionTable` SEH arrives in Phase 7 (ADR-005).

The following remain **explicitly out of scope** unless approved by a future ADR:

- Legacy **.NET Framework 1.x–4.x** (`mscorlib` 4.0 full framework, AppDomains, Code Access Security, .NET Remoting).
- **WinForms**, **WPF**, and **WinUI 3 / XAML** desktop UI frameworks (replaced by FORGE's custom Direct2D / DirectWrite Fluent 2 engine per ADR-004).
- **Cranelift** JIT backend (replaced by FORGE's custom Windows x64 JIT per ADR-005).
- **Mixed-mode C++/CLI** assemblies.
- **32-bit x86** or non-Windows x64 native JIT targets during initial phases.
- **Unverified claims** of binary compatibility with arbitrary NuGet packages before L3 differential gates pass.
