# FORGE Compatibility Matrix (vs. `.NET 10 LTS` / ECMA-335 6th Edition)

> **Last Verified:** 2026-12-26 (`VS-001..VS-007`, Phases 5A, 5B, 6A, 9A, and 9B Verified)  
> **Reference Runtime:** Microsoft `.NET 10 LTS` SDK (`10.0.405`, normative specification: **ECMA-335 6th Edition**)  
> **Overall Verified Compatibility:** **L1 CLI = Substantial Core Subset Verified (NOT full L1)** | **L2 Modern .NET = Early CoreLib Subset Verified (NOT full L2)** | **L3 / L4 = 0% (Not Started)**

## Reporting Policy

1. Compatibility claims in this document MUST represent **automated test and differential verification results** executed against Microsoft `.NET 10 LTS` in CI.
2. Passing subset differential tests MUST NEVER be overstated as full L1–L4 compatibility; unimplemented features remain explicitly reported as `0%` / `Not Started` / `Unsupported`.
3. Passing unit tests on internal structures (such as `forge-foundation` contracts) do **not** count toward `.NET 10 LTS` runtime compatibility.

## Summary Matrix

| Level | Contract Enum | Scope Description | Verified Coverage | Status | Target Phase(s) |
|---|---|---|---:|---|---|
| **L1** | `CompatibilityLevel::L1Cli` | Core ECMA-335 CLI: PE32+ metadata inspection, CIL decoding, interpreter execution, objects/fields/arrays, single-inheritance & interface virtual dispatch, precise mark-sweep GC, two-pass managed EH | **Substantial Core Subset Verified** *(not full L1)* | Verified through Phases 5A, 5B & 6A (`VS-002..VS-005`, `VS-007`) | Phases 3–5 |
| **L2** | `CompatibilityLevel::L2ModernDotNet` | Modern `.NET 10 LTS` runtime semantics: reified closed generics, delegates, boxing/unboxing, interfaces, early CoreLib (`String`, `StringBuilder`, `List<T>`, `Monitor`, `Math`, `Environment`), threading, `async`/`await`, `Span<T>`, P/Invoke | **Early CoreLib Subset Verified** *(not full L2)* | Phase 5B & 6A CoreLib subset verified; OS threading, `async`/`await`, `Span<T>`, `System.IO`, `System.Net`, and P/Invoke remain unimplemented | Phases 5–6 |
| **L3** | `CompatibilityLevel::L3Framework` | Ecosystem framework workloads: full `System.Collections.Generic`, `System.IO`, `System.Text.Json`, networking/HTTP, dependency injection & hosting patterns | **0%** | Not Started | Phases 6, 10–11 |
| **L4** | `CompatibilityLevel::L4Advanced` | Advanced runtime features: reflection emit / dynamic methods, COM interop, native x64 tiered JIT parity, diagnostics/EventPipe, SIMD/hardware intrinsics | **0%** | Not Started | Phases 7, 11–12 |

## Subsystem Breakdown (Current Verified State)

| Subsystem | Normative Reference | Verified State | Evidence / Automated Tests |
|---|---|---|---|
| Managed Assembly Inspection (PE32/PE32+, CLI Header, Metadata Tables/Heaps, Generics & `InterfaceImpl`) | ECMA-335 II.22–II.25 | **Substantial Subset Verified** (`VS-002`, Phases 5B & 6A) | `runtime/forge-pe`, `runtime/forge-metadata`, `tools/forge-inspect/tests/dotnet10_integration.rs` |
| CIL Instruction Decoding & Structured Errors | ECMA-335 III | **Substantial Subset Verified** (`VS-003`, Phases 5A–6A) | `runtime/forge-cil`, `tools/forge-inspect/tests/dotnet10_integration.rs` |
| Managed Heap & Precise Non-Moving Mark-Sweep GC | ECMA-335 I.8 | **Core Runtime Verified** (Phase 5A & 6A) | `runtime/forge-gc`, `tests/differential/tests/differential_suite.rs` (`diff_11`, `diff_19`) |
| Common Type System, Field Layout, VTables, Interfaces & Closed Generics | ECMA-335 I.8, II.22 | **Core Runtime Verified** (Phases 5A, 5B & 6A) | `runtime/forge-cts`, `tests/differential/tests/differential_suite.rs` (`diff_08`, `diff_09`, `diff_16`, `diff_17`) |
| Two-Pass Managed Exception Handling (`try`/`catch`/`finally`/`fault`/`rethrow`) | ECMA-335 I.12.4.2 | **Core Runtime Verified** (Phase 5B) | `runtime/forge-eh`, `tests/differential/tests/differential_suite.rs` (`diff_13`) |
| Reference CIL Interpreter & Independent `ForgeCLR` Runtime (`forge-run`) | ECMA-335 I.12, III | **Substantial Core Subset Verified** (`VS-004`, `VS-005`, Phases 5A–6A) | `runtime/forge-interpreter`, `runtime/forge-clr/tests/vs004_vs005_integration.rs`, `tools/forge-run/tests/cli_integration.rs` |
| Managed Synchronization (`MonitorTable`, re-entrant `lock`) | `.NET 10 LTS` `System.Threading.Monitor` | **Single-Thread Re-Entrant Subset Verified** (Phase 6A) | `runtime/forge-threading`, `tests/differential/tests/differential_suite.rs` (`diff_20`) |
| Core Library (`CoreLib`) Intrinsics (`String`, `StringBuilder`, `List<T>`, `Monitor`, `Math`, `Environment`, `Console`, `Object`) | `.NET 10 LTS` | **Early CoreLib Subset Verified** (Phase 6A) | `runtime/forge-corelib`, `tests/differential/tests/differential_suite.rs` (`diff_18`, `diff_19`, `diff_20`) |
| `.NET 10 LTS` Differential Test Harness | ADR-003 | **Active & Verified** (`VS-007`, 21 differential test functions) | `tests/differential/tests/differential_suite.rs` (`Debug` + `Release` parity across `dotnet`, `ForgeClrRuntime`, and `forge-run`) |
| Windows 11 Native Plane & Custom Direct2D/DirectWrite Fluent 2 Desktop UI + UIA Accessibility | ADR-004 | **Phase 9A & 9B Verified** | `platforms/forge-win32`, `platforms/forge-windows`, `desktop/forge-ui-core`, `desktop/forge-ui-fluent`, `desktop/forge-ui-accessibility`, `desktop/forge-ui-d2d`, `examples/native-window/tests/smoke_test.rs`, `examples/fluent-gallery/tests/smoke_test.rs` |
| Custom Windows x64 JIT & `RtlAddFunctionTable` SEH | ADR-005 | **Not Started (0%)** | Scheduled for Phase 7A |
| Full L2/L3 BCL (`Task`/`async`/`await`, OS Threading, `System.IO`, `System.Net`, `Span<T>`, P/Invoke) | `.NET 10 LTS` / ECMA-335 II.15.5 | **Not Started (0%)** | Phase 6B+ |
| Advanced Compatibility (COM ABI Interop, Reflection Emit, Diagnostics, SIMD) | `.NET 10 LTS` / ECMA-335 | **Not Started (0%)** | Phase 11 |

## Verified Surface (Through Phases 5A, 5B, 6A, 9A & 9B)

The following `ForgeCLR` surface is verified end-to-end against Microsoft `.NET 10 LTS` (`10.0.405`) in both **Debug** and **Release** builds without hosting Microsoft's `CoreCLR`:

### 1. PE32 / PE32+ & ECMA-335 Metadata (`forge-pe`, `forge-metadata`, `forge-inspect`)
- **PE & CLI Structures:** DOS header (`MZ`), COFF header, Optional header (`PE32` `0x10B` and `PE32+` `0x20B`), section headers, checked RVA-to-file-offset translation, `IMAGE_COR20_HEADER`, `BSJB` metadata root, and named stream headers (`#~`, `#-`, `#Strings`, `#US`, `#Blob`, `#GUID`).
- **Metadata Tables:** Exact `#~` / `#-` row-stride computation across all standard `ECMA-335` and Portable PDB tables (`0x00..=0x37`), with typed row accessors for:
  - `Module` (`0x00`), `TypeRef` (`0x01`), `TypeDef` (`0x02`), `Field` (`0x04`), `MethodDef` (`0x06`), `Param` (`0x08`), `InterfaceImpl` (`0x09`), `MemberRef` (`0x0A`), `StandAloneSig` (`0x11`), `TypeSpec` (`0x1B`), `Assembly` (`0x20`), `AssemblyRef` (`0x23`), `GenericParam` (`0x2A`), and `MethodSpec` (`0x2B`).
- **Method Bodies & Signatures:** `Tiny` and `Fat` headers (`max_stack`, `local_var_sig_token`, `init_locals`, raw `CIL` bytecode), Small and Fat exception-handling sections (`Catch`, `Finally`, `Fault`, `Filter`), plus `MethodSig`, `LocalVarSig`, `FieldSig`, `TypeSpecSig`, `MethodSpecSig`, and `ElementType` decoding.

### 2. Verified CIL Instruction Subset (`forge-cil`, `forge-interpreter`)
- **Stack & Constants:** `nop`, `dup`, `pop`, `ldnull`, `ldc.i4.m1`, `ldc.i4.0`..`ldc.i4.8`, `ldc.i4.s`, `ldc.i4`, `ldc.i8`, `ldstr`.
- **Arguments, Locals & ByRef Indirects:** `ldarg.*`, `ldarga.*`, `starg.*`, `ldloc.*`, `ldloca.*`, `stloc.*`, `ldind.*` (`i1`, `u1`, `i2`, `u2`, `i4`, `u4`, `i8`, `i`, `ref`), `stind.*` (`i1`, `i2`, `i4`, `i8`, `i`, `ref`).
- **Arithmetic, Bitwise, Comparisons & Conversions:** `add`, `sub`, `mul`, `div`, `div.un`, `rem`, `rem.un`, `neg`, `and`, `or`, `xor`, `not`, `shl`, `shr`, `shr.un`, `ceq`, `cgt`, `cgt.un`, `clt`, `clt.un`, `conv.i1`, `conv.i2`, `conv.i4`, `conv.i8`, `conv.u1`, `conv.u2`, `conv.u4`, `conv.u8`, `conv.i`, `conv.u`.
- **Control Flow:** Short (1-byte) and long (4-byte) `br`, `brfalse`, `brtrue`, `beq`, `bge`, `bgt`, `ble`, `blt`, `bne.un`, `bge.un`, `bgt.un`, `ble.un`, `blt.un`.
- **Objects, Fields, Arrays & Dispatch:** `newobj`, `call`, `callvirt` (single-inheritance VTable + polymorphic interface dispatch), `ldfld`, `stfld`, `ldsfld`, `stsfld`, `castclass`, `isinst` (classes + interfaces), `newarr`, `ldlen`, `ldelem.*`, `stelem.*`, `ldelem <T>`, `stelem <T>`, `ret`.
- **Exception Handling, Boxing, Delegates & Generics:** `throw`, `rethrow`, `leave`, `leave.s`, `endfinally`, `box`, `unbox.any`, `ldftn`, `ldvirtftn`, `initobj`, `constrained.`.

### 3. Verified Core Runtime & CoreLib Surface (`forge-gc`, `forge-cts`, `forge-eh`, `forge-threading`, `forge-corelib`)
- **Precise Non-Moving Mark-Sweep GC (`forge-gc`):** Generational `GcRef` handles, iterative mark traversal across call frames, static fields, interned strings, class fields, arrays, boxed values, delegates, and `List<T>` elements; cyclic graph reclamation with deterministic stale-handle detection.
- **CTS Object Model & Interfaces (`forge-cts`):** Topological inheritance resolution, deterministic instance/static field layouts, one-time `.cctor` execution, single-inheritance VTables, `InterfaceImpl` transitive interface closure (inherited & super-interfaces), `TypeTable::is_assignable_to`, per-class interface method dispatch maps, and closed generic type/method specialization.
- **Two-Pass Managed EH (`forge-eh`):** Genuine Pass-1 search and Pass-2 `finally`/`fault` unwind across frames, nested `try`/`catch`/`finally`, `rethrow`, normal `leave` skipping `fault`, plus built-in CLR exception hierarchy (`Exception`, `SystemException`, `NullReferenceException`, `DivideByZeroException`, `IndexOutOfRangeException`, `InvalidCastException`, `OverflowException`, `ArgumentException`, `ArgumentNullException`, `ArgumentOutOfRangeException`, `SynchronizationLockException`).
- **Managed Monitors (`forge-threading`):** Re-entrant `MonitorTable` keyed by `GcRef`, deterministic `ManagedThreadId::MAIN` (`1`), `enter`/`enter_with_flag`/`exit`/`is_entered`/`release_dead_objects`, structured `ArgumentNull` and `SynchronizationLock` faults.
- **CoreLib Intrinsics (`forge-corelib`):**
  - **`System.String`:** `Length`, `get_Chars`, `Concat` (2/3/4 strings, `string[]`, 2/3/4 objects, `object[]`), `Equals` (static & instance), `op_Equality`/`op_Inequality`, `Contains`, `StartsWith`, `EndsWith`, `Substring` (UTF-16 bounds-checked), `ToUpperInvariant`, `ToLowerInvariant`, `Trim`, `IndexOf(string/char)`, `IsNullOrEmpty`, `IsNullOrWhiteSpace`.
  - **`System.Text.StringBuilder`:** GC-heap-backed `.ctor()`, `.ctor(string)`, `.ctor(int)`, `Append` (`string`, `int`, `uint`, `long`, `ulong`, `char`, `bool`, `object`), `AppendLine()`, `AppendLine(string)`, `Length`, `Clear`, `ToString`.
  - **`System.Collections.Generic.List<T>`:** GC-traced `.ctor()`, `.ctor(int)`, `Add`, `Count`, indexer `get_Item`/`set_Item` (bounds-checked), `Contains`, `RemoveAt`, `Clear`.
  - **`System.Threading.Monitor`:** `Enter(object)`, `Enter(object, ref bool)`, `Exit(object)`, `IsEntered(object)` powering C# `lock (obj) { ... }`.
  - **`System.Math`:** `Abs`, `Min`, `Max`, `Clamp` (`int` and `long`).
  - **`System.Environment`:** `NewLine`, `CurrentManagedThreadId`.
  - **`System.Console` & `System.Object`:** `Write`/`WriteLine` overloads (`string`, `object`, `int`, `uint`, `long`, `ulong`, `bool`, `char`), `Object.ToString`, `Object.Equals`, `Object.GetHashCode`, `Object.ReferenceEquals`.

### 4. Automated Verification Suites
- **`tests/differential/tests/differential_suite.rs` (`forge-differential`):** 21 differential tests verified in **both Debug and Release** builds (`dotnet <dll>` vs `ForgeClrRuntime` vs `forge-run` CLI):
  - `diff_01`–`diff_05`: `examples/managed-hello`, arithmetic/bitwise/unsigned/wrapping, branching/loops, recursion/multi-arg calls, string concatenation & console formatting.
  - `diff_06a`, `diff_06b`, `diff_07`: Negative honest-failure parity (`DivideByZeroException`, unsupported BCL/reflection) and dual-plane verification (`forge-native-window` + `forge-run`).
  - `diff_08`–`diff_12` (Phase 5A): Classes/constructors/fields/`.cctor`, inheritance/virtual dispatch/casts, 1D arrays, cyclic GC stress reclamation, and negative fault parity (`NullReferenceException`, `IndexOutOfRangeException`, `OverflowException`, `InvalidCastException`).
  - `diff_13`–`diff_16` (Phase 5B): Two-pass managed exceptions (`try`/`catch`/`finally`/`rethrow`/runtime faults), boxing/unboxing, static/instance/virtual delegates under GC stress, and closed generic classes & generic methods.
  - `diff_17`–`diff_20` (Phase 6A): Interface dispatch/inheritance/`is`/`as`/casts, `String` & `StringBuilder` + `Environment.NewLine`, `List<T>` operations & GC survival under stress, and C# `lock (obj)` (`Monitor`) re-entrancy/exception-release + `System.Math`.
- **Unit & Integration Suites:**
  - `runtime/forge-gc`, `runtime/forge-cts`, `runtime/forge-eh`, `runtime/forge-threading`, `runtime/forge-corelib`, `runtime/forge-metadata`, `runtime/forge-cil`, `runtime/forge-interpreter`, `runtime/forge-clr/tests/vs004_vs005_integration.rs`, `tools/forge-inspect/tests/dotnet10_integration.rs`, `tools/forge-run/tests/cli_integration.rs`.
  - Desktop UI plane: `desktop/forge-ui-core`, `desktop/forge-ui-fluent`, `desktop/forge-ui-accessibility`, `desktop/forge-ui-d2d`, `examples/native-window/tests/smoke_test.rs`, `examples/fluent-gallery/tests/smoke_test.rs`.

## Explicitly Unsupported / Not Yet Implemented

The following are **not yet implemented** and MUST NOT be claimed as supported:

- **No Multi-Threaded OS Thread Scheduler:** `forge-threading` models deterministic single-thread re-entrant monitors (`ManagedThreadId::MAIN`); `System.Threading.Thread` OS thread spawning, lock waiting/pulsing across concurrent threads, and `ThreadPool` remain for Phase 6B+.
- **No `Task` / `async` / `await` State-Machine Execution or SynchronizationContext:** Scheduled for Phase 6B+.
- **No `System.IO`, `System.Net`, `System.Text.Json`, or Full BCL Collections (`Dictionary<K,V>`, LINQ, `IEnumerator<T>`):** Scheduled for Phase 6B+ / Phase 11.
- **No P/Invoke (`DllImport` / `LibraryImport`), `Span<T>`, `ref struct`, Custom User `struct` Value Types, Floating-Point (`float`/`double`), `decimal`, Multicast Delegate Combining, or EH `filter` (`when`) Clauses:** Scheduled for Phase 6B+.
- **No Native JIT Yet:** Execution is interpreter-only; the custom Windows x64 JIT backend (custom IR + custom x64 machine code emitter + precise GC stack maps + Windows x64 SEH via `RtlAddFunctionTable`) is scheduled for **Phase 7A** per **ADR-005**.

The following remain **explicitly out of scope** unless approved by a future ADR:

- Legacy **.NET Framework 1.x–4.x** (`mscorlib` 4.0 full framework, AppDomains, Code Access Security, .NET Remoting).
- **WinForms**, **WPF**, and **WinUI 3 / XAML** desktop UI frameworks (replaced by FORGE's custom Direct2D / DirectWrite Fluent 2 engine per ADR-004).
- **Cranelift** JIT backend (replaced by FORGE's custom Windows x64 JIT per ADR-005).
- **Mixed-mode C++/CLI** assemblies.
- **32-bit x86** or non-Windows x64 native JIT targets during initial phases.
- **Unverified claims** of binary compatibility with arbitrary NuGet packages before L3 differential gates pass.
