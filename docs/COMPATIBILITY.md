# FORGE Compatibility Matrix (vs. `.NET 10 LTS` / ECMA-335 6th Edition)

> **Last Verified:** 2026-12-26 (`VS-001..VS-007`, Phases 5A, 5B, 6A, 7A, 7B, 8A, 8B, 9A, and 9B Verified)  
> **Reference Runtime:** Microsoft `.NET 10 LTS` SDK (`10.0.405`, normative specification: **ECMA-335 6th Edition**)  
> **Overall Verified Compatibility:** **L1 CLI = Substantial Core Subset Verified (NOT full L1)** | **L2 Modern .NET = Early CoreLib Subset Verified (NOT full L2)** | **L3 = 0% (Not Started)** | **L4 = Early Native x64 Tiered JIT Subset Verified (NOT full L4)**

## Reporting Policy

1. Compatibility claims in this document MUST represent **automated test and differential verification results** executed against Microsoft `.NET 10 LTS` in CI.
2. Passing subset differential tests MUST NEVER be overstated as full L1–L4 compatibility; unimplemented features remain explicitly reported as `0%` / `Not Started` / `Unsupported`.
3. Passing unit tests on internal structures (such as `forge-foundation` contracts) or Rust-native plane frameworks (`crates/`, `frameworks/`, `desktop/`) do **not** count toward `.NET 10 LTS` managed CLR compatibility.

## Summary Matrix

| Level | Contract Enum | Scope Description | Verified Coverage | Status | Target Phase(s) |
|---|---|---|---:|---|---|
| **L1** | `CompatibilityLevel::L1Cli` | Core ECMA-335 CLI: PE32+ metadata inspection, CIL decoding, interpreter execution, objects/fields/arrays, single-inheritance & interface virtual dispatch, precise mark-sweep GC, two-pass managed EH | **Substantial Core Subset Verified** *(not full L1)* | Verified through Phases 5A, 5B & 6A (`VS-002..VS-005`, `VS-007`) | Phases 3–5 |
| **L2** | `CompatibilityLevel::L2ModernDotNet` | Modern `.NET 10 LTS` runtime semantics: reified closed generics, delegates, boxing/unboxing, interfaces, early CoreLib (`String`, `StringBuilder`, `List<T>`, `Monitor`, `Math`, `Environment`), threading, `async`/`await`, `Span<T>`, P/Invoke | **Early CoreLib Subset Verified** *(not full L2)* | Phase 5B & 6A CoreLib subset verified; OS threading, `async`/`await`, `Span<T>`, `System.IO`, `System.Net`, and P/Invoke remain unimplemented | Phases 5–6 |
| **L3** | `CompatibilityLevel::L3Framework` | Ecosystem framework workloads: full `System.Collections.Generic`, `System.IO`, `System.Text.Json`, networking/HTTP, dependency injection & hosting patterns | **0%** | Not Started *(Rust-native Phase 8A/8B frameworks are on the Rust-native plane, not managed L3)* | Phases 6, 10–11 |
| **L4** | `CompatibilityLevel::L4Advanced` | Advanced runtime features: custom Windows x64 tiered JIT parity, reflection emit / dynamic methods, COM interop, diagnostics/EventPipe, SIMD/hardware intrinsics | **Early Native x64 Tiered JIT Subset Verified** *(not full L4)* | Phase 7A & 7B custom Windows x64 baseline + tiered JIT verified (`forge-ir`, `forge-jit`, W^X, SEH, safepoint GC & static helpers); JIT heap allocation/write barriers, JIT-to-managed EH unwinding, Tier 2 optimizing JIT, COM interop, Reflection Emit, Diagnostics, and SIMD remain unimplemented | Phases 7, 11–12 |

## Subsystem Breakdown (Current Verified State)

| Subsystem | Normative Reference | Verified State | Evidence / Automated Tests |
|---|---|---|---|
| Managed Assembly Inspection (PE32/PE32+, CLI Header, Metadata Tables/Heaps, Generics & `InterfaceImpl`) | ECMA-335 II.22–II.25 | **Substantial Subset Verified** (`VS-002`, Phases 5B & 6A) | `runtime/forge-pe`, `runtime/forge-metadata`, `tools/forge-inspect/tests/dotnet10_integration.rs` |
| CIL Instruction Decoding & Structured Errors | ECMA-335 III | **Substantial Subset Verified** (`VS-003`, Phases 5A–6A) | `runtime/forge-cil`, `tools/forge-inspect/tests/dotnet10_integration.rs` |
| Managed Heap & Precise Non-Moving Mark-Sweep GC | ECMA-335 I.8 | **Core Runtime Verified** (Phases 5A, 6A & 7B) | `runtime/forge-gc`, `runtime/forge-jit`, `tests/differential/tests/differential_suite.rs` (`diff_11`, `diff_19`) |
| Common Type System, Field Layout, VTables, Interfaces & Closed Generics | ECMA-335 I.8, II.22 | **Core Runtime Verified** (Phases 5A, 5B & 6A) | `runtime/forge-cts`, `tests/differential/tests/differential_suite.rs` (`diff_08`, `diff_09`, `diff_16`, `diff_17`) |
| Two-Pass Managed Exception Handling (`try`/`catch`/`finally`/`fault`/`rethrow`) | ECMA-335 I.12.4.2 | **Core Runtime Verified** (Phase 5B) | `runtime/forge-eh`, `tests/differential/tests/differential_suite.rs` (`diff_13`) |
| Reference CIL Interpreter & Independent `ForgeCLR` Runtime (`forge-run`) | ECMA-335 I.12, III | **Substantial Core Subset Verified** (`VS-004`, `VS-005`, Phases 5A–7B) | `runtime/forge-interpreter`, `runtime/forge-clr/tests/vs004_vs005_integration.rs`, `runtime/forge-clr/tests/tiered_jit_integration.rs`, `tools/forge-run/tests/cli_integration.rs` |
| Managed Synchronization (`MonitorTable`, re-entrant `lock`) | `.NET 10 LTS` `System.Threading.Monitor` | **Single-Thread Re-Entrant Subset Verified** (Phase 6A) | `runtime/forge-threading`, `tests/differential/tests/differential_suite.rs` (`diff_20`) |
| Core Library (`CoreLib`) Intrinsics (`String`, `StringBuilder`, `List<T>`, `Monitor`, `Math`, `Environment`, `Console`, `Object`) | `.NET 10 LTS` | **Early CoreLib Subset Verified** (Phase 6A) | `runtime/forge-corelib`, `tests/differential/tests/differential_suite.rs` (`diff_18`, `diff_19`, `diff_20`) |
| Custom Windows x64 Baseline & Tiered JIT, W^X, `RtlAddFunctionTable` SEH, Safepoint GC & Static Field Helpers | ADR-005 / PE32+ x64 ABI | **Phase 7A & 7B Verified Subset** | `runtime/forge-ir`, `runtime/forge-jit`, `runtime/forge-clr/tests/tiered_jit_integration.rs`, `tests/differential/tests/jit_differential_suite.rs` (`jit_diff_01..jit_diff_07`) |
| `.NET 10 LTS` Differential Test Harness (2-Way & 3-Way JIT Parity) | ADR-003 / ADR-005 | **Active & Verified** (`VS-007`, 28 differential test functions: 21 interpreter + 7 3-way JIT) | `tests/differential/tests/differential_suite.rs`, `tests/differential/tests/jit_differential_suite.rs` (`Debug` + `Release` parity across `dotnet`, Tier 0 Interpreter, Eager/Tiered x64 JIT, and `forge-run`) |
| Rust-Native Application, Hosting, HTTP/Web & OpenTelemetry Framework Plane | Architecture Plan Phase 8 | **Phase 8A & 8B Verified** *(Rust-Native Plane)* | `crates/forge-config`, `crates/forge-logging`, `crates/forge-telemetry`, `frameworks/forge-di`, `frameworks/forge-hosting`, `frameworks/forge-http`, `frameworks/forge-web`, `examples/native-service`, `examples/native-web` |
| Windows 11 Native Plane & Custom Direct2D/DirectWrite Fluent 2 Desktop UI + UIA Accessibility | ADR-004 | **Phase 9A & 9B Verified** *(Rust-Native Plane)* | `platforms/forge-win32`, `platforms/forge-windows`, `desktop/forge-ui-core`, `desktop/forge-ui-fluent`, `desktop/forge-ui-accessibility`, `desktop/forge-ui-d2d`, `examples/native-window/tests/smoke_test.rs`, `examples/fluent-gallery/tests/smoke_test.rs` |
| Full L2/L3 BCL (`Task`/`async`/`await`, OS Threading, `System.IO`, `System.Net`, `Span<T>`, P/Invoke) | `.NET 10 LTS` / ECMA-335 II.15.5 | **Not Started (0%)** | Phase 6B+ |
| Advanced Compatibility (JIT Heap Allocation/Write Barriers, JIT-to-Managed EH Unwinding, Tier 2 Optimizing JIT, COM ABI Interop, Reflection Emit, Diagnostics, SIMD) | `.NET 10 LTS` / ECMA-335 | **Not Started (0%)** | Phase 11–12 |

## Verified Surface (Through Phases 5A, 5B, 6A, 7A, 7B, 8A, 8B, 9A & 9B)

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
- **Precise Non-Moving Mark-Sweep GC (`forge-gc`):** Generational `GcRef` handles (with raw 64-bit encoding for native JIT safepoint root slots), iterative mark traversal across call frames, static fields, interned strings, class fields, arrays, boxed values, delegates, and `List<T>` elements; cyclic graph reclamation with deterministic stale-handle detection.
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

### 4. Verified Custom Windows x64 JIT Surface (`forge-ir`, `forge-jit`, Phases 7A & 7B — ADR-005)
- **Clean-Room SSA/CFG IR (`forge-ir`, `#![forbid(unsafe_code)]`):** Typed `I32`/`I64`/`Ptr { is_gc_ref }` SSA/CFG IR, verified CIL-to-IR lowering with CFG basic-block splitting, stack-merge spill slots, intra-module static calls, `LoadStaticI32`/`StoreStaticI32`/`LoadStaticI64`/`StoreStaticI64`, active loop back-edge `SafepointPoll` insertion, and clean `JitEligibility::Unsupported` fallback reporting.
- **Custom Windows x64 Machine Code Emitter & SEH (`forge-jit`, zero Cranelift):** Safe x86-64 encoder (`REX`, ModR/M, SIB, `rel32` relocations, `call reg`), PE32+ `UNWIND_INFO`/`UNWIND_CODE` generator registered via `RtlAddFunctionTable` and verified live via `RtlLookupFunctionEntry`, strict W^X (`PAGE_READWRITE -> PAGE_EXECUTE_READ + FlushInstructionCache`, zero RWX), Win64 16-byte stack alignment + 32-byte shadow space, guarded integer division/remainder (zero `#DE` crashes), and precise `GcStackMap` tables.
- **Tiered Tier 0 -> Tier 1 Compilation & Helper Bridge (Phase 7B):** `ExecutionMode::TieredJit(TieredConfig)`, per-runtime `JitCodeCache` with deterministic hot-call promotion and permanent `Tier0Only` non-retrying fallback caching, observable `TieredStats`, and audited `extern "win64"` `JitHelperTable` (`helper_load_static_i64`, `helper_store_static_i64`, `helper_safepoint_poll`) with `.cctor` pre-initialization, shared `StaticStorage` coherence across Tier 0 <-> Tier 1, and live JIT-frame GC root preservation during `GcHeap::collect`.

### 5. Verified Rust-Native Plane Frameworks & Desktop UI (Phases 8A, 8B, 9A & 9B)
- **Rust-Native Application & Web Stack (Phases 8A & 8B):** `crates/forge-config`, `crates/forge-logging`, `crates/forge-telemetry` (OpenTelemetry traces & metrics), `frameworks/forge-di`, `frameworks/forge-hosting`, `frameworks/forge-http`, `frameworks/forge-web`, verified by `examples/native-service` and `examples/native-web`.
- **Custom Fluent 2 Desktop UI & Accessibility (Phases 9A & 9B, ADR-004):** `platforms/forge-win32`, `platforms/forge-windows`, `desktop/forge-ui-core`, `desktop/forge-ui-fluent`, `desktop/forge-ui-accessibility` (Windows UIA), `desktop/forge-ui-d2d` (Direct2D/DirectWrite), verified by `examples/native-window` and `examples/fluent-gallery`.

### 6. Automated Verification Suites
- **`tests/differential/tests/differential_suite.rs` (`forge-differential`):** 21 differential tests verified in **both Debug and Release** builds (`dotnet <dll>` vs `ForgeClrRuntime` vs `forge-run` CLI):
  - `diff_01`–`diff_05`: `examples/managed-hello`, arithmetic/bitwise/unsigned/wrapping, branching/loops, recursion/multi-arg calls, string concatenation & console formatting.
  - `diff_06a`, `diff_06b`, `diff_07`: Negative honest-failure parity (`DivideByZeroException`, unsupported BCL/reflection) and dual-plane verification (`forge-native-window` + `forge-run`).
  - `diff_08`–`diff_12` (Phase 5A): Classes/constructors/fields/`.cctor`, inheritance/virtual dispatch/casts, 1D arrays, cyclic GC stress reclamation, and negative fault parity (`NullReferenceException`, `IndexOutOfRangeException`, `OverflowException`, `InvalidCastException`).
  - `diff_13`–`diff_16` (Phase 5B): Two-pass managed exceptions (`try`/`catch`/`finally`/`rethrow`/runtime faults), boxing/unboxing, static/instance/virtual delegates under GC stress, and closed generic classes & generic methods.
  - `diff_17`–`diff_20` (Phase 6A): Interface dispatch/inheritance/`is`/`as`/casts, `String` & `StringBuilder` + `Environment.NewLine`, `List<T>` operations & GC survival under stress, and C# `lock (obj)` (`Monitor`) re-entrancy/exception-release + `System.Math`.
- **`tests/differential/tests/jit_differential_suite.rs` (`forge-differential`):** 7 3-way differential tests verified in **both Debug and Release** builds (`dotnet <dll>` vs Tier 0 Interpreter vs Custom Windows x64 JIT):
  - `jit_diff_01`–`jit_diff_05` (Phase 7A): 32/64-bit signed & unsigned arithmetic/bitwise/shifts/conversions, loops/branches with safepoint stack maps, recursion & 4..6-arg Win64 ABI calls, clean interpreter fallback for `Console`/`List<T>`, and guarded divide-by-zero parity.
  - `jit_diff_06`–`jit_diff_07` (Phase 7B): Tiered Tier 0 -> Tier 1 hot-method promotion & `JitCodeCache` parity (`30+` calls from `Main`), and `static int`/`static long` field mutation coherence across Tier 0 <-> Tier 1 with `.cctor` initialization.
- **Unit & Integration Suites:**
  - Managed plane: `runtime/forge-gc`, `runtime/forge-cts`, `runtime/forge-eh`, `runtime/forge-threading`, `runtime/forge-corelib`, `runtime/forge-metadata`, `runtime/forge-cil`, `runtime/forge-ir`, `runtime/forge-jit` (including live GC safepoint root preservation & cyclic garbage reclamation proof), `runtime/forge-interpreter`, `runtime/forge-clr/tests/vs004_vs005_integration.rs`, `runtime/forge-clr/tests/tiered_jit_integration.rs`, `tools/forge-inspect/tests/dotnet10_integration.rs`, `tools/forge-run/tests/cli_integration.rs`.
  - Rust-native framework & desktop planes: `crates/forge-config`, `crates/forge-logging`, `crates/forge-telemetry`, `frameworks/forge-di`, `frameworks/forge-hosting`, `frameworks/forge-http`, `frameworks/forge-web`, `examples/native-service`, `examples/native-web`, `desktop/forge-ui-core`, `desktop/forge-ui-fluent`, `desktop/forge-ui-accessibility`, `desktop/forge-ui-d2d`, `examples/native-window/tests/smoke_test.rs`, `examples/fluent-gallery/tests/smoke_test.rs`.

## Explicitly Unsupported / Not Yet Implemented

The following are **not yet implemented** and MUST NOT be claimed as supported:

- **JIT Remaining Gaps:**
  - **No JIT Heap Allocation (`newobj`/`newarr`), Instance Field Access, or GC Write Barriers Yet:** Methods allocating managed objects, accessing instance fields, or manipulating arrays/strings fall back cleanly to Tier 0 (`forge-interpreter`) and are marked `Tier0Only`.
  - **No Native JIT-to-Managed EH Unwinding Yet:** Methods declaring `try`/`catch`/`finally` exception clauses stay on Tier 0 (`forge-interpreter`); guarded Tier 1 division faults (`DivideByZeroException`, `OverflowException`) propagate cleanly back to enclosing Tier 0 frames.
  - **No Tier 2 Optimizing JIT Yet:** Native codegen is currently a clean-room Tier 1 baseline x64 JIT (register allocation, SSA optimizations, inlining, and SIMD/intrinsics remain for Phase 11–12).
- **Managed BCL & Runtime Remaining Gaps:**
  - **No Multi-Threaded OS Thread Scheduler:** `forge-threading` models deterministic single-thread re-entrant monitors (`ManagedThreadId::MAIN`); `System.Threading.Thread` OS thread spawning, lock waiting/pulsing across concurrent threads, and `ThreadPool` remain for Phase 6B+.
  - **No `Task` / `async` / `await` State-Machine Execution or SynchronizationContext:** Scheduled for Phase 6B+.
  - **No `System.IO`, `System.Net`, `System.Text.Json`, or Full BCL Collections (`Dictionary<K,V>`, LINQ, `IEnumerator<T>`):** Scheduled for Phase 6B+ / Phase 11.
  - **No P/Invoke (`DllImport` / `LibraryImport`), `Span<T>`, `ref struct`, Custom User `struct` Value Types, Floating-Point (`float`/`double`), `decimal`, Multicast Delegate Combining, or EH `filter` (`when`) Clauses:** Scheduled for Phase 6B+.
  - **No COM ABI Interop, Reflection Emit / Dynamic Methods, EventPipe Diagnostics, or Hardware SIMD Intrinsics:** Scheduled for Phase 11+.

The following remain **explicitly out of scope** unless approved by a future ADR:

- Legacy **.NET Framework 1.x–4.x** (`mscorlib` 4.0 full framework, AppDomains, Code Access Security, .NET Remoting).
- **WinForms**, **WPF**, and **WinUI 3 / XAML** desktop UI frameworks (replaced by FORGE's custom Direct2D / DirectWrite Fluent 2 engine per ADR-004).
- **Cranelift** JIT backend (replaced by FORGE's custom Windows x64 JIT per ADR-005).
- **Mixed-mode C++/CLI** assemblies.
- **32-bit x86** or non-Windows x64 native JIT targets during initial phases.
- **Unverified claims** of binary compatibility with arbitrary NuGet packages before L3 differential gates pass.
