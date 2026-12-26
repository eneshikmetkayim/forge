# FORGE Compatibility Matrix (vs. `.NET 10 LTS` / ECMA-335 6th Edition)

> **Last Verified:** 2026-12-26 (`VS-001..VS-007`, Phases 5A, 5B, 6A, 6B, 7A, 7B, 8A–8E, 9A–9C, 10A–10B, 11A & 12A Verified)  
> **Reference Runtime:** Microsoft `.NET 10 LTS` SDK (`10.0.405`, normative specification: **ECMA-335 6th Edition**)  
> **Workspace Verification Totals:** **43 crates** (`40/43` `#![forbid(unsafe_code)]`, `224` audited non-test `src/` `unsafe` sites, `0` violations) · **`394` passing tests** (`343` unit/integration + `51` doc tests, `0` failed, `0` ignored).  
> **Overall Verified Compatibility:** **L1 CLI = Substantial Core Subset Verified (NOT full L1)** | **L2 Modern .NET = CoreLib, P/Invoke & Single-Threaded `async`/`await` `Task<T>` Subset Verified (NOT full L2)** | **L3 = 0% (Not Started)** | **L4 = 0% Full L4 (Early Native x64 Tiered JIT Subset Verified)**

## Reporting Policy

1. Compatibility claims in this document MUST represent **automated test and differential verification results** executed against Microsoft `.NET 10 LTS` in CI.
2. Passing subset differential tests MUST NEVER be overstated as full L1–L4 compatibility; unimplemented features remain explicitly reported as `0%` / `Not Started` / `Unsupported`.
3. Passing unit tests on internal structures (such as `forge-foundation` contracts) or Rust-native plane frameworks (`crates/`, `frameworks/`, `desktop/`, `tools/`) do **not** count toward `.NET 10 LTS` managed CLR compatibility.

## Summary Matrix

| Level | Contract Enum | Scope Description | Verified Coverage | Status | Target Phase(s) |
|---|---|---|---:|---|---|
| **L1** | `CompatibilityLevel::L1Cli` | Core ECMA-335 CLI: PE32+ metadata inspection, CIL decoding, interpreter execution, objects/fields/arrays, single-inheritance & interface virtual dispatch, precise mark-sweep GC, two-pass managed EH | **Substantial Core Subset Verified** *(not full L1)* | Verified through Phases 5A, 5B, 6A, 6B & 11A (`VS-002..VS-005`, `VS-007`, 2,400+ adversarial fuzz cases) | Phases 3–5, 11A |
| **L2** | `CompatibilityLevel::L2ModernDotNet` | Modern `.NET 10 LTS` runtime semantics: reified closed generics, delegates, boxing/unboxing, interfaces, CoreLib (`String`, `StringBuilder`, `List<T>`, `Dictionary<K,V>`, `System.IO.Path`/`File`/`Directory`, `Monitor`, `Math`, `Environment`), Win64 `[DllImport]` P/Invoke, single-threaded `async`/`await` `Task`/`Task<T>` state machines, OS threading, `Span<T>` | **CoreLib, P/Invoke & `async`/`await` Subset Verified** *(not full L2)* | Phases 5B, 6A, 6B & 11A verified (`Dictionary<K,V>`, `System.IO`, Win64 `[DllImport]` P/Invoke, real C# `async`/`await` `Task<T>` state machines `diff_24..diff_26`); OS multi-threaded scheduling, `ThreadPool`, `Span<T>`, and `System.Net` remain unimplemented | Phases 5–6, 11 |
| **L3** | `CompatibilityLevel::L3Framework` | Ecosystem framework workloads: full `System.Collections.Generic`, `System.Net`, `System.Text.Json`, HTTP/networking, dependency injection & hosting patterns | **0%** | Not Started *(Rust-native Phase 8A–8E frameworks operate on the Rust-native plane, not managed L3)* | Phases 6, 11–12 |
| **L4** | `CompatibilityLevel::L4Advanced` | Advanced runtime features: custom Windows x64 tiered JIT parity, reflection emit / dynamic methods, COM interop, diagnostics/EventPipe, SIMD/hardware intrinsics | **0% Full L4** *(Early Native x64 Tiered JIT Subset Verified)* | Phases 7A, 7B & 10B custom Windows x64 baseline + tiered JIT verified (`forge-ir`, `forge-jit`, W^X, `RtlAddFunctionTable` SEH, safepoint GC & static helpers) and benchmarked (`forge-bench`: `164.80x`–`223.75x`); JIT heap allocation/write barriers, JIT-to-managed EH unwinding, Tier 2 optimizing JIT, COM interop, Reflection Emit, Diagnostics, and SIMD remain unimplemented | Phases 7, 11–12 |

## Subsystem Breakdown (Current Verified State)

| Subsystem | Normative Reference | Verified State | Evidence / Automated Tests |
|---|---|---|---|
| Managed Assembly Inspection (PE32/PE32+, CLI Header, Metadata Tables/Heaps, Generics, `InterfaceImpl`, `ModuleRef`, `ImplMap`) | ECMA-335 II.22–II.25 | **Substantial Subset Verified & Fuzz-Hardened** (`VS-002`, Phases 5B, 6A, 6B, 11A) | `runtime/forge-pe`, `runtime/forge-metadata`, `tools/forge-inspect/tests/dotnet10_integration.rs`, `tests/differential/tests/adversarial_fuzz_suite.rs` (`fuzz_01`, `fuzz_02`) |
| CIL Instruction Decoding & Structured Errors | ECMA-335 III | **Substantial Subset Verified & Fuzz-Hardened** (`VS-003`, Phases 5A–6B, 11A) | `runtime/forge-cil`, `tools/forge-inspect/tests/dotnet10_integration.rs`, `tests/differential/tests/adversarial_fuzz_suite.rs` (`fuzz_03`) |
| Managed Heap & Precise Non-Moving Mark-Sweep GC (`Object`, `Array`, `String`, `List<T>`, `Dictionary<K,V>`, `Task<T>`) | ECMA-335 I.8 | **Core Runtime Verified** (Phases 5A, 6A, 6B, 7B, 11A) | `runtime/forge-gc`, `runtime/forge-jit`, `tests/differential/tests/differential_suite.rs` (`diff_11`, `diff_19`, `diff_21`, `diff_24..diff_26`) |
| Common Type System, Field Layout, VTables, Interfaces & Closed Generics | ECMA-335 I.8, II.22 | **Core Runtime Verified** (Phases 5A, 5B, 6A, 6B, 11A) | `runtime/forge-cts`, `tests/differential/tests/differential_suite.rs` (`diff_08`, `diff_09`, `diff_16`, `diff_17`) |
| Two-Pass Managed Exception Handling (`try`/`catch`/`finally`/`fault`/`rethrow`, I/O, P/Invoke & Async Exceptions) | ECMA-335 I.12.4.2 | **Core Runtime Verified** (Phases 5B, 6B, 11A) | `runtime/forge-eh`, `tests/differential/tests/differential_suite.rs` (`diff_13`, `diff_21`, `diff_22`, `diff_23`, `diff_26`) |
| Reference CIL Interpreter & Independent `ForgeCLR` Runtime (`forge-run`, `forge run --interpreter/--jit/--tiered`) | ECMA-335 I.12, III | **Substantial Core Subset Verified** (`VS-004`, `VS-005`, Phases 5A–7B, 10A–10B, 11A) | `runtime/forge-interpreter`, `runtime/forge-clr/tests/vs004_vs005_integration.rs`, `runtime/forge-clr/tests/tiered_jit_integration.rs`, `tools/forge-run/tests/cli_integration.rs`, `tools/forge-cli/tests/cli_integration.rs` |
| Managed Synchronization (`MonitorTable`, re-entrant `lock`) | `.NET 10 LTS` `System.Threading.Monitor` | **Single-Thread Re-Entrant Subset Verified** (Phase 6A) | `runtime/forge-threading`, `tests/differential/tests/differential_suite.rs` (`diff_20`) |
| Core Library (`CoreLib`) Intrinsics (`String`, `StringBuilder`, `List<T>`, `Dictionary<K,V>`, `System.IO.Path`/`File`/`Directory`, `Task`/`Task<T>`, `Monitor`, `Math`, `Environment`, `Console`, `Object`) | `.NET 10 LTS` | **CoreLib & Async Task Subset Verified** (Phases 6A, 6B, 11A) | `runtime/forge-corelib`, `tests/differential/tests/differential_suite.rs` (`diff_18..diff_22`, `diff_24..diff_26`) |
| Managed Win64 `[DllImport]` P/Invoke (`ImplMap`/`ModuleRef` + `forge-interop` `LoadLibraryW`/`GetProcAddress`, `DllNotFoundException`, `EntryPointNotFoundException`) | ECMA-335 II.15.5 / Win64 ABI | **Phase 6B Win64 Subset Verified** | `crates/forge-interop` (`pinvoke.rs`), `runtime/forge-metadata`, `runtime/forge-interpreter`, `tests/differential/tests/differential_suite.rs` (`diff_23`) |
| Custom Windows x64 Baseline & Tiered JIT, W^X, `RtlAddFunctionTable` SEH, Safepoint GC & Static Field Helpers | ADR-005 / PE32+ x64 ABI | **Phase 7A, 7B & 10B Verified Subset** | `runtime/forge-ir`, `runtime/forge-jit`, `runtime/forge-clr/tests/tiered_jit_integration.rs`, `tests/differential/tests/jit_differential_suite.rs` (`jit_diff_01..jit_diff_07`), `benchmarks/forge-bench/tests/bench_integration.rs` |
| `.NET 10 LTS` Differential & Adversarial Fuzz Harness (2-Way, 3-Way JIT & 2,400+ Fuzz Cases) | ADR-003 / ADR-005 | **Active & Verified** (`VS-007`, 39 test functions: 27 interpreter + 7 3-way JIT + 5 fuzz/guardrail suites) | `tests/differential/tests/differential_suite.rs`, `tests/differential/tests/jit_differential_suite.rs`, `tests/differential/tests/adversarial_fuzz_suite.rs` |
| Unified FORGE CLI, Deterministic Packaging (`forge-pack`), `unsafe` Auditor & Release Benchmark Suite | Phases 10A, 10B & 12A | **Verified** | `tools/forge-cli`, `tools/forge-run`, `tools/forge-inspect`, `tools/forge-pack/tests/pack_integration.rs`, `benchmarks/forge-bench`, [benchmarks/RESULTS.md](../benchmarks/RESULTS.md), [docs/SECURITY_AUDIT.md](SECURITY_AUDIT.md) |
| Rust-Native Application, Hosting, HTTP/Web, OpenTelemetry, Interop, Caching, Resilience, Security, Data, HS256 Auth & OpenAPI 3.1.0 Plane | Phases 8A–8E | **Phases 8A–8E Verified** *(Rust-Native Plane)* | `crates/forge-config`, `crates/forge-logging`, `crates/forge-telemetry`, `crates/forge-security`, `crates/forge-interop`, `frameworks/forge-di`, `frameworks/forge-hosting`, `frameworks/forge-http`, `frameworks/forge-web`, `frameworks/forge-cache`, `frameworks/forge-resilience`, `frameworks/forge-data`, `frameworks/forge-auth`, `frameworks/forge-openapi`, `examples/native-service`, `examples/native-web` |
| Windows 11 Native Plane & Custom Direct2D/DirectWrite Fluent 2 Desktop UI (Mica/Acrylic, Animation, Virtualized 10k–25k `ListView`, UIA Child Fragments) | ADR-004 | **Phases 9A–9C Verified** *(Rust-Native Plane)* | `platforms/forge-win32`, `platforms/forge-windows`, `desktop/forge-ui-core`, `desktop/forge-ui-fluent`, `desktop/forge-ui-accessibility`, `desktop/forge-ui-d2d`, `examples/native-window/tests/smoke_test.rs`, `examples/fluent-gallery/tests/smoke_test.rs` |
| Remaining L2/L3 BCL (Multi-Threaded OS Scheduler, `ThreadPool`, `System.Net`, `System.Text.Json`, `Span<T>`) | `.NET 10 LTS` | **Not Started (0%)** | Phase 6C / Phase 11B+ |
| Advanced L4 Compatibility (JIT Heap Allocation/Write Barriers, JIT-to-Managed EH Unwinding, Tier 2 Optimizing JIT, COM ABI Interop, Reflection Emit, Diagnostics, SIMD) | `.NET 10 LTS` / ECMA-335 | **Not Started (0%)** | Phase 11B+ / Phase 12B+ |

## Verified Surface (Through Phases 5A–11A & 12A)

The following `ForgeCLR` surface is verified end-to-end against Microsoft `.NET 10 LTS` (`10.0.405`) in both **Debug** and **Release** builds without hosting Microsoft's `CoreCLR`:

### 1. PE32 / PE32+ & ECMA-335 Metadata (`forge-pe`, `forge-metadata`, `forge-inspect`, `forge-cli`)
- **PE & CLI Structures:** DOS header (`MZ`), COFF header, Optional header (`PE32` `0x10B` and `PE32+` `0x20B`), section headers, checked RVA-to-file-offset translation, `IMAGE_COR20_HEADER`, `BSJB` metadata root, and named stream headers (`#~`, `#-`, `#Strings`, `#US`, `#Blob`, `#GUID`).
- **Metadata Tables:** Exact `#~` / `#-` row-stride computation across all standard `ECMA-335` and Portable PDB tables (`0x00..=0x37`), with typed row accessors for `Module`, `TypeRef`, `TypeDef`, `Field`, `MethodDef`, `Param`, `InterfaceImpl`, `MemberRef`, `StandAloneSig`, `ModuleRef`, `TypeSpec`, `ImplMap`, `Assembly`, `AssemblyRef`, `GenericParam`, and `MethodSpec`.
- **Method Bodies & Signatures:** `Tiny` and `Fat` headers (`max_stack`, `local_var_sig_token`, `init_locals`, raw `CIL` bytecode), Small and Fat exception-handling sections (`Catch`, `Finally`, `Fault`, `Filter`), plus `MethodSig`, `LocalVarSig`, `FieldSig`, `TypeSpecSig`, `MethodSpecSig`, and `ElementType` decoding.

### 2. Verified CIL Instruction Subset (`forge-cil`, `forge-interpreter`)
- **Stack & Constants:** `nop`, `dup`, `pop`, `ldnull`, `ldc.i4.m1`, `ldc.i4.0`..`ldc.i4.8`, `ldc.i4.s`, `ldc.i4`, `ldc.i8`, `ldstr`.
- **Arguments, Locals & ByRef Indirects:** `ldarg.*`, `ldarga.*`, `starg.*`, `ldloc.*`, `ldloca.*`, `stloc.*`, `ldind.*`, `stind.*`, `ldflda`.
- **Arithmetic, Bitwise, Comparisons & Conversions:** `add`, `sub`, `mul`, `div`, `div.un`, `rem`, `rem.un`, `neg`, `and`, `or`, `xor`, `not`, `shl`, `shr`, `shr.un`, `ceq`, `cgt`, `cgt.un`, `clt`, `clt.un`, `conv.i1`, `conv.i2`, `conv.i4`, `conv.i8`, `conv.u1`, `conv.u2`, `conv.u4`, `conv.u8`, `conv.i`, `conv.u`.
- **Control Flow:** Short (1-byte) and long (4-byte) `br`, `brfalse`, `brtrue`, `beq`, `bge`, `bgt`, `ble`, `blt`, `bne.un`, `bge.un`, `bgt.un`, `ble.un`, `blt.un`, `switch`.
- **Objects, Fields, Arrays & Dispatch:** `newobj`, `call`, `callvirt` (single-inheritance VTable + polymorphic interface dispatch), `ldfld`, `stfld`, `ldsfld`, `stsfld`, `castclass`, `isinst` (classes + interfaces), `newarr`, `ldlen`, `ldelem.*`, `stelem.*`, `ldelem <T>`, `stelem <T>`, `ret`.
- **Exception Handling, Boxing, Delegates, Generics & Async State Machines:** `throw`, `rethrow`, `leave`, `leave.s`, `endfinally`, `box`, `unbox.any`, `ldftn`, `ldvirtftn`, `initobj`, `constrained.`.

### 3. Verified Core Runtime, CoreLib, Async `Task<T>` & Win64 P/Invoke Surface
- **Precise Non-Moving Mark-Sweep GC (`forge-gc`):** Generational `GcRef` handles (with raw 64-bit encoding for native JIT safepoint root slots), iterative mark traversal across call frames, static fields, interned strings, class fields, arrays, boxed values, delegates, `List<T>`, `Dictionary<K,V>`, and `Task<T>` state; cyclic graph reclamation with deterministic stale-handle detection.
- **CTS Object Model & Interfaces (`forge-cts`):** Topological inheritance resolution, deterministic instance/static field layouts, one-time `.cctor` execution, single-inheritance VTables, `InterfaceImpl` transitive interface closure, `TypeTable::is_assignable_to`, per-class interface dispatch maps, and closed generic type/method specialization.
- **Two-Pass Managed EH (`forge-eh`):** Genuine Pass-1 search and Pass-2 `finally`/`fault` unwind across frames, nested `try`/`catch`/`finally`, `rethrow`, normal `leave` skipping `fault`, plus built-in CLR exception hierarchy (`Exception`, `SystemException`, `NullReferenceException`, `DivideByZeroException`, `IndexOutOfRangeException`, `InvalidCastException`, `OverflowException`, `ArgumentException`, `ArgumentNullException`, `ArgumentOutOfRangeException`, `SynchronizationLockException`, `KeyNotFoundException`, `IOException`, `FileNotFoundException`, `DirectoryNotFoundException`, `DllNotFoundException`, `EntryPointNotFoundException`, `InvalidOperationException`, `AggregateException`).
- **Managed Monitors (`forge-threading`):** Re-entrant `MonitorTable` keyed by `GcRef`, deterministic `ManagedThreadId::MAIN` (`1`), `enter`/`enter_with_flag`/`exit`/`is_entered`/`release_dead_objects`.
- **CoreLib Intrinsics (`forge-corelib` — Phases 6A, 6B & 11A):**
  - **`System.String` & `System.Text.StringBuilder`**
  - **`System.Collections.Generic.List<T>` & GC-traced `Dictionary<K,V>`**
  - **`System.IO.Path`, `System.IO.File`, and `System.IO.Directory`**
  - **`System.Threading.Tasks.Task` & `Task<T>` (Phase 11A):** `Task.FromResult<T>`, `Task.CompletedTask`, `Task.Yield`, `TaskAwaiter`/`TaskAwaiter<T>`, `AsyncTaskMethodBuilder`/`AsyncTaskMethodBuilder<T>`, driving real `.NET 10` compiler-generated `IAsyncStateMachine` structs (chained `async`/`await`, void-like `Task`, exception propagation, and `finally` blocks verified in both Debug & Release builds).
  - **`System.Threading.Monitor`, `System.Math`, `System.Environment`, `System.Console`, `System.Object`**.
- **Win64 `[DllImport]` P/Invoke (Phase 6B):** Metadata `ImplMap`/`ModuleRef` decoding, real Windows DLL loading and symbol resolution via `LoadLibraryW`/`GetProcAddress`, Win64 C ABI integer/UTF-8/UTF-16 string marshaling, and genuine managed `DllNotFoundException` / `EntryPointNotFoundException` propagation (verified live against `kernel32.dll` in `diff_23`).

### 4. Verified Custom Windows x64 JIT Surface (`forge-ir`, `forge-jit`, Phases 7A, 7B & 10B — ADR-005)
- **Clean-Room SSA/CFG IR (`forge-ir`, `#![forbid(unsafe_code)]`)** and **Custom Windows x64 Machine Code Emitter & SEH (`forge-jit`, zero Cranelift):** Safe x86-64 encoder, PE32+ `UNWIND_INFO` registered via `RtlAddFunctionTable` and verified via `RtlLookupFunctionEntry`, strict W^X (`PAGE_READWRITE -> PAGE_EXECUTE_READ + FlushInstructionCache`, zero RWX), Win64 16-byte stack alignment + 32-byte shadow space, guarded integer division/remainder, precise `GcStackMap` tables, `ExecutionMode::TieredJit(TieredConfig)`, per-runtime `JitCodeCache`, audited `extern "win64"` `JitHelperTable`, static field helpers, and live JIT-to-GC safepoint root preservation.
- **Reproducible Release Benchmarks (`benchmarks/forge-bench`, Phase 10B):** Verified `164.80x`–`223.75x` median Release-mode speedups of Tier 1 custom Windows x64 JIT over Tier 0 interpreter across `fib_iter`, `prime_count`, `gcd_batch`, and `sum_loop` with 100% numeric parity, W^X, and SEH verification. See [benchmarks/RESULTS.md](../benchmarks/RESULTS.md).

### 5. Verified Rust-Native Plane Frameworks, Desktop UI, Packaging & Security Audit (Phases 8A–8E, 9A–9C, 10A–10B & 12A)
- **Rust-Native Application, Web, Security, Data, Auth & OpenAPI Stack (Phases 8A–8E):** `forge-config`, `forge-logging`, `forge-telemetry`, `forge-security`, `forge-interop`, `forge-di`, `forge-hosting`, `forge-http`, `forge-web`, `forge-cache`, `forge-resilience`, `forge-data`, `forge-auth` (HS256 RBAC), and `forge-openapi` (OpenAPI 3.1.0), verified by `examples/native-service` and `examples/native-web`.
- **Custom Fluent 2 Desktop UI & Accessibility (Phases 9A–9C, ADR-004):** `forge-win32`, `forge-windows`, `forge-ui-core`, `forge-ui-fluent`, `forge-ui-accessibility`, `forge-ui-d2d` featuring Mica/MicaAlt/Acrylic backdrops, deterministic `AnimationTimeline`, O(visible) 10k–25k virtualized `ListView`, and UIA child-fragment tree integrity verification, verified by `examples/native-window` and `examples/fluent-gallery`.
- **Unified CLI, Deterministic Packaging & Security Audit (Phases 10A, 10B & 12A):** `tools/forge-cli`, `tools/forge-run`, `tools/forge-inspect`, `tools/forge-pack` (deterministic ZIP + `SHA256SUMS.txt` + Windows 11 `AppxManifest.xml` + programmatic workspace `unsafe` auditor), `benchmarks/forge-bench`, and [docs/SECURITY_AUDIT.md](SECURITY_AUDIT.md).

### 6. Automated Verification Suites (`394` Total Passing Tests: `343` Unit/Integration + `51` Doc Tests)
- **`tests/differential/tests/differential_suite.rs` (`27` tests, Debug & Release):** `diff_01`–`diff_26` (including `diff_06a`/`diff_06b`, Phase 6B `Dictionary<K,V>`/`System.IO`/`kernel32.dll` P/Invoke, and Phase 11A `diff_24`–`diff_26` real `.NET 10` C# `async`/`await` `Task<T>` state machines).
- **`tests/differential/tests/jit_differential_suite.rs` (`7` 3-way tests, Debug & Release):** `jit_diff_01`–`jit_diff_07` (`dotnet` vs Tier 0 Interpreter vs Custom Windows x64 JIT, tiered promotion, static field coherence).
- **`tests/differential/tests/adversarial_fuzz_suite.rs` (`5` tests, 2,400+ adversarial cases):** `fuzz_01`–`fuzz_05` covering PE/CLI, metadata tables/heaps/signatures, CIL decoding, mutated runtime execution, and infinite-loop/recursion/overflow bomb guardrails.
- **`tools/forge-pack/tests/pack_integration.rs`:** Deterministic ZIP reproducibility, single-bit tamper rejection, Windows 11 `AppxManifest.xml` XML-injection rejection, RAII temp cleanup, and live workspace `unsafe` boundary enforcement (`40/43` `#![forbid(unsafe_code)]`, `224` audited `src/` `unsafe` sites, `0` violations).

## Explicitly Unsupported / Not Yet Implemented

The following are **not yet implemented** and MUST NOT be claimed as supported:

- **JIT Remaining Gaps:**
  - **No JIT Heap Allocation (`newobj`/`newarr`), Instance Field Access, or GC Write Barriers Yet:** Methods allocating managed objects, accessing instance fields, or manipulating arrays/strings fall back cleanly to Tier 0 (`forge-interpreter`) and are marked `Tier0Only`.
  - **No Native JIT-to-Managed EH Unwinding Yet:** Methods declaring `try`/`catch`/`finally` exception clauses stay on Tier 0 (`forge-interpreter`); guarded Tier 1 division faults (`DivideByZeroException`, `OverflowException`) propagate cleanly back to enclosing Tier 0 frames.
  - **No Tier 2 Optimizing JIT Yet:** Native codegen is currently a clean-room Tier 1 baseline x64 JIT (register allocation, SSA optimizations, inlining, and SIMD/intrinsics remain future Phase 12B+ work).
- **Managed BCL & Runtime Remaining Gaps:**
  - **No Multi-Threaded OS Thread Scheduler or `ThreadPool`:** `forge-threading` models deterministic single-thread re-entrant monitors (`ManagedThreadId::MAIN`), and `async`/`await` `Task<T>` runs cooperatively on the single-threaded runtime; OS thread spawning (`System.Threading.Thread`) and concurrent multi-threaded scheduling remain future Phase 11B+ work.
  - **No `System.Net`, `System.Text.Json`, or Full BCL Collections (LINQ, `IEnumerator<T>`, `HashSet<T>`, `Queue<T>`).**
  - **No `Span<T>`, `ref struct`, Floating-Point (`float`/`double`), `decimal`, Multicast Delegate Combining, or EH `filter` (`when`) Clauses.**
  - **No COM ABI Interop, Reflection Emit / Dynamic Methods, EventPipe Diagnostics, or Hardware SIMD Intrinsics.**
- **Production Release & Security Gaps (`NOT VERIFIED / PENDING` — see [docs/SECURITY_AUDIT.md](SECURITY_AUDIT.md)):**
  - **No External Third-Party Security Audit Yet.**
  - **No Authenticode Code-Signing Certificate or Signed `MakeAppx` MSIX Binary Packaging Yet.**
  - **No ARM64 (`aarch64-pc-windows-msvc`) Target Support Yet.**

The following remain **explicitly out of scope** unless approved by a future ADR:

- Legacy **.NET Framework 1.x–4.x** (`mscorlib` 4.0 full framework, AppDomains, Code Access Security, .NET Remoting).
- **WinForms**, **WPF**, and **WinUI 3 / XAML** desktop UI frameworks (replaced by FORGE's custom Direct2D / DirectWrite Fluent 2 engine per ADR-004).
- **Cranelift** JIT backend (replaced by FORGE's custom Windows x64 JIT per ADR-005).
- **Mixed-mode C++/CLI** assemblies.
- **32-bit x86** or non-Windows x64 native JIT targets during initial phases.
- **Unverified claims** of binary compatibility with arbitrary NuGet packages before L3 differential gates pass.
