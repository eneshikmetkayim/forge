# FORGE

> **Status:** `VS-001..VS-007`, **Phase 5A**, **Phase 5B**, **Phase 6A**, **Phase 6B**, **Phase 7A**, **Phase 7B**, **Phase 8A**, **Phase 8B**, **Phase 8C**, **Phase 9A**, **Phase 9B**, **Phase 10A**, and **Phase 10B** Verified *(Phase 9C In Progress)*.  
> **Verified .NET 10 LTS Compatibility:** **L1 CLI = Substantial Core Subset Verified** *(not full L1)* | **L2 Modern .NET = CoreLib & P/Invoke Subset Verified** *(not full L2)* | **L3 = 0% (Not Started)** | **L4 = 0% Full L4 (Early Native x64 Tiered JIT Subset Verified)**. See [docs/COMPATIBILITY.md](docs/COMPATIBILITY.md).

**FORGE** (provisional codename) is a clean-room, Rust-implemented software platform and managed CLR execution stack targeting Windows 11 x64 (`x86_64-pc-windows-msvc`), verified against **.NET 10 LTS** and **ECMA-335 6th Edition**.

> **Honest Scope Note:** `ForgeCLR` executes verified `.NET 10` (`net10.0`) assemblies purely in Rust via its reference CIL interpreter (Tier 0) and custom Windows x64 tiered native JIT (Tier 1, ADR-005, zero Cranelift)—supporting managed classes/inheritance/interfaces, 1D arrays, precise mark-sweep GC (`forge-gc`), two-pass managed exception handling (`forge-eh`), boxing/unboxing, delegates, closed generics, re-entrant `lock`/`Monitor` (`forge-threading`), a verified CoreLib subset (`forge-corelib`: `String`, `StringBuilder`, `List<T>`, GC-traced `Dictionary<K,V>`, `System.IO.Path`/`File`/`Directory`, `Monitor`, `Math`, `Environment`, `Console`, `Object`), real Win64 `[DllImport]` P/Invoke (`crates/forge-interop` with `DllNotFoundException`/`EntryPointNotFoundException`), W^X native x64 codegen with `RtlAddFunctionTable` SEH, hot-method promotion (`ExecutionMode::TieredJit`), static field helpers, and live JIT-to-GC safepoint root preservation—without loading Microsoft's `CoreCLR`. It does **not** yet implement JIT heap allocation/write barriers, JIT-to-managed EH unwinding, Tier 2 optimizing JIT, OS multi-threaded scheduling, `Task`/`async`/`await`, `System.Net`, `System.Text.Json`, or `Span<T>`.

## Architectural Highlights

- **Two Explicit Execution Planes:**
  - **Rust-Native Plane** (`crates/`, `platforms/`, `frameworks/`, `desktop/`, `tools/`, `benchmarks/`, `examples/native-*`, `examples/fluent-gallery`): deterministic Rust systems code, isolated Windows 11 platform layer via `windows-rs` (`0.101.x`), Rust-native service/HTTP/web/OpenTelemetry/interop/caching/resilience frameworks (`Phase 8A/8B/8C`), unified `forge` developer CLI (`Phase 10A/10B`), and a custom Direct2D / DirectWrite Fluent 2 desktop UI engine with Windows UIA accessibility (`Phase 9A/9B`, Phase 9C in progress; no WinUI 3, no `windows-reactor`).
  - **Managed CLR Plane — ForgeCLR** (`runtime/`): clean-room ECMA-335 / `.NET 10 LTS` runtime combining a correctness-first Tier 0 CIL interpreter with a custom Windows x64 Tier 1 baseline & tiered JIT backend (`forge-ir`, `forge-jit`: custom SSA/CFG IR, custom x64 machine code emitter, strict W^X, precise GC stack maps & safepoint polls, Win64 runtime helper bridge, and Windows x64 SEH via `RtlAddFunctionTable`; no Cranelift).
- **Strict Boundaries:** Explicit C ABI / COM ABI / P/Invoke interop only; Rust ownership is never substituted for CLR GC; Rust `panic!` is never used for CLR exceptions; core runtime never depends on desktop UI.

## Current Workspace Contents

- **Foundation, Observability & Interop (`crates/` — Phases 1, 6B, 8A, 8B & 8C):**
  - [`crates/forge-foundation`](crates/forge-foundation) — `#![forbid(unsafe_code)]`, `#![deny(missing_docs)]` shared error taxonomy (`ForgeError`, `ErrorDomain`, `ErrorCode`, `Result<T>`) and platform/runtime contracts.
  - [`crates/forge-config`](crates/forge-config) — layered typed configuration loader (files, environment variables, in-memory overrides).
  - [`crates/forge-logging`](crates/forge-logging) — structured logging built on `tracing` / `tracing-subscriber`.
  - [`crates/forge-telemetry`](crates/forge-telemetry) — OpenTelemetry tracing and metrics integration (`opentelemetry` / `opentelemetry_sdk`).
  - [`crates/forge-interop`](crates/forge-interop) — explicit C ABI boundary types, generational `HandleTable`, UTF-8/UTF-16 marshaling, zero-panic `extern "C"` unwind guards, and real Win64 `[DllImport]` P/Invoke dispatcher.
- **Windows 11 Native Platform (`platforms/`):**
  - [`platforms/forge-win32`](platforms/forge-win32) — isolated `windows-rs` (`0.101.x`) Win32, COM, Direct2D, DirectWrite, clipboard/input, UIA, W^X virtual memory, `RtlAddFunctionTable` SEH, and Windows 11 OS/DPI/theme boundary layer.
  - [`platforms/forge-windows`](platforms/forge-windows) — safe high-level Windows 11 application window, theme, probe, and W^X `ExecutableCodeBuffer` API.
- **Rust-Native Application, Web, Caching & Resilience Frameworks (`frameworks/` — Phases 8A, 8B & 8C):**
  - [`frameworks/forge-di`](frameworks/forge-di) — typed dependency injection container with singleton, scoped, and transient lifetimes.
  - [`frameworks/forge-hosting`](frameworks/forge-hosting) — async service host lifecycle (`tokio`) with graceful shutdown and health checks.
  - [`frameworks/forge-http`](frameworks/forge-http) — HTTP/1.1 & HTTP/2 client/server primitives built on `hyper` and `tower`.
  - [`frameworks/forge-web`](frameworks/forge-web) — ergonomic Rust-native web routing, middleware, JSON extraction, and telemetry integration.
  - [`frameworks/forge-cache`](frameworks/forge-cache) — `#![forbid(unsafe_code)]` deterministic clock and bounded thread-safe O(1) TTL + LRU `MemoryCache`.
  - [`frameworks/forge-resilience`](frameworks/forge-resilience) — `#![forbid(unsafe_code)]` deterministic Retry, Circuit Breaker, Timeout, and Tower `ResilienceLayer`.
- **Custom Fluent 2 Desktop UI Plane (`desktop/` — Phases 9A & 9B; 9C In Progress):**
  - [`desktop/forge-ui-core`](desktop/forge-ui-core) — `#![forbid(unsafe_code)]` scene graph, layout engine, and interactive control state primitives.
  - [`desktop/forge-ui-fluent`](desktop/forge-ui-fluent) — Fluent 2 design tokens, typography, elevation, and interactive control themes.
  - [`desktop/forge-ui-accessibility`](desktop/forge-ui-accessibility) — Windows UI Automation (`UIA`) accessibility bridge.
  - [`desktop/forge-ui-d2d`](desktop/forge-ui-d2d) — custom Direct2D / DirectWrite renderer and host loop.
- **Managed CLR Plane — ForgeCLR (`runtime/` — Phases 3–7B):**
  - [`runtime/forge-pe`](runtime/forge-pe) — pure-Rust `PE32`/`PE32+`, `IMAGE_COR20_HEADER`, and `BSJB` metadata root parser.
  - [`runtime/forge-metadata`](runtime/forge-metadata) — `#~`/`#-` metadata table (including `InterfaceImpl`, `ModuleRef`, `ImplMap`, `TypeSpec`, `GenericParam`, `MethodSpec`), heap (`#Strings`, `#US`, `#Blob`, `#GUID`), signature, and method body/EH section decoder.
  - [`runtime/forge-cil`](runtime/forge-cil) — verified `ECMA-335` Partition III `CIL` instruction decoder with structured errors.
  - [`runtime/forge-gc`](runtime/forge-gc) — `#![forbid(unsafe_code)]` deterministic non-moving mark-sweep managed heap with generational `GcRef` handles and precise reference tracing (including `List<T>` and `Dictionary<K,V>`).
  - [`runtime/forge-cts`](runtime/forge-cts) — Common Type System loader, topological inheritance, field layout, VTables, `InterfaceImpl` assignability & polymorphic interface dispatch, closed generics, and `.cctor` static storage.
  - [`runtime/forge-eh`](runtime/forge-eh) — `#![forbid(unsafe_code)]` two-pass `ECMA-335` I §12.4.2 managed exception handling state machine (`try`/`catch`/`finally`/`fault`/`rethrow`/`leave`).
  - [`runtime/forge-threading`](runtime/forge-threading) — `#![forbid(unsafe_code)]` managed `ManagedThreadId` and re-entrant `MonitorTable` for `System.Threading.Monitor` / C# `lock`.
  - [`runtime/forge-corelib`](runtime/forge-corelib) — `#![forbid(unsafe_code)]` modular CoreLib / BCL intrinsics (`String`, `StringBuilder`, `List<T>`, `Dictionary<K,V>`, `System.IO.Path`/`File`/`Directory`, `Monitor`, `Math`, `Environment`, `Console`, `Object`).
  - [`runtime/forge-ir`](runtime/forge-ir) — `#![forbid(unsafe_code)]` typed SSA/CFG IR, verified CIL-to-IR lowering, static field ops, and active GC safepoint poll metadata (Phase 7A/7B).
  - [`runtime/forge-jit`](runtime/forge-jit) — custom Windows x64 baseline & tiered JIT compiler, x86-64 machine code encoder, PE32+ `UNWIND_INFO` SEH generator, strict W^X execution engine, per-runtime `JitCodeCache`, and audited `extern "win64"` `JitHelperTable` / `JitRuntimeContext` bridge (Phase 7A/7B, zero Cranelift).
  - [`runtime/forge-interpreter`](runtime/forge-interpreter) — `#![forbid(unsafe_code)]` clean-room Tier 0 stack-based `CIL` reference interpreter with Tier 0 -> Tier 1 hot-method promotion and Win64 P/Invoke integrating `forge-gc`, `forge-cts`, `forge-eh`, `forge-threading`, `forge-corelib`, `forge-interop`, and `forge-jit`.
  - [`runtime/forge-clr`](runtime/forge-clr) — high-level independent `ForgeClrRuntime` execution facade supporting `InterpreterOnly`, `JitWithInterpreterFallback`, and `TieredJit(TieredConfig)`.
- **CLI, Benchmarks, Examples & Differential Verification (`tools/`, `benchmarks/`, `examples/`, `tests/`):**
  - [`tools/forge-cli`](tools/forge-cli) — `#![forbid(unsafe_code)]` unified `forge` CLI & developer SDK (`doctor`, `compat`, `inspect`, `run --interpreter|--jit|--tiered`, `new`).
  - [`tools/forge-inspect`](tools/forge-inspect) — standalone CLI to inspect managed `.NET 10` PE metadata and disassemble `CIL`.
  - [`tools/forge-run`](tools/forge-run) — standalone CLI to execute `.NET 10` `.dll` assemblies on `ForgeCLR` (`--interpreter`, `--jit`, `--tiered`, `--hot-threshold`) without Microsoft's `CoreCLR`.
  - [`benchmarks/forge-bench`](benchmarks/forge-bench) — `#![forbid(unsafe_code)]` reproducible Tier 0 vs Tier 1 Release benchmark suite (`fib_iter`, `prime_count`, `gcd_batch`, `sum_loop`) with verified output parity, W^X, and SEH checks. See [benchmarks/RESULTS.md](benchmarks/RESULTS.md).
  - [`examples/managed-hello`](examples/managed-hello) — C# `net10.0` console application executed identically on `.NET 10 LTS` and `ForgeCLR`.
  - [`examples/native-window`](examples/native-window) — Rust-native Windows 11 Direct2D/DirectWrite desktop window (`VS-006`).
  - [`examples/fluent-gallery`](examples/fluent-gallery) — Fluent 2 custom Direct2D/DirectWrite interactive control gallery with UIA accessibility (`Phase 9A/9B`).
  - [`examples/native-service`](examples/native-service) — Rust-native hosted background service demonstrating `forge-config`, `forge-logging`, `forge-di`, and `forge-hosting` (`Phase 8A`).
  - [`examples/native-web`](examples/native-web) — Rust-native HTTP/web service demonstrating `forge-http`, `forge-web`, and `forge-telemetry` (`Phase 8B`).
  - [`tests/differential`](tests/differential) — automated `.NET 10 LTS` vs `ForgeCLR` differential verification suite (24 interpreter + 7 3-way custom x64 JIT tests across `Debug` and `Release`).

## Prerequisites

- **OS:** Windows 11 x64 (`x86_64-pc-windows-msvc`)
- **Rust:** `1.100.0` (pinned via `rust-toolchain.toml` with `rustfmt` and `clippy`)
- **Reference Runtime:** Microsoft `.NET 10 LTS` SDK (`10.0.x`)

## Quick Start & Verification

Run the mandatory workspace quality gates (including all `.NET 10 LTS` vs `ForgeCLR` differential suites):

```powershell
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo test --workspace --doc
```

Use the unified `forge` CLI for environment checks, honest compatibility reports, scaffolding, inspection, and tiered JIT execution:

```powershell
cargo run --bin forge -- doctor
cargo run --bin forge -- compat
cargo run --bin forge -- new --list
cargo run --bin forge -- new managed-console ./my-app

dotnet build examples/managed-hello/ManagedHello.csproj -c Release -o target/managed-hello-out
cargo run --bin forge -- inspect target/managed-hello-out/ManagedHello.dll --disasm
cargo run --bin forge -- run target/managed-hello-out/ManagedHello.dll --tiered --hot-threshold 2 --json
```

Run the reproducible Release-mode Tier 0 vs Tier 1 custom Windows x64 JIT benchmark suite (measured results recorded in [benchmarks/RESULTS.md](benchmarks/RESULTS.md)):

```powershell
cargo run --release -p forge-bench -- --warmup 3 --iterations 25 --json
```

Run the independent Rust-native Windows 11 Direct2D/DirectWrite smoke tests:

```powershell
cargo run --bin forge-native-window -- --smoke-test
cargo run --bin forge-fluent-gallery -- --smoke-test
```

## Documentation Map

- [Project Vision](docs/PROJECT_VISION.md)
- [Architecture](docs/ARCHITECTURE.md)
- [Architecture Decision Records (ADR-001..ADR-005) & Risk Register](architecture/DECISIONS.md)
- [Crate Dependency Graph](architecture/diagrams/crate-dependency-graph.md)
- [Roadmap & Vertical Slices](docs/ROADMAP.md)
- [Compatibility Matrix (vs. .NET 10 LTS)](docs/COMPATIBILITY.md)
- [Tier 0 vs Tier 1 Release Benchmark Results](benchmarks/RESULTS.md)
- [Dependencies Policy & Evaluations](docs/DEPENDENCIES.md)
- [Development Guide](docs/DEVELOPMENT.md)
- [Testing Strategy](docs/TESTING.md)
- [Specifications: Runtime](specifications/runtime/README.md) | [Platform](specifications/platform/README.md) | [Interop](specifications/interop/README.md)
- [Contributing](CONTRIBUTING.md) | [Security Policy](SECURITY.md) | [Agent Rules](AGENTS.md)

## License

Dual-licensed under **MIT** ([LICENSE-MIT](LICENSE-MIT)) or **Apache-2.0** ([LICENSE-APACHE](LICENSE-APACHE)), at your option. See [LICENSE](LICENSE).
