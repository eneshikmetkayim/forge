# FORGE

> **Status:** `VS-001..VS-007`, **Phase 5A**, **Phase 5B**, **Phase 6A**, **Phase 6B**, **Phase 7A**, **Phase 7B**, **Phase 8A**, **Phase 8B**, **Phase 8C**, **Phase 8D**, **Phase 8E**, **Phase 9A**, **Phase 9B**, **Phase 9C**, **Phase 10A**, **Phase 10B**, **Phase 11A**, and **Phase 12A** Verified.  
> **Workspace Scale & Verification:** **43 crates** (`40/43` `#![forbid(unsafe_code)]`, `224` audited non-test `src/` `unsafe` sites across 3 FFI/JIT crates with `0` violations) · **`394` passing workspace tests** (`343` unit/integration + `51` doc tests, `0` failed, `0` ignored).  
> **Verified .NET 10 LTS Compatibility:** **L1 CLI = Substantial Core Subset Verified** *(not full L1)* | **L2 Modern .NET = CoreLib, P/Invoke & Single-Threaded `async`/`await` `Task<T>` Subset Verified** *(not full L2)* | **L3 = 0% (Not Started)** | **L4 = 0% Full L4 (Early Native x64 Tiered JIT Subset Verified)**. See [docs/COMPATIBILITY.md](docs/COMPATIBILITY.md) and [docs/SECURITY_AUDIT.md](docs/SECURITY_AUDIT.md).

**FORGE** (provisional codename) is a clean-room, Rust-implemented software platform and managed CLR execution stack targeting Windows 11 x64 (`x86_64-pc-windows-msvc`), verified against **.NET 10 LTS** and **ECMA-335 6th Edition**.

> **Honest Scope Note:** `ForgeCLR` executes verified `.NET 10` (`net10.0`) assemblies purely in Rust via its reference CIL interpreter (Tier 0) and custom Windows x64 tiered native JIT (Tier 1, ADR-005, zero Cranelift)—supporting managed classes/inheritance/interfaces, 1D arrays, precise mark-sweep GC (`forge-gc`), two-pass managed exception handling (`forge-eh`), boxing/unboxing, delegates, closed generics, re-entrant `lock`/`Monitor` (`forge-threading`), a verified CoreLib subset (`forge-corelib`: `String`, `StringBuilder`, `List<T>`, GC-traced `Dictionary<K,V>`, `System.IO.Path`/`File`/`Directory`, `Task`/`Task<T>` + compiler-generated C# `async`/`await` `IAsyncStateMachine` execution, `Monitor`, `Math`, `Environment`, `Console`, `Object`), real Win64 `[DllImport]` P/Invoke (`crates/forge-interop` with `DllNotFoundException`/`EntryPointNotFoundException`), W^X native x64 codegen with `RtlAddFunctionTable` SEH, hot-method promotion (`ExecutionMode::TieredJit`), static field helpers, live JIT-to-GC safepoint root preservation, and 2,400+ deterministic adversarial fuzz cases—without loading Microsoft's `CoreCLR`. It does **not** yet implement JIT heap allocation/write barriers, JIT-to-managed EH unwinding, Tier 2 optimizing JIT, multi-threaded OS thread scheduling, `System.Net`, `System.Text.Json`, `Span<T>`, external third-party security audit, or Authenticode code-signed MSIX binary packaging.

## Architectural Highlights

- **Two Explicit Execution Planes:**
  - **Rust-Native Plane** (`crates/`, `platforms/`, `frameworks/`, `desktop/`, `tools/`, `benchmarks/`, `examples/native-*`, `examples/fluent-gallery`): deterministic Rust systems code, isolated Windows 11 platform layer via `windows-rs` (`0.101.x`), Rust-native service/HTTP/web/OpenTelemetry/interop/caching/resilience/security/data/HS256-auth/OpenAPI-3.1 frameworks (`Phases 8A–8E`), unified `forge` CLI, deterministic `forge-pack` bundler & `unsafe` auditor (`Phases 10A/10B/12A`), and a custom Direct2D / DirectWrite Fluent 2 desktop UI engine with Windows 11 Mica/Acrylic backdrops, deterministic animation timelines, O(visible) 10k–25k virtualized `ListView`, and Windows UIA child-fragment accessibility (`Phases 9A–9C`; no WinUI 3, no `windows-reactor`).
  - **Managed CLR Plane — ForgeCLR** (`runtime/`): clean-room ECMA-335 / `.NET 10 LTS` runtime combining a correctness-first Tier 0 CIL interpreter (including real C# `async`/`await` `Task<T>` state machines and 2,400+ adversarial fuzz guardrails) with a custom Windows x64 Tier 1 baseline & tiered JIT backend (`forge-ir`, `forge-jit`: custom SSA/CFG IR, custom x64 machine code emitter, strict W^X, precise GC stack maps & safepoint polls, Win64 runtime helper bridge, and Windows x64 SEH via `RtlAddFunctionTable`; no Cranelift).
- **Strict Boundaries:** Explicit C ABI / COM ABI / P/Invoke interop only; Rust ownership is never substituted for CLR GC; Rust `panic!` is never used for CLR exceptions; core runtime never depends on desktop UI; `40/43` crates enforce `#![forbid(unsafe_code)]`.

## Current Workspace Contents (43 Crates Across 6 Layers)

- **Layer 1 — Foundation, Security, Observability & Interop (`crates/` — 6 crates):**
  - [`crates/forge-foundation`](crates/forge-foundation) — `#![forbid(unsafe_code)]`, `#![deny(missing_docs)]` shared error taxonomy (`ForgeError`, `ErrorDomain`, `ErrorCode`, `Result<T>`) and platform/runtime contracts.
  - [`crates/forge-config`](crates/forge-config) — `#![forbid(unsafe_code)]` layered typed configuration loader (files, environment variables, in-memory overrides).
  - [`crates/forge-logging`](crates/forge-logging) — `#![forbid(unsafe_code)]` structured logging built on `tracing` / `tracing-subscriber`.
  - [`crates/forge-telemetry`](crates/forge-telemetry) — `#![forbid(unsafe_code)]` OpenTelemetry tracing and metrics integration (`opentelemetry` / `opentelemetry_sdk`).
  - [`crates/forge-security`](crates/forge-security) — `#![forbid(unsafe_code)]` zeroizing redacted `SecretString`/`SecretBytes`, constant-time comparison, and audited RustCrypto SHA-256 / HMAC-SHA256 primitives (`Phase 8D`).
  - [`crates/forge-interop`](crates/forge-interop) — explicit C ABI boundary types, generational `HandleTable`, UTF-8/UTF-16 marshaling, zero-panic `extern "C"` unwind guards, and real Win64 `[DllImport]` P/Invoke dispatcher (audited `unsafe` allowlist).
- **Layer 2 — Windows 11 Native Platform (`platforms/` — 2 crates):**
  - [`platforms/forge-win32`](platforms/forge-win32) — isolated `windows-rs` (`0.101.x`) Win32, COM, Direct2D, DirectWrite, DWM Mica/Acrylic backdrops, clipboard/input, UIA, W^X virtual memory, `RtlAddFunctionTable` SEH, and Windows 11 OS/DPI/theme boundary layer (audited `unsafe` allowlist).
  - [`platforms/forge-windows`](platforms/forge-windows) — `#![forbid(unsafe_code)]` safe high-level Windows 11 application window, theme, backdrop, probe, and W^X `ExecutableCodeBuffer` API.
- **Layer 3 — Managed CLR Plane (`runtime/` — 12 crates, Phases 3–7B & 11A):**
  - [`runtime/forge-pe`](runtime/forge-pe) — `#![forbid(unsafe_code)]` pure-Rust `PE32`/`PE32+`, `IMAGE_COR20_HEADER`, and `BSJB` metadata root parser hardened against adversarial inputs.
  - [`runtime/forge-metadata`](runtime/forge-metadata) — `#![forbid(unsafe_code)]` `#~`/`#-` metadata table (including `InterfaceImpl`, `ModuleRef`, `ImplMap`, `TypeSpec`, `GenericParam`, `MethodSpec`), heap (`#Strings`, `#US`, `#Blob`, `#GUID`), signature, and method body/EH section decoder.
  - [`runtime/forge-cil`](runtime/forge-cil) — `#![forbid(unsafe_code)]` verified `ECMA-335` Partition III `CIL` instruction decoder with structured errors and switch/branch bounds checks.
  - [`runtime/forge-gc`](runtime/forge-gc) — `#![forbid(unsafe_code)]` deterministic non-moving mark-sweep managed heap with generational `GcRef` handles and precise reference tracing (objects, arrays, strings, `List<T>`, `Dictionary<K,V>`, `Task<T>` & `AsyncTaskMethodBuilder` state).
  - [`runtime/forge-cts`](runtime/forge-cts) — `#![forbid(unsafe_code)]` Common Type System loader, topological inheritance, field layout, VTables, `InterfaceImpl` assignability & polymorphic interface dispatch, closed generics, and `.cctor` static storage.
  - [`runtime/forge-eh`](runtime/forge-eh) — `#![forbid(unsafe_code)]` two-pass `ECMA-335` I §12.4.2 managed exception handling state machine (`try`/`catch`/`finally`/`fault`/`rethrow`/`leave`).
  - [`runtime/forge-threading`](runtime/forge-threading) — `#![forbid(unsafe_code)]` managed `ManagedThreadId` and re-entrant `MonitorTable` for `System.Threading.Monitor` / C# `lock`.
  - [`runtime/forge-corelib`](runtime/forge-corelib) — `#![forbid(unsafe_code)]` modular CoreLib / BCL intrinsics (`String`, `StringBuilder`, `List<T>`, `Dictionary<K,V>`, `System.IO.Path`/`File`/`Directory`, `Task`/`Task<T>`/`TaskAwaiter`/`AsyncTaskMethodBuilder`, `Monitor`, `Math`, `Environment`, `Console`, `Object`).
  - [`runtime/forge-ir`](runtime/forge-ir) — `#![forbid(unsafe_code)]` typed SSA/CFG IR, verified CIL-to-IR lowering, static field ops, and active GC safepoint poll metadata (Phase 7A/7B).
  - [`runtime/forge-jit`](runtime/forge-jit) — custom Windows x64 baseline & tiered JIT compiler, safe x86-64 encoder, PE32+ `UNWIND_INFO` SEH generator, strict W^X execution engine, per-runtime `JitCodeCache`, and audited `extern "win64"` `trampoline.rs` helper bridge (Phase 7A/7B, zero Cranelift; audited `unsafe` allowlist).
  - [`runtime/forge-interpreter`](runtime/forge-interpreter) — `#![forbid(unsafe_code)]` clean-room Tier 0 stack-based `CIL` reference interpreter with Tier 0 -> Tier 1 hot-method promotion, real C# `async`/`await` state-machine driving, Win64 P/Invoke, and deterministic step/recursion guardrails.
  - [`runtime/forge-clr`](runtime/forge-clr) — `#![forbid(unsafe_code)]` high-level independent `ForgeClrRuntime` execution facade supporting `InterpreterOnly`, `JitWithInterpreterFallback`, and `TieredJit(TieredConfig)`.
- **Layer 4 — Rust-Native Application, Web, Data, Auth & OpenAPI Frameworks (`frameworks/` — 9 crates, Phases 8A–8E):**
  - [`frameworks/forge-di`](frameworks/forge-di) — `#![forbid(unsafe_code)]` typed dependency injection container with singleton, scoped, and transient lifetimes.
  - [`frameworks/forge-hosting`](frameworks/forge-hosting) — `#![forbid(unsafe_code)]` async service host lifecycle (`tokio`) with graceful shutdown and health checks.
  - [`frameworks/forge-http`](frameworks/forge-http) — `#![forbid(unsafe_code)]` HTTP/1.1 & HTTP/2 client/server primitives built on `hyper` and `tower`.
  - [`frameworks/forge-web`](frameworks/forge-web) — `#![forbid(unsafe_code)]` ergonomic Rust-native web routing, middleware, JSON extraction, and telemetry integration.
  - [`frameworks/forge-cache`](frameworks/forge-cache) — `#![forbid(unsafe_code)]` deterministic clock and bounded thread-safe O(1) TTL + LRU `MemoryCache` (`Phase 8C`).
  - [`frameworks/forge-resilience`](frameworks/forge-resilience) — `#![forbid(unsafe_code)]` deterministic Retry, Circuit Breaker, Timeout, and Tower `ResilienceLayer` (`Phase 8C`).
  - [`frameworks/forge-data`](frameworks/forge-data) — `#![forbid(unsafe_code)]` injection-safe SQL `Identifier`, parameterized multi-dialect `QueryBuilder`, transactional `InMemoryDataStore`, and SHA-256-verified idempotent `MigrationRunner` (`Phase 8D`).
  - [`frameworks/forge-auth`](frameworks/forge-auth) — `#![forbid(unsafe_code)]` strict `alg=HS256`-pinned JWT issuance/verification with `SecretBytes` keys, deterministic clock injection, and RBAC `AuthPolicy` (`401`/`403` RFC 7807) (`Phase 8E`).
  - [`frameworks/forge-openapi`](frameworks/forge-openapi) — `#![forbid(unsafe_code)]` typed `OpenAPI` 3.1.0 specification model, fluent builder, and `/openapi.json` integration (`Phase 8E`).
- **Layer 5 — Custom Fluent 2 Desktop UI Plane (`desktop/` — 4 crates, Phases 9A–9C):**
  - [`desktop/forge-ui-core`](desktop/forge-ui-core) — `#![forbid(unsafe_code)]` scene graph, layout engine, deterministic `AnimationTimeline`, `VirtualListViewport` (verified to 25,000 rows), accessibility tree integrity checks, and interactive control state primitives.
  - [`desktop/forge-ui-fluent`](desktop/forge-ui-fluent) — `#![forbid(unsafe_code)]` Fluent 2 design tokens, typography, elevation, interactive widgets, and O(visible) virtualized `ListView`.
  - [`desktop/forge-ui-accessibility`](desktop/forge-ui-accessibility) — `#![forbid(unsafe_code)]` Windows UI Automation (`UIA`) accessibility session & child-fragment bridge.
  - [`desktop/forge-ui-d2d`](desktop/forge-ui-d2d) — `#![forbid(unsafe_code)]` custom Direct2D / DirectWrite renderer, Mica/Acrylic backdrop host integration, and event loop.
- **Layer 6 — CLI, Packaging, Benchmarks, Verification & Examples (`tools/`, `benchmarks/`, `tests/`, `examples/` — 10 crates):**
  - [`tools/forge-cli`](tools/forge-cli) — `#![forbid(unsafe_code)]` unified `forge` CLI & developer SDK (`doctor`, `compat`, `inspect`, `run --interpreter|--jit|--tiered`, `new`).
  - [`tools/forge-inspect`](tools/forge-inspect) — `#![forbid(unsafe_code)]` standalone CLI to inspect managed `.NET 10` PE metadata and disassemble `CIL`.
  - [`tools/forge-pack`](tools/forge-pack) — `#![forbid(unsafe_code)]` deterministic portable ZIP + `SHA256SUMS.txt` bundler/verifier, Windows 11 `AppxManifest.xml` generator/validator, and programmatic workspace `unsafe` auditor (`Phase 12A`).
  - [`tools/forge-run`](tools/forge-run) — `#![forbid(unsafe_code)]` standalone CLI to execute `.NET 10` `.dll` assemblies on `ForgeCLR` (`--interpreter`, `--jit`, `--tiered`, `--hot-threshold`) without Microsoft's `CoreCLR`.
  - [`benchmarks/forge-bench`](benchmarks/forge-bench) — `#![forbid(unsafe_code)]` reproducible Tier 0 vs Tier 1 Release benchmark suite (`fib_iter`, `prime_count`, `gcd_batch`, `sum_loop`: `164.80x`–`223.75x` median speedup) with verified output parity, W^X, and SEH checks. See [benchmarks/RESULTS.md](benchmarks/RESULTS.md).
  - [`tests/differential`](tests/differential) — `#![forbid(unsafe_code)]` automated `.NET 10 LTS` vs `ForgeCLR` verification suite (`27` interpreter differential tests including `async`/`await` `Task<T>`, `7` 3-way custom x64 JIT tests, and `5` adversarial fuzz/guardrail tests covering 2,400+ mutated cases).
  - [`examples/managed-hello`](examples/managed-hello) — C# `net10.0` console application executed identically on `.NET 10 LTS` and `ForgeCLR` *(non-Cargo C# fixture)*.
  - [`examples/native-window`](examples/native-window) — `#![forbid(unsafe_code)]` Rust-native Windows 11 Direct2D/DirectWrite desktop window (`VS-006`).
  - [`examples/fluent-gallery`](examples/fluent-gallery) — `#![forbid(unsafe_code)]` Fluent 2 custom Direct2D/DirectWrite gallery featuring Mica backdrop, animation engine, 10,000-row virtualized `ListView`, and UIA child-fragment tree (`Phases 9A–9C`).
  - [`examples/native-service`](examples/native-service) — `#![forbid(unsafe_code)]` Rust-native hosted background service demonstrating `forge-config`, `forge-logging`, `forge-di`, and `forge-hosting` (`Phase 8A`).
  - [`examples/native-web`](examples/native-web) — `#![forbid(unsafe_code)]` Rust-native HTTP/web service demonstrating `forge-http`, `forge-web`, `forge-telemetry`, `forge-auth` (HS256 RBAC), and `forge-openapi` (OpenAPI 3.1.0 `/openapi.json`) (`Phases 8B & 8E`).

## Prerequisites

- **OS:** Windows 11 x64 (`x86_64-pc-windows-msvc`)
- **Rust:** `1.100.0` (pinned via `rust-toolchain.toml` with `rustfmt` and `clippy`)
- **Reference Runtime:** Microsoft `.NET 10 LTS` SDK (`10.0.x`)

## Quick Start & Verification

Run the mandatory workspace quality gates (all 43 crates, `394` total tests: `343` unit/integration + `51` doc tests):

```powershell
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo test --workspace --doc
```

Use the unified `forge` CLI and `forge-pack` packaging utility:

```powershell
cargo run --bin forge -- doctor
cargo run --bin forge -- compat
cargo run --bin forge -- new --list
cargo run --bin forge -- new managed-console ./my-app

dotnet build examples/managed-hello/ManagedHello.csproj -c Release -o target/managed-hello-out
cargo run --bin forge -- inspect target/managed-hello-out/ManagedHello.dll --disasm
cargo run --bin forge -- run target/managed-hello-out/ManagedHello.dll --tiered --hot-threshold 2 --json

cargo run --bin forge-pack -- --help
```

Run the reproducible Release-mode Tier 0 vs Tier 1 custom Windows x64 JIT benchmark suite (measured results recorded in [benchmarks/RESULTS.md](benchmarks/RESULTS.md)):

```powershell
cargo run --release -p forge-bench -- --warmup 3 --iterations 25 --json
```

Run the independent Rust-native Windows 11 Direct2D/DirectWrite and Web smoke tests:

```powershell
cargo run --bin forge-native-window -- --smoke-test
cargo run --bin forge-fluent-gallery -- --smoke-test
cargo run --bin forge-native-web -- --smoke-test
```

## Documentation Map

- [Project Vision](docs/PROJECT_VISION.md)
- [Architecture](docs/ARCHITECTURE.md)
- [Architecture Decision Records (ADR-001..ADR-005) & Risk Register](architecture/DECISIONS.md)
- [Crate Dependency Graph](architecture/diagrams/crate-dependency-graph.md)
- [Roadmap & Vertical Slices](docs/ROADMAP.md)
- [Compatibility Matrix (vs. .NET 10 LTS)](docs/COMPATIBILITY.md)
- [Workspace Security & `unsafe` Code Audit](docs/SECURITY_AUDIT.md)
- [Tier 0 vs Tier 1 Release Benchmark Results](benchmarks/RESULTS.md)
- [Dependencies Policy & Evaluations](docs/DEPENDENCIES.md)
- [Development Guide](docs/DEVELOPMENT.md)
- [Testing Strategy](docs/TESTING.md)
- [Specifications: Runtime](specifications/runtime/README.md) | [Platform](specifications/platform/README.md) | [Interop](specifications/interop/README.md)
- [Contributing](CONTRIBUTING.md) | [Security Policy](SECURITY.md) | [Agent Rules](AGENTS.md)

## License

Dual-licensed under **MIT** ([LICENSE-MIT](LICENSE-MIT)) or **Apache-2.0** ([LICENSE-APACHE](LICENSE-APACHE)), at your option. See [LICENSE](LICENSE).
