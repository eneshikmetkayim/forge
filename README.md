# FORGE

> **Status:** `VS-001..VS-007`, **Phase 5A**, **Phase 5B**, **Phase 6A**, **Phase 9A**, and **Phase 9B** Verified.  
> **Verified .NET 10 LTS Compatibility:** **L1 CLI = Substantial Core Subset Verified** *(not full L1)* | **L2 Modern .NET = Early CoreLib Subset Verified** *(not full L2)* | **L3–L4 = 0% (Not Started)**. See [docs/COMPATIBILITY.md](docs/COMPATIBILITY.md).

**FORGE** (provisional codename) is a clean-room, Rust-implemented software platform and managed CLR execution stack targeting Windows 11 x64 (`x86_64-pc-windows-msvc`), verified against **.NET 10 LTS** and **ECMA-335 6th Edition**.

> **Honest Scope Note:** `ForgeCLR` executes verified `.NET 10` (`net10.0`) assemblies purely in Rust via its reference CIL interpreter—supporting managed classes/inheritance/interfaces, 1D arrays, precise mark-sweep GC (`forge-gc`), two-pass managed exception handling (`forge-eh`), boxing/unboxing, delegates, closed generics, re-entrant `lock`/`Monitor` (`forge-threading`), and an early CoreLib subset (`forge-corelib`: `String`, `StringBuilder`, `List<T>`, `Monitor`, `Math`, `Environment`, `Console`, `Object`)—without loading Microsoft's `CoreCLR`. It does **not** yet implement OS multi-threaded scheduling, `Task`/`async`/`await`, `System.IO`, `System.Net`, `Span<T>`, P/Invoke, or native Windows x64 JIT compilation (scheduled for Phase 7A per ADR-005).

## Architectural Highlights

- **Two Explicit Execution Planes:**
  - **Rust-Native Plane** (`crates/`, `platforms/`, `frameworks/`, `desktop/`, `tools/`, `examples/native-window`, `examples/fluent-gallery`): deterministic Rust systems code, isolated Windows 11 platform layer via `windows-rs` (`0.101.x`), and a custom Direct2D / DirectWrite Fluent 2 desktop UI engine with Windows UIA accessibility (no WinUI 3, no `windows-reactor`).
  - **Managed CLR Plane — ForgeCLR** (`runtime/`): clean-room ECMA-335 / `.NET 10 LTS` runtime starting interpreter-first (Phases 0–6 correctness reference) followed by a custom Windows x64 JIT backend in Phase 7A+ (custom IR, custom x64 machine code emitter, precise GC stack maps, Windows x64 SEH via `RtlAddFunctionTable`; no Cranelift).
- **Strict Boundaries:** Explicit C ABI / COM ABI / P/Invoke interop only; Rust ownership is never substituted for CLR GC; Rust `panic!` is never used for CLR exceptions; core runtime never depends on desktop UI.

## Current Workspace Contents

- **Foundation (`crates/`):**
  - [`crates/forge-foundation`](crates/forge-foundation) — `#![forbid(unsafe_code)]`, `#![deny(missing_docs)]` shared error taxonomy (`ForgeError`, `ErrorDomain`, `ErrorCode`, `Result<T>`) and platform/runtime contracts.
- **Windows 11 Native Platform (`platforms/`):**
  - [`platforms/forge-win32`](platforms/forge-win32) — isolated `windows-rs` (`0.101.x`) Win32, COM, Direct2D, DirectWrite, clipboard/input, UIA, and Windows 11 OS/DPI/theme boundary layer.
  - [`platforms/forge-windows`](platforms/forge-windows) — safe high-level Windows 11 application window, theme, and probe API.
- **Custom Fluent 2 Desktop UI Plane (`desktop/` — Phases 9A & 9B):**
  - [`desktop/forge-ui-core`](desktop/forge-ui-core) — `#![forbid(unsafe_code)]` scene graph, layout engine, and interactive control state primitives.
  - [`desktop/forge-ui-fluent`](desktop/forge-ui-fluent) — Fluent 2 design tokens, typography, elevation, and interactive control themes.
  - [`desktop/forge-ui-accessibility`](desktop/forge-ui-accessibility) — Windows UI Automation (`UIA`) accessibility bridge.
  - [`desktop/forge-ui-d2d`](desktop/forge-ui-d2d) — custom Direct2D / DirectWrite renderer and host loop.
- **Managed CLR Plane — ForgeCLR (`runtime/` — Phases 3–6A):**
  - [`runtime/forge-pe`](runtime/forge-pe) — pure-Rust `PE32`/`PE32+`, `IMAGE_COR20_HEADER`, and `BSJB` metadata root parser.
  - [`runtime/forge-metadata`](runtime/forge-metadata) — `#~`/`#-` metadata table (including `InterfaceImpl`, `TypeSpec`, `GenericParam`, `MethodSpec`), heap (`#Strings`, `#US`, `#Blob`, `#GUID`), signature, and method body/EH section decoder.
  - [`runtime/forge-cil`](runtime/forge-cil) — verified `ECMA-335` Partition III `CIL` instruction decoder with structured errors.
  - [`runtime/forge-gc`](runtime/forge-gc) — `#![forbid(unsafe_code)]` deterministic non-moving mark-sweep managed heap with generational `GcRef` handles and precise reference tracing.
  - [`runtime/forge-cts`](runtime/forge-cts) — Common Type System loader, topological inheritance, field layout, VTables, `InterfaceImpl` assignability & polymorphic interface dispatch, closed generics, and `.cctor` static storage.
  - [`runtime/forge-eh`](runtime/forge-eh) — `#![forbid(unsafe_code)]` two-pass `ECMA-335` I §12.4.2 managed exception handling state machine (`try`/`catch`/`finally`/`fault`/`rethrow`/`leave`).
  - [`runtime/forge-threading`](runtime/forge-threading) — `#![forbid(unsafe_code)]` managed `ManagedThreadId` and re-entrant `MonitorTable` for `System.Threading.Monitor` / C# `lock`.
  - [`runtime/forge-corelib`](runtime/forge-corelib) — `#![forbid(unsafe_code)]` modular CoreLib / BCL intrinsics (`String`, `StringBuilder`, `List<T>`, `Monitor`, `Math`, `Environment`, `Console`, `Object`).
  - [`runtime/forge-interpreter`](runtime/forge-interpreter) — clean-room stack-based `CIL` reference interpreter integrating `forge-gc`, `forge-cts`, `forge-eh`, `forge-threading`, and `forge-corelib`.
  - [`runtime/forge-clr`](runtime/forge-clr) — high-level independent `ForgeClrRuntime` execution facade (`VS-004`/`VS-005`).
- **Tools, Examples & Differential Verification (`tools/`, `examples/`, `tests/`):**
  - [`tools/forge-inspect`](tools/forge-inspect) — CLI to inspect managed `.NET 10` PE metadata and disassemble `CIL`.
  - [`tools/forge-run`](tools/forge-run) — standalone CLI to execute `.NET 10` `.dll` assemblies on `ForgeCLR` without Microsoft's `CoreCLR`.
  - [`examples/managed-hello`](examples/managed-hello) — C# `net10.0` console application executed identically on `.NET 10 LTS` and `ForgeCLR`.
  - [`examples/native-window`](examples/native-window) — Rust-native Windows 11 Direct2D/DirectWrite desktop window (`VS-006`).
  - [`examples/fluent-gallery`](examples/fluent-gallery) — Fluent 2 custom Direct2D/DirectWrite interactive control gallery with UIA accessibility (`Phase 9A/9B`).
  - [`tests/differential`](tests/differential) — automated `.NET 10 LTS` vs `ForgeCLR` (`ForgeClrRuntime` + `forge-run` CLI) differential verification suite (21 tests across `Debug` and `Release`).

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

Inspect and run the `examples/managed-hello` `.NET 10` assembly independently on `ForgeCLR`:

```powershell
dotnet build examples/managed-hello/ManagedHello.csproj -c Release -o target/managed-hello-out
cargo run --bin forge-inspect -- target/managed-hello-out/ManagedHello.dll --disasm
cargo run --bin forge-run -- target/managed-hello-out/ManagedHello.dll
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
- [Dependencies Policy & Evaluations](docs/DEPENDENCIES.md)
- [Development Guide](docs/DEVELOPMENT.md)
- [Testing Strategy](docs/TESTING.md)
- [Specifications: Runtime](specifications/runtime/README.md) | [Platform](specifications/platform/README.md) | [Interop](specifications/interop/README.md)
- [Contributing](CONTRIBUTING.md) | [Security Policy](SECURITY.md) | [Agent Rules](AGENTS.md)

## License

Dual-licensed under **MIT** ([LICENSE-MIT](LICENSE-MIT)) or **Apache-2.0** ([LICENSE-APACHE](LICENSE-APACHE)), at your option. See [LICENSE](LICENSE).
