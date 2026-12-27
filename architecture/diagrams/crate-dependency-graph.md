# FORGE Cargo Workspace Dependency Graph

> **Baseline:** `260a60cfc5b29c0a30b67d3ab02278101daca201` (`main`, 2026-12-27).  
> **Workspace:** 44 Cargo members across six architectural layers. Node membership below is reconciled against the root `Cargo.toml`; direct dependency declarations remain authoritative in each crate's manifest.

This diagram is a readable architectural overview, not a replacement for Cargo's full dependency resolver output. Arrows show representative direct internal dependencies and integration paths. For exact transitive edges, inspect the relevant member `Cargo.toml` files or run `cargo tree --workspace`.

## Workspace membership

```mermaid
flowchart TB
  subgraph L6["Layer 6 — Tools, Verification, Benchmarks & Examples (10)"]
    CLI["tools/forge-cli"]
    INSPECT["tools/forge-inspect"]
    PACK["tools/forge-pack"]
    RUN["tools/forge-run"]
    BENCH["benchmarks/forge-bench"]
    DIFF["tests/differential"]
    EX1["examples/native-window"]
    EX2["examples/fluent-gallery"]
    EX3["examples/native-service"]
    EX4["examples/native-web"]
  end

  subgraph L5["Layer 5 — Desktop UI (4)"]
    UICORE["desktop/forge-ui-core"]
    UIFLUENT["desktop/forge-ui-fluent"]
    UIACCESS["desktop/forge-ui-accessibility"]
    UID2D["desktop/forge-ui-d2d"]
  end

  subgraph L4["Layer 4 — Rust-Native Frameworks (9)"]
    DI["frameworks/forge-di"]
    HOST["frameworks/forge-hosting"]
    HTTP["frameworks/forge-http"]
    WEB["frameworks/forge-web"]
    CACHE["frameworks/forge-cache"]
    RES["frameworks/forge-resilience"]
    DATA["frameworks/forge-data"]
    AUTH["frameworks/forge-auth"]
    OPENAPI["frameworks/forge-openapi"]
  end

  subgraph L3["Layer 3 — ForgeCLR Managed Runtime (13)"]
    PE["runtime/forge-pe"]
    META["runtime/forge-metadata"]
    CIL["runtime/forge-cil"]
    GC["runtime/forge-gc"]
    CTS["runtime/forge-cts"]
    EH["runtime/forge-eh"]
    THREAD["runtime/forge-threading"]
    REFLECT["runtime/forge-reflection"]
    CORELIB["runtime/forge-corelib"]
    IR["runtime/forge-ir"]
    JIT["runtime/forge-jit"]
    INTERP["runtime/forge-interpreter"]
    CLR["runtime/forge-clr"]
  end

  subgraph L2["Layer 2 — Windows Platform (2)"]
    WIN32["platforms/forge-win32"]
    WINDOWS["platforms/forge-windows"]
  end

  subgraph L1["Layer 1 — Shared Foundation (6)"]
    FOUNDATION["crates/forge-foundation"]
    CONFIG["crates/forge-config"]
    LOGGING["crates/forge-logging"]
    TELEMETRY["crates/forge-telemetry"]
    INTEROP["crates/forge-interop"]
    SECURITY["crates/forge-security"]
  end

  %% Shared foundation and platform boundary
  CONFIG --> FOUNDATION
  LOGGING --> CONFIG
  LOGGING --> FOUNDATION
  TELEMETRY --> CONFIG
  TELEMETRY --> FOUNDATION
  INTEROP --> FOUNDATION
  SECURITY --> FOUNDATION
  WIN32 --> FOUNDATION
  WINDOWS --> WIN32
  WINDOWS --> FOUNDATION

  %% ForgeCLR metadata, execution and JIT pipeline
  META --> PE
  META --> FOUNDATION
  CIL --> META
  CIL --> FOUNDATION
  CTS --> META
  CTS --> PE
  CTS --> GC
  EH --> CTS
  EH --> GC
  REFLECT --> CTS
  REFLECT --> META
  CORELIB --> CTS
  CORELIB --> EH
  CORELIB --> REFLECT
  CORELIB --> THREAD
  IR --> CIL
  IR --> META
  JIT --> IR
  JIT --> WINDOWS
  JIT --> GC
  INTERP --> CIL
  INTERP --> CORELIB
  INTERP --> JIT
  INTERP --> EH
  CLR --> INTERP
  CLR --> JIT

  %% Rust-native framework composition
  HOST --> DI
  HOST --> CONFIG
  HOST --> LOGGING
  HTTP --> HOST
  HTTP --> TELEMETRY
  WEB --> HTTP
  WEB --> HOST
  WEB --> DI
  AUTH --> HTTP
  AUTH --> SECURITY
  OPENAPI --> HTTP
  DATA --> SECURITY
  RES --> FOUNDATION
  CACHE --> FOUNDATION

  %% Desktop UI composition
  UIFLUENT --> UICORE
  UIACCESS --> UICORE
  UIACCESS --> WINDOWS
  UID2D --> UICORE
  UID2D --> UIFLUENT
  UID2D --> UIACCESS
  UID2D --> WINDOWS

  %% Executables, tools and verification harnesses
  INSPECT --> CIL
  INSPECT --> META
  INSPECT --> PE
  RUN --> CLR
  CLI --> CLR
  CLI --> INSPECT
  CLI --> RUN
  PACK --> SECURITY
  BENCH --> CLR
  BENCH --> INTERP
  BENCH --> JIT
  DIFF --> CLR
  DIFF --> JIT
  EX1 --> WINDOWS
  EX2 --> UID2D
  EX3 --> HOST
  EX4 --> WEB
```

## Layer membership

| Layer | Directory | Members |
|---|---|---|
| 1 — Shared foundation | `crates/` (6) | `forge-foundation`, `forge-config`, `forge-logging`, `forge-telemetry`, `forge-interop`, `forge-security` |
| 2 — Windows platform | `platforms/` (2) | `forge-win32`, `forge-windows` |
| 3 — Managed runtime | `runtime/` (13) | `forge-pe`, `forge-metadata`, `forge-cil`, `forge-gc`, `forge-cts`, `forge-eh`, `forge-threading`, `forge-reflection`, `forge-corelib`, `forge-ir`, `forge-jit`, `forge-interpreter`, `forge-clr` |
| 4 — Rust-native frameworks | `frameworks/` (9) | `forge-di`, `forge-hosting`, `forge-http`, `forge-web`, `forge-cache`, `forge-resilience`, `forge-data`, `forge-auth`, `forge-openapi` |
| 5 — Desktop UI | `desktop/` (4) | `forge-ui-core`, `forge-ui-fluent`, `forge-ui-accessibility`, `forge-ui-d2d` |
| 6 — Tools & validation | `tools/`, `benchmarks/`, `tests/`, `examples/` (10) | `forge-cli`, `forge-inspect`, `forge-pack`, `forge-run`, `forge-bench`, `forge-differential`, `forge-native-window`, `forge-fluent-gallery`, `forge-native-service`, `forge-native-web` |

## Mandatory dependency rules

1. **Strict DAG:** Circular crate or layer dependencies are forbidden.
2. **Shared foundation:** `crates/` must not depend on higher workspace layers.
3. **Platform isolation:** Direct Windows API bindings belong in `platforms/`; higher layers consume explicit platform abstractions.
4. **Managed runtime boundary:** `runtime/` may depend on shared foundation and required platform primitives, but must never depend on `desktop/` or graphics crates.
5. **Rust-native / managed separation:** Rust-native frameworks and desktop components are not managed CLR framework compatibility. Cross-plane calls require explicit C ABI, COM ABI, or P/Invoke contracts.
6. **No speculative crates:** Every workspace member must have an implementation purpose; do not add empty placeholders.
7. **Manifest authority:** The root `Cargo.toml` defines workspace membership. Each member `Cargo.toml` defines direct dependencies. If this overview and manifests disagree, manifests win.

## Verification commands

```powershell
cargo tree --workspace
cargo tree --workspace --edges normal
cargo metadata --workspace --format-version 1
```
