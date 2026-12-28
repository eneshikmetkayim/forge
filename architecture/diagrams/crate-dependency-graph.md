# FORGE Cargo Workspace Dependency Graph

> **Baseline:** `cc4c12ab0ccc100a2f35c107583a0000f6c2efeb` (Phase 31B — Post-Phases 29A–31A & Security Audit Remediation `F-01..F-18` [PRs #91–#100] `origin/main` Cargo metadata verification, 2026-12-28).  
> **Workspace:** 44 Cargo members.
> **Sync Note:** Programmatically verified against `cargo metadata --format-version 1 --no-deps` and `forge audit --json` after PRs #91–#100 (`44/44` workspace crates, `149` direct normal edges, `13` dev-only edges, `windows`/`windows-core` isolated strictly in `platforms/forge-win32`, `0` `runtime/* -> desktop/*` edges, `0` diffs; PR #95 added `getrandom 0.3.4` to `crates/forge-foundation` and `[dev-dependencies]` RustCrypto `sha2`/`hmac` cross-checks in `runtime/forge-corelib` with `0` new internal DAG edges). Nodes and edges in this diagram match the live workspace member manifests 1-to-1.

This diagram shows **direct internal Cargo path dependencies only**, derived directly from `cargo metadata --format-version 1 --no-deps`. A solid arrow `A --> B` means crate A declares B as a direct normal `[dependencies]` path dependency (149 edges); a dashed arrow `A -.-> B` means crate A declares B only under `[dev-dependencies]` (13 edges). External crates, target-specific details, optional features, and transitive dependencies are omitted. The root `Cargo.toml` and each member's `Cargo.toml` are authoritative; this visualization must be regenerated or reviewed whenever manifests change.

## Direct dependency graph

```mermaid
flowchart BT
  subgraph FOUNDATION["Shared foundation"]
    FND["forge-foundation"]
    CFG["forge-config"]
    LOG["forge-logging"]
    TEL["forge-telemetry"]
    INT["forge-interop"]
    SEC["forge-security"]
    CFG --> FND
    LOG --> FND
    LOG -.-> CFG
    TEL --> FND
    TEL -.-> CFG
    INT --> FND
    SEC --> FND
  end

  subgraph PLATFORM["Windows platform"]
    WIN32["forge-win32"]
    WINDOWS["forge-windows"]
    WIN32 --> FND
    WINDOWS --> FND
    WINDOWS --> WIN32
  end

  subgraph RUNTIME["ForgeCLR managed runtime"]
    PE["forge-pe"]
    META["forge-metadata"]
    CIL["forge-cil"]
    GC["forge-gc"]
    CTS["forge-cts"]
    EH["forge-eh"]
    THREAD["forge-threading"]
    REFLECT["forge-reflection"]
    CORELIB["forge-corelib"]
    IR["forge-ir"]
    JIT["forge-jit"]
    INTERP["forge-interpreter"]
    CLR["forge-clr"]

    PE --> FND
    META --> FND
    META --> PE
    CIL --> FND
    CIL --> META
    GC --> FND
    CTS --> FND
    CTS --> GC
    CTS --> META
    CTS -.-> PE
    EH --> CTS
    EH --> FND
    EH --> GC
    EH --> META
    THREAD --> FND
    THREAD --> GC
    REFLECT --> CTS
    REFLECT --> FND
    REFLECT --> GC
    REFLECT --> META
    REFLECT -.-> PE
    CORELIB --> CTS
    CORELIB --> EH
    CORELIB --> FND
    CORELIB --> GC
    CORELIB --> META
    CORELIB --> REFLECT
    CORELIB --> THREAD
    IR --> CIL
    IR --> FND
    IR --> META
    IR --> PE
    JIT --> CIL
    JIT --> CTS
    JIT --> FND
    JIT --> GC
    JIT --> IR
    JIT --> META
    JIT --> PE
    JIT --> WINDOWS
    INTERP --> CIL
    INTERP --> CORELIB
    INTERP --> CTS
    INTERP --> EH
    INTERP --> FND
    INTERP --> GC
    INTERP --> INT
    INTERP --> JIT
    INTERP --> META
    INTERP --> PE
    INTERP --> REFLECT
    INTERP --> THREAD
    CLR --> CIL
    CLR --> CTS
    CLR -.-> EH
    CLR --> FND
    CLR --> GC
    CLR --> INTERP
    CLR --> IR
    CLR --> JIT
    CLR --> META
    CLR --> PE
    CLR -.-> WINDOWS
  end

  subgraph FRAMEWORKS["Rust-native frameworks"]
    DI["forge-di"]
    HOST["forge-hosting"]
    HTTP["forge-http"]
    WEB["forge-web"]
    CACHE["forge-cache"]
    RES["forge-resilience"]
    DATA["forge-data"]
    AUTH["forge-auth"]
    OPENAPI["forge-openapi"]

    DI --> FND
    HOST --> CFG
    HOST --> DI
    HOST --> FND
    HOST --> LOG
    HTTP --> FND
    HTTP --> HOST
    HTTP --> LOG
    HTTP --> TEL
    WEB --> CFG
    WEB --> DI
    WEB --> FND
    WEB --> HOST
    WEB --> HTTP
    WEB --> LOG
    WEB --> TEL
    CACHE --> FND
    RES --> FND
    DATA --> FND
    DATA --> SEC
    AUTH --> FND
    AUTH --> HTTP
    AUTH --> SEC
    OPENAPI --> FND
    OPENAPI --> HTTP
  end

  subgraph DESKTOP["Desktop UI"]
    UICORE["forge-ui-core"]
    UIFLUENT["forge-ui-fluent"]
    UIACCESS["forge-ui-accessibility"]
    UID2D["forge-ui-d2d"]

    UICORE --> FND
    UIFLUENT --> UICORE
    UIACCESS --> FND
    UIACCESS --> UICORE
    UIACCESS --> WINDOWS
    UID2D --> FND
    UID2D --> UIACCESS
    UID2D --> UICORE
    UID2D --> UIFLUENT
    UID2D --> WINDOWS
  end

  subgraph TOOLING["Tools, tests, benchmarks and examples"]
    CLI["forge-cli"]
    INSPECT["forge-inspect"]
    PACK["forge-pack"]
    RUN["forge-run"]
    BENCH["forge-bench"]
    DIFF["forge-differential"]
    EXWIN["forge-native-window"]
    EXFLUENT["forge-fluent-gallery"]
    EXSERVICE["forge-native-service"]
    EXWEB["forge-native-web"]

    CLI --> CIL
    CLI --> CLR
    CLI --> FND
    CLI --> INSPECT
    CLI --> META
    CLI --> PE
    CLI --> RUN
    INSPECT --> CIL
    INSPECT --> FND
    INSPECT --> META
    INSPECT --> PE
    PACK --> FND
    PACK --> SEC
    RUN --> CLR
    RUN --> FND
    BENCH --> CLR
    BENCH --> FND
    BENCH --> INTERP
    BENCH --> JIT
    BENCH --> META
    BENCH --> PE
    DIFF --> CLR
    DIFF -.-> CIL
    DIFF -.-> CTS
    DIFF --> FND
    DIFF -.-> IR
    DIFF -.-> JIT
    DIFF -.-> META
    DIFF -.-> PE
    EXWIN --> FND
    EXWIN --> WINDOWS
    EXFLUENT --> FND
    EXFLUENT --> UIACCESS
    EXFLUENT --> UICORE
    EXFLUENT --> UID2D
    EXFLUENT --> UIFLUENT
    EXFLUENT --> WINDOWS
    EXSERVICE --> CFG
    EXSERVICE --> DI
    EXSERVICE --> FND
    EXSERVICE --> HOST
    EXSERVICE --> LOG
    EXWEB --> AUTH
    EXWEB --> CFG
    EXWEB -.-> DATA
    EXWEB --> DI
    EXWEB --> FND
    EXWEB --> HOST
    EXWEB --> HTTP
    EXWEB --> LOG
    EXWEB --> OPENAPI
    EXWEB --> SEC
    EXWEB --> TEL
    EXWEB --> WEB
  end
```

## Workspace membership

| Layer | Directory | Members |
|---|---|---|
| 1 — Shared foundation | `crates/` (6) | `forge-foundation`, `forge-config`, `forge-logging`, `forge-telemetry`, `forge-interop`, `forge-security` |
| 2 — Windows platform | `platforms/` (2) | `forge-win32`, `forge-windows` |
| 3 — Managed runtime | `runtime/` (13) | `forge-pe`, `forge-metadata`, `forge-cil`, `forge-gc`, `forge-cts`, `forge-eh`, `forge-threading`, `forge-reflection`, `forge-corelib`, `forge-ir`, `forge-jit`, `forge-interpreter`, `forge-clr` |
| 4 — Rust-native frameworks | `frameworks/` (9) | `forge-di`, `forge-hosting`, `forge-http`, `forge-web`, `forge-cache`, `forge-resilience`, `forge-data`, `forge-auth`, `forge-openapi` |
| 5 — Desktop UI | `desktop/` (4) | `forge-ui-core`, `forge-ui-fluent`, `forge-ui-accessibility`, `forge-ui-d2d` |
| 6 — Tools & validation | `tools/`, `benchmarks/`, `tests/`, `examples/` (10) | `forge-cli`, `forge-inspect`, `forge-pack`, `forge-run`, `forge-bench`, `forge-differential`, `forge-native-window`, `forge-fluent-gallery`, `forge-native-service`, `forge-native-web` |

## Architectural constraints

1. **Strict DAG:** Circular crate dependencies are forbidden. The graph must remain acyclic.
2. **Foundation isolation:** `crates/` must not depend on higher workspace layers.
3. **Platform boundary:** Direct Windows API bindings belong in `platforms/`; higher layers consume explicit platform abstractions.
4. **Runtime/UI separation:** `runtime/` must not depend on `desktop/` or graphics crates.
5. **Execution-plane separation:** Rust-native frameworks and desktop components are not managed CLR compatibility. Cross-plane calls require explicit C ABI, COM ABI, or P/Invoke contracts.
6. **Manifest authority:** This graph is a generated/reviewed view, not a source of truth. Cargo manifests define the actual direct dependencies.

## Verification

Run from the workspace root:

```powershell
cargo metadata --format-version 1 --no-deps
cargo tree --workspace --edges normal
cargo tree --workspace --edges normal,dev
cargo tree --workspace --invert forge-foundation
```
