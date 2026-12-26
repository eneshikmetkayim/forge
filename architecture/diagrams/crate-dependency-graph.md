# Crate Dependency Graph (6-Layer DAG)

This document defines the mandatory 6-layer dependency architecture for the **FORGE** Cargo workspace. Every crate added in current and future vertical slices MUST belong to exactly one layer and obey the directional dependency rules below.

> **Current Workspace State (`VS-001`):** Only `crates/forge-foundation` exists in the workspace. Nodes marked *(planned)* represent architectural targets for later phases and MUST NOT be created as empty placeholder crates.

## Layer Dependency Diagram

```mermaid
flowchart TD
    subgraph L6["Layer 6: tools/ (CLI, Differential Harness, Diagnostics)"]
        T_CLI["forge-cli (planned: VS-007 / Phase 10)"]
        T_DIFF["forge-diff-harness (planned: VS-007)"]
    end

    subgraph L5["Layer 5: desktop/ (Custom Direct2D / DirectWrite Fluent 2 UI — ADR-004)"]
        D_UI["forge-ui / forge-fluent (planned: Phase 9)"]
    end

    subgraph L4["Layer 4: frameworks/ (Rust-Native Async & Service Frameworks)"]
        F_NET["forge-net / forge-http (planned: Phase 8)"]
    end

    subgraph L3["Layer 3: runtime/ (ForgeCLR — Managed Execution Plane — ADR-005)"]
        R_META["forge-metadata (planned: VS-002 / Phase 3)"]
        R_CLR["forge-clr-interp / forge-gc (planned: VS-003..Phase 6)"]
        R_JIT["forge-jit-x64 (planned: Phase 7)"]
    end

    subgraph L2["Layer 2: platforms/ (Windows 11 x64 Isolation via windows-rs 0.101.x)"]
        P_WIN["forge-platform-win32 (planned: Phase 2 / VS-006)"]
        P_GFX["forge-platform-d2d (planned: Phase 2 / VS-006 & Phase 9)"]
    end

    subgraph L1["Layer 1: crates/ (Pure Shared Foundations — No OS, No CLR, No unsafe)"]
        C_FND["forge-foundation (ACTIVE: VS-001)"]
    end

    %% Allowed downward dependencies
    P_WIN --> C_FND
    P_GFX --> P_WIN
    P_GFX --> C_FND

    R_META --> C_FND
    R_CLR --> R_META
    R_CLR --> C_FND
    R_CLR -. "OS primitives only (mem/threads/SEH)" .-> P_WIN
    R_JIT --> R_CLR
    R_JIT --> P_WIN

    F_NET --> P_WIN
    F_NET --> C_FND

    D_UI --> P_GFX
    D_UI --> P_WIN
    D_UI --> C_FND

    T_CLI --> R_CLR
    T_CLI --> P_WIN
    T_CLI --> C_FND
    T_DIFF --> T_CLI
    T_DIFF --> C_FND
```

## Mandatory Dependency Rules

1. **Strict Acyclic Graph (DAG):** Circular dependencies between crates or layers are strictly forbidden.
2. **Downward-Only Flow:**
   - `crates/` MUST NOT depend on any other workspace layer (`platforms/`, `runtime/`, `frameworks/`, `desktop/`, `tools/`).
   - `platforms/` may depend ONLY on `crates/` (and other lower-level `platforms/` crates).
   - `runtime/` may depend ONLY on `crates/` and OS-primitive crates in `platforms/` (e.g., virtual memory protection, threading, SEH registration).
   - `frameworks/` may depend on `crates/` and `platforms/` (and optionally host bridges to `runtime/` via explicit interop contracts).
   - `desktop/` may depend on `crates/` and `platforms/` (and optionally `frameworks/`).
   - `tools/` may depend on any lower layer as needed for CLI runners, testing, and diagnostics.
3. **No Runtime-to-Desktop Coupling:** `runtime/` MUST NEVER depend on `desktop/` or graphics crates (`Direct2D`, `DirectWrite`, `DXGI`, `Composition`).
4. **Windows Isolation:** Only `platforms/` crates may depend directly on `windows` (`windows-rs`). Higher layers consume safe, explicit platform abstractions from `platforms/`.
5. **Execution Plane Integrity:** `runtime/` implements the **ForgeCLR** managed execution plane; `crates/`, `platforms/`, `frameworks/`, `desktop/`, and `tools/` operate on the **Rust-Native** execution plane. Any call crossing between planes MUST use explicit C ABI, COM ABI, or P/Invoke boundaries.
6. **No Speculative Crates:** Only add a crate to `Cargo.toml` when implementing its scheduled vertical slice.
