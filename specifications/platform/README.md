# Windows 11 Platform & Desktop UI Specifications Index

> **Status:** Phase 0 / Phase 1 Specification Baseline (`VS-001`).  
> **Target Platform:** Windows 11 x64 (`x86_64-pc-windows-msvc`).  
> **Native Bindings & UI Strategy:** `windows-rs` (`0.101.x`) + custom Direct2D / DirectWrite Fluent 2 engine (ADR-004).

## 1. Scope & Isolation Rules

All specifications under `specifications/platform/` govern:
- **Layer 2 (`platforms/`):** The sole workspace layer permitted to call Win32, COM, Direct2D, DirectWrite, DXGI, and Windows Composition APIs via `windows-rs` (`0.101.x`).
- **Layer 5 (`desktop/`):** The Phase 9 custom Direct2D / DirectWrite rendering and Fluent 2 desktop UI engine built strictly on top of `platforms/` abstractions.

Mandatory rules from ADR-004:
1. All Windows API calls MUST be isolated behind `platforms/` crates.
2. Phase 9 desktop UI MUST be a **custom Direct2D / DirectWrite rendering & Fluent 2 engine** using `windows-rs` (`0.101.x`) and Windows Composition.
3. **WinUI 3** and **`windows-reactor`** are explicitly excluded.
4. Core runtime (`runtime/`) MUST NEVER depend on graphics or `desktop/` crates.

## 2. Planned Specification Documents

| Spec ID | Title | Target Slice / Phase | Status |
|---|---|---|---|
| **PL-001** | Windows Native Foundation (`windows-rs 0.101.x`, Win32 Windowing & Direct2D Surface) | `VS-006` (Phase 2) | Planned |
| **PL-002** | Windows Threading, Synchronization, Process & Console Primitives | Phase 2 / 5–6 | Planned |
| **PL-003** | Virtual Memory, W^X Executable Pages (`VirtualAlloc`/`VirtualProtect`) & SEH (`RtlAddFunctionTable`) | Phase 7 | Planned |
| **PL-004** | DXGI Swap Chain, Direct2D Device Context, DirectWrite & Windows Composition | Phase 2 / 9 | Planned |
| **PL-005** | Custom Fluent 2 Layout, Retained Scene Graph, Input & UI Automation | Phase 9 | Planned |

## 3. Safety Requirements for `platforms/`

- Every `unsafe` Win32/COM call MUST live in a narrow wrapper function with a `// SAFETY:` block documenting invariants (non-null handles, COM apartment/thread affinity, buffer lifetimes, HRESULT checking).
- Convert raw Win32 `WIN32_ERROR` / COM `HRESULT` failures into structured `forge_foundation::ForgeError` (`ErrorDomain::Platform`) values at the `platforms/` boundary.
