# ForgeCLR Runtime Specifications Index

> **Status:** Phase 0 / Phase 1 Specification Baseline (`VS-001`).  
> **Normative Reference:** ECMA-335 6th Edition (June 2012) & `.NET 10 LTS` behavioral oracle (ADR-003).  
> **Execution Strategy:** Interpreter-first (Phases 0–6) → Custom Windows x64 JIT backend (Phase 7+) (ADR-005).  
> **Verified Compatibility (L1–L4):** 0% (Not Yet Started).

## 1. Scope & Execution Plane Contract

All specifications under `specifications/runtime/` govern the **Managed CLR Execution Plane (`ExecutionPlane::ForgeClr`)** implemented in `runtime/` crates.

Core invariants:
- `runtime/` is strictly separate from the Rust-native execution plane (`crates/`, `platforms/`, `frameworks/`, `desktop/`).
- Managed objects live exclusively on the ForgeCLR GC heap; Rust ownership MUST NOT be substituted for CLR GC semantics.
- Managed exceptions follow ECMA-335 two-pass structured exception dispatch; Rust `panic!` MUST NOT implement CLR exceptions.
- `runtime/` MUST NOT depend on `desktop/`.

## 2. Planned Specification Documents

Specifications are authored alongside or immediately ahead of their implementing vertical slices:

| Spec ID | Title | Target Slice / Phase | Status |
|---|---|---|---|
| **RT-001** | Managed Assembly Inspection — PE32/PE32+ & ECMA-335 CLI Metadata | `VS-002` (Phase 3) | Planned |
| **RT-002** | CIL Instruction Decoding & Structured Error Diagnostics | `VS-003` (Phase 3) | Planned |
| **RT-003** | Reference Interpreter Prototype | `VS-004` (Phase 4) | Planned |
| **RT-004** | Managed Console Application Hosting & Minimal Runtime | `VS-005` (Phase 4) | Planned |
| **RT-005** | `.NET 10 LTS` Differential Verification Protocol | `VS-007` (Phase 4) | Planned |
| **RT-006** | Core Runtime, Object Model, Exceptions, Generics & Precise GC | Phase 5 | Planned |
| **RT-007** | Core Library Compatibility — L1/L2 BCL, Threading & `async`/`await` | Phase 6 | Planned |
| **RT-008** | Custom Windows x64 JIT IR, x64 Emitter, GC Stack Maps & `RtlAddFunctionTable` SEH | Phase 7 (ADR-005) | Planned |
| **RT-009** | Advanced Compatibility — Dynamic Code, Diagnostics & SIMD | Phase 11 | Planned |

## 3. Custom Windows x64 JIT Requirements (ADR-005)

When Phase 7 begins, the native JIT specification (`RT-008`) MUST define:
1. **Custom SSA/CFG Intermediate Representation (IR):** Explicit typed managed pointers (`byref`), GC object references (`objref`), overflow-checked arithmetic, and explicit safepoints.
2. **Custom Windows x64 Machine Code Emitter:** Direct x64 encoding targeting the Microsoft x64 calling convention (`RCX`, `RDX`, `R8`, `R9`, 32-byte shadow space, 16-byte stack alignment).
3. **Precise GC Stack Maps:** Per-safepoint register and stack-slot bitmaps distinguishing object references and interior pointers for exact root scanning.
4. **Windows x64 SEH Registration:** Emission of `UNWIND_INFO` / `RUNTIME_FUNCTION` tables registered via `RtlAddFunctionTable` (isolated in `platforms/`) so native stack walkers and managed exception handlers interoperate cleanly.
5. **No Cranelift:** Cranelift is explicitly excluded by ADR-005.
