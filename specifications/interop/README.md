# Interop & ABI Boundary Specifications Index

> **Status:** Phase 0 / Phase 1 Specification Baseline (`VS-001`).

## 1. Purpose

FORGE contains two strictly separated execution planes—**Rust-Native (`ExecutionPlane::RustNative`)** and **Managed CLR (`ExecutionPlane::ForgeClr`)**—plus external OS/native libraries on Windows 11 x64. All specifications under `specifications/interop/` define the exact ABI, marshaling, lifetime, and error-translation contracts governing crossings between these planes.

## 2. Non-Negotiable Interop Rules

1. **No Rust ABI Across Boundaries:** Rust's `extern "Rust"` ABI is unstable and MUST NEVER be assumed across execution planes or dynamic library boundaries. Use explicit `extern "C"`, `extern "system"` (Win32/COM), or ECMA-335 P/Invoke boundaries only.
2. **No Rust `panic!` Unwinding Across FFI:** Every `extern "C"` / `extern "system"` entry point implemented in Rust MUST prevent panics from unwinding across the boundary (e.g., via `std::panic::catch_unwind` translating into a documented status code or aborting cleanly per contract).
3. **No Managed CLR Exception Propagation into Rust:** Managed exceptions thrown inside ForgeCLR MUST be caught at the runtime host boundary and translated into `ForgeError` (`ErrorDomain::Runtime` or `ErrorDomain::Interop`) before returning to Rust-native callers.
4. **No Ownership-for-GC Conflation:** Passing a managed object reference to native code MUST use explicit GC handles (pinning handles or indirect opaque handles) rather than raw Rust references (`&T` / `&mut T`) into a potentially moving GC heap.
5. **Explicit Marshaling & Blittability:** Only explicitly verified blittable `#[repr(C)]` types may pass directly across P/Invoke; strings, arrays, delegates, and COM interfaces require explicit marshaling contracts.

## 3. Planned Specification Documents

| Spec ID | Title | Target Slice / Phase | Status |
|---|---|---|---|
| **IO-001** | Runtime Host C ABI & `ForgeError` Boundary Translation | `VS-005` / `VS-007` (Phase 4) | Planned |
| **IO-002** | ECMA-335 P/Invoke Marshaling & Blittable Type Rules (Windows x64) | Phase 5–6 | Planned |
| **IO-003** | Managed-to-Native Reverse P/Invoke & Delegate Thunks | Phase 6–7 | Planned |
| **IO-004** | COM ABI (`IUnknown`, `HRESULT`, RCW/CCW) Interop Contract | Phase 11 | Planned |
