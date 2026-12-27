# Security Architecture & Policy — FORGE

> **Status:** Phase 0 / Phase 1 Bootstrap (`VS-001`). FORGE is **not production-ready**.

## 1. Security Boundaries & Threat Model

FORGE operates across three high-consequence security boundaries that require strict engineering controls from day one:

### A. Rust-Native Plane (`crates/`, `platforms/`, `frameworks/`, `desktop/`, `tools/`)
- `crates/forge-foundation` enforces `#![forbid(unsafe_code)]`.
- Workspace Clippy denies `unwrap_used`, `expect_used`, and `panic`, preventing accidental denial-of-service panics on untrusted inputs.
- All Windows FFI (`windows-rs 0.101.x`) is isolated behind `platforms/` with explicit `// SAFETY:` comments documenting pointer validity, lifetime, alignment, and thread-affinity preconditions.

### B. Interop / FFI Boundary (Rust-Native ↔ Managed ForgeCLR ↔ Windows OS)
- **Zero Panic Unwinding Across FFI:** Rust panics MUST NEVER unwind across `extern "C"` or `extern "system"` boundaries (undefined behavior).
- **Zero Managed Exception Leakage into Rust:** ForgeCLR exceptions MUST be caught and converted into explicit error codes or `ForgeError` values at the boundary—never propagated as Rust panics or unhandled native SEH faults into Rust frames.
- **Explicit ABI Contracts:** Only `#[repr(C)]` structs, opaque handles, and COM vtables may cross boundaries. Never pass Rust trait objects, `String`, `Vec`, or `Result` across FFI.

### C. Managed CLR Plane (`runtime/` — Phases 2–12)
- **Untrusted Assembly Parsing (`VS-002+`):** PE32/PE32+ headers, CLI metadata tables, compressed integers, and CIL streams MUST be parsed with checked bounds and checked arithmetic.
- **Managed Memory & GC Safety (Phases 3–5):** Object layouts, array bounds checks, type checks, and precise GC root scanning are security invariants.
- **JIT Code Pages (Phase 7+, ADR-005):** Follow W^X (Write XOR Execute) discipline via `platforms/` (`VirtualAlloc` + `VirtualProtect`) whenever emitting x64 machine code; register accurate Windows x64 `RUNTIME_FUNCTION` / `UNWIND_INFO` via `RtlAddFunctionTable`.

## 2. Supply Chain & Dependency Hygiene

- Pin the Rust toolchain in `rust-toolchain.toml` (`1.100.0`).
- Review `Cargo.toml` and `Cargo.lock` changes in every PR.
- Keep dependencies minimal and review their licenses against the project's noncommercial distribution model. Third-party components retain their own licenses and notices; see [docs/DEPENDENCIES.md](DEPENDENCIES.md) and [docs/LICENSING.md](LICENSING.md).

## 3. Vulnerability Reporting

See root [SECURITY.md](../SECURITY.md) for private reporting instructions while `eneshikmetkayim/forge` is private.
