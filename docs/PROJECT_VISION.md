# Project Vision — FORGE

> **Codename:** FORGE (provisional)  
> **Current Phase:** Phase 0 / Phase 1 Bootstrap (`VS-001`)  
> **Verified .NET 10 LTS Compatibility:** 0% (not yet started)

## 1. Mission

**FORGE** is a clean-room, Rust-implemented software platform and managed CLR runtime (**ForgeCLR**) targeting **Windows 11 x64 (`x86_64-pc-windows-msvc`)**. Its goal is to combine:

1. **A disciplined Rust-native systems & application platform** (`crates/`, `platforms/`, `frameworks/`, `desktop/`) with direct, idiomatic Windows 11 integration via `windows-rs` (`0.101.x`) and a custom GPU-accelerated Direct2D / DirectWrite Fluent 2 desktop UI engine.
2. **A clean-room, specification-driven CLR runtime (`runtime/`)** targeting **ECMA-335 6th Edition** and verified by automated differential testing against **`.NET 10 LTS`**, starting with a correctness-first interpreter (Phases 0–6) and evolving into a custom Windows x64 native JIT compiler with precise GC stack maps and native Windows x64 SEH (Phase 7+).

## 2. Guiding Engineering Principles

- **Correctness Before Optimization:** Every CLR feature is specified against ECMA-335 6th Edition and proven in the interpreter against `.NET 10 LTS` before native JIT compilation is introduced.
- **Architectural Honesty:** Compatibility metrics in `docs/COMPATIBILITY.md` reflect only passing automated tests. Unimplemented features are explicitly labeled as unsupported; no speculative placeholder crates are created ahead of their vertical slice.
- **Strict Separation of Execution Planes:** Rust-native execution and managed CLR execution are distinct environments with explicit C ABI, COM ABI, or P/Invoke contracts. Rust ownership is never substituted for CLR garbage collection, and Rust `panic!` is never used to model CLR exceptions.
- **Full Ownership of Critical Subsystems:** FORGE intentionally avoids brittle third-party abstractions for its two most performance- and correctness-critical layers:
  - Desktop UI uses a **custom Direct2D / DirectWrite / Windows Composition Fluent 2 engine** over `windows-rs` (not WinUI 3 or `windows-reactor`, per ADR-004).
  - Native managed code generation uses a **custom Windows x64 JIT backend** with custom IR, custom x64 emitter, precise GC stack maps, and `RtlAddFunctionTable` SEH (not Cranelift, per ADR-005).
- **Vertical Slice Delivery:** Progress is delivered in end-to-end verifiable vertical slices (`VS-001` through `VS-007` first) so every milestone builds, runs, and is tested continuously in CI.

## 3. Non-Goals (Current Horizon)

- Re-licensing or porting C++ source code from `dotnet/runtime` (`dotnet/runtime` is used strictly as an external behavioral/differential test oracle, never as copied source).
- Supporting legacy .NET Framework (4.x), WinForms, WPF, or WinUI 3 XAML hosting.
- Cross-platform Linux/macOS desktop UI parity during Windows 11 x64 foundational phases (though OS isolation behind `platforms/` preserves architectural cleanliness).
- Claiming production readiness prior to passing the defined L1–L4 compatibility and security verification gates.
