# Security Policy

For full threat-modeling and safety guidelines across Rust-native, FFI/interop, and ForgeCLR execution planes, see [docs/SECURITY.md](docs/SECURITY.md).

## Supported Versions

FORGE is currently in **Phase 0 / Phase 1 bootstrap (`0.1.0`)** and is **not production-ready**. Security fixes are applied on the `main` branch only.

## Reporting a Vulnerability

Because `eneshikmetkayim/forge` is currently a private repository:

- Report security issues privately through GitHub Security Advisories or directly to the repository owner (`eneshikmetkayim`).
- Do **not** open public issues containing exploit details, memory corruption reproducers, or unmanaged/managed boundary escapes.
- Include reproduction steps, affected crate(s), commit SHA, and whether the issue affects the Rust-native plane, FFI/COM interop boundary, or ForgeCLR runtime.
