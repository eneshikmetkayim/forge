# Contributing to FORGE

Thank you for your interest in contributing to **FORGE**. For the detailed engineering workflow and review checklist, see [docs/CONTRIBUTING.md](docs/CONTRIBUTING.md) and [AGENTS.md](AGENTS.md).

## Core Expectations

1. **Respect Accepted ADRs:** Review [architecture/DECISIONS.md](architecture/DECISIONS.md) before proposing architectural or dependency changes.
2. **Maintain Crate & Plane Boundaries:** Keep Rust-native code and ForgeCLR strictly separated, isolate Windows bindings behind `platforms/`, and never introduce circular dependencies.
3. **No Speculative Stubs or Inflated Claims:** Only add code and crates required for the current vertical slice, and only update [docs/COMPATIBILITY.md](docs/COMPATIBILITY.md) with results backed by automated tests.
4. **Verify Locally Before Opening a PR:**
   ```powershell
   cargo fmt --all -- --check
   cargo clippy --workspace --all-targets -- -D warnings
   cargo test --workspace
   cargo test --workspace --doc
   ```
5. **Licensing:** Contributions submitted after the license transition must be made available under PolyForm Noncommercial 1.0.0. You retain your copyright and must have the authority to grant the required permissions. Do not submit third-party material unless you have the necessary rights. See [Licensing](docs/LICENSING.md).
