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
5. **Dual Licensing:** By submitting a contribution, you agree that it is dual-licensed under MIT and Apache-2.0 as described in [LICENSE](LICENSE).
