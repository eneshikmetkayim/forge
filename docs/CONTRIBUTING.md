# Contributing Guide — FORGE

This guide expands on root [CONTRIBUTING.md](../CONTRIBUTING.md) with concrete PR, architecture, and review standards.

## 1. Before You Start

1. Read [AGENTS.md](../AGENTS.md) and [architecture/DECISIONS.md](../architecture/DECISIONS.md).
2. Confirm your work maps to an active vertical slice in [docs/ROADMAP.md](ROADMAP.md).
3. Do **not** add speculative empty crates or dependencies for future phases.
4. Do **not** introduce technologies rejected by accepted ADRs (no WinUI 3, no `windows-reactor`, no Cranelift).

## 2. Branching & Commit Convention

- Branch from `main`: e.g. `feat/vs-002-metadata-reader`, `fix/error-code-display`, `docs/clarify-interop`.
- Use Conventional Commits:
  - `feat(foundation): ...`
  - `fix(metadata): ...`
  - `docs(architecture): ...`
  - `chore(ci): ...`
  - `test(foundation): ...`

## 3. Pull Request Checklist

Before opening a PR targeting `main`, verify all of the following:

- [ ] `cargo fmt --all -- --check` passes with zero diffs.
- [ ] `cargo clippy --workspace --all-targets -- -D warnings` passes with zero warnings.
- [ ] `cargo test --workspace` passes completely.
- [ ] `cargo test --workspace --doc` passes completely.
- [ ] Crate dependency graph remains a strict DAG (`architecture/diagrams/crate-dependency-graph.md`).
- [ ] No Windows-specific APIs leaked outside `platforms/`.
- [ ] No `runtime/` dependency on `desktop/`.
- [ ] Public APIs have complete rustdoc comments (`#![deny(missing_docs)]`).
- [ ] `docs/COMPATIBILITY.md` was only updated if backed by passing automated differential tests against `.NET 10 LTS`.
- [ ] All GitHub Actions checks on the PR are green.

## 4. Licensing

Contributions submitted after the license transition must be made available under **PolyForm Noncommercial 1.0.0**. Contributors retain their copyright and must have the authority to grant the required permissions. See [Licensing](LICENSING.md) and ADR-007. Earlier contributions and copies distributed under MIT / Apache-2.0 retain their historical grants.
