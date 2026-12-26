# Development Guide — FORGE

## 1. Environment Requirements

| Component | Requirement | Notes |
|---|---|---|
| **Operating System** | Windows 11 x64 | Primary target (`x86_64-pc-windows-msvc`). |
| **Filesystem** | ReFS Dev Drive (`G:\Repos\forge`) | Canonical local repo location per ADR-001. |
| **Rust Toolchain** | `1.100.0` (`x86_64-pc-windows-msvc`) | Pinned via `rust-toolchain.toml` with `rustfmt` and `clippy`. |
| **MSVC Build Tools** | Visual Studio 2022 / Build Tools (`x64` C++ linker & Windows SDK) | Required by `x86_64-pc-windows-msvc`. |
| **Reference `.NET` SDK** | `.NET 10 LTS` SDK | Required starting in `VS-002` / `VS-007` for compiling C# test assemblies and running differential tests (ADR-003). |
| **Git & GitHub CLI** | Git + `gh` CLI | Used for branch workflows and pull requests against `eneshikmetkayim/forge`. |

## 2. Repository Setup

```powershell
git clone git@github.com:eneshikmetkayim/forge.git G:\Repos\forge
cd G:\Repos\forge
rustup show active-toolchain
```

`rustup` automatically reads `rust-toolchain.toml` and ensures Rust `1.100.0`, `rustfmt`, `clippy`, and `x86_64-pc-windows-msvc` are active.

## 3. Daily Verification Commands

Run all four verification commands before every commit and pull request:

```powershell
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo test --workspace --doc
```

To auto-format before checking:

```powershell
cargo fmt --all
```

## 4. Workspace Conventions

- **Edition & Lints:** All crates use Rust Edition `2024` and inherit workspace lints via `[lints] workspace = true` in each crate's `Cargo.toml`.
- **Documentation:** Public items MUST be documented (`missing_docs = "deny"`).
- **No Unchecked Panics in Library Code:** `unwrap_used`, `expect_used`, and `panic` are denied by workspace Clippy configuration. Return `forge_foundation::Result<T>` instead.
- **No Speculative Crates:** Only add workspace members when implementing their vertical slice. Currently only `crates/forge-foundation` exists.
- **Branching & Commits:** Create a feature branch per vertical slice (e.g., `feat/vs-001-workspace-bootstrap`) using Conventional Commits (`feat:`, `fix:`, `docs:`, `chore:`, `test:`, `refactor:`). Never push directly to `main`.
