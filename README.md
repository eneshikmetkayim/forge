# FORGE

**A Rust-native developer platform for Windows.**

FORGE is a source-available engineering project exploring a different way to build Windows software. The goal is to bring the parts of application development that are usually spread across separate tools and runtimes into one coherent platform, with Rust at its foundation.

That means more than a UI toolkit or a backend framework. FORGE brings together native Windows desktop development, Rust application and service frameworks, an independently implemented managed runtime, and the tooling needed to build, inspect, test, and package software.

The project is being developed for Windows 11 x64. Its long-term direction is ambitious, but its implementation is incremental and its current limitations are documented openly.

## What we're building

### Native Windows desktop applications

FORGE includes a custom desktop UI stack built around Direct2D and DirectWrite, with Microsoft Fluent 2 as its design direction.

The intention is to make modern Windows interfaces feel native without making a browser engine the foundation of the application. The UI stack also explores Windows 11 materials, animation, input, virtualization, and accessibility.

This is a custom Rust-oriented implementation. It is not a wrapper around WinUI 3 or XAML.

### Rust application and backend development

Rust is the foundation for application logic, services, and platform infrastructure.

The workspace includes building blocks for dependency injection, service hosting, HTTP and web applications, caching, resilience, data access, authentication, telemetry, and OpenAPI. These components are intended to work together as part of a consistent application development experience.

The web and service frameworks are Rust-native. They are not implementations of managed ASP.NET Core or Entity Framework Core.

### An independently implemented managed runtime

ForgeCLR is the managed execution environment within FORGE.

Rather than embedding Microsoft's CoreCLR, the project is implementing its own runtime in Rust. The work covers managed assembly loading, CIL execution, memory management, exception handling, threading, reflection, selected base-library functionality, and a custom Windows x64 JIT compiler.

ForgeCLR is tested incrementally against selected workloads built with the .NET 10 SDK. This is a verified subset, not full .NET compatibility, and the project does not claim to run arbitrary .NET applications.

### Developer tools and workflows

A developer platform also needs a practical workflow. FORGE includes a unified CLI, managed assembly inspection and execution tools, compatibility checks, packaging utilities, diagnostics, benchmarks, and automated verification.

The managed execution CLI exposes interpreter, eager JIT, tiered Tier 1, and Tier 2 optimizing modes through `forge run`. The standalone `--tier2` mode also reports promotion telemetry while keeping diagnostics separate from the managed program's standard output.

These tools are part of the platform, not an afterthought.

## How the platform fits together

FORGE is organized into six architectural layers:

| Layer | Responsibility |
| --- | --- |
| Shared foundations | Common contracts, configuration, logging, telemetry, security, and interoperability |
| Windows platform | Isolated Windows 11 APIs, native windowing, rendering integration, and OS services |
| ForgeCLR | Independent managed execution, runtime services, and custom x64 JIT |
| Rust frameworks | Application hosting, HTTP/web, data, caching, resilience, authentication, and OpenAPI |
| Desktop UI | Custom Direct2D and DirectWrite rendering, Fluent 2 components, and accessibility |
| Developer tooling | CLI, inspection, execution, packaging, benchmarks, tests, and examples |

The architecture also keeps two execution models distinct.

The **Rust-native plane** uses Rust's ownership model and native compilation for applications, services, frameworks, and desktop components.

The **managed plane**, provided by ForgeCLR, implements its own managed memory and execution semantics for supported CIL workloads.

They are connected through explicit interoperability boundaries. Rust ownership is not used as a substitute for managed garbage collection, and the runtime is not coupled to the desktop UI.

The current workspace contains 44 Rust crates across these layers. For implementation details, see the [architecture overview](docs/ARCHITECTURE.md).

## Current state

FORGE is an active engineering project, not a finished product or a production-ready replacement for an existing development stack.

The repository already contains working Rust-native framework components, a custom Windows desktop UI implementation, developer tools, and an independently implemented managed runtime with a custom x64 JIT. The managed runtime has been verified against selected .NET 10 workloads, but substantial parts of the broader .NET surface remain unsupported or unimplemented.

The target today is Windows 11 x64. External security review, signed release packaging, broader runtime compatibility, and other production requirements remain separate work. The project documents implemented features and known gaps in its [compatibility matrix](docs/COMPATIBILITY.md), [security audit](docs/SECURITY_AUDIT.md), and [roadmap](docs/ROADMAP.md).

## Getting started

### Requirements

- Windows 11 x64
- Rust toolchain pinned by `rust-toolchain.toml`
- Microsoft .NET 10 SDK for building managed fixtures and running differential compatibility tests

### Check the workspace

Run these commands from the repository root:

```powershell
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo test --workspace --doc
```

### Explore the CLI

```powershell
cargo run --bin forge -- doctor
cargo run --bin forge -- compat
cargo run --bin forge -- new --list
cargo run --bin forge -- new managed-console ./my-app
```

### Try the managed execution path

Build the sample C# application, inspect its assembly, and run it with ForgeCLR:

```powershell
dotnet build examples/managed-hello/ManagedHello.csproj -c Release -o target/managed-hello-out
cargo run --bin forge -- inspect target/managed-hello-out/ManagedHello.dll --disasm
cargo run --bin forge -- run target/managed-hello-out/ManagedHello.dll --tiered --hot-threshold 2
cargo run --bin forge -- run target/managed-hello-out/ManagedHello.dll --tier2 --hot-threshold 2 --json
```

### Explore the native Windows examples

```powershell
cargo run --bin forge-native-window -- --smoke-test
cargo run --bin forge-fluent-gallery -- --smoke-test
cargo run --bin forge-native-web -- --smoke-test
```

## Documentation

- [Project vision](docs/PROJECT_VISION.md)
- [Architecture](docs/ARCHITECTURE.md)
- [Architecture decisions and risk register](architecture/DECISIONS.md)
- [Roadmap](docs/ROADMAP.md)
- [Managed runtime compatibility](docs/COMPATIBILITY.md)
- [Security audit](docs/SECURITY_AUDIT.md)
- [Runtime reliability and stress testing](docs/RELIABILITY.md)
- [Release readiness](docs/RELEASE_READINESS.md)
- [Licensing](docs/LICENSING.md)
- [Benchmark results](benchmarks/RESULTS.md)
- [Dependencies policy](docs/DEPENDENCIES.md)
- [Development guide](docs/DEVELOPMENT.md)
- [Testing strategy](docs/TESTING.md)
- [Runtime, platform, and interoperability specifications](specifications/)
- [Contributing](CONTRIBUTING.md)
- [Security policy](SECURITY.md)

## License

FORGE is source-available under the PolyForm Noncommercial License 1.0.0. You can use, study, modify, and share FORGE and FORGE-based work for noncommercial purposes. Commercial use is not permitted, including selling, monetizing, or offering FORGE or a product built on FORGE as a paid application, service, hosted platform, or commercial component.

This is not an OSI-approved open-source license because it restricts commercial use. Earlier versions already distributed under MIT / Apache-2.0 retain the permissions granted at the time; this change does not revoke those rights. See [Licensing](docs/LICENSING.md) for details. The full terms are in [LICENSE](LICENSE).
