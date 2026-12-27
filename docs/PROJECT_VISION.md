# FORGE Project Vision

**FORGE is a source-available effort to build a Windows developer platform with Rust at its foundation.**

The project brings together native Windows desktop development, Rust application and service frameworks, an independently implemented managed runtime, and the tools that support the development lifecycle.

FORGE is being developed for Windows 11 x64. Its goal is not to package unrelated libraries under one name, but to make the runtime, operating-system boundary, application frameworks, desktop UI, and developer tools parts of one coherent platform.

## 1. Mission

Make it possible to build modern Windows software on a platform whose critical foundations are independently engineered and designed to work together.

The vision includes three complementary development paths:

1. **Native desktop applications.** A Rust-oriented Windows desktop stack with native Direct2D and DirectWrite rendering, Fluent 2 design principles, Windows integration, and accessibility.
2. **Rust applications and services.** Reusable foundations and frameworks for application logic, web services, hosting, data access, authentication, observability, and other backend concerns.
3. **Managed execution.** ForgeCLR, an independently implemented managed runtime designed around ECMA-335 and validated incrementally against selected .NET 10 workloads.

Developer tooling, diagnostics, testing, and packaging support these paths and are treated as part of the platform itself.

## 2. A platform with two execution models

FORGE keeps its Rust-native and managed execution environments distinct.

The **Rust-native plane** uses Rust's ownership, borrowing, and error-handling model. It includes the shared foundations, Windows platform integration, application frameworks, desktop UI, and native tools.

The **managed plane**, implemented by ForgeCLR, provides its own managed object model, garbage collection, exception semantics, and execution engine for supported CIL workloads.

The two planes communicate through explicit interoperability contracts. Rust ownership is not used as a replacement for managed garbage collection, Rust panics are not used to represent managed exceptions, and the managed runtime does not depend on the desktop UI.

This separation is an architectural requirement, not an implementation detail.

## 3. Guiding principles

- **Build for coherence.** Runtime, platform, frameworks, UI, and tooling should fit together through clear and maintainable contracts.
- **Prefer correctness over claims.** Implemented behavior is backed by tests and documented evidence. Unsupported functionality remains explicitly unsupported.
- **Keep boundaries explicit.** Native and managed execution have different memory, error, and threading semantics. Interoperability must be deliberate.
- **Use native Windows capabilities.** The desktop direction is based on Windows rendering and platform APIs rather than a browser-based application shell.
- **Deliver in verifiable increments.** Components should become useful through tested vertical slices instead of relying on broad promises about future functionality.
- **Treat developer experience as platform work.** Inspection, execution, diagnostics, testing, and packaging matter as much as the runtime and frameworks.

## 4. Current implementation and scope

The repository currently contains 44 Rust crates organized across six architectural layers:

- Shared foundations, security, observability, and interoperability.
- Windows 11 platform integration.
- ForgeCLR and its managed execution components.
- Rust-native application and service frameworks.
- A custom Fluent 2 desktop UI stack built around Direct2D and DirectWrite.
- CLI, inspection, execution, packaging, benchmarks, tests, and examples.

The Rust-native framework and desktop work has progressed independently of managed-runtime compatibility. ForgeCLR includes a CIL interpreter and custom Windows x64 JIT, along with verified subsets of managed runtime and base-library behavior.

Compatibility is tested incrementally against selected applications and workloads built with the .NET 10 SDK. This does **not** mean that FORGE supports all of .NET, can run arbitrary .NET applications, or is a drop-in replacement for Microsoft's runtime.

FORGE is an ongoing engineering project. Broader managed compatibility, external security review, signed release packaging, and production readiness remain open work. The exact implementation status and unsupported areas are maintained in:

- [Architecture](ARCHITECTURE.md)
- [Managed runtime compatibility](COMPATIBILITY.md)
- [Roadmap](ROADMAP.md)
- [Security audit](SECURITY_AUDIT.md)

## 5. Non-goals

The current project does not aim to:

- Claim full .NET or .NET Framework compatibility before the relevant verification gates are met.
- Embed Microsoft's CoreCLR as the managed runtime implementation.
- Recreate WinForms, WPF, or WinUI 3/XAML as the desktop UI layer.
- Use Electron or a browser engine as the foundation of the native desktop experience.
- Treat Rust-native web and data frameworks as implementations of managed ASP.NET Core or Entity Framework Core.
- Claim production readiness before the required compatibility, security, packaging, and release work is complete.

The initial platform target is Windows 11 x64. Other operating systems and processor architectures are not part of the current compatibility promise.

## 6. Long-term direction

The long-term ambition is a developer platform where a developer can work across the application lifecycle without having to assemble every foundational layer from unrelated technology stacks.

That means being able to build a native Windows interface, implement application and backend logic in Rust, use the platform's shared services and tooling, and run supported managed workloads through ForgeCLR where that execution model is useful.

The project will move toward that goal incrementally. Architecture decisions, compatibility evidence, implementation progress, and limitations should remain visible as the platform evolves.
