# Security Policy

For full threat-modeling, runtime trust boundaries, cryptographic policies, and safety guidelines across Rust-native, FFI/interop, and `ForgeCLR` execution planes, see [docs/SECURITY.md](docs/SECURITY.md) and [docs/SECURITY_AUDIT.md](docs/SECURITY_AUDIT.md).

## Status & Supported Versions

- **Repository Visibility & License:** `eneshikmetkayim/forge` is a **public** source-available repository licensed under **PolyForm Noncommercial 1.0.0** ([`LICENSE`](LICENSE), [docs/LICENSING.md](docs/LICENSING.md), ADR-007). FORGE is **not** OSI-approved open source, and commercial use of FORGE or FORGE-based products is not permitted under the repository license.
- **Maturity & Audit Posture:** FORGE (`0.1.0`) is **not production-ready**. All security verification to date consists of internal static/programmatic audits, unit/integration tests, deterministic adversarial fuzzing, and `.NET 10 LTS` differential testing — **no independent external security audit has been completed**.
- **Supported Branch:** Security fixes are developed on dedicated branches and merged to `main` only after passing protected-branch CI checks. Live branch protection on `main` (`F-11`) requires the ephemeral GitHub-hosted Windows x64 PR check (`Format, Lint, and Test (Windows x64)` on `windows-latest`, `F-04`) to pass before merge.

## Runtime Security & Trust Model

- **Not a Process Sandbox (`F-02`, `OD-01`):** `ForgeCLR` executes **trusted application code by default**. Managed execution supports an explicit, configurable `PInvokePolicy` (`UnrestrictedTrusted` default, `Allowlist`, or `Disabled` / `ExecutionConfig::restricted()`) enforced before `LoadLibraryW`, but `ForgeCLR` is **not** a security sandbox for untrusted or hostile code. Isolate untrusted workloads with OS-level process/container/AppContainer boundaries.
- **Loopback-Only Managed Networking (`F-01`):** Managed `TcpClient`, `HttpClient`, and `ClientWebSocket` share a unified loopback policy that restricts connections strictly to loopback addresses and rejects non-loopback targets and mixed-DNS/rebinding responses.
- **Configurable Resource Guardrails (`F-05`, `F-06`, `F-12`, `OD-03`):** `ExecutionConfig` enforces unified `max_steps` accounting across Tier 0 interpreter and Tier 1/Tier 2 x64 JIT, alongside configurable byte-oriented allocation limits (`64 MiB` managed heap bytes, `16 MiB` temporary scratch allocations, `1 MiB` cryptographic RNG/KDF output, `4,194,304` array elements) with fallible pre-allocation checks.
- **Cryptographic RNG & Secret Hygiene (`F-14`, `F-15`, `F-18`):** All security-sensitive random generation across `forge-foundation`, `forge-security`, `forge-auth`, and `forge-corelib` (`RandomNumberGenerator` and default `HMACSHA*` key generation) delegates exclusively to the fail-closed OS CSPRNG (`forge_foundation::fill_os_random_bytes` via `getrandom 0.3.4` — `ProcessPrng` / `BCryptGenRandom` on Windows x64) with zero fallback to `RandomState`, timestamps, counters, or hashes. Secret-bearing Rust buffers use `zeroize::Zeroizing` / `ZeroizeOnDrop` to issue volatile zero writes on drop (inhibiting dead-store elimination of those Rust buffers, without claiming OS swap/pagefile, CPU register, or managed GC heap elimination).

## Reporting a Vulnerability

Because `eneshikmetkayim/forge` is a public repository:

- **Use GitHub Private Vulnerability Reporting (Security Advisories)** on `https://github.com/eneshikmetkayim/forge/security/advisories/new` (or contact the repository owner `eneshikmetkayim` privately).
- Do **not** open public GitHub issues, pull requests, or discussions containing exploit payloads, memory-corruption reproducers, cryptographic breaks, or managed/unmanaged boundary escapes.
- Include reproduction steps, affected crate(s), exact commit SHA, toolchain versions (`rustc`, `cargo`, `dotnet`), and whether the issue affects the Rust-native plane, FFI/COM/P/Invoke interop boundary, `ForgeCLR` runtime/JIT, or CI/packaging supply chain.
