# FORGE Workspace Security & `unsafe` Code Audit

> **Audit Date:** 2026-12-28 (Phase 31B — Comprehensive Closure Sync covering Phases 29A–31A & Security Audit Remediation `F-01..F-18` / `OD-01..OD-04`, PRs #91–#100, base `origin/main` `cc4c12ab0ccc100a2f35c107583a0000f6c2efeb`)  
> **Audit Method:** Internal automated & programmatic verification only — 100% Rust source scan via `forge-pack::audit::audit_workspace` (comment- and string-literal-aware tokenizer enforced in CI by `tools/forge-pack/tests/pack_integration.rs::workspace_unsafe_boundary_audit_passes`), workspace policy/DAG verification via `forge audit --json`, deterministic SPDX 2.3 SBOM verification, and `.NET 10 LTS` differential & regression test suites. **No independent external third-party security audit has been completed.**  
> **Scope:** All **44 workspace crates** (`405` `.rs` files) across `crates/`, `platforms/`, `runtime/`, `frameworks/`, `desktop/`, `tools/`, `benchmarks/`, `tests/`, and `examples/`.

## 1. Executive Summary

| Metric | Verified Result |
|---|---:|
| **Total Workspace Crates Audited** | **44** |
| **Crates Enforcing `#![forbid(unsafe_code)]`** | **41 / 44** (`93.2%`) |
| **Crates Permitted Audited `unsafe` Boundaries** | **3 / 44** (`crates/forge-interop`, `platforms/forge-win32`, `runtime/forge-jit`) |
| **Total `.rs` Source Files Scanned** | **405** |
| **Unapproved `unsafe` Sites Outside Allowlist** | **0** |
| **Audited Non-Test `src/` `unsafe` Sites (Allowlisted Crates)** | **303** (`88` in `forge-interop`, `159` in `forge-win32`, `56` in `forge-jit`) |
| **Audited Sites With Documented `// SAFETY:` or `# Safety` Invariants** | **303 / 303** (`100%`) |
| **Workspace Policy Violations (`forge audit --json`)** | **0** (`6/6` checks passed; `PolyForm-Noncommercial-1.0.0`, `THIRD_PARTY_NOTICES.txt` `104` Windows-target crates [`18116` bytes], `windows`/`windows-core` isolated to `forge-win32`, `0` `runtime/* -> desktop/*` edges, `149` normal / `13` dev-only internal edges) |
| **SPDX 2.3 SBOM Inventory (`forge-pack sbom`)** | **`165` packages, `516` relationships** (`104` third-party crates in `THIRD_PARTY_NOTICES.txt` for `x86_64-pc-windows-msvc`) |
| **Combined Workspace Automated Tests Passing (`--locked`)** | **1,021** (`947` unit/integration across `125` binaries + `74` doc tests across `40` targets, `0` failed, `0` ignored) |

### Security Audit Remediation Summary (`F-01..F-18` & `OD-01..OD-04` — Internal Automated Verification)

> **Important Distinction:** The table below records **internal remediation and automated regression/differential verification** performed within this repository. It does **not** constitute an independent external security audit, which remains **NOT VERIFIED / PENDING** (Section 5).

#### Owner Decisions Applied (`OD-01..OD-04`)

| Decision | Scope | Implemented Posture |
|---|---|---|
| **`OD-01`** | Managed P/Invoke Trust Model (`F-02`) | `ForgeCLR` executes **trusted application code by default** (`PInvokePolicy::UnrestrictedTrusted`) and is explicitly **not a process sandbox**, while exposing configurable `PInvokePolicy::Allowlist` / `PInvokePolicy::Disabled` and `ExecutionConfig::restricted()` enforced before `LoadLibraryW`. |
| **`OD-02`** | TOTP Legacy SHA-1 Compatibility (`F-16`) | `TotpAlgorithm::Sha256` is the default; `TotpAlgorithm::Sha1Legacy` is explicitly deprecated/opt-in only for RFC 6238 compatibility with legacy authenticator apps and requires explicit opt-in acknowledgment. |
| **`OD-03`** | Byte-Oriented Runtime Resource Guardrails (`F-06`, `F-12`) | Configurable `RuntimeResourcePolicy` defaults: **`64 MiB`** managed heap bytes (`GcHeap` live-byte accounting), **`16 MiB`** temporary scratch allocations, **`1 MiB`** cryptographic RNG/KDF output, and **`4,194,304`** array elements, enforced via fallible `Vec::try_reserve_exact` pre-allocation checks. |
| **`OD-04`** | Ephemeral PR CI & Protected `main` (`F-04`, `F-09`, `F-11`) | Untrusted PRs run exclusively on ephemeral GitHub-hosted `windows-latest` runners (`Format, Lint, and Test (Windows x64)`), required by live `main` branch protection; self-hosted runner is restricted strictly to trusted `main` `push` / `workflow_dispatch`. |

#### Findings Remediation Register (`F-01..F-18`)

| Finding | Severity | Summary & Implemented Remediation | Verified Regression / Differential Evidence |
|---|---|---|---|
| **`F-01`** | High | Unified managed loopback networking policy (`forge_corelib::net::validate_loopback_ip` / `resolve_validated_loopback_addrs` / `connect_validated_loopback_tcp`) enforced across `TcpClient`, `HttpClient`, and `ClientWebSocket`; rejects non-loopback IPv4/IPv6 and mixed-DNS/rebinding responses. | `forge-corelib` F-01 unit tests + `security_audit_track2a_suite::f01_tcp_client_loopback_policy_enforced_across_all_overloads` |
| **`F-02`** | High | Explicit `PInvokePolicy` (`UnrestrictedTrusted`, `Allowlist`, `Disabled`) + `ExecutionConfig::restricted()` checked prior to `LoadLibraryW` / `GetProcAddress`; normalizes module names and rejects traversal/disallowed modules with `InvalidOperationException`. | `forge-interpreter` F-02 unit tests + `security_audit_track2a_suite::f02_pinvoke_policy_disabled_allowlist_and_unrestricted_trusted` |
| **`F-03`** | High | Stop-the-world multi-worker GC safepoint coordination (`GcSafepointCoordinator`) with parked-blocking root publication so live worker roots survive GC under multi-threaded contention. | `security_audit_track2a_suite::f03_multi_worker_gc_safepoint_reclaims_garbage_and_preserves_live_roots` |
| **`F-04`** | High | Isolated PR CI to ephemeral GitHub-hosted `windows-latest` runners with `permissions: contents: read`, `persist-credentials: false`, and `--locked` Cargo commands; confined self-hosted runner to `eneshikmetkayim/forge` `push`/`workflow_dispatch` on `main`. | `.github/workflows/ci.yml` (`fad32ca`) |
| **`F-05`** | High | Unified cumulative `max_steps` execution budget enforced across Tier 0 interpreter and Tier 1/Tier 2 x64 JIT (`ActiveHelperContext` inline budget check at byte offsets `4`/`8`, zero new `unsafe` sites). | `forge-jit` F-05 unit tests + `security_audit_track2a_suite::f05_unified_max_steps_across_tier0_tier1_tier2_and_tiered_transitions` |
| **`F-06`** | High | Managed `GcHeap` live-byte tracking and configurable `max_heap_bytes` (`64 MiB` default) reclaiming dead objects before returning structured error `503` on live overrun. | `security_audit_track2a_suite::f06_and_f12_heap_byte_budget_and_adversarial_crypto_random_limits` |
| **`F-07`** | High | Explicit deterministic rejection (runtime error `535`) of unsupported ECMA-335 exception filter (`when`) clauses instead of silent `Catch` matching. | `forge-eh` F-07 unit tests + `security_audit_track2a_suite::f07_exception_filter_when_clause_is_explicitly_rejected` |
| **`F-08`** | Medium | Verified JIT instruction coverage boundaries and clean Tier 0 interpreter fallback across mixed workloads in Debug & Release builds. | `security_audit_track2a_suite::f08_jit_fallback_mixed_workloads_match_dotnet10_debug_and_release` |
| **`F-09`** | Medium | Added locked `.github/workflows/security-verify.yml` running `forge audit --json`, reproducible SPDX 2.3 SBOM + `SHA256SUMS.txt` staging verification, unsafe-boundary audit, adversarial runtime stress, and crypto/parser suites. | `.github/workflows/security-verify.yml` (`fad32ca`) + local `forge audit --json` & `forge-pack sbom` |
| **`F-10`** | Medium | Reconciled root `SECURITY.md`, `docs/SECURITY.md`, `docs/SECURITY_AUDIT.md`, `docs/COMPATIBILITY.md`, `docs/TESTING.md`, `docs/RELEASE_READINESS.md`, and `docs/DEPENDENCIES.md` with exact executed evidence, public repo status, trust model, and non-production/unaudited posture. | `F-10` docs reconciliation commit + full post-edit locked verification gates |
| **`F-11`** | Medium | Enabled live GitHub `main` branch protection requiring `Format, Lint, and Test (Windows x64)` PR status check and blocking direct pushes to `main`. | GitHub repository settings + documented in `SECURITY.md`, `docs/TESTING.md`, `docs/RELEASE_READINESS.md` |
| **`F-12`** | Medium | Enforced fallible `Vec::try_reserve_exact` pre-allocation guards across CoreLib cryptographic RNG/KDF (`1 MiB` default) and `Random.GetItems`/scratch buffers (`16 MiB` / `4M` elements), throwing `OutOfMemoryException` before OOM abort. | `forge-corelib::tests::security_audit_f12_and_f13_crypto_bounds_and_pbkdf2_zero_len` + `security_audit_track2a_suite::f06_and_f12_*` |
| **`F-13`** | Low | Verified and matched empirical `.NET 10.0.405` `Rfc2898DeriveBytes.Pbkdf2` boundary behavior (`outputLength == 0` returns empty `byte[]`, `< 0` throws `ArgumentOutOfRangeException`) across `byte[]`, `string`, and `ReadOnlySpan<byte>` overloads. | `forge-corelib::tests::security_audit_f12_and_f13_*` + `security_audit_track2a_suite::f13_pbkdf2_zero_and_negative_output_length_matches_dotnet10` |
| **`F-14`** | High | Replaced weak `RandomState`/`ENTROPY_COUNTER`/`SystemTime`/SHA-256 fallback in `runtime/forge-corelib/src/crypto.rs` with shared fail-closed OS CSPRNG (`forge_foundation::fill_os_random_bytes` / `EntropySource`) across all `RandomNumberGenerator` static & instance overloads (including `GetInt32`) and default `HMACSHA*` key constructors; kept non-cryptographic `System.Random` strictly separate. | `forge-corelib::tests::security_audit_f14_os_csprng_all_overloads_and_fail_closed` (incl. failing `EntropySource` injection) + `security_audit_track2a_suite::f14_managed_rng_overloads_and_random_separation_matches_dotnet10` |
| **`F-15`** | High | Added shared fail-closed OS CSPRNG module (`crates/forge-foundation/src/entropy.rs`, `getrandom 0.3.4`, `#![forbid(unsafe_code)]`) and wired `forge-security` MFA recovery codes and `forge-auth` opaque refresh tokens to it with zero fallbacks. | `forge-foundation` entropy tests + `crates/forge-security/tests/phase26a_totp_recovery.rs` + `frameworks/forge-auth/tests/phase26a_sessions_abac.rs` (`cdb4b43`) |
| **`F-16`** | Medium | Hardened `forge-security` TOTP defaults to `SHA-256`, explicitly gated/deprecated legacy RFC 6238 `SHA-1` behind opt-in, and tightened `otpauth://` and replay-guard invariants. | `crates/forge-security/tests/phase26a_totp_recovery.rs` (`cdb4b43`) |
| **`F-17`** | Medium | Added comprehensive block/key boundary vectors AND **`528`** independent RustCrypto `sha2` / `hmac` `[dev-dependencies]` cross-checks (`48` SHA-256/384/512 + `480` HMAC-SHA256/384/512 across key/message block boundaries) in `runtime/forge-corelib` verifying byte-for-byte parity (`0` new third-party crates). | `forge-corelib::tests::security_audit_f17_sha_hmac_pbkdf2_hkdf_block_boundary_vectors` + `security_audit_f17_independent_rustcrypto_crosscheck` |
| **`F-18`** | Medium | Wrapped secret-bearing Rust temporary buffers across `forge-security`, `forge-auth`, and `runtime/forge-corelib` (HMAC key blocks/`ipad`/`opad`/inner hashes, SHA compression buffers on keyed material, PBKDF2/HKDF scratch buffers, temporary CSPRNG staging buffers, and `HMAC::Dispose`) in `zeroize::Zeroizing` / `Zeroize`. | `forge-corelib::tests::security_audit_f18_hmac_dispose_zeroizes_key_and_preserves_outputs` + `phase26a_totp_recovery` + `phase26a_sessions_abac` |

### Delta Since PR #95 (`F-01..F-18` Unified Wave) — Phases 29A–31A (PRs #91–#92, #96–#100)

- **Phases 29A–31A (`origin/main` `cc4c12ab0ccc100a2f35c107583a0000f6c2efeb`, PRs #91–#92 & #96–#100):** Added **`+28`** new `.rs` files (`377 -> 405` total) and **`+53`** audited non-test `src/` `unsafe` sites (`250 -> 303` total, **100% isolated inside `platforms/forge-win32`**: `106 -> 159`, while `crates/forge-interop` `88` and `runtime/forge-jit` `56` remain unchanged, `303 / 303` documented with `// SAFETY:`/`# Safety`, `0` violations, `0` new external crates, `0` new internal DAG edges):
  - **Phase 29A (PR #91, `+4` `.rs` files, `#![forbid(unsafe_code)]`, `0` new `unsafe` sites):** `frameworks/forge-data/src/fts.rs`, `frameworks/forge-data/tests/phase29a_upsert_savepoints_fts.rs`, `crates/forge-telemetry/src/otlp.rs`, and `crates/forge-telemetry/tests/phase29a_otlp_and_samplers.rs` (`UPSERT`, nested `SAVEPOINT`, WAL-persisted Okapi BM25 FTS, OTLP/JSON v1 exporter, and `TraceIdRatioSampler`/`ParentBasedSampler`).
  - **Phase 29B (PR #92, `+4` `.rs` files, `#![forbid(unsafe_code)]`, `0` new `unsafe` sites):** `runtime/forge-corelib/src/{metrics,time_provider}.rs`, `runtime/forge-interpreter/src/p29b_runtime.rs`, and `tests/differential/tests/phase29b_metrics_timeprovider_httpjson_diff_suite.rs` alongside the 12th `forge-bench` kernel `byte_fnv1a_u8` (`System.Diagnostics.Metrics`, `System.TimeProvider`, `System.Net.Http.Json`).
  - **Phase 30A (PR #96, `+4` `.rs` files, `+37` audited `unsafe` sites strictly in `platforms/forge-win32`):** Added `platforms/forge-win32/src/{monitors,tray,file_dialog}.rs` and `platforms/forge-windows/tests/phase30a_win11_native_bindings.rs` (`#![forbid(unsafe_code)]`), plus `+1` site in `platforms/forge-win32/src/clipboard.rs` (`15 -> 16`, RAII Win32 `Clipboard`, `monitors.rs` `+5` `EnumDisplayMonitors`, `tray.rs` `+6` RAII `Shell_NotifyIconW`, `file_dialog.rs` `+25` COM `IFileOpenDialog`/`IFileSaveDialog`; `forge-win32` `106 -> 143`), all wrapped behind `#![forbid(unsafe_code)]` high-level APIs in `platforms/forge-windows`.
  - **Phase 30C-1 (PR #98, `+4` `.rs` files, `#![forbid(unsafe_code)]`, `0` new `unsafe` sites):** `frameworks/forge-http/src/tls.rs`, `frameworks/forge-http/tests/phase30c1_tls_transport.rs`, `frameworks/forge-web/src/security_headers.rs`, and `examples/native-web/tests/phase30c1_https_wss_security_headers_e2e.rs` (pluggable TLS 1.2/1.3 transport contract, fail-closed `https://`/`wss://`, `SecurityHeadersMiddleware` HSTS + `308`).
  - **Phase 30B (PR #97, `+6` `.rs` files, `#![forbid(unsafe_code)]`, `0` new `unsafe` sites):** `frameworks/forge-data/src/pgwire/{auth,client,codec,mod,pool}.rs` and `frameworks/forge-data/tests/phase30b_pgwire_e2e.rs` (pure-safe PostgreSQL Wire Protocol v3.0 client, `SCRAM-SHA-256`, Extended Query, `PgConnection`/`PgTx`/`PgPool`).
  - **Phase 31A (PR #99, `+3` `.rs` files, `#![forbid(unsafe_code)]`, `0` new `unsafe` sites):** `runtime/forge-corelib/src/aes_gcm.rs`, `runtime/forge-metadata/src/deps.rs`, and `tests/differential/tests/phase31a_aesgcm_depsjson_jit_ovf_diff_suite.rs` alongside pure-safe checked overflow (`add.ovf`/`sub.ovf`/`mul.ovf`) in `forge-cil`, `forge-ir`, and `forge-jit` (`opt_compiler.rs` and `regalloc.rs` remain `#![forbid(unsafe_code)]`, `0` changes to `trampoline.rs`).
  - **Phase 30C-2 (PR #100, `+3` `.rs` files, `+16` audited `unsafe` sites strictly in `platforms/forge-win32/src/tls.rs`):** Native Windows 11 OS `SChannel` SSPI TLS 1.2/1.3 client engine in `platforms/forge-win32/src/tls.rs` (`+16` RAII SSPI sites: `FreeCredentialsHandle`, `DeleteSecurityContext`, `FreeContextBuffer`, `QuerySecurityPackageInfoW`, `AcquireCredentialsHandleW`, `InitializeSecurityContextW`, `QueryContextAttributesW`, `EncryptMessage`, `DecryptMessage`, `ApplyControlToken`; `forge-win32` `143 -> 159`) wrapped behind `#![forbid(unsafe_code)]` `platforms/forge-windows/src/tls.rs` and verified offline by `platforms/forge-windows/tests/phase30c2_windows_schannel_tls.rs`.

### Delta Since Phase 28C (Phase 28B + Security Audit Tracks 1, 2A & 2B/3)

- **Phase 28B (`origin/main` `b3f5a9e`, PR #90) + Security Audit Unified Wave (`security/audit-remediation-complete`, `a8298bb`):** Added **`+3`** new pure-safe `.rs` files (`374 -> 377` total: `crates/forge-foundation/src/entropy.rs`, `tests/differential/tests/phase28b_byte_jit_bce_and_io_random_diff_suite.rs`, and `tests/differential/tests/security_audit_track2a_suite.rs`) and **`0`** new non-test `src/` `unsafe` sites (`crates/forge-interop` `88`, `platforms/forge-win32` `106`, and `runtime/forge-jit` `56` unchanged; `250 / 250` audited sites, `0` violations). Total resolved third-party crates remain **`104`** (SPDX 2.3 SBOM `165` packages, `516` relationships).

### Historical Delta Since Phase 12A (Phases 7C, 7D, 11B, 11C, 13, 14A–14E, 15A–15D, 16A–16D, 17A–17B, 18A–18D, 19A, 19C, 20A–20C, 21A–21C, 22A–22B, 23A–24B, 25A–26B & 27A–28A Verification)

- **Phases 27A–28A (`origin/main` `dad8cc70c5d64ba36df0b3ab40bcd77e354a6042`, PRs #85–#88):** Added **`+15`** new pure-safe `.rs` files (`359 -> 374` total) and **`0`** new non-test `src/` `unsafe` sites across ALL of PRs #85–#88 (`crates/forge-interop` `88`, `platforms/forge-win32` `106`, and `runtime/forge-jit` `56` untouched; `250 / 250` audited sites unchanged, `0` policy violations):
  - **Phase 27A (PR #85, `+2` `.rs` files, `#![forbid(unsafe_code)]`):** `runtime/forge-corelib/src/modern_collections.rs` and `tests/differential/tests/phase27a_dotnet10_collections_linq_searchvalues_diff_suite.rs` alongside pure-safe extensions in `forge-corelib`, `forge-cts`, `forge-gc`, `forge-ir`, and `forge-interpreter/src/linq.rs` (`.NET 9/10` `OrderedDictionary<K,V>`, `.NET 8–10` `FrozenDictionary<K,V>`/`FrozenSet<T>`, `SearchValues<char>`/`<byte>` + `MemoryExtensions`, and `.NET 6–10` LINQ `Chunk`/`DistinctBy`/`MinBy`/`MaxBy`/`ExceptBy`/`IntersectBy`/`UnionBy`/`CountBy`/`AggregateBy`/`Index()`/`Order()`/`OrderDescending()`/`Take(Range)` with zero `unsafe` code).
  - **Phase 27B (PR #86, `+2` `.rs` files, `#![forbid(unsafe_code)]`):** `tools/forge-pack/src/sbom.rs` and `tools/forge-pack/tests/phase27b_sbom_and_checksums.rs` alongside `examples/fluent-gallery` 7th "Data & Pickers" page (deterministic SPDX 2.3 SBOM generator [`165` packages, `512` relationships, `PolyForm-Noncommercial-1.0.0`] + `forge-pack stage --with-sbom` + `SHA256SUMS.txt` tamper verification with zero `unsafe` code).
  - **Phase 27C (PR #87, `+4` `.rs` files, `#![forbid(unsafe_code)]`):** `runtime/forge-corelib/src/{diagnostics,websocket}.rs`, `runtime/forge-interpreter/src/p27c_runtime.rs`, and `tests/differential/tests/phase27c_timer_activity_ws_concurrent_diff_suite.rs` (`System.Threading.PeriodicTimer`, W3C `System.Diagnostics.ActivitySource`/`Activity`/`ActivityListener`/`ActivityEvent`, pure-safe RFC 6455 loopback `System.Net.WebSockets.ClientWebSocket`, and thread-safe `ConcurrentQueue<T>`/`ConcurrentBag<T>`/`BlockingCollection<T>` with zero `unsafe` code).
  - **Phase 28A (PR #88, `+7` `.rs` files, `#![forbid(unsafe_code)]`):** `frameworks/forge-http/src/{chunked,cookie,negotiation}.rs`, `frameworks/forge-http/tests/phase28a_cookies_negotiation_chunked.rs`, `frameworks/forge-openapi/src/{diff,markdown}.rs`, and `frameworks/forge-openapi/tests/phase28a_diff_and_markdown.rs` alongside unified `forge sbom` and `forge pack stage --with-sbom` in `tools/forge-cli` (RFC 6265/6265bis secure cookies, RFC 9110 content/language negotiation, RFC 9112 chunked transfer-encoding codec, OpenAPI 3.1 breaking-change diff + Markdown reference generator, and 14-subcommand `forge` CLI with zero `unsafe` code).

- **Phases 25A–26B (`origin/main` `23b0aaa5a71ea608c732c8cee803d85198737197`, PR #78 & #80–#83):** Added **`+27`** new pure-safe `.rs` files (`332 -> 359` total) and **`0`** new non-test `src/` `unsafe` sites across ALL of PRs #78–#83 (`crates/forge-interop` `88`, `platforms/forge-win32` `106`, and `runtime/forge-jit` `56` untouched; `250 / 250` audited sites unchanged, `0` policy violations):
  - **Phase 25A (PR #78, `+3` `.rs` files, `#![forbid(unsafe_code)]`):** `runtime/forge-corelib/src/{sorted_collections,zip}.rs` and `tests/differential/tests/phase25a_zip_sorted_lazy_diff_suite.rs` (pure-safe PKWARE `System.IO.Compression.ZipArchive`/`ZipArchiveEntry`/`ZipFile` with bidirectional byte-level `.NET 10` interop, GC-traced `SortedDictionary<K,V>`/`SortedSet<T>`/`LinkedList<T>` + `LinkedListNode<T>`, and thread-safe `System.Lazy<T>` with zero `unsafe` code).
  - **Phase 25B (PR #80, `+8` `.rs` files, `#![forbid(unsafe_code)]`):** `frameworks/forge-hosting/src/event_bus.rs`, `frameworks/forge-hosting/tests/phase25b_event_bus.rs`, `frameworks/forge-resilience/src/{adaptive,idempotency}.rs`, `frameworks/forge-resilience/tests/phase25b_idempotency_adaptive.rs`, `frameworks/forge-cache/src/{singleflight,snapshot}.rs`, and `frameworks/forge-cache/tests/phase25b_singleflight_snapshot.rs` (in-process `EventBus` + Dead-Letter Queue, `IdempotencyStore` + AIMD `AdaptiveLimiter`, and `SingleflightGroup` + atomic CRC32 `ForgeCache` snapshots with zero `unsafe` code).
  - **Phase 26A (PR #81, `+7` `.rs` files, `#![forbid(unsafe_code)]`):** `crates/forge-security/src/totp.rs`, `crates/forge-security/tests/phase26a_totp_recovery.rs`, `frameworks/forge-auth/src/{abac,session}.rs`, `frameworks/forge-auth/tests/phase26a_sessions_abac.rs`, `crates/forge-config/src/profile.rs`, and `crates/forge-config/tests/phase26a_layered_profiles.rs` (RFC 4226/6238 HOTP/TOTP MFA + replay guard + salted recovery codes, `RefreshTokenStore` family rotation with replay-breach family revocation + explicit-deny-wins `AbacEngine`, and `LayeredConfig` profiles with automatic secret redaction and zero `unsafe` code).
  - **Phase 25C (PR #82, `+2` `.rs` files, `#![forbid(unsafe_code)]`):** `runtime/forge-corelib/src/numerics.rs` and `tests/differential/tests/phase25c_numerics_crypto_jit_math_diff_suite.rs` alongside pure-safe FIPS `SHA384`/`SHA512`/`HMACSHA384`/`HMACSHA512`/`HashAlgorithmName`/`Rfc2898DeriveBytes.Pbkdf2`/`HKDF` in `crypto.rs` and CoreLib + Tier 1/2 Windows x64 JIT `Math.Clamp` (guarded `min > max`), pure-SSE2 `Floor`/`Ceiling`/`Truncate`, `Sign`, and `DivRem` in `forge-ir` and `forge-jit` (`opt_compiler.rs` and `regalloc.rs` remain `#![forbid(unsafe_code)]`; `0` changes to `runtime/forge-jit/src/trampoline.rs`).
  - **Phase 26B (PR #83, `+7` `.rs` files, `#![forbid(unsafe_code)]`):** `desktop/forge-ui-fluent/src/{auto_suggest,chart,color_picker,date_picker,scene_pickers}.rs`, `desktop/forge-ui-fluent/tests/phase26b_picker_suggest_chart_e2e.rs`, and `desktop/forge-ui-d2d/tests/phase26b_d2d_uia_pickers_charts_e2e.rs` (Fluent 2 `CalendarDatePicker`, `AutoSuggestBox`, WCAG 2.1 `ColorPicker`, and vector `DataChart` + Direct2D/UIA E2E across Light, Dark, and High-Contrast themes with zero `unsafe` code).

- **Phases 23A–24B (`origin/main` `5be974dfe1b214169fc63015a902b625b902f663`, PR #72–#77):** Added **`+12`** new pure-safe `.rs` files (`320 -> 332` total) and **`0`** new non-test `src/` `unsafe` sites (`crates/forge-interop` `88`, `platforms/forge-win32` `106`, and `runtime/forge-jit` `56` untouched; `250 / 250` audited sites unchanged, `0` policy violations):
  - **Phase 23A (PR #72, `+4` `.rs` files, `#![forbid(unsafe_code)]`):** `runtime/forge-corelib/src/{immutable,index_range,memory}.rs` and `tests/differential/tests/modern_slicing_memory_immutable_diff_suite.rs` (`System.Index`/`System.Range` slicing & `RuntimeHelpers.GetSubArray<T>`, GC-traced `Memory<T>`/`ReadOnlyMemory<T>`/`ArraySegment<T>`, `ArrayPool<T>.Shared`, and `System.Collections.Immutable` `ImmutableArray<T>`/`ImmutableList<T>`/`ImmutableDictionary<K, V>` with zero `unsafe` code).
  - **Phase 23B (PR #74, `+4` `.rs` files, `#![forbid(unsafe_code)]`):** `frameworks/forge-web/src/{compression,request_id,ws_route}.rs` and `examples/native-web/tests/phase23b_fullstack_production_e2e.rs` (pure-safe Gzip/Deflate `CompressionMiddleware`, `RequestIdMiddleware`, co-hosted RFC 6455 WebSocket routes on `WebApp`, and WAL+HTTP+WS full-stack loopback E2E with zero `unsafe` code).
  - **Phase 23C (PR #75, `+2` `.rs` files, `#![forbid(unsafe_code)]`):** `runtime/forge-corelib/src/calendar.rs` and `tests/differential/tests/phase23c_datetime_parallel_jit_i64_diff_suite.rs` alongside pure-safe OS-threaded `System.Threading.Tasks.Parallel` (`For`/`ForEach`/`Invoke` + `ParallelOptions` + `CancellationToken`) and Tier 2 x64 JIT packed `ArrayStorage::I64` (`long[]`) fast-path + inductive BCE in `forge-gc`, `forge-ir`, and `forge-jit` (`opt_compiler.rs` and `regalloc.rs` remain `#![forbid(unsafe_code)]`; `0` changes to `runtime/forge-jit/src/trampoline.rs`).
  - **Phase 24A (PR #76, `+2` `.rs` files, `#![forbid(unsafe_code)]`):** `frameworks/forge-data/src/index.rs` and `frameworks/forge-data/tests/phase24a_indexes_explain_migrations.rs` (WAL-persisted B-Tree secondary indexes, `EXPLAIN` index-aware query planner, and CRC32 checksum-verified `MigrationRunner` on `EmbeddedDatabase` with zero `unsafe` code).
  - **Phase 24B (PR #77, `0` new `.rs` files, `#![forbid(unsafe_code)]`):** Expanded `benchmarks/forge-bench` to **11** verified Release kernels (`+array_mix_i64`, `+bitops_hash_u64`, plus `tier2_bounds_checks_eliminated` & `tier2_cse_eliminated` telemetry) and upgraded `tools/forge-cli` `native-web` template (`ObservabilityMiddleware`, `/metrics`, `RequestIdMiddleware`, `CompressionMiddleware`, health probes, CORS) with zero `unsafe` code.

- **Phases 19C–22B (`origin/main` `67e1693861a7b57724c1909f8c4b39fde3e9c066`, PR #63–#71):** Added **`+29`** new pure-safe `.rs` files (`291 -> 320` total) and **`0`** new non-test `src/` `unsafe` sites (`crates/forge-interop` `88`, `platforms/forge-win32` `106`, and `runtime/forge-jit` `56` untouched; `250 / 250` audited sites unchanged, `0` policy violations):
  - **Phase 20A (PR #63, `+7` `.rs` files, `#![forbid(unsafe_code)]`):** `platforms/forge-windows/src/{placement,shell}.rs`, `platforms/forge-windows/tests/phase20a_shell_platform.rs`, `desktop/forge-ui-fluent/src/{badge,breadcrumb,settings}.rs`, and `desktop/forge-ui-fluent/tests/phase20a_settings_shell.rs` (Windows 11 `ClipboardService`, multi-monitor `WindowPlacement`, `TrayIcon`/`ToastNotification` contracts, and Fluent 2 `BreadcrumbBar`/`SettingsCard`/`Expander`/`InfoBadge` with zero `unsafe` code).
  - **Phase 19C (PR #64, `+3` `.rs` files, `#![forbid(unsafe_code)]`):** `runtime/forge-corelib/src/{enum_ops,string_comparer}.rs` and `tests/differential/tests/multi_assembly_capstone_diff_suite.rs` (multi-assembly sibling user `.dll` resolution & cross-assembly execution, `Assembly.GetExecutingAssembly()`/`Type.Assembly`, symbolic `System.Enum` with `[Flags]`/`ToString`/`Parse`/`TryParse`/`GetNames`/`IsDefined`, `StringComparer.Ordinal`/`OrdinalIgnoreCase`, and 2-project `.NET 10` Capstone suite with zero `unsafe` code).
  - **Phase 20B (PR #65, `+2` `.rs` files, `#![forbid(unsafe_code)]`):** `frameworks/forge-hosting/src/scheduler.rs` and `examples/native-web/tests/e2e_http_client.rs` alongside `ForgeHttpClient` in `frameworks/forge-http/src/client.rs` (5-field `CronSchedule`/`JobScheduler` and pooled HTTP/1.1 client with zero `unsafe` code).
  - **Phase 21A (PR #66, `+4` `.rs` files, `#![forbid(unsafe_code)]`):** `crates/forge-telemetry/src/{prometheus,span_export}.rs` and `tools/forge-cli/src/{audit,info}.rs` (Prometheus 0.0.4 text exposition, W3C JSON span exporter, and `forge audit`/`forge info` 13-subcommand CLI with zero `unsafe` code).
  - **Phase 20C (PR #67, `+2` `.rs` files, `#![forbid(unsafe_code)]`):** `runtime/forge-corelib/src/xml.rs` and `tests/differential/tests/xml_json_options_pq_diff_suite.rs` alongside `JsonSerializerOptions`/`Utf8JsonWriter` in `json.rs` and `PriorityQueue<TElement, TPriority>` in `collections.rs` (pure-safe XML 1.0 `System.Xml.Linq` `XDocument`/`XElement`/`XAttribute`, JSON options/attributes/writer, and min-heap `PriorityQueue` with zero `unsafe` code).
  - **Phase 21B (PR #68, `+3` `.rs` files, `#![forbid(unsafe_code)]`):** `frameworks/forge-web/src/observability.rs`, `frameworks/forge-data/src/ddl.rs`, and `examples/native-web/tests/e2e_observability_and_ddl.rs` (`forge-web` `/metrics` + `ObservabilityMiddleware` and `forge-data` 4-dialect DDL builder with zero `unsafe` code).
  - **Phase 21C (PR #69, `+2` `.rs` files, `#![forbid(unsafe_code)]`):** `runtime/forge-corelib/src/bitops.rs` and `tests/differential/tests/jit_phase21c_bce_cse_bitops_diff_suite.rs` alongside pure-safe Tier 2 dominator-scoped CSE, sound inductive loop Bounds-Check Elimination (BCE), and `System.Numerics.BitOperations` native x64 `rol`/`ror`/`bsf`/`bsr` codegen in `forge-ir` and `forge-jit` (`opt_compiler.rs` and `regalloc.rs` remain `#![forbid(unsafe_code)]`; `0` changes to `runtime/forge-jit/src/trampoline.rs`).
  - **Phase 22A (PR #70, `+3` `.rs` files, `#![forbid(unsafe_code)]`):** `desktop/forge-ui-fluent/src/scene_settings.rs`, `desktop/forge-ui-fluent/tests/phase22a_settings_inspector_e2e.rs`, and `desktop/forge-ui-d2d/tests/phase22a_d2d_uia_settings_e2e.rs` (Fluent 2 Settings & Inspector shell, UIA roles, D2D bridge, and 6th gallery page with zero `unsafe` code).
  - **Phase 22B (PR #71, `+3` `.rs` files, `#![forbid(unsafe_code)]`):** `frameworks/forge-data/src/{wal,embedded}.rs` and `frameworks/forge-data/tests/phase22b_wal_embedded_db.rs` (crash-safe CRC32 WAL storage engine and relational query executor with zero `unsafe` code).

- **Phases 17B–19A (`origin/main` `eff0553510b0aa35165adc2f76a341f077f62e15`, PR #55–#61):** Added **`+21`** new pure-safe `.rs` files (`270 -> 291` total) and **`+1`** documented non-test `src/` `unsafe` site (`249 -> 250` total; `55 -> 56` in `runtime/forge-jit/src/trampoline.rs:805`; `crates/forge-interop` `88` and `platforms/forge-win32` `106` unchanged; `0` policy violations):
  - **Phase 17B (`+4` `.rs` files, `#![forbid(unsafe_code)]`):** `runtime/forge-corelib/src/{bigint,compression,crypto}.rs` and `tests/differential/tests/bigint_jsondoc_crypto_gzip_diff_suite.rs` (`BigInteger`, `JsonDocument`/`JsonElement` DOM, `SHA256`/`HMACSHA256`/`FixedTimeEquals`/`RandomNumberGenerator`/`Random`, and pure-safe RFC 1951/1952 `GZipStream`/`DeflateStream` with zero `unsafe` code).
  - **Phase 18A (`+5` `.rs` files, `#![forbid(unsafe_code)]`):** `runtime/forge-corelib/src/{net,uri}.rs`, `runtime/forge-interpreter/src/sockets_reflection.rs`, `runtime/forge-reflection/src/custom_attribute.rs`, and `tests/differential/tests/sockets_uri_binary_reflection_diff_suite.rs` (loopback `TcpListener`/`TcpClient`/`NetworkStream`, RFC 3986 `System.Uri`/`UriBuilder`, `FileStream` + `BinaryReader`/`BinaryWriter`, and ECMA-335 `0x0C` `CustomAttribute` + `FieldInfo`/`PropertyInfo`/`ConstructorInfo`/`Activator` with zero `unsafe` code).
  - **Phase 18B (`+4` `.rs` files, `#![forbid(unsafe_code)]`):** `frameworks/forge-http/src/{multipart,websocket}.rs`, `frameworks/forge-web/src/static_files.rs`, and `examples/native-web/tests/e2e_websocket_multipart_static.rs` (pure-safe RFC 6455 WebSocket, RFC 7578 multipart, and traversal-hardened `StaticFilesMiddleware` with zero `unsafe` code).
  - **Phase 18C (`+5` `.rs` files, `#![forbid(unsafe_code)]`):** `desktop/forge-ui-core/src/{drag_drop,undo}.rs`, `desktop/forge-ui-fluent/src/{numeric,split_pane}.rs`, and `desktop/forge-ui-fluent/tests/phase18c_interactions.rs`, alongside `forge-pack stage` in `tools/forge-pack` (`UndoStack`, `DragDropSession`, `SplitPane`, `Slider`/`NumberBox`, and deterministic release staging with zero `unsafe` code).
  - **Phase 18D (`0` new `.rs` files, `+1` audited `unsafe` site in `runtime/forge-jit/src/trampoline.rs:805`):** Packed primitive `ArrayStorage` (`Int32`/`Float32`/`Float64`) in `runtime/forge-gc`, fast-path inline bounds-checked x64/SSE2 `double[]`/`float[]`/`int[]` indexing & loop-preheader view hoisting in `runtime/forge-ir` & `runtime/forge-jit` (`opt_compiler.rs` and `regalloc.rs` remain `#![forbid(unsafe_code)]`), L1-cached inline `gc_poll_needed` safepoint check (`#[repr(C)] ActiveHelperContext` offset `0`), plus **`+1`** documented `unsafe` block in `runtime/forge-jit/src/trampoline.rs:805` inside `helper_resolve_array_view` dereferencing stack-pinned `ActiveHelperContext` under `invoke_lock` after null check (`forge-jit` `55 -> 56`, total `249 -> 250`).
  - **Phase 19A (`+3` `.rs` files, `#![forbid(unsafe_code)]`):** `crates/forge-security/src/seal.rs` (`SealBox` HKDF-SHA256 + SHA-256-CTR + HMAC-SHA256 Encrypt-then-MAC), `frameworks/forge-data/src/concurrency.rs` (`RowVersion`/`VersionedRecord`/`OptimisticStore` alongside parameterized `JOIN`/`GROUP BY`/`HAVING`/`IN` in `query.rs`), and `tools/forge-cli/src/pack.rs` (unified 11-command `forge pack` CLI), all with zero `unsafe` code.

- **Phases 16A–16D & 17A (`origin/main` `c7ffd874d26b1d26819960a2584fcff7f4670f31`):** Added **`+20`** new pure-safe `.rs` files (`250 -> 270` total) and **`0`** new non-test `src/` `unsafe` sites (`crates/forge-interop` `88`, `platforms/forge-win32` `106`, and `runtime/forge-jit` `55` untouched; `249` audited sites unchanged, `0` policy violations):
  - **Phase 16A (`+2` `.rs` files, `#![forbid(unsafe_code)]`):** `runtime/forge-interpreter/src/async_runtime.rs` and `tests/differential/tests/async_concurrency_channels_diff_suite.rs` (`CancellationTokenSource`/`CancellationToken`, `TaskCompletionSource<T>`, `Task.Delay`/`Task.WhenAny`/`ValueTask<T>`, `SemaphoreSlim`, and bounded/unbounded `Channel<T>` with zero `unsafe` code).
  - **Phase 16B (`+5` `.rs` files, `#![forbid(unsafe_code)]`):** `crates/forge-config/src/options.rs`, `crates/forge-logging/src/json_format.rs`, `crates/forge-telemetry/src/w3c.rs`, `frameworks/forge-hosting/src/supervised.rs`, and `examples/native-service/tests/phase_16b_e2e.rs` (`OptionsMonitor`, Keyed/Multi DI + captive-dependency validation, `SupervisedHost`, W3C `traceparent`/`tracestate`, and redacted JSON logging with zero `unsafe` code).
  - **Phase 16C (`+8` `.rs` files, `#![forbid(unsafe_code)]`):** `desktop/forge-ui-core/src/shortcut.rs`, `desktop/forge-ui-fluent/src/{command_bar,progress,scene_productivity,tab_view,tooltip,tree_view}.rs`, and `desktop/forge-ui-fluent/tests/phase16c_productivity_controls.rs` (`ShortcutRegistry`, `TabView`, 5k `TreeView`, `CommandBar`/`MenuFlyout`, `ProgressBar`/`ProgressRing`, `Tooltip` + UIA with zero `unsafe` code).
  - **Phase 16D (`+1` `.rs` file, `#![forbid(unsafe_code)]`):** `tests/differential/tests/jit_phase16d_opt_diff_suite.rs` alongside pure-safe `forge-ir`/`forge-jit` extensions (`double[]`/`float[]` SSE2 JIT arrays, native Windows x64 SSE2 `Math.Sqrt`/`Abs`/`Min`/`Max` intrinsics, Tier 2 small-leaf function inlining, LICM, and integer strength reduction with `0` changes to `runtime/forge-jit/src/trampoline.rs`).
  - **Phase 17A (`+4` `.rs` files, `#![forbid(unsafe_code)]`):** `frameworks/forge-openapi/src/validator.rs`, `frameworks/forge-web/src/{etag,validation}.rs`, and `tools/forge-cli/src/bench.rs` (OpenAPI 3.1 schema/document validation, `422 ValidationProblemDetails`, RFC 9110 `ETag`/`304`, and `forge check`/`forge bench` with zero `unsafe` code).

- **Phases 15A–15D (`origin/main` `1a9c78da8d92ee2fe8516a9dd1d03c8982586562`):** Added **`+22`** new pure-safe `.rs` files (`228 -> 250` total) and **`+1`** documented non-test `src/` `unsafe` site (`248 -> 249` total; `105 -> 106` in `platforms/forge-win32`; `crates/forge-interop` `88` and `runtime/forge-jit` `55` unchanged; `0` policy violations):
  - **Phase 15A (`+6` `.rs` files, `#![forbid(unsafe_code)]`):** `runtime/forge-corelib/src/{datetime,decimal,guid,interpolated,nullable}.rs` and `tests/differential/tests/value_types_bcl_diff_suite.rs` (custom `struct`/`record struct` value semantics, `Nullable<T>`, exact 96-bit `System.Decimal`, `DateTime`/`TimeSpan`/`Guid`, rich `System.String` & `DefaultInterpolatedStringHandler` with zero `unsafe` code).
  - **Phase 15B (`+5` `.rs` files, `#![forbid(unsafe_code)]`, plus `+1` audited `unsafe` site in `platforms/forge-win32/src/probe.rs:404`):** `platforms/forge-windows/src/{dpi,file_dialog,paths}.rs` and `desktop/forge-ui-core/src/{dpi,window}.rs` (Per-Monitor V2 DPI, KnownFolders/`AppPaths`, FileDialog contracts, `WindowManager` & Fluent 2 theme polarity), plus **`+1`** documented `unsafe` block in `platforms/forge-win32/src/probe.rs:404` calling `SystemParametersInfoW(SPI_GETHIGHCONTRAST, ...)` into a sized stack `HIGHCONTRASTW` struct (`forge-win32` `105 -> 106`, total `248 -> 249`).
  - **Phase 15C (`+6` `.rs` files, `#![forbid(unsafe_code)]`):** `runtime/forge-corelib/src/{collections,encoding,regex,stopwatch,streams}.rs` and `tests/differential/tests/collections_streams_regex_diff_suite.rs` (`HashSet<T>`, `Queue<T>`, `Stack<T>`, CAS `ConcurrentDictionary<K,V>`, `Encoding.UTF8`/`ASCII`, `Convert` Base64/Hex, `MemoryStream`/`StreamReader`/`StreamWriter`, `Stopwatch`, `Environment`, and bounded pure-safe `Regex` with zero `unsafe` code).
  - **Phase 15D (`+5` `.rs` files, `#![forbid(unsafe_code)]`):** `crates/forge-security/src/{kdf,password}.rs`, `frameworks/forge-auth/src/{api_key,keyring}.rs`, and `frameworks/forge-resilience/src/bulkhead.rs` (RFC 5869 HKDF-SHA256, RFC 2898 / NIST SP 800-132 PBKDF2-HMAC-SHA256, salted `PasswordHasher`, JWT `kid` `Hs256KeyRing`, SHA-256 `ApiKeyRegistry`, `Bulkhead`/`ResiliencePipeline`, and tagged `MemoryCache` invalidation with zero `unsafe` code).

- **Phases 14B–14E (`origin/main` `5a3af29f374442757aa82f3970733830fa5bfecb`):** Added **`+20`** new pure-safe `.rs` files (`208 -> 228` total) and **`0`** new `unsafe` sites (`crates/forge-interop`, `platforms/forge-win32`, and `runtime/forge-jit` were untouched; `248` audited non-test `src/` `unsafe` sites unchanged, `0` policy violations):
  - **Phase 14B (`+7` `.rs` files, `#![forbid(unsafe_code)]`):** `desktop/forge-ui-fluent/src/{combo_box,content_dialog,data_grid,info_bar,nav_view,scene_controls}.rs` and `desktop/forge-ui-fluent/tests/phase14b_controls.rs`.
  - **Phase 14C (`+4` `.rs` files, `#![forbid(unsafe_code)]`):** `runtime/forge-corelib/src/{enumerable,span}.rs`, `runtime/forge-interpreter/src/linq.rs`, and `tests/differential/tests/enumerable_linq_span_diff_suite.rs` (GC-rooted `Span<T>`/`ReadOnlySpan<T>`, `IEnumerable<T>`/`yield` iterators, and streaming `System.Linq.Enumerable` implemented with zero `unsafe` code).
  - **Phase 14D (`+8` `.rs` files, `#![forbid(unsafe_code)]`):** `frameworks/forge-http/src/{body_limit,cors,rate_limit,sse}.rs`, `frameworks/forge-data/src/{batch,health,pagination}.rs`, and `examples/native-web/tests/e2e_hardening_stack.rs`.
  - **Phase 14E (`+1` `.rs` file, `#![forbid(unsafe_code)]`):** `tools/forge-cli/src/workflow.rs` (`forge build` / `forge test`) alongside 3 new SSE2 `f64` benchmark kernels in `benchmarks/forge-bench`.

- **Phase 14A (`runtime/forge-jit/src/trampoline.rs` & IEEE-754 `float`/`double` SSE2 JIT):** Added **`+2`** new `.rs` files (`206 -> 208` total: `runtime/forge-corelib/src/float.rs` and `tests/differential/tests/float_double_diff_suite.rs`, both `#![forbid(unsafe_code)]`) and **`+13`** audited non-test `src/` `unsafe` sites (`235 -> 248` total; `42 -> 55` in `runtime/forge-jit`), all strictly isolated inside `runtime/forge-jit/src/trampoline.rs`:
  - **`+10`** `extern "win64"` `float`/`double` array & instance field helpers (`helper_alloc_array_f32`, `helper_alloc_array_f64`, `helper_array_load_f32`, `helper_array_store_f32`, `helper_array_load_f64`, `helper_array_store_f64`, `helper_load_field_f32`, `helper_store_field_f32`, `helper_load_field_f64`, `helper_store_field_f64`) dereferencing stack-pinned `ActiveHelperContext` under `invoke_lock` after null checks (pure IEEE-754 `helper_frem_f32` and `helper_frem_f64` contain `0` `unsafe` blocks).
  - **`+3`** Win64 SSE2 entry-adapter thunk sites (`invoke_entry_thunk` `unsafe fn`, its `transmute(thunk_addr)` call, and its invocation from `invoke_sealed`) marshaling mixed integer/`XMM` arguments & return values across Win64 ABI without unwinding.
  - All other Phase 14A changes (`forge-cil`, `forge-gc`, `forge-cts`, `forge-corelib`, `forge-interpreter`, `forge-ir`, `forge-jit/{x64,unwind,compiler,regalloc,opt_compiler,engine}.rs`, `forge-clr`, `forge-differential`) introduced **`0`** new `unsafe` sites (`regalloc.rs` and `opt_compiler.rs` remain `#![forbid(unsafe_code)]`).
- **Phase 13 (`P13-01`–`P13-06`):** Added **`+5`** new `.rs` integration/stress test files (`201 -> 206` `.rs` files total across E2E managed/enterprise workloads, adversarial EH/CIL/IR/JIT, multi-threaded reliability stress, and `forge-interop` FFI stress) and **`0`** new non-test `src/` `unsafe` sites (`235` total at P13-06: `88` in `forge-interop`, `105` in `forge-win32`, `42` in `forge-jit`; `tools/forge-cli` and `tools/forge-pack` continue to enforce `#![forbid(unsafe_code)]`). In `P13-03`, `runtime/forge-jit/src/trampoline.rs::helper_pop_roots` hardened shadow-root frame popping via a frame-length stack; `P13-04` closed worker-thread `finally`/lock-release and CIL/IR GC-ref type-confusion gaps (see [docs/RELIABILITY.md](RELIABILITY.md)).

- **Phase 7C (`runtime/forge-jit/src/trampoline.rs`):** Added **`+11`** audited `unsafe` sites (`31 -> 42` in `forge-jit`), all strictly confined to `runtime/forge-jit/src/trampoline.rs` for the new `extern "win64"` JIT-to-GC allocation, array/instance field access, generational write-barrier, and caller shadow-root stack helpers (`helper_push_roots`, `helper_pop_roots`, `helper_alloc_array_i32`, `helper_array_len`, `helper_array_load_i32`, `helper_array_store_i32`, `helper_alloc_instance`, `helper_load_field_i32`, `helper_store_field_i32`, `helper_load_field_ref`, `helper_store_field_ref`). Every site carries an explicit `// SAFETY:` invariant comment and never unwinds across FFI.
- **Phase 7D (Tier 2 Optimizing Windows x64 JIT):** Added **`0`** new `unsafe` sites — `runtime/forge-ir/src/opt.rs` inherits `#![forbid(unsafe_code)]`, and both `runtime/forge-jit/src/regalloc.rs` and `runtime/forge-jit/src/opt_compiler.rs` explicitly enforce `#![forbid(unsafe_code)]`.
- **Phase 11B (`forge-reflection`, `System.Text.Json`, loopback `HttpClient`):** Added **`1`** new workspace crate (`runtime/forge-reflection`, enforcing `#![forbid(unsafe_code)]`, bringing safe crates to **`41 / 44`**) and **`0`** new `unsafe` sites across `forge-reflection`, `forge-corelib/src/json.rs`, `forge-corelib/src/reflection.rs`, and `forge-corelib/src/http.rs`.
- **Phase 11C (Multi-Threaded OS Runtime):** Added **`0`** new `unsafe` sites across `runtime/forge-threading` (`interlocked.rs`, `monitor.rs`) and `runtime/forge-interpreter/src/threading.rs` — all OS thread execution (`std::thread::scope`), `MonitorTable` synchronization, and atomic `Interlocked` operations are implemented in 100% safe Rust.

### Historical Findings Remediated in Phase 12A

The programmatic scan originally flagged 3 `unsafe` items in `crates/forge-interop` that lacked an adjacent `// SAFETY:` or `# Safety` annotation, all remediated in Phase 12A and still verified clean in Phase 12B:
1. `crates/forge-interop/src/boundary.rs:75` — Added `// SAFETY:` documenting unique exported C ABI symbol `forge_interop_store_create` above `#[unsafe(no_mangle)]`.
2. `crates/forge-interop/src/pinvoke.rs:26` — Added `// SAFETY:` documenting Win64 `kernel32.dll` ABI signature parity above `unsafe extern "system"`.
3. `crates/forge-interop/src/pinvoke.rs:564` — Added `// SAFETY:` documenting the non-Windows fallback `unsafe fn invoke_win64_raw` stub.

---

## 2. Crate-by-Crate `unsafe` Boundary Verification Table

Every crate outside the 3-crate allowlist (`crates/forge-interop`, `platforms/forge-win32`, `runtime/forge-jit`) declares `#![forbid(unsafe_code)]` in its crate root(s) and has been verified to contain **0** `unsafe` tokens across both `src/` and `tests/`.

| Layer | Crate | `#![forbid(unsafe_code)]` | Allowlisted | Non-Test `src/` `unsafe` Sites | Notes |
|---|---|---:|---:|---:|---|
| Layer 1 (`crates/`) | `crates/forge-config` | Yes | No | `0` | Pure safe Rust configuration loader, `OptionsMonitor` atomic live reload & `LayeredConfig` redacted profiles |
| Layer 1 (`crates/`) | `crates/forge-foundation` | Yes | No | `0` | Shared error & contract primitives + fail-closed OS CSPRNG entropy provider (`entropy.rs`, `getrandom 0.3.4`, `F-15`) |
| Layer 1 (`crates/`) | `crates/forge-interop` | No | **Yes** | **`88`** | C ABI marshaling, `extern "C"` handle store, Win64 P/Invoke (`abi.rs`, `boundary.rs`, `pinvoke.rs`) |
| Layer 1 (`crates/`) | `crates/forge-logging` | Yes | No | `0` | Structured `tracing` & redacted JSON logging |
| Layer 1 (`crates/`) | `crates/forge-security` | Yes | No | `0` | Audited RustCrypto `zeroize`/`subtle`/`sha2`/`hmac`, RFC 5869 HKDF, PBKDF2-HMAC-SHA256, `PasswordHasher`, `SealBox` EtM, RFC 4226/6238 HOTP/TOTP MFA & salted `RecoveryCodeSet` |
| Layer 1 (`crates/`) | `crates/forge-telemetry` | Yes | No | `0` | OpenTelemetry traces, metrics, W3C `traceparent`/`tracestate`, Prometheus 0.0.4, W3C JSON span exporter, OTLP/JSON v1 exporter & `TraceIdRatioSampler`/`ParentBasedSampler` |
| Layer 2 (`platforms/`) | `platforms/forge-win32` | No | **Yes** | **`159`** | Isolated `windows-rs` (`0.101.x`) Win32, Direct2D, DirectWrite, UIA, High Contrast/Theme/DPI, W^X & SEH, Phase 30A `EnumDisplayMonitors`/RAII `Clipboard`/`Shell_NotifyIconW` tray/COM `IFileOpenDialog`/`IFileSaveDialog` (`+37`) & Phase 30C-2 Windows 11 `SChannel` SSPI TLS 1.2/1.3 client (`tls.rs`, `+16`) FFI |
| Layer 2 (`platforms/`) | `platforms/forge-windows` | Yes | No | `0` | Safe high-level Windows 11 window, Per-Monitor V2 DPI, KnownFolders, live `Win32ClipboardBackend`/`Win32FileDialogBackend`/`query_live_monitors`/`TrayIcon`/`Toast`, multi-monitor `WindowPlacement`, `WindowsTlsStream` SChannel TLS wrapper & W^X wrapper |
| Layer 3 (`runtime/`) | `runtime/forge-cil` | Yes | No | `0` | Pure safe CIL instruction decoder (incl. checked overflow `add.ovf`/`sub.ovf`/`mul.ovf` `.un`) |
| Layer 3 (`runtime/`) | `runtime/forge-clr` | Yes | No | `0` | Safe `ForgeCLR` execution facade, multi-assembly sibling `.dll` & path-traversal-hardened `.deps.json` RID assembly loader |
| Layer 3 (`runtime/`) | `runtime/forge-corelib` | Yes | No | `0` | Safe CoreLib / BCL intrinsics (incl. Phase 29B `System.Diagnostics.Metrics`, `System.TimeProvider`, `System.Net.Http.Json`, Phase 31A pure-safe NIST SP 800-38D `AesGcm` with `zeroize`, PR #95 fail-closed OS CSPRNG/`zeroize`/`528` RustCrypto cross-checks, `BigInteger`, `BitOperations`, `System.Numerics`, `Decimal`, `DateTime`/`DateOnly`/`TimeOnly`/`DateTimeOffset`/`TimeSpan`/`Guid`, `Nullable<T>`, `Lazy<T>`, symbolic `Enum`, `StringComparer`, rich `String`/interpolated handlers, `List`/`Dictionary`/`HashSet`/`Queue`/`Stack`/`PriorityQueue`/`SortedDictionary`/`SortedSet`/`LinkedList`/`OrderedDictionary`/`FrozenDictionary`/`FrozenSet`/`ConcurrentDictionary`/`ConcurrentQueue`/`ConcurrentBag`/`BlockingCollection`, `Immutable*`, `Index`/`Range`/`Memory<T>`/`ArraySegment<T>`/`ArrayPool<T>.Shared`/`SearchValues<char>`/`<byte>`, `Encoding`/`Convert`, `FileStream`/`MemoryStream`/`StreamReader`/`StreamWriter`/`BinaryReader`/`BinaryWriter`, `GZipStream`/`DeflateStream`/`ZipArchive`/`ZipFile`, FIPS `SHA256`/`384`/`512`/`HMAC`/`Pbkdf2`/`HKDF`/`FixedTimeEquals`, bounded `Regex`, `Stopwatch`, W3C `ActivitySource`/`Activity`, `IEnumerable<T>`/.NET 6–10 LINQ/`Span<T>`, `System.Xml.Linq`, `JsonSerializer`/`JsonSerializerOptions`/`Utf8JsonWriter`/`JsonDocument`, Reflection/`Assembly`, `System.Uri`, loopback `HttpClient`/TCP/`ClientWebSocket`, `Interlocked`, `PeriodicTimer`, `Task<T>`/`ValueTask<T>`/`TaskCompletionSource<T>`/`Parallel`/`CancellationTokenSource`/`SemaphoreSlim`/`Channel<T>`, `Math`/`MathF`, `BitConverter`) |
| Layer 3 (`runtime/`) | `runtime/forge-cts` | Yes | No | `0` | Safe CTS loader, multi-assembly type/method resolution, VTables, interfaces, generics |
| Layer 3 (`runtime/`) | `runtime/forge-eh` | Yes | No | `0` | Safe two-pass managed EH state machine (explicitly rejecting unsupported `Filter`/`when` clauses with error `535`) |
| Layer 3 (`runtime/`) | `runtime/forge-gc` | Yes | No | `0` | Safe non-moving generational mark-sweep GC (`GcSafepointCoordinator`, `max_heap_bytes` live-byte accounting) & packed primitive `ArrayStorage` (`byte[]`/`int[]`/`long[]`/`float[]`/`double[]`) |
| Layer 3 (`runtime/`) | `runtime/forge-interpreter` | Yes | No | `0` | Safe Tier 0 CIL interpreter, cross-assembly dispatch, streaming .NET 6–10 LINQ state machine, `PInvokePolicy`, unified `max_steps`, multi-threaded lock-ordered runtime (`Parallel`, `Lazy<T>`, `PeriodicTimer`, `ConcurrentQueue`/`ConcurrentBag`/`BlockingCollection`), `p29b_runtime` (`Metrics`/`TimeProvider`/`Http.Json`), W3C `Activity` tracing, loopback sockets/RFC 6455 `ClientWebSocket`/reflection, cancellation/channels & async state machines |
| Layer 3 (`runtime/`) | `runtime/forge-ir` | Yes | No | `0` | Safe SSA/CFG IR, CIL-to-IR lowering (incl. `byte[]`, `Math.Clamp`/`Floor`/`Ceiling`/`Truncate`/`Sign`/`DivRem`, Phase 31A checked overflow `add.ovf`/`sub.ovf`/`mul.ovf`), multi-pass SSA optimizer (`opt.rs`: dominator-scoped CSE, sound inductive BCE across `byte[]`/`double[]`/`long[]`, small-leaf inlining, LICM, strength reduction, primitive array view hoisting) & GC/EH ops |
| Layer 3 (`runtime/`) | `runtime/forge-jit` | No | **Yes** | **`56`** | Isolated strictly in `src/trampoline.rs` (incl. `helper_resolve_array_view`); `opt_compiler.rs` (incl. BCE/CSE, `ArrayStorage::U8`/`I64` fast-paths, `BitOperations` `rol`/`ror`/`bsf`/`bsr`, guarded `Math.Clamp`, pure-SSE2 `Floor`/`Ceiling`/`Truncate`, `Sign`, `DivRem`, `F-05` inline `max_steps`, & Phase 31A checked overflow `add.ovf`/`sub.ovf`/`mul.ovf`) & `regalloc.rs` declare `#![forbid(unsafe_code)]`; `x64.rs`, `unwind.rs`, `compiler.rs`, `engine.rs`, `tiered.rs` inherit `deny(unsafe_code)` |
| Layer 3 (`runtime/`) | `runtime/forge-metadata` | Yes | No | `0` | Safe `#~`/`#-` metadata tables (incl. `0x0C` `CustomAttribute`), heaps & Phase 31A path-traversal-hardened `.deps.json` `DepsManifest` parser (`deps.rs`) |
| Layer 3 (`runtime/`) | `runtime/forge-pe` | Yes | No | `0` | Safe PE32/PE32+ & `BSJB` parser |
| Layer 3 (`runtime/`) | `runtime/forge-reflection` | Yes | No | `0` | Safe runtime reflection registry (`ldtoken`, `Assembly`, `Type`, `PropertyInfo`, `FieldInfo`, `ConstructorInfo`, `Activator`, `MethodBase.Invoke`, `0x0C` `CustomAttribute`) |
| Layer 3 (`runtime/`) | `runtime/forge-threading` | Yes | No | `0` | Safe multi-threaded re-entrant `MonitorTable`, `ThreadIdAllocator` & atomic `Interlocked` helpers |
| Layer 4 (`frameworks/`) | `frameworks/forge-auth` | Yes | No | `0` | Safe HS256 JWT, `kid` `Hs256KeyRing`, SHA-256 `ApiKeyRegistry`, RBAC middleware, `RefreshTokenStore` family rotation with replay-breach revocation & explicit-deny-wins `AbacEngine` |
| Layer 4 (`frameworks/`) | `frameworks/forge-cache` | Yes | No | `0` | Safe deterministic TTL/LRU `MemoryCache` with tag-based atomic invalidation, `SingleflightGroup` coalescing & atomic CRC32 cache snapshots |
| Layer 4 (`frameworks/`) | `frameworks/forge-data` | Yes | No | `0` | Safe parameterized query builder (`JOIN`/`GROUP BY`/`HAVING`/`IN`), 4-dialect DDL builder, crash-safe CRC32 WAL & embedded relational executor (`UPSERT`, nested `SAVEPOINT`, WAL-persisted Okapi BM25 FTS, B-Tree secondary indexes, `EXPLAIN` query planner), pure-safe PostgreSQL Wire Protocol v3.0 `pgwire` client (`PgConnection`/`PgTx`/`PgPool`, `SCRAM-SHA-256`, Extended Query), `RowVersion` optimistic concurrency, transactional batches, pagination, CRC32 checksum-verified `MigrationRunner`, health probes & store |
| Layer 4 (`frameworks/`) | `frameworks/forge-di` | Yes | No | `0` | Safe typed, keyed & multi-registration DI container with captive-dependency validation |
| Layer 4 (`frameworks/`) | `frameworks/forge-hosting` | Yes | No | `0` | Safe async host lifecycle, `SupervisedHost` deterministic worker supervision, 5-field `CronSchedule`/`JobScheduler` & `EventBus` with wildcard routing, backpressure & Dead-Letter Queue |
| Layer 4 (`frameworks/`) | `frameworks/forge-http` | Yes | No | `0` | Safe HTTP/1.1 & HTTP/2 client/server (`ForgeHttpClient`), Phase 30C-1 pluggable TLS 1.2/1.3 transport contract & fail-closed `https://`/`wss://`, RFC 6265/6265bis secure cookies, RFC 9110 content/language negotiation, RFC 9112 chunked transfer-encoding codec, RFC 6455 WebSocket, RFC 7578 multipart, CORS, token-bucket rate limiter, body limit & SSE |
| Layer 4 (`frameworks/`) | `frameworks/forge-openapi` | Yes | No | `0` | Safe OpenAPI 3.1.0 schema builder, JSON Schema 2020-12 validator, document linter, breaking-change diff engine & deterministic Markdown API reference generator |
| Layer 4 (`frameworks/`) | `frameworks/forge-resilience` | Yes | No | `0` | Safe Retry, Circuit Breaker, `Bulkhead`, Timeout, composable `ResiliencePipeline`, `IdempotencyStore` & AIMD `AdaptiveLimiter` |
| Layer 4 (`frameworks/`) | `frameworks/forge-web` | Yes | No | `0` | Safe web router, Phase 30C-1 `SecurityHeadersMiddleware` (HSTS + `308` redirect), `/health/live`, `/health/ready`, `/metrics`, `ObservabilityMiddleware`, `RequestIdMiddleware`, pure-safe Gzip/Deflate `CompressionMiddleware`, co-hosted WebSocket routes, `422 ValidationProblemDetails`, RFC 9110 `ETag`/`304`, traversal-hardened `StaticFilesMiddleware` & middleware |
| Layer 5 (`desktop/`) | `desktop/forge-ui-accessibility` | Yes | No | `0` | Safe UIA accessibility tree, Settings/Inspector & Picker/Chart roles & session |
| Layer 5 (`desktop/`) | `desktop/forge-ui-core` | Yes | No | `0` | Safe scene graph, `DpiScale`, `WindowManager`, `ShortcutRegistry`, `UndoStack`, `DragDropSession`, animations, virtualized scroll |
| Layer 5 (`desktop/`) | `desktop/forge-ui-d2d` | Yes | No | `0` | Safe Direct2D/DirectWrite display-list renderer, Settings/Inspector & Phase 26B Picker/Chart D2D/UIA bridges |
| Layer 5 (`desktop/`) | `desktop/forge-ui-fluent` | Yes | No | `0` | Safe Fluent 2 tokens & widgets (`NavigationView`, 25k `DataGrid`, `ComboBox`, `ContentDialog`, `InfoBar`/`ToastHost`, `TabView`, 5k `TreeView`, `CommandBar`/`MenuFlyout`, `ProgressBar`/`ProgressRing`, `Tooltip`, `SplitPane`, `Slider`/`NumberBox`, `BreadcrumbBar`, `SettingsCard`/`Expander`, `InfoBadge`, Settings & Inspector shell, `CalendarDatePicker`, `AutoSuggestBox`, WCAG 2.1 `ColorPicker`, vector `DataChart`) |
| Layer 6 (`tools/`) | `tools/forge-cli` | Yes | No | `0` | Unified 14-command `forge` CLI & SDK (`doctor`, `compat`, `info`, `audit`, `inspect`, `run`, `new`, `build`, `test`, `check`, `bench`, `pack`, `sbom`, `help`) |
| Layer 6 (`tools/`) | `tools/forge-inspect` | Yes | No | `0` | Standalone PE/CIL inspector CLI |
| Layer 6 (`tools/`) | `tools/forge-pack` | Yes | No | `0` | Deterministic ZIP bundler, `forge-pack stage [--with-sbom]` release pipeline, SPDX 2.3 SBOM generator (`165` packages, `516` relationships), `SHA256SUMS.txt` verifier, MSIX manifest & `unsafe` auditor |
| Layer 6 (`tools/`) | `tools/forge-run` | Yes | No | `0` | Standalone `ForgeCLR` runner CLI |
| Layer 6 (`benchmarks/`) | `benchmarks/forge-bench` | Yes | No | `0` | Reproducible 12-kernel Tier 0 vs Tier 1 vs Tier 2 x64 integer, SSE2 `f64`, fast-path/BCE `byte[]` (`byte_fnv1a_u8`), `double[]` & `long[]` arrays, `BitOperations` + CSE & inlined `SQRTSD` JIT benchmarks |
| Layer 6 (`tests/`) | `tests/differential` | Yes | No | `0` | `.NET 10` 2/3/4-way differential (`28` integration suites / `117` integration tests + `2` lib tests = `119`): IEEE-754 SSE2, Phase 16D/18D/21C/23C/25C/28B/31A JIT opt/BCE/CSE/`byte[]`/`long[]`/`BitOperations`/`Math.Clamp`/SSE2 rounding/`DivRem`/checked overflow (`add.ovf`/`sub.ovf`/`mul.ovf`), Phase 29B `Diagnostics.Metrics`/`TimeProvider`/`Http.Json`, Phase 31A pure-safe NIST `AesGcm` & `.deps.json` RID probing, `.NET 9/10` `OrderedDictionary`/`FrozenDictionary`/`FrozenSet`/`SearchValues`/`.NET 6–10` LINQ, `PeriodicTimer`/W3C `ActivitySource`/loopback `ClientWebSocket`/`ConcurrentQueue`/`ConcurrentBag`/`BlockingCollection`, `ZipArchive`/`ZipFile`/`SortedDictionary`/`SortedSet`/`LinkedList`/`Lazy<T>`, `System.Numerics`, FIPS `SHA384`/`SHA512`/`HMAC`/`PBKDF2`/`HKDF`, `Index`/`Range`/`Memory<T>`/`ArrayPool`/`Immutable*`, `DateOnly`/`TimeOnly`/`DateTimeOffset`/`Parallel`, multi-assembly Capstone + symbolic `Enum` + `StringComparer`, `XDocument`/`JsonSerializerOptions`/`Utf8JsonWriter`/`PriorityQueue`, `IEnumerable`/LINQ/`Span`, value types, collections/streams/Regex, `BigInteger`/`JsonDocument`/Crypto/`GZipStream`, loopback TCP/`Uri`/`FileStream`/`CustomAttribute`, async/cancellation/`Channel<T>`, BCL, multi-threading, adversarial fuzz & Security Audit Track 2A/2B suite (`F-01..F-14`) |
| Layer 6 (`examples/`) | `examples/fluent-gallery` | Yes | No | `0` | Fluent 2 interactive desktop gallery (7 pages incl. Settings & Inspector and 7th "Data & Pickers" page) |
| Layer 6 (`examples/`) | `examples/native-service` | Yes | No | `0` | Hosted background service example |
| Layer 6 (`examples/`) | `examples/native-web` | Yes | No | `0` | Web + HS256 auth + OpenAPI 3.1.0 + WAL/Compression/RequestId/WebSocket full-stack E2E example |
| Layer 6 (`examples/`) | `examples/native-window` | Yes | No | `0` | Native Windows 11 Direct2D window example |

---

## 3. Complete Itemized Inventory of All 303 Audited `src/` `unsafe` Sites

### 3.1 `crates/forge-interop` (88 sites across 3 files)

#### `crates/forge-interop/src/abi.rs` (14 sites)
| File:Line | Construct | Purpose & `// SAFETY:` Invariant Summary |
|---|---|---|
| `crates/forge-interop/src/abi.rs:59` | `unsafe fn` | `free_owned_buffer`: `# Safety` requires `(ptr, len, cap)` from `into_owned_buffer` freed once |
| `crates/forge-interop/src/abi.rs:72` | `unsafe block` | `Vec::from_raw_parts` reclaiming owned byte buffer after null and `len <= cap` validation |
| `crates/forge-interop/src/abi.rs:103` | `unsafe fn` | `free_owned_utf16_buffer`: `# Safety` requires `(ptr, len, cap)` from `into_owned_utf16_buffer` freed once |
| `crates/forge-interop/src/abi.rs:116` | `unsafe block` | `Vec::from_raw_parts` reclaiming owned `u16` buffer after null, `len <= cap`, and 2-byte alignment checks |
| `crates/forge-interop/src/abi.rs:134` | `unsafe fn` | `read_byte_slice`: `# Safety` requires valid readable initialized byte range for `'a` |
| `crates/forge-interop/src/abi.rs:152` | `unsafe block` | `slice::from_raw_parts` after non-null and `len <= isize::MAX` validation |
| `crates/forge-interop/src/abi.rs:166` | `unsafe fn` | `read_utf8_slice`: `# Safety` forwards `read_byte_slice` preconditions |
| `crates/forge-interop/src/abi.rs:168` | `unsafe block` | Delegates to `read_byte_slice` prior to UTF-8 validation |
| `crates/forge-interop/src/abi.rs:192` | `unsafe fn` | `read_utf16_slice`: `# Safety` requires valid readable `u16` slice for call duration |
| `crates/forge-interop/src/abi.rs:222` | `unsafe block` | `slice::from_raw_parts` after non-null, 2-byte alignment, and `len * 2 <= isize::MAX` checks |
| `crates/forge-interop/src/abi.rs:245` | `unsafe fn` | `write_utf8_into_caller_buffer`: `# Safety` requires `out_cap` non-overlapping writable bytes |
| `crates/forge-interop/src/abi.rs:264` | `unsafe block` | `ptr::copy_nonoverlapping` after non-null and `out_cap >= bytes.len()` validation |
| `crates/forge-interop/src/abi.rs:284` | `unsafe fn` | `write_utf16_into_caller_buffer`: `# Safety` requires aligned writable `u16` buffer |
| `crates/forge-interop/src/abi.rs:306` | `unsafe block` | `ptr::copy_nonoverlapping` after non-null, 2-byte alignment, and `out_cap >= units.len()` checks |

#### `crates/forge-interop/src/boundary.rs` (35 sites)
| File:Line | Construct | Purpose & `// SAFETY:` Invariant Summary |
|---|---|---|
| `crates/forge-interop/src/boundary.rs:75` | `#[unsafe(no_mangle)]` | Exports unique C ABI symbol `forge_interop_store_create` wrapped in `catch_unwind` |
| `crates/forge-interop/src/boundary.rs:89` | `#[unsafe(no_mangle)]` | Exports C ABI symbol `forge_interop_store_destroy` |
| `crates/forge-interop/src/boundary.rs:90` | `unsafe extern "C" fn` | `forge_interop_store_destroy`: `# Safety` requires valid exclusive pointer from `store_create` |
| `crates/forge-interop/src/boundary.rs:99` | `unsafe block` | `Box::from_raw(store)` inside `catch_ffi_unwind` after null check |
| `crates/forge-interop/src/boundary.rs:113` | `#[unsafe(no_mangle)]` | Exports C ABI symbol `forge_interop_store_insert_utf8` |
| `crates/forge-interop/src/boundary.rs:114` | `unsafe extern "C" fn` | `forge_interop_store_insert_utf8`: `# Safety` requires valid store, `out_handle`, and `input` |
| `crates/forge-interop/src/boundary.rs:124` | `unsafe block` | `read_utf8_slice(input)` inside `catch_ffi_unwind` |
| `crates/forge-interop/src/boundary.rs:129` | `unsafe block` | Dereference exclusive `&mut *store` after null check |
| `crates/forge-interop/src/boundary.rs:133` | `unsafe block` | `out_handle.write(handle)` to validated non-null output slot |
| `crates/forge-interop/src/boundary.rs:151` | `#[unsafe(no_mangle)]` | Exports C ABI symbol `forge_interop_store_insert_utf16` |
| `crates/forge-interop/src/boundary.rs:152` | `unsafe extern "C" fn` | `forge_interop_store_insert_utf16`: `# Safety` requires valid store, `out_handle`, and UTF-16 slice |
| `crates/forge-interop/src/boundary.rs:163` | `unsafe block` | `read_utf16_slice(ptr, len)` inside `catch_ffi_unwind` |
| `crates/forge-interop/src/boundary.rs:168` | `unsafe block` | Dereference exclusive `&mut *store` after null check |
| `crates/forge-interop/src/boundary.rs:172` | `unsafe block` | `out_handle.write(handle)` to validated non-null output slot |
| `crates/forge-interop/src/boundary.rs:191` | `#[unsafe(no_mangle)]` | Exports C ABI symbol `forge_interop_store_read_utf8` |
| `crates/forge-interop/src/boundary.rs:192` | `unsafe extern "C" fn` | `forge_interop_store_read_utf8`: `# Safety` requires valid shared store and output buffer |
| `crates/forge-interop/src/boundary.rs:203` | `unsafe block` | Dereference shared `&*store` after null check |
| `crates/forge-interop/src/boundary.rs:207` | `unsafe block` | `write_utf8_into_caller_buffer` inside `catch_ffi_result` |
| `crates/forge-interop/src/boundary.rs:221` | `#[unsafe(no_mangle)]` | Exports C ABI symbol `forge_interop_store_read_utf16` |
| `crates/forge-interop/src/boundary.rs:222` | `unsafe extern "C" fn` | `forge_interop_store_read_utf16`: `# Safety` requires valid shared store and `u16` output buffer |
| `crates/forge-interop/src/boundary.rs:233` | `unsafe block` | Dereference shared `&*store` after null check |
| `crates/forge-interop/src/boundary.rs:237` | `unsafe block` | `write_utf16_into_caller_buffer` inside `catch_ffi_result` |
| `crates/forge-interop/src/boundary.rs:251` | `#[unsafe(no_mangle)]` | Exports C ABI symbol `forge_interop_store_take_owned_utf8` |
| `crates/forge-interop/src/boundary.rs:252` | `unsafe extern "C" fn` | `forge_interop_store_take_owned_utf8`: `# Safety` requires valid exclusive store and `out_buf` |
| `crates/forge-interop/src/boundary.rs:262` | `unsafe block` | Dereference exclusive `&mut *store` after null check |
| `crates/forge-interop/src/boundary.rs:267` | `unsafe block` | `out_buf.write(owned)` transferring owned buffer descriptor |
| `crates/forge-interop/src/boundary.rs:282` | `#[unsafe(no_mangle)]` | Exports C ABI symbol `forge_interop_store_remove` |
| `crates/forge-interop/src/boundary.rs:283` | `unsafe extern "C" fn` | `forge_interop_store_remove`: `# Safety` requires valid exclusive store pointer |
| `crates/forge-interop/src/boundary.rs:292` | `unsafe block` | Dereference exclusive `&mut *store` after null check |
| `crates/forge-interop/src/boundary.rs:305` | `#[unsafe(no_mangle)]` | Exports C ABI symbol `forge_interop_buffer_free` |
| `crates/forge-interop/src/boundary.rs:306` | `unsafe extern "C" fn` | `forge_interop_buffer_free`: `# Safety` forwards `free_owned_buffer` ownership rules |
| `crates/forge-interop/src/boundary.rs:309` | `unsafe block` | Delegates to `free_owned_buffer` inside `catch_ffi_unwind` |
| `crates/forge-interop/src/boundary.rs:318` | `#[unsafe(no_mangle)]` | Exports C ABI symbol `forge_interop_utf16_buffer_free` |
| `crates/forge-interop/src/boundary.rs:319` | `unsafe extern "C" fn` | `forge_interop_utf16_buffer_free`: `# Safety` forwards `free_owned_utf16_buffer` ownership rules |
| `crates/forge-interop/src/boundary.rs:324` | `unsafe block` | Delegates to `free_owned_utf16_buffer` inside `catch_ffi_unwind` |

#### `crates/forge-interop/src/pinvoke.rs` (39 sites)
| File:Line | Construct | Purpose & `// SAFETY:` Invariant Summary |
|---|---|---|
| `crates/forge-interop/src/pinvoke.rs:26` | `unsafe extern "system"` | Declares Win64 `kernel32.dll` imports (`LoadLibraryW`, `GetProcAddress`, `FreeLibrary`, `GetLastError`) |
| `crates/forge-interop/src/pinvoke.rs:214` | `unsafe block` | `LoadLibraryW` with live NUL-terminated UTF-16LE buffer; null checked |
| `crates/forge-interop/src/pinvoke.rs:218` | `unsafe block` | `GetLastError` reading thread-local Win32 error code |
| `crates/forge-interop/src/pinvoke.rs:287` | `unsafe block` | `GetProcAddress` with owned `HMODULE` and NUL-terminated symbol bytes |
| `crates/forge-interop/src/pinvoke.rs:292` | `unsafe block` | `GetLastError` capturing symbol resolution error code |
| `crates/forge-interop/src/pinvoke.rs:317` | `unsafe block` | `FreeLibrary` inside RAII `Drop` releasing `HMODULE` once |
| `crates/forge-interop/src/pinvoke.rs:426` | `unsafe block` | `invoke_win64_raw` call with live `library` and pinned `owned_utf8`/`owned_utf16` buffers |
| `crates/forge-interop/src/pinvoke.rs:444` | `unsafe fn` | `invoke_win64_raw` (Win64): `# Safety` requires ABI-compatible non-null `proc_addr` and live args |
| `crates/forge-interop/src/pinvoke.rs:454, 456` | `unsafe block` (×2) | 0-arg `Void` Win64 `transmute` + `extern "system"` invocation |
| `crates/forge-interop/src/pinvoke.rs:461, 463` | `unsafe block` (×2) | 0-arg `I32` Win64 `transmute` + `extern "system"` invocation |
| `crates/forge-interop/src/pinvoke.rs:467, 469` | `unsafe block` (×2) | 0-arg `I64` Win64 `transmute` + `extern "system"` invocation |
| `crates/forge-interop/src/pinvoke.rs:473, 475` | `unsafe block` (×2) | 1-arg `Void` Win64 `transmute` + `extern "system"` invocation |
| `crates/forge-interop/src/pinvoke.rs:480, 482` | `unsafe block` (×2) | 1-arg `I32` Win64 `transmute` + `extern "system"` invocation |
| `crates/forge-interop/src/pinvoke.rs:486, 488` | `unsafe block` (×2) | 1-arg `I64` Win64 `transmute` + `extern "system"` invocation |
| `crates/forge-interop/src/pinvoke.rs:492, 494` | `unsafe block` (×2) | 2-arg `Void` Win64 `transmute` + `extern "system"` invocation |
| `crates/forge-interop/src/pinvoke.rs:499, 501` | `unsafe block` (×2) | 2-arg `I32` Win64 `transmute` + `extern "system"` invocation |
| `crates/forge-interop/src/pinvoke.rs:505, 507` | `unsafe block` (×2) | 2-arg `I64` Win64 `transmute` + `extern "system"` invocation |
| `crates/forge-interop/src/pinvoke.rs:511, 513` | `unsafe block` (×2) | 3-arg `Void` Win64 `transmute` + `extern "system"` invocation |
| `crates/forge-interop/src/pinvoke.rs:519, 521` | `unsafe block` (×2) | 3-arg `I32` Win64 `transmute` + `extern "system"` invocation |
| `crates/forge-interop/src/pinvoke.rs:526, 528` | `unsafe block` (×2) | 3-arg `I64` Win64 `transmute` + `extern "system"` invocation |
| `crates/forge-interop/src/pinvoke.rs:532, 534` | `unsafe block` (×2) | 4-arg `Void` Win64 `transmute` + `extern "system"` invocation |
| `crates/forge-interop/src/pinvoke.rs:540, 542` | `unsafe block` (×2) | 4-arg `I32` Win64 `transmute` + `extern "system"` invocation |
| `crates/forge-interop/src/pinvoke.rs:549, 551` | `unsafe block` (×2) | 4-arg `I64` Win64 `transmute` + `extern "system"` invocation |
| `crates/forge-interop/src/pinvoke.rs:564` | `unsafe fn` | Non-Windows `invoke_win64_raw` stub returning `UnsupportedSignature` without dereferencing pointers |

---

### 3.2 `platforms/forge-win32` (159 sites across 10 files)

#### `platforms/forge-win32/src/clipboard.rs` (16 sites)
| File:Line | Construct | Purpose & `// SAFETY:` Invariant Summary |
|---|---|---|
| `platforms/forge-win32/src/clipboard.rs:138` | `unsafe block` | `OpenClipboard(None)` paired with RAII `ClipboardGuard` |
| `platforms/forge-win32/src/clipboard.rs:162` | `unsafe block` | `CloseClipboard()` in `ClipboardGuard::drop` (1:1 paired) |
| `platforms/forge-win32/src/clipboard.rs:178` | `unsafe block` | `GlobalLock(handle)` paired with RAII `GlobalLockGuard` |
| `platforms/forge-win32/src/clipboard.rs:198` | `unsafe block` | `GlobalUnlock(handle)` in `GlobalLockGuard::drop` (1:1 paired) |
| `platforms/forge-win32/src/clipboard.rs:207` | `unsafe block` | `GetClipboardSequenceNumber()` read-only query requiring no open clipboard handle (Phase 30A) |
| `platforms/forge-win32/src/clipboard.rs:212` | `unsafe block` | `IsClipboardFormatAvailable(CF_UNICODETEXT)` read-only query |
| `platforms/forge-win32/src/clipboard.rs:224` | `unsafe block` | `GetClipboardData(CF_UNICODETEXT)` while `_guard` holds clipboard open |
| `platforms/forge-win32/src/clipboard.rs:231` | `unsafe block` | `GlobalSize(hglobal)` on OS-owned clipboard handle |
| `platforms/forge-win32/src/clipboard.rs:250` | `unsafe block` | `slice::from_raw_parts` over locked aligned `u16` buffer |
| `platforms/forge-win32/src/clipboard.rs:278` | `unsafe block` | `EmptyClipboard()` while `_guard` holds clipboard open |
| `platforms/forge-win32/src/clipboard.rs:283` | `unsafe block` | `GlobalAlloc(GMEM_MOVEABLE, byte_len)` for clipboard payload |
| `platforms/forge-win32/src/clipboard.rs:290` | `unsafe block` | `GlobalFree(Some(hglobal))` on `GlobalLock` error path |
| `platforms/forge-win32/src/clipboard.rs:299` | `unsafe block` | `ptr::copy_nonoverlapping` copying UTF-16 units into locked buffer |
| `platforms/forge-win32/src/clipboard.rs:305` | `unsafe block` | `SetClipboardData(CF_UNICODETEXT, ...)` transferring ownership to OS on success |
| `platforms/forge-win32/src/clipboard.rs:307` | `unsafe block` | `GlobalFree(Some(hglobal))` on `SetClipboardData` failure path |
| `platforms/forge-win32/src/clipboard.rs:323` | `unsafe block` | `EmptyClipboard()` in `clear_clipboard` while `_guard` holds clipboard open |

#### `platforms/forge-win32/src/file_dialog.rs` (25 sites — Phase 30A COM `IFileOpenDialog` / `IFileSaveDialog`)
| File:Line | Construct | Purpose & `// SAFETY:` Invariant Summary |
|---|---|---|
| `platforms/forge-win32/src/file_dialog.rs:165` | `unsafe block` | `CoInitializeEx(None, COINIT_APARTMENTTHREADED \| COINIT_DISABLE_OLE1DDE)` paired with RAII `ComGuard` |
| `platforms/forge-win32/src/file_dialog.rs:189` | `unsafe block` | `CoUninitialize()` in `ComGuard::drop` iff `CoInitializeEx` returned `S_OK`/`S_FALSE` |
| `platforms/forge-win32/src/file_dialog.rs:211` | `unsafe block` | Scans NUL-terminated UTF-16 `PWSTR` length returned by `IShellItem::GetDisplayName` |
| `platforms/forge-win32/src/file_dialog.rs:219` | `unsafe block` | `slice::from_raw_parts` over `len` contiguous `u16` code units owned by `CoTaskMemPwstr` |
| `platforms/forge-win32/src/file_dialog.rs:229` | `unsafe block` | `CoTaskMemFree` in `CoTaskMemPwstr::drop` releasing COM string exactly once |
| `platforms/forge-win32/src/file_dialog.rs:241` | `unsafe block` | `IFileDialog::GetOptions` on live COM interface pointer |
| `platforms/forge-win32/src/file_dialog.rs:260` | `unsafe block` | `IFileDialog::SetOptions` applying validated `FOS_*` flags |
| `platforms/forge-win32/src/file_dialog.rs:267` | `unsafe block` | `IFileDialog::SetTitle` with live NUL-terminated UTF-16 `HSTRING` |
| `platforms/forge-win32/src/file_dialog.rs:277` | `unsafe block` | `IFileDialog::SetFileName` with live NUL-terminated UTF-16 `HSTRING` |
| `platforms/forge-win32/src/file_dialog.rs:288` | `unsafe block` | `SHCreateItemFromParsingName` resolving initial directory `IShellItem` |
| `platforms/forge-win32/src/file_dialog.rs:291` | `unsafe block` | `IFileDialog::SetFolder` with live `IShellItem` |
| `platforms/forge-win32/src/file_dialog.rs:320` | `unsafe block` | `IFileDialog::SetFileTypes` with pinned `COMDLG_FILTERSPEC` UTF-16 buffers |
| `platforms/forge-win32/src/file_dialog.rs:331` | `unsafe block` | `IShellItem::GetDisplayName(SIGDN_FILESYSPATH)` wrapped immediately in RAII `CoTaskMemPwstr` |
| `platforms/forge-win32/src/file_dialog.rs:345` | `unsafe block` | `CoCreateInstance(&FileOpenDialog, ...)` in headless probe |
| `platforms/forge-win32/src/file_dialog.rs:376` | `unsafe block` | `CoCreateInstance(&FileOpenDialog, ...)` probing folder-picker configuration |
| `platforms/forge-win32/src/file_dialog.rs:405` | `unsafe block` | `CoCreateInstance(&FileSaveDialog, ...)` probing save-dialog configuration |
| `platforms/forge-win32/src/file_dialog.rs:447` | `unsafe block` | `CoCreateInstance(&FileOpenDialog, ...)` for live open/folder dialog |
| `platforms/forge-win32/src/file_dialog.rs:474` | `unsafe block` | `IModalWindow::Show(None)` presenting configured `IFileOpenDialog` |
| `platforms/forge-win32/src/file_dialog.rs:488` | `unsafe block` | `IFileOpenDialog::GetResults` retrieving selected `IShellItemArray` |
| `platforms/forge-win32/src/file_dialog.rs:496` | `unsafe block` | `IShellItemArray::GetCount` on live COM results array |
| `platforms/forge-win32/src/file_dialog.rs:502` | `unsafe block` | `IShellItemArray::GetItemAt(index)` for bounded `index < count` |
| `platforms/forge-win32/src/file_dialog.rs:514` | `unsafe block` | `IFileDialog::GetResult` on single-select `IFileOpenDialog` |
| `platforms/forge-win32/src/file_dialog.rs:537` | `unsafe block` | `CoCreateInstance(&FileSaveDialog, ...)` for live save dialog |
| `platforms/forge-win32/src/file_dialog.rs:564` | `unsafe block` | `IModalWindow::Show(None)` presenting configured `IFileSaveDialog` |
| `platforms/forge-win32/src/file_dialog.rs:576` | `unsafe block` | `IFileDialog::GetResult` retrieving saved `IShellItem` |

#### `platforms/forge-win32/src/monitors.rs` (5 sites — Phase 30A `EnumDisplayMonitors`)
| File:Line | Construct | Purpose & `// SAFETY:` Invariant Summary |
|---|---|---|
| `platforms/forge-win32/src/monitors.rs:118` | `unsafe extern "system" fn` | `monitor_enum_proc`: `# Safety` invoked exclusively as synchronous `MONITORENUMPROC` callback with `catch_unwind` |
| `platforms/forge-win32/src/monitors.rs:139` | `unsafe block` | `GetMonitorInfoW` into stack `MONITORINFOEXW` with initialized `cbSize` |
| `platforms/forge-win32/src/monitors.rs:150` | `unsafe block` | `GetDpiForMonitor` querying per-monitor effective DPI into stack `u32` out-params |
| `platforms/forge-win32/src/monitors.rs:158` | `unsafe block` | Dereferencing stack-local `&mut EnumContext` pointer after null check during synchronous enumeration |
| `platforms/forge-win32/src/monitors.rs:203` | `unsafe block` | `EnumDisplayMonitors(None, None, Some(monitor_enum_proc), ...)` enumerating live virtual-desktop displays |

#### `platforms/forge-win32/src/tls.rs` (16 sites — Phase 30C-2 Windows 11 `SChannel` SSPI TLS 1.2/1.3 Client)
| File:Line | Construct | Purpose & `// SAFETY:` Invariant Summary |
|---|---|---|
| `platforms/forge-win32/src/tls.rs:851` | `unsafe block` | `FreeCredentialsHandle` in RAII `CredGuard::drop` releasing outbound SChannel credentials once |
| `platforms/forge-win32/src/tls.rs:877` | `unsafe block` | `DeleteSecurityContext` in RAII `CtxtGuard::drop` releasing SChannel security context once |
| `platforms/forge-win32/src/tls.rs:902` | `unsafe block` | `slice::from_raw_parts` borrowing SSPI-allocated output token valid until `FreeContextBuffer` |
| `platforms/forge-win32/src/tls.rs:911` | `unsafe block` | `FreeContextBuffer` in RAII `SecBufferGuard::drop` releasing `ISC_REQ_ALLOCATE_MEMORY` buffer once |
| `platforms/forge-win32/src/tls.rs:928` | `unsafe block` | Reads `(*self.ptr).Comment` on live `SecPkgInfoW` returned by `QuerySecurityPackageInfoW` |
| `platforms/forge-win32/src/tls.rs:934` | `unsafe block` | Bounded UTF-16 scan of `SecPkgInfoW::Comment` (`MAX_PACKAGE_COMMENT_UTF16_UNITS`) |
| `platforms/forge-win32/src/tls.rs:950` | `unsafe block` | `FreeContextBuffer` in RAII `PkgInfoGuard::drop` releasing `SecPkgInfoW` once |
| `platforms/forge-win32/src/tls.rs:958` | `unsafe block` | `QuerySecurityPackageInfoW(UNISP_NAME_W)` probing live Windows SChannel package availability |
| `platforms/forge-win32/src/tls.rs:984` | `unsafe block` | `AcquireCredentialsHandleW` acquiring outbound TLS 1.2/1.3 `SCH_CREDENTIALS` handle |
| `platforms/forge-win32/src/tls.rs:1147` | `unsafe block` | `InitializeSecurityContextW` driving client TLS 1.2/1.3 handshake with live UTF-16 SNI & `SecBufferDesc` |
| `platforms/forge-win32/src/tls.rs:1281` | `unsafe block` | `QueryContextAttributesW(SECPKG_ATTR_STREAM_SIZES)` into stack `SecPkgContext_StreamSizes` |
| `platforms/forge-win32/src/tls.rs:1342` | `unsafe block` | `QueryContextAttributesW(SECPKG_ATTR_CONNECTION_INFO)` into stack `SecPkgContext_ConnectionInfo` |
| `platforms/forge-win32/src/tls.rs:1426` | `unsafe block` | `DecryptMessage` decrypting in-place TLS application record inside live mutable `encrypted_in` slice |
| `platforms/forge-win32/src/tls.rs:1517` | `unsafe block` | Computing bounded interior `(data_ptr, trailer_ptr)` within allocated TLS `record` buffer |
| `platforms/forge-win32/src/tls.rs:1549` | `unsafe block` | `EncryptMessage` sealing disjoint header/data/trailer regions inside `record` |
| `platforms/forge-win32/src/tls.rs:1603` | `unsafe block` | `ApplyControlToken` issuing `SCHANNEL_SHUTDOWN` TLS `close_notify` control token |

#### `platforms/forge-win32/src/tray.rs` (6 sites — Phase 30A RAII `Shell_NotifyIconW`)
| File:Line | Construct | Purpose & `// SAFETY:` Invariant Summary |
|---|---|---|
| `platforms/forge-win32/src/tray.rs:248` | `unsafe block` | `LoadIconW(None, IDI_APPLICATION)` loading shared built-in system icon handle |
| `platforms/forge-win32/src/tray.rs:259` | `unsafe block` | `Shell_NotifyIconW(NIM_ADD, ...)` registering tray icon paired with RAII `Drop` removal |
| `platforms/forge-win32/src/tray.rs:270` | `unsafe block` | `Shell_NotifyIconW(NIM_SETVERSION, ...)` setting `NOTIFYICON_VERSION_4` |
| `platforms/forge-win32/src/tray.rs:284` | `unsafe block` | `Shell_NotifyIconW(NIM_MODIFY, ...)` updating NUL-terminated UTF-16 `szTip` tooltip |
| `platforms/forge-win32/src/tray.rs:308` | `unsafe block` | `Shell_NotifyIconW(NIM_MODIFY, ...)` displaying NUL-terminated balloon notification |
| `platforms/forge-win32/src/tray.rs:321` | `unsafe block` | `Shell_NotifyIconW(NIM_DELETE, ...)` removing tray icon cleanly in `remove`/`Drop` |

#### `platforms/forge-win32/src/direct2d.rs` (24 sites)
| File:Line | Construct | Purpose & `// SAFETY:` Invariant Summary |
|---|---|---|
| `platforms/forge-win32/src/direct2d.rs:545` | `unsafe block` | `D2D1CreateFactory(SINGLE_THREADED, None)` COM factory creation |
| `platforms/forge-win32/src/direct2d.rs:550` | `unsafe block` | `DWriteCreateFactory(SHARED)` COM factory creation |
| `platforms/forge-win32/src/direct2d.rs:587` | `unsafe block` | `ID2D1Factory::CreateHwndRenderTarget` with initialized stack structs |
| `platforms/forge-win32/src/direct2d.rs:605` | `unsafe block` | `IDWriteFactory::CreateTextFormat` with `'static` UTF-16 literals |
| `platforms/forge-win32/src/direct2d.rs:640` | `unsafe block` | `SetTextAlignment` & `SetParagraphAlignment` on valid `IDWriteTextFormat` |
| `platforms/forge-win32/src/direct2d.rs:729` | `unsafe block` | `IDWriteFactory::CreateTextLayout` with live `utf16` slice |
| `platforms/forge-win32/src/direct2d.rs:741` | `unsafe block` | `IDWriteTextLayout::GetMetrics` into stack `DWRITE_TEXT_METRICS` |
| `platforms/forge-win32/src/direct2d.rs:761` | `unsafe block` | `ID2D1HwndRenderTarget::Resize` with stack `D2D_SIZE_U` |
| `platforms/forge-win32/src/direct2d.rs:769` | `unsafe block` | `ID2D1HwndRenderTarget::SetDpi` |
| `platforms/forge-win32/src/direct2d.rs:776` | `unsafe block` | `ID2D1HwndRenderTarget::GetSize` |
| `platforms/forge-win32/src/direct2d.rs:787` | `unsafe block` | `CreateSolidColorBrush` with stack `D2D1_COLOR_F` |
| `platforms/forge-win32/src/direct2d.rs:807` | `unsafe block` | `target.DrawText` with live UTF-16 slice, format, rect, and brush |
| `platforms/forge-win32/src/direct2d.rs:854` | `unsafe block` | `target.Clear` inside active `BeginDraw..EndDraw` batch |
| `platforms/forge-win32/src/direct2d.rs:868` | `unsafe block` | `brush.SetColor` + `target.FillRoundedRectangle` inside batch |
| `platforms/forge-win32/src/direct2d.rs:886` | `unsafe block` | `brush.SetColor` + `target.DrawRoundedRectangle` inside batch |
| `platforms/forge-win32/src/direct2d.rs:903` | `unsafe block` | `brush.SetColor` before `draw_utf16_text` |
| `platforms/forge-win32/src/direct2d.rs:924` | `unsafe block` | `brush.SetColor` + `target.DrawLine` inside batch |
| `platforms/forge-win32/src/direct2d.rs:937` | `unsafe block` | `target.PushAxisAlignedClip` tracked by `clip_depth` |
| `platforms/forge-win32/src/direct2d.rs:948` | `unsafe block` | `target.PopAxisAlignedClip` guarded by `*clip_depth > 0` |
| `platforms/forge-win32/src/direct2d.rs:965` | `unsafe block` | `target.BeginDraw` paired unconditionally with `EndDraw` |
| `platforms/forge-win32/src/direct2d.rs:975` | `unsafe block` | Unwinds any remaining pushed clips before `EndDraw` |
| `platforms/forge-win32/src/direct2d.rs:982` | `unsafe block` | `target.EndDraw` closing `draw_display_list` batch |
| `platforms/forge-win32/src/direct2d.rs:1109` | `unsafe block` | `target.BeginDraw` + geometry calls in `draw_frame` |
| `platforms/forge-win32/src/direct2d.rs:1166` | `unsafe block` | `target.EndDraw` closing `draw_frame` batch |

#### `platforms/forge-win32/src/jit_mem.rs` (17 sites — Strict W^X & Windows x64 SEH)
| File:Line | Construct | Purpose & `// SAFETY:` Invariant Summary |
|---|---|---|
| `platforms/forge-win32/src/jit_mem.rs:350` | `unsafe impl` | `Send for RawWritableBuffer`: exclusive ownership of `VirtualAlloc` region |
| `platforms/forge-win32/src/jit_mem.rs:358` | `unsafe block` | `VirtualAlloc(..., PAGE_READWRITE)` strictly non-executable staging buffer (zero RWX) |
| `platforms/forge-win32/src/jit_mem.rs:379` | `unsafe block` | `slice::from_raw_parts` over committed `PAGE_READWRITE` buffer |
| `platforms/forge-win32/src/jit_mem.rs:385` | `unsafe block` | `slice::from_raw_parts_mut` with exclusive `&mut self` |
| `platforms/forge-win32/src/jit_mem.rs:393` | `unsafe block` | `VirtualFree(..., 0, MEM_RELEASE)` on unsealed staging buffer `Drop` |
| `platforms/forge-win32/src/jit_mem.rs:410` | `unsafe impl` | `Send for RawExecutableRegion`: owns immutable `PAGE_EXECUTE_READ` region & SEH table |
| `platforms/forge-win32/src/jit_mem.rs:412` | `unsafe impl` | `Sync for RawExecutableRegion`: strictly immutable after sealing |
| `platforms/forge-win32/src/jit_mem.rs:435` | `unsafe block` | `VirtualQuery` verifying live `PAGE_EXECUTE_READ` protection |
| `platforms/forge-win32/src/jit_mem.rs:460` | `unsafe block` | `RtlDeleteFunctionTable` unregistering SEH table strictly BEFORE `VirtualFree` |
| `platforms/forge-win32/src/jit_mem.rs:466` | `unsafe block` | `VirtualFree(..., 0, MEM_RELEASE)` after SEH unregistration |
| `platforms/forge-win32/src/jit_mem.rs:523` | `unsafe block` | Reading initialized `entry.Anonymous.UnwindInfoAddress` union field |
| `platforms/forge-win32/src/jit_mem.rs:537` | `unsafe block` | `VirtualProtect(..., PAGE_EXECUTE_READ)` enforcing strict W^X transition |
| `platforms/forge-win32/src/jit_mem.rs:556` | `unsafe block` | `FlushInstructionCache(GetCurrentProcess(), ...)` after RX seal |
| `platforms/forge-win32/src/jit_mem.rs:580` | `unsafe block` | Computing 8-byte-aligned `IMAGE_RUNTIME_FUNCTION_ENTRY` table pointer inside sealed region |
| `platforms/forge-win32/src/jit_mem.rs:591` | `unsafe block` | `slice::from_raw_parts` over initialized `IMAGE_RUNTIME_FUNCTION_ENTRY` table |
| `platforms/forge-win32/src/jit_mem.rs:597` | `unsafe block` | `RtlAddFunctionTable` registering x64 unwind table for lifetime of `RawExecutableRegion` |
| `platforms/forge-win32/src/jit_mem.rs:615` | `unsafe block` | `RtlLookupFunctionEntry` querying OS SEH table without dereferencing PC |

#### `platforms/forge-win32/src/probe.rs` (6 sites)
| File:Line | Construct | Purpose & `// SAFETY:` Invariant Summary |
|---|---|---|
| `platforms/forge-win32/src/probe.rs:337` | `unsafe block` | `RtlGetVersion(&raw mut info)` with sized stack `OSVERSIONINFOW` |
| `platforms/forge-win32/src/probe.rs:360` | `unsafe block` | `RegGetValueW(..., RRF_RT_REG_DWORD, ...)` reading HKCU `Personalize`/`DWM` DWORDs (`AppsUseLightTheme`, `SystemUsesLightTheme`, `AccentColor`, `ColorizationColor`) into stack `u32` |
| `platforms/forge-win32/src/probe.rs:404` | `unsafe block` | `SystemParametersInfoW(SPI_GETHIGHCONTRAST, ...)` reading stack-allocated `HIGHCONTRASTW` for High Contrast accessibility detection (Phase 15B) |
| `platforms/forge-win32/src/probe.rs:443` | `unsafe block` | `SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2)` |
| `platforms/forge-win32/src/probe.rs:456` | `unsafe block` | `GetDpiForSystem()` thread-safe Win32 query |
| `platforms/forge-win32/src/probe.rs:462` | `unsafe block` | `GetDpiForWindow(hwnd)` after validating non-null `HWND` |

#### `platforms/forge-win32/src/uia.rs` (3 sites)
| File:Line | Construct | Purpose & `// SAFETY:` Invariant Summary |
|---|---|---|
| `platforms/forge-win32/src/uia.rs:175` | `unsafe block` | `UiaClientsAreListening()` query taking no pointers |
| `platforms/forge-win32/src/uia.rs:299` | `unsafe block` | `UiaHostProviderFromHwnd(hwnd)` for hosting Win32 window |
| `platforms/forge-win32/src/uia.rs:324` | `unsafe block` | `UiaReturnRawElementProvider` returning valid COM `IRawElementProviderSimple` on `WM_GETOBJECT` |

#### `platforms/forge-win32/src/window.rs` (41 sites)
| File:Line | Construct | Purpose & `// SAFETY:` Invariant Summary |
|---|---|---|
| `platforms/forge-win32/src/window.rs:662` | `unsafe block` | `GetKeyState` querying Shift/Ctrl/Alt virtual keys on UI thread |
| `platforms/forge-win32/src/window.rs:718` | `unsafe block` | `PCWSTR::from_raw(ptr).to_string()` reading `WM_SETTINGCHANGE` string after null check |
| `platforms/forge-win32/src/window.rs:731` | `unsafe block` | `TrackMouseEvent(&raw mut tme)` for `WM_MOUSELEAVE` notifications |
| `platforms/forge-win32/src/window.rs:754` | `unsafe block` | `GetModuleHandleW(None)` retrieving current executable `HMODULE` |
| `platforms/forge-win32/src/window.rs:758` | `unsafe block` | `LoadCursorW(None, IDC_ARROW)` loading built-in arrow cursor |
| `platforms/forge-win32/src/window.rs:782` | `unsafe block` | `RegisterClassExW(&raw const wc)` serialized under `CLASS_REGISTRATION_LOCK` |
| `platforms/forge-win32/src/window.rs:835` | `unsafe block` | `AdjustWindowRectExForDpi` on stack `RECT` |
| `platforms/forge-win32/src/window.rs:846` | `unsafe block` | `GetModuleHandleW(None)` in `create_window` |
| `platforms/forge-win32/src/window.rs:868` | `unsafe block` | `CreateWindowExW` passing pinned `WindowState` pointer owned by `Win32Window` |
| `platforms/forge-win32/src/window.rs:925` | `unsafe block` | `DwmSetWindowAttribute(DWMWA_SYSTEMBACKDROP_TYPE)` for Mica/MicaAlt/Acrylic |
| `platforms/forge-win32/src/window.rs:960` | `unsafe block` | `DwmSetWindowAttribute(DWMWA_USE_IMMERSIVE_DARK_MODE)` |
| `platforms/forge-win32/src/window.rs:995` | `unsafe block` | `DwmSetWindowAttribute(DWMWA_WINDOW_CORNER_PREFERENCE)` |
| `platforms/forge-win32/src/window.rs:1015` | `unsafe block` | `GetClientRect` into stack `RECT` |
| `platforms/forge-win32/src/window.rs:1026` | `unsafe block` | `ShowWindow` / `UpdateWindow` on live owned `HWND` |
| `platforms/forge-win32/src/window.rs:1041` | `unsafe block` | `GetDpiForWindow(hwnd)` on live owned `HWND` |
| `platforms/forge-win32/src/window.rs:1053` | `unsafe block` | `SetWindowPos` resizing client area |
| `platforms/forge-win32/src/window.rs:1070` | `unsafe block` | `InvalidateRect` marking client area dirty |
| `platforms/forge-win32/src/window.rs:1081` | `unsafe block` | `PeekMessageW(..., PM_REMOVE)` non-blocking message drain |
| `platforms/forge-win32/src/window.rs:1091` | `unsafe block` | `TranslateMessage` + `DispatchMessageW` in `pump_pending_messages` |
| `platforms/forge-win32/src/window.rs:1112` | `unsafe block` | `GetMessageW` in `run_message_loop` |
| `platforms/forge-win32/src/window.rs:1126` | `unsafe block` | `TranslateMessage` + `DispatchMessageW` in `run_message_loop` |
| `platforms/forge-win32/src/window.rs:1150` | `unsafe block` | `GetMessageW` in `run_event_message_loop` |
| `platforms/forge-win32/src/window.rs:1164` | `unsafe block` | `TranslateMessage` + `DispatchMessageW` in `run_event_message_loop` |
| `platforms/forge-win32/src/window.rs:1186` | `unsafe block` | Clears `GWLP_USERDATA` to `0` strictly before `DestroyWindow` in `Drop` |
| `platforms/forge-win32/src/window.rs:1197` | `unsafe block` | `GetWindowLongPtrW(hwnd, GWLP_USERDATA)` retrieving pinned `WindowState` pointer |
| `platforms/forge-win32/src/window.rs:1203` | `unsafe block` | Dereference `&*ptr` after null check on live pinned `WindowState` |
| `platforms/forge-win32/src/window.rs:1222` | `unsafe block` | `DefWindowProcW` fallback when `catch_unwind` traps a panic inside `window_proc` |
| `platforms/forge-win32/src/window.rs:1254` | `unsafe block` | `SetCapture(hwnd)` on `WM_LBUTTONDOWN` |
| `platforms/forge-win32/src/window.rs:1265` | `unsafe block` | `ReleaseCapture()` on `WM_LBUTTONUP` |
| `platforms/forge-win32/src/window.rs:1282` | `unsafe block` | `ScreenToClient(hwnd, &raw mut pt)` on `WM_MOUSEWHEEL` |
| `platforms/forge-win32/src/window.rs:1329` | `unsafe block` | Dereference suggested `*suggested_rect` on `WM_DPICHANGED` after null check |
| `platforms/forge-win32/src/window.rs:1331` | `unsafe block` | `SetWindowPos` applying DPI-scaled window bounds |
| `platforms/forge-win32/src/window.rs:1356` | `unsafe block` | Reading `(*create_struct).lpCreateParams` on `WM_NCCREATE` after null check |
| `platforms/forge-win32/src/window.rs:1359` | `unsafe block` | `SetWindowLongPtrW(hwnd, GWLP_USERDATA, user_data)` attaching pinned state |
| `platforms/forge-win32/src/window.rs:1364` | `unsafe block` | `DefWindowProcW` completing `WM_NCCREATE` |
| `platforms/forge-win32/src/window.rs:1376` | `unsafe block` | `DefWindowProcW` forwarding `WM_SETTINGCHANGE` |
| `platforms/forge-win32/src/window.rs:1398` | `unsafe block` | `BeginPaint` / `EndPaint` validating client region on `WM_PAINT` |
| `platforms/forge-win32/src/window.rs:1413` | `unsafe block` | `PostQuitMessage(0)` waking `GetMessageW` on `WM_CLOSE` |
| `platforms/forge-win32/src/window.rs:1426` | `unsafe block` | `DefWindowProcW` forwarding non-UIA `WM_GETOBJECT` |
| `platforms/forge-win32/src/window.rs:1433` | `unsafe block` | Detaches `GWLP_USERDATA` (`0`) and calls `DefWindowProcW` on `WM_NCDESTROY` |
| `platforms/forge-win32/src/window.rs:1440` | `unsafe block` | `DefWindowProcW` for all unhandled Win32 messages |

---

### 3.3 `runtime/forge-jit` (56 sites — isolated strictly in `src/trampoline.rs`)

`opt_compiler.rs` and `regalloc.rs` explicitly declare `#![forbid(unsafe_code)]`; all other `forge-jit` modules (`x64.rs`, `unwind.rs`, `compiler.rs`, `engine.rs`, `tiered.rs`, `lib.rs`) inherit workspace `#![deny(unsafe_code)]`.

#### `runtime/forge-jit/src/trampoline.rs` (56 sites)
| File:Line | Construct | Purpose & `// SAFETY:` Invariant Summary |
|---|---|---|
| `runtime/forge-jit/src/trampoline.rs:229` | `unsafe block` | `decode_raw_roots`: `core::slice::from_raw_parts(roots_ptr, len)` reading 8-byte-aligned spilled GC root slots from live JIT stack frame |
| `runtime/forge-jit/src/trampoline.rs:264` | `unsafe block` | `helper_load_static_i64`: dereferences stack-pinned `ActiveHelperContext` under `invoke_lock` after null check |
| `runtime/forge-jit/src/trampoline.rs:286` | `unsafe block` | `helper_store_static_i64`: dereferences stack-pinned `ActiveHelperContext` under `invoke_lock` after null check |
| `runtime/forge-jit/src/trampoline.rs:310` | `unsafe block` | `helper_safepoint_poll`: dereferences stack-pinned `ActiveHelperContext` under `invoke_lock` after null check |
| `runtime/forge-jit/src/trampoline.rs:337` | `unsafe block` | `helper_push_roots`: dereferences stack-pinned `ActiveHelperContext` under `invoke_lock` after null check (Phase 7C shadow root push) |
| `runtime/forge-jit/src/trampoline.rs:357` | `unsafe block` | `helper_pop_roots`: dereferences stack-pinned `ActiveHelperContext` under `invoke_lock` after null check (Phase 7C/P13-03 frame-length shadow root pop) |
| `runtime/forge-jit/src/trampoline.rs:375` | `unsafe block` | `helper_alloc_array_i32`: dereferences stack-pinned `ActiveHelperContext` under `invoke_lock` after null check (Phase 7C JIT `int[]` allocation with GC root protection) |
| `runtime/forge-jit/src/trampoline.rs:397` | `unsafe block` | `helper_array_len`: dereferences stack-pinned `ActiveHelperContext` under `invoke_lock` after null check (Phase 7C null-checked array length) |
| `runtime/forge-jit/src/trampoline.rs:419` | `unsafe block` | `helper_array_load_i32`: dereferences stack-pinned `ActiveHelperContext` under `invoke_lock` after null check (Phase 7C null- & bounds-checked `int[]` load) |
| `runtime/forge-jit/src/trampoline.rs:442` | `unsafe block` | `helper_array_store_i32`: dereferences stack-pinned `ActiveHelperContext` under `invoke_lock` after null check (Phase 7C null- & bounds-checked `int[]` store) |
| `runtime/forge-jit/src/trampoline.rs:466` | `unsafe block` | `helper_alloc_instance`: dereferences stack-pinned `ActiveHelperContext` under `invoke_lock` after null check (Phase 7C JIT `HeapObject::Instance` allocation with GC root protection) |
| `runtime/forge-jit/src/trampoline.rs:495` | `unsafe block` | `helper_load_field_i32`: dereferences stack-pinned `ActiveHelperContext` under `invoke_lock` after null check (Phase 7C null-checked `i32` instance field load) |
| `runtime/forge-jit/src/trampoline.rs:517` | `unsafe block` | `helper_store_field_i32`: dereferences stack-pinned `ActiveHelperContext` under `invoke_lock` after null check (Phase 7C null-checked `i32` instance field store) |
| `runtime/forge-jit/src/trampoline.rs:538` | `unsafe block` | `helper_load_field_ref`: dereferences stack-pinned `ActiveHelperContext` under `invoke_lock` after null check (Phase 7C null-checked managed reference field load) |
| `runtime/forge-jit/src/trampoline.rs:561` | `unsafe block` | `helper_store_field_ref`: dereferences stack-pinned `ActiveHelperContext` under `invoke_lock` after null check (Phase 7C null-checked reference field store with generational write-barrier hook) |
| `runtime/forge-jit/src/trampoline.rs:595` | `unsafe block` | `helper_alloc_array_f32`: dereferences stack-pinned `ActiveHelperContext` under `invoke_lock` after null check (Phase 14A JIT `float[]` allocation with GC root protection) |
| `runtime/forge-jit/src/trampoline.rs:621` | `unsafe block` | `helper_alloc_array_f64`: dereferences stack-pinned `ActiveHelperContext` under `invoke_lock` after null check (Phase 14A JIT `double[]` allocation with GC root protection) |
| `runtime/forge-jit/src/trampoline.rs:646` | `unsafe block` | `helper_array_load_f32`: dereferences stack-pinned `ActiveHelperContext` under `invoke_lock` after null check (Phase 14A null- & bounds-checked `float[]` load) |
| `runtime/forge-jit/src/trampoline.rs:667` | `unsafe block` | `helper_array_store_f32`: dereferences stack-pinned `ActiveHelperContext` under `invoke_lock` after null check (Phase 14A null- & bounds-checked `float[]` store) |
| `runtime/forge-jit/src/trampoline.rs:687` | `unsafe block` | `helper_array_load_f64`: dereferences stack-pinned `ActiveHelperContext` under `invoke_lock` after null check (Phase 14A null- & bounds-checked `double[]` load) |
| `runtime/forge-jit/src/trampoline.rs:708` | `unsafe block` | `helper_array_store_f64`: dereferences stack-pinned `ActiveHelperContext` under `invoke_lock` after null check (Phase 14A null- & bounds-checked `double[]` store) |
| `runtime/forge-jit/src/trampoline.rs:728` | `unsafe block` | `helper_load_field_f32`: dereferences stack-pinned `ActiveHelperContext` under `invoke_lock` after null check (Phase 14A null-checked `float` instance field load) |
| `runtime/forge-jit/src/trampoline.rs:749` | `unsafe block` | `helper_store_field_f32`: dereferences stack-pinned `ActiveHelperContext` under `invoke_lock` after null check (Phase 14A null-checked `float` instance field store) |
| `runtime/forge-jit/src/trampoline.rs:769` | `unsafe block` | `helper_load_field_f64`: dereferences stack-pinned `ActiveHelperContext` under `invoke_lock` after null check (Phase 14A null-checked `double` instance field load) |
| `runtime/forge-jit/src/trampoline.rs:790` | `unsafe block` | `helper_store_field_f64`: dereferences stack-pinned `ActiveHelperContext` under `invoke_lock` after null check (Phase 14A null-checked `double` instance field store) |
| `runtime/forge-jit/src/trampoline.rs:814` | `unsafe block` | `helper_resolve_array_view`: dereferences stack-pinned `ActiveHelperContext` under `invoke_lock` after null check to resolve non-throwing packed primitive array data pointer or length for Tier 2 inline fast paths (Phase 18D) |
| `runtime/forge-jit/src/trampoline.rs:862` | `unsafe fn` | `invoke_void`: `# Safety` requires live sealed `PAGE_EXECUTE_READ` Win64 entry matching arity |
| `runtime/forge-jit/src/trampoline.rs:866, 872, 878, 884, 890, 896, 903` | `unsafe block` (×7) | `transmute(entry_addr)` to `extern "win64" fn(...)` for 0..=6 args returning `void` |
| `runtime/forge-jit/src/trampoline.rs:924` | `unsafe fn` | `invoke_i32`: `# Safety` requires live sealed `PAGE_EXECUTE_READ` Win64 entry returning `i32` |
| `runtime/forge-jit/src/trampoline.rs:928, 933, 938, 943, 948, 954, 960` | `unsafe block` (×7) | `transmute(entry_addr)` to `extern "win64" fn(...) -> i32` for 0..=6 args |
| `runtime/forge-jit/src/trampoline.rs:980` | `unsafe fn` | `invoke_i64`: `# Safety` requires live sealed `PAGE_EXECUTE_READ` Win64 entry returning `i64` |
| `runtime/forge-jit/src/trampoline.rs:984, 989, 994, 999, 1004, 1010, 1016` | `unsafe block` (×7) | `transmute(entry_addr)` to `extern "win64" fn(...) -> i64` for 0..=6 args |
| `runtime/forge-jit/src/trampoline.rs:1037` | `unsafe fn` | `invoke_entry_thunk`: `# Safety` requires live sealed `PAGE_EXECUTE_READ` Win64 SSE2 entry-adapter thunk matching signature (Phase 14A) |
| `runtime/forge-jit/src/trampoline.rs:1045` | `unsafe block` | `transmute(thunk_addr)` to `extern "win64" fn(*const u64, *mut u64)` marshaling mixed GPR/XMM arguments and return bits (Phase 14A) |
| `runtime/forge-jit/src/trampoline.rs:1067` | `unsafe block` | `invoke_sealed` calling `invoke_entry_thunk` on validated live `ExecutableCodeBuffer` (Phase 14A) |
| `runtime/forge-jit/src/trampoline.rs:1075` | `unsafe block` | `invoke_sealed` calling `invoke_void` on validated live `ExecutableCodeBuffer` |
| `runtime/forge-jit/src/trampoline.rs:1080` | `unsafe block` | `invoke_sealed` calling `invoke_i32` on validated live `ExecutableCodeBuffer` |
| `runtime/forge-jit/src/trampoline.rs:1085` | `unsafe block` | `invoke_sealed` calling `invoke_i64` on validated live `ExecutableCodeBuffer` |

---

## 4. Security Controls Verified by Automated Tests

1. **Strict W^X Executable Memory Enforcement (Zero RWX) — Tier 1 & Tier 2 JIT:**
   - `platforms/forge-win32/src/jit_mem.rs` allocates staging memory exclusively with `PAGE_READWRITE`, seals atomically to `PAGE_EXECUTE_READ` + `FlushInstructionCache`, and verifies live OS page protection via `VirtualQuery` across both Tier 1 baseline and Tier 2 optimizing native modules (`strict_wx_seal_and_seh_lifecycle`, `jit_tier2_suite`, and `benchmarks/forge-bench`).
2. **Windows x64 SEH Unwind Lifecycle (Including Tier 2 `UWOP_PUSH_NONVOL` & `UWOP_SAVE_XMM128`):**
   - `RtlAddFunctionTable` registration—covering Tier 1 baseline prologues, Tier 2 callee-saved GPR saves (`UWOP_PUSH_NONVOL` for `RBX`, `R12`–`R15`, `RSI`, `RDI`), and Phase 14A Tier 2 callee-saved SSE2 register saves (`UWOP_SAVE_XMM128` for `XMM6`–`XMM15`)—is verified live via `RtlLookupFunctionEntry`, and `RawExecutableRegion::drop` unconditionally executes `RtlDeleteFunctionTable` strictly **before** `VirtualFree(..., MEM_RELEASE)` (verified by `strict_wx_seal_and_seh_lifecycle`, `runtime/forge-jit`, `jit_tier2_suite`, `float_double_diff_suite`, and `benchmarks/forge-bench`).
3. **Phase 7C JIT-GC Root Protection, Generational Write Barriers & Fault-to-EH Unwinding:**
   - Native JIT heap allocations (`helper_alloc_array_i32`, `helper_alloc_instance`) and intra-module native calls protect all live caller/callee `GcRef` roots via spilled `[RBP - disp]` stack slots and the shadow root stack (`helper_push_roots`/`helper_pop_roots`); reference field writes route through generational write-barrier hooks (`helper_store_field_ref`); null/bounds/division/overflow traps record structured `JitFaultKind` codes without panicking across FFI and unwind cleanly into enclosing managed `try`/`catch`/`finally` handlers (`jit_diff_08..10`).
   - In Phase 7D Tier 2 (`regalloc.rs`/`opt_compiler.rs`, both `#![forbid(unsafe_code)]`), GC-tracked references (`is_gc_ref() == true`) are strictly pinned in `[RBP - disp]` stack slots so `GcStackMap` remains 100% precise at every safepoint and helper call (`tier2_diff_04_arrays_and_guarded_faults`).
4. **Zero-Panic FFI Unwind Boundaries:**
   - All `extern "C"` exports in `crates/forge-interop/src/boundary.rs` wrap bodies in `catch_ffi_unwind` / `catch_ffi_result`, `window_proc` in `platforms/forge-win32/src/window.rs` traps panics via `catch_unwind`, and all 27 `forge-jit` `extern "win64"` helpers (14 integer/GC/EH + 12 Phase 14A IEEE-754 float/double helpers + 1 Phase 18D non-throwing `helper_resolve_array_view`) record structured errors into trap slots without unwinding.
5. **Phase 11B/18A/27C Loopback-Only `HttpClient` / TCP Sockets / `ClientWebSocket` & Zero-Unsafe Reflection / JSON:**
   - `runtime/forge-corelib/src/http.rs` (`#![forbid(unsafe_code)]`) enforces `http://` loopback-only URLs (`127.0.0.1` / `localhost`), explicit connect/IO timeouts, and a 16 MiB response cap (`MAX_HTTP_RESPONSE_BYTES`), preventing arbitrary external network exfiltration or unbounded response OOMs; Phase 18A `TcpListener`/`TcpClient`/`NetworkStream` (`runtime/forge-corelib/src/net.rs` & `runtime/forge-interpreter/src/sockets_reflection.rs`, both `#![forbid(unsafe_code)]`) and Phase 27C pure-safe RFC 6455 `System.Net.WebSockets.ClientWebSocket` (`runtime/forge-corelib/src/websocket.rs` & `runtime/forge-interpreter/src/p27c_runtime.rs`, both `#![forbid(unsafe_code)]`) likewise restrict bindings and connections strictly to loopback (`127.0.0.1` / `localhost`).
   - `runtime/forge-reflection` (`#![forbid(unsafe_code)]`, including Phase 18A `0x0C` `CustomAttribute` blob decoding) and `runtime/forge-corelib/src/json.rs` (`JsonSerializer` + Phase 17B `JsonDocument`/`JsonElement` DOM) execute with zero `unsafe` code (`bcl_phase11b_suite`, `bigint_jsondoc_crypto_gzip_diff_suite`, `sockets_uri_binary_reflection_diff_suite`).
6. **Phase 11C Deadlock-Free Lock-Ordered Zero-Unsafe OS Multi-Threading:**
   - `runtime/forge-threading` (`#![forbid(unsafe_code)]`) and `runtime/forge-interpreter/src/threading.rs` (`#![forbid(unsafe_code)]`) implement real OS `System.Threading.Thread` execution (`std::thread::scope`), re-entrant & cross-thread `MonitorTable` (`Mutex` + `Condvar`), atomic `Interlocked` operations, and `Task.Run`/`Task.WhenAll` under a strict 3-level lock ordering hierarchy (Level 1 `SharedRuntimeState` -> Level 2 `MonitorTable` -> Level 3 `ThreadRegistry`), verified deadlock-free under contention (`threading_phase11c_suite`).
7. **Audited RustCrypto & Dalek Primitives, KDFs, Password Hashing, `SealBox` EtM & HOTP/TOTP MFA (`crates/forge-security`):**
   - Uses audited `zeroize`, `subtle`, `sha2`, and `hmac` crates exclusively (zero hand-rolled cryptography). Verified against NIST FIPS 180-4 SHA-256, RFC 4231 HMAC-SHA256, RFC 5869 HKDF-SHA256, RFC 2898 / NIST SP 800-132 PBKDF2-HMAC-SHA256, RFC 4226 Appendix D HOTP, and RFC 6238 Appendix B TOTP (SHA-1/SHA-256/SHA-512) test vectors, with salted PHC-style `PasswordHasher` (minimum iteration floor + `Zeroizing` derived buffers), Phase 19A `SealBox` (domain-separated HKDF-SHA256 + SHA-256-CTR + HMAC-SHA256 Encrypt-then-MAC with constant-time verify-before-decrypt and `ZeroizeOnDrop`), Phase 26A `TotpAuthenticator`/`TotpReplayGuard`/`RecoveryCodeSet` (constant-time single-use salted recovery codes & `otpauth://` strict validation), redacted `SecretString`/`SecretBytes` formatting (`"[REDACTED]"`), and constant-time equality (`ct_eq_bytes`).
8. **Strict JWT `alg=HS256` Algorithm Pinning, `kid` Key Rotation, Constant-Time API Keys, Refresh-Token Breach Revocation, ABAC & Layered Secret Redaction (`frameworks/forge-auth`, `crates/forge-config`):**
   - Rejects `alg=none`, RS256/asymmetric confusion, tampered signatures, expired (`exp`) / premature (`nbf`) tokens, unknown/revoked `kid`s (`Hs256KeyRing` / `KeyRingJwtValidator`), and wrong `iss`/`aud` claims using constant-time HMAC verification and deterministic clock injection; `ApiKeyRegistry` stores only SHA-256 digests and verifies `X-Api-Key` headers in constant time; Phase 26A `RefreshTokenStore` enforces opaque refresh-token family rotation with downscoping-only rules and automatic full-family revocation on rotated-token replay detection, `AbacEngine` enforces default-deny and explicit-deny-wins attribute authorization, and `LayeredConfig` automatically redacts secret keys in snapshots, JSON exports, diffs, and `Debug` output.
9. **SQL Identifier Injection Rejection, Parameterized Queries, 4-Dialect DDL, Crash-Safe CRC32 WAL, B-Tree Secondary Indexes, Checksum-Verified Migrations & `RowVersion` Optimistic Concurrency (`frameworks/forge-data`):**
   - `Identifier` strictly enforces `[A-Za-z_][A-Za-z0-9_]*` (`1..=128`), rejecting quotes, semicolons, comments, and control characters; `QueryBuilder` binds all user values (including Phase 19A `JOIN`/`GROUP BY`/`HAVING`/`IN` predicates) strictly as typed `ParamValue` parameters; Phase 21B `ddl.rs` validates all identifiers across 4 SQL dialects; Phase 22B `wal.rs`/`embedded.rs` enforce CRC32 checksummed WAL frames with torn-tail recovery and atomic checkpoints (`phase22b_wal_embedded_db`); Phase 24A `index.rs`/`migration.rs` persist B-Tree secondary indexes across WAL/checkpoints and enforce IEEE CRC32 checksum drift rejection on `MigrationRunner` (`phase24a_indexes_explain_migrations`); Phase 19A `RowVersion`/`OptimisticStore` rejects stale concurrent writes with `ERR_DATA_CONCURRENCY_CONFLICT`.
10. **2,400+ Deterministic Adversarial PE / Metadata / CIL / Runtime Fuzz Cases & Phase 13 Reliability Stress Suites (`tests/differential/tests/adversarial_fuzz_suite.rs`, `runtime/forge-clr/tests/phase13_{adversarial_runtime,reliability_stress}.rs`, `crates/forge-interop/tests/phase13_ffi_stress.rs`):**
    - Verified zero panics, zero OOM crashes, and structured error returns across 600 mutated PE/CLI cases, 600 mutated metadata table/heap/signature cases, 600 mutated CIL decoder cases, 600 mutated runtime execution cases, plus Phase 13 adversarial EH/CIL-type-confusion/IR/JIT corpus cases, multi-threaded GC/lock/EH stress, W^X/SEH zero-leak lifecycles, and concurrent `forge-interop` ABA/UAF/`PanicTrapped` C ABI stress (see [docs/RELIABILITY.md](RELIABILITY.md)).
11. **Deterministic Bundle Integrity, SPDX 2.3 SBOM, Release Staging, Verify-Then-Extract, Secure HTTP/TLS/HSTS, `pgwire` SCRAM-SHA-256, `AesGcm` Zeroization, `.deps.json` Traversal Hardening & XML Injection Rejection (`tools/forge-pack`, `tools/forge-cli`, `frameworks/forge-http`, `frameworks/forge-web`, `frameworks/forge-data`, `platforms/forge-win32`, `runtime/forge-corelib`, `runtime/forge-metadata`):**
    - Deterministic Stored ZIP + IEEE CRC-32 + constant-time `SHA256SUMS.txt` verification rejects single-bit tampering before `forge-pack extract` writes any file; Phase 18C `forge-pack stage`, Phase 19A `forge pack`, and Phase 27B/28A `forge-pack sbom` / `forge sbom` / `forge pack stage --with-sbom` enforce PolyForm `LICENSE` + `THIRD_PARTY_NOTICES.txt` bundling, deterministic SPDX 2.3 SBOM generation (`165` packages, `516` relationships, `PolyForm-Noncommercial-1.0.0`), and `SHA256SUMS.txt` self-verification; `AppxManifest.xml` generator/validator enforces stack-based XML well-formedness and rejects path traversal, invalid versions/publishers, and raw XML injection; Phase 18B `StaticFilesMiddleware` enforces canonicalized root containment against path-traversal attacks; Phase 28A `frameworks/forge-http` (`cookie.rs`, `chunked.rs`) enforces RFC 6265/6265bis `__Host-`/`__Secure-`/`SameSite=None` security invariants, rejects CRLF cookie injection, and bounds RFC 9112 chunked decoding; Phase 30C-1 (`frameworks/forge-http/src/tls.rs`, `frameworks/forge-web/src/security_headers.rs`) enforces fail-closed `https://`/`wss://` transport rejection without a configured TLS connector plus HSTS + `308` redirect headers; Phase 30B (`frameworks/forge-data/src/pgwire/auth.rs`) implements pure-safe `SCRAM-SHA-256` with constant-time server-signature verification; Phase 30C-2 (`platforms/forge-win32/src/tls.rs`, `platforms/forge-windows/src/tls.rs`) isolates Windows 11 `SChannel` SSPI TLS 1.2/1.3 credentials and contexts behind RAII guards with SNI hostname validation; Phase 31A (`runtime/forge-corelib/src/aes_gcm.rs`, `runtime/forge-metadata/src/deps.rs`) zeroes plaintext output buffers on `AesGcm` authentication tag mismatch with `zeroize` key-schedule cleanup and fails closed on `.deps.json` path-traversal entries (see [docs/RELEASE_READINESS.md](RELEASE_READINESS.md)).
12. **Continuous CI Enforcement of `unsafe` & Workspace Architecture Policy:**
    - `tools/forge-pack/tests/pack_integration.rs::workspace_unsafe_boundary_audit_passes` runs on every `cargo test --workspace --locked` invocation across all **44 crates** (`405` `.rs` files, `303/303` audited `src/` `unsafe` sites) to block any new unapproved `unsafe` code or missing `// SAFETY:` comment; `forge audit --json` additionally verifies PolyForm `LICENSE`, `THIRD_PARTY_NOTICES.txt`, workspace crate licenses, Windows isolation (`forge-win32`), and `runtime/* -> desktop/*` DAG isolation. Pull requests run on ephemeral `windows-latest` runners (`.github/workflows/ci.yml`), while `.github/workflows/security-verify.yml` verifies SBOM/bundle reproducibility and security suites on `main` and weekly schedules.

---

## 5. Production-Readiness Gaps — `NOT VERIFIED / PENDING`

In accordance with FORGE's strict honesty policy, the following production-readiness items are **explicitly NOT VERIFIED / PENDING** and MUST NOT be claimed as complete:

| Item | Status | Details |
|---|---|---|
| **External Third-Party Security Audit** | **`NOT VERIFIED / PENDING`** | No independent external security firm has audited `forge-win32`, `forge-interop`, `forge-jit`, `forge-security`, `forge-auth`, `forge-reflection`, or `forge-threading` yet. |
| **Authenticode Code-Signing & Signed `MakeAppx` MSIX Packaging** | **`NOT VERIFIED / PENDING`** | `tools/forge-pack` generates and verifies deterministic portable ZIP bundles, `SHA256SUMS.txt`, atomic verify-then-extract (`forge-pack extract`), validated `AppxManifest.xml`, and unsigned `MakeAppx.exe` structural packing on Windows 11 SDK `10.0.26100.0`, but **no Authenticode signing certificate, `signtool.exe` signing pipeline, or signed `.msix` release package** has been provisioned or verified yet (see [docs/RELEASE_READINESS.md](RELEASE_READINESS.md)). |
| **Windows ARM64 (`aarch64-pc-windows-msvc`) Support** | **`NOT VERIFIED / PENDING`** | All native JIT codegen (Tier 1 & Tier 2), SEH unwind generation, Win64 P/Invoke dispatch, and CI runs target `x86_64-pc-windows-msvc` exclusively. |
| **Full L3 / L4 `.NET 10 LTS` Compatibility Parity** | **`NOT VERIFIED / PENDING`** | While custom x64 Tier 1 + Tier 2 integer & SSE2 JIT (including Phase 16D `double[]`/`float[]` SSE2 arrays, native `Math.Sqrt`/`Abs`/`Min`/`Max` intrinsics, Tier 2 small-leaf inlining, LICM, strength reduction, Phase 18D/23C packed primitive `ArrayStorage` (`int[]`/`long[]`/`float[]`/`double[]`) + inline bounds-checked fast paths + L1-cached safepoint poll, Phase 21C/23C dominator-scoped CSE, sound inductive BCE across `double[]` & `long[]`, and `BitOperations` x64 `rol`/`ror`/`bsf`/`bsr`, plus Phase 25C guarded `Math.Clamp`, pure-SSE2 `Floor`/`Ceiling`/`Truncate`, `Sign`, and `DivRem`), Phase 27A `.NET 9/10` `OrderedDictionary<K,V>` + `.NET 8–10` `FrozenDictionary<K,V>`/`FrozenSet<T>` + `SearchValues<char>`/`<byte>` + `.NET 6–10` LINQ (`Chunk`, `*By`, `CountBy`, `AggregateBy`, `Index()`, `Order()`, `Take(Range)`), Phase 27C `PeriodicTimer` + W3C `ActivitySource`/`Activity`/`ActivityListener`/`ActivityEvent` + pure-safe RFC 6455 loopback `ClientWebSocket` + `ConcurrentQueue<T>`/`ConcurrentBag<T>`/`BlockingCollection<T>`, Phase 19C multi-assembly sibling `.dll` loading + symbolic `System.Enum` + `StringComparer.OrdinalIgnoreCase`, Phase 20C `System.Xml.Linq` (`XDocument`/`XElement`/`XAttribute`) + `JsonSerializerOptions`/`Utf8JsonWriter` + `PriorityQueue<TElement, TPriority>`, Phase 23A `System.Index`/`Range` + GC-traced `Memory<T>`/`ReadOnlyMemory<T>`/`ArraySegment<T>` + `ArrayPool<T>.Shared` + `System.Collections.Immutable`, Phase 23C `DateOnly`/`TimeOnly`/`DateTimeOffset` + OS-threaded `System.Threading.Tasks.Parallel`, Phase 25A pure-safe PKWARE `ZipArchive`/`ZipArchiveEntry`/`ZipFile` + GC-traced `SortedDictionary<K,V>`/`SortedSet<T>`/`LinkedList<T>` + thread-safe `Lazy<T>`, Phase 25C `System.Numerics` (`Complex`/`Vector2..4`/`Matrix4x4`/`Quaternion`) + pure-safe FIPS `SHA384`/`SHA512`/`HMACSHA384`/`HMACSHA512`/`HashAlgorithmName`/`Rfc2898DeriveBytes.Pbkdf2`/`HKDF`, Phase 15A value types, Phase 15C collections/streams/bounded `Regex`, Phase 16A cancellation/channels, Phase 17B `BigInteger`/`JsonDocument`/Crypto/`GZipStream`, Phase 18A loopback TCP/`Uri`/`FileStream`/`CustomAttribute`, `IEnumerable<T>`/LINQ/`Span<T>`, `System.Text.Json`, `forge-reflection`, loopback `HttpClient`, and multi-threaded `Thread`/`Monitor`/`Interlocked`/`Task.Run`/`Task.WhenAll` subsets are verified, full L3 framework parity (TLS/HTTPS, `ASP.NET Core`/`EF Core`, plus remaining BCL gaps like arbitrary user `ref struct`, custom `IEqualityComparer<T>` LINQ `GroupBy`/`Join`, PLINQ, EH `filter` clauses) and full L4 parity (COM interop, `Reflection.Emit`, EventPipe diagnostics, hardware AVX2/SIMD vector intrinsics, cross-assembly heuristic inlining) remain **`0%` / unimplemented**. |
| **Continuous Coverage-Guided Native Fuzzing (e.g. `cargo-fuzz` / OSS-Fuzz)** | **`NOT VERIFIED / PENDING`** | Current fuzzing consists of deterministic seeded adversarial suites (`adversarial_fuzz_suite.rs` and `phase13_adversarial_runtime.rs`) plus `FORGE_STRESS_SCALE` soak harnesses in CI; continuous coverage-guided `cargo-fuzz` / libFuzzer + ASan on a Linux `x86_64-unknown-linux-gnu` runner is evaluated in [docs/RELIABILITY.md](RELIABILITY.md) and not yet deployed. |
