# Runtime Reliability, Stress Testing & Fuzzing Evaluation — FORGE

> **Phase:** Phase 13 / `P13-04` (Runtime Reliability, Concurrency & Memory-Safety Stress Testing + Coverage-Guided Fuzzing Evaluation)  
> **Verification Host:** Windows 11 Pro x64 (`x86_64-pc-windows-msvc`), `rustc 1.100.0 (0ef1bc386 2026-11-09)`, `LLVM 23.1.5`, `.NET 10 LTS` (`10.0.405`)  
> **Safety Boundary Invariant:** `41 / 44` workspace crates strictly enforce `#![forbid(unsafe_code)]`; audited `unsafe` remains restricted exclusively to `crates/forge-interop`, `platforms/forge-win32`, and `runtime/forge-jit` (`workspace_unsafe_boundary_audit_passes` verified green).

---

## 1. Overview

FORGE separates its Rust-native execution plane (`crates/`, `platforms/`, `frameworks/`, `desktop/`) from its managed `ForgeCLR` execution plane (`runtime/`). To harden runtime reliability without violating strict memory-safety or compatibility honesty rules, Phase 13 (`P13-04`) expands adversarial, concurrency, JIT/GC/EH, and C ABI boundary verification across three layers:

1. **Deterministic Adversarial Runtime & Compiler Verification** (`runtime/forge-clr/tests/phase13_adversarial_runtime.rs`, plus existing Phase 11A `tests/differential/tests/adversarial_fuzz_suite.rs`): exercises malformed PE/CLI/metadata/EH tables, adversarial CIL verification & GC-reference type-confusion forgery attempts, malformed `IrFunction`/`IrModule` graphs, and a seeded `xorshift64` full-pipeline corpus across PE → Metadata → `TypeTable` → CIL → IR → Optimizer → Tier 1 & Tier 2 x64 JIT → `ForgeClrRuntime`.
2. **Repeatable Concurrency, GC, JIT, W^X, SEH & FFI Stress Testing** (`runtime/forge-clr/tests/phase13_reliability_stress.rs` and `crates/forge-interop/tests/phase13_ffi_stress.rs`): exercises real multi-threaded OS `Thread` + `Task.Run` contention, `Monitor`/`lock` + `Interlocked` atomicity under tight GC collection waves, fault-inside-`lock` `finally` unwinding, nested Tier 1 & Tier 2 JIT shadow-stack GC + generational write barriers + EH unwinding, Windows `PAGE_EXECUTE_READ` (W^X) & `RtlLookupFunctionEntry` SEH zero-leak lifecycles, and multi-threaded `forge-interop` generational handle ABA/UAF/double-free + `PanicTrapped` boundaries.
3. **Empirical Coverage-Guided Fuzzing Evaluation** (Section 5 below): records exact toolchain probes on this Windows 11 `x86_64-pc-windows-msvc` host, explains why `cargo-fuzz` / libFuzzer is not natively viable on the pinned stable MSVC toolchain, and catalogs the exact OS-independent candidate fuzz targets for a Linux `x86_64-unknown-linux-gnu` CI runner or WSL2 container.

---

## 2. Inventory of Adversarial & Reliability Stress Suites

### 2.1 Dedicated Adversarial & Stress Test Suites

| Suite File | Crate | `#![forbid(unsafe_code)]` | Deterministic Seed(s) / Cases (`FORGE_STRESS_SCALE=1`) | Coverage Scope |
|---|---|---:|---|---|
| [`tests/differential/tests/adversarial_fuzz_suite.rs`](../tests/differential/tests/adversarial_fuzz_suite.rs) | `forge-differential` | Yes | 4 fixed `xorshift64` seeds (`0xFA11_A001_2026_0001`..`0004`), **`2,400` mutated cases** (`600` PE/CLI/BSJB + `600` metadata/heaps/sigs/bodies + `600` CIL decode/switch + `600` runtime execution) + targeted infinite-loop, unbounded-recursion, `u32::MAX` switch, deep-signature, and BSJB stream bombs | Parser & Tier 0 runtime panic/hang/OOM resistance |
| [`runtime/forge-clr/tests/phase13_adversarial_runtime.rs`](../runtime/forge-clr/tests/phase13_adversarial_runtime.rs) | `forge-clr` | Yes | 2 fixed `xorshift64` seeds (`0xE4_1304_2026_0001`, `0xFA13_0404_2026_1304`): `7` malformed Fat/Small EH binary blobs, `5` adversarial `ResolvedClause` topologies across `16` frames, `48 × scale` mutated real `.NET 10` EH tables, `23` adversarial CIL verification/type-confusion cases, `7` malformed `IrFunction` + `1` cross-function `IrModule` call type-confusion graph, and **`160 × scale`** full-pipeline PE→IR→Opt→Tier 1/2 JIT→TieredRuntime corpus cases | EH parser & dispatcher, CIL verifier, IR validator/optimizer, Tier 1 & Tier 2 JIT compiler, tiered runtime |
| [`runtime/forge-clr/tests/phase13_reliability_stress.rs`](../runtime/forge-clr/tests/phase13_reliability_stress.rs) | `forge-clr` | Yes | Scalable via `FORGE_STRESS_SCALE` (`1..=50`): `2 × scale` rounds of 3-wave `4 Thread + 4 Task.Run` contention with GC `threshold=12`; `3 × scale` rounds of concurrent `Task.Run` & `Thread` uncaught throws inside `lock (Gate)`; `2 × scale` rounds × 2 JIT tiers (`Tier1Baseline` + `Tier2Optimizing`) of nested shadow-stack GC (`threshold=8`), write barriers, and `12` managed EH unwinds per round; `24 × scale` W^X + Windows SEH compile/verify/invoke/drop/verify-unregistered cycles | Multi-threaded synchronization, GC waves, worker EH teardown, JIT-GC shadow stacks, write barriers, strict W^X, zero SEH table leaks |
| [`crates/forge-interop/tests/phase13_ffi_stress.rs`](../crates/forge-interop/tests/phase13_ffi_stress.rs) | `forge-interop` | Allowlisted (`tests/` FFI callers) | Seeded `xorshift64` (`0xFF10_0001 + tid*97`), scalable via `FORGE_STRESS_SCALE`: `6` threads × `300 × scale` generational `HandleTable` alloc/mutate/free/UAF/double-free/ABA probes; `4` threads × `150 × scale` `extern "C"` `FfiStringStore` UTF-8/UTF-16/invalid-encoding/`BufferTooSmall`/owned-buffer/ABA cycles; `4` threads × `40 × scale` concurrent `extern "C"` `PanicTrapped` zero-unwind tests | Generational handle ABA/UAF/double-free safety, C ABI string/buffer ownership, zero-unwind panic trapping |

### 2.2 Supporting Crate-Level Unit & Boundary Suites

Existing unit/integration tests across the core runtime and interop crates complement the dedicated suites above (all run on every `cargo test --workspace`):

- `runtime/forge-pe` (`3` unit tests): byte-by-byte PE truncation fuzzing and malformed PE32/PE32+ rejection.
- `runtime/forge-metadata` (`17` unit tests): byte-by-byte `BSJB` truncation, malformed Fat/Small EH headers, deep signature nesting, unknown table bits.
- `runtime/forge-cil` (`10` unit tests): truncated opcodes, invalid `0xFE` prefixes, malformed `switch` jump tables.
- `runtime/forge-ir` (`11` unit tests): SSA/CFG lowering, GC safepoint metadata, Tier 2 optimizer invariants, and IR validation.
- `runtime/forge-jit` (`15` unit tests): Tier 1 & Tier 2 codegen, shadow root stack preservation, W^X sealing, Windows SEH `RtlLookupFunctionEntry` verification.
- `runtime/forge-eh` (`7` unit tests): two-pass EH `Catch`/`Finally`/`Fault` planning, nested unwinds, and unhandled worker handler collection.
- `runtime/forge-gc` (`9` unit tests): non-moving generational mark-sweep collection, remembered-set write barriers, promotion, and root pinning.
- `runtime/forge-threading` (`7` unit tests): re-entrant & cross-thread `MonitorTable` locking, `Wait`/`Pulse`/`PulseAll`, and atomic `Interlocked` operations.
- `crates/forge-interop` (`16` tests total, including `3` in `phase13_ffi_stress.rs`): null/alignment/UTF-8/UTF-16/capacity/stale-handle checks and Win64 P/Invoke marshaling.
- `tools/forge-pack` (`11` unit/integration tests): includes `workspace_unsafe_boundary_audit_passes` enforcing `#![forbid(unsafe_code)]` on `41 / 44` crates and `// SAFETY:` documentation on all audited `unsafe` sites.

---

## 3. Running Default & Scaled Soak Workloads (`FORGE_STRESS_SCALE`)

By default (`FORGE_STRESS_SCALE=1` when unset), all Phase 13 adversarial and stress tests complete in under `6 seconds` in Debug mode inside `cargo test --workspace`.

For deeper Release soak testing, set `FORGE_STRESS_SCALE` (`1..=50`, clamped safely):

```powershell
# Default CI gate (scale = 1, Debug)
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo test --workspace --doc

# Scaled Release soak run (scale = 5)
$env:FORGE_STRESS_SCALE = '5'
cargo test --release -p forge-clr --test phase13_reliability_stress --test phase13_adversarial_runtime
cargo test --release -p forge-interop --test phase13_ffi_stress
```

### Verified Empirical Results (`2026-12-27`)

| Verification Run | Mode / Scale | Result | Observed Runtime / Details |
|---|---|---|---|
| `cargo fmt --all -- --check` | Workspace | **PASS (`0`)** | `0` formatting diffs |
| `cargo clippy --workspace --all-targets -- -D warnings` | Workspace | **PASS (`0`)** | `0` warnings, `0` errors across all 44 crates |
| `cargo test --workspace` | Debug / `scale=1` | **PASS (`0`)** | **`448` passed** (`396` unit/integration across `71` targets + `52` doc tests across `40` targets), `0` failed, `0` ignored |
| `cargo test --workspace --doc` | Debug | **PASS (`0`)** | **`52` passed** across `40` doc-test targets, `0` failed, `0` ignored |
| `phase13_adversarial_runtime` | Release / `scale=5` | **PASS (`0`)** | `3` passed (`240` mutated EH cases + `800` full-pipeline PE/IR/JIT/TieredRuntime corpus cases + CIL/IR verifier suite) in **`5.39s`** |
| `phase13_reliability_stress` | Release / `scale=5` | **PASS (`0`)** | `4` passed (`10` concurrency+GC wave rounds, `15` fault-inside-lock rounds, `20` Tier 1/2 JIT+GC+EH rounds, `120` W^X + Windows SEH lifecycle cycles) in **`3.39s`** |
| `phase13_ffi_stress` | Release / `scale=5` | **PASS (`0`)** | `3` passed (`9,000` concurrent `HandleTable` ops + `3,000` `extern "C"` store ops + `800` concurrent `PanicTrapped` calls, `0` leaks, `0` unwinds) in **`0.02s`** |

---

## 4. Reliability & Security Bugs Discovered and Fixed in P13-04

### 4.1 Worker Thread / `Task.Run` Uncaught Exception Bypassed `finally` (`Monitor.Exit` Deadlock)

- **Root Cause:** When a background `Task.Run` or `System.Threading.Thread` worker threw an exception that had no matching `catch` block inside the worker's call stack, `StepExec::dispatch_exception` in `runtime/forge-interpreter/src/engine.rs` returned `Err(ForgeError::runtime(560, ...))` immediately without executing enclosing `Finally` or `Fault` clauses. Because Roslyn compiles C# `lock (gate) { ... }` to `Monitor.Enter(gate, ref taken); try { ... } finally { if (taken) Monitor.Exit(gate); }`, any uncaught exception inside `lock (gate)` on a worker thread permanently abandoned `gate` in `MonitorTable`, deadlocking all other threads and `Main`.
- **Fix:**
  - Added `ExceptionDispatcher::collect_unhandled_handlers` and `ExceptionDispatcher::active_handler_contains_catch` in [`runtime/forge-eh/src/dispatcher.rs`](../runtime/forge-eh/src/dispatcher.rs).
  - Introduced `ActiveUnwind::{Handled, Terminal}` in [`runtime/forge-interpreter/src/engine.rs`](../runtime/forge-interpreter/src/engine.rs) so uncaught exceptions on worker threads (`thread_id != ManagedThreadId::MAIN`) unwind through all enclosing `Finally` and `Fault` handlers in innermost-to-outermost Pass-2 order—while keeping `exception_ref` rooted across GC safepoints—before faulting the `Task` or propagating to `Thread.Join()`.
- **Regression Proof:** `stress_02_task_run_and_thread_fault_inside_lock_runs_finally_without_deadlock` in [`runtime/forge-clr/tests/phase13_reliability_stress.rs`](../runtime/forge-clr/tests/phase13_reliability_stress.rs).

### 4.2 CIL-to-IR Lowering & IR Validator Allowed GC-Reference Type Confusion

- **Root Cause:** Adversarial CIL and hand-crafted IR testing revealed two verification gaps that could allow forged or leaked GC references to reach the x64 JIT compiler:
  1. In [`runtime/forge-ir/src/lower.rs`](../runtime/forge-ir/src/lower.rs), `simulate_type_step` verified operand equality (`check_ty_eq`) for arithmetic/bitwise/unary ops, shifts, conversions (`conv.i1..u8`), and ordered comparisons/branches (`cgt`, `clt`, `clt.un`, `bgt`, `blt`, etc.), but did not reject `IrType::GC_REF` operands on integer-only instructions (only `ceq`/`cgt.un` and `beq`/`bne.un` are ECMA-335 verifiable on object references).
  2. In [`runtime/forge-ir/src/ir.rs`](../runtime/forge-ir/src/ir.rs), `IrFunction::validate` and `IrModule::validate` checked value/slot index bounds but did not enforce `is_gc_ref()` invariants on `ConstI32`/`ConstI64`, `LoadArg`/`StoreArg`, `LoadLocal`/`StoreLocal`, arithmetic/shift/unary/conversion/comparison ops, `AllocArrayI32` lengths, array/field receivers & payloads, or cross-function `IrInst::Call` argument types.
- **Fix:** Added `check_integer_ty` and GC-reference ordered-comparison/branch checks in [`runtime/forge-ir/src/lower.rs`](../runtime/forge-ir/src/lower.rs) (`ForgeError::cil(739, ...)`), and comprehensive per-instruction + cross-function call type validation in [`runtime/forge-ir/src/ir.rs`](../runtime/forge-ir/src/ir.rs) (`ForgeError::runtime(701/704/705/711, ...)`), while preserving valid Roslyn `obj != null` (`cgt.un`) patterns.
- **Regression Proof:** `adversarial_cil_verification_type_confusion_and_malformed_ir_rejected_cleanly` in [`runtime/forge-clr/tests/phase13_adversarial_runtime.rs`](../runtime/forge-clr/tests/phase13_adversarial_runtime.rs).

---

## 5. Empirical Evaluation: Coverage-Guided Fuzzing (`cargo-fuzz` / libFuzzer) on Windows 11 MSVC

### 5.1 Direct Host Toolchain Probes (`2026-12-27`)

The following commands were executed directly on this Windows 11 `x86_64-pc-windows-msvc` host:

| Probe Command | Observed Result |
|---|---|
| `rustc -Vv` | `rustc 1.100.0 (0ef1bc386 2026-11-09)`, host `x86_64-pc-windows-msvc`, `LLVM version: 23.1.5` |
| `cargo --version` | `cargo 1.100.0 (3acc79c0c 2026-11-05)` |
| `rustup toolchain list` | `stable-x86_64-pc-windows-msvc (default)`, `1.98.1-x86_64-pc-windows-msvc`, `1.100.0-x86_64-pc-windows-msvc (active)` — **no `nightly` toolchain installed** |
| `cargo fuzz --version` | `error: no such command: 'fuzz'` (`cargo-fuzz` not installed; confirmed via `cargo --list`) |
| `rustc -Z help` | `error: the option 'Z' is only accepted on the nightly compiler` |
| `Get-ChildItem "$sysroot\lib\rustlib\x86_64-pc-windows-msvc\lib" -Filter "*san*"` & `"*fuzz*"` | **Empty (`0` sanitizer or libFuzzer runtime libraries shipped in the MSVC Rust sysroot)** |
| `rustc -C help \| Select-String "instrument-coverage\|sanitizer"` | `-C instrument-coverage` available (LLVM source-based coverage); no stable sanitizer or SanitizerCoverage pass flags |
| `Get-Command clang, clang-cl, lld-link, llvm-cov, cl` | **None on default PATH** (MSVC linker invoked internally by `cargo`) |
| `wsl --list --quiet` | Only `docker-desktop` present (no Linux developer distro installed) |

### 5.2 Honest Feasibility Assessment on `x86_64-pc-windows-msvc`

Running `cargo-fuzz` (`libfuzzer-sys`) natively on this Windows 11 `x86_64-pc-windows-msvc` host is **currently blocked by three structural requirements**:

1. **Nightly Rust Compiler Requirement:** `cargo-fuzz` relies unconditionally on unstable `-Z` / LLVM pass flags (`-C passes=sancov-module`, `-C llvm-args=-sanitizer-coverage-...`, and `-Z sanitizer=address`), which stable `rustc 1.100.0` rejects.
2. **MSVC Sanitizer & libFuzzer C++ Runtime Limitations:** `libfuzzer-sys` compiles LLVM's C++ libFuzzer runtime using `cc`/`clang-cl`/`cl.exe` and links against SanitizerCoverage/ASan runtimes. Unlike `x86_64-unknown-linux-gnu`, Rust's `x86_64-pc-windows-msvc` sysroot ships **zero** sanitizer/libFuzzer runtime archives, MSVC CRT mismatch and ASan/libFuzzer linkage on Windows remain fragile/experimental, and libFuzzer `fork` mode is unsupported on Windows.
3. **Current CI Runner Constraint:** FORGE's CI workflow runs on the self-hosted Windows 11 runner (`[self-hosted, windows, X64]`, `forge-win11-local`) with stable `rustc 1.100.0`.

### 5.3 Recommended Two-Tier Fuzzing Architecture (Zero Compromises)

Crucially, FORGE's 6-layer crate graph isolates `windows-rs` exclusively inside `platforms/forge-win32`. That means **all 5 highest-risk parser/verifier/C ABI fuzz targets are 100% portable, OS-independent Rust** and can run native `cargo-fuzz` + libFuzzer + ASan/UBSan on a standard Linux `x86_64-unknown-linux-gnu` CI job (or WSL2 Ubuntu / Docker Linux container) without touching Windows-specific crates:

| Priority | Candidate Fuzz Target Crate | Entry Points to Fuzz | OS-Independent (Linux `cargo-fuzz` Ready)? | Primary Risk Class |
|---:|---|---|---:|---|
| 1 | `runtime/forge-pe` | `PeImage::parse`, `CliHeader::parse`, `MetadataRoot::parse`, `rva_to_offset`, `slice_rva` | **Yes** (`#![forbid(unsafe_code)]`) | Integer overflow, bounds panics, RVA aliasing on untrusted PE32/PE32+ binaries |
| 2 | `runtime/forge-metadata` | `Metadata::parse`, `MethodBody::parse`, `read_compressed_uint`, `{Method,LocalVar,Field,TypeSpec,MethodSpec}Sig::parse` | **Yes** (`#![forbid(unsafe_code)]`) | Malformed `#~` tables, EH section chaining, exponential/recursive signature bombs |
| 3 | `runtime/forge-cil` | `CilDecoder::decode_all`, `branch_target`, `switch_targets` | **Yes** (`#![forbid(unsafe_code)]`) | Opcode stream truncation, `0xFE` prefixes, `switch` jump-table integer overflow |
| 4 | `runtime/forge-ir` | `lower_cil_instructions`, `IrFunction::validate`, `IrModule::validate`, `optimize_module` | **Yes** (`#![forbid(unsafe_code)]`) | CFG merge panics, verifier bypasses, GC-ref type confusion, optimizer loops |
| 5 | `crates/forge-interop` | `HandleTable`, `FfiStringStore`, `forge_interop_store_*` C ABI exports (pure-Rust C ABI layer, excluding Win64 `pinvoke.rs`) | **Yes** (audited `unsafe` C ABI) | Slice/pointer validation, UTF-8/UTF-16 decoding, ABA/UAF/double-free, ASan memory-safety checks |
| 6 | `runtime/forge-jit` & `runtime/forge-clr` | End-to-end Tier 1/2 x64 emission, `VirtualAlloc`/`VirtualProtect` W^X, `RtlAddFunctionTable` SEH, tiered execution | **Windows-only** (`x86_64-pc-windows-msvc`) | Best covered via FORGE's Windows-native seeded `xorshift64` harnesses (`FORGE_STRESS_SCALE`) and optional `proptest` structure-aware generators |

### 5.4 Honest Deployment Status

- **Verified & Active in CI Today:** `2,400+` deterministic seeded Phase 11A adversarial cases (`adversarial_fuzz_suite.rs`) + Phase 13 deterministic adversarial EH/CIL/IR/JIT/tiered-runtime suite (`phase13_adversarial_runtime.rs`) + repeatable concurrency, JIT/GC/W^X/SEH, and `forge-interop` C ABI stress suites (`phase13_reliability_stress.rs`, `phase13_ffi_stress.rs`), scalable on demand via `FORGE_STRESS_SCALE`.
- **NOT VERIFIED / PENDING:** Continuous nightly coverage-guided fuzzing (`cargo-fuzz` / libFuzzer + ASan on a Linux `x86_64-unknown-linux-gnu` runner or OSS-Fuzz) is **not yet deployed** and remains explicitly tracked as pending in [`docs/SECURITY_AUDIT.md`](SECURITY_AUDIT.md).
