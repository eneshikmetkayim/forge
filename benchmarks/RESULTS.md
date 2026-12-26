# FORGE Tier 0 Interpreter vs Tier 1 Custom Windows x64 JIT Benchmark Results

> **Build Profile:** `release` (`cfg!(debug_assertions) == false`, optimized)  
> **Recorded Date:** 2026-12-26  
> **Methodology:** Every kernel is compiled from real `net10.0` C# source via Microsoft's `.NET 10 LTS` SDK (`Release` configuration) into a temporary directory cleaned automatically via RAII. Before any timing begins, `forge-bench` proves exact numeric output equality (`Tier 0 == Tier 1`), confirms `jit_compiled_methods > 0`, verifies live Windows x64 SEH registration via `RtlLookupFunctionEntry`, and confirms strict W^X `PAGE_EXECUTE_READ` page protection via `VirtualQuery`.

## Exact Reproduction Command

```powershell
cargo run --release -p forge-bench -- --warmup 3 --iterations 25 --json
```

For a human-readable Markdown table instead of JSON:

```powershell
cargo run --release -p forge-bench -- --warmup 3 --iterations 25
```

For fast smoke verification (used in CI; verifies parity, SEH, W^X, and JSON schema without asserting brittle wall-clock thresholds):

```powershell
cargo run -p forge-bench -- --smoke --json
```

## Measured Environment

| Property | Value |
|---|---|
| **OS** | Microsoft Windows 11 Pro (`10.0.26300`, 64-bit) |
| **CPU** | AMD Ryzen 7 8845HS w/ Radeon 780M Graphics (8 physical cores / 16 logical processors) |
| **Target Triple** | `x86_64-pc-windows-msvc` |
| **Rust Toolchain** | `rustc 1.100.0 (0ef1bc386 2026-11-09)` / `cargo 1.100.0 (3acc79c0c 2026-11-05)` |
| **Reference `.NET` SDK** | `10.0.405` (`.NET 10 LTS`) |
| **Build Profile** | `release` (`cargo run --release -p forge-bench`) |
| **Warmup / Measured Iterations** | `3` warmup / `25` measured iterations per kernel |

## Verified Release-Mode Results

| Kernel | Description | Inputs | Verified Output (Tier 0 == Tier 1) | JIT Methods | JIT Compile (µs) | Tier 0 Median (µs) | Tier 0 P95 (µs) | Tier 1 Median (µs) | Tier 1 P95 (µs) | Speedup (Median) | W^X & SEH |
|---|---|---|---:|---:|---:|---:|---:|---:|---:|---:|:---:|
| `fib_iter` | Iterative 64-bit Fibonacci loop (arithmetic + branches) | `n=90, repeats=400` | `4800324486099460296` | `1` | `212.6` | `21991.8` | `24123.7` | `108.5` | `179.2` | **202.69x** | Verified |
| `prime_count` | Trial-division prime counter up to `N` (nested loops + `rem`) | `limit=4000` | `550` | `1` | `221.3` | `23945.7` | `26469.8` | `145.3` | `239.9` | **164.80x** | Verified |
| `gcd_batch` | Repeated recursive Euclidean GCD calls (Win64 call ABI) | `count=2000` | `3000` | `2` | `139.9` | `44705.5` | `49168.1` | `199.8` | `213.0` | **223.75x** | Verified |
| `sum_loop` | Tight `i64` arithmetic accumulation loop | `n=50000` | `3739094312` | `1` | `100.9` | `61355.9` | `65886.4` | `282.3` | `462.9` | **217.34x** | Verified |

## Exact Raw JSON Output Captured

```json
{
  "build_profile": "release",
  "smoke_mode": false,
  "warmup_iterations": 3,
  "measured_iterations": 25,
  "environment": {
    "target_triple": "x86_64-pc-windows-msvc",
    "os": "windows",
    "arch": "x86_64",
    "cpu_logical_cores": 16,
    "rustc_version": "rustc 1.100.0 (0ef1bc386 2026-11-09)",
    "dotnet_version": "10.0.405"
  },
  "kernels": [
    {
      "name": "fib_iter",
      "description": "Iterative 64-bit Fibonacci loop (integer arithmetic + branches)",
      "input_summary": "n=90, repeats=400",
      "build_profile": "release",
      "warmup": 3,
      "iterations": 25,
      "tier0_output": 4800324486099460296,
      "tier1_output": 4800324486099460296,
      "verified_equal": true,
      "jit_compiled_methods": 1,
      "unwind_entry_verified": true,
      "wx_execute_read_only": true,
      "jit_compile_us": 212.6,
      "tier0_median_us": 21991.8,
      "tier0_p95_us": 24123.7,
      "tier1_median_us": 108.5,
      "tier1_p95_us": 179.2,
      "speedup_median_x": 202.69
    },
    {
      "name": "prime_count",
      "description": "Trial-division prime counter up to N (nested loops + rem)",
      "input_summary": "limit=4000",
      "build_profile": "release",
      "warmup": 3,
      "iterations": 25,
      "tier0_output": 550,
      "tier1_output": 550,
      "verified_equal": true,
      "jit_compiled_methods": 1,
      "unwind_entry_verified": true,
      "wx_execute_read_only": true,
      "jit_compile_us": 221.3,
      "tier0_median_us": 23945.7,
      "tier0_p95_us": 26469.8,
      "tier1_median_us": 145.3,
      "tier1_p95_us": 239.9,
      "speedup_median_x": 164.8
    },
    {
      "name": "gcd_batch",
      "description": "Repeated recursive Euclidean GCD calls (Win64 call ABI)",
      "input_summary": "count=2000",
      "build_profile": "release",
      "warmup": 3,
      "iterations": 25,
      "tier0_output": 3000,
      "tier1_output": 3000,
      "verified_equal": true,
      "jit_compiled_methods": 2,
      "unwind_entry_verified": true,
      "wx_execute_read_only": true,
      "jit_compile_us": 139.9,
      "tier0_median_us": 44705.5,
      "tier0_p95_us": 49168.1,
      "tier1_median_us": 199.8,
      "tier1_p95_us": 213.0,
      "speedup_median_x": 223.75
    },
    {
      "name": "sum_loop",
      "description": "Tight i64 arithmetic accumulation loop",
      "input_summary": "n=50000",
      "build_profile": "release",
      "warmup": 3,
      "iterations": 25,
      "tier0_output": 3739094312,
      "tier1_output": 3739094312,
      "verified_equal": true,
      "jit_compiled_methods": 1,
      "unwind_entry_verified": true,
      "wx_execute_read_only": true,
      "jit_compile_us": 100.9,
      "tier0_median_us": 61355.9,
      "tier0_p95_us": 65886.4,
      "tier1_median_us": 282.3,
      "tier1_p95_us": 462.9,
      "speedup_median_x": 217.34
    }
  ]
}
```

## Notes on Honest Interpretation

- These numbers measure **steady-state execution** of FORGE's Tier 0 reference CIL interpreter (`forge-interpreter`, with cached decoded method bodies) against FORGE's Tier 1 custom Windows x64 baseline JIT (`forge-jit`, ADR-005, zero Cranelift) on pure integer compute and recursive call workloads.
- One-time Tier 1 JIT compilation + W^X sealing + `RtlAddFunctionTable` SEH registration latency is measured and reported separately in `jit_compile_us` (`100.9 µs`–`221.3 µs` across the four kernels).
- These measurements do **not** claim parity with `.NET 10` RyuJIT Tier 2 optimizing codegen; Tier 2 register allocation, inlining, and SIMD remain future Phase 12 work.
