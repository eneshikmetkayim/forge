# FORGE Tier 0 Interpreter vs Tier 1 Baseline vs Tier 2 Optimizing Windows x64 JIT Benchmark Results

> **Build Profile:** `release` (`cfg!(debug_assertions) == false`, optimized)  
> **Recorded Date:** 2026-12-27  
> **Methodology:** Every kernel is compiled from real `net10.0` C# source via Microsoft's `.NET 10 LTS` SDK (`Release` configuration) into a temporary directory cleaned automatically via RAII. Before any timing begins, `forge-bench` proves exact 3-tier numeric output equality (`Tier 0 == Tier 1 == Tier 2`), confirms `jit_compiled_methods > 0`, verifies live Windows x64 SEH registration via `RtlLookupFunctionEntry`, and confirms strict W^X `PAGE_EXECUTE_READ` page protection via `VirtualQuery` for both Tier 1 and Tier 2 native modules.

## Exact Reproduction Command

```powershell
cargo run --release -p forge-bench -- --warmup 3 --iterations 25 --json
```

For a human-readable Markdown table instead of JSON:

```powershell
cargo run --release -p forge-bench -- --warmup 3 --iterations 25
```

For fast smoke verification (used in CI; verifies 3-tier parity, SEH, W^X, register allocation, code-size reduction, and JSON schema without asserting brittle wall-clock thresholds):

```powershell
cargo run -p forge-bench -- --smoke --json
```

## Measured Environment

| Property | Value |
|---|---|
| **OS** | Microsoft Windows 11 Pro (`10.0.26300`, 64-bit) |
| **CPU** | AMD Ryzen 7 8845HS w/ Radeon 780M Graphics (8 physical cores / 16 logical processors) |
| **Target Triple** | `x86_64-pc-windows-msvc` |
| **Rust Toolchain** | `rustc 1.100.0 (0ef1bc386 2026-11-09)` |
| **Reference `.NET` SDK** | `10.0.405` (`.NET 10 LTS`) |
| **Build Profile** | `release` (`cargo run --release -p forge-bench`) |
| **Warmup / Measured Iterations** | `3` warmup / `25` measured iterations per kernel |

## Verified Release-Mode Results (Tier 0 vs Tier 1 vs Tier 2)

| Kernel | Inputs | Verified Output (T0 == T1 == T2) | Tier 0 Median (µs) | Tier 1 Median (µs) | Tier 2 Median (µs) | Tier 2 P95 (µs) | T2 / T0 Speedup | T2 / T1 Speedup | Code Size (T1 -> T2) | Regs Alloc | IR Opts | W^X & SEH |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|:---:|
| `fib_iter` | `n=90, repeats=400` | `4800324486099460296` | `27379.1` | `129.1` | `28.8` | `39.4` | **950.66x** | **4.48x** | `747 B -> 255 B` (-65.9%) | `14` | `10` | Verified |
| `prime_count` | `limit=4000` | `550` | `29132.0` | `134.1` | `76.6` | `109.6` | **380.31x** | **1.75x** | `682 B -> 323 B` (-52.6%) | `10` | `1` | Verified |
| `gcd_batch` | `count=2000` | `3000` | `54846.3` | `193.0` | `116.0` | `148.1` | **472.81x** | **1.66x** | `861 B -> 400 B` (-53.5%) | `16` | `9` | Verified |
| `sum_loop` | `n=50000` | `3739094312` | `68831.4` | `441.9` | `80.2` | `129.5` | **858.25x** | **5.51x** | `509 B -> 149 B` (-70.7%) | `10` | `10` | Verified |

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
      "tier2_output": 4800324486099460296,
      "verified_equal": true,
      "jit_compiled_methods": 1,
      "unwind_entry_verified": true,
      "wx_execute_read_only": true,
      "tier2_unwind_entry_verified": true,
      "tier2_wx_execute_read_only": true,
      "jit_compile_us": 224.9,
      "tier2_compile_us": 252.6,
      "tier1_code_size_bytes": 747,
      "tier2_code_size_bytes": 255,
      "tier2_registers_allocated": 14,
      "tier2_opt_total": 10,
      "tier0_median_us": 27379.1,
      "tier0_p95_us": 30896.2,
      "tier1_median_us": 129.1,
      "tier1_p95_us": 146.2,
      "tier2_median_us": 28.8,
      "tier2_p95_us": 39.4,
      "speedup_median_x": 212.08,
      "tier2_vs_tier0_speedup_x": 950.66,
      "tier2_vs_tier1_speedup_x": 4.48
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
      "tier2_output": 550,
      "verified_equal": true,
      "jit_compiled_methods": 1,
      "unwind_entry_verified": true,
      "wx_execute_read_only": true,
      "tier2_unwind_entry_verified": true,
      "tier2_wx_execute_read_only": true,
      "jit_compile_us": 155.3,
      "tier2_compile_us": 240.1,
      "tier1_code_size_bytes": 682,
      "tier2_code_size_bytes": 323,
      "tier2_registers_allocated": 10,
      "tier2_opt_total": 1,
      "tier0_median_us": 29132.0,
      "tier0_p95_us": 40606.2,
      "tier1_median_us": 134.1,
      "tier1_p95_us": 196.6,
      "tier2_median_us": 76.6,
      "tier2_p95_us": 109.6,
      "speedup_median_x": 217.24,
      "tier2_vs_tier0_speedup_x": 380.31,
      "tier2_vs_tier1_speedup_x": 1.75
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
      "tier2_output": 3000,
      "verified_equal": true,
      "jit_compiled_methods": 2,
      "unwind_entry_verified": true,
      "wx_execute_read_only": true,
      "tier2_unwind_entry_verified": true,
      "tier2_wx_execute_read_only": true,
      "jit_compile_us": 179.4,
      "tier2_compile_us": 311.6,
      "tier1_code_size_bytes": 861,
      "tier2_code_size_bytes": 400,
      "tier2_registers_allocated": 16,
      "tier2_opt_total": 9,
      "tier0_median_us": 54846.3,
      "tier0_p95_us": 63532.0,
      "tier1_median_us": 193.0,
      "tier1_p95_us": 210.8,
      "tier2_median_us": 116.0,
      "tier2_p95_us": 148.1,
      "speedup_median_x": 284.18,
      "tier2_vs_tier0_speedup_x": 472.81,
      "tier2_vs_tier1_speedup_x": 1.66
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
      "tier2_output": 3739094312,
      "verified_equal": true,
      "jit_compiled_methods": 1,
      "unwind_entry_verified": true,
      "wx_execute_read_only": true,
      "tier2_unwind_entry_verified": true,
      "tier2_wx_execute_read_only": true,
      "jit_compile_us": 116.9,
      "tier2_compile_us": 166.5,
      "tier1_code_size_bytes": 509,
      "tier2_code_size_bytes": 149,
      "tier2_registers_allocated": 10,
      "tier2_opt_total": 10,
      "tier0_median_us": 68831.4,
      "tier0_p95_us": 72650.8,
      "tier1_median_us": 441.9,
      "tier1_p95_us": 533.5,
      "tier2_median_us": 80.2,
      "tier2_p95_us": 129.5,
      "speedup_median_x": 155.76,
      "tier2_vs_tier0_speedup_x": 858.25,
      "tier2_vs_tier1_speedup_x": 5.51
    }
  ]
}
```

## Notes on Honest Interpretation

- These numbers measure **steady-state execution** of FORGE's Tier 0 reference CIL interpreter (`forge-interpreter`), Tier 1 baseline custom Windows x64 JIT (`OptLevel::Tier1Baseline`), and Tier 2 optimizing custom Windows x64 JIT (`OptLevel::Tier2Optimizing`: multi-pass `forge-ir` SSA optimizer + linear-scan & loop-weighted register allocation + direct register-to-register x64 codegen, zero Cranelift) on pure integer compute and recursive call workloads.
- One-time compilation + W^X sealing + `RtlAddFunctionTable` SEH registration latency is measured and reported separately (`jit_compile_us`: `116.9 µs`–`224.9 µs` for Tier 1; `tier2_compile_us`: `166.5 µs`–`311.6 µs` for Tier 2).
- Tier 2 shrinks emitted x86-64 machine code by **52.6%–70.7%** across the four kernels by eliminating stack-slot round-trips, folding constants/immediates, coalescing local reads, and keeping hot loop variables in Windows x64 non-volatile registers (`RBX`, `R12`–`R15`, `RSI`, `RDI`).
- These measurements do **not** claim parity with `.NET 10` RyuJIT inlining, loop-invariant code motion, or AVX2/SIMD vectorization.
