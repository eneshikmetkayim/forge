# FORGE Tier 0 Interpreter vs Tier 1 Baseline vs Tier 2 Optimizing Windows x64 JIT Benchmark Results

> **Latest Independent Reproduction:** Phase 13 / `P13-02` (`2026-12-27`, `origin/main` commit `e50d6d808121fc9e0087c9f2e5ce43aa7fedc446`)  
> **Build Profile:** `release` (`cfg!(debug_assertions) == false`, optimized)  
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
cargo run --release -p forge-bench -- --smoke --json
```

## Phase 13 (`P13-02`) Independent Release Reproduction

### Measured Environment

| Property | Value |
|---|---|
| **Verified `main` Commit SHA** | `e50d6d808121fc9e0087c9f2e5ce43aa7fedc446` |
| **Recorded Date** | `2026-12-27` |
| **OS** | Microsoft Windows 11 Pro (`Microsoft Windows NT 10.0.26300.0`, Build `26300`, 64-bit) |
| **CPU** | AMD Ryzen 7 8845HS w/ Radeon 780M Graphics (8 physical cores / 16 logical processors, 3801 MHz max clock) |
| **Target Triple** | `x86_64-pc-windows-msvc` |
| **Rust Toolchain** | `rustc 1.100.0 (0ef1bc386 2026-11-09)` / `cargo 1.100.0 (3acc79c0c 2026-11-05)` |
| **Reference `.NET` SDK / Runtime** | `10.0.405` / `Microsoft.NETCore.App 10.0.16` (`.NET 10 LTS`) |
| **Exact Command** | `cargo run --release -p forge-bench -- --warmup 3 --iterations 25 --json` |
| **Build Profile** | `release` (`cfg!(debug_assertions) == false`) |
| **Warmup / Measured Iterations** | `3` warmup / `25` measured iterations per kernel (`--smoke --json` also verified with exit `0`) |

### Freshly Reproduced Release-Mode Results (Tier 0 vs Tier 1 vs Tier 2)

| Kernel | Inputs | Verified Output (T0 == T1 == T2) | Tier 0 Median (µs) | Tier 1 Median (µs) | Tier 2 Median (µs) | Tier 2 P95 (µs) | T1 / T0 Speedup | T2 / T0 Speedup | T2 / T1 Speedup | Compile Time (T1 / T2 µs) | Code Size (T1 -> T2) | Regs Alloc | IR Opts | W^X & SEH |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|:---:|
| `fib_iter` | `n=90, repeats=400` | `4800324486099460296` | `31857.7` | `166.9` | `38.3` | `39.3` | **190.88x** | **831.79x** | **4.36x** | `265.4 / 387.4` | `747 B -> 255 B` (-65.9%) | `14` | `10` | Verified |
| `prime_count` | `limit=4000` | `550` | `35014.1` | `183.9` | `83.3` | `102.6` | **190.40x** | **420.34x** | **2.21x** | `113.4 / 142.6` | `682 B -> 323 B` (-52.6%) | `10` | `1` | Verified |
| `gcd_batch` | `count=2000` | `3000` | `56375.4` | `145.6` | `114.0` | `730.3` | **387.19x** | **494.52x** | **1.28x** | `171.4 / 270.0` | `861 B -> 400 B` (-53.5%) | `16` | `9` | Verified |
| `sum_loop` | `n=50000` | `3739094312` | `87581.4` | `338.1` | `100.0` | `110.7` | **259.04x** | **875.81x** | **3.38x** | `104.2 / 128.2` | `509 B -> 149 B` (-70.7%) | `10` | `10` | Verified |

### Exact Raw JSON Output Captured (Phase 13 / `P13-02`, `e50d6d808121fc9e0087c9f2e5ce43aa7fedc446`)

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
      "jit_compile_us": 265.4,
      "tier2_compile_us": 387.4,
      "tier1_code_size_bytes": 747,
      "tier2_code_size_bytes": 255,
      "tier2_registers_allocated": 14,
      "tier2_opt_total": 10,
      "tier0_median_us": 31857.7,
      "tier0_p95_us": 38458.4,
      "tier1_median_us": 166.9,
      "tier1_p95_us": 195.4,
      "tier2_median_us": 38.3,
      "tier2_p95_us": 39.3,
      "speedup_median_x": 190.88,
      "tier2_vs_tier0_speedup_x": 831.79,
      "tier2_vs_tier1_speedup_x": 4.36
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
      "jit_compile_us": 113.4,
      "tier2_compile_us": 142.6,
      "tier1_code_size_bytes": 682,
      "tier2_code_size_bytes": 323,
      "tier2_registers_allocated": 10,
      "tier2_opt_total": 1,
      "tier0_median_us": 35014.1,
      "tier0_p95_us": 39345.9,
      "tier1_median_us": 183.9,
      "tier1_p95_us": 207.0,
      "tier2_median_us": 83.3,
      "tier2_p95_us": 102.6,
      "speedup_median_x": 190.4,
      "tier2_vs_tier0_speedup_x": 420.34,
      "tier2_vs_tier1_speedup_x": 2.21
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
      "jit_compile_us": 171.4,
      "tier2_compile_us": 270.0,
      "tier1_code_size_bytes": 861,
      "tier2_code_size_bytes": 400,
      "tier2_registers_allocated": 16,
      "tier2_opt_total": 9,
      "tier0_median_us": 56375.4,
      "tier0_p95_us": 60914.8,
      "tier1_median_us": 145.6,
      "tier1_p95_us": 223.9,
      "tier2_median_us": 114.0,
      "tier2_p95_us": 730.3,
      "speedup_median_x": 387.19,
      "tier2_vs_tier0_speedup_x": 494.52,
      "tier2_vs_tier1_speedup_x": 1.28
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
      "jit_compile_us": 104.2,
      "tier2_compile_us": 128.2,
      "tier1_code_size_bytes": 509,
      "tier2_code_size_bytes": 149,
      "tier2_registers_allocated": 10,
      "tier2_opt_total": 10,
      "tier0_median_us": 87581.4,
      "tier0_p95_us": 92669.8,
      "tier1_median_us": 338.1,
      "tier1_p95_us": 492.3,
      "tier2_median_us": 100.0,
      "tier2_p95_us": 110.7,
      "speedup_median_x": 259.04,
      "tier2_vs_tier0_speedup_x": 875.81,
      "tier2_vs_tier1_speedup_x": 3.38
    }
  ]
}
```

## Historical Snapshot Comparison (Phase 7D / 10B Reference)

The table below preserves the earlier Phase 7D (`daa1f8d`, merged via PR #28 `5ec273c49fbbf1de5a1daaf7cd8c5b81b204fa0d`, extending Phase 10B `0561459`) Release snapshot on the same hardware class for side-by-side comparison against the independent Phase 13 (`P13-02`) reproduction above:

| Kernel | Phase 7D T0 Med (µs) | Phase 7D T1 Med (µs) | Phase 7D T2 Med (µs) | Phase 7D T2 / T0 | Phase 7D T2 / T1 | Code Size (T1 -> T2) |
|---|---:|---:|---:|---:|---:|---:|
| `fib_iter` | `27379.1` | `129.1` | `28.8` | `950.66x` | `4.48x` | `747 B -> 255 B` (-65.9%) |
| `prime_count` | `29132.0` | `134.1` | `76.6` | `380.31x` | `1.75x` | `682 B -> 323 B` (-52.6%) |
| `gcd_batch` | `54846.3` | `193.0` | `116.0` | `472.81x` | `1.66x` | `861 B -> 400 B` (-53.5%) |
| `sum_loop` | `68831.4` | `441.9` | `80.2` | `858.25x` | `5.51x` | `509 B -> 149 B` (-70.7%) |

**Comparison findings:**
- **Deterministic compiler metrics reproduced bit-for-bit identically** between Phase 7D and Phase 13 (`e50d6d80`): exact 3-tier outputs (`4800324486099460296`, `550`, `3000`, `3739094312`), Tier 1 & Tier 2 emitted x86-64 code sizes (`-52.6%` to `-70.7%`), register allocation counts (`14`, `10`, `16`, `10`), IR optimization totals (`10`, `1`, `9`, `10`), W^X (`PAGE_EXECUTE_READ`), and PE32+ SEH (`RtlLookupFunctionEntry`) verification.
- **Steady-state Release speedups** remained strong across all four kernels in Phase 13 (**`420.34x`–`875.81x`** Tier 2 vs Tier 0; **`1.28x`–`4.36x`** Tier 2 vs Tier 1; **`190.40x`–`387.19x`** Tier 1 vs Tier 0), with normal desktop CPU boost/scheduler variance relative to the Phase 7D snapshot (including a single-iteration tail outlier on `gcd_batch` Tier 2 P95 = `730.3 µs` while its median remained `114.0 µs`, slightly faster than the historical `116.0 µs`).

## Notes on Honest Interpretation

- These numbers measure **steady-state execution** of FORGE's Tier 0 reference CIL interpreter (`forge-interpreter`), Tier 1 baseline custom Windows x64 JIT (`OptLevel::Tier1Baseline`), and Tier 2 optimizing custom Windows x64 JIT (`OptLevel::Tier2Optimizing`: multi-pass `forge-ir` SSA optimizer + linear-scan & loop-weighted register allocation + direct register-to-register x64 codegen, zero Cranelift) on pure integer compute and recursive call workloads.
- One-time compilation + W^X sealing + `RtlAddFunctionTable` SEH registration latency is measured and reported separately (Phase 13 reproduction: `jit_compile_us`: `104.2 µs`–`265.4 µs` for Tier 1; `tier2_compile_us`: `128.2 µs`–`387.4 µs` for Tier 2).
- Tier 2 shrinks emitted x86-64 machine code by **52.6%–70.7%** across the four kernels by eliminating stack-slot round-trips, folding constants/immediates, coalescing local reads, and keeping hot loop variables in Windows x64 non-volatile registers (`RBX`, `R12`–`R15`, `RSI`, `RDI`).
- These measurements do **not** claim parity with `.NET 10` RyuJIT inlining, loop-invariant code motion, or AVX2/SIMD vectorization.
