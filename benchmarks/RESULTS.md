# FORGE Tier 0 Interpreter vs Tier 1 Baseline vs Tier 2 Optimizing Windows x64 JIT Benchmark Results

> **Latest Independent Reproduction:** Phase 14 / `14F` Closure Sync (`2026-12-27`, `origin/main` commit `5a3af29f374442757aa82f3970733830fa5bfecb`, post-PR #43 combining Phase 14A–14E)  
> **Build Profile:** `release` (`cfg!(debug_assertions) == false`, optimized)  
> **Methodology:** Every kernel (4 integer `i64` kernels + 3 IEEE-754 `f64` scalar SSE2 kernels) is compiled from real `net10.0` C# source via Microsoft's `.NET 10 LTS` SDK (`Release` configuration) into a temporary directory cleaned automatically via RAII. Before any timing begins, `forge-bench` proves exact 3-tier numeric output equality (`Tier 0 == Tier 1 == Tier 2`, including bit-exact `f64::to_bits()` parity on all 3 IEEE-754 `f64` kernels), confirms `jit_compiled_methods > 0`, verifies live Windows x64 SEH registration via `RtlLookupFunctionEntry` (covering `UWOP_PUSH_NONVOL` and `UWOP_SAVE_XMM128`), and confirms strict W^X `PAGE_EXECUTE_READ` page protection via `VirtualQuery` for both Tier 1 and Tier 2 native modules.

## Exact Reproduction Command

```powershell
cargo run --release -p forge-bench -- --warmup 3 --iterations 25 --json
```

For a human-readable Markdown table instead of JSON:

```powershell
cargo run --release -p forge-bench -- --warmup 3 --iterations 25
```

For fast smoke verification (used in CI; verifies all 7 kernels' 3-tier parity, bit-exact `f64::to_bits()`, SEH, W^X, register allocation, code-size reduction, and JSON schema without asserting brittle wall-clock thresholds):

```powershell
cargo run --release -p forge-bench -- --smoke --json
```

## Phase 14 (`14F` Closure Sync) Independent 7-Kernel Release Reproduction

### Measured Environment

| Property | Value |
|---|---|
| **Verified `main` Commit SHA** | `5a3af29f374442757aa82f3970733830fa5bfecb` (post-PR #43, combined Phase 14A–14E) |
| **Recorded Date** | `2026-12-27` |
| **OS** | Microsoft Windows 11 Pro (`Microsoft Windows NT 10.0.26300.0`, Build `26300`, 64-bit) |
| **CPU** | AMD Ryzen 7 8845HS w/ Radeon 780M Graphics (8 physical cores / 16 logical processors, 3801 MHz max clock) |
| **Target Triple** | `x86_64-pc-windows-msvc` |
| **Rust Toolchain** | `rustc 1.100.0 (0ef1bc386 2026-11-09)` / `cargo 1.100.0 (3acc79c0c 2026-11-05)` |
| **Reference `.NET` SDK / Runtime** | `10.0.405` / `Microsoft.NETCore.App 10.0.16` (`.NET 10 LTS`) |
| **Exact Command** | `cargo run --release -p forge-bench -- --warmup 3 --iterations 25 --json` |
| **Build Profile** | `release` (`cfg!(debug_assertions) == false`) |
| **Warmup / Measured Iterations** | `3` warmup / `25` measured iterations per kernel (`--smoke --json` also verified with exit `0`) |

### Freshly Reproduced 7-Kernel Release-Mode Results (Tier 0 vs Tier 1 vs Tier 2)

| Kernel | Kind | Inputs | Verified Output (T0 == T1 == T2) | Tier 0 Median (µs) | Tier 1 Median (µs) | Tier 2 Median (µs) | Tier 2 P95 (µs) | T1 / T0 Speedup | T2 / T0 Speedup | T2 / T1 Speedup | Compile Time (T1 / T2 µs) | Code Size (T1 -> T2) | Regs Alloc | IR Opts | W^X & SEH |
|---|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|:---:|
| `fib_iter` | `i64` | `n=90, repeats=400` | `4800324486099460296` | `27635.9` | `126.2` | `27.0` | `29.0` | **218.98x** | **1023.55x** | **4.67x** | `368.1 / 502.1` | `747 B -> 255 B` (-65.9%) | `14` | `10` | Verified |
| `prime_count` | `i64` | `limit=4000` | `550` | `31648.7` | `123.6` | `64.7` | `248.8` | **256.06x** | **489.16x** | **1.91x** | `162.6 / 204.9` | `682 B -> 323 B` (-52.6%) | `10` | `1` | Verified |
| `gcd_batch` | `i64` | `count=2000` | `3000` | `52196.6` | `136.3` | `98.9` | `109.4` | **382.95x** | **527.77x** | **1.38x** | `162.6 / 226.5` | `861 B -> 400 B` (-53.5%) | `16` | `9` | Verified |
| `sum_loop` | `i64` | `n=50000` | `3739094312` | `69075.6` | `278.6` | `79.7` | `91.8` | **247.94x** | **866.70x** | **3.50x** | `147.8 / 447.4` | `509 B -> 149 B` (-70.7%) | `10` | `10` | Verified |
| `horner_poly_f64` | `f64` | `x=1.05, repeats=20000` | `31887.897752266956` (`0x40df23f974c5ec9f`) | `72004.7` | `935.1` | `250.0` | `268.9` | **77.00x** | **288.02x** | **3.74x** | `151.7 / 198.9` | `1293 B -> 461 B` (-64.3%) | `24` | `25` | Verified |
| `harmonic_sum_f64` | `f64` | `n=25000` | `0.4291836740050813` (`0x3fdb77beccf50d82`) | `30304.7` | `228.8` | `112.1` | `126.3` | **132.45x** | **270.34x** | **2.04x** | `120.1 / 132.2` | `550 B -> 262 B` (-52.4%) | `10` | `4` | Verified |
| `newton_sqrt_f64` | `f64` | `count=4000` | `188624.83875061956` (`0x41070686b5c2e284`) | `69307.9` | `716.2` | `216.9` | `229.0` | **96.77x** | **319.54x** | **3.30x** | `144.0 / 217.4` | `1206 B -> 566 B` (-53.1%) | `22` | `4` | Verified |

**Summary highlights (7-kernel Phase 14 Release reproduction):**
- **Integer (`i64`) kernels (`fib_iter`, `prime_count`, `gcd_batch`, `sum_loop`):** Tier 2 vs Tier 0 speedups of **`489.16x`–`1023.55x`** (**`1.38x`–`4.67x`** over Tier 1; **`218.98x`–`382.95x`** Tier 1 vs Tier 0) with deterministic x86-64 code-size reductions of **`-52.6%` to `-70.7%`**.
- **IEEE-754 `f64` scalar SSE2 kernels (`horner_poly_f64`, `harmonic_sum_f64`, `newton_sqrt_f64`):** Bit-exact `f64::to_bits()` parity across all 3 tiers (`0x40df23f974c5ec9f`, `0x3fdb77beccf50d82`, `0x41070686b5c2e284`), Tier 2 vs Tier 0 speedups of **`270.34x`–`319.54x`** (**`2.04x`–`3.74x`** over Tier 1; **`77.00x`–`132.45x`** Tier 1 vs Tier 0), and x86-64 SSE2 code-size reductions of **`-52.4%` to `-64.3%`** (`1293 B -> 461 B`, `550 B -> 262 B`, `1206 B -> 566 B`).
- **Security & ABI invariants:** All 7 kernels verified `verified_equal == true`, `jit_compiled_methods > 0`, strict W^X (`PAGE_EXECUTE_READ` via `VirtualQuery`) on both Tier 1 and Tier 2, and live Windows x64 SEH unwind entries (`RtlLookupFunctionEntry`) on both Tier 1 and Tier 2.

### Exact Raw JSON Output Captured (Phase 14 / `14F`, `5a3af29f374442757aa82f3970733830fa5bfecb`)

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
      "value_kind": "i64",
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
      "jit_compile_us": 368.1,
      "tier2_compile_us": 502.1,
      "tier1_code_size_bytes": 747,
      "tier2_code_size_bytes": 255,
      "tier2_registers_allocated": 14,
      "tier2_opt_total": 10,
      "tier0_median_us": 27635.9,
      "tier0_p95_us": 29289.3,
      "tier1_median_us": 126.2,
      "tier1_p95_us": 153.2,
      "tier2_median_us": 27.0,
      "tier2_p95_us": 29.0,
      "speedup_median_x": 218.98,
      "tier2_vs_tier0_speedup_x": 1023.55,
      "tier2_vs_tier1_speedup_x": 4.67
    },
    {
      "name": "prime_count",
      "value_kind": "i64",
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
      "jit_compile_us": 162.6,
      "tier2_compile_us": 204.9,
      "tier1_code_size_bytes": 682,
      "tier2_code_size_bytes": 323,
      "tier2_registers_allocated": 10,
      "tier2_opt_total": 1,
      "tier0_median_us": 31648.7,
      "tier0_p95_us": 34666.5,
      "tier1_median_us": 123.6,
      "tier1_p95_us": 187.3,
      "tier2_median_us": 64.7,
      "tier2_p95_us": 248.8,
      "speedup_median_x": 256.06,
      "tier2_vs_tier0_speedup_x": 489.16,
      "tier2_vs_tier1_speedup_x": 1.91
    },
    {
      "name": "gcd_batch",
      "value_kind": "i64",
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
      "jit_compile_us": 162.6,
      "tier2_compile_us": 226.5,
      "tier1_code_size_bytes": 861,
      "tier2_code_size_bytes": 400,
      "tier2_registers_allocated": 16,
      "tier2_opt_total": 9,
      "tier0_median_us": 52196.6,
      "tier0_p95_us": 56616.2,
      "tier1_median_us": 136.3,
      "tier1_p95_us": 150.7,
      "tier2_median_us": 98.9,
      "tier2_p95_us": 109.4,
      "speedup_median_x": 382.95,
      "tier2_vs_tier0_speedup_x": 527.77,
      "tier2_vs_tier1_speedup_x": 1.38
    },
    {
      "name": "sum_loop",
      "value_kind": "i64",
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
      "jit_compile_us": 147.8,
      "tier2_compile_us": 447.4,
      "tier1_code_size_bytes": 509,
      "tier2_code_size_bytes": 149,
      "tier2_registers_allocated": 10,
      "tier2_opt_total": 10,
      "tier0_median_us": 69075.6,
      "tier0_p95_us": 73689.7,
      "tier1_median_us": 278.6,
      "tier1_p95_us": 329.2,
      "tier2_median_us": 79.7,
      "tier2_p95_us": 91.8,
      "speedup_median_x": 247.94,
      "tier2_vs_tier0_speedup_x": 866.7,
      "tier2_vs_tier1_speedup_x": 3.5
    },
    {
      "name": "horner_poly_f64",
      "value_kind": "f64",
      "description": "IEEE-754 f64 Horner polynomial chain (mulsd/addsd/subsd SSE2)",
      "input_summary": "x=1.05, repeats=20000",
      "build_profile": "release",
      "warmup": 3,
      "iterations": 25,
      "tier0_output": 4674494492546821279,
      "tier1_output": 4674494492546821279,
      "tier2_output": 4674494492546821279,
      "tier0_f64": 31887.897752266956,
      "tier1_f64": 31887.897752266956,
      "tier2_f64": 31887.897752266956,
      "tier0_f64_bits": "0x40df23f974c5ec9f",
      "tier1_f64_bits": "0x40df23f974c5ec9f",
      "tier2_f64_bits": "0x40df23f974c5ec9f",
      "verified_equal": true,
      "jit_compiled_methods": 1,
      "unwind_entry_verified": true,
      "wx_execute_read_only": true,
      "tier2_unwind_entry_verified": true,
      "tier2_wx_execute_read_only": true,
      "jit_compile_us": 151.7,
      "tier2_compile_us": 198.9,
      "tier1_code_size_bytes": 1293,
      "tier2_code_size_bytes": 461,
      "tier2_registers_allocated": 24,
      "tier2_opt_total": 25,
      "tier0_median_us": 72004.7,
      "tier0_p95_us": 85254.5,
      "tier1_median_us": 935.1,
      "tier1_p95_us": 1057.9,
      "tier2_median_us": 250.0,
      "tier2_p95_us": 268.9,
      "speedup_median_x": 77.0,
      "tier2_vs_tier0_speedup_x": 288.02,
      "tier2_vs_tier1_speedup_x": 3.74
    },
    {
      "name": "harmonic_sum_f64",
      "value_kind": "f64",
      "description": "IEEE-754 f64 alternating harmonic series (divsd/addsd/cvtsi2sd SSE2)",
      "input_summary": "n=25000",
      "build_profile": "release",
      "warmup": 3,
      "iterations": 25,
      "tier0_output": 4601403105655197058,
      "tier1_output": 4601403105655197058,
      "tier2_output": 4601403105655197058,
      "tier0_f64": 0.4291836740050813,
      "tier1_f64": 0.4291836740050813,
      "tier2_f64": 0.4291836740050813,
      "tier0_f64_bits": "0x3fdb77beccf50d82",
      "tier1_f64_bits": "0x3fdb77beccf50d82",
      "tier2_f64_bits": "0x3fdb77beccf50d82",
      "verified_equal": true,
      "jit_compiled_methods": 1,
      "unwind_entry_verified": true,
      "wx_execute_read_only": true,
      "tier2_unwind_entry_verified": true,
      "tier2_wx_execute_read_only": true,
      "jit_compile_us": 120.1,
      "tier2_compile_us": 132.2,
      "tier1_code_size_bytes": 550,
      "tier2_code_size_bytes": 262,
      "tier2_registers_allocated": 10,
      "tier2_opt_total": 4,
      "tier0_median_us": 30304.7,
      "tier0_p95_us": 34407.0,
      "tier1_median_us": 228.8,
      "tier1_p95_us": 238.3,
      "tier2_median_us": 112.1,
      "tier2_p95_us": 126.3,
      "speedup_median_x": 132.45,
      "tier2_vs_tier0_speedup_x": 270.34,
      "tier2_vs_tier1_speedup_x": 2.04
    },
    {
      "name": "newton_sqrt_f64",
      "value_kind": "f64",
      "description": "IEEE-754 f64 Newton-Raphson sqrt convergence loop (divsd/subsd/ucomisd SSE2)",
      "input_summary": "count=4000",
      "build_profile": "release",
      "warmup": 3,
      "iterations": 25,
      "tier0_output": 4685721112947122820,
      "tier1_output": 4685721112947122820,
      "tier2_output": 4685721112947122820,
      "tier0_f64": 188624.83875061956,
      "tier1_f64": 188624.83875061956,
      "tier2_f64": 188624.83875061956,
      "tier0_f64_bits": "0x41070686b5c2e284",
      "tier1_f64_bits": "0x41070686b5c2e284",
      "tier2_f64_bits": "0x41070686b5c2e284",
      "verified_equal": true,
      "jit_compiled_methods": 1,
      "unwind_entry_verified": true,
      "wx_execute_read_only": true,
      "tier2_unwind_entry_verified": true,
      "tier2_wx_execute_read_only": true,
      "jit_compile_us": 144.0,
      "tier2_compile_us": 217.4,
      "tier1_code_size_bytes": 1206,
      "tier2_code_size_bytes": 566,
      "tier2_registers_allocated": 22,
      "tier2_opt_total": 4,
      "tier0_median_us": 69307.9,
      "tier0_p95_us": 72101.2,
      "tier1_median_us": 716.2,
      "tier1_p95_us": 911.9,
      "tier2_median_us": 216.9,
      "tier2_p95_us": 229.0,
      "speedup_median_x": 96.77,
      "tier2_vs_tier0_speedup_x": 319.54,
      "tier2_vs_tier1_speedup_x": 3.3
    }
  ]
}
```

## Historical Snapshot Comparison (Phase 13 `P13-02` & Phase 7D / 10B Reference)

The tables below preserve the earlier 4-kernel integer Release snapshots from **Phase 13 (`P13-02`, `e50d6d808121fc9e0087c9f2e5ce43aa7fedc446`)** and **Phase 7D (`daa1f8d`, merged via PR #28 `5ec273c49fbbf1de5a1daaf7cd8c5b81b204fa0d`, extending Phase 10B `0561459`)** on the same hardware class for side-by-side comparison against the Phase 14 (`5a3af29f`) 7-kernel reproduction above:

### Phase 13 (`P13-02`, `e50d6d808121fc9e0087c9f2e5ce43aa7fedc446`) 4-Kernel Snapshot

| Kernel | P13-02 T0 Med (µs) | P13-02 T1 Med (µs) | P13-02 T2 Med (µs) | P13-02 T2 / T0 | P13-02 T2 / T1 | Code Size (T1 -> T2) |
|---|---:|---:|---:|---:|---:|---:|
| `fib_iter` | `31857.7` | `166.9` | `38.3` | `831.79x` | `4.36x` | `747 B -> 255 B` (-65.9%) |
| `prime_count` | `35014.1` | `183.9` | `83.3` | `420.34x` | `2.21x` | `682 B -> 323 B` (-52.6%) |
| `gcd_batch` | `56375.4` | `145.6` | `114.0` | `494.52x` | `1.28x` | `861 B -> 400 B` (-53.5%) |
| `sum_loop` | `87581.4` | `338.1` | `100.0` | `875.81x` | `3.38x` | `509 B -> 149 B` (-70.7%) |

### Phase 7D (`daa1f8d`) 4-Kernel Snapshot

| Kernel | Phase 7D T0 Med (µs) | Phase 7D T1 Med (µs) | Phase 7D T2 Med (µs) | Phase 7D T2 / T0 | Phase 7D T2 / T1 | Code Size (T1 -> T2) |
|---|---:|---:|---:|---:|---:|---:|
| `fib_iter` | `27379.1` | `129.1` | `28.8` | `950.66x` | `4.48x` | `747 B -> 255 B` (-65.9%) |
| `prime_count` | `29132.0` | `134.1` | `76.6` | `380.31x` | `1.75x` | `682 B -> 323 B` (-52.6%) |
| `gcd_batch` | `54846.3` | `193.0` | `116.0` | `472.81x` | `1.66x` | `861 B -> 400 B` (-53.5%) |
| `sum_loop` | `68831.4` | `441.9` | `80.2` | `858.25x` | `5.51x` | `509 B -> 149 B` (-70.7%) |

**Comparison findings:**
- **Deterministic compiler metrics reproduced bit-for-bit identically** across Phase 7D, Phase 13 (`e50d6d80`), and Phase 14 (`5a3af29f`): exact 3-tier integer outputs (`4800324486099460296`, `550`, `3000`, `3739094312`), Tier 1 & Tier 2 emitted x86-64 code sizes (`-52.6%` to `-70.7%`), register allocation counts (`14`, `10`, `16`, `10`), IR optimization totals (`10`, `1`, `9`, `10`), W^X (`PAGE_EXECUTE_READ`), and PE32+ SEH (`RtlLookupFunctionEntry`) verification.
- **New Phase 14A/14E scalar SSE2 `f64` kernels** extend the suite to 7 kernels, proving bit-exact `f64::to_bits()` parity (`0x40df23f974c5ec9f`, `0x3fdb77beccf50d82`, `0x41070686b5c2e284`), **`270.34x`–`319.54x`** Tier 2 vs Tier 0 speedups (**`2.04x`–`3.74x`** Tier 2 vs Tier 1), and **`-52.4%` to `-64.3%`** code-size reductions via SSE2 `XMM` register allocation and SSA float optimization.

## Notes on Honest Interpretation

- These numbers measure **steady-state execution** of FORGE's Tier 0 reference CIL interpreter (`forge-interpreter`), Tier 1 baseline custom Windows x64 JIT (`OptLevel::Tier1Baseline`), and Tier 2 optimizing custom Windows x64 JIT (`OptLevel::Tier2Optimizing`: multi-pass `forge-ir` SSA optimizer + linear-scan & loop-weighted GPR/`XMM` register allocation + direct register-to-register x64 & scalar SSE2 codegen, zero Cranelift) on pure integer compute, recursive call, and scalar IEEE-754 `f64` workloads.
- One-time compilation + W^X sealing + `RtlAddFunctionTable` SEH registration latency is measured and reported separately (Phase 14 7-kernel reproduction: `jit_compile_us`: `120.1 µs`–`368.1 µs` for Tier 1; `tier2_compile_us`: `132.2 µs`–`502.1 µs` for Tier 2).
- Tier 2 shrinks emitted x86-64 machine code by **52.4%–70.7%** across all 7 kernels by eliminating stack-slot round-trips, folding constants/immediates, coalescing local reads, and keeping hot loop variables in Windows x64 non-volatile GPRs (`RBX`, `R12`–`R15`, `RSI`, `RDI`) and callee-saved SSE2 registers (`XMM6`–`XMM15` with `UWOP_SAVE_XMM128` SEH unwind records).
- These measurements do **not** claim parity with `.NET 10` RyuJIT inlining, loop-invariant code motion, or AVX2/SIMD vectorization.
