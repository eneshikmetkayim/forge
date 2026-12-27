# FORGE Tier 0 Interpreter vs Tier 1 Baseline vs Tier 2 Optimizing Windows x64 JIT Benchmark Results

> **Latest Independent Reproduction:** Phase 17C (`2026-12-27`, based on `origin/main` commit `c7ffd874d26b1d26819960a2584fcff7f4670f31`, post-PR #54 combining Phases 16A–16D and Phase 17A)  
> **Build Profile:** `release` (`cfg!(debug_assertions) == false`, optimized)  
> **Methodology:** Every kernel (4 integer `i64` kernels + 5 IEEE-754 `f64` SSE2/array/intrinsic/inlined kernels) is compiled from real `net10.0` C# source via Microsoft's `.NET 10 LTS` SDK (`Release` configuration) into a temporary directory cleaned automatically via RAII. Before any timing begins, `forge-bench` proves exact 3-tier numeric output equality (`Tier 0 == Tier 1 == Tier 2`, including bit-exact `f64::to_bits()` parity on all 5 IEEE-754 `f64` kernels), confirms `jit_compiled_methods > 0`, verifies live Windows x64 SEH registration via `RtlLookupFunctionEntry` (covering `UWOP_PUSH_NONVOL` and `UWOP_SAVE_XMM128`), and confirms strict W^X `PAGE_EXECUTE_READ` page protection via `VirtualQuery` for both Tier 1 and Tier 2 native modules. For `array_dot_f64`, pre-timing verification also forces a live `GcHeap::collect` cycle (`with_force_collect_once(true)`) to prove GC safepoint root preservation across managed `double[]` allocations.

## Exact Reproduction Command

```powershell
cargo run --release -p forge-bench -- --warmup 3 --iterations 25 --json
```

For a human-readable Markdown table instead of JSON:

```powershell
cargo run --release -p forge-bench -- --warmup 3 --iterations 25
```

For fast smoke verification (used in CI; verifies all 9 kernels' 3-tier parity, bit-exact `f64::to_bits()`, SEH, W^X, register allocation, Tier 2 small-leaf inlining + LICM on `sqrt_inlined_norm_f64`, code-size reduction, and JSON schema without asserting brittle wall-clock thresholds):

```powershell
cargo run --release -p forge-bench -- --smoke --json
```

## Phase 17C (`16D` Showcase Expansion) 9-Kernel Release Reproduction

### Measured Environment

| Property | Value |
|---|---|
| **Base `origin/main` Commit SHA** | `c7ffd874d26b1d26819960a2584fcff7f4670f31` (post-PR #54, combined Phases 16A–16D & 17A) |
| **Recorded Date** | `2026-12-27` |
| **OS** | Microsoft Windows 11 Pro (`Microsoft Windows NT 10.0.26300.0`, Build `26300`, 64-bit) |
| **CPU** | AMD Ryzen 7 8845HS w/ Radeon 780M Graphics (8 physical cores / 16 logical processors, 3801 MHz max clock) |
| **Target Triple** | `x86_64-pc-windows-msvc` |
| **Rust Toolchain** | `rustc 1.100.0 (0ef1bc386 2026-11-09)` / `cargo 1.100.0 (3acc79c0c 2026-11-05)` |
| **Reference `.NET` SDK / Runtime** | `10.0.405` / `Microsoft.NETCore.App 10.0.16` (`.NET 10 LTS`) |
| **Exact Command** | `cargo run --release -p forge-bench -- --warmup 3 --iterations 25 --json` |
| **Build Profile** | `release` (`cfg!(debug_assertions) == false`) |
| **Warmup / Measured Iterations** | `3` warmup / `25` measured iterations per kernel (`--smoke --json` also verified with exit `0`) |

### Freshly Measured 9-Kernel Release-Mode Results (Tier 0 vs Tier 1 vs Tier 2)

| Kernel | Kind | Inputs | Verified Output (T0 == T1 == T2) | Tier 0 Median (µs) | Tier 1 Median (µs) | Tier 2 Median (µs) | Tier 2 P95 (µs) | T1 / T0 Speedup | T2 / T0 Speedup | T2 / T1 Speedup | Compile Time (T1 / T2 µs) | Code Size (T1 -> T2) | Regs Alloc | IR Opts (Inl / LICM) | W^X & SEH |
|---|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|:---:|
| `fib_iter` | `i64` | `n=90, repeats=400` | `4800324486099460296` | `38075.2` | `165.6` | `36.3` | `45.1` | **229.92x** | **1048.90x** | **4.56x** | `458.7 / 604.5` | `747 B -> 255 B` (-65.9%) | `14` | `10` (`0 / 0`) | Verified |
| `prime_count` | `i64` | `limit=4000` | `550` | `40421.6` | `185.1` | `99.8` | `112.4` | **218.38x** | **405.03x** | **1.85x** | `154.1 / 280.9` | `682 B -> 323 B` (-52.6%) | `10` | `1` (`0 / 0`) | Verified |
| `gcd_batch` | `i64` | `count=2000` | `3000` | `62895.1` | `205.7` | `133.9` | `142.2` | **305.76x** | **469.72x** | **1.54x** | `199.6 / 250.2` | `861 B -> 400 B` (-53.5%) | `16` | `9` (`0 / 0`) | Verified |
| `sum_loop` | `i64` | `n=50000` | `3739094312` | `94177.6` | `269.0` | `59.3` | `119.8` | **350.10x** | **1588.16x** | **4.54x** | `113.3 / 239.5` | `509 B -> 149 B` (-70.7%) | `10` | `10` (`0 / 0`) | Verified |
| `horner_poly_f64` | `f64` | `x=1.05, repeats=20000` | `31887.897752266956` (`0x40df23f974c5ec9f`) | `102324.0` | `1400.0` | `360.6` | `377.2` | **73.09x** | **283.76x** | **3.88x** | `145.4 / 271.7` | `1293 B -> 461 B` (-64.3%) | `24` | `25` (`0 / 0`) | Verified |
| `harmonic_sum_f64` | `f64` | `n=25000` | `0.4291836740050813` (`0x3fdb77beccf50d82`) | `42209.1` | `308.0` | `159.9` | `174.1` | **137.04x** | **263.97x** | **1.93x** | `141.4 / 166.1` | `550 B -> 262 B` (-52.4%) | `10` | `4` (`0 / 0`) | Verified |
| `newton_sqrt_f64` | `f64` | `count=4000` | `188624.83875061956` (`0x41070686b5c2e284`) | `97723.1` | `856.4` | `323.9` | `338.6` | **114.11x** | **301.71x** | **2.64x** | `176.1 / 369.2` | `1206 B -> 566 B` (-53.1%) | `22` | `4` (`0 / 0`) | Verified |
| `array_dot_f64` | `f64` | `len=512, rep=40` | `86625.27999999996` (`0x40f526147ae147ab`) | `39582.0` | `3891.3` | `3642.7` | `4248.8` | **10.17x** | **10.87x** | **1.07x** | `216.8 / 501.2` | `2507 B -> 1595 B` (-36.4%) | `26` | `9` (`0 / 0`) | Verified |
| `sqrt_inlined_norm_f64` | `f64` | `count=15000` | `164369455.26586017` (`0x41a398285e881ed3`) | `142437.6` | `579.5` | `245.8` | `259.8` | **245.79x** | **579.49x** | **2.36x** | `163.7 / 556.7` | `1188 B -> 612 B` (-48.5%) | `33` | `18` (`1 / 4`) | Verified |

**Summary highlights (9-kernel Phase 17C Release reproduction):**
- **Integer (`i64`) kernels (`fib_iter`, `prime_count`, `gcd_batch`, `sum_loop`):** Tier 2 vs Tier 0 speedups of **`405.03x`–`1588.16x`** (**`1.54x`–`4.56x`** over Tier 1; **`218.38x`–`350.10x`** Tier 1 vs Tier 0) with deterministic x86-64 code-size reductions of **`-52.6%` to `-70.7%`** (identical emitted machine code bytes across Phase 7D, Phase 13, Phase 14, and Phase 17C).
- **Scalar IEEE-754 `f64` SSE2 kernels (`horner_poly_f64`, `harmonic_sum_f64`, `newton_sqrt_f64`):** Bit-exact `f64::to_bits()` parity across all 3 tiers (`0x40df23f974c5ec9f`, `0x3fdb77beccf50d82`, `0x41070686b5c2e284`), Tier 2 vs Tier 0 speedups of **`263.97x`–`301.71x`** (**`1.93x`–`3.88x`** over Tier 1; **`73.09x`–`137.04x`** Tier 1 vs Tier 0), and x86-64 SSE2 code-size reductions of **`-52.4%` to `-64.3%`**.
- **NEW Phase 16D `array_dot_f64` (`double[]` SSE2 array JIT):** Allocates and populates two `double[512]` managed arrays (`newarr double`, `stelem.r8`, `ldelem.r8`, `ldlen`) and computes 40 dot-product passes with bit-exact `f64::to_bits()` parity (`0x40f526147ae147ab`), live GC root verification, **`10.87x`** Tier 2 vs Tier 0 speedup (**`1.07x`** vs Tier 1; **`10.17x`** Tier 1 vs Tier 0), and **`-36.4%`** x86-64 code-size reduction (`2507 B -> 1595 B`). *(Because per-element bounds-checked `ldelem.r8`/`stelem.r8` currently call the audited `extern "win64"` GC array helpers rather than emitting raw unchecked inline memory loads, speedup is honestly bounded by helper call overhead rather than raw memory bandwidth.)*
- **NEW Phase 16D `sqrt_inlined_norm_f64` (Tier 2 inlining + LICM + native SSE2 `SQRTSD`/`Abs`):** Hot loop calling pure leaf helper `LeafNormStep` (`Math.Abs` + `Math.Sqrt`) with loop-invariant `Math.Sqrt(Math.Abs(scale)) + bias * 1.25`. Tier 2 inlines `LeafNormStep` (`tier2_functions_inlined = 1`), hoists 4 loop-invariant expressions into the preheader (`tier2_loop_invariants_hoisted = 4`, `tier2_opt_total = 18`), lowers `Math.Sqrt` to native SSE2 `SQRTSD` and `Math.Abs` to branchless SSE2 sign-bit masking, shrinks native code by **`-48.5%`** (`1188 B -> 612 B`), and achieves **`579.49x`** speedup over Tier 0 (**`2.36x`** over Tier 1; **`245.79x`** Tier 1 vs Tier 0) with bit-exact `f64::to_bits()` parity (`0x41a398285e881ed3`).
- **Security & ABI invariants:** All 9 kernels verified `verified_equal == true`, `jit_compiled_methods > 0` (`2` methods on `gcd_batch` and `sqrt_inlined_norm_f64`), strict W^X (`PAGE_EXECUTE_READ` via `VirtualQuery`) on both Tier 1 and Tier 2, and live Windows x64 SEH unwind entries (`RtlLookupFunctionEntry`) on both Tier 1 and Tier 2.

### Exact Raw JSON Output Captured (Phase 17C, base `c7ffd874d26b1d26819960a2584fcff7f4670f31`)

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
      "jit_compile_us": 458.7,
      "tier2_compile_us": 604.5,
      "tier1_code_size_bytes": 747,
      "tier2_code_size_bytes": 255,
      "tier2_registers_allocated": 14,
      "tier2_opt_total": 10,
      "tier2_functions_inlined": 0,
      "tier2_loop_invariants_hoisted": 0,
      "tier0_median_us": 38075.2,
      "tier0_p95_us": 40364.6,
      "tier1_median_us": 165.6,
      "tier1_p95_us": 188.7,
      "tier2_median_us": 36.3,
      "tier2_p95_us": 45.1,
      "speedup_median_x": 229.92,
      "tier2_vs_tier0_speedup_x": 1048.9,
      "tier2_vs_tier1_speedup_x": 4.56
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
      "jit_compile_us": 154.1,
      "tier2_compile_us": 280.9,
      "tier1_code_size_bytes": 682,
      "tier2_code_size_bytes": 323,
      "tier2_registers_allocated": 10,
      "tier2_opt_total": 1,
      "tier2_functions_inlined": 0,
      "tier2_loop_invariants_hoisted": 0,
      "tier0_median_us": 40421.6,
      "tier0_p95_us": 44162.7,
      "tier1_median_us": 185.1,
      "tier1_p95_us": 206.7,
      "tier2_median_us": 99.8,
      "tier2_p95_us": 112.4,
      "speedup_median_x": 218.38,
      "tier2_vs_tier0_speedup_x": 405.03,
      "tier2_vs_tier1_speedup_x": 1.85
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
      "jit_compile_us": 199.6,
      "tier2_compile_us": 250.2,
      "tier1_code_size_bytes": 861,
      "tier2_code_size_bytes": 400,
      "tier2_registers_allocated": 16,
      "tier2_opt_total": 9,
      "tier2_functions_inlined": 0,
      "tier2_loop_invariants_hoisted": 0,
      "tier0_median_us": 62895.1,
      "tier0_p95_us": 66800.7,
      "tier1_median_us": 205.7,
      "tier1_p95_us": 224.9,
      "tier2_median_us": 133.9,
      "tier2_p95_us": 142.2,
      "speedup_median_x": 305.76,
      "tier2_vs_tier0_speedup_x": 469.72,
      "tier2_vs_tier1_speedup_x": 1.54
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
      "jit_compile_us": 113.3,
      "tier2_compile_us": 239.5,
      "tier1_code_size_bytes": 509,
      "tier2_code_size_bytes": 149,
      "tier2_registers_allocated": 10,
      "tier2_opt_total": 10,
      "tier2_functions_inlined": 0,
      "tier2_loop_invariants_hoisted": 0,
      "tier0_median_us": 94177.6,
      "tier0_p95_us": 100508.0,
      "tier1_median_us": 269.0,
      "tier1_p95_us": 407.5,
      "tier2_median_us": 59.3,
      "tier2_p95_us": 119.8,
      "speedup_median_x": 350.1,
      "tier2_vs_tier0_speedup_x": 1588.16,
      "tier2_vs_tier1_speedup_x": 4.54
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
      "jit_compile_us": 145.4,
      "tier2_compile_us": 271.7,
      "tier1_code_size_bytes": 1293,
      "tier2_code_size_bytes": 461,
      "tier2_registers_allocated": 24,
      "tier2_opt_total": 25,
      "tier2_functions_inlined": 0,
      "tier2_loop_invariants_hoisted": 0,
      "tier0_median_us": 102324.0,
      "tier0_p95_us": 109989.4,
      "tier1_median_us": 1400.0,
      "tier1_p95_us": 1648.3,
      "tier2_median_us": 360.6,
      "tier2_p95_us": 377.2,
      "speedup_median_x": 73.09,
      "tier2_vs_tier0_speedup_x": 283.76,
      "tier2_vs_tier1_speedup_x": 3.88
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
      "jit_compile_us": 141.4,
      "tier2_compile_us": 166.1,
      "tier1_code_size_bytes": 550,
      "tier2_code_size_bytes": 262,
      "tier2_registers_allocated": 10,
      "tier2_opt_total": 4,
      "tier2_functions_inlined": 0,
      "tier2_loop_invariants_hoisted": 0,
      "tier0_median_us": 42209.1,
      "tier0_p95_us": 44209.8,
      "tier1_median_us": 308.0,
      "tier1_p95_us": 364.8,
      "tier2_median_us": 159.9,
      "tier2_p95_us": 174.1,
      "speedup_median_x": 137.04,
      "tier2_vs_tier0_speedup_x": 263.97,
      "tier2_vs_tier1_speedup_x": 1.93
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
      "jit_compile_us": 176.1,
      "tier2_compile_us": 369.2,
      "tier1_code_size_bytes": 1206,
      "tier2_code_size_bytes": 566,
      "tier2_registers_allocated": 22,
      "tier2_opt_total": 4,
      "tier2_functions_inlined": 0,
      "tier2_loop_invariants_hoisted": 0,
      "tier0_median_us": 97723.1,
      "tier0_p95_us": 102938.3,
      "tier1_median_us": 856.4,
      "tier1_p95_us": 1131.3,
      "tier2_median_us": 323.9,
      "tier2_p95_us": 338.6,
      "speedup_median_x": 114.11,
      "tier2_vs_tier0_speedup_x": 301.71,
      "tier2_vs_tier1_speedup_x": 2.64
    },
    {
      "name": "array_dot_f64",
      "value_kind": "f64",
      "description": "Phase 16D double[] SSE2 array allocation, population & dot-product loop (newarr/stelem.r8/ldelem.r8)",
      "input_summary": "len=512, rep=40",
      "build_profile": "release",
      "warmup": 3,
      "iterations": 25,
      "tier0_output": 4680689257124284331,
      "tier1_output": 4680689257124284331,
      "tier2_output": 4680689257124284331,
      "tier0_f64": 86625.27999999996,
      "tier1_f64": 86625.27999999996,
      "tier2_f64": 86625.27999999996,
      "tier0_f64_bits": "0x40f526147ae147ab",
      "tier1_f64_bits": "0x40f526147ae147ab",
      "tier2_f64_bits": "0x40f526147ae147ab",
      "verified_equal": true,
      "jit_compiled_methods": 1,
      "unwind_entry_verified": true,
      "wx_execute_read_only": true,
      "tier2_unwind_entry_verified": true,
      "tier2_wx_execute_read_only": true,
      "jit_compile_us": 216.8,
      "tier2_compile_us": 501.2,
      "tier1_code_size_bytes": 2507,
      "tier2_code_size_bytes": 1595,
      "tier2_registers_allocated": 26,
      "tier2_opt_total": 9,
      "tier2_functions_inlined": 0,
      "tier2_loop_invariants_hoisted": 0,
      "tier0_median_us": 39582.0,
      "tier0_p95_us": 42442.8,
      "tier1_median_us": 3891.3,
      "tier1_p95_us": 4492.9,
      "tier2_median_us": 3642.7,
      "tier2_p95_us": 4248.8,
      "speedup_median_x": 10.17,
      "tier2_vs_tier0_speedup_x": 10.87,
      "tier2_vs_tier1_speedup_x": 1.07
    },
    {
      "name": "sqrt_inlined_norm_f64",
      "value_kind": "f64",
      "description": "Phase 16D Tier 2 inlined leaf norm + LICM + native SSE2 Math.Sqrt (SQRTSD) & Math.Abs",
      "input_summary": "count=15000",
      "build_profile": "release",
      "warmup": 3,
      "iterations": 25,
      "tier0_output": 4729791332821245651,
      "tier1_output": 4729791332821245651,
      "tier2_output": 4729791332821245651,
      "tier0_f64": 164369455.26586017,
      "tier1_f64": 164369455.26586017,
      "tier2_f64": 164369455.26586017,
      "tier0_f64_bits": "0x41a398285e881ed3",
      "tier1_f64_bits": "0x41a398285e881ed3",
      "tier2_f64_bits": "0x41a398285e881ed3",
      "verified_equal": true,
      "jit_compiled_methods": 2,
      "unwind_entry_verified": true,
      "wx_execute_read_only": true,
      "tier2_unwind_entry_verified": true,
      "tier2_wx_execute_read_only": true,
      "jit_compile_us": 163.7,
      "tier2_compile_us": 556.7,
      "tier1_code_size_bytes": 1188,
      "tier2_code_size_bytes": 612,
      "tier2_registers_allocated": 33,
      "tier2_opt_total": 18,
      "tier2_functions_inlined": 1,
      "tier2_loop_invariants_hoisted": 4,
      "tier0_median_us": 142437.6,
      "tier0_p95_us": 150952.9,
      "tier1_median_us": 579.5,
      "tier1_p95_us": 865.6,
      "tier2_median_us": 245.8,
      "tier2_p95_us": 259.8,
      "speedup_median_x": 245.79,
      "tier2_vs_tier0_speedup_x": 579.49,
      "tier2_vs_tier1_speedup_x": 2.36
    }
  ]
}
```

## Historical Snapshot Comparison (Phase 14 `14F`, Phase 13 `P13-02` & Phase 7D / 10B Reference)

The tables below preserve the earlier Release snapshots on the same hardware class (`AMD Ryzen 7 8845HS`, Windows 11 x64, `rustc 1.100.0`, `.NET 10.0.405`) for side-by-side comparison against the Phase 17C (`c7ffd874`) 9-kernel reproduction above:

### Phase 14 (`14F`, `5a3af29f374442757aa82f3970733830fa5bfecb`) 7-Kernel Snapshot

| Kernel | Kind | Phase 14F T0 Med (µs) | Phase 14F T1 Med (µs) | Phase 14F T2 Med (µs) | Phase 14F T2 / T0 | Phase 14F T2 / T1 | Code Size (T1 -> T2) |
|---|---|---:|---:|---:|---:|---:|---:|
| `fib_iter` | `i64` | `27635.9` | `126.2` | `27.0` | `1023.55x` | `4.67x` | `747 B -> 255 B` (-65.9%) |
| `prime_count` | `i64` | `31648.7` | `123.6` | `64.7` | `489.16x` | `1.91x` | `682 B -> 323 B` (-52.6%) |
| `gcd_batch` | `i64` | `52196.6` | `136.3` | `98.9` | `527.77x` | `1.38x` | `861 B -> 400 B` (-53.5%) |
| `sum_loop` | `i64` | `69075.6` | `278.6` | `79.7` | `866.70x` | `3.50x` | `509 B -> 149 B` (-70.7%) |
| `horner_poly_f64` | `f64` | `72004.7` | `935.1` | `250.0` | `288.02x` | `3.74x` | `1293 B -> 461 B` (-64.3%) |
| `harmonic_sum_f64` | `f64` | `30304.7` | `228.8` | `112.1` | `270.34x` | `2.04x` | `550 B -> 262 B` (-52.4%) |
| `newton_sqrt_f64` | `f64` | `69307.9` | `716.2` | `216.9` | `319.54x` | `3.30x` | `1206 B -> 566 B` (-53.1%) |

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
- **Deterministic compiler metrics reproduced bit-for-bit identically** across Phase 7D, Phase 13 (`e50d6d80`), Phase 14 (`5a3af29f`), and Phase 17C (`c7ffd874`): exact 3-tier outputs across all 7 prior kernels, Tier 1 & Tier 2 emitted x86-64 code sizes (`-52.4%` to `-70.7%`), register allocation counts, IR optimization totals, W^X (`PAGE_EXECUTE_READ`), and PE32+ SEH (`RtlLookupFunctionEntry`) verification.
- **New Phase 16D showcase kernels (`array_dot_f64`, `sqrt_inlined_norm_f64`)** extend the suite to **9 verified kernels** (4 `i64` + 5 `f64`), proving bit-exact `f64::to_bits()` parity (`0x40f526147ae147ab`, `0x41a398285e881ed3`), managed `double[]` SSE2 array JIT + GC safepoint root survival (`10.87x` Tier 2 vs Tier 0, `-36.4%` code size), and Tier 2 small-leaf function inlining (`1`) + LICM (`4`) + native Windows x64 SSE2 `SQRTSD`/branchless `Abs` intrinsics (`579.49x` Tier 2 vs Tier 0, `2.36x` Tier 2 vs Tier 1, `-48.5%` code size).

## Notes on Honest Interpretation

- These numbers measure **steady-state execution** of FORGE's Tier 0 reference CIL interpreter (`forge-interpreter`), Tier 1 baseline custom Windows x64 JIT (`OptLevel::Tier1Baseline`), and Tier 2 optimizing custom Windows x64 JIT (`OptLevel::Tier2Optimizing`: multi-pass `forge-ir` SSA optimizer with Phase 16D small-leaf inlining, LICM, and integer strength reduction + linear-scan & loop-weighted GPR/`XMM` register allocation + direct register-to-register x64 & scalar SSE2/`SQRTSD`/`Abs`/`Min`/`Max` codegen, zero Cranelift) on pure integer compute, recursive call, scalar IEEE-754 `f64`, managed `double[]` array, and inlined SSE2 math workloads.
- One-time compilation + W^X sealing + `RtlAddFunctionTable` SEH registration latency is measured and reported separately (Phase 17C 9-kernel reproduction: `jit_compile_us`: `113.3 µs`–`458.7 µs` for Tier 1; `tier2_compile_us`: `166.1 µs`–`604.5 µs` for Tier 2).
- Tier 2 shrinks emitted x86-64 machine code by **36.4%–70.7%** across all 9 kernels by eliminating stack-slot round-trips, folding constants/immediates, coalescing local reads, inlining small pure leaf callees, hoisting loop-invariant expressions into preheaders, and keeping hot loop variables in Windows x64 non-volatile GPRs (`RBX`, `R12`–`R15`, `RSI`, `RDI`) and callee-saved SSE2 registers (`XMM6`–`XMM15` with `UWOP_SAVE_XMM128` SEH unwind records).
- These measurements do **not** claim parity with `.NET 10` RyuJIT bounds-check elimination, inline unchecked array element loads/stores, multi-level heuristic inlining, or AVX2/SIMD vectorization.
