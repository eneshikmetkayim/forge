# FORGE Tier 0 Interpreter vs Tier 1 Baseline vs Tier 2 Optimizing Windows x64 JIT Benchmark Results

> **Latest Independent Reproduction:** Phase 22C / Post-Phase 21C BCE + Dominator CSE (`2026-12-27`, based on `origin/main` commit `67e1693861a7b57724c1909f8c4b39fde3e9c066`, post-PR #69 Phase 21C Tier 2 dominator-scoped CSE, sound inductive loop Bounds-Check Elimination (BCE), and `BitOperations` native x64 `rol`/`ror`/`bsf`/`bsr` + post-PR #71 Phase 22B)  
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

## Phase 22C (Post-Phase 21C Dominator CSE & Sound Inductive BCE) 9-Kernel Release Reproduction

### Measured Environment

| Property | Value |
|---|---|
| **Base `origin/main` Commit SHA** | `67e1693861a7b57724c1909f8c4b39fde3e9c066` (post-PR #69 Phase 21C Tier 2 BCE + Dominator CSE + `BitOperations` & post-PR #71 Phase 22B) |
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
| `fib_iter` | `i64` | `n=90, repeats=400` | `4800324486099460296` | `37000.8` | `143.0` | `29.4` | `31.9` | **258.75x** | **1258.53x** | **4.86x** | `287.0 / 593.2` | `747 B -> 284 B` (-62.0%) | `15` | `10` (`0 / 0`) | Verified |
| `prime_count` | `i64` | `limit=4000` | `550` | `42793.3` | `144.0` | `93.9` | `105.0` | **297.18x** | **455.73x** | **1.53x** | `128.0 / 314.9` | `682 B -> 348 B` (-49.0%) | `10` | `1` (`0 / 0`) | Verified |
| `gcd_batch` | `i64` | `count=2000` | `3000` | `66852.3` | `187.9` | `97.2` | `116.2` | **355.79x** | **687.78x** | **1.93x** | `191.4 / 447.6` | `861 B -> 416 B` (-51.7%) | `16` | `9` (`0 / 0`) | Verified |
| `sum_loop` | `i64` | `n=50000` | `3739094312` | `100866.9` | `466.7` | `78.6` | `88.0` | **216.13x** | **1283.29x** | **5.94x** | `112.3 / 334.9` | `509 B -> 160 B` (-68.6%) | `10` | `10` (`0 / 0`) | Verified |
| `horner_poly_f64` | `f64` | `x=1.05, repeats=20000` | `31887.897752266956` (`0x40df23f974c5ec9f`) | `109513.9` | `1345.6` | `290.8` | `399.2` | **81.39x** | **376.60x** | **4.63x** | `176.2 / 440.0` | `1293 B -> 477 B` (-63.1%) | `24` | `25` (`0 / 0`) | Verified |
| `harmonic_sum_f64` | `f64` | `n=25000` | `0.4291836740050813` (`0x3fdb77beccf50d82`) | `38374.9` | `329.5` | `140.8` | `165.0` | **116.46x** | **272.55x** | **2.34x** | `133.9 / 268.2` | `550 B -> 278 B` (-49.5%) | `10` | `4` (`0 / 0`) | Verified |
| `newton_sqrt_f64` | `f64` | `count=4000` | `188624.83875061956` (`0x41070686b5c2e284`) | `101676.1` | `1114.7` | `328.5` | `346.4` | **91.21x** | **309.52x** | **3.39x** | `209.1 / 595.8` | `1206 B -> 598 B` (-50.4%) | `22` | `4` (`0 / 0`) | Verified |
| `array_dot_f64` | `f64` | `len=512, rep=40` | `86625.27999999996` (`0x40f526147ae147ab`) | `40164.7` | `4236.6` | `36.4` | `51.6` | **9.48x** | **1103.43x** | **116.39x** | `204.6 / 913.5` | `2507 B -> 1691 B` (-32.5%) | `35` | `25` (`0 / 0`) | Verified |
| `sqrt_inlined_norm_f64` | `f64` | `count=15000` | `164369455.26586017` (`0x41a398285e881ed3`) | `335563.4` | `807.7` | `195.2` | `251.9` | **415.46x** | **1719.07x** | **4.14x** | `187.5 / 737.5` | `1188 B -> 628 B` (-47.1%) | `33` | `18` (`1 / 4`) | Verified |

**Summary highlights (9-kernel Phase 22C / Post-Phase 21C Release reproduction):**
- **Post-Phase 21C BCE + Dominator CSE `array_dot_f64` (`double[]` fast-path SSE2 JIT):** Sound inductive loop Bounds-Check Elimination (BCE) and dominator-scoped Common Subexpression Elimination (CSE) raised `tier2_opt_total` from `19` (Phase 18D/19B) to **`25`**, cut register pressure from `37` to **`35`**, and shrank Tier 2 emitted x86-64 code by a further **`-160 B`** (`1851 B -> 1691 B`, now **`-32.5%`** vs Tier 1's `2507 B`, up from `-26.2%` in Phase 18D/19B). Sustained **`1103.43x`** Tier 2 vs Tier 0 (**`36.4 µs`** median, **`116.39x`** over Tier 1 — holding ~100x over pre-Phase 18D's `3642.7 µs` / `10.87x`) with bit-exact `f64::to_bits()` parity (`0x40f526147ae147ab`) and live GC safepoint root preservation.
- **Integer (`i64`) kernels (`fib_iter`, `prime_count`, `gcd_batch`, `sum_loop`):** Tier 2 vs Tier 0 speedups of **`455.73x`–`1283.29x`** (**`1.53x`–`5.94x`** over Tier 1; **`216.13x`–`355.79x`** Tier 1 vs Tier 0) with x86-64 code-size reductions of **`-49.0%` to `-68.6%`**.
- **Scalar IEEE-754 `f64` SSE2 kernels (`horner_poly_f64`, `harmonic_sum_f64`, `newton_sqrt_f64`):** Bit-exact `f64::to_bits()` parity across all 3 tiers (`0x40df23f974c5ec9f`, `0x3fdb77beccf50d82`, `0x41070686b5c2e284`), Tier 2 vs Tier 0 speedups of **`272.55x`–`376.60x`** (**`2.34x`–`4.63x`** over Tier 1; **`81.39x`–`116.46x`** Tier 1 vs Tier 0), and x86-64 SSE2 code-size reductions of **`-49.5%` to `-63.1%`**.
- **`sqrt_inlined_norm_f64` (Tier 2 inlining + LICM + native SSE2 `SQRTSD`/`Abs`):** Tier 2 inlines `LeafNormStep` (`tier2_functions_inlined = 1`), hoists 4 loop-invariant expressions into the preheader (`tier2_loop_invariants_hoisted = 4`, `tier2_opt_total = 18`), lowers `Math.Sqrt` to native SSE2 `SQRTSD` and `Math.Abs` to branchless SSE2 sign-bit masking, shrinks native code by **`-47.1%`** (`1188 B -> 628 B`), and achieves **`1719.07x`** speedup over Tier 0 (**`4.14x`** over Tier 1; **`415.46x`** Tier 1 vs Tier 0; `195.2 µs` median) with bit-exact `f64::to_bits()` parity (`0x41a398285e881ed3`).
- **Security & ABI invariants:** All **9 / 9 kernels** verified `verified_equal == true`, `jit_compiled_methods > 0` (`2` methods on `gcd_batch` and `sqrt_inlined_norm_f64`), strict W^X (`PAGE_EXECUTE_READ` via `VirtualQuery`) on both Tier 1 and Tier 2, and live Windows x64 SEH unwind entries (`RtlLookupFunctionEntry`) on both Tier 1 and Tier 2.

### Exact Raw JSON Output Captured (Phase 22C / Post-Phase 21C, base `67e1693861a7b57724c1909f8c4b39fde3e9c066`)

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
      "jit_compile_us": 287.0,
      "tier2_compile_us": 593.2,
      "tier1_code_size_bytes": 747,
      "tier2_code_size_bytes": 284,
      "tier2_registers_allocated": 15,
      "tier2_opt_total": 10,
      "tier2_functions_inlined": 0,
      "tier2_loop_invariants_hoisted": 0,
      "tier0_median_us": 37000.8,
      "tier0_p95_us": 42024.0,
      "tier1_median_us": 143.0,
      "tier1_p95_us": 167.5,
      "tier2_median_us": 29.4,
      "tier2_p95_us": 31.9,
      "speedup_median_x": 258.75,
      "tier2_vs_tier0_speedup_x": 1258.53,
      "tier2_vs_tier1_speedup_x": 4.86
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
      "jit_compile_us": 128.0,
      "tier2_compile_us": 314.9,
      "tier1_code_size_bytes": 682,
      "tier2_code_size_bytes": 348,
      "tier2_registers_allocated": 10,
      "tier2_opt_total": 1,
      "tier2_functions_inlined": 0,
      "tier2_loop_invariants_hoisted": 0,
      "tier0_median_us": 42793.3,
      "tier0_p95_us": 44379.9,
      "tier1_median_us": 144.0,
      "tier1_p95_us": 180.8,
      "tier2_median_us": 93.9,
      "tier2_p95_us": 105.0,
      "speedup_median_x": 297.18,
      "tier2_vs_tier0_speedup_x": 455.73,
      "tier2_vs_tier1_speedup_x": 1.53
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
      "jit_compile_us": 191.4,
      "tier2_compile_us": 447.6,
      "tier1_code_size_bytes": 861,
      "tier2_code_size_bytes": 416,
      "tier2_registers_allocated": 16,
      "tier2_opt_total": 9,
      "tier2_functions_inlined": 0,
      "tier2_loop_invariants_hoisted": 0,
      "tier0_median_us": 66852.3,
      "tier0_p95_us": 70649.5,
      "tier1_median_us": 187.9,
      "tier1_p95_us": 213.2,
      "tier2_median_us": 97.2,
      "tier2_p95_us": 116.2,
      "speedup_median_x": 355.79,
      "tier2_vs_tier0_speedup_x": 687.78,
      "tier2_vs_tier1_speedup_x": 1.93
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
      "jit_compile_us": 112.3,
      "tier2_compile_us": 334.9,
      "tier1_code_size_bytes": 509,
      "tier2_code_size_bytes": 160,
      "tier2_registers_allocated": 10,
      "tier2_opt_total": 10,
      "tier2_functions_inlined": 0,
      "tier2_loop_invariants_hoisted": 0,
      "tier0_median_us": 100866.9,
      "tier0_p95_us": 110813.9,
      "tier1_median_us": 466.7,
      "tier1_p95_us": 490.1,
      "tier2_median_us": 78.6,
      "tier2_p95_us": 88.0,
      "speedup_median_x": 216.13,
      "tier2_vs_tier0_speedup_x": 1283.29,
      "tier2_vs_tier1_speedup_x": 5.94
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
      "jit_compile_us": 176.2,
      "tier2_compile_us": 440.0,
      "tier1_code_size_bytes": 1293,
      "tier2_code_size_bytes": 477,
      "tier2_registers_allocated": 24,
      "tier2_opt_total": 25,
      "tier2_functions_inlined": 0,
      "tier2_loop_invariants_hoisted": 0,
      "tier0_median_us": 109513.9,
      "tier0_p95_us": 115303.0,
      "tier1_median_us": 1345.6,
      "tier1_p95_us": 1638.5,
      "tier2_median_us": 290.8,
      "tier2_p95_us": 399.2,
      "speedup_median_x": 81.39,
      "tier2_vs_tier0_speedup_x": 376.6,
      "tier2_vs_tier1_speedup_x": 4.63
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
      "jit_compile_us": 133.9,
      "tier2_compile_us": 268.2,
      "tier1_code_size_bytes": 550,
      "tier2_code_size_bytes": 278,
      "tier2_registers_allocated": 10,
      "tier2_opt_total": 4,
      "tier2_functions_inlined": 0,
      "tier2_loop_invariants_hoisted": 0,
      "tier0_median_us": 38374.9,
      "tier0_p95_us": 45720.7,
      "tier1_median_us": 329.5,
      "tier1_p95_us": 462.7,
      "tier2_median_us": 140.8,
      "tier2_p95_us": 165.0,
      "speedup_median_x": 116.46,
      "tier2_vs_tier0_speedup_x": 272.55,
      "tier2_vs_tier1_speedup_x": 2.34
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
      "jit_compile_us": 209.1,
      "tier2_compile_us": 595.8,
      "tier1_code_size_bytes": 1206,
      "tier2_code_size_bytes": 598,
      "tier2_registers_allocated": 22,
      "tier2_opt_total": 4,
      "tier2_functions_inlined": 0,
      "tier2_loop_invariants_hoisted": 0,
      "tier0_median_us": 101676.1,
      "tier0_p95_us": 109016.7,
      "tier1_median_us": 1114.7,
      "tier1_p95_us": 1198.3,
      "tier2_median_us": 328.5,
      "tier2_p95_us": 346.4,
      "speedup_median_x": 91.21,
      "tier2_vs_tier0_speedup_x": 309.52,
      "tier2_vs_tier1_speedup_x": 3.39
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
      "jit_compile_us": 204.6,
      "tier2_compile_us": 913.5,
      "tier1_code_size_bytes": 2507,
      "tier2_code_size_bytes": 1691,
      "tier2_registers_allocated": 35,
      "tier2_opt_total": 25,
      "tier2_functions_inlined": 0,
      "tier2_loop_invariants_hoisted": 0,
      "tier0_median_us": 40164.7,
      "tier0_p95_us": 43311.5,
      "tier1_median_us": 4236.6,
      "tier1_p95_us": 4758.8,
      "tier2_median_us": 36.4,
      "tier2_p95_us": 51.6,
      "speedup_median_x": 9.48,
      "tier2_vs_tier0_speedup_x": 1103.43,
      "tier2_vs_tier1_speedup_x": 116.39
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
      "jit_compile_us": 187.5,
      "tier2_compile_us": 737.5,
      "tier1_code_size_bytes": 1188,
      "tier2_code_size_bytes": 628,
      "tier2_registers_allocated": 33,
      "tier2_opt_total": 18,
      "tier2_functions_inlined": 1,
      "tier2_loop_invariants_hoisted": 4,
      "tier0_median_us": 335563.4,
      "tier0_p95_us": 355083.1,
      "tier1_median_us": 807.7,
      "tier1_p95_us": 907.4,
      "tier2_median_us": 195.2,
      "tier2_p95_us": 251.9,
      "speedup_median_x": 415.46,
      "tier2_vs_tier0_speedup_x": 1719.07,
      "tier2_vs_tier1_speedup_x": 4.14
    }
  ]
}
```

## Historical Snapshot Comparison (Phase 19B, Phase 17C, Phase 14 `14F`, Phase 13 `P13-02` & Phase 7D Reference)

The tables below preserve the earlier Release snapshots on the same hardware class (`AMD Ryzen 7 8845HS`, Windows 11 x64, `rustc 1.100.0`, `.NET 10.0.405`) for side-by-side comparison against the Phase 22C (`67e16938`) 9-kernel reproduction above:

### Phase 19B / Phase 18D (`eff0553510b0aa35165adc2f76a341f077f62e15`) 9-Kernel Snapshot (Pre-Phase 21C BCE & Dominator CSE)

| Kernel | Kind | Phase 19B T0 Med (µs) | Phase 19B T1 Med (µs) | Phase 19B T2 Med (µs) | Phase 19B T2 / T0 | Phase 19B T2 / T1 | Code Size (T1 -> T2) |
|---|---|---:|---:|---:|---:|---:|---:|
| `fib_iter` | `i64` | `35946.8` | `134.1` | `17.8` | `2019.48x` | `7.53x` | `747 B -> 284 B` (-62.0%) |
| `prime_count` | `i64` | `39951.9` | `152.5` | `101.6` | `393.23x` | `1.50x` | `682 B -> 348 B` (-49.0%) |
| `gcd_batch` | `i64` | `62496.9` | `164.0` | `140.8` | `443.87x` | `1.16x` | `861 B -> 416 B` (-51.7%) |
| `sum_loop` | `i64` | `89140.5` | `381.0` | `57.7` | `1544.90x` | `6.60x` | `509 B -> 160 B` (-68.6%) |
| `horner_poly_f64` | `f64` | `95692.9` | `1213.4` | `360.7` | `265.30x` | `3.36x` | `1293 B -> 477 B` (-63.1%) |
| `harmonic_sum_f64` | `f64` | `40700.5` | `302.9` | `160.2` | `254.06x` | `1.89x` | `550 B -> 278 B` (-49.5%) |
| `newton_sqrt_f64` | `f64` | `97161.6` | `843.4` | `317.9` | `305.64x` | `2.65x` | `1206 B -> 598 B` (-50.4%) |
| `array_dot_f64` | `f64` | `40204.8` | `4311.5` | `36.1` | `1113.71x` | `119.43x` | `2507 B -> 1851 B` (-26.2%) |
| `sqrt_inlined_norm_f64` | `f64` | `148363.9` | `831.0` | `239.9` | `618.44x` | `3.46x` | `1188 B -> 628 B` (-47.1%) |

### Phase 17C (`c7ffd874d26b1d26819960a2584fcff7f4670f31`) 9-Kernel Snapshot (Pre-Phase 18D Fast-Path Arrays)

| Kernel | Kind | Phase 17C T0 Med (µs) | Phase 17C T1 Med (µs) | Phase 17C T2 Med (µs) | Phase 17C T2 / T0 | Phase 17C T2 / T1 | Code Size (T1 -> T2) |
|---|---|---:|---:|---:|---:|---:|---:|
| `fib_iter` | `i64` | `38075.2` | `165.6` | `36.3` | `1048.90x` | `4.56x` | `747 B -> 255 B` (-65.9%) |
| `prime_count` | `i64` | `40421.6` | `185.1` | `99.8` | `405.03x` | `1.85x` | `682 B -> 323 B` (-52.6%) |
| `gcd_batch` | `i64` | `62895.1` | `205.7` | `133.9` | `469.72x` | `1.54x` | `861 B -> 400 B` (-53.5%) |
| `sum_loop` | `i64` | `94177.6` | `269.0` | `59.3` | `1588.16x` | `4.54x` | `509 B -> 149 B` (-70.7%) |
| `horner_poly_f64` | `f64` | `102324.0` | `1400.0` | `360.6` | `283.76x` | `3.88x` | `1293 B -> 461 B` (-64.3%) |
| `harmonic_sum_f64` | `f64` | `42209.1` | `308.0` | `159.9` | `263.97x` | `1.93x` | `550 B -> 262 B` (-52.4%) |
| `newton_sqrt_f64` | `f64` | `97723.1` | `856.4` | `323.9` | `301.71x` | `2.64x` | `1206 B -> 566 B` (-53.1%) |
| `array_dot_f64` | `f64` | `39582.0` | `3891.3` | `3642.7` | `10.87x` | `1.07x` | `2507 B -> 1595 B` (-36.4%) |
| `sqrt_inlined_norm_f64` | `f64` | `142437.6` | `579.5` | `245.8` | `579.49x` | `2.36x` | `1188 B -> 612 B` (-48.5%) |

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
- **Exact numeric & security invariants reproduced bit-for-bit identically** across Phase 7D, Phase 13 (`e50d6d80`), Phase 14 (`5a3af29f`), Phase 17C (`c7ffd874`), Phase 19B (`eff05535`), and Phase 22C (`67e16938`): exact 3-tier outputs across all 9 kernels (including all 5 `f64::to_bits()` patterns), Tier 1 baseline code sizes, W^X (`PAGE_EXECUTE_READ`), and PE32+ SEH (`RtlLookupFunctionEntry`) verification.
- **Phase 21C sound inductive BCE & dominator-scoped CSE further tightened `array_dot_f64`:** Building on Phase 18D's packed primitive `ArrayStorage` + preheader-hoisted array views (which transformed `array_dot_f64` from `3642.7 µs` / `10.87x` in Phase 17C to `36.1 µs` / `1113.71x` in Phase 19B), Phase 21C's BCE + dominator CSE increased `tier2_opt_total` (`19 -> 25`), reduced register allocation count (`37 -> 35`), and shrank Tier 2 x86-64 code size by **`-160 B`** (`1851 B -> 1691 B`, **`-32.5%`** vs Tier 1) while maintaining **`36.4 µs`** median (**`1103.43x`** T2/T0, **`116.39x`** T2/T1) with exact bit-for-bit parity and GC safepoint safety.
- **Phase 18D L1-cached inline safepoint check + Phase 16D/21C Tier 2 passes sustain 272x–1719x Tier 2 speedups across the suite:** All 9 kernels remain **`-32.5%` to `-68.6%`** smaller than Tier 1 baseline machine code, with `sqrt_inlined_norm_f64` reaching **`1719.07x`** T2/T0 (`195.2 µs` median, `4.14x` vs Tier 1), `sum_loop` reaching **`1283.29x`**, and `fib_iter` reaching **`1258.53x`**.

## Notes on Honest Interpretation

- These numbers measure **steady-state execution** of FORGE's Tier 0 reference CIL interpreter (`forge-interpreter`), Tier 1 baseline custom Windows x64 JIT (`OptLevel::Tier1Baseline`), and Tier 2 optimizing custom Windows x64 JIT (`OptLevel::Tier2Optimizing`: multi-pass `forge-ir` SSA optimizer with Phase 16D small-leaf inlining, LICM, and integer strength reduction + Phase 18D packed primitive `ArrayStorage`, loop-preheader array view hoisting, inline bounds-checked `int[]`/`float[]`/`double[]` loads/stores, and L1-cached inline GC safepoint checks + Phase 21C dominator-scoped CSE, sound inductive loop Bounds-Check Elimination (BCE), and `System.Numerics.BitOperations` native x64 `rol`/`ror`/`bsf`/`bsr` + linear-scan & loop-weighted GPR/`XMM` register allocation + direct register-to-register x64 & scalar SSE2/`SQRTSD`/`Abs`/`Min`/`Max` codegen, zero Cranelift) on pure integer compute, recursive call, scalar IEEE-754 `f64`, managed `double[]` array, and inlined SSE2 math workloads.
- One-time compilation + W^X sealing + `RtlAddFunctionTable` SEH registration latency is measured and reported separately (Phase 22C 9-kernel reproduction: `jit_compile_us`: `112.3 µs`–`287.0 µs` for Tier 1; `tier2_compile_us`: `268.2 µs`–`913.5 µs` for Tier 2).
- Tier 2 shrinks emitted x86-64 machine code by **32.5%–68.6%** across all 9 kernels by eliminating stack-slot round-trips, folding constants/immediates, eliminating redundant expressions via dominator-scoped CSE, eliminating proven in-bounds checks in inductive array loops via sound BCE, coalescing local reads, inlining small pure leaf callees, hoisting loop-invariant expressions and primitive array views into preheaders, and keeping hot loop variables in Windows x64 non-volatile GPRs (`RBX`, `R12`–`R15`, `RSI`, `RDI`) and callee-saved SSE2 registers (`XMM6`–`XMM15` with `UWOP_SAVE_XMM128` SEH unwind records).
- These measurements do **not** claim parity with `.NET 10` RyuJIT cross-assembly heuristic inlining, escape analysis / stack allocation, profile-guided optimization (PGO), or AVX2/SIMD vectorization.
