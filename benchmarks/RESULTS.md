# FORGE Tier 0 Interpreter vs Tier 1 Baseline vs Tier 2 Optimizing Windows x64 JIT Benchmark Results

> **Latest Independent Reproduction:** Phase 24C — 11-Kernel Release Suite (`2026-12-27`, based on `origin/main` commit `5be974dfe1b214169fc63015a902b625b902f663`, post-PR #75 Phase 23C Tier 2 packed `ArrayStorage::I64` (`long[]`) fast-path + inductive BCE & post-PR #77 Phase 24B 11-kernel `forge-bench` expansion with `tier2_bounds_checks_eliminated` & `tier2_cse_eliminated` telemetry)  
> **Build Profile:** `release` (`cfg!(debug_assertions) == false`, optimized)  
> **Methodology:** Every kernel (6 integer `i64` kernels including `array_mix_i64` and `bitops_hash_u64` + 5 IEEE-754 `f64` SSE2/array/intrinsic/inlined kernels) is compiled from real `net10.0` C# source via Microsoft's `.NET 10 LTS` SDK (`Release` configuration) into a temporary directory cleaned automatically via RAII. Before any timing begins, `forge-bench` proves exact 3-tier numeric output equality (`Tier 0 == Tier 1 == Tier 2`, including bit-exact `f64::to_bits()` parity on all 5 IEEE-754 `f64` kernels), confirms `jit_compiled_methods > 0`, verifies live Windows x64 SEH registration via `RtlLookupFunctionEntry` (covering `UWOP_PUSH_NONVOL` and `UWOP_SAVE_XMM128`), and confirms strict W^X `PAGE_EXECUTE_READ` page protection via `VirtualQuery` for both Tier 1 and Tier 2 native modules. For `array_dot_f64` and `array_mix_i64`, pre-timing verification also forces a live `GcHeap::collect` cycle (`with_force_collect_once(true)`) to prove GC safepoint root preservation across managed `double[]` and `long[]` allocations.

## Exact Reproduction Command

```powershell
cargo run --release -p forge-bench -- --warmup 3 --iterations 25 --json
```

For a human-readable Markdown table instead of JSON:

```powershell
cargo run --release -p forge-bench -- --warmup 3 --iterations 25
```

For fast smoke verification (used in CI; verifies all 11 kernels' 3-tier parity, bit-exact `f64::to_bits()`, SEH, W^X, register allocation, Tier 2 small-leaf inlining + LICM on `sqrt_inlined_norm_f64`, Tier 2 inductive BCE on `array_dot_f64` & `array_mix_i64`, Tier 2 dominator CSE on `bitops_hash_u64`, code-size reduction, and JSON schema without asserting brittle wall-clock thresholds):

```powershell
cargo run --release -p forge-bench -- --smoke --json
```

## Phase 24C (11-Kernel Suite: Post-Phase 23C `long[]` BCE & Phase 24B BCE/CSE Telemetry) Release Reproduction

### Measured Environment

| Property | Value |
|---|---|
| **Base `origin/main` Commit SHA** | `5be974dfe1b214169fc63015a902b625b902f663` (post-PR #75 Phase 23C `long[]` `ArrayStorage::I64` fast-path + inductive BCE & post-PR #77 Phase 24B 11-kernel `forge-bench`) |
| **Recorded Date** | `2026-12-27` |
| **OS** | Microsoft Windows 11 Pro (`Microsoft Windows NT 10.0.26300.0`, Build `26300`, 64-bit) |
| **CPU** | AMD Ryzen 7 8845HS w/ Radeon 780M Graphics (8 physical cores / 16 logical processors, 3801 MHz max clock) |
| **Target Triple** | `x86_64-pc-windows-msvc` |
| **Rust Toolchain** | `rustc 1.100.0 (0ef1bc386 2026-11-09)` / `cargo 1.100.0 (3acc79c0c 2026-11-05)` |
| **Reference `.NET` SDK / Runtime** | `10.0.405` / `Microsoft.NETCore.App 10.0.16` (`.NET 10 LTS`) |
| **Exact Command** | `cargo run --release -p forge-bench -- --warmup 3 --iterations 25 --json` |
| **Build Profile** | `release` (`cfg!(debug_assertions) == false`) |
| **Warmup / Measured Iterations** | `3` warmup / `25` measured iterations per kernel (`--smoke --json` also verified with exit `0`) |

### Freshly Measured 11-Kernel Release-Mode Results (Tier 0 vs Tier 1 vs Tier 2)

| Kernel | Kind | Inputs | Verified Output (T0 == T1 == T2) | Tier 0 Median (µs) | Tier 1 Median (µs) | Tier 2 Median (µs) | Tier 2 P95 (µs) | T1 / T0 Speedup | T2 / T0 Speedup | T2 / T1 Speedup | Compile Time (T1 / T2 µs) | Code Size (T1 -> T2) | Regs Alloc | IR Opts (Inl / LICM) | `tier2_bounds_checks_eliminated` (BCE) | `tier2_cse_eliminated` (CSE) | W^X & SEH |
|---|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|:---:|
| `fib_iter` | `i64` | `n=90, repeats=400` | `4800324486099460296` | `39607.4` | `153.0` | `44.9` | `48.7` | **258.87x** | **882.12x** | **3.41x** | `482.6 / 870.7` | `747 B -> 284 B` (-62.0%) | `15` | `10` (`0 / 0`) | `0` | `0` | Verified |
| `prime_count` | `i64` | `limit=4000` | `550` | `41525.5` | `156.8` | `97.2` | `105.0` | **264.83x** | **427.22x** | **1.61x** | `132.9 / 449.1` | `682 B -> 348 B` (-49.0%) | `10` | `1` (`0 / 0`) | `0` | `0` | Verified |
| `gcd_batch` | `i64` | `count=2000` | `3000` | `60921.5` | `204.9` | `143.2` | `158.7` | **297.32x** | **425.43x** | **1.43x** | `168.5 / 413.0` | `861 B -> 416 B` (-51.7%) | `16` | `9` (`0 / 0`) | `0` | `0` | Verified |
| `sum_loop` | `i64` | `n=50000` | `3739094312` | `93981.5` | `435.7` | `85.5` | `89.1` | **215.70x** | **1099.20x** | **5.10x** | `131.2 / 307.4` | `509 B -> 160 B` (-68.6%) | `10` | `10` (`0 / 0`) | `0` | `0` | Verified |
| `horner_poly_f64` | `f64` | `x=1.05, repeats=20000` | `31887.897752266956` (`0x40df23f974c5ec9f`) | `101902.8` | `1344.5` | `362.9` | `384.7` | **75.79x** | **280.80x** | **3.70x** | `176.2 / 507.6` | `1293 B -> 477 B` (-63.1%) | `24` | `25` (`0 / 0`) | `0` | `0` | Verified |
| `harmonic_sum_f64` | `f64` | `n=25000` | `0.4291836740050813` (`0x3fdb77beccf50d82`) | `42010.5` | `259.1` | `160.7` | `166.6` | **162.14x** | **261.42x** | **1.61x** | `105.7 / 198.0` | `550 B -> 278 B` (-49.5%) | `10` | `4` (`0 / 0`) | `0` | `0` | Verified |
| `newton_sqrt_f64` | `f64` | `count=4000` | `188624.83875061956` (`0x41070686b5c2e284`) | `101421.9` | `1184.6` | `329.6` | `354.0` | **85.62x** | **307.71x** | **3.59x** | `184.9 / 778.2` | `1206 B -> 598 B` (-50.4%) | `22` | `4` (`0 / 0`) | `0` | `0` | Verified |
| `array_dot_f64` | `f64` | `len=512, rep=40` | `86625.27999999996` (`0x40f526147ae147ab`) | `48318.1` | `4705.3` | `40.6` | `91.2` | **10.27x** | **1190.10x** | **115.89x** | `331.6 / 971.2` | `2507 B -> 1691 B` (-32.5%) | `35` | `25` (`0 / 0`) | **`4`** | **`1`** | Verified |
| `sqrt_inlined_norm_f64` | `f64` | `count=15000` | `164369455.26586017` (`0x41a398285e881ed3`) | `301325.8` | `844.3` | `245.2` | `259.3` | **356.89x** | **1228.90x** | **3.44x** | `178.7 / 1473.5` | `1188 B -> 628 B` (-47.1%) | `33` | `18` (`1 / 4`) | `0` | `0` | Verified |
| `array_mix_i64` | `i64` | `len=512, rep=40` | `-3733614969423986048` | `169240.2` | `3150.4` | `35.4` | `44.2` | **53.72x** | **4780.80x** | **88.99x** | `152.0 / 673.6` | `1943 B -> 986 B` (-49.3%) | `30` | `26` (`0 / 0`) | **`2`** | **`1`** | Verified |
| `bitops_hash_u64` | `i64` | `rounds=25000` | `7788499344537554076` | `872581.7` | `634.0` | `189.0` | `208.1` | **1376.31x** | **4616.83x** | **3.35x** | `204.3 / 1079.6` | `1762 B -> 497 B` (-71.8%) | `29` | `40` (`0 / 0`) | `0` | **`5`** | Verified |

**Summary highlights (11-kernel Phase 24C Release reproduction):**
- **New `array_mix_i64` (Phase 23C packed `ArrayStorage::I64` `long[]` fast-path + inductive BCE + `BitOperations.RotateLeft/Right` x64 `rol`/`ror`):** Achieves **`4780.80x`** Tier 2 vs Tier 0 (**`88.99x`** over Tier 1; **`35.4 µs`** median vs `3150.4 µs` Tier 1 and `169240.2 µs` Tier 0) while eliminating **`2`** proven in-bounds checks via inductive BCE (`tier2_bounds_checks_eliminated = 2`), **`1`** redundant expression via dominator CSE (`tier2_cse_eliminated = 1`), **`26`** total IR optimizations, and shrinking emitted x86-64 code by **`-49.3%`** (`1943 B -> 986 B`), with exact 3-tier 64-bit output parity (`-3733614969423986048`) and live GC safepoint root preservation.
- **New `bitops_hash_u64` (Phase 21C `System.Numerics.BitOperations` native x64 `rol`/`ror`/`bsf`/`bsr` + Tier 2 Dominator CSE):** Achieves **`4616.83x`** Tier 2 vs Tier 0 (**`3.35x`** over Tier 1; **`1376.31x`** Tier 1 vs Tier 0; **`189.0 µs`** median vs `634.0 µs` Tier 1 and `872581.7 µs` Tier 0) with **`5`** dominator-scoped CSE eliminations (`tier2_cse_eliminated = 5`, `tier2_opt_total = 40`) and the largest code-size reduction in the suite at **`-71.8%`** (`1762 B -> 497 B`), matching exact 64-bit output (`7788499344537554076`) across all 3 tiers.
- **`array_dot_f64` (`double[]` fast-path SSE2 JIT + BCE + CSE):** Now explicitly reports **`tier2_bounds_checks_eliminated = 4`** and **`tier2_cse_eliminated = 1`** (`tier2_opt_total = 25`), delivering **`1190.10x`** Tier 2 vs Tier 0 (**`115.89x`** over Tier 1; **`40.6 µs`** median) and **`-32.5%`** code-size reduction (`2507 B -> 1691 B`) with bit-exact `f64::to_bits()` parity (`0x40f526147ae147ab`) and live GC safepoint root preservation.
- **`sqrt_inlined_norm_f64` (Tier 2 inlining + LICM + native SSE2 `SQRTSD`/`Abs`):** Inlines `LeafNormStep` (`tier2_functions_inlined = 1`), hoists 4 loop-invariant expressions (`tier2_loop_invariants_hoisted = 4`, `tier2_opt_total = 18`), shrinks native code by **`-47.1%`** (`1188 B -> 628 B`), and achieves **`1228.90x`** Tier 2 vs Tier 0 (**`3.44x`** over Tier 1; `245.2 µs` median) with bit-exact `f64::to_bits()` parity (`0x41a398285e881ed3`).
- **Core integer (`i64`) & scalar IEEE-754 `f64` SSE2 kernels:** `fib_iter`, `prime_count`, `gcd_batch`, and `sum_loop` deliver **`425.43x`–`1099.20x`** Tier 2 vs Tier 0 (**`1.43x`–`5.10x`** over Tier 1) with **`-49.0%` to `-68.6%`** code-size reductions; `horner_poly_f64`, `harmonic_sum_f64`, and `newton_sqrt_f64` deliver **`261.42x`–`307.71x`** Tier 2 vs Tier 0 (**`1.61x`–`3.70x`** over Tier 1) with bit-exact `f64::to_bits()` parity and **`-49.5%` to `-63.1%`** code-size reductions.
- **Security & ABI invariants:** All **11 / 11 kernels** verified `verified_equal == true`, `jit_compiled_methods > 0` (`2` methods on `gcd_batch` and `sqrt_inlined_norm_f64`), strict W^X (`PAGE_EXECUTE_READ` via `VirtualQuery`) on both Tier 1 and Tier 2, and live Windows x64 SEH unwind entries (`RtlLookupFunctionEntry`) on both Tier 1 and Tier 2. Across all 11 kernels, Tier 2 shrinks emitted x86-64 machine code by **`-32.5%` to `-71.8%`**.

### Exact Raw JSON Output Captured (Phase 24C — 11-Kernel Release Suite, base `5be974dfe1b214169fc63015a902b625b902f663`)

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
      "jit_compile_us": 482.6,
      "tier2_compile_us": 870.7,
      "tier1_code_size_bytes": 747,
      "tier2_code_size_bytes": 284,
      "tier2_registers_allocated": 15,
      "tier2_opt_total": 10,
      "tier2_functions_inlined": 0,
      "tier2_loop_invariants_hoisted": 0,
      "tier2_bounds_checks_eliminated": 0,
      "tier2_cse_eliminated": 0,
      "tier0_median_us": 39607.4,
      "tier0_p95_us": 42602.5,
      "tier1_median_us": 153.0,
      "tier1_p95_us": 167.3,
      "tier2_median_us": 44.9,
      "tier2_p95_us": 48.7,
      "speedup_median_x": 258.87,
      "tier2_vs_tier0_speedup_x": 882.12,
      "tier2_vs_tier1_speedup_x": 3.41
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
      "jit_compile_us": 132.9,
      "tier2_compile_us": 449.1,
      "tier1_code_size_bytes": 682,
      "tier2_code_size_bytes": 348,
      "tier2_registers_allocated": 10,
      "tier2_opt_total": 1,
      "tier2_functions_inlined": 0,
      "tier2_loop_invariants_hoisted": 0,
      "tier2_bounds_checks_eliminated": 0,
      "tier2_cse_eliminated": 0,
      "tier0_median_us": 41525.5,
      "tier0_p95_us": 44631.6,
      "tier1_median_us": 156.8,
      "tier1_p95_us": 191.5,
      "tier2_median_us": 97.2,
      "tier2_p95_us": 105.0,
      "speedup_median_x": 264.83,
      "tier2_vs_tier0_speedup_x": 427.22,
      "tier2_vs_tier1_speedup_x": 1.61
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
      "jit_compile_us": 168.5,
      "tier2_compile_us": 413.0,
      "tier1_code_size_bytes": 861,
      "tier2_code_size_bytes": 416,
      "tier2_registers_allocated": 16,
      "tier2_opt_total": 9,
      "tier2_functions_inlined": 0,
      "tier2_loop_invariants_hoisted": 0,
      "tier2_bounds_checks_eliminated": 0,
      "tier2_cse_eliminated": 0,
      "tier0_median_us": 60921.5,
      "tier0_p95_us": 68754.8,
      "tier1_median_us": 204.9,
      "tier1_p95_us": 229.4,
      "tier2_median_us": 143.2,
      "tier2_p95_us": 158.7,
      "speedup_median_x": 297.32,
      "tier2_vs_tier0_speedup_x": 425.43,
      "tier2_vs_tier1_speedup_x": 1.43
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
      "jit_compile_us": 131.2,
      "tier2_compile_us": 307.4,
      "tier1_code_size_bytes": 509,
      "tier2_code_size_bytes": 160,
      "tier2_registers_allocated": 10,
      "tier2_opt_total": 10,
      "tier2_functions_inlined": 0,
      "tier2_loop_invariants_hoisted": 0,
      "tier2_bounds_checks_eliminated": 0,
      "tier2_cse_eliminated": 0,
      "tier0_median_us": 93981.5,
      "tier0_p95_us": 97290.5,
      "tier1_median_us": 435.7,
      "tier1_p95_us": 470.0,
      "tier2_median_us": 85.5,
      "tier2_p95_us": 89.1,
      "speedup_median_x": 215.7,
      "tier2_vs_tier0_speedup_x": 1099.2,
      "tier2_vs_tier1_speedup_x": 5.1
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
      "tier2_compile_us": 507.6,
      "tier1_code_size_bytes": 1293,
      "tier2_code_size_bytes": 477,
      "tier2_registers_allocated": 24,
      "tier2_opt_total": 25,
      "tier2_functions_inlined": 0,
      "tier2_loop_invariants_hoisted": 0,
      "tier2_bounds_checks_eliminated": 0,
      "tier2_cse_eliminated": 0,
      "tier0_median_us": 101902.8,
      "tier0_p95_us": 106862.4,
      "tier1_median_us": 1344.5,
      "tier1_p95_us": 1607.1,
      "tier2_median_us": 362.9,
      "tier2_p95_us": 384.7,
      "speedup_median_x": 75.79,
      "tier2_vs_tier0_speedup_x": 280.8,
      "tier2_vs_tier1_speedup_x": 3.7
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
      "jit_compile_us": 105.7,
      "tier2_compile_us": 198.0,
      "tier1_code_size_bytes": 550,
      "tier2_code_size_bytes": 278,
      "tier2_registers_allocated": 10,
      "tier2_opt_total": 4,
      "tier2_functions_inlined": 0,
      "tier2_loop_invariants_hoisted": 0,
      "tier2_bounds_checks_eliminated": 0,
      "tier2_cse_eliminated": 0,
      "tier0_median_us": 42010.5,
      "tier0_p95_us": 45961.3,
      "tier1_median_us": 259.1,
      "tier1_p95_us": 306.5,
      "tier2_median_us": 160.7,
      "tier2_p95_us": 166.6,
      "speedup_median_x": 162.14,
      "tier2_vs_tier0_speedup_x": 261.42,
      "tier2_vs_tier1_speedup_x": 1.61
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
      "jit_compile_us": 184.9,
      "tier2_compile_us": 778.2,
      "tier1_code_size_bytes": 1206,
      "tier2_code_size_bytes": 598,
      "tier2_registers_allocated": 22,
      "tier2_opt_total": 4,
      "tier2_functions_inlined": 0,
      "tier2_loop_invariants_hoisted": 0,
      "tier2_bounds_checks_eliminated": 0,
      "tier2_cse_eliminated": 0,
      "tier0_median_us": 101421.9,
      "tier0_p95_us": 118141.2,
      "tier1_median_us": 1184.6,
      "tier1_p95_us": 1812.5,
      "tier2_median_us": 329.6,
      "tier2_p95_us": 354.0,
      "speedup_median_x": 85.62,
      "tier2_vs_tier0_speedup_x": 307.71,
      "tier2_vs_tier1_speedup_x": 3.59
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
      "jit_compile_us": 331.6,
      "tier2_compile_us": 971.2,
      "tier1_code_size_bytes": 2507,
      "tier2_code_size_bytes": 1691,
      "tier2_registers_allocated": 35,
      "tier2_opt_total": 25,
      "tier2_functions_inlined": 0,
      "tier2_loop_invariants_hoisted": 0,
      "tier2_bounds_checks_eliminated": 4,
      "tier2_cse_eliminated": 1,
      "tier0_median_us": 48318.1,
      "tier0_p95_us": 55798.3,
      "tier1_median_us": 4705.3,
      "tier1_p95_us": 5360.7,
      "tier2_median_us": 40.6,
      "tier2_p95_us": 91.2,
      "speedup_median_x": 10.27,
      "tier2_vs_tier0_speedup_x": 1190.1,
      "tier2_vs_tier1_speedup_x": 115.89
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
      "jit_compile_us": 178.7,
      "tier2_compile_us": 1473.5,
      "tier1_code_size_bytes": 1188,
      "tier2_code_size_bytes": 628,
      "tier2_registers_allocated": 33,
      "tier2_opt_total": 18,
      "tier2_functions_inlined": 1,
      "tier2_loop_invariants_hoisted": 4,
      "tier2_bounds_checks_eliminated": 0,
      "tier2_cse_eliminated": 0,
      "tier0_median_us": 301325.8,
      "tier0_p95_us": 316573.8,
      "tier1_median_us": 844.3,
      "tier1_p95_us": 886.9,
      "tier2_median_us": 245.2,
      "tier2_p95_us": 259.3,
      "speedup_median_x": 356.89,
      "tier2_vs_tier0_speedup_x": 1228.9,
      "tier2_vs_tier1_speedup_x": 3.44
    },
    {
      "name": "array_mix_i64",
      "value_kind": "i64",
      "description": "Phase 23C long[] ArrayStorage::I64 + inductive BCE + BitOperations.RotateLeft/Right x64 rol/ror",
      "input_summary": "len=512, rep=40",
      "build_profile": "release",
      "warmup": 3,
      "iterations": 25,
      "tier0_output": -3733614969423986048,
      "tier1_output": -3733614969423986048,
      "tier2_output": -3733614969423986048,
      "verified_equal": true,
      "jit_compiled_methods": 1,
      "unwind_entry_verified": true,
      "wx_execute_read_only": true,
      "tier2_unwind_entry_verified": true,
      "tier2_wx_execute_read_only": true,
      "jit_compile_us": 152.0,
      "tier2_compile_us": 673.6,
      "tier1_code_size_bytes": 1943,
      "tier2_code_size_bytes": 986,
      "tier2_registers_allocated": 30,
      "tier2_opt_total": 26,
      "tier2_functions_inlined": 0,
      "tier2_loop_invariants_hoisted": 0,
      "tier2_bounds_checks_eliminated": 2,
      "tier2_cse_eliminated": 1,
      "tier0_median_us": 169240.2,
      "tier0_p95_us": 179759.8,
      "tier1_median_us": 3150.4,
      "tier1_p95_us": 3552.3,
      "tier2_median_us": 35.4,
      "tier2_p95_us": 44.2,
      "speedup_median_x": 53.72,
      "tier2_vs_tier0_speedup_x": 4780.8,
      "tier2_vs_tier1_speedup_x": 88.99
    },
    {
      "name": "bitops_hash_u64",
      "value_kind": "i64",
      "description": "Phase 21C BitOperations (RotateLeft/Right, PopCount, LZCNT/TZCNT, Log2) + Tier 2 Dominator CSE",
      "input_summary": "rounds=25000",
      "build_profile": "release",
      "warmup": 3,
      "iterations": 25,
      "tier0_output": 7788499344537554076,
      "tier1_output": 7788499344537554076,
      "tier2_output": 7788499344537554076,
      "verified_equal": true,
      "jit_compiled_methods": 1,
      "unwind_entry_verified": true,
      "wx_execute_read_only": true,
      "tier2_unwind_entry_verified": true,
      "tier2_wx_execute_read_only": true,
      "jit_compile_us": 204.3,
      "tier2_compile_us": 1079.6,
      "tier1_code_size_bytes": 1762,
      "tier2_code_size_bytes": 497,
      "tier2_registers_allocated": 29,
      "tier2_opt_total": 40,
      "tier2_functions_inlined": 0,
      "tier2_loop_invariants_hoisted": 0,
      "tier2_bounds_checks_eliminated": 0,
      "tier2_cse_eliminated": 5,
      "tier0_median_us": 872581.7,
      "tier0_p95_us": 1226631.4,
      "tier1_median_us": 634.0,
      "tier1_p95_us": 817.0,
      "tier2_median_us": 189.0,
      "tier2_p95_us": 208.1,
      "speedup_median_x": 1376.31,
      "tier2_vs_tier0_speedup_x": 4616.83,
      "tier2_vs_tier1_speedup_x": 3.35
    }
  ]
}
```

## Historical Snapshot Comparison (Phase 22C, Phase 19B, Phase 17C, Phase 14 `14F`, Phase 13 `P13-02` & Phase 7D Reference)

The tables below preserve the earlier Release snapshots on the same hardware class (`AMD Ryzen 7 8845HS`, Windows 11 x64, `rustc 1.100.0`, `.NET 10.0.405`) for side-by-side comparison against the Phase 24C (`5be974df`) 11-kernel reproduction above:

### Phase 22C (`67e1693861a7b57724c1909f8c4b39fde3e9c066`) 9-Kernel Snapshot (Post-Phase 21C BCE & Dominator CSE, Pre-Phase 23C `long[]` & 11-Kernel Expansion)

| Kernel | Kind | Phase 22C T0 Med (µs) | Phase 22C T1 Med (µs) | Phase 22C T2 Med (µs) | Phase 22C T2 / T0 | Phase 22C T2 / T1 | Code Size (T1 -> T2) |
|---|---|---:|---:|---:|---:|---:|---:|
| `fib_iter` | `i64` | `37000.8` | `143.0` | `29.4` | `1258.53x` | `4.86x` | `747 B -> 284 B` (-62.0%) |
| `prime_count` | `i64` | `42793.3` | `144.0` | `93.9` | `455.73x` | `1.53x` | `682 B -> 348 B` (-49.0%) |
| `gcd_batch` | `i64` | `66852.3` | `187.9` | `97.2` | `687.78x` | `1.93x` | `861 B -> 416 B` (-51.7%) |
| `sum_loop` | `i64` | `100866.9` | `466.7` | `78.6` | `1283.29x` | `5.94x` | `509 B -> 160 B` (-68.6%) |
| `horner_poly_f64` | `f64` | `109513.9` | `1345.6` | `290.8` | `376.60x` | `4.63x` | `1293 B -> 477 B` (-63.1%) |
| `harmonic_sum_f64` | `f64` | `38374.9` | `329.5` | `140.8` | `272.55x` | `2.34x` | `550 B -> 278 B` (-49.5%) |
| `newton_sqrt_f64` | `f64` | `101676.1` | `1114.7` | `328.5` | `309.52x` | `3.39x` | `1206 B -> 598 B` (-50.4%) |
| `array_dot_f64` | `f64` | `40164.7` | `4236.6` | `36.4` | `1103.43x` | `116.39x` | `2507 B -> 1691 B` (-32.5%) |
| `sqrt_inlined_norm_f64` | `f64` | `335563.4` | `807.7` | `195.2` | `1719.07x` | `4.14x` | `1188 B -> 628 B` (-47.1%) |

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
- **Exact numeric & security invariants reproduced bit-for-bit identically** across Phase 7D, Phase 13 (`e50d6d80`), Phase 14 (`5a3af29f`), Phase 17C (`c7ffd874`), Phase 19B (`eff05535`), Phase 22C (`67e16938`), and Phase 24C (`5be974df`): exact 3-tier outputs across all 11 kernels (including all 5 `f64::to_bits()` patterns and both new 64-bit integer kernels), Tier 1 baseline code sizes, W^X (`PAGE_EXECUTE_READ`), and PE32+ SEH (`RtlLookupFunctionEntry`) verification.
- **Phase 23C packed `ArrayStorage::I64` (`long[]`) + inductive BCE and Phase 21C `BitOperations` + dominator CSE headline the 11-kernel suite:** `array_mix_i64` hits **`4780.80x`** T2/T0 (**`88.99x`** T2/T1, `35.4 µs` median, `2` BCE + `1` CSE, `-49.3%` code size), while `bitops_hash_u64` hits **`4616.83x`** T2/T0 (**`3.35x`** T2/T1, `189.0 µs` median, `5` CSE, `-71.8%` code size).
- **`array_dot_f64` sustains >1100x Tier 2 acceleration with direct BCE/CSE telemetry:** `40.6 µs` median (**`1190.10x`** T2/T0, **`115.89x`** T2/T1) with `tier2_bounds_checks_eliminated = 4`, `tier2_cse_eliminated = 1`, `1691 B` Tier 2 code (`-32.5%` vs Tier 1), exact bit-for-bit parity, and live GC safepoint safety.

## Notes on Honest Interpretation

- These numbers measure **steady-state execution** of FORGE's Tier 0 reference CIL interpreter (`forge-interpreter`), Tier 1 baseline custom Windows x64 JIT (`OptLevel::Tier1Baseline`), and Tier 2 optimizing custom Windows x64 JIT (`OptLevel::Tier2Optimizing`: multi-pass `forge-ir` SSA optimizer with Phase 16D small-leaf inlining, LICM, and integer strength reduction + Phase 18D/23C packed primitive `ArrayStorage` (`int[]`/`long[]`/`float[]`/`double[]`), loop-preheader array view hoisting, inline bounds-checked primitive array loads/stores, and L1-cached inline GC safepoint checks + Phase 21C/23C dominator-scoped CSE, sound inductive loop Bounds-Check Elimination (BCE across `double[]` and `long[]`), and `System.Numerics.BitOperations` native x64 `rol`/`ror`/`bsf`/`bsr` + linear-scan & loop-weighted GPR/`XMM` register allocation + direct register-to-register x64 & scalar SSE2/`SQRTSD`/`Abs`/`Min`/`Max` codegen, zero Cranelift) on pure integer compute, recursive call, scalar IEEE-754 `f64`, managed `double[]`/`long[]` array, `BitOperations` hash, and inlined SSE2 math workloads.
- One-time compilation + W^X sealing + `RtlAddFunctionTable` SEH registration latency is measured and reported separately (Phase 24C 11-kernel reproduction: `jit_compile_us`: `105.7 µs`–`482.6 µs` for Tier 1; `tier2_compile_us`: `198.0 µs`–`1473.5 µs` for Tier 2).
- Tier 2 shrinks emitted x86-64 machine code by **32.5%–71.8%** across all 11 kernels by eliminating stack-slot round-trips, folding constants/immediates, eliminating redundant expressions via dominator-scoped CSE, eliminating proven in-bounds checks in inductive array loops via sound BCE, coalescing local reads, inlining small pure leaf callees, hoisting loop-invariant expressions and primitive array views into preheaders, and keeping hot loop variables in Windows x64 non-volatile GPRs (`RBX`, `R12`–`R15`, `RSI`, `RDI`) and callee-saved SSE2 registers (`XMM6`–`XMM15` with `UWOP_SAVE_XMM128` SEH unwind records).
- These measurements do **not** claim parity with `.NET 10` RyuJIT cross-assembly heuristic inlining, escape analysis / stack allocation, profile-guided optimization (PGO), or AVX2/SIMD vectorization.
