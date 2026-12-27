# FORGE Tier 0 Interpreter vs Tier 1 Baseline vs Tier 2 Optimizing Windows x64 JIT Benchmark Results

> **Latest Independent Reproduction:** Phase 19B / Phase 18D Fast-Path Arrays (`2026-12-27`, based on `origin/main` commit `eff0553510b0aa35165adc2f76a341f077f62e15`, post-PR #60 Phase 18D fast-path inline bounds-checked x64/SSE2 primitive arrays & L1-cached safepoint poll + post-PR #61 Phase 19A)  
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

## Phase 19B (`18D` Fast-Path Primitive Arrays & L1-Cached Safepoint Poll) 9-Kernel Release Reproduction

### Measured Environment

| Property | Value |
|---|---|
| **Base `origin/main` Commit SHA** | `eff0553510b0aa35165adc2f76a341f077f62e15` (post-PR #60 Phase 18D fast-path JIT arrays & post-PR #61 Phase 19A) |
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
| `fib_iter` | `i64` | `n=90, repeats=400` | `4800324486099460296` | `35946.8` | `134.1` | `17.8` | `28.6` | **268.06x** | **2019.48x** | **7.53x** | `421.6 / 633.2` | `747 B -> 284 B` (-62.0%) | `15` | `10` (`0 / 0`) | Verified |
| `prime_count` | `i64` | `limit=4000` | `550` | `39951.9` | `152.5` | `101.6` | `106.6` | **261.98x** | **393.23x** | **1.50x** | `120.2 / 279.4` | `682 B -> 348 B` (-49.0%) | `10` | `1` (`0 / 0`) | Verified |
| `gcd_batch` | `i64` | `count=2000` | `3000` | `62496.9` | `164.0` | `140.8` | `148.7` | **381.08x** | **443.87x** | **1.16x** | `186.1 / 305.0` | `861 B -> 416 B` (-51.7%) | `16` | `9` (`0 / 0`) | Verified |
| `sum_loop` | `i64` | `n=50000` | `3739094312` | `89140.5` | `381.0` | `57.7` | `80.0` | **233.96x** | **1544.90x** | **6.60x** | `184.3 / 278.7` | `509 B -> 160 B` (-68.6%) | `10` | `10` (`0 / 0`) | Verified |
| `horner_poly_f64` | `f64` | `x=1.05, repeats=20000` | `31887.897752266956` (`0x40df23f974c5ec9f`) | `95692.9` | `1213.4` | `360.7` | `409.0` | **78.86x** | **265.30x** | **3.36x** | `150.0 / 343.3` | `1293 B -> 477 B` (-63.1%) | `24` | `25` (`0 / 0`) | Verified |
| `harmonic_sum_f64` | `f64` | `n=25000` | `0.4291836740050813` (`0x3fdb77beccf50d82`) | `40700.5` | `302.9` | `160.2` | `164.1` | **134.37x** | **254.06x** | **1.89x** | `121.3 / 235.5` | `550 B -> 278 B` (-49.5%) | `10` | `4` (`0 / 0`) | Verified |
| `newton_sqrt_f64` | `f64` | `count=4000` | `188624.83875061956` (`0x41070686b5c2e284`) | `97161.6` | `843.4` | `317.9` | `329.1` | **115.20x** | **305.64x** | **2.65x** | `175.1 / 554.5` | `1206 B -> 598 B` (-50.4%) | `22` | `4` (`0 / 0`) | Verified |
| `array_dot_f64` | `f64` | `len=512, rep=40` | `86625.27999999996` (`0x40f526147ae147ab`) | `40204.8` | `4311.5` | `36.1` | `43.8` | **9.33x** | **1113.71x** | **119.43x** | `191.3 / 761.4` | `2507 B -> 1851 B` (-26.2%) | `37` | `19` (`0 / 0`) | Verified |
| `sqrt_inlined_norm_f64` | `f64` | `count=15000` | `164369455.26586017` (`0x41a398285e881ed3`) | `148363.9` | `831.0` | `239.9` | `260.8` | **178.54x** | **618.44x** | **3.46x** | `127.0 / 362.2` | `1188 B -> 628 B` (-47.1%) | `33` | `18` (`1 / 4`) | Verified |

**Summary highlights (9-kernel Phase 18D/19B Release reproduction):**
- **BREAKTHROUGH Phase 18D `array_dot_f64` (`double[]` fast-path inline bounds-checked SSE2 JIT):** Leaped from **`10.87x`** Tier 2 vs Tier 0 (`3642.7 µs` median, `1.07x` vs Tier 1) in Phase 17C to **`1113.71x`** Tier 2 vs Tier 0 (**`36.1 µs`** median, **`119.43x`** over Tier 1 — a **~101x** Tier 2 throughput gain!), with bit-exact `f64::to_bits()` parity (`0x40f526147ae147ab`), live GC safepoint root survival, `tier2_opt_total = 19` (up from `9`), `tier2_registers_allocated = 37` (up from `26`), and **`-26.2%`** x86-64 code-size reduction (`2507 B -> 1851 B`). Packed primitive `ArrayStorage` (`runtime/forge-gc`), loop-preheader array view hoisting (`helper_resolve_array_view`), inline bounds-checked `MOVSD [base + idx*8]` loads/stores, and the L1-cached inline `gc_poll_needed` safepoint check eliminate per-element Win64 helper FFI calls from hot primitive array loops while preserving exact `NullReferenceException`/`IndexOutOfRangeException` traps and GC safety.
- **Integer (`i64`) kernels (`fib_iter`, `prime_count`, `gcd_batch`, `sum_loop`):** Tier 2 vs Tier 0 speedups of **`393.23x`–`2019.48x`** (**`1.16x`–`7.53x`** over Tier 1; **`233.96x`–`381.08x`** Tier 1 vs Tier 0) with x86-64 code-size reductions of **`-49.0%` to `-68.6%`**. Notably, Phase 18D's L1-cached inline safepoint check (`dword ptr [ctx_ptr + 0]`) pushed `fib_iter` to **`2019.48x`** (`17.8 µs`, `7.53x` vs Tier 1) and `sum_loop` to **`1544.90x`** (`57.7 µs`, `6.60x` vs Tier 1).
- **Scalar IEEE-754 `f64` SSE2 kernels (`horner_poly_f64`, `harmonic_sum_f64`, `newton_sqrt_f64`):** Bit-exact `f64::to_bits()` parity across all 3 tiers (`0x40df23f974c5ec9f`, `0x3fdb77beccf50d82`, `0x41070686b5c2e284`), Tier 2 vs Tier 0 speedups of **`254.06x`–`305.64x`** (**`1.89x`–`3.36x`** over Tier 1; **`78.86x`–`134.37x`** Tier 1 vs Tier 0), and x86-64 SSE2 code-size reductions of **`-49.5%` to `-63.1%`**.
- **Phase 16D `sqrt_inlined_norm_f64` (Tier 2 inlining + LICM + native SSE2 `SQRTSD`/`Abs`):** Tier 2 inlines `LeafNormStep` (`tier2_functions_inlined = 1`), hoists 4 loop-invariant expressions into the preheader (`tier2_loop_invariants_hoisted = 4`, `tier2_opt_total = 18`), lowers `Math.Sqrt` to native SSE2 `SQRTSD` and `Math.Abs` to branchless SSE2 sign-bit masking, shrinks native code by **`-47.1%`** (`1188 B -> 628 B`), and achieves **`618.44x`** speedup over Tier 0 (**`3.46x`** over Tier 1; **`178.54x`** Tier 1 vs Tier 0) with bit-exact `f64::to_bits()` parity (`0x41a398285e881ed3`).
- **Security & ABI invariants:** All 9 kernels verified `verified_equal == true`, `jit_compiled_methods > 0` (`2` methods on `gcd_batch` and `sqrt_inlined_norm_f64`), strict W^X (`PAGE_EXECUTE_READ` via `VirtualQuery`) on both Tier 1 and Tier 2, and live Windows x64 SEH unwind entries (`RtlLookupFunctionEntry`) on both Tier 1 and Tier 2.

### Exact Raw JSON Output Captured (Phase 19B / Phase 18D, base `eff0553510b0aa35165adc2f76a341f077f62e15`)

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
      "jit_compile_us": 421.6,
      "tier2_compile_us": 633.2,
      "tier1_code_size_bytes": 747,
      "tier2_code_size_bytes": 284,
      "tier2_registers_allocated": 15,
      "tier2_opt_total": 10,
      "tier2_functions_inlined": 0,
      "tier2_loop_invariants_hoisted": 0,
      "tier0_median_us": 35946.8,
      "tier0_p95_us": 39806.4,
      "tier1_median_us": 134.1,
      "tier1_p95_us": 159.3,
      "tier2_median_us": 17.8,
      "tier2_p95_us": 28.6,
      "speedup_median_x": 268.06,
      "tier2_vs_tier0_speedup_x": 2019.48,
      "tier2_vs_tier1_speedup_x": 7.53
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
      "jit_compile_us": 120.2,
      "tier2_compile_us": 279.4,
      "tier1_code_size_bytes": 682,
      "tier2_code_size_bytes": 348,
      "tier2_registers_allocated": 10,
      "tier2_opt_total": 1,
      "tier2_functions_inlined": 0,
      "tier2_loop_invariants_hoisted": 0,
      "tier0_median_us": 39951.9,
      "tier0_p95_us": 43444.5,
      "tier1_median_us": 152.5,
      "tier1_p95_us": 179.8,
      "tier2_median_us": 101.6,
      "tier2_p95_us": 106.6,
      "speedup_median_x": 261.98,
      "tier2_vs_tier0_speedup_x": 393.23,
      "tier2_vs_tier1_speedup_x": 1.5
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
      "jit_compile_us": 186.1,
      "tier2_compile_us": 305.0,
      "tier1_code_size_bytes": 861,
      "tier2_code_size_bytes": 416,
      "tier2_registers_allocated": 16,
      "tier2_opt_total": 9,
      "tier2_functions_inlined": 0,
      "tier2_loop_invariants_hoisted": 0,
      "tier0_median_us": 62496.9,
      "tier0_p95_us": 67793.1,
      "tier1_median_us": 164.0,
      "tier1_p95_us": 220.0,
      "tier2_median_us": 140.8,
      "tier2_p95_us": 148.7,
      "speedup_median_x": 381.08,
      "tier2_vs_tier0_speedup_x": 443.87,
      "tier2_vs_tier1_speedup_x": 1.16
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
      "jit_compile_us": 184.3,
      "tier2_compile_us": 278.7,
      "tier1_code_size_bytes": 509,
      "tier2_code_size_bytes": 160,
      "tier2_registers_allocated": 10,
      "tier2_opt_total": 10,
      "tier2_functions_inlined": 0,
      "tier2_loop_invariants_hoisted": 0,
      "tier0_median_us": 89140.5,
      "tier0_p95_us": 94995.5,
      "tier1_median_us": 381.0,
      "tier1_p95_us": 439.3,
      "tier2_median_us": 57.7,
      "tier2_p95_us": 80.0,
      "speedup_median_x": 233.96,
      "tier2_vs_tier0_speedup_x": 1544.9,
      "tier2_vs_tier1_speedup_x": 6.6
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
      "jit_compile_us": 150.0,
      "tier2_compile_us": 343.3,
      "tier1_code_size_bytes": 1293,
      "tier2_code_size_bytes": 477,
      "tier2_registers_allocated": 24,
      "tier2_opt_total": 25,
      "tier2_functions_inlined": 0,
      "tier2_loop_invariants_hoisted": 0,
      "tier0_median_us": 95692.9,
      "tier0_p95_us": 102543.2,
      "tier1_median_us": 1213.4,
      "tier1_p95_us": 1706.5,
      "tier2_median_us": 360.7,
      "tier2_p95_us": 409.0,
      "speedup_median_x": 78.86,
      "tier2_vs_tier0_speedup_x": 265.3,
      "tier2_vs_tier1_speedup_x": 3.36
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
      "jit_compile_us": 121.3,
      "tier2_compile_us": 235.5,
      "tier1_code_size_bytes": 550,
      "tier2_code_size_bytes": 278,
      "tier2_registers_allocated": 10,
      "tier2_opt_total": 4,
      "tier2_functions_inlined": 0,
      "tier2_loop_invariants_hoisted": 0,
      "tier0_median_us": 40700.5,
      "tier0_p95_us": 45331.0,
      "tier1_median_us": 302.9,
      "tier1_p95_us": 356.1,
      "tier2_median_us": 160.2,
      "tier2_p95_us": 164.1,
      "speedup_median_x": 134.37,
      "tier2_vs_tier0_speedup_x": 254.06,
      "tier2_vs_tier1_speedup_x": 1.89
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
      "jit_compile_us": 175.1,
      "tier2_compile_us": 554.5,
      "tier1_code_size_bytes": 1206,
      "tier2_code_size_bytes": 598,
      "tier2_registers_allocated": 22,
      "tier2_opt_total": 4,
      "tier2_functions_inlined": 0,
      "tier2_loop_invariants_hoisted": 0,
      "tier0_median_us": 97161.6,
      "tier0_p95_us": 103238.5,
      "tier1_median_us": 843.4,
      "tier1_p95_us": 1144.8,
      "tier2_median_us": 317.9,
      "tier2_p95_us": 329.1,
      "speedup_median_x": 115.2,
      "tier2_vs_tier0_speedup_x": 305.64,
      "tier2_vs_tier1_speedup_x": 2.65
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
      "jit_compile_us": 191.3,
      "tier2_compile_us": 761.4,
      "tier1_code_size_bytes": 2507,
      "tier2_code_size_bytes": 1851,
      "tier2_registers_allocated": 37,
      "tier2_opt_total": 19,
      "tier2_functions_inlined": 0,
      "tier2_loop_invariants_hoisted": 0,
      "tier0_median_us": 40204.8,
      "tier0_p95_us": 44379.2,
      "tier1_median_us": 4311.5,
      "tier1_p95_us": 4595.5,
      "tier2_median_us": 36.1,
      "tier2_p95_us": 43.8,
      "speedup_median_x": 9.33,
      "tier2_vs_tier0_speedup_x": 1113.71,
      "tier2_vs_tier1_speedup_x": 119.43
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
      "jit_compile_us": 127.0,
      "tier2_compile_us": 362.2,
      "tier1_code_size_bytes": 1188,
      "tier2_code_size_bytes": 628,
      "tier2_registers_allocated": 33,
      "tier2_opt_total": 18,
      "tier2_functions_inlined": 1,
      "tier2_loop_invariants_hoisted": 4,
      "tier0_median_us": 148363.9,
      "tier0_p95_us": 156437.8,
      "tier1_median_us": 831.0,
      "tier1_p95_us": 881.0,
      "tier2_median_us": 239.9,
      "tier2_p95_us": 260.8,
      "speedup_median_x": 178.54,
      "tier2_vs_tier0_speedup_x": 618.44,
      "tier2_vs_tier1_speedup_x": 3.46
    }
  ]
}
```

## Historical Snapshot Comparison (Phase 17C, Phase 14 `14F`, Phase 13 `P13-02` & Phase 7D Reference)

The tables below preserve the earlier Release snapshots on the same hardware class (`AMD Ryzen 7 8845HS`, Windows 11 x64, `rustc 1.100.0`, `.NET 10.0.405`) for side-by-side comparison against the Phase 19B / Phase 18D (`eff05535`) 9-kernel reproduction above:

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
- **Exact numeric & security invariants reproduced bit-for-bit identically** across Phase 7D, Phase 13 (`e50d6d80`), Phase 14 (`5a3af29f`), Phase 17C (`c7ffd874`), and Phase 19B (`eff05535`): exact 3-tier outputs across all 9 kernels (including all 5 `f64::to_bits()` patterns), Tier 1 baseline code sizes, W^X (`PAGE_EXECUTE_READ`), and PE32+ SEH (`RtlLookupFunctionEntry`) verification.
- **Phase 18D fast-path primitive arrays transformed `array_dot_f64`:** Replacing per-element Win64 helper calls with packed primitive `ArrayStorage` + loop-preheader array view hoisting (`helper_resolve_array_view`) + inline bounds-checked `MOVSD` loads/stores + L1-cached inline `gc_poll_needed` safepoint checks slashed `array_dot_f64` Tier 2 median time from **`3642.7 µs`** (`10.87x` T2/T0, `1.07x` T2/T1 in Phase 17C) to **`36.1 µs`** (**`1113.71x`** T2/T0, **`119.43x`** T2/T1 in Phase 19B).
- **Phase 18D L1-cached inline safepoint check improved hot loop throughput across the suite:** Eliminating unconditional Win64 safepoint helper calls on every loop backedge when no GC is pending accelerated `fib_iter` from `36.3 µs` (`1048.90x`) to **`17.8 µs`** (**`2019.48x`** T2/T0, `7.53x` T2/T1) and `sqrt_inlined_norm_f64` from `579.49x` to **`618.44x`** T2/T0 (`3.46x` T2/T1), at a modest +11–36 B Tier 2 code-size cost for the inline `[ctx_ptr + 0]` test and cold slow-path stub (still `-26.2%` to `-68.6%` smaller than Tier 1).

## Notes on Honest Interpretation

- These numbers measure **steady-state execution** of FORGE's Tier 0 reference CIL interpreter (`forge-interpreter`), Tier 1 baseline custom Windows x64 JIT (`OptLevel::Tier1Baseline`), and Tier 2 optimizing custom Windows x64 JIT (`OptLevel::Tier2Optimizing`: multi-pass `forge-ir` SSA optimizer with Phase 16D small-leaf inlining, LICM, and integer strength reduction + Phase 18D packed primitive `ArrayStorage`, loop-preheader array view hoisting, inline bounds-checked `int[]`/`float[]`/`double[]` loads/stores, and L1-cached inline GC safepoint checks + linear-scan & loop-weighted GPR/`XMM` register allocation + direct register-to-register x64 & scalar SSE2/`SQRTSD`/`Abs`/`Min`/`Max` codegen, zero Cranelift) on pure integer compute, recursive call, scalar IEEE-754 `f64`, managed `double[]` array, and inlined SSE2 math workloads.
- One-time compilation + W^X sealing + `RtlAddFunctionTable` SEH registration latency is measured and reported separately (Phase 19B 9-kernel reproduction: `jit_compile_us`: `120.2 µs`–`421.6 µs` for Tier 1; `tier2_compile_us`: `235.5 µs`–`761.4 µs` for Tier 2).
- Tier 2 shrinks emitted x86-64 machine code by **26.2%–68.6%** across all 9 kernels by eliminating stack-slot round-trips, folding constants/immediates, coalescing local reads, inlining small pure leaf callees, hoisting loop-invariant expressions and primitive array views into preheaders, and keeping hot loop variables in Windows x64 non-volatile GPRs (`RBX`, `R12`–`R15`, `RSI`, `RDI`) and callee-saved SSE2 registers (`XMM6`–`XMM15` with `UWOP_SAVE_XMM128` SEH unwind records).
- These measurements do **not** claim parity with `.NET 10` RyuJIT range-check elimination (eliminating bounds checks altogether via induction-variable proofs), cross-assembly heuristic inlining, or AVX2/SIMD vectorization.
