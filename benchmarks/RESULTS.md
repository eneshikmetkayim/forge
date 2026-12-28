# FORGE Tier 0 Interpreter vs Tier 1 Baseline vs Tier 2 Optimizing Windows x64 JIT Benchmark Results

> **Latest Independent Reproduction:** Phase 31B — 12-Kernel Release Suite (`2026-12-28`, based on `origin/main` commit `cc4c12ab0ccc100a2f35c107583a0000f6c2efeb`, post-PR #90 Phase 28B packed `byte[]` `ArrayStorage::U8` + inductive BCE, post-PR #92 Phase 29B 12th `byte_fnv1a_u8` kernel, post-PR #95 `F-05` unified Tier 0/1/2 `max_steps` inline budget check, and post-PR #99 Phase 31A Tier 1/2 JIT checked overflow `add.ovf`/`sub.ovf`/`mul.ovf`)  
> **Build Profile:** `release` (`cfg!(debug_assertions) == false`, optimized)  
> **Methodology:** Every kernel (7 integer `i64` kernels including `array_mix_i64`, `bitops_hash_u64`, and the new Phase 29B `byte_fnv1a_u8` + 5 IEEE-754 `f64` SSE2/array/intrinsic/inlined kernels) is compiled from real `net10.0` C# source via Microsoft's `.NET 10 LTS` SDK (`Release` configuration) into a temporary directory cleaned automatically via RAII. Before any timing begins, `forge-bench` proves exact 3-tier numeric output equality (`Tier 0 == Tier 1 == Tier 2`, including bit-exact `f64::to_bits()` parity on all 5 IEEE-754 `f64` kernels), confirms `jit_compiled_methods > 0`, verifies live Windows x64 SEH registration via `RtlLookupFunctionEntry` (covering `UWOP_PUSH_NONVOL` and `UWOP_SAVE_XMM128`), and confirms strict W^X `PAGE_EXECUTE_READ` page protection via `VirtualQuery` for both Tier 1 and Tier 2 native modules. For `array_dot_f64`, `array_mix_i64`, and `byte_fnv1a_u8`, pre-timing verification also forces a live `GcHeap::collect` cycle (`with_force_collect_once(true)`) to prove GC safepoint root preservation across managed `double[]`, `long[]`, and `byte[]` allocations.

## Exact Reproduction Command

```powershell
cargo run --release --locked -p forge-bench -- --warmup 3 --iterations 25 --json
```

For a human-readable Markdown table instead of JSON:

```powershell
cargo run --release --locked -p forge-bench -- --warmup 3 --iterations 25
```

For fast smoke verification (used in CI; verifies all 12 kernels' 3-tier parity, bit-exact `f64::to_bits()`, SEH, W^X, register allocation, Tier 2 small-leaf inlining + LICM on `sqrt_inlined_norm_f64`, Tier 2 inductive BCE on `array_dot_f64`, `array_mix_i64` & `byte_fnv1a_u8`, Tier 2 dominator CSE on `bitops_hash_u64`, code-size reduction, and JSON schema without asserting brittle wall-clock thresholds):

```powershell
cargo run --release --locked -p forge-bench -- --smoke --json
```

## Phase 31B (12-Kernel Suite: Post-Phase 28B/29B `byte_fnv1a_u8`, PR #95 `F-05` Unified `max_steps` & PR #99 Checked Overflow) Release Reproduction

### Measured Environment

| Property | Value |
|---|---|
| **Base `origin/main` Commit SHA** | `cc4c12ab0ccc100a2f35c107583a0000f6c2efeb` (post-PRs #91–#100: Phases 29A–31A & Security Audit `F-01..F-18`) |
| **Recorded Date** | `2026-12-28` |
| **OS** | Microsoft Windows 11 Pro (`Microsoft Windows NT 10.0.26300.0`, Build `26300`, 64-bit) |
| **CPU** | AMD Ryzen 7 8845HS w/ Radeon 780M Graphics (8 physical cores / 16 logical processors, 3801 MHz max clock) |
| **Target Triple** | `x86_64-pc-windows-msvc` |
| **Rust Toolchain** | `rustc 1.100.0 (0ef1bc386 2026-11-09)` / `cargo 1.100.0 (3acc79c0c 2026-11-05)` |
| **Reference `.NET` SDK / Runtime** | `10.0.405` / `Microsoft.NETCore.App 10.0.16` (`.NET 10 LTS`) |
| **Exact Command** | `cargo run --release --locked -p forge-bench -- --warmup 3 --iterations 25 --json` |
| **Build Profile** | `release` (`cfg!(debug_assertions) == false`) |
| **Warmup / Measured Iterations** | `3` warmup / `25` measured iterations per kernel (`--smoke --json` and `--smoke` Markdown table also verified with exit `0`) |

### Freshly Measured 12-Kernel Release-Mode Results (Tier 0 vs Tier 1 vs Tier 2)

| Kernel | Kind | Inputs | Verified Output (T0 == T1 == T2) | Tier 0 Median (µs) | Tier 1 Median (µs) | Tier 2 Median (µs) | Tier 2 P95 (µs) | T1 / T0 Speedup | T2 / T0 Speedup | T2 / T1 Speedup | Compile Time (T1 / T2 µs) | Code Size (T1 -> T2) | Regs Alloc | IR Opts (Inl / LICM) | `tier2_bounds_checks_eliminated` (BCE) | `tier2_cse_eliminated` (CSE) | W^X & SEH |
|---|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|:---:|
| `fib_iter` | `i64` | `n=90, repeats=400` | `4800324486099460296` | `38624.0` | `121.3` | `41.4` | `59.5` | **318.42x** | **932.95x** | **2.93x** | `464.8 / 762.5` | `891 B -> 415 B` (-53.4%) | `15` | `10` (`0 / 0`) | `0` | `0` | Verified |
| `prime_count` | `i64` | `limit=4000` | `550` | `39215.6` | `180.0` | `144.9` | `155.1` | **217.86x** | **270.64x** | **1.24x** | `159.4 / 534.7` | `826 B -> 479 B` (-42.0%) | `10` | `1` (`0 / 0`) | `0` | `0` | Verified |
| `gcd_batch` | `i64` | `count=2000` | `3000` | `60767.8` | `170.1` | `88.0` | `145.9` | **357.25x** | **690.54x** | **1.93x** | `213.4 / 465.2` | `1043 B -> 595 B` (-43.0%) | `16` | `9` (`0 / 0`) | `0` | `0` | Verified |
| `sum_loop` | `i64` | `n=50000` | `3739094312` | `95927.2` | `315.9` | `94.9` | `116.2` | **303.66x** | **1010.82x** | **3.33x** | `135.9 / 297.1` | `616 B -> 260 B` (-57.8%) | `10` | `10` (`0 / 0`) | `0` | `0` | Verified |
| `horner_poly_f64` | `f64` | `x=1.05, repeats=20000` | `31887.897752266956` (`0x40df23f974c5ec9f`) | `98689.3` | `1041.8` | `259.6` | `415.8` | **94.73x** | **380.16x** | **4.01x** | `171.2 / 463.7` | `1405 B -> 573 B` (-59.2%) | `24` | `25` (`0 / 0`) | `0` | `0` | Verified |
| `harmonic_sum_f64` | `f64` | `n=25000` | `0.4291836740050813` (`0x3fdb77beccf50d82`) | `44885.6` | `343.8` | `111.3` | `167.5` | **130.56x** | **403.28x** | **3.09x** | `128.3 / 261.0` | `662 B -> 374 B` (-43.5%) | `10` | `4` (`0 / 0`) | `0` | `0` | Verified |
| `newton_sqrt_f64` | `f64` | `count=4000` | `188624.83875061956` (`0x41070686b5c2e284`) | `101781.5` | `1059.5` | `235.8` | `451.4` | **96.07x** | **431.64x** | **4.49x** | `173.3 / 512.6` | `1350 B -> 726 B` (-46.2%) | `22` | `4` (`0 / 0`) | `0` | `0` | Verified |
| `array_dot_f64` | `f64` | `len=512, rep=40` | `86625.27999999996` (`0x40f526147ae147ab`) | `40825.5` | `3384.4` | `76.5` | `154.0` | **12.06x** | **533.67x** | **44.24x** | `227.4 / 771.7` | `2683 B -> 1867 B` (-30.4%) | `35` | `25` (`0 / 0`) | **`4`** | **`1`** | Verified |
| `sqrt_inlined_norm_f64` | `f64` | `count=15000` | `164369455.26586017` (`0x41a398285e881ed3`) | `320738.4` | `703.8` | `171.6` | `256.9` | **455.72x** | **1869.10x** | **4.10x** | `125.8 / 524.1` | `1380 B -> 724 B` (-47.5%) | `33` | `18` (`1 / 4`) | `0` | `0` | Verified |
| `array_mix_i64` | `i64` | `len=512, rep=40` | `-3733614969423986048` | `178779.8` | `2875.5` | `66.1` | `105.9` | **62.17x** | **2704.69x** | **43.50x** | `191.5 / 877.8` | `2124 B -> 1154 B` (-45.7%) | `30` | `26` (`0 / 0`) | **`2`** | **`1`** | Verified |
| `bitops_hash_u64` | `i64` | `rounds=25000` | `7788499344537554076` | `919691.1` | `789.7` | `135.3` | `213.9` | **1164.61x** | **6797.42x** | **5.84x** | `181.2 / 452.1` | `1869 B -> 595 B` (-68.2%) | `29` | `40` (`0 / 0`) | `0` | **`5`** | Verified |
| `byte_fnv1a_u8` | `i64` | `len=512, rep=40` | `-1124527515854135296` | `79321.5` | `2930.0` | `49.4` | `79.7` | **27.07x** | **1605.70x** | **59.31x** | `194.3 / 1629.2` | `2436 B -> 1232 B` (-49.4%) | `42` | `27` (`0 / 1`) | **`3`** | `0` | Verified |

**Summary highlights (12-kernel Phase 31B Release reproduction):**
- **New 12th kernel `byte_fnv1a_u8` (Phase 28B/29B packed `ArrayStorage::U8` `byte[]` + native x64 `movzx` + inductive BCE + 64-bit FNV-1a pass):** Achieves **`1605.70x`** Tier 2 vs Tier 0 (**`59.31x`** over Tier 1; **`49.4 µs`** median vs `2930.0 µs` Tier 1 and `79321.5 µs` Tier 0) while eliminating **`3`** proven in-bounds checks via inductive BCE (`tier2_bounds_checks_eliminated = 3`), hoisting **`1`** loop-invariant expression (`tier2_loop_invariants_hoisted = 1`), applying **`27`** total IR optimizations across **`42`** allocated registers, and shrinking emitted x86-64 code by **`-49.4%`** (`2436 B -> 1232 B`), with exact 3-tier 64-bit output parity (`-1124527515854135296`) and live GC safepoint root preservation.
- **`bitops_hash_u64` (Phase 21C `System.Numerics.BitOperations` native x64 `rol`/`ror`/`bsf`/`bsr` + Tier 2 Dominator CSE):** Leads the suite at **`6797.42x`** Tier 2 vs Tier 0 (**`5.84x`** over Tier 1; **`1164.61x`** Tier 1 vs Tier 0; **`135.3 µs`** median) with **`5`** dominator-scoped CSE eliminations (`tier2_cse_eliminated = 5`, `tier2_opt_total = 40`) and the largest code-size reduction in the suite at **`-68.2%`** (`1869 B -> 595 B`), matching exact 64-bit output (`7788499344537554076`) across all 3 tiers.
- **`array_mix_i64` (Phase 23C packed `ArrayStorage::I64` `long[]` fast-path + inductive BCE + `BitOperations`):** Delivers **`2704.69x`** Tier 2 vs Tier 0 (**`43.50x`** over Tier 1; **`66.1 µs`** median) with **`2`** inductive BCE eliminations, **`1`** CSE elimination, **`26`** total IR optimizations, and **`-45.7%`** code-size reduction (`2124 B -> 1154 B`).
- **`sqrt_inlined_norm_f64` (Tier 2 inlining + LICM + native SSE2 `SQRTSD`/`Abs`):** Inlines `LeafNormStep` (`tier2_functions_inlined = 1`), hoists 4 loop-invariant expressions (`tier2_loop_invariants_hoisted = 4`, `tier2_opt_total = 18`), shrinks native code by **`-47.5%`** (`1380 B -> 724 B`), and achieves **`1869.10x`** Tier 2 vs Tier 0 (**`4.10x`** over Tier 1; `171.6 µs` median) with bit-exact `f64::to_bits()` parity (`0x41a398285e881ed3`).
- **`array_dot_f64` (`double[]` fast-path SSE2 JIT + BCE + CSE):** Reports **`tier2_bounds_checks_eliminated = 4`** and **`tier2_cse_eliminated = 1`** (`tier2_opt_total = 25`), delivering **`533.67x`** Tier 2 vs Tier 0 (**`44.24x`** over Tier 1; **`76.5 µs`** median) and **`-30.4%`** code-size reduction (`2683 B -> 1867 B`) with bit-exact `f64::to_bits()` parity (`0x40f526147ae147ab`) and live GC safepoint root preservation.
- **Core integer (`i64`) & scalar IEEE-754 `f64` SSE2 kernels:** `fib_iter`, `prime_count`, `gcd_batch`, and `sum_loop` deliver **`270.64x`–`1010.82x`** Tier 2 vs Tier 0 (**`1.24x`–`3.33x`** over Tier 1) with **`-42.0%` to `-57.8%`** code-size reductions; `horner_poly_f64`, `harmonic_sum_f64`, and `newton_sqrt_f64` deliver **`380.16x`–`431.64x`** Tier 2 vs Tier 0 (**`3.09x`–`4.49x`** over Tier 1) with bit-exact `f64::to_bits()` parity and **`-43.5%` to `-59.2%`** code-size reductions.
- **PR #95 `F-05` Unified `max_steps` Security Guardrail Accounting:** Compared to the Phase 24C snapshot, both Tier 1 and Tier 2 emitted code sizes reflect the ~96–182 B inline cumulative `max_steps` budget check added to JIT entries and loop back-edges in PR #95 (`F-05`, zero new `unsafe` sites), while preserving **`-30.4%` to `-68.2%`** Tier 2 code-size reductions across all **12 / 12** kernels.
- **Security & ABI invariants:** All **12 / 12 kernels** verified `verified_equal == true` (`T0 == T1 == T2`, bit-exact `f64::to_bits()`), `jit_compiled_methods > 0` (`2` methods on `gcd_batch` and `sqrt_inlined_norm_f64`), strict W^X (`PAGE_EXECUTE_READ` via `VirtualQuery`) on both Tier 1 and Tier 2, and live Windows x64 SEH unwind entries (`RtlLookupFunctionEntry`) on both Tier 1 and Tier 2.

### Exact Raw JSON Output Captured (Phase 31B — 12-Kernel Release Suite, base `cc4c12ab0ccc100a2f35c107583a0000f6c2efeb`)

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
      "jit_compile_us": 464.8,
      "tier2_compile_us": 762.5,
      "tier1_code_size_bytes": 891,
      "tier2_code_size_bytes": 415,
      "tier2_registers_allocated": 15,
      "tier2_opt_total": 10,
      "tier2_functions_inlined": 0,
      "tier2_loop_invariants_hoisted": 0,
      "tier2_bounds_checks_eliminated": 0,
      "tier2_cse_eliminated": 0,
      "tier0_median_us": 38624.0,
      "tier0_p95_us": 41937.9,
      "tier1_median_us": 121.3,
      "tier1_p95_us": 211.8,
      "tier2_median_us": 41.4,
      "tier2_p95_us": 59.5,
      "speedup_median_x": 318.42,
      "tier2_vs_tier0_speedup_x": 932.95,
      "tier2_vs_tier1_speedup_x": 2.93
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
      "jit_compile_us": 159.4,
      "tier2_compile_us": 534.7,
      "tier1_code_size_bytes": 826,
      "tier2_code_size_bytes": 479,
      "tier2_registers_allocated": 10,
      "tier2_opt_total": 1,
      "tier2_functions_inlined": 0,
      "tier2_loop_invariants_hoisted": 0,
      "tier2_bounds_checks_eliminated": 0,
      "tier2_cse_eliminated": 0,
      "tier0_median_us": 39215.6,
      "tier0_p95_us": 46338.2,
      "tier1_median_us": 180.0,
      "tier1_p95_us": 233.6,
      "tier2_median_us": 144.9,
      "tier2_p95_us": 155.1,
      "speedup_median_x": 217.86,
      "tier2_vs_tier0_speedup_x": 270.64,
      "tier2_vs_tier1_speedup_x": 1.24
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
      "jit_compile_us": 213.4,
      "tier2_compile_us": 465.2,
      "tier1_code_size_bytes": 1043,
      "tier2_code_size_bytes": 595,
      "tier2_registers_allocated": 16,
      "tier2_opt_total": 9,
      "tier2_functions_inlined": 0,
      "tier2_loop_invariants_hoisted": 0,
      "tier2_bounds_checks_eliminated": 0,
      "tier2_cse_eliminated": 0,
      "tier0_median_us": 60767.8,
      "tier0_p95_us": 69048.8,
      "tier1_median_us": 170.1,
      "tier1_p95_us": 465.9,
      "tier2_median_us": 88.0,
      "tier2_p95_us": 145.9,
      "speedup_median_x": 357.25,
      "tier2_vs_tier0_speedup_x": 690.54,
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
      "jit_compile_us": 135.9,
      "tier2_compile_us": 297.1,
      "tier1_code_size_bytes": 616,
      "tier2_code_size_bytes": 260,
      "tier2_registers_allocated": 10,
      "tier2_opt_total": 10,
      "tier2_functions_inlined": 0,
      "tier2_loop_invariants_hoisted": 0,
      "tier2_bounds_checks_eliminated": 0,
      "tier2_cse_eliminated": 0,
      "tier0_median_us": 95927.2,
      "tier0_p95_us": 104574.6,
      "tier1_median_us": 315.9,
      "tier1_p95_us": 450.9,
      "tier2_median_us": 94.9,
      "tier2_p95_us": 116.2,
      "speedup_median_x": 303.66,
      "tier2_vs_tier0_speedup_x": 1010.82,
      "tier2_vs_tier1_speedup_x": 3.33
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
      "jit_compile_us": 171.2,
      "tier2_compile_us": 463.7,
      "tier1_code_size_bytes": 1405,
      "tier2_code_size_bytes": 573,
      "tier2_registers_allocated": 24,
      "tier2_opt_total": 25,
      "tier2_functions_inlined": 0,
      "tier2_loop_invariants_hoisted": 0,
      "tier2_bounds_checks_eliminated": 0,
      "tier2_cse_eliminated": 0,
      "tier0_median_us": 98689.3,
      "tier0_p95_us": 118288.4,
      "tier1_median_us": 1041.8,
      "tier1_p95_us": 1802.4,
      "tier2_median_us": 259.6,
      "tier2_p95_us": 415.8,
      "speedup_median_x": 94.73,
      "tier2_vs_tier0_speedup_x": 380.16,
      "tier2_vs_tier1_speedup_x": 4.01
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
      "jit_compile_us": 128.3,
      "tier2_compile_us": 261.0,
      "tier1_code_size_bytes": 662,
      "tier2_code_size_bytes": 374,
      "tier2_registers_allocated": 10,
      "tier2_opt_total": 4,
      "tier2_functions_inlined": 0,
      "tier2_loop_invariants_hoisted": 0,
      "tier2_bounds_checks_eliminated": 0,
      "tier2_cse_eliminated": 0,
      "tier0_median_us": 44885.6,
      "tier0_p95_us": 49055.1,
      "tier1_median_us": 343.8,
      "tier1_p95_us": 367.5,
      "tier2_median_us": 111.3,
      "tier2_p95_us": 167.5,
      "speedup_median_x": 130.56,
      "tier2_vs_tier0_speedup_x": 403.28,
      "tier2_vs_tier1_speedup_x": 3.09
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
      "jit_compile_us": 173.3,
      "tier2_compile_us": 512.6,
      "tier1_code_size_bytes": 1350,
      "tier2_code_size_bytes": 726,
      "tier2_registers_allocated": 22,
      "tier2_opt_total": 4,
      "tier2_functions_inlined": 0,
      "tier2_loop_invariants_hoisted": 0,
      "tier2_bounds_checks_eliminated": 0,
      "tier2_cse_eliminated": 0,
      "tier0_median_us": 101781.5,
      "tier0_p95_us": 108227.7,
      "tier1_median_us": 1059.5,
      "tier1_p95_us": 1246.3,
      "tier2_median_us": 235.8,
      "tier2_p95_us": 451.4,
      "speedup_median_x": 96.07,
      "tier2_vs_tier0_speedup_x": 431.64,
      "tier2_vs_tier1_speedup_x": 4.49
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
      "jit_compile_us": 227.4,
      "tier2_compile_us": 771.7,
      "tier1_code_size_bytes": 2683,
      "tier2_code_size_bytes": 1867,
      "tier2_registers_allocated": 35,
      "tier2_opt_total": 25,
      "tier2_functions_inlined": 0,
      "tier2_loop_invariants_hoisted": 0,
      "tier2_bounds_checks_eliminated": 4,
      "tier2_cse_eliminated": 1,
      "tier0_median_us": 40825.5,
      "tier0_p95_us": 47619.5,
      "tier1_median_us": 3384.4,
      "tier1_p95_us": 4785.5,
      "tier2_median_us": 76.5,
      "tier2_p95_us": 154.0,
      "speedup_median_x": 12.06,
      "tier2_vs_tier0_speedup_x": 533.67,
      "tier2_vs_tier1_speedup_x": 44.24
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
      "jit_compile_us": 125.8,
      "tier2_compile_us": 524.1,
      "tier1_code_size_bytes": 1380,
      "tier2_code_size_bytes": 724,
      "tier2_registers_allocated": 33,
      "tier2_opt_total": 18,
      "tier2_functions_inlined": 1,
      "tier2_loop_invariants_hoisted": 4,
      "tier2_bounds_checks_eliminated": 0,
      "tier2_cse_eliminated": 0,
      "tier0_median_us": 320738.4,
      "tier0_p95_us": 343963.2,
      "tier1_median_us": 703.8,
      "tier1_p95_us": 1360.8,
      "tier2_median_us": 171.6,
      "tier2_p95_us": 256.9,
      "speedup_median_x": 455.72,
      "tier2_vs_tier0_speedup_x": 1869.1,
      "tier2_vs_tier1_speedup_x": 4.1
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
      "jit_compile_us": 191.5,
      "tier2_compile_us": 877.8,
      "tier1_code_size_bytes": 2124,
      "tier2_code_size_bytes": 1154,
      "tier2_registers_allocated": 30,
      "tier2_opt_total": 26,
      "tier2_functions_inlined": 0,
      "tier2_loop_invariants_hoisted": 0,
      "tier2_bounds_checks_eliminated": 2,
      "tier2_cse_eliminated": 1,
      "tier0_median_us": 178779.8,
      "tier0_p95_us": 190699.6,
      "tier1_median_us": 2875.5,
      "tier1_p95_us": 4089.0,
      "tier2_median_us": 66.1,
      "tier2_p95_us": 105.9,
      "speedup_median_x": 62.17,
      "tier2_vs_tier0_speedup_x": 2704.69,
      "tier2_vs_tier1_speedup_x": 43.5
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
      "jit_compile_us": 181.2,
      "tier2_compile_us": 452.1,
      "tier1_code_size_bytes": 1869,
      "tier2_code_size_bytes": 595,
      "tier2_registers_allocated": 29,
      "tier2_opt_total": 40,
      "tier2_functions_inlined": 0,
      "tier2_loop_invariants_hoisted": 0,
      "tier2_bounds_checks_eliminated": 0,
      "tier2_cse_eliminated": 5,
      "tier0_median_us": 919691.1,
      "tier0_p95_us": 1014651.2,
      "tier1_median_us": 789.7,
      "tier1_p95_us": 947.3,
      "tier2_median_us": 135.3,
      "tier2_p95_us": 213.9,
      "speedup_median_x": 1164.61,
      "tier2_vs_tier0_speedup_x": 6797.42,
      "tier2_vs_tier1_speedup_x": 5.84
    },
    {
      "name": "byte_fnv1a_u8",
      "value_kind": "i64",
      "description": "Phase 28B byte[] ArrayStorage::U8 + native x64 movzx + inductive BCE + 64-bit FNV-1a pass",
      "input_summary": "len=512, rep=40",
      "build_profile": "release",
      "warmup": 3,
      "iterations": 25,
      "tier0_output": -1124527515854135296,
      "tier1_output": -1124527515854135296,
      "tier2_output": -1124527515854135296,
      "verified_equal": true,
      "jit_compiled_methods": 1,
      "unwind_entry_verified": true,
      "wx_execute_read_only": true,
      "tier2_unwind_entry_verified": true,
      "tier2_wx_execute_read_only": true,
      "jit_compile_us": 194.3,
      "tier2_compile_us": 1629.2,
      "tier1_code_size_bytes": 2436,
      "tier2_code_size_bytes": 1232,
      "tier2_registers_allocated": 42,
      "tier2_opt_total": 27,
      "tier2_functions_inlined": 0,
      "tier2_loop_invariants_hoisted": 1,
      "tier2_bounds_checks_eliminated": 3,
      "tier2_cse_eliminated": 0,
      "tier0_median_us": 79321.5,
      "tier0_p95_us": 87224.4,
      "tier1_median_us": 2930.0,
      "tier1_p95_us": 3854.3,
      "tier2_median_us": 49.4,
      "tier2_p95_us": 79.7,
      "speedup_median_x": 27.07,
      "tier2_vs_tier0_speedup_x": 1605.7,
      "tier2_vs_tier1_speedup_x": 59.31
    }
  ]
}
```

## Historical Snapshot Comparison (Phase 24C, Phase 22C, Phase 19B, Phase 17C, Phase 14 `14F`, Phase 13 `P13-02` & Phase 7D Reference)

The tables below preserve the earlier Release snapshots on the same hardware class (`AMD Ryzen 7 8845HS`, Windows 11 x64, `rustc 1.100.0`, `.NET 10.0.405`) for side-by-side comparison against the Phase 31B (`cc4c12ab`) 12-kernel reproduction above:

### Phase 24C (`5be974dfe1b214169fc63015a902b625b902f663`) 11-Kernel Snapshot (Pre-`byte_fnv1a_u8` & Pre-PR #95 `F-05` Inline `max_steps`)

| Kernel | Kind | Phase 24C T0 Med (µs) | Phase 24C T1 Med (µs) | Phase 24C T2 Med (µs) | Phase 24C T2 / T0 | Phase 24C T2 / T1 | Code Size (T1 -> T2) |
|---|---|---:|---:|---:|---:|---:|---:|
| `fib_iter` | `i64` | `39607.4` | `153.0` | `44.9` | `882.12x` | `3.41x` | `747 B -> 284 B` (-62.0%) |
| `prime_count` | `i64` | `41525.5` | `156.8` | `97.2` | `427.22x` | `1.61x` | `682 B -> 348 B` (-49.0%) |
| `gcd_batch` | `i64` | `60921.5` | `204.9` | `143.2` | `425.43x` | `1.43x` | `861 B -> 416 B` (-51.7%) |
| `sum_loop` | `i64` | `93981.5` | `435.7` | `85.5` | `1099.20x` | `5.10x` | `509 B -> 160 B` (-68.6%) |
| `horner_poly_f64` | `f64` | `101902.8` | `1344.5` | `362.9` | `280.80x` | `3.70x` | `1293 B -> 477 B` (-63.1%) |
| `harmonic_sum_f64` | `f64` | `42010.5` | `259.1` | `160.7` | `261.42x` | `1.61x` | `550 B -> 278 B` (-49.5%) |
| `newton_sqrt_f64` | `f64` | `101421.9` | `1184.6` | `329.6` | `307.71x` | `3.59x` | `1206 B -> 598 B` (-50.4%) |
| `array_dot_f64` | `f64` | `48318.1` | `4705.3` | `40.6` | `1190.10x` | `115.89x` | `2507 B -> 1691 B` (-32.5%) |
| `sqrt_inlined_norm_f64` | `f64` | `301325.8` | `844.3` | `245.2` | `1228.90x` | `3.44x` | `1188 B -> 628 B` (-47.1%) |
| `array_mix_i64` | `i64` | `169240.2` | `3150.4` | `35.4` | `4780.80x` | `88.99x` | `1943 B -> 986 B` (-49.3%) |
| `bitops_hash_u64` | `i64` | `872581.7` | `634.0` | `189.0` | `4616.83x` | `3.35x` | `1762 B -> 497 B` (-71.8%) |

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
- **Exact numeric & security invariants reproduced bit-for-bit identically** across Phase 7D, Phase 13 (`e50d6d80`), Phase 14 (`5a3af29f`), Phase 17C (`c7ffd874`), Phase 19B (`eff05535`), Phase 22C (`67e16938`), Phase 24C (`5be974df`), and Phase 31B (`cc4c12ab`): exact 3-tier outputs across all 12 kernels (including all 5 `f64::to_bits()` patterns and `byte_fnv1a_u8`), strict W^X (`PAGE_EXECUTE_READ`), and PE32+ SEH (`RtlLookupFunctionEntry`) verification.
- **New Phase 28B/29B `byte_fnv1a_u8` (`byte[]` `ArrayStorage::U8` + native x64 `movzx` + inductive BCE) joins the 12-kernel suite:** `byte_fnv1a_u8` hits **`1605.70x`** T2/T0 (**`59.31x`** T2/T1, `49.4 µs` median, `3` BCE, `1` LICM hoist, `42` allocated registers, `-49.4%` code size), while `bitops_hash_u64` reaches **`6797.42x`** T2/T0 (`5.84x` T2/T1, `135.3 µs` median, `5` CSE, `-68.2%` code size) and `array_mix_i64` reaches **`2704.69x`** T2/T0 (`43.50x` T2/T1, `66.1 µs` median, `2` BCE, `1` CSE, `-45.7%` code size).
- **Security-hardened JIT (`F-05` inline `max_steps`):** Emitted Tier 1 and Tier 2 sizes reflect the PR #95 `F-05` unified cumulative `max_steps` inline check (+96 to +182 B per kernel) while preserving `-30.4%` to `-68.2%` Tier 2 code-size reductions and triple-to-quadruple-digit speedups over Tier 0 across all 12 kernels.

## Notes on Honest Interpretation

- These numbers measure **steady-state execution** of FORGE's Tier 0 reference CIL interpreter (`forge-interpreter`), Tier 1 baseline custom Windows x64 JIT (`OptLevel::Tier1Baseline`), and Tier 2 optimizing custom Windows x64 JIT (`OptLevel::Tier2Optimizing`: multi-pass `forge-ir` SSA optimizer with Phase 16D small-leaf inlining, LICM, and integer strength reduction + Phase 18D/23C/28B packed primitive `ArrayStorage` (`byte[]`/`int[]`/`long[]`/`float[]`/`double[]`), loop-preheader array view hoisting, inline bounds-checked primitive array loads/stores, and L1-cached inline GC safepoint checks + Phase 21C/23C/28B dominator-scoped CSE, sound inductive loop Bounds-Check Elimination (BCE across `byte[]`, `double[]`, and `long[]`), and `System.Numerics.BitOperations` native x64 `rol`/`ror`/`bsf`/`bsr` + Phase 25C guarded `Math.Clamp`/SSE2 rounding/`Sign`/`DivRem` + Phase 31A checked overflow `add.ovf`/`sub.ovf`/`mul.ovf` + linear-scan & loop-weighted GPR/`XMM` register allocation + direct register-to-register x64 & scalar SSE2/`SQRTSD`/`Abs`/`Min`/`Max` codegen, zero Cranelift) on pure integer compute, recursive call, scalar IEEE-754 `f64`, managed `byte[]`/`double[]`/`long[]` array, `BitOperations` hash, and inlined SSE2 math workloads.
- One-time compilation + W^X sealing + `RtlAddFunctionTable` SEH registration latency is measured and reported separately (Phase 31B 12-kernel reproduction: `jit_compile_us`: `125.8 µs`–`464.8 µs` for Tier 1; `tier2_compile_us`: `261.0 µs`–`1629.2 µs` for Tier 2).
- Tier 2 shrinks emitted x86-64 machine code by **30.4%–68.2%** across all 12 kernels by eliminating stack-slot round-trips, folding constants/immediates, eliminating redundant expressions via dominator-scoped CSE, eliminating proven in-bounds checks in inductive array loops via sound BCE, coalescing local reads, inlining small pure leaf callees, hoisting loop-invariant expressions and primitive array views into preheaders, and keeping hot loop variables in Windows x64 non-volatile GPRs (`RBX`, `R12`–`R15`, `RSI`, `RDI`) and callee-saved SSE2 registers (`XMM6`–`XMM15` with `UWOP_SAVE_XMM128` SEH unwind records).
- These measurements do **not** claim parity with `.NET 10` RyuJIT cross-assembly heuristic inlining, escape analysis / stack allocation, profile-guided optimization (PGO), or AVX2/SIMD vectorization.
