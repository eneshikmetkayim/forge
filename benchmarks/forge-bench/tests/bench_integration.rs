//! End-to-end integration tests for `forge-bench` (`benchmarks/forge-bench`).
//!
//! Asserts exact Tier 0 == Tier 1 numeric output parity, `jit_compiled_methods > 0`,
//! Windows SEH unwind verification, strict W^X page protection, expected iteration counts,
//! honest `build_profile` tagging, and valid JSON schema without brittle wall-clock speedup
//! assertions.

#![forbid(unsafe_code)]

use std::error::Error;
use std::process::Command;

use forge_bench::{BenchmarkReport, SMOKE_ITERATIONS, current_build_profile};

#[test]
#[allow(clippy::too_many_lines)]
fn forge_bench_smoke_json_and_table_verify_tier0_vs_tier1_parity() -> Result<(), Box<dyn Error>> {
    let bin = env!("CARGO_BIN_EXE_forge-bench");

    let json_out = Command::new(bin).args(["--smoke", "--json"]).output()?;
    assert!(
        json_out.status.success(),
        "forge-bench --smoke --json failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&json_out.stdout),
        String::from_utf8_lossy(&json_out.stderr)
    );

    let report: BenchmarkReport = serde_json::from_slice(&json_out.stdout)?;
    assert_eq!(report.build_profile, current_build_profile());
    assert!(report.smoke_mode);
    assert_eq!(report.filter, None);
    assert_eq!(report.measured_iterations, SMOKE_ITERATIONS);
    assert_eq!(report.kernels.len(), 14);

    let expected_names = [
        "fib_iter",
        "prime_count",
        "gcd_batch",
        "sum_loop",
        "horner_poly_f64",
        "harmonic_sum_f64",
        "newton_sqrt_f64",
        "array_dot_f64",
        "sqrt_inlined_norm_f64",
        "array_mix_i64",
        "bitops_hash_u64",
        "byte_fnv1a_u8",
        "checked_sum_ovf_i32",
        "clamp_round_f64",
    ];
    for (kernel, expected_name) in report.kernels.iter().zip(expected_names.iter()) {
        assert_eq!(kernel.name, *expected_name);
        assert_eq!(kernel.build_profile, current_build_profile());
        assert_eq!(kernel.iterations, SMOKE_ITERATIONS);
        assert!(
            kernel.verified_equal,
            "expected Tier 0 == Tier 1 == Tier 2 parity for {}",
            kernel.name
        );
        assert_eq!(kernel.tier0_output, kernel.tier1_output);
        assert_eq!(kernel.tier0_output, kernel.tier2_output);
        assert_ne!(
            kernel.tier0_output, 0,
            "expected non-trivial non-zero verified output for {}",
            kernel.name
        );
        if kernel.name.ends_with("_f64") {
            assert_eq!(kernel.value_kind, "f64");
            let t0 = kernel
                .tier0_f64
                .ok_or("expected tier0_f64 for f64 kernel")?;
            let t1 = kernel
                .tier1_f64
                .ok_or("expected tier1_f64 for f64 kernel")?;
            let t2 = kernel
                .tier2_f64
                .ok_or("expected tier2_f64 for f64 kernel")?;
            assert!(t0.is_finite());
            assert_eq!(t0.to_bits(), t1.to_bits());
            assert_eq!(t0.to_bits(), t2.to_bits());
            assert_eq!(kernel.tier0_f64_bits, kernel.tier1_f64_bits);
            assert_eq!(kernel.tier0_f64_bits, kernel.tier2_f64_bits);
        } else {
            assert_eq!(kernel.value_kind, "i64");
            assert!(kernel.tier0_f64.is_none());
        }
        assert!(
            kernel.jit_compiled_methods > 0,
            "expected jit_compiled_methods > 0 for {}",
            kernel.name
        );
        assert!(
            kernel.unwind_entry_verified,
            "expected RtlLookupFunctionEntry SEH verification for Tier 1 {}",
            kernel.name
        );
        assert!(
            kernel.tier2_unwind_entry_verified,
            "expected RtlLookupFunctionEntry SEH verification for Tier 2 {}",
            kernel.name
        );
        assert!(
            kernel.wx_execute_read_only,
            "expected strict W^X PAGE_EXECUTE_READ for Tier 1 {}",
            kernel.name
        );
        assert!(
            kernel.tier2_wx_execute_read_only,
            "expected strict W^X PAGE_EXECUTE_READ for Tier 2 {}",
            kernel.name
        );
        assert!(
            kernel.tier2_registers_allocated > 0,
            "expected Tier 2 register allocation for {}",
            kernel.name
        );
        assert!(
            kernel.tier2_code_size_bytes < kernel.tier1_code_size_bytes,
            "expected Tier 2 code ({}B) < Tier 1 ({}B) for {}",
            kernel.tier2_code_size_bytes,
            kernel.tier1_code_size_bytes,
            kernel.name
        );
        assert!(kernel.tier0_median_us >= 0.0);
        assert!(kernel.tier1_median_us >= 0.0);
        assert!(kernel.tier2_median_us >= 0.0);
    }

    // Verify prime_count(200) == 46 mathematically.
    let prime_kernel = report
        .kernels
        .iter()
        .find(|k| k.name == "prime_count")
        .ok_or("missing prime_count kernel")?;
    assert_eq!(prime_kernel.tier0_output, 46);
    assert_eq!(prime_kernel.tier1_output, 46);
    assert_eq!(prime_kernel.tier2_output, 46);

    // Verify gcd_batch compiled both GcdBatch and RecGcd.
    let gcd_kernel = report
        .kernels
        .iter()
        .find(|k| k.name == "gcd_batch")
        .ok_or("missing gcd_batch kernel")?;
    assert!(
        gcd_kernel.jit_compiled_methods >= 2,
        "expected GcdBatch + RecGcd compiled, got {}",
        gcd_kernel.jit_compiled_methods
    );

    // Verify sqrt_inlined_norm_f64 compiled both SqrtInlinedNormF64 and LeafNormStep,
    // and that Tier 2 performed Phase 16D small-leaf inlining + LICM.
    let norm_kernel = report
        .kernels
        .iter()
        .find(|k| k.name == "sqrt_inlined_norm_f64")
        .ok_or("missing sqrt_inlined_norm_f64 kernel")?;
    assert!(
        norm_kernel.jit_compiled_methods >= 2,
        "expected SqrtInlinedNormF64 + LeafNormStep compiled, got {}",
        norm_kernel.jit_compiled_methods
    );
    assert!(
        norm_kernel.tier2_functions_inlined >= 1,
        "expected Tier 2 small-leaf inlining on sqrt_inlined_norm_f64, got {}",
        norm_kernel.tier2_functions_inlined
    );
    assert!(
        norm_kernel.tier2_loop_invariants_hoisted >= 1,
        "expected Tier 2 LICM on sqrt_inlined_norm_f64, got {}",
        norm_kernel.tier2_loop_invariants_hoisted
    );

    // Verify Phase 21C / 23C Tier 2 inductive BCE on both double[] and long[] kernels,
    // and Tier 2 Dominator CSE on bitops_hash_u64.
    let dot_kernel = report
        .kernels
        .iter()
        .find(|k| k.name == "array_dot_f64")
        .ok_or("missing array_dot_f64 kernel")?;
    assert!(
        dot_kernel.tier2_bounds_checks_eliminated > 0,
        "expected Tier 2 BCE on array_dot_f64, got {}",
        dot_kernel.tier2_bounds_checks_eliminated
    );

    let mix_kernel = report
        .kernels
        .iter()
        .find(|k| k.name == "array_mix_i64")
        .ok_or("missing array_mix_i64 kernel")?;
    assert!(
        mix_kernel.tier2_bounds_checks_eliminated > 0,
        "expected Tier 2 inductive BCE on array_mix_i64 (long[]), got {}",
        mix_kernel.tier2_bounds_checks_eliminated
    );

    let bitops_kernel = report
        .kernels
        .iter()
        .find(|k| k.name == "bitops_hash_u64")
        .ok_or("missing bitops_hash_u64 kernel")?;
    assert!(
        bitops_kernel.tier2_cse_eliminated > 0,
        "expected Tier 2 Dominator CSE on bitops_hash_u64, got {}",
        bitops_kernel.tier2_cse_eliminated
    );

    let byte_kernel = report
        .kernels
        .iter()
        .find(|k| k.name == "byte_fnv1a_u8")
        .ok_or("missing byte_fnv1a_u8 kernel")?;
    assert!(
        byte_kernel.tier2_bounds_checks_eliminated > 0,
        "expected Tier 2 inductive BCE on byte_fnv1a_u8 (byte[]), got {}",
        byte_kernel.tier2_bounds_checks_eliminated
    );

    // Verify Phase 33A 13th/14th kernels (checked_sum_ovf_i32 and clamp_round_f64).
    let ovf_kernel = report
        .kernels
        .iter()
        .find(|k| k.name == "checked_sum_ovf_i32")
        .ok_or("missing checked_sum_ovf_i32 kernel")?;
    assert!(ovf_kernel.verified_equal);
    assert_eq!(ovf_kernel.tier0_output, ovf_kernel.tier1_output);
    assert_eq!(ovf_kernel.tier0_output, ovf_kernel.tier2_output);

    let clamp_kernel = report
        .kernels
        .iter()
        .find(|k| k.name == "clamp_round_f64")
        .ok_or("missing clamp_round_f64 kernel")?;
    assert!(clamp_kernel.verified_equal);
    assert_eq!(clamp_kernel.value_kind, "f64");
    assert_eq!(clamp_kernel.tier0_f64_bits, clamp_kernel.tier1_f64_bits);
    assert_eq!(clamp_kernel.tier0_f64_bits, clamp_kernel.tier2_f64_bits);

    // Verify --filter f64 runs only the 6 IEEE-754 f64 SSE2 kernels cleanly.
    let filtered_out = Command::new(bin)
        .args(["--smoke", "--filter", "f64", "--json"])
        .output()?;
    assert!(
        filtered_out.status.success(),
        "forge-bench --smoke --filter f64 --json failed:\nstderr:\n{}",
        String::from_utf8_lossy(&filtered_out.stderr)
    );
    let filtered_report: BenchmarkReport = serde_json::from_slice(&filtered_out.stdout)?;
    assert_eq!(filtered_report.filter.as_deref(), Some("f64"));
    let filtered_names: Vec<&str> = filtered_report
        .kernels
        .iter()
        .map(|k| k.name.as_str())
        .collect();
    assert_eq!(
        filtered_names,
        vec![
            "horner_poly_f64",
            "harmonic_sum_f64",
            "newton_sqrt_f64",
            "array_dot_f64",
            "sqrt_inlined_norm_f64",
            "clamp_round_f64",
        ]
    );

    // Verify unmatched --filter returns a clean tooling error.
    let unmatched_out = Command::new(bin)
        .args(["--smoke", "--filter", "nonexistent_kernel"])
        .output()?;
    assert!(!unmatched_out.status.success());
    assert!(String::from_utf8_lossy(&unmatched_out.stderr).contains("FORGE-TOOL-"));

    // Verify Markdown/text table mode succeeds cleanly for all 14 kernels.
    let text_out = Command::new(bin).args(["--smoke"]).output()?;
    assert!(
        text_out.status.success(),
        "forge-bench --smoke failed:\nstderr:\n{}",
        String::from_utf8_lossy(&text_out.stderr)
    );
    let table = String::from_utf8_lossy(&text_out.stdout);
    for name in expected_names {
        assert!(table.contains(name), "missing {name} in Markdown table");
    }
    assert!(table.contains("BCE"));
    assert!(table.contains("CSE"));
    assert!(table.contains("EXACT"));
    Ok(())
}
