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
    assert_eq!(report.measured_iterations, SMOKE_ITERATIONS);
    assert_eq!(report.kernels.len(), 4);

    let expected_names = ["fib_iter", "prime_count", "gcd_batch", "sum_loop"];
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

    // Verify Markdown/text table mode succeeds cleanly.
    let text_out = Command::new(bin).args(["--smoke"]).output()?;
    assert!(
        text_out.status.success(),
        "forge-bench --smoke failed:\nstderr:\n{}",
        String::from_utf8_lossy(&text_out.stderr)
    );
    let table = String::from_utf8_lossy(&text_out.stdout);
    assert!(table.contains("fib_iter"));
    assert!(table.contains("prime_count"));
    assert!(table.contains("gcd_batch"));
    assert!(table.contains("sum_loop"));
    assert!(table.contains("EXACT"));
    Ok(())
}
