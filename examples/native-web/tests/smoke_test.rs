//! End-to-end process smoke test for the Phase 8B `forge-native-web` executable.

#![forbid(unsafe_code)]
#![deny(missing_docs)]

use std::process::Command;

#[test]
fn native_web_smoke_test_exits_zero_and_verifies_phase_8b_stack()
-> Result<(), Box<dyn std::error::Error>> {
    let exe = env!("CARGO_BIN_EXE_forge-native-web");
    let output = Command::new(exe).arg("--smoke-test").output()?;

    let stdout = String::from_utf8(output.stdout)?;
    let stderr = String::from_utf8(output.stderr)?;

    assert!(
        output.status.success(),
        "expected exit code 0, got {:?}\nstdout:\n{stdout}\nstderr:\n{stderr}",
        output.status
    );
    assert!(
        stdout.contains("FORGE Phase 8B Native Web Smoke Test: PASS"),
        "stdout:\n{stdout}"
    );
    assert!(
        stdout.contains("service_name=forge-native-web"),
        "stdout:\n{stdout}"
    );
    assert!(
        stdout.contains("environment=smoke-test"),
        "stdout:\n{stdout}"
    );
    assert!(
        stdout.contains("health_status=Healthy"),
        "stdout:\n{stdout}"
    );
    assert!(stdout.contains("health_checks=2"), "stdout:\n{stdout}");
    assert!(stdout.contains("item_id=42"), "stdout:\n{stdout}");
    assert!(
        stdout.contains("echo_message=hello-forge-web"),
        "stdout:\n{stdout}"
    );
    assert!(stdout.contains("missing_status=404"), "stdout:\n{stdout}");
    assert!(
        stdout.contains("request_id_propagated=true"),
        "stdout:\n{stdout}"
    );
    assert!(stdout.contains("scope_isolation=true"), "stdout:\n{stdout}");
    assert!(stdout.contains("secret_redacted=true"), "stdout:\n{stdout}");
    assert!(stdout.contains("otel_http_requests=5"), "stdout:\n{stdout}");
    assert!(
        stdout.contains("otel_exported_spans=5"),
        "stdout:\n{stdout}"
    );
    assert!(
        stdout.contains("graceful_shutdown=true"),
        "stdout:\n{stdout}"
    );
    Ok(())
}
