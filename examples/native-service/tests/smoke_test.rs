//! End-to-end process smoke test for the Phase 8A `forge-native-service` executable.

#![forbid(unsafe_code)]
#![deny(missing_docs)]

use std::process::Command;

#[test]
fn native_service_smoke_test_exits_zero_and_verifies_phase_8a_framework()
-> Result<(), Box<dyn std::error::Error>> {
    let exe = env!("CARGO_BIN_EXE_forge-native-service");
    let output = Command::new(exe).arg("--smoke-test").output()?;

    let stdout = String::from_utf8(output.stdout)?;
    let stderr = String::from_utf8(output.stderr)?;

    assert!(
        output.status.success(),
        "expected exit code 0, got {:?}\nstdout:\n{stdout}\nstderr:\n{stderr}",
        output.status
    );
    assert!(
        stdout.contains("FORGE Phase 8A Native Service Smoke Test: PASS"),
        "stdout:\n{stdout}"
    );
    assert!(
        stdout.contains("service_name=forge-native-service"),
        "stdout:\n{stdout}"
    );
    assert!(
        stdout.contains("environment=smoke-test"),
        "stdout:\n{stdout}"
    );
    assert!(
        stdout.contains("greeting=Hello FORGE from forge-native-service (smoke-test)"),
        "stdout:\n{stdout}"
    );
    assert!(stdout.contains("ticks=3"), "stdout:\n{stdout}");
    assert!(
        stdout.contains("singleton_shared=true"),
        "stdout:\n{stdout}"
    );
    assert!(stdout.contains("scoped_isolated=true"), "stdout:\n{stdout}");
    assert!(
        stdout.contains("scoped_root_guard=true"),
        "stdout:\n{stdout}"
    );
    assert!(
        stdout.contains("redacted_secrets=true"),
        "stdout:\n{stdout}"
    );
    assert!(
        stdout.contains("started_services=heartbeat-service"),
        "stdout:\n{stdout}"
    );
    assert!(
        stdout.contains("completed_cleanly=true"),
        "stdout:\n{stdout}"
    );
    assert!(stdout.contains("host_state=Stopped"), "stdout:\n{stdout}");
    Ok(())
}
