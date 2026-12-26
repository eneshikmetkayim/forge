//! End-to-end process smoke test for the `forge-native-window` executable.

#![forbid(unsafe_code)]
#![deny(missing_docs)]

use std::process::Command;

#[test]
fn native_window_smoke_test_exits_zero_and_prints_probe_results()
-> Result<(), Box<dyn std::error::Error>> {
    let exe = env!("CARGO_BIN_EXE_forge-native-window");
    let output = Command::new(exe).arg("--smoke-test").output()?;

    let stdout = String::from_utf8(output.stdout)?;
    let stderr = String::from_utf8(output.stderr)?;

    assert!(
        output.status.success(),
        "expected exit code 0, got {:?}\nstdout:\n{stdout}\nstderr:\n{stderr}",
        output.status
    );
    assert!(
        stdout.contains("FORGE VS-006 Smoke Test: PASS"),
        "stdout:\n{stdout}"
    );
    assert!(stdout.contains("windows_11=true"), "stdout:\n{stdout}");
    assert!(
        stdout.contains("resized_client=920x560"),
        "stdout:\n{stdout}"
    );
    assert!(stdout.contains("frames_rendered=2"), "stdout:\n{stdout}");
    Ok(())
}
