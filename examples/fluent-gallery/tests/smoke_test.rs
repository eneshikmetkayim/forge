//! End-to-end process smoke test for the Phase 9B `forge-fluent-gallery` executable.

#![forbid(unsafe_code)]
#![deny(missing_docs)]

use std::process::Command;

#[test]
fn fluent_gallery_smoke_test_exits_zero_and_verifies_phase_9b_controls_and_uia()
-> Result<(), Box<dyn std::error::Error>> {
    let exe = env!("CARGO_BIN_EXE_forge-fluent-gallery");
    let output = Command::new(exe).arg("--smoke-test").output()?;

    let stdout = String::from_utf8(output.stdout)?;
    let stderr = String::from_utf8(output.stderr)?;

    assert!(
        output.status.success(),
        "expected exit code 0, got {:?}\nstdout:\n{stdout}\nstderr:\n{stderr}",
        output.status
    );
    assert!(
        stdout.contains("FORGE Phase 9B Fluent Gallery Smoke Test: PASS"),
        "stdout:\n{stdout}"
    );
    assert!(stdout.contains("windows_11=true"), "stdout:\n{stdout}");
    assert!(
        stdout.contains("textbox_final=FORGE FORGE"),
        "stdout:\n{stdout}"
    );
    assert!(stdout.contains("theme_before=dark"), "stdout:\n{stdout}");
    assert!(stdout.contains("theme_after=light"), "stdout:\n{stdout}");
    assert!(stdout.contains("checkbox_after=true"), "stdout:\n{stdout}");
    assert!(
        stdout.contains("modal_confirmed_count=1"),
        "stdout:\n{stdout}"
    );
    assert!(stdout.contains("counter_before=0"), "stdout:\n{stdout}");
    assert!(stdout.contains("counter_after=1"), "stdout:\n{stdout}");
    assert!(stdout.contains("progress_after=0.10"), "stdout:\n{stdout}");
    assert!(
        stdout.contains("resized_client=1040x740"),
        "stdout:\n{stdout}"
    );
    Ok(())
}
