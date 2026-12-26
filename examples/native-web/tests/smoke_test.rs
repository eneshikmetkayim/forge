//! End-to-end process smoke test for the `forge-native-web` executable
//! covering Phase 8B web/telemetry and Phase 8E HS256 RBAC + `OpenAPI` 3.1.0.

#![forbid(unsafe_code)]
#![deny(missing_docs)]

use std::process::Command;

#[test]
fn native_web_smoke_test_exits_zero_and_verifies_phase_8b_and_8e_stack()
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

    let expected_lines = [
        "FORGE Phase 8B+8E Native Web Smoke Test: PASS",
        "service_name=forge-native-web",
        "environment=smoke-test",
        "health_status=Healthy",
        "health_checks=2",
        "item_id=42",
        "echo_message=hello-forge-web",
        "missing_status=404",
        "admin_no_token_status=401",
        "admin_alg_none_status=401",
        "admin_tampered_status=401",
        "admin_expired_status=401",
        "admin_user_role_status=403",
        "admin_ok_status=200",
        "admin_sub=admin-smoke",
        "openapi_version=3.1.0",
        "openapi_bearer_scheme=true",
        "openapi_admin_secured=true",
        "request_id_propagated=true",
        "scope_isolation=true",
        "secret_redacted=true",
        "otel_http_requests=12",
        "otel_exported_spans=12",
        "graceful_shutdown=true",
    ];

    for line in expected_lines {
        assert!(
            stdout.contains(line),
            "expected stdout to contain '{line}'\nstdout:\n{stdout}"
        );
    }
    Ok(())
}
