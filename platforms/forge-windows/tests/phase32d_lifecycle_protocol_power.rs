//! Phase 32D integration tests: pure-safe Windows 11 single-instance activation & framed
//! wire codec, `EcoQoS` power-aware scheduling budgets, and custom URI scheme / file
//! extension validation + `AppxManifest` XML fragment rendering.

#![forbid(unsafe_code)]

use forge_foundation::{ErrorCode, ErrorDomain, Result};
use forge_windows::{
    ACTIVATION_WIRE_MAGIC, ACTIVATION_WIRE_VERSION, ActivationPayload, AppInstanceId,
    FileAssociationSpec, InstanceRole, MAX_ACTIVATION_ARGS, MAX_ACTIVATION_FRAME_BYTES,
    MAX_APP_INSTANCE_ID_LEN, PLATFORM_CODE_LIFECYCLE, PLATFORM_CODE_PROTOCOL, PowerAwareBudget,
    PowerProfile, ProtocolRegistrationSpec, SingleInstanceCoordinator, render_appx_extensions_xml,
    validate_file_extension, validate_no_command_injection, validate_protocol_scheme,
    validate_protocol_uri,
};

#[test]
fn app_instance_id_validates_windows_namespace_and_rejects_unsafe_names() -> Result<()> {
    let valid = AppInstanceId::new("Forge.Studio-Main_1")?;
    assert_eq!(valid.as_str(), "Forge.Studio-Main_1");
    assert_eq!(valid.mutex_name(), r"Local\Forge.Studio-Main_1.mutex");
    assert_eq!(valid.pipe_name(), r"\\.\pipe\Forge.Studio-Main_1");

    let overlong = "a".repeat(MAX_APP_INSTANCE_ID_LEN + 1);
    let invalid_ids = [
        "",
        "   ",
        overlong.as_str(),
        r"Global\escape",
        "foo/bar",
        "bad\0null",
        "bad\nline",
        "bad\rcr",
        "has space",
        ".leadingdot",
        "trailingdot.",
        "two..dots",
        "drive:colon",
        "wild*card",
        "-leadingdash",
    ];

    for bad in invalid_ids {
        let err = AppInstanceId::new(bad).err();
        assert!(err.is_some(), "expected AppInstanceId `{bad:?}` to fail");
        if let Some(err) = err {
            assert_eq!(err.domain(), ErrorDomain::Platform);
            assert_eq!(
                err.code(),
                ErrorCode::new(ErrorDomain::Platform, PLATFORM_CODE_LIFECYCLE)
            );
        }
    }
    Ok(())
}

#[test]
fn activation_payload_wire_codec_round_trips_and_enforces_strict_bounds() -> Result<()> {
    let payload = ActivationPayload::new(
        vec![
            String::from("--open"),
            String::from(r"C:\Projects\Demo\demo.forge"),
        ],
        r"C:\Projects\Demo",
        1_735_380_000_123,
    )
    .with_protocol_uri("forge://open/workspace/demo");

    let bytes = payload.encode()?;
    assert_eq!(&bytes[0..4], &ACTIVATION_WIRE_MAGIC);
    assert_eq!(
        u16::from_le_bytes([bytes[4], bytes[5]]),
        ACTIVATION_WIRE_VERSION
    );
    assert!(bytes.len() <= MAX_ACTIVATION_FRAME_BYTES);

    let decoded = ActivationPayload::decode(&bytes)?;
    assert_eq!(decoded, payload);

    // Payload without protocol URI also round-trips.
    let minimal = ActivationPayload::new(Vec::new(), r"C:\Users\Forge", 0);
    assert_eq!(ActivationPayload::decode(&minimal.encode()?)?, minimal);

    // Reject truncated frame, trailing garbage, wrong magic, wrong version.
    assert!(ActivationPayload::decode(&bytes[..bytes.len() - 1]).is_err());
    let mut trailing = bytes.clone();
    trailing.push(0xFF);
    assert!(ActivationPayload::decode(&trailing).is_err());

    let mut bad_magic = bytes.clone();
    bad_magic[0] = b'X';
    assert!(ActivationPayload::decode(&bad_magic).is_err());

    let mut bad_ver = bytes;
    bad_ver[4] = 99;
    assert!(ActivationPayload::decode(&bad_ver).is_err());

    // Reject malicious header claiming huge body length without OOM.
    let mut huge_len = Vec::new();
    huge_len.extend_from_slice(&ACTIVATION_WIRE_MAGIC);
    huge_len.extend_from_slice(&ACTIVATION_WIRE_VERSION.to_le_bytes());
    huge_len.extend_from_slice(&u32::MAX.to_le_bytes());
    assert!(ActivationPayload::decode(&huge_len).is_err());

    // Reject excessive arg count and NUL bytes.
    let too_many_args = ActivationPayload::new(
        vec![String::from("a"); MAX_ACTIVATION_ARGS + 1],
        r"C:\Work",
        1,
    );
    assert!(too_many_args.encode().is_err());

    let nul_arg = ActivationPayload::new(vec![String::from("bad\0arg")], r"C:\Work", 1);
    assert!(nul_arg.encode().is_err());
    Ok(())
}

#[test]
fn single_instance_coordinator_state_machine_forwards_secondary_activations() -> Result<()> {
    let id = AppInstanceId::new("forge.desktop.app")?;
    let mut coord = SingleInstanceCoordinator::new(id);
    assert!(!coord.is_primary_active());

    let first = ActivationPayload::new(vec![String::from("--startup")], r"C:\App", 100);
    assert_eq!(coord.try_acquire(first.clone())?, InstanceRole::Primary);
    assert!(coord.is_primary_active());
    assert_eq!(coord.initial_activation(), Some(&first));
    assert_eq!(coord.pending_forwarded_count(), 0);

    let second = ActivationPayload::new(vec![String::from("doc1.forge")], r"C:\Docs", 200)
        .with_protocol_uri("forge://open/doc1");
    let third = ActivationPayload::new(vec![String::from("doc2.forge")], r"C:\Docs", 300);

    assert_eq!(
        coord.try_acquire(second.clone())?,
        InstanceRole::SecondaryForwarded
    );
    assert_eq!(
        coord.try_acquire(third.clone())?,
        InstanceRole::SecondaryForwarded
    );
    assert_eq!(coord.pending_forwarded_count(), 2);

    let delivered = coord.drain_forwarded_activations();
    assert_eq!(delivered, vec![second, third]);
    assert_eq!(coord.pending_forwarded_count(), 0);

    // Releasing primary allows a fresh instance to acquire Primary ownership.
    assert!(coord.release_primary());
    assert!(!coord.release_primary());
    let fresh = ActivationPayload::new(Vec::new(), r"C:\App", 400);
    assert_eq!(coord.try_acquire(fresh)?, InstanceRole::Primary);
    Ok(())
}

#[test]
fn power_profile_produces_deterministic_ecoqos_budgets() {
    let ac = PowerProfile::AcHighPerformance.budget();
    assert_eq!(ac.target_fps, 120);
    assert!(!ac.eco_qos_enabled);
    assert!(ac.animations_enabled);
    assert!(ac.blur_and_mica_enabled);
    assert_eq!(ac.background_poll_multiplier, 1);
    assert_eq!(ac.scaled_poll_interval_ms(1_000), 1_000);

    let balanced = PowerProfile::BatteryBalanced.budget();
    assert_eq!(balanced.target_fps, 60);
    assert!(!balanced.eco_qos_enabled);
    assert!(balanced.animations_enabled);
    assert!(balanced.blur_and_mica_enabled);
    assert_eq!(balanced.background_poll_multiplier, 2);
    assert_eq!(balanced.scaled_poll_interval_ms(1_000), 2_000);

    let saver = PowerProfile::BatterySaver.budget();
    assert_eq!(saver.target_fps, 30);
    assert!(saver.eco_qos_enabled);
    assert!(!saver.animations_enabled);
    assert!(!saver.blur_and_mica_enabled);
    assert_eq!(saver.background_poll_multiplier, 4);
    assert_eq!(saver.scaled_poll_interval_ms(1_000), 4_000);

    let thermal = PowerAwareBudget::for_profile(PowerProfile::ThermalThrottled);
    assert_eq!(thermal.target_fps, 15);
    assert!(thermal.eco_qos_enabled);
    assert!(!thermal.animations_enabled);
    assert!(!thermal.blur_and_mica_enabled);
    assert_eq!(thermal.background_poll_multiplier, 8);
    assert_eq!(thermal.scaled_poll_interval_ms(1_000), 8_000);

    // Monotonic frame interval increase as power constraints tighten.
    assert!(ac.frame_interval_us < balanced.frame_interval_us);
    assert!(balanced.frame_interval_us < saver.frame_interval_us);
    assert!(saver.frame_interval_us < thermal.frame_interval_us);
}

#[test]
fn protocol_and_file_association_reject_reserved_schemes_and_command_injection() -> Result<()> {
    assert_eq!(validate_protocol_scheme("MyApp+Dev-1.0")?, "myapp+dev-1.0");
    assert_eq!(validate_file_extension(".FORGE")?, ".forge");
    assert_eq!(validate_file_extension(".txt")?, ".txt");

    // Reserved OS & dangerous schemes rejected case-insensitively.
    for reserved in [
        "http",
        "HTTPS",
        "file",
        "ms-msdt",
        "MS-MSDT",
        "search-ms",
        "javascript",
        "cmd",
        "powershell",
        "PowerShell",
    ] {
        let err = validate_protocol_scheme(reserved).err();
        assert_eq!(
            err.map(|e| e.code()),
            Some(ErrorCode::new(
                ErrorDomain::Platform,
                PLATFORM_CODE_PROTOCOL
            )),
            "reserved scheme `{reserved}` must be rejected"
        );
    }

    // Malformed RFC 3986 schemes rejected.
    for bad_scheme in ["", "a", "1myapp", "my_app", "my app", "my:app"] {
        assert!(
            validate_protocol_scheme(bad_scheme).is_err(),
            "malformed scheme `{bad_scheme:?}` must be rejected"
        );
    }

    // Invalid file extensions rejected.
    for bad_ext in ["", ".", "forge", "..forge", ".a/b", ".a\\b", ".foo bar"] {
        assert!(
            validate_file_extension(bad_ext).is_err(),
            "invalid extension `{bad_ext:?}` must be rejected"
        );
    }

    // Shell / registry command-injection metacharacters strictly rejected everywhere.
    for payload in [
        "open & calc.exe",
        "open | whoami",
        "open ; dir",
        "open < in.txt",
        "open > out.txt",
        "open ^ escaped",
        "open %COMSPEC%",
        "open\r\ninjected",
        "open\ninjected",
        "open\0nul",
    ] {
        assert!(
            validate_no_command_injection("test", payload).is_err(),
            "injection payload `{payload:?}` must be rejected"
        );
        let uri = format!("myapp://{payload}");
        assert!(
            validate_protocol_uri("myapp", &uri).is_err(),
            "injected URI `{uri:?}` must be rejected"
        );
        let proto =
            ProtocolRegistrationSpec::new("myapp", "My App").with_open_command_args(payload);
        assert!(
            proto.validate().is_err(),
            "protocol with injected args `{payload:?}` must be rejected"
        );
    }

    // Valid URI passes.
    validate_protocol_uri("myapp", "myapp://workspace/open/project-42")?;
    assert!(validate_protocol_uri("myapp", "otherapp://workspace/open").is_err());
    Ok(())
}

#[test]
fn protocol_and_file_association_render_escaped_appx_xml_fragments() -> Result<()> {
    // Deterministic XML fragment rendering with proper XML escaping.
    let proto = ProtocolRegistrationSpec::new("ForgeApp", "FORGE <Studio> & \"Tools\" '26")
        .with_logo(r"Assets\ProtocolLogo.png");
    let proto_xml = proto.render_appx_extension_xml()?;
    assert!(proto_xml.contains("<uap:Extension Category=\"windows.protocol\">"));
    assert!(proto_xml.contains("<uap:Protocol Name=\"forgeapp\">"));
    assert!(proto_xml.contains(
        "<uap:DisplayName>FORGE &lt;Studio&gt; &amp; &quot;Tools&quot; &apos;26</uap:DisplayName>"
    ));
    assert!(proto_xml.contains(r"<uap:Logo>Assets\ProtocolLogo.png</uap:Logo>"));

    let assoc = FileAssociationSpec::new(
        "forge_project",
        "FORGE Project & Solution <File>",
        [".txt", ".forge"],
    )
    .with_content_type("application/x-forge")
    .with_logo(r"Assets\FileLogo.png");
    let assoc_xml = assoc.render_appx_extension_xml()?;
    assert!(assoc_xml.contains("<uap:Extension Category=\"windows.fileTypeAssociation\">"));
    assert!(assoc_xml.contains("<uap:FileTypeAssociation Name=\"forge_project\">"));
    assert!(
        assoc_xml.contains(
            "<uap:DisplayName>FORGE Project &amp; Solution &lt;File&gt;</uap:DisplayName>"
        )
    );
    // File extensions are rendered in deterministic sorted order (.forge before .txt).
    let pos_forge = assoc_xml.find(".forge");
    let pos_txt = assoc_xml.find(".txt");
    assert!(pos_forge < pos_txt);

    let combined =
        render_appx_extensions_xml(std::slice::from_ref(&proto), std::slice::from_ref(&assoc))?;
    assert!(combined.starts_with("<Extensions>\n"));
    assert!(combined.ends_with("</Extensions>\n"));
    assert!(combined.contains("<uap:Protocol Name=\"forgeapp\">"));
    assert!(combined.contains("<uap:FileTypeAssociation Name=\"forge_project\">"));

    // Duplicate schemes or duplicate association names are rejected.
    assert!(render_appx_extensions_xml(&[proto.clone(), proto], &[]).is_err());
    assert!(render_appx_extensions_xml(&[], &[assoc.clone(), assoc]).is_err());
    Ok(())
}
