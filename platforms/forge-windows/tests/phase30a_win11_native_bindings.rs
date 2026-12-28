//! Live, non-blocking, headless-CI-safe Windows 11 integration tests for Phase 30A
//! native OS bindings (`EnumDisplayMonitors`, Win32 Clipboard probes & UTF-16 helpers,
//! `Shell_NotifyIconW` UTF-16 encoding & spec mapping, and COM `IFileOpenDialog` /
//! `IFileSaveDialog` instantiation & configuration).

#![forbid(unsafe_code)]
#![deny(missing_docs)]

use forge_foundation::{ErrorDomain, Result};
use forge_windows::{
    ClipboardService, DEFAULT_TRAY_CALLBACK_MESSAGE, FileDialogFilter, FileDialogService,
    FileDialogSpec, MAX_TRAY_TOOLTIP_UTF16, PLATFORM_CODE_CLIPBOARD, PLATFORM_CODE_FILE_DIALOG,
    PLATFORM_CODE_SHELL, TRAY_BALLOON_BODY_BUF_LEN, TRAY_BALLOON_TITLE_BUF_LEN,
    TRAY_TOOLTIP_BUF_LEN, TrayIconSpec, TrayMenuItem, Win32ClipboardBackend,
    Win32FileDialogBackend, WindowPlacement, decode_utf16_fixed, decode_utf16_nul,
    encode_utf16_fixed, encode_utf16_nul, probe_native_dialogs_available, query_live_monitors,
};

#[test]
fn live_monitor_enumeration_clamps_offscreen_window_placement() -> Result<()> {
    let monitors = query_live_monitors()?;
    assert!(
        !monitors.is_empty(),
        "live Windows 11 host must expose at least one display monitor"
    );

    let primary = monitors.iter().find(|m| m.is_primary);
    assert!(
        primary.is_some(),
        "live monitor list must include a primary monitor"
    );

    for monitor in &monitors {
        assert_ne!(monitor.id, "", "monitor device name must be non-empty");
        assert!(
            monitor.width > 0,
            "monitor work-area width must be positive"
        );
        assert!(
            monitor.height > 0,
            "monitor work-area height must be positive"
        );
        assert!(monitor.dpi >= 96, "monitor DPI must be >= 96");
    }

    // Clamp a wildly offscreen placement directly onto the real live Windows display set.
    let offscreen = WindowPlacement::new(250_000, -180_000, 900, 640, false, 96);
    let clamped = offscreen.clamp_to_monitors(&monitors, 320, 240);

    let contained_on_live_monitor = monitors.iter().any(|m| {
        i64::from(clamped.x) >= i64::from(m.x)
            && clamped.right() <= m.right()
            && i64::from(clamped.y) >= i64::from(m.y)
            && clamped.bottom() <= m.bottom()
    });
    assert!(
        contained_on_live_monitor,
        "clamped placement {clamped:?} must lie completely inside a live monitor work area: {monitors:?}"
    );
    assert!(clamped.width >= 320 || monitors.iter().all(|m| m.width < 320));
    assert!(clamped.height >= 240 || monitors.iter().all(|m| m.height < 240));

    // Verify wire serialization round-trips losslessly on the clamped live bounds.
    let wire = clamped.to_wire_string();
    assert_eq!(WindowPlacement::from_wire_string(&wire)?, clamped);
    Ok(())
}

#[test]
fn win32_clipboard_backend_non_destructive_probes_and_utf16_helpers() {
    let backend = Win32ClipboardBackend::new();
    let seq_before = backend.sequence_number();
    let _has_text = backend.has_text_format();
    let seq_after = backend.sequence_number();
    assert_eq!(
        seq_before, seq_after,
        "non-destructive clipboard probes must not mutate OS clipboard state"
    );

    // Oversized writes are rejected before ever opening or mutating the live clipboard.
    let mut strict = Win32ClipboardBackend::with_max_text_bytes(4);
    assert_eq!(strict.max_text_bytes(), 4);
    let err = strict
        .set_text("12345")
        .err()
        .unwrap_or_else(|| unreachable!("5-byte payload must exceed 4-byte limit"));
    assert_eq!(err.domain(), ErrorDomain::Platform);
    assert_eq!(err.code().number(), PLATFORM_CODE_CLIPBOARD);
    assert_eq!(strict.sequence_number(), seq_before);

    // Exercise forge-win32 UTF-16 NUL round-trip, empty, Turkish, emoji, and NUL-safety helpers.
    let empty_u16 = encode_utf16_nul("");
    assert_eq!(empty_u16, vec![0]);
    assert_eq!(decode_utf16_nul(&empty_u16), "");
    assert_eq!(decode_utf16_nul(&[]), "");

    let sample = "FORGE Phase 30A — ğüşıöçİĞÜŞÖÇ 🚀";
    let encoded = encode_utf16_nul(sample);
    assert_eq!(encoded.last().copied(), Some(0));
    assert_eq!(decode_utf16_nul(&encoded), sample);

    // Embedded NUL stops decoding cleanly without reading trailing garbage.
    let with_embedded_nul = [u16::from(b'O'), u16::from(b'K'), 0, u16::from(b'X')];
    assert_eq!(decode_utf16_nul(&with_embedded_nul), "OK");
}

#[test]
fn tray_utf16_fixed_encoding_and_spec_to_win32_mapping_validation() -> Result<()> {
    // 1. ASCII + Turkish Unicode round-trip in 128-unit tooltip buffer.
    let turkish = "FORGE Sistem Tepsisi — ğüşıöçİĞÜŞÖÇ";
    let tip_buf = encode_utf16_fixed::<TRAY_TOOLTIP_BUF_LEN>(turkish);
    assert_eq!(tip_buf[TRAY_TOOLTIP_BUF_LEN - 1], 0);
    assert_eq!(decode_utf16_fixed(&tip_buf), turkish);

    // 2. Surrogate-pair boundary safety: emoji (2 UTF-16 units) must never be split.
    let boundary_buf = encode_utf16_fixed::<4>("AB🚀");
    assert_eq!(boundary_buf, [u16::from(b'A'), u16::from(b'B'), 0, 0]);
    assert_eq!(decode_utf16_fixed(&boundary_buf), "AB");

    let exact_surrogate_buf = encode_utf16_fixed::<5>("AB🚀");
    assert_eq!(exact_surrogate_buf[4], 0);
    assert_eq!(decode_utf16_fixed(&exact_surrogate_buf), "AB🚀");

    // 3. Max-length truncation with guaranteed trailing NUL across tooltip/title/body sizes.
    let long_text = "ğ".repeat(400);
    let truncated_tip = encode_utf16_fixed::<TRAY_TOOLTIP_BUF_LEN>(&long_text);
    assert_eq!(truncated_tip[TRAY_TOOLTIP_BUF_LEN - 1], 0);
    assert_eq!(
        decode_utf16_fixed(&truncated_tip).chars().count(),
        TRAY_TOOLTIP_BUF_LEN - 1
    );

    let truncated_title = encode_utf16_fixed::<TRAY_BALLOON_TITLE_BUF_LEN>(&long_text);
    assert_eq!(truncated_title[TRAY_BALLOON_TITLE_BUF_LEN - 1], 0);
    assert_eq!(
        decode_utf16_fixed(&truncated_title).chars().count(),
        TRAY_BALLOON_TITLE_BUF_LEN - 1
    );

    let truncated_body = encode_utf16_fixed::<TRAY_BALLOON_BODY_BUF_LEN>(&long_text);
    assert_eq!(truncated_body[TRAY_BALLOON_BODY_BUF_LEN - 1], 0);
    assert_eq!(
        decode_utf16_fixed(&truncated_body).chars().count(),
        TRAY_BALLOON_BODY_BUF_LEN - 1
    );

    // 4. Valid `TrayIconSpec` -> `TrayWin32Mapping` validation and determinism.
    let spec = TrayIconSpec::new("forge.tray.p30a", "FORGE Native — ğüşıöç", "app_icon")
        .with_menu_items([
            TrayMenuItem::action("open", "Open FORGE"),
            TrayMenuItem::separator(),
            TrayMenuItem::action("quit", "Quit"),
        ]);
    let mapping_a = spec.to_win32_mapping()?;
    let mapping_b = spec.to_win32_mapping()?;
    assert_eq!(mapping_a, mapping_b);
    assert_ne!(mapping_a.numeric_id, 0);
    assert_eq!(mapping_a.callback_message, DEFAULT_TRAY_CALLBACK_MESSAGE);
    assert_eq!(mapping_a.tooltip_utf16[TRAY_TOOLTIP_BUF_LEN - 1], 0);
    assert_eq!(mapping_a.decoded_tooltip(), "FORGE Native — ğüşıöç");

    // 5. Invalid specs fail with `PLATFORM_CODE_SHELL`.
    let oversized_spec = TrayIconSpec::new(
        "forge.tray.too_long",
        "x".repeat(MAX_TRAY_TOOLTIP_UTF16 + 1),
        "app_icon",
    );
    let err = oversized_spec
        .to_win32_mapping()
        .err()
        .unwrap_or_else(|| unreachable!("tooltip > 127 UTF-16 code units must fail"));
    assert_eq!(err.domain(), ErrorDomain::Platform);
    assert_eq!(err.code().number(), PLATFORM_CODE_SHELL);

    let dup_menu = TrayIconSpec::new("forge.tray.dup", "Valid", "icon")
        .with_menu_item(TrayMenuItem::action("dup", "A"))
        .with_menu_item(TrayMenuItem::action("dup", "B"));
    assert!(dup_menu.to_win32_mapping().is_err());
    Ok(())
}

#[test]
fn com_file_open_and_save_dialogs_probe_cleanly_without_modal_ui() -> Result<()> {
    assert!(
        probe_native_dialogs_available()?,
        "CLSID_FileOpenDialog and CLSID_FileSaveDialog must instantiate and configure cleanly"
    );

    let mut backend = Win32FileDialogBackend::new();
    assert!(backend.probe_available()?);

    // Invalid specifications must be rejected by pure-safe validation before invoking COM `Show()`.
    let invalid_folder_with_filter =
        FileDialogSpec::pick_folder().with_filter(FileDialogFilter::new("Rust", ["rs"])?);
    let err = backend
        .show(&invalid_folder_with_filter)
        .err()
        .unwrap_or_else(|| unreachable!("PickFolder with filters must be rejected"));
    assert_eq!(err.domain(), ErrorDomain::Platform);
    assert_eq!(err.code().number(), PLATFORM_CODE_FILE_DIALOG);

    let invalid_reserved_save = FileDialogSpec::save_file().with_default_file_name("CON.txt");
    assert!(backend.show(&invalid_reserved_save).is_err());

    let invalid_traversal_dir =
        FileDialogSpec::open_file().with_default_directory(r"C:\Users\..\Windows");
    assert!(backend.show(&invalid_traversal_dir).is_err());
    Ok(())
}
