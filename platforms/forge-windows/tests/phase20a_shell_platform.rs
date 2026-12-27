//! Headless deterministic integration tests for Phase 20A `platforms/forge-windows`
//! safe `ClipboardService`, multi-monitor `WindowPlacement` clamping & wire serialization,
//! and Windows 11 System Tray / Toast notification contracts.

#![forbid(unsafe_code)]
#![deny(missing_docs)]

use forge_foundation::{ErrorDomain, Result};
use forge_windows::{
    ClipboardService, InMemoryClipboard, InMemoryShellNotificationService, MAX_TOAST_ACTIONS,
    MonitorWorkArea, PLATFORM_CODE_PLACEMENT, PLATFORM_CODE_SHELL, ShellNotificationService,
    ToastAction, ToastDismissReason, ToastNotificationSpec, ToastScenario, TrayIconSpec,
    TrayMenuItem, WindowPlacement, clamp_placement_to_monitors,
};

#[test]
fn clipboard_service_in_memory_unicode_and_size_guard_integration() -> Result<()> {
    let mut clipboard = InMemoryClipboard::with_max_text_bytes(64);
    assert!(clipboard.is_empty());
    assert_eq!(clipboard.get_text()?, None);

    let payload = "Şişli / İstanbul — FORGE Phase 20A ✓";
    assert!(payload.len() <= 64);
    clipboard.set_text(payload)?;
    assert_eq!(clipboard.get_text()?.as_deref(), Some(payload));

    // Oversized Turkish UTF-8 paste is rejected cleanly while preserving prior text.
    let huge = "ğ".repeat(33); // 66 UTF-8 bytes
    assert!(clipboard.set_text(&huge).is_err());
    assert_eq!(clipboard.get_text()?.as_deref(), Some(payload));

    clipboard.clear()?;
    assert!(clipboard.is_empty());
    assert_eq!(clipboard.get_text()?, None);
    Ok(())
}

#[test]
fn multi_monitor_window_placement_negative_coords_unplugged_recovery_and_wire_round_trip()
-> Result<()> {
    let primary = MonitorWorkArea::new(r"\\.\DISPLAY1", 0, 0, 1920, 1040, 120, true);
    let left = MonitorWorkArea::new(r"\\.\DISPLAY2", -2560, 0, 2560, 1400, 144, false);
    let top = MonitorWorkArea::new(r"\\.\DISPLAY3", 0, -1080, 1920, 1080, 96, false);

    // 1. Negative left monitor window persists and round-trips through wire string losslessly.
    let saved_left = WindowPlacement::new(-1800, 160, 1280, 840, false, 144);
    let wire = saved_left.to_wire_string();
    let decoded = WindowPlacement::from_wire_string(&wire)?;
    assert_eq!(decoded, saved_left);

    let restored_connected =
        clamp_placement_to_monitors(decoded, &[primary.clone(), left, top.clone()], 400, 300);
    assert_eq!(restored_connected, saved_left);

    // 2. Left monitor gets unplugged -> window recovers cleanly onto primary monitor work area.
    let recovered_unplugged =
        clamp_placement_to_monitors(decoded, &[primary.clone(), top], 400, 300);
    assert!(recovered_unplugged.x >= primary.x);
    assert!(recovered_unplugged.right() <= primary.right());
    assert!(recovered_unplugged.y >= primary.y);
    assert!(recovered_unplugged.bottom() <= primary.bottom());
    assert_eq!(recovered_unplugged.dpi, primary.dpi);

    // 3. Oversized window exceeding primary monitor dimensions clamps to fit work area.
    let huge_window = WindowPlacement::new(1500, 900, 3200, 2000, true, 192);
    let clamped_huge =
        clamp_placement_to_monitors(huge_window, std::slice::from_ref(&primary), 400, 300);
    assert_eq!(clamped_huge.x, 0);
    assert_eq!(clamped_huge.y, 0);
    assert_eq!(clamped_huge.width, primary.width);
    assert_eq!(clamped_huge.height, primary.height);
    assert!(clamped_huge.maximized);

    // 4. Empty monitor list fallback produces safe onscreen bounds.
    let empty_fallback = clamp_placement_to_monitors(saved_left, &[], 400, 300);
    assert!(empty_fallback.x >= 0);
    assert!(empty_fallback.y >= 0);
    assert!(empty_fallback.width >= 400);
    assert!(empty_fallback.height >= 300);

    // 5. Corrupted wire payload produces structured Platform ForgeError.
    let err = WindowPlacement::from_wire_string(r#"{"version":1,"x":"bad"}"#)
        .err()
        .unwrap_or_else(|| unreachable!("malformed wire payload must fail"));
    assert_eq!(err.domain(), ErrorDomain::Platform);
    assert_eq!(err.code().number(), PLATFORM_CODE_PLACEMENT);
    Ok(())
}

#[test]
fn shell_tray_and_toast_contracts_validate_and_track_state_headlessly() -> Result<()> {
    let mut service = InMemoryShellNotificationService::new();

    let tray = TrayIconSpec::new("forge.tray", "FORGE Desktop Host", "tray_default")
        .with_menu_items([
            TrayMenuItem::action("show", "Show Window"),
            TrayMenuItem::checkable("mute", "Mute Notifications", false),
            TrayMenuItem::separator(),
            TrayMenuItem::action("exit", "Exit"),
        ]);
    service.set_tray_icon(tray)?;
    service.trigger_tray_menu_item("forge.tray", "mute")?;
    assert_eq!(service.invoked_tray_actions().len(), 1);

    // Duplicate menu item ID fails cleanly with PLATFORM_CODE_SHELL.
    let bad_tray = TrayIconSpec::new("bad.tray", "Bad", "icon")
        .with_menu_item(TrayMenuItem::action("dup", "One"))
        .with_menu_item(TrayMenuItem::action("dup", "Two"));
    let tray_err = service
        .set_tray_icon(bad_tray)
        .err()
        .unwrap_or_else(|| unreachable!("duplicate tray menu ID must fail"));
    assert_eq!(tray_err.code().number(), PLATFORM_CODE_SHELL);

    // Valid toast with maximum 5 Windows 11 actions.
    let mut toast = ToastNotificationSpec::new(
        "sync.complete",
        "Workspace Synced",
        "All settings profiles are up to date.",
    )
    .with_scenario(ToastScenario::Default);
    for idx in 1..=MAX_TOAST_ACTIONS {
        toast = toast.with_action(ToastAction::new(
            format!("act_{idx}"),
            format!("Action {idx}"),
        ));
    }
    service.show_toast(toast)?;
    assert_eq!(service.active_toasts().len(), 1);

    // Adding a 6th action violates Windows 11 toast schema.
    let mut over_limit = ToastNotificationSpec::new("over", "Too Many Actions", "Body");
    for idx in 1..=(MAX_TOAST_ACTIONS + 1) {
        over_limit =
            over_limit.with_action(ToastAction::new(format!("a{idx}"), format!("Btn {idx}")));
    }
    assert!(service.show_toast(over_limit).is_err());

    // Activate action -> toast leaves active set and records ActionActivated dismissal.
    service.activate_toast_action("sync.complete", "act_2")?;
    assert_eq!(service.active_toasts().len(), 0);
    assert_eq!(service.dismissed_toasts().len(), 1);
    assert_eq!(
        service.dismissed_toasts()[0].reason,
        ToastDismissReason::ActionActivated(String::from("act_2"))
    );
    Ok(())
}
