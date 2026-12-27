//! End-to-end process smoke test for the Phase 9C `forge-fluent-gallery` executable.

#![forbid(unsafe_code)]
#![deny(missing_docs)]

use std::process::Command;

#[test]
#[allow(clippy::too_many_lines)]
fn fluent_gallery_smoke_test_exits_zero_and_verifies_phase_9c_mica_animation_and_listview()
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
        stdout.contains("FORGE Phase 9C Fluent Gallery Smoke Test: PASS"),
        "stdout:\n{stdout}"
    );
    assert!(stdout.contains("windows_11=true"), "stdout:\n{stdout}");
    assert!(
        stdout.contains("backdrop_requested=mica"),
        "stdout:\n{stdout}"
    );
    assert!(
        stdout.contains("verify_tree_integrity=ok"),
        "stdout:\n{stdout}"
    );
    assert!(
        stdout.contains("textbox_final=FORGE FORGE"),
        "stdout:\n{stdout}"
    );
    assert!(stdout.contains("theme_before=dark"), "stdout:\n{stdout}");
    assert!(stdout.contains("theme_after=light"), "stdout:\n{stdout}");
    assert!(
        stdout.contains("anim_toggle_thumb=t0:1.000,"),
        "stdout:\n{stdout}"
    );
    assert!(stdout.contains(",t300:0.000"), "stdout:\n{stdout}");
    assert!(
        stdout.contains("anim_progress=t0:0.000,"),
        "stdout:\n{stdout}"
    );
    assert!(stdout.contains(",t300:0.100"), "stdout:\n{stdout}");
    assert!(stdout.contains("checkbox_after=true"), "stdout:\n{stdout}");
    assert!(
        stdout.contains("modal_confirmed_count=1"),
        "stdout:\n{stdout}"
    );
    assert!(stdout.contains("counter_before=0"), "stdout:\n{stdout}");
    assert!(stdout.contains("counter_after=1"), "stdout:\n{stdout}");
    assert!(stdout.contains("progress_after=0.10"), "stdout:\n{stdout}");
    assert!(
        stdout.contains("listview_total_rows=10000"),
        "stdout:\n{stdout}"
    );
    assert!(
        stdout.contains("listview_set_position=") && stdout.contains("/10000"),
        "stdout:\n{stdout}"
    );
    assert!(
        stdout.contains("FORGE Phase 14B Advanced Fluent Controls Smoke Test: PASS"),
        "stdout:\n{stdout}"
    );
    assert!(
        stdout.contains("datagrid_total_rows=25000"),
        "stdout:\n{stdout}"
    );
    assert!(
        stdout.contains("datagrid_sort_after_click=ascending"),
        "stdout:\n{stdout}"
    );
    assert!(
        stdout.contains("combobox_selected=Acrylic Translucent"),
        "stdout:\n{stdout}"
    );
    assert!(
        stdout.contains("content_dialog_focus_trapped=true"),
        "stdout:\n{stdout}"
    );
    assert!(
        stdout.contains("toast_auto_dismiss_expired=true"),
        "stdout:\n{stdout}"
    );
    assert!(
        stdout.contains("nav_back_restored=true"),
        "stdout:\n{stdout}"
    );
    assert!(
        stdout.contains("FORGE Phase 16C Productivity Shell Smoke Test: PASS"),
        "stdout:\n{stdout}"
    );
    assert!(
        stdout.contains("p16c_tabs_after_ctrl_w=2"),
        "stdout:\n{stdout}"
    );
    assert!(
        stdout.contains("p16c_menu_invoked=duplicate"),
        "stdout:\n{stdout}"
    );
    assert!(
        stdout.contains("p16c_shortcut_saved=true"),
        "stdout:\n{stdout}"
    );
    assert!(
        stdout.contains("p16c_tooltip_clamped_visible=true"),
        "stdout:\n{stdout}"
    );
    assert!(
        stdout.contains("FORGE Phase 22A Settings & Inspector Smoke Test: PASS"),
        "stdout:\n{stdout}"
    );
    assert!(
        stdout.contains("p22a_page_selected=settings"),
        "stdout:\n{stdout}"
    );
    assert!(
        stdout.contains("p22a_expander_toggled=true"),
        "stdout:\n{stdout}"
    );
    assert!(
        stdout.contains("p22a_scale_synced=105"),
        "stdout:\n{stdout}"
    );
    assert!(
        stdout.contains("p22a_undo_redo_ok=true"),
        "stdout:\n{stdout}"
    );
    assert!(
        stdout.contains("p22a_uia_roles_ok=true"),
        "stdout:\n{stdout}"
    );
    assert!(
        stdout.contains("FORGE Phase 26B Data & Pickers Smoke Test: PASS"),
        "stdout:\n{stdout}"
    );
    assert!(
        stdout.contains("p26b_page_selected=pickers"),
        "stdout:\n{stdout}"
    );
    assert!(
        stdout.contains("p26b_date_selected=2026-05-20"),
        "stdout:\n{stdout}"
    );
    assert!(
        stdout.contains("p26b_suggest_chosen=DataChart"),
        "stdout:\n{stdout}"
    );
    assert!(
        stdout.contains("p26b_color_hex=#FF0F7B0F"),
        "stdout:\n{stdout}"
    );
    assert!(
        stdout.contains("p26b_color_wcag_aa=true"),
        "stdout:\n{stdout}"
    );
    assert!(
        stdout.contains("p26b_charts_plotted_total=21"),
        "stdout:\n{stdout}"
    );
    assert!(
        stdout.contains("p26b_all_themes_ok=true"),
        "stdout:\n{stdout}"
    );
    assert!(
        stdout.contains("p26b_uia_roles_ok=true"),
        "stdout:\n{stdout}"
    );
    assert!(
        stdout.contains("resized_client=1040x740"),
        "stdout:\n{stdout}"
    );
    Ok(())
}
