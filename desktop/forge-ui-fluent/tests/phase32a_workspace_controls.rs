//! Comprehensive integration tests for Phase 32A Fluent 2 Workspace & Developer Shell
//! controls (`CommandPalette`, `ToastHost`, and virtualized syntax-highlighted `CodeEditor`),
//! covering Light, Dark, and High-Contrast themes, UIA accessibility tree integrity,
//! 20,000-line `O(visible)` virtualization, fuzzy scoring + MRU ranking, deterministic
//! virtual-clock toast auto-dismissal/pinning, bracket matching, and find/replace + undo/redo.

#![forbid(unsafe_code)]
#![deny(missing_docs)]

use forge_ui_core::{
    AccessibleRole, Clipboard, DrawCommand, Edges, EstimatedTextMeasurer, InputState, KeyChord,
    KeyCode, KeyEvent, Length, LiveRegion, MockClipboard, Modifiers, Size,
};
use forge_ui_fluent::{
    CodeEditorState, CommandPaletteEvent, CommandPaletteItem, CommandPaletteState, FindOptions,
    FluentTheme, SelectionMode, SyntaxLanguage, TextPosition, TextSelection, ToastHostEvent,
    ToastHostState, ToastItem, ToastSeverity, TokenKind, Widget, build_scene, fuzzy_score,
    tokenize_line,
};

fn assert_commands_well_formed(commands: &[DrawCommand]) {
    let mut clip_depth = 0_usize;
    for cmd in commands {
        match cmd {
            DrawCommand::Clear(c) => {
                assert!(
                    c.r.is_finite()
                        && c.g.is_finite()
                        && c.b.is_finite()
                        && c.a.is_finite()
                        && (0.0..=1.0).contains(&c.r)
                        && (0.0..=1.0).contains(&c.g)
                        && (0.0..=1.0).contains(&c.b)
                        && (0.0..=1.0).contains(&c.a),
                    "invalid clear color: {c:?}"
                );
            }
            DrawCommand::FillRoundedRect {
                rect,
                radius,
                color,
            } => {
                assert!(rect.x.is_finite() && rect.y.is_finite());
                assert!(rect.width.is_finite() && rect.width >= 0.0);
                assert!(rect.height.is_finite() && rect.height >= 0.0);
                assert!(radius.x.is_finite() && radius.x >= 0.0);
                assert!(radius.y.is_finite() && radius.y >= 0.0);
                assert!(
                    color.r.is_finite()
                        && color.g.is_finite()
                        && color.b.is_finite()
                        && color.a.is_finite()
                );
            }
            DrawCommand::StrokeRoundedRect {
                rect,
                radius,
                stroke_width,
                color,
            } => {
                assert!(rect.x.is_finite() && rect.y.is_finite());
                assert!(rect.width.is_finite() && rect.width >= 0.0);
                assert!(rect.height.is_finite() && rect.height >= 0.0);
                assert!(radius.x.is_finite() && radius.x >= 0.0);
                assert!(radius.y.is_finite() && radius.y >= 0.0);
                assert!(stroke_width.is_finite() && *stroke_width >= 0.0);
                assert!(
                    color.r.is_finite()
                        && color.g.is_finite()
                        && color.b.is_finite()
                        && color.a.is_finite()
                );
            }
            DrawCommand::DrawText { rect, color, .. } => {
                assert!(rect.x.is_finite() && rect.y.is_finite());
                assert!(rect.width.is_finite() && rect.width >= 0.0);
                assert!(rect.height.is_finite() && rect.height >= 0.0);
                assert!(
                    color.r.is_finite()
                        && color.g.is_finite()
                        && color.b.is_finite()
                        && color.a.is_finite()
                );
            }
            DrawCommand::DrawLine {
                from,
                to,
                stroke_width,
                color,
            } => {
                assert!(from.x.is_finite() && from.y.is_finite());
                assert!(to.x.is_finite() && to.y.is_finite());
                assert!(stroke_width.is_finite() && *stroke_width >= 0.0);
                assert!(
                    color.r.is_finite()
                        && color.g.is_finite()
                        && color.b.is_finite()
                        && color.a.is_finite()
                );
            }
            DrawCommand::PushClip(rect) => {
                assert!(rect.x.is_finite() && rect.y.is_finite());
                assert!(rect.width.is_finite() && rect.width >= 0.0);
                assert!(rect.height.is_finite() && rect.height >= 0.0);
                clip_depth += 1;
            }
            DrawCommand::PopClip => {
                assert!(clip_depth > 0, "unbalanced PopClip");
                clip_depth -= 1;
            }
        }
    }
    assert_eq!(clip_depth, 0, "unclosed PushClip commands");
}

#[test]
#[allow(clippy::too_many_lines)]
fn phase32a_command_palette_fuzzy_ranking_mru_disabled_skipping_and_navigation()
-> Result<(), &'static str> {
    // Prefix > word boundary > camelCase > scattered.
    let (prefix_score, prefix_idx) =
        fuzzy_score("fmt", "fmt_buffer").ok_or("expected prefix match")?;
    let (word_score, word_idx) =
        fuzzy_score("fd", "Format Document").ok_or("expected word match")?;
    let (camel_score, camel_idx) =
        fuzzy_score("cp", "CommandPalette").ok_or("expected camel match")?;
    let (scattered_score, _) =
        fuzzy_score("fd", "Buffered Read").ok_or("expected scattered match")?;
    let (consec_score, consec_idx) =
        fuzzy_score("run", "Run All Tests").ok_or("expected consecutive match")?;
    let (split_score, _) = fuzzy_score("run", "Return Unit").ok_or("expected split match")?;

    assert!(prefix_score > 0);
    assert_eq!(prefix_idx, vec![0, 1, 2]);
    assert!(word_score > scattered_score);
    assert_eq!(word_idx, vec![0, 7]);
    assert!(camel_score > 0);
    assert_eq!(camel_idx, vec![0, 7]);
    assert!(consec_score > split_score);
    assert_eq!(consec_idx, vec![0, 1, 2]);
    assert!(fuzzy_score("nonexistent", "Format Document").is_none());

    let mut palette = CommandPaletteState::new(vec![
        CommandPaletteItem::new("disabled.first", "Build Disabled First")
            .category("Build")
            .enabled(false),
        CommandPaletteItem::new("build.debug", "Build Debug")
            .category("Build")
            .shortcut_hint("Ctrl+B")
            .description("Compile workspace in debug mode"),
        CommandPaletteItem::new("disabled.mid", "Build Disabled Mid")
            .category("Build")
            .enabled(false),
        CommandPaletteItem::new("build.release", "Build Release")
            .category("Build")
            .shortcut_hint("Ctrl+Shift+B")
            .description("Compile workspace with optimizations"),
        CommandPaletteItem::new("view.theme", "Toggle Fluent Theme")
            .category("View")
            .shortcut_hint("Ctrl+T"),
        CommandPaletteItem::new("editor.format", "Format Document")
            .category("Editor")
            .shortcut_hint("Shift+Alt+F"),
        CommandPaletteItem::new("disabled.last", "Zoom Disabled")
            .category("View")
            .enabled(false),
    ])
    .with_max_visible(4);

    // Ctrl+K opens palette and auto-selects first enabled item (index 1, skipping index 0).
    assert_eq!(
        palette.handle_key(KeyEvent::Shortcut(KeyChord::ctrl(KeyCode::char('k')))),
        CommandPaletteEvent::Opened
    );
    assert!(palette.is_open());
    assert_eq!(palette.selected_index, Some(1));

    // Down skips disabled item at index 2 and lands on index 3 ("build.release").
    let _ = palette.handle_key(KeyEvent::Down(Modifiers::NONE));
    assert_eq!(palette.selected_index, Some(3));
    assert_eq!(
        palette.selected_item().map(|i| i.id.as_str()),
        Some("build.release")
    );

    // PageDown / PageUp / End / Home never select disabled items.
    let _ = palette.handle_key(KeyEvent::End(Modifiers::NONE));
    assert_eq!(
        palette.selected_item().map(|i| i.id.as_str()),
        Some("editor.format")
    );
    let _ = palette.handle_key(KeyEvent::PageUp(Modifiers::NONE));
    assert!(palette.selected_item().is_some_and(|i| i.enabled));
    let _ = palette.handle_key(KeyEvent::PageDown(Modifiers::NONE));
    assert!(palette.selected_item().is_some_and(|i| i.enabled));
    let _ = palette.handle_key(KeyEvent::Home(Modifiers::NONE));
    assert_eq!(
        palette.selected_item().map(|i| i.id.as_str()),
        Some("build.debug")
    );

    // Filter with fuzzy query "br" -> "Build Release" ranks first and executes via Enter.
    let _ = palette.handle_key(KeyEvent::Char('b'));
    let _ = palette.handle_key(KeyEvent::Char('r'));
    assert_eq!(
        palette.handle_key(KeyEvent::Enter),
        CommandPaletteEvent::Executed(String::from("build.release"))
    );
    assert!(!palette.is_open());
    assert_eq!(palette.last_executed.as_deref(), Some("build.release"));

    // Re-open with Ctrl+Shift+P: MRU boost places "build.release" at index 0!
    assert_eq!(
        palette.handle_key(KeyEvent::Shortcut(KeyChord::ctrl_shift(KeyCode::char('p')))),
        CommandPaletteEvent::Opened
    );
    let ranked = palette.filtered_items();
    assert_eq!(ranked[0].id, "build.release");
    assert_eq!(palette.selected_index, Some(0));

    // Executing a disabled item directly is safely ignored.
    let disabled_idx = ranked
        .iter()
        .position(|r| r.id == "disabled.first")
        .ok_or("expected disabled item present")?;
    assert_eq!(
        palette.execute_filtered_index(disabled_idx),
        CommandPaletteEvent::None
    );
    assert!(palette.is_open());

    // Escape closes cleanly.
    assert_eq!(
        palette.handle_key(KeyEvent::Escape),
        CommandPaletteEvent::Closed
    );
    assert!(!palette.is_open());
    Ok(())
}

#[test]
fn phase32a_toast_host_virtual_clock_pinning_overflow_actions_and_live_region()
-> Result<(), &'static str> {
    let mut host = ToastHostState::new().with_max_visible(4);
    let id1 = host.push_toast(
        "Lint Complete",
        "Zero warnings",
        ToastSeverity::Success,
        Some(1_500),
        false,
        None,
        None,
    );
    let id2 = host.push_toast(
        "Pinned Policy",
        "Action required before deploy",
        ToastSeverity::Warning,
        Some(1_000),
        true,
        Some(String::from("Review")),
        Some(String::from("policy.review")),
    );
    let id3 = host.push_toast(
        "Syncing",
        "Downloading symbols",
        ToastSeverity::Info,
        Some(4_000),
        false,
        None,
        None,
    );
    let id4 = host.push_toast(
        "Compiler Error",
        "E0425 unresolved name",
        ToastSeverity::Error,
        Some(6_000),
        false,
        Some(String::from("Open Log")),
        Some(String::from("diag.open")),
    );
    let id5 = host.push_item(
        ToastItem::new(0, "Indexed", "20,000 lines indexed", ToastSeverity::Info, 0)
            .with_duration_ms(Some(5_000)),
    );
    let id6 = host.push_toast(
        "Cache Warm",
        "Tier 2 JIT cache ready",
        ToastSeverity::Success,
        Some(8_000),
        false,
        None,
        None,
    );

    assert_eq!(host.len(), 6);
    assert_eq!(host.visible_items().len(), 4);
    assert_eq!(host.overflow_count(), 2);
    assert_eq!(host.live_region_politeness(), LiveRegion::Assertive);
    let announcement = host
        .live_region_announcement()
        .ok_or("expected live region announcement")?;
    assert!(announcement.contains("Cache Warm"));
    assert!(announcement.contains("+2 more"));

    // Virtual clock tick to 2_000ms expires id1 only; id2 is pinned so it MUST survive!
    let expired_early = host.tick(2_000);
    assert_eq!(expired_early, vec![id1]);
    assert_eq!(host.len(), 5);
    assert_eq!(host.overflow_count(), 1);
    assert!(host.items().iter().any(|t| t.id == id2 && t.pinned));

    // Invoke action callback on id2 and id4 via both direct method and scene action routing.
    assert_eq!(host.invoke_action(id2).as_deref(), Some("policy.review"));
    assert_eq!(
        host.handle_action("ws_toasts", &format!("ws_toasts::action::{id4}")),
        Some(ToastHostEvent::ActionInvoked {
            toast_id: id4,
            action_id: String::from("diag.open"),
        })
    );

    // Dismiss by id removes id3.
    assert!(host.dismiss(id3));
    assert_eq!(host.len(), 4);
    assert_eq!(host.overflow_count(), 0);

    // Tick far forward to 20_000ms -> id4, id5, id6 expire; pinned id2 remains forever!
    let expired_late = host.tick(20_000);
    assert_eq!(expired_late, vec![id4, id5, id6]);
    assert_eq!(host.len(), 1);
    assert_eq!(host.items()[0].id, id2);
    assert_eq!(host.live_region_politeness(), LiveRegion::Polite);

    // Dismiss all clears even pinned notifications.
    assert_eq!(
        host.handle_action("ws_toasts", "ws_toasts::dismiss_all"),
        Some(ToastHostEvent::DismissedAll)
    );
    assert!(host.is_empty());
    assert_eq!(host.live_region_announcement(), None);
    Ok(())
}

#[test]
#[allow(clippy::too_many_lines)]
fn phase32a_code_editor_20k_virtualization_syntax_brackets_find_replace_and_undo_redo()
-> Result<(), &'static str> {
    // 1. 20,000-line O(visible) virtualization & scene tokenization bound assertion.
    let huge_lines: Vec<String> = (0..20_000)
        .map(|i| {
            format!(
                "pub fn compute_{i:05}(input: usize) -> Result<usize> {{ Ok(input + {i}) }} // line {i}"
            )
        })
        .collect();
    let mut huge_editor = CodeEditorState::from_lines("bench.rs", SyntaxLanguage::Rust, huge_lines);
    huge_editor.viewport_height_px = 360.0;
    huge_editor.line_height_px = 20.0;
    huge_editor.scroll_top_px = 180_000.0; // Line 9,000

    let visible = huge_editor.visible_lines(180_000.0, 360.0, 20.0);
    assert_eq!(visible, 9_000..9_019);
    let tokenized = huge_editor.tokenize_visible_lines(180_000.0, 360.0, 20.0);
    assert_eq!(tokenized.len(), visible.len());
    assert!(tokenized.len() <= 24);

    // Build full Fluent 2 scene for the 20,000-line editor and verify ONLY visible rows were tokenized!
    let scene = build_scene(
        &Widget::code_editor(&huge_editor).key("huge_editor"),
        Size::new(900.0, 420.0),
        &FluentTheme::dark(),
        &InputState::new(),
        &EstimatedTextMeasurer,
    );
    assert!(scene.accessibility.verify_tree_integrity().is_ok());
    assert_commands_well_formed(&scene.commands);
    let metrics = scene
        .code_editor_by_key("huge_editor")
        .ok_or("expected code editor metrics")?;
    assert_eq!(metrics.total_lines, 20_000);
    assert_eq!(metrics.tokenized_lines, metrics.visible_range.len());
    assert!(
        metrics.tokenized_lines <= 25,
        "expected O(visible) tokenization <= 25 lines, got {}",
        metrics.tokenized_lines
    );

    // 2. Syntax lexing across Rust, C#, JSON, and PlainText.
    for (lang, sample, expected_kinds) in [
        (
            SyntaxLanguage::Rust,
            "let count: usize = 42; // ok",
            vec![
                TokenKind::Keyword,
                TokenKind::TypeName,
                TokenKind::NumberLit,
                TokenKind::Comment,
            ],
        ),
        (
            SyntaxLanguage::CSharp,
            "public sealed record User(string Name); /* doc */",
            vec![
                TokenKind::Keyword,
                TokenKind::TypeName,
                TokenKind::Punctuation,
                TokenKind::Comment,
            ],
        ),
        (
            SyntaxLanguage::Json,
            "{\"active\": false, \"score\": 99.5, \"meta\": null}",
            vec![
                TokenKind::StringLit,
                TokenKind::Keyword,
                TokenKind::NumberLit,
                TokenKind::Punctuation,
            ],
        ),
        (
            SyntaxLanguage::PlainText,
            "Plain prose text",
            vec![TokenKind::Plain],
        ),
    ] {
        let spans = tokenize_line(lang, sample);
        for kind in expected_kinds {
            assert!(
                spans.iter().any(|s| s.kind == kind),
                "expected {kind:?} for {lang:?} in '{sample}', got {spans:?}"
            );
        }
    }

    // 3. Editing, auto-indent, clipboard, bracket matching, rectangular selection, find/replace, undo/redo.
    let mut ed = CodeEditorState::new(
        "workspace.rs",
        SyntaxLanguage::Rust,
        "fn calc(val: i32) -> i32 {\n    let item = (val + [1, 2][0]);\n    let item_alt = ITEM + item;\n    item_alt\n}",
    );
    let mut cb = MockClipboard::new();

    // Auto-indent newline at end of line 1.
    ed.set_cursor(TextPosition::new(1, 34));
    ed.newline();
    assert_eq!(ed.line(2), Some("    "));
    ed.insert_text("let z = 0;");
    assert_eq!(ed.line(2), Some("    let z = 0;"));
    assert!(ed.undo());
    assert!(ed.undo());
    assert_eq!(ed.line_count(), 5);

    // Bracket matching on '{', '(', and '['.
    ed.set_cursor(TextPosition::new(0, 25));
    let brace = ed.matching_bracket().ok_or("expected brace pair")?;
    assert_eq!(brace.open, TextPosition::new(0, 25));
    assert_eq!(brace.close, TextPosition::new(4, 0));

    ed.set_cursor(TextPosition::new(1, 22)); // '['
    let sq = ed.matching_bracket().ok_or("expected square pair")?;
    assert_eq!(sq.open_char, '[');
    assert_eq!(sq.close_char, ']');

    // Case-insensitive vs case-sensitive + whole-word find_all and atomic replace_all + undo/redo.
    assert_eq!(ed.find_all("item", FindOptions::new(false, false)).len(), 5);
    assert_eq!(ed.find_all("item", FindOptions::new(true, false)).len(), 4);
    assert_eq!(ed.find_all("item", FindOptions::new(true, true)).len(), 2);
    assert_eq!(ed.find_all("item", FindOptions::new(false, true)).len(), 3);

    let replaced = ed.replace_all("item", "metric", FindOptions::new(true, true));
    assert_eq!(replaced, 2);
    assert!(ed.line(1).unwrap_or("").contains("let metric ="));
    assert!(
        ed.line(2)
            .unwrap_or("")
            .contains("item_alt = ITEM + metric;")
    );
    assert!(ed.undo());
    assert!(ed.line(1).unwrap_or("").contains("let item ="));
    assert!(ed.redo());
    assert!(ed.line(1).unwrap_or("").contains("let metric ="));
    assert!(ed.undo());

    // Stream selection copy/paste + rectangular selection edit + undo.
    ed.set_selection(TextSelection::stream(
        TextPosition::new(0, 0),
        TextPosition::new(0, 7),
    ));
    assert!(ed.handle_key(KeyEvent::Copy, Some(&mut cb)));
    assert_eq!(cb.get_text().as_deref(), Some("fn calc"));

    ed.set_selection(TextSelection::rectangular(
        TextPosition::new(1, 4),
        TextPosition::new(2, 7),
    ));
    assert_eq!(
        ed.selection().map(|s| s.mode),
        Some(SelectionMode::Rectangular)
    );
    assert_eq!(ed.selected_text(), "let\nlet");
    ed.insert_text("mut");
    assert!(ed.line(1).unwrap_or("").starts_with("    mut item"));
    assert!(ed.line(2).unwrap_or("").starts_with("    mut item_alt"));
    assert!(ed.undo());
    assert!(ed.line(1).unwrap_or("").starts_with("    let item"));
    Ok(())
}

#[test]
#[allow(clippy::too_many_lines)]
fn phase32a_all_themes_scene_lowering_and_uia_accessibility_tree_verification() {
    let mut palette = CommandPaletteState::new(vec![
        CommandPaletteItem::new("ws.rust", "Switch to Rust")
            .category("Language")
            .shortcut_hint("Alt+1"),
        CommandPaletteItem::new("ws.disabled", "Locked Command").enabled(false),
        CommandPaletteItem::new("ws.toast", "Push Toast")
            .category("Toast")
            .shortcut_hint("Alt+T"),
    ]);
    let _ = palette.open();
    palette.set_query("r");

    let mut toasts = ToastHostState::new().with_max_visible(2);
    let _ = toasts.push_toast(
        "Workspace Loaded",
        "Syntax engine online",
        ToastSeverity::Success,
        Some(4_000),
        false,
        None,
        None,
    );
    let _ = toasts.push_toast(
        "Pinned Diagnostic",
        "Review build alert",
        ToastSeverity::Error,
        Some(3_000),
        true,
        Some(String::from("Inspect")),
        Some(String::from("inspect.diag")),
    );
    let _ = toasts.push_toast(
        "Queued Notice",
        "Overflow test item",
        ToastSeverity::Info,
        Some(5_000),
        false,
        None,
        None,
    );

    let mut editor = CodeEditorState::new(
        "main.rs",
        SyntaxLanguage::Rust,
        "pub fn main() {\n    let value: usize = 42;\n}\n",
    );
    editor.set_cursor(TextPosition::new(0, 14));
    editor.find_query = String::from("value");

    let root = Widget::overlay(vec![
        Widget::column(vec![
            Widget::code_editor(&editor)
                .width(Length::Fill)
                .height(Length::Fixed(280.0))
                .key("ws_editor"),
        ])
        .padding(Edges::all(16.0)),
        Widget::toast_stack(&toasts).key("ws_toasts"),
        Widget::command_palette(&palette).key("ws_palette"),
    ]);

    for theme in [
        FluentTheme::light(),
        FluentTheme::dark(),
        FluentTheme::high_contrast(),
    ] {
        let scene = build_scene(
            &root,
            Size::new(1000.0, 680.0),
            &theme,
            &InputState::new(),
            &EstimatedTextMeasurer,
        );
        assert!(scene.accessibility.verify_tree_integrity().is_ok());
        assert_commands_well_formed(&scene.commands);

        // Verify all 3 control metrics & UIA roles exist cleanly.
        assert!(
            scene
                .command_palette_by_key("ws_palette")
                .is_some_and(|m| m.open)
        );
        assert!(
            scene
                .toast_stack_by_key("ws_toasts")
                .is_some_and(|m| m.visible_count == 2 && m.overflow_count == 1)
        );
        assert!(scene.code_editor_by_key("ws_editor").is_some());

        assert!(scene.accessibility.has_role(AccessibleRole::Dialog));
        assert!(scene.accessibility.has_role(AccessibleRole::SearchBox));
        assert!(scene.accessibility.has_role(AccessibleRole::ListItem));
        assert!(scene.accessibility.has_role(AccessibleRole::LiveRegion));
        assert!(scene.accessibility.has_role(AccessibleRole::Alert));
        assert!(scene.accessibility.has_role(AccessibleRole::CodeEditor));
    }

    // Verify LiveRegion node carries live announcement & Assertive politeness when Error is present.
    let updated_scene = build_scene(
        &root,
        Size::new(1000.0, 680.0),
        &FluentTheme::dark(),
        &InputState::new(),
        &EstimatedTextMeasurer,
    );
    let live_regions = updated_scene
        .accessibility
        .nodes_by_role(AccessibleRole::LiveRegion);
    assert_eq!(live_regions.len(), 1);
    assert_eq!(live_regions[0].live_region, LiveRegion::Assertive);
    assert!(
        live_regions[0]
            .value
            .as_deref()
            .is_some_and(|v| v.contains("+1 more"))
    );
}
