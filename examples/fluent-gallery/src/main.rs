//! **FORGE Phase 14B** — Windows 11 Native Fluent 2 Application Shell & Advanced Controls
//! Gallery (`forge-fluent-gallery`).
//!
//! Demonstrates FORGE's custom `Direct2D` / `DirectWrite` rendering engine, Windows 11
//! `BackdropMaterial::Mica` with graceful solid fallback, deterministic `AnimationTimeline`
//! motion curves, responsive `NavigationView` with back-stack history, O(visible) 25,000-row
//! sortable virtualized `DataGrid`, 10,000-row virtualized `ListView`, `ComboBox` with
//! type-ahead filtering, modal `ContentDialog` with strict focus trapping and fade+scale
//! transitions, `InfoBar` / `ToastHost` with deterministic auto-dismiss timers, and Windows
//! UI Automation child-fragment tree (ADR-004) built 100% with `#![forbid(unsafe_code)]` crates.
//!
//! # Usage
//!
//! - `forge-fluent-gallery` — Opens the interactive Windows 11 Fluent 2 gallery window.
//! - `forge-fluent-gallery --smoke-test` — Deterministically verifies all Phase 9A/9B/9C and
//!   Phase 14B controls (`NavigationView`, 25k `DataGrid`, `ComboBox`, `ContentDialog` focus
//!   trap, `InfoBar`/`ToastHost`, Mica backdrop, animations, 10k `ListView`, UIA tree
//!   integrity), exiting `0`.
//! - `forge-fluent-gallery --theme light|dark` — Overrides the initial Fluent 2 theme.

#![forbid(unsafe_code)]
#![deny(missing_docs)]

use core::cmp::Ordering;
use std::env;
use std::process::ExitCode;

use forge_foundation::{ErrorCode, ForgeError, Result};
use forge_ui_accessibility::AccessibilityEvent;
use forge_ui_core::{
    AccessibleRole, AnimationTimeline, Clipboard, CrossAlign, Easing, Edges, EstimatedTextMeasurer,
    InputState, KeyChord, KeyCode, KeyEvent, Length, LiveRegion, Modifiers, Point, PointerEvent,
    ScrollState, ShortcutRegistry, Size, TextAlign, TextEditState, UiEvent,
};
use forge_ui_d2d::{AppContext, FluentApp, FluentWindow, FluentWindowConfig, ViewContext};
use forge_ui_fluent::{
    AutoSuggestBox, AutoSuggestOutcome, BadgeTone, BuiltScene, ButtonVariant, CalendarDate,
    CalendarDatePicker, ChartColorToken, ChartKind, ChartPoint, ChartSeries, CodeEditorState,
    ColorPicker, ComboBoxState, CommandBarItem, CommandBarState, CommandPaletteEvent,
    CommandPaletteItem, CommandPaletteState, ContentDialogDefaultButton, ContentDialogResult,
    ContentDialogState, ContextMenuItem, ContextMenuOutcome, ContextMenuState, DataChart,
    DataGridColumn, DataGridRow, DataGridState, DiffViewMode, DiffViewerState, DockAxis,
    DockLayout, DockTab, FindOptions, FluentSpacing, FluentTheme, InfoBarAction, InfoBarSeverity,
    KEY_SETTINGS_BREADCRUMB, KEY_SETTINGS_DISPLAY_EXPANDER, KEY_SETTINGS_SCALE_NUMBER_BOX,
    ListViewState, MenuFlyoutItem, MenuFlyoutOutcome, MenuFlyoutState, NavigationItem,
    NavigationViewState, ProgressState, ProgressStatus, RgbColor, SettingsInspectorState,
    SortDirection, StatusBarAlignment, StatusBarItem, StatusBarSeverity, StatusBarState,
    SyntaxLanguage, TabItem, TabViewState, TextStyle, TextTone, ThemeMode, ToastHostState,
    ToastSeverity, TooltipState, TreeViewState, VirtualItem, Widget, build_scene,
};
use forge_windows::{BackdropMaterial, UiaControlKind, WindowVisibility};

const COUNTER_GOAL: u32 = 10;
const VIRTUAL_LIST_ROWS: usize = 10_000;
const VIRTUAL_ROW_HEIGHT: f32 = 32.0;
const VIRTUAL_LIST_VIEWPORT_HEIGHT: f32 = 256.0;
const DATA_GRID_ROWS: usize = 25_000;
const DATA_GRID_ROW_HEIGHT: f32 = 32.0;
const DATA_GRID_VIEWPORT_HEIGHT: f32 = 360.0;
const ANIM_DURATION_MS: f32 = 240.0;

const KEY_NAV: &str = "gallery_nav";
const KEY_SCROLL: &str = "gallery_scroll";
const KEY_TEXT_BOX: &str = "gallery_textbox";
const KEY_THEME_TOGGLE: &str = "theme_toggle_switch";
const KEY_BANNER_CHECK: &str = "banner_checkbox";
const KEY_OPEN_DIALOG: &str = "open_modal_dialog";
const KEY_DIALOG_CONFIRM: &str = "modal_confirm";
const KEY_DIALOG_DISMISS: &str = "modal_dismiss";
const KEY_LIST_VIEW: &str = "gallery_virtual_list";
const KEY_DATA_GRID: &str = "gallery_data_grid";
const KEY_COMBO_BOX: &str = "gallery_combo_box";
const KEY_OPEN_CONTENT_DIALOG: &str = "open_content_dialog";
const KEY_CONTENT_PRIMARY: &str = "content_dialog_primary";
const KEY_CONTENT_SECONDARY: &str = "content_dialog_secondary";
const KEY_CONTENT_CLOSE: &str = "content_dialog_close";
const KEY_INFO_BAR: &str = "gallery_info_bar";
const KEY_INFO_DISMISS: &str = "gallery_info_bar_dismiss";
const KEY_INFO_ACTION: &str = "gallery_info_bar_action";
const KEY_TOAST_HOST: &str = "gallery_toast_host";
const ACTION_PUSH_TOAST_INFO: &str = "push_toast_info";
const ACTION_PUSH_TOAST_ERROR: &str = "push_toast_error";
const ACTION_BACKDROP_MICA: &str = "backdrop_mica";
const ACTION_BACKDROP_ACRYLIC: &str = "backdrop_acrylic";
const ACTION_INCREMENT: &str = "increment";
const ACTION_RESET: &str = "reset";
const KEY_COMMAND_BAR: &str = "prod_command_bar";
const KEY_TAB_VIEW: &str = "prod_tab_view";
const KEY_TREE_VIEW: &str = "prod_tree_view";
const KEY_MENU_FLYOUT: &str = "prod_menu_flyout";
const ACTION_OPEN_FLYOUT: &str = "prod_open_flyout";
const KEY_TOOLTIP_TARGET: &str = "prod_tooltip_target";
const KEY_DATE_PICKER: &str = "p26b_date_picker";
const KEY_AUTO_SUGGEST: &str = "p26b_auto_suggest";
const KEY_COLOR_PICKER: &str = "p26b_color_picker";
const KEY_CHART_LINE: &str = "p26b_chart_line";
const KEY_CHART_BAR: &str = "p26b_chart_bar";
const KEY_CHART_SPARKLINE: &str = "p26b_chart_sparkline";
const KEY_WS_EDITOR: &str = "p32a_code_editor";
const KEY_WS_FIND_BOX: &str = "p32a_find_box";
const KEY_WS_REPLACE_BOX: &str = "p32a_replace_box";
const ACTION_WS_LANG_RUST: &str = "p32a_lang_rust";
const ACTION_WS_LANG_CSHARP: &str = "p32a_lang_csharp";
const ACTION_WS_LANG_JSON: &str = "p32a_lang_json";
const ACTION_WS_REPLACE_ALL: &str = "p32a_replace_all";
const ACTION_WS_UNDO: &str = "p32a_undo";
const ACTION_WS_REDO: &str = "p32a_redo";
const ACTION_WS_OPEN_PALETTE: &str = "p32a_open_palette";
const ACTION_WS_TOAST_TIMED: &str = "p32a_toast_timed";
const ACTION_WS_TOAST_PINNED: &str = "p32a_toast_pinned";
const ACTION_WS_TOAST_DISMISS_ALL: &str = "p32a_toast_dismiss_all";
const KEY_WS_TOAST_STACK: &str = "p32a_toast_stack";
const KEY_WS_COMMAND_PALETTE: &str = "p32a_command_palette";
const KEY_WS_DOCK_LAYOUT: &str = "p34a_dock_layout";
const KEY_WS_DIFF_VIEWER: &str = "p34a_diff_viewer";
const KEY_WS_STATUS_BAR: &str = "p34a_status_bar";
const KEY_WS_CONTEXT_MENU: &str = "p34a_context_menu";
const ACTION_WS_DOCK_SPLIT_H: &str = "p34a_dock_split_h";
const ACTION_WS_DOCK_SPLIT_V: &str = "p34a_dock_split_v";
const ACTION_WS_DOCK_FOCUS_NEXT: &str = "p34a_dock_focus_next";
const ACTION_WS_DIFF_TOGGLE: &str = "p34a_diff_toggle";
const ACTION_WS_DIFF_MODE: &str = "p34a_diff_mode";
const ACTION_WS_DIFF_NEXT_HUNK: &str = "p34a_diff_next_hunk";
const ACTION_WS_OPEN_CTX_MENU: &str = "p34a_open_ctx_menu";

const SAMPLE_RUST_DIFF_AFTER: &str = "// FORGE Phase 34A — Fluent 2 IDE Shell (Rust)\npub fn evaluate_frame(metric: usize) -> Result<usize, &'static str> {\n    let scaled = (metric * 2) + [1, 2, 3][0];\n    if scaled > 0 {\n        Ok(scaled + 1)\n    } else {\n        Err(\"empty\")\n    }\n}\npub const IDE_SHELL_READY: bool = true;";

const SAMPLE_RUST_CODE: &str = "// FORGE Phase 32A — Fluent 2 CodeEditor (Rust)\npub fn evaluate_frame(value: usize) -> Result<usize, &'static str> {\n    let scaled = (value * 2) + [1, 2, 3][0];\n    if scaled > 0 {\n        Ok(scaled)\n    } else {\n        Err(\"empty\")\n    }\n}";

const SAMPLE_CSHARP_CODE: &str = "// FORGE Phase 32A — Fluent 2 CodeEditor (C#)\npublic sealed class WorkspaceShell {\n    public async Task<int> ComputeAsync(int value) {\n        var total = (value + 42);\n        return total;\n    }\n}";

const SAMPLE_JSON_CODE: &str = "{\n  \"phase\": \"32A\",\n  \"editor\": {\n    \"virtualized\": true,\n    \"maxLines\": 20000,\n    \"theme\": \"Fluent2\"\n  }\n}";

const ANIM_THEME_THUMB: &str = "theme_toggle_thumb";
const ANIM_PROGRESS: &str = "counter_progress";

const REGIONS: [&str; 4] = ["us-east", "eu-west", "ap-south", "us-west"];
const TIERS: [&str; 3] = ["Standard", "Critical", "Edge"];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AppMode {
    Interactive,
    SmokeTest,
    Help,
}

#[derive(Debug, Clone, Copy)]
struct CliOptions {
    mode: AppMode,
    theme_override: Option<ThemeMode>,
}

#[derive(Debug)]
#[allow(clippy::struct_excessive_bools)]
struct FluentGalleryApp {
    nav: NavigationViewState,
    counter: u32,
    text_input: TextEditState,
    show_banner: bool,
    modal_open: bool,
    modal_confirmed_count: u32,
    scroll: ScrollState,
    list: ListViewState,
    data_grid: DataGridState,
    combo: ComboBoxState,
    content_dialog: ContentDialogState,
    info_bar_open: bool,
    info_bar_action_clicks: u32,
    toasts: ToastHostState,
    theme_dark: bool,
    last_viewport_width: f32,
    shortcuts: ShortcutRegistry,
    last_shortcut: Option<String>,
    tabs: TabViewState,
    tree: TreeViewState,
    command_bar: CommandBarState,
    context_menu: MenuFlyoutState,
    progress_det: ProgressState,
    progress_indet: ProgressState,
    progress_paused: ProgressState,
    progress_error: ProgressState,
    tooltip: TooltipState,
    next_tab_seq: u32,
    settings_inspector: SettingsInspectorState,
    date_picker: CalendarDatePicker,
    auto_suggest: AutoSuggestBox,
    color_picker: ColorPicker,
    line_chart: DataChart,
    bar_chart: DataChart,
    sparkline_chart: DataChart,
    last_chart_hit: Option<String>,
    code_editor: CodeEditorState,
    ws_find_input: TextEditState,
    ws_replace_input: TextEditState,
    ws_last_replaced: usize,
    ws_toasts: ToastHostState,
    command_palette: CommandPaletteState,
    ws_dock: DockLayout,
    ws_dock_seq: u32,
    ws_diff: DiffViewerState,
    ws_show_diff: bool,
    ws_status_bar: StatusBarState,
    ws_context_menu: ContextMenuState,
    last_viewport_height: f32,
}

impl FluentGalleryApp {
    #[allow(clippy::too_many_lines)]
    fn new(initial_dark: bool) -> Self {
        let nav = NavigationViewState::new(vec![
            NavigationItem::new("controls", "Controls", "⊞"),
            NavigationItem::new("datagrid", "DataGrid", "▦").badge("25k"),
            NavigationItem::new("overlays", "Overlays & Alerts", "◫"),
            NavigationItem::new("theme", "Theme & Mica", "◐"),
            NavigationItem::new("productivity", "Productivity", "⌘").badge("16C"),
            NavigationItem::new("settings", "Settings & Inspector", "⚙").badge("22A"),
            NavigationItem::new("pickers", "Data & Pickers", "◷").badge("26B"),
            NavigationItem::new("workspace", "Workspace & Editor", "⌨").badge("32A"),
        ]);

        let mut list = ListViewState::new(
            VIRTUAL_LIST_ROWS,
            VIRTUAL_ROW_HEIGHT,
            VIRTUAL_LIST_VIEWPORT_HEIGHT,
        );
        list.overscan = 2;
        list.selected_index = Some(0);

        let columns = vec![
            DataGridColumn::new("id", "Row ID", 96.0),
            DataGridColumn::new("service", "Service", 210.0),
            DataGridColumn::new("region", "Region", 120.0),
            DataGridColumn::new("tier", "Tier", 110.0),
            DataGridColumn::new("latency", "Latency (ms)", 130.0).align(TextAlign::End),
        ];
        let mut data_grid = DataGridState::new(
            columns,
            DATA_GRID_ROWS,
            DATA_GRID_ROW_HEIGHT,
            640.0,
            DATA_GRID_VIEWPORT_HEIGHT,
        );
        data_grid.overscan = 2;
        data_grid.selected_row = Some(0);

        let combo = ComboBoxState::new(
            "Rendering Preset",
            "Choose preset...",
            vec![
                String::from("Mica Default"),
                String::from("Mica Alt"),
                String::from("Acrylic Translucent"),
                String::from("High Contrast Solid"),
            ],
        )
        .with_selected(Some(0));

        let content_dialog = ContentDialogState::new()
            .with_closable(true)
            .with_default_button(ContentDialogDefaultButton::Primary);

        let mut shortcuts = ShortcutRegistry::new();
        let _ = shortcuts.register_global("file.save", KeyChord::ctrl(KeyCode::char('s')), "Save");
        let _ = shortcuts.register_global(
            "tabs.close",
            KeyChord::ctrl(KeyCode::char('w')),
            "Close Tab",
        );
        let _ = shortcuts.register_global("tabs.next", KeyChord::ctrl(KeyCode::Tab), "Next Tab");
        let _ = shortcuts.register_global(
            "tabs.prev",
            KeyChord::ctrl_shift(KeyCode::Tab),
            "Previous Tab",
        );
        let _ = shortcuts.register_global(
            "cmd.palette",
            KeyChord::ctrl(KeyCode::char('k')),
            "Command Palette",
        );
        let _ = shortcuts.register_global("run.start", KeyChord::function(5), "Run");

        let tabs = TabViewState::new(vec![
            TabItem::new("main.rs", "main.rs")
                .icon("🦀")
                .closable(false)
                .tooltip("Application entry point"),
            TabItem::new("scene.rs", "scene.rs")
                .icon("◈")
                .modified(true)
                .tooltip("Unsaved Fluent 2 scene compiler"),
            TabItem::new("tree_view.rs", "tree_view.rs").icon("🌲"),
        ]);

        let mut tree = TreeViewState::new(180.0);
        let root_ws = tree.add_root("forge-workspace");
        if let Ok(desktop_dir) = tree.add_child(root_ws, "desktop") {
            let _ = tree.add_child(desktop_dir, "forge-ui-core");
            let _ = tree.add_child(desktop_dir, "forge-ui-fluent");
            let _ = tree.add_child(desktop_dir, "forge-ui-accessibility");
        }
        if let Ok(examples_dir) = tree.add_child(root_ws, "examples") {
            let _ = tree.add_child(examples_dir, "fluent-gallery");
        }
        let _ = tree.set_expanded(root_ws, true);

        let command_bar = CommandBarState::new(
            vec![
                CommandBarItem::action("new", "New", "+").shortcut("Ctrl+N"),
                CommandBarItem::action("save", "Save", "S")
                    .shortcut("Ctrl+S")
                    .tooltip("Save active document (Ctrl+S)"),
                CommandBarItem::separator(),
                CommandBarItem::action("run", "Run", "▶").shortcut("F5"),
                CommandBarItem::action("deploy", "Deploy", "☁").enabled(false),
                CommandBarItem::action("format", "Format", "≡").shortcut("Ctrl+Shift+F"),
            ],
            vec![CommandBarItem::action("settings", "Settings", "⚙")],
        );

        let context_menu = MenuFlyoutState::new(vec![
            MenuFlyoutItem::action("rename", "Rename").shortcut("F2"),
            MenuFlyoutItem::action("duplicate", "Duplicate").shortcut("Ctrl+D"),
            MenuFlyoutItem::separator(),
            MenuFlyoutItem::action("locked", "Locked Action").enabled(false),
            MenuFlyoutItem::action("inspect", "Inspect UIA"),
        ]);

        let initial_date = CalendarDate::new(2026, 5, 15).unwrap_or(CalendarDate::MIN);
        let date_picker = CalendarDatePicker::new("Release Date", initial_date).with_bounds(
            CalendarDate::new(2024, 1, 1),
            CalendarDate::new(2028, 12, 31),
        );

        let auto_suggest = AutoSuggestBox::new(
            "Search Fluent Controls",
            "Type to filter controls...",
            vec![
                String::from("CalendarDatePicker"),
                String::from("AutoSuggestBox"),
                String::from("ColorPicker"),
                String::from("DataChart"),
                String::from("DataGrid"),
                String::from("NavigationView"),
                String::from("SettingsExpander"),
                String::from("TabView"),
            ],
        );

        let color_picker = ColorPicker::new("Accent Color Picker", RgbColor::rgb(0, 95, 184))
            .with_show_alpha(true);

        let line_chart = DataChart::new("JIT Throughput (ops/ms)", ChartKind::Line)
            .with_series(
                ChartSeries::new(
                    "Tier 2 JIT",
                    vec![
                        ChartPoint::new("W1", 140.0),
                        ChartPoint::new("W2", 185.0),
                        ChartPoint::new("W3", 210.0),
                        ChartPoint::new("W4", 265.0),
                        ChartPoint::new("W5", 312.0),
                    ],
                )
                .with_color_token(ChartColorToken::Accent),
            )
            .with_series(
                ChartSeries::new(
                    "Interpreter",
                    vec![
                        ChartPoint::new("W1", 42.0),
                        ChartPoint::new("W2", 45.0),
                        ChartPoint::new("W3", 48.0),
                        ChartPoint::new("W4", 51.0),
                        ChartPoint::new("W5", 54.0),
                    ],
                )
                .with_color_token(ChartColorToken::Secondary),
            );

        let bar_chart = DataChart::new("Frame Delta (ms)", ChartKind::Bar).with_series(
            ChartSeries::new(
                "Delta",
                vec![
                    ChartPoint::new("Mon", 3.4),
                    ChartPoint::new("Tue", -1.2),
                    ChartPoint::new("Wed", 5.8),
                    ChartPoint::new("Thu", 2.1),
                    ChartPoint::new("Fri", -0.8),
                ],
            )
            .with_color_token(ChartColorToken::Success),
        );

        let sparkline_chart = DataChart::new("Frame Pacing Sparkline", ChartKind::Sparkline)
            .with_series(
                ChartSeries::new(
                    "Frametime",
                    vec![
                        ChartPoint::value_only(6.2),
                        ChartPoint::value_only(5.8),
                        ChartPoint::value_only(6.9),
                        ChartPoint::value_only(5.4),
                        ChartPoint::value_only(5.1),
                        ChartPoint::value_only(5.6),
                    ],
                )
                .with_color_token(ChartColorToken::Warning),
            );

        let mut code_editor =
            CodeEditorState::new("workspace.rs", SyntaxLanguage::Rust, SAMPLE_RUST_CODE);
        code_editor.viewport_height_px = 240.0;
        let mut ws_find_input = TextEditState::new();
        ws_find_input.set_text("value");
        code_editor.find_query = String::from("value");
        let mut ws_replace_input = TextEditState::new();
        ws_replace_input.set_text("metric");

        let command_palette = CommandPaletteState::new(vec![
            CommandPaletteItem::new("ws.lang.rust", "Switch Editor to Rust")
                .category("Language")
                .shortcut_hint("Alt+1")
                .description("Load Rust sample with syntax highlighting"),
            CommandPaletteItem::new("ws.lang.csharp", "Switch Editor to C#")
                .category("Language")
                .shortcut_hint("Alt+2")
                .description("Load C# sample with syntax highlighting"),
            CommandPaletteItem::new("ws.lang.json", "Switch Editor to JSON")
                .category("Language")
                .shortcut_hint("Alt+3")
                .description("Load JSON document with syntax highlighting"),
            CommandPaletteItem::new("ws.disabled", "Admin Diagnostics (Locked)")
                .category("System")
                .enabled(false),
            CommandPaletteItem::new("ws.toast.timed", "Push Timed Success Toast")
                .category("Toast")
                .shortcut_hint("Alt+T"),
            CommandPaletteItem::new("ws.toast.pinned", "Push Pinned Warning Toast")
                .category("Toast"),
            CommandPaletteItem::new("ws.toast.clear", "Dismiss All Toasts").category("Toast"),
            CommandPaletteItem::new("ws.editor.undo", "Undo Editor Change")
                .category("Editor")
                .shortcut_hint("Ctrl+Z"),
            CommandPaletteItem::new("ws.editor.redo", "Redo Editor Change")
                .category("Editor")
                .shortcut_hint("Ctrl+Y"),
        ]);

        let mut ws_dock = DockLayout::new(
            "pane_1",
            vec![
                DockTab::new("workspace.rs", "workspace.rs").closable(false),
                DockTab::new("scene_ide.rs", "scene_ide.rs").modified(true),
            ],
        );
        let _ = ws_dock.split_pane(
            "pane_1",
            DockAxis::Horizontal,
            DockTab::new("diff.patch", "diff.patch"),
        );

        let mut ws_diff =
            DiffViewerState::new("workspace.rs", SAMPLE_RUST_CODE, SAMPLE_RUST_DIFF_AFTER)
                .with_labels("Phase 32A", "Phase 34A");
        ws_diff.viewport_height_px = 180.0;

        let ws_status_bar = StatusBarState::new(vec![
            StatusBarItem::new("branch", "main · 2 panes")
                .alignment(StatusBarAlignment::Left)
                .severity(StatusBarSeverity::Info)
                .clickable(true)
                .tooltip("Cycle dock pane focus"),
            StatusBarItem::new("diff_stats", "Diff: +4 -3 · 2 hunks")
                .alignment(StatusBarAlignment::Center)
                .severity(StatusBarSeverity::Warning)
                .clickable(true)
                .tooltip("Toggle DiffViewer visibility"),
            StatusBarItem::new("mode", "Side-by-Side")
                .alignment(StatusBarAlignment::Right)
                .severity(StatusBarSeverity::Neutral)
                .clickable(true)
                .tooltip("Switch DiffViewer Side-by-Side / Unified mode"),
            StatusBarItem::new("encoding", "UTF-8 · Rust")
                .alignment(StatusBarAlignment::Right)
                .severity(StatusBarSeverity::Neutral),
        ]);

        let ws_context_menu = ContextMenuState::new(vec![
            ContextMenuItem::action("ws.ctx.diff", "Toggle Diff Viewer").shortcut("Ctrl+D"),
            ContextMenuItem::separator(),
            ContextMenuItem::action("ws.ctx.disabled", "Locked Action").enabled(false),
            ContextMenuItem::submenu(
                "ws.ctx.dock",
                "Dock Layout",
                vec![
                    ContextMenuItem::action("ws.ctx.split_h", "Split Right"),
                    ContextMenuItem::action("ws.ctx.split_v", "Split Down"),
                    ContextMenuItem::action("ws.ctx.focus_next", "Focus Next Pane"),
                ],
            ),
            ContextMenuItem::action("ws.ctx.mode", "Switch Diff Mode"),
        ]);

        Self {
            nav,
            counter: 0,
            text_input: TextEditState::new(),
            show_banner: false,
            modal_open: false,
            modal_confirmed_count: 0,
            scroll: ScrollState::default(),
            list,
            data_grid,
            combo,
            content_dialog,
            info_bar_open: true,
            info_bar_action_clicks: 0,
            toasts: ToastHostState::new(),
            theme_dark: initial_dark,
            last_viewport_width: 960.0,
            shortcuts,
            last_shortcut: None,
            tabs,
            tree,
            command_bar,
            context_menu,
            progress_det: ProgressState::determinate(0.65).with_label("Build Progress"),
            progress_indet: ProgressState::indeterminate().with_label("Background Sync"),
            progress_paused: ProgressState::determinate(0.40)
                .with_status(ProgressStatus::Paused)
                .with_label("Indexing Paused"),
            progress_error: ProgressState::determinate(0.85)
                .with_status(ProgressStatus::Error)
                .with_label("Upload Error"),
            tooltip: TooltipState::default(),
            next_tab_seq: 1,
            settings_inspector: SettingsInspectorState::new(),
            date_picker,
            auto_suggest,
            color_picker,
            line_chart,
            bar_chart,
            sparkline_chart,
            last_chart_hit: None,
            code_editor,
            ws_find_input,
            ws_replace_input,
            ws_last_replaced: 0,
            ws_toasts: ToastHostState::new().with_max_visible(4),
            command_palette,
            ws_dock,
            ws_dock_seq: 1,
            ws_diff,
            ws_show_diff: false,
            ws_status_bar,
            ws_context_menu,
            last_viewport_height: 620.0,
        }
    }

    fn progress(&self) -> f32 {
        let clamped = u16::try_from(self.counter.min(COUNTER_GOAL)).unwrap_or(10);
        let goal = u16::try_from(COUNTER_GOAL).unwrap_or(10);
        f32::from(clamped) / f32::from(goal)
    }

    fn data_grid_row(logical_idx: usize) -> DataGridRow {
        let latency_tenths = u16::try_from((logical_idx * 37) % 1_200).unwrap_or(0);
        DataGridRow::new([
            format!("#{:05}", logical_idx + 1),
            format!("forge-service-{:05}", logical_idx + 1),
            String::from(REGIONS[logical_idx % REGIONS.len()]),
            String::from(TIERS[logical_idx % TIERS.len()]),
            format!("{:.1}", f64::from(latency_tenths) * 0.1),
        ])
    }

    fn compare_grid_rows(a: usize, b: usize, col_idx: usize) -> Ordering {
        match col_idx {
            0 | 1 => a.cmp(&b),
            2 => REGIONS[a % REGIONS.len()].cmp(REGIONS[b % REGIONS.len()]),
            3 => TIERS[a % TIERS.len()].cmp(TIERS[b % TIERS.len()]),
            4 => ((a * 37) % 1_200).cmp(&((b * 37) % 1_200)),
            _ => Ordering::Equal,
        }
    }

    fn build_header(ctx: &ViewContext<'_>) -> Widget {
        let os_badge = if ctx.environment.is_windows_11() {
            format!("Windows 11 · {}", ctx.environment.version().build())
        } else {
            format!("Windows · {}", ctx.environment.version())
        };
        let backdrop_badge = if ctx.backdrop.applied {
            format!("Backdrop: {} (applied)", ctx.backdrop.requested)
        } else {
            format!("Backdrop: {} (solid fallback)", ctx.backdrop.requested)
        };
        let dpi_badge = format!("{} DPI ({}%)", ctx.dpi.dpi(), ctx.dpi.scale_percent());
        let theme_badge = format!("Theme: {}", ctx.theme.mode.as_str());
        let a11y_badge = format!("UIA · {} nodes", ctx.accessibility_node_count);

        Widget::row(vec![
            Widget::column(vec![
                Widget::text("FORGE Fluent 2 Gallery", TextStyle::Title),
                Widget::text(
                    "Phase 14B · NavigationView + 25k DataGrid + ComboBox + ContentDialog + InfoBar/ToastHost",
                    TextStyle::Body,
                )
                .tone(TextTone::Secondary),
            ])
            .gap(FluentSpacing::XS)
            .width(Length::Auto),
            Widget::spacer(),
            Widget::row(vec![
                Widget::badge(os_badge, BadgeTone::Accent),
                Widget::badge(
                    backdrop_badge,
                    if ctx.backdrop.applied {
                        BadgeTone::Success
                    } else {
                        BadgeTone::Warning
                    },
                ),
                Widget::badge(dpi_badge, BadgeTone::Neutral),
                Widget::badge(theme_badge, BadgeTone::Success),
                Widget::badge(a11y_badge, BadgeTone::Accent),
            ])
            .gap(FluentSpacing::SM)
            .width(Length::Auto),
        ])
        .cross_align(CrossAlign::Center)
    }

    fn build_controls_card(&self, ctx: &ViewContext<'_>) -> Widget {
        let preview = if self.text_input.is_empty() {
            String::from("Live preview: (empty — click TextBox and type or use Ctrl+A/C/V/X)")
        } else {
            format!("Live preview: {}", self.text_input.text())
        };
        let char_badge = format!("{} chars", self.text_input.len_chars());
        let thumb_t = ctx.animations.value_or(
            ANIM_THEME_THUMB,
            if ctx.theme.is_dark() { 1.0 } else { 0.0 },
        );

        let mut children = vec![
            Widget::row(vec![
                Widget::text("Interactive Fluent 2 Controls", TextStyle::Subtitle),
                Widget::spacer(),
                Widget::badge(char_badge, BadgeTone::Neutral),
            ]),
            Widget::text_box(&self.text_input, "Type a Fluent 2 message...").key(KEY_TEXT_BOX),
            Widget::text(preview, TextStyle::Body).tone(TextTone::Secondary),
            Widget::row(vec![
                Widget::toggle_switch("Dark Theme", ctx.theme.is_dark())
                    .thumb_progress(thumb_t)
                    .on_off_labels("Dark", "Light")
                    .key(KEY_THEME_TOGGLE),
                Widget::check_box("Show status banner", self.show_banner).key(KEY_BANNER_CHECK),
                Widget::spacer(),
                Widget::button("Open Modal Dialog", ButtonVariant::Standard).key(KEY_OPEN_DIALOG),
            ])
            .gap(FluentSpacing::LG),
        ];

        if self.show_banner {
            children.push(Widget::row(vec![
                Widget::badge("BANNER ACTIVE", BadgeTone::Success),
                Widget::text(
                    format!(
                        "Optional banner enabled · Modal confirmations: {}",
                        self.modal_confirmed_count
                    ),
                    TextStyle::BodyStrong,
                )
                .tone(TextTone::Success),
            ]));
        }

        Widget::card(children).gap(FluentSpacing::MD)
    }

    fn build_counter_card(&self, ctx: &ViewContext<'_>) -> Widget {
        let target_progress = self.progress();
        let animated_progress = ctx.animations.value_or(ANIM_PROGRESS, target_progress);
        let progress_pct = (animated_progress * 100.0).round();

        Widget::card(vec![
            Widget::row(vec![
                Widget::text(
                    "Interactive Counter & Animated Progress",
                    TextStyle::Subtitle,
                ),
                Widget::spacer(),
                Widget::badge(
                    format!("{} / {} ({:.0}%)", self.counter, COUNTER_GOAL, progress_pct),
                    BadgeTone::Accent,
                ),
            ]),
            Widget::text(
                format!(
                    "Current count: {} — click Increment or press Tab + Enter/Space to advance.",
                    self.counter
                ),
                TextStyle::Body,
            )
            .tone(TextTone::Secondary),
            Widget::progress_bar(animated_progress),
            Widget::row(vec![
                Widget::button("Increment (+1)", ButtonVariant::Accent).key(ACTION_INCREMENT),
                Widget::button("Reset", ButtonVariant::Standard).key(ACTION_RESET),
                Widget::button("Disabled Action", ButtonVariant::Standard)
                    .enabled(false)
                    .key("disabled_demo"),
            ])
            .gap(FluentSpacing::SM),
        ])
        .gap(FluentSpacing::MD)
    }

    fn build_virtual_list_card(&self) -> Widget {
        let visible = self.list.visible_range();
        let selected_label = self.list.selected_index.map_or_else(
            || String::from("None"),
            |idx| format!("Row #{} of {VIRTUAL_LIST_ROWS}", idx + 1),
        );

        Widget::card(vec![
            Widget::row(vec![
                Widget::text(
                    "O(visible) Virtualized ListView (10,000 Rows)",
                    TextStyle::Subtitle,
                ),
                Widget::spacer(),
                Widget::badge(
                    format!(
                        "Visible {}..{} ({} materialized)",
                        visible.start + 1,
                        visible.end,
                        visible.len()
                    ),
                    BadgeTone::Accent,
                ),
                Widget::badge(selected_label, BadgeTone::Success),
            ])
            .gap(FluentSpacing::SM),
            Widget::text(
                "Scroll with mouse wheel, click a row to select, or focus and use Up/Down/Home/End.",
                TextStyle::Caption,
            )
            .tone(TextTone::Secondary),
            Widget::list_view_from_state(&self.list, |idx| {
                VirtualItem::new(format!("Row #{}", idx + 1))
                    .subtitle(format!(
                        "Virtualized Fluent item {} of {VIRTUAL_LIST_ROWS}",
                        idx + 1
                    ))
                    .badge(format!("#{:05}", idx + 1))
            })
            .key(KEY_LIST_VIEW),
        ])
        .gap(FluentSpacing::SM)
    }

    fn build_data_grid_page(&self, ctx: &ViewContext<'_>) -> Widget {
        let visible = self.data_grid.visible_range();
        let sort_label = self.data_grid.sort.map_or_else(
            || String::from("Sort: Natural"),
            |s| {
                let col_name = self
                    .data_grid
                    .columns
                    .get(s.column_index)
                    .map_or("Col", |c| c.title.as_str());
                format!("Sort: {col_name} ({})", s.direction.as_str())
            },
        );
        let selected_label = self.data_grid.selected_row.map_or_else(
            || String::from("Selected: None"),
            |r| format!("Row #{} / {DATA_GRID_ROWS}", r + 1),
        );

        Widget::scroll_view(
            self.scroll,
            vec![
                Self::build_header(ctx),
                Widget::divider(),
                Widget::card(vec![
                    Widget::row(vec![
                        Widget::text(
                            "O(visible) Virtualized DataGrid (25,000 Rows)",
                            TextStyle::Subtitle,
                        ),
                        Widget::spacer(),
                        Widget::badge(
                            format!("Materialized {} rows", visible.len()),
                            BadgeTone::Accent,
                        ),
                        Widget::badge(sort_label, BadgeTone::Neutral),
                        Widget::badge(selected_label, BadgeTone::Success),
                    ])
                    .gap(FluentSpacing::SM),
                    Widget::text(
                        "Click any column header to cycle Ascending / Descending / None, scroll horizontally/vertically, or use Up/Down/PageUp/PageDown/Home/End.",
                        TextStyle::Caption,
                    )
                    .tone(TextTone::Secondary),
                    Widget::data_grid_from_state(&self.data_grid, Self::data_grid_row)
                        .key(KEY_DATA_GRID),
                ])
                .gap(FluentSpacing::SM),
            ],
        )
        .padding(Edges::all(FluentSpacing::XL))
        .gap(FluentSpacing::LG)
        .key(KEY_SCROLL)
    }

    fn build_overlays_page(&self, ctx: &ViewContext<'_>) -> Widget {
        let selected_preset = self.combo.selected_text().unwrap_or("None");
        let last_dialog_res = self
            .content_dialog
            .last_result
            .map_or_else(|| String::from("None"), |r| format!("{r:?}"));

        Widget::scroll_view(
            self.scroll,
            vec![
                Self::build_header(ctx),
                Widget::divider(),
                Widget::card(vec![
                    Widget::row(vec![
                        Widget::text("Fluent 2 ComboBox & Type-Ahead", TextStyle::Subtitle),
                        Widget::spacer(),
                        Widget::badge(format!("Selected: {selected_preset}"), BadgeTone::Accent),
                    ]),
                    Widget::text(
                        "Press Alt+Down/Space/Enter to open, type letters for prefix filtering, Up/Down to navigate, Escape to cancel.",
                        TextStyle::Caption,
                    )
                    .tone(TextTone::Secondary),
                    Widget::row(vec![
                        Widget::combo_box_from_state(&self.combo).key(KEY_COMBO_BOX),
                        Widget::spacer(),
                        Widget::button("Open ContentDialog", ButtonVariant::Accent)
                            .key(KEY_OPEN_CONTENT_DIALOG),
                    ])
                    .gap(FluentSpacing::MD),
                    Widget::text(
                        format!(
                            "ContentDialog last result: {last_dialog_res} · Primary count: {}",
                            self.content_dialog.primary_count
                        ),
                        TextStyle::Caption,
                    )
                    .tone(TextTone::Secondary),
                ])
                .gap(FluentSpacing::MD),
                Widget::card(vec![
                    Widget::row(vec![
                        Widget::text("InfoBar Severity Variants & ToastHost", TextStyle::Subtitle),
                        Widget::spacer(),
                        Widget::badge(
                            format!("Active Toasts: {}", self.toasts.len()),
                            BadgeTone::Success,
                        ),
                    ]),
                    Widget::info_bar(
                        "Informational Update",
                        "FORGE Phase 14B pure-safe Fluent 2 controls active.",
                        InfoBarSeverity::Informational,
                    )
                    .info_action("Inspect", KEY_INFO_ACTION)
                    .dismiss_action(KEY_INFO_DISMISS)
                    .open(self.info_bar_open)
                    .key(KEY_INFO_BAR),
                    Widget::info_bar(
                        "Success",
                        "All 25,000 DataGrid rows verified in O(visible) time.",
                        InfoBarSeverity::Success,
                    )
                    .closable(false)
                    .key("info_success"),
                    Widget::info_bar(
                        "Warning",
                        "Viewport widths below 641 DIPs collapse NavigationView to Minimal.",
                        InfoBarSeverity::Warning,
                    )
                    .closable(false)
                    .key("info_warning"),
                    Widget::info_bar(
                        "Error Alert",
                        "Assertive UIA live-region alert demonstration.",
                        InfoBarSeverity::Error,
                    )
                    .closable(false)
                    .key("info_error"),
                    Widget::row(vec![
                        Widget::button("Push Auto-Dismiss Toast (2s)", ButtonVariant::Standard)
                            .key(ACTION_PUSH_TOAST_INFO),
                        Widget::button("Push Error Toast", ButtonVariant::Standard)
                            .key(ACTION_PUSH_TOAST_ERROR),
                    ])
                    .gap(FluentSpacing::SM),
                ])
                .gap(FluentSpacing::SM),
            ],
        )
        .padding(Edges::all(FluentSpacing::XL))
        .gap(FluentSpacing::LG)
        .key(KEY_SCROLL)
    }

    fn build_typography_card() -> Widget {
        Widget::card(vec![
            Widget::text(
                "Typography Ramp (DirectWrite · Segoe UI)",
                TextStyle::Subtitle,
            ),
            Widget::text("Display 40 · Hero Heading", TextStyle::Display),
            Widget::text("Title 28 · Page Header", TextStyle::Title),
            Widget::text("Subtitle 20 · Section Header", TextStyle::Subtitle),
            Widget::text(
                "Body Strong 14 · Emphasized controls and interactive button captions",
                TextStyle::BodyStrong,
            ),
            Widget::text(
                "Body 14 · Primary reading surface text with WCAG-verified contrast",
                TextStyle::Body,
            )
            .tone(TextTone::Secondary),
            Widget::text(
                "Caption 12 · Compact metadata, status badges, and footer telemetry",
                TextStyle::Caption,
            )
            .tone(TextTone::Secondary),
        ])
        .gap(FluentSpacing::XS)
    }

    fn build_status_card(&self, ctx: &ViewContext<'_>) -> Widget {
        Widget::card(vec![
            Widget::text("Semantic Status & Scroll Telemetry", TextStyle::Subtitle),
            Widget::row(vec![
                Widget::badge("Success · Ready", BadgeTone::Success),
                Widget::badge("Warning · Preview", BadgeTone::Warning),
                Widget::badge("Danger · Fault", BadgeTone::Danger),
                Widget::spacer(),
                Widget::text(
                    format!(
                        "Viewport: {:.0}x{:.0} DIP · Scroll: {:.0}px · Active Tweens: {} · Frames: {}",
                        ctx.viewport.width,
                        ctx.viewport.height,
                        self.scroll.offset_y,
                        ctx.animations.active_count(),
                        ctx.frames_rendered
                    ),
                    TextStyle::Caption,
                )
                .tone(TextTone::Secondary),
            ])
            .gap(FluentSpacing::SM),
        ])
        .gap(FluentSpacing::SM)
    }

    fn build_theme_page(&self, ctx: &ViewContext<'_>) -> Widget {
        Widget::scroll_view(
            self.scroll,
            vec![
                Self::build_header(ctx),
                Widget::divider(),
                Widget::card(vec![
                    Widget::text(
                        "Windows 11 Theme & DWM Backdrop Preview",
                        TextStyle::Subtitle,
                    ),
                    Widget::row(vec![
                        Widget::button("Apply Mica Backdrop", ButtonVariant::Accent)
                            .key(ACTION_BACKDROP_MICA),
                        Widget::button("Apply Acrylic Backdrop", ButtonVariant::Standard)
                            .key(ACTION_BACKDROP_ACRYLIC),
                        Widget::toggle_switch("Dark Theme", ctx.theme.is_dark())
                            .on_off_labels("Dark", "Light")
                            .key(KEY_THEME_TOGGLE),
                    ])
                    .gap(FluentSpacing::MD),
                ])
                .gap(FluentSpacing::SM),
                Self::build_typography_card(),
                self.build_status_card(ctx),
            ],
        )
        .padding(Edges::all(FluentSpacing::XL))
        .gap(FluentSpacing::LG)
        .key(KEY_SCROLL)
    }

    fn build_controls_page(&self, ctx: &ViewContext<'_>) -> Widget {
        Widget::scroll_view(
            self.scroll,
            vec![
                Self::build_header(ctx),
                Widget::divider(),
                self.build_controls_card(ctx),
                self.build_counter_card(ctx),
                self.build_virtual_list_card(),
                Self::build_typography_card(),
                self.build_status_card(ctx),
            ],
        )
        .padding(Edges::all(FluentSpacing::XL))
        .gap(FluentSpacing::LG)
        .key(KEY_SCROLL)
    }

    fn build_productivity_page(&self, ctx: &ViewContext<'_>) -> Widget {
        let active_tab_title = self
            .tabs
            .active_tab()
            .map_or("No open tabs", |t| t.title.as_str());
        let last_cmd = self
            .command_bar
            .last_invoked
            .as_deref()
            .or(self.context_menu.last_invoked.as_deref())
            .unwrap_or("None");
        let last_key = self.last_shortcut.as_deref().unwrap_or("None");

        Widget::scroll_view(
            self.scroll,
            vec![
                Self::build_header(ctx),
                Widget::divider(),
                Widget::command_bar_from_state(&self.command_bar).key(KEY_COMMAND_BAR),
                Widget::tab_view_from_state(&self.tabs).key(KEY_TAB_VIEW),
                Widget::card(vec![
                    Widget::row(vec![
                        Widget::text("Phase 16C Productivity Shell", TextStyle::Subtitle),
                        Widget::spacer(),
                        Widget::badge(format!("Active Tab: {active_tab_title}"), BadgeTone::Accent),
                        Widget::badge(format!("Command: {last_cmd}"), BadgeTone::Neutral),
                        Widget::badge(format!("Shortcut: {last_key}"), BadgeTone::Success),
                    ])
                    .gap(FluentSpacing::SM),
                    Widget::row(vec![
                        Widget::button("Open Context MenuFlyout", ButtonVariant::Standard)
                            .key(ACTION_OPEN_FLYOUT),
                        Widget::button("Inspect Tooltip Target (F5)", ButtonVariant::Accent)
                            .key(KEY_TOOLTIP_TARGET),
                    ])
                    .gap(FluentSpacing::SM),
                ])
                .gap(FluentSpacing::SM),
                Widget::card(vec![
                    Widget::text("Workspace Explorer TreeView", TextStyle::Subtitle),
                    Widget::tree_view_from_state(&self.tree).key(KEY_TREE_VIEW),
                ])
                .gap(FluentSpacing::SM),
                Widget::card(vec![
                    Widget::text(
                        "ProgressBar & ProgressRing (Determinate, Indeterminate, Paused, Error)",
                        TextStyle::Subtitle,
                    ),
                    Widget::progress_bar_from_state(&self.progress_det),
                    Widget::progress_bar_from_state(&self.progress_indet),
                    Widget::progress_bar_from_state(&self.progress_paused),
                    Widget::progress_bar_from_state(&self.progress_error),
                    Widget::row(vec![
                        Widget::progress_ring_from_state(&self.progress_det),
                        Widget::progress_ring_from_state(&self.progress_indet),
                        Widget::progress_ring_from_state(&self.progress_paused),
                        Widget::progress_ring_from_state(&self.progress_error),
                    ])
                    .gap(FluentSpacing::LG),
                ])
                .gap(FluentSpacing::SM),
            ],
        )
        .padding(Edges::all(FluentSpacing::XL))
        .gap(FluentSpacing::MD)
        .key(KEY_SCROLL)
    }

    fn build_settings_page(&self, ctx: &ViewContext<'_>) -> Widget {
        Widget::scroll_view(
            self.scroll,
            vec![
                Self::build_header(ctx),
                Widget::divider(),
                self.settings_inspector.build_widget(),
            ],
        )
        .padding(Edges::all(FluentSpacing::XL))
        .gap(FluentSpacing::MD)
        .key(KEY_SCROLL)
    }

    fn build_pickers_page(&self, ctx: &ViewContext<'_>) -> Widget {
        let date_label = format!("Date: {}", self.date_picker.display_value());
        let suggest_label = self.auto_suggest.last_submitted.as_deref().map_or_else(
            || format!("Query: \"{}\"", self.auto_suggest.query),
            |submitted| format!("Selected: {submitted}"),
        );
        let contrast = self.color_picker.contrast_report();
        let wcag_badge = format!(
            "{} · {:.1}:1 ({})",
            self.color_picker.hex_input(),
            contrast.ratio,
            contrast.level_label()
        );
        let chart_badge = self
            .last_chart_hit
            .clone()
            .unwrap_or_else(|| String::from("Line · Bar · Sparkline"));

        Widget::scroll_view(
            self.scroll,
            vec![
                Self::build_header(ctx),
                Widget::divider(),
                Widget::card(vec![
                    Widget::row(vec![
                        Widget::text("CalendarDatePicker & AutoSuggestBox", TextStyle::Subtitle),
                        Widget::spacer(),
                        Widget::badge(date_label, BadgeTone::Accent),
                        Widget::badge(suggest_label, BadgeTone::Success),
                    ])
                    .gap(FluentSpacing::SM),
                    Widget::text(
                        "Pick a Gregorian date with keyboard/mouse navigation or type to rank prefix-first autocomplete suggestions.",
                        TextStyle::Caption,
                    )
                    .tone(TextTone::Secondary),
                    Widget::row(vec![
                        Widget::calendar_date_picker(&self.date_picker).key(KEY_DATE_PICKER),
                        Widget::auto_suggest_box(&self.auto_suggest).key(KEY_AUTO_SUGGEST),
                    ])
                    .gap(FluentSpacing::LG),
                ])
                .gap(FluentSpacing::SM),
                Widget::card(vec![
                    Widget::row(vec![
                        Widget::text("WCAG 2.1 ColorPicker", TextStyle::Subtitle),
                        Widget::spacer(),
                        Widget::badge(
                            wcag_badge,
                            if contrast.aa_normal {
                                BadgeTone::Success
                            } else {
                                BadgeTone::Warning
                            },
                        ),
                    ])
                    .gap(FluentSpacing::SM),
                    Widget::color_picker(&self.color_picker)
                        .width(Length::Fill)
                        .key(KEY_COLOR_PICKER),
                ])
                .gap(FluentSpacing::SM),
                Widget::card(vec![
                    Widget::row(vec![
                        Widget::text(
                            "Vector DataChart (Line, Bar & Sparkline)",
                            TextStyle::Subtitle,
                        ),
                        Widget::spacer(),
                        Widget::badge(chart_badge, BadgeTone::Accent),
                    ])
                    .gap(FluentSpacing::SM),
                    Widget::data_chart(&self.line_chart).key(KEY_CHART_LINE),
                    Widget::data_chart(&self.bar_chart).key(KEY_CHART_BAR),
                    Widget::row(vec![
                        Widget::text("Inline Sparkline Telemetry:", TextStyle::BodyStrong)
                            .width(Length::Auto),
                        Widget::data_chart(&self.sparkline_chart)
                            .width(Length::Fixed(240.0))
                            .key(KEY_CHART_SPARKLINE),
                    ])
                    .gap(FluentSpacing::MD),
                ])
                .gap(FluentSpacing::SM),
            ],
        )
        .padding(Edges::all(FluentSpacing::XL))
        .gap(FluentSpacing::MD)
        .key(KEY_SCROLL)
    }

    fn switch_editor_language(&mut self, language: SyntaxLanguage) {
        let (title, sample) = match language {
            SyntaxLanguage::Rust => ("workspace.rs", SAMPLE_RUST_CODE),
            SyntaxLanguage::CSharp => ("WorkspaceShell.cs", SAMPLE_CSHARP_CODE),
            SyntaxLanguage::Json => ("workspace.json", SAMPLE_JSON_CODE),
            SyntaxLanguage::PlainText => ("notes.txt", "FORGE Phase 32A Plain Text"),
        };
        self.code_editor.title = String::from(title);
        self.code_editor.set_language(language);
        self.code_editor.set_text(sample);
    }

    fn execute_palette_command(&mut self, cmd_id: &str) {
        match cmd_id {
            "ws.lang.rust" => self.switch_editor_language(SyntaxLanguage::Rust),
            "ws.lang.csharp" => self.switch_editor_language(SyntaxLanguage::CSharp),
            "ws.lang.json" => self.switch_editor_language(SyntaxLanguage::Json),
            "ws.toast.timed" => {
                let _ = self.ws_toasts.push_toast(
                    "Build Succeeded",
                    "Phase 32A workspace task completed.",
                    ToastSeverity::Success,
                    Some(2_000),
                    false,
                    None,
                    None,
                );
            }
            "ws.toast.pinned" => {
                let _ = self.ws_toasts.push_toast(
                    "Pinned Diagnostic",
                    "Pinned alert persists across virtual clock ticks.",
                    ToastSeverity::Warning,
                    Some(1_500),
                    true,
                    Some(String::from("Inspect")),
                    Some(String::from("ws.inspect.pinned")),
                );
            }
            "ws.toast.clear" => self.ws_toasts.dismiss_all(),
            "ws.editor.undo" => {
                let _ = self.code_editor.undo();
            }
            "ws.editor.redo" => {
                let _ = self.code_editor.redo();
            }
            _ => {}
        }
    }

    fn sync_ws_status_bar(&mut self) {
        let _ = self.ws_status_bar.set_label(
            "branch",
            format!("main · {} pane(s)", self.ws_dock.pane_count()),
        );
        let stats = self.ws_diff.document.stats;
        let _ = self.ws_status_bar.set_label(
            "diff_stats",
            format!(
                "Diff: +{} -{} · {} hunk(s)",
                stats.added, stats.removed, stats.hunk_count
            ),
        );
        let _ = self
            .ws_status_bar
            .set_label("mode", self.ws_diff.mode.display_name());
        let _ = self.ws_status_bar.set_label(
            "encoding",
            format!("UTF-8 · {}", self.code_editor.language.display_name()),
        );
    }

    fn execute_ws_context_action(&mut self, id: &str) {
        match id {
            "ws.ctx.diff" => {
                self.ws_show_diff = !self.ws_show_diff;
            }
            "ws.ctx.split_h" => {
                if let Some(target) = self.ws_dock.focused_pane().map(str::to_owned) {
                    let seq = self.ws_dock_seq;
                    self.ws_dock_seq = self.ws_dock_seq.saturating_add(1);
                    let _ = self.ws_dock.split_pane(
                        &target,
                        DockAxis::Horizontal,
                        DockTab::new(format!("split_{seq}.rs"), format!("split_{seq}.rs")),
                    );
                }
            }
            "ws.ctx.split_v" => {
                if let Some(target) = self.ws_dock.focused_pane().map(str::to_owned) {
                    let seq = self.ws_dock_seq;
                    self.ws_dock_seq = self.ws_dock_seq.saturating_add(1);
                    let _ = self.ws_dock.split_pane(
                        &target,
                        DockAxis::Vertical,
                        DockTab::new(format!("term_{seq}"), format!("Terminal {seq}")),
                    );
                }
            }
            "ws.ctx.focus_next" => {
                let _ = self.ws_dock.focus_next_pane();
            }
            "ws.ctx.mode" => {
                let _ = self.ws_diff.toggle_mode();
            }
            _ => {}
        }
        self.sync_ws_status_bar();
    }

    #[allow(clippy::too_many_lines)]
    fn build_workspace_page(&self, ctx: &ViewContext<'_>) -> Widget {
        let cursor = self.code_editor.cursor();
        let editor_status = format!(
            "{} · Ln {}, Col {} · {} lines",
            self.code_editor.language.display_name(),
            cursor.line + 1,
            cursor.col + 1,
            self.code_editor.line_count(),
        );
        let palette_badge = self.command_palette.last_executed.as_deref().map_or_else(
            || String::from("Palette: Ready (Ctrl+K)"),
            |id| format!("Last Cmd: {id}"),
        );
        let toast_badge = if self.ws_toasts.overflow_count() > 0 {
            format!(
                "Toasts: {} (+{} overflow)",
                self.ws_toasts.visible_items().len(),
                self.ws_toasts.overflow_count()
            )
        } else {
            format!("Toasts: {}", self.ws_toasts.len())
        };
        let match_count = self
            .code_editor
            .find_all(self.ws_find_input.text(), FindOptions::new(true, true))
            .len();

        let mut ide_children = vec![
            Widget::row(vec![
                Widget::text(
                    "Phase 34A IDE Shell: DockLayout, DiffViewer & ContextMenu",
                    TextStyle::Subtitle,
                ),
                Widget::spacer(),
                Widget::badge(
                    format!("Panes: {}", self.ws_dock.pane_count()),
                    BadgeTone::Accent,
                ),
                Widget::badge(
                    format!("Diff: {}", self.ws_diff.mode.display_name()),
                    BadgeTone::Success,
                ),
            ])
            .gap(FluentSpacing::SM),
            Widget::row(vec![
                Widget::button("Split Right", ButtonVariant::Standard).key(ACTION_WS_DOCK_SPLIT_H),
                Widget::button("Split Down", ButtonVariant::Standard).key(ACTION_WS_DOCK_SPLIT_V),
                Widget::button("Next Pane", ButtonVariant::Subtle).key(ACTION_WS_DOCK_FOCUS_NEXT),
                Widget::button(
                    if self.ws_show_diff {
                        "Hide DiffViewer"
                    } else {
                        "Show DiffViewer"
                    },
                    ButtonVariant::Accent,
                )
                .key(ACTION_WS_DIFF_TOGGLE),
                Widget::button("Diff Mode", ButtonVariant::Standard).key(ACTION_WS_DIFF_MODE),
                Widget::button("Next Hunk", ButtonVariant::Subtle).key(ACTION_WS_DIFF_NEXT_HUNK),
                Widget::button("Context Menu", ButtonVariant::Subtle).key(ACTION_WS_OPEN_CTX_MENU),
            ])
            .gap(FluentSpacing::SM),
            Widget::dock_layout(&self.ws_dock)
                .width(Length::Fill)
                .height(Length::Fixed(180.0))
                .key(KEY_WS_DOCK_LAYOUT),
        ];
        if self.ws_show_diff {
            ide_children.push(
                Widget::diff_viewer(&self.ws_diff)
                    .width(Length::Fill)
                    .height(Length::Fixed(180.0))
                    .key(KEY_WS_DIFF_VIEWER),
            );
        }

        Widget::column(vec![
            Widget::scroll_view(
                self.scroll,
                vec![
                    Self::build_header(ctx),
                    Widget::divider(),
                    Widget::card(vec![
                        Widget::row(vec![
                            Widget::text(
                                "Command Palette (Ctrl+K) & ToastHost Notification Stack",
                                TextStyle::Subtitle,
                            ),
                            Widget::spacer(),
                            Widget::badge(palette_badge, BadgeTone::Accent),
                            Widget::badge(toast_badge, BadgeTone::Success),
                        ])
                        .gap(FluentSpacing::SM),
                        Widget::row(vec![
                            Widget::button("Open Command Palette (Ctrl+K)", ButtonVariant::Accent)
                                .key(ACTION_WS_OPEN_PALETTE),
                            Widget::button("Push Timed Toast", ButtonVariant::Standard)
                                .key(ACTION_WS_TOAST_TIMED),
                            Widget::button("Push Pinned Alert", ButtonVariant::Standard)
                                .key(ACTION_WS_TOAST_PINNED),
                            Widget::button("Dismiss All Toasts", ButtonVariant::Subtle)
                                .key(ACTION_WS_TOAST_DISMISS_ALL),
                        ])
                        .gap(FluentSpacing::SM),
                    ])
                    .gap(FluentSpacing::SM),
                    Widget::card(vec![
                        Widget::row(vec![
                            Widget::text(
                                "Virtualized Syntax-Highlighted CodeEditor",
                                TextStyle::Subtitle,
                            ),
                            Widget::spacer(),
                            Widget::badge(editor_status, BadgeTone::Accent),
                            Widget::badge(
                                format!(
                                    "Matches: {match_count} · Replaced: {}",
                                    self.ws_last_replaced
                                ),
                                BadgeTone::Neutral,
                            ),
                        ])
                        .gap(FluentSpacing::SM),
                        Widget::row(vec![
                            Widget::button(
                                "Rust",
                                if self.code_editor.language == SyntaxLanguage::Rust {
                                    ButtonVariant::Accent
                                } else {
                                    ButtonVariant::Standard
                                },
                            )
                            .key(ACTION_WS_LANG_RUST),
                            Widget::button(
                                "C#",
                                if self.code_editor.language == SyntaxLanguage::CSharp {
                                    ButtonVariant::Accent
                                } else {
                                    ButtonVariant::Standard
                                },
                            )
                            .key(ACTION_WS_LANG_CSHARP),
                            Widget::button(
                                "JSON",
                                if self.code_editor.language == SyntaxLanguage::Json {
                                    ButtonVariant::Accent
                                } else {
                                    ButtonVariant::Standard
                                },
                            )
                            .key(ACTION_WS_LANG_JSON),
                            Widget::spacer(),
                            Widget::button("Undo", ButtonVariant::Standard)
                                .enabled(self.code_editor.can_undo())
                                .key(ACTION_WS_UNDO),
                            Widget::button("Redo", ButtonVariant::Standard)
                                .enabled(self.code_editor.can_redo())
                                .key(ACTION_WS_REDO),
                        ])
                        .gap(FluentSpacing::SM),
                        Widget::row(vec![
                            Widget::text_box(&self.ws_find_input, "Find whole word...")
                                .width(Length::Fixed(180.0))
                                .key(KEY_WS_FIND_BOX),
                            Widget::text_box(&self.ws_replace_input, "Replace with...")
                                .width(Length::Fixed(180.0))
                                .key(KEY_WS_REPLACE_BOX),
                            Widget::button("Replace All", ButtonVariant::Standard)
                                .key(ACTION_WS_REPLACE_ALL),
                        ])
                        .gap(FluentSpacing::SM),
                        Widget::code_editor(&self.code_editor)
                            .width(Length::Fill)
                            .height(Length::Fixed(240.0))
                            .key(KEY_WS_EDITOR),
                    ])
                    .gap(FluentSpacing::SM),
                    Widget::card(ide_children).gap(FluentSpacing::SM),
                ],
            )
            .padding(Edges::all(FluentSpacing::XL))
            .gap(FluentSpacing::MD)
            .height(Length::Fill)
            .key(KEY_SCROLL),
            Widget::status_bar(&self.ws_status_bar).key(KEY_WS_STATUS_BAR),
        ])
        .width(Length::Fill)
        .height(Length::Fill)
    }

    fn active_page_widget(&self, ctx: &ViewContext<'_>) -> Widget {
        match self.nav.selected_id().unwrap_or("controls") {
            "datagrid" => self.build_data_grid_page(ctx),
            "overlays" => self.build_overlays_page(ctx),
            "theme" => self.build_theme_page(ctx),
            "productivity" => self.build_productivity_page(ctx),
            "settings" => self.build_settings_page(ctx),
            "pickers" => self.build_pickers_page(ctx),
            "workspace" => self.build_workspace_page(ctx),
            _ => self.build_controls_page(ctx),
        }
    }
}

impl FluentApp for FluentGalleryApp {
    fn view(&self, ctx: &ViewContext<'_>) -> Widget {
        let shell = Widget::navigation_view("FORGE Shell", &self.nav, self.active_page_widget(ctx))
            .key(KEY_NAV);

        let mut layers = vec![shell];
        if self.context_menu.is_open() {
            layers.push(Widget::menu_flyout_from_state(&self.context_menu).key(KEY_MENU_FLYOUT));
        }
        if self.ws_context_menu.is_open() {
            layers.push(Widget::context_menu(&self.ws_context_menu).key(KEY_WS_CONTEXT_MENU));
        }
        if !self.toasts.is_empty() {
            layers.push(Widget::toast_host(&self.toasts).key(KEY_TOAST_HOST));
        }
        if !self.ws_toasts.is_empty() {
            layers.push(Widget::toast_stack(&self.ws_toasts).key(KEY_WS_TOAST_STACK));
        }
        if self.tooltip.is_visible() || self.tooltip.target_key.is_some() {
            layers.push(Widget::tooltip_overlay(&self.tooltip));
        }

        if self.command_palette.is_open() {
            layers.push(Widget::command_palette(&self.command_palette).key(KEY_WS_COMMAND_PALETTE));
        } else if self.content_dialog.is_visible() {
            layers.push(
                Widget::content_dialog_from_state(
                    "FORGE ContentDialog",
                    "Modal dialog with strict Tab/Shift+Tab keyboard focus trap, scrim blocking, and deterministic fade+scale motion.",
                    &self.content_dialog,
                )
                .primary_action("Apply", KEY_CONTENT_PRIMARY)
                .secondary_action("Save Draft", KEY_CONTENT_SECONDARY)
                .close_action("Close", KEY_CONTENT_CLOSE)
                .key("gallery_content_dialog"),
            );
        } else if self.modal_open {
            layers.push(
                Widget::modal_dialog(
                    "FORGE Fluent 2 Dialog",
                    "This modal dialog runs over the custom Direct2D engine with backdrop scrim, focus trapping, and UIA Dialog role.",
                    "Confirm",
                    KEY_DIALOG_CONFIRM,
                )
                .secondary_action("Dismiss", KEY_DIALOG_DISMISS)
                .key("gallery_modal"),
            );
        }

        if layers.len() == 1 {
            layers.remove(0)
        } else {
            Widget::overlay(layers)
        }
    }

    #[allow(clippy::too_many_lines)]
    fn on_action(&mut self, action: &str, ctx: &mut AppContext) {
        if self
            .nav
            .handle_action(KEY_NAV, action, self.last_viewport_width)
        {
            self.scroll.set_offset(0.0);
            return;
        }
        if self.toasts.handle_dismiss_action(KEY_TOAST_HOST, action) {
            return;
        }
        if self
            .ws_toasts
            .handle_action(KEY_WS_TOAST_STACK, action)
            .is_some()
        {
            return;
        }
        if let ContextMenuOutcome::Invoked(id) = self
            .ws_context_menu
            .handle_action(KEY_WS_CONTEXT_MENU, action)
        {
            self.execute_ws_context_action(&id);
            return;
        }
        if self.ws_dock.handle_action(KEY_WS_DOCK_LAYOUT, action) {
            self.sync_ws_status_bar();
            return;
        }
        if let Some(status_id) = self.ws_status_bar.handle_action(KEY_WS_STATUS_BAR, action) {
            match status_id.as_str() {
                "branch" => self.execute_ws_context_action("ws.ctx.focus_next"),
                "diff_stats" => self.execute_ws_context_action("ws.ctx.diff"),
                "mode" => self.execute_ws_context_action("ws.ctx.mode"),
                _ => {}
            }
            return;
        }
        if action == format!("{KEY_WS_COMMAND_PALETTE}::search") {
            if let CommandPaletteEvent::Executed(cmd_id) = self.command_palette.execute_selected() {
                self.execute_palette_command(&cmd_id);
            }
            return;
        }
        if let Some(idx_str) = action.strip_prefix(&format!("{KEY_WS_COMMAND_PALETTE}::item::"))
            && let Ok(idx) = idx_str.parse::<usize>()
        {
            if let CommandPaletteEvent::Executed(cmd_id) =
                self.command_palette.execute_filtered_index(idx)
            {
                self.execute_palette_command(&cmd_id);
            }
            return;
        }
        if self.settings_inspector.handle_action(action) {
            return;
        }
        if action == KEY_DATE_PICKER {
            let _ = self.date_picker.toggle_popup();
            return;
        }
        if action == format!("{KEY_DATE_PICKER}::prev_month") {
            let _ = self.date_picker.prev_month();
            return;
        }
        if action == format!("{KEY_DATE_PICKER}::next_month") {
            let _ = self.date_picker.next_month();
            return;
        }
        if let Some(iso_day) = action.strip_prefix(&format!("{KEY_DATE_PICKER}::day::")) {
            let _ = self.date_picker.try_select_iso(iso_day);
            return;
        }
        if action == format!("{KEY_AUTO_SUGGEST}::clear") {
            let _ = self.auto_suggest.clear();
            return;
        }
        if let Some(idx_str) = action.strip_prefix(&format!("{KEY_AUTO_SUGGEST}::suggestion::"))
            && let Ok(idx) = idx_str.parse::<usize>()
        {
            let _ = self.auto_suggest.select_suggestion(idx);
            return;
        }
        if let Some(idx_str) = action.strip_prefix(&format!("{KEY_COLOR_PICKER}::swatch::"))
            && let Ok(idx) = idx_str.parse::<usize>()
        {
            let _ = self.color_picker.select_swatch(idx);
            return;
        }
        if action == format!("{KEY_TAB_VIEW}::add") {
            let seq = self.next_tab_seq;
            self.next_tab_seq = self.next_tab_seq.saturating_add(1);
            let _ = self.tabs.add_tab(TabItem::new(
                format!("untitled_{seq}"),
                format!("Untitled-{seq}.rs"),
            ));
            return;
        }
        if self.tabs.handle_action(KEY_TAB_VIEW, action) {
            return;
        }
        if self.tree.handle_action(KEY_TREE_VIEW, action) {
            return;
        }
        if let Some(cmd_id) =
            self.command_bar
                .handle_action(KEY_COMMAND_BAR, action, self.last_viewport_width)
        {
            if cmd_id == "save"
                && let Some(idx) = self.tabs.active_index
            {
                let _ = self.tabs.set_modified(idx, false);
            }
            return;
        }
        if let Some(item_id) = action.strip_prefix(&format!("{KEY_MENU_FLYOUT}::item::")) {
            if let Some(idx) =
                self.context_menu.items.iter().position(
                    |item| matches!(item, MenuFlyoutItem::Action { id, .. } if id == item_id),
                )
            {
                let _ = self.context_menu.invoke_index(idx);
            }
            return;
        }
        match action {
            ACTION_INCREMENT => {
                let prev = self.progress();
                self.counter = self.counter.saturating_add(1);
                ctx.animate_to(
                    ANIM_PROGRESS,
                    prev,
                    self.progress(),
                    ANIM_DURATION_MS,
                    Easing::FluentDecelerate,
                );
            }
            ACTION_RESET => {
                let prev = self.progress();
                self.counter = 0;
                ctx.animate_to(
                    ANIM_PROGRESS,
                    prev,
                    0.0,
                    ANIM_DURATION_MS,
                    Easing::FluentDecelerate,
                );
            }
            KEY_THEME_TOGGLE => {
                let prev = if self.theme_dark { 1.0 } else { 0.0 };
                let target = if self.theme_dark { 0.0 } else { 1.0 };
                ctx.animate_to(
                    ANIM_THEME_THUMB,
                    prev,
                    target,
                    ANIM_DURATION_MS,
                    Easing::FluentDecelerate,
                );
                ctx.toggle_theme();
            }
            KEY_BANNER_CHECK => {
                self.show_banner = !self.show_banner;
            }
            KEY_OPEN_DIALOG => {
                self.modal_open = true;
            }
            KEY_DIALOG_CONFIRM => {
                self.modal_confirmed_count = self.modal_confirmed_count.saturating_add(1);
                self.modal_open = false;
            }
            KEY_DIALOG_DISMISS => {
                self.modal_open = false;
            }
            KEY_COMBO_BOX => {
                let _ = self.combo.toggle();
            }
            KEY_OPEN_CONTENT_DIALOG => {
                self.content_dialog.open();
            }
            KEY_CONTENT_PRIMARY => {
                self.content_dialog.close(ContentDialogResult::Primary);
            }
            KEY_CONTENT_SECONDARY => {
                self.content_dialog.close(ContentDialogResult::Secondary);
            }
            KEY_CONTENT_CLOSE => {
                self.content_dialog.close(ContentDialogResult::Close);
            }
            KEY_INFO_DISMISS => {
                self.info_bar_open = false;
            }
            KEY_INFO_ACTION => {
                self.info_bar_action_clicks = self.info_bar_action_clicks.saturating_add(1);
                let _ = self.toasts.push(
                    "Diagnostics Ready",
                    "Inspected InfoBar action.",
                    InfoBarSeverity::Success,
                    Some(2000.0),
                );
            }
            ACTION_PUSH_TOAST_INFO => {
                let _ = self.toasts.push_with_action(
                    "Snapshot Saved",
                    "Workspace state captured cleanly.",
                    InfoBarSeverity::Success,
                    Some(2000.0),
                    Some(InfoBarAction::new("Undo", "toast_undo")),
                );
            }
            ACTION_PUSH_TOAST_ERROR => {
                let _ = self.toasts.push(
                    "Alert Raised",
                    "Assertive live-region notification triggered.",
                    InfoBarSeverity::Error,
                    None,
                );
            }
            ACTION_BACKDROP_MICA => ctx.set_backdrop(BackdropMaterial::Mica),
            ACTION_BACKDROP_ACRYLIC => ctx.set_backdrop(BackdropMaterial::Acrylic),
            ACTION_OPEN_FLYOUT => {
                self.context_menu.open_at(Point::new(340.0, 200.0));
            }
            ACTION_WS_LANG_RUST => self.switch_editor_language(SyntaxLanguage::Rust),
            ACTION_WS_LANG_CSHARP => self.switch_editor_language(SyntaxLanguage::CSharp),
            ACTION_WS_LANG_JSON => self.switch_editor_language(SyntaxLanguage::Json),
            ACTION_WS_REPLACE_ALL => {
                self.ws_last_replaced = self.code_editor.replace_all(
                    self.ws_find_input.text(),
                    self.ws_replace_input.text(),
                    FindOptions::new(true, true),
                );
            }
            ACTION_WS_UNDO => {
                let _ = self.code_editor.undo();
            }
            ACTION_WS_REDO => {
                let _ = self.code_editor.redo();
            }
            ACTION_WS_OPEN_PALETTE => {
                let _ = self.command_palette.open();
            }
            ACTION_WS_TOAST_TIMED => self.execute_palette_command("ws.toast.timed"),
            ACTION_WS_TOAST_PINNED => self.execute_palette_command("ws.toast.pinned"),
            ACTION_WS_TOAST_DISMISS_ALL => self.ws_toasts.dismiss_all(),
            ACTION_WS_DOCK_SPLIT_H => self.execute_ws_context_action("ws.ctx.split_h"),
            ACTION_WS_DOCK_SPLIT_V => self.execute_ws_context_action("ws.ctx.split_v"),
            ACTION_WS_DOCK_FOCUS_NEXT => self.execute_ws_context_action("ws.ctx.focus_next"),
            ACTION_WS_DIFF_TOGGLE => self.execute_ws_context_action("ws.ctx.diff"),
            ACTION_WS_DIFF_MODE => self.execute_ws_context_action("ws.ctx.mode"),
            ACTION_WS_DIFF_NEXT_HUNK => {
                let _ = self.ws_diff.next_hunk();
            }
            ACTION_WS_OPEN_CTX_MENU => {
                self.ws_context_menu.open_at(
                    self.last_viewport_width - 12.0,
                    self.last_viewport_height - 12.0,
                    self.last_viewport_width,
                    self.last_viewport_height,
                );
            }
            _ => {}
        }
    }

    fn on_text_input(
        &mut self,
        key: &str,
        event: KeyEvent,
        clipboard: &mut dyn Clipboard,
        _ctx: &mut AppContext,
    ) -> bool {
        if key == format!("{KEY_WS_COMMAND_PALETTE}::search") {
            let prev_query = self.command_palette.query.clone();
            let prev_sel = self.command_palette.selected_index;
            let ev = self.command_palette.handle_key(event);
            if let CommandPaletteEvent::Executed(cmd_id) = ev {
                self.execute_palette_command(&cmd_id);
                return true;
            }
            return ev != CommandPaletteEvent::None
                || self.command_palette.query != prev_query
                || self.command_palette.selected_index != prev_sel;
        }
        if key == KEY_WS_EDITOR {
            return self.code_editor.handle_key(event, Some(clipboard));
        }
        if key == KEY_WS_FIND_BOX {
            let changed = self.ws_find_input.handle_key(event, clipboard);
            if changed {
                self.code_editor.find_query = self.ws_find_input.text().to_owned();
            }
            return changed;
        }
        if key == KEY_WS_REPLACE_BOX {
            return self.ws_replace_input.handle_key(event, clipboard);
        }
        if key == KEY_TEXT_BOX {
            self.text_input.handle_key(event, clipboard)
        } else if key == KEY_AUTO_SUGGEST {
            let prev_query = self.auto_suggest.query.clone();
            let prev_open = self.auto_suggest.popup_open;
            let prev_hi = self.auto_suggest.highlighted_index;
            let outcome = self.auto_suggest.handle_key(event);
            outcome != AutoSuggestOutcome::None
                || self.auto_suggest.query != prev_query
                || self.auto_suggest.popup_open != prev_open
                || self.auto_suggest.highlighted_index != prev_hi
        } else {
            false
        }
    }

    fn on_scroll(
        &mut self,
        scroll_key: &str,
        delta_y: f32,
        metrics: ScrollState,
        _ctx: &mut AppContext,
    ) -> bool {
        if scroll_key == KEY_LIST_VIEW {
            let before = self.list.scroll_offset_y;
            let after = self.list.scroll_by(delta_y);
            (after - before).abs() > f32::EPSILON
        } else if scroll_key == KEY_DATA_GRID {
            let before = self.data_grid.scroll_offset_y;
            let after = self.data_grid.scroll_by_y(delta_y);
            (after - before).abs() > f32::EPSILON
        } else if scroll_key == KEY_WS_EDITOR {
            let before = self.code_editor.scroll_top_px;
            let after = self.code_editor.scroll_by(delta_y);
            (after - before).abs() > f32::EPSILON
        } else if scroll_key == KEY_WS_DIFF_VIEWER {
            let before = self.ws_diff.scroll_top_px;
            let after = self.ws_diff.scroll_by(delta_y);
            (after - before).abs() > f32::EPSILON
        } else if scroll_key == KEY_SCROLL {
            self.scroll
                .set_metrics(metrics.content_height, metrics.viewport_height);
            let before = self.scroll.offset_y;
            let after = self.scroll.scroll_by(delta_y);
            (after - before).abs() > f32::EPSILON
        } else {
            false
        }
    }

    fn on_list_select(&mut self, list_key: &str, index: usize, _ctx: &mut AppContext) -> bool {
        if list_key == KEY_LIST_VIEW {
            let changed = self.list.select(Some(index));
            self.list.ensure_visible(index);
            changed
        } else {
            false
        }
    }

    fn on_list_hover(&mut self, list_key: &str, index: Option<usize>) -> bool {
        if list_key == KEY_LIST_VIEW && self.list.hovered_index != index {
            self.list.hovered_index = index;
            true
        } else {
            false
        }
    }

    fn on_data_grid_header_click(
        &mut self,
        grid_key: &str,
        column_index: usize,
        _ctx: &mut AppContext,
    ) -> bool {
        if grid_key == KEY_DATA_GRID {
            let _ = self
                .data_grid
                .toggle_sort_stable(column_index, Self::compare_grid_rows);
            true
        } else {
            false
        }
    }

    fn on_data_grid_select(
        &mut self,
        grid_key: &str,
        row_index: usize,
        _ctx: &mut AppContext,
    ) -> bool {
        if grid_key == KEY_DATA_GRID {
            let changed = self.data_grid.select_row(Some(row_index));
            self.data_grid.ensure_visible(row_index);
            changed
        } else {
            false
        }
    }

    fn on_data_grid_hover(&mut self, grid_key: &str, row_index: Option<usize>) -> bool {
        if grid_key == KEY_DATA_GRID && self.data_grid.hovered_row != row_index {
            self.data_grid.hovered_row = row_index;
            true
        } else {
            false
        }
    }

    fn on_combo_select(&mut self, combo_key: &str, index: usize, _ctx: &mut AppContext) -> bool {
        if combo_key == KEY_COMBO_BOX {
            self.combo.select(index)
        } else {
            false
        }
    }

    fn on_navigation_key(&mut self, key: &str, event: KeyEvent, _ctx: &mut AppContext) -> bool {
        if key == KEY_LIST_VIEW {
            self.list.handle_key(event)
        } else if key == KEY_DATA_GRID {
            self.data_grid.handle_key(event)
        } else if key == KEY_COMBO_BOX {
            self.combo.handle_key(event)
        } else if key == KEY_TREE_VIEW {
            self.tree.handle_key(event)
        } else if key == KEY_DATE_PICKER {
            self.date_picker.handle_key(event)
        } else if key == KEY_AUTO_SUGGEST {
            let prev_query = self.auto_suggest.query.clone();
            let prev_open = self.auto_suggest.popup_open;
            let prev_hi = self.auto_suggest.highlighted_index;
            let outcome = self.auto_suggest.handle_key(event);
            outcome != AutoSuggestOutcome::None
                || self.auto_suggest.query != prev_query
                || self.auto_suggest.popup_open != prev_open
                || self.auto_suggest.highlighted_index != prev_hi
        } else if key == KEY_COLOR_PICKER {
            self.color_picker.handle_key(event)
        } else if key.starts_with(KEY_TAB_VIEW) {
            self.tabs.handle_key(event)
        } else if key.starts_with(KEY_NAV) {
            self.nav.handle_key(event)
        } else {
            self.settings_inspector
                .handle_navigation_key(key, event, None)
        }
    }

    fn on_pointer_event(
        &mut self,
        event: PointerEvent,
        scene: &BuiltScene,
        _ctx: &mut AppContext,
    ) -> bool {
        if self.nav.selected_id() == Some("settings") {
            return self.settings_inspector.handle_pointer(event, scene);
        }
        if self.nav.selected_id() == Some("workspace")
            && let PointerEvent::SecondaryDown(point) = event
        {
            self.ws_context_menu.open_at(
                point.x,
                point.y,
                self.last_viewport_width,
                self.last_viewport_height,
            );
            return true;
        }
        if self.nav.selected_id() == Some("pickers") {
            match event {
                PointerEvent::Down(point) => {
                    if let Some(cp) = scene.color_picker_by_key(KEY_COLOR_PICKER) {
                        if cp.spectrum_rect.contains(point) && cp.spectrum_rect.width > 0.0 {
                            let s = ((point.x - cp.spectrum_rect.x) / cp.spectrum_rect.width)
                                .clamp(0.0, 1.0);
                            let v = (1.0
                                - (point.y - cp.spectrum_rect.y) / cp.spectrum_rect.height)
                                .clamp(0.0, 1.0);
                            self.color_picker.set_saturation(s);
                            self.color_picker.set_value(v);
                            return true;
                        }
                        if cp.hue_rect.contains(point) && cp.hue_rect.width > 0.0 {
                            let h = (((point.x - cp.hue_rect.x) / cp.hue_rect.width) * 360.0)
                                .clamp(0.0, 360.0);
                            self.color_picker.set_hue(h);
                            return true;
                        }
                        if let Some(alpha_rect) = cp.alpha_rect
                            && alpha_rect.contains(point)
                            && alpha_rect.width > 0.0
                        {
                            let a = ((point.x - alpha_rect.x) / alpha_rect.width).clamp(0.0, 1.0);
                            self.color_picker.set_alpha(a);
                            return true;
                        }
                    }
                }
                PointerEvent::Move(point) => {
                    let mut changed = false;
                    for (key, is_line) in [(KEY_CHART_LINE, true), (KEY_CHART_BAR, false)] {
                        if let Some(metrics) = scene.data_chart_by_key(key) {
                            let hit = metrics.layout.hit_test_point(point.x, point.y);
                            let next_hover = hit.as_ref().map(|h| (h.series_index, h.point_index));
                            let chart = if is_line {
                                &mut self.line_chart
                            } else {
                                &mut self.bar_chart
                            };
                            if chart.hovered_point != next_hover {
                                chart.hovered_point = next_hover;
                                changed = true;
                            }
                            if let Some(h) = hit {
                                self.last_chart_hit =
                                    Some(format!("{} {}: {:.1}", h.series_name, h.label, h.value));
                            }
                        }
                    }
                    return changed;
                }
                _ => {}
            }
        }
        false
    }

    fn on_global_key(&mut self, event: KeyEvent, _ctx: &mut AppContext) -> bool {
        if CommandPaletteState::is_toggle_shortcut(event) {
            return self.command_palette.toggle() != CommandPaletteEvent::None;
        }
        if self.command_palette.is_open() {
            return false;
        }
        if self.ws_context_menu.is_open() {
            let outcome = self.ws_context_menu.handle_key(event);
            if let ContextMenuOutcome::Invoked(id) = outcome {
                self.execute_ws_context_action(&id);
                return true;
            }
            return outcome != ContextMenuOutcome::Ignored;
        }
        if self.context_menu.is_open() {
            return !matches!(
                self.context_menu.handle_key(event),
                MenuFlyoutOutcome::Ignored
            );
        }
        if self.command_bar.overflow_open {
            return !matches!(
                self.command_bar
                    .handle_overflow_key(event, self.last_viewport_width),
                MenuFlyoutOutcome::Ignored
            );
        }
        if self.nav.selected_id() == Some("settings")
            && self.settings_inspector.handle_global_key(event)
        {
            return true;
        }
        if let Some(binding) = self.shortcuts.match_key_event(event, &["productivity"]) {
            let cmd = binding.id.as_str().to_owned();
            self.last_shortcut = Some(cmd.clone());
            match cmd.as_str() {
                "tabs.next" => return self.tabs.select_next(),
                "tabs.prev" => return self.tabs.select_prev(),
                "tabs.close" => return self.tabs.close_active_tab().is_some(),
                "file.save" => {
                    if let Some(idx) = self.tabs.active_index {
                        return self.tabs.set_modified(idx, false);
                    }
                    return true;
                }
                _ => return true,
            }
        }
        if let KeyEvent::Left(mods) = event
            && mods.alt
            && !self.content_dialog.is_open()
            && !self.modal_open
        {
            return self.nav.go_back();
        }
        false
    }

    fn on_escape(&mut self, _ctx: &mut AppContext) -> bool {
        if self.command_palette.close() == CommandPaletteEvent::Closed {
            return true;
        }
        if self.ws_context_menu.close() {
            return true;
        }
        if self.context_menu.close() {
            return true;
        }
        if self.command_bar.close_overflow() {
            return true;
        }
        if self.tooltip.is_visible() {
            self.tooltip.hide_immediate();
        }
        if self.settings_inspector.drag_drop.cancel() {
            return true;
        }
        if self.content_dialog.handle_escape().is_some() {
            return true;
        }
        if self.combo.close() {
            return true;
        }
        if self.date_picker.close_popup() {
            return true;
        }
        if self.auto_suggest.close_popup() {
            return true;
        }
        if self.modal_open {
            self.modal_open = false;
            true
        } else {
            false
        }
    }

    fn on_tick(&mut self, dt_ms: f32, _ctx: &mut AppContext) -> bool {
        let mut changed = false;
        let dt_secs = dt_ms / 1000.0;
        let prev_phase = self.progress_indet.phase;
        let next_phase = self.progress_indet.advance(dt_secs);
        if (next_phase - prev_phase).abs() > f32::EPSILON {
            changed = true;
        }
        if self.tooltip.advance(dt_secs) {
            changed = true;
        }
        if self.content_dialog.is_visible() {
            let before = self.content_dialog.opacity();
            let after = self.content_dialog.advance(dt_ms);
            if (after - before).abs() > f32::EPSILON {
                changed = true;
            }
        }
        self.combo.tick(dt_ms);
        if !self.toasts.advance(dt_ms).is_empty() {
            changed = true;
        }
        if !self.ws_toasts.advance(dt_ms).is_empty() {
            changed = true;
        }
        if self.settings_inspector.advance(dt_ms) {
            changed = true;
        }
        changed
    }

    fn on_theme_changed(&mut self, mode: ThemeMode) {
        self.theme_dark = mode.is_dark();
    }
}

fn parse_args<I>(mut args: I) -> Result<CliOptions>
where
    I: Iterator<Item = String>,
{
    let mut mode = AppMode::Interactive;
    let mut theme_override = None;

    // Skip argv[0].
    let _ = args.next();

    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--smoke-test" => mode = AppMode::SmokeTest,
            "--help" | "-h" => mode = AppMode::Help,
            "--theme" => {
                let value = args.next().ok_or_else(|| {
                    ForgeError::new(
                        ErrorCode::TOOLING_FAILURE,
                        "expected 'light' or 'dark' after --theme",
                    )
                })?;
                theme_override = Some(parse_theme_mode(&value)?);
            }
            other => {
                return Err(ForgeError::new(
                    ErrorCode::TOOLING_FAILURE,
                    format!("unrecognized argument: {other}"),
                ));
            }
        }
    }

    Ok(CliOptions {
        mode,
        theme_override,
    })
}

fn parse_theme_mode(value: &str) -> Result<ThemeMode> {
    match value {
        "light" => Ok(ThemeMode::Light),
        "dark" => Ok(ThemeMode::Dark),
        other => Err(ForgeError::new(
            ErrorCode::TOOLING_FAILURE,
            format!("invalid --theme value '{other}' (expected 'light' or 'dark')"),
        )),
    }
}

fn print_usage() {
    println!("FORGE Fluent 2 Gallery (Phase 14B)");
    println!("Usage: forge-fluent-gallery [OPTIONS]");
    println!();
    println!("Options:");
    println!(
        "  --smoke-test          Verify Phase 9C + Phase 14B NavigationView, 25k DataGrid, ComboBox, ContentDialog, InfoBar/ToastHost, Mica, UIA, and Direct2D rendering"
    );
    println!("  --theme <light|dark>  Override the initial Windows system theme");
    println!("  -h, --help            Display this help message");
}

fn require_rect(window: &FluentWindow<FluentGalleryApp>, key: &str) -> Result<forge_ui_core::Rect> {
    window
        .last_scene()
        .and_then(|scene| scene.rect_by_key(key))
        .ok_or_else(|| {
            ForgeError::new(
                ErrorCode::INTERNAL_INVARIANT,
                format!("expected widget rect for key '{key}' in built Fluent 2 scene"),
            )
        })
}

fn verify_initial_accessibility(window: &FluentWindow<FluentGalleryApp>) -> Result<usize> {
    window.accessibility().verify_tree_integrity()?;
    let report = window.accessibility().inspect();
    let required_roles = [
        AccessibleRole::Navigation,
        AccessibleRole::NavigationItem,
        AccessibleRole::Button,
        AccessibleRole::TextInput,
        AccessibleRole::ToggleSwitch,
        AccessibleRole::CheckBox,
        AccessibleRole::ProgressBar,
        AccessibleRole::ScrollArea,
        AccessibleRole::List,
        AccessibleRole::ListItem,
    ];
    if !report.valid {
        return Err(ForgeError::new(
            ErrorCode::INTERNAL_INVARIANT,
            format!("AccessibilityReport failed validation: {report:?}"),
        ));
    }
    for role in required_roles {
        if !report.has_role(role) {
            return Err(ForgeError::new(
                ErrorCode::INTERNAL_INVARIANT,
                format!("missing required AccessibleRole::{role:?} in AccessibilityTree"),
            ));
        }
    }
    Ok(report.node_count)
}

fn verify_textbox_and_clipboard(window: &mut FluentWindow<FluentGalleryApp>) -> Result<String> {
    let textbox_rect = require_rect(window, KEY_TEXT_BOX)?;
    let _ = window.simulate_pointer_click(textbox_rect.center())?;
    window.simulate_text("FORGE!")?;
    let _ = window.simulate_key(KeyEvent::Backspace)?;
    if window.app().text_input.text() != "FORGE" {
        return Err(ForgeError::new(
            ErrorCode::INTERNAL_INVARIANT,
            format!(
                "expected TextBox 'FORGE' after typing + Backspace, got '{}'",
                window.app().text_input.text()
            ),
        ));
    }
    let _ = window.simulate_key(KeyEvent::SelectAll)?;
    let _ = window.simulate_key(KeyEvent::Copy)?;
    let _ = window.simulate_key(KeyEvent::End(Modifiers::NONE))?;
    window.simulate_text(" ")?;
    let _ = window.simulate_key(KeyEvent::Paste)?;
    if window.app().text_input.text() != "FORGE FORGE" {
        return Err(ForgeError::new(
            ErrorCode::INTERNAL_INVARIANT,
            format!(
                "expected TextBox 'FORGE FORGE' after MockClipboard copy/paste, got '{}'",
                window.app().text_input.text()
            ),
        ));
    }
    Ok(window.app().text_input.text().to_owned())
}

fn verify_modal_and_increment(
    window: &mut FluentWindow<FluentGalleryApp>,
    counter_before: u32,
) -> Result<(f32, f32, f32)> {
    window.app_mut().scroll.set_offset(0.0);
    let _ = window.render_frame()?;
    let open_dlg_rect = require_rect(window, KEY_OPEN_DIALOG)?;
    let _ = window.simulate_pointer_click(open_dlg_rect.center())?;
    if !window.app().modal_open
        || !window
            .accessibility()
            .inspect()
            .has_role(AccessibleRole::Dialog)
    {
        return Err(ForgeError::new(
            ErrorCode::INTERNAL_INVARIANT,
            "ModalDialog did not open with AccessibleRole::Dialog",
        ));
    }
    let confirm_rect = require_rect(window, KEY_DIALOG_CONFIRM)?;
    let _ = window.simulate_pointer_click(confirm_rect.center())?;
    if window.app().modal_open || window.app().modal_confirmed_count != 1 {
        return Err(ForgeError::new(
            ErrorCode::INTERNAL_INVARIANT,
            "ModalDialog confirm action did not close dialog cleanly",
        ));
    }

    let inc_rect = require_rect(window, ACTION_INCREMENT)?;
    let click_events = window.simulate_pointer_click(inc_rect.center())?;
    let activated = click_events
        .iter()
        .any(|ev| matches!(ev, UiEvent::Activated(_)));
    if !activated || window.app().counter != counter_before + 1 {
        return Err(ForgeError::new(
            ErrorCode::INTERNAL_INVARIANT,
            format!(
                "expected Increment click to advance counter {} -> {}, got {} (activated={activated})",
                counter_before,
                counter_before + 1,
                window.app().counter
            ),
        ));
    }

    let _ = window.advance_animations(0.0)?;
    let p0 = window.animations().value_or(ANIM_PROGRESS, -1.0);
    let _ = window.advance_animations(100.0)?;
    let p100 = window.animations().value_or(ANIM_PROGRESS, -1.0);
    let active_after = window.advance_animations(300.0)?;
    let p300 = window.animations().value_or(ANIM_PROGRESS, -1.0);

    if p0.abs() > 0.001
        || !(p100 > p0 && p100 < p300)
        || (p300 - 0.10).abs() > 0.001
        || active_after != 0
    {
        return Err(ForgeError::new(
            ErrorCode::INTERNAL_INVARIANT,
            format!(
                "unexpected ProgressBar tween progression: t0={p0:.4}, t100={p100:.4}, t300={p300:.4}, active_after={active_after}"
            ),
        ));
    }
    Ok((p0, p100, p300))
}

struct VirtualListCheckReport {
    materialized_items: usize,
    uia_list_item_fragments: usize,
    selected_row_after_click: usize,
    selected_row_after_down: usize,
    selected_position_in_set: usize,
    selected_size_of_set: usize,
}

#[allow(clippy::too_many_lines)]
fn verify_virtualized_list_10k(
    window: &mut FluentWindow<FluentGalleryApp>,
) -> Result<VirtualListCheckReport> {
    let list_initial_rect = require_rect(window, KEY_LIST_VIEW)?;
    let target_outer_scroll = (list_initial_rect.y - 40.0).max(0.0);
    window.app_mut().scroll.set_offset(target_outer_scroll);
    window
        .app_mut()
        .list
        .set_scroll_offset(5_000.0 * VIRTUAL_ROW_HEIGHT);
    let _ = window.render_frame()?;

    let list_rect = require_rect(window, KEY_LIST_VIEW)?;
    let list_wheel_scrolled = window.simulate_wheel(list_rect.center(), 64.0)?;
    if !list_wheel_scrolled {
        return Err(ForgeError::new(
            ErrorCode::INTERNAL_INVARIANT,
            "mouse wheel over virtualized ListView did not scroll list",
        ));
    }

    let list_items = window
        .accessibility()
        .fragments_by_role(AccessibleRole::ListItem);
    let materialized_items = list_items.len();
    if materialized_items == 0 || materialized_items > 25 {
        return Err(ForgeError::new(
            ErrorCode::INTERNAL_INVARIANT,
            format!(
                "expected 1..=25 materialized ListItem UIA fragments out of {VIRTUAL_LIST_ROWS}, got {materialized_items}"
            ),
        ));
    }
    let uia_snap = window.accessibility().to_uia_snapshot();
    // Note: NavigationView items also map to UiaControlKind::ListItem in UiaSnapshot;
    // verify the accessibility tree's exact ListItem fragment count is bounded.
    let uia_list_item_fragments = uia_snap
        .fragments
        .iter()
        .filter(|f| f.kind == UiaControlKind::ListItem && f.size_of_set == Some(VIRTUAL_LIST_ROWS))
        .count();
    if uia_list_item_fragments != materialized_items {
        return Err(ForgeError::new(
            ErrorCode::INTERNAL_INVARIANT,
            format!(
                "UIA snapshot ListItem count ({uia_list_item_fragments}) diverged from AccessibilityTree ({materialized_items})"
            ),
        ));
    }

    let click_point = Point::new(list_rect.x + 60.0, list_rect.y + VIRTUAL_ROW_HEIGHT * 2.5);
    let _ = window.simulate_pointer_click(click_point)?;
    let selected_row_after_click = window.app().list.selected_index.ok_or_else(|| {
        ForgeError::new(
            ErrorCode::INTERNAL_INVARIANT,
            "clicking visible ListView row did not select a row",
        )
    })?;
    if selected_row_after_click < 5_000 {
        return Err(ForgeError::new(
            ErrorCode::INTERNAL_INVARIANT,
            format!("expected deep clicked row >= 5000, got {selected_row_after_click}"),
        ));
    }

    let _ = window.simulate_key(KeyEvent::Down(Modifiers::NONE))?;
    let selected_row_after_down = window.app().list.selected_index.ok_or_else(|| {
        ForgeError::new(
            ErrorCode::INTERNAL_INVARIANT,
            "keyboard Down on focused ListView cleared selection",
        )
    })?;
    if selected_row_after_down != selected_row_after_click + 1 {
        return Err(ForgeError::new(
            ErrorCode::INTERNAL_INVARIANT,
            format!(
                "expected Down key to advance selection {} -> {}, got {selected_row_after_down}",
                selected_row_after_click,
                selected_row_after_click + 1
            ),
        ));
    }

    window.accessibility().verify_tree_integrity()?;
    let selected_fragment = window
        .accessibility()
        .fragments_by_role(AccessibleRole::ListItem)
        .into_iter()
        .find(|node| node.selected == Some(true))
        .ok_or_else(|| {
            ForgeError::new(
                ErrorCode::INTERNAL_INVARIANT,
                "expected selected ListItem fragment in AccessibilityTree",
            )
        })?;
    let pos = selected_fragment.position_in_set.unwrap_or(0);
    let size = selected_fragment.size_of_set.unwrap_or(0);
    if pos != selected_row_after_down + 1 || size != VIRTUAL_LIST_ROWS {
        return Err(ForgeError::new(
            ErrorCode::INTERNAL_INVARIANT,
            format!(
                "expected position_in_set={} of size_of_set={VIRTUAL_LIST_ROWS}, got {pos} of {size}",
                selected_row_after_down + 1
            ),
        ));
    }

    Ok(VirtualListCheckReport {
        materialized_items,
        uia_list_item_fragments,
        selected_row_after_click,
        selected_row_after_down,
        selected_position_in_set: pos,
        selected_size_of_set: size,
    })
}

struct Phase14bCheckReport {
    datagrid_materialized_rows: usize,
    datagrid_sort_after_click: SortDirection,
    combo_selected: String,
    content_dialog_focus_trapped: bool,
    toast_expired_deterministically: bool,
    nav_back_restored: bool,
}

#[allow(clippy::too_many_lines)]
fn verify_phase_14b_advanced_controls(
    window: &mut FluentWindow<FluentGalleryApp>,
) -> Result<Phase14bCheckReport> {
    // 1. Navigate to DataGrid (25k) page via NavigationView item click.
    let nav_grid_rect = require_rect(window, &format!("{KEY_NAV}::item::1"))?;
    let _ = window.simulate_pointer_click(nav_grid_rect.center())?;
    if window.app().nav.selected_id() != Some("datagrid") {
        return Err(ForgeError::new(
            ErrorCode::INTERNAL_INVARIANT,
            "NavigationView click did not switch to 'datagrid' page",
        ));
    }

    // Deep-scroll 25,000-row DataGrid, verify O(visible) TableRow count (<= 25) & header sort.
    window
        .app_mut()
        .data_grid
        .set_scroll_y(12_500.0 * DATA_GRID_ROW_HEIGHT);
    let _ = window.render_frame()?;
    window.accessibility().verify_tree_integrity()?;
    let datagrid_materialized_rows = window
        .accessibility()
        .fragments_by_role(AccessibleRole::TableRow)
        .len();
    if datagrid_materialized_rows == 0 || datagrid_materialized_rows > 25 {
        return Err(ForgeError::new(
            ErrorCode::INTERNAL_INVARIANT,
            format!(
                "expected 1..=25 materialized DataGrid TableRow nodes out of {DATA_GRID_ROWS}, got {datagrid_materialized_rows}"
            ),
        ));
    }

    let hdr_pt = window
        .last_scene()
        .and_then(|s| s.data_grid_by_key(KEY_DATA_GRID))
        .and_then(|m| m.header_cell_rect(2))
        .map(forge_ui_core::Rect::center)
        .ok_or_else(|| {
            ForgeError::new(
                ErrorCode::INTERNAL_INVARIANT,
                "expected DataGrid column 2 header rect",
            )
        })?;
    let _ = window.simulate_pointer_click(hdr_pt)?;
    let datagrid_sort_after_click = window.app().data_grid.column_sort_direction(2);
    if datagrid_sort_after_click != SortDirection::Ascending {
        return Err(ForgeError::new(
            ErrorCode::INTERNAL_INVARIANT,
            format!(
                "expected Ascending sort after header click, got {datagrid_sort_after_click:?}"
            ),
        ));
    }

    // 2. Navigate to Overlays & Alerts page (item::2) -> verify ComboBox, ContentDialog focus trap, InfoBar/ToastHost.
    let nav_overlays_rect = require_rect(window, &format!("{KEY_NAV}::item::2"))?;
    let _ = window.simulate_pointer_click(nav_overlays_rect.center())?;
    window.accessibility().verify_tree_integrity()?;

    // Open ComboBox, type-ahead 'a' -> "Acrylic Translucent", Enter to commit.
    let combo_rect = require_rect(window, KEY_COMBO_BOX)?;
    let _ = window.simulate_pointer_click(combo_rect.center())?;
    let _ = window.simulate_key(KeyEvent::Char('a'))?;
    let _ = window.simulate_key(KeyEvent::Enter)?;
    let combo_selected = window.app().combo.selected_text().unwrap_or("").to_owned();
    if combo_selected != "Acrylic Translucent" {
        return Err(ForgeError::new(
            ErrorCode::INTERNAL_INVARIANT,
            format!("expected ComboBox 'Acrylic Translucent', got '{combo_selected}'"),
        ));
    }

    // Open ContentDialog -> advance fade+scale animation -> verify Tab focus trap never escapes.
    let open_cd_rect = require_rect(window, KEY_OPEN_CONTENT_DIALOG)?;
    let _ = window.simulate_pointer_click(open_cd_rect.center())?;
    let _ = window.advance_animations(200.0)?;
    let dialog_btn_ids = [
        window
            .last_scene()
            .and_then(|s| s.node_by_key(KEY_CONTENT_PRIMARY)),
        window
            .last_scene()
            .and_then(|s| s.node_by_key(KEY_CONTENT_SECONDARY)),
        window
            .last_scene()
            .and_then(|s| s.node_by_key(KEY_CONTENT_CLOSE)),
    ];
    let mut content_dialog_focus_trapped = true;
    for _ in 0..5 {
        let _ = window.simulate_key(KeyEvent::Tab)?;
        if !dialog_btn_ids.contains(&window.input_state().focused()) {
            content_dialog_focus_trapped = false;
        }
    }
    if !content_dialog_focus_trapped {
        return Err(ForgeError::new(
            ErrorCode::INTERNAL_INVARIANT,
            "ContentDialog Tab cycle escaped the modal focus trap",
        ));
    }
    let _ = window.simulate_key(KeyEvent::Escape)?;
    let _ = window.advance_animations(200.0)?;
    if window.app().content_dialog.is_visible() {
        return Err(ForgeError::new(
            ErrorCode::INTERNAL_INVARIANT,
            "ContentDialog did not dismiss and fade out after Escape",
        ));
    }

    // Push auto-dismiss toast (2000ms) -> verify UIA Alert -> advance 2100ms -> expires deterministically.
    let toast_btn_rect = require_rect(window, ACTION_PUSH_TOAST_INFO)?;
    let _ = window.simulate_pointer_click(toast_btn_rect.center())?;
    let alerts_live = window
        .accessibility()
        .fragments_by_role(AccessibleRole::Alert)
        .iter()
        .any(|n| n.name == "Snapshot Saved" && n.live_region == LiveRegion::Polite);
    if !alerts_live {
        return Err(ForgeError::new(
            ErrorCode::INTERNAL_INVARIANT,
            "ToastHost did not publish UIA Alert live-region node",
        ));
    }
    let _ = window.advance_animations(2100.0)?;
    let toast_expired_deterministically = window.app().toasts.is_empty();
    if !toast_expired_deterministically {
        return Err(ForgeError::new(
            ErrorCode::INTERNAL_INVARIANT,
            "ToastHost auto-dismiss toast did not expire after 2100ms",
        ));
    }

    // 3. Alt+Left pops NavigationView back stack (overlays -> datagrid -> controls).
    let _ = window.simulate_key(KeyEvent::Left(Modifiers::ALT))?;
    let _ = window.simulate_key(KeyEvent::Left(Modifiers::ALT))?;
    let nav_back_restored = window.app().nav.selected_id() == Some("controls");
    if !nav_back_restored {
        return Err(ForgeError::new(
            ErrorCode::INTERNAL_INVARIANT,
            "Alt+Left did not restore NavigationView back stack to 'controls'",
        ));
    }

    Ok(Phase14bCheckReport {
        datagrid_materialized_rows,
        datagrid_sort_after_click,
        combo_selected,
        content_dialog_focus_trapped,
        toast_expired_deterministically,
        nav_back_restored,
    })
}

struct Phase16cCheckReport {
    tab_count_after_ctrl_w: usize,
    tree_visible_rows: usize,
    menu_invoked: String,
    shortcut_saved: bool,
    tooltip_clamped_visible: bool,
}

#[allow(clippy::too_many_lines)]
fn verify_phase_16c_productivity_shell(
    window: &mut FluentWindow<FluentGalleryApp>,
) -> Result<Phase16cCheckReport> {
    // Switch to the Phase 16C Productivity page (item::4).
    let nav_prod_rect = require_rect(window, &format!("{KEY_NAV}::item::4"))?;
    let _ = window.simulate_pointer_click(nav_prod_rect.center())?;
    if window.app().nav.selected_id() != Some("productivity") {
        return Err(ForgeError::new(
            ErrorCode::INTERNAL_INVARIANT,
            "NavigationView click did not switch to 'productivity' page",
        ));
    }
    window.accessibility().verify_tree_integrity()?;
    let report = window.accessibility().inspect();
    for role in [
        AccessibleRole::Tab,
        AccessibleRole::TabItem,
        AccessibleRole::Tree,
        AccessibleRole::TreeItem,
        AccessibleRole::MenuBar,
        AccessibleRole::MenuItem,
        AccessibleRole::ProgressBar,
    ] {
        if !report.has_role(role) {
            return Err(ForgeError::new(
                ErrorCode::INTERNAL_INVARIANT,
                format!("Phase 16C productivity page missing UIA role {role:?}"),
            ));
        }
    }

    // ShortcutRegistry: Ctrl+Tab advances active tab to dirty "scene.rs", Ctrl+S clears dirty dot,
    // Ctrl+W closes active closable tab.
    let _ = window.simulate_key(KeyEvent::Shortcut(KeyChord::ctrl(KeyCode::Tab)))?;
    let _ = window.simulate_key(KeyEvent::Shortcut(KeyChord::ctrl(KeyCode::char('s'))))?;
    let shortcut_saved = window
        .app()
        .tabs
        .active_tab()
        .is_some_and(|t| t.id == "scene.rs" && !t.modified);
    if !shortcut_saved {
        return Err(ForgeError::new(
            ErrorCode::INTERNAL_INVARIANT,
            "Ctrl+Tab + Ctrl+S did not clear dirty-dot indicator on scene.rs tab",
        ));
    }
    let _ = window.simulate_key(KeyEvent::Shortcut(KeyChord::ctrl(KeyCode::char('w'))))?;
    let tab_count_after_ctrl_w = window.app().tabs.len();
    if tab_count_after_ctrl_w != 2 {
        return Err(ForgeError::new(
            ErrorCode::INTERNAL_INVARIANT,
            format!("expected 2 tabs after Ctrl+W, got {tab_count_after_ctrl_w}"),
        ));
    }

    // TreeView: expand desktop node and confirm visible_rows updates cleanly.
    let desktop_id = window
        .app()
        .tree
        .visible_rows()
        .get(1)
        .map(|r| r.id)
        .ok_or_else(|| {
            ForgeError::new(
                ErrorCode::INTERNAL_INVARIANT,
                "expected 'desktop' child row in TreeView",
            )
        })?;
    let _ = window.app_mut().tree.set_expanded(desktop_id, true);
    let _ = window.render_frame()?;
    window.accessibility().verify_tree_integrity()?;
    let tree_visible_rows = window.app().tree.visible_rows().len();
    if tree_visible_rows < 5 {
        return Err(ForgeError::new(
            ErrorCode::INTERNAL_INVARIANT,
            format!("expected >= 5 visible TreeView rows after expand, got {tree_visible_rows}"),
        ));
    }

    // MenuFlyout: open via button, Down skips separator+disabled -> Enter invokes "duplicate".
    let flyout_btn = require_rect(window, ACTION_OPEN_FLYOUT)?;
    let _ = window.simulate_pointer_click(flyout_btn.center())?;
    let _ = window.simulate_key(KeyEvent::Down(Modifiers::NONE))?;
    let _ = window.simulate_key(KeyEvent::Enter)?;
    let menu_invoked = window
        .app()
        .context_menu
        .last_invoked
        .clone()
        .unwrap_or_default();
    if menu_invoked != "duplicate" {
        return Err(ForgeError::new(
            ErrorCode::INTERNAL_INVARIANT,
            format!("expected MenuFlyout invoke 'duplicate', got '{menu_invoked}'"),
        ));
    }

    // Tooltip: trigger hover near target, advance deterministic clock 500ms -> visible & clamped.
    let target_rect = require_rect(window, KEY_TOOLTIP_TARGET)?;
    window.app_mut().tooltip.on_hover_enter(
        "Run workspace diagnostics (F5)",
        target_rect,
        Some(String::from(KEY_TOOLTIP_TARGET)),
    );
    let _ = window.advance_animations(500.0)?;
    window.accessibility().verify_tree_integrity()?;
    let tooltip_clamped_visible = window.app().tooltip.is_visible()
        && window
            .accessibility()
            .inspect()
            .has_role(AccessibleRole::Tooltip);
    if !tooltip_clamped_visible {
        return Err(ForgeError::new(
            ErrorCode::INTERNAL_INVARIANT,
            "Tooltip did not become visible with UIA Tooltip role after 500ms clock step",
        ));
    }
    window.app_mut().tooltip.on_hover_leave();
    let _ = window.advance_animations(250.0)?;

    // Navigate back to controls cleanly.
    let _ = window.simulate_key(KeyEvent::Left(Modifiers::ALT))?;

    Ok(Phase16cCheckReport {
        tab_count_after_ctrl_w,
        tree_visible_rows,
        menu_invoked,
        shortcut_saved,
        tooltip_clamped_visible,
    })
}

struct Phase22aCheckReport {
    page_selected: String,
    expander_toggled: bool,
    scale_synced: f64,
    undo_redo_ok: bool,
    uia_roles_ok: bool,
}

#[allow(clippy::too_many_lines)]
fn verify_phase_22a_settings_inspector(
    window: &mut FluentWindow<FluentGalleryApp>,
) -> Result<Phase22aCheckReport> {
    // Switch to the 6th page: Settings & Inspector (item::5).
    let nav_settings_rect = require_rect(window, &format!("{KEY_NAV}::item::5"))?;
    let _ = window.simulate_pointer_click(nav_settings_rect.center())?;
    let page_selected = window.app().nav.selected_id().unwrap_or("").to_owned();
    if page_selected != "settings" {
        return Err(ForgeError::new(
            ErrorCode::INTERNAL_INVARIANT,
            format!("expected NavigationView 'settings' page, got '{page_selected}'"),
        ));
    }
    window.accessibility().verify_tree_integrity()?;
    let report = window.accessibility().inspect();
    let required_roles = [
        AccessibleRole::Navigation,
        AccessibleRole::NavigationItem,
        AccessibleRole::Expander,
        AccessibleRole::Slider,
        AccessibleRole::SpinButton,
        AccessibleRole::Splitter,
        AccessibleRole::Status,
    ];
    let mut uia_roles_ok = report.valid;
    for role in required_roles {
        if !report.has_role(role) {
            uia_roles_ok = false;
        }
    }
    if !uia_roles_ok {
        return Err(ForgeError::new(
            ErrorCode::INTERNAL_INVARIANT,
            format!("Phase 22A Settings & Inspector page failed UIA role check: {report:?}"),
        ));
    }

    // Toggle Display & Visuals SettingsExpander via click.
    let exp_header_rect =
        require_rect(window, &format!("{KEY_SETTINGS_DISPLAY_EXPANDER}::header"))?;
    let _ = window.simulate_pointer_click(exp_header_rect.center())?;
    let expander_toggled = window
        .app()
        .settings_inspector
        .display_expander
        .is_expanded();
    if !expander_toggled {
        return Err(ForgeError::new(
            ErrorCode::INTERNAL_INVARIANT,
            "SettingsExpander header click did not expand Display & Visuals",
        ));
    }

    // Increment UI Scale via NumberBox '+' button and verify Slider stays synchronized.
    let inc_rect = require_rect(window, &format!("{KEY_SETTINGS_SCALE_NUMBER_BOX}::inc"))?;
    let _ = window.simulate_pointer_click(inc_rect.center())?;
    let scale_synced = window.app().settings_inspector.ui_scale_slider.value();
    let box_val = window.app().settings_inspector.ui_scale_box.value();
    if (scale_synced - 105.0).abs() > 1e-6 || (box_val - 105.0).abs() > 1e-6 {
        return Err(ForgeError::new(
            ErrorCode::INTERNAL_INVARIANT,
            format!(
                "expected synchronized UI Scale 105.0, got slider={scale_synced}, box={box_val}"
            ),
        ));
    }

    // Navigate BreadcrumbBar to 'Display' (index 1), then verify Ctrl+Z / Ctrl+Y round-trip.
    let crumb_rect = require_rect(window, &format!("{KEY_SETTINGS_BREADCRUMB}::item::1"))?;
    let _ = window.simulate_pointer_click(crumb_rect.center())?;
    if window.app().settings_inspector.breadcrumb.items().len() != 2 {
        return Err(ForgeError::new(
            ErrorCode::INTERNAL_INVARIANT,
            "BreadcrumbBar click did not navigate to 'Display'",
        ));
    }
    let _ = window.simulate_key(KeyEvent::Shortcut(KeyChord::ctrl(KeyCode::char('z'))))?;
    let restored_after_undo = window.app().settings_inspector.breadcrumb.items().len() == 3;
    let _ = window.simulate_key(KeyEvent::Shortcut(KeyChord::ctrl(KeyCode::char('y'))))?;
    let reapplied_after_redo = window.app().settings_inspector.breadcrumb.items().len() == 2;
    let undo_redo_ok = restored_after_undo && reapplied_after_redo;
    if !undo_redo_ok {
        return Err(ForgeError::new(
            ErrorCode::INTERNAL_INVARIANT,
            "Ctrl+Z / Ctrl+Y did not round-trip Settings & Inspector breadcrumb state",
        ));
    }
    window.accessibility().verify_tree_integrity()?;

    // Navigate back cleanly to controls.
    let _ = window.simulate_key(KeyEvent::Left(Modifiers::ALT))?;

    Ok(Phase22aCheckReport {
        page_selected,
        expander_toggled,
        scale_synced,
        undo_redo_ok,
        uia_roles_ok,
    })
}

struct Phase26bCheckReport {
    page_selected: String,
    date_selected: String,
    suggest_chosen: String,
    color_hex: String,
    color_wcag_aa: bool,
    charts_plotted_total: usize,
    all_themes_ok: bool,
    uia_roles_ok: bool,
}

#[allow(clippy::too_many_lines)]
fn verify_phase_26b_data_and_pickers(
    window: &mut FluentWindow<FluentGalleryApp>,
) -> Result<Phase26bCheckReport> {
    // Switch to the 7th page: Data & Pickers (item::6).
    let nav_pickers_rect = require_rect(window, &format!("{KEY_NAV}::item::6"))?;
    let _ = window.simulate_pointer_click(nav_pickers_rect.center())?;
    let page_selected = window.app().nav.selected_id().unwrap_or("").to_owned();
    if page_selected != "pickers" {
        return Err(ForgeError::new(
            ErrorCode::INTERNAL_INVARIANT,
            format!("expected NavigationView 'pickers' page, got '{page_selected}'"),
        ));
    }

    window.accessibility().verify_tree_integrity()?;
    let report = window.accessibility().inspect();
    let required_roles = [
        AccessibleRole::Navigation,
        AccessibleRole::NavigationItem,
        AccessibleRole::ComboBox,
        AccessibleRole::Group,
        AccessibleRole::Slider,
        AccessibleRole::Status,
        AccessibleRole::TextInput,
        AccessibleRole::Button,
    ];
    let mut uia_roles_ok = report.valid;
    for role in required_roles {
        if !report.has_role(role) {
            uia_roles_ok = false;
        }
    }
    if !uia_roles_ok {
        return Err(ForgeError::new(
            ErrorCode::INTERNAL_INVARIANT,
            format!("Phase 26B Data & Pickers page failed UIA role check: {report:?}"),
        ));
    }

    // 1. CalendarDatePicker: open popup via click, confirm 42 calendar day cells, select 2026-05-20.
    let picker_rect = require_rect(window, KEY_DATE_PICKER)?;
    let _ = window.simulate_pointer_click(picker_rect.center())?;
    let cell_count = window
        .last_scene()
        .and_then(|s| s.date_picker_by_key(KEY_DATE_PICKER))
        .map_or(0, |m| m.day_cell_rects.len());
    if !window.app().date_picker.is_open() || cell_count != 42 {
        return Err(ForgeError::new(
            ErrorCode::INTERNAL_INVARIANT,
            format!(
                "CalendarDatePicker did not open with 42 day cells (open={}, cells={cell_count})",
                window.app().date_picker.is_open()
            ),
        ));
    }
    let day_20_rect = require_rect(window, &format!("{KEY_DATE_PICKER}::day::2026-05-20"))?;
    let _ = window.simulate_pointer_click(day_20_rect.center())?;
    let date_selected = window.app().date_picker.display_value();
    if date_selected != "2026-05-20" || window.app().date_picker.is_open() {
        return Err(ForgeError::new(
            ErrorCode::INTERNAL_INVARIANT,
            format!(
                "CalendarDatePicker did not commit '2026-05-20' cleanly (got '{date_selected}', open={})",
                window.app().date_picker.is_open()
            ),
        ));
    }

    // 2. AutoSuggestBox: click input, type "chart", verify suggestion popup, select DataChart.
    let suggest_rect = require_rect(window, KEY_AUTO_SUGGEST)?;
    let _ = window.simulate_pointer_click(suggest_rect.center())?;
    window.simulate_text("chart")?;
    let visible_count = window
        .last_scene()
        .and_then(|s| s.auto_suggest_box_by_key(KEY_AUTO_SUGGEST))
        .map_or(0, |m| m.visible_count);
    if visible_count == 0 || !window.app().auto_suggest.popup_open {
        return Err(ForgeError::new(
            ErrorCode::INTERNAL_INVARIANT,
            format!(
                "AutoSuggestBox did not open ranked suggestions for 'chart' (visible={visible_count})"
            ),
        ));
    }
    let first_suggestion_rect =
        require_rect(window, &format!("{KEY_AUTO_SUGGEST}::suggestion::0"))?;
    let _ = window.simulate_pointer_click(first_suggestion_rect.center())?;
    let suggest_chosen = window
        .app()
        .auto_suggest
        .last_submitted
        .clone()
        .unwrap_or_default();
    if suggest_chosen != "DataChart" {
        return Err(ForgeError::new(
            ErrorCode::INTERNAL_INVARIANT,
            format!("expected AutoSuggestBox selection 'DataChart', got '{suggest_chosen}'"),
        ));
    }

    // 3. ColorPicker: click swatch #2 (Success Green #0F7B0F) and verify WCAG AA compliance.
    let swatch_rect = require_rect(window, &format!("{KEY_COLOR_PICKER}::swatch::2"))?;
    let _ = window.simulate_pointer_click(swatch_rect.center())?;
    let color_hex = window.app().color_picker.hex_input().to_owned();
    let color_wcag_aa = window.app().color_picker.contrast_report().aa_normal;
    if window.app().color_picker.rgb() != RgbColor::rgb(15, 123, 15) || !color_wcag_aa {
        return Err(ForgeError::new(
            ErrorCode::INTERNAL_INVARIANT,
            format!("ColorPicker swatch #2 selection failed: hex={color_hex}, aa={color_wcag_aa}"),
        ));
    }

    // 4. DataChart: verify Line, Bar, and Sparkline charts all emitted plotted points & commands.
    let mut charts_plotted_total = 0_usize;
    for key in [KEY_CHART_LINE, KEY_CHART_BAR, KEY_CHART_SPARKLINE] {
        let count = window
            .last_scene()
            .and_then(|s| s.data_chart_by_key(key))
            .map_or(0, |m| m.layout.plotted_points.len());
        if count == 0 {
            return Err(ForgeError::new(
                ErrorCode::INTERNAL_INVARIANT,
                format!("DataChart '{key}' emitted zero plotted points"),
            ));
        }
        charts_plotted_total += count;
    }

    // 5. Verify clean Light, Dark, and High-Contrast rendering of the 7th page.
    let env = *window.environment();
    let dpi = window.window_dpi()?;
    let backdrop = window.backdrop_status();
    let animations = AnimationTimeline::new();
    let input = InputState::new();
    let viewport = Size::new(1120.0, 760.0);
    let mut all_themes_ok = true;
    for theme in [
        FluentTheme::light(),
        FluentTheme::dark(),
        FluentTheme::high_contrast(),
    ] {
        let ctx = ViewContext {
            environment: &env,
            theme: &theme,
            dpi,
            viewport,
            frames_rendered: 1,
            accessibility_node_count: 0,
            backdrop,
            animations: &animations,
        };
        let widget = window.app().view(&ctx);
        let scene = build_scene(&widget, viewport, &theme, &input, &EstimatedTextMeasurer);
        scene.accessibility.verify_tree_integrity()?;
        if scene.commands.len() <= 20
            || scene.date_picker_by_key(KEY_DATE_PICKER).is_none()
            || scene.auto_suggest_box_by_key(KEY_AUTO_SUGGEST).is_none()
            || scene.color_picker_by_key(KEY_COLOR_PICKER).is_none()
            || scene.data_chart_by_key(KEY_CHART_LINE).is_none()
            || scene.data_chart_by_key(KEY_CHART_BAR).is_none()
            || scene.data_chart_by_key(KEY_CHART_SPARKLINE).is_none()
        {
            all_themes_ok = false;
        }
    }
    if !all_themes_ok {
        return Err(ForgeError::new(
            ErrorCode::INTERNAL_INVARIANT,
            "Phase 26B Data & Pickers page failed Light/Dark/High-Contrast scene check",
        ));
    }

    window.accessibility().verify_tree_integrity()?;

    // Navigate back cleanly to controls.
    let _ = window.simulate_key(KeyEvent::Left(Modifiers::ALT))?;

    Ok(Phase26bCheckReport {
        page_selected,
        date_selected,
        suggest_chosen,
        color_hex,
        color_wcag_aa,
        charts_plotted_total,
        all_themes_ok,
        uia_roles_ok,
    })
}

#[allow(clippy::struct_excessive_bools)]
struct Phase32aCheckReport {
    page_selected: String,
    editor_replace_undo_ok: bool,
    toast_pinned_survived: bool,
    palette_executed: String,
    all_themes_ok: bool,
    uia_roles_ok: bool,
}

#[allow(clippy::too_many_lines)]
fn verify_phase_32a_workspace_shell(
    window: &mut FluentWindow<FluentGalleryApp>,
) -> Result<Phase32aCheckReport> {
    // Switch to the 8th page: Workspace & Editor (item::7).
    let nav_ws_rect = require_rect(window, &format!("{KEY_NAV}::item::7"))?;
    let _ = window.simulate_pointer_click(nav_ws_rect.center())?;
    let page_selected = window.app().nav.selected_id().unwrap_or("").to_owned();
    if page_selected != "workspace" {
        return Err(ForgeError::new(
            ErrorCode::INTERNAL_INVARIANT,
            format!("expected NavigationView 'workspace' page, got '{page_selected}'"),
        ));
    }
    window.accessibility().verify_tree_integrity()?;

    // 1. CodeEditor language switcher + Find & Replace + Undo/Redo round-trip.
    let csharp_btn = require_rect(window, ACTION_WS_LANG_CSHARP)?;
    let _ = window.simulate_pointer_click(csharp_btn.center())?;
    if window.app().code_editor.language != SyntaxLanguage::CSharp {
        return Err(ForgeError::new(
            ErrorCode::INTERNAL_INVARIANT,
            "CodeEditor did not switch to C# syntax language",
        ));
    }
    let rust_btn = require_rect(window, ACTION_WS_LANG_RUST)?;
    let _ = window.simulate_pointer_click(rust_btn.center())?;
    if window.app().code_editor.language != SyntaxLanguage::Rust {
        return Err(ForgeError::new(
            ErrorCode::INTERNAL_INVARIANT,
            "CodeEditor did not switch back to Rust syntax language",
        ));
    }

    let replace_btn = require_rect(window, ACTION_WS_REPLACE_ALL)?;
    let _ = window.simulate_pointer_click(replace_btn.center())?;
    let replaced_text = window.app().code_editor.text();
    let undo_btn = require_rect(window, ACTION_WS_UNDO)?;
    let _ = window.simulate_pointer_click(undo_btn.center())?;
    let undone_text = window.app().code_editor.text();
    let redo_btn = require_rect(window, ACTION_WS_REDO)?;
    let _ = window.simulate_pointer_click(redo_btn.center())?;
    let redone_text = window.app().code_editor.text();
    let editor_replace_undo_ok = window.app().ws_last_replaced == 2
        && replaced_text.contains("metric")
        && undone_text.contains("value")
        && redone_text.contains("metric");
    if !editor_replace_undo_ok {
        return Err(ForgeError::new(
            ErrorCode::INTERNAL_INVARIANT,
            format!(
                "CodeEditor Find/Replace + Undo/Redo failed (replaced={})",
                window.app().ws_last_replaced
            ),
        ));
    }

    // 2. ToastHost: push timed toast + pinned toast -> advance 2200ms -> timed expires, pinned survives.
    let timed_btn = require_rect(window, ACTION_WS_TOAST_TIMED)?;
    let _ = window.simulate_pointer_click(timed_btn.center())?;
    let pinned_btn = require_rect(window, ACTION_WS_TOAST_PINNED)?;
    let _ = window.simulate_pointer_click(pinned_btn.center())?;
    let _ = window.advance_animations(2_200.0)?;
    let toast_pinned_survived = window.app().ws_toasts.len() == 1
        && window.app().ws_toasts.items()[0].pinned
        && window
            .accessibility()
            .inspect()
            .has_role(AccessibleRole::LiveRegion)
        && window
            .accessibility()
            .inspect()
            .has_role(AccessibleRole::Alert);
    if !toast_pinned_survived {
        return Err(ForgeError::new(
            ErrorCode::INTERNAL_INVARIANT,
            format!(
                "ToastHost pinned persistence or UIA LiveRegion check failed (len={})",
                window.app().ws_toasts.len()
            ),
        ));
    }

    // 3. CommandPalette: open via Ctrl+K, verify Dialog/SearchBox/ListItem UIA roles, type "json", Enter -> ws.lang.json.
    let _ = window.simulate_key(KeyEvent::Shortcut(KeyChord::ctrl(KeyCode::char('k'))))?;
    if !window.app().command_palette.is_open() {
        return Err(ForgeError::new(
            ErrorCode::INTERNAL_INVARIANT,
            "Ctrl+K did not open CommandPalette overlay",
        ));
    }
    window.accessibility().verify_tree_integrity()?;
    let open_report = window.accessibility().inspect();
    let uia_roles_ok = open_report.valid
        && open_report.has_role(AccessibleRole::Dialog)
        && open_report.has_role(AccessibleRole::SearchBox)
        && open_report.has_role(AccessibleRole::ListItem)
        && open_report.has_role(AccessibleRole::LiveRegion)
        && open_report.has_role(AccessibleRole::Alert)
        && open_report.has_role(AccessibleRole::CodeEditor);
    if !uia_roles_ok {
        return Err(ForgeError::new(
            ErrorCode::INTERNAL_INVARIANT,
            format!("Phase 32A Workspace page failed UIA role check: {open_report:?}"),
        ));
    }

    window.simulate_text("json")?;
    let _ = window.simulate_key(KeyEvent::Enter)?;
    let palette_executed = window
        .app()
        .command_palette
        .last_executed
        .clone()
        .unwrap_or_default();
    if palette_executed != "ws.lang.json"
        || window.app().command_palette.is_open()
        || window.app().code_editor.language != SyntaxLanguage::Json
    {
        return Err(ForgeError::new(
            ErrorCode::INTERNAL_INVARIANT,
            format!(
                "CommandPalette execution failed (executed='{palette_executed}', open={}, lang={:?})",
                window.app().command_palette.is_open(),
                window.app().code_editor.language
            ),
        ));
    }

    // Dismiss pinned toast cleanly before theme sweep.
    let dismiss_all_btn = require_rect(window, ACTION_WS_TOAST_DISMISS_ALL)?;
    let _ = window.simulate_pointer_click(dismiss_all_btn.center())?;

    // 4. Verify Light, Dark, and High-Contrast rendering of the 8th page.
    let env = *window.environment();
    let dpi = window.window_dpi()?;
    let backdrop = window.backdrop_status();
    let animations = AnimationTimeline::new();
    let input = InputState::new();
    let viewport = Size::new(1120.0, 760.0);
    let mut all_themes_ok = true;
    for theme in [
        FluentTheme::light(),
        FluentTheme::dark(),
        FluentTheme::high_contrast(),
    ] {
        let ctx = ViewContext {
            environment: &env,
            theme: &theme,
            dpi,
            viewport,
            frames_rendered: 1,
            accessibility_node_count: 0,
            backdrop,
            animations: &animations,
        };
        let widget = window.app().view(&ctx);
        let scene = build_scene(&widget, viewport, &theme, &input, &EstimatedTextMeasurer);
        scene.accessibility.verify_tree_integrity()?;
        if scene.commands.len() <= 20 || scene.code_editor_by_key(KEY_WS_EDITOR).is_none() {
            all_themes_ok = false;
        }
    }
    if !all_themes_ok {
        return Err(ForgeError::new(
            ErrorCode::INTERNAL_INVARIANT,
            "Phase 32A Workspace & Editor page failed Light/Dark/High-Contrast scene check",
        ));
    }

    window.accessibility().verify_tree_integrity()?;

    // Navigate back cleanly to controls.
    let _ = window.simulate_key(KeyEvent::Left(Modifiers::ALT))?;

    Ok(Phase32aCheckReport {
        page_selected,
        editor_replace_undo_ok,
        toast_pinned_survived,
        palette_executed,
        all_themes_ok,
        uia_roles_ok,
    })
}

#[allow(clippy::struct_excessive_bools)]
struct Phase34aCheckReport {
    dock_panes_after_split: usize,
    dock_json_roundtrip_ok: bool,
    diff_mode_toggled: String,
    status_bar_summary_ok: bool,
    ctx_menu_clamped_ok: bool,
    ctx_menu_submenu_invoked: String,
    all_themes_ok: bool,
    uia_roles_ok: bool,
}

#[allow(clippy::too_many_lines)]
fn verify_phase_34a_ide_shell(
    window: &mut FluentWindow<FluentGalleryApp>,
) -> Result<Phase34aCheckReport> {
    // Switch to the 8th page: Workspace & Editor (item::7).
    let nav_ws_rect = require_rect(window, &format!("{KEY_NAV}::item::7"))?;
    let _ = window.simulate_pointer_click(nav_ws_rect.center())?;
    window.app_mut().scroll.set_offset(0.0);
    let _ = window.render_frame()?;

    // 1. Click StatusBar 'diff_stats' segment to reveal DiffViewer & 'mode' to switch to Unified.
    let sb_diff_rect = require_rect(window, &format!("{KEY_WS_STATUS_BAR}::item::diff_stats"))?;
    let _ = window.simulate_pointer_click(sb_diff_rect.center())?;
    let sb_mode_rect = require_rect(window, &format!("{KEY_WS_STATUS_BAR}::item::mode"))?;
    let _ = window.simulate_pointer_click(sb_mode_rect.center())?;
    let diff_mode_toggled = window.app().ws_diff.mode.display_name().to_owned();
    let status_bar_summary_ok = window.app().ws_show_diff
        && window.app().ws_diff.mode == DiffViewMode::Unified
        && window
            .last_scene()
            .and_then(|s| s.status_bar_by_key(KEY_WS_STATUS_BAR))
            .is_some_and(|m| m.summary.contains("Unified") && m.summary.contains("Diff:"));
    if !status_bar_summary_ok {
        return Err(ForgeError::new(
            ErrorCode::INTERNAL_INVARIANT,
            "Phase 34A StatusBar click or DiffViewer toggle failed",
        ));
    }

    // 2. Right-click near bottom-right corner -> verify viewport-clamped ContextMenu + nested submenu.
    let vp = window.dip_size();
    window.app_mut().last_viewport_width = vp.width;
    window.app_mut().last_viewport_height = vp.height;
    let _ = window.simulate_pointer_event(PointerEvent::SecondaryDown(Point::new(
        vp.width - 8.0,
        vp.height - 8.0,
    )))?;
    let popup = window.app().ws_context_menu.popup_rect;
    let ctx_menu_clamped_ok = window.app().ws_context_menu.is_open()
        && popup.x >= 0.0
        && popup.y >= 0.0
        && popup.right() <= vp.width + 0.5
        && popup.bottom() <= vp.height + 0.5;
    if !ctx_menu_clamped_ok {
        return Err(ForgeError::new(
            ErrorCode::INTERNAL_INVARIANT,
            format!("ContextMenu clipped viewport {vp:?}: {popup:?}"),
        ));
    }

    // Verify UIA roles while DockLayout, DiffViewer, StatusBar, and ContextMenu are all live.
    window.accessibility().verify_tree_integrity()?;
    let report = window.accessibility().inspect();
    let uia_roles_ok = report.valid
        && report.has_role(AccessibleRole::Tab)
        && report.has_role(AccessibleRole::TabItem)
        && report.has_role(AccessibleRole::Splitter)
        && report.has_role(AccessibleRole::Status)
        && report.has_role(AccessibleRole::Menu)
        && report.has_role(AccessibleRole::MenuItem);
    if !uia_roles_ok {
        return Err(ForgeError::new(
            ErrorCode::INTERNAL_INVARIANT,
            format!("Phase 34A IDE shell failed UIA role check: {report:?}"),
        ));
    }

    // Navigate ContextMenu: Down (skips separator + disabled -> Dock Layout submenu), Right (opens submenu), Enter -> ws.ctx.split_h.
    let _ = window.simulate_key(KeyEvent::Down(Modifiers::NONE))?;
    let _ = window.simulate_key(KeyEvent::Right(Modifiers::NONE))?;
    let _ = window.simulate_key(KeyEvent::Enter)?;
    let ctx_menu_submenu_invoked = window
        .app()
        .ws_context_menu
        .last_invoked
        .clone()
        .unwrap_or_default();
    let dock_panes_after_split = window.app().ws_dock.pane_count();
    let json = window.app().ws_dock.to_json();
    let dock_json_roundtrip_ok = DockLayout::from_json(&json).as_ref() == Ok(&window.app().ws_dock);
    if ctx_menu_submenu_invoked != "ws.ctx.split_h"
        || dock_panes_after_split != 3
        || !dock_json_roundtrip_ok
    {
        return Err(ForgeError::new(
            ErrorCode::INTERNAL_INVARIANT,
            format!(
                "Phase 34A ContextMenu/DockLayout check failed (invoked='{ctx_menu_submenu_invoked}', panes={dock_panes_after_split}, json_ok={dock_json_roundtrip_ok})"
            ),
        ));
    }

    // 3. Verify Light, Dark, and High-Contrast rendering with all Phase 34A controls active.
    let env = *window.environment();
    let dpi = window.window_dpi()?;
    let backdrop = window.backdrop_status();
    let animations = AnimationTimeline::new();
    let input = InputState::new();
    let test_vp = Size::new(1024.0, 768.0);
    let mut all_themes_ok = true;
    for theme in [
        FluentTheme::light(),
        FluentTheme::dark(),
        FluentTheme::high_contrast(),
    ] {
        let ctx = ViewContext {
            environment: &env,
            theme: &theme,
            dpi,
            viewport: test_vp,
            frames_rendered: 1,
            accessibility_node_count: 0,
            backdrop,
            animations: &animations,
        };
        let widget = window.app().view(&ctx);
        let scene = build_scene(&widget, test_vp, &theme, &input, &EstimatedTextMeasurer);
        scene.accessibility.verify_tree_integrity()?;
        if scene.dock_layout_by_key(KEY_WS_DOCK_LAYOUT).is_none()
            || scene.diff_viewer_by_key(KEY_WS_DIFF_VIEWER).is_none()
            || scene.status_bar_by_key(KEY_WS_STATUS_BAR).is_none()
        {
            all_themes_ok = false;
        }
    }
    if !all_themes_ok {
        return Err(ForgeError::new(
            ErrorCode::INTERNAL_INVARIANT,
            "Phase 34A IDE shell failed Light/Dark/High-Contrast scene check",
        ));
    }

    // Navigate back cleanly to controls.
    let _ = window.simulate_key(KeyEvent::Left(Modifiers::ALT))?;

    Ok(Phase34aCheckReport {
        dock_panes_after_split,
        dock_json_roundtrip_ok,
        diff_mode_toggled,
        status_bar_summary_ok,
        ctx_menu_clamped_ok,
        ctx_menu_submenu_invoked,
        all_themes_ok,
        uia_roles_ok,
    })
}

fn verify_toggle_and_thumb_animation(
    window: &mut FluentWindow<FluentGalleryApp>,
    initial_theme: ThemeMode,
) -> Result<(ThemeMode, f32, f32, f32)> {
    let toggle_rect = require_rect(window, KEY_THEME_TOGGLE)?;
    let _ = window.simulate_pointer_click(toggle_rect.center())?;
    let theme_after = window.theme().mode;
    if theme_after == initial_theme {
        return Err(ForgeError::new(
            ErrorCode::INTERNAL_INVARIANT,
            "ToggleSwitch click did not switch theme Light/Dark polarity",
        ));
    }
    let _ = window.advance_animations(0.0)?;
    let thumb_t0 = window.animations().value_or(ANIM_THEME_THUMB, -1.0);
    let _ = window.advance_animations(100.0)?;
    let thumb_t100 = window.animations().value_or(ANIM_THEME_THUMB, -1.0);
    let thumb_active_after = window.advance_animations(300.0)?;
    let thumb_t300 = window.animations().value_or(ANIM_THEME_THUMB, -1.0);
    if (thumb_t0 - 1.0).abs() > 0.001
        || !(thumb_t100 < thumb_t0 && thumb_t100 > thumb_t300)
        || thumb_t300.abs() > 0.001
        || thumb_active_after != 0
    {
        return Err(ForgeError::new(
            ErrorCode::INTERNAL_INVARIANT,
            format!(
                "unexpected ToggleSwitch thumb tween: t0={thumb_t0:.4}, t100={thumb_t100:.4}, t300={thumb_t300:.4}, active={thumb_active_after}"
            ),
        ));
    }
    Ok((theme_after, thumb_t0, thumb_t100, thumb_t300))
}

struct SmokeReport<'a> {
    window: &'a FluentWindow<FluentGalleryApp>,
    backdrop: forge_windows::BackdropStatus,
    initial_frame: forge_windows::FrameStats,
    final_frame: forge_windows::FrameStats,
    resized: forge_windows::WindowSize,
    dpi: forge_windows::DpiInfo,
    a11y_nodes: usize,
    checked_announcements: usize,
    final_text: &'a str,
    initial_theme: ThemeMode,
    theme_after: ThemeMode,
    thumb_steps: (f32, f32, f32),
    prog_steps: (f32, f32, f32),
    scroll_offset_after: f32,
    counter_before: u32,
    list_report: &'a VirtualListCheckReport,
    p14b_report: &'a Phase14bCheckReport,
    p16c_report: &'a Phase16cCheckReport,
    p22a_report: &'a Phase22aCheckReport,
    p26b_report: &'a Phase26bCheckReport,
    p32a_report: &'a Phase32aCheckReport,
    p34a_report: &'a Phase34aCheckReport,
}

#[allow(clippy::too_many_lines)]
fn print_smoke_report(r: &SmokeReport<'_>) {
    let env = *r.window.environment();
    let (thumb_t0, thumb_t100, thumb_t300) = r.thumb_steps;
    let (prog_t0, prog_t100, prog_t300) = r.prog_steps;

    println!("FORGE Phase 9C Fluent Gallery Smoke Test: PASS");
    println!("FORGE Phase 14B Advanced Fluent Controls Smoke Test: PASS");
    println!("FORGE Phase 16C Productivity Shell Smoke Test: PASS");
    println!("FORGE Phase 22A Settings & Inspector Smoke Test: PASS");
    println!("FORGE Phase 26B Data & Pickers Smoke Test: PASS");
    println!("FORGE Phase 32A Workspace & Editor Smoke Test: PASS");
    println!("FORGE Phase 34A Fluent 2 IDE Shell Smoke Test: PASS");
    println!("os_version={}", env.version());
    println!("windows_11={}", env.is_windows_11());
    println!("window_dpi={}", r.dpi.dpi());
    println!("dark_titlebar_applied={}", r.window.dark_titlebar_applied());
    println!(
        "rounded_corners_applied={}",
        r.window.rounded_corners_applied()
    );
    println!("backdrop_requested={}", r.backdrop.requested);
    println!("backdrop_applied={}", r.backdrop.applied);
    println!("backdrop_fallback_solid={}", r.backdrop.fallback_solid);
    println!(
        "initial_frame={}x{} ({:.1}x{:.1} DIP)",
        r.initial_frame.pixel_width,
        r.initial_frame.pixel_height,
        r.initial_frame.dip_width,
        r.initial_frame.dip_height
    );
    println!("accessibility_nodes={}", r.a11y_nodes);
    println!("verify_tree_integrity=ok");
    println!("checked_announcements={}", r.checked_announcements);
    println!("textbox_final={}", r.final_text);
    println!("theme_before={}", r.initial_theme);
    println!("theme_after={}", r.theme_after);
    println!("anim_toggle_thumb=t0:{thumb_t0:.3},t100:{thumb_t100:.3},t300:{thumb_t300:.3}");
    println!("anim_progress=t0:{prog_t0:.3},t100:{prog_t100:.3},t300:{prog_t300:.3}");
    println!("checkbox_after={}", r.window.app().show_banner);
    println!("scroll_offset_after={:.1}", r.scroll_offset_after);
    println!(
        "modal_confirmed_count={}",
        r.window.app().modal_confirmed_count
    );
    println!("counter_before={}", r.counter_before);
    println!("counter_after={}", r.window.app().counter);
    println!("progress_after={:.2}", r.window.app().progress());
    println!("listview_total_rows={VIRTUAL_LIST_ROWS}");
    println!(
        "listview_materialized_items={}",
        r.list_report.materialized_items
    );
    println!(
        "listview_uia_fragments={}",
        r.list_report.uia_list_item_fragments
    );
    println!(
        "listview_selected_click={}",
        r.list_report.selected_row_after_click
    );
    println!(
        "listview_selected_down={}",
        r.list_report.selected_row_after_down
    );
    println!(
        "listview_set_position={}/{}",
        r.list_report.selected_position_in_set, r.list_report.selected_size_of_set
    );
    println!("datagrid_total_rows={DATA_GRID_ROWS}");
    println!(
        "datagrid_materialized_rows={}",
        r.p14b_report.datagrid_materialized_rows
    );
    println!(
        "datagrid_sort_after_click={}",
        r.p14b_report.datagrid_sort_after_click.as_str()
    );
    println!("combobox_selected={}", r.p14b_report.combo_selected);
    println!(
        "content_dialog_focus_trapped={}",
        r.p14b_report.content_dialog_focus_trapped
    );
    println!(
        "toast_auto_dismiss_expired={}",
        r.p14b_report.toast_expired_deterministically
    );
    println!("nav_back_restored={}", r.p14b_report.nav_back_restored);
    println!(
        "p16c_tabs_after_ctrl_w={}",
        r.p16c_report.tab_count_after_ctrl_w
    );
    println!("p16c_tree_visible_rows={}", r.p16c_report.tree_visible_rows);
    println!("p16c_menu_invoked={}", r.p16c_report.menu_invoked);
    println!("p16c_shortcut_saved={}", r.p16c_report.shortcut_saved);
    println!(
        "p16c_tooltip_clamped_visible={}",
        r.p16c_report.tooltip_clamped_visible
    );
    println!("p22a_page_selected={}", r.p22a_report.page_selected);
    println!("p22a_expander_toggled={}", r.p22a_report.expander_toggled);
    println!("p22a_scale_synced={:.0}", r.p22a_report.scale_synced);
    println!("p22a_undo_redo_ok={}", r.p22a_report.undo_redo_ok);
    println!("p22a_uia_roles_ok={}", r.p22a_report.uia_roles_ok);
    print_phase_26b_smoke_lines(r.p26b_report);
    print_phase_32a_smoke_lines(r.p32a_report);
    print_phase_34a_smoke_lines(r.p34a_report);
    println!("resized_client={}x{}", r.resized.width, r.resized.height);
    println!("frames_rendered={}", r.final_frame.frames_rendered);
}

fn print_phase_26b_smoke_lines(report: &Phase26bCheckReport) {
    println!("p26b_page_selected={}", report.page_selected);
    println!("p26b_date_selected={}", report.date_selected);
    println!("p26b_suggest_chosen={}", report.suggest_chosen);
    println!("p26b_color_hex={}", report.color_hex);
    println!("p26b_color_wcag_aa={}", report.color_wcag_aa);
    println!("p26b_charts_plotted_total={}", report.charts_plotted_total);
    println!("p26b_all_themes_ok={}", report.all_themes_ok);
    println!("p26b_uia_roles_ok={}", report.uia_roles_ok);
}

fn print_phase_32a_smoke_lines(report: &Phase32aCheckReport) {
    println!("p32a_page_selected={}", report.page_selected);
    println!(
        "p32a_editor_replace_undo_ok={}",
        report.editor_replace_undo_ok
    );
    println!(
        "p32a_toast_pinned_survived={}",
        report.toast_pinned_survived
    );
    println!("p32a_palette_executed={}", report.palette_executed);
    println!("p32a_all_themes_ok={}", report.all_themes_ok);
    println!("p32a_uia_roles_ok={}", report.uia_roles_ok);
}

fn print_phase_34a_smoke_lines(report: &Phase34aCheckReport) {
    println!(
        "p34a_dock_panes_after_split={}",
        report.dock_panes_after_split
    );
    println!(
        "p34a_dock_json_roundtrip_ok={}",
        report.dock_json_roundtrip_ok
    );
    println!("p34a_diff_mode_toggled={}", report.diff_mode_toggled);
    println!(
        "p34a_status_bar_summary_ok={}",
        report.status_bar_summary_ok
    );
    println!("p34a_ctx_menu_clamped_ok={}", report.ctx_menu_clamped_ok);
    println!(
        "p34a_ctx_menu_submenu_invoked={}",
        report.ctx_menu_submenu_invoked
    );
    println!("p34a_all_themes_ok={}", report.all_themes_ok);
    println!("p34a_uia_roles_ok={}", report.uia_roles_ok);
}

fn run_smoke_test(mut window: FluentWindow<FluentGalleryApp>) -> Result<()> {
    let initial_theme = window.theme().mode;
    let counter_before = window.app().counter;
    let initial_frame = window.render_frame()?;

    let backdrop = window.backdrop_status();
    if backdrop.requested != BackdropMaterial::Mica || backdrop.applied == backdrop.fallback_solid {
        return Err(ForgeError::new(
            ErrorCode::INTERNAL_INVARIANT,
            format!("unexpected Mica backdrop status: {backdrop:?}"),
        ));
    }

    let a11y_nodes = verify_initial_accessibility(&window)?;
    let final_text = verify_textbox_and_clipboard(&mut window)?;
    let (theme_after, thumb_t0, thumb_t100, thumb_t300) =
        verify_toggle_and_thumb_animation(&mut window, initial_theme)?;

    let check_rect = require_rect(&window, KEY_BANNER_CHECK)?;
    let _ = window.simulate_pointer_click(check_rect.center())?;
    if !window.app().show_banner {
        return Err(ForgeError::new(
            ErrorCode::INTERNAL_INVARIANT,
            "CheckBox click did not flip show_banner false -> true",
        ));
    }

    let scrolled = window.simulate_wheel(Point::new(360.0, 200.0), 96.0)?;
    let scroll_offset_after = window.app().scroll.offset_y;
    if !scrolled || scroll_offset_after <= 0.0 {
        return Err(ForgeError::new(
            ErrorCode::INTERNAL_INVARIANT,
            format!(
                "expected ScrollView mouse wheel to increase offset_y > 0, got scrolled={scrolled}, offset_y={scroll_offset_after}"
            ),
        ));
    }

    let prog_steps = verify_modal_and_increment(&mut window, counter_before)?;
    let list_report = verify_virtualized_list_10k(&mut window)?;
    let p14b_report = verify_phase_14b_advanced_controls(&mut window)?;
    let productivity_report = verify_phase_16c_productivity_shell(&mut window)?;
    let settings_report = verify_phase_22a_settings_inspector(&mut window)?;
    let pickers_report = verify_phase_26b_data_and_pickers(&mut window)?;
    let workspace_report = verify_phase_32a_workspace_shell(&mut window)?;
    let ide_shell_report = verify_phase_34a_ide_shell(&mut window)?;

    let checked_announcements = window
        .accessibility()
        .announcements()
        .iter()
        .filter(|ev| matches!(ev, AccessibilityEvent::CheckedChanged { .. }))
        .count();

    let resized = window.resize(1040, 740)?;
    window.app_mut().last_viewport_width = window.dip_size().width;
    window.app_mut().last_viewport_height = window.dip_size().height;
    let final_frame = window.render_frame()?;
    let dpi = window.window_dpi()?;

    print_smoke_report(&SmokeReport {
        window: &window,
        backdrop,
        initial_frame,
        final_frame,
        resized,
        dpi,
        a11y_nodes,
        checked_announcements,
        final_text: &final_text,
        initial_theme,
        theme_after,
        thumb_steps: (thumb_t0, thumb_t100, thumb_t300),
        prog_steps,
        scroll_offset_after,
        counter_before,
        list_report: &list_report,
        p14b_report: &p14b_report,
        p16c_report: &productivity_report,
        p22a_report: &settings_report,
        p26b_report: &pickers_report,
        p32a_report: &workspace_report,
        p34a_report: &ide_shell_report,
    });

    drop(window);
    Ok(())
}

fn run_app(options: CliOptions) -> Result<()> {
    if options.mode == AppMode::Help {
        print_usage();
        return Ok(());
    }

    let (visibility, initial_theme, mock_clipboard) = match options.mode {
        AppMode::SmokeTest => (
            WindowVisibility::Hidden,
            options.theme_override.or(Some(ThemeMode::Dark)),
            true,
        ),
        AppMode::Interactive | AppMode::Help => {
            (WindowVisibility::Visible, options.theme_override, false)
        }
    };

    let mut config = FluentWindowConfig::new("FORGE — Fluent 2 Gallery (Phase 14B)")
        .size(960, 620)
        .visibility(visibility)
        .backdrop(BackdropMaterial::Mica)
        .mock_clipboard(mock_clipboard);
    if let Some(mode) = initial_theme {
        config = config.initial_theme(mode);
    }

    let initial_dark = initial_theme.is_none_or(ThemeMode::is_dark);
    let mut window = FluentWindow::new(config, FluentGalleryApp::new(initial_dark))?;
    let actual_dark = window.theme().is_dark();
    window.app_mut().theme_dark = actual_dark;
    window
        .animations_mut()
        .set_immediate(ANIM_THEME_THUMB, if actual_dark { 1.0 } else { 0.0 });
    window.animations_mut().set_immediate(ANIM_PROGRESS, 0.0);

    match options.mode {
        AppMode::SmokeTest => run_smoke_test(window),
        AppMode::Interactive => {
            println!("FORGE Phase 14B Fluent 2 Gallery");
            println!("environment={}", window.environment());
            println!("theme={}", window.theme().mode);
            println!("backdrop={:?}", window.backdrop_status());
            window.run()
        }
        AppMode::Help => Ok(()),
    }
}

fn main() -> ExitCode {
    match parse_args(env::args()).and_then(run_app) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use forge_ui_fluent::NavigationPaneMode;
    use forge_windows::{BackdropStatus, DpiInfo, PlatformProbe};

    use super::*;

    #[test]
    fn parses_smoke_test_and_theme_flags() -> Result<()> {
        let parsed = parse_args(
            [
                String::from("forge-fluent-gallery"),
                String::from("--smoke-test"),
                String::from("--theme"),
                String::from("light"),
            ]
            .into_iter(),
        )?;
        assert_eq!(parsed.mode, AppMode::SmokeTest);
        assert_eq!(parsed.theme_override, Some(ThemeMode::Light));
        Ok(())
    }

    #[test]
    fn rejects_invalid_argument() {
        let result = parse_args(
            [
                String::from("forge-fluent-gallery"),
                String::from("--bogus"),
            ]
            .into_iter(),
        );
        assert!(result.is_err());
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn headless_gallery_builds_all_navigation_pages_with_valid_scene_and_uia() -> Result<()> {
        let env = PlatformProbe::inspect()?;
        let dpi = DpiInfo::try_from_dpi(96)?;
        let animations = AnimationTimeline::new();
        let input = InputState::new();
        let backdrop = BackdropStatus {
            requested: BackdropMaterial::Mica,
            applied: false,
            fallback_solid: true,
        };
        let mut app = FluentGalleryApp::new(true);

        let page_ids = [
            "controls",
            "datagrid",
            "overlays",
            "theme",
            "productivity",
            "settings",
            "pickers",
            "workspace",
        ];
        let themes = [
            FluentTheme::light(),
            FluentTheme::dark(),
            FluentTheme::high_contrast(),
        ];
        for (idx, page_id) in page_ids.iter().enumerate() {
            let _ = app.nav.select_index(idx);
            assert_eq!(app.nav.selected_id(), Some(*page_id));

            let viewport = Size::new(1120.0, 720.0);
            for active_theme in &themes {
                let ctx = ViewContext {
                    environment: &env,
                    theme: active_theme,
                    dpi,
                    viewport,
                    frames_rendered: 1,
                    accessibility_node_count: 0,
                    backdrop,
                    animations: &animations,
                };
                let widget = app.view(&ctx);
                let scene = build_scene(
                    &widget,
                    viewport,
                    active_theme,
                    &input,
                    &EstimatedTextMeasurer,
                );
                scene.accessibility.verify_tree_integrity()?;
                assert!(scene.accessibility.has_role(AccessibleRole::Navigation));
                assert!(scene.commands.len() > 1);

                if *page_id == "datagrid" {
                    let rows = scene.accessibility.nodes_by_role(AccessibleRole::TableRow);
                    assert!(!rows.is_empty() && rows.len() <= 20);
                    assert!(scene.accessibility.has_role(AccessibleRole::Table));
                    assert!(scene.accessibility.has_role(AccessibleRole::ColumnHeader));
                }
                if *page_id == "overlays" {
                    assert!(scene.accessibility.has_role(AccessibleRole::ComboBox));
                    assert!(scene.accessibility.has_role(AccessibleRole::Alert));
                }
                if *page_id == "productivity" {
                    assert!(scene.accessibility.has_role(AccessibleRole::Tab));
                    assert!(scene.accessibility.has_role(AccessibleRole::TabItem));
                    assert!(scene.accessibility.has_role(AccessibleRole::Tree));
                    assert!(scene.accessibility.has_role(AccessibleRole::TreeItem));
                    assert!(scene.accessibility.has_role(AccessibleRole::MenuBar));
                    assert!(scene.accessibility.has_role(AccessibleRole::ProgressBar));
                }
                if *page_id == "settings" {
                    assert!(scene.accessibility.has_role(AccessibleRole::Navigation));
                    assert!(scene.accessibility.has_role(AccessibleRole::NavigationItem));
                    assert!(scene.accessibility.has_role(AccessibleRole::Expander));
                    assert!(scene.accessibility.has_role(AccessibleRole::Slider));
                    assert!(scene.accessibility.has_role(AccessibleRole::SpinButton));
                    assert!(scene.accessibility.has_role(AccessibleRole::Splitter));
                    assert!(scene.accessibility.has_role(AccessibleRole::Status));
                }
                if *page_id == "pickers" {
                    assert!(scene.accessibility.has_role(AccessibleRole::ComboBox));
                    assert!(scene.accessibility.has_role(AccessibleRole::Group));
                    assert!(scene.accessibility.has_role(AccessibleRole::Slider));
                    assert!(scene.accessibility.has_role(AccessibleRole::Status));
                    assert!(scene.date_picker_by_key(KEY_DATE_PICKER).is_some());
                    assert!(scene.auto_suggest_box_by_key(KEY_AUTO_SUGGEST).is_some());
                    assert!(scene.color_picker_by_key(KEY_COLOR_PICKER).is_some());
                    assert!(scene.data_chart_by_key(KEY_CHART_LINE).is_some());
                    assert!(scene.data_chart_by_key(KEY_CHART_BAR).is_some());
                    assert!(scene.data_chart_by_key(KEY_CHART_SPARKLINE).is_some());
                }
                if *page_id == "workspace" {
                    assert!(scene.accessibility.has_role(AccessibleRole::CodeEditor));
                    assert!(scene.accessibility.has_role(AccessibleRole::Status));
                    assert!(scene.accessibility.has_role(AccessibleRole::Splitter));
                    assert!(scene.code_editor_by_key(KEY_WS_EDITOR).is_some());
                    assert!(scene.dock_layout_by_key(KEY_WS_DOCK_LAYOUT).is_some());
                    assert!(scene.status_bar_by_key(KEY_WS_STATUS_BAR).is_some());
                    assert!(scene.rect_by_key(ACTION_WS_OPEN_PALETTE).is_some());
                }
                if let Some(m) = scene.navigation_view_by_key(KEY_NAV) {
                    assert_eq!(m.mode, NavigationPaneMode::Expanded);
                }
            }
        }
        Ok(())
    }
}
