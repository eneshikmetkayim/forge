//! High-level [`FluentApp`] trait and [`FluentWindow`] runtime uniting `forge-ui-core`,
//! `forge-ui-fluent`, `forge-ui-accessibility`, and `forge-windows` (`Direct2D` + `DirectWrite`).

use core::fmt;

use forge_foundation::Result;
use forge_ui_accessibility::AccessibilitySession;
use forge_ui_core::{
    AnimationTimeline, Clipboard, DpiScale, Easing, InputState, KeyEvent, MockClipboard, Point,
    PointerEvent, ScrollState, Size, UiEvent,
};
use forge_ui_fluent::{BuiltScene, FluentTheme, ThemeMode, Widget, build_scene};
use forge_windows::{
    BackdropMaterial, BackdropStatus, CornerStyle, Direct2DSurface, DpiInfo, FrameStats,
    PlatformProbe, SurfaceBuilder, Win32Event, WindowSize, WindowVisibility, WindowsEnvironment,
    query_system_theme,
};

use crate::bridge::{
    DirectWriteTextMeasurer, WindowsClipboard, commands_to_primitives, core_dpi_to_info,
    dpi_info_to_scale, mode_to_system_theme, physical_px_to_dip, system_theme_to_mode,
    theme_from_system_info, translate_key, wheel_delta_to_dip,
};

/// Read-only environmental, backdrop, animation, accessibility, and rendering context
/// supplied to [`FluentApp::view`].
#[derive(Debug, Clone, Copy)]
pub struct ViewContext<'a> {
    /// Captured Windows 11 platform environment snapshot.
    pub environment: &'a WindowsEnvironment,
    /// Active Fluent 2 theme polarity and color tokens.
    pub theme: &'a FluentTheme,
    /// Current window DPI info.
    pub dpi: DpiInfo,
    /// Current viewport size in DIPs.
    pub viewport: Size,
    /// Number of frames rendered so far.
    pub frames_rendered: u64,
    /// Number of nodes in the most recent synchronized accessibility tree.
    pub accessibility_node_count: usize,
    /// Active Windows 11 DWM system backdrop status (`Mica`, `Acrylic`, or solid fallback).
    pub backdrop: BackdropStatus,
    /// Deterministic animation timeline driving active scalar tweens.
    pub animations: &'a AnimationTimeline,
}

impl ViewContext<'_> {
    /// Returns the validated [`DpiScale`] corresponding to [`Self::dpi`].
    pub const fn dpi_scale(&self) -> DpiScale {
        dpi_info_to_scale(self.dpi)
    }
}

#[derive(Debug, Clone)]
enum AnimationCommand {
    AnimateTo {
        key: String,
        default_from: f32,
        to: f32,
        duration_ms: f32,
        easing: Easing,
    },
    SetImmediate {
        key: String,
        value: f32,
    },
}

/// Mutable action context supplied to [`FluentApp`] callbacks.
#[derive(Debug, Default)]
pub struct AppContext {
    requested_theme: Option<ThemeMode>,
    toggle_theme_requested: bool,
    requested_backdrop: Option<BackdropMaterial>,
    animation_commands: Vec<AnimationCommand>,
    close_requested: bool,
}

impl AppContext {
    /// Requests switching to a specific [`ThemeMode`] (Light or Dark) and syncing the
    /// native DWM titlebar.
    pub const fn set_theme(&mut self, mode: ThemeMode) {
        self.requested_theme = Some(mode);
        self.toggle_theme_requested = false;
    }

    /// Requests toggling between Light and Dark theme modes.
    pub const fn toggle_theme(&mut self) {
        self.toggle_theme_requested = true;
        self.requested_theme = None;
    }

    /// Requests updating the Windows 11 DWM system backdrop (`Mica`, `MicaAlt`, `Acrylic`,
    /// or `None`).
    pub const fn set_backdrop(&mut self, material: BackdropMaterial) {
        self.requested_backdrop = Some(material);
    }

    /// Starts or smoothly retargets a keyed animation track on the window's
    /// [`AnimationTimeline`].
    pub fn animate_to(
        &mut self,
        key: impl Into<String>,
        default_from: f32,
        to: f32,
        duration_ms: f32,
        easing: Easing,
    ) {
        self.animation_commands.push(AnimationCommand::AnimateTo {
            key: key.into(),
            default_from,
            to,
            duration_ms,
            easing,
        });
    }

    /// Immediately sets a settled value for a keyed animation track without animating.
    pub fn set_animation_immediate(&mut self, key: impl Into<String>, value: f32) {
        self.animation_commands
            .push(AnimationCommand::SetImmediate {
                key: key.into(),
                value,
            });
    }

    /// Requests closing the native window cleanly.
    pub const fn request_close(&mut self) {
        self.close_requested = true;
    }
}

/// Application state and declarative view contract hosted by [`FluentWindow`].
pub trait FluentApp {
    /// Builds the declarative Fluent 2 [`Widget`] tree for the current frame.
    fn view(&self, ctx: &ViewContext<'_>) -> Widget;

    /// Handles an activation event from an interactive widget registered with `action`.
    fn on_action(&mut self, action: &str, ctx: &mut AppContext);

    /// Handles a keyboard/character/clipboard editing event directed to a focused
    /// `TextBox` registered under `key`. Returns `true` when state changed.
    fn on_text_input(
        &mut self,
        _key: &str,
        _event: KeyEvent,
        _clipboard: &mut dyn Clipboard,
        _ctx: &mut AppContext,
    ) -> bool {
        false
    }

    /// Handles a mouse wheel scroll event over a `ScrollView` registered under `scroll_key`.
    /// Returns `true` when scroll state changed.
    fn on_scroll(
        &mut self,
        _scroll_key: &str,
        _delta_y: f32,
        _metrics: ScrollState,
        _ctx: &mut AppContext,
    ) -> bool {
        false
    }

    /// Handles an `Escape` key press (e.g., to dismiss an open `ModalDialog`).
    /// Returns `true` when state changed.
    fn on_escape(&mut self, _ctx: &mut AppContext) -> bool {
        false
    }

    /// Handles pointer row selection inside a virtualized `ListView` registered under
    /// `list_key`. Returns `true` when state changed.
    fn on_list_select(&mut self, _list_key: &str, _index: usize, _ctx: &mut AppContext) -> bool {
        false
    }

    /// Handles pointer row hover inside a virtualized `ListView` registered under
    /// `list_key`. Returns `true` when hover state changed.
    fn on_list_hover(&mut self, _list_key: &str, _index: Option<usize>) -> bool {
        false
    }

    /// Handles a column header click on a virtualized `DataGrid` registered under
    /// `grid_key` (typically toggling sort ascending/descending/none). Returns `true` when
    /// state changed.
    fn on_data_grid_header_click(
        &mut self,
        _grid_key: &str,
        _column_index: usize,
        _ctx: &mut AppContext,
    ) -> bool {
        false
    }

    /// Handles a body row click on a virtualized `DataGrid` registered under `grid_key`.
    /// Returns `true` when state changed.
    fn on_data_grid_select(
        &mut self,
        _grid_key: &str,
        _row_index: usize,
        _ctx: &mut AppContext,
    ) -> bool {
        false
    }

    /// Handles pointer row hover inside a virtualized `DataGrid` registered under `grid_key`.
    /// Returns `true` when hover state changed.
    fn on_data_grid_hover(&mut self, _grid_key: &str, _row_index: Option<usize>) -> bool {
        false
    }

    /// Handles clicking an expanded dropdown option inside a `ComboBox` registered under
    /// `combo_key`. Returns `true` when state changed.
    fn on_combo_select(&mut self, _combo_key: &str, _index: usize, _ctx: &mut AppContext) -> bool {
        false
    }

    /// Handles directional or type-ahead keyboard navigation (`Up`, `Down`, `Left`, `Right`,
    /// `PageUp`, `PageDown`, `Home`, `End`, or `Char` on `TypeAhead` controls) directed at a
    /// focused non-text interactive control (`ListView`, `DataGrid`, `ComboBox`, `NavigationView`).
    /// Returns `true` when state changed.
    fn on_navigation_key(&mut self, _key: &str, _event: KeyEvent, _ctx: &mut AppContext) -> bool {
        false
    }

    /// Handles global window-level keyboard shortcuts (such as `Alt+Left` back navigation or
    /// dialog default actions) before or alongside focused control routing. Returns `true`
    /// when state changed.
    fn on_global_key(&mut self, _event: KeyEvent, _ctx: &mut AppContext) -> bool {
        false
    }

    /// Handles a raw pointer event (`Down`, `Move`, `Up`, `Leave`) against the latest
    /// compiled [`BuiltScene`] for custom interactive dragging such as `SplitPane` divider
    /// resizing, `Slider` scrubbing, or `DragDropSession` reordering. Returns `true` when
    /// application state changed.
    fn on_pointer_event(
        &mut self,
        _event: PointerEvent,
        _scene: &BuiltScene,
        _ctx: &mut AppContext,
    ) -> bool {
        false
    }

    /// Handles a deterministic animation tick step (`dt_ms` milliseconds). Returns `true`
    /// when application state changed.
    fn on_tick(&mut self, _dt_ms: f32, _ctx: &mut AppContext) -> bool {
        false
    }

    /// Optional notification invoked whenever the active [`ThemeMode`] changes.
    fn on_theme_changed(&mut self, _mode: ThemeMode) {}

    /// Optional notification invoked whenever the window's effective Per-Monitor V2
    /// [`DpiScale`] changes (via `WM_DPICHANGED` or [`FluentWindow::simulate_dpi_change`]).
    fn on_dpi_changed(&mut self, _dpi: DpiScale) {}
}

/// Configuration for creating a native Windows 11 [`FluentWindow`].
#[derive(Debug, Clone)]
pub struct FluentWindowConfig {
    /// Native Win32 window title.
    pub title: String,
    /// Initial client width in physical pixels.
    pub width: u32,
    /// Initial client height in physical pixels.
    pub height: u32,
    /// Initial window visibility (`Visible` or `Hidden`).
    pub visibility: WindowVisibility,
    /// Optional Light/Dark override (defaults to detected Windows 11 system theme).
    pub initial_theme: Option<ThemeMode>,
    /// Requested Windows 11 DWM system backdrop material (`None`, `Mica`, `MicaAlt`, `Acrylic`).
    pub backdrop: BackdropMaterial,
    /// Whether the window can be resized interactively.
    pub resizable: bool,
    /// Use an in-memory [`MockClipboard`] instead of the real Windows clipboard (recommended
    /// for automated tests and smoke tests so the developer's clipboard is never clobbered).
    pub use_mock_clipboard: bool,
}

impl FluentWindowConfig {
    /// Creates a [`FluentWindowConfig`] with sensible Windows 11 defaults.
    pub fn new(title: impl Into<String>) -> Self {
        Self {
            title: title.into(),
            width: 960,
            height: 680,
            visibility: WindowVisibility::Visible,
            initial_theme: None,
            backdrop: BackdropMaterial::None,
            resizable: true,
            use_mock_clipboard: false,
        }
    }

    /// Sets the initial client dimensions in physical pixels.
    #[must_use]
    pub const fn size(mut self, width: u32, height: u32) -> Self {
        self.width = width;
        self.height = height;
        self
    }

    /// Sets the initial window visibility.
    #[must_use]
    pub const fn visibility(mut self, visibility: WindowVisibility) -> Self {
        self.visibility = visibility;
        self
    }

    /// Overrides the initial Light/Dark theme instead of mirroring the Windows system theme.
    #[must_use]
    pub const fn initial_theme(mut self, mode: ThemeMode) -> Self {
        self.initial_theme = Some(mode);
        self
    }

    /// Requests a Windows 11 DWM system backdrop (`None`, `Mica`, `MicaAlt`, or `Acrylic`).
    #[must_use]
    pub const fn backdrop(mut self, material: BackdropMaterial) -> Self {
        self.backdrop = material;
        self
    }

    /// Sets whether the window is resizable.
    #[must_use]
    pub const fn resizable(mut self, resizable: bool) -> Self {
        self.resizable = resizable;
        self
    }

    /// Configures whether the window uses an in-memory [`MockClipboard`] instead of the
    /// Windows system clipboard.
    #[must_use]
    pub const fn mock_clipboard(mut self, enabled: bool) -> Self {
        self.use_mock_clipboard = enabled;
        self
    }
}

/// Native Windows 11 Fluent 2 application window backed by `Direct2D`, `DirectWrite`,
/// `forge-ui-accessibility`, and Win32 clipboard/input.
///
/// Supports both interactive execution (`run`) and deterministic headless/smoke-test
/// stepping (`render_frame`, `simulate_pointer_click`, `simulate_key`, `simulate_char`,
/// `simulate_text`, `simulate_wheel`, `toggle_theme`, `resize`).
pub struct FluentWindow<A: FluentApp> {
    surface: Direct2DSurface,
    measurer: DirectWriteTextMeasurer,
    app: A,
    theme: FluentTheme,
    dpi_scale: DpiScale,
    input_state: InputState,
    animations: AnimationTimeline,
    accessibility: AccessibilitySession,
    clipboard: Box<dyn Clipboard>,
    last_scene: Option<BuiltScene>,
    last_frame: Option<FrameStats>,
}

impl<A: FluentApp + fmt::Debug> fmt::Debug for FluentWindow<A> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FluentWindow")
            .field("surface", &self.surface)
            .field("app", &self.app)
            .field("theme", &self.theme)
            .field("dpi_scale", &self.dpi_scale)
            .field("input_state", &self.input_state)
            .field("animations", &self.animations)
            .field("accessibility", &self.accessibility)
            .field("last_frame", &self.last_frame)
            .finish_non_exhaustive()
    }
}

impl<A: FluentApp> FluentWindow<A> {
    /// Creates the native Win32 window, initializes `Direct2D`/`DirectWrite` and
    /// `AccessibilitySession`, and synchronizes the initial Fluent 2 theme with the
    /// Windows 11 DWM titlebar.
    ///
    /// # Errors
    ///
    /// Returns a platform [`ForgeError`](forge_foundation::ForgeError) if DPI setup,
    /// window creation, or `Direct2D`/`DirectWrite` initialization fails.
    pub fn new(config: FluentWindowConfig, app: A) -> Result<Self> {
        let _ = PlatformProbe::enable_high_dpi()?;
        let env = PlatformProbe::inspect()?;
        let theme = if let Some(explicit_mode) = config.initial_theme {
            FluentTheme::for_mode(explicit_mode)
        } else if let Ok(sys_info) = query_system_theme() {
            theme_from_system_info(sys_info)
        } else {
            FluentTheme::for_mode(system_theme_to_mode(env.theme()))
        };
        let mode = theme.mode;
        let window_title = config.title.clone();

        let surface = SurfaceBuilder::new(config.title)
            .size(config.width, config.height)
            .visibility(config.visibility)
            .titlebar_theme(mode_to_system_theme(mode))
            .corners(CornerStyle::Rounded)
            .backdrop(config.backdrop)
            .resizable(config.resizable)
            .build()?;
        let dpi_scale = dpi_info_to_scale(surface.active_dpi());
        let measurer = DirectWriteTextMeasurer::from_inner(surface.measurer());
        let clipboard: Box<dyn Clipboard> = if config.use_mock_clipboard {
            Box::new(MockClipboard::new())
        } else {
            Box::new(WindowsClipboard::new())
        };

        Ok(Self {
            surface,
            measurer,
            app,
            theme,
            dpi_scale,
            input_state: InputState::new(),
            animations: AnimationTimeline::new(),
            accessibility: AccessibilitySession::new(window_title),
            clipboard,
            last_scene: None,
            last_frame: None,
        })
    }

    /// Returns a shared reference to the hosted [`FluentApp`].
    pub const fn app(&self) -> &A {
        &self.app
    }

    /// Returns a mutable reference to the hosted [`FluentApp`].
    pub const fn app_mut(&mut self) -> &mut A {
        &mut self.app
    }

    /// Returns the active [`FluentTheme`].
    pub const fn theme(&self) -> &FluentTheme {
        &self.theme
    }

    /// Returns the synchronized [`AccessibilitySession`].
    pub const fn accessibility(&self) -> &AccessibilitySession {
        &self.accessibility
    }

    /// Returns a mutable reference to the [`AccessibilitySession`].
    pub const fn accessibility_mut(&mut self) -> &mut AccessibilitySession {
        &mut self.accessibility
    }

    /// Returns a mutable reference to the active [`Clipboard`] backend.
    pub fn clipboard_mut(&mut self) -> &mut dyn Clipboard {
        self.clipboard.as_mut()
    }

    /// Replaces the active [`Clipboard`] backend (for example, with [`MockClipboard`]).
    pub fn set_clipboard(&mut self, clipboard: Box<dyn Clipboard>) {
        self.clipboard = clipboard;
    }

    /// Returns the most recently built [`BuiltScene`], if at least one frame has been rendered.
    pub const fn last_scene(&self) -> Option<&BuiltScene> {
        self.last_scene.as_ref()
    }

    /// Returns the last [`FrameStats`] returned by `Direct2D`.
    pub const fn last_frame(&self) -> Option<FrameStats> {
        self.last_frame
    }

    /// Returns the current [`InputState`].
    pub const fn input_state(&self) -> &InputState {
        &self.input_state
    }

    /// Returns the Windows 11 environment snapshot captured during construction.
    pub const fn environment(&self) -> &WindowsEnvironment {
        self.surface.environment()
    }

    /// Returns whether DWM accepted the immersive dark-mode titlebar attribute.
    pub const fn dark_titlebar_applied(&self) -> bool {
        self.surface.dark_titlebar_applied()
    }

    /// Returns whether DWM accepted the Windows 11 rounded-corners attribute.
    pub const fn rounded_corners_applied(&self) -> bool {
        self.surface.rounded_corners_applied()
    }

    /// Returns the active Windows 11 DWM system backdrop status.
    pub fn backdrop_status(&self) -> BackdropStatus {
        self.surface.backdrop_status()
    }

    /// Requests a Windows 11 DWM system backdrop (`Mica`, `MicaAlt`, `Acrylic`, or `None`),
    /// degrading gracefully to solid Fluent fill when unsupported.
    pub fn set_backdrop(&mut self, material: BackdropMaterial) -> BackdropStatus {
        self.surface.set_backdrop(material)
    }

    /// Returns a shared reference to the window's deterministic [`AnimationTimeline`].
    pub const fn animations(&self) -> &AnimationTimeline {
        &self.animations
    }

    /// Returns a mutable reference to the window's deterministic [`AnimationTimeline`].
    pub const fn animations_mut(&mut self) -> &mut AnimationTimeline {
        &mut self.animations
    }

    /// Deterministically advances all active animations on the window's
    /// [`AnimationTimeline`] by `dt_ms` milliseconds, notifies [`FluentApp::on_tick`],
    /// re-renders a `Direct2D` frame, and returns the count of still-active animations.
    ///
    /// # Errors
    ///
    /// Returns a platform [`ForgeError`](forge_foundation::ForgeError) if rendering fails.
    pub fn advance_animations(&mut self, dt_ms: f32) -> Result<usize> {
        let remaining = self.animations.advance(dt_ms);
        let mut action_ctx = AppContext::default();
        let _ = self.app.on_tick(dt_ms, &mut action_ctx);
        self.apply_action_context(&action_ctx)?;
        let _ = self.render_frame()?;
        Ok(remaining.max(self.animations.active_count()))
    }

    /// Queries the live window DPI from Windows.
    ///
    /// # Errors
    ///
    /// Returns a platform [`ForgeError`](forge_foundation::ForgeError) if querying DPI fails.
    pub fn window_dpi(&self) -> Result<DpiInfo> {
        self.surface.window_dpi()
    }

    /// Returns the window's active Per-Monitor V2 [`DpiScale`].
    pub const fn dpi_scale(&self) -> DpiScale {
        self.dpi_scale
    }

    /// Deterministically applies a `WM_DPICHANGED` transition to `new_dpi`, synchronizing
    /// the `Direct2D` render target (`SetDpi`), updating per-window [`DpiScale`] state,
    /// notifying [`FluentApp::on_dpi_changed`], and re-rendering the layout at the updated
    /// DIP viewport.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`](forge_foundation::ForgeError) if `new_dpi` is invalid (`0`
    /// or out of range) or `Direct2D` rendering fails.
    pub fn simulate_dpi_change(&mut self, new_dpi: u32) -> Result<DpiScale> {
        let scale = DpiScale::try_new(new_dpi)?;
        self.dpi_scale = scale;
        self.surface.set_dpi(core_dpi_to_info(scale));
        self.app.on_dpi_changed(scale);
        let _ = self.render_frame()?;
        Ok(scale)
    }

    /// Queries the current client size in physical pixels.
    ///
    /// # Errors
    ///
    /// Returns a platform [`ForgeError`](forge_foundation::ForgeError) if querying size fails.
    pub fn client_size(&self) -> Result<WindowSize> {
        self.surface.client_size()
    }

    /// Returns the current viewport size in DIPs.
    pub fn dip_size(&self) -> Size {
        let (w, h) = self.surface.dip_size();
        Size::new(w, h)
    }

    /// Returns the total number of `Direct2D` frames rendered so far.
    pub const fn frames_rendered(&self) -> u64 {
        self.surface.frames_rendered()
    }

    /// Builds the current Fluent 2 scene using real `DirectWrite` text measurement,
    /// synchronizes [`AccessibilitySession`] + Windows UIA snapshot, and renders via `Direct2D`.
    ///
    /// # Errors
    ///
    /// Returns a platform [`ForgeError`](forge_foundation::ForgeError) if querying DPI or
    /// `Direct2D` rendering fails.
    pub fn render_frame(&mut self) -> Result<FrameStats> {
        let dpi = self.surface.active_dpi();
        self.dpi_scale = dpi_info_to_scale(dpi);
        let viewport = self.dip_size();
        let view_ctx = ViewContext {
            environment: self.surface.environment(),
            theme: &self.theme,
            dpi,
            viewport,
            frames_rendered: self.surface.frames_rendered(),
            accessibility_node_count: self.accessibility.node_count(),
            backdrop: self.surface.backdrop_status(),
            animations: &self.animations,
        };
        let root_widget = self.app.view(&view_ctx);
        let scene = build_scene(
            &root_widget,
            viewport,
            &self.theme,
            &self.input_state,
            &self.measurer,
        );
        self.input_state.reconcile(&scene.interactive_nodes);
        let _events = self.accessibility.update_tree(scene.accessibility.clone());
        self.surface
            .update_uia_snapshot(self.accessibility.to_uia_snapshot());

        let primitives = commands_to_primitives(&scene.commands);
        let stats = self.surface.render_primitives(&primitives)?;
        self.last_scene = Some(scene);
        self.last_frame = Some(stats);
        Ok(stats)
    }

    /// Switches to `mode`, synchronizes the Windows 11 DWM titlebar appearance, notifies
    /// the app, and updates theme tokens.
    ///
    /// # Errors
    ///
    /// Returns a platform [`ForgeError`](forge_foundation::ForgeError) if updating DWM fails.
    pub fn set_theme(&mut self, mode: ThemeMode) -> Result<()> {
        self.theme = FluentTheme::for_mode(mode);
        self.surface
            .set_titlebar_theme(mode_to_system_theme(mode))?;
        self.app.on_theme_changed(mode);
        Ok(())
    }

    /// Toggles between Light and Dark Fluent 2 themes (updating the DWM titlebar live)
    /// and returns the new [`ThemeMode`].
    ///
    /// # Errors
    ///
    /// Returns a platform [`ForgeError`](forge_foundation::ForgeError) if updating DWM fails.
    pub fn toggle_theme(&mut self) -> Result<ThemeMode> {
        let next = self.theme.mode.toggled();
        self.set_theme(next)?;
        Ok(next)
    }

    /// Resizes the native window client area and synchronizes the `Direct2D` render target.
    ///
    /// # Errors
    ///
    /// Returns a platform [`ForgeError`](forge_foundation::ForgeError) if resizing fails.
    pub fn resize(&mut self, width: u32, height: u32) -> Result<WindowSize> {
        self.surface.resize(width, height)
    }

    /// Deterministically simulates moving the pointer to `point` (in DIPs), updating
    /// hover state and re-rendering if hover changed.
    ///
    /// # Errors
    ///
    /// Returns a platform [`ForgeError`](forge_foundation::ForgeError) if rendering fails.
    pub fn simulate_pointer_move(&mut self, point: Point) -> Result<Vec<UiEvent>> {
        if self.last_scene.is_none() {
            let _ = self.render_frame()?;
        }
        let mut hover_list = None;
        let mut hover_grid = None;
        let events = self.last_scene.as_ref().map_or_default(|scene| {
            if let Some(lv) = scene.list_view_at(point) {
                hover_list = Some((lv.key.clone(), lv.hit_test_point(point)));
            }
            if let Some(grid) = scene.data_grid_at(point) {
                hover_grid = Some((grid.key.clone(), grid.hit_test_row(point)));
            }
            self.input_state
                .handle_pointer(PointerEvent::Move(point), &scene.interactive_nodes)
        });
        let list_hover_changed =
            hover_list.is_some_and(|(key, row)| self.app.on_list_hover(&key, row));
        let grid_hover_changed =
            hover_grid.is_some_and(|(key, row)| self.app.on_data_grid_hover(&key, row));
        if !events.is_empty() || list_hover_changed || grid_hover_changed {
            let _ = self.render_frame()?;
        }
        Ok(events)
    }

    /// Deterministically simulates a complete pointer click (`Move` -> `Down` -> `Up`) at
    /// `point` (in DIPs), dispatching any activated widget action or `ListView` row selection
    /// and re-rendering the updated `Direct2D` frame.
    ///
    /// # Errors
    ///
    /// Returns a platform [`ForgeError`](forge_foundation::ForgeError) if rendering or DWM
    /// theme sync fails.
    pub fn simulate_pointer_click(&mut self, point: Point) -> Result<Vec<UiEvent>> {
        if self.last_scene.is_none() {
            let _ = self.render_frame()?;
        }

        let mut all_events = Vec::new();
        let mut activated_keys = Vec::new();
        let mut list_selection = None;
        let mut grid_header_click = None;
        let mut grid_row_select = None;
        let mut combo_select = None;
        if let Some(scene) = &self.last_scene {
            for pointer_ev in [
                PointerEvent::Move(point),
                PointerEvent::Down(point),
                PointerEvent::Up(point),
            ] {
                let emitted = self
                    .input_state
                    .handle_pointer(pointer_ev, &scene.interactive_nodes);
                collect_activated_keys(&emitted, scene, &mut activated_keys);
                all_events.extend(emitted);
            }
            if let Some(lv) = scene.list_view_at(point)
                && activated_keys.iter().any(|k| k == &lv.key)
                && let Some(row) = lv.hit_test_point(point)
            {
                list_selection = Some((lv.key.clone(), row));
            }
            if let Some(grid) = scene.data_grid_at(point)
                && activated_keys.iter().any(|k| k == &grid.key)
            {
                if let Some(col) = grid.hit_test_header(point) {
                    grid_header_click = Some((grid.key.clone(), col));
                } else if let Some(row) = grid.hit_test_row(point) {
                    grid_row_select = Some((grid.key.clone(), row));
                }
            }
            for action in &activated_keys {
                if let Some((combo_key, opt_idx)) = parse_combo_option_key(action) {
                    combo_select = Some((combo_key.to_owned(), opt_idx));
                }
            }
        }

        let mut action_ctx = AppContext::default();
        for action in &activated_keys {
            self.app.on_action(action, &mut action_ctx);
        }
        if let Some((list_key, row)) = list_selection {
            let _ = self.app.on_list_select(&list_key, row, &mut action_ctx);
        }
        if let Some((grid_key, col)) = grid_header_click {
            let _ = self
                .app
                .on_data_grid_header_click(&grid_key, col, &mut action_ctx);
        }
        if let Some((grid_key, row)) = grid_row_select {
            let _ = self
                .app
                .on_data_grid_select(&grid_key, row, &mut action_ctx);
        }
        if let Some((combo_key, opt_idx)) = combo_select {
            let _ = self
                .app
                .on_combo_select(&combo_key, opt_idx, &mut action_ctx);
        }
        self.apply_action_context(&action_ctx)?;
        let _ = self.render_frame()?;
        Ok(all_events)
    }

    /// Deterministically simulates a single [`PointerEvent`] (`Down`, `Move`, `Up`, or
    /// `Leave`), forwarding to [`FluentApp::on_pointer_event`] and re-rendering when state
    /// or hover/focus changes.
    ///
    /// # Errors
    ///
    /// Returns a platform [`ForgeError`](forge_foundation::ForgeError) if rendering fails.
    pub fn simulate_pointer_event(&mut self, event: PointerEvent) -> Result<Vec<UiEvent>> {
        if self.last_scene.is_none() {
            let _ = self.render_frame()?;
        }
        let mut activated_keys = Vec::new();
        let mut action_ctx = AppContext::default();
        let mut app_changed = false;
        let events = if let Some(scene) = self.last_scene.as_ref() {
            app_changed = self.app.on_pointer_event(event, scene, &mut action_ctx);
            let emitted = self
                .input_state
                .handle_pointer(event, &scene.interactive_nodes);
            collect_activated_keys(&emitted, scene, &mut activated_keys);
            emitted
        } else {
            Vec::new()
        };
        for action in &activated_keys {
            self.app.on_action(action, &mut action_ctx);
        }
        self.apply_action_context(&action_ctx)?;
        if app_changed || !events.is_empty() || !activated_keys.is_empty() {
            let _ = self.render_frame()?;
        }
        Ok(events)
    }

    /// Deterministically simulates a pointer drag (`Down(from)` -> `Move(mid)` -> `Move(to)`
    /// -> `Up(to)`) in viewport DIPs.
    ///
    /// # Errors
    ///
    /// Returns a platform [`ForgeError`](forge_foundation::ForgeError) if rendering fails.
    pub fn simulate_pointer_drag(&mut self, from: Point, to: Point) -> Result<()> {
        let mid = Point::new(f32::midpoint(from.x, to.x), f32::midpoint(from.y, to.y));
        let _ = self.simulate_pointer_event(PointerEvent::Down(from))?;
        let _ = self.simulate_pointer_event(PointerEvent::Move(mid))?;
        let _ = self.simulate_pointer_event(PointerEvent::Move(to))?;
        let _ = self.simulate_pointer_event(PointerEvent::Up(to))?;
        Ok(())
    }

    /// Deterministically simulates a mouse wheel scroll at `point` (in DIPs) with vertical
    /// offset delta `delta_y` DIPs (positive scrolls down), routing to [`FluentApp::on_scroll`]
    /// and re-rendering when changed.
    ///
    /// # Errors
    ///
    /// Returns a platform [`ForgeError`](forge_foundation::ForgeError) if rendering fails.
    pub fn simulate_wheel(&mut self, point: Point, delta_y: f32) -> Result<bool> {
        if self.last_scene.is_none() {
            let _ = self.render_frame()?;
        }
        let target = self
            .last_scene
            .as_ref()
            .and_then(|scene| scene.scroll_target_at(point))
            .map(|view| (view.key.clone(), view.state));

        let Some((scroll_key, metrics)) = target else {
            return Ok(false);
        };
        let mut action_ctx = AppContext::default();
        let changed = self
            .app
            .on_scroll(&scroll_key, delta_y, metrics, &mut action_ctx);
        self.apply_action_context(&action_ctx)?;
        if changed {
            let _ = self.render_frame()?;
        }
        Ok(changed)
    }

    /// Deterministically simulates a [`KeyEvent`], dispatching focus/activation, text input
    /// (`on_text_input`), or `Escape` (`on_escape`) and re-rendering the updated frame.
    ///
    /// # Errors
    ///
    /// Returns a platform [`ForgeError`](forge_foundation::ForgeError) if rendering or DWM
    /// theme sync fails.
    pub fn simulate_key(&mut self, key: KeyEvent) -> Result<Vec<UiEvent>> {
        if self.last_scene.is_none() {
            let _ = self.render_frame()?;
        }

        let mut activated_keys = Vec::new();
        let mut text_keys = Vec::new();
        let mut nav_keys = Vec::new();
        let emitted = if let Some(scene) = &self.last_scene {
            let events = self.input_state.handle_key(key, &scene.interactive_nodes);
            collect_key_dispatches(
                &events,
                scene,
                &mut activated_keys,
                &mut text_keys,
                &mut nav_keys,
            );
            events
        } else {
            Vec::new()
        };

        let mut action_ctx = AppContext::default();
        let _ = self.app.on_global_key(key, &mut action_ctx);
        if matches!(key, KeyEvent::Escape) {
            let _ = self.app.on_escape(&mut action_ctx);
        }
        for action in &activated_keys {
            self.app.on_action(action, &mut action_ctx);
        }
        for (input_key, text_event) in &text_keys {
            let _ = self.app.on_text_input(
                input_key,
                *text_event,
                self.clipboard.as_mut(),
                &mut action_ctx,
            );
        }
        for (widget_key, nav_event) in &nav_keys {
            let _ = self
                .app
                .on_navigation_key(widget_key, *nav_event, &mut action_ctx);
        }
        self.apply_action_context(&action_ctx)?;
        let _ = self.render_frame()?;
        Ok(emitted)
    }

    /// Deterministically simulates typing a single character into the currently focused text box.
    ///
    /// # Errors
    ///
    /// Returns a platform [`ForgeError`](forge_foundation::ForgeError) if rendering fails.
    pub fn simulate_char(&mut self, ch: char) -> Result<bool> {
        let events = self.simulate_key(KeyEvent::Char(ch))?;
        Ok(events
            .iter()
            .any(|ev| matches!(ev, UiEvent::TextKey { .. })))
    }

    /// Deterministically simulates typing every character of `text` into the currently focused
    /// text box.
    ///
    /// # Errors
    ///
    /// Returns a platform [`ForgeError`](forge_foundation::ForgeError) if rendering fails.
    pub fn simulate_text(&mut self, text: &str) -> Result<()> {
        for ch in text.chars() {
            let _ = self.simulate_char(ch)?;
        }
        Ok(())
    }

    /// Runs the interactive Win32 message loop until the window is closed, forwarding
    /// real pointer, wheel, keyboard, character, resize, DPI, and live Windows theme events.
    ///
    /// # Errors
    ///
    /// Propagates any platform [`ForgeError`](forge_foundation::ForgeError) from Win32 or
    /// `Direct2D`.
    pub fn run(&mut self) -> Result<()> {
        let measurer = self.measurer.clone();
        let mut loop_state = LoopState {
            app: &mut self.app,
            theme: &mut self.theme,
            dpi_scale: &mut self.dpi_scale,
            input_state: &mut self.input_state,
            animations: &mut self.animations,
            accessibility: &mut self.accessibility,
            clipboard: self.clipboard.as_mut(),
            last_scene: &mut self.last_scene,
            last_frame: &mut self.last_frame,
        };

        self.surface.run_event_loop(|ctx, events| {
            let mut needs_render = loop_state.last_scene.is_none();
            let mut batch = EventDispatchBatch::default();
            let dpi = ctx.active_dpi();

            for event in events {
                process_win32_event(
                    *event,
                    dpi,
                    ctx,
                    &mut loop_state,
                    &mut batch,
                    &mut needs_render,
                );
            }

            if batch.has_work() {
                apply_loop_batch(&batch, ctx, &mut loop_state, &mut needs_render);
            }

            if needs_render {
                render_loop_frame(ctx, &mut loop_state, &measurer)?;
            }
            Ok(())
        })
    }

    fn apply_action_context(&mut self, action_ctx: &AppContext) -> Result<()> {
        for cmd in &action_ctx.animation_commands {
            apply_animation_command(&mut self.animations, cmd);
        }
        if let Some(material) = action_ctx.requested_backdrop {
            let _ = self.set_backdrop(material);
        }
        if let Some(requested_mode) = action_ctx.requested_theme {
            self.set_theme(requested_mode)?;
        } else if action_ctx.toggle_theme_requested {
            let _ = self.toggle_theme()?;
        }
        if action_ctx.close_requested {
            self.surface.request_close();
        }
        Ok(())
    }
}

fn apply_animation_command(timeline: &mut AnimationTimeline, cmd: &AnimationCommand) {
    match cmd {
        AnimationCommand::AnimateTo {
            key,
            default_from,
            to,
            duration_ms,
            easing,
        } => {
            timeline.animate_to(key.clone(), *default_from, *to, *duration_ms, *easing);
        }
        AnimationCommand::SetImmediate { key, value } => {
            timeline.set_immediate(key.clone(), *value);
        }
    }
}

struct LoopState<'a, A: FluentApp> {
    app: &'a mut A,
    theme: &'a mut FluentTheme,
    dpi_scale: &'a mut DpiScale,
    input_state: &'a mut InputState,
    animations: &'a mut AnimationTimeline,
    accessibility: &'a mut AccessibilitySession,
    clipboard: &'a mut dyn Clipboard,
    last_scene: &'a mut Option<BuiltScene>,
    last_frame: &'a mut Option<FrameStats>,
}

#[derive(Default)]
struct EventDispatchBatch {
    pointer_events: Vec<PointerEvent>,
    activated_keys: Vec<String>,
    text_keys: Vec<(String, KeyEvent)>,
    nav_keys: Vec<(String, KeyEvent)>,
    global_keys: Vec<KeyEvent>,
    scrolls: Vec<(String, f32, ScrollState)>,
    list_selects: Vec<(String, usize)>,
    list_hovers: Vec<(String, Option<usize>)>,
    grid_header_clicks: Vec<(String, usize)>,
    grid_selects: Vec<(String, usize)>,
    grid_hovers: Vec<(String, Option<usize>)>,
    combo_selects: Vec<(String, usize)>,
    escape_pressed: bool,
}

impl EventDispatchBatch {
    fn has_work(&self) -> bool {
        !self.pointer_events.is_empty()
            || !self.activated_keys.is_empty()
            || !self.text_keys.is_empty()
            || !self.nav_keys.is_empty()
            || !self.global_keys.is_empty()
            || !self.scrolls.is_empty()
            || !self.list_selects.is_empty()
            || !self.list_hovers.is_empty()
            || !self.grid_header_clicks.is_empty()
            || !self.grid_selects.is_empty()
            || !self.grid_hovers.is_empty()
            || !self.combo_selects.is_empty()
            || self.escape_pressed
    }
}

fn parse_combo_option_key(action: &str) -> Option<(&str, usize)> {
    let (combo_key, idx_str) = action.rsplit_once("::option::")?;
    let idx = idx_str.parse::<usize>().ok()?;
    Some((combo_key, idx))
}

fn process_pointer_win32_event<A: FluentApp>(
    event: Win32Event,
    dpi: DpiInfo,
    state: &mut LoopState<'_, A>,
    batch: &mut EventDispatchBatch,
    needs_render: &mut bool,
) -> bool {
    let Some(scene) = state.last_scene.as_ref() else {
        return matches!(
            event,
            Win32Event::PointerMove { .. }
                | Win32Event::PointerDown { .. }
                | Win32Event::PointerUp { .. }
                | Win32Event::PointerLeave
                | Win32Event::PointerWheel { .. }
        );
    };
    match event {
        Win32Event::PointerMove { x_px, y_px } => {
            let pt = physical_px_to_dip(x_px, y_px, dpi);
            batch.pointer_events.push(PointerEvent::Move(pt));
            if let Some(lv) = scene.list_view_at(pt) {
                batch
                    .list_hovers
                    .push((lv.key.clone(), lv.hit_test_point(pt)));
            }
            if let Some(grid) = scene.data_grid_at(pt) {
                batch
                    .grid_hovers
                    .push((grid.key.clone(), grid.hit_test_row(pt)));
            }
            let ui_events = state
                .input_state
                .handle_pointer(PointerEvent::Move(pt), &scene.interactive_nodes);
            if !ui_events.is_empty() {
                *needs_render = true;
            }
            true
        }
        Win32Event::PointerDown { x_px, y_px } => {
            let pt = physical_px_to_dip(x_px, y_px, dpi);
            batch.pointer_events.push(PointerEvent::Down(pt));
            let _ = state
                .input_state
                .handle_pointer(PointerEvent::Down(pt), &scene.interactive_nodes);
            *needs_render = true;
            true
        }
        Win32Event::PointerUp { x_px, y_px } => {
            let pt = physical_px_to_dip(x_px, y_px, dpi);
            batch.pointer_events.push(PointerEvent::Up(pt));
            let ui_events = state
                .input_state
                .handle_pointer(PointerEvent::Up(pt), &scene.interactive_nodes);
            let start_len = batch.activated_keys.len();
            collect_activated_keys(&ui_events, scene, &mut batch.activated_keys);
            let newly_activated = &batch.activated_keys[start_len..];
            if let Some(lv) = scene.list_view_at(pt)
                && newly_activated.iter().any(|k| k == &lv.key)
                && let Some(row) = lv.hit_test_point(pt)
            {
                batch.list_selects.push((lv.key.clone(), row));
            }
            if let Some(grid) = scene.data_grid_at(pt)
                && newly_activated.iter().any(|k| k == &grid.key)
            {
                if let Some(col) = grid.hit_test_header(pt) {
                    batch.grid_header_clicks.push((grid.key.clone(), col));
                } else if let Some(row) = grid.hit_test_row(pt) {
                    batch.grid_selects.push((grid.key.clone(), row));
                }
            }
            for action in newly_activated {
                if let Some((combo_key, opt_idx)) = parse_combo_option_key(action) {
                    batch.combo_selects.push((combo_key.to_owned(), opt_idx));
                }
            }
            *needs_render = true;
            true
        }
        Win32Event::PointerLeave => {
            batch.pointer_events.push(PointerEvent::Leave);
            let ui_events = state
                .input_state
                .handle_pointer(PointerEvent::Leave, &scene.interactive_nodes);
            if !ui_events.is_empty() {
                *needs_render = true;
            }
            true
        }
        Win32Event::PointerWheel { x_px, y_px, delta } => {
            let pt = physical_px_to_dip(x_px, y_px, dpi);
            let delta_y = wheel_delta_to_dip(delta);
            if let Some(view) = scene.scroll_target_at(pt) {
                batch.scrolls.push((view.key.clone(), delta_y, view.state));
            }
            true
        }
        _ => false,
    }
}

fn process_win32_event<A: FluentApp>(
    event: Win32Event,
    dpi: DpiInfo,
    ctx: &forge_windows::SurfaceLoopContext<'_>,
    state: &mut LoopState<'_, A>,
    batch: &mut EventDispatchBatch,
    needs_render: &mut bool,
) {
    if process_pointer_win32_event(event, dpi, state, batch, needs_render) {
        return;
    }
    match event {
        Win32Event::KeyDown { key, modifiers } => {
            if let (Some(key_ev), Some(scene)) =
                (translate_key(key, modifiers), state.last_scene.as_ref())
            {
                batch.global_keys.push(key_ev);
                if matches!(key_ev, KeyEvent::Escape) {
                    batch.escape_pressed = true;
                }
                let ui_events = state
                    .input_state
                    .handle_key(key_ev, &scene.interactive_nodes);
                collect_key_dispatches(
                    &ui_events,
                    scene,
                    &mut batch.activated_keys,
                    &mut batch.text_keys,
                    &mut batch.nav_keys,
                );
                *needs_render = true;
            }
        }
        Win32Event::Char(ch) => {
            if let Some(scene) = state.last_scene.as_ref() {
                let ui_events = state
                    .input_state
                    .handle_key(KeyEvent::Char(ch), &scene.interactive_nodes);
                collect_key_dispatches(
                    &ui_events,
                    scene,
                    &mut batch.activated_keys,
                    &mut batch.text_keys,
                    &mut batch.nav_keys,
                );
                if !ui_events.is_empty() {
                    *needs_render = true;
                }
            }
        }
        Win32Event::ThemeChanged(sys_theme) => {
            let updated_theme = if let Ok(sys_info) = query_system_theme() {
                theme_from_system_info(sys_info)
            } else {
                FluentTheme::for_mode(system_theme_to_mode(sys_theme))
            };
            let new_mode = updated_theme.mode;
            *state.theme = updated_theme;
            let _ = ctx.set_titlebar_theme(mode_to_system_theme(new_mode));
            state.app.on_theme_changed(new_mode);
            *needs_render = true;
        }
        Win32Event::DpiChanged(raw_dpi) => {
            if let Ok(scale) = DpiScale::try_new(raw_dpi) {
                *state.dpi_scale = scale;
                state.app.on_dpi_changed(scale);
            }
            *needs_render = true;
        }
        Win32Event::Resized(_) | Win32Event::RedrawRequested => {
            *needs_render = true;
        }
        _ => {}
    }
}

fn collect_activated_keys(events: &[UiEvent], scene: &BuiltScene, out: &mut Vec<String>) {
    for ev in events {
        if let UiEvent::Activated(node_id) = ev
            && let Some(key) = scene.key_for_node(*node_id)
        {
            out.push(key.to_owned());
        }
    }
}

fn collect_key_dispatches(
    events: &[UiEvent],
    scene: &BuiltScene,
    activated: &mut Vec<String>,
    text_keys: &mut Vec<(String, KeyEvent)>,
    nav_keys: &mut Vec<(String, KeyEvent)>,
) {
    for ev in events {
        match *ev {
            UiEvent::Activated(node_id) => {
                if let Some(key) = scene.key_for_node(node_id) {
                    activated.push(key.to_owned());
                }
            }
            UiEvent::TextKey { node, key } => {
                if let Some(input_key) = scene.key_for_node(node) {
                    text_keys.push((input_key.to_owned(), key));
                }
            }
            UiEvent::NavigationKey { node, key } => {
                if let Some(widget_key) = scene.key_for_node(node) {
                    nav_keys.push((widget_key.to_owned(), key));
                }
            }
            _ => {}
        }
    }
}

fn apply_loop_batch<A: FluentApp>(
    batch: &EventDispatchBatch,
    ctx: &forge_windows::SurfaceLoopContext<'_>,
    state: &mut LoopState<'_, A>,
    needs_render: &mut bool,
) {
    let mut action_ctx = AppContext::default();
    if let Some(scene) = state.last_scene.as_ref() {
        for &pointer_ev in &batch.pointer_events {
            if state
                .app
                .on_pointer_event(pointer_ev, scene, &mut action_ctx)
            {
                *needs_render = true;
            }
        }
    }
    for &key_ev in &batch.global_keys {
        if state.app.on_global_key(key_ev, &mut action_ctx) {
            *needs_render = true;
        }
    }
    if batch.escape_pressed && state.app.on_escape(&mut action_ctx) {
        *needs_render = true;
    }
    for action in &batch.activated_keys {
        state.app.on_action(action, &mut action_ctx);
        *needs_render = true;
    }
    for (list_key, row) in &batch.list_selects {
        if state.app.on_list_select(list_key, *row, &mut action_ctx) {
            *needs_render = true;
        }
    }
    for (list_key, hovered) in &batch.list_hovers {
        if state.app.on_list_hover(list_key, *hovered) {
            *needs_render = true;
        }
    }
    for (grid_key, col) in &batch.grid_header_clicks {
        if state
            .app
            .on_data_grid_header_click(grid_key, *col, &mut action_ctx)
        {
            *needs_render = true;
        }
    }
    for (grid_key, row) in &batch.grid_selects {
        if state
            .app
            .on_data_grid_select(grid_key, *row, &mut action_ctx)
        {
            *needs_render = true;
        }
    }
    for (grid_key, hovered) in &batch.grid_hovers {
        if state.app.on_data_grid_hover(grid_key, *hovered) {
            *needs_render = true;
        }
    }
    for (combo_key, opt_idx) in &batch.combo_selects {
        if state
            .app
            .on_combo_select(combo_key, *opt_idx, &mut action_ctx)
        {
            *needs_render = true;
        }
    }
    for (input_key, key_ev) in &batch.text_keys {
        if state
            .app
            .on_text_input(input_key, *key_ev, state.clipboard, &mut action_ctx)
        {
            *needs_render = true;
        }
    }
    for (widget_key, key_ev) in &batch.nav_keys {
        if state
            .app
            .on_navigation_key(widget_key, *key_ev, &mut action_ctx)
        {
            *needs_render = true;
        }
    }
    for (scroll_key, delta_y, metrics) in &batch.scrolls {
        if state
            .app
            .on_scroll(scroll_key, *delta_y, *metrics, &mut action_ctx)
        {
            *needs_render = true;
        }
    }

    apply_loop_action_context(&action_ctx, ctx, state, needs_render);
}

fn apply_loop_action_context<A: FluentApp>(
    action_ctx: &AppContext,
    ctx: &forge_windows::SurfaceLoopContext<'_>,
    state: &mut LoopState<'_, A>,
    needs_render: &mut bool,
) {
    for cmd in &action_ctx.animation_commands {
        apply_animation_command(state.animations, cmd);
        *needs_render = true;
    }
    if let Some(material) = action_ctx.requested_backdrop {
        let _ = ctx.set_backdrop(material);
        *needs_render = true;
    }
    if let Some(requested_mode) = action_ctx.requested_theme {
        *state.theme = FluentTheme::for_mode(requested_mode);
        let _ = ctx.set_titlebar_theme(mode_to_system_theme(requested_mode));
        state.app.on_theme_changed(requested_mode);
        *needs_render = true;
    } else if action_ctx.toggle_theme_requested {
        let toggled = state.theme.mode.toggled();
        *state.theme = FluentTheme::for_mode(toggled);
        let _ = ctx.set_titlebar_theme(mode_to_system_theme(toggled));
        state.app.on_theme_changed(toggled);
        *needs_render = true;
    }
    if state.animations.has_active() {
        let _ = state.animations.advance(16.0);
        *needs_render = true;
    }
    if action_ctx.close_requested {
        ctx.request_close();
    }
}

fn render_loop_frame<A: FluentApp>(
    ctx: &mut forge_windows::SurfaceLoopContext<'_>,
    state: &mut LoopState<'_, A>,
    measurer: &DirectWriteTextMeasurer,
) -> Result<()> {
    let (dip_w, dip_h) = ctx.dip_size();
    let viewport = Size::new(dip_w, dip_h);
    let live_dpi = ctx.active_dpi();
    *state.dpi_scale = dpi_info_to_scale(live_dpi);
    let frame_count = state.last_frame.map_or(0, |f| f.frames_rendered);
    let view_ctx = ViewContext {
        environment: ctx.environment(),
        theme: state.theme,
        dpi: live_dpi,
        viewport,
        frames_rendered: frame_count,
        accessibility_node_count: state.accessibility.node_count(),
        backdrop: ctx.backdrop_status(),
        animations: state.animations,
    };
    let root = state.app.view(&view_ctx);
    let scene = build_scene(&root, viewport, state.theme, state.input_state, measurer);
    state.input_state.reconcile(&scene.interactive_nodes);
    let _events = state.accessibility.update_tree(scene.accessibility.clone());
    ctx.update_uia_snapshot(state.accessibility.to_uia_snapshot());

    let primitives = commands_to_primitives(&scene.commands);
    let frame_stats = ctx.render_primitives(&primitives)?;
    *state.last_scene = Some(scene);
    *state.last_frame = Some(frame_stats);
    Ok(())
}

#[cfg(test)]
mod tests {
    use forge_ui_core::{AccessibleRole, Edges, TextEditState};
    use forge_ui_fluent::{ButtonVariant, TextStyle};

    use super::*;

    #[derive(Debug, Default)]
    struct ControlsTestApp {
        count: u32,
        theme_notifications: u32,
        text: TextEditState,
        checked: bool,
        scroll: ScrollState,
        dialog_open: bool,
    }

    impl FluentApp for ControlsTestApp {
        fn view(&self, ctx: &ViewContext<'_>) -> Widget {
            let main = Widget::scroll_view(
                self.scroll,
                vec![
                    Widget::text(format!("Count: {}", self.count), TextStyle::Title),
                    Widget::text_box(&self.text, "Type here").key("input"),
                    Widget::row(vec![
                        Widget::toggle_switch("Dark theme", ctx.theme.is_dark())
                            .key("theme_toggle"),
                        Widget::check_box("Enable banner", self.checked).key("banner_check"),
                    ]),
                    Widget::progress_bar(
                        f32::from(u16::try_from(self.count.min(10)).unwrap_or(10)) / 10.0,
                    ),
                    Widget::row(vec![
                        Widget::button("Increment", ButtonVariant::Accent).key("inc"),
                        Widget::button("Open Dialog", ButtonVariant::Standard).key("open_dialog"),
                        Widget::button("Disabled", ButtonVariant::Standard)
                            .enabled(false)
                            .key("disabled"),
                    ]),
                    Widget::card(vec![
                        Widget::text("Scrollable spacer 1", TextStyle::Display),
                        Widget::text("Scrollable spacer 2", TextStyle::Display),
                        Widget::text("Scrollable spacer 3", TextStyle::Display),
                        Widget::text("Scrollable spacer 4", TextStyle::Display),
                    ]),
                ],
            )
            .padding(Edges::all(20.0))
            .key("main_scroll");

            if self.dialog_open {
                Widget::overlay(vec![
                    main,
                    Widget::modal_dialog("Confirm", "Close dialog?", "OK", "close_dialog")
                        .key("confirm_dialog"),
                ])
            } else {
                main
            }
        }

        fn on_action(&mut self, action: &str, ctx: &mut AppContext) {
            match action {
                "inc" => self.count += 1,
                "theme_toggle" => ctx.toggle_theme(),
                "banner_check" => self.checked = !self.checked,
                "open_dialog" => self.dialog_open = true,
                "close_dialog" => self.dialog_open = false,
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
            if key == "input" {
                self.text.handle_key(event, clipboard)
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
            if scroll_key == "main_scroll" {
                self.scroll
                    .set_metrics(metrics.content_height, metrics.viewport_height);
                let before = self.scroll.offset_y;
                let after = self.scroll.scroll_by(delta_y);
                (after - before).abs() > f32::EPSILON
            } else {
                false
            }
        }

        fn on_escape(&mut self, _ctx: &mut AppContext) -> bool {
            if self.dialog_open {
                self.dialog_open = false;
                true
            } else {
                false
            }
        }

        fn on_theme_changed(&mut self, _mode: ThemeMode) {
            self.theme_notifications += 1;
        }
    }

    #[test]
    fn fluent_window_verifies_controls_clipboard_scroll_modal_and_uia() -> Result<()> {
        let mut window = FluentWindow::new(
            FluentWindowConfig::new("FORGE Phase 9B Integration Test")
                .size(720, 420)
                .visibility(WindowVisibility::Hidden)
                .initial_theme(ThemeMode::Dark)
                .mock_clipboard(true),
            ControlsTestApp::default(),
        )?;

        let frame1 = window.render_frame()?;
        assert_eq!(frame1.frames_rendered, 1);

        // Accessibility report is valid and includes all expected roles.
        let report = window.accessibility().inspect();
        assert!(report.valid);
        assert!(report.has_role(AccessibleRole::TextInput));
        assert!(report.has_role(AccessibleRole::ToggleSwitch));
        assert!(report.has_role(AccessibleRole::CheckBox));
        assert!(report.has_role(AccessibleRole::ProgressBar));
        assert!(report.has_role(AccessibleRole::ScrollArea));
        assert!(report.has_role(AccessibleRole::Button));

        // Click into TextBox, type, backspace, copy/paste via MockClipboard.
        let input_rect = window
            .last_scene()
            .and_then(|scene| scene.rect_by_key("input"));
        assert!(input_rect.is_some());
        if let Some(rect) = input_rect {
            let _ = window.simulate_pointer_click(rect.center())?;
        }
        window.simulate_text("FORGE!")?;
        let _ = window.simulate_key(KeyEvent::Backspace)?;
        assert_eq!(window.app().text.text(), "FORGE");
        let _ = window.simulate_key(KeyEvent::SelectAll)?;
        let _ = window.simulate_key(KeyEvent::Copy)?;
        let _ = window.simulate_key(KeyEvent::End(forge_ui_core::Modifiers::NONE))?;
        let _ = window.simulate_key(KeyEvent::Paste)?;
        assert_eq!(window.app().text.text(), "FORGEFORGE");

        // ToggleSwitch flips dark -> light and CheckBox flips false -> true.
        if let Some(rect) = window
            .last_scene()
            .and_then(|scene| scene.rect_by_key("theme_toggle"))
        {
            let _ = window.simulate_pointer_click(rect.center())?;
        }
        assert_eq!(window.theme().mode, ThemeMode::Light);
        assert_eq!(window.app().theme_notifications, 1);

        if let Some(rect) = window
            .last_scene()
            .and_then(|scene| scene.rect_by_key("banner_check"))
        {
            let _ = window.simulate_pointer_click(rect.center())?;
        }
        assert!(window.app().checked);

        // ScrollView advances on wheel event.
        let scrolled = window.simulate_wheel(Point::new(200.0, 200.0), 72.0)?;
        assert!(scrolled);
        assert!(window.app().scroll.offset_y > 0.0);

        // Open and close ModalDialog via Escape.
        window.app_mut().scroll.set_offset(0.0);
        let _ = window.render_frame()?;
        if let Some(rect) = window
            .last_scene()
            .and_then(|scene| scene.rect_by_key("open_dialog"))
        {
            let _ = window.simulate_pointer_click(rect.center())?;
        }
        assert!(window.app().dialog_open);
        assert!(
            window
                .accessibility()
                .inspect()
                .has_role(AccessibleRole::Dialog)
        );
        let _ = window.simulate_key(KeyEvent::Escape)?;
        assert!(!window.app().dialog_open);

        // Click Increment button (0 -> 1).
        if let Some(rect) = window
            .last_scene()
            .and_then(|scene| scene.rect_by_key("inc"))
        {
            let _ = window.simulate_pointer_click(rect.center())?;
        }
        assert_eq!(window.app().count, 1);

        // Resize window and re-render.
        let resized = window.resize(860, 540)?;
        assert_eq!(resized, WindowSize::new(860, 540));
        let final_frame = window.render_frame()?;
        assert_eq!(final_frame.pixel_width, 860);
        assert_eq!(final_frame.pixel_height, 540);
        Ok(())
    }

    #[derive(Debug)]
    struct Phase9cTestApp {
        list: forge_ui_fluent::ListViewState,
    }

    impl Default for Phase9cTestApp {
        fn default() -> Self {
            Self {
                list: forge_ui_fluent::ListViewState::new(25_000, 32.0, 256.0),
            }
        }
    }

    impl FluentApp for Phase9cTestApp {
        fn view(&self, ctx: &ViewContext<'_>) -> Widget {
            let anim_val = ctx.animations.value_or("progress", 0.0);
            Widget::column(vec![
                Widget::progress_bar(anim_val),
                Widget::list_view_from_state(&self.list, |idx| {
                    forge_ui_fluent::VirtualItem::new(format!("Item #{}", idx + 1))
                })
                .key("items"),
            ])
            .padding(Edges::all(16.0))
        }

        fn on_action(&mut self, _action: &str, _ctx: &mut AppContext) {}

        fn on_list_select(&mut self, list_key: &str, index: usize, _ctx: &mut AppContext) -> bool {
            if list_key == "items" {
                self.list.select(Some(index))
            } else {
                false
            }
        }

        fn on_navigation_key(&mut self, key: &str, event: KeyEvent, _ctx: &mut AppContext) -> bool {
            if key == "items" {
                self.list.handle_key(event)
            } else {
                false
            }
        }

        fn on_scroll(
            &mut self,
            scroll_key: &str,
            delta_y: f32,
            _metrics: ScrollState,
            _ctx: &mut AppContext,
        ) -> bool {
            if scroll_key == "items" {
                let before = self.list.scroll_offset_y;
                (self.list.scroll_by(delta_y) - before).abs() > f32::EPSILON
            } else {
                false
            }
        }
    }

    #[test]
    fn fluent_window_mica_animation_and_virtual_listview() -> Result<()> {
        let mut window = FluentWindow::new(
            FluentWindowConfig::new("FORGE Phase 9C Integration Test")
                .size(720, 420)
                .visibility(WindowVisibility::Hidden)
                .initial_theme(ThemeMode::Dark)
                .backdrop(BackdropMaterial::Mica)
                .mock_clipboard(true),
            Phase9cTestApp::default(),
        )?;

        let backdrop = window.backdrop_status();
        assert_eq!(backdrop.requested, BackdropMaterial::Mica);
        assert_ne!(backdrop.applied, backdrop.fallback_solid);

        window
            .animations_mut()
            .animate_to("progress", 0.0, 1.0, 200.0, Easing::FluentDecelerate);
        let _ = window.advance_animations(0.0)?;
        assert!(window.animations().value_or("progress", -1.0).abs() < 0.001);
        let _ = window.advance_animations(100.0)?;
        let mid = window.animations().value_or("progress", -1.0);
        assert!(mid > 0.5 && mid < 1.0);
        let active = window.advance_animations(200.0)?;
        assert_eq!(active, 0);
        assert!((window.animations().value_or("progress", 0.0) - 1.0).abs() < 0.001);

        // Scroll deep into the 25,000-row ListView, click a row, press Down, verify UIA integrity.
        window.app_mut().list.set_scroll_offset(12_500.0 * 32.0);
        let _ = window.render_frame()?;
        let list_rect = window
            .last_scene()
            .and_then(|scene| scene.rect_by_key("items"));
        assert!(list_rect.is_some());
        if let Some(rect) = list_rect {
            let click_pt = Point::new(rect.x + 40.0, rect.y + 48.0);
            let _ = window.simulate_pointer_click(click_pt)?;
        }
        assert_eq!(window.app().list.selected_index, Some(12_501));
        let _ = window.simulate_key(KeyEvent::Down(forge_ui_core::Modifiers::NONE))?;
        assert_eq!(window.app().list.selected_index, Some(12_502));
        window.accessibility().verify_tree_integrity()?;
        let items = window
            .accessibility()
            .fragments_by_role(AccessibleRole::ListItem);
        assert!(items.len() <= 16);
        Ok(())
    }

    #[derive(Debug, Default)]
    struct DpiTrackingApp {
        observed_dpis: Vec<DpiScale>,
        last_view_dpi: Option<DpiScale>,
    }

    impl FluentApp for DpiTrackingApp {
        fn view(&self, ctx: &ViewContext<'_>) -> Widget {
            let _scale = ctx.dpi_scale();
            Widget::column(vec![
                Widget::text(format!("DPI: {}", ctx.dpi_scale()), TextStyle::Title),
                Widget::button("OK", ButtonVariant::Accent).key("ok_btn"),
            ])
            .padding(Edges::all(16.0))
        }

        fn on_action(&mut self, _action: &str, _ctx: &mut AppContext) {}

        fn on_dpi_changed(&mut self, dpi: DpiScale) {
            self.observed_dpis.push(dpi);
            self.last_view_dpi = Some(dpi);
        }
    }

    #[test]
    fn fluent_window_tracks_per_monitor_v2_dpi_transitions_and_live_theme() -> Result<()> {
        let mut window = FluentWindow::new(
            FluentWindowConfig::new("FORGE Phase 15B DPI & Theme Test")
                .size(960, 480)
                .visibility(WindowVisibility::Hidden)
                .mock_clipboard(true),
            DpiTrackingApp::default(),
        )?;

        // Initial theme automatically resolves live Windows 11 system theme info.
        let sys_info = query_system_theme()?;
        assert_eq!(
            window.theme().mode,
            crate::bridge::system_theme_info_to_mode(sys_info)
        );

        // Reject invalid 0 DPI transitions cleanly.
        assert!(window.simulate_dpi_change(0).is_err());

        // Transition across 100%, 125%, 150%, 175%, and 200% DPI and verify Direct2D DIP viewport scaling.
        for (raw_dpi, expected_factor) in [
            (96_u32, 1.0_f32),
            (120, 1.25),
            (144, 1.5),
            (168, 1.75),
            (192, 2.0),
        ] {
            let applied = window.simulate_dpi_change(raw_dpi)?;
            assert_eq!(applied.dpi(), raw_dpi);
            assert_eq!(window.dpi_scale(), applied);
            let frame = window.last_frame();
            assert!(frame.is_some());
            if let Some(stats) = frame {
                let expected_dip_w = 960.0 / expected_factor;
                let expected_dip_h = 480.0 / expected_factor;
                assert!(
                    (stats.dip_width - expected_dip_w).abs() < 1.5,
                    "at {raw_dpi} DPI expected dip_width ~{expected_dip_w}, got {}",
                    stats.dip_width
                );
                assert!(
                    (stats.dip_height - expected_dip_h).abs() < 1.5,
                    "at {raw_dpi} DPI expected dip_height ~{expected_dip_h}, got {}",
                    stats.dip_height
                );
            }
        }

        assert_eq!(window.app().observed_dpis.len(), 5);
        assert_eq!(window.app().last_view_dpi.map(DpiScale::dpi), Some(192));

        // High Contrast mode switch renders cleanly with WCAG AAA tokens.
        window.set_theme(ThemeMode::HighContrast)?;
        assert!(window.theme().is_high_contrast());
        let _ = window.render_frame()?;
        Ok(())
    }
}
