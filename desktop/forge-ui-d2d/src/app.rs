//! High-level [`FluentApp`] trait and [`FluentWindow`] runtime uniting `forge-ui-core`,
//! `forge-ui-fluent`, and `forge-windows` (`Direct2D` + `DirectWrite`).

use forge_foundation::Result;
use forge_ui_core::{InputState, KeyEvent, Point, PointerEvent, Size, UiEvent};
use forge_ui_fluent::{BuiltScene, FluentTheme, ThemeMode, Widget, build_scene};
use forge_windows::{
    CornerStyle, Direct2DSurface, DpiInfo, FrameStats, PlatformProbe, SurfaceBuilder, Win32Event,
    WindowSize, WindowVisibility, WindowsEnvironment,
};

use crate::bridge::{
    DirectWriteTextMeasurer, commands_to_primitives, mode_to_system_theme, physical_px_to_dip,
    system_theme_to_mode, translate_key,
};

/// Read-only environmental and rendering context supplied to [`FluentApp::view`].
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
}

/// Mutable action context supplied to [`FluentApp::on_action`].
#[derive(Debug, Default)]
pub struct AppContext {
    requested_theme: Option<ThemeMode>,
    toggle_theme_requested: bool,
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

    /// Optional notification invoked whenever the active [`ThemeMode`] changes.
    fn on_theme_changed(&mut self, _mode: ThemeMode) {}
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
    /// Whether the window can be resized interactively.
    pub resizable: bool,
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
            resizable: true,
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

    /// Sets whether the window is resizable.
    #[must_use]
    pub const fn resizable(mut self, resizable: bool) -> Self {
        self.resizable = resizable;
        self
    }
}

/// Native Windows 11 Fluent 2 application window backed by `Direct2D` and `DirectWrite`.
///
/// Supports both interactive execution (`run`) and deterministic headless/smoke-test
/// stepping (`render_frame`, `simulate_pointer_click`, `simulate_key`, `toggle_theme`,
/// `resize`).
#[derive(Debug)]
pub struct FluentWindow<A: FluentApp> {
    surface: Direct2DSurface,
    measurer: DirectWriteTextMeasurer,
    app: A,
    theme: FluentTheme,
    input_state: InputState,
    last_scene: Option<BuiltScene>,
    last_frame: Option<FrameStats>,
}

impl<A: FluentApp> FluentWindow<A> {
    /// Creates the native Win32 window, initializes `Direct2D`/`DirectWrite`, and synchronizes
    /// the initial Fluent 2 theme with the Windows 11 DWM titlebar.
    ///
    /// # Errors
    ///
    /// Returns a platform [`ForgeError`](forge_foundation::ForgeError) if DPI setup,
    /// window creation, or `Direct2D`/`DirectWrite` initialization fails.
    pub fn new(config: FluentWindowConfig, app: A) -> Result<Self> {
        let _ = PlatformProbe::enable_high_dpi()?;
        let env = PlatformProbe::inspect()?;
        let mode = config
            .initial_theme
            .unwrap_or_else(|| system_theme_to_mode(env.theme()));
        let theme = FluentTheme::for_mode(mode);

        let surface = SurfaceBuilder::new(config.title)
            .size(config.width, config.height)
            .visibility(config.visibility)
            .titlebar_theme(mode_to_system_theme(mode))
            .corners(CornerStyle::Rounded)
            .resizable(config.resizable)
            .build()?;
        let measurer = DirectWriteTextMeasurer::from_inner(surface.measurer());

        Ok(Self {
            surface,
            measurer,
            app,
            theme,
            input_state: InputState::new(),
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

    /// Queries the live window DPI.
    ///
    /// # Errors
    ///
    /// Returns a platform [`ForgeError`](forge_foundation::ForgeError) if querying DPI fails.
    pub fn window_dpi(&self) -> Result<DpiInfo> {
        self.surface.window_dpi()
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

    /// Builds the current Fluent 2 scene using real `DirectWrite` text measurement and
    /// renders its display list via `Direct2D`.
    ///
    /// # Errors
    ///
    /// Returns a platform [`ForgeError`](forge_foundation::ForgeError) if querying DPI or
    /// `Direct2D` rendering fails.
    pub fn render_frame(&mut self) -> Result<FrameStats> {
        let dpi = self.surface.window_dpi()?;
        let viewport = self.dip_size();
        let view_ctx = ViewContext {
            environment: self.surface.environment(),
            theme: &self.theme,
            dpi,
            viewport,
            frames_rendered: self.surface.frames_rendered(),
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

        let primitives = commands_to_primitives(&scene.commands);
        let stats = self.surface.render_primitives(&primitives)?;
        self.last_scene = Some(scene);
        self.last_frame = Some(stats);
        Ok(stats)
    }

    /// Switches to `mode`, synchronizes the Windows 11 DWM titlebar appearance, notifies
    /// the app, and requests a redraw.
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
        let events = self.last_scene.as_ref().map_or_default(|scene| {
            self.input_state
                .handle_pointer(PointerEvent::Move(point), &scene.interactive_nodes)
        });
        if !events.is_empty() {
            let _ = self.render_frame()?;
        }
        Ok(events)
    }

    /// Deterministically simulates a complete pointer click (`Move` -> `Down` -> `Up`) at
    /// `point` (in DIPs), dispatching any activated widget action to [`FluentApp::on_action`]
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
        if let Some(scene) = &self.last_scene {
            for pointer_ev in [
                PointerEvent::Move(point),
                PointerEvent::Down(point),
                PointerEvent::Up(point),
            ] {
                let emitted = self
                    .input_state
                    .handle_pointer(pointer_ev, &scene.interactive_nodes);
                for ev in &emitted {
                    if let UiEvent::Activated(node_id) = ev
                        && let Some(key) = scene.key_for_node(*node_id)
                    {
                        activated_keys.push(key.to_owned());
                    }
                }
                all_events.extend(emitted);
            }
        }

        self.dispatch_actions(&activated_keys)?;
        let _ = self.render_frame()?;
        Ok(all_events)
    }

    /// Deterministically simulates a [`KeyEvent`], dispatching any keyboard activation to
    /// [`FluentApp::on_action`] and re-rendering the updated `Direct2D` frame.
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
        let emitted = if let Some(scene) = &self.last_scene {
            let events = self.input_state.handle_key(key, &scene.interactive_nodes);
            for ev in &events {
                if let UiEvent::Activated(node_id) = ev
                    && let Some(action_key) = scene.key_for_node(*node_id)
                {
                    activated_keys.push(action_key.to_owned());
                }
            }
            events
        } else {
            Vec::new()
        };

        self.dispatch_actions(&activated_keys)?;
        let _ = self.render_frame()?;
        Ok(emitted)
    }

    /// Runs the interactive Win32 message loop until the window is closed, forwarding
    /// real pointer, keyboard, resize, DPI, and live Windows theme change events.
    ///
    /// # Errors
    ///
    /// Propagates any platform [`ForgeError`](forge_foundation::ForgeError) from Win32 or
    /// `Direct2D`.
    pub fn run(&mut self) -> Result<()> {
        let measurer = self.measurer.clone();
        let app = &mut self.app;
        let theme = &mut self.theme;
        let input_state = &mut self.input_state;
        let last_scene = &mut self.last_scene;
        let last_frame = &mut self.last_frame;

        self.surface.run_event_loop(|ctx, events| {
            let mut needs_render = last_scene.is_none();
            let mut activated_keys = Vec::new();
            let dpi = ctx.window_dpi()?;

            for event in events {
                process_win32_event(
                    *event,
                    dpi,
                    ctx,
                    app,
                    theme,
                    input_state,
                    last_scene.as_ref(),
                    &mut activated_keys,
                    &mut needs_render,
                );
            }

            if !activated_keys.is_empty() {
                apply_loop_actions(&activated_keys, ctx, app, theme);
                needs_render = true;
            }

            if needs_render {
                render_loop_frame(
                    ctx,
                    app,
                    theme,
                    input_state,
                    &measurer,
                    last_scene,
                    last_frame,
                )?;
            }
            Ok(())
        })
    }

    fn dispatch_actions(&mut self, actions: &[String]) -> Result<()> {
        if actions.is_empty() {
            return Ok(());
        }
        let mut action_ctx = AppContext::default();
        for action in actions {
            self.app.on_action(action, &mut action_ctx);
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

#[allow(clippy::too_many_arguments)]
fn process_win32_event<A: FluentApp>(
    event: Win32Event,
    dpi: DpiInfo,
    ctx: &forge_windows::SurfaceLoopContext<'_>,
    app: &mut A,
    theme: &mut FluentTheme,
    input_state: &mut InputState,
    last_scene: Option<&BuiltScene>,
    activated_keys: &mut Vec<String>,
    needs_render: &mut bool,
) {
    match event {
        Win32Event::PointerMove { x_px, y_px } => {
            if let Some(scene) = last_scene {
                let pt = physical_px_to_dip(x_px, y_px, dpi);
                let ui_events =
                    input_state.handle_pointer(PointerEvent::Move(pt), &scene.interactive_nodes);
                if !ui_events.is_empty() {
                    *needs_render = true;
                }
            }
        }
        Win32Event::PointerDown { x_px, y_px } => {
            if let Some(scene) = last_scene {
                let pt = physical_px_to_dip(x_px, y_px, dpi);
                let _ =
                    input_state.handle_pointer(PointerEvent::Down(pt), &scene.interactive_nodes);
                *needs_render = true;
            }
        }
        Win32Event::PointerUp { x_px, y_px } => {
            if let Some(scene) = last_scene {
                let pt = physical_px_to_dip(x_px, y_px, dpi);
                let ui_events =
                    input_state.handle_pointer(PointerEvent::Up(pt), &scene.interactive_nodes);
                collect_activated_keys(&ui_events, scene, activated_keys);
                *needs_render = true;
            }
        }
        Win32Event::PointerLeave => {
            if let Some(scene) = last_scene {
                let ui_events =
                    input_state.handle_pointer(PointerEvent::Leave, &scene.interactive_nodes);
                if !ui_events.is_empty() {
                    *needs_render = true;
                }
            }
        }
        Win32Event::KeyDown(win_key) => {
            if let (Some(key_ev), Some(scene)) = (translate_key(win_key), last_scene) {
                let ui_events = input_state.handle_key(key_ev, &scene.interactive_nodes);
                collect_activated_keys(&ui_events, scene, activated_keys);
                *needs_render = true;
            }
        }
        Win32Event::ThemeChanged(sys_theme) => {
            let new_mode = system_theme_to_mode(sys_theme);
            *theme = FluentTheme::for_mode(new_mode);
            let _ = ctx.set_titlebar_theme(sys_theme);
            app.on_theme_changed(new_mode);
            *needs_render = true;
        }
        Win32Event::Resized(_) | Win32Event::DpiChanged(_) | Win32Event::RedrawRequested => {
            *needs_render = true;
        }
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

fn apply_loop_actions<A: FluentApp>(
    activated_keys: &[String],
    ctx: &forge_windows::SurfaceLoopContext<'_>,
    app: &mut A,
    theme: &mut FluentTheme,
) {
    let mut action_ctx = AppContext::default();
    for action in activated_keys {
        app.on_action(action, &mut action_ctx);
    }
    if let Some(requested_mode) = action_ctx.requested_theme {
        *theme = FluentTheme::for_mode(requested_mode);
        let _ = ctx.set_titlebar_theme(mode_to_system_theme(requested_mode));
        app.on_theme_changed(requested_mode);
    } else if action_ctx.toggle_theme_requested {
        let toggled = theme.mode.toggled();
        *theme = FluentTheme::for_mode(toggled);
        let _ = ctx.set_titlebar_theme(mode_to_system_theme(toggled));
        app.on_theme_changed(toggled);
    }
    if action_ctx.close_requested {
        ctx.request_close();
    }
}

fn render_loop_frame<A: FluentApp>(
    ctx: &mut forge_windows::SurfaceLoopContext<'_>,
    app: &A,
    theme: &FluentTheme,
    input_state: &mut InputState,
    measurer: &DirectWriteTextMeasurer,
    last_scene: &mut Option<BuiltScene>,
    last_frame: &mut Option<FrameStats>,
) -> Result<()> {
    let (dip_w, dip_h) = ctx.dip_size();
    let viewport = Size::new(dip_w, dip_h);
    let live_dpi = ctx.window_dpi()?;
    let frame_count = last_frame.map_or(0, |f| f.frames_rendered);
    let view_ctx = ViewContext {
        environment: ctx.environment(),
        theme,
        dpi: live_dpi,
        viewport,
        frames_rendered: frame_count,
    };
    let root = app.view(&view_ctx);
    let scene = build_scene(&root, viewport, theme, input_state, measurer);
    input_state.reconcile(&scene.interactive_nodes);
    let primitives = commands_to_primitives(&scene.commands);
    let stats = ctx.render_primitives(&primitives)?;
    *last_scene = Some(scene);
    *last_frame = Some(stats);
    Ok(())
}

#[cfg(test)]
mod tests {
    use forge_ui_core::{Edges, Length};
    use forge_ui_fluent::{ButtonVariant, TextStyle};

    use super::*;

    #[derive(Debug, Default)]
    struct CounterTestApp {
        count: u32,
        theme_notifications: u32,
    }

    impl FluentApp for CounterTestApp {
        fn view(&self, _ctx: &ViewContext<'_>) -> Widget {
            Widget::column(vec![
                Widget::text(format!("Count: {}", self.count), TextStyle::Title),
                Widget::progress_bar(
                    f32::from(u16::try_from(self.count.min(10)).unwrap_or(10)) / 10.0,
                ),
                Widget::row(vec![
                    Widget::button("Increment", ButtonVariant::Accent).key("inc"),
                    Widget::button("Toggle Theme", ButtonVariant::Standard).key("theme"),
                    Widget::button("Disabled", ButtonVariant::Standard)
                        .enabled(false)
                        .key("disabled"),
                ]),
            ])
            .padding(Edges::all(20.0))
            .height(Length::Fill)
        }

        fn on_action(&mut self, action: &str, ctx: &mut AppContext) {
            match action {
                "inc" => self.count += 1,
                "theme" => ctx.toggle_theme(),
                _ => {}
            }
        }

        fn on_theme_changed(&mut self, _mode: ThemeMode) {
            self.theme_notifications += 1;
        }
    }

    #[test]
    fn fluent_window_renders_clicks_keyboard_toggles_theme_and_resizes() -> Result<()> {
        let mut window = FluentWindow::new(
            FluentWindowConfig::new("FORGE Phase 9A Integration Test")
                .size(720, 480)
                .visibility(WindowVisibility::Hidden)
                .initial_theme(ThemeMode::Dark),
            CounterTestApp::default(),
        )?;

        let frame1 = window.render_frame()?;
        assert_eq!(frame1.frames_rendered, 1);
        assert_eq!(window.app().count, 0);
        assert_eq!(window.theme().mode, ThemeMode::Dark);

        // Simulate clicking Increment button using its real hit-tested rect center.
        let inc_rect = window
            .last_scene()
            .and_then(|scene| scene.rect_by_key("inc"));
        assert!(inc_rect.is_some());
        if let Some(rect) = inc_rect {
            let events = window.simulate_pointer_click(rect.center())?;
            assert!(events.iter().any(|ev| matches!(ev, UiEvent::Activated(_))));
        }
        assert_eq!(window.app().count, 1);

        // Clicking disabled button must NOT activate or change state.
        let disabled_rect = window
            .last_scene()
            .and_then(|scene| scene.rect_by_key("disabled"));
        if let Some(rect) = disabled_rect {
            let events = window.simulate_pointer_click(rect.center())?;
            assert!(!events.iter().any(|ev| matches!(ev, UiEvent::Activated(_))));
        }
        assert_eq!(window.app().count, 1);

        // Keyboard Tab focuses first enabled button (`inc`), then Enter activates it (1 -> 2).
        let tab_events = window.simulate_key(KeyEvent::Tab)?;
        assert!(
            tab_events
                .iter()
                .any(|ev| matches!(ev, UiEvent::FocusChanged(Some(_))))
        );
        let key_events = window.simulate_key(KeyEvent::Enter)?;
        assert!(
            key_events
                .iter()
                .any(|ev| matches!(ev, UiEvent::Activated(_)))
        );
        assert_eq!(window.app().count, 2);

        // Toggle theme (Dark -> Light) and render updated frame.
        let toggled_mode = window.toggle_theme()?;
        assert_eq!(toggled_mode, ThemeMode::Light);
        assert_eq!(window.app().theme_notifications, 1);
        let frame_after_theme = window.render_frame()?;
        assert!(frame_after_theme.frames_rendered >= 4);

        // Resize window and re-render.
        let resized = window.resize(860, 540)?;
        assert_eq!(resized, WindowSize::new(860, 540));
        let frame_after_resize = window.render_frame()?;
        assert_eq!(frame_after_resize.pixel_width, 860);
        assert_eq!(frame_after_resize.pixel_height, 540);
        Ok(())
    }
}
