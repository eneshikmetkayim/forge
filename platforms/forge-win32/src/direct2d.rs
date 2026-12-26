//! `Direct2D` and `DirectWrite` rendering engine for native Win32 windows.

use serde::{Deserialize, Serialize};
use windows::Win32::Graphics::Direct2D::{ID2D1Factory, ID2D1HwndRenderTarget};
use windows::Win32::Graphics::DirectWrite::{IDWriteFactory, IDWriteTextFormat};

use crate::probe::DpiInfo;
use crate::window::{Win32Window, WindowSize};

/// Normalized RGBA color (`0.0..=1.0` per channel) for `Direct2D` brushes.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct ColorRgba {
    /// Red channel (`0.0..=1.0`).
    pub r: f32,
    /// Green channel (`0.0..=1.0`).
    pub g: f32,
    /// Blue channel (`0.0..=1.0`).
    pub b: f32,
    /// Alpha channel (`0.0..=1.0`).
    pub a: f32,
}

impl ColorRgba {
    /// Creates an RGBA color from normalized floating-point channels.
    pub const fn new(r: f32, g: f32, b: f32, a: f32) -> Self {
        Self { r, g, b, a }
    }

    /// Creates an opaque RGB color from 8-bit sRGB channels (`0..=255`).
    pub fn from_rgb_u8(r: u8, g: u8, b: u8) -> Self {
        Self {
            r: f32::from(r) / 255.0,
            g: f32::from(g) / 255.0,
            b: f32::from(b) / 255.0,
            a: 1.0,
        }
    }
}

/// Fluent 2 typography ramp slot backed by `DirectWrite` (`Segoe UI`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TextStyleKind {
    /// 12 DIP Regular caption and badge label.
    Caption,
    /// 14 DIP Regular body text.
    Body,
    /// 14 DIP semi-bold emphasized body and button text.
    BodyStrong,
    /// 20 DIP semi-bold section subtitle.
    Subtitle,
    /// 28 DIP semi-bold page title.
    Title,
    /// 40 DIP semi-bold hero display heading.
    Display,
}

/// Horizontal text alignment mapped to `DWRITE_TEXT_ALIGNMENT`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TextAlignment {
    /// Leading-edge alignment (left in LTR layouts).
    #[default]
    Leading,
    /// Centered horizontally and vertically inside the target rectangle.
    Center,
    /// Trailing-edge alignment (right in LTR layouts).
    Trailing,
}

/// Measured `DirectWrite` layout dimensions in device-independent pixels (DIPs).
#[derive(Debug, Clone, Copy, Default, PartialEq, Serialize, Deserialize)]
pub struct TextMetrics {
    /// Measured text width in DIPs.
    pub width: f32,
    /// Measured text height in DIPs.
    pub height: f32,
}

/// General `Direct2D` + `DirectWrite` display-list drawing primitive in DIPs.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum DrawPrimitive {
    /// Clears the render target with a solid color.
    Clear(ColorRgba),
    /// Fills a rounded rectangle.
    FillRoundedRect {
        /// Left coordinate in DIPs.
        x: f32,
        /// Top coordinate in DIPs.
        y: f32,
        /// Width in DIPs.
        width: f32,
        /// Height in DIPs.
        height: f32,
        /// Horizontal corner radius in DIPs.
        radius_x: f32,
        /// Vertical corner radius in DIPs.
        radius_y: f32,
        /// Fill brush color.
        color: ColorRgba,
    },
    /// Strokes the border of a rounded rectangle.
    StrokeRoundedRect {
        /// Left coordinate in DIPs.
        x: f32,
        /// Top coordinate in DIPs.
        y: f32,
        /// Width in DIPs.
        width: f32,
        /// Height in DIPs.
        height: f32,
        /// Horizontal corner radius in DIPs.
        radius_x: f32,
        /// Vertical corner radius in DIPs.
        radius_y: f32,
        /// Stroke brush color.
        color: ColorRgba,
        /// Stroke thickness in DIPs.
        stroke_width: f32,
    },
    /// Draws UTF-8 text formatted with a `DirectWrite` typography ramp style.
    DrawText {
        /// Left coordinate in DIPs.
        x: f32,
        /// Top coordinate in DIPs.
        y: f32,
        /// Layout box width in DIPs.
        width: f32,
        /// Layout box height in DIPs.
        height: f32,
        /// UTF-8 text to render.
        text: String,
        /// Typography ramp style.
        style: TextStyleKind,
        /// Foreground brush color.
        color: ColorRgba,
        /// Text alignment within the layout rectangle.
        align: TextAlignment,
    },
    /// Draws a straight line segment between `(x1, y1)` and `(x2, y2)`.
    DrawLine {
        /// Start X in DIPs.
        x1: f32,
        /// Start Y in DIPs.
        y1: f32,
        /// End X in DIPs.
        x2: f32,
        /// End Y in DIPs.
        y2: f32,
        /// Line brush color.
        color: ColorRgba,
        /// Stroke thickness in DIPs.
        stroke_width: f32,
    },
    /// Pushes an axis-aligned clip rectangle onto the `Direct2D` clip stack.
    PushClip {
        /// Left coordinate in DIPs.
        x: f32,
        /// Top coordinate in DIPs.
        y: f32,
        /// Clip width in DIPs.
        width: f32,
        /// Clip height in DIPs.
        height: f32,
    },
    /// Pops the most recently pushed axis-aligned clip rectangle.
    PopClip,
}

/// Theme color palette consumed by [`HwndRenderer::render_frame`].
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct FramePalette {
    /// Window canvas background color.
    pub background: ColorRgba,
    /// Elevated rounded card fill color.
    pub card_fill: ColorRgba,
    /// Subtle card border and divider color.
    pub card_border: ColorRgba,
    /// Windows 11 Fluent accent color.
    pub accent: ColorRgba,
    /// Primary foreground text color.
    pub text_primary: ColorRgba,
    /// Secondary muted foreground text color.
    pub text_secondary: ColorRgba,
    /// Status badge pill background color.
    pub badge_fill: ColorRgba,
    /// Status badge pill text color.
    pub badge_text: ColorRgba,
}

/// Textual content rendered into a Fluent-inspired FORGE frame by [`HwndRenderer`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FrameContent {
    /// Primary headline rendered at the top of the card.
    pub title: String,
    /// Secondary subtitle displayed beneath the headline.
    pub subtitle: String,
    /// Short pill badge label displayed in the card header (e.g. `"WINDOWS 11 · DIRECT2D"`).
    pub status_badge: String,
    /// Structured telemetry/status rows rendered in the card body.
    pub info_lines: Vec<String>,
    /// Footer caption rendered along the bottom of the card.
    pub footer: String,
}

/// Telemetry returned after a successful `BeginDraw` -> draw -> `EndDraw` cycle.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct FrameStats {
    /// Render target pixel width.
    pub pixel_width: u32,
    /// Render target pixel height.
    pub pixel_height: u32,
    /// Render target width in device-independent pixels (DIPs).
    pub dip_width: f32,
    /// Render target height in device-independent pixels (DIPs).
    pub dip_height: f32,
    /// Cumulative number of completed frames rendered by this [`HwndRenderer`].
    pub frames_rendered: u64,
}

/// Owns the initialized `ID2D1Factory`, `IDWriteFactory`, and Fluent 2 `DirectWrite`
/// typography ramp formats.
#[derive(Debug, Clone)]
pub struct Direct2DContext {
    d2d_factory: ID2D1Factory,
    dwrite_factory: IDWriteFactory,
    ramp_formats: RampTextFormats,
}

impl Direct2DContext {
    /// Initializes single-threaded `Direct2D` (`ID2D1Factory`) and shared `DirectWrite`
    /// (`IDWriteFactory`) factories.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`](forge_foundation::ForgeError) in
    /// [`ErrorDomain::Platform`](forge_foundation::ErrorDomain::Platform) if either COM
    /// factory or text format fails to initialize.
    pub fn new() -> forge_foundation::Result<Self> {
        let (d2d_factory, dwrite_factory) = ffi::create_factories()?;
        let ramp_formats = ffi::create_ramp_text_formats(&dwrite_factory)?;
        Ok(Self {
            d2d_factory,
            dwrite_factory,
            ramp_formats,
        })
    }

    /// Measures `text` with `DirectWrite` using the specified [`TextStyleKind`] and
    /// `max_width` wrapping constraint in DIPs.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`](forge_foundation::ForgeError) in
    /// [`ErrorDomain::Platform`](forge_foundation::ErrorDomain::Platform) if
    /// `IDWriteFactory::CreateTextLayout` or `GetMetrics` fails.
    pub fn measure_text(
        &self,
        text: &str,
        style: TextStyleKind,
        max_width: f32,
    ) -> forge_foundation::Result<TextMetrics> {
        let format = self.ramp_formats.get(style, TextAlignment::Leading);
        ffi::measure_text(&self.dwrite_factory, format, text, max_width)
    }

    /// Creates an [`HwndRenderer`] bound to the given native [`Win32Window`].
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`](forge_foundation::ForgeError) in
    /// [`ErrorDomain::Platform`](forge_foundation::ErrorDomain::Platform) if creating the
    /// `ID2D1HwndRenderTarget` or `DirectWrite` text formats fails.
    pub fn create_hwnd_renderer(
        &self,
        window: &Win32Window,
    ) -> forge_foundation::Result<HwndRenderer> {
        let size = window.client_size()?;
        let dpi = window.dpi()?;
        let render_target =
            ffi::create_hwnd_render_target(&self.d2d_factory, window.hwnd(), size, dpi)?;
        let formats = ffi::create_text_formats(&self.dwrite_factory)?;

        Ok(HwndRenderer {
            d2d_factory: self.d2d_factory.clone(),
            dwrite_factory: self.dwrite_factory.clone(),
            hwnd: window.hwnd(),
            render_target,
            formats,
            ramp_formats: self.ramp_formats.clone(),
            pixel_size: size,
            dpi,
            frames_rendered: 0,
        })
    }
}

#[derive(Debug, Clone)]
struct TextFormats {
    title: IDWriteTextFormat,
    subtitle: IDWriteTextFormat,
    badge: IDWriteTextFormat,
    body: IDWriteTextFormat,
    footer: IDWriteTextFormat,
}

#[derive(Debug, Clone)]
struct AlignedTextFormats {
    leading: IDWriteTextFormat,
    center: IDWriteTextFormat,
    trailing: IDWriteTextFormat,
}

impl AlignedTextFormats {
    const fn get(&self, align: TextAlignment) -> &IDWriteTextFormat {
        match align {
            TextAlignment::Leading => &self.leading,
            TextAlignment::Center => &self.center,
            TextAlignment::Trailing => &self.trailing,
        }
    }
}

#[derive(Debug, Clone)]
struct RampTextFormats {
    caption: AlignedTextFormats,
    body: AlignedTextFormats,
    body_strong: AlignedTextFormats,
    subtitle: AlignedTextFormats,
    title: AlignedTextFormats,
    display: AlignedTextFormats,
}

impl RampTextFormats {
    const fn get(&self, style: TextStyleKind, align: TextAlignment) -> &IDWriteTextFormat {
        match style {
            TextStyleKind::Caption => self.caption.get(align),
            TextStyleKind::Body => self.body.get(align),
            TextStyleKind::BodyStrong => self.body_strong.get(align),
            TextStyleKind::Subtitle => self.subtitle.get(align),
            TextStyleKind::Title => self.title.get(align),
            TextStyleKind::Display => self.display.get(align),
        }
    }
}

/// Per-window `Direct2D` + `DirectWrite` renderer backed by `ID2D1HwndRenderTarget`.
#[derive(Debug)]
pub struct HwndRenderer {
    d2d_factory: ID2D1Factory,
    dwrite_factory: IDWriteFactory,
    hwnd: windows::Win32::Foundation::HWND,
    render_target: ID2D1HwndRenderTarget,
    formats: TextFormats,
    ramp_formats: RampTextFormats,
    pixel_size: WindowSize,
    dpi: DpiInfo,
    frames_rendered: u64,
}

impl HwndRenderer {
    /// Resizes the underlying `ID2D1HwndRenderTarget` in response to `WM_SIZE`.
    ///
    /// Minimized zero-sized events are ignored safely so the render target remains valid.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`](forge_foundation::ForgeError) in
    /// [`ErrorDomain::Platform`](forge_foundation::ErrorDomain::Platform) if
    /// `ID2D1HwndRenderTarget::Resize` fails.
    pub fn resize(&mut self, size: WindowSize) -> forge_foundation::Result<()> {
        if size.is_empty() {
            return Ok(());
        }
        ffi::resize_render_target(&self.render_target, size)?;
        self.pixel_size = size;
        Ok(())
    }

    /// Updates the `Direct2D` render target DPI (`SetDpi`).
    pub fn set_dpi(&mut self, dpi: DpiInfo) {
        ffi::set_render_target_dpi(&self.render_target, dpi);
        self.dpi = dpi;
    }

    /// Returns the current render target size in physical pixels.
    pub const fn pixel_size(&self) -> WindowSize {
        self.pixel_size
    }

    /// Returns the current render target size in device-independent pixels (DIPs).
    pub fn dip_size(&self) -> (f32, f32) {
        ffi::get_render_target_dip_size(&self.render_target)
    }

    /// Returns the cumulative count of completed frames rendered so far.
    pub const fn frames_rendered(&self) -> u64 {
        self.frames_rendered
    }

    /// Measures `text` with `DirectWrite` using `style` and `max_width` DIPs.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`](forge_foundation::ForgeError) in
    /// [`ErrorDomain::Platform`](forge_foundation::ErrorDomain::Platform) if
    /// `DirectWrite` text layout measurement fails.
    pub fn measure_text(
        &self,
        text: &str,
        style: TextStyleKind,
        max_width: f32,
    ) -> forge_foundation::Result<TextMetrics> {
        let format = self.ramp_formats.get(style, TextAlignment::Leading);
        ffi::measure_text(&self.dwrite_factory, format, text, max_width)
    }

    /// Replays a general [`DrawPrimitive`] display list using `Direct2D` and `DirectWrite`.
    ///
    /// Automatically recreates the render target once if Windows signals
    /// `D2DERR_RECREATE_TARGET`.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`](forge_foundation::ForgeError) in
    /// [`ErrorDomain::Platform`](forge_foundation::ErrorDomain::Platform) if brush
    /// creation or `EndDraw` fails.
    pub fn render_display_list(
        &mut self,
        primitives: &[DrawPrimitive],
    ) -> forge_foundation::Result<FrameStats> {
        let needs_recreate =
            ffi::draw_display_list(&self.render_target, &self.ramp_formats, primitives)?;
        if needs_recreate {
            self.render_target = ffi::create_hwnd_render_target(
                &self.d2d_factory,
                self.hwnd,
                self.pixel_size,
                self.dpi,
            )?;
            let _second_attempt =
                ffi::draw_display_list(&self.render_target, &self.ramp_formats, primitives)?;
        }

        self.frames_rendered = self.frames_rendered.saturating_add(1);
        let (dip_width, dip_height) = self.dip_size();

        Ok(FrameStats {
            pixel_width: self.pixel_size.width,
            pixel_height: self.pixel_size.height,
            dip_width,
            dip_height,
            frames_rendered: self.frames_rendered,
        })
    }

    /// Renders a complete theme-aware Fluent-inspired Windows 11 frame using `Direct2D`
    /// geometry and `DirectWrite` typography (`BeginDraw` -> draw -> `EndDraw`).
    ///
    /// If Windows signals `D2DERR_RECREATE_TARGET`, the render target is recreated once
    /// automatically and the frame is retried.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`](forge_foundation::ForgeError) in
    /// [`ErrorDomain::Platform`](forge_foundation::ErrorDomain::Platform) if brush
    /// creation or `EndDraw` fails.
    pub fn render_frame(
        &mut self,
        palette: &FramePalette,
        content: &FrameContent,
    ) -> forge_foundation::Result<FrameStats> {
        let needs_recreate = ffi::draw_frame(&self.render_target, &self.formats, palette, content)?;
        if needs_recreate {
            self.render_target = ffi::create_hwnd_render_target(
                &self.d2d_factory,
                self.hwnd,
                self.pixel_size,
                self.dpi,
            )?;
            let _second_attempt =
                ffi::draw_frame(&self.render_target, &self.formats, palette, content)?;
        }

        self.frames_rendered = self.frames_rendered.saturating_add(1);
        let (dip_width, dip_height) = self.dip_size();

        Ok(FrameStats {
            pixel_width: self.pixel_size.width,
            pixel_height: self.pixel_size.height,
            dip_width,
            dip_height,
            frames_rendered: self.frames_rendered,
        })
    }
}

#[allow(unsafe_code)]
mod ffi {
    use windows::Foundation::Numerics::Vector2;
    use windows::Win32::Foundation::{D2DERR_RECREATE_TARGET, HWND};
    use windows::Win32::Graphics::Direct2D::Common::{
        D2D_RECT_F, D2D_SIZE_U, D2D1_ALPHA_MODE_UNKNOWN, D2D1_COLOR_F, D2D1_PIXEL_FORMAT,
    };
    use windows::Win32::Graphics::Direct2D::{
        D2D1_ANTIALIAS_MODE_PER_PRIMITIVE, D2D1_DRAW_TEXT_OPTIONS_CLIP,
        D2D1_FACTORY_TYPE_SINGLE_THREADED, D2D1_FEATURE_LEVEL_DEFAULT,
        D2D1_HWND_RENDER_TARGET_PROPERTIES, D2D1_PRESENT_OPTIONS_NONE,
        D2D1_RENDER_TARGET_PROPERTIES, D2D1_RENDER_TARGET_TYPE_DEFAULT,
        D2D1_RENDER_TARGET_USAGE_NONE, D2D1_ROUNDED_RECT, D2D1CreateFactory, ID2D1Factory,
        ID2D1HwndRenderTarget, ID2D1SolidColorBrush,
    };
    use windows::Win32::Graphics::DirectWrite::{
        DWRITE_FACTORY_TYPE_SHARED, DWRITE_FONT_STRETCH_NORMAL, DWRITE_FONT_STYLE_NORMAL,
        DWRITE_FONT_WEIGHT, DWRITE_FONT_WEIGHT_REGULAR, DWRITE_FONT_WEIGHT_SEMI_BOLD,
        DWRITE_MEASURING_MODE_NATURAL, DWRITE_PARAGRAPH_ALIGNMENT_CENTER,
        DWRITE_PARAGRAPH_ALIGNMENT_NEAR, DWRITE_TEXT_ALIGNMENT_CENTER,
        DWRITE_TEXT_ALIGNMENT_LEADING, DWRITE_TEXT_ALIGNMENT_TRAILING, DWRITE_TEXT_METRICS,
        DWriteCreateFactory, IDWriteFactory, IDWriteTextFormat,
    };
    use windows::Win32::Graphics::Dxgi::Common::DXGI_FORMAT_UNKNOWN;
    use windows_core::w;

    use super::{
        AlignedTextFormats, ColorRgba, DrawPrimitive, FrameContent, FramePalette, RampTextFormats,
        TextAlignment, TextFormats, TextMetrics,
    };
    use crate::error::{PLATFORM_CODE_DIRECT2D, from_windows_error};
    use crate::probe::DpiInfo;
    use crate::window::WindowSize;

    const fn to_d2d_color(color: ColorRgba) -> D2D1_COLOR_F {
        D2D1_COLOR_F {
            r: color.r,
            g: color.g,
            b: color.b,
            a: color.a,
        }
    }

    pub(super) fn create_factories() -> forge_foundation::Result<(ID2D1Factory, IDWriteFactory)> {
        // SAFETY: `D2D1CreateFactory` creates a new single-threaded `ID2D1Factory` COM
        // object with no shared mutable state; `None` requests default factory options.
        let d2d_factory: ID2D1Factory =
            unsafe { D2D1CreateFactory(D2D1_FACTORY_TYPE_SINGLE_THREADED, None) }.map_err(
                |err| from_windows_error(PLATFORM_CODE_DIRECT2D, "D2D1CreateFactory", err),
            )?;

        // SAFETY: `DWriteCreateFactory` creates a shared `IDWriteFactory` COM object.
        let dwrite_factory: IDWriteFactory = unsafe {
            DWriteCreateFactory(DWRITE_FACTORY_TYPE_SHARED)
        }
        .map_err(|err| from_windows_error(PLATFORM_CODE_DIRECT2D, "DWriteCreateFactory", err))?;

        Ok((d2d_factory, dwrite_factory))
    }

    pub(super) fn create_hwnd_render_target(
        factory: &ID2D1Factory,
        hwnd: HWND,
        size: WindowSize,
        dpi: DpiInfo,
    ) -> forge_foundation::Result<ID2D1HwndRenderTarget> {
        let dpi_f32 = f32::from(u16::try_from(dpi.dpi()).unwrap_or(u16::MAX));
        let rt_props = D2D1_RENDER_TARGET_PROPERTIES {
            r#type: D2D1_RENDER_TARGET_TYPE_DEFAULT,
            pixelFormat: D2D1_PIXEL_FORMAT {
                format: DXGI_FORMAT_UNKNOWN,
                alphaMode: D2D1_ALPHA_MODE_UNKNOWN,
            },
            dpiX: dpi_f32,
            dpiY: dpi_f32,
            usage: D2D1_RENDER_TARGET_USAGE_NONE,
            minLevel: D2D1_FEATURE_LEVEL_DEFAULT,
        };
        let hwnd_props = D2D1_HWND_RENDER_TARGET_PROPERTIES {
            hwnd,
            pixelSize: D2D_SIZE_U {
                width: size.width.max(1),
                height: size.height.max(1),
            },
            presentOptions: D2D1_PRESENT_OPTIONS_NONE,
        };

        // SAFETY: `factory` is a valid `ID2D1Factory`, `hwnd` is a valid top-level window
        // handle, and both property structs are stack-allocated and fully initialized.
        unsafe { factory.CreateHwndRenderTarget(&raw const rt_props, &raw const hwnd_props) }
            .map_err(|err| {
                from_windows_error(
                    PLATFORM_CODE_DIRECT2D,
                    "ID2D1Factory::CreateHwndRenderTarget",
                    err,
                )
            })
    }

    fn make_aligned_text_format(
        dwrite: &IDWriteFactory,
        weight: DWRITE_FONT_WEIGHT,
        size: f32,
        align: TextAlignment,
    ) -> forge_foundation::Result<IDWriteTextFormat> {
        // SAFETY: `dwrite` is a valid `IDWriteFactory`; `"Segoe UI"` and `"en-us"` are
        // valid `'static` UTF-16 null-terminated literals.
        let format = unsafe {
            dwrite.CreateTextFormat(
                w!("Segoe UI"),
                None,
                weight,
                DWRITE_FONT_STYLE_NORMAL,
                DWRITE_FONT_STRETCH_NORMAL,
                size,
                w!("en-us"),
            )
        }
        .map_err(|err| {
            from_windows_error(
                PLATFORM_CODE_DIRECT2D,
                "IDWriteFactory::CreateTextFormat",
                err,
            )
        })?;

        let (text_align, para_align) = match align {
            TextAlignment::Leading => (
                DWRITE_TEXT_ALIGNMENT_LEADING,
                DWRITE_PARAGRAPH_ALIGNMENT_NEAR,
            ),
            TextAlignment::Center => (
                DWRITE_TEXT_ALIGNMENT_CENTER,
                DWRITE_PARAGRAPH_ALIGNMENT_CENTER,
            ),
            TextAlignment::Trailing => (
                DWRITE_TEXT_ALIGNMENT_TRAILING,
                DWRITE_PARAGRAPH_ALIGNMENT_NEAR,
            ),
        };

        // SAFETY: `format` is a valid `IDWriteTextFormat` created above.
        unsafe {
            format.SetTextAlignment(text_align).map_err(|err| {
                from_windows_error(PLATFORM_CODE_DIRECT2D, "SetTextAlignment", err)
            })?;
            format.SetParagraphAlignment(para_align).map_err(|err| {
                from_windows_error(PLATFORM_CODE_DIRECT2D, "SetParagraphAlignment", err)
            })?;
        }

        Ok(format)
    }

    fn make_aligned_triplet(
        dwrite: &IDWriteFactory,
        weight: DWRITE_FONT_WEIGHT,
        size: f32,
    ) -> forge_foundation::Result<AlignedTextFormats> {
        Ok(AlignedTextFormats {
            leading: make_aligned_text_format(dwrite, weight, size, TextAlignment::Leading)?,
            center: make_aligned_text_format(dwrite, weight, size, TextAlignment::Center)?,
            trailing: make_aligned_text_format(dwrite, weight, size, TextAlignment::Trailing)?,
        })
    }

    pub(super) fn create_ramp_text_formats(
        dwrite: &IDWriteFactory,
    ) -> forge_foundation::Result<RampTextFormats> {
        Ok(RampTextFormats {
            caption: make_aligned_triplet(dwrite, DWRITE_FONT_WEIGHT_REGULAR, 12.0)?,
            body: make_aligned_triplet(dwrite, DWRITE_FONT_WEIGHT_REGULAR, 14.0)?,
            body_strong: make_aligned_triplet(dwrite, DWRITE_FONT_WEIGHT_SEMI_BOLD, 14.0)?,
            subtitle: make_aligned_triplet(dwrite, DWRITE_FONT_WEIGHT_SEMI_BOLD, 20.0)?,
            title: make_aligned_triplet(dwrite, DWRITE_FONT_WEIGHT_SEMI_BOLD, 28.0)?,
            display: make_aligned_triplet(dwrite, DWRITE_FONT_WEIGHT_SEMI_BOLD, 40.0)?,
        })
    }

    pub(super) fn create_text_formats(
        dwrite: &IDWriteFactory,
    ) -> forge_foundation::Result<TextFormats> {
        Ok(TextFormats {
            title: make_aligned_text_format(
                dwrite,
                DWRITE_FONT_WEIGHT_SEMI_BOLD,
                24.0,
                TextAlignment::Leading,
            )?,
            subtitle: make_aligned_text_format(
                dwrite,
                DWRITE_FONT_WEIGHT_REGULAR,
                14.0,
                TextAlignment::Leading,
            )?,
            badge: make_aligned_text_format(
                dwrite,
                DWRITE_FONT_WEIGHT_SEMI_BOLD,
                11.0,
                TextAlignment::Center,
            )?,
            body: make_aligned_text_format(
                dwrite,
                DWRITE_FONT_WEIGHT_REGULAR,
                13.5,
                TextAlignment::Leading,
            )?,
            footer: make_aligned_text_format(
                dwrite,
                DWRITE_FONT_WEIGHT_REGULAR,
                11.5,
                TextAlignment::Leading,
            )?,
        })
    }

    pub(super) fn measure_text(
        dwrite: &IDWriteFactory,
        format: &IDWriteTextFormat,
        text: &str,
        max_width: f32,
    ) -> forge_foundation::Result<TextMetrics> {
        let utf16: Vec<u16> = text.encode_utf16().collect();
        let bounded_w = if max_width.is_finite() && max_width > 0.0 {
            max_width
        } else {
            100_000.0
        };

        // SAFETY: `dwrite` and `format` are valid `DirectWrite` COM interfaces and `utf16`
        // remains alive for the synchronous `CreateTextLayout` call.
        let layout = unsafe { dwrite.CreateTextLayout(&utf16, format, bounded_w, 100_000.0) }
            .map_err(|err| {
                from_windows_error(
                    PLATFORM_CODE_DIRECT2D,
                    "IDWriteFactory::CreateTextLayout",
                    err,
                )
            })?;

        let mut metrics = DWRITE_TEXT_METRICS::default();
        // SAFETY: `layout` is a valid `IDWriteTextLayout` and `metrics` is a valid
        // stack-allocated out parameter.
        unsafe { layout.GetMetrics(&raw mut metrics) }.map_err(|err| {
            from_windows_error(PLATFORM_CODE_DIRECT2D, "IDWriteTextLayout::GetMetrics", err)
        })?;

        Ok(TextMetrics {
            width: metrics.widthIncludingTrailingWhitespace.ceil(),
            height: metrics.height.ceil(),
        })
    }

    pub(super) fn resize_render_target(
        target: &ID2D1HwndRenderTarget,
        size: WindowSize,
    ) -> forge_foundation::Result<()> {
        let pixel_size = D2D_SIZE_U {
            width: size.width.max(1),
            height: size.height.max(1),
        };
        // SAFETY: `target` is a valid `ID2D1HwndRenderTarget` and `pixel_size` is a
        // properly initialized stack-local `D2D_SIZE_U`.
        unsafe { target.Resize(&raw const pixel_size) }.map_err(|err| {
            from_windows_error(PLATFORM_CODE_DIRECT2D, "ID2D1HwndRenderTarget::Resize", err)
        })
    }

    pub(super) fn set_render_target_dpi(target: &ID2D1HwndRenderTarget, dpi: DpiInfo) {
        let dpi_f32 = f32::from(u16::try_from(dpi.dpi()).unwrap_or(u16::MAX));
        // SAFETY: `target` is a valid `ID2D1HwndRenderTarget`.
        unsafe {
            target.SetDpi(dpi_f32, dpi_f32);
        }
    }

    pub(super) fn get_render_target_dip_size(target: &ID2D1HwndRenderTarget) -> (f32, f32) {
        // SAFETY: `target` is a valid `ID2D1HwndRenderTarget`.
        let size = unsafe { target.GetSize() };
        (size.width, size.height)
    }

    fn make_brush(
        target: &ID2D1HwndRenderTarget,
        color: ColorRgba,
    ) -> forge_foundation::Result<ID2D1SolidColorBrush> {
        let d2d_color = to_d2d_color(color);
        // SAFETY: `target` is a valid `ID2D1HwndRenderTarget` and `d2d_color` is a valid
        // stack-local `D2D1_COLOR_F`.
        unsafe { target.CreateSolidColorBrush(&raw const d2d_color, None) }.map_err(|err| {
            from_windows_error(
                PLATFORM_CODE_DIRECT2D,
                "ID2D1RenderTarget::CreateSolidColorBrush",
                err,
            )
        })
    }

    fn draw_utf16_text(
        target: &ID2D1HwndRenderTarget,
        text: &str,
        format: &IDWriteTextFormat,
        rect: D2D_RECT_F,
        brush: &ID2D1SolidColorBrush,
    ) {
        let utf16: Vec<u16> = text.encode_utf16().collect();
        // SAFETY: `target`, `format`, and `brush` are valid Direct2D/DirectWrite COM
        // interfaces created for the current frame; `utf16` and `rect` remain valid for
        // the synchronous duration of `DrawText`.
        unsafe {
            target.DrawText(
                &utf16,
                format,
                &raw const rect,
                brush,
                D2D1_DRAW_TEXT_OPTIONS_CLIP,
                DWRITE_MEASURING_MODE_NATURAL,
            );
        }
    }

    const fn make_rect(x: f32, y: f32, width: f32, height: f32) -> D2D_RECT_F {
        D2D_RECT_F {
            left: x,
            top: y,
            right: x + width,
            bottom: y + height,
        }
    }

    const fn make_rounded_rect(
        x: f32,
        y: f32,
        width: f32,
        height: f32,
        radius_x: f32,
        radius_y: f32,
    ) -> D2D1_ROUNDED_RECT {
        D2D1_ROUNDED_RECT {
            rect: make_rect(x, y, width, height),
            radiusX: radius_x,
            radiusY: radius_y,
        }
    }

    fn execute_primitive(
        target: &ID2D1HwndRenderTarget,
        ramp_formats: &RampTextFormats,
        brush: &ID2D1SolidColorBrush,
        primitive: &DrawPrimitive,
        clip_depth: &mut usize,
    ) {
        match primitive {
            DrawPrimitive::Clear(color) => {
                let d2d_color = to_d2d_color(*color);
                // SAFETY: Called inside an active `BeginDraw`..`EndDraw` batch.
                unsafe { target.Clear(Some(&raw const d2d_color)) };
            }
            DrawPrimitive::FillRoundedRect {
                x,
                y,
                width,
                height,
                radius_x,
                radius_y,
                color,
            } => {
                let d2d_color = to_d2d_color(*color);
                let rounded = make_rounded_rect(*x, *y, *width, *height, *radius_x, *radius_y);
                // SAFETY: `brush` and `target` are valid within the active draw batch.
                unsafe {
                    brush.SetColor(&raw const d2d_color);
                    target.FillRoundedRectangle(&raw const rounded, brush);
                }
            }
            DrawPrimitive::StrokeRoundedRect {
                x,
                y,
                width,
                height,
                radius_x,
                radius_y,
                color,
                stroke_width,
            } => {
                let d2d_color = to_d2d_color(*color);
                let rounded = make_rounded_rect(*x, *y, *width, *height, *radius_x, *radius_y);
                // SAFETY: `brush` and `target` are valid within the active draw batch.
                unsafe {
                    brush.SetColor(&raw const d2d_color);
                    target.DrawRoundedRectangle(&raw const rounded, brush, *stroke_width, None);
                }
            }
            DrawPrimitive::DrawText {
                x,
                y,
                width,
                height,
                text,
                style,
                color,
                align,
            } => {
                let d2d_color = to_d2d_color(*color);
                // SAFETY: `brush` is valid for the current render target.
                unsafe { brush.SetColor(&raw const d2d_color) };
                draw_utf16_text(
                    target,
                    text,
                    ramp_formats.get(*style, *align),
                    make_rect(*x, *y, *width, *height),
                    brush,
                );
            }
            DrawPrimitive::DrawLine {
                x1,
                y1,
                x2,
                y2,
                color,
                stroke_width,
            } => {
                let d2d_color = to_d2d_color(*color);
                let p0 = Vector2 { x: *x1, y: *y1 };
                let p1 = Vector2 { x: *x2, y: *y2 };
                // SAFETY: `brush` and `target` are valid within the active draw batch.
                unsafe {
                    brush.SetColor(&raw const d2d_color);
                    target.DrawLine(p0, p1, brush, *stroke_width, None);
                }
            }
            DrawPrimitive::PushClip {
                x,
                y,
                width,
                height,
            } => {
                let clip_rect = make_rect(*x, *y, *width, *height);
                // SAFETY: Balanced with `PopAxisAlignedClip` before `EndDraw`.
                unsafe {
                    target.PushAxisAlignedClip(
                        &raw const clip_rect,
                        D2D1_ANTIALIAS_MODE_PER_PRIMITIVE,
                    );
                }
                *clip_depth += 1;
            }
            DrawPrimitive::PopClip => {
                if *clip_depth > 0 {
                    // SAFETY: `*clip_depth > 0` guarantees a matching pushed clip.
                    unsafe { target.PopAxisAlignedClip() };
                    *clip_depth -= 1;
                }
            }
        }
    }

    pub(super) fn draw_display_list(
        target: &ID2D1HwndRenderTarget,
        ramp_formats: &RampTextFormats,
        primitives: &[DrawPrimitive],
    ) -> forge_foundation::Result<bool> {
        let brush = make_brush(target, ColorRgba::new(1.0, 1.0, 1.0, 1.0))?;
        let mut clip_depth = 0_usize;

        // SAFETY: `BeginDraw` is unconditionally paired with `EndDraw` before returning.
        // All clip pushes are tracked and balanced prior to `EndDraw`.
        unsafe {
            target.BeginDraw();
        }

        for primitive in primitives {
            execute_primitive(target, ramp_formats, &brush, primitive, &mut clip_depth);
        }

        while clip_depth > 0 {
            // SAFETY: Balance any remaining unpopped clip rectangles before `EndDraw`.
            unsafe {
                target.PopAxisAlignedClip();
            }
            clip_depth -= 1;
        }

        // SAFETY: Pairs `BeginDraw` above and flushes Direct2D rendering.
        match unsafe { target.EndDraw(None, None) } {
            Ok(()) => Ok(false),
            Err(err) if err.code() == D2DERR_RECREATE_TARGET => Ok(true),
            Err(err) => Err(from_windows_error(
                PLATFORM_CODE_DIRECT2D,
                "ID2D1RenderTarget::EndDraw",
                err,
            )),
        }
    }

    struct FrameLayout {
        card_rect: D2D_RECT_F,
        card_rounded: D2D1_ROUNDED_RECT,
        accent_bar: D2D1_ROUNDED_RECT,
        badge_rect: D2D_RECT_F,
        badge_rounded: D2D1_ROUNDED_RECT,
        title_rect: D2D_RECT_F,
        subtitle_rect: D2D_RECT_F,
        divider_y: f32,
        divider_rect: D2D_RECT_F,
        footer_rect: D2D_RECT_F,
    }

    impl FrameLayout {
        fn compute(width: f32, height: f32) -> Self {
            let pad = 24.0_f32.min(width * 0.08).min(height * 0.08).max(8.0);
            let card_rect = D2D_RECT_F {
                left: pad,
                top: pad,
                right: (width - pad).max(pad + 64.0),
                bottom: (height - pad).max(pad + 64.0),
            };
            let card_rounded = D2D1_ROUNDED_RECT {
                rect: card_rect,
                radiusX: 12.0,
                radiusY: 12.0,
            };
            let accent_bar = D2D1_ROUNDED_RECT {
                rect: D2D_RECT_F {
                    left: card_rect.left + 20.0,
                    top: card_rect.top + 22.0,
                    right: card_rect.left + 24.0,
                    bottom: (card_rect.top + 74.0).min(card_rect.bottom - 12.0),
                },
                radiusX: 2.0,
                radiusY: 2.0,
            };
            let badge_width = 188.0_f32.min((card_rect.right - card_rect.left) * 0.45);
            let badge_rect = D2D_RECT_F {
                left: (card_rect.right - 24.0 - badge_width).max(card_rect.left + 36.0),
                top: card_rect.top + 24.0,
                right: (card_rect.right - 24.0).max(card_rect.left + 48.0),
                bottom: card_rect.top + 50.0,
            };
            let badge_rounded = D2D1_ROUNDED_RECT {
                rect: badge_rect,
                radiusX: 13.0,
                radiusY: 13.0,
            };
            let title_right = (badge_rect.left - 16.0).max(card_rect.left + 80.0);
            let title_rect = D2D_RECT_F {
                left: card_rect.left + 36.0,
                top: card_rect.top + 20.0,
                right: title_right,
                bottom: card_rect.top + 54.0,
            };
            let subtitle_rect = D2D_RECT_F {
                left: card_rect.left + 36.0,
                top: card_rect.top + 54.0,
                right: card_rect.right - 24.0,
                bottom: card_rect.top + 80.0,
            };
            let divider_y = card_rect.top + 92.0;
            let divider_rect = D2D_RECT_F {
                left: card_rect.left + 24.0,
                top: divider_y,
                right: card_rect.right - 24.0,
                bottom: divider_y + 1.0,
            };
            let footer_rect = D2D_RECT_F {
                left: card_rect.left + 28.0,
                top: (card_rect.bottom - 38.0).max(divider_y + 12.0),
                right: card_rect.right - 28.0,
                bottom: card_rect.bottom - 14.0,
            };

            Self {
                card_rect,
                card_rounded,
                accent_bar,
                badge_rect,
                badge_rounded,
                title_rect,
                subtitle_rect,
                divider_y,
                divider_rect,
                footer_rect,
            }
        }
    }

    /// Executes one full `BeginDraw` -> draw -> `EndDraw` frame.
    ///
    /// Returns `Ok(true)` if Windows reported `D2DERR_RECREATE_TARGET` and the caller
    /// should recreate the render target.
    pub(super) fn draw_frame(
        target: &ID2D1HwndRenderTarget,
        formats: &TextFormats,
        palette: &FramePalette,
        content: &FrameContent,
    ) -> forge_foundation::Result<bool> {
        let card_fill = make_brush(target, palette.card_fill)?;
        let card_border = make_brush(target, palette.card_border)?;
        let accent = make_brush(target, palette.accent)?;
        let text_primary = make_brush(target, palette.text_primary)?;
        let text_secondary = make_brush(target, palette.text_secondary)?;
        let badge_fill = make_brush(target, palette.badge_fill)?;
        let badge_text = make_brush(target, palette.badge_text)?;

        let (width, height) = get_render_target_dip_size(target);
        let layout = FrameLayout::compute(width, height);
        let bg_color = to_d2d_color(palette.background);

        // SAFETY: `BeginDraw` initiates a Direct2D drawing batch that is unconditionally
        // paired with `EndDraw` before returning from this function. All brush, geometry,
        // and text format references remain alive throughout the batch.
        unsafe {
            target.BeginDraw();
            target.Clear(Some(&raw const bg_color));
            target.FillRoundedRectangle(&raw const layout.card_rounded, &card_fill);
            target.DrawRoundedRectangle(&raw const layout.card_rounded, &card_border, 1.0, None);
            target.FillRoundedRectangle(&raw const layout.accent_bar, &accent);
            target.FillRoundedRectangle(&raw const layout.badge_rounded, &badge_fill);
            target.FillRectangle(&raw const layout.divider_rect, &card_border);
        }

        draw_utf16_text(
            target,
            &content.title,
            &formats.title,
            layout.title_rect,
            &text_primary,
        );
        draw_utf16_text(
            target,
            &content.subtitle,
            &formats.subtitle,
            layout.subtitle_rect,
            &text_secondary,
        );
        draw_utf16_text(
            target,
            &content.status_badge,
            &formats.badge,
            layout.badge_rect,
            &badge_text,
        );

        let mut row_y = layout.divider_y + 18.0;
        let row_height = 28.0;
        for line in &content.info_lines {
            if row_y + row_height > layout.footer_rect.top - 8.0 {
                break;
            }
            let row_rect = D2D_RECT_F {
                left: layout.card_rect.left + 28.0,
                top: row_y,
                right: layout.card_rect.right - 28.0,
                bottom: row_y + row_height,
            };
            draw_utf16_text(target, line, &formats.body, row_rect, &text_primary);
            row_y += row_height;
        }

        draw_utf16_text(
            target,
            &content.footer,
            &formats.footer,
            layout.footer_rect,
            &text_secondary,
        );

        // SAFETY: Pairs the `BeginDraw` call above and flushes Direct2D rendering.
        match unsafe { target.EndDraw(None, None) } {
            Ok(()) => Ok(false),
            Err(err) if err.code() == D2DERR_RECREATE_TARGET => Ok(true),
            Err(err) => Err(from_windows_error(
                PLATFORM_CODE_DIRECT2D,
                "ID2D1RenderTarget::EndDraw",
                err,
            )),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::window::{CornerStyle, TitlebarAppearance, WindowConfig, WindowVisibility};

    fn test_palette() -> FramePalette {
        FramePalette {
            background: ColorRgba::from_rgb_u8(32, 32, 32),
            card_fill: ColorRgba::from_rgb_u8(44, 44, 44),
            card_border: ColorRgba::from_rgb_u8(61, 61, 61),
            accent: ColorRgba::from_rgb_u8(96, 205, 255),
            text_primary: ColorRgba::from_rgb_u8(255, 255, 255),
            text_secondary: ColorRgba::from_rgb_u8(197, 197, 197),
            badge_fill: ColorRgba::from_rgb_u8(0, 103, 192),
            badge_text: ColorRgba::from_rgb_u8(255, 255, 255),
        }
    }

    fn test_content() -> FrameContent {
        FrameContent {
            title: String::from("FORGE Windows 11 Native"),
            subtitle: String::from("Direct2D + DirectWrite Rendering Prototype"),
            status_badge: String::from("VS-006 · DIRECT2D"),
            info_lines: vec![
                String::from("OS: Windows 11"),
                String::from("Renderer: ID2D1HwndRenderTarget"),
            ],
            footer: String::from("ADR-004 Custom Direct2D / DirectWrite Surface"),
        }
    }

    #[test]
    fn direct2d_and_directwrite_factories_initialize_and_measure_text()
    -> forge_foundation::Result<()> {
        let ctx = Direct2DContext::new()?;
        let body = ctx.measure_text("Hello FORGE Fluent 2", TextStyleKind::Body, 400.0)?;
        let title = ctx.measure_text("Hello FORGE Fluent 2", TextStyleKind::Title, 400.0)?;
        assert!(body.width > 0.0);
        assert!(body.height > 0.0);
        assert!(title.height > body.height);
        Ok(())
    }

    #[test]
    fn render_display_list_executes_all_primitives() -> forge_foundation::Result<()> {
        let ctx = Direct2DContext::new()?;
        let window = Win32Window::create(&WindowConfig {
            title: String::from("FORGE Display List Test"),
            size: WindowSize::new(640, 400),
            visibility: WindowVisibility::Hidden,
            titlebar: TitlebarAppearance::Dark,
            corners: CornerStyle::Rounded,
            backdrop: crate::window::BackdropMaterial::None,
            resizable: true,
        })?;
        let mut renderer = ctx.create_hwnd_renderer(&window)?;

        let primitives = vec![
            DrawPrimitive::Clear(ColorRgba::from_rgb_u8(32, 32, 32)),
            DrawPrimitive::PushClip {
                x: 12.0,
                y: 12.0,
                width: 600.0,
                height: 360.0,
            },
            DrawPrimitive::FillRoundedRect {
                x: 24.0,
                y: 24.0,
                width: 300.0,
                height: 120.0,
                radius_x: 8.0,
                radius_y: 8.0,
                color: ColorRgba::from_rgb_u8(44, 44, 44),
            },
            DrawPrimitive::StrokeRoundedRect {
                x: 24.0,
                y: 24.0,
                width: 300.0,
                height: 120.0,
                radius_x: 8.0,
                radius_y: 8.0,
                color: ColorRgba::from_rgb_u8(96, 205, 255),
                stroke_width: 1.0,
            },
            DrawPrimitive::DrawLine {
                x1: 36.0,
                y1: 72.0,
                x2: 312.0,
                y2: 72.0,
                color: ColorRgba::from_rgb_u8(61, 61, 61),
                stroke_width: 1.0,
            },
            DrawPrimitive::DrawText {
                x: 36.0,
                y: 36.0,
                width: 276.0,
                height: 32.0,
                text: String::from("FORGE Direct2D Display List"),
                style: TextStyleKind::Subtitle,
                color: ColorRgba::from_rgb_u8(255, 255, 255),
                align: TextAlignment::Leading,
            },
            DrawPrimitive::PopClip,
        ];

        let stats = renderer.render_display_list(&primitives)?;
        assert_eq!(stats.frames_rendered, 1);
        assert!(stats.dip_width > 0.0);
        Ok(())
    }

    #[test]
    fn render_resize_and_teardown_frame() -> forge_foundation::Result<()> {
        let ctx = Direct2DContext::new()?;
        let window = Win32Window::create(&WindowConfig {
            title: String::from("FORGE Direct2D Render Test"),
            size: WindowSize::new(640, 420),
            visibility: WindowVisibility::Hidden,
            titlebar: TitlebarAppearance::Dark,
            corners: CornerStyle::Rounded,
            backdrop: crate::window::BackdropMaterial::None,
            resizable: true,
        })?;

        let mut renderer = ctx.create_hwnd_renderer(&window)?;
        let stats1 = renderer.render_frame(&test_palette(), &test_content())?;
        assert_eq!(stats1.frames_rendered, 1);
        assert!(stats1.pixel_width > 0);
        assert!(stats1.pixel_height > 0);
        assert!(stats1.dip_width > 0.0);
        assert!(stats1.dip_height > 0.0);

        let new_size = WindowSize::new(820, 520);
        window.resize_client(new_size)?;
        let _ = window.pump_pending_messages()?;
        let resized = window.take_pending_resize().unwrap_or(new_size);
        renderer.resize(resized)?;

        let stats2 = renderer.render_frame(&test_palette(), &test_content())?;
        assert_eq!(stats2.frames_rendered, 2);
        assert_eq!(stats2.pixel_width, 820);
        assert_eq!(stats2.pixel_height, 520);
        Ok(())
    }
}
