//! `Direct2D` + `DirectWrite` desktop UI runtime bridging `forge-ui-core`,
//! `forge-ui-fluent`, and `forge-ui-accessibility` to the `#![forbid(unsafe_code)]`
//! `forge-windows` platform layer (ADR-004).
//!
//! All `unsafe` Win32, DWM, `Direct2D`, `DirectWrite`, clipboard, and UI Automation FFI
//! calls remain strictly isolated inside `platforms/forge-win32`.
//!
//! # Examples
//!
//! ```
//! use forge_ui_core::TextMeasurer;
//! use forge_ui_d2d::DirectWriteTextMeasurer;
//! use forge_ui_fluent::TextStyle;
//!
//! # fn main() -> forge_foundation::Result<()> {
//! let measurer = DirectWriteTextMeasurer::new()?;
//! let size = measurer.measure_text("FORGE Fluent 2", TextStyle::Title.style_id(), 400.0);
//! assert!(size.width > 0.0 && size.height > 0.0);
//! # Ok(())
//! # }
//! ```

#![forbid(unsafe_code)]
#![deny(missing_docs)]

pub mod app;
pub mod bridge;

pub use app::{AppContext, FluentApp, FluentWindow, FluentWindowConfig, ViewContext};
pub use bridge::{
    DirectWriteTextMeasurer, WindowsClipboard, commands_to_primitives, core_dpi_to_info,
    dpi_info_to_scale, mode_to_system_theme, platform_dpi_to_core, primitives_are_well_formed,
    system_theme_info_to_mode, system_theme_to_mode, theme_from_system_info, translate_key,
    translate_modifiers, wheel_delta_to_dip,
};
