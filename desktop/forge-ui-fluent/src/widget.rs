//! Declarative Fluent 2 component builders (`Widget` and `ComponentTree`).

use forge_ui_core::{Color, CrossAlign, Edges, InputState, Length, Size, TextAlign, TextMeasurer};
use serde::{Deserialize, Serialize};

use crate::scene::{BuiltScene, build_scene};
use crate::theme::{FluentSpacing, FluentTheme, TextStyle};

/// Visual hierarchy variant for a Fluent 2 [`Widget::Button`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ButtonVariant {
    /// High-emphasis primary action button filled with the theme accent color.
    Accent,
    /// Standard bordered surface button.
    #[default]
    Standard,
    /// Low-emphasis borderless button that reveals a surface fill on hover/press.
    Subtle,
}

/// Resolved interactive visual state for a Fluent 2 button.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ButtonVisualState {
    /// Resting enabled appearance.
    Normal,
    /// Pointer hovering over the enabled button.
    Hovered,
    /// Pointer actively pressed on the enabled button.
    Pressed,
    /// Non-interactive disabled appearance.
    Disabled,
}

/// Semantic tone for a Fluent 2 [`Widget::Badge`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BadgeTone {
    /// Accent-tinted informational badge.
    #[default]
    Accent,
    /// Neutral muted surface badge.
    Neutral,
    /// Semantic success badge.
    Success,
    /// Semantic warning badge.
    Warning,
    /// Semantic danger badge.
    Danger,
}

/// Foreground color tone for a Fluent 2 [`Widget::Text`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Serialize, Deserialize)]
pub enum TextTone {
    /// Theme primary foreground text color.
    #[default]
    Primary,
    /// Theme secondary muted text color.
    Secondary,
    /// Theme disabled text color.
    Disabled,
    /// Theme accent text color.
    Accent,
    /// Semantic success text color.
    Success,
    /// Semantic warning text color.
    Warning,
    /// Semantic danger text color.
    Danger,
    /// Explicit RGBA override.
    Custom(Color),
}

impl TextTone {
    /// Resolves this tone to a concrete RGBA [`Color`] from `theme`.
    pub const fn resolve(self, theme: &FluentTheme) -> Color {
        match self {
            Self::Primary => theme.text_primary,
            Self::Secondary => theme.text_secondary,
            Self::Disabled => theme.text_disabled,
            Self::Accent => theme.accent_fill,
            Self::Success => theme.success,
            Self::Warning => theme.warning,
            Self::Danger => theme.danger,
            Self::Custom(color) => color,
        }
    }
}

/// Declarative Fluent 2 UI widget node compiled into a [`BuiltScene`].
#[derive(Debug, Clone, PartialEq)]
pub enum Widget {
    /// Vertical flex stack (`VStack`).
    Column {
        /// Child widgets laid out top-to-bottom.
        children: Vec<Self>,
        /// Spacing between consecutive children in DIPs.
        gap: f32,
        /// Inner padding in DIPs.
        padding: Edges,
        /// Cross-axis alignment.
        cross_align: CrossAlign,
        /// Width sizing behavior.
        width: Length,
        /// Height sizing behavior.
        height: Length,
        /// Whether children are clipped to this container's bounds.
        clip: bool,
    },
    /// Horizontal flex stack (`HStack`).
    Row {
        /// Child widgets laid out left-to-right.
        children: Vec<Self>,
        /// Spacing between consecutive children in DIPs.
        gap: f32,
        /// Inner padding in DIPs.
        padding: Edges,
        /// Cross-axis alignment.
        cross_align: CrossAlign,
        /// Width sizing behavior.
        width: Length,
        /// Height sizing behavior.
        height: Length,
        /// Whether children are clipped to this container's bounds.
        clip: bool,
    },
    /// Elevated rounded Fluent 2 surface container.
    Card {
        /// Child widgets arranged vertically inside the card.
        children: Vec<Self>,
        /// Spacing between child widgets.
        gap: f32,
        /// Inner padding (defaults to `16.0` DIPs).
        padding: Edges,
        /// Width sizing behavior.
        width: Length,
        /// Height sizing behavior.
        height: Length,
        /// Optional stable key for lookup.
        key: Option<String>,
    },
    /// Typographic text element.
    Text {
        /// UTF-8 string content.
        content: String,
        /// Fluent 2 typography ramp style.
        style: TextStyle,
        /// Foreground color tone.
        tone: TextTone,
        /// Horizontal text alignment.
        align: TextAlign,
        /// Width sizing behavior.
        width: Length,
    },
    /// Interactive Fluent 2 push button.
    Button {
        /// Button caption.
        label: String,
        /// Visual hierarchy variant (`Accent`, `Standard`, `Subtle`).
        variant: ButtonVariant,
        /// Whether the button accepts pointer and keyboard interaction.
        enabled: bool,
        /// Optional stable action key emitted when activated.
        key: Option<String>,
        /// Width sizing behavior.
        width: Length,
    },
    /// Compact pill-shaped status badge.
    Badge {
        /// Short badge label text.
        label: String,
        /// Semantic tone.
        tone: BadgeTone,
    },
    /// Horizontal hairline separator.
    Divider {
        /// Stroke thickness in DIPs.
        thickness: f32,
    },
    /// Determinate horizontal progress indicator (`0.0..=1.0`).
    ProgressBar {
        /// Clamped progress ratio (`0.0..=1.0`).
        value: f32,
        /// Track height in DIPs.
        height: f32,
        /// Width sizing behavior.
        width: Length,
    },
    /// Flexible empty spacer consuming remaining axis space.
    Spacer {
        /// Width sizing behavior.
        width: Length,
        /// Height sizing behavior.
        height: Length,
    },
}

impl Widget {
    /// Creates a vertical [`Widget::Column`] (`VStack`) with `Stretch` cross alignment.
    pub fn column(children: Vec<Self>) -> Self {
        Self::Column {
            children,
            gap: FluentSpacing::MD,
            padding: Edges::ZERO,
            cross_align: CrossAlign::Stretch,
            width: Length::Fill,
            height: Length::Auto,
            clip: false,
        }
    }

    /// Creates a horizontal [`Widget::Row`] (`HStack`) with `Center` cross alignment.
    pub fn row(children: Vec<Self>) -> Self {
        Self::Row {
            children,
            gap: FluentSpacing::SM,
            padding: Edges::ZERO,
            cross_align: CrossAlign::Center,
            width: Length::Fill,
            height: Length::Auto,
            clip: false,
        }
    }

    /// Creates an elevated Fluent 2 [`Widget::Card`] wrapping `children`.
    pub fn card(children: Vec<Self>) -> Self {
        Self::Card {
            children,
            gap: FluentSpacing::SM,
            padding: Edges::all(FluentSpacing::LG),
            width: Length::Fill,
            height: Length::Auto,
            key: None,
        }
    }

    /// Creates a [`Widget::Text`] with [`TextStyle::Body`] and [`TextTone::Primary`].
    pub fn text(content: impl Into<String>, style: TextStyle) -> Self {
        Self::Text {
            content: content.into(),
            style,
            tone: TextTone::Primary,
            align: TextAlign::Start,
            width: Length::Auto,
        }
    }

    /// Creates an enabled [`Widget::Button`] with the given `label` and `variant`.
    pub fn button(label: impl Into<String>, variant: ButtonVariant) -> Self {
        Self::Button {
            label: label.into(),
            variant,
            enabled: true,
            key: None,
            width: Length::Auto,
        }
    }

    /// Creates a [`Widget::Badge`] with `label` and `tone`.
    pub fn badge(label: impl Into<String>, tone: BadgeTone) -> Self {
        Self::Badge {
            label: label.into(),
            tone,
        }
    }

    /// Creates a standard 1 DIP [`Widget::Divider`].
    pub const fn divider() -> Self {
        Self::Divider { thickness: 1.0 }
    }

    /// Creates a determinate [`Widget::ProgressBar`] clamped to `0.0..=1.0`.
    pub fn progress_bar(value: f32) -> Self {
        Self::ProgressBar {
            value: value.clamp(0.0, 1.0),
            height: 6.0,
            width: Length::Fill,
        }
    }

    /// Creates a flexible [`Widget::Spacer`].
    pub const fn spacer() -> Self {
        Self::Spacer {
            width: Length::Fill,
            height: Length::Fill,
        }
    }

    /// Sets inter-child spacing for `Column`, `Row`, or `Card`.
    #[must_use]
    pub fn gap(mut self, value: f32) -> Self {
        match &mut self {
            Self::Column { gap, .. } | Self::Row { gap, .. } | Self::Card { gap, .. } => {
                *gap = value;
            }
            _ => {}
        }
        self
    }

    /// Sets inner padding for `Column`, `Row`, or `Card`.
    #[must_use]
    pub fn padding(mut self, edges: Edges) -> Self {
        match &mut self {
            Self::Column { padding, .. }
            | Self::Row { padding, .. }
            | Self::Card { padding, .. } => {
                *padding = edges;
            }
            _ => {}
        }
        self
    }

    /// Sets cross-axis alignment for `Column` or `Row`.
    #[must_use]
    pub fn cross_align(mut self, align: CrossAlign) -> Self {
        match &mut self {
            Self::Column { cross_align, .. } | Self::Row { cross_align, .. } => {
                *cross_align = align;
            }
            _ => {}
        }
        self
    }

    /// Sets the width [`Length`] for widgets that support width customization.
    #[must_use]
    pub fn width(mut self, value: Length) -> Self {
        match &mut self {
            Self::Column { width, .. }
            | Self::Row { width, .. }
            | Self::Card { width, .. }
            | Self::Text { width, .. }
            | Self::Button { width, .. }
            | Self::ProgressBar { width, .. }
            | Self::Spacer { width, .. } => {
                *width = value;
            }
            Self::Badge { .. } | Self::Divider { .. } => {}
        }
        self
    }

    /// Sets the height [`Length`] for container or spacer widgets.
    #[must_use]
    pub fn height(mut self, value: Length) -> Self {
        match &mut self {
            Self::Column { height, .. }
            | Self::Row { height, .. }
            | Self::Card { height, .. }
            | Self::Spacer { height, .. } => {
                *height = value;
            }
            _ => {}
        }
        self
    }

    /// Sets child clipping for `Column` or `Row`.
    #[must_use]
    pub fn clip(mut self, enabled: bool) -> Self {
        match &mut self {
            Self::Column { clip, .. } | Self::Row { clip, .. } => {
                *clip = enabled;
            }
            _ => {}
        }
        self
    }

    /// Sets the foreground [`TextTone`] on a [`Widget::Text`].
    #[must_use]
    pub fn tone(mut self, value: TextTone) -> Self {
        if let Self::Text { tone, .. } = &mut self {
            *tone = value;
        }
        self
    }

    /// Sets the horizontal [`TextAlign`] on a [`Widget::Text`].
    #[must_use]
    pub fn align(mut self, value: TextAlign) -> Self {
        if let Self::Text { align, .. } = &mut self {
            *align = value;
        }
        self
    }

    /// Sets whether a [`Widget::Button`] is enabled.
    #[must_use]
    pub fn enabled(mut self, value: bool) -> Self {
        if let Self::Button { enabled, .. } = &mut self {
            *enabled = value;
        }
        self
    }

    /// Attaches a stable lookup/action key to a [`Widget::Button`] or [`Widget::Card`].
    #[must_use]
    pub fn key(mut self, value: impl Into<String>) -> Self {
        match &mut self {
            Self::Button { key, .. } | Self::Card { key, .. } => {
                *key = Some(value.into());
            }
            _ => {}
        }
        self
    }
}

/// Top-level wrapper around a root [`Widget`] providing ergonomic scene compilation.
#[derive(Debug, Clone, PartialEq)]
pub struct ComponentTree {
    root: Widget,
}

impl ComponentTree {
    /// Creates a [`ComponentTree`] with the given `root` widget.
    pub const fn new(root: Widget) -> Self {
        Self { root }
    }

    /// Returns a reference to the root [`Widget`].
    pub const fn root(&self) -> &Widget {
        &self.root
    }

    /// Compiles this component tree into a [`BuiltScene`].
    pub fn build_scene(
        &self,
        viewport: Size,
        theme: &FluentTheme,
        input_state: &InputState,
        text_measurer: &dyn TextMeasurer,
    ) -> BuiltScene {
        build_scene(&self.root, viewport, theme, input_state, text_measurer)
    }
}
