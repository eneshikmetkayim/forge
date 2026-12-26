//! Declarative Fluent 2 component builders (`Widget` and `ComponentTree`).

use forge_ui_core::{
    Color, CrossAlign, Edges, InputState, Length, ScrollState, Size, TextAlign, TextEditState,
    TextMeasurer,
};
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

/// Resolved interactive visual state for a Fluent 2 button or control.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ButtonVisualState {
    /// Resting enabled appearance.
    Normal,
    /// Pointer hovering over the enabled control.
    Hovered,
    /// Pointer actively pressed on the enabled control.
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
    /// Layered overlay stack (used to place modal dialogs above base page content).
    Overlay {
        /// Child layers painted back-to-front.
        children: Vec<Self>,
    },
    /// Vertically scrollable viewport with clipping and Fluent 2 scrollbar thumb.
    ScrollView {
        /// Scrollable child widgets laid out vertically.
        children: Vec<Self>,
        /// Current scroll state (offset, content height, viewport height).
        scroll: ScrollState,
        /// Spacing between consecutive children in DIPs.
        gap: f32,
        /// Inner content padding in DIPs.
        padding: Edges,
        /// Width sizing behavior.
        width: Length,
        /// Height sizing behavior.
        height: Length,
        /// Optional stable scroll-area key.
        key: Option<String>,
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
    /// Single-line Fluent 2 editable text box with focus accent underline, selection
    /// highlight, placeholder, and caret.
    TextBox {
        /// Current editable UTF-8 text value.
        text: String,
        /// Placeholder hint rendered when `text` is empty.
        placeholder: String,
        /// Caret byte offset within `text` (must lie on a UTF-8 char boundary).
        caret: usize,
        /// Optional ordered `(start, end)` selection byte range.
        selection: Option<(usize, usize)>,
        /// Whether the text box accepts interaction and editing.
        enabled: bool,
        /// Optional stable key used to route keyboard and clipboard events.
        key: Option<String>,
        /// Width sizing behavior.
        width: Length,
    },
    /// Fluent 2 pill toggle switch (`On` / `Off`).
    ToggleSwitch {
        /// Accessible and visible label for the switch.
        label: String,
        /// Current binary toggle state (`true` = On, `false` = Off).
        on: bool,
        /// Optional caption appended when toggled on (defaults to `"On"`).
        on_label: Option<String>,
        /// Optional caption appended when toggled off (defaults to `"Off"`).
        off_label: Option<String>,
        /// Whether the switch accepts interaction.
        enabled: bool,
        /// Optional stable action key emitted when clicked or keyboard-activated.
        key: Option<String>,
    },
    /// Fluent 2 20×20 rounded-square check box with label.
    CheckBox {
        /// Accessible and visible label next to the check box.
        label: String,
        /// Current checked state.
        checked: bool,
        /// Whether the check box accepts interaction.
        enabled: bool,
        /// Optional stable action key emitted when clicked or keyboard-activated.
        key: Option<String>,
    },
    /// Fluent 2 elevated modal dialog overlay with translucent backdrop scrim, title, body,
    /// and primary/secondary action buttons.
    ModalDialog {
        /// Dialog heading text.
        title: String,
        /// Dialog explanatory body copy.
        body: String,
        /// Primary accent button label.
        primary_label: String,
        /// Action key emitted when the primary button is activated.
        primary_key: String,
        /// Optional secondary standard button label.
        secondary_label: Option<String>,
        /// Action key emitted when the secondary button is activated.
        secondary_key: Option<String>,
        /// Optional stable key for the dialog container.
        key: Option<String>,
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

    /// Creates a layered [`Widget::Overlay`] placing later children above earlier ones.
    pub const fn overlay(children: Vec<Self>) -> Self {
        Self::Overlay { children }
    }

    /// Creates a vertically scrollable [`Widget::ScrollView`] driven by `scroll`.
    pub fn scroll_view(scroll: ScrollState, children: Vec<Self>) -> Self {
        Self::ScrollView {
            children,
            scroll,
            gap: FluentSpacing::LG,
            padding: Edges::all(FluentSpacing::XL),
            width: Length::Fill,
            height: Length::Fill,
            key: None,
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

    /// Creates a [`Widget::Text`] with the requested [`TextStyle`] and [`TextTone::Primary`].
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

    /// Creates an enabled [`Widget::TextBox`] mirroring a [`TextEditState`] with `placeholder`.
    pub fn text_box(state: &TextEditState, placeholder: impl Into<String>) -> Self {
        Self::TextBox {
            text: state.text().to_owned(),
            placeholder: placeholder.into(),
            caret: state.caret(),
            selection: state.selection_range(),
            enabled: true,
            key: None,
            width: Length::Fill,
        }
    }

    /// Creates an enabled [`Widget::ToggleSwitch`] with `label` and binary state `on`.
    pub fn toggle_switch(label: impl Into<String>, on: bool) -> Self {
        Self::ToggleSwitch {
            label: label.into(),
            on,
            on_label: Some(String::from("On")),
            off_label: Some(String::from("Off")),
            enabled: true,
            key: None,
        }
    }

    /// Creates an enabled [`Widget::CheckBox`] with `label` and `checked` state.
    pub fn check_box(label: impl Into<String>, checked: bool) -> Self {
        Self::CheckBox {
            label: label.into(),
            checked,
            enabled: true,
            key: None,
        }
    }

    /// Creates a Fluent 2 [`Widget::ModalDialog`] overlay with a primary action button.
    pub fn modal_dialog(
        title: impl Into<String>,
        body: impl Into<String>,
        primary_label: impl Into<String>,
        primary_key: impl Into<String>,
    ) -> Self {
        Self::ModalDialog {
            title: title.into(),
            body: body.into(),
            primary_label: primary_label.into(),
            primary_key: primary_key.into(),
            secondary_label: None,
            secondary_key: None,
            key: None,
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

    /// Sets inter-child spacing for `Column`, `Row`, `ScrollView`, or `Card`.
    #[must_use]
    pub fn gap(mut self, value: f32) -> Self {
        match &mut self {
            Self::Column { gap, .. }
            | Self::Row { gap, .. }
            | Self::ScrollView { gap, .. }
            | Self::Card { gap, .. } => {
                *gap = value;
            }
            _ => {}
        }
        self
    }

    /// Sets inner padding for `Column`, `Row`, `ScrollView`, or `Card`.
    #[must_use]
    pub fn padding(mut self, edges: Edges) -> Self {
        match &mut self {
            Self::Column { padding, .. }
            | Self::Row { padding, .. }
            | Self::ScrollView { padding, .. }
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
            | Self::ScrollView { width, .. }
            | Self::Card { width, .. }
            | Self::Text { width, .. }
            | Self::Button { width, .. }
            | Self::TextBox { width, .. }
            | Self::ProgressBar { width, .. }
            | Self::Spacer { width, .. } => {
                *width = value;
            }
            _ => {}
        }
        self
    }

    /// Sets the height [`Length`] for container or spacer widgets.
    #[must_use]
    pub fn height(mut self, value: Length) -> Self {
        match &mut self {
            Self::Column { height, .. }
            | Self::Row { height, .. }
            | Self::ScrollView { height, .. }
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

    /// Sets whether an interactive widget (`Button`, `TextBox`, `ToggleSwitch`, `CheckBox`)
    /// is enabled.
    #[must_use]
    pub fn enabled(mut self, value: bool) -> Self {
        match &mut self {
            Self::Button { enabled, .. }
            | Self::TextBox { enabled, .. }
            | Self::ToggleSwitch { enabled, .. }
            | Self::CheckBox { enabled, .. } => {
                *enabled = value;
            }
            _ => {}
        }
        self
    }

    /// Customizes the On/Off state captions of a [`Widget::ToggleSwitch`].
    #[must_use]
    pub fn on_off_labels(
        mut self,
        on_text: impl Into<String>,
        off_text: impl Into<String>,
    ) -> Self {
        if let Self::ToggleSwitch {
            on_label,
            off_label,
            ..
        } = &mut self
        {
            *on_label = Some(on_text.into());
            *off_label = Some(off_text.into());
        }
        self
    }

    /// Adds a secondary standard action button to a [`Widget::ModalDialog`].
    #[must_use]
    pub fn secondary_action(
        mut self,
        label: impl Into<String>,
        action_key: impl Into<String>,
    ) -> Self {
        if let Self::ModalDialog {
            secondary_label,
            secondary_key,
            ..
        } = &mut self
        {
            *secondary_label = Some(label.into());
            *secondary_key = Some(action_key.into());
        }
        self
    }

    /// Attaches a stable lookup/action key to a widget.
    #[must_use]
    pub fn key(mut self, value: impl Into<String>) -> Self {
        match &mut self {
            Self::Button { key, .. }
            | Self::Card { key, .. }
            | Self::TextBox { key, .. }
            | Self::ToggleSwitch { key, .. }
            | Self::CheckBox { key, .. }
            | Self::ScrollView { key, .. }
            | Self::ModalDialog { key, .. } => {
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
