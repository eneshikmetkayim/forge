//! Fluent 2 `InfoBadge` indicator variants (`Dot`, `Numeric`, `Icon`), semantic severity
//! styles, WCAG-checked theme color tokens, and accessible label generation.

use forge_ui_core::{AccessibleNode, AccessibleRole, Color, LiveRegion, NodeId, Rect};
use serde::{Deserialize, Serialize};

use crate::theme::FluentTheme;

/// Default maximum numeric value displayed before clamping with a `+` suffix (`99+`).
pub const DEFAULT_INFO_BADGE_MAX_DISPLAY: u32 = 99;

/// Content variant rendered inside a Fluent 2 [`InfoBadge`].
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InfoBadgeVariant {
    /// Compact indicator dot with no text or icon glyph.
    Dot,
    /// Numeric counter badge (clamped to `"{max_display}+"` when exceeding `max_display`).
    Numeric(u32),
    /// Semantic glyph or icon identifier badge.
    Icon(String),
}

/// Fluent 2 semantic severity style for [`InfoBadge`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InfoBadgeSeverity {
    /// Accent-filled attention badge (default Fluent 2 `InfoBadge` style).
    #[default]
    Attention,
    /// Neutral informational badge.
    Informational,
    /// Positive success badge.
    Success,
    /// Warning/caution badge.
    Caution,
    /// High-priority critical/error badge (`LiveRegion::Assertive`).
    Critical,
}

impl InfoBadgeSeverity {
    /// Returns all five Fluent 2 [`InfoBadgeSeverity`] variants in canonical order.
    pub const fn all() -> [Self; 5] {
        [
            Self::Attention,
            Self::Informational,
            Self::Success,
            Self::Caution,
            Self::Critical,
        ]
    }

    /// Returns the canonical lowercase identifier for this severity.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Attention => "attention",
            Self::Informational => "informational",
            Self::Success => "success",
            Self::Caution => "caution",
            Self::Critical => "critical",
        }
    }

    /// Returns a human-readable title-case description used in default accessible labels.
    pub const fn display_name(self) -> &'static str {
        match self {
            Self::Attention => "Attention",
            Self::Informational => "Informational",
            Self::Success => "Success",
            Self::Caution => "Caution",
            Self::Critical => "Critical",
        }
    }

    /// Returns the UIA [`LiveRegion`] politeness appropriate for this badge severity.
    pub const fn live_region(self) -> LiveRegion {
        match self {
            Self::Attention | Self::Informational | Self::Success | Self::Caution => {
                LiveRegion::Polite
            }
            Self::Critical => LiveRegion::Assertive,
        }
    }

    /// Resolves the Fluent 2 badge fill [`Color`] from `theme`.
    pub const fn background_color(self, theme: &FluentTheme) -> Color {
        match self {
            Self::Attention => theme.accent_fill,
            Self::Informational => theme.text_secondary,
            Self::Success => theme.success,
            Self::Caution => theme.warning,
            Self::Critical => theme.danger,
        }
    }

    /// Resolves a contrast-checked foreground [`Color`] (`Color::WHITE` or `Color::BLACK`)
    /// placed atop [`Self::background_color`].
    pub fn foreground_color(self, theme: &FluentTheme) -> Color {
        let bg = self.background_color(theme);
        if bg.contrast_ratio(Color::WHITE) >= bg.contrast_ratio(Color::BLACK) {
            Color::WHITE
        } else {
            Color::BLACK
        }
    }
}

/// Fluent 2 `InfoBadge` status/counter indicator control.
///
/// Supports [`InfoBadgeVariant::Dot`], [`InfoBadgeVariant::Numeric`] (with configurable
/// `max_display` overflow formatting such as `"99+"`), and [`InfoBadgeVariant::Icon`],
/// paired with semantic [`InfoBadgeSeverity`] tokens and accessible label generation.
///
/// # Examples
///
/// ```
/// use forge_ui_fluent::{InfoBadge, InfoBadgeSeverity};
///
/// let unread = InfoBadge::numeric(5)
///     .with_severity(InfoBadgeSeverity::Attention)
///     .with_accessible_nouns("unread notification", "unread notifications");
/// assert_eq!(unread.display_text().as_deref(), Some("5"));
/// assert_eq!(unread.accessible_label(), "5 unread notifications");
///
/// let overflow = InfoBadge::numeric(240).with_max_display(99);
/// assert_eq!(overflow.display_text().as_deref(), Some("99+"));
/// assert_eq!(overflow.accessible_label(), "99+ items");
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct InfoBadge {
    /// Visual content variant (`Dot`, `Numeric(u32)`, or `Icon(String)`).
    pub variant: InfoBadgeVariant,
    /// Semantic Fluent 2 severity style.
    pub severity: InfoBadgeSeverity,
    /// Maximum numeric value rendered literally before switching to `"{max_display}+"`.
    pub max_display: u32,
    /// Optional explicit accessible label override (takes precedence when set).
    pub accessible_label_override: Option<String>,
    /// Singular noun used when formatting numeric accessible labels (default `"item"`).
    pub singular_noun: String,
    /// Plural noun used when formatting numeric accessible labels (default `"items"`).
    pub plural_noun: String,
}

impl Default for InfoBadge {
    fn default() -> Self {
        Self::dot()
    }
}

impl InfoBadge {
    /// Creates a [`InfoBadgeVariant::Dot`] badge with [`InfoBadgeSeverity::Attention`].
    pub fn dot() -> Self {
        Self::new(InfoBadgeVariant::Dot)
    }

    /// Creates a [`InfoBadgeVariant::Numeric`] badge for `count` with default
    /// `max_display = 99`.
    pub fn numeric(count: u32) -> Self {
        Self::new(InfoBadgeVariant::Numeric(count))
    }

    /// Creates a [`InfoBadgeVariant::Icon`] badge for `glyph`.
    pub fn icon(glyph: impl Into<String>) -> Self {
        Self::new(InfoBadgeVariant::Icon(glyph.into()))
    }

    /// Creates an [`InfoBadge`] with explicit `variant` and default severity/nouns.
    pub fn new(variant: InfoBadgeVariant) -> Self {
        Self {
            variant,
            severity: InfoBadgeSeverity::Attention,
            max_display: DEFAULT_INFO_BADGE_MAX_DISPLAY,
            accessible_label_override: None,
            singular_noun: String::from("item"),
            plural_noun: String::from("items"),
        }
    }

    /// Sets the semantic [`InfoBadgeSeverity`].
    #[must_use]
    pub const fn with_severity(mut self, severity: InfoBadgeSeverity) -> Self {
        self.severity = severity;
        self
    }

    /// Sets the maximum numeric display threshold (clamped to `>= 1`) before formatting
    /// with a `+` overflow suffix (e.g., `99` -> `"99+"`).
    #[must_use]
    pub const fn with_max_display(mut self, max_display: u32) -> Self {
        self.max_display = if max_display == 0 { 1 } else { max_display };
        self
    }

    /// Sets custom singular and plural nouns for numeric accessible label generation
    /// (e.g., `("unread notification", "unread notifications")`).
    #[must_use]
    pub fn with_accessible_nouns(
        mut self,
        singular: impl Into<String>,
        plural: impl Into<String>,
    ) -> Self {
        self.singular_noun = singular.into();
        self.plural_noun = plural.into();
        self
    }

    /// Sets an explicit accessible label override for screen readers.
    #[must_use]
    pub fn with_accessible_label(mut self, label: impl Into<String>) -> Self {
        self.accessible_label_override = Some(label.into());
        self
    }

    /// Returns the rendered badge text or glyph (`None` for [`InfoBadgeVariant::Dot`]).
    pub fn display_text(&self) -> Option<String> {
        match &self.variant {
            InfoBadgeVariant::Dot => None,
            InfoBadgeVariant::Numeric(value) => {
                let cap = self.max_display.max(1);
                if *value > cap {
                    Some(format!("{cap}+"))
                } else {
                    Some(value.to_string())
                }
            }
            InfoBadgeVariant::Icon(glyph) => {
                let trimmed = glyph.trim();
                if trimmed.is_empty() {
                    None
                } else {
                    Some(trimmed.to_owned())
                }
            }
        }
    }

    /// Generates the human-readable UIA accessible label for this badge (e.g.
    /// `"5 unread notifications"`, `"99+ items"`, `"Critical status"`).
    pub fn accessible_label(&self) -> String {
        if let Some(explicit) = &self.accessible_label_override {
            let trimmed = explicit.trim();
            if !trimmed.is_empty() {
                return trimmed.to_owned();
            }
        }

        match &self.variant {
            InfoBadgeVariant::Dot => format!("{} indicator", self.severity.display_name()),
            InfoBadgeVariant::Numeric(value) => {
                let cap = self.max_display.max(1);
                if *value > cap {
                    format!("{cap}+ {}", self.plural_noun)
                } else if *value == 1 {
                    format!("1 {}", self.singular_noun)
                } else {
                    format!("{value} {}", self.plural_noun)
                }
            }
            InfoBadgeVariant::Icon(glyph) => {
                let trimmed = glyph.trim();
                if trimmed.is_empty() {
                    format!("{} status", self.severity.display_name())
                } else {
                    format!("{} ({trimmed})", self.severity.display_name())
                }
            }
        }
    }

    /// Resolves the badge background fill color from `theme`.
    pub const fn background_color(&self, theme: &FluentTheme) -> Color {
        self.severity.background_color(theme)
    }

    /// Resolves the contrast-checked badge foreground color from `theme`.
    pub fn foreground_color(&self, theme: &FluentTheme) -> Color {
        self.severity.foreground_color(theme)
    }

    /// Exports an [`AccessibleNode`] representing this [`InfoBadge`] for UI Automation.
    pub fn to_accessible_node(&self, id: NodeId, bounds: Rect) -> AccessibleNode {
        let role = match self.severity {
            InfoBadgeSeverity::Critical => AccessibleRole::Alert,
            _ => AccessibleRole::Status,
        };
        let mut node = AccessibleNode::new(id, role, self.accessible_label(), bounds);
        node.value = self.display_text();
        node.live_region = self.severity.live_region();
        node.help_text = Some(format!("severity:{}", self.severity.as_str()));
        node
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn info_badge_variants_overflow_formatting_and_accessible_labels() {
        let dot = InfoBadge::dot().with_severity(InfoBadgeSeverity::Critical);
        assert_eq!(dot.display_text(), None);
        assert_eq!(dot.accessible_label(), "Critical indicator");

        let single = InfoBadge::numeric(1)
            .with_accessible_nouns("unread notification", "unread notifications");
        assert_eq!(single.display_text().as_deref(), Some("1"));
        assert_eq!(single.accessible_label(), "1 unread notification");

        let five = InfoBadge::numeric(5)
            .with_accessible_nouns("unread notification", "unread notifications");
        assert_eq!(five.display_text().as_deref(), Some("5"));
        assert_eq!(five.accessible_label(), "5 unread notifications");

        let capped = InfoBadge::numeric(150).with_max_display(99);
        assert_eq!(capped.display_text().as_deref(), Some("99+"));
        assert_eq!(capped.accessible_label(), "99+ items");

        let custom_cap = InfoBadge::numeric(12).with_max_display(9);
        assert_eq!(custom_cap.display_text().as_deref(), Some("9+"));
        assert_eq!(custom_cap.accessible_label(), "9+ items");

        let icon = InfoBadge::icon("✓")
            .with_severity(InfoBadgeSeverity::Success)
            .with_accessible_label("Synced");
        assert_eq!(icon.display_text().as_deref(), Some("✓"));
        assert_eq!(icon.accessible_label(), "Synced");
    }

    #[test]
    fn info_badge_severity_colors_and_uia_nodes() {
        let dark = FluentTheme::dark();
        let light = FluentTheme::light();
        for severity in InfoBadgeSeverity::all() {
            let bg_dark = severity.background_color(&dark);
            let fg_dark = severity.foreground_color(&dark);
            assert!(bg_dark.contrast_ratio(fg_dark) >= 4.5);

            let bg_light = severity.background_color(&light);
            let fg_light = severity.foreground_color(&light);
            assert!(bg_light.contrast_ratio(fg_light) >= 4.5);
        }

        let critical = InfoBadge::numeric(3).with_severity(InfoBadgeSeverity::Critical);
        let node = critical.to_accessible_node(NodeId::new(9), Rect::new(0.0, 0.0, 24.0, 18.0));
        assert_eq!(node.role, AccessibleRole::Alert);
        assert_eq!(node.live_region, LiveRegion::Assertive);
        assert_eq!(node.name, "3 items");
        assert_eq!(node.value.as_deref(), Some("3"));
    }
}
