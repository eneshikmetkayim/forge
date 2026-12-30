//! Declarative Fluent 2 component builders (`Widget` and `ComponentTree`).

use core::fmt;
use std::sync::Arc;

use forge_ui_core::{
    Color, CrossAlign, Edges, InputState, KeyEvent, Length, ScrollState, Size, TextAlign,
    TextEditState, TextMeasurer, VirtualListViewport, VisibleRange,
};
use serde::{Deserialize, Serialize};

use crate::auto_suggest::AutoSuggestBox;
use crate::badge::InfoBadge;
use crate::breadcrumb::BreadcrumbBar;
use crate::chart::DataChart;
use crate::code_editor::CodeEditorState;
use crate::color_picker::ColorPicker;
use crate::combo_box::ComboBoxState;
use crate::command_bar::{CommandBarState, MenuFlyoutItem, MenuFlyoutState};
use crate::command_palette::CommandPaletteState;
use crate::content_dialog::{ContentDialogDefaultButton, ContentDialogState};
use crate::data_grid::{
    DATA_GRID_HEADER_HEIGHT, DataGridColumn, DataGridRow, DataGridRowProvider, DataGridSort,
    DataGridState,
};
use crate::date_picker::CalendarDatePicker;
use crate::diff_viewer::DiffViewerState;
use crate::dock_layout::{DOCK_DEFAULT_DIVIDER_PX, DOCK_DEFAULT_MIN_PANE_PX, DockLayout};
use crate::info_bar::{InfoBarAction, InfoBarSeverity, ToastEntry, ToastHostState};
use crate::nav_view::{NavigationItem, NavigationViewState};
use crate::numeric::{NumberBox, Slider};
use crate::progress::{
    PROGRESS_RING_DEFAULT_DIAMETER, ProgressMode, ProgressState, ProgressStatus,
    sanitize_progress_ratio,
};
use crate::scene::{BuiltScene, build_scene};
use crate::settings::{SettingsCard, SettingsExpander};
use crate::split_pane::SplitPane;
use crate::status_bar::{ContextMenuState, StatusBarState};
use crate::tab_view::{TabItem, TabViewState};
use crate::theme::{FluentSpacing, FluentTheme, TextStyle};
use crate::tooltip::TooltipState;
use crate::tree_view::TreeViewState;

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

/// Structured row content returned lazily for materialized rows of a virtualized
/// [`Widget::ListView`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VirtualItem {
    /// Primary row title.
    pub title: String,
    /// Optional secondary subtitle displayed alongside the title.
    pub subtitle: Option<String>,
    /// Optional compact trailing badge text.
    pub badge: Option<String>,
}

impl VirtualItem {
    /// Creates a [`VirtualItem`] with the given `title`.
    pub fn new(title: impl Into<String>) -> Self {
        Self {
            title: title.into(),
            subtitle: None,
            badge: None,
        }
    }

    /// Attaches a secondary subtitle to this row item.
    #[must_use]
    pub fn subtitle(mut self, text: impl Into<String>) -> Self {
        self.subtitle = Some(text.into());
        self
    }

    /// Attaches a trailing badge caption to this row item.
    #[must_use]
    pub fn badge(mut self, text: impl Into<String>) -> Self {
        self.badge = Some(text.into());
        self
    }
}

/// Shareable lazy item provider invoked strictly for visible rows of a [`Widget::ListView`].
#[derive(Clone)]
pub struct VirtualItemProvider {
    func: Arc<dyn Fn(usize) -> VirtualItem + Send + Sync>,
}

impl VirtualItemProvider {
    /// Creates a [`VirtualItemProvider`] from a structured row closure.
    pub fn new<F>(func: F) -> Self
    where
        F: Fn(usize) -> VirtualItem + Send + Sync + 'static,
    {
        Self {
            func: Arc::new(func),
        }
    }

    /// Creates a [`VirtualItemProvider`] from a plain string label closure.
    pub fn from_labels<F>(func: F) -> Self
    where
        F: Fn(usize) -> String + Send + Sync + 'static,
    {
        Self::new(move |idx| VirtualItem::new(func(idx)))
    }

    /// Materializes the [`VirtualItem`] at logical row `index`.
    pub fn item(&self, index: usize) -> VirtualItem {
        (self.func)(index)
    }
}

impl fmt::Debug for VirtualItemProvider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("VirtualItemProvider(..)")
    }
}

impl PartialEq for VirtualItemProvider {
    fn eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.func, &other.func)
    }
}

/// Deterministic controller state for a virtualized [`Widget::ListView`], handling
/// O(1) viewport scrolling, pointer click row selection, and keyboard `Up`/`Down`/`Home`/`End`
/// navigation with automatic scroll-into-view clamping.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct ListViewState {
    /// Total logical item count.
    pub total_items: usize,
    /// Fixed height of each row in DIPs.
    pub item_height: f32,
    /// Viewport height in DIPs.
    pub viewport_height: f32,
    /// Extra buffer rows materialized above and below the visible window.
    pub overscan: usize,
    /// Current vertical scroll offset in DIPs.
    pub scroll_offset_y: f32,
    /// Currently selected logical row index, if any.
    pub selected_index: Option<usize>,
    /// Currently hovered logical row index, if any.
    pub hovered_index: Option<usize>,
}

impl ListViewState {
    /// Creates a new [`ListViewState`] with default `overscan = 2` and no initial selection.
    pub fn new(total_items: usize, item_height: f32, viewport_height: f32) -> Self {
        Self {
            total_items,
            item_height: item_height.max(1.0),
            viewport_height: viewport_height.max(1.0),
            overscan: 2,
            scroll_offset_y: 0.0,
            selected_index: None,
            hovered_index: None,
        }
    }

    /// Returns the [`VirtualListViewport`] matching this state.
    pub fn viewport(&self) -> VirtualListViewport {
        VirtualListViewport::new(
            self.total_items,
            self.item_height,
            self.viewport_height,
            self.scroll_offset_y,
            self.overscan,
        )
    }

    /// Computes the active O(visible) [`VisibleRange`].
    pub fn visible_range(&self) -> VisibleRange {
        self.viewport().visible_range()
    }

    /// Updates `scroll_offset_y`, clamping cleanly into `[0.0, max_scroll_offset()]`.
    pub fn set_scroll_offset(&mut self, offset_y: f32) {
        self.scroll_offset_y = offset_y;
        self.scroll_offset_y = self.viewport().clamped_scroll_offset();
    }

    /// Advances `scroll_offset_y` by `delta_y` DIPs (positive scrolls down) and returns
    /// the clamped offset.
    pub fn scroll_by(&mut self, delta_y: f32) -> f32 {
        let mut state = self.viewport().scroll_state();
        let next = state.scroll_by(delta_y);
        self.scroll_offset_y = next;
        next
    }

    /// Selects `index` (clamped to `< total_items`), returning `true` if selection changed.
    pub fn select(&mut self, index: Option<usize>) -> bool {
        let clamped = index.filter(|&i| i < self.total_items);
        if self.selected_index == clamped {
            false
        } else {
            self.selected_index = clamped;
            true
        }
    }

    /// Ensures logical row `index` is visible inside the viewport by minimally adjusting
    /// `scroll_offset_y`.
    pub fn ensure_visible(&mut self, index: usize) {
        if self.total_items == 0 || index >= self.total_items {
            return;
        }
        #[allow(clippy::cast_precision_loss)]
        let row_top = (index as f64) * f64::from(self.item_height);
        let row_bottom = row_top + f64::from(self.item_height);
        let view_top = f64::from(self.viewport().clamped_scroll_offset());
        let view_bottom = view_top + f64::from(self.viewport_height);

        #[allow(clippy::cast_possible_truncation)]
        if row_top < view_top {
            self.set_scroll_offset(row_top as f32);
        } else if row_bottom > view_bottom {
            self.set_scroll_offset((row_bottom - f64::from(self.viewport_height)).max(0.0) as f32);
        }
    }

    /// Hit-tests a pointer click at viewport-local `local_y` DIPs, selects the hit row,
    /// and returns the selected row index if any.
    pub fn handle_click(&mut self, local_y: f32) -> Option<usize> {
        let row = self.viewport().hit_test_row(local_y)?;
        self.selected_index = Some(row);
        self.ensure_visible(row);
        Some(row)
    }

    /// Updates keyboard selection on `Up`, `Down`, `Home`, and `End` keys, automatically
    /// scrolling the newly selected row into view. Returns `true` if state changed.
    pub fn handle_key(&mut self, key: KeyEvent) -> bool {
        if self.total_items == 0 {
            return false;
        }
        let last = self.total_items - 1;
        let next = match key {
            KeyEvent::Down(_) => match self.selected_index {
                None => Some(0),
                Some(i) => Some((i + 1).min(last)),
            },
            KeyEvent::Up(_) => match self.selected_index {
                None => Some(0),
                Some(i) => Some(i.saturating_sub(1)),
            },
            KeyEvent::Home(_) => Some(0),
            KeyEvent::End(_) => Some(last),
            _ => return false,
        };

        let prev_sel = self.selected_index;
        let prev_scroll = self.scroll_offset_y;
        self.selected_index = next;
        if let Some(row) = next {
            self.ensure_visible(row);
        }
        self.selected_index != prev_sel || (self.scroll_offset_y - prev_scroll).abs() > f32::EPSILON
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
        /// Optional animated thumb interpolation factor (`0.0` = Off, `1.0` = On).
        thumb_progress: Option<f32>,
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
    /// Determinate or indeterminate horizontal progress indicator with `Active`/`Paused`/`Error` states.
    ProgressBar {
        /// Progress mode (`Determinate(0.0..=1.0)` or `Indeterminate`).
        mode: ProgressMode,
        /// Operational status (`Active`, `Paused`, or `Error`).
        status: ProgressStatus,
        /// Deterministic indeterminate animation phase in `[0.0, 1.0)`.
        phase: f32,
        /// Accessible UIA label.
        label: String,
        /// Track height in DIPs.
        height: f32,
        /// Width sizing behavior.
        width: Length,
    },
    /// Determinate or indeterminate circular Fluent 2 `ProgressRing`.
    ProgressRing {
        /// Progress mode (`Determinate(0.0..=1.0)` or `Indeterminate`).
        mode: ProgressMode,
        /// Operational status (`Active`, `Paused`, or `Error`).
        status: ProgressStatus,
        /// Deterministic indeterminate animation phase in `[0.0, 1.0)`.
        phase: f32,
        /// Accessible UIA label.
        label: String,
        /// Ring outer diameter in DIPs.
        diameter: f32,
        /// Ring arc stroke width in DIPs.
        stroke_width: f32,
    },
    /// Closable, reorderable Fluent 2 `TabView` strip with dirty-dot indicators and UIA `Tab`/`TabItem`.
    TabView {
        /// Ordered tab descriptors.
        tabs: Vec<TabItem>,
        /// Active tab index, if any.
        active_index: Option<usize>,
        /// Hovered tab index, if any.
        hovered_index: Option<usize>,
        /// Whether the trailing `+` add button is rendered.
        show_add_button: bool,
        /// Width sizing behavior.
        width: Length,
        /// Optional stable key (defaults to `"tab_view"`).
        key: Option<String>,
    },
    /// Hierarchical collapsible Fluent 2 `TreeView` with `O(visible)` flattened row projection.
    TreeView {
        /// Tree controller snapshot rendered into the scene.
        state: TreeViewState,
        /// Whether the tree accepts pointer and keyboard interaction.
        enabled: bool,
        /// Width sizing behavior.
        width: Length,
        /// Height sizing behavior.
        height: Length,
        /// Optional stable key (defaults to `"tree_view"`).
        key: Option<String>,
    },
    /// Top Fluent 2 `CommandBar` toolbar with primary actions, separators, and overflow menu.
    CommandBar {
        /// Command bar controller state.
        state: CommandBarState,
        /// Width sizing behavior.
        width: Length,
        /// Optional stable key (defaults to `"command_bar"`).
        key: Option<String>,
    },
    /// Floating Fluent 2 contextual `MenuFlyout` popup overlay.
    MenuFlyout {
        /// Ordered menu items and separators.
        items: Vec<MenuFlyoutItem>,
        /// Whether the flyout is open.
        open: bool,
        /// Anchor point in viewport DIPs.
        anchor: forge_ui_core::Point,
        /// Currently keyboard-highlighted item index, if any.
        highlighted_index: Option<usize>,
        /// Optional stable key (defaults to `"menu_flyout"`).
        key: Option<String>,
    },
    /// Deterministic viewport-clamped Fluent 2 `Tooltip` overlay with UIA `HelpText` binding.
    TooltipOverlay {
        /// Tooltip controller state.
        state: TooltipState,
    },
    /// O(visible) virtualized Fluent 2 list view supporting 10,000+ logical rows while
    /// materializing strictly `start..end` draw commands and `ListItem` accessibility nodes.
    ListView {
        /// Total logical number of rows in the list.
        total_items: usize,
        /// Fixed height of each row in DIPs.
        item_height: f32,
        /// Visible viewport height in DIPs.
        viewport_height: f32,
        /// Number of overscan buffer rows above and below the visible window.
        overscan: usize,
        /// Current vertical scroll offset in DIPs.
        scroll_offset_y: f32,
        /// Currently selected logical row index, if any.
        selected_index: Option<usize>,
        /// Currently hovered logical row index, if any.
        hovered_index: Option<usize>,
        /// Lazy O(1) item provider invoked strictly for materialized rows in `start..end`.
        item_provider: VirtualItemProvider,
        /// Whether the list accepts pointer and keyboard interaction.
        enabled: bool,
        /// Width sizing behavior.
        width: Length,
        /// Height sizing behavior.
        height: Length,
        /// Optional stable lookup/scroll/selection key.
        key: Option<String>,
    },
    /// Responsive Fluent 2 `NavigationView` shell with collapsible left navigation pane
    /// (`Expanded` / `Compact` / `Minimal`), back navigation, active indicator pill, and
    /// content host slot.
    NavigationView {
        /// Pane header title displayed in `Expanded` and `Minimal` modes.
        title: String,
        /// Ordered navigation destination items.
        items: Vec<NavigationItem>,
        /// Index of the currently selected destination.
        selected_index: usize,
        /// Index of the keyboard-highlighted destination.
        focused_index: usize,
        /// Optional manual pane open/collapse override (`None` = responsive breakpoints).
        pane_open_override: Option<bool>,
        /// Whether the back button is enabled (`!back_stack.is_empty()`).
        can_go_back: bool,
        /// Hosted active page widget displayed alongside the navigation pane.
        content: Box<Self>,
        /// Optional stable key (defaults to `"navigation_view"`).
        key: Option<String>,
    },
    /// O(visible) virtualized multi-column sortable Fluent 2 `DataGrid` handling 25,000+ rows.
    DataGrid {
        /// Column schema definitions.
        columns: Vec<DataGridColumn>,
        /// Total logical number of rows in the dataset.
        total_rows: usize,
        /// Fixed height of each row in DIPs.
        row_height: f32,
        /// Fixed height of the column header bar in DIPs.
        header_height: f32,
        /// Visible viewport height in DIPs.
        viewport_height: f32,
        /// Extra buffer rows materialized above and below the visible window.
        overscan: usize,
        /// Vertical scroll offset in DIPs.
        scroll_offset_y: f32,
        /// Horizontal scroll offset in DIPs.
        scroll_offset_x: f32,
        /// Selected visual row index, if any.
        selected_row: Option<usize>,
        /// Hovered visual row index, if any.
        hovered_row: Option<usize>,
        /// Active column sort indicator, if any.
        sort: Option<DataGridSort>,
        /// Optional visual-to-logical row index permutation when sorted.
        row_order: Option<Vec<usize>>,
        /// Lazy O(1) row provider invoked strictly for materialized rows in `start..end`.
        row_provider: DataGridRowProvider,
        /// Whether the grid accepts pointer and keyboard interaction.
        enabled: bool,
        /// Width sizing behavior.
        width: Length,
        /// Height sizing behavior.
        height: Length,
        /// Optional stable key (defaults to `"data_grid"`).
        key: Option<String>,
    },
    /// Fluent 2 `ComboBox` with closed trigger button, elevated dropdown overlay list,
    /// keyboard + type-ahead selection, and UIA `ExpandCollapse` state.
    ComboBox {
        /// Accessible and semantic control label.
        label: String,
        /// Placeholder shown when no item is selected.
        placeholder: String,
        /// Selectable option labels.
        items: Vec<String>,
        /// Committed selected option index, if any.
        selected_index: Option<usize>,
        /// Highlighted option index while expanded.
        highlighted_index: Option<usize>,
        /// Whether the dropdown overlay list is open.
        expanded: bool,
        /// Whether the control accepts interaction.
        enabled: bool,
        /// Width sizing behavior.
        width: Length,
        /// Optional stable key (defaults to `"combo_box"`).
        key: Option<String>,
    },
    /// Fluent 2 modal `ContentDialog` with translucent scrim, centered fade+scale surface,
    /// primary/secondary/close buttons, and strict keyboard focus trap.
    ContentDialog {
        /// Dialog heading text.
        title: String,
        /// Dialog explanatory body copy.
        body: String,
        /// Optional primary button label.
        primary_label: Option<String>,
        /// Optional primary button action key.
        primary_key: Option<String>,
        /// Optional secondary button label.
        secondary_label: Option<String>,
        /// Optional secondary button action key.
        secondary_key: Option<String>,
        /// Optional close button label.
        close_label: Option<String>,
        /// Optional close button action key.
        close_key: Option<String>,
        /// Whether `Escape` dismissal is permitted.
        closable: bool,
        /// Default button receiving Accent styling and `Enter` activation semantics.
        default_button: ContentDialogDefaultButton,
        /// Normalized fade+scale animation progress (`0.0..=1.0`).
        animation_progress: f32,
        /// Optional stable key for the dialog overlay.
        key: Option<String>,
    },
    /// Fluent 2 inline `InfoBar` status banner with semantic severity, optional action button,
    /// optional dismiss button, and UIA live-region `Alert` metadata.
    InfoBar {
        /// Concise banner heading and accessible name.
        title: String,
        /// Detailed banner body message.
        message: String,
        /// Fluent 2 severity variant (`Informational`, `Success`, `Warning`, `Error`).
        severity: InfoBarSeverity,
        /// Whether the banner shows a dismiss (`✕`) button.
        closable: bool,
        /// Action key emitted when the dismiss button is clicked.
        dismiss_key: Option<String>,
        /// Optional inline action button.
        action: Option<InfoBarAction>,
        /// Whether the banner is currently open/visible.
        open: bool,
        /// Optional stable key.
        key: Option<String>,
    },
    /// Elevated Fluent 2 `ToastHost` overlay stacking active [`ToastEntry`] banners with
    /// deterministic auto-dismiss countdown bars and UIA live-region `Alert` metadata.
    ToastHost {
        /// Active toast entries to display.
        entries: Vec<ToastEntry>,
        /// Stable host key used to namespace dismiss button keys (`"{key}::dismiss::{id}"`).
        key: Option<String>,
    },
    /// Windows 11 Explorer-style clickable [`BreadcrumbBar`] path trail with ellipsis overflow.
    BreadcrumbBar {
        /// Breadcrumb bar controller state.
        state: BreadcrumbBar,
        /// Width sizing behavior.
        width: Length,
        /// Optional stable key.
        key: Option<String>,
    },
    /// Resizable two-pane Fluent 2 [`SplitPane`] container dividing `primary` and `secondary`
    /// subtrees with an interactive divider.
    SplitPane {
        /// Split pane controller state.
        state: SplitPane,
        /// Primary (left or top) pane content widget.
        primary: Box<Self>,
        /// Secondary (right or bottom) pane content widget.
        secondary: Box<Self>,
        /// Width sizing behavior.
        width: Length,
        /// Height sizing behavior.
        height: Length,
        /// Optional stable key.
        key: Option<String>,
    },
    /// Signature Windows 11 Settings app [`SettingsCard`].
    SettingsCard {
        /// Settings card descriptor.
        card: SettingsCard,
        /// Width sizing behavior.
        width: Length,
        /// Optional stable key.
        key: Option<String>,
    },
    /// Collapsible Windows 11 Settings group [`SettingsExpander`] with nested child cards.
    SettingsExpander {
        /// Settings expander state.
        expander: SettingsExpander,
        /// Width sizing behavior.
        width: Length,
        /// Optional stable key.
        key: Option<String>,
    },
    /// Fluent 2 quantized or continuous numeric range [`Slider`].
    Slider {
        /// Slider controller state.
        state: Slider,
        /// Width sizing behavior.
        width: Length,
        /// Optional stable key.
        key: Option<String>,
    },
    /// Fluent 2 formatted numeric spin [`NumberBox`].
    NumberBox {
        /// `NumberBox` controller state.
        state: NumberBox,
        /// Width sizing behavior.
        width: Length,
        /// Optional stable key.
        key: Option<String>,
    },
    /// Fluent 2 status/counter [`InfoBadge`] (`Dot`, `Numeric`, or `Icon`).
    InfoBadge {
        /// `InfoBadge` descriptor.
        badge: InfoBadge,
        /// Optional stable key.
        key: Option<String>,
    },
    /// Fluent 2 interactive Gregorian [`CalendarDatePicker`].
    CalendarDatePicker {
        /// Date picker controller state.
        state: CalendarDatePicker,
        /// Width sizing behavior.
        width: Length,
        /// Optional stable key.
        key: Option<String>,
    },
    /// Fluent 2 search and autocomplete [`AutoSuggestBox`].
    AutoSuggestBox {
        /// Auto-suggest controller state.
        state: AutoSuggestBox,
        /// Width sizing behavior.
        width: Length,
        /// Optional stable key.
        key: Option<String>,
    },
    /// Fluent 2 HSV/RGB/Hex [`ColorPicker`] with live WCAG 2.1 contrast reporting.
    ColorPicker {
        /// Color picker controller state.
        state: ColorPicker,
        /// Width sizing behavior.
        width: Length,
        /// Optional stable key.
        key: Option<String>,
    },
    /// Deterministic vector [`DataChart`] (`Line`, `Bar`, or `Sparkline`).
    DataChart {
        /// Chart configuration and data series.
        chart: DataChart,
        /// Width sizing behavior.
        width: Length,
        /// Height sizing behavior.
        height: Length,
        /// Optional stable key.
        key: Option<String>,
    },
    /// Floating Fluent 2 fuzzy [`CommandPaletteState`] overlay (`Ctrl+K` / `Ctrl+Shift+P`).
    CommandPalette {
        /// Command palette controller state.
        state: CommandPaletteState,
        /// Optional stable key (defaults to `"command_palette"`).
        key: Option<String>,
    },
    /// Elevated Fluent 2 [`ToastHostState`] corner notification stack with severity accent
    /// bars, pinned badges, overflow badge, action callbacks, and UIA live-region metadata.
    ToastStack {
        /// Toast notification center state.
        state: ToastHostState,
        /// Optional stable key (defaults to `"toast_stack"`).
        key: Option<String>,
    },
    /// Pure-safe `O(visible)` virtualized syntax-highlighted [`CodeEditorState`] surface.
    CodeEditor {
        /// Code editor controller state.
        state: CodeEditorState,
        /// Width sizing behavior.
        width: Length,
        /// Height sizing behavior.
        height: Length,
        /// Optional stable key (defaults to `"code_editor"`).
        key: Option<String>,
    },
    /// Multi-pane tiling [`DockLayout`] workspace manager.
    DockLayout {
        /// Dock layout tree state.
        state: DockLayout,
        /// Minimum pane dimension along a split axis in DIPs.
        min_pane_px: f32,
        /// Split divider thickness in DIPs.
        divider_px: f32,
        /// Width sizing behavior.
        width: Length,
        /// Height sizing behavior.
        height: Length,
        /// Optional stable key (defaults to `"dock_layout"`).
        key: Option<String>,
    },
    /// Pure-safe `O(visible)` LCS [`DiffViewerState`] surface (`SideBySide` / `Unified`).
    DiffViewer {
        /// Diff viewer controller state.
        state: DiffViewerState,
        /// Width sizing behavior.
        width: Length,
        /// Height sizing behavior.
        height: Length,
        /// Optional stable key (defaults to `"diff_viewer"`).
        key: Option<String>,
    },
    /// Multi-segment Fluent 2 [`StatusBarState`] strip with `Left`/`Center`/`Right` slots.
    StatusBar {
        /// Status bar controller state.
        state: StatusBarState,
        /// Width sizing behavior.
        width: Length,
        /// Optional stable key (defaults to `"status_bar"`).
        key: Option<String>,
    },
    /// Viewport-clamped Fluent 2 [`ContextMenuState`] popup overlay with nested submenus.
    ContextMenu {
        /// Context menu controller state.
        state: ContextMenuState,
        /// Optional stable key (defaults to `"context_menu"`).
        key: Option<String>,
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
            thumb_progress: None,
            on_label: Some(String::from("On")),
            off_label: Some(String::from("Off")),
            enabled: true,
            key: None,
        }
    }

    /// Creates an enabled O(visible) virtualized [`Widget::ListView`] driven by a
    /// structured [`VirtualItem`] provider closure.
    pub fn list_view<F>(
        total_items: usize,
        item_height: f32,
        viewport_height: f32,
        scroll_offset_y: f32,
        item_provider: F,
    ) -> Self
    where
        F: Fn(usize) -> VirtualItem + Send + Sync + 'static,
    {
        let safe_view_h = viewport_height.max(1.0);
        Self::ListView {
            total_items,
            item_height: item_height.max(1.0),
            viewport_height: safe_view_h,
            overscan: 2,
            scroll_offset_y,
            selected_index: None,
            hovered_index: None,
            item_provider: VirtualItemProvider::new(item_provider),
            enabled: true,
            width: Length::Fill,
            height: Length::Fixed(safe_view_h),
            key: None,
        }
    }

    /// Creates an enabled O(visible) virtualized [`Widget::ListView`] driven by a plain
    /// `Fn(usize) -> String` label provider.
    pub fn list_view_labels<F>(
        total_items: usize,
        item_height: f32,
        viewport_height: f32,
        scroll_offset_y: f32,
        label_provider: F,
    ) -> Self
    where
        F: Fn(usize) -> String + Send + Sync + 'static,
    {
        let safe_view_h = viewport_height.max(1.0);
        Self::ListView {
            total_items,
            item_height: item_height.max(1.0),
            viewport_height: safe_view_h,
            overscan: 2,
            scroll_offset_y,
            selected_index: None,
            hovered_index: None,
            item_provider: VirtualItemProvider::from_labels(label_provider),
            enabled: true,
            width: Length::Fill,
            height: Length::Fixed(safe_view_h),
            key: None,
        }
    }

    /// Creates an enabled O(visible) virtualized [`Widget::ListView`] configured directly
    /// from a [`ListViewState`].
    pub fn list_view_from_state<F>(state: &ListViewState, item_provider: F) -> Self
    where
        F: Fn(usize) -> VirtualItem + Send + Sync + 'static,
    {
        Self::list_view(
            state.total_items,
            state.item_height,
            state.viewport_height,
            state.scroll_offset_y,
            item_provider,
        )
        .overscan(state.overscan)
        .selected_index(state.selected_index)
        .hovered_index(state.hovered_index)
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

    /// Creates a determinate [`Widget::ProgressBar`] safely clamped (NaN -> `0.0`) to `0.0..=1.0`.
    pub fn progress_bar(value: f32) -> Self {
        Self::ProgressBar {
            mode: ProgressMode::Determinate(sanitize_progress_ratio(value)),
            status: ProgressStatus::Active,
            phase: 0.0,
            label: String::from("Progress"),
            height: 6.0,
            width: Length::Fill,
        }
    }

    /// Creates a Fluent 2 [`Widget::ProgressBar`] configured from a [`ProgressState`].
    pub fn progress_bar_from_state(state: &ProgressState) -> Self {
        Self::ProgressBar {
            mode: state.mode,
            status: state.status,
            phase: state.phase,
            label: state.label.clone(),
            height: 6.0,
            width: Length::Fill,
        }
    }

    /// Creates a determinate circular [`Widget::ProgressRing`] safely clamped to `0.0..=1.0`.
    pub fn progress_ring(value: f32) -> Self {
        Self::ProgressRing {
            mode: ProgressMode::Determinate(sanitize_progress_ratio(value)),
            status: ProgressStatus::Active,
            phase: 0.0,
            label: String::from("Progress Ring"),
            diameter: PROGRESS_RING_DEFAULT_DIAMETER,
            stroke_width: 3.5,
        }
    }

    /// Creates a Fluent 2 [`Widget::ProgressRing`] configured from a [`ProgressState`].
    pub fn progress_ring_from_state(state: &ProgressState) -> Self {
        Self::ProgressRing {
            mode: state.mode,
            status: state.status,
            phase: state.phase,
            label: state.label.clone(),
            diameter: PROGRESS_RING_DEFAULT_DIAMETER,
            stroke_width: 3.5,
        }
    }

    /// Creates a Fluent 2 [`Widget::TabView`] configured from a [`TabViewState`].
    pub fn tab_view_from_state(state: &TabViewState) -> Self {
        Self::TabView {
            tabs: state.tabs.clone(),
            active_index: state.active_index,
            hovered_index: state.hovered_index,
            show_add_button: state.show_add_button,
            width: Length::Fill,
            key: None,
        }
    }

    /// Creates a Fluent 2 [`Widget::TreeView`] configured from a [`TreeViewState`].
    pub fn tree_view_from_state(state: &TreeViewState) -> Self {
        Self::TreeView {
            state: state.clone(),
            enabled: true,
            width: Length::Fill,
            height: Length::Fixed(state.viewport_height),
            key: None,
        }
    }

    /// Creates a Fluent 2 [`Widget::CommandBar`] configured from a [`CommandBarState`].
    pub fn command_bar_from_state(state: &CommandBarState) -> Self {
        Self::CommandBar {
            state: state.clone(),
            width: Length::Fill,
            key: None,
        }
    }

    /// Creates a Fluent 2 [`Widget::MenuFlyout`] overlay configured from a [`MenuFlyoutState`].
    pub fn menu_flyout_from_state(state: &MenuFlyoutState) -> Self {
        Self::MenuFlyout {
            items: state.items.clone(),
            open: state.open,
            anchor: state.anchor,
            highlighted_index: state.highlighted_index,
            key: None,
        }
    }

    /// Creates a Fluent 2 [`Widget::TooltipOverlay`] configured from a [`TooltipState`].
    pub fn tooltip_overlay(state: &TooltipState) -> Self {
        Self::TooltipOverlay {
            state: state.clone(),
        }
    }

    /// Creates a responsive Fluent 2 [`Widget::NavigationView`] configured from a
    /// [`NavigationViewState`] wrapping `content`.
    pub fn navigation_view(
        title: impl Into<String>,
        state: &NavigationViewState,
        content: Self,
    ) -> Self {
        Self::NavigationView {
            title: title.into(),
            items: state.items.clone(),
            selected_index: state.selected_index,
            focused_index: state.focused_index,
            pane_open_override: state.pane_open_override,
            can_go_back: state.can_go_back(),
            content: Box::new(content),
            key: None,
        }
    }

    /// Creates an enabled O(visible) virtualized [`Widget::DataGrid`] configured from a
    /// [`DataGridState`] and a lazy row provider closure.
    pub fn data_grid_from_state<F>(state: &DataGridState, row_provider: F) -> Self
    where
        F: Fn(usize) -> DataGridRow + Send + Sync + 'static,
    {
        let safe_view_h = state.viewport_height.max(DATA_GRID_HEADER_HEIGHT + 32.0);
        Self::DataGrid {
            columns: state.columns.clone(),
            total_rows: state.total_rows,
            row_height: state.row_height.max(1.0),
            header_height: state.header_height.max(24.0),
            viewport_height: safe_view_h,
            overscan: state.overscan,
            scroll_offset_y: state.scroll_offset_y,
            scroll_offset_x: state.scroll_offset_x,
            selected_row: state.selected_row,
            hovered_row: state.hovered_row,
            sort: state.sort,
            row_order: state.row_order.clone(),
            row_provider: DataGridRowProvider::new(row_provider),
            enabled: true,
            width: Length::Fill,
            height: Length::Fixed(safe_view_h),
            key: None,
        }
    }

    /// Creates a Fluent 2 [`Widget::ComboBox`] configured from a [`ComboBoxState`].
    pub fn combo_box_from_state(state: &ComboBoxState) -> Self {
        Self::ComboBox {
            label: state.label.clone(),
            placeholder: state.placeholder.clone(),
            items: state.items.clone(),
            selected_index: state.selected_index,
            highlighted_index: state.highlighted_index,
            expanded: state.expanded,
            enabled: state.enabled,
            width: Length::Fixed(240.0),
            key: None,
        }
    }

    /// Creates a Fluent 2 modal [`Widget::ContentDialog`] synchronized with a
    /// [`ContentDialogState`].
    pub fn content_dialog_from_state(
        title: impl Into<String>,
        body: impl Into<String>,
        state: &ContentDialogState,
    ) -> Self {
        Self::ContentDialog {
            title: title.into(),
            body: body.into(),
            primary_label: None,
            primary_key: None,
            secondary_label: None,
            secondary_key: None,
            close_label: None,
            close_key: None,
            closable: state.closable,
            default_button: state.default_button,
            animation_progress: state.opacity(),
            key: None,
        }
    }

    /// Creates an inline Fluent 2 [`Widget::InfoBar`] with the requested [`InfoBarSeverity`].
    pub fn info_bar(
        title: impl Into<String>,
        message: impl Into<String>,
        severity: InfoBarSeverity,
    ) -> Self {
        Self::InfoBar {
            title: title.into(),
            message: message.into(),
            severity,
            closable: true,
            dismiss_key: None,
            action: None,
            open: true,
            key: None,
        }
    }

    /// Creates an overlay [`Widget::ToastHost`] mirroring active notifications in `state`.
    pub fn toast_host(state: &ToastHostState) -> Self {
        Self::ToastHost {
            entries: state.entries().to_vec(),
            key: None,
        }
    }

    /// Creates a Windows 11 [`Widget::BreadcrumbBar`] from a [`BreadcrumbBar`] controller.
    pub fn breadcrumb_bar(state: &BreadcrumbBar) -> Self {
        Self::BreadcrumbBar {
            state: state.clone(),
            width: Length::Fill,
            key: None,
        }
    }

    /// Creates a resizable two-pane [`Widget::SplitPane`] from a [`SplitPane`] controller.
    pub fn split_pane(state: &SplitPane, primary: Self, secondary: Self) -> Self {
        Self::SplitPane {
            state: state.clone(),
            primary: Box::new(primary),
            secondary: Box::new(secondary),
            width: Length::Fill,
            height: Length::Fill,
            key: None,
        }
    }

    /// Creates a Windows 11 [`Widget::SettingsCard`] from a [`SettingsCard`] descriptor.
    pub fn settings_card(card: &SettingsCard) -> Self {
        Self::SettingsCard {
            card: card.clone(),
            width: Length::Fill,
            key: None,
        }
    }

    /// Creates a collapsible Windows 11 [`Widget::SettingsExpander`] from a [`SettingsExpander`].
    pub fn settings_expander(expander: &SettingsExpander) -> Self {
        Self::SettingsExpander {
            expander: expander.clone(),
            width: Length::Fill,
            key: None,
        }
    }

    /// Creates a Fluent 2 [`Widget::Slider`] from a [`Slider`] controller.
    pub fn slider(state: &Slider) -> Self {
        Self::Slider {
            state: state.clone(),
            width: Length::Fill,
            key: None,
        }
    }

    /// Creates a Fluent 2 [`Widget::NumberBox`] from a [`NumberBox`] controller.
    pub fn number_box(state: &NumberBox) -> Self {
        Self::NumberBox {
            state: state.clone(),
            width: Length::Fixed(164.0),
            key: None,
        }
    }

    /// Creates a Fluent 2 [`Widget::InfoBadge`] from an [`InfoBadge`] descriptor.
    pub fn info_badge(badge: &InfoBadge) -> Self {
        Self::InfoBadge {
            badge: badge.clone(),
            key: None,
        }
    }

    /// Creates a Fluent 2 [`Widget::CalendarDatePicker`] from a [`CalendarDatePicker`] state.
    pub fn calendar_date_picker(state: &CalendarDatePicker) -> Self {
        Self::CalendarDatePicker {
            state: state.clone(),
            width: Length::Fixed(240.0),
            key: None,
        }
    }

    /// Creates a Fluent 2 [`Widget::AutoSuggestBox`] from an [`AutoSuggestBox`] state.
    pub fn auto_suggest_box(state: &AutoSuggestBox) -> Self {
        Self::AutoSuggestBox {
            state: state.clone(),
            width: Length::Fixed(280.0),
            key: None,
        }
    }

    /// Creates a Fluent 2 [`Widget::ColorPicker`] from a [`ColorPicker`] state.
    pub fn color_picker(state: &ColorPicker) -> Self {
        Self::ColorPicker {
            state: state.clone(),
            width: Length::Fixed(280.0),
            key: None,
        }
    }

    /// Creates a Fluent 2 vector [`Widget::DataChart`] from a [`DataChart`] configuration.
    pub fn data_chart(chart: &DataChart) -> Self {
        Self::DataChart {
            chart: chart.clone(),
            width: Length::Fill,
            height: Length::Auto,
            key: None,
        }
    }

    /// Creates a Fluent 2 [`Widget::CommandPalette`] overlay from a [`CommandPaletteState`].
    pub fn command_palette(state: &CommandPaletteState) -> Self {
        Self::CommandPalette {
            state: state.clone(),
            key: None,
        }
    }

    /// Creates a Fluent 2 [`Widget::ToastStack`] corner notification stack from a [`ToastHostState`].
    pub fn toast_stack(state: &ToastHostState) -> Self {
        Self::ToastStack {
            state: state.clone(),
            key: None,
        }
    }

    /// Creates a Fluent 2 virtualized [`Widget::CodeEditor`] from a [`CodeEditorState`].
    pub fn code_editor(state: &CodeEditorState) -> Self {
        Self::CodeEditor {
            state: state.clone(),
            width: Length::Fill,
            height: Length::Auto,
            key: None,
        }
    }

    /// Creates a Fluent 2 multi-pane tiling [`Widget::DockLayout`] from a [`DockLayout`].
    pub fn dock_layout(state: &DockLayout) -> Self {
        Self::DockLayout {
            state: state.clone(),
            min_pane_px: DOCK_DEFAULT_MIN_PANE_PX,
            divider_px: DOCK_DEFAULT_DIVIDER_PX,
            width: Length::Fill,
            height: Length::Auto,
            key: None,
        }
    }

    /// Creates a Fluent 2 `O(visible)` [`Widget::DiffViewer`] from a [`DiffViewerState`].
    pub fn diff_viewer(state: &DiffViewerState) -> Self {
        Self::DiffViewer {
            state: state.clone(),
            width: Length::Fill,
            height: Length::Auto,
            key: None,
        }
    }

    /// Creates a Fluent 2 multi-segment [`Widget::StatusBar`] from a [`StatusBarState`].
    pub fn status_bar(state: &StatusBarState) -> Self {
        Self::StatusBar {
            state: state.clone(),
            width: Length::Fill,
            key: None,
        }
    }

    /// Creates a Fluent 2 viewport-clamped [`Widget::ContextMenu`] overlay from a
    /// [`ContextMenuState`].
    pub fn context_menu(state: &ContextMenuState) -> Self {
        Self::ContextMenu {
            state: state.clone(),
            key: None,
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
            | Self::TabView { width, .. }
            | Self::TreeView { width, .. }
            | Self::CommandBar { width, .. }
            | Self::ListView { width, .. }
            | Self::DataGrid { width, .. }
            | Self::ComboBox { width, .. }
            | Self::BreadcrumbBar { width, .. }
            | Self::SplitPane { width, .. }
            | Self::SettingsCard { width, .. }
            | Self::SettingsExpander { width, .. }
            | Self::Slider { width, .. }
            | Self::NumberBox { width, .. }
            | Self::CalendarDatePicker { width, .. }
            | Self::AutoSuggestBox { width, .. }
            | Self::ColorPicker { width, .. }
            | Self::DataChart { width, .. }
            | Self::CodeEditor { width, .. }
            | Self::DockLayout { width, .. }
            | Self::DiffViewer { width, .. }
            | Self::StatusBar { width, .. }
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
            | Self::ListView { height, .. }
            | Self::TreeView { height, .. }
            | Self::DataGrid { height, .. }
            | Self::SplitPane { height, .. }
            | Self::DataChart { height, .. }
            | Self::CodeEditor { height, .. }
            | Self::DockLayout { height, .. }
            | Self::DiffViewer { height, .. }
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
            | Self::CheckBox { enabled, .. }
            | Self::ListView { enabled, .. }
            | Self::TreeView { enabled, .. }
            | Self::DataGrid { enabled, .. }
            | Self::ComboBox { enabled, .. } => {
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

    /// Sets the primary action button on a [`Widget::ContentDialog`].
    #[must_use]
    pub fn primary_action(
        mut self,
        label: impl Into<String>,
        action_key: impl Into<String>,
    ) -> Self {
        if let Self::ContentDialog {
            primary_label,
            primary_key,
            ..
        } = &mut self
        {
            *primary_label = Some(label.into());
            *primary_key = Some(action_key.into());
        }
        self
    }

    /// Adds a secondary standard action button to a [`Widget::ModalDialog`] or
    /// [`Widget::ContentDialog`].
    #[must_use]
    pub fn secondary_action(
        mut self,
        label: impl Into<String>,
        action_key: impl Into<String>,
    ) -> Self {
        match &mut self {
            Self::ModalDialog {
                secondary_label,
                secondary_key,
                ..
            }
            | Self::ContentDialog {
                secondary_label,
                secondary_key,
                ..
            } => {
                *secondary_label = Some(label.into());
                *secondary_key = Some(action_key.into());
            }
            _ => {}
        }
        self
    }

    /// Sets the close button on a [`Widget::ContentDialog`].
    #[must_use]
    pub fn close_action(mut self, label: impl Into<String>, action_key: impl Into<String>) -> Self {
        if let Self::ContentDialog {
            close_label,
            close_key,
            ..
        } = &mut self
        {
            *close_label = Some(label.into());
            *close_key = Some(action_key.into());
        }
        self
    }

    /// Sets the dismiss button key and closability on a [`Widget::InfoBar`].
    #[must_use]
    pub fn dismiss_action(mut self, action_key: impl Into<String>) -> Self {
        if let Self::InfoBar {
            closable,
            dismiss_key,
            ..
        } = &mut self
        {
            *closable = true;
            *dismiss_key = Some(action_key.into());
        }
        self
    }

    /// Sets whether a [`Widget::InfoBar`] displays a dismiss button.
    #[must_use]
    pub fn closable(mut self, value: bool) -> Self {
        match &mut self {
            Self::InfoBar { closable, .. } | Self::ContentDialog { closable, .. } => {
                *closable = value;
            }
            _ => {}
        }
        self
    }

    /// Sets whether a [`Widget::InfoBar`] is open/visible.
    #[must_use]
    pub fn open(mut self, value: bool) -> Self {
        if let Self::InfoBar { open, .. } = &mut self {
            *open = value;
        }
        self
    }

    /// Attaches an optional inline action button to a [`Widget::InfoBar`].
    #[must_use]
    pub fn info_action(mut self, label: impl Into<String>, action_key: impl Into<String>) -> Self {
        if let Self::InfoBar { action, .. } = &mut self {
            *action = Some(InfoBarAction::new(label, action_key));
        }
        self
    }

    /// Sets the deterministic animated thumb position (`0.0` = Off, `1.0` = On) on a
    /// [`Widget::ToggleSwitch`].
    #[must_use]
    pub fn thumb_progress(mut self, progress: f32) -> Self {
        if let Self::ToggleSwitch { thumb_progress, .. } = &mut self {
            *thumb_progress = Some(progress.clamp(0.0, 1.0));
        }
        self
    }

    /// Sets the overscan row buffer count on a [`Widget::ListView`].
    #[must_use]
    pub fn overscan(mut self, rows: usize) -> Self {
        if let Self::ListView { overscan, .. } = &mut self {
            *overscan = rows;
        }
        self
    }

    /// Sets the selected logical row index on a [`Widget::ListView`].
    #[must_use]
    pub fn selected_index(mut self, index: Option<usize>) -> Self {
        if let Self::ListView { selected_index, .. } = &mut self {
            *selected_index = index;
        }
        self
    }

    /// Sets the hovered logical row index on a [`Widget::ListView`].
    #[must_use]
    pub fn hovered_index(mut self, index: Option<usize>) -> Self {
        if let Self::ListView { hovered_index, .. } = &mut self {
            *hovered_index = index;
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
            | Self::ModalDialog { key, .. }
            | Self::ListView { key, .. }
            | Self::NavigationView { key, .. }
            | Self::DataGrid { key, .. }
            | Self::ComboBox { key, .. }
            | Self::ContentDialog { key, .. }
            | Self::InfoBar { key, .. }
            | Self::ToastHost { key, .. }
            | Self::TabView { key, .. }
            | Self::TreeView { key, .. }
            | Self::CommandBar { key, .. }
            | Self::MenuFlyout { key, .. }
            | Self::BreadcrumbBar { key, .. }
            | Self::SplitPane { key, .. }
            | Self::SettingsCard { key, .. }
            | Self::SettingsExpander { key, .. }
            | Self::Slider { key, .. }
            | Self::NumberBox { key, .. }
            | Self::InfoBadge { key, .. }
            | Self::CalendarDatePicker { key, .. }
            | Self::AutoSuggestBox { key, .. }
            | Self::ColorPicker { key, .. }
            | Self::DataChart { key, .. }
            | Self::CommandPalette { key, .. }
            | Self::ToastStack { key, .. }
            | Self::CodeEditor { key, .. }
            | Self::DockLayout { key, .. }
            | Self::DiffViewer { key, .. }
            | Self::StatusBar { key, .. }
            | Self::ContextMenu { key, .. } => {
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
