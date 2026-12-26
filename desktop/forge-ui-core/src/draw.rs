//! Retained render display list primitives (`DrawCommand` and `DisplayList`).

use serde::{Deserialize, Serialize};

use crate::geometry::{Color, CornerRadius, Point, Rect};

/// Opaque style identifier mapping text draw commands to typography ramp entries.
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize,
)]
pub struct TextStyleId(pub u16);

impl TextStyleId {
    /// Creates a [`TextStyleId`] from its numeric slot index.
    pub const fn new(id: u16) -> Self {
        Self(id)
    }

    /// Returns the numeric slot index.
    pub const fn raw(self) -> u16 {
        self.0
    }
}

/// Horizontal text alignment inside a layout rectangle.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TextAlign {
    /// Align text to the leading edge (left in LTR layouts).
    #[default]
    Start,
    /// Center text horizontally.
    Center,
    /// Align text to the trailing edge (right in LTR layouts).
    End,
}

/// Backend-agnostic 2D retained drawing instruction consumed by renderers such as
/// `forge-ui-d2d`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum DrawCommand {
    /// Clears the entire viewport with a solid color.
    Clear(Color),
    /// Fills a rounded rectangle with a solid color.
    FillRoundedRect {
        /// Bounding rectangle in DIPs.
        rect: Rect,
        /// Corner radii in DIPs.
        radius: CornerRadius,
        /// Fill color.
        color: Color,
    },
    /// Strokes the border of a rounded rectangle.
    StrokeRoundedRect {
        /// Bounding rectangle in DIPs.
        rect: Rect,
        /// Corner radii in DIPs.
        radius: CornerRadius,
        /// Stroke color.
        color: Color,
        /// Stroke thickness in DIPs.
        stroke_width: f32,
    },
    /// Draws a text string constrained to `rect`.
    DrawText {
        /// Destination layout rectangle in DIPs.
        rect: Rect,
        /// UTF-8 text content.
        text: String,
        /// Typography style slot identifier.
        style_id: TextStyleId,
        /// Foreground text color.
        color: Color,
        /// Horizontal text alignment.
        align: TextAlign,
    },
    /// Draws a straight line segment between `from` and `to`.
    DrawLine {
        /// Start point in DIPs.
        from: Point,
        /// End point in DIPs.
        to: Point,
        /// Line color.
        color: Color,
        /// Line thickness in DIPs.
        stroke_width: f32,
    },
    /// Pushes an axis-aligned clip rectangle onto the active clip stack.
    PushClip(Rect),
    /// Pops the most recently pushed clip rectangle.
    PopClip,
}

/// Ordered sequence of [`DrawCommand`] instructions representing a complete frame.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct DisplayList {
    commands: Vec<DrawCommand>,
}

impl DisplayList {
    /// Creates an empty [`DisplayList`].
    pub const fn new() -> Self {
        Self {
            commands: Vec::new(),
        }
    }

    /// Appends a raw [`DrawCommand`].
    pub fn push(&mut self, command: DrawCommand) {
        self.commands.push(command);
    }

    /// Appends a [`DrawCommand::Clear`] instruction.
    pub fn clear_color(&mut self, color: Color) {
        self.commands.push(DrawCommand::Clear(color));
    }

    /// Appends a [`DrawCommand::FillRoundedRect`] instruction.
    pub fn fill_rounded_rect(&mut self, rect: Rect, radius: CornerRadius, color: Color) {
        self.commands.push(DrawCommand::FillRoundedRect {
            rect,
            radius,
            color,
        });
    }

    /// Appends a [`DrawCommand::StrokeRoundedRect`] instruction.
    pub fn stroke_rounded_rect(
        &mut self,
        rect: Rect,
        radius: CornerRadius,
        color: Color,
        stroke_width: f32,
    ) {
        self.commands.push(DrawCommand::StrokeRoundedRect {
            rect,
            radius,
            color,
            stroke_width,
        });
    }

    /// Appends a [`DrawCommand::DrawText`] instruction.
    pub fn draw_text(
        &mut self,
        rect: Rect,
        text: impl Into<String>,
        style_id: TextStyleId,
        color: Color,
        align: TextAlign,
    ) {
        self.commands.push(DrawCommand::DrawText {
            rect,
            text: text.into(),
            style_id,
            color,
            align,
        });
    }

    /// Appends a [`DrawCommand::DrawLine`] instruction.
    pub fn draw_line(&mut self, from: Point, to: Point, color: Color, stroke_width: f32) {
        self.commands.push(DrawCommand::DrawLine {
            from,
            to,
            color,
            stroke_width,
        });
    }

    /// Appends a [`DrawCommand::PushClip`] instruction.
    pub fn push_clip(&mut self, rect: Rect) {
        self.commands.push(DrawCommand::PushClip(rect));
    }

    /// Appends a [`DrawCommand::PopClip`] instruction.
    pub fn pop_clip(&mut self) {
        self.commands.push(DrawCommand::PopClip);
    }

    /// Returns the recorded draw commands as a slice.
    pub fn commands(&self) -> &[DrawCommand] {
        &self.commands
    }

    /// Consumes the [`DisplayList`] and returns its owned command buffer.
    pub fn into_vec(self) -> Vec<DrawCommand> {
        self.commands
    }

    /// Returns the number of commands in the list.
    pub fn len(&self) -> usize {
        self.commands.len()
    }

    /// Returns `true` if no commands have been recorded.
    pub fn is_empty(&self) -> bool {
        self.commands.is_empty()
    }
}
