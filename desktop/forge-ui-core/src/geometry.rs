//! 2D geometry, spacing, corner radius, and RGBA color primitives in device-independent
//! pixels (DIPs).

use serde::{Deserialize, Serialize};

/// A 2D point in device-independent pixel (DIP) coordinates.
#[derive(Debug, Clone, Copy, Default, PartialEq, Serialize, Deserialize)]
pub struct Point {
    /// Horizontal coordinate.
    pub x: f32,
    /// Vertical coordinate.
    pub y: f32,
}

impl Point {
    /// The origin point `(0.0, 0.0)`.
    pub const ZERO: Self = Self { x: 0.0, y: 0.0 };

    /// Creates a new [`Point`] at `(x, y)`.
    pub const fn new(x: f32, y: f32) -> Self {
        Self { x, y }
    }

    /// Returns this point shifted by `(dx, dy)`.
    #[must_use]
    pub fn offset(self, dx: f32, dy: f32) -> Self {
        Self {
            x: self.x + dx,
            y: self.y + dy,
        }
    }
}

/// 2D extent in device-independent pixels (DIPs).
#[derive(Debug, Clone, Copy, Default, PartialEq, Serialize, Deserialize)]
pub struct Size {
    /// Width in DIPs.
    pub width: f32,
    /// Height in DIPs.
    pub height: f32,
}

impl Size {
    /// Zero-sized extent `(0.0, 0.0)`.
    pub const ZERO: Self = Self {
        width: 0.0,
        height: 0.0,
    };

    /// Creates a new [`Size`] with non-negative `width` and `height`.
    pub const fn new(width: f32, height: f32) -> Self {
        Self { width, height }
    }

    /// Returns `true` when either dimension is zero or negative.
    pub fn is_empty(self) -> bool {
        self.width <= 0.0 || self.height <= 0.0
    }

    /// Clamps each dimension between `min` and optional `max` bounds.
    #[must_use]
    pub fn clamp(self, min: Self, max: Option<Self>) -> Self {
        let mut width = self.width.max(min.width);
        let mut height = self.height.max(min.height);
        if let Some(bound) = max {
            width = width.min(bound.width);
            height = height.min(bound.height);
        }
        Self { width, height }
    }
}

/// Four-sided spacing used for padding and margins.
#[derive(Debug, Clone, Copy, Default, PartialEq, Serialize, Deserialize)]
pub struct Edges {
    /// Left edge inset.
    pub left: f32,
    /// Top edge inset.
    pub top: f32,
    /// Right edge inset.
    pub right: f32,
    /// Bottom edge inset.
    pub bottom: f32,
}

impl Edges {
    /// Zero inset on all four sides.
    pub const ZERO: Self = Self {
        left: 0.0,
        top: 0.0,
        right: 0.0,
        bottom: 0.0,
    };

    /// Creates [`Edges`] with explicit `left`, `top`, `right`, and `bottom` values.
    pub const fn new(left: f32, top: f32, right: f32, bottom: f32) -> Self {
        Self {
            left,
            top,
            right,
            bottom,
        }
    }

    /// Creates uniform [`Edges`] with the same inset on all four sides.
    pub const fn all(value: f32) -> Self {
        Self {
            left: value,
            top: value,
            right: value,
            bottom: value,
        }
    }

    /// Creates symmetric [`Edges`] with `horizontal` (left/right) and `vertical`
    /// (top/bottom) values.
    pub const fn symmetric(horizontal: f32, vertical: f32) -> Self {
        Self {
            left: horizontal,
            top: vertical,
            right: horizontal,
            bottom: vertical,
        }
    }

    /// Returns the combined horizontal inset (`left + right`).
    pub fn horizontal(self) -> f32 {
        self.left + self.right
    }

    /// Returns the combined vertical inset (`top + bottom`).
    pub fn vertical(self) -> f32 {
        self.top + self.bottom
    }
}

/// Axis-aligned rectangle in device-independent pixel (DIP) coordinates.
#[derive(Debug, Clone, Copy, Default, PartialEq, Serialize, Deserialize)]
pub struct Rect {
    /// Left edge coordinate.
    pub x: f32,
    /// Top edge coordinate.
    pub y: f32,
    /// Rectangle width.
    pub width: f32,
    /// Rectangle height.
    pub height: f32,
}

impl Rect {
    /// Empty rectangle at the origin.
    pub const ZERO: Self = Self {
        x: 0.0,
        y: 0.0,
        width: 0.0,
        height: 0.0,
    };

    /// Creates a [`Rect`] from origin `(x, y)` and dimensions `(width, height)`.
    pub const fn new(x: f32, y: f32, width: f32, height: f32) -> Self {
        Self {
            x,
            y,
            width,
            height,
        }
    }

    /// Creates a [`Rect`] from a [`Point`] origin and [`Size`].
    pub const fn from_origin_size(origin: Point, size: Size) -> Self {
        Self {
            x: origin.x,
            y: origin.y,
            width: size.width,
            height: size.height,
        }
    }

    /// Creates a [`Rect`] from `(left, top, right, bottom)` coordinates, clamping
    /// negative extents to zero.
    pub fn from_ltrb(left: f32, top: f32, right: f32, bottom: f32) -> Self {
        Self {
            x: left,
            y: top,
            width: (right - left).max(0.0),
            height: (bottom - top).max(0.0),
        }
    }

    /// Returns the left edge coordinate.
    pub const fn left(self) -> f32 {
        self.x
    }

    /// Returns the top edge coordinate.
    pub const fn top(self) -> f32 {
        self.y
    }

    /// Returns the right edge coordinate (`x + width`).
    pub fn right(self) -> f32 {
        self.x + self.width
    }

    /// Returns the bottom edge coordinate (`y + height`).
    pub fn bottom(self) -> f32 {
        self.y + self.height
    }

    /// Returns the top-left origin [`Point`].
    pub const fn origin(self) -> Point {
        Point::new(self.x, self.y)
    }

    /// Returns the rectangle's [`Size`].
    pub const fn size(self) -> Size {
        Size::new(self.width, self.height)
    }

    /// Returns the geometric center [`Point`] of the rectangle.
    pub fn center(self) -> Point {
        Point::new(self.x + self.width * 0.5, self.y + self.height * 0.5)
    }

    /// Returns `true` if either width or height is zero or negative.
    pub fn is_empty(self) -> bool {
        self.width <= 0.0 || self.height <= 0.0
    }

    /// Returns `true` if `point` lies inside this rectangle using half-open bounds
    /// `[left, right)` and `[top, bottom)`.
    pub fn contains(self, point: Point) -> bool {
        !self.is_empty()
            && point.x >= self.x
            && point.x < self.right()
            && point.y >= self.y
            && point.y < self.bottom()
    }

    /// Computes the overlapping intersection of `self` and `other`, returning `None`
    /// when the rectangles do not overlap.
    pub fn intersect(self, other: Self) -> Option<Self> {
        let left = self.left().max(other.left());
        let top = self.top().max(other.top());
        let right = self.right().min(other.right());
        let bottom = self.bottom().min(other.bottom());

        if right > left && bottom > top {
            Some(Self::from_ltrb(left, top, right, bottom))
        } else {
            None
        }
    }

    /// Returns a new rectangle shrunk inward by `edges`, clamping width and height
    /// to at least `0.0`.
    #[must_use]
    pub fn inset(self, edges: Edges) -> Self {
        let width = (self.width - edges.horizontal()).max(0.0);
        let height = (self.height - edges.vertical()).max(0.0);
        Self {
            x: self.x + edges.left,
            y: self.y + edges.top,
            width,
            height,
        }
    }
}

/// Elliptical corner radius for rounded rectangles.
#[derive(Debug, Clone, Copy, Default, PartialEq, Serialize, Deserialize)]
pub struct CornerRadius {
    /// Horizontal corner radius in DIPs.
    pub x: f32,
    /// Vertical corner radius in DIPs.
    pub y: f32,
}

impl CornerRadius {
    /// Sharp square corners (`0.0`).
    pub const ZERO: Self = Self { x: 0.0, y: 0.0 };

    /// Creates a uniform [`CornerRadius`] where `x == y == radius`.
    pub const fn uniform(radius: f32) -> Self {
        Self {
            x: radius,
            y: radius,
        }
    }

    /// Creates a [`CornerRadius`] with independent `x` and `y` radii.
    pub const fn new(x: f32, y: f32) -> Self {
        Self { x, y }
    }
}

/// Normalized floating-point RGBA color (`0.0..=1.0` per channel).
#[derive(Debug, Clone, Copy, Default, PartialEq, Serialize, Deserialize)]
pub struct Color {
    /// Red channel (`0.0..=1.0`).
    pub r: f32,
    /// Green channel (`0.0..=1.0`).
    pub g: f32,
    /// Blue channel (`0.0..=1.0`).
    pub b: f32,
    /// Alpha channel (`0.0..=1.0`).
    pub a: f32,
}

impl Color {
    /// Fully transparent black.
    pub const TRANSPARENT: Self = Self::new(0.0, 0.0, 0.0, 0.0);
    /// Opaque white.
    pub const WHITE: Self = Self::new(1.0, 1.0, 1.0, 1.0);
    /// Opaque black.
    pub const BLACK: Self = Self::new(0.0, 0.0, 0.0, 1.0);

    /// Creates a [`Color`] from normalized `r`, `g`, `b`, and `a` components.
    pub const fn new(r: f32, g: f32, b: f32, a: f32) -> Self {
        Self { r, g, b, a }
    }

    /// Creates an opaque sRGB [`Color`] from 8-bit channels (`0..=255`).
    pub fn from_rgb_u8(r: u8, g: u8, b: u8) -> Self {
        Self::from_rgba_u8(r, g, b, 255)
    }

    /// Creates an sRGB [`Color`] with alpha from 8-bit channels (`0..=255`).
    pub fn from_rgba_u8(r: u8, g: u8, b: u8, a: u8) -> Self {
        Self {
            r: f32::from(r) / 255.0,
            g: f32::from(g) / 255.0,
            b: f32::from(b) / 255.0,
            a: f32::from(a) / 255.0,
        }
    }

    /// Returns a copy of this color with its alpha channel replaced by `alpha`.
    #[must_use]
    pub const fn with_alpha(self, alpha: f32) -> Self {
        Self { a: alpha, ..self }
    }

    /// Linearly interpolates each RGBA channel from `self` toward `other` by `t`, clamping
    /// `t` into `[0.0, 1.0]`.
    #[must_use]
    pub fn lerp(self, other: Self, t: f32) -> Self {
        let factor = if t.is_finite() {
            t.clamp(0.0, 1.0)
        } else {
            0.0
        };
        Self {
            r: self.r + (other.r - self.r) * factor,
            g: self.g + (other.g - self.g) * factor,
            b: self.b + (other.b - self.b) * factor,
            a: self.a + (other.a - self.a) * factor,
        }
    }

    /// Computes WCAG 2.1 relative luminance (`0.0..=1.0`) for sRGB channels.
    pub fn relative_luminance(self) -> f32 {
        fn linearize(channel: f32) -> f32 {
            let clamped = channel.clamp(0.0, 1.0);
            if clamped <= 0.04045 {
                clamped / 12.92
            } else {
                ((clamped + 0.055) / 1.055).powf(2.4)
            }
        }
        0.2126 * linearize(self.r) + 0.7152 * linearize(self.g) + 0.0722 * linearize(self.b)
    }

    /// Computes the WCAG 2.1 contrast ratio (`1.0..=21.0`) between two opaque colors.
    pub fn contrast_ratio(self, other: Self) -> f32 {
        let l1 = self.relative_luminance();
        let l2 = other.relative_luminance();
        let lighter = l1.max(l2);
        let darker = l1.min(l2);
        (lighter + 0.05) / (darker + 0.05)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rect_contains_intersect_and_inset() {
        let a = Rect::new(10.0, 20.0, 100.0, 50.0);
        assert!(a.contains(Point::new(10.0, 20.0)));
        assert!(a.contains(a.center()));
        assert!(!a.contains(Point::new(110.0, 20.0)));
        assert!(!a.contains(Point::new(10.0, 70.0)));

        let b = Rect::new(60.0, 40.0, 100.0, 50.0);
        let hit = a.intersect(b);
        assert_eq!(hit, Some(Rect::new(60.0, 40.0, 50.0, 30.0)));

        let disjoint = Rect::new(200.0, 200.0, 20.0, 20.0);
        assert_eq!(a.intersect(disjoint), None);

        let inset = a.inset(Edges::symmetric(12.0, 8.0));
        assert_eq!(inset, Rect::new(22.0, 28.0, 76.0, 34.0));

        let over_inset = a.inset(Edges::all(80.0));
        assert!(over_inset.is_empty());
        assert!(over_inset.width.abs() < f32::EPSILON);
        assert!(over_inset.height.abs() < f32::EPSILON);
    }

    #[test]
    fn color_contrast_ratio_matches_wcag_bounds() {
        let bw = Color::WHITE.contrast_ratio(Color::BLACK);
        assert!((bw - 21.0).abs() < 0.01);

        let same = Color::WHITE.contrast_ratio(Color::WHITE);
        assert!((same - 1.0).abs() < 0.001);
    }

    #[test]
    fn color_lerp_interpolates_and_clamps_channels() {
        let a = Color::new(0.0, 0.2, 0.4, 0.5);
        let b = Color::new(1.0, 0.6, 0.8, 1.0);

        assert_eq!(a.lerp(b, 0.0), a);
        assert_eq!(a.lerp(b, -2.0), a);
        assert_eq!(a.lerp(b, 1.0), b);
        assert_eq!(a.lerp(b, 3.0), b);

        let mid = a.lerp(b, 0.5);
        assert!((mid.r - 0.5).abs() < 0.001);
        assert!((mid.g - 0.4).abs() < 0.001);
        assert!((mid.b - 0.6).abs() < 0.001);
        assert!((mid.a - 0.75).abs() < 0.001);
    }
}
