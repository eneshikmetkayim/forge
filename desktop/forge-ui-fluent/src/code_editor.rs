//! Pure-safe, `O(visible)` virtualized multi-line syntax-highlighted code editor built on
//! `forge-ui-core`'s [`UndoStack`].
//!
//! Supports deterministic tokenization for `PlainText`, `Rust`, `CSharp`, and `Json`,
//! line-indexed editing (`insert_text`, `delete_backward`, `delete_forward`, auto-indented
//! `newline`), stream and rectangular selection, bracket matching (`()`, `[]`, `{}`),
//! case-sensitive and whole-word `find_all` / `replace_all`, and bounded `O(visible)`
//! viewport slicing capable of smoothly editing and rendering 20,000+ line documents.

use core::ops::Range;

use forge_ui_core::{
    AccessibleRole, Clipboard, Color, KeyChord, KeyCode, KeyEvent, Modifiers, UndoAction, UndoStack,
};
use serde::{Deserialize, Serialize};

use crate::theme::FluentTheme;

/// Default single-line height in DIPs for [`CodeEditorState`].
pub const DEFAULT_CODE_LINE_HEIGHT_PX: f32 = 20.0;

/// Default editor viewport height in DIPs for [`CodeEditorState`].
pub const DEFAULT_CODE_VIEWPORT_HEIGHT_PX: f32 = 300.0;

const MAX_BRACKET_SCAN_LINES: usize = 5_000;

/// Syntax highlighting language supported by the pure-safe [`tokenize_line`] lexer.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SyntaxLanguage {
    /// Unhighlighted plain text.
    #[default]
    PlainText,
    /// Rust source code (`fn`, `struct`, `impl`, types, strings, comments, numbers).
    Rust,
    /// C# / .NET source code (`namespace`, `class`, `async`, types, strings, comments, numbers).
    CSharp,
    /// JSON structured data (strings, booleans/null keywords, numbers, punctuation).
    Json,
}

impl SyntaxLanguage {
    /// Returns a human-readable display name for this language.
    pub const fn display_name(self) -> &'static str {
        match self {
            Self::PlainText => "Plain Text",
            Self::Rust => "Rust",
            Self::CSharp => "C#",
            Self::Json => "JSON",
        }
    }
}

/// Token classification emitted by [`tokenize_line`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TokenKind {
    /// Language keyword (`fn`, `let`, `class`, `return`, `true`, `null`, etc.).
    Keyword,
    /// Primitive or `PascalCase` type identifier (`usize`, `String`, `Result`, `int`, etc.).
    TypeName,
    /// String or character literal (`"..."`, `'a'`, `@"..."`, `r#"..."#`).
    StringLit,
    /// Integer, hexadecimal, binary, or floating-point numeric literal.
    NumberLit,
    /// Line (`//`) or block (`/* ... */`) comment.
    Comment,
    /// Arithmetic, logical, comparison, or assignment operator (`+`, `=>`, `::`, `==`, etc.).
    Operator,
    /// Delimiter or structural punctuation (`(`, `)`, `[`, `]`, `{`, `}`, `,`, `;`, `:`).
    Punctuation,
    /// Plain identifier, whitespace, or unhighlighted text.
    #[default]
    Plain,
}

impl TokenKind {
    /// Resolves a theme-appropriate foreground [`Color`] for this token kind across Light,
    /// Dark, and High-Contrast Fluent 2 themes.
    pub fn color(self, theme: &FluentTheme) -> Color {
        if theme.is_high_contrast() {
            return match self {
                Self::Keyword => Color::from_rgb_u8(142, 227, 240),
                Self::TypeName => Color::from_rgb_u8(118, 255, 122),
                Self::StringLit => Color::from_rgb_u8(255, 255, 0),
                Self::NumberLit => Color::from_rgb_u8(255, 180, 255),
                Self::Comment => Color::from_rgb_u8(176, 255, 176),
                Self::Operator => Color::from_rgb_u8(255, 210, 128),
                Self::Punctuation | Self::Plain => theme.text_primary,
            };
        }
        if theme.is_dark() {
            match self {
                Self::Keyword => Color::from_rgb_u8(86, 156, 214),
                Self::TypeName => Color::from_rgb_u8(78, 201, 176),
                Self::StringLit => Color::from_rgb_u8(206, 145, 120),
                Self::NumberLit => Color::from_rgb_u8(181, 206, 168),
                Self::Comment => Color::from_rgb_u8(106, 153, 85),
                Self::Operator => Color::from_rgb_u8(212, 212, 212),
                Self::Punctuation => Color::from_rgb_u8(180, 180, 180),
                Self::Plain => theme.text_primary,
            }
        } else {
            match self {
                Self::Keyword => Color::from_rgb_u8(0, 0, 205),
                Self::TypeName => Color::from_rgb_u8(38, 127, 153),
                Self::StringLit => Color::from_rgb_u8(163, 21, 21),
                Self::NumberLit => Color::from_rgb_u8(9, 134, 88),
                Self::Comment => Color::from_rgb_u8(0, 128, 0),
                Self::Operator => Color::from_rgb_u8(56, 56, 56),
                Self::Punctuation => Color::from_rgb_u8(85, 85, 85),
                Self::Plain => theme.text_primary,
            }
        }
    }
}

/// A single character-column syntax span on one line of text.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct SyntaxSpan {
    /// Inclusive 0-based start character column.
    pub start_col: usize,
    /// Exclusive 0-based end character column.
    pub end_col: usize,
    /// Semantic token classification.
    pub kind: TokenKind,
}

impl SyntaxSpan {
    /// Creates a [`SyntaxSpan`] covering `start_col..end_col` with `kind`.
    pub const fn new(start_col: usize, end_col: usize, kind: TokenKind) -> Self {
        Self {
            start_col,
            end_col,
            kind,
        }
    }
}

/// Deterministically tokenizes a single source `line` into non-overlapping [`SyntaxSpan`]s
/// for `language`.
///
/// Runs in `O(line.len())` time with zero regexes and zero `unsafe` code.
pub fn tokenize_line(language: SyntaxLanguage, line: &str) -> Vec<SyntaxSpan> {
    if line.is_empty() {
        return Vec::new();
    }
    let chars: Vec<char> = line.chars().collect();
    if language == SyntaxLanguage::PlainText {
        return vec![SyntaxSpan::new(0, chars.len(), TokenKind::Plain)];
    }

    match language {
        SyntaxLanguage::PlainText => vec![SyntaxSpan::new(0, chars.len(), TokenKind::Plain)],
        SyntaxLanguage::Json => tokenize_json(&chars),
        SyntaxLanguage::Rust => tokenize_code_like(&chars, true),
        SyntaxLanguage::CSharp => tokenize_code_like(&chars, false),
    }
}

fn push_span(spans: &mut Vec<SyntaxSpan>, start_col: usize, end_col: usize, kind: TokenKind) {
    if start_col >= end_col {
        return;
    }
    if let Some(last) = spans.last_mut()
        && last.kind == kind
        && last.end_col == start_col
    {
        last.end_col = end_col;
        return;
    }
    spans.push(SyntaxSpan::new(start_col, end_col, kind));
}

fn tokenize_json(chars: &[char]) -> Vec<SyntaxSpan> {
    let mut spans = Vec::new();
    let len = chars.len();
    let mut i = 0;

    while i < len {
        let ch = chars[i];
        if ch.is_whitespace() {
            let start = i;
            while i < len && chars[i].is_whitespace() {
                i += 1;
            }
            push_span(&mut spans, start, i, TokenKind::Plain);
        } else if ch == '"' {
            let start = i;
            i = scan_quoted(chars, i, '"');
            push_span(&mut spans, start, i, TokenKind::StringLit);
        } else if ch.is_ascii_digit() || (ch == '-' && i + 1 < len && chars[i + 1].is_ascii_digit())
        {
            let start = i;
            i = scan_json_number(chars, i);
            push_span(&mut spans, start, i, TokenKind::NumberLit);
        } else if ch.is_ascii_alphabetic() {
            let start = i;
            while i < len && chars[i].is_ascii_alphabetic() {
                i += 1;
            }
            let word: String = chars[start..i].iter().collect();
            let kind = if matches!(word.as_str(), "true" | "false" | "null") {
                TokenKind::Keyword
            } else {
                TokenKind::Plain
            };
            push_span(&mut spans, start, i, kind);
        } else if matches!(ch, '{' | '}' | '[' | ']' | ':' | ',') {
            push_span(&mut spans, i, i + 1, TokenKind::Punctuation);
            i += 1;
        } else {
            push_span(&mut spans, i, i + 1, TokenKind::Plain);
            i += 1;
        }
    }
    spans
}

fn scan_json_number(chars: &[char], mut i: usize) -> usize {
    let len = chars.len();
    if i < len && chars[i] == '-' {
        i += 1;
    }
    while i < len && chars[i].is_ascii_digit() {
        i += 1;
    }
    if i < len && chars[i] == '.' {
        i += 1;
        while i < len && chars[i].is_ascii_digit() {
            i += 1;
        }
    }
    if i < len && matches!(chars[i], 'e' | 'E') {
        i += 1;
        if i < len && matches!(chars[i], '+' | '-') {
            i += 1;
        }
        while i < len && chars[i].is_ascii_digit() {
            i += 1;
        }
    }
    i
}

fn tokenize_code_like(chars: &[char], is_rust: bool) -> Vec<SyntaxSpan> {
    let mut spans = Vec::new();
    let len = chars.len();
    let mut i = 0;

    while i < len {
        let ch = chars[i];
        if ch.is_whitespace() {
            let start = i;
            while i < len && chars[i].is_whitespace() {
                i += 1;
            }
            push_span(&mut spans, start, i, TokenKind::Plain);
        } else if ch == '/' && i + 1 < len && chars[i + 1] == '/' {
            push_span(&mut spans, i, len, TokenKind::Comment);
            break;
        } else if ch == '/' && i + 1 < len && chars[i + 1] == '*' {
            let start = i;
            i += 2;
            while i + 1 < len && !(chars[i] == '*' && chars[i + 1] == '/') {
                i += 1;
            }
            i = if i + 1 < len { i + 2 } else { len };
            push_span(&mut spans, start, i, TokenKind::Comment);
        } else if ch == '"' {
            let start = i;
            i = scan_quoted(chars, i, '"');
            push_span(&mut spans, start, i, TokenKind::StringLit);
        } else if !is_rust && ch == '@' && i + 1 < len && chars[i + 1] == '"' {
            let start = i;
            i += 2;
            while i < len {
                if chars[i] == '"' {
                    i += 1;
                    if i < len && chars[i] == '"' {
                        i += 1;
                        continue;
                    }
                    break;
                }
                i += 1;
            }
            push_span(&mut spans, start, i, TokenKind::StringLit);
        } else if is_rust && ch == 'r' && is_rust_raw_string_start(chars, i) {
            let start = i;
            i = scan_rust_raw_string(chars, i);
            push_span(&mut spans, start, i, TokenKind::StringLit);
        } else if ch == '\'' && is_char_literal_start(chars, i, is_rust) {
            let start = i;
            i = scan_quoted(chars, i, '\'');
            push_span(&mut spans, start, i, TokenKind::StringLit);
        } else if ch.is_ascii_digit() {
            let start = i;
            i = scan_code_number(chars, i);
            push_span(&mut spans, start, i, TokenKind::NumberLit);
        } else if ch.is_ascii_alphabetic() || ch == '_' {
            let start = i;
            while i < len && (chars[i].is_ascii_alphanumeric() || chars[i] == '_') {
                i += 1;
            }
            let word: String = chars[start..i].iter().collect();
            let kind = classify_identifier(&word, is_rust);
            push_span(&mut spans, start, i, kind);
        } else if is_operator_char(ch) {
            let start = i;
            i += 1;
            // Group common 2-char operators cleanly (`==`, `!=`, `<=`, `>=`, `->`, `=>`, `::`, `&&`, `||`).
            if i < len && is_two_char_operator(ch, chars[i]) {
                i += 1;
            }
            push_span(&mut spans, start, i, TokenKind::Operator);
        } else if is_punctuation_char(ch) {
            push_span(&mut spans, i, i + 1, TokenKind::Punctuation);
            i += 1;
        } else {
            push_span(&mut spans, i, i + 1, TokenKind::Plain);
            i += 1;
        }
    }
    spans
}

fn scan_quoted(chars: &[char], mut i: usize, quote: char) -> usize {
    let len = chars.len();
    i += 1; // opening quote
    while i < len {
        if chars[i] == '\\' && i + 1 < len {
            i += 2;
            continue;
        }
        if chars[i] == quote {
            i += 1;
            break;
        }
        i += 1;
    }
    i
}

fn is_rust_raw_string_start(chars: &[char], i: usize) -> bool {
    let mut j = i + 1;
    while j < chars.len() && chars[j] == '#' {
        j += 1;
    }
    j < chars.len() && chars[j] == '"'
}

fn scan_rust_raw_string(chars: &[char], i: usize) -> usize {
    let len = chars.len();
    let mut hashes = 0_usize;
    let mut j = i + 1;
    while j < len && chars[j] == '#' {
        hashes += 1;
        j += 1;
    }
    if j < len && chars[j] == '"' {
        j += 1;
    }
    while j < len {
        if chars[j] == '"' {
            let mut k = j + 1;
            let mut matched = 0;
            while matched < hashes && k < len && chars[k] == '#' {
                matched += 1;
                k += 1;
            }
            if matched == hashes {
                return k;
            }
        }
        j += 1;
    }
    len
}

fn is_char_literal_start(chars: &[char], i: usize, is_rust: bool) -> bool {
    let len = chars.len();
    if i + 2 >= len {
        return false;
    }
    if !is_rust {
        return true;
    }
    // In Rust, distinguish `'a'` / `'\n'` from lifetime `'a`.
    if chars[i + 1] == '\\' {
        true
    } else {
        i + 2 < len && chars[i + 2] == '\''
    }
}

fn scan_code_number(chars: &[char], mut i: usize) -> usize {
    let len = chars.len();
    if chars[i] == '0' && i + 1 < len && matches!(chars[i + 1], 'x' | 'X' | 'b' | 'B' | 'o' | 'O') {
        i += 2;
        while i < len && (chars[i].is_ascii_hexdigit() || chars[i] == '_') {
            i += 1;
        }
        return i;
    }
    while i < len && (chars[i].is_ascii_digit() || chars[i] == '_') {
        i += 1;
    }
    if i + 1 < len && chars[i] == '.' && chars[i + 1].is_ascii_digit() {
        i += 1;
        while i < len && (chars[i].is_ascii_digit() || chars[i] == '_') {
            i += 1;
        }
    }
    while i < len && (chars[i].is_ascii_alphanumeric() || chars[i] == '_') {
        i += 1;
    }
    i
}

fn classify_identifier(word: &str, is_rust: bool) -> TokenKind {
    if is_rust {
        if is_rust_keyword(word) {
            TokenKind::Keyword
        } else if is_rust_primitive_type(word) || is_pascal_case_type(word) {
            TokenKind::TypeName
        } else {
            TokenKind::Plain
        }
    } else if is_csharp_keyword(word) {
        TokenKind::Keyword
    } else if is_csharp_primitive_type(word) || is_pascal_case_type(word) {
        TokenKind::TypeName
    } else {
        TokenKind::Plain
    }
}

fn is_rust_keyword(word: &str) -> bool {
    matches!(
        word,
        "as" | "async"
            | "await"
            | "break"
            | "const"
            | "continue"
            | "crate"
            | "dyn"
            | "else"
            | "enum"
            | "extern"
            | "false"
            | "fn"
            | "for"
            | "if"
            | "impl"
            | "in"
            | "let"
            | "loop"
            | "match"
            | "mod"
            | "move"
            | "mut"
            | "pub"
            | "ref"
            | "return"
            | "self"
            | "static"
            | "struct"
            | "super"
            | "trait"
            | "true"
            | "type"
            | "unsafe"
            | "use"
            | "where"
            | "while"
    )
}

fn is_rust_primitive_type(word: &str) -> bool {
    matches!(
        word,
        "bool"
            | "char"
            | "str"
            | "u8"
            | "u16"
            | "u32"
            | "u64"
            | "u128"
            | "usize"
            | "i8"
            | "i16"
            | "i32"
            | "i64"
            | "i128"
            | "isize"
            | "f32"
            | "f64"
            | "Self"
    )
}

fn is_csharp_keyword(word: &str) -> bool {
    matches!(
        word,
        "abstract"
            | "as"
            | "async"
            | "await"
            | "base"
            | "break"
            | "case"
            | "catch"
            | "class"
            | "const"
            | "continue"
            | "default"
            | "do"
            | "else"
            | "enum"
            | "false"
            | "finally"
            | "for"
            | "foreach"
            | "get"
            | "if"
            | "in"
            | "init"
            | "interface"
            | "internal"
            | "is"
            | "namespace"
            | "new"
            | "null"
            | "out"
            | "override"
            | "partial"
            | "private"
            | "protected"
            | "public"
            | "readonly"
            | "record"
            | "ref"
            | "return"
            | "sealed"
            | "set"
            | "static"
            | "struct"
            | "switch"
            | "this"
            | "throw"
            | "true"
            | "try"
            | "using"
            | "var"
            | "virtual"
            | "void"
            | "where"
            | "while"
    )
}

fn is_csharp_primitive_type(word: &str) -> bool {
    matches!(
        word,
        "bool"
            | "byte"
            | "sbyte"
            | "char"
            | "decimal"
            | "double"
            | "float"
            | "int"
            | "uint"
            | "nint"
            | "nuint"
            | "long"
            | "ulong"
            | "short"
            | "ushort"
            | "string"
            | "object"
            | "dynamic"
    )
}

fn is_pascal_case_type(word: &str) -> bool {
    let mut chars = word.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    first.is_ascii_uppercase() && chars.any(|c| c.is_ascii_lowercase())
}

const fn is_operator_char(ch: char) -> bool {
    matches!(
        ch,
        '+' | '-' | '*' | '/' | '%' | '=' | '!' | '<' | '>' | '&' | '|' | '^' | '~' | '?'
    )
}

const fn is_two_char_operator(a: char, b: char) -> bool {
    matches!(
        (a, b),
        ('=' | '!' | '<' | '>' | '+' | '-' | '*' | '/', '=')
            | ('-' | '=' | '>', '>')
            | ('&', '&')
            | ('|', '|')
            | ('<', '<')
    )
}

const fn is_punctuation_char(ch: char) -> bool {
    matches!(
        ch,
        '(' | ')' | '[' | ']' | '{' | '}' | ',' | ';' | '.' | ':' | '#' | '@'
    )
}

/// Zero-based `(line, col)` text position in character columns.
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
pub struct TextPosition {
    /// Zero-based line index.
    pub line: usize,
    /// Zero-based character column within `line`.
    pub col: usize,
}

impl TextPosition {
    /// Creates a [`TextPosition`] at `(line, col)`.
    pub const fn new(line: usize, col: usize) -> Self {
        Self { line, col }
    }
}

/// Selection geometry mode supported by [`CodeEditorState`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SelectionMode {
    /// Standard contiguous stream selection between `anchor` and `active`.
    #[default]
    Stream,
    /// Columnar/rectangular block selection spanning `min(col)..max(col)` on every line in
    /// `min(line)..=max(line)`.
    Rectangular,
}

/// Active text selection inside [`CodeEditorState`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct TextSelection {
    /// Stationary anchor position where selection started.
    pub anchor: TextPosition,
    /// Movable active (cursor) end of selection.
    pub active: TextPosition,
    /// Stream vs rectangular block selection mode.
    pub mode: SelectionMode,
}

impl TextSelection {
    /// Creates a new stream selection from `anchor` to `active`.
    pub const fn stream(anchor: TextPosition, active: TextPosition) -> Self {
        Self {
            anchor,
            active,
            mode: SelectionMode::Stream,
        }
    }

    /// Creates a new rectangular column selection from `anchor` to `active`.
    pub const fn rectangular(anchor: TextPosition, active: TextPosition) -> Self {
        Self {
            anchor,
            active,
            mode: SelectionMode::Rectangular,
        }
    }

    /// Returns `true` when the selection has zero extent.
    pub const fn is_empty(&self) -> bool {
        match self.mode {
            SelectionMode::Stream => {
                self.anchor.line == self.active.line && self.anchor.col == self.active.col
            }
            SelectionMode::Rectangular => self.anchor.col == self.active.col,
        }
    }

    /// Returns `(start, end)` ordered so that `start <= end`.
    pub fn ordered(&self) -> (TextPosition, TextPosition) {
        if self.anchor <= self.active {
            (self.anchor, self.active)
        } else {
            (self.active, self.anchor)
        }
    }

    /// Computes the selected character-column range `(start_col, end_col)` on `line` (clamped
    /// to `line_char_len`), or `None` if `line` is outside the selection.
    pub fn line_col_range(&self, line: usize, line_char_len: usize) -> Option<(usize, usize)> {
        if self.is_empty() {
            return None;
        }
        match self.mode {
            SelectionMode::Stream => {
                let (start, end) = self.ordered();
                if line < start.line || line > end.line {
                    return None;
                }
                let start_col = if line == start.line {
                    start.col.min(line_char_len)
                } else {
                    0
                };
                let end_col = if line == end.line {
                    end.col.min(line_char_len)
                } else {
                    line_char_len
                };
                if start_col < end_col || (start.line != end.line && line < end.line) {
                    Some((start_col, end_col))
                } else {
                    None
                }
            }
            SelectionMode::Rectangular => {
                let min_line = self.anchor.line.min(self.active.line);
                let max_line = self.anchor.line.max(self.active.line);
                if line < min_line || line > max_line {
                    return None;
                }
                let min_col = self.anchor.col.min(self.active.col).min(line_char_len);
                let max_col = self.anchor.col.max(self.active.col).min(line_char_len);
                (min_col < max_col).then_some((min_col, max_col))
            }
        }
    }
}

/// Matched delimiter pair returned by [`CodeEditorState::matching_bracket`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct BracketMatch {
    /// Position of the opening delimiter (`(`, `[`, or `{`).
    pub open: TextPosition,
    /// Position of the matching closing delimiter (`)`, `]`, or `}`).
    pub close: TextPosition,
    /// Opening delimiter character.
    pub open_char: char,
    /// Closing delimiter character.
    pub close_char: char,
}

/// Search options for [`CodeEditorState::find_all`] and [`CodeEditorState::replace_all`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct FindOptions {
    /// When `true`, matching respects ASCII/Unicode letter case.
    pub case_sensitive: bool,
    /// When `true`, matches must start and end on word boundaries.
    pub whole_word: bool,
}

impl FindOptions {
    /// Creates [`FindOptions`] with explicit `case_sensitive` and `whole_word` flags.
    pub const fn new(case_sensitive: bool, whole_word: bool) -> Self {
        Self {
            case_sensitive,
            whole_word,
        }
    }
}

/// A single match returned by [`CodeEditorState::find_all`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct FindMatch {
    /// Zero-based line index containing the match.
    pub line: usize,
    /// Inclusive 0-based start character column.
    pub start_col: usize,
    /// Exclusive 0-based end character column.
    pub end_col: usize,
}

/// UI Automation metadata snapshot for [`CodeEditorState`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CodeEditorUiaMetadata {
    /// Semantic role ([`AccessibleRole::CodeEditor`]).
    pub role: AccessibleRole,
    /// Accessible editor title/label.
    pub name: String,
    /// Active syntax language display name.
    pub language: String,
    /// Total number of logical lines in the buffer.
    pub line_count: usize,
    /// 1-based cursor line number for screen-reader status.
    pub cursor_line_1based: usize,
    /// 1-based cursor column number for screen-reader status.
    pub cursor_col_1based: usize,
    /// Summary value exposed to UIA clients.
    pub value_summary: String,
}

/// Internal mutable document buffer operated on by [`UndoStack`] commands.
#[derive(Debug, Clone, PartialEq, Eq)]
struct CodeBufferState {
    lines: Vec<String>,
    cursor: TextPosition,
    selection: Option<TextSelection>,
}

impl CodeBufferState {
    fn from_text(text: &str) -> Self {
        let mut lines: Vec<String> = text.split('\n').map(strip_cr).collect();
        if lines.is_empty() {
            lines.push(String::new());
        }
        Self {
            lines,
            cursor: TextPosition::new(0, 0),
            selection: None,
        }
    }

    fn clamp_pos(&self, pos: TextPosition) -> TextPosition {
        let line = pos.line.min(self.lines.len().saturating_sub(1));
        let col = pos.col.min(char_len(&self.lines[line]));
        TextPosition::new(line, col)
    }

    fn slice_range(&self, start: TextPosition, end: TextPosition) -> String {
        let s = self.clamp_pos(start);
        let e = self.clamp_pos(end);
        if s >= e {
            return String::new();
        }
        if s.line == e.line {
            let line = &self.lines[s.line];
            let sb = char_to_byte(line, s.col);
            let eb = char_to_byte(line, e.col);
            return line[sb..eb].to_owned();
        }
        let mut out = String::new();
        let first = &self.lines[s.line];
        out.push_str(&first[char_to_byte(first, s.col)..]);
        for line in &self.lines[(s.line + 1)..e.line] {
            out.push('\n');
            out.push_str(line);
        }
        out.push('\n');
        let last = &self.lines[e.line];
        out.push_str(&last[..char_to_byte(last, e.col)]);
        out
    }

    fn replace_range(
        &mut self,
        start: TextPosition,
        end: TextPosition,
        replacement: &str,
    ) -> TextPosition {
        let s = self.clamp_pos(start);
        let e = self.clamp_pos(end);

        let prefix = {
            let first = &self.lines[s.line];
            first[..char_to_byte(first, s.col)].to_owned()
        };
        let suffix = {
            let last = &self.lines[e.line];
            last[char_to_byte(last, e.col)..].to_owned()
        };

        let rep_lines: Vec<String> = replacement.split('\n').map(strip_cr).collect();
        let end_pos = if rep_lines.len() == 1 {
            let merged = format!("{prefix}{}{suffix}", rep_lines[0]);
            let new_col = char_len(&prefix) + char_len(&rep_lines[0]);
            self.lines.splice(s.line..=e.line, [merged]);
            TextPosition::new(s.line, new_col)
        } else {
            let mut new_block = Vec::with_capacity(rep_lines.len());
            new_block.push(format!("{prefix}{}", rep_lines[0]));
            for mid in &rep_lines[1..rep_lines.len() - 1] {
                new_block.push(mid.clone());
            }
            let last_rep = &rep_lines[rep_lines.len() - 1];
            let new_col = char_len(last_rep);
            let end_line = s.line + rep_lines.len() - 1;
            new_block.push(format!("{last_rep}{suffix}"));
            self.lines.splice(s.line..=e.line, new_block);
            TextPosition::new(end_line, new_col)
        };

        if self.lines.is_empty() {
            self.lines.push(String::new());
        }
        end_pos
    }
}

#[derive(Debug)]
struct SpanEditAction {
    label: String,
    start: TextPosition,
    old_end: TextPosition,
    new_end: TextPosition,
    old_text: String,
    new_text: String,
    cursor_before: TextPosition,
    selection_before: Option<TextSelection>,
    cursor_after: TextPosition,
    selection_after: Option<TextSelection>,
}

impl UndoAction<CodeBufferState> for SpanEditAction {
    fn label(&self) -> &str {
        &self.label
    }

    fn apply(&mut self, state: &mut CodeBufferState) {
        let actual_end = state.replace_range(self.start, self.old_end, &self.new_text);
        self.new_end = actual_end;
        state.cursor = state.clamp_pos(self.cursor_after);
        state.selection = self.selection_after;
    }

    fn revert(&mut self, state: &mut CodeBufferState) {
        let _ = state.replace_range(self.start, self.new_end, &self.old_text);
        state.cursor = state.clamp_pos(self.cursor_before);
        state.selection = self.selection_before;
    }
}

#[derive(Debug)]
struct ReplaceLinesAction {
    label: String,
    changes: Vec<(usize, String, String)>,
    cursor_before: TextPosition,
    selection_before: Option<TextSelection>,
    cursor_after: TextPosition,
}

impl UndoAction<CodeBufferState> for ReplaceLinesAction {
    fn label(&self) -> &str {
        &self.label
    }

    fn apply(&mut self, state: &mut CodeBufferState) {
        for (line_idx, _, new_line) in &self.changes {
            if let Some(slot) = state.lines.get_mut(*line_idx) {
                slot.clone_from(new_line);
            }
        }
        state.cursor = state.clamp_pos(self.cursor_after);
        state.selection = None;
    }

    fn revert(&mut self, state: &mut CodeBufferState) {
        for (line_idx, old_line, _) in self.changes.iter().rev() {
            if let Some(slot) = state.lines.get_mut(*line_idx) {
                slot.clone_from(old_line);
            }
        }
        state.cursor = state.clamp_pos(self.cursor_before);
        state.selection = self.selection_before;
    }
}

/// Pure-safe `O(visible)` virtualized syntax-highlighted multi-line code editor controller
/// backed by `forge-ui-core`'s [`UndoStack`].
///
/// # Examples
///
/// ```
/// use forge_ui_fluent::{CodeEditorState, FindOptions, SyntaxLanguage};
///
/// let mut editor = CodeEditorState::new("Code Editor", SyntaxLanguage::Rust, "fn main() {\n    let x = 1;\n}");
/// assert_eq!(editor.line_count(), 3);
/// assert_eq!(editor.find_all("let", FindOptions::new(true, true)).len(), 1);
/// assert_eq!(editor.replace_all("x", "count", FindOptions::new(true, true)), 1);
/// assert!(editor.line(1).unwrap().contains("count"));
/// assert!(editor.undo());
/// assert!(editor.line(1).unwrap().contains("let x = 1;"));
/// ```
#[derive(Debug)]
pub struct CodeEditorState {
    /// Accessible title / filename displayed in UIA and status metadata.
    pub title: String,
    /// Active syntax highlighting language.
    pub language: SyntaxLanguage,
    /// Whether the editor accepts keyboard editing.
    pub enabled: bool,
    /// Fixed row height in DIPs used for `O(1)` virtualized viewport slicing.
    pub line_height_px: f32,
    /// Visible viewport height in DIPs.
    pub viewport_height_px: f32,
    /// Vertical scroll offset in DIPs.
    pub scroll_top_px: f32,
    /// Current search pattern highlighted in the editor UI.
    pub find_query: String,
    /// Active search options for Find/Replace.
    pub find_options: FindOptions,
    /// Number of spaces inserted when pressing `Tab`.
    pub tab_size: usize,
    doc: CodeBufferState,
    history: UndoStack<CodeBufferState>,
}

impl Clone for CodeEditorState {
    fn clone(&self) -> Self {
        Self {
            title: self.title.clone(),
            language: self.language,
            enabled: self.enabled,
            line_height_px: self.line_height_px,
            viewport_height_px: self.viewport_height_px,
            scroll_top_px: self.scroll_top_px,
            find_query: self.find_query.clone(),
            find_options: self.find_options,
            tab_size: self.tab_size,
            doc: self.doc.clone(),
            // History commands are non-Clone trait objects; clones preserve full visual/doc snapshot
            // cleanly for declarative Widget rendering!
            history: UndoStack::with_max_history(self.history.max_history()),
        }
    }
}

impl PartialEq for CodeEditorState {
    fn eq(&self, other: &Self) -> bool {
        self.title == other.title
            && self.language == other.language
            && self.enabled == other.enabled
            && self.line_height_px.to_bits() == other.line_height_px.to_bits()
            && self.viewport_height_px.to_bits() == other.viewport_height_px.to_bits()
            && self.scroll_top_px.to_bits() == other.scroll_top_px.to_bits()
            && self.find_query == other.find_query
            && self.find_options == other.find_options
            && self.tab_size == other.tab_size
            && self.doc == other.doc
    }
}

impl CodeEditorState {
    /// Creates a [`CodeEditorState`] initialized with `title`, `language`, and `content`.
    pub fn new(title: impl Into<String>, language: SyntaxLanguage, content: &str) -> Self {
        Self {
            title: title.into(),
            language,
            enabled: true,
            line_height_px: DEFAULT_CODE_LINE_HEIGHT_PX,
            viewport_height_px: DEFAULT_CODE_VIEWPORT_HEIGHT_PX,
            scroll_top_px: 0.0,
            find_query: String::new(),
            find_options: FindOptions::default(),
            tab_size: 4,
            doc: CodeBufferState::from_text(content),
            history: UndoStack::new(),
        }
    }

    /// Creates a [`CodeEditorState`] directly from pre-built `lines` (efficient for 20,000+ line
    /// synthetic or streamed documents).
    pub fn from_lines(
        title: impl Into<String>,
        language: SyntaxLanguage,
        mut lines: Vec<String>,
    ) -> Self {
        if lines.is_empty() {
            lines.push(String::new());
        }
        Self {
            title: title.into(),
            language,
            enabled: true,
            line_height_px: DEFAULT_CODE_LINE_HEIGHT_PX,
            viewport_height_px: DEFAULT_CODE_VIEWPORT_HEIGHT_PX,
            scroll_top_px: 0.0,
            find_query: String::new(),
            find_options: FindOptions::default(),
            tab_size: 4,
            doc: CodeBufferState {
                lines,
                cursor: TextPosition::new(0, 0),
                selection: None,
            },
            history: UndoStack::new(),
        }
    }

    /// Sets the syntax highlighting language.
    pub fn set_language(&mut self, language: SyntaxLanguage) {
        self.language = language;
    }

    /// Replaces the entire buffer content and clears undo/redo history.
    pub fn set_text(&mut self, content: &str) {
        self.doc = CodeBufferState::from_text(content);
        self.scroll_top_px = 0.0;
        self.history.clear();
    }

    /// Returns the full document text joined with `'\n'`.
    pub fn text(&self) -> String {
        self.doc.lines.join("\n")
    }

    /// Returns the total number of lines in the buffer (`>= 1`).
    pub fn line_count(&self) -> usize {
        self.doc.lines.len()
    }

    /// Returns the line slice at 0-based `index`, if in bounds.
    pub fn line(&self, index: usize) -> Option<&str> {
        self.doc.lines.get(index).map(String::as_str)
    }

    /// Returns all lines as a slice.
    pub fn lines(&self) -> &[String] {
        &self.doc.lines
    }

    /// Returns the current cursor [`TextPosition`].
    pub const fn cursor(&self) -> TextPosition {
        self.doc.cursor
    }

    /// Moves the cursor to `pos` (clamped cleanly to valid line and column bounds) and clears
    /// any active selection.
    pub fn set_cursor(&mut self, pos: TextPosition) {
        self.doc.cursor = self.doc.clamp_pos(pos);
        self.doc.selection = None;
    }

    /// Returns the active [`TextSelection`], if any.
    pub const fn selection(&self) -> Option<TextSelection> {
        self.doc.selection
    }

    /// Sets an explicit stream or rectangular [`TextSelection`], updating cursor to `active`.
    pub fn set_selection(&mut self, selection: TextSelection) {
        let anchor = self.doc.clamp_pos(selection.anchor);
        let active = self.doc.clamp_pos(selection.active);
        let clamped = TextSelection {
            anchor,
            active,
            mode: selection.mode,
        };
        self.doc.cursor = active;
        self.doc.selection = (!clamped.is_empty()).then_some(clamped);
    }

    /// Selects the entire document in [`SelectionMode::Stream`].
    pub fn select_all(&mut self) {
        let last_line = self.doc.lines.len().saturating_sub(1);
        let last_col = char_len(&self.doc.lines[last_line]);
        self.set_selection(TextSelection::stream(
            TextPosition::new(0, 0),
            TextPosition::new(last_line, last_col),
        ));
    }

    /// Returns the currently selected text (supporting both `Stream` and `Rectangular` modes).
    pub fn selected_text(&self) -> String {
        let Some(sel) = self.doc.selection else {
            return String::new();
        };
        if sel.is_empty() {
            return String::new();
        }
        match sel.mode {
            SelectionMode::Stream => {
                let (start, end) = sel.ordered();
                self.doc.slice_range(start, end)
            }
            SelectionMode::Rectangular => {
                let min_line = sel.anchor.line.min(sel.active.line);
                let max_line = sel
                    .anchor
                    .line
                    .max(sel.active.line)
                    .min(self.doc.lines.len().saturating_sub(1));
                let mut rows = Vec::with_capacity(max_line - min_line + 1);
                for (line_idx, line) in self
                    .doc
                    .lines
                    .iter()
                    .enumerate()
                    .take(max_line + 1)
                    .skip(min_line)
                {
                    let len = char_len(line);
                    if let Some((sc, ec)) = sel.line_col_range(line_idx, len) {
                        let sb = char_to_byte(line, sc);
                        let eb = char_to_byte(line, ec);
                        rows.push(line[sb..eb].to_owned());
                    } else {
                        rows.push(String::new());
                    }
                }
                rows.join("\n")
            }
        }
    }

    /// Inserts `text` at the cursor (replacing any active stream or rectangular selection) as
    /// a single undoable [`UndoStack`] command.
    pub fn insert_text(&mut self, text: &str) {
        if !self.enabled || text.is_empty() {
            return;
        }
        if let Some(sel) = self.doc.selection
            && sel.mode == SelectionMode::Rectangular
            && !sel.is_empty()
        {
            self.replace_rectangular_selection(sel, text);
            return;
        }

        let (start, end) = self.active_stream_span();
        self.execute_span_edit("Insert text", start, end, text);
        self.ensure_cursor_visible();
    }

    /// Inserts a newline at the cursor while preserving leading indentation from the current
    /// line up to the cursor column.
    pub fn newline(&mut self) {
        if !self.enabled {
            return;
        }
        let (start, end) = self.active_stream_span();
        let indent = leading_indent_up_to(&self.doc.lines[start.line], start.col);
        let payload = format!("\n{indent}");
        self.execute_span_edit("Newline", start, end, &payload);
        self.ensure_cursor_visible();
    }

    /// Deletes the active selection or the single character immediately before the cursor
    /// (joining with the previous line when at column 0).
    pub fn delete_backward(&mut self) -> bool {
        if !self.enabled {
            return false;
        }
        if let Some(sel) = self.doc.selection
            && !sel.is_empty()
        {
            if sel.mode == SelectionMode::Rectangular {
                self.replace_rectangular_selection(sel, "");
                return true;
            }
            let (start, end) = sel.ordered();
            self.execute_span_edit("Delete selection", start, end, "");
            self.ensure_cursor_visible();
            return true;
        }

        let end = self.doc.cursor;
        let start = if end.col > 0 {
            TextPosition::new(end.line, end.col - 1)
        } else if end.line > 0 {
            let prev_len = char_len(&self.doc.lines[end.line - 1]);
            TextPosition::new(end.line - 1, prev_len)
        } else {
            return false;
        };
        self.execute_span_edit("Delete backward", start, end, "");
        self.ensure_cursor_visible();
        true
    }

    /// Deletes the active selection or the single character immediately after the cursor
    /// (joining with the next line when at end-of-line).
    pub fn delete_forward(&mut self) -> bool {
        if !self.enabled {
            return false;
        }
        if let Some(sel) = self.doc.selection
            && !sel.is_empty()
        {
            if sel.mode == SelectionMode::Rectangular {
                self.replace_rectangular_selection(sel, "");
                return true;
            }
            let (start, end) = sel.ordered();
            self.execute_span_edit("Delete selection", start, end, "");
            self.ensure_cursor_visible();
            return true;
        }

        let start = self.doc.cursor;
        let cur_len = char_len(&self.doc.lines[start.line]);
        let end = if start.col < cur_len {
            TextPosition::new(start.line, start.col + 1)
        } else if start.line + 1 < self.doc.lines.len() {
            TextPosition::new(start.line + 1, 0)
        } else {
            return false;
        };
        self.execute_span_edit("Delete forward", start, end, "");
        self.ensure_cursor_visible();
        true
    }

    /// Moves the cursor left by one character (wrapping to the end of the previous line).
    pub fn move_left(&mut self, extend_selection: bool, rectangular: bool) {
        let cur = self.doc.cursor;
        let next = if cur.col > 0 {
            TextPosition::new(cur.line, cur.col - 1)
        } else if cur.line > 0 {
            let prev_len = char_len(&self.doc.lines[cur.line - 1]);
            TextPosition::new(cur.line - 1, prev_len)
        } else {
            cur
        };
        self.apply_cursor_move(next, extend_selection, rectangular);
    }

    /// Moves the cursor right by one character (wrapping to column 0 of the next line).
    pub fn move_right(&mut self, extend_selection: bool, rectangular: bool) {
        let cur = self.doc.cursor;
        let cur_len = char_len(&self.doc.lines[cur.line]);
        let next = if cur.col < cur_len {
            TextPosition::new(cur.line, cur.col + 1)
        } else if cur.line + 1 < self.doc.lines.len() {
            TextPosition::new(cur.line + 1, 0)
        } else {
            cur
        };
        self.apply_cursor_move(next, extend_selection, rectangular);
    }

    /// Moves the cursor up by one line, clamping the column to the target line length.
    pub fn move_up(&mut self, extend_selection: bool, rectangular: bool) {
        let cur = self.doc.cursor;
        let next = if cur.line > 0 {
            let target_line = cur.line - 1;
            let target_col = cur.col.min(char_len(&self.doc.lines[target_line]));
            TextPosition::new(target_line, target_col)
        } else {
            TextPosition::new(0, 0)
        };
        self.apply_cursor_move(next, extend_selection, rectangular);
    }

    /// Moves the cursor down by one line, clamping the column to the target line length.
    pub fn move_down(&mut self, extend_selection: bool, rectangular: bool) {
        let cur = self.doc.cursor;
        let last = self.doc.lines.len().saturating_sub(1);
        let next = if cur.line < last {
            let target_line = cur.line + 1;
            let target_col = cur.col.min(char_len(&self.doc.lines[target_line]));
            TextPosition::new(target_line, target_col)
        } else {
            TextPosition::new(last, char_len(&self.doc.lines[last]))
        };
        self.apply_cursor_move(next, extend_selection, rectangular);
    }

    /// Moves the cursor to column `0` of the current line (`Home`).
    pub fn move_home(&mut self, extend_selection: bool, rectangular: bool) {
        let next = TextPosition::new(self.doc.cursor.line, 0);
        self.apply_cursor_move(next, extend_selection, rectangular);
    }

    /// Moves the cursor to the end of the current line (`End`).
    pub fn move_end(&mut self, extend_selection: bool, rectangular: bool) {
        let line = self.doc.cursor.line;
        let next = TextPosition::new(line, char_len(&self.doc.lines[line]));
        self.apply_cursor_move(next, extend_selection, rectangular);
    }

    /// Returns `true` when an undo step is available.
    pub fn can_undo(&self) -> bool {
        self.history.can_undo()
    }

    /// Returns `true` when a redo step is available.
    pub fn can_redo(&self) -> bool {
        self.history.can_redo()
    }

    /// Returns the number of committed undo entries in the [`UndoStack`].
    pub fn undo_len(&self) -> usize {
        self.history.undo_len()
    }

    /// Returns the number of committed redo entries in the [`UndoStack`].
    pub fn redo_len(&self) -> usize {
        self.history.redo_len()
    }

    /// Reverts the most recent edit via `forge-ui-core`'s [`UndoStack`].
    pub fn undo(&mut self) -> bool {
        let undone = self.history.undo(&mut self.doc).is_some();
        if undone {
            self.ensure_cursor_visible();
        }
        undone
    }

    /// Re-applies the most recently undone edit via `forge-ui-core`'s [`UndoStack`].
    pub fn redo(&mut self) -> bool {
        let redone = self.history.redo(&mut self.doc).is_some();
        if redone {
            self.ensure_cursor_visible();
        }
        redone
    }

    /// Finds the matching delimiter (`()`, `[]`, or `{}`) for the bracket at or immediately
    /// before the cursor, respecting nesting depth cleanly.
    pub fn matching_bracket(&self) -> Option<BracketMatch> {
        let cursor = self.doc.cursor;
        let line = self.doc.lines.get(cursor.line)?;
        let chars: Vec<char> = line.chars().collect();

        // Check character at cursor first, then character immediately before cursor.
        let candidates = [
            (cursor.col < chars.len()).then(|| (cursor.col, chars[cursor.col])),
            cursor
                .col
                .checked_sub(1)
                .and_then(|c| chars.get(c).copied().map(|ch| (c, ch))),
        ];

        for candidate in candidates.into_iter().flatten() {
            let (col, ch) = candidate;
            let pos = TextPosition::new(cursor.line, col);
            if let Some(close_ch) = closing_for(ch) {
                if let Some(close_pos) = self.scan_bracket_forward(pos, ch, close_ch) {
                    return Some(BracketMatch {
                        open: pos,
                        close: close_pos,
                        open_char: ch,
                        close_char: close_ch,
                    });
                }
            } else if let Some(open_ch) = opening_for(ch)
                && let Some(open_pos) = self.scan_bracket_backward(pos, open_ch, ch)
            {
                return Some(BracketMatch {
                    open: open_pos,
                    close: pos,
                    open_char: open_ch,
                    close_char: ch,
                });
            }
        }
        None
    }

    /// Finds all non-overlapping occurrences of `pattern` across the document respecting
    /// `options.case_sensitive` and `options.whole_word`.
    pub fn find_all(&self, pattern: &str, options: FindOptions) -> Vec<FindMatch> {
        if pattern.is_empty() {
            return Vec::new();
        }
        let needle_chars: Vec<char> = if options.case_sensitive {
            pattern.chars().collect()
        } else {
            pattern.chars().flat_map(char::to_lowercase).collect()
        };
        if needle_chars.is_empty() {
            return Vec::new();
        }

        let mut matches = Vec::new();
        for (line_idx, line) in self.doc.lines.iter().enumerate() {
            find_in_line(line_idx, line, &needle_chars, options, &mut matches);
        }
        matches
    }

    /// Replaces all matches of `pattern` with `replacement` (respecting `options`) in a single
    /// atomic undoable [`UndoStack`] step, returning the number of replacements performed.
    pub fn replace_all(&mut self, pattern: &str, replacement: &str, options: FindOptions) -> usize {
        if !self.enabled || pattern.is_empty() {
            return 0;
        }
        let matches = self.find_all(pattern, options);
        if matches.is_empty() {
            return 0;
        }
        let count = matches.len();
        let mut by_line: Vec<(usize, Vec<(usize, usize)>)> = Vec::new();
        for m in matches {
            if let Some(last) = by_line.last_mut()
                && last.0 == m.line
            {
                last.1.push((m.start_col, m.end_col));
            } else {
                by_line.push((m.line, vec![(m.start_col, m.end_col)]));
            }
        }

        let mut changes = Vec::with_capacity(by_line.len());
        let mut last_line_touched = self.doc.cursor.line;
        for (line_idx, ranges) in by_line {
            let old_line = self.doc.lines[line_idx].clone();
            let mut new_line = String::with_capacity(old_line.len());
            let mut prev_col = 0_usize;
            for (sc, ec) in ranges {
                let prev_b = char_to_byte(&old_line, prev_col);
                let sb = char_to_byte(&old_line, sc);
                new_line.push_str(&old_line[prev_b..sb]);
                new_line.push_str(replacement);
                prev_col = ec;
            }
            let tail_b = char_to_byte(&old_line, prev_col);
            new_line.push_str(&old_line[tail_b..]);
            last_line_touched = line_idx;
            changes.push((line_idx, old_line, new_line));
        }

        let cursor_before = self.doc.cursor;
        let selection_before = self.doc.selection;
        let action = ReplaceLinesAction {
            label: format!("Replace all ({count})"),
            changes,
            cursor_before,
            selection_before,
            cursor_after: TextPosition::new(last_line_touched, 0),
        };
        self.history.execute(action, &mut self.doc);
        count
    }

    /// Computes the `O(1)` virtualized visible line index range `start..end` for the given
    /// `scroll_top_px`, `viewport_height_px`, and `line_height_px`.
    ///
    /// Strictly NaN-safe and clamped to `0..self.line_count()`.
    pub fn visible_lines(
        &self,
        scroll_top_px: f32,
        viewport_height_px: f32,
        line_height_px: f32,
    ) -> Range<usize> {
        let total = self.doc.lines.len();
        if total == 0
            || !viewport_height_px.is_finite()
            || viewport_height_px <= 0.0
            || !line_height_px.is_finite()
            || line_height_px <= 0.0
        {
            return 0..0;
        }
        let safe_scroll = if scroll_top_px.is_finite() && scroll_top_px > 0.0 {
            scroll_top_px
        } else {
            0.0
        };
        #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
        let start = ((safe_scroll / line_height_px).floor() as usize).min(total);
        #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
        let visible_count =
            ((viewport_height_px / line_height_px).ceil() as usize).saturating_add(1);
        let end = start.saturating_add(visible_count).min(total);
        start..end
    }

    /// Tokenizes **strictly** the visible lines within `visible_lines(...)`, guaranteeing
    /// `O(visible)` work even on 20,000+ line files.
    pub fn tokenize_visible_lines(
        &self,
        scroll_top_px: f32,
        viewport_height_px: f32,
        line_height_px: f32,
    ) -> Vec<(usize, Vec<SyntaxSpan>)> {
        let range = self.visible_lines(scroll_top_px, viewport_height_px, line_height_px);
        let mut out = Vec::with_capacity(range.len());
        for line_idx in range {
            let spans = tokenize_line(self.language, &self.doc.lines[line_idx]);
            out.push((line_idx, spans));
        }
        out
    }

    /// Returns the maximum valid vertical scroll offset in DIPs for the current viewport.
    pub fn max_scroll_top(&self) -> f32 {
        let lh = self.line_height_px.max(1.0);
        let vh = self.viewport_height_px.max(1.0);
        #[allow(clippy::cast_precision_loss)]
        let content_h = (self.doc.lines.len() as f32) * lh;
        (content_h - vh).max(0.0)
    }

    /// Advances `scroll_top_px` by `delta_y` DIPs (positive scrolls down) and returns the
    /// clamped scroll offset.
    pub fn scroll_by(&mut self, delta_y: f32) -> f32 {
        let delta = if delta_y.is_finite() { delta_y } else { 0.0 };
        let current = if self.scroll_top_px.is_finite() {
            self.scroll_top_px
        } else {
            0.0
        };
        self.scroll_top_px = (current + delta).clamp(0.0, self.max_scroll_top());
        self.scroll_top_px
    }

    /// Adjusts `scroll_top_px` minimally so that the cursor line stays inside the viewport.
    pub fn ensure_cursor_visible(&mut self) {
        let lh = self.line_height_px.max(1.0);
        let vh = self.viewport_height_px.max(lh);
        #[allow(clippy::cast_precision_loss)]
        let line_top = (self.doc.cursor.line as f32) * lh;
        let line_bottom = line_top + lh;
        let current = if self.scroll_top_px.is_finite() {
            self.scroll_top_px.max(0.0)
        } else {
            0.0
        };
        if line_top < current {
            self.scroll_top_px = line_top.clamp(0.0, self.max_scroll_top());
        } else if line_bottom > current + vh {
            self.scroll_top_px = (line_bottom - vh).clamp(0.0, self.max_scroll_top());
        }
    }

    /// Routes keyboard navigation, editing, clipboard, and `Ctrl+Z` / `Ctrl+Y` undo/redo events.
    #[allow(clippy::too_many_lines)]
    pub fn handle_key(&mut self, key: KeyEvent, clipboard: Option<&mut dyn Clipboard>) -> bool {
        if !self.enabled {
            return false;
        }
        match key {
            KeyEvent::Char(ch) if !ch.is_control() => {
                let mut buf = [0_u8; 4];
                self.insert_text(ch.encode_utf8(&mut buf));
                true
            }
            KeyEvent::Enter => {
                self.newline();
                true
            }
            KeyEvent::Tab => {
                let spaces = " ".repeat(self.tab_size.max(1));
                self.insert_text(&spaces);
                true
            }
            KeyEvent::Backspace => self.delete_backward(),
            KeyEvent::Delete => self.delete_forward(),
            KeyEvent::Left(mods) => {
                self.move_left(mods.shift, mods.alt);
                true
            }
            KeyEvent::Right(mods) => {
                self.move_right(mods.shift, mods.alt);
                true
            }
            KeyEvent::Up(mods) => {
                self.move_up(mods.shift, mods.alt);
                true
            }
            KeyEvent::Down(mods) => {
                self.move_down(mods.shift, mods.alt);
                true
            }
            KeyEvent::Home(mods) => {
                self.move_home(mods.shift, mods.alt);
                true
            }
            KeyEvent::End(mods) => {
                self.move_end(mods.shift, mods.alt);
                true
            }
            KeyEvent::PageDown(mods) => {
                #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
                let rows = ((self.viewport_height_px / self.line_height_px.max(1.0)).floor()
                    as usize)
                    .max(1);
                let target_line = (self.doc.cursor.line + rows).min(self.line_count() - 1);
                let target_col = self
                    .doc
                    .cursor
                    .col
                    .min(char_len(&self.doc.lines[target_line]));
                self.apply_cursor_move(
                    TextPosition::new(target_line, target_col),
                    mods.shift,
                    mods.alt,
                );
                true
            }
            KeyEvent::PageUp(mods) => {
                #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
                let rows = ((self.viewport_height_px / self.line_height_px.max(1.0)).floor()
                    as usize)
                    .max(1);
                let target_line = self.doc.cursor.line.saturating_sub(rows);
                let target_col = self
                    .doc
                    .cursor
                    .col
                    .min(char_len(&self.doc.lines[target_line]));
                self.apply_cursor_move(
                    TextPosition::new(target_line, target_col),
                    mods.shift,
                    mods.alt,
                );
                true
            }
            KeyEvent::SelectAll => {
                self.select_all();
                true
            }
            KeyEvent::Copy => {
                let text = self.selected_text();
                if !text.is_empty()
                    && let Some(cb) = clipboard
                {
                    let _ = cb.set_text(&text);
                    return true;
                }
                false
            }
            KeyEvent::Cut => {
                let text = self.selected_text();
                if text.is_empty() {
                    return false;
                }
                if let Some(cb) = clipboard {
                    let _ = cb.set_text(&text);
                }
                self.delete_backward()
            }
            KeyEvent::Paste => {
                if let Some(cb) = clipboard
                    && let Some(text) = cb.get_text()
                    && !text.is_empty()
                {
                    self.insert_text(&text);
                    return true;
                }
                false
            }
            KeyEvent::Shortcut(KeyChord {
                modifiers:
                    Modifiers {
                        ctrl: true,
                        shift: false,
                        alt: false,
                    },
                key: KeyCode::Char('z' | 'Z'),
            }) => self.undo(),
            KeyEvent::Shortcut(
                KeyChord {
                    modifiers:
                        Modifiers {
                            ctrl: true,
                            shift: false,
                            alt: false,
                        },
                    key: KeyCode::Char('y' | 'Y'),
                }
                | KeyChord {
                    modifiers:
                        Modifiers {
                            ctrl: true,
                            shift: true,
                            alt: false,
                        },
                    key: KeyCode::Char('z' | 'Z'),
                },
            ) => self.redo(),
            _ => false,
        }
    }

    /// Produces UI Automation accessibility metadata for this code editor.
    pub fn uia_metadata(&self) -> CodeEditorUiaMetadata {
        let cursor_line_1based = self.doc.cursor.line + 1;
        let cursor_col_1based = self.doc.cursor.col + 1;
        let language = self.language.display_name().to_owned();
        let line_count = self.doc.lines.len();
        let value_summary = format!(
            "{language} · Ln {cursor_line_1based}, Col {cursor_col_1based} · {line_count} lines"
        );
        CodeEditorUiaMetadata {
            role: AccessibleRole::CodeEditor,
            name: self.title.clone(),
            language,
            line_count,
            cursor_line_1based,
            cursor_col_1based,
            value_summary,
        }
    }

    fn active_stream_span(&self) -> (TextPosition, TextPosition) {
        if let Some(sel) = self.doc.selection
            && sel.mode == SelectionMode::Stream
            && !sel.is_empty()
        {
            sel.ordered()
        } else {
            (self.doc.cursor, self.doc.cursor)
        }
    }

    fn execute_span_edit(
        &mut self,
        label: &str,
        start: TextPosition,
        end: TextPosition,
        new_text: &str,
    ) {
        let old_text = self.doc.slice_range(start, end);
        let cursor_before = self.doc.cursor;
        let selection_before = self.doc.selection;
        let predicted_end = compute_end_pos(start, new_text);
        let action = SpanEditAction {
            label: label.to_owned(),
            start,
            old_end: end,
            new_end: predicted_end,
            old_text,
            new_text: new_text.to_owned(),
            cursor_before,
            selection_before,
            cursor_after: predicted_end,
            selection_after: None,
        };
        self.history.execute(action, &mut self.doc);
    }

    fn replace_rectangular_selection(&mut self, sel: TextSelection, replacement: &str) {
        let min_line = sel.anchor.line.min(sel.active.line);
        let max_line = sel
            .anchor
            .line
            .max(sel.active.line)
            .min(self.doc.lines.len().saturating_sub(1));
        let min_col = sel.anchor.col.min(sel.active.col);
        let max_col = sel.anchor.col.max(sel.active.col);
        let rep_single = replacement.replace(['\r', '\n'], "");

        let mut changes = Vec::with_capacity(max_line - min_line + 1);
        for (line_idx, old_line_ref) in self
            .doc
            .lines
            .iter()
            .enumerate()
            .take(max_line + 1)
            .skip(min_line)
        {
            let old_line = old_line_ref.clone();
            let len = char_len(&old_line);
            let sc = min_col.min(len);
            let ec = max_col.min(len);
            let sb = char_to_byte(&old_line, sc);
            let eb = char_to_byte(&old_line, ec);
            let mut new_line = String::with_capacity(old_line.len() + rep_single.len());
            new_line.push_str(&old_line[..sb]);
            new_line.push_str(&rep_single);
            new_line.push_str(&old_line[eb..]);
            changes.push((line_idx, old_line, new_line));
        }

        let cursor_after = TextPosition::new(max_line, min_col + char_len(&rep_single));
        let action = ReplaceLinesAction {
            label: String::from("Rectangular edit"),
            changes,
            cursor_before: self.doc.cursor,
            selection_before: self.doc.selection,
            cursor_after,
        };
        self.history.execute(action, &mut self.doc);
        self.ensure_cursor_visible();
    }

    fn apply_cursor_move(&mut self, next: TextPosition, extend_selection: bool, rectangular: bool) {
        let clamped = self.doc.clamp_pos(next);
        if extend_selection {
            let anchor = self.doc.selection.map_or(self.doc.cursor, |sel| sel.anchor);
            let mode = if rectangular {
                SelectionMode::Rectangular
            } else {
                SelectionMode::Stream
            };
            let sel = TextSelection {
                anchor,
                active: clamped,
                mode,
            };
            self.doc.selection = (!sel.is_empty()).then_some(sel);
        } else {
            self.doc.selection = None;
        }
        self.doc.cursor = clamped;
        self.ensure_cursor_visible();
    }

    fn scan_bracket_forward(
        &self,
        start: TextPosition,
        open_ch: char,
        close_ch: char,
    ) -> Option<TextPosition> {
        let max_line = (start.line + MAX_BRACKET_SCAN_LINES).min(self.doc.lines.len());
        let mut depth = 0_usize;
        for (line_idx, line) in self
            .doc
            .lines
            .iter()
            .enumerate()
            .take(max_line)
            .skip(start.line)
        {
            let start_col = if line_idx == start.line { start.col } else { 0 };
            for (col, ch) in line.chars().enumerate().skip(start_col) {
                if ch == open_ch {
                    depth += 1;
                } else if ch == close_ch {
                    depth = depth.saturating_sub(1);
                    if depth == 0 {
                        return Some(TextPosition::new(line_idx, col));
                    }
                }
            }
        }
        None
    }

    fn scan_bracket_backward(
        &self,
        start: TextPosition,
        open_ch: char,
        close_ch: char,
    ) -> Option<TextPosition> {
        let min_line = start.line.saturating_sub(MAX_BRACKET_SCAN_LINES);
        let mut depth = 0_usize;
        for line_idx in (min_line..=start.line).rev() {
            let chars: Vec<char> = self.doc.lines[line_idx].chars().collect();
            let end_col = if line_idx == start.line {
                start.col.min(chars.len().saturating_sub(1))
            } else if chars.is_empty() {
                continue;
            } else {
                chars.len() - 1
            };
            for col in (0..=end_col).rev() {
                let ch = chars[col];
                if ch == close_ch {
                    depth += 1;
                } else if ch == open_ch {
                    depth = depth.saturating_sub(1);
                    if depth == 0 {
                        return Some(TextPosition::new(line_idx, col));
                    }
                }
            }
        }
        None
    }
}

fn find_in_line(
    line_idx: usize,
    line: &str,
    needle_chars: &[char],
    options: FindOptions,
    out: &mut Vec<FindMatch>,
) {
    let orig_chars: Vec<char> = line.chars().collect();
    let n_len = needle_chars.len();
    if orig_chars.len() < n_len {
        return;
    }

    let mut col = 0;
    while col + n_len <= orig_chars.len() {
        let matched = if options.case_sensitive {
            orig_chars[col..col + n_len] == *needle_chars
        } else {
            orig_chars[col..col + n_len]
                .iter()
                .zip(needle_chars.iter())
                .all(|(a, b)| a.to_lowercase().next() == Some(*b))
        };

        if matched && (!options.whole_word || is_whole_word(&orig_chars, col, col + n_len)) {
            out.push(FindMatch {
                line: line_idx,
                start_col: col,
                end_col: col + n_len,
            });
            col += n_len;
        } else {
            col += 1;
        }
    }
}

fn is_whole_word(chars: &[char], start_col: usize, end_col: usize) -> bool {
    let left_ok = start_col == 0 || !is_word_char(chars[start_col - 1]);
    let right_ok = end_col >= chars.len() || !is_word_char(chars[end_col]);
    left_ok && right_ok
}

const fn is_word_char(ch: char) -> bool {
    ch.is_ascii_alphanumeric() || ch == '_'
}

const fn closing_for(open: char) -> Option<char> {
    match open {
        '(' => Some(')'),
        '[' => Some(']'),
        '{' => Some('}'),
        _ => None,
    }
}

const fn opening_for(close: char) -> Option<char> {
    match close {
        ')' => Some('('),
        ']' => Some('['),
        '}' => Some('{'),
        _ => None,
    }
}

fn strip_cr(line: &str) -> String {
    line.strip_suffix('\r').unwrap_or(line).to_owned()
}

fn char_len(s: &str) -> usize {
    s.chars().count()
}

fn char_to_byte(s: &str, col: usize) -> usize {
    if col == 0 {
        return 0;
    }
    s.char_indices().nth(col).map_or(s.len(), |(idx, _)| idx)
}

fn leading_indent_up_to(line: &str, max_col: usize) -> String {
    line.chars()
        .take(max_col)
        .take_while(|c| matches!(c, ' ' | '\t'))
        .collect()
}

fn compute_end_pos(start: TextPosition, text: &str) -> TextPosition {
    let parts: Vec<&str> = text.split('\n').collect();
    if parts.len() == 1 {
        TextPosition::new(
            start.line,
            start.col + char_len(parts[0].strip_suffix('\r').unwrap_or(parts[0])),
        )
    } else {
        let last = parts[parts.len() - 1];
        TextPosition::new(
            start.line + parts.len() - 1,
            char_len(last.strip_suffix('\r').unwrap_or(last)),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lexes_rust_csharp_json_and_plain_text_deterministically() {
        let rs = tokenize_line(
            SyntaxLanguage::Rust,
            "pub fn run(n: usize) -> String { \"ok\" /* hi */ // tail",
        );
        assert!(rs.iter().any(|s| s.kind == TokenKind::Keyword));
        assert!(rs.iter().any(|s| s.kind == TokenKind::TypeName));
        assert!(rs.iter().any(|s| s.kind == TokenKind::StringLit));
        assert!(rs.iter().any(|s| s.kind == TokenKind::Comment));
        assert!(rs.iter().any(|s| s.kind == TokenKind::Operator));
        assert!(rs.iter().any(|s| s.kind == TokenKind::Punctuation));

        let cs = tokenize_line(
            SyntaxLanguage::CSharp,
            "public async Task<int> Run() => 42; // done",
        );
        assert!(cs.iter().any(|s| s.kind == TokenKind::Keyword));
        assert!(cs.iter().any(|s| s.kind == TokenKind::TypeName));
        assert!(cs.iter().any(|s| s.kind == TokenKind::NumberLit));
        assert!(cs.iter().any(|s| s.kind == TokenKind::Comment));

        let js = tokenize_line(
            SyntaxLanguage::Json,
            "{\"enabled\": true, \"count\": -12.5, \"tag\": null}",
        );
        assert!(js.iter().any(|s| s.kind == TokenKind::StringLit));
        assert!(js.iter().any(|s| s.kind == TokenKind::Keyword));
        assert!(js.iter().any(|s| s.kind == TokenKind::NumberLit));
        assert!(js.iter().any(|s| s.kind == TokenKind::Punctuation));

        let plain = tokenize_line(SyntaxLanguage::PlainText, "hello world");
        assert_eq!(plain, vec![SyntaxSpan::new(0, 11, TokenKind::Plain)]);
    }

    #[test]
    fn editing_auto_indent_rectangular_selection_brackets_find_replace_and_undo_redo()
    -> Result<(), &'static str> {
        let mut ed = CodeEditorState::new(
            "demo.rs",
            SyntaxLanguage::Rust,
            "fn demo() {\n    let alpha = (1 + [2]);\n    let alpha_two = alpha;\n}",
        );

        // Auto-indent newline preserves 4 spaces.
        ed.set_cursor(TextPosition::new(1, 27));
        ed.newline();
        assert_eq!(ed.line(2), Some("    "));
        assert_eq!(ed.cursor(), TextPosition::new(2, 4));
        assert!(ed.undo());
        assert_eq!(ed.line_count(), 4);
        assert!(ed.redo());
        assert_eq!(ed.line_count(), 5);
        assert!(ed.undo());

        // Bracket matching for nested (), [], {}.
        ed.set_cursor(TextPosition::new(0, 10)); // '{'
        let m_brace = ed.matching_bracket().ok_or("expected matching brace")?;
        assert_eq!(m_brace.open, TextPosition::new(0, 10));
        assert_eq!(m_brace.close, TextPosition::new(3, 0));

        ed.set_cursor(TextPosition::new(1, 16)); // '('
        let m_paren = ed.matching_bracket().ok_or("expected matching paren")?;
        assert_eq!(m_paren.open_char, '(');
        assert_eq!(m_paren.close_char, ')');
        assert_eq!(m_paren.close, TextPosition::new(1, 24));

        // Whole-word vs substring find/replace + atomic undo/redo.
        let sub_matches = ed.find_all("alpha", FindOptions::new(true, false));
        assert_eq!(sub_matches.len(), 3);
        let whole_matches = ed.find_all("alpha", FindOptions::new(true, true));
        assert_eq!(whole_matches.len(), 2);

        let replaced = ed.replace_all("alpha", "beta", FindOptions::new(true, true));
        assert_eq!(replaced, 2);
        assert!(ed.line(1).unwrap_or("").contains("let beta ="));
        assert!(ed.line(2).unwrap_or("").contains("let alpha_two = beta;"));
        assert!(ed.undo());
        assert!(ed.line(1).unwrap_or("").contains("let alpha ="));

        // Rectangular selection across lines 1..=2 cols 4..7 ("let").
        ed.set_selection(TextSelection::rectangular(
            TextPosition::new(1, 4),
            TextPosition::new(2, 7),
        ));
        assert_eq!(ed.selected_text(), "let\nlet");
        ed.insert_text("const");
        assert!(ed.line(1).unwrap_or("").starts_with("    const alpha"));
        assert!(ed.line(2).unwrap_or("").starts_with("    const alpha_two"));
        assert!(ed.undo());
        assert!(ed.line(1).unwrap_or("").starts_with("    let alpha"));
        Ok(())
    }

    #[test]
    fn virtualized_20k_line_viewport_and_syntax_tokenization_stays_bounded_to_visible_rows() {
        let lines: Vec<String> = (0..20_000)
            .map(|i| format!("pub fn line_{i:05}(val: usize) -> usize {{ val + {i} }} // row {i}"))
            .collect();
        let editor = CodeEditorState::from_lines("huge.rs", SyntaxLanguage::Rust, lines);
        assert_eq!(editor.line_count(), 20_000);

        // Scroll midway down the 20,000-line file (line ~12,500 at 20px/line = 250,000px).
        let range = editor.visible_lines(250_000.0, 400.0, 20.0);
        assert_eq!(range, 12_500..12_521);
        assert!(
            range.len() <= 24,
            "expected O(visible), got {}",
            range.len()
        );

        let tokenized = editor.tokenize_visible_lines(250_000.0, 400.0, 20.0);
        assert_eq!(tokenized.len(), range.len());
        assert_eq!(tokenized[0].0, 12_500);
        assert!(
            tokenized[0]
                .1
                .iter()
                .any(|span| span.kind == TokenKind::Keyword)
        );
        assert!(
            tokenized[0]
                .1
                .iter()
                .any(|span| span.kind == TokenKind::Comment)
        );

        // NaN / negative scroll guard.
        assert_eq!(editor.visible_lines(f32::NAN, 400.0, 20.0), 0..21);
        assert_eq!(editor.visible_lines(100.0, f32::NAN, 20.0), 0..0);
        assert_eq!(editor.visible_lines(100.0, 400.0, 0.0), 0..0);
    }
}
