//! Pure-safe, bounded `System.Text.RegularExpressions.Regex` engine and BCL intrinsics
//! (`Phase 15C`, `#![forbid(unsafe_code)]`, 0 external crates).
//!
//! Supported syntax:
//! - Literals, `.` (any char except `\n`, or any char under `RegexOptions.Singleline`)
//! - Anchors: `^`, `$` (with `RegexOptions.Multiline` support), `\A`, `\Z`, `\z`, `\b`, `\B`
//! - Escapes: `\d`, `\D`, `\w`, `\W`, `\s`, `\S`, `\n`, `\r`, `\t`, `\f`, `\v`, `\xHH`,
//!   `\uHHHH`, backreferences `\1`..`\9`, and escaped metacharacters (`\.`, `\\`, `\+`, `\*`,
//!   `\?`, `\(`, `\)`, `\[`, `\]`, `\{`, `\}`, `\^`, `\$`, `\|`, `\-`, `\/`)
//! - Character classes: `[abc]`, `[a-z0-9_]`, negated `[^...]`, escapes inside classes
//! - Quantifiers: `*`, `+`, `?`, `{n}`, `{n,}`, `{n,m}` (both greedy and lazy `*?`, `+?`,
//!   `??`, `{n,m}?`)
//! - Alternation `|`, capturing groups `(...)`, and non-capturing groups `(?:...)`
//! - `RegexOptions`: `None (0)`, `IgnoreCase (1)`, `Multiline (2)`, `ExplicitCapture (4)`,
//!   `Compiled (8)`, `Singleline (16)`, `CultureInvariant (512)`
//! - Replacement substitutions: `$$`, `$&`, `$0`, `$1`..`$99`, `${n}`, `` $` ``, `$'`, `$_`, `$+`

use forge_eh::BuiltInExceptionKind;
use forge_foundation::{ForgeError, Result};
use forge_gc::{
    ArrayElementKind, EnumeratorKind, GcRef, HeapObject, ManagedValue, RegexGroupData, TypeId,
};
use forge_metadata::{ElementType, MethodSig};

use crate::{CoreLibContext, CoreLibOutcome, CoreValue, collect_roots, require_arg};

const OPT_IGNORE_CASE: i32 = 1;
const OPT_MULTILINE: i32 = 2;
const OPT_EXPLICIT_CAPTURE: i32 = 4;
const OPT_SINGLELINE: i32 = 16;

const MAX_AST_DEPTH: usize = 64;
const MAX_MATCH_STEPS: usize = 2_000_000;

// ============================================================================
// AST & Parser
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AnchorKind {
    StartOfLine,
    EndOfLine,
    StartOfInput,
    EndOfInput,
    EndOfInputOrNewline,
    WordBoundary,
    NonWordBoundary,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum ClassItem {
    Char(char),
    Range(char, char),
    Digit(bool),
    Word(bool),
    Space(bool),
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Expr {
    Empty,
    Seq(Vec<Expr>),
    Alt(Vec<Expr>),
    Literal(char),
    Dot,
    CharClass {
        negated: bool,
        items: Vec<ClassItem>,
    },
    Anchor(AnchorKind),
    Group {
        index: Option<usize>,
        inner: Box<Expr>,
    },
    Repeat {
        inner: Box<Expr>,
        min: usize,
        max: Option<usize>,
        greedy: bool,
    },
    Backref(usize),
}

#[derive(Debug, Clone)]
pub(crate) struct CompiledRegex {
    root: Expr,
    group_count: usize,
    options: i32,
}

struct Parser {
    chars: Vec<char>,
    pos: usize,
    group_count: usize,
    explicit_capture: bool,
    depth: usize,
}

impl Parser {
    fn new(pattern: &str, options: i32) -> Self {
        Self {
            chars: pattern.chars().collect(),
            pos: 0,
            group_count: 0,
            explicit_capture: (options & OPT_EXPLICIT_CAPTURE) != 0,
            depth: 0,
        }
    }

    fn peek(&self) -> Option<char> {
        self.chars.get(self.pos).copied()
    }

    fn next(&mut self) -> Option<char> {
        let ch = self.chars.get(self.pos).copied()?;
        self.pos += 1;
        Some(ch)
    }

    fn parse_all(mut self, options: i32) -> core::result::Result<CompiledRegex, String> {
        let root = self.parse_alt()?;
        if let Some(ch) = self.peek() {
            return Err(format!(
                "Unexpected character '{ch}' at position {}",
                self.pos
            ));
        }
        Ok(CompiledRegex {
            root,
            group_count: self.group_count,
            options,
        })
    }

    fn parse_alt(&mut self) -> core::result::Result<Expr, String> {
        let mut branches = vec![self.parse_seq()?];
        while self.peek() == Some('|') {
            self.pos += 1;
            branches.push(self.parse_seq()?);
        }
        if branches.len() == 1 {
            Ok(branches.remove(0))
        } else {
            Ok(Expr::Alt(branches))
        }
    }

    fn parse_seq(&mut self) -> core::result::Result<Expr, String> {
        let mut items = Vec::new();
        while let Some(ch) = self.peek() {
            if ch == '|' || ch == ')' {
                break;
            }
            let atom = self.parse_atom()?;
            let quantified = self.parse_quantifier_suffix(atom)?;
            items.push(quantified);
        }
        match items.len() {
            0 => Ok(Expr::Empty),
            1 => Ok(items.remove(0)),
            _ => Ok(Expr::Seq(items)),
        }
    }

    fn parse_atom(&mut self) -> core::result::Result<Expr, String> {
        let Some(ch) = self.next() else {
            return Err(String::from("Unexpected end of pattern."));
        };
        match ch {
            '*' | '+' | '?' => Err(format!(
                "Quantifier '{ch}' has nothing to repeat at position {}.",
                self.pos - 1
            )),
            '.' => Ok(Expr::Dot),
            '^' => Ok(Expr::Anchor(AnchorKind::StartOfLine)),
            '$' => Ok(Expr::Anchor(AnchorKind::EndOfLine)),
            '(' => self.parse_group(),
            '[' => self.parse_char_class(),
            '\\' => self.parse_escape(false),
            '{' => {
                // If `{` starts a valid quantifier with nothing before it, reject it;
                // otherwise `{` is a literal character in `.NET` regex!
                let saved = self.pos;
                self.pos -= 1;
                if self.try_parse_brace_quantifier()?.is_some() {
                    return Err(format!(
                        "Quantifier '{{...}}' has nothing to repeat at position {}.",
                        saved - 1
                    ));
                }
                self.pos = saved;
                Ok(Expr::Literal('{'))
            }
            lit => Ok(Expr::Literal(lit)),
        }
    }

    fn parse_group(&mut self) -> core::result::Result<Expr, String> {
        self.depth += 1;
        if self.depth > MAX_AST_DEPTH {
            return Err(String::from(
                "Regular expression nesting exceeds maximum depth.",
            ));
        }
        let group_idx = if self.peek() == Some('?') {
            self.pos += 1;
            match self.next() {
                Some(':') => None,
                Some(other) => {
                    return Err(format!(
                        "Unsupported or unrecognized grouping construct '(?{other}'."
                    ));
                }
                None => return Err(String::from("Not enough ')'s.")),
            }
        } else if self.explicit_capture {
            None
        } else {
            self.group_count += 1;
            Some(self.group_count)
        };

        let inner = self.parse_alt()?;
        if self.next() != Some(')') {
            return Err(String::from("Not enough ')'s."));
        }
        self.depth -= 1;
        Ok(Expr::Group {
            index: group_idx,
            inner: Box::new(inner),
        })
    }

    fn parse_char_class(&mut self) -> core::result::Result<Expr, String> {
        let negated = if self.peek() == Some('^') {
            self.pos += 1;
            true
        } else {
            false
        };

        let mut items = Vec::new();
        let mut first = true;
        while let Some(ch) = self.peek() {
            if ch == ']' && !first {
                self.pos += 1;
                return Ok(Expr::CharClass { negated, items });
            }
            first = false;
            let item = self.parse_class_item()?;
            if self.peek() == Some('-') && self.chars.get(self.pos + 1).is_some_and(|&c| c != ']') {
                // Range `a-z`
                let ClassItem::Char(start_ch) = item else {
                    return Err(String::from(
                        "Character class range cannot start with a shorthand class.",
                    ));
                };
                self.pos += 1; // consume '-'
                let end_item = self.parse_class_item()?;
                let ClassItem::Char(end_ch) = end_item else {
                    return Err(String::from(
                        "Character class range cannot end with a shorthand class.",
                    ));
                };
                if start_ch > end_ch {
                    return Err(format!("[{start_ch}-{end_ch}] range in reverse order."));
                }
                items.push(ClassItem::Range(start_ch, end_ch));
            } else {
                items.push(item);
            }
        }
        Err(String::from("Unterminated [] set."))
    }

    fn parse_class_item(&mut self) -> core::result::Result<ClassItem, String> {
        let Some(ch) = self.next() else {
            return Err(String::from("Unterminated [] set."));
        };
        if ch != '\\' {
            return Ok(ClassItem::Char(ch));
        }
        let Some(esc) = self.next() else {
            return Err(String::from("Illegal \\ at end of pattern."));
        };
        match esc {
            'd' => Ok(ClassItem::Digit(false)),
            'D' => Ok(ClassItem::Digit(true)),
            'w' => Ok(ClassItem::Word(false)),
            'W' => Ok(ClassItem::Word(true)),
            's' => Ok(ClassItem::Space(false)),
            'S' => Ok(ClassItem::Space(true)),
            'n' => Ok(ClassItem::Char('\n')),
            'r' => Ok(ClassItem::Char('\r')),
            't' => Ok(ClassItem::Char('\t')),
            'f' => Ok(ClassItem::Char('\u{000C}')),
            'v' => Ok(ClassItem::Char('\u{000B}')),
            'x' => Ok(ClassItem::Char(self.parse_hex_char(2)?)),
            'u' => Ok(ClassItem::Char(self.parse_hex_char(4)?)),
            other => Ok(ClassItem::Char(other)),
        }
    }

    fn parse_escape(&mut self, _in_class: bool) -> core::result::Result<Expr, String> {
        let Some(esc) = self.next() else {
            return Err(String::from("Illegal \\ at end of pattern."));
        };
        match esc {
            'd' => Ok(Expr::CharClass {
                negated: false,
                items: vec![ClassItem::Digit(false)],
            }),
            'D' => Ok(Expr::CharClass {
                negated: false,
                items: vec![ClassItem::Digit(true)],
            }),
            'w' => Ok(Expr::CharClass {
                negated: false,
                items: vec![ClassItem::Word(false)],
            }),
            'W' => Ok(Expr::CharClass {
                negated: false,
                items: vec![ClassItem::Word(true)],
            }),
            's' => Ok(Expr::CharClass {
                negated: false,
                items: vec![ClassItem::Space(false)],
            }),
            'S' => Ok(Expr::CharClass {
                negated: false,
                items: vec![ClassItem::Space(true)],
            }),
            'b' => Ok(Expr::Anchor(AnchorKind::WordBoundary)),
            'B' => Ok(Expr::Anchor(AnchorKind::NonWordBoundary)),
            'A' => Ok(Expr::Anchor(AnchorKind::StartOfInput)),
            'Z' => Ok(Expr::Anchor(AnchorKind::EndOfInputOrNewline)),
            'z' => Ok(Expr::Anchor(AnchorKind::EndOfInput)),
            'n' => Ok(Expr::Literal('\n')),
            'r' => Ok(Expr::Literal('\r')),
            't' => Ok(Expr::Literal('\t')),
            'f' => Ok(Expr::Literal('\u{000C}')),
            'v' => Ok(Expr::Literal('\u{000B}')),
            'x' => Ok(Expr::Literal(self.parse_hex_char(2)?)),
            'u' => Ok(Expr::Literal(self.parse_hex_char(4)?)),
            '1'..='9' => {
                let idx = (esc as u32 - '0' as u32) as usize;
                Ok(Expr::Backref(idx))
            }
            // Escaped metacharacters and punctuation
            '.' | '\\' | '+' | '*' | '?' | '(' | ')' | '[' | ']' | '{' | '}' | '^' | '$' | '|'
            | '/' | '-' | ':' | ';' | ',' | '!' | '@' | '#' | '%' | '&' | '=' | '<' | '>' | '~'
            | '`' | '\'' | '"' | ' ' => Ok(Expr::Literal(esc)),
            other => Err(format!("Unrecognized escape sequence \\{other}.")),
        }
    }

    fn parse_hex_char(&mut self, digits: usize) -> core::result::Result<char, String> {
        let mut val: u32 = 0;
        for _ in 0..digits {
            let Some(ch) = self.next() else {
                return Err(String::from("Insufficient hexadecimal digits."));
            };
            let Some(d) = ch.to_digit(16) else {
                return Err(format!("Invalid hexadecimal digit '{ch}'."));
            };
            val = (val << 4) | d;
        }
        char::from_u32(val).ok_or_else(|| String::from("Invalid Unicode scalar value."))
    }

    fn parse_quantifier_suffix(&mut self, atom: Expr) -> core::result::Result<Expr, String> {
        let quant = match self.peek() {
            Some('*') => {
                self.pos += 1;
                Some((0, None))
            }
            Some('+') => {
                self.pos += 1;
                Some((1, None))
            }
            Some('?') => {
                self.pos += 1;
                Some((0, Some(1)))
            }
            Some('{') => self.try_parse_brace_quantifier()?,
            _ => None,
        };
        let Some((min, max)) = quant else {
            return Ok(atom);
        };
        if matches!(atom, Expr::Anchor(_)) {
            return Err(String::from("Quantifier cannot be applied to an anchor."));
        }
        let greedy = if self.peek() == Some('?') {
            self.pos += 1;
            false
        } else {
            true
        };
        // Reject immediately stacked quantifiers like `a**`, `a++`, `a*?+`.
        if matches!(self.peek(), Some('*' | '+' | '?')) {
            return Err(format!("Nested quantifier at position {}.", self.pos));
        }
        Ok(Expr::Repeat {
            inner: Box::new(atom),
            min,
            max,
            greedy,
        })
    }

    fn try_parse_brace_quantifier(
        &mut self,
    ) -> core::result::Result<Option<(usize, Option<usize>)>, String> {
        let saved = self.pos;
        if self.peek() != Some('{') {
            return Ok(None);
        }
        self.pos += 1;
        let min_start = self.pos;
        while self.peek().is_some_and(|c| c.is_ascii_digit()) {
            self.pos += 1;
        }
        if self.pos == min_start {
            self.pos = saved;
            return Ok(None);
        }
        let min_str: String = self.chars[min_start..self.pos].iter().collect();
        let min = min_str
            .parse::<usize>()
            .map_err(|_| String::from("Quantifier bound overflow."))?;

        match self.peek() {
            Some('}') => {
                self.pos += 1;
                Ok(Some((min, Some(min))))
            }
            Some(',') => {
                self.pos += 1;
                if self.peek() == Some('}') {
                    self.pos += 1;
                    return Ok(Some((min, None)));
                }
                let max_start = self.pos;
                while self.peek().is_some_and(|c| c.is_ascii_digit()) {
                    self.pos += 1;
                }
                if self.pos == max_start || self.peek() != Some('}') {
                    self.pos = saved;
                    return Ok(None);
                }
                let max_str: String = self.chars[max_start..self.pos].iter().collect();
                let max = max_str
                    .parse::<usize>()
                    .map_err(|_| String::from("Quantifier bound overflow."))?;
                self.pos += 1; // consume '}'
                if max < min {
                    return Err(String::from("Illegal {x,y} with x > y."));
                }
                Ok(Some((min, Some(max))))
            }
            _ => {
                self.pos = saved;
                Ok(None)
            }
        }
    }
}

/// Parses and validates a regex pattern.
pub(crate) fn compile_regex(
    pattern: &str,
    options: i32,
) -> core::result::Result<CompiledRegex, String> {
    Parser::new(pattern, options).parse_all(options)
}

// ============================================================================
// Bounded Backtracking Matcher
// ============================================================================

#[derive(Debug, Clone)]
pub(crate) struct RawMatch {
    pub(crate) start_ch: usize,
    pub(crate) end_ch: usize,
    pub(crate) groups: Vec<Option<(usize, usize)>>,
}

struct Matcher<'a> {
    chars: &'a [char],
    ignore_case: bool,
    multiline: bool,
    singleline: bool,
    steps_remaining: usize,
}

type CaptureSlot = Option<(usize, usize)>;
type MatchCont<'a, 'b> =
    &'b mut dyn FnMut(&mut Matcher<'a>, usize, &mut [CaptureSlot]) -> Option<usize>;

impl<'a> Matcher<'a> {
    const fn new(chars: &'a [char], options: i32) -> Self {
        Self {
            chars,
            ignore_case: (options & OPT_IGNORE_CASE) != 0,
            multiline: (options & OPT_MULTILINE) != 0,
            singleline: (options & OPT_SINGLELINE) != 0,
            steps_remaining: MAX_MATCH_STEPS,
        }
    }

    fn consume_step(&mut self) -> bool {
        if self.steps_remaining == 0 {
            return false;
        }
        self.steps_remaining -= 1;
        true
    }

    fn chars_equal(&self, a: char, b: char) -> bool {
        if a == b {
            return true;
        }
        if !self.ignore_case {
            return false;
        }
        if a.is_ascii() && b.is_ascii() {
            return a.eq_ignore_ascii_case(&b);
        }
        a.to_lowercase().eq(b.to_lowercase())
    }

    fn is_word_char(c: char) -> bool {
        c.is_alphanumeric() || c == '_'
    }

    fn match_class_item(&self, item: &ClassItem, c: char) -> bool {
        match item {
            ClassItem::Char(target) => self.chars_equal(*target, c),
            ClassItem::Range(lo, hi) => {
                if c >= *lo && c <= *hi {
                    return true;
                }
                if self.ignore_case {
                    for lc in c.to_lowercase() {
                        if lc >= *lo && lc <= *hi {
                            return true;
                        }
                    }
                    for uc in c.to_uppercase() {
                        if uc >= *lo && uc <= *hi {
                            return true;
                        }
                    }
                }
                false
            }
            ClassItem::Digit(neg) => c.is_ascii_digit() ^ *neg,
            ClassItem::Word(neg) => Self::is_word_char(c) ^ *neg,
            ClassItem::Space(neg) => c.is_whitespace() ^ *neg,
        }
    }

    fn match_anchor(&self, kind: AnchorKind, pos: usize) -> bool {
        let len = self.chars.len();
        match kind {
            AnchorKind::StartOfLine => {
                pos == 0 || (self.multiline && pos > 0 && self.chars[pos - 1] == '\n')
            }
            AnchorKind::EndOfLine => {
                if self.multiline {
                    pos == len || self.chars[pos] == '\n'
                } else {
                    pos == len || (pos + 1 == len && self.chars[pos] == '\n')
                }
            }
            AnchorKind::StartOfInput => pos == 0,
            AnchorKind::EndOfInput => pos == len,
            AnchorKind::EndOfInputOrNewline => {
                pos == len || (pos + 1 == len && self.chars[pos] == '\n')
            }
            AnchorKind::WordBoundary => {
                let prev_w = pos > 0 && Self::is_word_char(self.chars[pos - 1]);
                let curr_w = pos < len && Self::is_word_char(self.chars[pos]);
                prev_w != curr_w
            }
            AnchorKind::NonWordBoundary => {
                let prev_w = pos > 0 && Self::is_word_char(self.chars[pos - 1]);
                let curr_w = pos < len && Self::is_word_char(self.chars[pos]);
                prev_w == curr_w
            }
        }
    }

    /// Continuation-passing bounded backtracking matcher: matches `expr` at `pos`,
    /// then invokes `cont` with the resulting `(end_pos, captures)`.
    fn eval(
        &mut self,
        expr: &Expr,
        pos: usize,
        captures: &mut [CaptureSlot],
        cont: MatchCont<'a, '_>,
    ) -> Option<usize> {
        if !self.consume_step() {
            return None;
        }
        match expr {
            Expr::Empty => cont(self, pos, captures),
            Expr::Literal(ch) => {
                if pos < self.chars.len() && self.chars_equal(*ch, self.chars[pos]) {
                    cont(self, pos + 1, captures)
                } else {
                    None
                }
            }
            Expr::Dot => {
                if pos < self.chars.len() && (self.singleline || self.chars[pos] != '\n') {
                    cont(self, pos + 1, captures)
                } else {
                    None
                }
            }
            Expr::CharClass { negated, items } => {
                if pos < self.chars.len() {
                    let c = self.chars[pos];
                    let matched = items.iter().any(|it| self.match_class_item(it, c));
                    if matched ^ *negated {
                        return cont(self, pos + 1, captures);
                    }
                }
                None
            }
            Expr::Anchor(kind) => {
                if self.match_anchor(*kind, pos) {
                    cont(self, pos, captures)
                } else {
                    None
                }
            }
            Expr::Seq(seq) => self.eval_seq(seq, pos, captures, cont),
            Expr::Alt(branches) => {
                for branch in branches {
                    let saved = captures.to_vec();
                    if let Some(end) = self.eval(branch, pos, captures, cont) {
                        return Some(end);
                    }
                    captures.copy_from_slice(&saved);
                }
                None
            }
            Expr::Group { index, inner } => {
                if let Some(group_idx) = *index {
                    let prev = captures.get(group_idx).copied().flatten();
                    let start = pos;
                    let mut group_cont =
                        |m: &mut Self, inner_end: usize, caps: &mut [Option<(usize, usize)>]| {
                            if let Some(slot) = caps.get_mut(group_idx) {
                                *slot = Some((start, inner_end));
                            }
                            let res = cont(m, inner_end, caps);
                            if res.is_none()
                                && let Some(slot) = caps.get_mut(group_idx)
                            {
                                *slot = prev;
                            }
                            res
                        };
                    self.eval(inner, pos, captures, &mut group_cont)
                } else {
                    self.eval(inner, pos, captures, cont)
                }
            }
            Expr::Repeat {
                inner,
                min,
                max,
                greedy,
            } => self.eval_repeat(inner, *min, *max, *greedy, 0, pos, captures, cont),
            Expr::Backref(group_idx) => {
                let Some(Some((gs, ge))) = captures.get(*group_idx).copied() else {
                    return None;
                };
                let slice_len = ge - gs;
                if pos + slice_len > self.chars.len() {
                    return None;
                }
                for i in 0..slice_len {
                    if !self.chars_equal(self.chars[gs + i], self.chars[pos + i]) {
                        return None;
                    }
                }
                cont(self, pos + slice_len, captures)
            }
        }
    }

    fn eval_seq(
        &mut self,
        seq: &[Expr],
        pos: usize,
        captures: &mut [CaptureSlot],
        cont: MatchCont<'a, '_>,
    ) -> Option<usize> {
        match seq {
            [] => cont(self, pos, captures),
            [single] => self.eval(single, pos, captures, cont),
            [first, rest @ ..] => {
                let mut next_cont = |m: &mut Self, next_pos: usize, caps: &mut [CaptureSlot]| {
                    m.eval_seq(rest, next_pos, caps, cont)
                };
                self.eval(first, pos, captures, &mut next_cont)
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn eval_repeat(
        &mut self,
        inner: &Expr,
        min: usize,
        max: Option<usize>,
        greedy: bool,
        reps: usize,
        pos: usize,
        captures: &mut [CaptureSlot],
        cont: MatchCont<'a, '_>,
    ) -> Option<usize> {
        if !self.consume_step() {
            return None;
        }
        if let Some(m) = max
            && reps >= m
        {
            return cont(self, pos, captures);
        }
        if reps < min {
            let mut next_cont = |m: &mut Self, next_pos: usize, caps: &mut [CaptureSlot]| {
                m.eval_repeat(inner, min, max, greedy, reps + 1, next_pos, caps, cont)
            };
            return self.eval(inner, pos, captures, &mut next_cont);
        }

        if greedy {
            // Try matching one more repetition first (unless empty match would loop forever).
            let saved = captures.to_vec();
            let mut more_cont = |m: &mut Self, next_pos: usize, caps: &mut [CaptureSlot]| {
                if next_pos == pos {
                    // Zero-width repetition past `min`: stop repeating to prevent infinite loop.
                    cont(m, next_pos, caps)
                } else {
                    m.eval_repeat(inner, min, max, greedy, reps + 1, next_pos, caps, cont)
                }
            };
            if let Some(end) = self.eval(inner, pos, captures, &mut more_cont) {
                return Some(end);
            }
            captures.copy_from_slice(&saved);
            cont(self, pos, captures)
        } else {
            // Lazy: try stopping here first, then try one more repetition.
            let saved = captures.to_vec();
            if let Some(end) = cont(self, pos, captures) {
                return Some(end);
            }
            captures.copy_from_slice(&saved);
            let mut more_cont = |m: &mut Self, next_pos: usize, caps: &mut [CaptureSlot]| {
                if next_pos == pos {
                    None
                } else {
                    m.eval_repeat(inner, min, max, greedy, reps + 1, next_pos, caps, cont)
                }
            };
            self.eval(inner, pos, captures, &mut more_cont)
        }
    }
}

fn build_utf16_prefix_map(chars: &[char]) -> Vec<usize> {
    let mut map = Vec::with_capacity(chars.len() + 1);
    let mut acc = 0usize;
    map.push(0);
    for &c in chars {
        acc += c.len_utf16();
        map.push(acc);
    }
    map
}

fn raw_match_to_groups(chars: &[char], utf16_map: &[usize], raw: &RawMatch) -> Vec<RegexGroupData> {
    raw.groups
        .iter()
        .map(|opt| match *opt {
            Some((s, e)) => RegexGroupData {
                success: true,
                value: chars[s..e].iter().collect(),
                index: utf16_map[s],
                length: utf16_map[e] - utf16_map[s],
            },
            None => RegexGroupData {
                success: false,
                value: String::new(),
                index: 0,
                length: 0,
            },
        })
        .collect()
}

pub(crate) fn find_first_match(
    compiled: &CompiledRegex,
    chars: &[char],
    start_ch: usize,
) -> Option<RawMatch> {
    if start_ch > chars.len() {
        return None;
    }
    for pos in start_ch..=chars.len() {
        let mut matcher = Matcher::new(chars, compiled.options);
        let mut captures = vec![None; compiled.group_count + 1];
        let mut finish =
            |_m: &mut Matcher<'_>, end: usize, _caps: &mut [Option<(usize, usize)>]| Some(end);
        if let Some(end) = matcher.eval(&compiled.root, pos, &mut captures, &mut finish) {
            captures[0] = Some((pos, end));
            return Some(RawMatch {
                start_ch: pos,
                end_ch: end,
                groups: captures,
            });
        }
    }
    None
}

pub(crate) fn find_all_matches(
    compiled: &CompiledRegex,
    chars: &[char],
    start_ch: usize,
) -> Vec<RawMatch> {
    let mut out = Vec::new();
    let mut cursor = start_ch;
    while cursor <= chars.len() {
        let Some(m) = find_first_match(compiled, chars, cursor) else {
            break;
        };
        let next_cursor = if m.end_ch == m.start_ch {
            m.end_ch + 1
        } else {
            m.end_ch
        };
        out.push(m);
        cursor = next_cursor;
    }
    out
}

fn expand_replacement(replacement: &str, chars: &[char], m: &RawMatch) -> String {
    let rep_chars: Vec<char> = replacement.chars().collect();
    let mut out = String::with_capacity(replacement.len());
    let mut i = 0;
    while i < rep_chars.len() {
        if rep_chars[i] != '$' || i + 1 >= rep_chars.len() {
            out.push(rep_chars[i]);
            i += 1;
            continue;
        }
        let next = rep_chars[i + 1];
        match next {
            '$' => {
                out.push('$');
                i += 2;
            }
            '&' => {
                out.extend(&chars[m.start_ch..m.end_ch]);
                i += 2;
            }
            '`' => {
                out.extend(&chars[..m.start_ch]);
                i += 2;
            }
            '\'' => {
                out.extend(&chars[m.end_ch..]);
                i += 2;
            }
            '_' => {
                out.extend(chars);
                i += 2;
            }
            '+' => {
                if let Some((s, e)) = m.groups.iter().skip(1).rev().flatten().next().copied() {
                    out.extend(&chars[s..e]);
                }
                i += 2;
            }
            '{' => {
                let mut j = i + 2;
                while j < rep_chars.len() && rep_chars[j] != '}' {
                    j += 1;
                }
                if j < rep_chars.len() {
                    let inner: String = rep_chars[i + 2..j].iter().collect();
                    if let Ok(num) = inner.parse::<usize>()
                        && num < m.groups.len()
                    {
                        if let Some((s, e)) = m.groups[num] {
                            out.extend(&chars[s..e]);
                        }
                        i = j + 1;
                        continue;
                    }
                }
                out.push('$');
                i += 1;
            }
            d if d.is_ascii_digit() => {
                let mut j = i + 1;
                let mut num = 0usize;
                while j < rep_chars.len() && rep_chars[j].is_ascii_digit() {
                    let candidate = num
                        .saturating_mul(10)
                        .saturating_add((rep_chars[j] as u32 - '0' as u32) as usize);
                    if candidate < m.groups.len() {
                        num = candidate;
                        j += 1;
                    } else if j == i + 1 {
                        // Even single digit exceeds group count -> literal `$N`
                        num = usize::MAX;
                        break;
                    } else {
                        break;
                    }
                }
                if num < m.groups.len() {
                    if let Some((s, e)) = m.groups[num] {
                        out.extend(&chars[s..e]);
                    }
                    i = j;
                } else {
                    out.push('$');
                    i += 1;
                }
            }
            _ => {
                out.push('$');
                i += 1;
            }
        }
    }
    out
}

pub(crate) fn regex_replace_str(
    compiled: &CompiledRegex,
    input: &str,
    replacement: &str,
    max_count: Option<usize>,
) -> String {
    let chars: Vec<char> = input.chars().collect();
    let matches = find_all_matches(compiled, &chars, 0);
    let mut out = String::with_capacity(input.len());
    let mut last_pos = 0usize;
    for (replaced, m) in matches.into_iter().enumerate() {
        if let Some(limit) = max_count
            && replaced >= limit
        {
            break;
        }
        out.extend(&chars[last_pos..m.start_ch]);
        out.push_str(&expand_replacement(replacement, &chars, &m));
        last_pos = m.end_ch;
    }
    out.extend(&chars[last_pos..]);
    out
}

pub(crate) fn regex_split_str(
    compiled: &CompiledRegex,
    input: &str,
    max_count: Option<usize>,
) -> Vec<String> {
    let chars: Vec<char> = input.chars().collect();
    let matches = find_all_matches(compiled, &chars, 0);
    if matches.is_empty() || max_count == Some(1) {
        return vec![input.to_owned()];
    }
    let mut parts = Vec::new();
    let mut last_pos = 0usize;
    for (splits_done, m) in matches.into_iter().enumerate() {
        if let Some(limit) = max_count
            && limit > 0
            && splits_done + 1 >= limit
        {
            break;
        }
        parts.push(chars[last_pos..m.start_ch].iter().collect());
        // `.NET` `Regex.Split` includes captured group values when capturing groups participate.
        for grp in m.groups.iter().skip(1) {
            if let Some((s, e)) = *grp {
                parts.push(chars[s..e].iter().collect());
            }
        }
        last_pos = m.end_ch;
    }
    parts.push(chars[last_pos..].iter().collect());
    parts
}

fn regex_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for c in input.chars() {
        match c {
            '\\' | '*' | '+' | '?' | '|' | '{' | '[' | '(' | ')' | '^' | '$' | '.' | '#' | ' ' => {
                out.push('\\');
                out.push(c);
            }
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{000C}' => out.push_str("\\f"),
            other => out.push(other),
        }
    }
    out
}

// ============================================================================
// BCL Dispatch Helpers
// ============================================================================

fn expect_non_null_string(
    ctx: &CoreLibContext<'_>,
    val: CoreValue,
    param_name: &str,
) -> Result<core::result::Result<String, CoreLibOutcome>> {
    match val {
        CoreValue::Null => Ok(Err(CoreLibOutcome::throw_with_message(
            BuiltInExceptionKind::ArgumentNullException,
            format!("Value cannot be null. (Parameter '{param_name}')"),
        ))),
        CoreValue::ObjectRef(r) => Ok(Ok(ctx.heap.get_string(r)?.to_owned())),
        other => Err(ForgeError::runtime(
            509,
            format!("Regex expected string for '{param_name}', found {other}"),
        )),
    }
}

fn utf16_offset_to_char_index(chars: &[char], utf16_offset: usize) -> Option<usize> {
    let mut acc = 0usize;
    for (idx, &c) in chars.iter().enumerate() {
        if acc == utf16_offset {
            return Some(idx);
        }
        acc += c.len_utf16();
    }
    if acc == utf16_offset {
        Some(chars.len())
    } else {
        None
    }
}

fn alloc_match_object(
    ctx: &mut CoreLibContext<'_>,
    compiled: &CompiledRegex,
    pattern: &str,
    input: &str,
    start_ch: usize,
    roots: &[GcRef],
) -> Result<GcRef> {
    let chars: Vec<char> = input.chars().collect();
    let utf16_map = build_utf16_prefix_map(&chars);
    ctx.maybe_gc(roots)?;
    if let Some(raw) = find_first_match(compiled, &chars, start_ch) {
        let groups = raw_match_to_groups(&chars, &utf16_map, &raw);
        let index = utf16_map[raw.start_ch];
        let length = utf16_map[raw.end_ch] - index;
        let next_char_index = if raw.end_ch == raw.start_ch {
            raw.end_ch + 1
        } else {
            raw.end_ch
        };
        ctx.heap.alloc_regex_match(
            true,
            input.to_owned(),
            index,
            length,
            groups,
            next_char_index,
            pattern.to_owned(),
            compiled.options,
        )
    } else {
        let empty_groups = vec![RegexGroupData {
            success: false,
            value: String::new(),
            index: 0,
            length: 0,
        }];
        ctx.heap.alloc_regex_match(
            false,
            input.to_owned(),
            0,
            0,
            empty_groups,
            chars.len() + 1,
            pattern.to_owned(),
            compiled.options,
        )
    }
}

fn alloc_matches_collection(
    ctx: &mut CoreLibContext<'_>,
    compiled: &CompiledRegex,
    pattern: &str,
    input: &str,
    start_ch: usize,
    roots: &[GcRef],
) -> Result<GcRef> {
    let chars: Vec<char> = input.chars().collect();
    let utf16_map = build_utf16_prefix_map(&chars);
    let raw_matches = find_all_matches(compiled, &chars, start_ch);
    let mut match_refs = Vec::with_capacity(raw_matches.len());
    let mut local_roots = roots.to_vec();
    for raw in raw_matches {
        let groups = raw_match_to_groups(&chars, &utf16_map, &raw);
        let index = utf16_map[raw.start_ch];
        let length = utf16_map[raw.end_ch] - index;
        let next_char_index = if raw.end_ch == raw.start_ch {
            raw.end_ch + 1
        } else {
            raw.end_ch
        };
        ctx.maybe_gc(&local_roots)?;
        let m_ref = ctx.heap.alloc_regex_match(
            true,
            input.to_owned(),
            index,
            length,
            groups,
            next_char_index,
            pattern.to_owned(),
            compiled.options,
        )?;
        local_roots.push(m_ref);
        match_refs.push(m_ref);
    }
    ctx.maybe_gc(&local_roots)?;
    ctx.heap.alloc_regex_match_collection(match_refs)
}

fn alloc_string_array(
    ctx: &mut CoreLibContext<'_>,
    parts: &[String],
    roots: &[GcRef],
) -> Result<GcRef> {
    let mut local_roots = roots.to_vec();
    let mut elems = Vec::with_capacity(parts.len());
    for part in parts {
        ctx.maybe_gc(&local_roots)?;
        let s_ref = ctx.heap.alloc_string(part.clone())?;
        local_roots.push(s_ref);
        elems.push(ManagedValue::Object(s_ref));
    }
    ctx.maybe_gc(&local_roots)?;
    ctx.heap
        .alloc_array_with_elements(ArrayElementKind::String, elems)
}

// ============================================================================
// Regex Constructors, Static & Instance Dispatch
// ============================================================================

pub(crate) fn dispatch_regex_ctor(
    ctx: &mut CoreLibContext<'_>,
    sig: &MethodSig,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    let roots = collect_roots(None, args);
    let (pattern, options) = match sig.params.as_slice() {
        [ElementType::String] => {
            let p = match expect_non_null_string(ctx, require_arg(args, 0)?, "pattern")? {
                Ok(s) => s,
                Err(outcome) => return Ok(outcome),
            };
            (p, 0)
        }
        [ElementType::String, _] => {
            let p = match expect_non_null_string(ctx, require_arg(args, 0)?, "pattern")? {
                Ok(s) => s,
                Err(outcome) => return Ok(outcome),
            };
            let opts = require_arg(args, 1)?.expect_i32("Regex..ctor(string, RegexOptions)")?;
            (p, opts)
        }
        _ => return Ok(CoreLibOutcome::NotHandled),
    };

    if let Err(err_msg) = compile_regex(&pattern, options) {
        return Ok(CoreLibOutcome::throw_with_message(
            BuiltInExceptionKind::RegexParseException,
            format!("Invalid pattern '{pattern}': {err_msg}"),
        ));
    }

    ctx.maybe_gc(&roots)?;
    let r_ref = ctx.heap.alloc_regex(pattern, options)?;
    Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r_ref))))
}

#[allow(clippy::too_many_lines)]
pub(crate) fn dispatch_regex_static(
    ctx: &mut CoreLibContext<'_>,
    method_name: &str,
    sig: &MethodSig,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    let roots = collect_roots(None, args);

    match (method_name, sig.params.as_slice()) {
        (
            "IsMatch",
            [ElementType::String, ElementType::String]
            | [ElementType::String, ElementType::String, _],
        ) => {
            let input = match expect_non_null_string(ctx, require_arg(args, 0)?, "input")? {
                Ok(s) => s,
                Err(outcome) => return Ok(outcome),
            };
            let pattern = match expect_non_null_string(ctx, require_arg(args, 1)?, "pattern")? {
                Ok(s) => s,
                Err(outcome) => return Ok(outcome),
            };
            let opts = if sig.params.len() == 3 {
                require_arg(args, 2)?.expect_i32("Regex.IsMatch(..., RegexOptions)")?
            } else {
                0
            };
            let compiled = match compile_regex(&pattern, opts) {
                Ok(c) => c,
                Err(err_msg) => {
                    return Ok(CoreLibOutcome::throw_with_message(
                        BuiltInExceptionKind::RegexParseException,
                        format!("Invalid pattern '{pattern}': {err_msg}"),
                    ));
                }
            };
            let chars: Vec<char> = input.chars().collect();
            let matched = find_first_match(&compiled, &chars, 0).is_some();
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(i32::from(
                matched,
            )))))
        }
        (
            "Match",
            [ElementType::String, ElementType::String]
            | [ElementType::String, ElementType::String, _],
        ) => {
            let input = match expect_non_null_string(ctx, require_arg(args, 0)?, "input")? {
                Ok(s) => s,
                Err(outcome) => return Ok(outcome),
            };
            let pattern = match expect_non_null_string(ctx, require_arg(args, 1)?, "pattern")? {
                Ok(s) => s,
                Err(outcome) => return Ok(outcome),
            };
            let opts = if sig.params.len() == 3 {
                require_arg(args, 2)?.expect_i32("Regex.Match(..., RegexOptions)")?
            } else {
                0
            };
            let compiled = match compile_regex(&pattern, opts) {
                Ok(c) => c,
                Err(err_msg) => {
                    return Ok(CoreLibOutcome::throw_with_message(
                        BuiltInExceptionKind::RegexParseException,
                        format!("Invalid pattern '{pattern}': {err_msg}"),
                    ));
                }
            };
            let m_ref = alloc_match_object(ctx, &compiled, &pattern, &input, 0, &roots)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(m_ref))))
        }
        (
            "Matches",
            [ElementType::String, ElementType::String]
            | [ElementType::String, ElementType::String, _],
        ) => {
            let input = match expect_non_null_string(ctx, require_arg(args, 0)?, "input")? {
                Ok(s) => s,
                Err(outcome) => return Ok(outcome),
            };
            let pattern = match expect_non_null_string(ctx, require_arg(args, 1)?, "pattern")? {
                Ok(s) => s,
                Err(outcome) => return Ok(outcome),
            };
            let opts = if sig.params.len() == 3 {
                require_arg(args, 2)?.expect_i32("Regex.Matches(..., RegexOptions)")?
            } else {
                0
            };
            let compiled = match compile_regex(&pattern, opts) {
                Ok(c) => c,
                Err(err_msg) => {
                    return Ok(CoreLibOutcome::throw_with_message(
                        BuiltInExceptionKind::RegexParseException,
                        format!("Invalid pattern '{pattern}': {err_msg}"),
                    ));
                }
            };
            let mc_ref = alloc_matches_collection(ctx, &compiled, &pattern, &input, 0, &roots)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(mc_ref))))
        }
        (
            "Replace",
            [
                ElementType::String,
                ElementType::String,
                ElementType::String,
            ]
            | [
                ElementType::String,
                ElementType::String,
                ElementType::String,
                _,
            ],
        ) => {
            let input = match expect_non_null_string(ctx, require_arg(args, 0)?, "input")? {
                Ok(s) => s,
                Err(outcome) => return Ok(outcome),
            };
            let pattern = match expect_non_null_string(ctx, require_arg(args, 1)?, "pattern")? {
                Ok(s) => s,
                Err(outcome) => return Ok(outcome),
            };
            let replacement =
                match expect_non_null_string(ctx, require_arg(args, 2)?, "replacement")? {
                    Ok(s) => s,
                    Err(outcome) => return Ok(outcome),
                };
            let opts = if sig.params.len() == 4 {
                require_arg(args, 3)?.expect_i32("Regex.Replace(..., RegexOptions)")?
            } else {
                0
            };
            let compiled = match compile_regex(&pattern, opts) {
                Ok(c) => c,
                Err(err_msg) => {
                    return Ok(CoreLibOutcome::throw_with_message(
                        BuiltInExceptionKind::RegexParseException,
                        format!("Invalid pattern '{pattern}': {err_msg}"),
                    ));
                }
            };
            let result = regex_replace_str(&compiled, &input, &replacement, None);
            ctx.maybe_gc(&roots)?;
            let s_ref = ctx.heap.alloc_string(result)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(s_ref))))
        }
        (
            "Split",
            [ElementType::String, ElementType::String]
            | [ElementType::String, ElementType::String, _],
        ) => {
            let input = match expect_non_null_string(ctx, require_arg(args, 0)?, "input")? {
                Ok(s) => s,
                Err(outcome) => return Ok(outcome),
            };
            let pattern = match expect_non_null_string(ctx, require_arg(args, 1)?, "pattern")? {
                Ok(s) => s,
                Err(outcome) => return Ok(outcome),
            };
            let opts = if sig.params.len() == 3 {
                require_arg(args, 2)?.expect_i32("Regex.Split(..., RegexOptions)")?
            } else {
                0
            };
            let compiled = match compile_regex(&pattern, opts) {
                Ok(c) => c,
                Err(err_msg) => {
                    return Ok(CoreLibOutcome::throw_with_message(
                        BuiltInExceptionKind::RegexParseException,
                        format!("Invalid pattern '{pattern}': {err_msg}"),
                    ));
                }
            };
            let parts = regex_split_str(&compiled, &input, None);
            let arr_ref = alloc_string_array(ctx, &parts, &roots)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                arr_ref,
            ))))
        }
        ("Escape", [ElementType::String]) => {
            let input = match expect_non_null_string(ctx, require_arg(args, 0)?, "str")? {
                Ok(s) => s,
                Err(outcome) => return Ok(outcome),
            };
            let escaped = regex_escape(&input);
            ctx.maybe_gc(&roots)?;
            let s_ref = ctx.heap.alloc_string(escaped)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(s_ref))))
        }
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}

#[allow(clippy::too_many_lines)]
pub(crate) fn dispatch_regex_instance(
    ctx: &mut CoreLibContext<'_>,
    method_name: &str,
    sig: &MethodSig,
    receiver: CoreValue,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    let CoreValue::ObjectRef(rx_ref) = receiver else {
        if receiver == CoreValue::Null {
            return Ok(CoreLibOutcome::throw(
                BuiltInExceptionKind::NullReferenceException,
            ));
        }
        return Err(ForgeError::runtime(
            509,
            format!("Regex::{method_name} requires object receiver, found {receiver}"),
        ));
    };
    let (pattern, options) = match ctx.heap.get(rx_ref)? {
        HeapObject::Regex { pattern, options } => (pattern.clone(), *options),
        other => {
            return Err(ForgeError::runtime(
                506,
                format!("expected Regex, found {}", other.runtime_type_id()),
            ));
        }
    };
    let roots = collect_roots(Some(receiver), args);

    match (method_name, sig.params.as_slice()) {
        ("ToString", []) => {
            ctx.maybe_gc(&roots)?;
            let s_ref = ctx.heap.alloc_string(pattern)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(s_ref))))
        }
        ("get_Options", []) => Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(options)))),
        ("IsMatch", [ElementType::String]) => {
            let input = match expect_non_null_string(ctx, require_arg(args, 0)?, "input")? {
                Ok(s) => s,
                Err(outcome) => return Ok(outcome),
            };
            let compiled = compile_regex(&pattern, options)
                .map_err(|e| ForgeError::runtime(549, format!("Regex recompile failed: {e}")))?;
            let chars: Vec<char> = input.chars().collect();
            let matched = find_first_match(&compiled, &chars, 0).is_some();
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(i32::from(
                matched,
            )))))
        }
        ("IsMatch", [ElementType::String, ElementType::I4]) => {
            let input = match expect_non_null_string(ctx, require_arg(args, 0)?, "input")? {
                Ok(s) => s,
                Err(outcome) => return Ok(outcome),
            };
            let startat = require_arg(args, 1)?.expect_i32("Regex.IsMatch(string, int)")?;
            let chars: Vec<char> = input.chars().collect();
            let Ok(start_u16) = usize::try_from(startat) else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentOutOfRangeException,
                ));
            };
            let Some(start_ch) = utf16_offset_to_char_index(&chars, start_u16) else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentOutOfRangeException,
                ));
            };
            let compiled = compile_regex(&pattern, options)
                .map_err(|e| ForgeError::runtime(549, format!("Regex recompile failed: {e}")))?;
            let matched = find_first_match(&compiled, &chars, start_ch).is_some();
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(i32::from(
                matched,
            )))))
        }
        ("Match", [ElementType::String]) => {
            let input = match expect_non_null_string(ctx, require_arg(args, 0)?, "input")? {
                Ok(s) => s,
                Err(outcome) => return Ok(outcome),
            };
            let compiled = compile_regex(&pattern, options)
                .map_err(|e| ForgeError::runtime(549, format!("Regex recompile failed: {e}")))?;
            let m_ref = alloc_match_object(ctx, &compiled, &pattern, &input, 0, &roots)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(m_ref))))
        }
        ("Match", [ElementType::String, ElementType::I4]) => {
            let input = match expect_non_null_string(ctx, require_arg(args, 0)?, "input")? {
                Ok(s) => s,
                Err(outcome) => return Ok(outcome),
            };
            let startat = require_arg(args, 1)?.expect_i32("Regex.Match(string, int)")?;
            let chars: Vec<char> = input.chars().collect();
            let Ok(start_u16) = usize::try_from(startat) else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentOutOfRangeException,
                ));
            };
            let Some(start_ch) = utf16_offset_to_char_index(&chars, start_u16) else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentOutOfRangeException,
                ));
            };
            let compiled = compile_regex(&pattern, options)
                .map_err(|e| ForgeError::runtime(549, format!("Regex recompile failed: {e}")))?;
            let m_ref = alloc_match_object(ctx, &compiled, &pattern, &input, start_ch, &roots)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(m_ref))))
        }
        ("Matches", [ElementType::String]) => {
            let input = match expect_non_null_string(ctx, require_arg(args, 0)?, "input")? {
                Ok(s) => s,
                Err(outcome) => return Ok(outcome),
            };
            let compiled = compile_regex(&pattern, options)
                .map_err(|e| ForgeError::runtime(549, format!("Regex recompile failed: {e}")))?;
            let mc_ref = alloc_matches_collection(ctx, &compiled, &pattern, &input, 0, &roots)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(mc_ref))))
        }
        ("Matches", [ElementType::String, ElementType::I4]) => {
            let input = match expect_non_null_string(ctx, require_arg(args, 0)?, "input")? {
                Ok(s) => s,
                Err(outcome) => return Ok(outcome),
            };
            let startat = require_arg(args, 1)?.expect_i32("Regex.Matches(string, int)")?;
            let chars: Vec<char> = input.chars().collect();
            let Ok(start_u16) = usize::try_from(startat) else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentOutOfRangeException,
                ));
            };
            let Some(start_ch) = utf16_offset_to_char_index(&chars, start_u16) else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentOutOfRangeException,
                ));
            };
            let compiled = compile_regex(&pattern, options)
                .map_err(|e| ForgeError::runtime(549, format!("Regex recompile failed: {e}")))?;
            let mc_ref =
                alloc_matches_collection(ctx, &compiled, &pattern, &input, start_ch, &roots)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(mc_ref))))
        }
        ("Replace", [ElementType::String, ElementType::String]) => {
            let input = match expect_non_null_string(ctx, require_arg(args, 0)?, "input")? {
                Ok(s) => s,
                Err(outcome) => return Ok(outcome),
            };
            let replacement =
                match expect_non_null_string(ctx, require_arg(args, 1)?, "replacement")? {
                    Ok(s) => s,
                    Err(outcome) => return Ok(outcome),
                };
            let compiled = compile_regex(&pattern, options)
                .map_err(|e| ForgeError::runtime(549, format!("Regex recompile failed: {e}")))?;
            let result = regex_replace_str(&compiled, &input, &replacement, None);
            ctx.maybe_gc(&roots)?;
            let s_ref = ctx.heap.alloc_string(result)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(s_ref))))
        }
        ("Replace", [ElementType::String, ElementType::String, ElementType::I4]) => {
            let input = match expect_non_null_string(ctx, require_arg(args, 0)?, "input")? {
                Ok(s) => s,
                Err(outcome) => return Ok(outcome),
            };
            let replacement =
                match expect_non_null_string(ctx, require_arg(args, 1)?, "replacement")? {
                    Ok(s) => s,
                    Err(outcome) => return Ok(outcome),
                };
            let count = require_arg(args, 2)?.expect_i32("Regex.Replace(string, string, int)")?;
            let max_count = if count < 0 {
                None
            } else {
                Some(usize::try_from(count).unwrap_or(0))
            };
            let compiled = compile_regex(&pattern, options)
                .map_err(|e| ForgeError::runtime(549, format!("Regex recompile failed: {e}")))?;
            let result = regex_replace_str(&compiled, &input, &replacement, max_count);
            ctx.maybe_gc(&roots)?;
            let s_ref = ctx.heap.alloc_string(result)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(s_ref))))
        }
        ("Split", [ElementType::String]) => {
            let input = match expect_non_null_string(ctx, require_arg(args, 0)?, "input")? {
                Ok(s) => s,
                Err(outcome) => return Ok(outcome),
            };
            let compiled = compile_regex(&pattern, options)
                .map_err(|e| ForgeError::runtime(549, format!("Regex recompile failed: {e}")))?;
            let parts = regex_split_str(&compiled, &input, None);
            let arr_ref = alloc_string_array(ctx, &parts, &roots)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                arr_ref,
            ))))
        }
        ("Split", [ElementType::String, ElementType::I4]) => {
            let input = match expect_non_null_string(ctx, require_arg(args, 0)?, "input")? {
                Ok(s) => s,
                Err(outcome) => return Ok(outcome),
            };
            let count = require_arg(args, 1)?.expect_i32("Regex.Split(string, int)")?;
            if count < 0 {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentOutOfRangeException,
                ));
            }
            let max_count = if count == 0 {
                None
            } else {
                Some(usize::try_from(count).unwrap_or(0))
            };
            let compiled = compile_regex(&pattern, options)
                .map_err(|e| ForgeError::runtime(549, format!("Regex recompile failed: {e}")))?;
            let parts = regex_split_str(&compiled, &input, max_count);
            let arr_ref = alloc_string_array(ctx, &parts, &roots)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                arr_ref,
            ))))
        }
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}

// ============================================================================
// Match / Group / Capture / GroupCollection / MatchCollection Dispatch
// ============================================================================

pub(crate) fn dispatch_match_static(
    ctx: &mut CoreLibContext<'_>,
    method_name: &str,
    sig: &MethodSig,
) -> Result<CoreLibOutcome> {
    if method_name == "get_Empty" && sig.params.is_empty() {
        ctx.maybe_gc(&[])?;
        let empty = ctx.heap.alloc_regex_match(
            false,
            String::new(),
            0,
            0,
            vec![RegexGroupData {
                success: false,
                value: String::new(),
                index: 0,
                length: 0,
            }],
            1,
            String::new(),
            0,
        )?;
        return Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(empty))));
    }
    Ok(CoreLibOutcome::NotHandled)
}

#[allow(clippy::too_many_lines)]
pub(crate) fn dispatch_match_or_group_instance(
    ctx: &mut CoreLibContext<'_>,
    method_name: &str,
    sig: &MethodSig,
    receiver: CoreValue,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    let CoreValue::ObjectRef(obj_ref) = receiver else {
        if receiver == CoreValue::Null {
            return Ok(CoreLibOutcome::throw(
                BuiltInExceptionKind::NullReferenceException,
            ));
        }
        return Err(ForgeError::runtime(
            509,
            format!("Regex Match/Group::{method_name} requires object receiver, found {receiver}"),
        ));
    };
    let roots = collect_roots(Some(receiver), args);

    match (method_name, sig.params.as_slice()) {
        ("get_Success", []) => {
            let success = match ctx.heap.get(obj_ref)? {
                HeapObject::RegexMatch { success, .. } | HeapObject::RegexGroup { success, .. } => {
                    *success
                }
                other => {
                    return Err(ForgeError::runtime(
                        506,
                        format!(
                            "expected Regex Match/Group, found {}",
                            other.runtime_type_id()
                        ),
                    ));
                }
            };
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(i32::from(
                success,
            )))))
        }
        ("get_Value" | "ToString", []) => {
            let val = match ctx.heap.get(obj_ref)? {
                HeapObject::RegexMatch { groups, .. } => {
                    groups.first().map_or_else(String::new, |g| g.value.clone())
                }
                HeapObject::RegexGroup { value, .. } => value.clone(),
                other => {
                    return Err(ForgeError::runtime(
                        506,
                        format!(
                            "expected Regex Match/Group, found {}",
                            other.runtime_type_id()
                        ),
                    ));
                }
            };
            ctx.maybe_gc(&roots)?;
            let s_ref = ctx.heap.alloc_string(val)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(s_ref))))
        }
        ("get_Index", []) => {
            let index = match ctx.heap.get(obj_ref)? {
                HeapObject::RegexMatch { index, .. } | HeapObject::RegexGroup { index, .. } => {
                    *index
                }
                other => {
                    return Err(ForgeError::runtime(
                        506,
                        format!(
                            "expected Regex Match/Group, found {}",
                            other.runtime_type_id()
                        ),
                    ));
                }
            };
            let idx_i32 = i32::try_from(index).unwrap_or(i32::MAX);
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(idx_i32))))
        }
        ("get_Length", []) => {
            let length = match ctx.heap.get(obj_ref)? {
                HeapObject::RegexMatch { length, .. } | HeapObject::RegexGroup { length, .. } => {
                    *length
                }
                other => {
                    return Err(ForgeError::runtime(
                        506,
                        format!(
                            "expected Regex Match/Group, found {}",
                            other.runtime_type_id()
                        ),
                    ));
                }
            };
            let len_i32 = i32::try_from(length).unwrap_or(i32::MAX);
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(len_i32))))
        }
        ("get_Groups", []) => {
            let groups = match ctx.heap.get(obj_ref)? {
                HeapObject::RegexMatch { groups, .. } => groups.clone(),
                other => {
                    return Err(ForgeError::runtime(
                        506,
                        format!("expected Regex Match, found {}", other.runtime_type_id()),
                    ));
                }
            };
            ctx.maybe_gc(&roots)?;
            let gc_ref = ctx.heap.alloc_regex_group_collection(groups)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(gc_ref))))
        }
        ("NextMatch", []) => {
            let (success, input, next_char_index, pattern, options) = match ctx.heap.get(obj_ref)? {
                HeapObject::RegexMatch {
                    success,
                    input,
                    next_char_index,
                    pattern,
                    options,
                    ..
                } => (
                    *success,
                    input.clone(),
                    *next_char_index,
                    pattern.clone(),
                    *options,
                ),
                other => {
                    return Err(ForgeError::runtime(
                        506,
                        format!("expected Regex Match, found {}", other.runtime_type_id()),
                    ));
                }
            };
            if !success {
                return Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                    obj_ref,
                ))));
            }
            let compiled = compile_regex(&pattern, options)
                .map_err(|e| ForgeError::runtime(549, format!("Regex NextMatch failed: {e}")))?;
            let next_ref =
                alloc_match_object(ctx, &compiled, &pattern, &input, next_char_index, &roots)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                next_ref,
            ))))
        }
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}

pub(crate) fn dispatch_group_collection_instance(
    ctx: &mut CoreLibContext<'_>,
    method_name: &str,
    sig: &MethodSig,
    receiver: CoreValue,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    let CoreValue::ObjectRef(gc_ref) = receiver else {
        if receiver == CoreValue::Null {
            return Ok(CoreLibOutcome::throw(
                BuiltInExceptionKind::NullReferenceException,
            ));
        }
        return Err(ForgeError::runtime(
            509,
            format!("GroupCollection::{method_name} requires object receiver, found {receiver}"),
        ));
    };
    let roots = collect_roots(Some(receiver), args);

    match (method_name, sig.params.as_slice()) {
        ("get_Count", []) => {
            let count = match ctx.heap.get(gc_ref)? {
                HeapObject::RegexGroupCollection { groups } => groups.len(),
                other => {
                    return Err(ForgeError::runtime(
                        506,
                        format!(
                            "expected GroupCollection, found {}",
                            other.runtime_type_id()
                        ),
                    ));
                }
            };
            let count_i32 = i32::try_from(count).unwrap_or(i32::MAX);
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(count_i32))))
        }
        ("get_Item", [ElementType::I4]) => {
            let idx = require_arg(args, 0)?.expect_i32("GroupCollection::get_Item(int)")?;
            let grp = match ctx.heap.get(gc_ref)? {
                HeapObject::RegexGroupCollection { groups } => usize::try_from(idx)
                    .ok()
                    .and_then(|i| groups.get(i).cloned()),
                other => {
                    return Err(ForgeError::runtime(
                        506,
                        format!(
                            "expected GroupCollection, found {}",
                            other.runtime_type_id()
                        ),
                    ));
                }
            };
            ctx.maybe_gc(&roots)?;
            let group_ref = match grp {
                Some(g) => ctx
                    .heap
                    .alloc_regex_group(g.success, g.value, g.index, g.length)?,
                None => ctx.heap.alloc_regex_group(false, String::new(), 0, 0)?,
            };
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                group_ref,
            ))))
        }
        ("GetEnumerator", []) => {
            let groups = match ctx.heap.get(gc_ref)? {
                HeapObject::RegexGroupCollection { groups } => groups.clone(),
                other => {
                    return Err(ForgeError::runtime(
                        506,
                        format!(
                            "expected GroupCollection, found {}",
                            other.runtime_type_id()
                        ),
                    ));
                }
            };
            let mut local_roots = roots;
            let mut items = Vec::with_capacity(groups.len());
            for g in groups {
                ctx.maybe_gc(&local_roots)?;
                let item_ref = ctx
                    .heap
                    .alloc_regex_group(g.success, g.value, g.index, g.length)?;
                local_roots.push(item_ref);
                items.push(ManagedValue::Object(item_ref));
            }
            ctx.maybe_gc(&local_roots)?;
            let enum_ref = ctx.heap.alloc_enumerator(
                TypeId::LINQ_ENUMERATOR,
                EnumeratorKind::Snapshot {
                    items,
                    index: 0,
                    current: ManagedValue::Null,
                },
            )?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                enum_ref,
            ))))
        }
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}

pub(crate) fn dispatch_match_collection_instance(
    ctx: &mut CoreLibContext<'_>,
    method_name: &str,
    sig: &MethodSig,
    receiver: CoreValue,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    let CoreValue::ObjectRef(mc_ref) = receiver else {
        if receiver == CoreValue::Null {
            return Ok(CoreLibOutcome::throw(
                BuiltInExceptionKind::NullReferenceException,
            ));
        }
        return Err(ForgeError::runtime(
            509,
            format!("MatchCollection::{method_name} requires object receiver, found {receiver}"),
        ));
    };
    let roots = collect_roots(Some(receiver), args);

    match (method_name, sig.params.as_slice()) {
        ("get_Count", []) => {
            let count = match ctx.heap.get(mc_ref)? {
                HeapObject::RegexMatchCollection { matches } => matches.len(),
                other => {
                    return Err(ForgeError::runtime(
                        506,
                        format!(
                            "expected MatchCollection, found {}",
                            other.runtime_type_id()
                        ),
                    ));
                }
            };
            let count_i32 = i32::try_from(count).unwrap_or(i32::MAX);
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(count_i32))))
        }
        ("get_Item", [ElementType::I4]) => {
            let idx = require_arg(args, 0)?.expect_i32("MatchCollection::get_Item(int)")?;
            let m_opt = match ctx.heap.get(mc_ref)? {
                HeapObject::RegexMatchCollection { matches } => usize::try_from(idx)
                    .ok()
                    .and_then(|i| matches.get(i).copied()),
                other => {
                    return Err(ForgeError::runtime(
                        506,
                        format!(
                            "expected MatchCollection, found {}",
                            other.runtime_type_id()
                        ),
                    ));
                }
            };
            match m_opt {
                Some(item_ref) => Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                    item_ref,
                )))),
                None => Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentOutOfRangeException,
                )),
            }
        }
        ("GetEnumerator", []) => {
            ctx.maybe_gc(&roots)?;
            let enum_ref = ctx.heap.alloc_enumerator(
                TypeId::LINQ_ENUMERATOR,
                EnumeratorKind::Collection {
                    source: mc_ref,
                    index: 0,
                    current: ManagedValue::Null,
                },
            )?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                enum_ref,
            ))))
        }
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}
