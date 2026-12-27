//! Pure-safe XML 1.0 DOM (`System.Xml.Linq`: `XDocument`, `XElement`, `XAttribute`, `XName`)
//! for `ForgeCLR` (`Phase 20C`).
//!
//! Zero external crates and `#![forbid(unsafe_code)]`. Supports XML 1.0 elements, single- and
//! double-quoted attributes, self-closing tags, XML declarations (`<?xml ...?>`), comments
//! (`<!-- ... -->`), CDATA sections (`<![CDATA[...]]>`), predefined XML entities (`&lt;`,
//! `&gt;`, `&amp;`, `&quot;`, `&apos;`), and decimal/hexadecimal numeric character references
//! (`&#65;`, `&#x41;`), throwing catchable `System.Xml.XmlException` on malformed XML.

use forge_eh::BuiltInExceptionKind;
use forge_foundation::{ForgeError, Result};
use forge_gc::{ArrayElementKind, GcHeap, GcRef, HeapObject, ManagedValue, TypeId, XmlChild};
use forge_metadata::{ElementType, MethodSig};

use crate::decimal::ForgeDecimal;
use crate::float::{format_f32_invariant, format_f64_invariant};
use crate::object::format_boxed_value;
use crate::{
    CoreLibContext, CoreLibOutcome, CoreValue, PLATFORM_NEWLINE, collect_roots, require_arg,
};

const MAX_XML_DEPTH: usize = 256;

// ============================================================================
// Parsed XML 1.0 Intermediate Representation (Pure-Safe, Zero External Crates)
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq)]
struct ParsedElement {
    name: String,
    attributes: Vec<(String, String)>,
    children: Vec<ParsedChild>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum ParsedChild {
    Element(ParsedElement),
    Text(String),
    CData(String),
    Comment(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ParsedDocument {
    declaration: Option<(String, Option<String>, Option<String>)>,
    children: Vec<ParsedChild>,
    root_index: usize,
}

fn normalize_line_endings(input: &str) -> String {
    let trimmed = input.strip_prefix('\u{FEFF}').unwrap_or(input);
    let mut out = String::with_capacity(trimmed.len());
    let mut chars = trimmed.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\r' {
            if chars.peek() == Some(&'\n') {
                let _ = chars.next();
            }
            out.push('\n');
        } else {
            out.push(ch);
        }
    }
    out
}

const fn is_xml_whitespace(ch: char) -> bool {
    matches!(ch, ' ' | '\t' | '\n' | '\r')
}

const fn is_valid_xml_char(cp: u32) -> bool {
    matches!(
        cp,
        0x09 | 0x0A | 0x0D | 0x20..=0xD7FF | 0xE000..=0xFFFD | 0x10000..=0x10_FFFF
    )
}

fn is_xml_name_start_char(ch: char) -> bool {
    ch.is_ascii_alphabetic()
        || ch == '_'
        || ch == ':'
        || matches!(
            ch as u32,
            0xC0..=0xD6
                | 0xD8..=0xF6
                | 0xF8..=0x2FF
                | 0x370..=0x37D
                | 0x37F..=0x1FFF
                | 0x200C..=0x200D
                | 0x2070..=0x218F
                | 0x2C00..=0x2FEF
                | 0x3001..=0xD7FF
                | 0xF900..=0xFDCF
                | 0xFDF0..=0xFFFD
                | 0x10000..=0xEFFFF
        )
}

fn is_xml_name_char(ch: char) -> bool {
    is_xml_name_start_char(ch)
        || ch.is_ascii_digit()
        || ch == '-'
        || ch == '.'
        || ch == '\u{00B7}'
        || matches!(ch as u32, 0x0300..=0x036F | 0x203F..=0x2040)
}

struct XmlParser<'a> {
    src: &'a str,
    pos: usize,
}

impl<'a> XmlParser<'a> {
    const fn new(src: &'a str) -> Self {
        Self { src, pos: 0 }
    }

    fn rest(&self) -> &'a str {
        &self.src[self.pos..]
    }

    const fn is_eof(&self) -> bool {
        self.pos >= self.src.len()
    }

    fn peek(&self) -> Option<char> {
        self.rest().chars().next()
    }

    fn starts_with(&self, pat: &str) -> bool {
        self.rest().starts_with(pat)
    }

    fn bump(&mut self) -> Option<char> {
        let ch = self.peek()?;
        self.pos += ch.len_utf8();
        Some(ch)
    }

    fn skip_ws(&mut self) -> bool {
        let start = self.pos;
        while let Some(ch) = self.peek() {
            if is_xml_whitespace(ch) {
                self.pos += ch.len_utf8();
            } else {
                break;
            }
        }
        self.pos > start
    }

    fn parse_document(mut self) -> core::result::Result<ParsedDocument, String> {
        let mut declaration = None;
        if self.starts_with("<?xml")
            && self
                .rest()
                .get(5..)
                .and_then(|s| s.chars().next())
                .is_some_and(|ch| is_xml_whitespace(ch) || ch == '?')
        {
            declaration = Some(self.parse_xml_declaration()?);
        }

        let mut children = Vec::new();
        let mut root_index: Option<usize> = None;

        loop {
            self.skip_ws();
            if self.is_eof() {
                break;
            }
            if self.starts_with("<!--") {
                children.push(ParsedChild::Comment(self.parse_comment()?));
            } else if self.starts_with("<?") {
                if self.starts_with("<?xml")
                    && self
                        .rest()
                        .get(5..)
                        .and_then(|s| s.chars().next())
                        .is_some_and(|ch| is_xml_whitespace(ch) || ch == '?')
                {
                    return Err(String::from(
                        "Unexpected XML declaration. The XML declaration must be the first node in the document.",
                    ));
                }
                self.skip_processing_instruction()?;
            } else if self.starts_with("<![CDATA[") {
                return Err(String::from(
                    "CDATA section is not valid at the document root level.",
                ));
            } else if self.starts_with("</") {
                return Err(String::from(
                    "Unexpected end tag at the document root level.",
                ));
            } else if self.starts_with("<") {
                if root_index.is_some() {
                    return Err(String::from("There are multiple root elements."));
                }
                let elem = self.parse_element(0)?;
                root_index = Some(children.len());
                children.push(ParsedChild::Element(elem));
            } else {
                return Err(String::from("Data at the root level is invalid."));
            }
        }

        let Some(root_idx) = root_index else {
            return Err(String::from("Root element is missing."));
        };

        Ok(ParsedDocument {
            declaration,
            children,
            root_index: root_idx,
        })
    }

    fn parse_single_element(self) -> core::result::Result<ParsedElement, String> {
        let doc = self.parse_document()?;
        match doc.children.into_iter().nth(doc.root_index) {
            Some(ParsedChild::Element(e)) => Ok(e),
            _ => Err(String::from("Root element is missing.")),
        }
    }

    fn parse_xml_declaration(
        &mut self,
    ) -> core::result::Result<(String, Option<String>, Option<String>), String> {
        self.pos += 5; // consume "<?xml"
        let mut version: Option<String> = None;
        let mut encoding: Option<String> = None;
        let mut standalone: Option<String> = None;

        loop {
            let had_ws = self.skip_ws();
            if self.starts_with("?>") {
                self.pos += 2;
                break;
            }
            if self.is_eof() {
                return Err(String::from("Unexpected end of file in XML declaration."));
            }
            if !had_ws {
                return Err(String::from(
                    "Expected whitespace between attributes in XML declaration.",
                ));
            }
            let attr_name = self.parse_name()?;
            self.skip_ws();
            if self.bump() != Some('=') {
                return Err(String::from(
                    "Expected '=' after attribute name in XML declaration.",
                ));
            }
            self.skip_ws();
            let val = self.parse_quoted_literal()?;
            match attr_name.as_str() {
                "version" if version.is_none() && encoding.is_none() && standalone.is_none() => {
                    if val != "1.0" && val != "1.1" {
                        return Err(format!("Unsupported XML version '{val}'."));
                    }
                    version = Some(val);
                }
                "encoding" if version.is_some() && encoding.is_none() && standalone.is_none() => {
                    if val.is_empty() {
                        return Err(String::from("Empty encoding in XML declaration."));
                    }
                    encoding = Some(val);
                }
                "standalone" if version.is_some() && standalone.is_none() => {
                    if val != "yes" && val != "no" {
                        return Err(format!(
                            "Invalid standalone value '{val}' in XML declaration."
                        ));
                    }
                    standalone = Some(val);
                }
                _ => {
                    return Err(format!(
                        "Invalid or out-of-order attribute '{attr_name}' in XML declaration."
                    ));
                }
            }
        }

        let Some(ver) = version else {
            return Err(String::from(
                "XML declaration is missing required 'version' attribute.",
            ));
        };
        Ok((ver, encoding, standalone))
    }

    fn skip_processing_instruction(&mut self) -> core::result::Result<(), String> {
        self.pos += 2; // consume "<?"
        let _target = self.parse_name()?;
        if let Some(end) = self.rest().find("?>") {
            self.pos += end + 2;
            Ok(())
        } else {
            Err(String::from("Unterminated processing instruction."))
        }
    }

    fn parse_comment(&mut self) -> core::result::Result<String, String> {
        self.pos += 4; // consume "<!--"
        let Some(end) = self.rest().find("-->") else {
            return Err(String::from("Unterminated XML comment."));
        };
        let body = &self.rest()[..end];
        if body.contains("--") || body.ends_with('-') {
            return Err(String::from(
                "An XML comment cannot contain '--', and '-' cannot be the last character.",
            ));
        }
        let text = body.to_owned();
        self.pos += end + 3;
        Ok(text)
    }

    fn parse_cdata(&mut self) -> core::result::Result<String, String> {
        self.pos += 9; // consume "<![CDATA["
        let Some(end) = self.rest().find("]]>") else {
            return Err(String::from("Unterminated CDATA section."));
        };
        let text = self.rest()[..end].to_owned();
        self.pos += end + 3;
        Ok(text)
    }

    fn parse_name(&mut self) -> core::result::Result<String, String> {
        let start = self.pos;
        match self.peek() {
            Some(ch) if is_xml_name_start_char(ch) => {
                self.pos += ch.len_utf8();
            }
            Some(ch) => {
                return Err(format!("Name cannot begin with the '{ch}' character."));
            }
            None => {
                return Err(String::from("Unexpected end of file while parsing name."));
            }
        }
        while let Some(ch) = self.peek() {
            if is_xml_name_char(ch) {
                self.pos += ch.len_utf8();
            } else {
                break;
            }
        }
        Ok(self.src[start..self.pos].to_owned())
    }

    fn parse_quoted_literal(&mut self) -> core::result::Result<String, String> {
        let Some(quote @ ('"' | '\'')) = self.bump() else {
            return Err(String::from("Expected '\"' or ''' around attribute value."));
        };
        let start = self.pos;
        while let Some(ch) = self.peek() {
            if ch == quote {
                let s = self.src[start..self.pos].to_owned();
                self.pos += 1;
                return Ok(s);
            }
            self.pos += ch.len_utf8();
        }
        Err(String::from("Unterminated quoted literal."))
    }

    fn parse_attribute_value(&mut self) -> core::result::Result<String, String> {
        let Some(quote @ ('"' | '\'')) = self.bump() else {
            return Err(String::from("Expected '\"' or ''' around attribute value."));
        };
        let mut out = String::new();
        while let Some(ch) = self.bump() {
            if ch == quote {
                return Ok(out);
            }
            match ch {
                '<' => {
                    return Err(String::from(
                        "'<' is an unexpected token inside an attribute value.",
                    ));
                }
                '&' => {
                    out.push(self.parse_entity_ref()?);
                }
                '\t' | '\n' | '\r' => {
                    // XML 1.0 §3.3.3 attribute-value normalization.
                    out.push(' ');
                }
                other => out.push(other),
            }
        }
        Err(String::from("Unterminated attribute value."))
    }

    fn parse_entity_ref(&mut self) -> core::result::Result<char, String> {
        let Some(semi) = self.rest().find(';') else {
            return Err(String::from(
                "Reference to undeclared or unterminated entity.",
            ));
        };
        let body = &self.rest()[..semi];
        self.pos += semi + 1;
        match body {
            "lt" => Ok('<'),
            "gt" => Ok('>'),
            "amp" => Ok('&'),
            "quot" => Ok('"'),
            "apos" => Ok('\''),
            s if s.starts_with("#x") => {
                let hex = &s[2..];
                if hex.is_empty() || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
                    return Err(format!("Invalid hexadecimal character reference '&#{s};'."));
                }
                let cp = u32::from_str_radix(hex, 16)
                    .map_err(|_| format!("Character reference '&#{s};' out of range."))?;
                if !is_valid_xml_char(cp) {
                    return Err(format!(
                        "Character reference '&#{s};' is not a valid XML 1.0 character."
                    ));
                }
                char::from_u32(cp).ok_or_else(|| format!("Invalid Unicode scalar value '&#{s};'."))
            }
            s if s.starts_with('#') => {
                let dec = &s[1..];
                if dec.is_empty() || !dec.bytes().all(|b| b.is_ascii_digit()) {
                    return Err(format!("Invalid decimal character reference '&#{s};'."));
                }
                let cp = dec
                    .parse::<u32>()
                    .map_err(|_| format!("Character reference '&#{s};' out of range."))?;
                if !is_valid_xml_char(cp) {
                    return Err(format!(
                        "Character reference '&#{s};' is not a valid XML 1.0 character."
                    ));
                }
                char::from_u32(cp).ok_or_else(|| format!("Invalid Unicode scalar value '&#{s};'."))
            }
            other => Err(format!("Reference to undeclared entity '{other}'.")),
        }
    }

    fn parse_element(&mut self, depth: usize) -> core::result::Result<ParsedElement, String> {
        if depth > MAX_XML_DEPTH {
            return Err(String::from("Maximum XML element nesting depth exceeded."));
        }
        if self.bump() != Some('<') {
            return Err(String::from("Expected '<' to start element."));
        }
        let name = self.parse_name()?;
        let mut attributes: Vec<(String, String)> = Vec::new();

        loop {
            let had_ws = self.skip_ws();
            if self.starts_with("/>") {
                self.pos += 2;
                return Ok(ParsedElement {
                    name,
                    attributes,
                    children: Vec::new(),
                });
            }
            if self.starts_with(">") {
                self.pos += 1;
                break;
            }
            if self.is_eof() {
                return Err(format!("Unexpected end of file inside '<{name}>' tag."));
            }
            if !had_ws {
                return Err(format!(
                    "Expected whitespace before attribute in '<{name}>'."
                ));
            }
            let attr_name = self.parse_name()?;
            self.skip_ws();
            if self.bump() != Some('=') {
                return Err(format!(
                    "Expected '=' after attribute name '{attr_name}' in '<{name}>'."
                ));
            }
            self.skip_ws();
            let attr_val = self.parse_attribute_value()?;
            if attributes
                .iter()
                .any(|(existing, _)| existing == &attr_name)
            {
                return Err(format!("'{attr_name}' is a duplicate attribute name."));
            }
            attributes.push((attr_name, attr_val));
        }

        let mut children: Vec<ParsedChild> = Vec::new();
        loop {
            if self.is_eof() {
                return Err(format!(
                    "Unexpected end of file has occurred. The following elements are not closed: {name}."
                ));
            }
            if self.starts_with("</") {
                self.pos += 2;
                let close_name = self.parse_name()?;
                self.skip_ws();
                if self.bump() != Some('>') {
                    return Err(format!("Expected '>' to close '</{close_name}'."));
                }
                if close_name != name {
                    return Err(format!(
                        "The '{name}' start tag does not match the end tag of '{close_name}'."
                    ));
                }
                break;
            }
            if self.starts_with("<!--") {
                children.push(ParsedChild::Comment(self.parse_comment()?));
            } else if self.starts_with("<![CDATA[") {
                children.push(ParsedChild::CData(self.parse_cdata()?));
            } else if self.starts_with("<?") {
                self.skip_processing_instruction()?;
            } else if self.starts_with("<") {
                let child = self.parse_element(depth + 1)?;
                children.push(ParsedChild::Element(child));
            } else {
                let text = self.parse_text()?;
                if !text.chars().all(is_xml_whitespace) {
                    if let Some(ParsedChild::Text(prev)) = children.last_mut() {
                        prev.push_str(&text);
                    } else {
                        children.push(ParsedChild::Text(text));
                    }
                }
            }
        }

        Ok(ParsedElement {
            name,
            attributes,
            children,
        })
    }

    fn parse_text(&mut self) -> core::result::Result<String, String> {
        let mut out = String::new();
        while let Some(ch) = self.peek() {
            if ch == '<' {
                break;
            }
            if self.starts_with("]]>") {
                return Err(String::from("']]>' is not allowed in character data."));
            }
            let _ = self.bump();
            if ch == '&' {
                out.push(self.parse_entity_ref()?);
            } else {
                out.push(ch);
            }
        }
        Ok(out)
    }
}

/// Parses an XML 1.0 document string into a [`ParsedDocument`].
fn parse_xml_document_ir(input: &str) -> core::result::Result<ParsedDocument, String> {
    let normalized = normalize_line_endings(input);
    XmlParser::new(&normalized).parse_document()
}

/// Parses an XML 1.0 element string into a [`ParsedElement`].
fn parse_xml_element_ir(input: &str) -> core::result::Result<ParsedElement, String> {
    let normalized = normalize_line_endings(input);
    XmlParser::new(&normalized).parse_single_element()
}

// ============================================================================
// Heap Allocation & XML Serialization / Formatting
// ============================================================================

fn parse_expanded_xname(expanded: &str) -> core::result::Result<(String, String), String> {
    if expanded.is_empty() {
        return Err(String::from("Expanded XML name cannot be empty."));
    }
    if let Some(rest) = expanded.strip_prefix('{') {
        let Some(close) = rest.find('}') else {
            return Err(format!("Invalid expanded XML name '{expanded}'."));
        };
        let ns = &rest[..close];
        let local = &rest[close + 1..];
        if local.is_empty() || !is_valid_xml_local_name(local) {
            return Err(format!("Invalid local name '{local}' in '{expanded}'."));
        }
        Ok((local.to_owned(), ns.to_owned()))
    } else {
        if !is_valid_xml_local_name(expanded) {
            return Err(format!("Invalid XML name '{expanded}'."));
        }
        Ok((expanded.to_owned(), String::new()))
    }
}

fn is_valid_xml_local_name(name: &str) -> bool {
    let mut chars = name.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    is_xml_name_start_char(first) && chars.all(is_xml_name_char)
}

fn allocate_parsed_element(heap: &mut GcHeap, elem: &ParsedElement) -> Result<GcRef> {
    let name_ref = heap.alloc_xml_name(elem.name.as_str(), "")?;
    let mut attr_refs = Vec::with_capacity(elem.attributes.len());
    for (k, v) in &elem.attributes {
        let k_ref = heap.alloc_xml_name(k.as_str(), "")?;
        let a_ref = heap.alloc_xml_attribute(k_ref, v.as_str())?;
        attr_refs.push(a_ref);
    }
    let mut child_nodes = Vec::with_capacity(elem.children.len());
    for ch in &elem.children {
        match ch {
            ParsedChild::Element(sub) => {
                let sub_ref = allocate_parsed_element(heap, sub)?;
                child_nodes.push(XmlChild::Element(sub_ref));
            }
            ParsedChild::Text(t) => child_nodes.push(XmlChild::Text(t.clone())),
            ParsedChild::CData(c) => child_nodes.push(XmlChild::CData(c.clone())),
            ParsedChild::Comment(c) => child_nodes.push(XmlChild::Comment(c.clone())),
        }
    }
    heap.alloc_xml_element(name_ref, attr_refs, child_nodes)
}

fn allocate_parsed_document(heap: &mut GcHeap, doc: &ParsedDocument) -> Result<GcRef> {
    let mut children = Vec::with_capacity(doc.children.len());
    let mut root_ref = None;
    for (idx, ch) in doc.children.iter().enumerate() {
        match ch {
            ParsedChild::Element(e) => {
                let er = allocate_parsed_element(heap, e)?;
                if idx == doc.root_index {
                    root_ref = Some(er);
                }
                children.push(XmlChild::Element(er));
            }
            ParsedChild::Text(t) => children.push(XmlChild::Text(t.clone())),
            ParsedChild::CData(c) => children.push(XmlChild::CData(c.clone())),
            ParsedChild::Comment(c) => children.push(XmlChild::Comment(c.clone())),
        }
    }
    heap.alloc_xml_document(doc.declaration.clone(), root_ref, children)
}

fn read_xname(heap: &GcHeap, r: GcRef) -> Result<(String, String)> {
    match heap.get(r)? {
        HeapObject::XmlName {
            local_name,
            namespace_name,
        } => Ok((local_name.clone(), namespace_name.clone())),
        other => Err(ForgeError::runtime(
            506,
            format!(
                "expected System.Xml.Linq.XName, found {}",
                other.runtime_type_id()
            ),
        )),
    }
}

fn format_xname_pair(local_name: &str, namespace_name: &str) -> String {
    if namespace_name.is_empty() {
        local_name.to_owned()
    } else {
        format!("{{{namespace_name}}}{local_name}")
    }
}

/// Checks equality between two `System.Xml.Linq.XName` heap objects.
pub(crate) fn xml_names_equal(heap: &GcHeap, a: GcRef, b: GcRef) -> bool {
    let Ok((la, na)) = read_xname(heap, a) else {
        return false;
    };
    let Ok((lb, nb)) = read_xname(heap, b) else {
        return false;
    };
    la == lb && na == nb
}

fn push_escaped_xml_text(s: &str, out: &mut String) {
    for ch in s.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            other => out.push(other),
        }
    }
}

fn push_escaped_xml_attr_value(s: &str, out: &mut String) {
    for ch in s.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\t' => out.push_str("&#x9;"),
            '\n' => out.push_str("&#xA;"),
            '\r' => out.push_str("&#xD;"),
            other => out.push(other),
        }
    }
}

fn collect_element_value(heap: &GcHeap, elem_ref: GcRef, out: &mut String, depth: usize) {
    if depth > MAX_XML_DEPTH {
        return;
    }
    let Ok(HeapObject::XmlElement { children, .. }) = heap.get(elem_ref) else {
        return;
    };
    let snapshot = children.clone();
    for ch in snapshot {
        match ch {
            XmlChild::Text(t) | XmlChild::CData(t) => out.push_str(&t),
            XmlChild::Element(sub) => collect_element_value(heap, sub, out, depth + 1),
            XmlChild::Comment(_) => {}
        }
    }
}

fn format_xattribute_to_buf(heap: &GcHeap, attr_ref: GcRef, out: &mut String) {
    let Ok(HeapObject::XmlAttribute { name, value }) = heap.get(attr_ref) else {
        return;
    };
    let name_ref = *name;
    let val = value.clone();
    let local = read_xname(heap, name_ref).map_or_else(|_| String::new(), |(l, _)| l);
    out.push_str(&local);
    out.push_str("=\"");
    push_escaped_xml_attr_value(&val, out);
    out.push('"');
}

fn format_xelement_to_buf(
    heap: &GcHeap,
    elem_ref: GcRef,
    indent: usize,
    disable_formatting: bool,
    out: &mut String,
) {
    if indent > MAX_XML_DEPTH {
        return;
    }
    let Ok(HeapObject::XmlElement {
        name,
        attributes,
        children,
    }) = heap.get(elem_ref)
    else {
        return;
    };
    let name_ref = *name;
    let attrs = attributes.clone();
    let kids = children.clone();
    let tag_name = read_xname(heap, name_ref).map_or_else(|_| String::new(), |(l, _)| l);

    out.push('<');
    out.push_str(&tag_name);
    for attr_ref in attrs {
        out.push(' ');
        format_xattribute_to_buf(heap, attr_ref, out);
    }

    if kids.is_empty() {
        if disable_formatting {
            out.push_str("/>");
        } else {
            out.push_str(" />");
        }
        return;
    }

    out.push('>');

    let has_text = kids
        .iter()
        .any(|c| matches!(c, XmlChild::Text(_) | XmlChild::CData(_)));
    let has_structural = kids
        .iter()
        .any(|c| matches!(c, XmlChild::Element(_) | XmlChild::Comment(_)));

    if disable_formatting || !has_structural || has_text {
        for ch in kids {
            match ch {
                XmlChild::Text(t) => push_escaped_xml_text(&t, out),
                XmlChild::CData(c) => {
                    out.push_str("<![CDATA[");
                    out.push_str(&c);
                    out.push_str("]]>");
                }
                XmlChild::Comment(c) => {
                    out.push_str("<!--");
                    out.push_str(&c);
                    out.push_str("-->");
                }
                XmlChild::Element(sub) => {
                    format_xelement_to_buf(heap, sub, indent + 1, true, out);
                }
            }
        }
    } else {
        for ch in kids {
            out.push_str(PLATFORM_NEWLINE);
            for _ in 0..=indent {
                out.push_str("  ");
            }
            match ch {
                XmlChild::Element(sub) => {
                    format_xelement_to_buf(heap, sub, indent + 1, false, out);
                }
                XmlChild::Comment(c) => {
                    out.push_str("<!--");
                    out.push_str(&c);
                    out.push_str("-->");
                }
                XmlChild::Text(t) => push_escaped_xml_text(&t, out),
                XmlChild::CData(c) => {
                    out.push_str("<![CDATA[");
                    out.push_str(&c);
                    out.push_str("]]>");
                }
            }
        }
        out.push_str(PLATFORM_NEWLINE);
        for _ in 0..indent {
            out.push_str("  ");
        }
    }

    out.push_str("</");
    out.push_str(&tag_name);
    out.push('>');
}

fn format_xdocument_to_buf(
    heap: &GcHeap,
    doc_ref: GcRef,
    disable_formatting: bool,
    out: &mut String,
) {
    let Ok(HeapObject::XmlDocument { children, .. }) = heap.get(doc_ref) else {
        return;
    };
    let kids = children.clone();
    for (idx, ch) in kids.into_iter().enumerate() {
        if idx > 0 && !disable_formatting {
            out.push_str(PLATFORM_NEWLINE);
        }
        match ch {
            XmlChild::Element(e) => format_xelement_to_buf(heap, e, 0, disable_formatting, out),
            XmlChild::Comment(c) => {
                out.push_str("<!--");
                out.push_str(&c);
                out.push_str("-->");
            }
            XmlChild::Text(t) => push_escaped_xml_text(&t, out),
            XmlChild::CData(c) => {
                out.push_str("<![CDATA[");
                out.push_str(&c);
                out.push_str("]]>");
            }
        }
    }
}

/// Formats an XML `HeapObject` (`XName`, `XAttribute`, `XElement`, `XDocument`) for `ToString()`.
pub(crate) fn format_xml_object_to_string(heap: &GcHeap, r: GcRef) -> String {
    match heap.get(r) {
        Ok(HeapObject::XmlName {
            local_name,
            namespace_name,
        }) => format_xname_pair(local_name, namespace_name),
        Ok(HeapObject::XmlAttribute { .. }) => {
            let mut out = String::new();
            format_xattribute_to_buf(heap, r, &mut out);
            out
        }
        Ok(HeapObject::XmlElement { .. }) => {
            let mut out = String::new();
            format_xelement_to_buf(heap, r, 0, false, &mut out);
            out
        }
        Ok(HeapObject::XmlDocument { .. }) => {
            let mut out = String::new();
            format_xdocument_to_buf(heap, r, false, &mut out);
            out
        }
        _ => String::new(),
    }
}

/// Formats a managed object into its canonical `.NET` XML string value (`XAttribute` / `XElement`
/// content), matching `XmlConvert.ToString` for booleans (`"true"`/`"false"`) and invariant
/// formatting for numbers.
fn format_xml_content_value(ctx: &CoreLibContext<'_>, val: CoreValue) -> Result<String> {
    match val {
        CoreValue::Null => Ok(String::new()),
        CoreValue::I32(v) => Ok(v.to_string()),
        CoreValue::I64(v) => Ok(v.to_string()),
        CoreValue::F32(bits) => Ok(format_f32_invariant(f32::from_bits(bits))),
        CoreValue::F64(bits) => Ok(format_f64_invariant(f64::from_bits(bits))),
        CoreValue::ObjectRef(r) => match ctx.heap.get(r)? {
            HeapObject::String(s) => Ok(s.clone()),
            HeapObject::Boxed {
                type_id: TypeId::BOOLEAN,
                value: ManagedValue::Bool(b),
            } => Ok(if *b {
                String::from("true")
            } else {
                String::from("false")
            }),
            HeapObject::Boxed { type_id, value } => Ok(format_boxed_value(*type_id, *value)),
            HeapObject::Decimal { lo, mid, hi, flags } => {
                Ok(ForgeDecimal::from_raw(*lo, *mid, *hi, *flags).format_invariant())
            }
            HeapObject::XmlName {
                local_name,
                namespace_name,
            } => Ok(format_xname_pair(local_name, namespace_name)),
            HeapObject::XmlAttribute { value, .. } => Ok(value.clone()),
            HeapObject::XmlElement { .. } => {
                let mut out = String::new();
                collect_element_value(ctx.heap, r, &mut out, 0);
                Ok(out)
            }
            other => Ok(ctx
                .types
                .get(other.runtime_type_id())
                .map_or("System.Object", |d| d.full_name.as_str())
                .to_owned()),
        },
        CoreValue::ByRef(target) => {
            let loaded = ctx.load_byref(target)?;
            format_xml_content_value(ctx, loaded)
        }
    }
}

fn add_content_to_element(
    ctx: &mut CoreLibContext<'_>,
    elem_ref: GcRef,
    content: CoreValue,
    depth: usize,
) -> Result<core::result::Result<(), CoreLibOutcome>> {
    if depth > MAX_XML_DEPTH {
        return Ok(Err(CoreLibOutcome::throw_with_message(
            BuiltInExceptionKind::InvalidOperationException,
            "Maximum XML content recursion depth exceeded.",
        )));
    }
    match content {
        CoreValue::Null => Ok(Ok(())),
        CoreValue::ObjectRef(r) => {
            let kind = match ctx.heap.get(r)? {
                HeapObject::XmlAttribute { name, .. } => Some((0u8, Some(*name), Vec::new())),
                HeapObject::XmlElement { .. } => Some((1u8, None, Vec::new())),
                HeapObject::String(_) => Some((2u8, None, Vec::new())),
                HeapObject::Array { elements, .. } => Some((3u8, None, elements.to_managed_vec())),
                HeapObject::List { items, .. } => Some((3u8, None, items.clone())),
                _ => None,
            };
            match kind {
                Some((0, Some(attr_name_ref), _)) => {
                    let dup = match ctx.heap.get(elem_ref)? {
                        HeapObject::XmlElement { attributes, .. } => attributes.iter().any(|&ar| {
                            ctx.heap
                                .get(ar)
                                .ok()
                                .and_then(|o| match o {
                                    HeapObject::XmlAttribute { name, .. } => Some(*name),
                                    _ => None,
                                })
                                .is_some_and(|n| xml_names_equal(ctx.heap, n, attr_name_ref))
                        }),
                        _ => false,
                    };
                    if dup {
                        return Ok(Err(CoreLibOutcome::throw_with_message(
                            BuiltInExceptionKind::InvalidOperationException,
                            "Duplicate attribute.",
                        )));
                    }
                    if let HeapObject::XmlElement { attributes, .. } = ctx.heap.get_mut(elem_ref)? {
                        attributes.push(r);
                    }
                    Ok(Ok(()))
                }
                Some((1, _, _)) => {
                    if let HeapObject::XmlElement { children, .. } = ctx.heap.get_mut(elem_ref)? {
                        children.push(XmlChild::Element(r));
                    }
                    Ok(Ok(()))
                }
                Some((2, _, _)) => {
                    let s = ctx.heap.get_string(r)?.to_owned();
                    if let HeapObject::XmlElement { children, .. } = ctx.heap.get_mut(elem_ref)? {
                        if let Some(XmlChild::Text(prev)) = children.last_mut() {
                            prev.push_str(&s);
                        } else {
                            children.push(XmlChild::Text(s));
                        }
                    }
                    Ok(Ok(()))
                }
                Some((3, _, items)) => {
                    for item in items {
                        if let Err(outcome) = add_content_to_element(
                            ctx,
                            elem_ref,
                            CoreValue::from_managed(item),
                            depth + 1,
                        )? {
                            return Ok(Err(outcome));
                        }
                    }
                    Ok(Ok(()))
                }
                _ => {
                    let text = format_xml_content_value(ctx, content)?;
                    if let HeapObject::XmlElement { children, .. } = ctx.heap.get_mut(elem_ref)? {
                        if let Some(XmlChild::Text(prev)) = children.last_mut() {
                            prev.push_str(&text);
                        } else {
                            children.push(XmlChild::Text(text));
                        }
                    }
                    Ok(Ok(()))
                }
            }
        }
        other => {
            let text = format_xml_content_value(ctx, other)?;
            if let HeapObject::XmlElement { children, .. } = ctx.heap.get_mut(elem_ref)? {
                if let Some(XmlChild::Text(prev)) = children.last_mut() {
                    prev.push_str(&text);
                } else {
                    children.push(XmlChild::Text(text));
                }
            }
            Ok(Ok(()))
        }
    }
}

fn collect_descendants(
    heap: &GcHeap,
    children: &[XmlChild],
    filter_name: Option<GcRef>,
    out: &mut Vec<ManagedValue>,
    depth: usize,
) {
    if depth > MAX_XML_DEPTH {
        return;
    }
    for ch in children {
        if let XmlChild::Element(sub_ref) = *ch {
            let Ok(HeapObject::XmlElement {
                name,
                children: sub_children,
                ..
            }) = heap.get(sub_ref)
            else {
                continue;
            };
            let name_ref = *name;
            let sub_kids = sub_children.clone();
            if filter_name.is_none_or(|f| xml_names_equal(heap, name_ref, f)) {
                out.push(ManagedValue::Object(sub_ref));
            }
            collect_descendants(heap, &sub_kids, filter_name, out, depth + 1);
        }
    }
}

// ============================================================================
// CoreLib Dispatch: XName, XAttribute, XElement, XDocument, XContainer, XNode
// ============================================================================

pub(crate) fn dispatch_xname_static(
    ctx: &mut CoreLibContext<'_>,
    method_name: &str,
    sig: &MethodSig,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    let roots = collect_roots(None, args);
    match (method_name, sig.params.as_slice()) {
        ("op_Implicit" | "Get", [ElementType::String]) => {
            let arg = require_arg(args, 0)?;
            match arg {
                CoreValue::Null => {
                    if method_name == "op_Implicit" {
                        Ok(CoreLibOutcome::Returned(Some(CoreValue::Null)))
                    } else {
                        Ok(CoreLibOutcome::throw_with_message(
                            BuiltInExceptionKind::ArgumentNullException,
                            "Value cannot be null. (Parameter 'expandedName')",
                        ))
                    }
                }
                CoreValue::ObjectRef(s_ref) => {
                    let expanded = ctx.heap.get_string(s_ref)?.to_owned();
                    match parse_expanded_xname(&expanded) {
                        Ok((local, ns)) => {
                            ctx.maybe_gc(&roots)?;
                            let name_ref = ctx.heap.alloc_xml_name(local, ns)?;
                            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                                name_ref,
                            ))))
                        }
                        Err(msg) => Ok(CoreLibOutcome::throw_with_message(
                            BuiltInExceptionKind::ArgumentException,
                            msg,
                        )),
                    }
                }
                other => Err(ForgeError::runtime(
                    509,
                    format!("XName::{method_name} expected string, found {other}"),
                )),
            }
        }
        ("Get", [ElementType::String, ElementType::String]) => {
            let CoreValue::ObjectRef(local_ref) = require_arg(args, 0)? else {
                return Ok(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::ArgumentNullException,
                    "Value cannot be null. (Parameter 'localName')",
                ));
            };
            let local = ctx.heap.get_string(local_ref)?.to_owned();
            if !is_valid_xml_local_name(&local) {
                return Ok(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::ArgumentException,
                    format!("Invalid XML local name '{local}'."),
                ));
            }
            let ns = match require_arg(args, 1)? {
                CoreValue::Null => String::new(),
                CoreValue::ObjectRef(ns_ref) => ctx.heap.get_string(ns_ref)?.to_owned(),
                other => {
                    return Err(ForgeError::runtime(
                        509,
                        format!("XName::Get expected namespace string, found {other}"),
                    ));
                }
            };
            ctx.maybe_gc(&roots)?;
            let name_ref = ctx.heap.alloc_xml_name(local, ns)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                name_ref,
            ))))
        }
        ("op_Equality" | "op_Inequality", [_, _]) => {
            let eq = match (require_arg(args, 0)?, require_arg(args, 1)?) {
                (CoreValue::Null, CoreValue::Null) => true,
                (CoreValue::ObjectRef(a), CoreValue::ObjectRef(b)) => {
                    xml_names_equal(ctx.heap, a, b)
                }
                _ => false,
            };
            let res = if method_name == "op_Inequality" {
                !eq
            } else {
                eq
            };
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(i32::from(
                res,
            )))))
        }
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}

pub(crate) fn dispatch_xname_instance(
    ctx: &mut CoreLibContext<'_>,
    method_name: &str,
    sig: &MethodSig,
    receiver: CoreValue,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    let CoreValue::ObjectRef(name_ref) = receiver else {
        if receiver == CoreValue::Null {
            return Ok(CoreLibOutcome::throw(
                BuiltInExceptionKind::NullReferenceException,
            ));
        }
        return Err(ForgeError::runtime(
            509,
            format!("XName::{method_name} requires object receiver, found {receiver}"),
        ));
    };
    let roots = collect_roots(Some(receiver), args);
    let (local, ns) = read_xname(ctx.heap, name_ref)?;
    match (method_name, sig.params.len()) {
        ("get_LocalName", 0) => {
            ctx.maybe_gc(&roots)?;
            let s = ctx.heap.alloc_string(local)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(s))))
        }
        ("get_NamespaceName", 0) => {
            ctx.maybe_gc(&roots)?;
            let s = ctx.heap.alloc_string(ns)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(s))))
        }
        ("ToString", 0) => {
            ctx.maybe_gc(&roots)?;
            let s = ctx.heap.alloc_string(format_xname_pair(&local, &ns))?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(s))))
        }
        ("Equals", 1) => {
            let eq = match require_arg(args, 0)? {
                CoreValue::ObjectRef(other) => xml_names_equal(ctx.heap, name_ref, other),
                _ => false,
            };
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(i32::from(
                eq,
            )))))
        }
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}

pub(crate) fn dispatch_xattribute_ctor(
    ctx: &mut CoreLibContext<'_>,
    sig: &MethodSig,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    if sig.params.len() != 2 {
        return Ok(CoreLibOutcome::NotHandled);
    }
    let CoreValue::ObjectRef(name_ref) = require_arg(args, 0)? else {
        return Ok(CoreLibOutcome::throw_with_message(
            BuiltInExceptionKind::ArgumentNullException,
            "Value cannot be null. (Parameter 'name')",
        ));
    };
    let val_arg = require_arg(args, 1)?;
    if val_arg == CoreValue::Null {
        return Ok(CoreLibOutcome::throw_with_message(
            BuiltInExceptionKind::ArgumentNullException,
            "Value cannot be null. (Parameter 'value')",
        ));
    }
    let text = format_xml_content_value(ctx, val_arg)?;
    let roots = collect_roots(None, args);
    ctx.maybe_gc(&roots)?;
    let attr_ref = ctx.heap.alloc_xml_attribute(name_ref, text)?;
    Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
        attr_ref,
    ))))
}

pub(crate) fn dispatch_xattribute_instance(
    ctx: &mut CoreLibContext<'_>,
    method_name: &str,
    sig: &MethodSig,
    receiver: CoreValue,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    let CoreValue::ObjectRef(attr_ref) = receiver else {
        if receiver == CoreValue::Null {
            return Ok(CoreLibOutcome::throw(
                BuiltInExceptionKind::NullReferenceException,
            ));
        }
        return Err(ForgeError::runtime(
            509,
            format!("XAttribute::{method_name} requires object receiver, found {receiver}"),
        ));
    };
    let roots = collect_roots(Some(receiver), args);
    match (method_name, sig.params.as_slice()) {
        ("get_Name", []) => {
            let HeapObject::XmlAttribute { name, .. } = ctx.heap.get(attr_ref)? else {
                return Err(ForgeError::runtime(506, "expected XAttribute"));
            };
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(*name))))
        }
        ("get_Value", []) => {
            let HeapObject::XmlAttribute { value, .. } = ctx.heap.get(attr_ref)? else {
                return Err(ForgeError::runtime(506, "expected XAttribute"));
            };
            let v = value.clone();
            ctx.maybe_gc(&roots)?;
            let s = ctx.heap.alloc_string(v)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(s))))
        }
        ("set_Value", [ElementType::String]) => {
            let CoreValue::ObjectRef(s_ref) = require_arg(args, 0)? else {
                return Ok(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::ArgumentNullException,
                    "Value cannot be null. (Parameter 'value')",
                ));
            };
            let new_val = ctx.heap.get_string(s_ref)?.to_owned();
            if let HeapObject::XmlAttribute { value, .. } = ctx.heap.get_mut(attr_ref)? {
                *value = new_val;
            }
            Ok(CoreLibOutcome::Returned(None))
        }
        ("ToString", []) => {
            let text = format_xml_object_to_string(ctx.heap, attr_ref);
            ctx.maybe_gc(&roots)?;
            let s = ctx.heap.alloc_string(text)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(s))))
        }
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}

pub(crate) fn dispatch_xattribute_static(
    ctx: &mut CoreLibContext<'_>,
    method_name: &str,
    sig: &MethodSig,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    if method_name == "op_Explicit" && sig.params.len() == 1 {
        let arg = require_arg(args, 0)?;
        let value_opt = match arg {
            CoreValue::Null => None,
            CoreValue::ObjectRef(r) => match ctx.heap.get(r)? {
                HeapObject::XmlAttribute { value, .. } => Some(value.clone()),
                _ => return Ok(CoreLibOutcome::NotHandled),
            },
            _ => return Ok(CoreLibOutcome::NotHandled),
        };
        return dispatch_xml_explicit_cast(ctx, &sig.return_type, value_opt, args);
    }
    Ok(CoreLibOutcome::NotHandled)
}

fn dispatch_xml_explicit_cast(
    ctx: &mut CoreLibContext<'_>,
    return_type: &ElementType,
    value_opt: Option<String>,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    let roots = collect_roots(None, args);
    match return_type {
        ElementType::String => match value_opt {
            None => Ok(CoreLibOutcome::Returned(Some(CoreValue::Null))),
            Some(s) => {
                ctx.maybe_gc(&roots)?;
                let sr = ctx.heap.alloc_string(s)?;
                Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(sr))))
            }
        },
        ElementType::I4 => {
            let Some(s) = value_opt else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentNullException,
                ));
            };
            match s.trim().parse::<i32>() {
                Ok(v) => Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(v)))),
                Err(_) => Ok(CoreLibOutcome::throw(BuiltInExceptionKind::FormatException)),
            }
        }
        ElementType::I8 => {
            let Some(s) = value_opt else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentNullException,
                ));
            };
            match s.trim().parse::<i64>() {
                Ok(v) => Ok(CoreLibOutcome::Returned(Some(CoreValue::I64(v)))),
                Err(_) => Ok(CoreLibOutcome::throw(BuiltInExceptionKind::FormatException)),
            }
        }
        ElementType::R8 => {
            let Some(s) = value_opt else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentNullException,
                ));
            };
            match s.trim().parse::<f64>() {
                Ok(v) => Ok(CoreLibOutcome::Returned(Some(CoreValue::from_f64(v)))),
                Err(_) => Ok(CoreLibOutcome::throw(BuiltInExceptionKind::FormatException)),
            }
        }
        ElementType::Boolean => {
            let Some(s) = value_opt else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentNullException,
                ));
            };
            match s.trim() {
                "true" | "1" => Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(1)))),
                "false" | "0" => Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(0)))),
                _ => Ok(CoreLibOutcome::throw(BuiltInExceptionKind::FormatException)),
            }
        }
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}

pub(crate) fn dispatch_xelement_ctor(
    ctx: &mut CoreLibContext<'_>,
    sig: &MethodSig,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    if sig.params.is_empty() || sig.params.len() > 2 {
        return Ok(CoreLibOutcome::NotHandled);
    }
    let CoreValue::ObjectRef(name_ref) = require_arg(args, 0)? else {
        return Ok(CoreLibOutcome::throw_with_message(
            BuiltInExceptionKind::ArgumentNullException,
            "Value cannot be null. (Parameter 'name')",
        ));
    };
    let roots = collect_roots(None, args);
    ctx.maybe_gc(&roots)?;
    let elem_ref = ctx
        .heap
        .alloc_xml_element(name_ref, Vec::new(), Vec::new())?;
    if sig.params.len() == 2 {
        let content = require_arg(args, 1)?;
        if let Err(thrown) = add_content_to_element(ctx, elem_ref, content, 0)? {
            return Ok(thrown);
        }
    }
    Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
        elem_ref,
    ))))
}

pub(crate) fn dispatch_xelement_static(
    ctx: &mut CoreLibContext<'_>,
    method_name: &str,
    sig: &MethodSig,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    let roots = collect_roots(None, args);
    match (method_name, sig.params.as_slice()) {
        ("Parse", [ElementType::String] | [ElementType::String, _]) => {
            let CoreValue::ObjectRef(s_ref) = require_arg(args, 0)? else {
                return Ok(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::ArgumentNullException,
                    "Value cannot be null. (Parameter 'text')",
                ));
            };
            let text = ctx.heap.get_string(s_ref)?.to_owned();
            match parse_xml_element_ir(&text) {
                Ok(parsed) => {
                    ctx.maybe_gc(&roots)?;
                    let elem_ref = allocate_parsed_element(ctx.heap, &parsed)?;
                    Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                        elem_ref,
                    ))))
                }
                Err(msg) => Ok(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::XmlException,
                    msg,
                )),
            }
        }
        ("op_Explicit", [_]) => {
            let arg = require_arg(args, 0)?;
            let value_opt = match arg {
                CoreValue::Null => None,
                CoreValue::ObjectRef(r) => {
                    let mut out = String::new();
                    collect_element_value(ctx.heap, r, &mut out, 0);
                    Some(out)
                }
                _ => return Ok(CoreLibOutcome::NotHandled),
            };
            dispatch_xml_explicit_cast(ctx, &sig.return_type, value_opt, args)
        }
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}

pub(crate) fn dispatch_xdocument_ctor(
    ctx: &mut CoreLibContext<'_>,
    sig: &MethodSig,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    let roots = collect_roots(None, args);
    match sig.params.as_slice() {
        [] => {
            ctx.maybe_gc(&roots)?;
            let doc_ref = ctx.heap.alloc_xml_document(None, None, Vec::new())?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                doc_ref,
            ))))
        }
        [ElementType::SzArray(_)] => {
            let mut root = None;
            let mut children = Vec::new();
            if let CoreValue::ObjectRef(arr_ref) = require_arg(args, 0)?
                && let HeapObject::Array { elements, .. } = ctx.heap.get(arr_ref)?
            {
                for item in elements.to_managed_vec() {
                    if let ManagedValue::Object(r) = item
                        && matches!(ctx.heap.get(r)?, HeapObject::XmlElement { .. })
                    {
                        root = Some(r);
                        children.push(XmlChild::Element(r));
                    }
                }
            }
            ctx.maybe_gc(&roots)?;
            let doc_ref = ctx.heap.alloc_xml_document(None, root, children)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                doc_ref,
            ))))
        }
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}

pub(crate) fn dispatch_xdocument_static(
    ctx: &mut CoreLibContext<'_>,
    method_name: &str,
    sig: &MethodSig,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    let roots = collect_roots(None, args);
    match (method_name, sig.params.as_slice()) {
        ("Parse", [ElementType::String] | [ElementType::String, _]) => {
            let CoreValue::ObjectRef(s_ref) = require_arg(args, 0)? else {
                return Ok(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::ArgumentNullException,
                    "Value cannot be null. (Parameter 'text')",
                ));
            };
            let text = ctx.heap.get_string(s_ref)?.to_owned();
            match parse_xml_document_ir(&text) {
                Ok(parsed) => {
                    ctx.maybe_gc(&roots)?;
                    let doc_ref = allocate_parsed_document(ctx.heap, &parsed)?;
                    Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                        doc_ref,
                    ))))
                }
                Err(msg) => Ok(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::XmlException,
                    msg,
                )),
            }
        }
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}

#[allow(clippy::too_many_lines)]
pub(crate) fn dispatch_xcontainer_or_element_instance(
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
            format!(
                "XContainer/XElement::{method_name} requires object receiver, found {receiver}"
            ),
        ));
    };
    let roots = collect_roots(Some(receiver), args);

    match (method_name, sig.params.len()) {
        ("get_Root", 0) => {
            let HeapObject::XmlDocument { root, .. } = ctx.heap.get(obj_ref)? else {
                return Ok(CoreLibOutcome::NotHandled);
            };
            let val = match *root {
                Some(r) => CoreValue::ObjectRef(r),
                None => CoreValue::Null,
            };
            Ok(CoreLibOutcome::Returned(Some(val)))
        }
        ("get_Name", 0) => {
            let HeapObject::XmlElement { name, .. } = ctx.heap.get(obj_ref)? else {
                return Ok(CoreLibOutcome::NotHandled);
            };
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(*name))))
        }
        ("set_Name", 1) => {
            let CoreValue::ObjectRef(new_name) = require_arg(args, 0)? else {
                return Ok(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::ArgumentNullException,
                    "Value cannot be null. (Parameter 'value')",
                ));
            };
            if let HeapObject::XmlElement { name, .. } = ctx.heap.get_mut(obj_ref)? {
                *name = new_name;
            }
            Ok(CoreLibOutcome::Returned(None))
        }
        ("get_Value", 0) => {
            let mut out = String::new();
            collect_element_value(ctx.heap, obj_ref, &mut out, 0);
            ctx.maybe_gc(&roots)?;
            let s = ctx.heap.alloc_string(out)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(s))))
        }
        ("set_Value", 1) => {
            let CoreValue::ObjectRef(s_ref) = require_arg(args, 0)? else {
                return Ok(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::ArgumentNullException,
                    "Value cannot be null. (Parameter 'value')",
                ));
            };
            let new_text = ctx.heap.get_string(s_ref)?.to_owned();
            if let HeapObject::XmlElement { children, .. } = ctx.heap.get_mut(obj_ref)? {
                children.clear();
                children.push(XmlChild::Text(new_text));
            }
            Ok(CoreLibOutcome::Returned(None))
        }
        ("get_IsEmpty", 0) => {
            let HeapObject::XmlElement { children, .. } = ctx.heap.get(obj_ref)? else {
                return Ok(CoreLibOutcome::NotHandled);
            };
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(i32::from(
                children.is_empty(),
            )))))
        }
        ("get_HasAttributes", 0) => {
            let HeapObject::XmlElement { attributes, .. } = ctx.heap.get(obj_ref)? else {
                return Ok(CoreLibOutcome::NotHandled);
            };
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(i32::from(
                !attributes.is_empty(),
            )))))
        }
        ("get_HasElements", 0) => {
            let HeapObject::XmlElement { children, .. } = ctx.heap.get(obj_ref)? else {
                return Ok(CoreLibOutcome::NotHandled);
            };
            let has = children.iter().any(|c| matches!(c, XmlChild::Element(_)));
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(i32::from(
                has,
            )))))
        }
        ("Attribute", 1) => {
            let filter_ref = match require_arg(args, 0)? {
                CoreValue::Null => return Ok(CoreLibOutcome::Returned(Some(CoreValue::Null))),
                CoreValue::ObjectRef(r) => r,
                other => {
                    return Err(ForgeError::runtime(
                        509,
                        format!("XElement::Attribute expected XName, found {other}"),
                    ));
                }
            };
            let HeapObject::XmlElement { attributes, .. } = ctx.heap.get(obj_ref)? else {
                return Ok(CoreLibOutcome::NotHandled);
            };
            let found = attributes.iter().copied().find(|&ar| {
                ctx.heap
                    .get(ar)
                    .ok()
                    .and_then(|o| match o {
                        HeapObject::XmlAttribute { name, .. } => Some(*name),
                        _ => None,
                    })
                    .is_some_and(|n| xml_names_equal(ctx.heap, n, filter_ref))
            });
            Ok(CoreLibOutcome::Returned(Some(match found {
                Some(ar) => CoreValue::ObjectRef(ar),
                None => CoreValue::Null,
            })))
        }
        ("Attributes", 0 | 1) => {
            let filter_opt = if sig.params.len() == 1 {
                match require_arg(args, 0)? {
                    CoreValue::Null => {
                        ctx.maybe_gc(&roots)?;
                        let empty = ctx.heap.alloc_list(
                            TypeId::LIST,
                            ArrayElementKind::Object(TypeId::XATTRIBUTE),
                            0,
                        )?;
                        return Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(empty))));
                    }
                    CoreValue::ObjectRef(r) => Some(r),
                    other => {
                        return Err(ForgeError::runtime(
                            509,
                            format!("XElement::Attributes expected XName, found {other}"),
                        ));
                    }
                }
            } else {
                None
            };
            let HeapObject::XmlElement { attributes, .. } = ctx.heap.get(obj_ref)? else {
                return Ok(CoreLibOutcome::NotHandled);
            };
            let matched: Vec<ManagedValue> = attributes
                .iter()
                .copied()
                .filter(|&ar| {
                    filter_opt.is_none_or(|f| {
                        ctx.heap
                            .get(ar)
                            .ok()
                            .and_then(|o| match o {
                                HeapObject::XmlAttribute { name, .. } => Some(*name),
                                _ => None,
                            })
                            .is_some_and(|n| xml_names_equal(ctx.heap, n, f))
                    })
                })
                .map(ManagedValue::Object)
                .collect();
            ctx.maybe_gc(&roots)?;
            let list_ref = ctx.heap.alloc_list(
                TypeId::LIST,
                ArrayElementKind::Object(TypeId::XATTRIBUTE),
                matched.len(),
            )?;
            ctx.heap.list_items_mut(list_ref)?.1.extend(matched);
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                list_ref,
            ))))
        }
        ("SetAttributeValue", 2) => {
            let CoreValue::ObjectRef(name_ref) = require_arg(args, 0)? else {
                return Ok(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::ArgumentNullException,
                    "Value cannot be null. (Parameter 'name')",
                ));
            };
            let val_arg = require_arg(args, 1)?;
            let existing_idx: Option<(usize, GcRef)> = match ctx.heap.get(obj_ref)? {
                HeapObject::XmlElement { attributes, .. } => {
                    attributes.iter().copied().enumerate().find(|&(_, ar)| {
                        ctx.heap
                            .get(ar)
                            .ok()
                            .and_then(|o| match o {
                                HeapObject::XmlAttribute { name, .. } => Some(*name),
                                _ => None,
                            })
                            .is_some_and(|n| xml_names_equal(ctx.heap, n, name_ref))
                    })
                }
                _ => return Ok(CoreLibOutcome::NotHandled),
            };
            if val_arg == CoreValue::Null {
                if let Some((idx, _)) = existing_idx
                    && let HeapObject::XmlElement { attributes, .. } = ctx.heap.get_mut(obj_ref)?
                {
                    let _ = attributes.remove(idx);
                }
            } else {
                let text = format_xml_content_value(ctx, val_arg)?;
                if let Some((_, ar)) = existing_idx {
                    if let HeapObject::XmlAttribute { value, .. } = ctx.heap.get_mut(ar)? {
                        *value = text;
                    }
                } else {
                    ctx.maybe_gc(&roots)?;
                    let attr_ref = ctx.heap.alloc_xml_attribute(name_ref, text)?;
                    if let HeapObject::XmlElement { attributes, .. } = ctx.heap.get_mut(obj_ref)? {
                        attributes.push(attr_ref);
                    }
                }
            }
            Ok(CoreLibOutcome::Returned(None))
        }
        ("SetElementValue", 2) => {
            let CoreValue::ObjectRef(name_ref) = require_arg(args, 0)? else {
                return Ok(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::ArgumentNullException,
                    "Value cannot be null. (Parameter 'name')",
                ));
            };
            let val_arg = require_arg(args, 1)?;
            let existing_idx: Option<(usize, GcRef)> = match ctx.heap.get(obj_ref)? {
                HeapObject::XmlElement { children, .. } => {
                    children.iter().enumerate().find_map(|(i, ch)| {
                        if let XmlChild::Element(er) = *ch
                            && let Ok(HeapObject::XmlElement { name, .. }) = ctx.heap.get(er)
                            && xml_names_equal(ctx.heap, *name, name_ref)
                        {
                            Some((i, er))
                        } else {
                            None
                        }
                    })
                }
                _ => return Ok(CoreLibOutcome::NotHandled),
            };
            if val_arg == CoreValue::Null {
                if let Some((idx, _)) = existing_idx
                    && let HeapObject::XmlElement { children, .. } = ctx.heap.get_mut(obj_ref)?
                {
                    let _ = children.remove(idx);
                }
            } else {
                let text = format_xml_content_value(ctx, val_arg)?;
                if let Some((_, er)) = existing_idx {
                    if let HeapObject::XmlElement { children, .. } = ctx.heap.get_mut(er)? {
                        children.clear();
                        children.push(XmlChild::Text(text));
                    }
                } else {
                    ctx.maybe_gc(&roots)?;
                    let new_elem = ctx.heap.alloc_xml_element(
                        name_ref,
                        Vec::new(),
                        vec![XmlChild::Text(text)],
                    )?;
                    if let HeapObject::XmlElement { children, .. } = ctx.heap.get_mut(obj_ref)? {
                        children.push(XmlChild::Element(new_elem));
                    }
                }
            }
            Ok(CoreLibOutcome::Returned(None))
        }
        ("Element", 1) => {
            let filter_ref = match require_arg(args, 0)? {
                CoreValue::Null => return Ok(CoreLibOutcome::Returned(Some(CoreValue::Null))),
                CoreValue::ObjectRef(r) => r,
                other => {
                    return Err(ForgeError::runtime(
                        509,
                        format!("XContainer::Element expected XName, found {other}"),
                    ));
                }
            };
            let kids = match ctx.heap.get(obj_ref)? {
                HeapObject::XmlElement { children, .. }
                | HeapObject::XmlDocument { children, .. } => children.clone(),
                _ => return Ok(CoreLibOutcome::NotHandled),
            };
            let found = kids.into_iter().find_map(|ch| {
                if let XmlChild::Element(er) = ch
                    && let Ok(HeapObject::XmlElement { name, .. }) = ctx.heap.get(er)
                    && xml_names_equal(ctx.heap, *name, filter_ref)
                {
                    Some(er)
                } else {
                    None
                }
            });
            Ok(CoreLibOutcome::Returned(Some(match found {
                Some(er) => CoreValue::ObjectRef(er),
                None => CoreValue::Null,
            })))
        }
        ("Elements", 0 | 1) => {
            let filter_opt = if sig.params.len() == 1 {
                match require_arg(args, 0)? {
                    CoreValue::Null => {
                        ctx.maybe_gc(&roots)?;
                        let empty = ctx.heap.alloc_list(
                            TypeId::LIST,
                            ArrayElementKind::Object(TypeId::XELEMENT),
                            0,
                        )?;
                        return Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(empty))));
                    }
                    CoreValue::ObjectRef(r) => Some(r),
                    other => {
                        return Err(ForgeError::runtime(
                            509,
                            format!("XContainer::Elements expected XName, found {other}"),
                        ));
                    }
                }
            } else {
                None
            };
            let kids = match ctx.heap.get(obj_ref)? {
                HeapObject::XmlElement { children, .. }
                | HeapObject::XmlDocument { children, .. } => children.clone(),
                _ => return Ok(CoreLibOutcome::NotHandled),
            };
            let matched: Vec<ManagedValue> = kids
                .into_iter()
                .filter_map(|ch| {
                    if let XmlChild::Element(er) = ch {
                        let ok = filter_opt.is_none_or(|f| {
                            ctx.heap
                                .get(er)
                                .ok()
                                .and_then(|o| match o {
                                    HeapObject::XmlElement { name, .. } => Some(*name),
                                    _ => None,
                                })
                                .is_some_and(|n| xml_names_equal(ctx.heap, n, f))
                        });
                        if ok {
                            Some(ManagedValue::Object(er))
                        } else {
                            None
                        }
                    } else {
                        None
                    }
                })
                .collect();
            ctx.maybe_gc(&roots)?;
            let list_ref = ctx.heap.alloc_list(
                TypeId::LIST,
                ArrayElementKind::Object(TypeId::XELEMENT),
                matched.len(),
            )?;
            ctx.heap.list_items_mut(list_ref)?.1.extend(matched);
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                list_ref,
            ))))
        }
        ("Descendants", 0 | 1) => {
            let filter_opt = if sig.params.len() == 1 {
                match require_arg(args, 0)? {
                    CoreValue::Null => {
                        ctx.maybe_gc(&roots)?;
                        let empty = ctx.heap.alloc_list(
                            TypeId::LIST,
                            ArrayElementKind::Object(TypeId::XELEMENT),
                            0,
                        )?;
                        return Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(empty))));
                    }
                    CoreValue::ObjectRef(r) => Some(r),
                    other => {
                        return Err(ForgeError::runtime(
                            509,
                            format!("XContainer::Descendants expected XName, found {other}"),
                        ));
                    }
                }
            } else {
                None
            };
            let kids = match ctx.heap.get(obj_ref)? {
                HeapObject::XmlElement { children, .. }
                | HeapObject::XmlDocument { children, .. } => children.clone(),
                _ => return Ok(CoreLibOutcome::NotHandled),
            };
            let mut matched = Vec::new();
            collect_descendants(ctx.heap, &kids, filter_opt, &mut matched, 0);
            ctx.maybe_gc(&roots)?;
            let list_ref = ctx.heap.alloc_list(
                TypeId::LIST,
                ArrayElementKind::Object(TypeId::XELEMENT),
                matched.len(),
            )?;
            ctx.heap.list_items_mut(list_ref)?.1.extend(matched);
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                list_ref,
            ))))
        }
        ("Add", 1) => {
            let content = require_arg(args, 0)?;
            match ctx.heap.get(obj_ref)? {
                HeapObject::XmlElement { .. } => {
                    if let Err(thrown) = add_content_to_element(ctx, obj_ref, content, 0)? {
                        return Ok(thrown);
                    }
                    Ok(CoreLibOutcome::Returned(None))
                }
                HeapObject::XmlDocument { .. } => {
                    if let CoreValue::ObjectRef(r) = content
                        && matches!(ctx.heap.get(r)?, HeapObject::XmlElement { .. })
                        && let HeapObject::XmlDocument { root, children, .. } =
                            ctx.heap.get_mut(obj_ref)?
                    {
                        *root = Some(r);
                        children.push(XmlChild::Element(r));
                    }
                    Ok(CoreLibOutcome::Returned(None))
                }
                _ => Ok(CoreLibOutcome::NotHandled),
            }
        }
        ("ToString", 0 | 1) => {
            let disable_formatting = if sig.params.len() == 1 {
                let opts = require_arg(args, 0)?.expect_i32("XNode::ToString(SaveOptions)")?;
                (opts & 1) != 0 // SaveOptions.DisableFormatting == 1
            } else {
                false
            };
            let mut out = String::new();
            match ctx.heap.get(obj_ref)? {
                HeapObject::XmlElement { .. } => {
                    format_xelement_to_buf(ctx.heap, obj_ref, 0, disable_formatting, &mut out);
                }
                HeapObject::XmlDocument { .. } => {
                    format_xdocument_to_buf(ctx.heap, obj_ref, disable_formatting, &mut out);
                }
                _ => return Ok(CoreLibOutcome::NotHandled),
            }
            ctx.maybe_gc(&roots)?;
            let s = ctx.heap.alloc_string(out)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(s))))
        }
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_xml_declaration_comments_cdata_entities_and_char_refs()
    -> core::result::Result<(), String> {
        let xml = r#"<?xml version="1.0" encoding="utf-8"?>
<!-- header comment -->
<catalog version='2'>
  <item id="1" flag="true">A &amp; B &lt;tag&gt; &#65;&#x42;</item>
  <raw><![CDATA[<not & xml>  ]]></raw>
  <empty attr="ok" />
</catalog>"#;
        let doc = parse_xml_document_ir(xml)?;
        assert_eq!(
            doc.declaration,
            Some((String::from("1.0"), Some(String::from("utf-8")), None))
        );
        assert_eq!(doc.children.len(), 2);
        let ParsedChild::Element(root) = &doc.children[doc.root_index] else {
            return Err(String::from("expected root element"));
        };
        assert_eq!(root.name, "catalog");
        assert_eq!(
            root.attributes,
            vec![(String::from("version"), String::from("2"))]
        );
        assert_eq!(root.children.len(), 3);
        let ParsedChild::Element(item) = &root.children[0] else {
            return Err(String::from("expected item"));
        };
        assert_eq!(
            item.children,
            vec![ParsedChild::Text(String::from("A & B <tag> AB"))]
        );
        let ParsedChild::Element(raw) = &root.children[1] else {
            return Err(String::from("expected raw"));
        };
        assert_eq!(
            raw.children,
            vec![ParsedChild::CData(String::from("<not & xml>  "))]
        );
        Ok(())
    }

    #[test]
    fn rejects_malformed_xml_inputs() {
        for bad in [
            "",
            "   ",
            "<unclosed>",
            "<a></b>",
            "<a x=\"1\" x=\"2\" />",
            "<a x=\"1\"y=\"2\" />",
            "<a x=\"bad<val\" />",
            "<a>&unknown;</a>",
            "<a>&#xZZ;</a>",
            "<!-- bad -- comment --><a/>",
            "<a><![CDATA[unclosed</a>",
            "<a/><b/>",
            "  <?xml version=\"1.0\"?><a/>",
            "<a>]]></a>",
        ] {
            assert!(
                parse_xml_document_ir(bad).is_err(),
                "malformed XML must fail: {bad:?}"
            );
        }
    }
}
