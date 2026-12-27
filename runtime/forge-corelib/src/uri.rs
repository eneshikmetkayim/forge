//! RFC 3986 `System.Uri` and `System.UriBuilder` clean-room BCL intrinsics (`Phase 18A`).

use forge_eh::BuiltInExceptionKind;
use forge_foundation::{ForgeError, Result};
use forge_gc::{GcHeap, GcRef, HeapObject};
use forge_metadata::{ElementType, MethodSig};

use crate::{CoreLibContext, CoreLibOutcome, CoreValue, collect_roots, require_arg};

/// Parsed RFC 3986 URI representation matching `.NET 10` `System.Uri` semantics.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedUri {
    /// Original unparsed string passed to `Uri`.
    pub original_string: String,
    /// Whether this URI is absolute (`IsAbsoluteUri`).
    pub is_absolute: bool,
    /// Lowercased scheme (empty for relative URIs).
    pub scheme: String,
    /// Optional `user[:pass]` component without `@`.
    pub user_info: String,
    /// Lowercased host component.
    pub host: String,
    /// Effective port (`-1` if none/unknown).
    pub port: i32,
    /// Whether `port` is the scheme's default port.
    pub is_default_port: bool,
    /// Normalized percent-encoded absolute path.
    pub absolute_path: String,
    /// Percent-encoded query string including leading `?`, or empty.
    pub query: String,
    /// Percent-encoded fragment including leading `#`, or empty.
    pub fragment: String,
    /// Canonical percent-encoded `AbsoluteUri`.
    pub absolute_uri: String,
    /// Canonical `.NET` `ToString()` display string.
    pub display_string: String,
}

/// Returns the `.NET` default port for well-known URI schemes, or `-1` if unknown.
pub(crate) fn default_port_for_scheme(scheme: &str) -> i32 {
    match scheme {
        "http" | "ws" => 80,
        "https" | "wss" => 443,
        "ftp" => 21,
        "gopher" => 70,
        "nntp" => 119,
        "ldap" => 389,
        "net.tcp" => 808,
        "mailto" => 25,
        _ => -1,
    }
}

fn scheme_requires_authority(scheme: &str) -> bool {
    matches!(
        scheme,
        "http" | "https" | "ftp" | "ws" | "wss" | "net.tcp" | "gopher" | "nntp" | "ldap"
    )
}

fn is_valid_scheme(scheme: &str) -> bool {
    let mut chars = scheme.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    if !first.is_ascii_alphabetic() {
        return false;
    }
    chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'))
}

fn is_rfc3986_unreserved(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~')
}

fn hex_upper(nibble: u8) -> char {
    match nibble & 0x0F {
        0..=9 => (b'0' + (nibble & 0x0F)) as char,
        10..=15 => (b'A' + ((nibble & 0x0F) - 10)) as char,
        _ => unreachable!(),
    }
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Encodes `input` per RFC 3986 / `.NET` `Uri.EscapeDataString` (unreserved characters left
/// literal; all other UTF-8 bytes encoded as uppercase `%XX`).
pub fn escape_data_string(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for &b in input.as_bytes() {
        if is_rfc3986_unreserved(b) {
            out.push(b as char);
        } else {
            out.push('%');
            out.push(hex_upper(b >> 4));
            out.push(hex_upper(b & 0x0F));
        }
    }
    out
}

/// Decodes `%XX` UTF-8 percent-encoded sequences per `.NET` `Uri.UnescapeDataString`
/// (`+` is preserved literally).
pub fn unescape_data_string(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out_bytes = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2]))
        {
            out_bytes.push((hi << 4) | lo);
            i += 3;
            continue;
        }
        out_bytes.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out_bytes).into_owned()
}

fn percent_encode_uri_component(input: &str, allowed_extra: &[u8]) -> String {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'%'
            && i + 2 < bytes.len()
            && hex_val(bytes[i + 1]).is_some()
            && hex_val(bytes[i + 2]).is_some()
        {
            out.push('%');
            out.push((bytes[i + 1] as char).to_ascii_uppercase());
            out.push((bytes[i + 2] as char).to_ascii_uppercase());
            i += 3;
            continue;
        }
        if is_rfc3986_unreserved(b) || allowed_extra.contains(&b) {
            out.push(b as char);
        } else {
            out.push('%');
            out.push(hex_upper(b >> 4));
            out.push(hex_upper(b & 0x0F));
        }
        i += 1;
    }
    out
}

/// Unescapes safe percent-encoded sequences for `.NET` `Uri.ToString()`, preserving reserved
/// delimiters that would alter URI structure (`%2F`, `%3F`, `%23`, `%25`, etc.).
fn unescape_for_display(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out_bytes = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2]))
        {
            let decoded = (hi << 4) | lo;
            // Preserve `%`, `?`, `#` and control characters escaped in ToString()
            if decoded >= 0x20 && !matches!(decoded, b'%' | b'?' | b'#') {
                out_bytes.push(decoded);
                i += 3;
                continue;
            }
        }
        out_bytes.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out_bytes).into_owned()
}

/// Normalizes dot segments (`/.` and `/..`) per RFC 3986 §5.2.4.
fn normalize_dot_segments(path: &str) -> String {
    if path.is_empty() {
        return String::from("/");
    }
    let has_leading_slash = path.starts_with('/');
    let has_trailing_slash = path.ends_with('/') || path.ends_with("/.") || path.ends_with("/..");
    let mut segments: Vec<&str> = Vec::new();
    for seg in path.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                segments.pop();
            }
            other => segments.push(other),
        }
    }
    let mut out = String::new();
    if has_leading_slash {
        out.push('/');
    }
    out.push_str(&segments.join("/"));
    if has_trailing_slash && !out.ends_with('/') {
        out.push('/');
    }
    if out.is_empty() && has_leading_slash {
        out.push('/');
    }
    out
}

fn is_valid_host(host: &str) -> bool {
    if host.is_empty() {
        return false;
    }
    if host.starts_with('[') && host.ends_with(']') {
        let inner = &host[1..host.len() - 1];
        return inner.parse::<std::net::Ipv6Addr>().is_ok();
    }
    if host.starts_with('.') || host.contains("..") {
        return false;
    }
    host.bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_'))
}

/// Parses an RFC 3986 URI string according to `uri_kind` (`0` = `RelativeOrAbsolute`,
/// `1` = `Absolute`, `2` = `Relative`).
///
/// # Errors
///
/// Returns an error message string suitable for `System.UriFormatException` if `input` is
/// invalid for `uri_kind`.
#[allow(clippy::too_many_lines)]
pub fn parse_uri(input: &str, uri_kind: i32) -> core::result::Result<ParsedUri, String> {
    const PATH_ALLOWED: &[u8] = b"/:@!$&'()*+,;=";
    const QUERY_ALLOWED: &[u8] = b"/?:@!$&'()*+,;=";
    const FRAG_ALLOWED: &[u8] = b"/?:@!$&'()*+,;=";

    if !matches!(uri_kind, 0..=2) {
        return Err(String::from("Invalid UriKind value."));
    }
    let trimmed = input.trim();

    // Check if input has a valid `scheme:` prefix.
    let scheme_colon = trimmed.find(':').and_then(|idx| {
        let candidate = &trimmed[..idx];
        if is_valid_scheme(candidate) {
            Some(idx)
        } else {
            None
        }
    });

    // Relative-only mode.
    if uri_kind == 2 {
        if scheme_colon.is_some() {
            return Err(String::from(
                "Invalid URI: The format of the URI could not be determined.",
            ));
        }
        return Ok(ParsedUri {
            original_string: input.to_owned(),
            is_absolute: false,
            scheme: String::new(),
            user_info: String::new(),
            host: String::new(),
            port: -1,
            is_default_port: false,
            absolute_path: String::new(),
            query: String::new(),
            fragment: String::new(),
            absolute_uri: String::new(),
            display_string: input.to_owned(),
        });
    }

    // RelativeOrAbsolute without a valid scheme -> relative URI.
    if uri_kind == 0 && scheme_colon.is_none() {
        return Ok(ParsedUri {
            original_string: input.to_owned(),
            is_absolute: false,
            scheme: String::new(),
            user_info: String::new(),
            host: String::new(),
            port: -1,
            is_default_port: false,
            absolute_path: String::new(),
            query: String::new(),
            fragment: String::new(),
            absolute_uri: String::new(),
            display_string: input.to_owned(),
        });
    }

    let Some(colon_idx) = scheme_colon else {
        return Err(String::from(
            "Invalid URI: The format of the URI could not be determined.",
        ));
    };

    let scheme = trimmed[..colon_idx].to_ascii_lowercase();
    let rest = &trimmed[colon_idx + 1..];
    if rest.is_empty() {
        return Err(String::from("Invalid URI: The URI is empty."));
    }

    // Extract fragment (`#...`) first.
    let (before_frag, raw_frag) = match rest.find('#') {
        Some(idx) => (&rest[..idx], Some(&rest[idx..])),
        None => (rest, None),
    };

    // Extract query (`?...`) next.
    let (before_query, raw_query) = match before_frag.find('?') {
        Some(idx) => (&before_frag[..idx], Some(&before_frag[idx..])),
        None => (before_frag, None),
    };

    let default_port = default_port_for_scheme(&scheme);
    let mut user_info = String::new();
    let mut host = String::new();
    let mut port = default_port;
    let mut explicit_port: Option<i32> = None;
    let has_authority = before_query.starts_with("//");

    let raw_path = if has_authority {
        let after_slashes = &before_query[2..];
        let (authority, path_part) = match after_slashes.find('/') {
            Some(idx) => (&after_slashes[..idx], &after_slashes[idx..]),
            None => (after_slashes, ""),
        };

        let hostport = match authority.rfind('@') {
            Some(at_idx) => {
                authority[..at_idx].clone_into(&mut user_info);
                &authority[at_idx + 1..]
            }
            None => authority,
        };

        // Parse host and optional `:port` (handling IPv6 `[...]`).
        let (raw_host, port_str_opt) = if hostport.starts_with('[') {
            let Some(close_idx) = hostport.find(']') else {
                return Err(String::from(
                    "Invalid URI: The hostname could not be parsed.",
                ));
            };
            let h = &hostport[..=close_idx];
            let tail = &hostport[close_idx + 1..];
            if tail.is_empty() {
                (h, None)
            } else if let Some(p) = tail.strip_prefix(':') {
                (h, Some(p))
            } else {
                return Err(String::from(
                    "Invalid URI: The hostname could not be parsed.",
                ));
            }
        } else if let Some(p_colon) = hostport.rfind(':') {
            (&hostport[..p_colon], Some(&hostport[p_colon + 1..]))
        } else {
            (hostport, None)
        };

        let host_lower = raw_host.to_ascii_lowercase();
        if scheme != "file" && !is_valid_host(&host_lower) {
            return Err(String::from(
                "Invalid URI: The hostname could not be parsed.",
            ));
        }
        host = host_lower;

        if let Some(port_str) = port_str_opt
            && !port_str.is_empty()
        {
            if !port_str.bytes().all(|b| b.is_ascii_digit()) {
                return Err(String::from("Invalid URI: Invalid port specified."));
            }
            let Ok(parsed_u16) = port_str.parse::<u16>() else {
                return Err(String::from("Invalid URI: Invalid port specified."));
            };
            let p_i32 = i32::from(parsed_u16);
            port = p_i32;
            explicit_port = Some(p_i32);
        }

        path_part
    } else {
        if scheme_requires_authority(&scheme) {
            return Err(String::from(
                "Invalid URI: The Authority/Host could not be parsed.",
            ));
        }
        before_query
    };

    let is_default_port = if default_port >= 0 {
        port == default_port
    } else {
        explicit_port.is_none()
    };

    let normalized_path = if has_authority {
        let with_slash = if raw_path.is_empty() {
            String::from("/")
        } else {
            raw_path.to_owned()
        };
        let norm = normalize_dot_segments(&with_slash);
        percent_encode_uri_component(&norm, PATH_ALLOWED)
    } else {
        percent_encode_uri_component(raw_path, PATH_ALLOWED)
    };

    let encoded_query = match raw_query {
        Some(q) => format!("?{}", percent_encode_uri_component(&q[1..], QUERY_ALLOWED)),
        None => String::new(),
    };

    let encoded_frag = match raw_frag {
        Some(f) => format!("#{}", percent_encode_uri_component(&f[1..], FRAG_ALLOWED)),
        None => String::new(),
    };

    let mut absolute_uri = String::new();
    absolute_uri.push_str(&scheme);
    absolute_uri.push(':');
    if has_authority {
        absolute_uri.push_str("//");
        if !user_info.is_empty() {
            absolute_uri.push_str(&user_info);
            absolute_uri.push('@');
        }
        absolute_uri.push_str(&host);
        if port >= 0 && !is_default_port {
            absolute_uri.push(':');
            absolute_uri.push_str(&port.to_string());
        }
    }
    absolute_uri.push_str(&normalized_path);
    absolute_uri.push_str(&encoded_query);
    absolute_uri.push_str(&encoded_frag);

    let display_string = unescape_for_display(&absolute_uri);

    Ok(ParsedUri {
        original_string: input.to_owned(),
        is_absolute: true,
        scheme,
        user_info,
        host,
        port,
        is_default_port,
        absolute_path: normalized_path,
        query: encoded_query,
        fragment: encoded_frag,
        absolute_uri,
        display_string,
    })
}

fn alloc_parsed_uri(
    ctx: &mut CoreLibContext<'_>,
    parsed: ParsedUri,
    roots: &[GcRef],
) -> Result<GcRef> {
    ctx.maybe_gc(roots)?;
    ctx.heap.alloc_uri(
        parsed.original_string,
        parsed.is_absolute,
        parsed.scheme,
        parsed.user_info,
        parsed.host,
        parsed.port,
        parsed.is_default_port,
        parsed.absolute_path,
        parsed.query,
        parsed.fragment,
        parsed.absolute_uri,
        parsed.display_string,
    )
}

/// Checks `.NET` `System.Uri` equality (ignoring `UserInfo` and `Fragment`).
pub(crate) fn uris_equal(heap: &GcHeap, a: GcRef, b: GcRef) -> bool {
    if a == b {
        return true;
    }
    let (Ok(oa), Ok(ob)) = (heap.get(a), heap.get(b)) else {
        return false;
    };
    match (oa, ob) {
        (
            HeapObject::Uri {
                is_absolute: abs_a,
                scheme: sch_a,
                host: h_a,
                port: p_a,
                absolute_path: ap_a,
                query: q_a,
                original_string: orig_a,
                ..
            },
            HeapObject::Uri {
                is_absolute: abs_b,
                scheme: sch_b,
                host: h_b,
                port: p_b,
                absolute_path: ap_b,
                query: q_b,
                original_string: orig_b,
                ..
            },
        ) => {
            if *abs_a != *abs_b {
                return false;
            }
            if !*abs_a {
                return orig_a == orig_b;
            }
            sch_a == sch_b && h_a == h_b && p_a == p_b && ap_a == ap_b && q_a == q_b
        }
        _ => false,
    }
}

fn resolve_relative_against_base(
    base_uri: &str,
    relative: &str,
) -> core::result::Result<ParsedUri, String> {
    // If `relative` is already a valid absolute URI, return it directly.
    if let Ok(abs) = parse_uri(relative, 1) {
        return Ok(abs);
    }
    let base = parse_uri(base_uri, 1)?;
    let mut combined = String::new();
    combined.push_str(&base.scheme);
    combined.push_str("://");
    if !base.user_info.is_empty() {
        combined.push_str(&base.user_info);
        combined.push('@');
    }
    combined.push_str(&base.host);
    if base.port >= 0 && !base.is_default_port {
        combined.push(':');
        combined.push_str(&base.port.to_string());
    }
    if relative.starts_with('/') {
        combined.push_str(relative);
    } else if relative.starts_with('?') {
        combined.push_str(&base.absolute_path);
        combined.push_str(relative);
    } else if relative.starts_with('#') {
        combined.push_str(&base.absolute_path);
        combined.push_str(&base.query);
        combined.push_str(relative);
    } else {
        let dir = match base.absolute_path.rfind('/') {
            Some(idx) => &base.absolute_path[..=idx],
            None => "/",
        };
        combined.push_str(dir);
        combined.push_str(relative);
    }
    parse_uri(&combined, 1)
}

// ============================================================================
// System.Uri constructors, static methods, and instance methods
// ============================================================================

pub(crate) fn dispatch_uri_ctor(
    ctx: &mut CoreLibContext<'_>,
    sig: &MethodSig,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    let roots = collect_roots(None, args);
    match sig.params.as_slice() {
        [ElementType::String] => {
            let CoreValue::ObjectRef(str_ref) = require_arg(args, 0)? else {
                return Ok(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::ArgumentNullException,
                    "Value cannot be null. (Parameter 'uriString')",
                ));
            };
            let raw = ctx.heap.get_string(str_ref)?.to_owned();
            match parse_uri(&raw, 1) {
                Ok(parsed) => {
                    let r = alloc_parsed_uri(ctx, parsed, &roots)?;
                    Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))))
                }
                Err(msg) => Ok(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::UriFormatException,
                    msg,
                )),
            }
        }
        [ElementType::String, _] => {
            let CoreValue::ObjectRef(str_ref) = require_arg(args, 0)? else {
                return Ok(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::ArgumentNullException,
                    "Value cannot be null. (Parameter 'uriString')",
                ));
            };
            let kind = require_arg(args, 1)?.expect_i32("Uri..ctor(string, UriKind)")?;
            let raw = ctx.heap.get_string(str_ref)?.to_owned();
            match parse_uri(&raw, kind) {
                Ok(parsed) => {
                    let r = alloc_parsed_uri(ctx, parsed, &roots)?;
                    Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))))
                }
                Err(msg) => Ok(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::UriFormatException,
                    msg,
                )),
            }
        }
        [ElementType::Class(_), ElementType::String] => {
            let CoreValue::ObjectRef(base_ref) = require_arg(args, 0)? else {
                return Ok(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::ArgumentNullException,
                    "Value cannot be null. (Parameter 'baseUri')",
                ));
            };
            let base_abs = match ctx.heap.get(base_ref)? {
                HeapObject::Uri {
                    is_absolute: true,
                    absolute_uri,
                    ..
                } => absolute_uri.clone(),
                HeapObject::Uri {
                    is_absolute: false, ..
                } => {
                    return Ok(CoreLibOutcome::throw_with_message(
                        BuiltInExceptionKind::ArgumentOutOfRangeException,
                        "Base URI must be absolute.",
                    ));
                }
                other => {
                    return Err(ForgeError::runtime(
                        506,
                        format!(
                            "Uri..ctor(Uri, string) expected Uri, found {}",
                            other.runtime_type_id()
                        ),
                    ));
                }
            };
            let rel = match require_arg(args, 1)? {
                CoreValue::Null => String::new(),
                CoreValue::ObjectRef(s) => ctx.heap.get_string(s)?.to_owned(),
                other => {
                    return Err(ForgeError::runtime(
                        509,
                        format!("Uri..ctor(Uri, string) expected string, found {other}"),
                    ));
                }
            };
            match resolve_relative_against_base(&base_abs, &rel) {
                Ok(parsed) => {
                    let r = alloc_parsed_uri(ctx, parsed, &roots)?;
                    Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))))
                }
                Err(msg) => Ok(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::UriFormatException,
                    msg,
                )),
            }
        }
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}

#[allow(clippy::too_many_lines)]
pub(crate) fn dispatch_uri_static(
    ctx: &mut CoreLibContext<'_>,
    method_name: &str,
    sig: &MethodSig,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    let roots = collect_roots(None, args);
    match (method_name, sig.params.as_slice()) {
        ("TryCreate", [ElementType::String, _, ElementType::ByRef(_)]) => {
            let uri_arg = require_arg(args, 0)?;
            let kind =
                require_arg(args, 1)?.expect_i32("Uri.TryCreate(string, UriKind, out Uri)")?;
            let out_target = require_arg(args, 2)?.expect_byref("Uri.TryCreate out Uri")?;
            let CoreValue::ObjectRef(str_ref) = uri_arg else {
                ctx.store_byref(out_target, CoreValue::Null)?;
                return Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(0))));
            };
            let raw = ctx.heap.get_string(str_ref)?.to_owned();
            if let Ok(parsed) = parse_uri(&raw, kind) {
                let r = alloc_parsed_uri(ctx, parsed, &roots)?;
                ctx.store_byref(out_target, CoreValue::ObjectRef(r))?;
                Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(1))))
            } else {
                ctx.store_byref(out_target, CoreValue::Null)?;
                Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(0))))
            }
        }
        (
            "TryCreate",
            [
                ElementType::Class(_),
                ElementType::String,
                ElementType::ByRef(_),
            ],
        ) => {
            let base_arg = require_arg(args, 0)?;
            let rel_arg = require_arg(args, 1)?;
            let out_target = require_arg(args, 2)?.expect_byref("Uri.TryCreate out Uri")?;
            let CoreValue::ObjectRef(base_ref) = base_arg else {
                ctx.store_byref(out_target, CoreValue::Null)?;
                return Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(0))));
            };
            let HeapObject::Uri {
                is_absolute: true,
                absolute_uri,
                ..
            } = ctx.heap.get(base_ref)?
            else {
                ctx.store_byref(out_target, CoreValue::Null)?;
                return Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(0))));
            };
            let base_abs = absolute_uri.clone();
            let rel = match rel_arg {
                CoreValue::Null => String::new(),
                CoreValue::ObjectRef(s) => ctx.heap.get_string(s)?.to_owned(),
                _ => {
                    ctx.store_byref(out_target, CoreValue::Null)?;
                    return Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(0))));
                }
            };
            if let Ok(parsed) = resolve_relative_against_base(&base_abs, &rel) {
                let r = alloc_parsed_uri(ctx, parsed, &roots)?;
                ctx.store_byref(out_target, CoreValue::ObjectRef(r))?;
                Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(1))))
            } else {
                ctx.store_byref(out_target, CoreValue::Null)?;
                Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(0))))
            }
        }
        ("EscapeDataString", [ElementType::String]) => {
            let CoreValue::ObjectRef(str_ref) = require_arg(args, 0)? else {
                return Ok(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::ArgumentNullException,
                    "Value cannot be null. (Parameter 'stringToEscape')",
                ));
            };
            let encoded = escape_data_string(ctx.heap.get_string(str_ref)?);
            ctx.maybe_gc(&roots)?;
            let out = ctx.heap.alloc_string(encoded)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(out))))
        }
        ("UnescapeDataString", [ElementType::String]) => {
            let CoreValue::ObjectRef(str_ref) = require_arg(args, 0)? else {
                return Ok(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::ArgumentNullException,
                    "Value cannot be null. (Parameter 'stringToUnescape')",
                ));
            };
            let decoded = unescape_data_string(ctx.heap.get_string(str_ref)?);
            ctx.maybe_gc(&roots)?;
            let out = ctx.heap.alloc_string(decoded)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(out))))
        }
        ("op_Equality" | "op_Inequality", [ElementType::Class(_), ElementType::Class(_)]) => {
            let lhs = require_arg(args, 0)?;
            let rhs = require_arg(args, 1)?;
            let eq = match (lhs, rhs) {
                (CoreValue::Null, CoreValue::Null) => true,
                (CoreValue::ObjectRef(a), CoreValue::ObjectRef(b)) => uris_equal(ctx.heap, a, b),
                _ => false,
            };
            let res = if method_name == "op_Equality" {
                eq
            } else {
                !eq
            };
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(i32::from(
                res,
            )))))
        }
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}

#[allow(clippy::too_many_lines)]
pub(crate) fn dispatch_uri_instance(
    ctx: &mut CoreLibContext<'_>,
    method_name: &str,
    sig: &MethodSig,
    receiver: CoreValue,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    let CoreValue::ObjectRef(uri_ref) = receiver else {
        if receiver == CoreValue::Null {
            return Ok(CoreLibOutcome::throw(
                BuiltInExceptionKind::NullReferenceException,
            ));
        }
        return Err(ForgeError::runtime(
            509,
            format!("Uri::{method_name} requires object receiver, found {receiver}"),
        ));
    };
    let roots = collect_roots(Some(receiver), args);

    if matches!(method_name, "Equals") && sig.params.len() == 1 {
        let eq = match require_arg(args, 0)? {
            CoreValue::ObjectRef(other_ref) => uris_equal(ctx.heap, uri_ref, other_ref),
            _ => false,
        };
        return Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(i32::from(
            eq,
        )))));
    }

    let HeapObject::Uri {
        original_string,
        is_absolute,
        scheme,
        user_info,
        host,
        port,
        is_default_port,
        absolute_path,
        query,
        fragment,
        absolute_uri,
        display_string,
    } = ctx.heap.get(uri_ref)?
    else {
        return Err(ForgeError::runtime(506, "expected System.Uri receiver"));
    };

    let is_abs = *is_absolute;
    let port_val = *port;
    let is_def_port = *is_default_port;

    match (method_name, sig.params.as_slice()) {
        ("get_OriginalString", []) => {
            let s = original_string.clone();
            ctx.maybe_gc(&roots)?;
            let r = ctx.heap.alloc_string(s)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))))
        }
        ("get_IsAbsoluteUri", []) => Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(i32::from(
            is_abs,
        ))))),
        ("ToString", []) => {
            let s = display_string.clone();
            ctx.maybe_gc(&roots)?;
            let r = ctx.heap.alloc_string(s)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))))
        }
        ("get_Scheme", []) => {
            if !is_abs {
                return Ok(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::InvalidOperationException,
                    "This operation is not supported for a relative URI.",
                ));
            }
            let s = scheme.clone();
            ctx.maybe_gc(&roots)?;
            let r = ctx.heap.alloc_string(s)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))))
        }
        ("get_Host", []) => {
            if !is_abs {
                return Ok(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::InvalidOperationException,
                    "This operation is not supported for a relative URI.",
                ));
            }
            let s = host.clone();
            ctx.maybe_gc(&roots)?;
            let r = ctx.heap.alloc_string(s)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))))
        }
        ("get_DnsSafeHost", []) => {
            if !is_abs {
                return Ok(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::InvalidOperationException,
                    "This operation is not supported for a relative URI.",
                ));
            }
            let s = host
                .trim_start_matches('[')
                .trim_end_matches(']')
                .to_owned();
            ctx.maybe_gc(&roots)?;
            let r = ctx.heap.alloc_string(s)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))))
        }
        ("get_Port", []) => {
            if !is_abs {
                return Ok(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::InvalidOperationException,
                    "This operation is not supported for a relative URI.",
                ));
            }
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(port_val))))
        }
        ("get_IsDefaultPort", []) => {
            if !is_abs {
                return Ok(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::InvalidOperationException,
                    "This operation is not supported for a relative URI.",
                ));
            }
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(i32::from(
                is_def_port,
            )))))
        }
        ("get_AbsolutePath", []) => {
            if !is_abs {
                return Ok(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::InvalidOperationException,
                    "This operation is not supported for a relative URI.",
                ));
            }
            let s = absolute_path.clone();
            ctx.maybe_gc(&roots)?;
            let r = ctx.heap.alloc_string(s)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))))
        }
        ("get_LocalPath", []) => {
            if !is_abs {
                return Ok(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::InvalidOperationException,
                    "This operation is not supported for a relative URI.",
                ));
            }
            let s = unescape_data_string(absolute_path);
            ctx.maybe_gc(&roots)?;
            let r = ctx.heap.alloc_string(s)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))))
        }
        ("get_Query", []) => {
            if !is_abs {
                return Ok(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::InvalidOperationException,
                    "This operation is not supported for a relative URI.",
                ));
            }
            let s = query.clone();
            ctx.maybe_gc(&roots)?;
            let r = ctx.heap.alloc_string(s)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))))
        }
        ("get_Fragment", []) => {
            if !is_abs {
                return Ok(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::InvalidOperationException,
                    "This operation is not supported for a relative URI.",
                ));
            }
            let s = fragment.clone();
            ctx.maybe_gc(&roots)?;
            let r = ctx.heap.alloc_string(s)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))))
        }
        ("get_AbsoluteUri", []) => {
            if !is_abs {
                return Ok(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::InvalidOperationException,
                    "This operation is not supported for a relative URI.",
                ));
            }
            let s = absolute_uri.clone();
            ctx.maybe_gc(&roots)?;
            let r = ctx.heap.alloc_string(s)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))))
        }
        ("get_PathAndQuery", []) => {
            if !is_abs {
                return Ok(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::InvalidOperationException,
                    "This operation is not supported for a relative URI.",
                ));
            }
            let s = format!("{absolute_path}{query}");
            ctx.maybe_gc(&roots)?;
            let r = ctx.heap.alloc_string(s)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))))
        }
        ("get_UserInfo", []) => {
            if !is_abs {
                return Ok(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::InvalidOperationException,
                    "This operation is not supported for a relative URI.",
                ));
            }
            let s = user_info.clone();
            ctx.maybe_gc(&roots)?;
            let r = ctx.heap.alloc_string(s)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))))
        }
        ("get_Authority", []) => {
            if !is_abs {
                return Ok(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::InvalidOperationException,
                    "This operation is not supported for a relative URI.",
                ));
            }
            let s = if port_val >= 0 && !is_def_port {
                format!("{host}:{port_val}")
            } else {
                host.clone()
            };
            ctx.maybe_gc(&roots)?;
            let r = ctx.heap.alloc_string(s)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))))
        }
        ("get_IsLoopback", []) => {
            if !is_abs {
                return Ok(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::InvalidOperationException,
                    "This operation is not supported for a relative URI.",
                ));
            }
            let loopback = host == "localhost"
                || host == "127.0.0.1"
                || host == "[::1]"
                || host.starts_with("127.");
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(i32::from(
                loopback,
            )))))
        }
        ("get_IsFile", []) => {
            if !is_abs {
                return Ok(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::InvalidOperationException,
                    "This operation is not supported for a relative URI.",
                ));
            }
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(i32::from(
                scheme == "file",
            )))))
        }
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}

// ============================================================================
// System.UriBuilder
// ============================================================================

#[allow(clippy::too_many_arguments)]
fn build_uri_string_from_builder(
    scheme: &str,
    user_name: &str,
    password: &str,
    host: &str,
    port: i32,
    path: &str,
    query: &str,
    fragment: &str,
    include_explicit_default_port: bool,
) -> String {
    let mut s = String::new();
    if !scheme.is_empty() {
        s.push_str(&scheme.to_ascii_lowercase());
        s.push_str("://");
    }
    if !user_name.is_empty() {
        s.push_str(user_name);
        if !password.is_empty() {
            s.push(':');
            s.push_str(password);
        }
        s.push('@');
    }
    s.push_str(host);
    if port >= 0 {
        let def = default_port_for_scheme(&scheme.to_ascii_lowercase());
        if include_explicit_default_port || port != def {
            s.push(':');
            s.push_str(&port.to_string());
        }
    }
    if path.is_empty() {
        s.push('/');
    } else if !path.starts_with('/') {
        s.push('/');
        s.push_str(path);
    } else {
        s.push_str(path);
    }
    if !query.is_empty() {
        if !query.starts_with('?') {
            s.push('?');
        }
        s.push_str(query);
    }
    if !fragment.is_empty() {
        if !fragment.starts_with('#') {
            s.push('#');
        }
        s.push_str(fragment);
    }
    s
}

#[allow(clippy::too_many_lines)]
pub(crate) fn dispatch_uri_builder_ctor(
    ctx: &mut CoreLibContext<'_>,
    sig: &MethodSig,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    let roots = collect_roots(None, args);
    match sig.params.as_slice() {
        [] => {
            ctx.maybe_gc(&roots)?;
            let r = ctx.heap.alloc_uri_builder(
                String::from("http"),
                String::new(),
                String::new(),
                String::from("localhost"),
                -1,
                String::from("/"),
                String::new(),
                String::new(),
            )?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))))
        }
        [ElementType::String] => {
            let CoreValue::ObjectRef(s_ref) = require_arg(args, 0)? else {
                return Ok(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::ArgumentNullException,
                    "Value cannot be null. (Parameter 'uri')",
                ));
            };
            let raw = ctx.heap.get_string(s_ref)?.to_owned();
            let candidate = if raw.contains("://") {
                raw
            } else {
                format!("http://{raw}")
            };
            let parsed = match parse_uri(&candidate, 1) {
                Ok(p) => p,
                Err(msg) => {
                    return Ok(CoreLibOutcome::throw_with_message(
                        BuiltInExceptionKind::UriFormatException,
                        msg,
                    ));
                }
            };
            let (user_name, password) = match parsed.user_info.split_once(':') {
                Some((u, p)) => (u.to_owned(), p.to_owned()),
                None => (parsed.user_info.clone(), String::new()),
            };
            ctx.maybe_gc(&roots)?;
            let r = ctx.heap.alloc_uri_builder(
                parsed.scheme,
                user_name,
                password,
                parsed.host,
                parsed.port,
                parsed.absolute_path,
                parsed.query,
                parsed.fragment,
            )?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))))
        }
        [ElementType::Class(_)] => {
            let CoreValue::ObjectRef(u_ref) = require_arg(args, 0)? else {
                return Ok(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::ArgumentNullException,
                    "Value cannot be null. (Parameter 'uri')",
                ));
            };
            let (scheme, user_info, host, port, path, query, fragment) =
                match ctx.heap.get(u_ref)? {
                    HeapObject::Uri {
                        is_absolute: true,
                        scheme,
                        user_info,
                        host,
                        port,
                        absolute_path,
                        query,
                        fragment,
                        ..
                    } => (
                        scheme.clone(),
                        user_info.clone(),
                        host.clone(),
                        *port,
                        absolute_path.clone(),
                        query.clone(),
                        fragment.clone(),
                    ),
                    HeapObject::Uri {
                        is_absolute: false, ..
                    } => {
                        return Ok(CoreLibOutcome::throw_with_message(
                            BuiltInExceptionKind::ArgumentOutOfRangeException,
                            "URI must be absolute.",
                        ));
                    }
                    other => {
                        return Err(ForgeError::runtime(
                            506,
                            format!(
                                "UriBuilder..ctor(Uri) expected Uri, found {}",
                                other.runtime_type_id()
                            ),
                        ));
                    }
                };
            let (user_name, password) = match user_info.split_once(':') {
                Some((u, p)) => (u.to_owned(), p.to_owned()),
                None => (user_info, String::new()),
            };
            ctx.maybe_gc(&roots)?;
            let r = ctx.heap.alloc_uri_builder(
                scheme, user_name, password, host, port, path, query, fragment,
            )?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))))
        }
        [ElementType::String, ElementType::String] => {
            let scheme = read_opt_string(ctx, require_arg(args, 0)?)?;
            let host = read_opt_string(ctx, require_arg(args, 1)?)?;
            ctx.maybe_gc(&roots)?;
            let r = ctx.heap.alloc_uri_builder(
                scheme.to_ascii_lowercase(),
                String::new(),
                String::new(),
                host,
                -1,
                String::from("/"),
                String::new(),
                String::new(),
            )?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))))
        }
        [ElementType::String, ElementType::String, ElementType::I4] => {
            let scheme = read_opt_string(ctx, require_arg(args, 0)?)?;
            let host = read_opt_string(ctx, require_arg(args, 1)?)?;
            let port = require_arg(args, 2)?.expect_i32("UriBuilder..ctor(scheme, host, port)")?;
            if !(-1..=65535).contains(&port) {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentOutOfRangeException,
                ));
            }
            ctx.maybe_gc(&roots)?;
            let r = ctx.heap.alloc_uri_builder(
                scheme.to_ascii_lowercase(),
                String::new(),
                String::new(),
                host,
                port,
                String::from("/"),
                String::new(),
                String::new(),
            )?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))))
        }
        [
            ElementType::String,
            ElementType::String,
            ElementType::I4,
            ElementType::String,
        ] => {
            let scheme = read_opt_string(ctx, require_arg(args, 0)?)?;
            let host = read_opt_string(ctx, require_arg(args, 1)?)?;
            let port =
                require_arg(args, 2)?.expect_i32("UriBuilder..ctor(scheme, host, port, path)")?;
            if !(-1..=65535).contains(&port) {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentOutOfRangeException,
                ));
            }
            let path = read_opt_string(ctx, require_arg(args, 3)?)?;
            ctx.maybe_gc(&roots)?;
            let r = ctx.heap.alloc_uri_builder(
                scheme.to_ascii_lowercase(),
                String::new(),
                String::new(),
                host,
                port,
                if path.is_empty() {
                    String::from("/")
                } else {
                    path
                },
                String::new(),
                String::new(),
            )?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))))
        }
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}

fn read_opt_string(ctx: &CoreLibContext<'_>, val: CoreValue) -> Result<String> {
    match val {
        CoreValue::Null => Ok(String::new()),
        CoreValue::ObjectRef(r) => Ok(ctx.heap.get_string(r)?.to_owned()),
        other => Err(ForgeError::runtime(
            509,
            format!("expected System.String, found {other}"),
        )),
    }
}

#[allow(clippy::too_many_lines)]
pub(crate) fn dispatch_uri_builder_instance(
    ctx: &mut CoreLibContext<'_>,
    method_name: &str,
    sig: &MethodSig,
    receiver: CoreValue,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    let CoreValue::ObjectRef(b_ref) = receiver else {
        if receiver == CoreValue::Null {
            return Ok(CoreLibOutcome::throw(
                BuiltInExceptionKind::NullReferenceException,
            ));
        }
        return Err(ForgeError::runtime(
            509,
            format!("UriBuilder::{method_name} requires object receiver, found {receiver}"),
        ));
    };
    let roots = collect_roots(Some(receiver), args);

    match (method_name, sig.params.as_slice()) {
        ("get_Scheme", []) => {
            let s = match ctx.heap.get(b_ref)? {
                HeapObject::UriBuilder { scheme, .. } => scheme.clone(),
                _ => return Err(ForgeError::runtime(506, "expected UriBuilder")),
            };
            ctx.maybe_gc(&roots)?;
            let r = ctx.heap.alloc_string(s)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))))
        }
        ("set_Scheme", [ElementType::String]) => {
            let v = read_opt_string(ctx, require_arg(args, 0)?)?
                .trim_end_matches(':')
                .to_ascii_lowercase();
            if let HeapObject::UriBuilder { scheme, .. } = ctx.heap.get_mut(b_ref)? {
                *scheme = v;
            }
            Ok(CoreLibOutcome::Returned(None))
        }
        ("get_Host", []) => {
            let s = match ctx.heap.get(b_ref)? {
                HeapObject::UriBuilder { host, .. } => host.clone(),
                _ => return Err(ForgeError::runtime(506, "expected UriBuilder")),
            };
            ctx.maybe_gc(&roots)?;
            let r = ctx.heap.alloc_string(s)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))))
        }
        ("set_Host", [ElementType::String]) => {
            let v = read_opt_string(ctx, require_arg(args, 0)?)?;
            if let HeapObject::UriBuilder { host, .. } = ctx.heap.get_mut(b_ref)? {
                *host = v;
            }
            Ok(CoreLibOutcome::Returned(None))
        }
        ("get_Port", []) => {
            let p = match ctx.heap.get(b_ref)? {
                HeapObject::UriBuilder { port, .. } => *port,
                _ => return Err(ForgeError::runtime(506, "expected UriBuilder")),
            };
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(p))))
        }
        ("set_Port", [ElementType::I4]) => {
            let p = require_arg(args, 0)?.expect_i32("UriBuilder.set_Port")?;
            if !(-1..=65535).contains(&p) {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentOutOfRangeException,
                ));
            }
            if let HeapObject::UriBuilder { port, .. } = ctx.heap.get_mut(b_ref)? {
                *port = p;
            }
            Ok(CoreLibOutcome::Returned(None))
        }
        ("get_Path", []) => {
            let s = match ctx.heap.get(b_ref)? {
                HeapObject::UriBuilder { path, .. } => path.clone(),
                _ => return Err(ForgeError::runtime(506, "expected UriBuilder")),
            };
            ctx.maybe_gc(&roots)?;
            let r = ctx.heap.alloc_string(s)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))))
        }
        ("set_Path", [ElementType::String]) => {
            let v = read_opt_string(ctx, require_arg(args, 0)?)?;
            if let HeapObject::UriBuilder { path, .. } = ctx.heap.get_mut(b_ref)? {
                *path = if v.is_empty() { String::from("/") } else { v };
            }
            Ok(CoreLibOutcome::Returned(None))
        }
        ("get_Query", []) => {
            let s = match ctx.heap.get(b_ref)? {
                HeapObject::UriBuilder { query, .. } => query.clone(),
                _ => return Err(ForgeError::runtime(506, "expected UriBuilder")),
            };
            ctx.maybe_gc(&roots)?;
            let r = ctx.heap.alloc_string(s)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))))
        }
        ("set_Query", [ElementType::String]) => {
            let v = read_opt_string(ctx, require_arg(args, 0)?)?;
            let norm = if v.is_empty() {
                String::new()
            } else if v.starts_with('?') {
                v
            } else {
                format!("?{v}")
            };
            if let HeapObject::UriBuilder { query, .. } = ctx.heap.get_mut(b_ref)? {
                *query = norm;
            }
            Ok(CoreLibOutcome::Returned(None))
        }
        ("get_Fragment", []) => {
            let s = match ctx.heap.get(b_ref)? {
                HeapObject::UriBuilder { fragment, .. } => fragment.clone(),
                _ => return Err(ForgeError::runtime(506, "expected UriBuilder")),
            };
            ctx.maybe_gc(&roots)?;
            let r = ctx.heap.alloc_string(s)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))))
        }
        ("set_Fragment", [ElementType::String]) => {
            let v = read_opt_string(ctx, require_arg(args, 0)?)?;
            let norm = if v.is_empty() {
                String::new()
            } else if v.starts_with('#') {
                v
            } else {
                format!("#{v}")
            };
            if let HeapObject::UriBuilder { fragment, .. } = ctx.heap.get_mut(b_ref)? {
                *fragment = norm;
            }
            Ok(CoreLibOutcome::Returned(None))
        }
        ("get_Uri", []) => {
            let built = match ctx.heap.get(b_ref)? {
                HeapObject::UriBuilder {
                    scheme,
                    user_name,
                    password,
                    host,
                    port,
                    path,
                    query,
                    fragment,
                } => build_uri_string_from_builder(
                    scheme, user_name, password, host, *port, path, query, fragment, false,
                ),
                _ => return Err(ForgeError::runtime(506, "expected UriBuilder")),
            };
            match parse_uri(&built, 1) {
                Ok(parsed) => {
                    let r = alloc_parsed_uri(ctx, parsed, &roots)?;
                    Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))))
                }
                Err(msg) => Ok(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::UriFormatException,
                    msg,
                )),
            }
        }
        ("ToString", []) => {
            let built = match ctx.heap.get(b_ref)? {
                HeapObject::UriBuilder {
                    scheme,
                    user_name,
                    password,
                    host,
                    port,
                    path,
                    query,
                    fragment,
                } => build_uri_string_from_builder(
                    scheme, user_name, password, host, *port, path, query, fragment, true,
                ),
                _ => return Err(ForgeError::runtime(506, "expected UriBuilder")),
            };
            ctx.maybe_gc(&roots)?;
            let r = ctx.heap.alloc_string(built)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))))
        }
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}
