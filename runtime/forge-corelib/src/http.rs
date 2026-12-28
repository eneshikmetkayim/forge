//! `System.Net.Http.HttpClient`, `HttpResponseMessage`, `HttpContent`, `StringContent`,
//! `System.Net.Http.Headers` (`HttpContentHeaders`, `MediaTypeHeaderValue`), and
//! `System.Net.Http.Json` (`HttpClientJsonExtensions`, `HttpContentJsonExtensions`,
//! `JsonContent`) intrinsics implemented in pure safe Rust (`#![forbid(unsafe_code)]`)
//! over `std::net::TcpStream` for deterministic HTTP/1.1 loopback communication.

use std::io::{Read, Write};
use std::net::SocketAddr;
use std::time::Duration;

use forge_cts::TypeTable;
use forge_eh::{BuiltInExceptionKind, allocate_exception};
use forge_foundation::{ForgeError, Result};
use forge_gc::{GcHeap, GcRef, HeapObject, ManagedValue, TaskState, TypeId};
use forge_metadata::{ElementType, Metadata, MethodSig};
use forge_reflection::ReflectionRegistry;

use crate::json::{dispatch_json_deserialize, dispatch_json_serialize};
use crate::net::{connect_validated_loopback_addrs, resolve_validated_loopback_addrs};
use crate::{CoreLibContext, CoreLibOutcome, CoreValue, collect_roots, require_arg};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const IO_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_HTTP_RESPONSE_BYTES: usize = 16 * 1024 * 1024;
const DEFAULT_JSON_MEDIA_TYPE: &str = "application/json";
const DEFAULT_JSON_CHARSET: &str = "utf-8";

#[derive(Debug, Clone, PartialEq, Eq)]
struct ParsedHttpUrl {
    addrs: Vec<SocketAddr>,
    host_header: String,
    path_and_query: String,
}

fn parse_http_url(raw: &str) -> core::result::Result<ParsedHttpUrl, String> {
    let trimmed = raw.trim();
    let Some(rest) = trimmed.strip_prefix("http://") else {
        return Err(format!(
            "Unsupported URI scheme (only http:// loopback URLs are supported): '{trimmed}'"
        ));
    };

    let (authority, path_and_query) = match rest.find(['/', '?']) {
        Some(idx) => {
            let auth = &rest[..idx];
            let tail = &rest[idx..];
            let pq = if tail.starts_with('?') {
                format!("/{tail}")
            } else {
                tail.to_owned()
            };
            (auth, pq)
        }
        None => (rest, String::from("/")),
    };

    if authority.is_empty() {
        return Err(format!("Missing host in HTTP URL: '{trimmed}'"));
    }

    let (host, port, host_for_header) = if let Some(after_open) = authority.strip_prefix('[') {
        let Some(close_idx) = after_open.find(']') else {
            return Err(format!("Malformed IPv6 host in HTTP URL: '{trimmed}'"));
        };
        let ipv6_host = &after_open[..close_idx];
        let tail = &after_open[close_idx + 1..];
        let port = if tail.is_empty() {
            80u16
        } else if let Some(p_str) = tail.strip_prefix(':') {
            p_str
                .parse::<u16>()
                .map_err(|_| format!("Invalid port '{p_str}' in HTTP URL: '{trimmed}'"))?
        } else {
            return Err(format!("Malformed authority in HTTP URL: '{trimmed}'"));
        };
        (ipv6_host, port, format!("[{ipv6_host}]"))
    } else {
        match authority.rsplit_once(':') {
            Some((h, p_str)) => {
                let port = p_str
                    .parse::<u16>()
                    .map_err(|_| format!("Invalid port '{p_str}' in HTTP URL: '{trimmed}'"))?;
                (h, port, h.to_owned())
            }
            None => (authority, 80u16, authority.to_owned()),
        }
    };

    let addrs = resolve_validated_loopback_addrs(host, port)?;

    let host_header = if port == 80 {
        host_for_header
    } else {
        format!("{host_for_header}:{port}")
    };

    Ok(ParsedHttpUrl {
        addrs,
        host_header,
        path_and_query,
    })
}

/// Formats a `MediaTypeHeaderValue` (`"application/json; charset=utf-8"` or `"application/json"`).
pub(crate) fn format_media_type_header_value(media_type: &str, char_set: Option<&str>) -> String {
    match char_set {
        Some(cs) if !cs.is_empty() => format!("{media_type}; charset={cs}"),
        _ => media_type.to_owned(),
    }
}

/// Parses an HTTP `Content-Type` header string into `(media_type, optional_charset)`.
pub(crate) fn parse_content_type_header(raw: &str) -> Option<(String, Option<String>)> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let mut parts = trimmed.split(';');
    let media_type = parts.next()?.trim();
    if media_type.is_empty() || !media_type.contains('/') {
        return None;
    }
    let mut char_set = None;
    for param in parts {
        if let Some((k, v)) = param.split_once('=')
            && k.trim().eq_ignore_ascii_case("charset")
        {
            let cleaned = v.trim().trim_matches('"');
            if !cleaned.is_empty() {
                char_set = Some(cleaned.to_owned());
            }
        }
    }
    Some((media_type.to_owned(), char_set))
}

#[allow(clippy::too_many_lines)]
fn perform_http_request(
    method: &str,
    url: &str,
    content_type: Option<&str>,
    body_bytes: Option<&[u8]>,
) -> core::result::Result<(i32, Option<String>, String), String> {
    let parsed = parse_http_url(url)?;

    let mut stream = connect_validated_loopback_addrs(&parsed.addrs, Some(CONNECT_TIMEOUT))?;
    let _ = stream.set_read_timeout(Some(IO_TIMEOUT));
    let _ = stream.set_write_timeout(Some(IO_TIMEOUT));

    let mut header = format!(
        "{method} {} HTTP/1.1\r\nHost: {}\r\n",
        parsed.path_and_query, parsed.host_header
    );
    if let Some(ct) = content_type {
        header.push_str("Content-Type: ");
        header.push_str(ct);
        header.push_str("\r\n");
    }
    if let Some(payload) = body_bytes {
        use core::fmt::Write as _;
        let _ = write!(header, "Content-Length: {}\r\n", payload.len());
    }
    header.push_str("Connection: close\r\n\r\n");
    let mut request_bytes = header.into_bytes();
    if let Some(payload) = body_bytes
        && !payload.is_empty()
    {
        request_bytes.extend_from_slice(payload);
    }

    stream
        .write_all(&request_bytes)
        .map_err(|err| format!("Failed writing HTTP request: {err}"))?;
    stream
        .flush()
        .map_err(|err| format!("Failed flushing HTTP request: {err}"))?;

    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    let header_end = loop {
        if let Some(pos) = find_header_end(&buf) {
            break pos;
        }
        let n = stream
            .read(&mut chunk)
            .map_err(|err| format!("Failed reading HTTP response headers: {err}"))?;
        if n == 0 {
            return Err(String::from(
                "Connection closed before complete HTTP response headers were received.",
            ));
        }
        if buf.len().saturating_add(n) > MAX_HTTP_RESPONSE_BYTES {
            return Err(String::from("HTTP response exceeds maximum allowed size."));
        }
        buf.extend_from_slice(&chunk[..n]);
    };

    let header_bytes = &buf[..header_end];
    let body_start = header_end + 4;
    let header_str = String::from_utf8_lossy(header_bytes);
    let mut lines = header_str.split("\r\n");

    let status_line = lines
        .next()
        .ok_or_else(|| String::from("Empty HTTP response status line."))?;
    let status_code = parse_status_code(status_line)?;

    let mut content_length: Option<usize> = None;
    let mut response_content_type: Option<String> = None;
    let mut is_chunked = false;
    for line in lines {
        if let Some((name, value)) = line.split_once(':') {
            let trimmed_name = name.trim();
            let trimmed_val = value.trim();
            if trimmed_name.eq_ignore_ascii_case("content-length") {
                if let Ok(len) = trimmed_val.parse::<usize>() {
                    content_length = Some(len);
                }
            } else if trimmed_name.eq_ignore_ascii_case("content-type") {
                response_content_type = Some(trimmed_val.to_owned());
            } else if trimmed_name.eq_ignore_ascii_case("transfer-encoding")
                && trimmed_val.to_ascii_lowercase().contains("chunked")
            {
                is_chunked = true;
            }
        }
    }

    let mut body = buf[body_start..].to_vec();
    if let Some(expected_len) = content_length {
        if expected_len > MAX_HTTP_RESPONSE_BYTES {
            return Err(String::from(
                "HTTP Content-Length exceeds maximum allowed size.",
            ));
        }
        while body.len() < expected_len {
            let n = stream
                .read(&mut chunk)
                .map_err(|err| format!("Failed reading HTTP response body: {err}"))?;
            if n == 0 {
                break;
            }
            body.extend_from_slice(&chunk[..n]);
        }
        body.truncate(expected_len);
    } else {
        loop {
            let n = stream
                .read(&mut chunk)
                .map_err(|err| format!("Failed reading HTTP response body: {err}"))?;
            if n == 0 {
                break;
            }
            if body.len().saturating_add(n) > MAX_HTTP_RESPONSE_BYTES {
                return Err(String::from(
                    "HTTP response body exceeds maximum allowed size.",
                ));
            }
            body.extend_from_slice(&chunk[..n]);
        }
        if is_chunked {
            body = decode_chunked_body(&body)?;
        }
    }

    Ok((
        status_code,
        response_content_type,
        String::from_utf8_lossy(&body).into_owned(),
    ))
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

fn parse_status_code(status_line: &str) -> core::result::Result<i32, String> {
    let mut parts = status_line.split_whitespace();
    let version = parts
        .next()
        .ok_or_else(|| format!("Malformed HTTP status line: '{status_line}'"))?;
    if !version.starts_with("HTTP/") {
        return Err(format!("Malformed HTTP status line: '{status_line}'"));
    }
    let code_str = parts
        .next()
        .ok_or_else(|| format!("Missing HTTP status code in: '{status_line}'"))?;
    code_str
        .parse::<i32>()
        .map_err(|_| format!("Invalid HTTP status code '{code_str}'"))
}

fn decode_chunked_body(raw: &[u8]) -> core::result::Result<Vec<u8>, String> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos < raw.len() {
        let Some(rel_crlf) = raw[pos..].windows(2).position(|w| w == b"\r\n") else {
            return Err(String::from("Malformed chunked HTTP transfer encoding."));
        };
        let size_line = String::from_utf8_lossy(&raw[pos..pos + rel_crlf]);
        let size_hex = size_line.split(';').next().unwrap_or("").trim();
        let chunk_size = usize::from_str_radix(size_hex, 16)
            .map_err(|_| format!("Invalid HTTP chunk size '{size_hex}'."))?;
        pos += rel_crlf + 2;
        if chunk_size == 0 {
            break;
        }
        let end = pos
            .checked_add(chunk_size)
            .ok_or_else(|| String::from("HTTP chunk size overflow."))?;
        let chunk_slice = raw
            .get(pos..end)
            .ok_or_else(|| String::from("Truncated HTTP chunked body."))?;
        out.extend_from_slice(chunk_slice);
        pos = end;
        if raw.get(pos..pos + 2) == Some(b"\r\n") {
            pos += 2;
        }
    }
    Ok(out)
}

fn resolve_request_url(base_address: Option<&str>, url: &str) -> String {
    if url.starts_with("http://") || url.starts_with("https://") {
        return url.to_owned();
    }
    if let Some(base) = base_address {
        let trimmed_base = base.trim_end_matches('/');
        let trimmed_rel = url.trim_start_matches('/');
        format!("{trimmed_base}/{trimmed_rel}")
    } else {
        url.to_owned()
    }
}

fn read_request_uri_arg(heap: &GcHeap, val: CoreValue, context: &str) -> Result<Option<String>> {
    match val {
        CoreValue::Null => Ok(None),
        CoreValue::ObjectRef(r) => match heap.get(r)? {
            HeapObject::String(s) => Ok(Some(s.clone())),
            HeapObject::Uri {
                original_string, ..
            } => Ok(Some(original_string.clone())),
            other => Err(ForgeError::runtime(
                509,
                format!(
                    "{context} expected string or Uri, found {}",
                    other.runtime_type_id()
                ),
            )),
        },
        other => Err(ForgeError::runtime(
            509,
            format!("{context} expected string or Uri, found {other}"),
        )),
    }
}

fn extract_http_content_body_and_type(
    heap: &GcHeap,
    content_ref: GcRef,
) -> Result<(String, Option<String>)> {
    match heap.get(content_ref)? {
        HeapObject::HttpContent {
            body, content_type, ..
        } => {
            let ct = if let Some(ct_ref) = *content_type {
                match heap.get(ct_ref)? {
                    HeapObject::MediaTypeHeaderValue {
                        media_type,
                        char_set,
                    } => Some(format_media_type_header_value(
                        media_type,
                        char_set.as_deref(),
                    )),
                    _ => None,
                }
            } else {
                None
            };
            Ok((body.clone(), ct))
        }
        HeapObject::HttpResponseMessage {
            body, content_type, ..
        } => Ok((body.clone(), content_type.clone())),
        HeapObject::Instance {
            type_id: TypeId::HTTP_CONTENT,
            fields,
        } => {
            let body = match fields.first().copied() {
                Some(ManagedValue::Object(str_ref)) => heap.get_string(str_ref)?.to_owned(),
                _ => String::new(),
            };
            Ok((body, None))
        }
        other => Err(ForgeError::runtime(
            506,
            format!(
                "managed object {content_ref} is not System.Net.Http.HttpContent ({})",
                other.runtime_type_id()
            ),
        )),
    }
}

fn find_json_options_arg(heap: &GcHeap, args: &[CoreValue]) -> Option<CoreValue> {
    args.iter().copied().find(|v| {
        matches!(
            v,
            CoreValue::ObjectRef(r)
                if matches!(heap.get(*r), Ok(HeapObject::JsonSerializerOptions { .. }))
        )
    })
}

fn faulted_task(
    heap: &mut GcHeap,
    types: &TypeTable,
    task_type_id: TypeId,
    kind: BuiltInExceptionKind,
    message: Option<&str>,
) -> Result<CoreLibOutcome> {
    let ex_ref = allocate_exception(heap, types, kind.type_id(), message)?;
    let task_ref = heap.alloc_task(
        task_type_id,
        TaskState::Faulted,
        ManagedValue::Null,
        Some(ex_ref),
    )?;
    Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
        task_ref,
    ))))
}

pub(crate) fn dispatch_http_client_ctor(
    ctx: &mut CoreLibContext<'_>,
    sig: &MethodSig,
    _args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    if sig.params.is_empty() {
        ctx.maybe_gc(&[])?;
        let client_ref = ctx.heap.alloc_http_client(None)?;
        return Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
            client_ref,
        ))));
    }
    Ok(CoreLibOutcome::NotHandled)
}

pub(crate) fn dispatch_media_type_header_value_ctor(
    ctx: &mut CoreLibContext<'_>,
    sig: &MethodSig,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    let roots = collect_roots(None, args);
    match sig.params.len() {
        1 => {
            let CoreValue::ObjectRef(s_ref) = require_arg(args, 0)? else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentNullException,
                ));
            };
            let raw = ctx.heap.get_string(s_ref)?.to_owned();
            let Some((mt, cs)) = parse_content_type_header(&raw) else {
                return Ok(CoreLibOutcome::throw(BuiltInExceptionKind::FormatException));
            };
            ctx.maybe_gc(&roots)?;
            let r = ctx.heap.alloc_media_type_header_value(mt, cs)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))))
        }
        2 => {
            let CoreValue::ObjectRef(s_ref) = require_arg(args, 0)? else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentNullException,
                ));
            };
            let raw = ctx.heap.get_string(s_ref)?.to_owned();
            let Some((mt, _)) = parse_content_type_header(&raw) else {
                return Ok(CoreLibOutcome::throw(BuiltInExceptionKind::FormatException));
            };
            let cs = match require_arg(args, 1)? {
                CoreValue::Null => None,
                CoreValue::ObjectRef(r) => Some(ctx.heap.get_string(r)?.to_owned()),
                other => {
                    return Err(ForgeError::runtime(
                        509,
                        format!(
                            "MediaTypeHeaderValue..ctor expected string charSet, found {other}"
                        ),
                    ));
                }
            };
            ctx.maybe_gc(&roots)?;
            let r = ctx.heap.alloc_media_type_header_value(mt, cs)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))))
        }
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}

pub(crate) fn dispatch_media_type_header_value_static(
    ctx: &mut CoreLibContext<'_>,
    method_name: &str,
    sig: &MethodSig,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    if method_name == "Parse" && sig.params.len() == 1 {
        let CoreValue::ObjectRef(s_ref) = require_arg(args, 0)? else {
            return Ok(CoreLibOutcome::throw(BuiltInExceptionKind::FormatException));
        };
        let raw = ctx.heap.get_string(s_ref)?.to_owned();
        let Some((mt, cs)) = parse_content_type_header(&raw) else {
            return Ok(CoreLibOutcome::throw(BuiltInExceptionKind::FormatException));
        };
        let roots = collect_roots(None, args);
        ctx.maybe_gc(&roots)?;
        let r = ctx.heap.alloc_media_type_header_value(mt, cs)?;
        return Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))));
    }
    Ok(CoreLibOutcome::NotHandled)
}

pub(crate) fn dispatch_media_type_header_value_instance(
    ctx: &mut CoreLibContext<'_>,
    method_name: &str,
    sig: &MethodSig,
    receiver: CoreValue,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    let CoreValue::ObjectRef(mt_ref) = receiver else {
        if receiver == CoreValue::Null {
            return Ok(CoreLibOutcome::throw(
                BuiltInExceptionKind::NullReferenceException,
            ));
        }
        return Err(ForgeError::runtime(
            509,
            format!("MediaTypeHeaderValue::{method_name} expected receiver, found {receiver}"),
        ));
    };
    let roots = collect_roots(Some(receiver), args);
    match (method_name, sig.params.len()) {
        ("get_MediaType", 0) => {
            let mt = match ctx.heap.get(mt_ref)? {
                HeapObject::MediaTypeHeaderValue { media_type, .. } => media_type.clone(),
                _ => return Err(ForgeError::runtime(506, "expected MediaTypeHeaderValue")),
            };
            ctx.maybe_gc(&roots)?;
            let s = ctx.heap.alloc_string(mt)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(s))))
        }
        ("set_MediaType", 1) => {
            let CoreValue::ObjectRef(s_ref) = require_arg(args, 0)? else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentNullException,
                ));
            };
            let mt = ctx.heap.get_string(s_ref)?.to_owned();
            if let HeapObject::MediaTypeHeaderValue { media_type, .. } = ctx.heap.get_mut(mt_ref)? {
                *media_type = mt;
            }
            Ok(CoreLibOutcome::Returned(None))
        }
        ("get_CharSet", 0) => {
            let cs = match ctx.heap.get(mt_ref)? {
                HeapObject::MediaTypeHeaderValue { char_set, .. } => char_set.clone(),
                _ => return Err(ForgeError::runtime(506, "expected MediaTypeHeaderValue")),
            };
            if let Some(c) = cs {
                ctx.maybe_gc(&roots)?;
                let s = ctx.heap.alloc_string(c)?;
                Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(s))))
            } else {
                Ok(CoreLibOutcome::Returned(Some(CoreValue::Null)))
            }
        }
        ("set_CharSet", 1) => {
            let cs = match require_arg(args, 0)? {
                CoreValue::Null => None,
                CoreValue::ObjectRef(r) => Some(ctx.heap.get_string(r)?.to_owned()),
                other => {
                    return Err(ForgeError::runtime(
                        509,
                        format!("MediaTypeHeaderValue.set_CharSet expected string, found {other}"),
                    ));
                }
            };
            if let HeapObject::MediaTypeHeaderValue { char_set, .. } = ctx.heap.get_mut(mt_ref)? {
                *char_set = cs;
            }
            Ok(CoreLibOutcome::Returned(None))
        }
        ("ToString", 0) => {
            let text = match ctx.heap.get(mt_ref)? {
                HeapObject::MediaTypeHeaderValue {
                    media_type,
                    char_set,
                } => format_media_type_header_value(media_type, char_set.as_deref()),
                _ => return Err(ForgeError::runtime(506, "expected MediaTypeHeaderValue")),
            };
            ctx.maybe_gc(&roots)?;
            let s = ctx.heap.alloc_string(text)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(s))))
        }
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}

pub(crate) fn dispatch_http_content_headers_instance(
    ctx: &mut CoreLibContext<'_>,
    method_name: &str,
    sig: &MethodSig,
    receiver: CoreValue,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    let CoreValue::ObjectRef(hdr_ref) = receiver else {
        if receiver == CoreValue::Null {
            return Ok(CoreLibOutcome::throw(
                BuiltInExceptionKind::NullReferenceException,
            ));
        }
        return Err(ForgeError::runtime(
            509,
            format!("HttpContentHeaders::{method_name} expected receiver, found {receiver}"),
        ));
    };
    let content_ref = match ctx.heap.get(hdr_ref)? {
        HeapObject::HttpContentHeaders { content } => *content,
        _ => return Err(ForgeError::runtime(506, "expected HttpContentHeaders")),
    };
    match (method_name, sig.params.len()) {
        ("get_ContentType", 0) => {
            let ct = match ctx.heap.get(content_ref)? {
                HeapObject::HttpContent { content_type, .. } => *content_type,
                _ => None,
            };
            Ok(CoreLibOutcome::Returned(Some(
                ct.map_or(CoreValue::Null, CoreValue::ObjectRef),
            )))
        }
        ("set_ContentType", 1) => {
            let new_ct = match require_arg(args, 0)? {
                CoreValue::Null => None,
                CoreValue::ObjectRef(r) => Some(r),
                other => {
                    return Err(ForgeError::runtime(
                        509,
                        format!(
                            "HttpContentHeaders.set_ContentType expected MediaTypeHeaderValue, found {other}"
                        ),
                    ));
                }
            };
            if let HeapObject::HttpContent { content_type, .. } = ctx.heap.get_mut(content_ref)? {
                *content_type = new_ct;
            }
            Ok(CoreLibOutcome::Returned(None))
        }
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}

pub(crate) fn dispatch_string_content_ctor(
    ctx: &mut CoreLibContext<'_>,
    sig: &MethodSig,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    if !(1..=3).contains(&sig.params.len()) {
        return Ok(CoreLibOutcome::NotHandled);
    }
    let CoreValue::ObjectRef(body_ref) = require_arg(args, 0)? else {
        return Ok(CoreLibOutcome::throw_with_message(
            BuiltInExceptionKind::ArgumentNullException,
            "Value cannot be null. (Parameter 'content')",
        ));
    };
    let body = ctx.heap.get_string(body_ref)?.to_owned();
    let media_type_str = if args.len() >= 3 {
        match require_arg(args, 2)? {
            CoreValue::ObjectRef(r) => ctx.heap.get_string(r)?.to_owned(),
            _ => String::from("text/plain"),
        }
    } else {
        String::from("text/plain")
    };
    let roots = collect_roots(None, args);
    ctx.maybe_gc(&roots)?;
    let (mt, cs) = parse_content_type_header(&media_type_str)
        .unwrap_or_else(|| (media_type_str, Some(String::from("utf-8"))));
    let mt_ref = ctx
        .heap
        .alloc_media_type_header_value(mt, cs.or_else(|| Some(String::from("utf-8"))))?;
    let content_ref = ctx
        .heap
        .alloc_http_content(TypeId::STRING_CONTENT, body, Some(mt_ref))?;
    Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
        content_ref,
    ))))
}

/// Dispatches instance methods on `System.Net.Http.HttpClient` (`GetStringAsync`,
/// `GetAsync`, `PostAsync`, `get_BaseAddress`, `set_BaseAddress`, `Dispose`).
///
/// # Errors
///
/// Returns a [`ForgeError`] if argument types mismatch or heap allocation fails.
#[allow(clippy::too_many_lines)]
pub fn dispatch_http_client_instance(
    ctx: &mut CoreLibContext<'_>,
    method_name: &str,
    task_type_id: TypeId,
    sig: &MethodSig,
    receiver: CoreValue,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    let client_ref = match receiver {
        CoreValue::ObjectRef(r) => r,
        CoreValue::Null => {
            return Ok(CoreLibOutcome::throw(
                BuiltInExceptionKind::NullReferenceException,
            ));
        }
        other => {
            return Err(ForgeError::runtime(
                509,
                format!("HttpClient::{method_name} expected object receiver, found {other}"),
            ));
        }
    };

    match (method_name, sig.params.len()) {
        ("Dispose", 0) => Ok(CoreLibOutcome::Returned(None)),
        ("set_BaseAddress", 1) => {
            let base = read_request_uri_arg(ctx.heap, require_arg(args, 0)?, "BaseAddress")?;
            ctx.heap.set_http_client_base_address(client_ref, base)?;
            Ok(CoreLibOutcome::Returned(None))
        }
        ("GetStringAsync", 1 | 2) => {
            let Some(url) =
                read_request_uri_arg(ctx.heap, require_arg(args, 0)?, "HttpClient.GetStringAsync")?
            else {
                return Ok(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::ArgumentNullException,
                    "Value cannot be null. (Parameter 'requestUri')",
                ));
            };
            let base = ctx
                .heap
                .http_client_base_address(client_ref)?
                .map(ToOwned::to_owned);
            let full_url = resolve_request_url(base.as_deref(), &url);
            let roots = collect_roots(Some(receiver), args);
            ctx.maybe_gc(&roots)?;

            match perform_http_request("GET", &full_url, None, None) {
                Ok((status_code, _, body)) if (200..=299).contains(&status_code) => {
                    let body_ref = ctx.heap.alloc_string(body)?;
                    let task_ref = ctx.heap.alloc_task(
                        task_type_id,
                        TaskState::Completed,
                        ManagedValue::Object(body_ref),
                        None,
                    )?;
                    Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                        task_ref,
                    ))))
                }
                Ok((status_code, _, _)) => faulted_task(
                    ctx.heap,
                    ctx.types,
                    task_type_id,
                    BuiltInExceptionKind::HttpRequestException,
                    Some(&format!(
                        "Response status code does not indicate success: {status_code}."
                    )),
                ),
                Err(err_msg) => faulted_task(
                    ctx.heap,
                    ctx.types,
                    task_type_id,
                    BuiltInExceptionKind::HttpRequestException,
                    Some(&err_msg),
                ),
            }
        }
        ("GetAsync", 1 | 2) => {
            let Some(url) =
                read_request_uri_arg(ctx.heap, require_arg(args, 0)?, "HttpClient.GetAsync")?
            else {
                return Ok(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::ArgumentNullException,
                    "Value cannot be null. (Parameter 'requestUri')",
                ));
            };
            let base = ctx
                .heap
                .http_client_base_address(client_ref)?
                .map(ToOwned::to_owned);
            let full_url = resolve_request_url(base.as_deref(), &url);
            let roots = collect_roots(Some(receiver), args);
            ctx.maybe_gc(&roots)?;

            match perform_http_request("GET", &full_url, None, None) {
                Ok((status_code, resp_ct, body)) => {
                    let resp_ref = ctx.heap.alloc_http_response_message_with_content_type(
                        status_code,
                        body,
                        resp_ct,
                    )?;
                    let task_ref = ctx.heap.alloc_task(
                        task_type_id,
                        TaskState::Completed,
                        ManagedValue::Object(resp_ref),
                        None,
                    )?;
                    Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                        task_ref,
                    ))))
                }
                Err(err_msg) => faulted_task(
                    ctx.heap,
                    ctx.types,
                    task_type_id,
                    BuiltInExceptionKind::HttpRequestException,
                    Some(&err_msg),
                ),
            }
        }
        ("PostAsync", 2 | 3) => {
            let Some(url) =
                read_request_uri_arg(ctx.heap, require_arg(args, 0)?, "HttpClient.PostAsync")?
            else {
                return Ok(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::ArgumentNullException,
                    "Value cannot be null. (Parameter 'requestUri')",
                ));
            };
            let (req_body, req_ct) = match require_arg(args, 1)? {
                CoreValue::Null => (String::new(), None),
                CoreValue::ObjectRef(c_ref) => extract_http_content_body_and_type(ctx.heap, c_ref)?,
                other => {
                    return Err(ForgeError::runtime(
                        509,
                        format!("HttpClient.PostAsync expected HttpContent, found {other}"),
                    ));
                }
            };
            let base = ctx
                .heap
                .http_client_base_address(client_ref)?
                .map(ToOwned::to_owned);
            let full_url = resolve_request_url(base.as_deref(), &url);
            let roots = collect_roots(Some(receiver), args);
            ctx.maybe_gc(&roots)?;

            match perform_http_request(
                "POST",
                &full_url,
                req_ct.as_deref(),
                Some(req_body.as_bytes()),
            ) {
                Ok((status_code, resp_ct, body)) => {
                    let resp_ref = ctx.heap.alloc_http_response_message_with_content_type(
                        status_code,
                        body,
                        resp_ct,
                    )?;
                    let task_ref = ctx.heap.alloc_task(
                        task_type_id,
                        TaskState::Completed,
                        ManagedValue::Object(resp_ref),
                        None,
                    )?;
                    Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                        task_ref,
                    ))))
                }
                Err(err_msg) => faulted_task(
                    ctx.heap,
                    ctx.types,
                    task_type_id,
                    BuiltInExceptionKind::HttpRequestException,
                    Some(&err_msg),
                ),
            }
        }
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}

pub(crate) fn dispatch_http_response_instance(
    ctx: &mut CoreLibContext<'_>,
    method_name: &str,
    sig: &MethodSig,
    receiver: CoreValue,
) -> Result<CoreLibOutcome> {
    if !sig.params.is_empty() {
        return Ok(CoreLibOutcome::NotHandled);
    }
    let resp_ref = match receiver {
        CoreValue::ObjectRef(r) => r,
        CoreValue::Null => {
            return Ok(CoreLibOutcome::throw(
                BuiltInExceptionKind::NullReferenceException,
            ));
        }
        other => {
            return Err(ForgeError::runtime(
                509,
                format!("HttpResponseMessage::{method_name} expected receiver, found {other}"),
            ));
        }
    };

    match method_name {
        "get_StatusCode" => {
            let (status_code, _) = ctx.heap.http_response_message(resp_ref)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(status_code))))
        }
        "get_IsSuccessStatusCode" => {
            let (status_code, _) = ctx.heap.http_response_message(resp_ref)?;
            let ok = (200..=299).contains(&status_code);
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(i32::from(
                ok,
            )))))
        }
        "get_Content" => {
            let (_, body_str) = ctx.heap.http_response_message(resp_ref)?;
            let body = body_str.to_owned();
            let raw_ct = ctx
                .heap
                .http_response_content_type(resp_ref)?
                .map(ToOwned::to_owned);
            ctx.maybe_gc(&[resp_ref])?;
            let ct_ref = if let Some(ct_str) = raw_ct
                && let Some((mt, cs)) = parse_content_type_header(&ct_str)
            {
                Some(ctx.heap.alloc_media_type_header_value(mt, cs)?)
            } else {
                None
            };
            let content_ref = ctx
                .heap
                .alloc_http_content(TypeId::HTTP_CONTENT, body, ct_ref)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                content_ref,
            ))))
        }
        "EnsureSuccessStatusCode" => {
            let (status_code, _) = ctx.heap.http_response_message(resp_ref)?;
            if (200..=299).contains(&status_code) {
                Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                    resp_ref,
                ))))
            } else {
                Ok(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::HttpRequestException,
                    format!("Response status code does not indicate success: {status_code}."),
                ))
            }
        }
        "Dispose" => Ok(CoreLibOutcome::Returned(None)),
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}

/// Dispatches instance methods on `System.Net.Http.HttpContent` / `JsonContent` /
/// `StringContent` (`ReadAsStringAsync`, `get_Headers`, `Dispose`).
///
/// # Errors
///
/// Returns a [`ForgeError`] if receiver types mismatch or heap allocation fails.
pub fn dispatch_http_content_instance(
    ctx: &mut CoreLibContext<'_>,
    method_name: &str,
    task_string_type_id: TypeId,
    sig: &MethodSig,
    receiver: CoreValue,
) -> Result<CoreLibOutcome> {
    let content_ref = match receiver {
        CoreValue::ObjectRef(r) => r,
        CoreValue::Null => {
            return Ok(CoreLibOutcome::throw(
                BuiltInExceptionKind::NullReferenceException,
            ));
        }
        other => {
            return Err(ForgeError::runtime(
                509,
                format!("HttpContent::{method_name} expected receiver, found {other}"),
            ));
        }
    };

    match (method_name, sig.params.len()) {
        ("ReadAsStringAsync", 0 | 1) => {
            let (body_str, _) = extract_http_content_body_and_type(ctx.heap, content_ref)?;
            ctx.maybe_gc(&[content_ref])?;
            let str_ref = ctx.heap.alloc_string(body_str)?;
            let task_ref = ctx.heap.alloc_task(
                task_string_type_id,
                TaskState::Completed,
                ManagedValue::Object(str_ref),
                None,
            )?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                task_ref,
            ))))
        }
        ("get_Headers", 0) => {
            ctx.maybe_gc(&[content_ref])?;
            let hdr_ref = ctx.heap.alloc_http_content_headers(content_ref)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                hdr_ref,
            ))))
        }
        ("Dispose", 0) => Ok(CoreLibOutcome::Returned(None)),
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}

/// Dispatches `System.Net.Http.Json.JsonContent.Create<T>(T inputValue, MediaTypeHeaderValue? mediaType = null, JsonSerializerOptions? options = null)`.
///
/// # Errors
///
/// Returns a [`ForgeError`] if argument types mismatch or serialization/allocation fails.
pub fn dispatch_json_content_create(
    ctx: &mut CoreLibContext<'_>,
    reflection: &ReflectionRegistry,
    metadata: &Metadata<'_>,
    value_type: &ElementType,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    let value_arg = require_arg(args, 0)?;
    let media_type_arg = args.get(1).copied().unwrap_or(CoreValue::Null);
    let options_arg = args.get(2).copied();

    let json_text = match dispatch_json_serialize(
        ctx,
        reflection,
        metadata,
        value_type,
        value_arg,
        options_arg,
    )? {
        CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(str_ref))) => {
            ctx.heap.get_string(str_ref)?.to_owned()
        }
        other => return Ok(other),
    };

    let roots = collect_roots(None, args);
    ctx.maybe_gc(&roots)?;
    let mt_ref = match media_type_arg {
        CoreValue::ObjectRef(r)
            if matches!(ctx.heap.get(r)?, HeapObject::MediaTypeHeaderValue { .. }) =>
        {
            r
        }
        _ => ctx.heap.alloc_media_type_header_value(
            DEFAULT_JSON_MEDIA_TYPE,
            Some(String::from(DEFAULT_JSON_CHARSET)),
        )?,
    };
    let content_ref = ctx
        .heap
        .alloc_http_content(TypeId::JSON_CONTENT, json_text, Some(mt_ref))?;
    Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
        content_ref,
    ))))
}

/// Dispatches `System.Net.Http.Json.HttpClientJsonExtensions.GetFromJsonAsync<TValue>(HttpClient, string|Uri [, JsonSerializerOptions?, CancellationToken])`.
///
/// # Errors
///
/// Returns a [`ForgeError`] if argument types mismatch or heap allocation fails.
#[allow(clippy::too_many_arguments)]
pub fn dispatch_http_client_get_from_json_async(
    heap: &mut GcHeap,
    types: &mut TypeTable,
    reflection: &ReflectionRegistry,
    metadata: &Metadata<'_>,
    target_type: &ElementType,
    task_t_type_id: TypeId,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    let client_ref = match require_arg(args, 0)? {
        CoreValue::ObjectRef(r) => r,
        CoreValue::Null => {
            return Ok(CoreLibOutcome::throw_with_message(
                BuiltInExceptionKind::ArgumentNullException,
                "Value cannot be null. (Parameter 'client')",
            ));
        }
        other => {
            return Err(ForgeError::runtime(
                509,
                format!(
                    "HttpClientJsonExtensions.GetFromJsonAsync expected HttpClient, found {other}"
                ),
            ));
        }
    };
    let Some(url) = read_request_uri_arg(
        heap,
        require_arg(args, 1)?,
        "HttpClientJsonExtensions.GetFromJsonAsync",
    )?
    else {
        return Ok(CoreLibOutcome::throw_with_message(
            BuiltInExceptionKind::ArgumentNullException,
            "Value cannot be null. (Parameter 'requestUri')",
        ));
    };
    let options_arg = find_json_options_arg(heap, &args[2..]);
    let base = heap
        .http_client_base_address(client_ref)?
        .map(ToOwned::to_owned);
    let full_url = resolve_request_url(base.as_deref(), &url);

    let body = match perform_http_request("GET", &full_url, None, None) {
        Ok((status_code, _, body)) if (200..=299).contains(&status_code) => body,
        Ok((status_code, _, _)) => {
            return faulted_task(
                heap,
                types,
                task_t_type_id,
                BuiltInExceptionKind::HttpRequestException,
                Some(&format!(
                    "Response status code does not indicate success: {status_code}."
                )),
            );
        }
        Err(err_msg) => {
            return faulted_task(
                heap,
                types,
                task_t_type_id,
                BuiltInExceptionKind::HttpRequestException,
                Some(&err_msg),
            );
        }
    };

    let json_ref = heap.alloc_string(body)?;
    match dispatch_json_deserialize(
        heap,
        types,
        reflection,
        metadata,
        target_type,
        CoreValue::ObjectRef(json_ref),
        options_arg,
    )? {
        CoreLibOutcome::Returned(Some(val)) => {
            let managed = val.into_managed(target_type)?;
            let task_ref = heap.alloc_task(task_t_type_id, TaskState::Completed, managed, None)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                task_ref,
            ))))
        }
        CoreLibOutcome::Thrown { kind, message } => {
            faulted_task(heap, types, task_t_type_id, kind, message.as_deref())
        }
        other => Ok(other),
    }
}

/// Dispatches `System.Net.Http.Json.HttpClientJsonExtensions.PostAsJsonAsync<TValue>(HttpClient, string|Uri, TValue [, JsonSerializerOptions?, CancellationToken])`.
///
/// # Errors
///
/// Returns a [`ForgeError`] if argument types mismatch or serialization/allocation fails.
#[allow(clippy::too_many_arguments)]
pub fn dispatch_http_client_post_as_json_async(
    ctx: &mut CoreLibContext<'_>,
    reflection: &ReflectionRegistry,
    metadata: &Metadata<'_>,
    value_type: &ElementType,
    task_resp_type_id: TypeId,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    let client_ref = match require_arg(args, 0)? {
        CoreValue::ObjectRef(r) => r,
        CoreValue::Null => {
            return Ok(CoreLibOutcome::throw_with_message(
                BuiltInExceptionKind::ArgumentNullException,
                "Value cannot be null. (Parameter 'client')",
            ));
        }
        other => {
            return Err(ForgeError::runtime(
                509,
                format!(
                    "HttpClientJsonExtensions.PostAsJsonAsync expected HttpClient, found {other}"
                ),
            ));
        }
    };
    let Some(url) = read_request_uri_arg(
        ctx.heap,
        require_arg(args, 1)?,
        "HttpClientJsonExtensions.PostAsJsonAsync",
    )?
    else {
        return Ok(CoreLibOutcome::throw_with_message(
            BuiltInExceptionKind::ArgumentNullException,
            "Value cannot be null. (Parameter 'requestUri')",
        ));
    };
    let value_arg = require_arg(args, 2)?;
    let options_arg = find_json_options_arg(ctx.heap, &args[3..]);

    let json_payload = match dispatch_json_serialize(
        ctx,
        reflection,
        metadata,
        value_type,
        value_arg,
        options_arg,
    )? {
        CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(str_ref))) => {
            ctx.heap.get_string(str_ref)?.to_owned()
        }
        CoreLibOutcome::Thrown { kind, message } => {
            return faulted_task(
                ctx.heap,
                ctx.types,
                task_resp_type_id,
                kind,
                message.as_deref(),
            );
        }
        other => return Ok(other),
    };

    let base = ctx
        .heap
        .http_client_base_address(client_ref)?
        .map(ToOwned::to_owned);
    let full_url = resolve_request_url(base.as_deref(), &url);
    let roots = collect_roots(None, args);
    ctx.maybe_gc(&roots)?;

    let content_type_hdr =
        format_media_type_header_value(DEFAULT_JSON_MEDIA_TYPE, Some(DEFAULT_JSON_CHARSET));
    match perform_http_request(
        "POST",
        &full_url,
        Some(&content_type_hdr),
        Some(json_payload.as_bytes()),
    ) {
        Ok((status_code, resp_ct, body)) => {
            let resp_ref = ctx.heap.alloc_http_response_message_with_content_type(
                status_code,
                body,
                resp_ct,
            )?;
            let task_ref = ctx.heap.alloc_task(
                task_resp_type_id,
                TaskState::Completed,
                ManagedValue::Object(resp_ref),
                None,
            )?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                task_ref,
            ))))
        }
        Err(err_msg) => faulted_task(
            ctx.heap,
            ctx.types,
            task_resp_type_id,
            BuiltInExceptionKind::HttpRequestException,
            Some(&err_msg),
        ),
    }
}

/// Dispatches `System.Net.Http.Json.HttpContentJsonExtensions.ReadFromJsonAsync<TValue>(HttpContent [, JsonSerializerOptions?, CancellationToken])`.
///
/// # Errors
///
/// Returns a [`ForgeError`] if argument types mismatch or deserialization/allocation fails.
#[allow(clippy::too_many_arguments)]
pub fn dispatch_http_content_read_from_json_async(
    heap: &mut GcHeap,
    types: &mut TypeTable,
    reflection: &ReflectionRegistry,
    metadata: &Metadata<'_>,
    target_type: &ElementType,
    task_t_type_id: TypeId,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    let content_ref = match require_arg(args, 0)? {
        CoreValue::ObjectRef(r) => r,
        CoreValue::Null => {
            return Ok(CoreLibOutcome::throw_with_message(
                BuiltInExceptionKind::ArgumentNullException,
                "Value cannot be null. (Parameter 'content')",
            ));
        }
        other => {
            return Err(ForgeError::runtime(
                509,
                format!(
                    "HttpContentJsonExtensions.ReadFromJsonAsync expected HttpContent, found {other}"
                ),
            ));
        }
    };
    let options_arg = find_json_options_arg(heap, &args[1..]);
    let (body, _) = extract_http_content_body_and_type(heap, content_ref)?;
    let json_ref = heap.alloc_string(body)?;

    match dispatch_json_deserialize(
        heap,
        types,
        reflection,
        metadata,
        target_type,
        CoreValue::ObjectRef(json_ref),
        options_arg,
    )? {
        CoreLibOutcome::Returned(Some(val)) => {
            let managed = val.into_managed(target_type)?;
            let task_ref = heap.alloc_task(task_t_type_id, TaskState::Completed, managed, None)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                task_ref,
            ))))
        }
        CoreLibOutcome::Thrown { kind, message } => {
            faulted_task(heap, types, task_t_type_id, kind, message.as_deref())
        }
        other => Ok(other),
    }
}

#[cfg(test)]
mod tests {
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::thread;

    use super::*;

    #[test]
    #[allow(clippy::too_many_lines)]
    fn loopback_http_client_handles_200_content_length_404_and_eof() -> Result<()> {
        let listener = TcpListener::bind("127.0.0.1:0").map_err(|e| {
            ForgeError::runtime(599, "failed binding loopback TcpListener").with_source(e)
        })?;
        let addr = listener.local_addr().map_err(|e| {
            ForgeError::runtime(599, "failed getting loopback local_addr").with_source(e)
        })?;

        let server = thread::spawn(move || {
            for _ in 0..4 {
                if let Ok((mut stream, _)) = listener.accept() {
                    let mut req_buf = [0u8; 2048];
                    let n = stream.read(&mut req_buf).unwrap_or(0);
                    let req = String::from_utf8_lossy(&req_buf[..n]);
                    let first_line = req.lines().next().unwrap_or("");
                    if first_line.contains("GET /ok ") {
                        let body = r#"{"Name":"FORGE","Version":10,"Active":true}"#;
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            body.len(),
                            body
                        );
                        let _ = stream.write_all(resp.as_bytes());
                    } else if first_line.contains("POST /echo ") {
                        let cl: usize = req
                            .lines()
                            .find_map(|l| {
                                let (k, v) = l.split_once(':')?;
                                k.trim()
                                    .eq_ignore_ascii_case("content-length")
                                    .then(|| v.trim().parse::<usize>().ok())?
                            })
                            .unwrap_or(0);
                        let mut req_body = req
                            .split("\r\n\r\n")
                            .nth(1)
                            .unwrap_or("")
                            .as_bytes()
                            .to_vec();
                        while req_body.len() < cl {
                            let m = stream.read(&mut req_buf).unwrap_or(0);
                            if m == 0 {
                                break;
                            }
                            req_body.extend_from_slice(&req_buf[..m]);
                        }
                        req_body.truncate(cl);
                        let body_str = String::from_utf8_lossy(&req_body);
                        let resp = format!(
                            "HTTP/1.1 201 Created\r\nContent-Type: application/json; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            body_str.len(),
                            body_str
                        );
                        let _ = stream.write_all(resp.as_bytes());
                    } else if first_line.contains("GET /eof ") {
                        let resp = "HTTP/1.1 200 OK\r\nConnection: close\r\n\r\neof-body";
                        let _ = stream.write_all(resp.as_bytes());
                    } else {
                        let body = "not found";
                        let resp = format!(
                            "HTTP/1.1 404 Not Found\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            body.len(),
                            body
                        );
                        let _ = stream.write_all(resp.as_bytes());
                    }
                    let _ = stream.flush();
                }
            }
        });

        let ok = perform_http_request(
            "GET",
            &format!("http://127.0.0.1:{}/ok", addr.port()),
            None,
            None,
        );
        assert_eq!(
            ok,
            Ok((
                200,
                Some(String::from("application/json; charset=utf-8")),
                String::from(r#"{"Name":"FORGE","Version":10,"Active":true}"#)
            ))
        );

        let posted = perform_http_request(
            "POST",
            &format!("http://127.0.0.1:{}/echo", addr.port()),
            Some("application/json; charset=utf-8"),
            Some(br#"{"ok":true}"#),
        );
        assert_eq!(
            posted,
            Ok((
                201,
                Some(String::from("application/json; charset=utf-8")),
                String::from(r#"{"ok":true}"#)
            ))
        );

        let eof = perform_http_request(
            "GET",
            &format!("http://localhost:{}/eof", addr.port()),
            None,
            None,
        );
        assert_eq!(eof, Ok((200, None, String::from("eof-body"))));

        let missing = perform_http_request(
            "GET",
            &format!("http://127.0.0.1:{}/missing", addr.port()),
            None,
            None,
        );
        assert_eq!(missing, Ok((404, None, String::from("not found"))));

        let _ = server.join();

        // Connection to closed port returns structured Err (mapped to HttpRequestException).
        let refused = perform_http_request(
            "GET",
            &format!("http://127.0.0.1:{}/ok", addr.port()),
            None,
            None,
        );
        assert!(refused.is_err());
        Ok(())
    }
}
