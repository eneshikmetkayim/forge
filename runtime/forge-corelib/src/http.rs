//! `System.Net.Http.HttpClient`, `HttpResponseMessage`, and `HttpContent` intrinsics
//! implemented in pure safe Rust (`#![forbid(unsafe_code)]`) over `std::net::TcpStream`
//! for deterministic HTTP/1.1 loopback communication.

use std::io::{Read, Write};
use std::net::SocketAddr;
use std::time::Duration;

use forge_eh::{BuiltInExceptionKind, allocate_exception};
use forge_foundation::{ForgeError, Result};
use forge_gc::{HeapObject, ManagedValue, TaskState, TypeId};
use forge_metadata::{ElementType, MethodSig};

use crate::net::{connect_validated_loopback_addrs, resolve_validated_loopback_addrs};
use crate::{CoreLibContext, CoreLibOutcome, CoreValue, collect_roots, require_arg};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const IO_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_HTTP_RESPONSE_BYTES: usize = 16 * 1024 * 1024;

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

fn perform_http_get(url: &str) -> core::result::Result<(i32, String), String> {
    let parsed = parse_http_url(url)?;

    let mut stream = connect_validated_loopback_addrs(&parsed.addrs, Some(CONNECT_TIMEOUT))?;
    let _ = stream.set_read_timeout(Some(IO_TIMEOUT));
    let _ = stream.set_write_timeout(Some(IO_TIMEOUT));

    let request = format!(
        "GET {} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n\r\n",
        parsed.path_and_query, parsed.host_header
    );
    stream
        .write_all(request.as_bytes())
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
    let mut is_chunked = false;
    for line in lines {
        if let Some((name, value)) = line.split_once(':') {
            let trimmed_name = name.trim();
            let trimmed_val = value.trim();
            if trimmed_name.eq_ignore_ascii_case("content-length") {
                if let Ok(len) = trimmed_val.parse::<usize>() {
                    content_length = Some(len);
                }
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

    Ok((status_code, String::from_utf8_lossy(&body).into_owned()))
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

/// Dispatches instance methods on `System.Net.Http.HttpClient` (`GetStringAsync`,
/// `GetAsync`, `Dispose`).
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

    match (method_name, sig.params.as_slice()) {
        ("Dispose", []) => Ok(CoreLibOutcome::Returned(None)),
        ("GetStringAsync", [ElementType::String]) => {
            let url_arg = require_arg(args, 0)?;
            let url = match url_arg {
                CoreValue::Null => {
                    return Ok(CoreLibOutcome::throw_with_message(
                        BuiltInExceptionKind::ArgumentNullException,
                        "Value cannot be null. (Parameter 'requestUri')",
                    ));
                }
                CoreValue::ObjectRef(r) => ctx.heap.get_string(r)?.to_owned(),
                other => {
                    return Err(ForgeError::runtime(
                        509,
                        format!("HttpClient.GetStringAsync expected string URL, found {other}"),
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

            match perform_http_get(&full_url) {
                Ok((status_code, body)) if (200..=299).contains(&status_code) => {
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
                Ok((status_code, _)) => {
                    let ex_ref = allocate_exception(
                        ctx.heap,
                        ctx.types,
                        BuiltInExceptionKind::HttpRequestException.type_id(),
                        Some(&format!(
                            "Response status code does not indicate success: {status_code}."
                        )),
                    )?;
                    let task_ref = ctx.heap.alloc_task(
                        task_type_id,
                        TaskState::Faulted,
                        ManagedValue::Null,
                        Some(ex_ref),
                    )?;
                    Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                        task_ref,
                    ))))
                }
                Err(err_msg) => {
                    let ex_ref = allocate_exception(
                        ctx.heap,
                        ctx.types,
                        BuiltInExceptionKind::HttpRequestException.type_id(),
                        Some(&err_msg),
                    )?;
                    let task_ref = ctx.heap.alloc_task(
                        task_type_id,
                        TaskState::Faulted,
                        ManagedValue::Null,
                        Some(ex_ref),
                    )?;
                    Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                        task_ref,
                    ))))
                }
            }
        }
        ("GetAsync", [ElementType::String]) => {
            let url_arg = require_arg(args, 0)?;
            let url = match url_arg {
                CoreValue::Null => {
                    return Ok(CoreLibOutcome::throw_with_message(
                        BuiltInExceptionKind::ArgumentNullException,
                        "Value cannot be null. (Parameter 'requestUri')",
                    ));
                }
                CoreValue::ObjectRef(r) => ctx.heap.get_string(r)?.to_owned(),
                other => {
                    return Err(ForgeError::runtime(
                        509,
                        format!("HttpClient.GetAsync expected string URL, found {other}"),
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

            match perform_http_get(&full_url) {
                Ok((status_code, body)) => {
                    let resp_ref = ctx.heap.alloc_http_response_message(status_code, body)?;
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
                Err(err_msg) => {
                    let ex_ref = allocate_exception(
                        ctx.heap,
                        ctx.types,
                        BuiltInExceptionKind::HttpRequestException.type_id(),
                        Some(&err_msg),
                    )?;
                    let task_ref = ctx.heap.alloc_task(
                        task_type_id,
                        TaskState::Faulted,
                        ManagedValue::Null,
                        Some(ex_ref),
                    )?;
                    Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                        task_ref,
                    ))))
                }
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
            ctx.maybe_gc(&[resp_ref])?;
            let str_ref = ctx.heap.alloc_string(body)?;
            let content_ref = ctx
                .heap
                .alloc_instance(TypeId::HTTP_CONTENT, vec![ManagedValue::Object(str_ref)])?;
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

/// Dispatches instance methods on `System.Net.Http.HttpContent` (`ReadAsStringAsync`,
/// `Dispose`).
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
    if !sig.params.is_empty() {
        return Ok(CoreLibOutcome::NotHandled);
    }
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

    match method_name {
        "ReadAsStringAsync" => {
            let body_str = match ctx.heap.get(content_ref)? {
                HeapObject::Instance {
                    type_id: TypeId::HTTP_CONTENT,
                    fields,
                } => match fields.first().copied() {
                    Some(ManagedValue::Object(str_ref)) => ctx.heap.get_string(str_ref)?.to_owned(),
                    _ => String::new(),
                },
                HeapObject::HttpResponseMessage { body, .. } => body.clone(),
                other => {
                    return Err(ForgeError::runtime(
                        506,
                        format!(
                            "managed object {content_ref} is not System.Net.Http.HttpContent ({})",
                            other.runtime_type_id()
                        ),
                    ));
                }
            };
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
        "Dispose" => Ok(CoreLibOutcome::Returned(None)),
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}

#[cfg(test)]
mod tests {
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::thread;

    use super::*;

    #[test]
    fn loopback_http_client_handles_200_content_length_404_and_eof() -> Result<()> {
        let listener = TcpListener::bind("127.0.0.1:0").map_err(|e| {
            ForgeError::runtime(599, "failed binding loopback TcpListener").with_source(e)
        })?;
        let addr = listener.local_addr().map_err(|e| {
            ForgeError::runtime(599, "failed getting loopback local_addr").with_source(e)
        })?;

        let server = thread::spawn(move || {
            for _ in 0..3 {
                if let Ok((mut stream, _)) = listener.accept() {
                    let mut req_buf = [0u8; 1024];
                    let n = stream.read(&mut req_buf).unwrap_or(0);
                    let req = String::from_utf8_lossy(&req_buf[..n]);
                    let first_line = req.lines().next().unwrap_or("");
                    if first_line.contains("GET /ok ") {
                        let body = r#"{"Name":"FORGE","Version":10,"Active":true}"#;
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            body.len(),
                            body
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

        let ok = perform_http_get(&format!("http://127.0.0.1:{}/ok", addr.port()));
        assert_eq!(
            ok,
            Ok((
                200,
                String::from(r#"{"Name":"FORGE","Version":10,"Active":true}"#)
            ))
        );

        let eof = perform_http_get(&format!("http://localhost:{}/eof", addr.port()));
        assert_eq!(eof, Ok((200, String::from("eof-body"))));

        let missing = perform_http_get(&format!("http://127.0.0.1:{}/missing", addr.port()));
        assert_eq!(missing, Ok((404, String::from("not found"))));

        let _ = server.join();

        // Connection to closed port returns structured Err (mapped to HttpRequestException).
        let refused = perform_http_get(&format!("http://127.0.0.1:{}/ok", addr.port()));
        assert!(refused.is_err());
        Ok(())
    }
}
