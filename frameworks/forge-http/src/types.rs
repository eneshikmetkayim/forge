//! Typed HTTP request, response, query parameter, and RFC 7807 problem payload
//! abstractions for `forge-http`.

use std::collections::BTreeMap;
use std::net::SocketAddr;

use bytes::Bytes;
use forge_foundation::{ErrorCode, ForgeError, Result};
use http::header::{self, HeaderName, HeaderValue};
use http::{HeaderMap, Method, StatusCode, Uri};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

use crate::{
    ERR_HTTP_BAD_REQUEST, ERR_HTTP_BODY_PARSE, ERR_HTTP_CHUNKED_INVALID, ERR_HTTP_FORBIDDEN,
    ERR_HTTP_INVALID_COOKIE, ERR_HTTP_INVALID_CORS_POLICY, ERR_HTTP_INVALID_HEADER,
    ERR_HTTP_INVALID_RANGE, ERR_HTTP_INVALID_RATE_LIMIT, ERR_HTTP_INVALID_SSE,
    ERR_HTTP_METHOD_NOT_ALLOWED, ERR_HTTP_MULTIPART_INVALID, ERR_HTTP_NOT_FOUND,
    ERR_HTTP_PAYLOAD_TOO_LARGE, ERR_HTTP_RANGE_NOT_SATISFIABLE, ERR_HTTP_RATE_LIMITED,
    ERR_HTTP_RESPONSE_BUILD, ERR_HTTP_TLS_INVALID_SNI, ERR_HTTP_WEBSOCKET_HANDSHAKE,
    ERR_HTTP_WEBSOCKET_PROTOCOL, middleware::REQUEST_ID_HEADER,
};

const CONTENT_TYPE_JSON: &str = "application/json";
const CONTENT_TYPE_PROBLEM_JSON: &str = "application/problem+json";
const CONTENT_TYPE_TEXT: &str = "text/plain; charset=utf-8";

/// RFC 7807-style structured JSON error payload derived from [`ForgeError`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProblemDetails {
    /// URI reference identifying the problem type.
    #[serde(rename = "type")]
    pub problem_type: String,
    /// Short, human-readable summary of the HTTP status.
    pub title: String,
    /// HTTP status code associated with this error.
    pub status: u16,
    /// Human-readable explanation specific to this occurrence.
    pub detail: String,
    /// Strongly typed FORGE diagnostic code (for example `FORGE-FND-0606`).
    pub code: String,
    /// FORGE error domain name (for example `foundation`).
    pub domain: String,
    /// Optional structured diagnostic context attached to the [`ForgeError`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub context: Option<String>,
}

impl ProblemDetails {
    /// Builds a [`ProblemDetails`] payload from a [`ForgeError`] and explicit
    /// HTTP [`StatusCode`].
    pub fn from_error(status: StatusCode, error: &ForgeError) -> Self {
        let code = error.code().to_string();
        let title = status.canonical_reason().unwrap_or("Error").to_owned();
        Self {
            problem_type: format!("urn:forge:error:{}", code.to_ascii_lowercase()),
            title,
            status: status.as_u16(),
            detail: error.message().to_owned(),
            code,
            domain: error.domain().as_str().to_owned(),
            context: error.context().map(ToOwned::to_owned),
        }
    }
}

/// Maps a [`ForgeError`] to an appropriate HTTP [`StatusCode`].
pub fn status_for_error(error: &ForgeError) -> StatusCode {
    let code = error.code();
    if code == ERR_HTTP_BAD_REQUEST
        || code == ERR_HTTP_BODY_PARSE
        || code == ERR_HTTP_INVALID_HEADER
        || code == ERR_HTTP_INVALID_CORS_POLICY
        || code == ERR_HTTP_INVALID_RATE_LIMIT
        || code == ERR_HTTP_INVALID_SSE
        || code == ERR_HTTP_WEBSOCKET_HANDSHAKE
        || code == ERR_HTTP_WEBSOCKET_PROTOCOL
        || code == ERR_HTTP_MULTIPART_INVALID
        || code == ERR_HTTP_INVALID_COOKIE
        || code == ERR_HTTP_CHUNKED_INVALID
        || code == ERR_HTTP_TLS_INVALID_SNI
        || code == ERR_HTTP_INVALID_RANGE
        || code == ErrorCode::INVALID_CONTRACT
    {
        StatusCode::BAD_REQUEST
    } else if code == ERR_HTTP_RANGE_NOT_SATISFIABLE {
        StatusCode::RANGE_NOT_SATISFIABLE
    } else if code == ERR_HTTP_FORBIDDEN {
        StatusCode::FORBIDDEN
    } else if code == ERR_HTTP_NOT_FOUND {
        StatusCode::NOT_FOUND
    } else if code == ERR_HTTP_METHOD_NOT_ALLOWED {
        StatusCode::METHOD_NOT_ALLOWED
    } else if code == ERR_HTTP_PAYLOAD_TOO_LARGE {
        StatusCode::PAYLOAD_TOO_LARGE
    } else if code == ERR_HTTP_RATE_LIMITED {
        StatusCode::TOO_MANY_REQUESTS
    } else if code == ErrorCode::UNSUPPORTED_OPERATION {
        StatusCode::NOT_IMPLEMENTED
    } else {
        StatusCode::INTERNAL_SERVER_ERROR
    }
}

/// Typed incoming HTTP request wrapper carrying headers, query parameters,
/// matched route parameters, peer address, and buffered body bytes.
#[derive(Debug, Clone)]
pub struct HttpRequest {
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
    path_params: BTreeMap<String, String>,
    query_params: BTreeMap<String, String>,
    route_pattern: Option<String>,
    peer_addr: Option<SocketAddr>,
}

impl HttpRequest {
    /// Constructs an [`HttpRequest`] from its core HTTP parts and parses any
    /// query string parameters present in `uri`.
    pub fn new(method: Method, uri: Uri, headers: HeaderMap, body: Bytes) -> Self {
        let query_params = parse_query_params(uri.query());
        Self {
            method,
            uri,
            headers,
            body,
            path_params: BTreeMap::new(),
            query_params,
            route_pattern: None,
            peer_addr: None,
        }
    }

    /// Creates a `GET` request targeting `path_and_query`.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_HTTP_BAD_REQUEST`] if `path_and_query` is not a valid [`Uri`].
    pub fn get(path_and_query: &str) -> Result<Self> {
        Self::builder(Method::GET, path_and_query)
    }

    /// Creates a `POST` request with a JSON-serialized body.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_HTTP_BAD_REQUEST`] if `path_and_query` is not a valid [`Uri`]
    /// or [`ERR_HTTP_BODY_PARSE`] if `payload` cannot be serialized to JSON.
    pub fn post_json<T: Serialize>(path_and_query: &str, payload: &T) -> Result<Self> {
        let mut req = Self::builder(Method::POST, path_and_query)?;
        let encoded = serde_json::to_vec(payload).map_err(|err| {
            ForgeError::new(
                ERR_HTTP_BODY_PARSE,
                "failed to serialize JSON request payload",
            )
            .with_source(err)
        })?;
        req.body = Bytes::from(encoded);
        req.headers.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static(CONTENT_TYPE_JSON),
        );
        Ok(req)
    }

    /// Creates a request with the specified [`Method`] and URI string.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_HTTP_BAD_REQUEST`] if `path_and_query` cannot be parsed as a [`Uri`].
    pub fn builder(method: Method, path_and_query: &str) -> Result<Self> {
        let uri: Uri = path_and_query.parse().map_err(|err| {
            ForgeError::new(
                ERR_HTTP_BAD_REQUEST,
                format!("invalid request URI '{path_and_query}'"),
            )
            .with_context(path_and_query)
            .with_source(err)
        })?;
        Ok(Self::new(method, uri, HeaderMap::new(), Bytes::new()))
    }

    /// Converts an incoming [`hyper::Request`] by collecting its body bytes.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_HTTP_BODY_PARSE`] if collecting the request body fails.
    pub async fn from_hyper(req: hyper::Request<Incoming>) -> Result<Self> {
        let (parts, incoming) = req.into_parts();
        let collected = incoming.collect().await.map_err(|err| {
            ForgeError::new(
                ERR_HTTP_BODY_PARSE,
                "failed to read incoming HTTP request body",
            )
            .with_source(err)
        })?;
        Ok(Self::new(
            parts.method,
            parts.uri,
            parts.headers,
            collected.to_bytes(),
        ))
    }

    /// Attaches a header to this request, returning the updated request.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_HTTP_INVALID_HEADER`] if `name` or `value` is not valid HTTP header syntax.
    pub fn try_with_header(mut self, name: &str, value: &str) -> Result<Self> {
        let header_name = HeaderName::from_bytes(name.as_bytes()).map_err(|err| {
            ForgeError::new(
                ERR_HTTP_INVALID_HEADER,
                format!("invalid HTTP header name '{name}'"),
            )
            .with_context(name)
            .with_source(err)
        })?;
        let header_value = HeaderValue::from_str(value).map_err(|err| {
            ForgeError::new(
                ERR_HTTP_INVALID_HEADER,
                format!("invalid HTTP header value for '{name}'"),
            )
            .with_context(name)
            .with_source(err)
        })?;
        self.headers.insert(header_name, header_value);
        Ok(self)
    }

    /// Replaces the request body bytes.
    #[must_use]
    pub fn with_body(mut self, body: impl Into<Bytes>) -> Self {
        self.body = body.into();
        self
    }

    /// Returns the HTTP [`Method`].
    pub const fn method(&self) -> &Method {
        &self.method
    }

    /// Returns the full request [`Uri`].
    pub const fn uri(&self) -> &Uri {
        &self.uri
    }

    /// Returns the path portion of the request URI.
    pub fn path(&self) -> &str {
        self.uri.path()
    }

    /// Returns an immutable reference to the request [`HeaderMap`].
    pub const fn headers(&self) -> &HeaderMap {
        &self.headers
    }

    /// Returns a mutable reference to the request [`HeaderMap`].
    pub const fn headers_mut(&mut self) -> &mut HeaderMap {
        &mut self.headers
    }

    /// Returns the string value of header `name` (case-insensitive), if present
    /// and valid ASCII/UTF-8.
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers.get(name).and_then(|val| val.to_str().ok())
    }

    /// Returns the `x-request-id` correlation header value, if present.
    pub fn request_id(&self) -> Option<&str> {
        self.header(REQUEST_ID_HEADER)
    }

    /// Returns the raw request body bytes.
    pub const fn body(&self) -> &Bytes {
        &self.body
    }

    /// Decodes the request body as UTF-8 text.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_HTTP_BODY_PARSE`] if the body is not valid UTF-8.
    pub fn body_text(&self) -> Result<&str> {
        core::str::from_utf8(&self.body).map_err(|err| {
            ForgeError::new(ERR_HTTP_BODY_PARSE, "HTTP request body is not valid UTF-8")
                .with_source(err)
        })
    }

    /// Deserializes the JSON request body into `T`.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_HTTP_BODY_PARSE`] if deserialization fails.
    pub fn json<T: DeserializeOwned>(&self) -> Result<T> {
        serde_json::from_slice(&self.body).map_err(|err| {
            ForgeError::new(
                ERR_HTTP_BODY_PARSE,
                format!(
                    "failed to deserialize JSON request body into {}",
                    core::any::type_name::<T>()
                ),
            )
            .with_source(err)
        })
    }

    /// Returns the named path parameter extracted by a router, if present.
    pub fn param(&self, name: &str) -> Option<&str> {
        self.path_params.get(name).map(String::as_str)
    }

    /// Returns all matched path parameters.
    pub const fn params(&self) -> &BTreeMap<String, String> {
        &self.path_params
    }

    /// Replaces the matched path parameters map.
    pub fn set_params(&mut self, params: BTreeMap<String, String>) {
        self.path_params = params;
    }

    /// Returns the decoded query string parameter `name`, if present.
    pub fn query(&self, name: &str) -> Option<&str> {
        self.query_params.get(name).map(String::as_str)
    }

    /// Returns all parsed query string parameters.
    pub const fn query_params(&self) -> &BTreeMap<String, String> {
        &self.query_params
    }

    /// Returns the matched route pattern (for example `/api/items/:id`), if set.
    pub fn route_pattern(&self) -> Option<&str> {
        self.route_pattern.as_deref()
    }

    /// Sets the matched route pattern for telemetry attribution.
    pub fn set_route_pattern(&mut self, pattern: impl Into<String>) {
        self.route_pattern = Some(pattern.into());
    }

    /// Returns the remote TCP peer [`SocketAddr`], if known.
    pub const fn peer_addr(&self) -> Option<SocketAddr> {
        self.peer_addr
    }

    /// Sets the remote TCP peer [`SocketAddr`] on this request.
    pub const fn set_peer_addr(&mut self, addr: SocketAddr) {
        self.peer_addr = Some(addr);
    }

    /// Builder-style helper setting the remote TCP peer [`SocketAddr`].
    #[must_use]
    pub const fn with_peer_addr(mut self, addr: SocketAddr) -> Self {
        self.peer_addr = Some(addr);
        self
    }
}

/// Typed outgoing HTTP response wrapper with JSON, plain-text, and RFC 7807
/// problem-details builders.
#[derive(Debug, Clone)]
pub struct HttpResponse {
    status: StatusCode,
    headers: HeaderMap,
    body: Bytes,
}

impl HttpResponse {
    /// Creates an empty [`HttpResponse`] with `status`.
    pub fn new(status: StatusCode) -> Self {
        Self {
            status,
            headers: HeaderMap::new(),
            body: Bytes::new(),
        }
    }

    /// Creates a plain-text UTF-8 [`HttpResponse`].
    pub fn text(status: StatusCode, body: impl Into<String>) -> Self {
        let mut headers = HeaderMap::new();
        headers.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static(CONTENT_TYPE_TEXT),
        );
        Self {
            status,
            headers,
            body: Bytes::from(body.into()),
        }
    }

    /// Creates an `application/json` [`HttpResponse`] serialized from `value`.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_HTTP_RESPONSE_BUILD`] if JSON serialization fails.
    pub fn json<T: Serialize>(status: StatusCode, value: &T) -> Result<Self> {
        let encoded = serde_json::to_vec(value).map_err(|err| {
            ForgeError::new(
                ERR_HTTP_RESPONSE_BUILD,
                "failed to serialize JSON HTTP response body",
            )
            .with_source(err)
        })?;
        let mut headers = HeaderMap::new();
        headers.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static(CONTENT_TYPE_JSON),
        );
        Ok(Self {
            status,
            headers,
            body: Bytes::from(encoded),
        })
    }

    /// Maps a [`ForgeError`] to an RFC 7807 `application/problem+json` response
    /// using [`status_for_error`].
    pub fn problem_json(error: &ForgeError) -> Self {
        Self::problem_json_with_status(status_for_error(error), error)
    }

    /// Maps a [`ForgeError`] to an RFC 7807 `application/problem+json` response
    /// with an explicit HTTP [`StatusCode`].
    pub fn problem_json_with_status(status: StatusCode, error: &ForgeError) -> Self {
        let problem = ProblemDetails::from_error(status, error);
        let body = serde_json::to_vec(&problem).unwrap_or_else(|_| {
            format!(
                r#"{{"status":{},"title":"Error","detail":"internal serialization error"}}"#,
                status.as_u16()
            )
            .into_bytes()
        });
        let mut headers = HeaderMap::new();
        headers.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static(CONTENT_TYPE_PROBLEM_JSON),
        );
        Self {
            status,
            headers,
            body: Bytes::from(body),
        }
    }

    /// Inserts a typed HTTP header into this response.
    #[must_use]
    pub fn with_header(mut self, name: HeaderName, value: HeaderValue) -> Self {
        self.headers.insert(name, value);
        self
    }

    /// Parses and inserts an HTTP header into this response.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_HTTP_INVALID_HEADER`] if `name` or `value` is invalid.
    pub fn try_with_header(mut self, name: &str, value: &str) -> Result<Self> {
        let header_name = HeaderName::from_bytes(name.as_bytes()).map_err(|err| {
            ForgeError::new(
                ERR_HTTP_INVALID_HEADER,
                format!("invalid HTTP header name '{name}'"),
            )
            .with_context(name)
            .with_source(err)
        })?;
        let header_value = HeaderValue::from_str(value).map_err(|err| {
            ForgeError::new(
                ERR_HTTP_INVALID_HEADER,
                format!("invalid HTTP header value for '{name}'"),
            )
            .with_context(name)
            .with_source(err)
        })?;
        self.headers.insert(header_name, header_value);
        Ok(self)
    }

    /// Returns the HTTP [`StatusCode`].
    pub const fn status(&self) -> StatusCode {
        self.status
    }

    /// Returns an immutable reference to the response [`HeaderMap`].
    pub const fn headers(&self) -> &HeaderMap {
        &self.headers
    }

    /// Returns a mutable reference to the response [`HeaderMap`].
    pub const fn headers_mut(&mut self) -> &mut HeaderMap {
        &mut self.headers
    }

    /// Returns the string value of response header `name`, if present and valid.
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers.get(name).and_then(|val| val.to_str().ok())
    }

    /// Returns the raw response body bytes.
    pub const fn body(&self) -> &Bytes {
        &self.body
    }

    /// Replaces the raw response body bytes in place.
    pub fn set_body(&mut self, body: impl Into<Bytes>) {
        self.body = body.into();
    }

    /// Builder-style helper replacing the raw response body bytes.
    #[must_use]
    pub fn with_body(mut self, body: impl Into<Bytes>) -> Self {
        self.body = body.into();
        self
    }

    /// Decodes the response body as UTF-8 text.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_HTTP_BODY_PARSE`] if the body is not valid UTF-8.
    pub fn body_text(&self) -> Result<&str> {
        core::str::from_utf8(&self.body).map_err(|err| {
            ForgeError::new(ERR_HTTP_BODY_PARSE, "HTTP response body is not valid UTF-8")
                .with_source(err)
        })
    }

    /// Deserializes the response body as JSON into `T`.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_HTTP_BODY_PARSE`] if deserialization fails.
    pub fn json_body<T: DeserializeOwned>(&self) -> Result<T> {
        serde_json::from_slice(&self.body).map_err(|err| {
            ForgeError::new(
                ERR_HTTP_BODY_PARSE,
                format!(
                    "failed to deserialize JSON response body into {}",
                    core::any::type_name::<T>()
                ),
            )
            .with_source(err)
        })
    }

    /// Converts this [`HttpResponse`] into a [`hyper::Response`].
    ///
    /// # Errors
    ///
    /// Returns [`ERR_HTTP_RESPONSE_BUILD`] if building the Hyper response fails.
    pub fn into_hyper(self) -> Result<hyper::Response<Full<Bytes>>> {
        let mut builder = hyper::Response::builder().status(self.status);
        if let Some(headers) = builder.headers_mut() {
            *headers = self.headers;
        }
        builder.body(Full::new(self.body)).map_err(|err| {
            ForgeError::new(
                ERR_HTTP_RESPONSE_BUILD,
                "failed to construct Hyper response",
            )
            .with_source(err)
        })
    }

    /// Converts a collected [`hyper::Response`] into an [`HttpResponse`].
    ///
    /// # Errors
    ///
    /// Returns [`ERR_HTTP_BODY_PARSE`] if collecting the response body fails.
    pub async fn from_hyper(resp: hyper::Response<Incoming>) -> Result<Self> {
        let (parts, incoming) = resp.into_parts();
        let collected = incoming.collect().await.map_err(|err| {
            ForgeError::new(ERR_HTTP_BODY_PARSE, "failed to read HTTP response body")
                .with_source(err)
        })?;
        Ok(Self {
            status: parts.status,
            headers: parts.headers,
            body: collected.to_bytes(),
        })
    }
}

fn parse_query_params(query: Option<&str>) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    let Some(raw_query) = query else {
        return map;
    };

    for pair in raw_query.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (raw_key, raw_val) = match pair.split_once('=') {
            Some((k, v)) => (k, v),
            None => (pair, ""),
        };
        let key = percent_decode(raw_key);
        let val = percent_decode(raw_val);
        if !key.is_empty() {
            map.insert(key, val);
        }
    }
    map
}

fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut idx = 0;
    while idx < bytes.len() {
        match bytes[idx] {
            b'+' => {
                out.push(b' ');
                idx += 1;
            }
            b'%' if idx + 2 < bytes.len() => {
                if let (Some(hi), Some(lo)) = (from_hex(bytes[idx + 1]), from_hex(bytes[idx + 2])) {
                    out.push((hi << 4) | lo);
                    idx += 3;
                } else {
                    out.push(b'%');
                    idx += 1;
                }
            }
            other => {
                out.push(other);
                idx += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

const fn from_hex(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Debug, Serialize, Deserialize, PartialEq, Eq)]
    struct SamplePayload {
        name: String,
        count: u32,
    }

    #[test]
    fn request_parses_query_params_and_json_body() -> Result<()> {
        let payload = SamplePayload {
            name: "forge".to_owned(),
            count: 7,
        };
        let req =
            HttpRequest::post_json("/api/items?filter=active&note=hello%20world+ok", &payload)?
                .try_with_header("x-custom", "value-1")?;

        assert_eq!(req.method(), &Method::POST);
        assert_eq!(req.path(), "/api/items");
        assert_eq!(req.query("filter"), Some("active"));
        assert_eq!(req.query("note"), Some("hello world ok"));
        assert_eq!(req.header("x-custom"), Some("value-1"));
        assert_eq!(req.json::<SamplePayload>()?, payload);
        Ok(())
    }

    #[test]
    fn response_builders_and_problem_json_map_forge_errors_cleanly() -> Result<()> {
        let text = HttpResponse::text(StatusCode::CREATED, "created");
        assert_eq!(text.status(), StatusCode::CREATED);
        assert_eq!(text.body_text()?, "created");
        assert_eq!(
            text.header("content-type"),
            Some("text/plain; charset=utf-8")
        );

        let err = ForgeError::new(ERR_HTTP_NOT_FOUND, "route '/nope' was not found")
            .with_context("/nope");
        let problem_resp = HttpResponse::problem_json(&err);
        assert_eq!(problem_resp.status(), StatusCode::NOT_FOUND);
        assert_eq!(
            problem_resp.header("content-type"),
            Some("application/problem+json")
        );

        let details: ProblemDetails = problem_resp.json_body()?;
        assert_eq!(details.status, 404);
        assert_eq!(details.title, "Not Found");
        assert_eq!(details.code, "FORGE-FND-0606");
        assert_eq!(details.domain, "foundation");
        assert_eq!(details.detail, "route '/nope' was not found");
        assert_eq!(details.context.as_deref(), Some("/nope"));
        Ok(())
    }
}
