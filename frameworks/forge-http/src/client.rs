//! Rust-native async HTTP/1.1 client ([`ForgeHttpClient`]) and lightweight
//! loopback helper ([`send_http1_request`]) built directly on [`hyper`].
//!
//! Provides:
//! - Configurable [`HttpClientConfig`] (`timeout_ms`, `max_response_bytes`,
//!   `default_headers`, optional `base_url`, pluggable [`TlsConnector`], and
//!   [`TlsConfig`]).
//! - Ergonomic [`HttpClientRequestBuilder`] supporting `GET`, `POST`, `PUT`,
//!   `DELETE`, and `HEAD`, custom headers, Bearer authentication, JSON/raw
//!   bodies, and per-request timeouts.
//! - Strict URL validation (`http://` and `https://`) rejecting unsupported
//!   schemes, missing hosts, invalid ports, userinfo spoofing, and
//!   control-character / CRLF header injection with structured [`ForgeError`]s.
//! - Fail-closed `https://` transport: never downgrades to plaintext when no
//!   [`TlsConnector`] is configured ([`ERR_HTTP_TLS_NOT_CONFIGURED`]), validates
//!   RFC 6066 SNI hostnames, enforces minimum TLS version and peer verification,
//!   and surfaces negotiated [`TlsSessionInfo`] on [`HttpClientResponse`].
//! - End-to-end request timeout enforcement via [`tokio::time::timeout`] and
//!   streaming chunk-by-chunk `max_response_bytes` enforcement to prevent
//!   unbounded memory allocation.

use core::fmt;
use core::time::Duration;
use std::net::SocketAddr;
use std::sync::Arc;

use bytes::Bytes;
use forge_foundation::{ForgeError, Result};
use http::header::{self, HeaderName, HeaderValue};
use http::{HeaderMap, Method, StatusCode, Uri};
use http_body_util::{BodyExt, Full};
use hyper_util::rt::TokioIo;
use serde::Serialize;
use serde::de::DeserializeOwned;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;

use crate::pool::{
    HttpConnectionPool, HttpPoolConfig, OriginKey, PoolStats, PooledHttp1Connection,
    is_keep_alive_eligible,
};
use crate::sse::{DEFAULT_MAX_SSE_EVENT_BYTES, SseEvent, parse_sse_stream};
use crate::tls::{
    TlsConfig, TlsConnector, TlsSessionInfo, validate_sni_hostname, verify_tls_session,
};
use crate::types::{HttpRequest, HttpResponse};
use crate::{
    ERR_HTTP_BODY_PARSE, ERR_HTTP_CLIENT, ERR_HTTP_CLIENT_INVALID_CONFIG,
    ERR_HTTP_CLIENT_INVALID_URL, ERR_HTTP_CLIENT_RESPONSE_TOO_LARGE, ERR_HTTP_CLIENT_TIMEOUT,
    ERR_HTTP_HTTPS_DOWNGRADE, ERR_HTTP_INVALID_HEADER, ERR_HTTP_INVALID_REDIRECT,
    ERR_HTTP_SSE_INVALID_RESPONSE, ERR_HTTP_TLS_NOT_CONFIGURED, ERR_HTTP_TOO_MANY_REDIRECTS,
};

/// Default HTTP client request timeout in milliseconds (30 seconds).
pub const DEFAULT_CLIENT_TIMEOUT_MS: u64 = 30_000;

/// Default maximum HTTP response body size in bytes (4 MiB `DoS` cap).
pub const DEFAULT_MAX_RESPONSE_BYTES: usize = 4 * 1024 * 1024;

const CONTENT_TYPE_JSON: &str = "application/json";

/// Sends a single HTTP/1.1 request to `addr` over TCP and returns the
/// collected [`HttpResponse`].
///
/// # Errors
///
/// Returns [`ERR_HTTP_CLIENT`] if connecting, performing the HTTP/1.1
/// handshake, sending the request, or reading the response fails.
pub async fn send_http1_request(addr: SocketAddr, request: HttpRequest) -> Result<HttpResponse> {
    let stream = TcpStream::connect(addr).await.map_err(|err| {
        ForgeError::new(
            ERR_HTTP_CLIENT,
            format!("failed to connect HTTP/1.1 client to {addr}"),
        )
        .with_context(addr.to_string())
        .with_source(err)
    })?;

    let io = TokioIo::new(stream);
    let (mut sender, conn) = hyper::client::conn::http1::handshake(io)
        .await
        .map_err(|err| {
            ForgeError::new(ERR_HTTP_CLIENT, "HTTP/1.1 client handshake failed")
                .with_context(addr.to_string())
                .with_source(err)
        })?;

    let conn_task = tokio::spawn(async move {
        if let Err(err) = conn.await {
            tracing::debug!(error = %err, "HTTP/1.1 client connection closed with error");
        }
    });

    let mut builder = hyper::Request::builder()
        .method(request.method().clone())
        .uri(request.uri().clone());

    if let Some(headers) = builder.headers_mut() {
        *headers = request.headers().clone();
        if !headers.contains_key(header::HOST)
            && let Ok(host_val) = HeaderValue::from_str(&addr.to_string())
        {
            headers.insert(header::HOST, host_val);
        }
    }

    let hyper_req = builder
        .body(Full::new(Bytes::clone(request.body())))
        .map_err(|err| {
            ForgeError::new(
                ERR_HTTP_CLIENT,
                "failed to construct HTTP/1.1 client request",
            )
            .with_source(err)
        })?;

    let hyper_resp = sender.send_request(hyper_req).await.map_err(|err| {
        ForgeError::new(ERR_HTTP_CLIENT, "failed to send HTTP/1.1 request")
            .with_context(addr.to_string())
            .with_source(err)
    })?;

    let response = HttpResponse::from_hyper(hyper_resp).await?;
    drop(sender);
    let _ = conn_task.await;
    Ok(response)
}

/// Policy controlling whether [`ForgeHttpClient`] automatically follows HTTP
/// `301`, `302`, `303`, `307`, and `308` redirect responses.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum RedirectPolicy {
    /// Do not follow redirects; return `3xx` responses directly to the caller (default).
    #[default]
    None,
    /// Follow up to the configured number of redirect hops before failing with
    /// [`ERR_HTTP_TOO_MANY_REDIRECTS`].
    Limited(usize),
}

/// Configuration for [`ForgeHttpClient`].
#[derive(Clone)]
pub struct HttpClientConfig {
    /// Default per-request timeout in milliseconds (default: `30_000`).
    pub timeout_ms: u64,
    /// Maximum response body size in bytes before aborting the stream (default: `4 MiB`).
    pub max_response_bytes: usize,
    /// Default HTTP headers attached to every outgoing request.
    pub default_headers: Vec<(String, String)>,
    /// Optional base URL (`http://` or `https://`) used to resolve relative request paths.
    pub base_url: Option<String>,
    /// HTTP redirect following policy (default: [`RedirectPolicy::None`]).
    pub redirect_policy: RedirectPolicy,
    /// Whether redirects from `https://` to `http://` are allowed (default: `false`).
    pub allow_https_downgrade: bool,
    /// Optional explicit [`TlsConfig`] applied to `https://` requests (defaults
    /// to [`TlsConfig::default`] when `None`).
    pub tls_config: Option<TlsConfig>,
    /// Optional bounded HTTP/1.1 Keep-Alive connection pool configuration.
    pub pool_config: Option<HttpPoolConfig>,
    tls_connector: Option<Arc<dyn TlsConnector>>,
}

impl fmt::Debug for HttpClientConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HttpClientConfig")
            .field("timeout_ms", &self.timeout_ms)
            .field("max_response_bytes", &self.max_response_bytes)
            .field("default_headers", &self.default_headers)
            .field("base_url", &self.base_url)
            .field("redirect_policy", &self.redirect_policy)
            .field("allow_https_downgrade", &self.allow_https_downgrade)
            .field("tls_config", &self.tls_config)
            .field("pool_config", &self.pool_config)
            .field("tls_connector_configured", &self.tls_connector.is_some())
            .finish()
    }
}

impl HttpClientConfig {
    /// Creates an [`HttpClientConfig`] with production-safe defaults
    /// (`timeout_ms = 30_000`, `max_response_bytes = 4 MiB`,
    /// `redirect_policy = RedirectPolicy::None`, `allow_https_downgrade = false`,
    /// no TLS connector attached so `https://` fails closed until configured).
    pub const fn new() -> Self {
        Self {
            timeout_ms: DEFAULT_CLIENT_TIMEOUT_MS,
            max_response_bytes: DEFAULT_MAX_RESPONSE_BYTES,
            default_headers: Vec::new(),
            base_url: None,
            redirect_policy: RedirectPolicy::None,
            allow_https_downgrade: false,
            tls_config: None,
            pool_config: None,
            tls_connector: None,
        }
    }

    /// Overrides the default request timeout in milliseconds.
    #[must_use]
    pub const fn with_timeout_ms(mut self, timeout_ms: u64) -> Self {
        self.timeout_ms = timeout_ms;
        self
    }

    /// Overrides the default request timeout using a [`Duration`].
    #[must_use]
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout_ms = u64::try_from(timeout.as_millis()).unwrap_or(u64::MAX);
        self
    }

    /// Overrides the maximum allowed response body size in bytes.
    #[must_use]
    pub const fn with_max_response_bytes(mut self, max_response_bytes: usize) -> Self {
        self.max_response_bytes = max_response_bytes;
        self
    }

    /// Appends a default header applied to every request sent by the client.
    #[must_use]
    pub fn with_default_header(
        mut self,
        name: impl Into<String>,
        value: impl Into<String>,
    ) -> Self {
        self.default_headers.push((name.into(), value.into()));
        self
    }

    /// Sets the base URL (`http://` or `https://`) used to resolve relative paths.
    #[must_use]
    pub fn with_base_url(mut self, base_url: impl Into<String>) -> Self {
        self.base_url = Some(base_url.into());
        self
    }

    /// Configures the [`RedirectPolicy`] applied to `301`/`302`/`303`/`307`/`308` responses.
    #[must_use]
    pub const fn with_redirect_policy(mut self, policy: RedirectPolicy) -> Self {
        self.redirect_policy = policy;
        self
    }

    /// Controls whether redirects from `https://` to `http://` are permitted
    /// (default `false` for transport security).
    #[must_use]
    pub const fn with_allow_https_downgrade(mut self, allow: bool) -> Self {
        self.allow_https_downgrade = allow;
        self
    }

    /// Configures the pluggable [`TlsConnector`] used for `https://` requests.
    #[must_use]
    pub fn with_tls_connector(mut self, connector: Arc<dyn TlsConnector>) -> Self {
        self.tls_connector = Some(connector);
        self
    }

    /// Overrides the [`TlsConfig`] enforced on `https://` handshakes.
    #[must_use]
    pub fn with_tls_config(mut self, config: TlsConfig) -> Self {
        self.tls_config = Some(config);
        self
    }

    /// Enables HTTP/1.1 Keep-Alive connection pooling with an explicit [`HttpPoolConfig`].
    #[must_use]
    pub const fn with_pool_config(mut self, pool_config: HttpPoolConfig) -> Self {
        self.pool_config = Some(pool_config);
        self
    }

    /// Enables HTTP/1.1 Keep-Alive connection pooling using [`HttpPoolConfig::default`].
    #[must_use]
    pub const fn with_keep_alive_pool(mut self) -> Self {
        self.pool_config = Some(HttpPoolConfig::new());
        self
    }

    /// Returns the configured [`TlsConnector`], if any.
    pub fn tls_connector(&self) -> Option<&Arc<dyn TlsConnector>> {
        self.tls_connector.as_ref()
    }

    /// Returns the effective [`TlsConfig`] (falling back to fail-closed
    /// [`TlsConfig::default`] when none was explicitly set).
    pub fn effective_tls_config(&self) -> TlsConfig {
        self.tls_config.clone().unwrap_or_default()
    }
}

impl Default for HttpClientConfig {
    fn default() -> Self {
        Self::new()
    }
}

/// Response returned by [`HttpClientRequestBuilder::send`].
#[derive(Debug, Clone)]
pub struct HttpClientResponse {
    status: StatusCode,
    headers: HeaderMap,
    body: Bytes,
    tls_session: Option<TlsSessionInfo>,
}

impl HttpClientResponse {
    pub(crate) const fn from_parts(
        status: StatusCode,
        headers: HeaderMap,
        body: Bytes,
        tls_session: Option<TlsSessionInfo>,
    ) -> Self {
        Self {
            status,
            headers,
            body,
            tls_session,
        }
    }

    /// Returns the numeric HTTP status code (for example `200`, `304`, `401`, `422`).
    pub const fn status(&self) -> u16 {
        self.status.as_u16()
    }

    /// Returns the typed [`StatusCode`].
    pub const fn status_code(&self) -> StatusCode {
        self.status
    }

    /// Returns `true` if the status code is in the `2xx` success range (`200..=299`).
    pub fn is_success(&self) -> bool {
        self.status.is_success()
    }

    /// Returns the string value of response header `name` (case-insensitive), if present
    /// and valid ASCII/UTF-8.
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers.get(name).and_then(|val| val.to_str().ok())
    }

    /// Returns all response headers.
    pub const fn headers(&self) -> &HeaderMap {
        &self.headers
    }

    /// Returns the raw response body bytes.
    pub fn body_bytes(&self) -> &[u8] {
        &self.body
    }

    /// Returns negotiated [`TlsSessionInfo`] metadata when the response was
    /// served over `https://`, or `None` for plaintext `http://`.
    pub const fn tls_session(&self) -> Option<&TlsSessionInfo> {
        self.tls_session.as_ref()
    }

    /// Decodes the response body as a UTF-8 [`String`].
    ///
    /// # Errors
    ///
    /// Returns [`ERR_HTTP_BODY_PARSE`] if the body bytes are not valid UTF-8.
    pub fn text(&self) -> Result<String> {
        String::from_utf8(self.body.to_vec()).map_err(|err| {
            ForgeError::new(
                ERR_HTTP_BODY_PARSE,
                "HTTP client response body is not valid UTF-8",
            )
            .with_source(err)
        })
    }

    /// Deserializes the response body as JSON into `T`.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_HTTP_BODY_PARSE`] if JSON deserialization fails.
    pub fn json<T: DeserializeOwned>(&self) -> Result<T> {
        serde_json::from_slice(&self.body).map_err(|err| {
            ForgeError::new(
                ERR_HTTP_BODY_PARSE,
                format!(
                    "failed to deserialize HTTP client JSON response into {}",
                    core::any::type_name::<T>()
                ),
            )
            .with_source(err)
        })
    }
}

/// Rust-native async HTTP/1.1 client with strict URL/header validation,
/// timeout enforcement, and bounded response streaming.
#[derive(Debug, Clone)]
pub struct ForgeHttpClient {
    config: HttpClientConfig,
    parsed_default_headers: Vec<(HeaderName, HeaderValue)>,
    normalized_base_url: Option<String>,
    pool: Option<HttpConnectionPool>,
}

impl ForgeHttpClient {
    /// Creates a validated [`ForgeHttpClient`] from `config`.
    ///
    /// # Errors
    ///
    /// - [`ERR_HTTP_CLIENT_INVALID_CONFIG`] if `timeout_ms` is `0` or
    ///   `pool_config` is invalid.
    /// - [`ERR_HTTP_INVALID_HEADER`] if any default header contains invalid
    ///   syntax or control/CRLF characters.
    /// - [`ERR_HTTP_CLIENT_INVALID_URL`] if `base_url` is present and invalid.
    pub fn new(config: HttpClientConfig) -> Result<Self> {
        if config.timeout_ms == 0 {
            return Err(ForgeError::new(
                ERR_HTTP_CLIENT_INVALID_CONFIG,
                "HttpClientConfig timeout_ms must be greater than zero",
            ));
        }

        if let Some(ref tls_cfg) = config.tls_config {
            tls_cfg.validate()?;
        }

        let pool = match config.pool_config {
            Some(pool_cfg) => Some(HttpConnectionPool::new(pool_cfg)?),
            None => None,
        };

        let mut parsed_default_headers = Vec::with_capacity(config.default_headers.len());
        for (name, value) in &config.default_headers {
            parsed_default_headers.push(parse_validated_header(name, value)?);
        }

        let normalized_base_url = match &config.base_url {
            Some(base) => {
                let parsed = parse_http_url(base)?;
                if parsed.has_query {
                    return Err(ForgeError::new(
                        ERR_HTTP_CLIENT_INVALID_URL,
                        "HttpClientConfig base_url must not contain a query string",
                    )
                    .with_context(base.clone()));
                }
                Some(base.trim_end_matches('/').to_owned())
            }
            None => None,
        };

        Ok(Self {
            config,
            parsed_default_headers,
            normalized_base_url,
            pool,
        })
    }

    /// Creates a [`ForgeHttpClient`] using [`HttpClientConfig::default`].
    pub const fn with_defaults() -> Self {
        Self {
            config: HttpClientConfig::new(),
            parsed_default_headers: Vec::new(),
            normalized_base_url: None,
            pool: None,
        }
    }

    /// Attaches an existing [`HttpConnectionPool`] (which may be shared across
    /// cloned clients) for HTTP/1.1 Keep-Alive connection reuse.
    #[must_use]
    pub fn with_pool(mut self, pool: HttpConnectionPool) -> Self {
        self.config.pool_config = Some(pool.config());
        self.pool = Some(pool);
        self
    }

    /// Returns a reference to the active [`HttpConnectionPool`], if pooling is enabled.
    pub const fn pool(&self) -> Option<&HttpConnectionPool> {
        self.pool.as_ref()
    }

    /// Returns the current [`PoolStats`] metrics (or all zeroes if pooling is not enabled).
    pub fn pool_stats(&self) -> PoolStats {
        self.pool
            .as_ref()
            .map_or_else(PoolStats::default, HttpConnectionPool::stats)
    }

    /// Creates a [`ForgeHttpClient`] configured with a validated `base_url`
    /// (`http://` or `https://`).
    ///
    /// # Errors
    ///
    /// Returns [`ERR_HTTP_CLIENT_INVALID_URL`] if `base_url` is not a valid
    /// `http://` or `https://` URL.
    pub fn with_base_url(base_url: impl Into<String>) -> Result<Self> {
        Self::new(HttpClientConfig::new().with_base_url(base_url))
    }

    /// Attaches a pluggable [`TlsConnector`] for `https://` requests.
    #[must_use]
    pub fn with_tls_connector(mut self, connector: Arc<dyn TlsConnector>) -> Self {
        self.config = self.config.with_tls_connector(connector);
        self
    }

    /// Overrides the [`TlsConfig`] enforced on `https://` requests.
    #[must_use]
    pub fn with_tls_config(mut self, config: TlsConfig) -> Self {
        self.config = self.config.with_tls_config(config);
        self
    }

    /// Returns `true` if a [`TlsConnector`] is configured on this client.
    pub fn has_tls_connector(&self) -> bool {
        self.config.tls_connector().is_some()
    }

    /// Returns the effective [`TlsConfig`] applied to `https://` requests.
    pub fn effective_tls_config(&self) -> TlsConfig {
        self.config.effective_tls_config()
    }

    /// Returns the [`HttpClientConfig`] backing this client.
    pub const fn config(&self) -> &HttpClientConfig {
        &self.config
    }

    /// Starts building a request with an arbitrary HTTP [`Method`] and `url`.
    pub fn request(&self, method: Method, url: impl Into<String>) -> HttpClientRequestBuilder<'_> {
        HttpClientRequestBuilder {
            client: self,
            method,
            url: url.into(),
            headers: Vec::new(),
            body: Bytes::new(),
            timeout_override: None,
            max_response_bytes_override: None,
            pending_error: None,
        }
    }

    /// Starts building an HTTP `GET` request targeting `url`.
    pub fn get(&self, url: impl Into<String>) -> HttpClientRequestBuilder<'_> {
        self.request(Method::GET, url)
    }

    /// Starts building an HTTP `POST` request targeting `url`.
    pub fn post(&self, url: impl Into<String>) -> HttpClientRequestBuilder<'_> {
        self.request(Method::POST, url)
    }

    /// Starts building an HTTP `PUT` request targeting `url`.
    pub fn put(&self, url: impl Into<String>) -> HttpClientRequestBuilder<'_> {
        self.request(Method::PUT, url)
    }

    /// Starts building an HTTP `DELETE` request targeting `url`.
    pub fn delete(&self, url: impl Into<String>) -> HttpClientRequestBuilder<'_> {
        self.request(Method::DELETE, url)
    }

    /// Starts building an HTTP `HEAD` request targeting `url`.
    pub fn head(&self, url: impl Into<String>) -> HttpClientRequestBuilder<'_> {
        self.request(Method::HEAD, url)
    }

    /// Sends an HTTP `GET` request with `Accept: text/event-stream`, verifies
    /// `200 OK` and a `text/event-stream` `Content-Type`, and parses the stream
    /// into typed [`SseEvent`] frames bounded by `min(DEFAULT_MAX_SSE_EVENT_BYTES, max_response_bytes)`.
    ///
    /// # Errors
    ///
    /// - Returns [`ERR_HTTP_SSE_INVALID_RESPONSE`] if the HTTP status is not
    ///   `200 OK` or the response `Content-Type` is not `text/event-stream`.
    /// - Returns [`crate::ERR_HTTP_SSE_EVENT_TOO_LARGE`] or [`crate::ERR_HTTP_INVALID_SSE`]
    ///   if an SSE event exceeds the configured size bound or is malformed.
    /// - Propagates any transport, timeout, redirect, or TLS error from [`HttpClientRequestBuilder::send`].
    pub async fn get_sse(&self, url: &str) -> Result<Vec<SseEvent>> {
        let limit = DEFAULT_MAX_SSE_EVENT_BYTES
            .min(self.config.max_response_bytes)
            .max(1);
        self.get_sse_with_limit(url, limit).await
    }

    /// Variant of [`Self::get_sse`] enforcing an explicit per-event byte bound
    /// (`max_event_bytes`) in [`crate::sse::SseParser`].
    ///
    /// # Errors
    ///
    /// Returns [`ERR_HTTP_CLIENT_INVALID_CONFIG`] if `max_event_bytes == 0`,
    /// [`ERR_HTTP_SSE_INVALID_RESPONSE`] if the server does not reply `200 OK`
    /// with `text/event-stream`, [`crate::ERR_HTTP_SSE_EVENT_TOO_LARGE`] if an
    /// event exceeds `max_event_bytes`, or any transport/redirect/TLS error.
    pub async fn get_sse_with_limit(
        &self,
        url: &str,
        max_event_bytes: usize,
    ) -> Result<Vec<SseEvent>> {
        if max_event_bytes == 0 {
            return Err(ForgeError::new(
                ERR_HTTP_CLIENT_INVALID_CONFIG,
                "get_sse_with_limit max_event_bytes must be greater than zero",
            ));
        }

        let resp = self
            .get(url)
            .header("accept", "text/event-stream")
            .send()
            .await?;

        if resp.status_code() != StatusCode::OK {
            return Err(ForgeError::new(
                ERR_HTTP_SSE_INVALID_RESPONSE,
                format!(
                    "expected HTTP 200 OK for SSE stream at '{url}', got {}",
                    resp.status()
                ),
            )
            .with_context(url));
        }

        let content_type = resp.header("content-type").unwrap_or("");
        let media_type = content_type.split(';').next().unwrap_or("").trim();
        if !media_type.eq_ignore_ascii_case("text/event-stream") {
            return Err(ForgeError::new(
                ERR_HTTP_SSE_INVALID_RESPONSE,
                format!(
                    "expected 'text/event-stream' Content-Type for SSE stream at '{url}', got '{content_type}'"
                ),
            )
            .with_context(url));
        }

        parse_sse_stream(resp.body_bytes(), max_event_bytes)
    }

    /// Returns a slice of the pre-validated default request headers.
    pub(crate) fn parsed_default_headers(&self) -> &[(HeaderName, HeaderValue)] {
        &self.parsed_default_headers
    }

    /// Resolves `raw_url` against `base_url` (if relative) and returns its
    /// RFC 9111 normalized cache URL (`scheme://host[:non-default-port]/path[?query]`).
    pub(crate) fn resolve_normalized_url(&self, raw_url: &str) -> Result<String> {
        let parsed = self.resolve_url(raw_url)?;
        Ok(parsed.normalized_url())
    }

    fn resolve_url(&self, raw_url: &str) -> Result<ParsedHttpUrl> {
        if raw_url.is_empty() {
            return Err(ForgeError::new(
                ERR_HTTP_CLIENT_INVALID_URL,
                "request URL must not be empty",
            ));
        }

        if contains_url_control_or_whitespace(raw_url) {
            return Err(ForgeError::new(
                ERR_HTTP_CLIENT_INVALID_URL,
                "request URL contains forbidden control characters or whitespace",
            ));
        }

        let is_absolute_or_schemed = raw_url.contains("://")
            || raw_url.split_once(':').is_some_and(|(prefix, _)| {
                !prefix.is_empty()
                    && !prefix.contains('/')
                    && prefix
                        .bytes()
                        .all(|b| b.is_ascii_alphabetic() || matches!(b, b'+' | b'-' | b'.'))
            });

        if is_absolute_or_schemed {
            return parse_http_url(raw_url);
        }

        let Some(base) = &self.normalized_base_url else {
            return Err(ForgeError::new(
                ERR_HTTP_CLIENT_INVALID_URL,
                format!(
                    "relative URL '{raw_url}' requires HttpClientConfig::base_url or an explicit http:// URL"
                ),
            )
            .with_context(raw_url));
        };

        let combined = if raw_url.starts_with('/') || raw_url.starts_with('?') {
            format!("{base}{raw_url}")
        } else {
            format!("{base}/{raw_url}")
        };

        parse_http_url(&combined)
    }
}

impl Default for ForgeHttpClient {
    fn default() -> Self {
        Self::with_defaults()
    }
}

/// Fluent builder for an outgoing request constructed by [`ForgeHttpClient`].
#[derive(Debug)]
pub struct HttpClientRequestBuilder<'a> {
    client: &'a ForgeHttpClient,
    method: Method,
    url: String,
    headers: Vec<(HeaderName, HeaderValue)>,
    body: Bytes,
    timeout_override: Option<Duration>,
    max_response_bytes_override: Option<usize>,
    pending_error: Option<ForgeError>,
}

impl HttpClientRequestBuilder<'_> {
    /// Attaches an HTTP header `(name, value)` to the request.
    ///
    /// Rejects invalid header names/values and CRLF/control-character injection
    /// when [`Self::send`] is awaited.
    #[must_use]
    pub fn header(mut self, name: impl AsRef<str>, value: impl AsRef<str>) -> Self {
        if self.pending_error.is_none() {
            match parse_validated_header(name.as_ref(), value.as_ref()) {
                Ok(pair) => self.headers.push(pair),
                Err(err) => self.pending_error = Some(err),
            }
        }
        self
    }

    /// Attaches an `Authorization: Bearer <token>` header to the request.
    ///
    /// Rejects empty tokens and tokens containing whitespace or control
    /// characters when [`Self::send`] is awaited.
    #[must_use]
    pub fn bearer_auth(mut self, token: impl AsRef<str>) -> Self {
        if self.pending_error.is_none() {
            let tok = token.as_ref();
            if tok.is_empty()
                || tok
                    .bytes()
                    .any(|b| b <= 0x20 || b == 0x7F || b == b'\r' || b == b'\n')
            {
                self.pending_error = Some(ForgeError::new(
                    ERR_HTTP_INVALID_HEADER,
                    "bearer authentication token must be non-empty and free of whitespace/control characters",
                ));
            } else {
                let value = format!("Bearer {tok}");
                match parse_validated_header("authorization", &value) {
                    Ok(pair) => self.headers.push(pair),
                    Err(err) => self.pending_error = Some(err),
                }
            }
        }
        self
    }

    /// Serializes `payload` as JSON, sets the request body, and attaches
    /// `Content-Type: application/json`.
    #[must_use]
    pub fn json_body<T: Serialize>(mut self, payload: &T) -> Self {
        if self.pending_error.is_none() {
            match serde_json::to_vec(payload) {
                Ok(encoded) => {
                    self.body = Bytes::from(encoded);
                    self.headers.push((
                        header::CONTENT_TYPE,
                        HeaderValue::from_static(CONTENT_TYPE_JSON),
                    ));
                }
                Err(err) => {
                    self.pending_error = Some(
                        ForgeError::new(
                            ERR_HTTP_BODY_PARSE,
                            "failed to serialize JSON HTTP client request payload",
                        )
                        .with_source(err),
                    );
                }
            }
        }
        self
    }

    /// Replaces the raw request body bytes.
    #[must_use]
    pub fn body(mut self, bytes: impl Into<Bytes>) -> Self {
        self.body = bytes.into();
        self
    }

    /// Overrides the client's default timeout for this single request.
    #[must_use]
    pub const fn timeout(mut self, timeout: Duration) -> Self {
        self.timeout_override = Some(timeout);
        self
    }

    /// Overrides the client's default `max_response_bytes` cap for this single request.
    #[must_use]
    pub const fn max_response_bytes(mut self, max_bytes: usize) -> Self {
        self.max_response_bytes_override = Some(max_bytes);
        self
    }

    /// Validates the request, executes it over HTTP/1.1 (or TLS + HTTP/1.1 for
    /// `https://`) with strict timeout and bounded streaming response limits,
    /// and returns [`HttpClientResponse`].
    ///
    /// # Errors
    ///
    /// - [`ERR_HTTP_INVALID_HEADER`] for invalid headers or CRLF injection attempts.
    /// - [`ERR_HTTP_CLIENT_INVALID_URL`] for malformed or unsupported URL schemes.
    /// - [`ERR_HTTP_TLS_NOT_CONFIGURED`] if `https://` is requested without a
    ///   configured [`TlsConnector`] (fail-closed; never downgrades to plaintext).
    /// - [`crate::ERR_HTTP_TLS_INVALID_SNI`], [`crate::ERR_HTTP_TLS_VERSION_TOO_LOW`],
    ///   or [`crate::ERR_HTTP_TLS_HANDSHAKE_FAILED`] if TLS validation or handshake fails.
    /// - [`ERR_HTTP_CLIENT_INVALID_CONFIG`] if a zero-duration timeout or invalid
    ///   TLS configuration was supplied.
    /// - [`ERR_HTTP_CLIENT_TIMEOUT`] if the operation exceeds its timeout.
    /// - [`ERR_HTTP_CLIENT_RESPONSE_TOO_LARGE`] if the response body exceeds `max_response_bytes`.
    /// - [`ERR_HTTP_CLIENT`] or [`ERR_HTTP_BODY_PARSE`] for transport/protocol failures.
    pub async fn send(self) -> Result<HttpClientResponse> {
        if let Some(err) = self.pending_error {
            return Err(err);
        }

        let effective_timeout = self
            .timeout_override
            .unwrap_or_else(|| Duration::from_millis(self.client.config.timeout_ms));
        if effective_timeout.is_zero() {
            return Err(ForgeError::new(
                ERR_HTTP_CLIENT_INVALID_CONFIG,
                "request timeout must be greater than zero",
            ));
        }

        let max_response_bytes = self
            .max_response_bytes_override
            .unwrap_or(self.client.config.max_response_bytes);

        let parsed_url = self.client.resolve_url(&self.url)?;

        let mut header_map = HeaderMap::new();
        for (name, value) in &self.client.parsed_default_headers {
            header_map.insert(name.clone(), value.clone());
        }
        for (name, value) in self.headers {
            header_map.insert(name, value);
        }

        let client = self.client;
        let redirect_policy = client.config.redirect_policy;
        let allow_https_downgrade = client.config.allow_https_downgrade;
        let initial_url_context = parsed_url.display_target();
        let method = self.method;
        let body = self.body;

        let fut = execute_with_redirects(
            client,
            parsed_url,
            method,
            header_map,
            body,
            max_response_bytes,
            redirect_policy,
            allow_https_downgrade,
        );

        match tokio::time::timeout(effective_timeout, fut).await {
            Ok(result) => result,
            Err(_elapsed) => Err(ForgeError::new(
                ERR_HTTP_CLIENT_TIMEOUT,
                format!(
                    "HTTP client request to '{initial_url_context}' timed out after {} ms",
                    effective_timeout.as_millis()
                ),
            )
            .with_context(initial_url_context)),
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn execute_with_redirects(
    client: &ForgeHttpClient,
    mut current_url: ParsedHttpUrl,
    mut current_method: Method,
    mut current_headers: HeaderMap,
    mut current_body: Bytes,
    max_response_bytes: usize,
    redirect_policy: RedirectPolicy,
    allow_https_downgrade: bool,
) -> Result<HttpClientResponse> {
    let mut hops = 0_usize;
    let preserve_initial_host = current_headers.contains_key(header::HOST);

    loop {
        if hops > 0 || !preserve_initial_host {
            let host_val = HeaderValue::from_str(&current_url.host_header).map_err(|err| {
                ForgeError::new(ERR_HTTP_INVALID_HEADER, "invalid derived Host header value")
                    .with_context(current_url.host_header.clone())
                    .with_source(err)
            })?;
            current_headers.insert(header::HOST, host_val);
        }

        let tls_ctx = build_tls_context(client, &current_url)?;
        let resp = execute_http1_request(
            current_url.clone(),
            current_method.clone(),
            current_headers.clone(),
            Bytes::clone(&current_body),
            max_response_bytes,
            tls_ctx,
            client.pool.as_ref(),
        )
        .await?;

        let status = resp.status_code();
        if !is_redirect_status(status) {
            return Ok(resp);
        }

        let RedirectPolicy::Limited(max_hops) = redirect_policy else {
            return Ok(resp);
        };

        if hops >= max_hops {
            return Err(ForgeError::new(
                ERR_HTTP_TOO_MANY_REDIRECTS,
                format!("HTTP client exceeded maximum redirect limit of {max_hops} hops"),
            )
            .with_context(format!("max_hops={max_hops}")));
        }

        let raw_location = resp.header("location").ok_or_else(|| {
            ForgeError::new(
                ERR_HTTP_INVALID_REDIRECT,
                format!(
                    "HTTP {status} redirect response from '{}' is missing a valid Location header",
                    current_url.display_target()
                ),
            )
        })?;

        let next_url = resolve_redirect_location(&current_url, raw_location)?;

        if current_url.is_tls && !next_url.is_tls && !allow_https_downgrade {
            return Err(ForgeError::new(
                ERR_HTTP_HTTPS_DOWNGRADE,
                format!(
                    "refused https:// to http:// redirect downgrade from '{}' to '{}'",
                    current_url.display_target(),
                    next_url.display_target()
                ),
            ));
        }

        if !same_origin(&current_url, &next_url) {
            current_headers.remove(header::AUTHORIZATION);
            current_headers.remove(header::COOKIE);
            current_headers.remove(header::PROXY_AUTHORIZATION);
        }

        apply_redirect_method_and_body_rules(
            status,
            &mut current_method,
            &mut current_body,
            &mut current_headers,
        );

        current_url = next_url;
        hops = hops.saturating_add(1);
    }
}

fn build_tls_context(
    client: &ForgeHttpClient,
    parsed_url: &ParsedHttpUrl,
) -> Result<Option<TlsRequestContext>> {
    if !parsed_url.is_tls {
        return Ok(None);
    }
    let connector = client.config.tls_connector().cloned().ok_or_else(|| {
        ForgeError::new(
            ERR_HTTP_TLS_NOT_CONFIGURED,
            format!(
                "cannot send https:// request to '{}' without a configured TlsConnector",
                parsed_url.display_target()
            ),
        )
        .with_context(parsed_url.display_target())
    })?;
    let tls_config = client.effective_tls_config();
    tls_config.validate()?;
    let server_name = validate_sni_hostname(&parsed_url.host)?;
    Ok(Some(TlsRequestContext {
        connector,
        tls_config,
        server_name,
    }))
}

const fn is_redirect_status(status: StatusCode) -> bool {
    matches!(status.as_u16(), 301 | 302 | 303 | 307 | 308)
}

fn same_origin(a: &ParsedHttpUrl, b: &ParsedHttpUrl) -> bool {
    a.is_tls == b.is_tls && a.port == b.port && a.host.eq_ignore_ascii_case(&b.host)
}

fn apply_redirect_method_and_body_rules(
    status: StatusCode,
    method: &mut Method,
    body: &mut Bytes,
    headers: &mut HeaderMap,
) {
    let rewrite_to_get = match status.as_u16() {
        303 => *method != Method::GET && *method != Method::HEAD,
        301 | 302 => *method == Method::POST,
        // 307 / 308 strictly preserve original method and body per RFC 9110.
        _ => false,
    };

    if rewrite_to_get {
        *method = Method::GET;
        *body = Bytes::new();
        headers.remove(header::CONTENT_LENGTH);
        headers.remove(header::CONTENT_TYPE);
        headers.remove(header::TRANSFER_ENCODING);
        headers.remove(header::CONTENT_ENCODING);
    }
}

fn resolve_redirect_location(base: &ParsedHttpUrl, raw_location: &str) -> Result<ParsedHttpUrl> {
    if raw_location
        .bytes()
        .any(|b| b < 0x20 || b == 0x7F || b == b'\r' || b == b'\n')
    {
        return Err(ForgeError::new(
            ERR_HTTP_INVALID_REDIRECT,
            "redirect Location header contains forbidden control characters",
        ));
    }
    let trimmed = raw_location.trim();
    if trimmed.is_empty() || contains_url_control_or_whitespace(trimmed) {
        return Err(ForgeError::new(
            ERR_HTTP_INVALID_REDIRECT,
            "redirect Location header is empty or contains forbidden control/whitespace characters",
        ));
    }

    // Strip RFC 3986 fragment (`#...`) from Location before issuing the next HTTP request.
    let without_fragment = trimmed.split('#').next().unwrap_or(trimmed);
    if without_fragment.is_empty() {
        return Err(ForgeError::new(
            ERR_HTTP_INVALID_REDIRECT,
            "redirect Location header resolves to an empty target",
        ));
    }

    let scheme = if base.is_tls { "https" } else { "http" };
    let candidate = if without_fragment.contains("://") {
        without_fragment.to_owned()
    } else if let Some(rest) = without_fragment.strip_prefix("//") {
        format!("{scheme}://{rest}")
    } else if without_fragment.starts_with('/') {
        format!("{scheme}://{}{without_fragment}", base.host_header)
    } else if without_fragment.starts_with('?') {
        format!(
            "{scheme}://{}{}{without_fragment}",
            base.host_header,
            base.path_and_query.path()
        )
    } else if has_explicit_scheme_prefix(without_fragment) {
        return Err(ForgeError::new(
            ERR_HTTP_INVALID_REDIRECT,
            format!("unsupported redirect Location scheme in '{without_fragment}'"),
        ));
    } else {
        let base_path = base.path_and_query.path();
        let dir = match base_path.rfind('/') {
            Some(idx) => &base_path[..=idx],
            None => "/",
        };
        let (rel_path, rel_query) = match without_fragment.split_once('?') {
            Some((p, q)) => (p, Some(q)),
            None => (without_fragment, None),
        };
        let merged = normalize_dot_segments(&format!("{dir}{rel_path}"));
        match rel_query {
            Some(q) => format!("{scheme}://{}{merged}?{q}", base.host_header),
            None => format!("{scheme}://{}{merged}", base.host_header),
        }
    };

    parse_http_url(&candidate).map_err(|err| {
        ForgeError::new(
            ERR_HTTP_INVALID_REDIRECT,
            format!(
                "invalid redirect Location target '{raw_location}': {}",
                err.message()
            ),
        )
        .with_source(err)
    })
}

fn has_explicit_scheme_prefix(input: &str) -> bool {
    input.split_once(':').is_some_and(|(prefix, _)| {
        !prefix.is_empty()
            && !prefix.contains('/')
            && prefix
                .bytes()
                .all(|b| b.is_ascii_alphabetic() || matches!(b, b'+' | b'-' | b'.'))
    })
}

fn normalize_dot_segments(path: &str) -> String {
    let mut stack: Vec<&str> = Vec::new();
    let trailing_slash = path.ends_with('/') || path.ends_with("/.") || path.ends_with("/..");

    for segment in path.split('/') {
        match segment {
            "" | "." => {}
            ".." => {
                let _ = stack.pop();
            }
            other => stack.push(other),
        }
    }

    if stack.is_empty() {
        return "/".to_owned();
    }

    let mut normalized = String::from("/");
    normalized.push_str(&stack.join("/"));
    if trailing_slash && !normalized.ends_with('/') {
        normalized.push('/');
    }
    normalized
}

struct TlsRequestContext {
    connector: Arc<dyn TlsConnector>,
    tls_config: TlsConfig,
    server_name: String,
}

enum SendAttemptError {
    StaleSocket(ForgeError),
    Fatal(ForgeError),
}

impl SendAttemptError {
    fn into_error(self) -> ForgeError {
        match self {
            Self::StaleSocket(err) | Self::Fatal(err) => err,
        }
    }
}

async fn execute_http1_request(
    parsed_url: ParsedHttpUrl,
    method: Method,
    headers: HeaderMap,
    body: Bytes,
    max_response_bytes: usize,
    tls_ctx: Option<TlsRequestContext>,
    pool: Option<&HttpConnectionPool>,
) -> Result<HttpClientResponse> {
    let target_label = parsed_url.display_target();
    let origin_key = OriginKey::new(
        if parsed_url.is_tls { "https" } else { "http" },
        &parsed_url.host,
        parsed_url.port,
    );

    if let Some(pool) = pool {
        if let Some(mut pooled) = pool.checkout(&origin_key) {
            match send_on_connection(
                &mut pooled,
                &target_label,
                &parsed_url.path_and_query,
                &method,
                &headers,
                &body,
                max_response_bytes,
            )
            .await
            {
                Ok((resp, keep_alive)) => {
                    if keep_alive {
                        pool.checkin(origin_key, pooled);
                    }
                    return Ok(resp);
                }
                Err(SendAttemptError::StaleSocket(_))
                    if matches!(method, Method::GET | Method::HEAD) =>
                {
                    drop(pooled);
                    pool.record_stale_retry();
                }
                Err(err) => return Err(err.into_error()),
            }
        }

        let mut fresh = dial_http1_connection(&parsed_url, &target_label, tls_ctx.as_ref()).await?;
        let (resp, keep_alive) = send_on_connection(
            &mut fresh,
            &target_label,
            &parsed_url.path_and_query,
            &method,
            &headers,
            &body,
            max_response_bytes,
        )
        .await
        .map_err(SendAttemptError::into_error)?;
        if keep_alive {
            pool.checkin(origin_key, fresh);
        }
        return Ok(resp);
    }

    let mut conn = dial_http1_connection(&parsed_url, &target_label, tls_ctx.as_ref()).await?;
    let (resp, _) = send_on_connection(
        &mut conn,
        &target_label,
        &parsed_url.path_and_query,
        &method,
        &headers,
        &body,
        max_response_bytes,
    )
    .await
    .map_err(SendAttemptError::into_error)?;
    Ok(resp)
}

async fn dial_http1_connection(
    parsed_url: &ParsedHttpUrl,
    target_label: &str,
    tls_ctx: Option<&TlsRequestContext>,
) -> Result<PooledHttp1Connection> {
    let stream = TcpStream::connect((parsed_url.host.as_str(), parsed_url.port))
        .await
        .map_err(|err| {
            ForgeError::new(
                ERR_HTTP_CLIENT,
                format!("failed to connect HTTP client to {target_label}"),
            )
            .with_context(target_label.to_owned())
            .with_source(err)
        })?;

    if let Some(tls) = tls_ctx {
        let tls_stream = tls
            .connector
            .connect(stream, &tls.server_name, &tls.tls_config)
            .await?;
        let session_info = tls_stream.session_info().clone();
        verify_tls_session(&session_info, &tls.tls_config, &tls.server_name)?;
        handshake_http1_io(tls_stream, Some(session_info), target_label).await
    } else {
        handshake_http1_io(stream, None, target_label).await
    }
}

async fn handshake_http1_io<I>(
    stream: I,
    tls_session: Option<TlsSessionInfo>,
    target_label: &str,
) -> Result<PooledHttp1Connection>
where
    I: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let io = TokioIo::new(stream);
    let (sender, conn) = hyper::client::conn::http1::handshake(io)
        .await
        .map_err(|err| {
            ForgeError::new(ERR_HTTP_CLIENT, "HTTP/1.1 client handshake failed")
                .with_context(target_label.to_owned())
                .with_source(err)
        })?;

    let conn_task = tokio::spawn(async move {
        if let Err(err) = conn.await {
            tracing::debug!(error = %err, "HTTP/1.1 client connection closed with error");
        }
    });

    Ok(PooledHttp1Connection::new(sender, conn_task, tls_session))
}

async fn send_on_connection(
    conn: &mut PooledHttp1Connection,
    target_label: &str,
    path_and_query: &Uri,
    method: &Method,
    headers: &HeaderMap,
    body: &Bytes,
    max_response_bytes: usize,
) -> core::result::Result<(HttpClientResponse, bool), SendAttemptError> {
    if let Err(err) = conn.sender.ready().await {
        let forge_err = ForgeError::new(
            ERR_HTTP_CLIENT,
            format!("HTTP client connection to {target_label} closed before request"),
        )
        .with_context(target_label.to_owned())
        .with_source(err);
        return Err(SendAttemptError::StaleSocket(forge_err));
    }

    let is_head = *method == Method::HEAD;
    let mut builder = hyper::Request::builder()
        .method(method.clone())
        .uri(path_and_query.clone());
    if let Some(req_headers) = builder.headers_mut() {
        *req_headers = headers.clone();
    }

    let hyper_req = builder.body(Full::new(Bytes::clone(body))).map_err(|err| {
        SendAttemptError::Fatal(
            ForgeError::new(ERR_HTTP_CLIENT, "failed to construct HTTP client request")
                .with_source(err),
        )
    })?;

    let hyper_resp = conn.sender.send_request(hyper_req).await.map_err(|err| {
        let has_io_source = std::error::Error::source(&err)
            .is_some_and(<dyn std::error::Error + 'static>::is::<std::io::Error>);
        let is_stale =
            err.is_closed() || err.is_incomplete_message() || err.is_canceled() || has_io_source;
        let forge_err = ForgeError::new(
            ERR_HTTP_CLIENT,
            format!("failed to send HTTP client request to {target_label}"),
        )
        .with_context(target_label.to_owned())
        .with_source(err);
        if is_stale {
            SendAttemptError::StaleSocket(forge_err)
        } else {
            SendAttemptError::Fatal(forge_err)
        }
    })?;

    let (parts, incoming) = hyper_resp.into_parts();
    let body_bytes = read_bounded_body(
        incoming,
        &parts.headers,
        is_head,
        target_label,
        max_response_bytes,
    )
    .await
    .map_err(SendAttemptError::Fatal)?;

    let keep_alive =
        is_keep_alive_eligible(parts.version, headers, &parts.headers, method, parts.status)
            && !conn.is_closed();

    Ok((
        HttpClientResponse {
            status: parts.status,
            headers: parts.headers,
            body: body_bytes,
            tls_session: conn.tls_session.clone(),
        },
        keep_alive,
    ))
}

async fn read_bounded_body(
    mut incoming: hyper::body::Incoming,
    resp_headers: &HeaderMap,
    is_head: bool,
    target_label: &str,
    max_response_bytes: usize,
) -> Result<Bytes> {
    if !is_head
        && let Some(content_len) = resp_headers
            .get(header::CONTENT_LENGTH)
            .and_then(|val| val.to_str().ok())
            .and_then(|s| s.trim().parse::<usize>().ok())
        && content_len > max_response_bytes
    {
        return Err(ForgeError::new(
            ERR_HTTP_CLIENT_RESPONSE_TOO_LARGE,
            format!(
                "HTTP response Content-Length ({content_len} bytes) exceeds max_response_bytes limit of {max_response_bytes} bytes"
            ),
        )
        .with_context(format!("limit={max_response_bytes}")));
    }

    let mut body_buf = Vec::new();
    while let Some(frame_result) = incoming.frame().await {
        let frame = frame_result.map_err(|err| {
            ForgeError::new(
                ERR_HTTP_BODY_PARSE,
                "failed to stream HTTP client response body",
            )
            .with_context(target_label.to_owned())
            .with_source(err)
        })?;
        if let Ok(data) = frame.into_data() {
            let new_len = body_buf.len().saturating_add(data.len());
            if new_len > max_response_bytes {
                return Err(ForgeError::new(
                    ERR_HTTP_CLIENT_RESPONSE_TOO_LARGE,
                    format!(
                        "HTTP response body exceeded max_response_bytes limit of {max_response_bytes} bytes"
                    ),
                )
                .with_context(format!("limit={max_response_bytes}")));
            }
            body_buf.extend_from_slice(&data);
        }
    }
    Ok(Bytes::from(body_buf))
}

#[derive(Debug, Clone)]
struct ParsedHttpUrl {
    is_tls: bool,
    host: String,
    port: u16,
    is_ipv6: bool,
    host_header: String,
    path_and_query: Uri,
    has_query: bool,
}

impl ParsedHttpUrl {
    fn display_target(&self) -> String {
        if self.is_ipv6 {
            format!("[{}]:{}", self.host, self.port)
        } else {
            format!("{}:{}", self.host, self.port)
        }
    }

    fn normalized_url(&self) -> String {
        let scheme = if self.is_tls { "https" } else { "http" };
        let default_port = if self.is_tls { 443_u16 } else { 80_u16 };
        let host_lower = self.host.to_ascii_lowercase();
        let authority = if self.is_ipv6 {
            if self.port == default_port {
                format!("[{host_lower}]")
            } else {
                format!("[{host_lower}]:{}", self.port)
            }
        } else if self.port == default_port {
            host_lower
        } else {
            format!("{host_lower}:{}", self.port)
        };
        format!("{scheme}://{authority}{}", self.path_and_query)
    }
}

fn contains_url_control_or_whitespace(input: &str) -> bool {
    input
        .bytes()
        .any(|b| b <= 0x20 || b == 0x7F || b == b'\r' || b == b'\n')
}

fn parse_http_url(raw: &str) -> Result<ParsedHttpUrl> {
    if raw.is_empty() {
        return Err(ForgeError::new(
            ERR_HTTP_CLIENT_INVALID_URL,
            "URL must not be empty",
        ));
    }

    if contains_url_control_or_whitespace(raw) {
        return Err(ForgeError::new(
            ERR_HTTP_CLIENT_INVALID_URL,
            "URL contains forbidden control characters or whitespace",
        ));
    }

    if raw.contains('#') {
        return Err(ForgeError::new(
            ERR_HTTP_CLIENT_INVALID_URL,
            "URL fragments ('#') are not permitted in HTTP client requests",
        )
        .with_context(raw));
    }

    let Some((scheme, rest)) = raw.split_once("://") else {
        return Err(ForgeError::new(
            ERR_HTTP_CLIENT_INVALID_URL,
            format!("invalid URL '{raw}': missing 'http://' or 'https://' scheme"),
        )
        .with_context(raw));
    };

    let (is_tls, default_port) = if scheme.eq_ignore_ascii_case("http") {
        (false, 80_u16)
    } else if scheme.eq_ignore_ascii_case("https") {
        (true, 443_u16)
    } else {
        return Err(ForgeError::new(
            ERR_HTTP_CLIENT_INVALID_URL,
            format!(
                "unsupported URL scheme '{scheme}'; only 'http://' and 'https://' are supported"
            ),
        )
        .with_context(scheme));
    };

    let authority_end = rest.find(['/', '?']).unwrap_or(rest.len());
    let authority = &rest[..authority_end];
    let remainder = &rest[authority_end..];

    if authority.is_empty() {
        return Err(ForgeError::new(
            ERR_HTTP_CLIENT_INVALID_URL,
            format!("invalid URL '{raw}': missing host"),
        )
        .with_context(raw));
    }

    if authority.contains('@') {
        return Err(ForgeError::new(
            ERR_HTTP_CLIENT_INVALID_URL,
            format!("invalid URL '{raw}': userinfo ('@') is not allowed in authority"),
        )
        .with_context(raw));
    }

    let (host, port, is_ipv6) = parse_authority(authority, default_port, raw)?;

    let (path_and_query_str, has_query) = if remainder.is_empty() {
        ("/".to_owned(), false)
    } else if remainder.starts_with('?') {
        (format!("/{remainder}"), true)
    } else {
        (remainder.to_owned(), remainder.contains('?'))
    };

    let path_and_query: Uri = path_and_query_str.parse().map_err(|err| {
        ForgeError::new(
            ERR_HTTP_CLIENT_INVALID_URL,
            format!("invalid HTTP request target '{path_and_query_str}'"),
        )
        .with_context(raw)
        .with_source(err)
    })?;

    let host_header = if is_ipv6 {
        if port == default_port {
            format!("[{host}]")
        } else {
            format!("[{host}]:{port}")
        }
    } else if port == default_port {
        host.clone()
    } else {
        format!("{host}:{port}")
    };

    Ok(ParsedHttpUrl {
        is_tls,
        host,
        port,
        is_ipv6,
        host_header,
        path_and_query,
        has_query,
    })
}

fn parse_authority(
    authority: &str,
    default_port: u16,
    raw_url: &str,
) -> Result<(String, u16, bool)> {
    if let Some(after_open) = authority.strip_prefix('[') {
        let Some((ipv6_host, after_close)) = after_open.split_once(']') else {
            return Err(ForgeError::new(
                ERR_HTTP_CLIENT_INVALID_URL,
                format!("invalid URL '{raw_url}': unclosed IPv6 host bracket"),
            )
            .with_context(raw_url));
        };

        if ipv6_host.is_empty()
            || !ipv6_host
                .bytes()
                .all(|b| b.is_ascii_hexdigit() || b == b':' || b == b'.')
        {
            return Err(ForgeError::new(
                ERR_HTTP_CLIENT_INVALID_URL,
                format!("invalid URL '{raw_url}': invalid IPv6 host '{ipv6_host}'"),
            )
            .with_context(raw_url));
        }

        let port = if after_close.is_empty() {
            default_port
        } else if let Some(port_str) = after_close.strip_prefix(':') {
            parse_port(port_str, raw_url)?
        } else {
            return Err(ForgeError::new(
                ERR_HTTP_CLIENT_INVALID_URL,
                format!("invalid URL '{raw_url}': unexpected characters after IPv6 host"),
            )
            .with_context(raw_url));
        };

        return Ok((ipv6_host.to_owned(), port, true));
    }

    let (host, port) = match authority.split_once(':') {
        Some((h, port_str)) => (h, parse_port(port_str, raw_url)?),
        None => (authority, default_port),
    };

    if host.is_empty()
        || host.starts_with('.')
        || host.ends_with('.')
        || host.contains("..")
        || !host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
    {
        return Err(ForgeError::new(
            ERR_HTTP_CLIENT_INVALID_URL,
            format!("invalid URL '{raw_url}': invalid host '{host}'"),
        )
        .with_context(raw_url));
    }

    Ok((host.to_owned(), port, false))
}

fn parse_port(port_str: &str, raw_url: &str) -> Result<u16> {
    if port_str.is_empty() || !port_str.bytes().all(|b| b.is_ascii_digit()) {
        return Err(ForgeError::new(
            ERR_HTTP_CLIENT_INVALID_URL,
            format!("invalid URL '{raw_url}': invalid port '{port_str}'"),
        )
        .with_context(raw_url));
    }

    let port = port_str.parse::<u16>().map_err(|err| {
        ForgeError::new(
            ERR_HTTP_CLIENT_INVALID_URL,
            format!("invalid URL '{raw_url}': port '{port_str}' out of range (1..=65535)"),
        )
        .with_context(raw_url)
        .with_source(err)
    })?;

    if port == 0 {
        return Err(ForgeError::new(
            ERR_HTTP_CLIENT_INVALID_URL,
            format!("invalid URL '{raw_url}': port 0 is not a valid client target"),
        )
        .with_context(raw_url));
    }

    Ok(port)
}

pub(crate) fn parse_validated_header(name: &str, value: &str) -> Result<(HeaderName, HeaderValue)> {
    if name.is_empty()
        || name
            .bytes()
            .any(|b| b <= 0x20 || b == 0x7F || b == b'\r' || b == b'\n')
    {
        return Err(ForgeError::new(
            ERR_HTTP_INVALID_HEADER,
            "HTTP header name is empty or contains forbidden control/whitespace characters",
        ));
    }

    if value
        .bytes()
        .any(|b| (b < 0x20 && b != b'\t') || b == 0x7F || b == b'\r' || b == b'\n')
    {
        return Err(ForgeError::new(
            ERR_HTTP_INVALID_HEADER,
            format!("HTTP header value for '{name}' contains forbidden control/CRLF characters"),
        )
        .with_context(name));
    }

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

    Ok((header_name, header_value))
}

#[cfg(test)]
mod tests {
    use forge_hosting::ShutdownToken;
    use serde::Deserialize;
    use tower::service_fn;

    use crate::server::HttpServer;

    use super::*;

    #[derive(Debug, Serialize, Deserialize, PartialEq, Eq)]
    struct EchoPayload {
        method: String,
        path: String,
        body: String,
        auth: Option<String>,
        custom: Option<String>,
    }

    #[test]
    fn url_validation_accepts_valid_http_and_rejects_malformed_or_non_http() -> Result<()> {
        let parsed = parse_http_url("http://127.0.0.1:8080/api/items?limit=10")?;
        assert!(!parsed.is_tls);
        assert_eq!(parsed.host, "127.0.0.1");
        assert_eq!(parsed.port, 8080);
        assert_eq!(parsed.host_header, "127.0.0.1:8080");
        assert_eq!(parsed.path_and_query.to_string(), "/api/items?limit=10");

        let default_port = parse_http_url("http://localhost")?;
        assert!(!default_port.is_tls);
        assert_eq!(default_port.port, 80);
        assert_eq!(default_port.host_header, "localhost");
        assert_eq!(default_port.path_and_query.to_string(), "/");

        let https_default = parse_http_url("https://api.forge.local/v1/items")?;
        assert!(https_default.is_tls);
        assert_eq!(https_default.host, "api.forge.local");
        assert_eq!(https_default.port, 443);
        assert_eq!(https_default.host_header, "api.forge.local");
        assert_eq!(https_default.path_and_query.to_string(), "/v1/items");

        let https_custom = parse_http_url("https://[::1]:8443/secure")?;
        assert!(https_custom.is_tls);
        assert_eq!(https_custom.host, "::1");
        assert_eq!(https_custom.port, 8443);
        assert_eq!(https_custom.host_header, "[::1]:8443");

        let ipv6 = parse_http_url("http://[::1]:9090/health")?;
        assert!(!ipv6.is_tls);
        assert_eq!(ipv6.host, "::1");
        assert_eq!(ipv6.port, 9090);
        assert_eq!(ipv6.host_header, "[::1]:9090");

        let rejected_urls = [
            "",
            "ftp://127.0.0.1/file",
            "file:///etc/passwd",
            "ws://127.0.0.1:8080/ws",
            "wss://127.0.0.1:8443/ws",
            "http:///missing-host",
            "https:///missing-host",
            "http://:8080/missing-host",
            "http://127.0.0.1:/empty-port",
            "http://127.0.0.1:0/zero-port",
            "http://127.0.0.1:70000/overflow-port",
            "http://127.0.0.1:abc/non-numeric-port",
            "http://user:pass@127.0.0.1:8080/userinfo",
            "http://127.0.0.1:8080/path\r\nX-Injected: yes",
            "http://127.0.0.1:8080/path with space",
            "http://127.0.0.1:8080/path#fragment",
            "http://[::1/unclosed",
        ];

        for bad in rejected_urls {
            let err = parse_http_url(bad).err();
            assert!(err.is_some(), "expected URL '{bad}' to be rejected");
            if let Some(err) = err {
                assert_eq!(err.code(), ERR_HTTP_CLIENT_INVALID_URL, "bad url: {bad}");
            }
        }
        Ok(())
    }

    #[test]
    fn config_rejects_zero_timeout_invalid_base_url_and_crlf_default_headers() {
        let zero_timeout = ForgeHttpClient::new(HttpClientConfig::new().with_timeout_ms(0));
        assert!(matches!(
            zero_timeout,
            Err(ref e) if e.code() == ERR_HTTP_CLIENT_INVALID_CONFIG
        ));

        let crlf_header = ForgeHttpClient::new(
            HttpClientConfig::new().with_default_header("x-test", "ok\r\nX-Evil: 1"),
        );
        assert!(matches!(
            crlf_header,
            Err(ref e) if e.code() == ERR_HTTP_INVALID_HEADER
        ));

        let bad_base = ForgeHttpClient::with_base_url("ftp://127.0.0.1:8080");
        assert!(matches!(
            bad_base,
            Err(ref e) if e.code() == ERR_HTTP_CLIENT_INVALID_URL
        ));
    }

    #[tokio::test]
    async fn https_request_without_tls_connector_fails_closed() -> Result<()> {
        let client = ForgeHttpClient::with_defaults();
        let err = client.get("https://127.0.0.1:443/secure").send().await;
        assert!(matches!(
            err,
            Err(ref e) if e.code() == ERR_HTTP_TLS_NOT_CONFIGURED
        ));

        let base_client = ForgeHttpClient::with_base_url("https://127.0.0.1:8443")?;
        let base_err = base_client.get("/status").send().await;
        assert!(matches!(
            base_err,
            Err(ref e) if e.code() == ERR_HTTP_TLS_NOT_CONFIGURED
        ));
        Ok(())
    }

    #[tokio::test]
    async fn client_executes_methods_base_url_headers_size_cap_and_timeout_over_loopback()
    -> Result<()> {
        let shutdown = ShutdownToken::new();
        let server_shutdown = shutdown.clone();
        let svc = service_fn(move |req: HttpRequest| {
            let token = server_shutdown.clone();
            async move {
                match req.path() {
                    "/slow" => {
                        tokio::select! {
                            () = tokio::time::sleep(Duration::from_secs(5)) => {}
                            () = token.cancelled() => {}
                        }
                        Ok::<HttpResponse, ForgeError>(HttpResponse::text(StatusCode::OK, "late"))
                    }
                    "/large" => {
                        let big = "A".repeat(4096);
                        Ok(HttpResponse::text(StatusCode::OK, big))
                    }
                    _ => {
                        let payload = EchoPayload {
                            method: req.method().as_str().to_owned(),
                            path: req.uri().to_string(),
                            body: req.body_text().unwrap_or_default().to_owned(),
                            auth: req.header("authorization").map(ToOwned::to_owned),
                            custom: req.header("x-default").map(ToOwned::to_owned),
                        };
                        if *req.method() == Method::HEAD {
                            Ok(HttpResponse::new(StatusCode::NO_CONTENT)
                                .try_with_header("x-head-ok", "true")?)
                        } else {
                            HttpResponse::json(StatusCode::OK, &payload)
                        }
                    }
                }
            }
        });

        let server = HttpServer::bind(SocketAddr::from(([127, 0, 0, 1], 0))).await?;
        let addr = server.local_addr();
        let handle = server.spawn(svc, shutdown);

        let client = ForgeHttpClient::new(
            HttpClientConfig::new()
                .with_base_url(format!("http://{addr}"))
                .with_default_header("x-default", "from-config")
                .with_max_response_bytes(1024),
        )?;

        // GET with relative path resolved via base_url
        let get_resp = client
            .get("/echo?k=1")
            .bearer_auth("secret-tok")
            .send()
            .await?;
        assert_eq!(get_resp.status(), 200);
        assert!(get_resp.is_success());
        let echoed: EchoPayload = get_resp.json()?;
        assert_eq!(echoed.method, "GET");
        assert_eq!(echoed.path, "/echo?k=1");
        assert_eq!(echoed.auth.as_deref(), Some("Bearer secret-tok"));
        assert_eq!(echoed.custom.as_deref(), Some("from-config"));

        // POST JSON, PUT raw body, DELETE, HEAD
        let post_resp = client
            .post("/submit")
            .json_body(&serde_json::json!({ "ok": true }))
            .send()
            .await?;
        assert_eq!(post_resp.json::<EchoPayload>()?.method, "POST");

        let put_resp = client.put("/item/1").body("updated").send().await?;
        let put_echo: EchoPayload = put_resp.json()?;
        assert_eq!(put_echo.method, "PUT");
        assert_eq!(put_echo.body, "updated");

        let del_resp = client.delete("/item/1").send().await?;
        assert_eq!(del_resp.json::<EchoPayload>()?.method, "DELETE");

        let head_resp = client.head("/ping").send().await?;
        assert_eq!(head_resp.status(), 204);
        assert_eq!(head_resp.header("x-head-ok"), Some("true"));
        assert_eq!(head_resp.body_bytes(), b"");

        // Header CRLF injection rejected before network I/O
        let crlf_err = client
            .get("/echo")
            .header("x-bad", "val\r\nEvil: 1")
            .send()
            .await;
        assert!(matches!(
            crlf_err,
            Err(ref e) if e.code() == ERR_HTTP_INVALID_HEADER
        ));

        // Oversized response rejected cleanly by max_response_bytes (1024 < 4096)
        let large_err = client.get("/large").send().await;
        assert!(matches!(
            large_err,
            Err(ref e) if e.code() == ERR_HTTP_CLIENT_RESPONSE_TOO_LARGE
        ));

        // Stalled handler rejected cleanly by per-request timeout
        let slow_err = client
            .get("/slow")
            .timeout(Duration::from_millis(60))
            .send()
            .await;
        assert!(matches!(
            slow_err,
            Err(ref e) if e.code() == ERR_HTTP_CLIENT_TIMEOUT
        ));

        handle.shutdown().await?;
        Ok(())
    }

    #[tokio::test]
    async fn client_enforces_max_response_bytes_on_chunked_stream_without_content_length()
    -> Result<()> {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0)))
            .await
            .map_err(|err| ForgeError::new(ERR_HTTP_CLIENT, "bind failed").with_source(err))?;
        let addr = listener.local_addr().map_err(|err| {
            ForgeError::new(ERR_HTTP_CLIENT, "local_addr failed").with_source(err)
        })?;

        let server_task = tokio::spawn(async move {
            if let Ok((mut socket, _)) = listener.accept().await {
                let mut req_buf = [0_u8; 512];
                let _ = socket.read(&mut req_buf).await;
                let chunk = "B".repeat(256);
                let header = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n";
                let _ = socket.write_all(header.as_bytes()).await;
                for _ in 0..4 {
                    let frame = format!("{:x}\r\n{chunk}\r\n", chunk.len());
                    if socket.write_all(frame.as_bytes()).await.is_err() {
                        break;
                    }
                }
                let _ = socket.write_all(b"0\r\n\r\n").await;
                let _ = socket.shutdown().await;
            }
        });

        // 4 * 256 = 1024 bytes streamed across chunks; cap at 500 bytes must reject mid-stream.
        let client = ForgeHttpClient::new(HttpClientConfig::new().with_max_response_bytes(500))?;
        let err = client.get(format!("http://{addr}/stream")).send().await;
        assert!(matches!(
            err,
            Err(ref e) if e.code() == ERR_HTTP_CLIENT_RESPONSE_TOO_LARGE
        ));

        let _ = server_task.await;
        Ok(())
    }

    #[tokio::test]
    async fn keep_alive_pool_reuses_connections_respects_connection_close_and_evicts_ttl()
    -> Result<()> {
        let shutdown = ShutdownToken::new();
        let svc = service_fn(|req: HttpRequest| async move {
            if req.path() == "/close" {
                HttpResponse::text(StatusCode::OK, "closing").try_with_header("connection", "close")
            } else {
                Ok::<HttpResponse, ForgeError>(HttpResponse::text(StatusCode::OK, "keep-alive-ok"))
            }
        });

        let server = HttpServer::bind(SocketAddr::from(([127, 0, 0, 1], 0))).await?;
        let addr = server.local_addr();
        let handle = server.spawn(svc, shutdown);

        let pool_cfg = HttpPoolConfig::new()
            .with_max_idle_per_origin(4)
            .with_max_total_idle(8)
            .with_idle_ttl_ms(60);

        let client = ForgeHttpClient::new(
            HttpClientConfig::new()
                .with_base_url(format!("http://{addr}"))
                .with_pool_config(pool_cfg),
        )?;

        // 4 sequential requests -> 1 miss + 3 hits reusing the same persistent TcpStream!
        for _ in 0..4 {
            let resp = client.get("/ok").send().await?;
            assert_eq!(resp.status(), 200);
            assert_eq!(resp.text()?, "keep-alive-ok");
        }
        let stats = client.pool_stats();
        assert_eq!(stats.misses, 1);
        assert_eq!(stats.hits, 3);
        assert_eq!(stats.active_idle, 1);

        // Response with Connection: close is NOT returned to the pool (active_idle drops to 0).
        let close_resp = client.get("/close").send().await?;
        assert_eq!(close_resp.status(), 200);
        let after_close = client.pool_stats();
        assert_eq!(after_close.hits, 4);
        assert_eq!(after_close.active_idle, 0);

        // Refill one idle socket, then wait past idle_ttl_ms so TTL eviction triggers cleanly.
        let _ = client.get("/ok").send().await?;
        assert_eq!(client.pool_stats().active_idle, 1);
        tokio::time::sleep(Duration::from_millis(85)).await;
        let _ = client.get("/ok").send().await?;
        let after_ttl = client.pool_stats();
        assert!(after_ttl.evictions >= 1);
        assert_eq!(after_ttl.misses, 3);

        handle.shutdown().await?;
        Ok(())
    }

    #[tokio::test]
    async fn keep_alive_pool_retries_once_on_stale_socket_eof_for_idempotent_get_only() -> Result<()>
    {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0)))
            .await
            .map_err(|err| ForgeError::new(ERR_HTTP_CLIENT, "bind failed").with_source(err))?;
        let addr = listener.local_addr().map_err(|err| {
            ForgeError::new(ERR_HTTP_CLIENT, "local_addr failed").with_source(err)
        })?;

        // Connection 1: serves 1st GET with keep-alive, then silently drops socket on 2nd request!
        // Connection 2: serves retried 2nd GET with keep-alive, then silently drops socket on POST!
        let server_task = tokio::spawn(async move {
            for conn_idx in 0..2_u8 {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let mut buf = [0_u8; 1024];
                if sock.read(&mut buf).await.unwrap_or(0) == 0 {
                    continue;
                }
                let body = if conn_idx == 0 { "first" } else { "retried" };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;

                // Wait for the reused request bytes, then abruptly close to force stale-socket EOF!
                let _ = sock.read(&mut buf).await;
                drop(sock);
            }
        });

        let client = ForgeHttpClient::new(
            HttpClientConfig::new()
                .with_base_url(format!("http://{addr}"))
                .with_keep_alive_pool(),
        )?;

        // Request 1: miss, populates pool with connection 1.
        let r1 = client.get("/one").send().await?;
        assert_eq!(r1.text()?, "first");
        assert_eq!(client.pool_stats().active_idle, 1);

        // Request 2 (idempotent GET): checks out stale connection 1 -> EOF -> retries ONCE on connection 2!
        let r2 = client.get("/two").send().await?;
        assert_eq!(r2.text()?, "retried");
        let mid_stats = client.pool_stats();
        assert_eq!(mid_stats.hits, 1);
        assert_eq!(mid_stats.stale_retries, 1);
        assert_eq!(mid_stats.active_idle, 1);

        // Request 3 (non-idempotent POST): checks out stale connection 2 -> EOF -> MUST NOT retry!
        let post_res = client.post("/mutate").body("payload").send().await;
        assert!(post_res.is_err());
        assert_eq!(client.pool_stats().stale_retries, 1);

        let _ = server_task.await;
        Ok(())
    }
}
