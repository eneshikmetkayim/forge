//! Path-traversal-hardened static file serving with automatic MIME detection,
//! directory index resolution, `HEAD` support, and RFC 9110 `ETag` /
//! `If-None-Match` (`304 Not Modified`) caching for `forge-web`.

use core::task::{Context, Poll};
use std::io::ErrorKind;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;

use forge_foundation::{ForgeError, Result};
use forge_http::{
    BoxHttpFuture, Bytes, ERR_HTTP_METHOD_NOT_ALLOWED, ERR_HTTP_NOT_FOUND, HeaderValue,
    HttpRequest, HttpResponse, Method, RangeError, StatusCode, format_content_range, header,
    parse_byte_range_header, resolve_single_range,
};
use tower::{Layer, Service};

use crate::etag::{ETag, etag_matches_if_none_match, with_etag_response};
use crate::{ERR_WEB_PATH_TRAVERSAL, ERR_WEB_STATIC_IO};

/// Configuration for path-traversal-hardened static file serving.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StaticFilesConfig {
    /// Root directory on disk from which static files are served.
    pub root_dir: PathBuf,
    /// Optional index filename resolved when a directory is requested (for
    /// example `Some("index.html".to_owned())`). Set to `None` to disable
    /// directory index resolution.
    pub index_file: Option<String>,
    /// Optional `Cache-Control` header value attached to served files.
    pub cache_control: Option<String>,
    /// When `true`, computes a strong RFC 9110 `ETag` header and returns
    /// `304 Not Modified` on matching `If-None-Match` requests.
    pub enable_etag: bool,
}

impl StaticFilesConfig {
    /// Creates a [`StaticFilesConfig`] rooted at `root_dir` with
    /// `index_file = Some("index.html")`, no explicit `Cache-Control`, and
    /// `enable_etag = true`.
    pub fn new(root_dir: impl Into<PathBuf>) -> Self {
        Self {
            root_dir: root_dir.into(),
            index_file: Some(String::from("index.html")),
            cache_control: None,
            enable_etag: true,
        }
    }

    /// Sets or clears the directory index filename (for example `"index.html"`).
    #[must_use]
    pub fn with_index_file(mut self, index_file: Option<impl Into<String>>) -> Self {
        self.index_file = index_file.map(Into::into);
        self
    }

    /// Sets the `Cache-Control` response header value (for example
    /// `"public, max-age=3600"`).
    #[must_use]
    pub fn with_cache_control(mut self, cache_control: impl Into<String>) -> Self {
        self.cache_control = Some(cache_control.into());
        self
    }

    /// Enables or disables automatic RFC 9110 `ETag` and `304 Not Modified`
    /// conditional handling.
    #[must_use]
    pub const fn with_etag(mut self, enable_etag: bool) -> Self {
        self.enable_etag = enable_etag;
        self
    }
}

/// Detects the HTTP MIME `Content-Type` header value for a file path based on
/// its case-insensitive file extension.
pub fn detect_mime_type(path: &Path) -> &'static str {
    let Some(ext) = path.extension().and_then(|e| e.to_str()) else {
        return "application/octet-stream";
    };

    if ext.eq_ignore_ascii_case("html") || ext.eq_ignore_ascii_case("htm") {
        "text/html; charset=utf-8"
    } else if ext.eq_ignore_ascii_case("css") {
        "text/css; charset=utf-8"
    } else if ext.eq_ignore_ascii_case("js") || ext.eq_ignore_ascii_case("mjs") {
        "text/javascript; charset=utf-8"
    } else if ext.eq_ignore_ascii_case("json") {
        "application/json"
    } else if ext.eq_ignore_ascii_case("svg") {
        "image/svg+xml"
    } else if ext.eq_ignore_ascii_case("png") {
        "image/png"
    } else if ext.eq_ignore_ascii_case("jpg") || ext.eq_ignore_ascii_case("jpeg") {
        "image/jpeg"
    } else if ext.eq_ignore_ascii_case("webp") {
        "image/webp"
    } else if ext.eq_ignore_ascii_case("ico") {
        "image/x-icon"
    } else if ext.eq_ignore_ascii_case("wasm") {
        "application/wasm"
    } else if ext.eq_ignore_ascii_case("txt") {
        "text/plain; charset=utf-8"
    } else if ext.eq_ignore_ascii_case("xml") {
        "application/xml; charset=utf-8"
    } else {
        "application/octet-stream"
    }
}

/// Safely resolves a URL `request_path` against `root_dir`, strictly blocking
/// path traversal, symlink escapes, percent-encoded traversal, NUL bytes,
/// backslashes, Windows drive prefixes, and UNC paths.
///
/// Enforces:
/// 1. Raw-path rejection of `\0`, `\`, UNC prefixes (`//`, `\\`), and Windows
///    drive/ADS colons (`:`).
/// 2. Strict per-segment percent decoding rejecting malformed `%` escapes,
///    `.`, `..`, `/`, `\`, `\0`, and `:` after decoding.
/// 3. Canonicalization of both `root_dir` and target path with strict
///    `canonical_target.starts_with(&canonical_root)` containment verification.
/// 4. Optional directory index resolution when `index_file` is `Some(...)`.
///
/// # Errors
///
/// - [`ERR_WEB_PATH_TRAVERSAL`] (`403 Forbidden`) if any traversal, escape,
///   backslash, NUL byte, drive prefix, UNC path, or symlink containment
///   violation is detected.
/// - [`ERR_HTTP_NOT_FOUND`] (`404 Not Found`) if the target file or root
///   directory does not exist or resolves to a directory without an index file.
/// - [`ERR_WEB_STATIC_IO`] if canonicalization fails for an unexpected I/O reason.
pub fn resolve_safe_static_path(
    root_dir: &Path,
    request_path: &str,
    index_file: Option<&str>,
) -> Result<PathBuf> {
    if request_path.contains('\0')
        || request_path.contains('\\')
        || request_path.contains(':')
        || request_path.starts_with("//")
    {
        return Err(traversal_error(
            request_path,
            "request path contains forbidden NUL, backslash, drive prefix, or UNC marker",
        ));
    }

    let trimmed = request_path.strip_prefix('/').unwrap_or(request_path);
    let mut segments = Vec::new();
    for raw_seg in trimmed.split('/') {
        if raw_seg.is_empty() {
            continue;
        }
        let decoded = strict_percent_decode(raw_seg, request_path)?;
        validate_single_path_segment(&decoded, request_path)?;
        segments.push(decoded);
    }

    if let Some(idx_name) = index_file {
        validate_single_path_segment(idx_name, idx_name)?;
    }

    let canonical_root = std::fs::canonicalize(root_dir).map_err(|err| {
        if err.kind() == ErrorKind::NotFound {
            ForgeError::new(ERR_HTTP_NOT_FOUND, "static file root directory not found")
                .with_source(err)
        } else {
            ForgeError::new(
                ERR_WEB_STATIC_IO,
                "failed to canonicalize static file root directory",
            )
            .with_source(err)
        }
    })?;

    if !canonical_root.is_dir() {
        return Err(ForgeError::new(
            ERR_HTTP_NOT_FOUND,
            "configured static root path is not a directory",
        ));
    }

    let mut candidate = canonical_root.clone();
    for seg in &segments {
        candidate.push(seg);
    }

    // Resolve directory requests to `index_file` (never serve directory listings)
    if candidate.is_dir() {
        if let Some(idx_name) = index_file {
            candidate.push(idx_name);
        } else {
            return Err(ForgeError::new(
                ERR_HTTP_NOT_FOUND,
                format!("static file not found for directory '{request_path}'"),
            )
            .with_context(request_path));
        }
    }

    let canonical_target = std::fs::canonicalize(&candidate).map_err(|err| {
        if err.kind() == ErrorKind::NotFound {
            ForgeError::new(
                ERR_HTTP_NOT_FOUND,
                format!("static file '{request_path}' not found"),
            )
            .with_context(request_path)
        } else {
            ForgeError::new(
                ERR_WEB_STATIC_IO,
                format!("failed to resolve static file '{request_path}'"),
            )
            .with_context(request_path)
            .with_source(err)
        }
    })?;

    if !canonical_target.starts_with(&canonical_root) {
        return Err(traversal_error(
            request_path,
            "resolved canonical path escapes configured static root directory",
        ));
    }

    if !canonical_target.is_file() {
        return Err(ForgeError::new(
            ERR_HTTP_NOT_FOUND,
            format!("static path '{request_path}' is not a regular file"),
        )
        .with_context(request_path));
    }

    Ok(canonical_target)
}

/// Serves a single static file request according to `config` and an optional
/// URL `mount_prefix` (for example `Some("/static")` or `Some("/")`).
///
/// Handles:
/// - `GET` and `HEAD` methods (`405 Method Not Allowed` with `Allow: GET, HEAD`
///   for all other methods).
/// - Strict path-traversal containment (`403 Forbidden` on traversal attempts,
///   `404 Not Found` on missing files).
/// - Automatic `Content-Type` MIME detection and `Content-Length`.
/// - Optional `Cache-Control` header.
/// - Automatic RFC 9110 `ETag` generation and `If-None-Match` -> `304 Not
///   Modified` via [`with_etag_response`] when `config.enable_etag` is `true`.
/// - `HEAD` responses preserving exact `ETag`, `Content-Type`, and
///   `Content-Length` headers with an empty response body.
pub fn serve_static_file(
    request: &HttpRequest,
    config: &StaticFilesConfig,
    mount_prefix: Option<&str>,
) -> HttpResponse {
    if !matches!(*request.method(), Method::GET | Method::HEAD) {
        let err = ForgeError::new(
            ERR_HTTP_METHOD_NOT_ALLOWED,
            format!(
                "method '{}' is not allowed for static files (allowed: GET, HEAD)",
                request.method()
            ),
        )
        .with_context(request.path());
        return HttpResponse::problem_json_with_status(StatusCode::METHOD_NOT_ALLOWED, &err)
            .with_header(header::ALLOW, HeaderValue::from_static("GET, HEAD"));
    }

    let relative_path = if let Some(prefix) = mount_prefix {
        let Some(rel) = strip_mount_prefix(prefix, request.path()) else {
            let err = ForgeError::new(
                ERR_HTTP_NOT_FOUND,
                format!(
                    "static path '{}' is outside mount prefix '{prefix}'",
                    request.path()
                ),
            )
            .with_context(request.path());
            return HttpResponse::problem_json_with_status(StatusCode::NOT_FOUND, &err);
        };
        rel
    } else {
        request.path()
    };

    let resolved = match resolve_safe_static_path(
        &config.root_dir,
        relative_path,
        config.index_file.as_deref(),
    ) {
        Ok(path) => path,
        Err(err) => {
            let status = if err.code() == ERR_WEB_PATH_TRAVERSAL {
                StatusCode::FORBIDDEN
            } else if err.code() == ERR_HTTP_NOT_FOUND {
                StatusCode::NOT_FOUND
            } else {
                StatusCode::INTERNAL_SERVER_ERROR
            };
            return HttpResponse::problem_json_with_status(status, &err);
        }
    };

    let bytes = match std::fs::read(&resolved) {
        Ok(data) => data,
        Err(err) => {
            let forge_err = ForgeError::new(
                ERR_WEB_STATIC_IO,
                format!("failed to read static file '{}'", request.path()),
            )
            .with_context(request.path())
            .with_source(err);
            return HttpResponse::problem_json_with_status(
                StatusCode::INTERNAL_SERVER_ERROR,
                &forge_err,
            );
        }
    };

    let mime = detect_mime_type(&resolved);
    build_static_file_response(request, config, mime, bytes)
}

fn build_static_file_response(
    request: &HttpRequest,
    config: &StaticFilesConfig,
    mime: &'static str,
    bytes: Vec<u8>,
) -> HttpResponse {
    let total_len = u64::try_from(bytes.len()).unwrap_or(u64::MAX);

    let full_etag = config.enable_etag.then(|| ETag::strong_from_bytes(&bytes));

    // Evaluate If-None-Match before Range per RFC 9110 Section 13.2.2.
    if let Some(ref etag) = full_etag
        && let Some(inm) = request.header("if-none-match")
        && etag_matches_if_none_match(inm, etag)
    {
        let mut not_mod = HttpResponse::new(StatusCode::NOT_MODIFIED)
            .with_header(header::ACCEPT_RANGES, HeaderValue::from_static("bytes"));
        if let Ok(val) = HeaderValue::from_str(&etag.to_header_value()) {
            not_mod.headers_mut().insert(header::ETAG, val);
        }
        if let Some(cache_control) = &config.cache_control
            && let Ok(cc_val) = HeaderValue::from_str(cache_control)
        {
            not_mod.headers_mut().insert(header::CACHE_CONTROL, cc_val);
        }
        return not_mod;
    }

    // Handle RFC 9110 Section 14 single byte-range requests (206 Partial Content / 416).
    if let Some(raw_range) = request.header("range") {
        match parse_byte_range_header(raw_range) {
            Ok(specs) if specs.len() == 1 => {
                return build_single_range_response(
                    request,
                    config,
                    mime,
                    &bytes,
                    total_len,
                    specs[0],
                    full_etag.as_ref(),
                );
            }
            Err(RangeError::InvalidSyntax(_)) => {
                return build_range_not_satisfiable_response(total_len);
            }
            // Per RFC 9110 §14.2, unknown range units or unsupported multi-range lists
            // fall through to serving the complete 200 OK representation.
            Ok(_) | Err(RangeError::UnsupportedUnit(_) | RangeError::Unsatisfiable { .. }) => {}
        }
    }

    let content_len = bytes.len();
    let mut response = HttpResponse::new(StatusCode::OK)
        .with_header(header::CONTENT_TYPE, HeaderValue::from_static(mime))
        .with_header(header::ACCEPT_RANGES, HeaderValue::from_static("bytes"))
        .with_body(Bytes::from(bytes));

    if let Ok(len_val) = HeaderValue::from_str(&content_len.to_string()) {
        response
            .headers_mut()
            .insert(header::CONTENT_LENGTH, len_val);
    }

    if let Some(cache_control) = &config.cache_control
        && let Ok(cc_val) = HeaderValue::from_str(cache_control)
    {
        response.headers_mut().insert(header::CACHE_CONTROL, cc_val);
    }

    if config.enable_etag {
        response = with_etag_response(request, response, false);
    }

    if *request.method() == Method::HEAD && response.status() != StatusCode::NOT_MODIFIED {
        response.set_body(Bytes::new());
    }

    response
}

fn build_single_range_response(
    request: &HttpRequest,
    config: &StaticFilesConfig,
    mime: &'static str,
    bytes: &[u8],
    total_len: u64,
    spec: forge_http::ByteRangeSpec,
    full_etag: Option<&ETag>,
) -> HttpResponse {
    let Ok(resolved) = resolve_single_range(spec, total_len) else {
        return build_range_not_satisfiable_response(total_len);
    };

    let Some(slice) = resolved.slice(bytes) else {
        return build_range_not_satisfiable_response(total_len);
    };

    let content_range = format_content_range(Some(resolved), total_len);
    let mut response = HttpResponse::new(StatusCode::PARTIAL_CONTENT)
        .with_header(header::CONTENT_TYPE, HeaderValue::from_static(mime))
        .with_header(header::ACCEPT_RANGES, HeaderValue::from_static("bytes"));

    if let Ok(cr_val) = HeaderValue::from_str(&content_range) {
        response.headers_mut().insert(header::CONTENT_RANGE, cr_val);
    }
    if let Ok(len_val) = HeaderValue::from_str(&slice.len().to_string()) {
        response
            .headers_mut()
            .insert(header::CONTENT_LENGTH, len_val);
    }
    if let Some(cache_control) = &config.cache_control
        && let Ok(cc_val) = HeaderValue::from_str(cache_control)
    {
        response.headers_mut().insert(header::CACHE_CONTROL, cc_val);
    }
    if let Some(etag) = full_etag
        && let Ok(val) = HeaderValue::from_str(&etag.to_header_value())
    {
        response.headers_mut().insert(header::ETAG, val);
    }

    if *request.method() != Method::HEAD {
        response.set_body(Bytes::copy_from_slice(slice));
    }

    response
}

fn build_range_not_satisfiable_response(total_len: u64) -> HttpResponse {
    let content_range = format_content_range(None, total_len);
    let mut response = HttpResponse::new(StatusCode::RANGE_NOT_SATISFIABLE)
        .with_header(header::ACCEPT_RANGES, HeaderValue::from_static("bytes"))
        .with_header(header::CONTENT_LENGTH, HeaderValue::from_static("0"));
    if let Ok(cr_val) = HeaderValue::from_str(&content_range) {
        response.headers_mut().insert(header::CONTENT_RANGE, cr_val);
    }
    response
}

/// Composable Tower [`Layer`] serving static files mounted at a URL prefix
/// (for example `"/static"` or `"/"`), delegating non-matching requests to the
/// inner service.
#[derive(Debug, Clone)]
pub struct StaticFilesMiddleware {
    mount_prefix: Arc<str>,
    config: Arc<StaticFilesConfig>,
}

impl StaticFilesMiddleware {
    /// Creates a [`StaticFilesMiddleware`] serving files under `mount_prefix`.
    pub fn new(mount_prefix: impl Into<String>, config: StaticFilesConfig) -> Self {
        let normalized = normalize_mount_prefix(&mount_prefix.into());
        Self {
            mount_prefix: Arc::from(normalized),
            config: Arc::new(config),
        }
    }

    /// Returns the normalized URL mount prefix.
    pub fn mount_prefix(&self) -> &str {
        &self.mount_prefix
    }

    /// Returns the [`StaticFilesConfig`] backing this middleware.
    pub fn config(&self) -> &StaticFilesConfig {
        &self.config
    }
}

impl<S> Layer<S> for StaticFilesMiddleware {
    type Service = StaticFilesService<S>;

    fn layer(&self, inner: S) -> Self::Service {
        StaticFilesService {
            inner,
            mount_prefix: Arc::clone(&self.mount_prefix),
            config: Arc::clone(&self.config),
        }
    }
}

/// Tower [`Service`] produced by [`StaticFilesMiddleware`].
#[derive(Debug, Clone)]
pub struct StaticFilesService<S> {
    inner: S,
    mount_prefix: Arc<str>,
    config: Arc<StaticFilesConfig>,
}

impl<S> Service<HttpRequest> for StaticFilesService<S>
where
    S: Service<HttpRequest, Response = HttpResponse, Error = ForgeError> + Clone + Send + 'static,
    S::Future: Send + 'static,
{
    type Response = HttpResponse;
    type Error = ForgeError;
    type Future = BoxHttpFuture;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<()>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, req: HttpRequest) -> Self::Future {
        if strip_mount_prefix(&self.mount_prefix, req.path()).is_some() {
            let config = Arc::clone(&self.config);
            let prefix = Arc::clone(&self.mount_prefix);
            return Box::pin(async move { Ok(serve_static_file(&req, &config, Some(&prefix))) });
        }

        let clone = self.inner.clone();
        let mut inner = std::mem::replace(&mut self.inner, clone);
        Box::pin(async move { inner.call(req).await })
    }
}

pub(crate) fn normalize_mount_prefix(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed == "/" {
        return String::from("/");
    }
    let with_leading = if trimmed.starts_with('/') {
        trimmed.to_owned()
    } else {
        format!("/{trimmed}")
    };
    let without_trailing = with_leading.trim_end_matches('/');
    if without_trailing.is_empty() {
        String::from("/")
    } else {
        without_trailing.to_owned()
    }
}

pub(crate) fn strip_mount_prefix<'a>(mount_prefix: &str, request_path: &'a str) -> Option<&'a str> {
    if mount_prefix == "/" {
        return Some(request_path);
    }
    if request_path == mount_prefix {
        return Some("/");
    }
    let rest = request_path.strip_prefix(mount_prefix)?;
    if rest.starts_with('/') {
        Some(rest)
    } else {
        None
    }
}

fn traversal_error(path: &str, reason: &str) -> ForgeError {
    ForgeError::new(
        ERR_WEB_PATH_TRAVERSAL,
        format!("blocked static file path traversal for '{path}': {reason}"),
    )
    .with_context(path)
}

fn validate_single_path_segment(segment: &str, original_path: &str) -> Result<()> {
    if segment.is_empty() || segment == "." || segment == ".." {
        return Err(traversal_error(
            original_path,
            "path segment must not be '.', '..', or empty",
        ));
    }
    if segment.contains('\0')
        || segment.contains('\\')
        || segment.contains('/')
        || segment.contains(':')
    {
        return Err(traversal_error(
            original_path,
            "decoded path segment contains forbidden separator, NUL, or drive prefix",
        ));
    }

    let mut comps = Path::new(segment).components();
    match (comps.next(), comps.next()) {
        (Some(Component::Normal(_)), None) => Ok(()),
        _ => Err(traversal_error(
            original_path,
            "path segment is not a single normal filesystem component",
        )),
    }
}

fn strict_percent_decode(segment: &str, original_path: &str) -> Result<String> {
    let bytes = segment.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut idx = 0;

    while idx < bytes.len() {
        if bytes[idx] == b'%' {
            if idx + 2 >= bytes.len() {
                return Err(traversal_error(
                    original_path,
                    "truncated percent-encoding in request path",
                ));
            }
            let hi = from_hex(bytes[idx + 1]).ok_or_else(|| {
                traversal_error(original_path, "invalid hex digit in percent-encoded path")
            })?;
            let lo = from_hex(bytes[idx + 2]).ok_or_else(|| {
                traversal_error(original_path, "invalid hex digit in percent-encoded path")
            })?;
            out.push((hi << 4) | lo);
            idx += 3;
        } else {
            out.push(bytes[idx]);
            idx += 1;
        }
    }

    String::from_utf8(out)
        .map_err(|_| traversal_error(original_path, "decoded path segment is not valid UTF-8"))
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
    use std::sync::atomic::{AtomicU64, Ordering};

    use super::*;

    static TEMP_SEQ: AtomicU64 = AtomicU64::new(1);

    struct TempDirGuard {
        path: PathBuf,
    }

    impl TempDirGuard {
        fn new(label: &str) -> Result<Self> {
            let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
            let dir = std::env::temp_dir().join(format!(
                "forge-web-static-{label}-{}-{seq}",
                std::process::id()
            ));
            std::fs::create_dir_all(&dir)
                .map_err(|err| ForgeError::new(ERR_WEB_STATIC_IO, err.to_string()))?;
            Ok(Self { path: dir })
        }

        fn path(&self) -> &Path {
            &self.path
        }
    }

    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.path);
        }
    }

    #[test]
    fn detects_standard_mime_types_case_insensitively() {
        assert_eq!(
            detect_mime_type(Path::new("index.HTML")),
            "text/html; charset=utf-8"
        );
        assert_eq!(
            detect_mime_type(Path::new("page.htm")),
            "text/html; charset=utf-8"
        );
        assert_eq!(
            detect_mime_type(Path::new("styles.css")),
            "text/css; charset=utf-8"
        );
        assert_eq!(
            detect_mime_type(Path::new("app.js")),
            "text/javascript; charset=utf-8"
        );
        assert_eq!(
            detect_mime_type(Path::new("mod.mjs")),
            "text/javascript; charset=utf-8"
        );
        assert_eq!(detect_mime_type(Path::new("data.json")), "application/json");
        assert_eq!(detect_mime_type(Path::new("logo.svg")), "image/svg+xml");
        assert_eq!(detect_mime_type(Path::new("pic.png")), "image/png");
        assert_eq!(detect_mime_type(Path::new("photo.jpg")), "image/jpeg");
        assert_eq!(detect_mime_type(Path::new("hero.webp")), "image/webp");
        assert_eq!(detect_mime_type(Path::new("favicon.ico")), "image/x-icon");
        assert_eq!(
            detect_mime_type(Path::new("runtime.wasm")),
            "application/wasm"
        );
        assert_eq!(
            detect_mime_type(Path::new("readme.txt")),
            "text/plain; charset=utf-8"
        );
        assert_eq!(
            detect_mime_type(Path::new("feed.xml")),
            "application/xml; charset=utf-8"
        );
        assert_eq!(
            detect_mime_type(Path::new("archive.bin")),
            "application/octet-stream"
        );
    }

    #[test]
    fn blocks_all_path_traversal_vectors_and_resolves_safe_files() -> Result<()> {
        let outer = TempDirGuard::new("traversal")?;
        let public = outer.path().join("public");
        std::fs::create_dir_all(public.join("assets"))
            .map_err(|err| ForgeError::new(ERR_WEB_STATIC_IO, err.to_string()))?;
        std::fs::write(outer.path().join("secret.txt"), b"TOP-SECRET")
            .map_err(|err| ForgeError::new(ERR_WEB_STATIC_IO, err.to_string()))?;
        std::fs::write(public.join("index.html"), b"<h1>FORGE</h1>")
            .map_err(|err| ForgeError::new(ERR_WEB_STATIC_IO, err.to_string()))?;
        std::fs::write(public.join("assets/app.js"), b"console.log('ok');")
            .map_err(|err| ForgeError::new(ERR_WEB_STATIC_IO, err.to_string()))?;

        // Valid files and directory index resolution
        let resolved_root = resolve_safe_static_path(&public, "/", Some("index.html"))?;
        assert!(resolved_root.ends_with("index.html"));
        let resolved_js = resolve_safe_static_path(&public, "/assets/app.js", Some("index.html"))?;
        assert!(resolved_js.ends_with("app.js"));

        // Strictly rejected path traversal vectors
        let attacks = [
            "/../secret.txt",
            "/../../etc/passwd",
            "/%2e%2e/secret.txt",
            "/%2E%2E/%2e%2e/secret.txt",
            "/..\\secret.txt",
            "/..%5csecret.txt",
            "/assets/..%2f..%2fsecret.txt",
            "/./index.html",
            "/%2e/index.html",
            "/index.html%00.txt",
            "/index.html\0.txt",
            "/C:/Windows/win.ini",
            "//server/share/secret.txt",
            "/assets/%zz/file.txt",
        ];

        for attack in attacks {
            let err = resolve_safe_static_path(&public, attack, Some("index.html"));
            assert_eq!(
                err.err().map(|e| e.code()),
                Some(ERR_WEB_PATH_TRAVERSAL),
                "expected ERR_WEB_PATH_TRAVERSAL for attack path '{attack}'"
            );
        }

        // Non-existent safe path -> 404 Not Found
        assert_eq!(
            resolve_safe_static_path(&public, "/missing.txt", Some("index.html"))
                .err()
                .map(|e| e.code()),
            Some(ERR_HTTP_NOT_FOUND)
        );
        Ok(())
    }

    #[test]
    fn serve_static_file_supports_get_head_etag_304_and_cache_control() -> Result<()> {
        let dir = TempDirGuard::new("serve")?;
        std::fs::write(dir.path().join("index.html"), b"<html>FORGE</html>")
            .map_err(|err| ForgeError::new(ERR_WEB_STATIC_IO, err.to_string()))?;

        let cfg = StaticFilesConfig::new(dir.path()).with_cache_control("public, max-age=120");

        // GET / -> resolves index.html with 200 OK, MIME, ETag, Cache-Control
        let get_req = HttpRequest::get("/")?;
        let get_resp = serve_static_file(&get_req, &cfg, Some("/"));
        assert_eq!(get_resp.status(), StatusCode::OK);
        assert_eq!(
            get_resp.header("content-type"),
            Some("text/html; charset=utf-8")
        );
        assert_eq!(
            get_resp.header("cache-control"),
            Some("public, max-age=120")
        );
        assert_eq!(get_resp.body_text()?, "<html>FORGE</html>");
        let etag = get_resp
            .header("etag")
            .ok_or_else(|| ForgeError::foundation(795, "missing ETag header"))?
            .to_owned();

        // HEAD / -> 200 OK, same ETag & Content-Length, empty body
        let head_req = HttpRequest::builder(Method::HEAD, "/")?;
        let head_resp = serve_static_file(&head_req, &cfg, Some("/"));
        assert_eq!(head_resp.status(), StatusCode::OK);
        assert_eq!(head_resp.header("etag"), Some(etag.as_str()));
        assert_eq!(head_resp.header("content-length"), Some("18"));
        assert_eq!(head_resp.body().as_ref(), b"");

        // Conditional GET with matching If-None-Match -> 304 Not Modified
        let cond_req = HttpRequest::get("/")?.try_with_header("if-none-match", &etag)?;
        let not_mod = serve_static_file(&cond_req, &cfg, Some("/"));
        assert_eq!(not_mod.status(), StatusCode::NOT_MODIFIED);
        assert_eq!(not_mod.header("etag"), Some(etag.as_str()));
        assert_eq!(not_mod.header("cache-control"), Some("public, max-age=120"));
        assert_eq!(not_mod.body().as_ref(), b"");

        // POST -> 405 Method Not Allowed
        let post_req = HttpRequest::builder(Method::POST, "/")?;
        let post_resp = serve_static_file(&post_req, &cfg, Some("/"));
        assert_eq!(post_resp.status(), StatusCode::METHOD_NOT_ALLOWED);
        assert_eq!(post_resp.header("allow"), Some("GET, HEAD"));
        Ok(())
    }

    #[test]
    fn serve_static_file_supports_rfc9110_206_partial_content_and_416_unsatisfiable() -> Result<()>
    {
        let dir = TempDirGuard::new("ranges")?;
        std::fs::write(dir.path().join("blob.bin"), b"0123456789ABCDEF")
            .map_err(|err| ForgeError::new(ERR_WEB_STATIC_IO, err.to_string()))?;

        let cfg = StaticFilesConfig::new(dir.path());

        // Full GET advertises Accept-Ranges: bytes
        let full_resp = serve_static_file(&HttpRequest::get("/blob.bin")?, &cfg, Some("/"));
        assert_eq!(full_resp.status(), StatusCode::OK);
        assert_eq!(full_resp.header("accept-ranges"), Some("bytes"));
        assert_eq!(full_resp.header("content-length"), Some("16"));

        // Explicit start-end range -> 206 Partial Content
        let range_req = HttpRequest::get("/blob.bin")?.try_with_header("range", "bytes=2-5")?;
        let partial = serve_static_file(&range_req, &cfg, Some("/"));
        assert_eq!(partial.status(), StatusCode::PARTIAL_CONTENT);
        assert_eq!(partial.header("accept-ranges"), Some("bytes"));
        assert_eq!(partial.header("content-range"), Some("bytes 2-5/16"));
        assert_eq!(partial.header("content-length"), Some("4"));
        assert_eq!(partial.body().as_ref(), b"2345");

        // Suffix range -> 206 Partial Content
        let suffix_req = HttpRequest::get("/blob.bin")?.try_with_header("range", "bytes=-4")?;
        let suffix_resp = serve_static_file(&suffix_req, &cfg, Some("/"));
        assert_eq!(suffix_resp.status(), StatusCode::PARTIAL_CONTENT);
        assert_eq!(suffix_resp.header("content-range"), Some("bytes 12-15/16"));
        assert_eq!(suffix_resp.header("content-length"), Some("4"));
        assert_eq!(suffix_resp.body().as_ref(), b"CDEF");

        // HEAD range preserves headers with empty body
        let head_range = HttpRequest::builder(Method::HEAD, "/blob.bin")?
            .try_with_header("range", "bytes=0-3")?;
        let head_partial = serve_static_file(&head_range, &cfg, Some("/"));
        assert_eq!(head_partial.status(), StatusCode::PARTIAL_CONTENT);
        assert_eq!(head_partial.header("content-range"), Some("bytes 0-3/16"));
        assert_eq!(head_partial.header("content-length"), Some("4"));
        assert_eq!(head_partial.body().as_ref(), b"");

        // Out-of-bounds range -> 416 Range Not Satisfiable + Content-Range: bytes */16
        let oob_req = HttpRequest::get("/blob.bin")?.try_with_header("range", "bytes=50-60")?;
        let oob_resp = serve_static_file(&oob_req, &cfg, Some("/"));
        assert_eq!(oob_resp.status(), StatusCode::RANGE_NOT_SATISFIABLE);
        assert_eq!(oob_resp.header("accept-ranges"), Some("bytes"));
        assert_eq!(oob_resp.header("content-range"), Some("bytes */16"));
        assert_eq!(oob_resp.header("content-length"), Some("0"));
        Ok(())
    }
}
