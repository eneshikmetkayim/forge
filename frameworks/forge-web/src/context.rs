//! Per-request execution context providing scoped DI, request metadata, path
//! and query parameters, layered configuration, and JSON body deserialization.

use core::fmt;
use std::sync::Arc;

use forge_config::ConfigRoot;
use forge_di::ServiceScope;
use forge_foundation::{ForgeError, Result};
use forge_http::{HttpRequest, Method};
use forge_telemetry::TelemetryProvider;
use serde::de::DeserializeOwned;

use crate::ERR_WEB_MISSING_PARAM;

/// Per-request context passed into every `forge-web` route handler.
///
/// Each incoming HTTP request receives its own freshly constructed
/// [`ServiceScope`] so [`forge_di::ServiceLifetime::Scoped`] services are shared
/// within a single request and strictly isolated across concurrent or sequential
/// requests.
pub struct RequestContext {
    request: HttpRequest,
    scope: ServiceScope,
    config: Arc<ConfigRoot>,
    telemetry: TelemetryProvider,
}

impl RequestContext {
    /// Creates a new [`RequestContext`] for an incoming [`HttpRequest`].
    pub(crate) const fn new(
        request: HttpRequest,
        scope: ServiceScope,
        config: Arc<ConfigRoot>,
        telemetry: TelemetryProvider,
    ) -> Self {
        Self {
            request,
            scope,
            config,
            telemetry,
        }
    }

    /// Returns the underlying typed [`HttpRequest`].
    pub const fn request(&self) -> &HttpRequest {
        &self.request
    }

    /// Returns the HTTP [`Method`] of the current request.
    pub const fn method(&self) -> &Method {
        self.request.method()
    }

    /// Returns the URI path of the current request.
    pub fn path(&self) -> &str {
        self.request.path()
    }

    /// Returns the correlation request ID from `x-request-id` (or `""` if absent).
    pub fn request_id(&self) -> &str {
        self.request.request_id().unwrap_or("")
    }

    /// Returns the string value of incoming header `name`, if present.
    pub fn header(&self, name: &str) -> Option<&str> {
        self.request.header(name)
    }

    /// Returns the value of named route parameter `name`, if present.
    pub fn param(&self, name: &str) -> Option<&str> {
        self.request.param(name)
    }

    /// Returns the value of named route parameter `name` or a structured
    /// [`ERR_WEB_MISSING_PARAM`] error if absent.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_WEB_MISSING_PARAM`] when parameter `name` is not present.
    pub fn required_param(&self, name: &str) -> Result<&str> {
        self.param(name).ok_or_else(|| {
            ForgeError::new(
                ERR_WEB_MISSING_PARAM,
                format!("required path parameter '{name}' is missing"),
            )
            .with_context(name)
        })
    }

    /// Returns the decoded query string parameter `name`, if present.
    pub fn query(&self, name: &str) -> Option<&str> {
        self.request.query(name)
    }

    /// Decodes the request body as UTF-8 text.
    ///
    /// # Errors
    ///
    /// Propagates [`forge_http::ERR_HTTP_BODY_PARSE`] if the body is not valid UTF-8.
    pub fn body_text(&self) -> Result<&str> {
        self.request.body_text()
    }

    /// Deserializes the JSON request body into `T`.
    ///
    /// # Errors
    ///
    /// Propagates [`forge_http::ERR_HTTP_BODY_PARSE`] if JSON deserialization fails.
    pub fn json<T: DeserializeOwned>(&self) -> Result<T> {
        self.request.json::<T>()
    }

    /// Returns the per-request [`ServiceScope`] for resolving singleton, scoped,
    /// and transient DI services.
    pub const fn services(&self) -> &ServiceScope {
        &self.scope
    }

    /// Returns the shared layered application [`ConfigRoot`].
    pub fn config(&self) -> &ConfigRoot {
        &self.config
    }

    /// Returns the application's [`TelemetryProvider`].
    pub const fn telemetry(&self) -> &TelemetryProvider {
        &self.telemetry
    }
}

impl fmt::Debug for RequestContext {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RequestContext")
            .field("method", self.request.method())
            .field("path", &self.request.path())
            .field("request_id", &self.request_id())
            .field("params", self.request.params())
            .finish_non_exhaustive()
    }
}
