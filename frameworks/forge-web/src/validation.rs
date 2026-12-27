//! RFC 7807 `422 Unprocessable Entity` [`ValidationProblemDetails`] builder and
//! `application/problem+json` response helper for `forge-web`.

use std::collections::BTreeMap;

use forge_foundation::{ForgeError, Result};
use forge_http::{ERR_HTTP_RESPONSE_BUILD, HeaderValue, HttpResponse, StatusCode, header};
use serde::{Deserialize, Serialize};

/// RFC 7807 `application/problem+json` media type.
pub const CONTENT_TYPE_PROBLEM_JSON: &str = "application/problem+json";

/// Default `type` URI emitted on [`ValidationProblemDetails`] payloads.
pub const VALIDATION_PROBLEM_TYPE: &str = "urn:forge:error:validation";

/// Default `detail` message used when no explicit detail is provided.
const DEFAULT_VALIDATION_DETAIL: &str = "One or more validation errors occurred.";

/// RFC 7807 `422 Unprocessable Entity` validation problem payload matching
/// ASP.NET Core's `ValidationProblemDetails` shape (`errors: { "<field>": ["<msg>", ...] }`).
///
/// # Examples
///
/// ```
/// use forge_web::{StatusCode, ValidationProblemDetails};
///
/// let problem = ValidationProblemDetails::new("Request validation failed")
///     .with_detail("Check the highlighted fields and retry.")
///     .field_error("email", "must be non-empty")
///     .field_error("age", "must be at least 18");
///
/// let resp = problem.into_response()?;
/// assert_eq!(resp.status(), StatusCode::UNPROCESSABLE_ENTITY);
/// assert_eq!(resp.header("content-type"), Some("application/problem+json"));
/// # Ok::<(), forge_foundation::ForgeError>(())
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ValidationProblemDetails {
    /// URI reference identifying the problem type.
    #[serde(rename = "type")]
    pub problem_type: String,
    /// Short, human-readable summary of the validation failure.
    pub title: String,
    /// HTTP status code (`422`).
    pub status: u16,
    /// Human-readable explanation specific to this occurrence.
    pub detail: String,
    /// Optional URI reference identifying this specific error occurrence.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub instance: Option<String>,
    /// Field-keyed map of validation error messages (`{ "<field>": ["<msg>", ...] }`).
    pub errors: BTreeMap<String, Vec<String>>,
}

impl ValidationProblemDetails {
    /// Creates a new `422 Unprocessable Entity` [`ValidationProblemDetails`] with `title`.
    pub fn new(title: impl Into<String>) -> Self {
        Self {
            problem_type: VALIDATION_PROBLEM_TYPE.to_owned(),
            title: title.into(),
            status: StatusCode::UNPROCESSABLE_ENTITY.as_u16(),
            detail: DEFAULT_VALIDATION_DETAIL.to_owned(),
            instance: None,
            errors: BTreeMap::new(),
        }
    }

    /// Overrides the RFC 7807 `type` URI reference.
    #[must_use]
    pub fn with_type(mut self, problem_type: impl Into<String>) -> Self {
        self.problem_type = problem_type.into();
        self
    }

    /// Sets a custom human-readable `detail` explanation.
    #[must_use]
    pub fn with_detail(mut self, detail: impl Into<String>) -> Self {
        self.detail = detail.into();
        self
    }

    /// Sets the optional RFC 7807 `instance` URI reference (for example the request path).
    #[must_use]
    pub fn with_instance(mut self, instance: impl Into<String>) -> Self {
        self.instance = Some(instance.into());
        self
    }

    /// Appends a single validation error message for `field` (builder style).
    #[must_use]
    pub fn field_error(mut self, field: impl Into<String>, message: impl Into<String>) -> Self {
        self.add_field_error(field, message);
        self
    }

    /// Appends a single validation error message for `field` in place.
    pub fn add_field_error(&mut self, field: impl Into<String>, message: impl Into<String>) {
        self.errors
            .entry(field.into())
            .or_default()
            .push(message.into());
    }

    /// Appends multiple validation error messages for `field` (builder style).
    #[must_use]
    pub fn field_errors<I, S>(mut self, field: impl Into<String>, messages: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.errors
            .entry(field.into())
            .or_default()
            .extend(messages.into_iter().map(Into::into));
        self
    }

    /// Returns `true` when no field errors have been recorded yet.
    pub fn is_empty(&self) -> bool {
        self.errors.is_empty()
    }

    /// Returns the total number of individual validation messages across all fields.
    pub fn error_count(&self) -> usize {
        self.errors.values().map(Vec::len).sum()
    }

    /// Serializes this payload into an `HTTP 422 Unprocessable Entity`
    /// `application/problem+json` [`HttpResponse`].
    ///
    /// # Errors
    ///
    /// Returns [`ERR_HTTP_RESPONSE_BUILD`] if JSON serialization fails.
    pub fn into_response(&self) -> Result<HttpResponse> {
        let encoded = serde_json::to_vec(self).map_err(|err| {
            ForgeError::new(
                ERR_HTTP_RESPONSE_BUILD,
                "failed to serialize ValidationProblemDetails payload",
            )
            .with_source(err)
        })?;
        Ok(HttpResponse::new(StatusCode::UNPROCESSABLE_ENTITY)
            .with_header(
                header::CONTENT_TYPE,
                HeaderValue::from_static(CONTENT_TYPE_PROBLEM_JSON),
            )
            .with_body(encoded))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_rfc7807_422_validation_problem_details_response() -> Result<()> {
        let problem = ValidationProblemDetails::new("One or more validation errors occurred.")
            .with_detail("Invalid user registration payload")
            .with_instance("/api/users")
            .field_error("email", "must be non-empty")
            .field_error("email", "must contain '@'")
            .field_error("password", "must be at least 12 characters");

        assert!(!problem.is_empty());
        assert_eq!(problem.error_count(), 3);

        let resp = problem.into_response()?;
        assert_eq!(resp.status(), StatusCode::UNPROCESSABLE_ENTITY);
        assert_eq!(resp.header("content-type"), Some(CONTENT_TYPE_PROBLEM_JSON));

        let raw: serde_json::Value = resp.json_body()?;
        assert_eq!(raw["type"], VALIDATION_PROBLEM_TYPE);
        assert_eq!(raw["status"], 422);
        assert_eq!(raw["title"], "One or more validation errors occurred.");
        assert_eq!(raw["detail"], "Invalid user registration payload");
        assert_eq!(raw["instance"], "/api/users");
        assert_eq!(
            raw["errors"]["email"],
            serde_json::json!(["must be non-empty", "must contain '@'"])
        );
        assert_eq!(
            raw["errors"]["password"],
            serde_json::json!(["must be at least 12 characters"])
        );

        let round_trip: ValidationProblemDetails = resp.json_body()?;
        assert_eq!(round_trip, problem);
        Ok(())
    }
}
