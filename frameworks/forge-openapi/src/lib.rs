//! `OpenAPI` 3.1.0 specification model, fluent builder, and HTTP JSON endpoint
//! helpers for **FORGE**.
//!
//! `forge-openapi` sits in Layer 4 (`frameworks/`) of the FORGE workspace
//! dependency graph. It is strictly `#![forbid(unsafe_code)]` and
//! `#![deny(missing_docs)]`, producing deterministic `OpenAPI` `3.1.0` JSON
//! specifications with reusable component schemas and HTTP Bearer security
//! definitions.
//!
//! # Examples
//!
//! ```
//! use forge_openapi::{
//!     OpenApiBuilder, OperationObject, ParameterObject, SchemaObject, SecurityScheme,
//! };
//!
//! let doc = OpenApiBuilder::new("FORGE Sample API", "1.0.0")
//!     .description("Typed OpenAPI 3.1.0 specification")
//!     .add_security_scheme(SecurityScheme::http_bearer("bearerAuth", "JWT"))
//!     .get(
//!         "/api/items/{id}",
//!         OperationObject::new("Fetch item by ID")
//!             .with_operation_id("getItem")
//!             .with_parameter(ParameterObject::path("id", SchemaObject::string()))
//!             .with_json_response("200", "Item details", SchemaObject::object()),
//!     )
//!     .get(
//!         "/api/admin",
//!         OperationObject::new("Admin status")
//!             .with_operation_id("getAdmin")
//!             .require_bearer_auth("bearerAuth")
//!             .with_json_response("200", "Authorized admin payload", SchemaObject::object()),
//!     )
//!     .build();
//!
//! let json = doc.to_json_pretty()?;
//! assert!(json.contains("\"openapi\": \"3.1.0\""));
//! # Ok::<(), forge_foundation::ForgeError>(())
//! ```

#![forbid(unsafe_code)]
#![deny(missing_docs)]

pub mod builder;
pub mod codegen;
pub mod diff;
pub mod markdown;
pub mod mock;
pub mod model;
pub mod validator;

use forge_foundation::{ErrorCode, ErrorDomain};

pub use builder::OpenApiBuilder;
pub use codegen::{generate_csharp_client, generate_rust_client};
pub use diff::{ApiChange, ApiChangeSeverity, ApiDiffReport, diff_documents};
pub use markdown::render_markdown;
pub use mock::{MockResponse, OpenApiMockResponder};
pub use model::{
    AdditionalProperties, ComponentsObject, HttpMethod, InfoObject, MEDIA_TYPE_JSON,
    MEDIA_TYPE_PROBLEM_JSON, MediaTypeObject, OPENAPI_VERSION, OpenApiDocument, OperationObject,
    ParameterLocation, ParameterObject, PathItemObject, RequestBodyObject, ResponseObject,
    SchemaObject, SecurityRequirement, SecurityScheme, ServerObject,
};
pub use validator::{
    DocumentIssue, SchemaValidator, ValidationIssue, append_json_pointer, validate_document,
};

/// Type alias for [`SchemaObject`] matching JSON Schema / `OpenAPI` 3.1 terminology.
pub type Schema = SchemaObject;

/// Error code for `OpenAPI` document JSON serialization failures.
pub const ERR_OPENAPI_SERIALIZE: ErrorCode = ErrorCode::new(ErrorDomain::Foundation, 1300);

/// Error code for invalid `OpenAPI` specification inputs (such as unsupported HTTP methods).
pub const ERR_OPENAPI_INVALID_SPEC: ErrorCode = ErrorCode::new(ErrorDomain::Foundation, 1301);

#[cfg(test)]
mod tests {
    use forge_foundation::{ForgeError, Result};
    use forge_http::{Method, StatusCode};
    use serde_json::Value;

    use super::*;

    fn build_sample_doc() -> OpenApiDocument {
        let echo_req_schema = SchemaObject::object()
            .with_property("message", SchemaObject::string(), true)
            .with_property("count", SchemaObject::integer().with_format("uint32"), true);
        let echo_resp_schema = SchemaObject::object()
            .with_property("echoed_message", SchemaObject::string(), true)
            .with_property("count", SchemaObject::integer().with_format("uint32"), true);
        let problem_schema = SchemaObject::object()
            .with_property("type", SchemaObject::string(), true)
            .with_property("title", SchemaObject::string(), true)
            .with_property("status", SchemaObject::integer(), true)
            .with_property("detail", SchemaObject::string(), true);

        OpenApiBuilder::new("FORGE Native Web API", "0.1.0")
            .description("OpenAPI 3.1.0 description for FORGE native web services.")
            .server(
                "http://127.0.0.1:8080",
                Some("Local development".to_owned()),
            )
            .schema("EchoRequest", echo_req_schema)
            .schema("EchoResponse", echo_resp_schema)
            .schema("ProblemDetails", problem_schema)
            .add_security_scheme(
                SecurityScheme::http_bearer("bearerAuth", "JWT")
                    .with_description("HS256 JWT Bearer authentication"),
            )
            .get(
                "/api/items/{id}",
                OperationObject::new("Get item by ID")
                    .with_operation_id("getItemById")
                    .with_tag("items")
                    .with_parameter(
                        ParameterObject::path("id", SchemaObject::string())
                            .with_description("Unique item identifier"),
                    )
                    .with_json_response(
                        "200",
                        "Resolved item",
                        SchemaObject::object().with_property("id", SchemaObject::string(), true),
                    ),
            )
            .post(
                "/api/echo",
                OperationObject::new("Echo JSON payload")
                    .with_operation_id("postEcho")
                    .with_tag("diagnostics")
                    .with_json_request_body(
                        "Echo input payload",
                        true,
                        SchemaObject::component_ref("EchoRequest"),
                    )
                    .with_json_response(
                        "200",
                        "Echoed response",
                        SchemaObject::component_ref("EchoResponse"),
                    ),
            )
            .get(
                "/api/admin",
                OperationObject::new("Admin-only endpoint")
                    .with_operation_id("getAdmin")
                    .with_tag("admin")
                    .require_bearer_auth("bearerAuth")
                    .with_json_response(
                        "200",
                        "Admin identity payload",
                        SchemaObject::object()
                            .with_property("sub", SchemaObject::string(), true)
                            .with_property(
                                "roles",
                                SchemaObject::array(SchemaObject::string()),
                                true,
                            ),
                    )
                    .with_problem_response(
                        "401",
                        "Unauthorized",
                        SchemaObject::component_ref("ProblemDetails"),
                    )
                    .with_problem_response(
                        "403",
                        "Forbidden",
                        SchemaObject::component_ref("ProblemDetails"),
                    ),
            )
            .build()
    }

    #[test]
    fn emits_valid_openapi_3_1_0_json_with_paths_schemas_and_security_schemes() -> Result<()> {
        let doc = build_sample_doc();
        assert!(validate_document(&doc).is_ok());
        let pretty = doc.to_json_pretty()?;
        let parsed: Value = serde_json::from_str(&pretty).map_err(|err| {
            ForgeError::new(ERR_OPENAPI_SERIALIZE, "failed to parse generated JSON")
                .with_source(err)
        })?;

        // Top-level OpenAPI 3.1.0 & info metadata
        assert_eq!(parsed["openapi"], "3.1.0");
        assert_eq!(parsed["info"]["title"], "FORGE Native Web API");
        assert_eq!(parsed["info"]["version"], "0.1.0");
        assert_eq!(
            parsed["info"]["description"],
            "OpenAPI 3.1.0 description for FORGE native web services."
        );

        // Path parameter on GET /api/items/{id}
        let item_op = &parsed["paths"]["/api/items/{id}"]["get"];
        assert_eq!(item_op["operationId"], "getItemById");
        assert_eq!(item_op["parameters"][0]["name"], "id");
        assert_eq!(item_op["parameters"][0]["in"], "path");
        assert_eq!(item_op["parameters"][0]["required"], true);
        assert_eq!(item_op["parameters"][0]["schema"]["type"], "string");
        // Public route has no security array emitted
        assert!(item_op.get("security").is_none());

        // JSON requestBody and response schema references on POST /api/echo
        let echo_op = &parsed["paths"]["/api/echo"]["post"];
        assert_eq!(echo_op["requestBody"]["required"], true);
        assert_eq!(
            echo_op["requestBody"]["content"]["application/json"]["schema"]["$ref"],
            "#/components/schemas/EchoRequest"
        );
        assert_eq!(
            echo_op["responses"]["200"]["content"]["application/json"]["schema"]["$ref"],
            "#/components/schemas/EchoResponse"
        );
        assert!(echo_op.get("security").is_none());

        // Protected route GET /api/admin carries bearerAuth security requirement
        let admin_op = &parsed["paths"]["/api/admin"]["get"];
        assert_eq!(admin_op["operationId"], "getAdmin");
        assert_eq!(admin_op["security"][0]["bearerAuth"], serde_json::json!([]));
        assert_eq!(
            admin_op["responses"]["401"]["content"]["application/problem+json"]["schema"]["$ref"],
            "#/components/schemas/ProblemDetails"
        );
        assert_eq!(
            admin_op["responses"]["403"]["content"]["application/problem+json"]["schema"]["$ref"],
            "#/components/schemas/ProblemDetails"
        );

        // Components schemas and securitySchemes
        let bearer = &parsed["components"]["securitySchemes"]["bearerAuth"];
        assert_eq!(bearer["type"], "http");
        assert_eq!(bearer["scheme"], "bearer");
        assert_eq!(bearer["bearerFormat"], "JWT");
        assert!(bearer.get("name").is_none());
        assert_eq!(
            parsed["components"]["schemas"]["EchoRequest"]["type"],
            "object"
        );
        Ok(())
    }

    #[test]
    fn to_http_response_serves_200_application_json_round_trip() -> Result<()> {
        let doc = build_sample_doc();
        let resp = doc.to_http_response()?;

        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(resp.header("content-type"), Some("application/json"));

        let round_tripped: OpenApiDocument = resp.json_body()?;
        assert_eq!(round_tripped.openapi, OPENAPI_VERSION);
        assert_eq!(round_tripped.info.title, "FORGE Native Web API");
        assert!(round_tripped.paths.contains_key("/api/admin"));
        Ok(())
    }

    #[test]
    fn http_method_conversion_handles_supported_and_unsupported_methods() -> Result<()> {
        assert_eq!(HttpMethod::try_from(&Method::GET)?, HttpMethod::Get);
        assert_eq!(HttpMethod::try_from(&Method::POST)?, HttpMethod::Post);
        assert_eq!(HttpMethod::try_from(&Method::PUT)?, HttpMethod::Put);
        assert_eq!(HttpMethod::try_from(&Method::DELETE)?, HttpMethod::Delete);
        assert_eq!(HttpMethod::try_from(&Method::PATCH)?, HttpMethod::Patch);

        let unsupported = HttpMethod::try_from(&Method::OPTIONS);
        assert!(unsupported.is_err());
        if let Err(err) = unsupported {
            assert_eq!(err.code(), ERR_OPENAPI_INVALID_SPEC);
        }
        Ok(())
    }
}
