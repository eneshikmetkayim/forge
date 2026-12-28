//! `OpenAPI` 3.1.0 data model and JSON/HTTP serialization helpers.

use std::collections::BTreeMap;

use forge_foundation::{ForgeError, Result};
use forge_http::{HttpResponse, Method, StatusCode};
use serde::{Deserialize, Serialize};

use crate::{ERR_OPENAPI_INVALID_SPEC, ERR_OPENAPI_SERIALIZE};

/// Normative `OpenAPI` specification version emitted by [`OpenApiDocument`].
pub const OPENAPI_VERSION: &str = "3.1.0";

/// Standard media type for JSON request and response bodies.
pub const MEDIA_TYPE_JSON: &str = "application/json";

/// Standard media type for RFC 7807 JSON problem detail responses.
pub const MEDIA_TYPE_PROBLEM_JSON: &str = "application/problem+json";

/// HTTP methods supported in an `OpenAPI` 3.1.0 [`PathItemObject`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum HttpMethod {
    /// HTTP `GET` operation.
    Get,
    /// HTTP `POST` operation.
    Post,
    /// HTTP `PUT` operation.
    Put,
    /// HTTP `DELETE` operation.
    Delete,
    /// HTTP `PATCH` operation.
    Patch,
}

impl TryFrom<&Method> for HttpMethod {
    type Error = ForgeError;

    fn try_from(method: &Method) -> Result<Self> {
        match *method {
            Method::GET => Ok(Self::Get),
            Method::POST => Ok(Self::Post),
            Method::PUT => Ok(Self::Put),
            Method::DELETE => Ok(Self::Delete),
            Method::PATCH => Ok(Self::Patch),
            _ => Err(ForgeError::new(
                ERR_OPENAPI_INVALID_SPEC,
                format!("unsupported OpenAPI HTTP method '{method}'"),
            )),
        }
    }
}

/// Root `OpenAPI` 3.1.0 document.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OpenApiDocument {
    /// `OpenAPI` Specification version string (`"3.1.0"`).
    pub openapi: String,
    /// API metadata (`title`, `version`, optional `description`).
    pub info: InfoObject,
    /// Optional server endpoint descriptors.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub servers: Vec<ServerObject>,
    /// Available API paths and HTTP operations keyed by path template.
    pub paths: BTreeMap<String, PathItemObject>,
    /// Reusable schemas and security schemes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub components: Option<ComponentsObject>,
}

impl OpenApiDocument {
    /// Serializes this `OpenAPI` 3.1.0 document as compact JSON.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_OPENAPI_SERIALIZE`] if JSON serialization fails.
    pub fn to_json(&self) -> Result<String> {
        serde_json::to_string(self).map_err(|err| {
            ForgeError::new(
                ERR_OPENAPI_SERIALIZE,
                "failed to serialize OpenAPI document to JSON",
            )
            .with_source(err)
        })
    }

    /// Serializes this `OpenAPI` 3.1.0 document as pretty-printed JSON.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_OPENAPI_SERIALIZE`] if JSON serialization fails.
    pub fn to_json_pretty(&self) -> Result<String> {
        serde_json::to_string_pretty(self).map_err(|err| {
            ForgeError::new(
                ERR_OPENAPI_SERIALIZE,
                "failed to serialize OpenAPI document to pretty JSON",
            )
            .with_source(err)
        })
    }

    /// Builds an `HTTP 200 OK` `application/json` [`HttpResponse`] serving this
    /// `OpenAPI` 3.1.0 document.
    ///
    /// # Errors
    ///
    /// Propagates serialization errors from [`HttpResponse::json`].
    pub fn to_http_response(&self) -> Result<HttpResponse> {
        HttpResponse::json(StatusCode::OK, self)
    }
}

/// `OpenAPI` `info` object describing the API title, version, and overview.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InfoObject {
    /// Human-readable API title.
    pub title: String,
    /// Version of the API specification (not the `OpenAPI` version).
    pub version: String,
    /// Optional extended description of the API.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
}

/// `OpenAPI` `server` entry describing a base server URL.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServerObject {
    /// Base URL for API requests.
    pub url: String,
    /// Optional human-readable server description.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
}

/// Operations available on a single `OpenAPI` path template (for example `/api/items/{id}`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PathItemObject {
    /// `GET` operation, if defined for this path.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub get: Option<OperationObject>,
    /// `POST` operation, if defined for this path.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub post: Option<OperationObject>,
    /// `PUT` operation, if defined for this path.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub put: Option<OperationObject>,
    /// `DELETE` operation, if defined for this path.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delete: Option<OperationObject>,
    /// `PATCH` operation, if defined for this path.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub patch: Option<OperationObject>,
}

impl PathItemObject {
    /// Sets the operation for `method` on this path item.
    pub fn set_operation(&mut self, method: HttpMethod, operation: OperationObject) {
        match method {
            HttpMethod::Get => self.get = Some(operation),
            HttpMethod::Post => self.post = Some(operation),
            HttpMethod::Put => self.put = Some(operation),
            HttpMethod::Delete => self.delete = Some(operation),
            HttpMethod::Patch => self.patch = Some(operation),
        }
    }
}

/// Security requirement map associating a security scheme name with required scopes.
pub type SecurityRequirement = BTreeMap<String, Vec<String>>;

/// `OpenAPI` 3.1.0 operation descriptor for a specific path and HTTP method.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct OperationObject {
    /// Short summary of what the operation does.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub summary: Option<String>,
    /// Optional verbose explanation of operation behavior.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// Unique identifier for the operation across the document.
    #[serde(
        rename = "operationId",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub operation_id: Option<String>,
    /// Logical grouping tags for documentation and code generation.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tags: Vec<String>,
    /// Path, query, header, or cookie parameters accepted by this operation.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub parameters: Vec<ParameterObject>,
    /// Optional request body schema and media types.
    #[serde(
        rename = "requestBody",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub request_body: Option<RequestBodyObject>,
    /// Responses keyed by HTTP status code string (for example `"200"`, `"401"`).
    pub responses: BTreeMap<String, ResponseObject>,
    /// Security requirements protecting this operation (empty for public routes).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub security: Vec<SecurityRequirement>,
}

impl OperationObject {
    /// Creates a new [`OperationObject`] with a short `summary`.
    pub fn new(summary: impl Into<String>) -> Self {
        Self {
            summary: Some(summary.into()),
            ..Self::default()
        }
    }

    /// Sets the extended `description`.
    #[must_use]
    pub fn with_description(mut self, description: impl Into<String>) -> Self {
        self.description = Some(description.into());
        self
    }

    /// Sets the unique `operationId`.
    #[must_use]
    pub fn with_operation_id(mut self, operation_id: impl Into<String>) -> Self {
        self.operation_id = Some(operation_id.into());
        self
    }

    /// Appends a single tag to this operation.
    #[must_use]
    pub fn with_tag(mut self, tag: impl Into<String>) -> Self {
        self.tags.push(tag.into());
        self
    }

    /// Appends multiple tags to this operation.
    #[must_use]
    pub fn with_tags<I, S>(mut self, tags: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.tags.extend(tags.into_iter().map(Into::into));
        self
    }

    /// Appends a [`ParameterObject`] to this operation.
    #[must_use]
    pub fn with_parameter(mut self, parameter: ParameterObject) -> Self {
        self.parameters.push(parameter);
        self
    }

    /// Attaches a [`RequestBodyObject`] to this operation.
    #[must_use]
    pub fn with_request_body(mut self, request_body: RequestBodyObject) -> Self {
        self.request_body = Some(request_body);
        self
    }

    /// Convenience helper attaching an `application/json` [`RequestBodyObject`].
    #[must_use]
    pub fn with_json_request_body(
        mut self,
        description: impl Into<String>,
        required: bool,
        schema: SchemaObject,
    ) -> Self {
        self.request_body =
            Some(RequestBodyObject::json(schema, required).with_description(description));
        self
    }

    /// Inserts a [`ResponseObject`] for HTTP status code `status` (for example `"200"`).
    #[must_use]
    pub fn with_response(mut self, status: impl Into<String>, response: ResponseObject) -> Self {
        self.responses.insert(status.into(), response);
        self
    }

    /// Convenience helper inserting an `application/json` response for `status`.
    #[must_use]
    pub fn with_json_response(
        mut self,
        status: impl Into<String>,
        description: impl Into<String>,
        schema: SchemaObject,
    ) -> Self {
        self.responses
            .insert(status.into(), ResponseObject::json(description, schema));
        self
    }

    /// Convenience helper inserting an RFC 7807 `application/problem+json` response.
    #[must_use]
    pub fn with_problem_response(
        mut self,
        status: impl Into<String>,
        description: impl Into<String>,
        schema: SchemaObject,
    ) -> Self {
        self.responses.insert(
            status.into(),
            ResponseObject::problem_json(description, schema),
        );
        self
    }

    /// Marks this operation as requiring the named HTTP bearer security scheme
    /// (with an empty scope list per `OpenAPI` 3.1.0 for HTTP schemes).
    #[must_use]
    pub fn require_bearer_auth(self, scheme_name: impl Into<String>) -> Self {
        self.require_security(scheme_name, Vec::<String>::new())
    }

    /// Appends a security requirement entry referencing `scheme_name` and `scopes`.
    #[must_use]
    pub fn require_security<I, S>(mut self, scheme_name: impl Into<String>, scopes: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        let mut req = SecurityRequirement::new();
        req.insert(
            scheme_name.into(),
            scopes.into_iter().map(Into::into).collect(),
        );
        self.security.push(req);
        self
    }
}

/// Location of an `OpenAPI` [`ParameterObject`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ParameterLocation {
    /// Path template parameter (always required).
    Path,
    /// Query string parameter.
    Query,
    /// HTTP header parameter.
    Header,
    /// HTTP cookie parameter.
    Cookie,
}

/// `OpenAPI` 3.1.0 parameter descriptor.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParameterObject {
    /// Parameter name.
    pub name: String,
    /// Where the parameter appears in the HTTP request (`"path"`, `"query"`, `"header"`, `"cookie"`).
    #[serde(rename = "in")]
    pub location: ParameterLocation,
    /// Optional parameter description.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// Whether the parameter is mandatory (always `true` for path parameters).
    pub required: bool,
    /// JSON Schema describing the parameter's value type.
    pub schema: SchemaObject,
}

impl ParameterObject {
    /// Creates a required path parameter descriptor.
    pub fn path(name: impl Into<String>, schema: SchemaObject) -> Self {
        Self {
            name: name.into(),
            location: ParameterLocation::Path,
            description: None,
            required: true,
            schema,
        }
    }

    /// Creates a query parameter descriptor.
    pub fn query(name: impl Into<String>, required: bool, schema: SchemaObject) -> Self {
        Self {
            name: name.into(),
            location: ParameterLocation::Query,
            description: None,
            required,
            schema,
        }
    }

    /// Creates a header parameter descriptor.
    pub fn header(name: impl Into<String>, required: bool, schema: SchemaObject) -> Self {
        Self {
            name: name.into(),
            location: ParameterLocation::Header,
            description: None,
            required,
            schema,
        }
    }

    /// Sets the parameter's human-readable description.
    #[must_use]
    pub fn with_description(mut self, description: impl Into<String>) -> Self {
        self.description = Some(description.into());
        self
    }
}

/// `OpenAPI` 3.1.0 request body descriptor.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RequestBodyObject {
    /// Optional human-readable description of the request body.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// Whether the request body is mandatory.
    pub required: bool,
    /// Content media types mapped to their schema descriptors.
    pub content: BTreeMap<String, MediaTypeObject>,
}

impl RequestBodyObject {
    /// Creates a request body accepting `application/json` matching `schema`.
    pub fn json(schema: SchemaObject, required: bool) -> Self {
        let mut content = BTreeMap::new();
        content.insert(MEDIA_TYPE_JSON.to_owned(), MediaTypeObject { schema });
        Self {
            description: None,
            required,
            content,
        }
    }

    /// Sets the request body description.
    #[must_use]
    pub fn with_description(mut self, description: impl Into<String>) -> Self {
        self.description = Some(description.into());
        self
    }
}

/// `OpenAPI` 3.1.0 response descriptor for an HTTP status code.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResponseObject {
    /// Human-readable description of the response.
    pub description: String,
    /// Optional media type content map.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub content: BTreeMap<String, MediaTypeObject>,
}

impl ResponseObject {
    /// Creates a response descriptor with no body content.
    pub fn new(description: impl Into<String>) -> Self {
        Self {
            description: description.into(),
            content: BTreeMap::new(),
        }
    }

    /// Creates a response descriptor returning `application/json` matching `schema`.
    pub fn json(description: impl Into<String>, schema: SchemaObject) -> Self {
        let mut content = BTreeMap::new();
        content.insert(MEDIA_TYPE_JSON.to_owned(), MediaTypeObject { schema });
        Self {
            description: description.into(),
            content,
        }
    }

    /// Creates a response descriptor returning RFC 7807 `application/problem+json`.
    pub fn problem_json(description: impl Into<String>, schema: SchemaObject) -> Self {
        let mut content = BTreeMap::new();
        content.insert(
            MEDIA_TYPE_PROBLEM_JSON.to_owned(),
            MediaTypeObject { schema },
        );
        Self {
            description: description.into(),
            content,
        }
    }
}

/// `OpenAPI` 3.1.0 media type entry wrapping a [`SchemaObject`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MediaTypeObject {
    /// Schema defining the payload structure for this media type.
    pub schema: SchemaObject,
}

/// `additionalProperties` constraint on an `"object"` [`SchemaObject`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum AdditionalProperties {
    /// Boolean flag (`true` allows extra keys, `false` rejects unknown keys).
    Allowed(bool),
    /// Schema that every additional property value must satisfy.
    Schema(Box<SchemaObject>),
}

/// JSON Schema 2020-12 / `OpenAPI` 3.1.0 schema object.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SchemaObject {
    /// JSON Reference pointer (for example `#/components/schemas/EchoRequest`).
    #[serde(rename = "$ref", default, skip_serializing_if = "Option::is_none")]
    pub reference: Option<String>,
    /// JSON primitive/container type (`"string"`, `"integer"`, `"number"`, `"boolean"`, `"null"`, `"array"`, `"object"`).
    #[serde(rename = "type", default, skip_serializing_if = "Option::is_none")]
    pub schema_type: Option<String>,
    /// Optional schema format hint (for example `"int64"`, `"uint64"`, `"uuid"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub format: Option<String>,
    /// Optional human-readable schema description.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// Named properties for `"object"` schemas.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub properties: BTreeMap<String, Self>,
    /// Required property names for `"object"` schemas.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub required: Vec<String>,
    /// Policy or schema applied to object properties not listed in [`Self::properties`].
    #[serde(
        rename = "additionalProperties",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub additional_properties: Option<AdditionalProperties>,
    /// Element schema for `"array"` schemas.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub items: Option<Box<Self>>,
    /// Minimum Unicode scalar length for `"string"` schemas.
    #[serde(rename = "minLength", default, skip_serializing_if = "Option::is_none")]
    pub min_length: Option<usize>,
    /// Maximum Unicode scalar length for `"string"` schemas.
    #[serde(rename = "maxLength", default, skip_serializing_if = "Option::is_none")]
    pub max_length: Option<usize>,
    /// Inclusive lower bound for `"integer"` or `"number"` schemas.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub minimum: Option<serde_json::Number>,
    /// Inclusive upper bound for `"integer"` or `"number"` schemas.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub maximum: Option<serde_json::Number>,
    /// Minimum item count for `"array"` schemas.
    #[serde(rename = "minItems", default, skip_serializing_if = "Option::is_none")]
    pub min_items: Option<usize>,
    /// Maximum item count for `"array"` schemas.
    #[serde(rename = "maxItems", default, skip_serializing_if = "Option::is_none")]
    pub max_items: Option<usize>,
    /// Closed set of allowed JSON values (`enum` keyword).
    #[serde(rename = "enum", default, skip_serializing_if = "Vec::is_empty")]
    pub enum_values: Vec<serde_json::Value>,
    /// Optional default JSON value declared by this schema (`default` keyword).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default: Option<serde_json::Value>,
    /// Optional illustrative example JSON value declared by this schema (`example` keyword).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub example: Option<serde_json::Value>,
}

impl SchemaObject {
    /// Creates a `"string"` schema.
    pub fn string() -> Self {
        Self {
            schema_type: Some("string".to_owned()),
            ..Self::default()
        }
    }

    /// Creates an `"integer"` schema.
    pub fn integer() -> Self {
        Self {
            schema_type: Some("integer".to_owned()),
            ..Self::default()
        }
    }

    /// Creates a `"number"` schema.
    pub fn number() -> Self {
        Self {
            schema_type: Some("number".to_owned()),
            ..Self::default()
        }
    }

    /// Creates a `"boolean"` schema.
    pub fn boolean() -> Self {
        Self {
            schema_type: Some("boolean".to_owned()),
            ..Self::default()
        }
    }

    /// Creates a `"null"` schema.
    pub fn null() -> Self {
        Self {
            schema_type: Some("null".to_owned()),
            ..Self::default()
        }
    }

    /// Creates an `"array"` schema with element schema `items`.
    pub fn array(items: Self) -> Self {
        Self {
            schema_type: Some("array".to_owned()),
            items: Some(Box::new(items)),
            ..Self::default()
        }
    }

    /// Creates an `"object"` schema.
    pub fn object() -> Self {
        Self {
            schema_type: Some("object".to_owned()),
            ..Self::default()
        }
    }

    /// Creates a `$ref` schema pointing to `#/components/schemas/<name>`.
    pub fn component_ref(name: &str) -> Self {
        Self {
            reference: Some(format!("#/components/schemas/{name}")),
            ..Self::default()
        }
    }

    /// Sets the schema `format` hint.
    #[must_use]
    pub fn with_format(mut self, format: impl Into<String>) -> Self {
        self.format = Some(format.into());
        self
    }

    /// Sets the schema `description`.
    #[must_use]
    pub fn with_description(mut self, description: impl Into<String>) -> Self {
        self.description = Some(description.into());
        self
    }

    /// Adds a named property to an `"object"` schema, optionally marking it required.
    #[must_use]
    pub fn with_property(mut self, name: impl Into<String>, schema: Self, required: bool) -> Self {
        let prop_name = name.into();
        if required && !self.required.contains(&prop_name) {
            self.required.push(prop_name.clone());
        }
        self.properties.insert(prop_name, schema);
        self
    }

    /// Sets whether unlisted properties are allowed on an `"object"` schema.
    #[must_use]
    pub fn with_additional_properties(mut self, allowed: bool) -> Self {
        self.additional_properties = Some(AdditionalProperties::Allowed(allowed));
        self
    }

    /// Sets a schema applied to any unlisted property values on an `"object"` schema.
    #[must_use]
    pub fn with_additional_properties_schema(mut self, schema: Self) -> Self {
        self.additional_properties = Some(AdditionalProperties::Schema(Box::new(schema)));
        self
    }

    /// Sets the minimum Unicode scalar length for a `"string"` schema.
    #[must_use]
    pub const fn with_min_length(mut self, min_length: usize) -> Self {
        self.min_length = Some(min_length);
        self
    }

    /// Sets the maximum Unicode scalar length for a `"string"` schema.
    #[must_use]
    pub const fn with_max_length(mut self, max_length: usize) -> Self {
        self.max_length = Some(max_length);
        self
    }

    /// Sets the inclusive numeric lower bound (`minimum`) from an `f64` value.
    ///
    /// Non-finite values (`NaN`, `±inf`) are ignored.
    #[must_use]
    pub fn with_minimum(mut self, minimum: f64) -> Self {
        if let Some(num) = serde_json::Number::from_f64(minimum) {
            self.minimum = Some(num);
        }
        self
    }

    /// Sets the inclusive numeric lower bound (`minimum`) from an exact `i64`.
    #[must_use]
    pub fn with_minimum_int(mut self, minimum: i64) -> Self {
        self.minimum = Some(serde_json::Number::from(minimum));
        self
    }

    /// Sets the inclusive numeric upper bound (`maximum`) from an `f64` value.
    ///
    /// Non-finite values (`NaN`, `±inf`) are ignored.
    #[must_use]
    pub fn with_maximum(mut self, maximum: f64) -> Self {
        if let Some(num) = serde_json::Number::from_f64(maximum) {
            self.maximum = Some(num);
        }
        self
    }

    /// Sets the inclusive numeric upper bound (`maximum`) from an exact `i64`.
    #[must_use]
    pub fn with_maximum_int(mut self, maximum: i64) -> Self {
        self.maximum = Some(serde_json::Number::from(maximum));
        self
    }

    /// Sets the minimum element count (`minItems`) for an `"array"` schema.
    #[must_use]
    pub const fn with_min_items(mut self, min_items: usize) -> Self {
        self.min_items = Some(min_items);
        self
    }

    /// Sets the maximum element count (`maxItems`) for an `"array"` schema.
    #[must_use]
    pub const fn with_max_items(mut self, max_items: usize) -> Self {
        self.max_items = Some(max_items);
        self
    }

    /// Sets the allowed `enum` values for this schema.
    #[must_use]
    pub fn with_enum<I>(mut self, values: I) -> Self
    where
        I: IntoIterator<Item = serde_json::Value>,
    {
        self.enum_values = values.into_iter().collect();
        self
    }

    /// Convenience helper setting string `enum` values for this schema.
    #[must_use]
    pub fn with_enum_strings<I, S>(mut self, values: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.enum_values = values
            .into_iter()
            .map(|v| serde_json::Value::String(v.into()))
            .collect();
        self
    }

    /// Sets the `default` JSON value declared by this schema.
    #[must_use]
    pub fn with_default(mut self, value: serde_json::Value) -> Self {
        self.default = Some(value);
        self
    }

    /// Sets the `example` JSON value declared by this schema.
    #[must_use]
    pub fn with_example(mut self, value: serde_json::Value) -> Self {
        self.example = Some(value);
        self
    }
}

/// `OpenAPI` 3.1.0 reusable `components` container.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ComponentsObject {
    /// Reusable component schemas keyed by schema name.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub schemas: BTreeMap<String, SchemaObject>,
    /// Reusable security schemes keyed by scheme name.
    #[serde(
        rename = "securitySchemes",
        default,
        skip_serializing_if = "BTreeMap::is_empty"
    )]
    pub security_schemes: BTreeMap<String, SecurityScheme>,
}

impl ComponentsObject {
    /// Returns `true` when neither schemas nor security schemes are registered.
    pub fn is_empty(&self) -> bool {
        self.schemas.is_empty() && self.security_schemes.is_empty()
    }
}

/// `OpenAPI` 3.1.0 security scheme descriptor.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecurityScheme {
    #[serde(skip)]
    name: String,
    /// Security scheme type (for example `"http"` or `"apiKey"`).
    #[serde(rename = "type")]
    pub scheme_type: String,
    /// HTTP authentication scheme name (for example `"bearer"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scheme: Option<String>,
    /// Hint describing the bearer token format (for example `"JWT"`).
    #[serde(
        rename = "bearerFormat",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub bearer_format: Option<String>,
    /// Optional human-readable security scheme description.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
}

impl SecurityScheme {
    /// Creates an HTTP Bearer authentication security scheme registered under
    /// `name` (for example `"bearerAuth"`) with bearer format hint `bearer_format`
    /// (for example `"JWT"`).
    pub fn http_bearer(name: impl Into<String>, bearer_format: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            scheme_type: "http".to_owned(),
            scheme: Some("bearer".to_owned()),
            bearer_format: Some(bearer_format.into()),
            description: None,
        }
    }

    /// Sets a human-readable description on this security scheme.
    #[must_use]
    pub fn with_description(mut self, description: impl Into<String>) -> Self {
        self.description = Some(description.into());
        self
    }

    /// Returns the component key name associated with this security scheme.
    pub fn name(&self) -> &str {
        &self.name
    }
}
