//! Runtime JSON Schema 2020-12 validator and `OpenAPI` 3.1.0 document integrity
//! linter for `forge-openapi`.

use core::cmp::Ordering;
use core::fmt;
use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use serde_json::{Number, Value};

use crate::model::{
    AdditionalProperties, OpenApiDocument, OperationObject, ParameterLocation, PathItemObject,
    SchemaObject,
};

const COMPONENT_SCHEMA_REF_PREFIX: &str = "#/components/schemas/";
const MAX_VALIDATION_DEPTH: usize = 64;

/// Structured JSON Schema validation issue referencing an RFC 6901 JSON Pointer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ValidationIssue {
    /// RFC 6901 JSON Pointer to the failing value (empty string `""` for root,
    /// for example `"/items/0/price"`).
    pub pointer: String,
    /// Machine-readable constraint identifier (for example `"type"`, `"required"`,
    /// `"minimum"`, `"maxLength"`, `"additionalProperties"`, `"enum"`, `"$ref"`).
    pub rule: String,
    /// Human-readable diagnostic explanation of the failure.
    pub message: String,
}

impl ValidationIssue {
    /// Creates a new [`ValidationIssue`].
    pub fn new(
        pointer: impl Into<String>,
        rule: impl Into<String>,
        message: impl Into<String>,
    ) -> Self {
        Self {
            pointer: pointer.into(),
            rule: rule.into(),
            message: message.into(),
        }
    }
}

impl fmt::Display for ValidationIssue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let location = if self.pointer.is_empty() {
            "/"
        } else {
            &self.pointer
        };
        write!(f, "{location} [{}]: {}", self.rule, self.message)
    }
}

/// Runtime JSON Schema validator with `$ref` resolution against
/// `#/components/schemas/<Name>` and cycle/depth protection.
#[derive(Debug, Clone, Default)]
pub struct SchemaValidator<'a> {
    schemas: Option<&'a BTreeMap<String, SchemaObject>>,
}

impl<'a> SchemaValidator<'a> {
    /// Creates a standalone [`SchemaValidator`] without a component schema registry.
    pub const fn new() -> Self {
        Self { schemas: None }
    }

    /// Creates a [`SchemaValidator`] resolving `#/components/schemas/<Name>`
    /// pointers from `document`.
    pub fn from_document(document: &'a OpenApiDocument) -> Self {
        Self {
            schemas: document.components.as_ref().map(|c| &c.schemas),
        }
    }

    /// Creates a [`SchemaValidator`] backed by an explicit component schema map.
    pub const fn with_components(schemas: &'a BTreeMap<String, SchemaObject>) -> Self {
        Self {
            schemas: Some(schemas),
        }
    }

    /// Validates `value` against `schema`.
    ///
    /// # Errors
    ///
    /// Returns `Err(Vec<ValidationIssue>)` listing every detected constraint violation.
    pub fn validate(
        &self,
        schema: &SchemaObject,
        value: &Value,
    ) -> Result<(), Vec<ValidationIssue>> {
        let mut issues = Vec::new();
        let mut active_refs = Vec::new();
        self.validate_node(schema, value, "", 0, &mut active_refs, &mut issues);
        if issues.is_empty() {
            Ok(())
        } else {
            Err(issues)
        }
    }

    /// Validates `value` against the named component schema `#/components/schemas/<name>`.
    ///
    /// # Errors
    ///
    /// Returns `Err(Vec<ValidationIssue>)` if the named schema does not exist or `value`
    /// violates any schema constraint.
    pub fn validate_named(
        &self,
        schema_name: &str,
        value: &Value,
    ) -> Result<(), Vec<ValidationIssue>> {
        let ref_schema = SchemaObject::component_ref(schema_name);
        self.validate(&ref_schema, value)
    }

    fn validate_node<'s>(
        &'s self,
        schema: &'s SchemaObject,
        value: &Value,
        pointer: &str,
        depth: usize,
        active_refs: &mut Vec<&'s str>,
        issues: &mut Vec<ValidationIssue>,
    ) {
        if depth > MAX_VALIDATION_DEPTH {
            issues.push(ValidationIssue::new(
                pointer,
                "maxDepth",
                format!(
                    "schema validation exceeded maximum recursion depth ({MAX_VALIDATION_DEPTH})"
                ),
            ));
            return;
        }

        if let Some(ref_ptr) = schema.reference.as_deref() {
            if active_refs.contains(&ref_ptr) {
                issues.push(ValidationIssue::new(
                    pointer,
                    "$ref",
                    format!("cyclic $ref detected while resolving '{ref_ptr}'"),
                ));
                return;
            }
            if let Some(target) = self.resolve_component_ref(ref_ptr) {
                active_refs.push(ref_ptr);
                self.validate_node(target, value, pointer, depth + 1, active_refs, issues);
                active_refs.pop();
            } else {
                issues.push(ValidationIssue::new(
                    pointer,
                    "$ref",
                    format!("unresolved schema reference '{ref_ptr}'"),
                ));
                return;
            }
        }

        if let Some(expected_type) = schema.schema_type.as_deref()
            && !matches_schema_type(expected_type, value)
        {
            issues.push(ValidationIssue::new(
                pointer,
                "type",
                format!(
                    "expected type '{expected_type}', found '{}'",
                    json_value_type_name(value)
                ),
            ));
            return;
        }

        if !schema.enum_values.is_empty()
            && !schema
                .enum_values
                .iter()
                .any(|allowed| json_values_equal(allowed, value))
        {
            issues.push(ValidationIssue::new(
                pointer,
                "enum",
                "value is not one of the allowed enum variants",
            ));
        }

        match value {
            Value::String(text) => validate_string(schema, text, pointer, issues),
            Value::Number(num) => validate_number(schema, num, pointer, issues),
            Value::Array(items) => self.validate_array(schema, items, pointer, depth, issues),
            Value::Object(map) => self.validate_object(schema, map, pointer, depth, issues),
            Value::Null | Value::Bool(_) => {}
        }
    }

    fn validate_array(
        &self,
        schema: &SchemaObject,
        items: &[Value],
        pointer: &str,
        depth: usize,
        issues: &mut Vec<ValidationIssue>,
    ) {
        if let Some(min) = schema.min_items
            && items.len() < min
        {
            issues.push(ValidationIssue::new(
                pointer,
                "minItems",
                format!("array length {} is less than minItems {min}", items.len()),
            ));
        }

        if let Some(max) = schema.max_items
            && items.len() > max
        {
            issues.push(ValidationIssue::new(
                pointer,
                "maxItems",
                format!("array length {} exceeds maxItems {max}", items.len()),
            ));
        }

        if let Some(item_schema) = schema.items.as_deref() {
            for (idx, item) in items.iter().enumerate() {
                let child_pointer = format!("{pointer}/{idx}");
                let mut child_refs = Vec::new();
                self.validate_node(
                    item_schema,
                    item,
                    &child_pointer,
                    depth + 1,
                    &mut child_refs,
                    issues,
                );
            }
        }
    }

    fn validate_object(
        &self,
        schema: &SchemaObject,
        map: &serde_json::Map<String, Value>,
        pointer: &str,
        depth: usize,
        issues: &mut Vec<ValidationIssue>,
    ) {
        for req_name in &schema.required {
            if !map.contains_key(req_name) {
                issues.push(ValidationIssue::new(
                    append_json_pointer(pointer, req_name),
                    "required",
                    format!("missing required property '{req_name}'"),
                ));
            }
        }

        for (prop_name, prop_schema) in &schema.properties {
            if let Some(prop_val) = map.get(prop_name) {
                let child_pointer = append_json_pointer(pointer, prop_name);
                let mut child_refs = Vec::new();
                self.validate_node(
                    prop_schema,
                    prop_val,
                    &child_pointer,
                    depth + 1,
                    &mut child_refs,
                    issues,
                );
            }
        }

        match &schema.additional_properties {
            Some(AdditionalProperties::Allowed(false)) => {
                for key in map.keys() {
                    if !schema.properties.contains_key(key) {
                        issues.push(ValidationIssue::new(
                            append_json_pointer(pointer, key),
                            "additionalProperties",
                            format!("additional property '{key}' is not allowed"),
                        ));
                    }
                }
            }
            Some(AdditionalProperties::Schema(extra_schema)) => {
                for (key, val) in map {
                    if !schema.properties.contains_key(key) {
                        let child_pointer = append_json_pointer(pointer, key);
                        let mut child_refs = Vec::new();
                        self.validate_node(
                            extra_schema,
                            val,
                            &child_pointer,
                            depth + 1,
                            &mut child_refs,
                            issues,
                        );
                    }
                }
            }
            Some(AdditionalProperties::Allowed(true)) | None => {}
        }
    }

    fn resolve_component_ref(&self, reference: &str) -> Option<&'a SchemaObject> {
        let name = reference.strip_prefix(COMPONENT_SCHEMA_REF_PREFIX)?;
        if name.is_empty() || name.contains('/') {
            return None;
        }
        self.schemas?.get(name)
    }
}

fn validate_string(
    schema: &SchemaObject,
    text: &str,
    pointer: &str,
    issues: &mut Vec<ValidationIssue>,
) {
    let char_len = text.chars().count();
    if let Some(min) = schema.min_length
        && char_len < min
    {
        issues.push(ValidationIssue::new(
            pointer,
            "minLength",
            format!("string length {char_len} is less than minLength {min}"),
        ));
    }
    if let Some(max) = schema.max_length
        && char_len > max
    {
        issues.push(ValidationIssue::new(
            pointer,
            "maxLength",
            format!("string length {char_len} exceeds maxLength {max}"),
        ));
    }
}

fn validate_number(
    schema: &SchemaObject,
    num: &Number,
    pointer: &str,
    issues: &mut Vec<ValidationIssue>,
) {
    if let Some(min) = &schema.minimum
        && compare_json_numbers(num, min) == Some(Ordering::Less)
    {
        issues.push(ValidationIssue::new(
            pointer,
            "minimum",
            format!("value {num} is less than minimum {min}"),
        ));
    }
    if let Some(max) = &schema.maximum
        && compare_json_numbers(num, max) == Some(Ordering::Greater)
    {
        issues.push(ValidationIssue::new(
            pointer,
            "maximum",
            format!("value {num} exceeds maximum {max}"),
        ));
    }
}

fn matches_schema_type(expected: &str, value: &Value) -> bool {
    match expected {
        "object" => value.is_object(),
        "array" => value.is_array(),
        "string" => value.is_string(),
        "integer" => match value {
            Value::Number(num) => {
                num.is_i64()
                    || num.is_u64()
                    || num
                        .as_f64()
                        .is_some_and(|f| f.is_finite() && f.fract() == 0.0)
            }
            _ => false,
        },
        "number" => value.is_number(),
        "boolean" => value.is_boolean(),
        "null" => value.is_null(),
        _ => false,
    }
}

const fn json_value_type_name(value: &Value) -> &'static str {
    match value {
        Value::Null => "null",
        Value::Bool(_) => "boolean",
        Value::Number(_) => "number",
        Value::String(_) => "string",
        Value::Array(_) => "array",
        Value::Object(_) => "object",
    }
}

fn compare_json_numbers(lhs: &Number, rhs: &Number) -> Option<Ordering> {
    if let (Some(a), Some(b)) = (number_to_i128(lhs), number_to_i128(rhs)) {
        return Some(a.cmp(&b));
    }
    let a = lhs.as_f64()?;
    let b = rhs.as_f64()?;
    a.partial_cmp(&b)
}

fn number_to_i128(num: &Number) -> Option<i128> {
    if let Some(v) = num.as_i64() {
        Some(i128::from(v))
    } else {
        num.as_u64().map(i128::from)
    }
}

fn json_values_equal(lhs: &Value, rhs: &Value) -> bool {
    match (lhs, rhs) {
        (Value::Number(a), Value::Number(b)) => compare_json_numbers(a, b) == Some(Ordering::Equal),
        (Value::Array(a), Value::Array(b)) => {
            a.len() == b.len() && a.iter().zip(b.iter()).all(|(x, y)| json_values_equal(x, y))
        }
        (Value::Object(a), Value::Object(b)) => {
            a.len() == b.len()
                && a.iter()
                    .all(|(k, v)| b.get(k).is_some_and(|bv| json_values_equal(v, bv)))
        }
        _ => lhs == rhs,
    }
}

/// Appends `segment` to an RFC 6901 JSON Pointer, escaping `~` (`~0`) and `/` (`~1`).
pub fn append_json_pointer(base: &str, segment: &str) -> String {
    let mut escaped = String::with_capacity(base.len() + segment.len() + 1);
    escaped.push_str(base);
    escaped.push('/');
    for ch in segment.chars() {
        match ch {
            '~' => escaped.push_str("~0"),
            '/' => escaped.push_str("~1"),
            other => escaped.push(other),
        }
    }
    escaped
}

/// Structural integrity issue detected while linting an [`OpenApiDocument`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DocumentIssue {
    /// RFC 6901-style location pointer inside the `OpenAPI` document.
    pub location: String,
    /// Machine-readable diagnostic code (for example `"empty_title"`,
    /// `"empty_version"`, `"duplicate_operation_id"`, `"invalid_path_template"`,
    /// `"missing_path_param"`, `"undeclared_path_param"`, `"dangling_ref"`).
    pub code: String,
    /// Human-readable explanation of the document integrity error.
    pub message: String,
}

impl DocumentIssue {
    /// Creates a new [`DocumentIssue`].
    pub fn new(
        location: impl Into<String>,
        code: impl Into<String>,
        message: impl Into<String>,
    ) -> Self {
        Self {
            location: location.into(),
            code: code.into(),
            message: message.into(),
        }
    }
}

impl fmt::Display for DocumentIssue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} [{}]: {}", self.location, self.code, self.message)
    }
}

/// Validates the structural integrity of an `OpenAPI` 3.1.0 [`OpenApiDocument`].
///
/// Checks:
/// - Non-empty `openapi` version, `info.title`, and `info.version`.
/// - Unique, non-empty `operationId` values across all paths and HTTP methods.
/// - Valid `{param}` path-template syntax matching declared `in: "path"` operation
///   parameters (both missing and undeclared path parameters are flagged, as well
///   as path parameters with `required == false`).
/// - Zero dangling `$ref` pointers across component schemas, parameters, request
///   bodies, and responses.
/// - Zero dangling security scheme references in operation `security` requirements.
///
/// # Errors
///
/// Returns `Err(Vec<DocumentIssue>)` listing every detected integrity issue.
pub fn validate_document(document: &OpenApiDocument) -> Result<(), Vec<DocumentIssue>> {
    let mut issues = Vec::new();

    if document.openapi.trim().is_empty() {
        issues.push(DocumentIssue::new(
            "/openapi",
            "empty_openapi_version",
            "openapi version string must not be empty",
        ));
    }

    if document.info.title.trim().is_empty() {
        issues.push(DocumentIssue::new(
            "/info/title",
            "empty_title",
            "info.title must not be empty",
        ));
    }

    if document.info.version.trim().is_empty() {
        issues.push(DocumentIssue::new(
            "/info/version",
            "empty_version",
            "info.version must not be empty",
        ));
    }

    let empty_schemas = BTreeMap::new();
    let schemas = document
        .components
        .as_ref()
        .map_or(&empty_schemas, |c| &c.schemas);
    let empty_security = BTreeMap::new();
    let security_schemes = document
        .components
        .as_ref()
        .map_or(&empty_security, |c| &c.security_schemes);

    for (schema_name, schema) in schemas {
        let loc = append_json_pointer("/components/schemas", schema_name);
        lint_schema_refs(schema, &loc, schemas, &mut issues);
    }

    let mut seen_operation_ids: BTreeMap<String, String> = BTreeMap::new();

    for (path_template, path_item) in &document.paths {
        let path_loc = append_json_pointer("/paths", path_template);
        let template_params = parse_path_template_params(path_template, &path_loc, &mut issues);

        for (method_name, operation) in iter_path_operations(path_item) {
            let op_loc = append_json_pointer(&path_loc, method_name);
            lint_operation(
                operation,
                &op_loc,
                &template_params,
                schemas,
                security_schemes,
                &mut seen_operation_ids,
                &mut issues,
            );
        }
    }

    if issues.is_empty() {
        Ok(())
    } else {
        Err(issues)
    }
}

fn iter_path_operations(path_item: &PathItemObject) -> Vec<(&'static str, &OperationObject)> {
    let mut ops = Vec::new();
    if let Some(op) = &path_item.get {
        ops.push(("get", op));
    }
    if let Some(op) = &path_item.post {
        ops.push(("post", op));
    }
    if let Some(op) = &path_item.put {
        ops.push(("put", op));
    }
    if let Some(op) = &path_item.delete {
        ops.push(("delete", op));
    }
    if let Some(op) = &path_item.patch {
        ops.push(("patch", op));
    }
    ops
}

fn parse_path_template_params(
    template: &str,
    path_loc: &str,
    issues: &mut Vec<DocumentIssue>,
) -> BTreeSet<String> {
    let mut params = BTreeSet::new();

    if !template.starts_with('/') {
        issues.push(DocumentIssue::new(
            path_loc,
            "invalid_path_template",
            format!("path template '{template}' must start with '/'"),
        ));
    }

    let mut chars = template.chars().peekable();
    while let Some(ch) = chars.next() {
        match ch {
            '{' => {
                let mut name = String::new();
                let mut closed = false;
                for inner in chars.by_ref() {
                    if inner == '}' {
                        closed = true;
                        break;
                    }
                    if inner == '{' {
                        issues.push(DocumentIssue::new(
                            path_loc,
                            "invalid_path_template",
                            format!("nested '{{' in path template '{template}'"),
                        ));
                        break;
                    }
                    name.push(inner);
                }

                if !closed {
                    issues.push(DocumentIssue::new(
                        path_loc,
                        "invalid_path_template",
                        format!("unclosed '{{' in path template '{template}'"),
                    ));
                } else if name.trim().is_empty() || name.contains('/') {
                    issues.push(DocumentIssue::new(
                        path_loc,
                        "invalid_path_template",
                        format!("invalid parameter placeholder '{{{name}}}' in path template '{template}'"),
                    ));
                } else if !params.insert(name.clone()) {
                    issues.push(DocumentIssue::new(
                        path_loc,
                        "invalid_path_template",
                        format!(
                            "duplicate path parameter '{{{name}}}' in path template '{template}'"
                        ),
                    ));
                }
            }
            '}' => {
                issues.push(DocumentIssue::new(
                    path_loc,
                    "invalid_path_template",
                    format!("unmatched '}}' in path template '{template}'"),
                ));
            }
            _ => {}
        }
    }

    params
}

fn lint_operation(
    operation: &OperationObject,
    op_loc: &str,
    template_params: &BTreeSet<String>,
    schemas: &BTreeMap<String, SchemaObject>,
    security_schemes: &BTreeMap<String, crate::model::SecurityScheme>,
    seen_operation_ids: &mut BTreeMap<String, String>,
    issues: &mut Vec<DocumentIssue>,
) {
    if let Some(op_id) = &operation.operation_id {
        let id_loc = format!("{op_loc}/operationId");
        if op_id.trim().is_empty() {
            issues.push(DocumentIssue::new(
                id_loc,
                "empty_operation_id",
                "operationId must not be empty when specified",
            ));
        } else if let Some(first_loc) = seen_operation_ids.get(op_id) {
            issues.push(DocumentIssue::new(
                id_loc,
                "duplicate_operation_id",
                format!("duplicate operationId '{op_id}' (already defined at {first_loc})"),
            ));
        } else {
            seen_operation_ids.insert(op_id.clone(), op_loc.to_owned());
        }
    }

    let mut declared_path_params = BTreeSet::new();
    for (idx, param) in operation.parameters.iter().enumerate() {
        let param_loc = format!("{op_loc}/parameters/{idx}");
        if param.location == ParameterLocation::Path {
            if !param.required {
                issues.push(DocumentIssue::new(
                    format!("{param_loc}/required"),
                    "path_param_not_required",
                    format!("path parameter '{}' must have required=true", param.name),
                ));
            }
            if !template_params.contains(&param.name) {
                issues.push(DocumentIssue::new(
                    param_loc.clone(),
                    "undeclared_path_param",
                    format!(
                        "operation declares path parameter '{}' not present in path template",
                        param.name
                    ),
                ));
            }
            declared_path_params.insert(param.name.clone());
        }
        lint_schema_refs(
            &param.schema,
            &format!("{param_loc}/schema"),
            schemas,
            issues,
        );
    }

    for expected in template_params {
        if !declared_path_params.contains(expected) {
            issues.push(DocumentIssue::new(
                format!("{op_loc}/parameters"),
                "missing_path_param",
                format!(
                    "path template parameter '{{{expected}}}' is missing a matching in=\"path\" parameter declaration"
                ),
            ));
        }
    }

    if let Some(req_body) = &operation.request_body {
        for (media_type, media_obj) in &req_body.content {
            let loc = append_json_pointer(&format!("{op_loc}/requestBody/content"), media_type);
            lint_schema_refs(&media_obj.schema, &format!("{loc}/schema"), schemas, issues);
        }
    }

    for (status, response) in &operation.responses {
        let resp_loc = append_json_pointer(&format!("{op_loc}/responses"), status);
        for (media_type, media_obj) in &response.content {
            let loc = append_json_pointer(&format!("{resp_loc}/content"), media_type);
            lint_schema_refs(&media_obj.schema, &format!("{loc}/schema"), schemas, issues);
        }
    }

    for (idx, req) in operation.security.iter().enumerate() {
        for scheme_name in req.keys() {
            if !security_schemes.contains_key(scheme_name) {
                issues.push(DocumentIssue::new(
                    format!("{op_loc}/security/{idx}"),
                    "dangling_security_scheme",
                    format!("security requirement references unknown scheme '{scheme_name}'"),
                ));
            }
        }
    }
}

fn lint_schema_refs(
    schema: &SchemaObject,
    location: &str,
    schemas: &BTreeMap<String, SchemaObject>,
    issues: &mut Vec<DocumentIssue>,
) {
    if let Some(ref_ptr) = schema.reference.as_deref() {
        let valid = ref_ptr
            .strip_prefix(COMPONENT_SCHEMA_REF_PREFIX)
            .is_some_and(|name| {
                !name.is_empty() && !name.contains('/') && schemas.contains_key(name)
            });
        if !valid {
            issues.push(DocumentIssue::new(
                format!("{location}/$ref"),
                "dangling_ref",
                format!("dangling or unsupported schema reference '{ref_ptr}'"),
            ));
        }
    }

    for (prop_name, prop_schema) in &schema.properties {
        let prop_loc = append_json_pointer(&format!("{location}/properties"), prop_name);
        lint_schema_refs(prop_schema, &prop_loc, schemas, issues);
    }

    if let Some(item_schema) = schema.items.as_deref() {
        lint_schema_refs(item_schema, &format!("{location}/items"), schemas, issues);
    }

    if let Some(AdditionalProperties::Schema(extra_schema)) = &schema.additional_properties {
        lint_schema_refs(
            extra_schema,
            &format!("{location}/additionalProperties"),
            schemas,
            issues,
        );
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use crate::{OpenApiBuilder, OperationObject, ParameterObject, SecurityScheme};

    use super::*;

    fn build_order_schema() -> SchemaObject {
        SchemaObject::object()
            .with_additional_properties(false)
            .with_property(
                "customer",
                SchemaObject::string().with_min_length(2).with_max_length(8),
                true,
            )
            .with_property(
                "status",
                SchemaObject::string().with_enum_strings(["draft", "submitted", "paid"]),
                true,
            )
            .with_property("urgent", SchemaObject::boolean(), false)
            .with_property("note", SchemaObject::null(), false)
            .with_property(
                "items",
                SchemaObject::array(
                    SchemaObject::object()
                        .with_additional_properties(false)
                        .with_property(
                            "qty",
                            SchemaObject::integer()
                                .with_minimum_int(1)
                                .with_maximum_int(100),
                            true,
                        )
                        .with_property(
                            "price",
                            SchemaObject::number().with_minimum(0.0).with_maximum(999.5),
                            true,
                        ),
                )
                .with_min_items(1)
                .with_max_items(3),
                true,
            )
    }

    #[test]
    fn validates_primitives_ranges_lengths_enums_arrays_objects_and_additional_properties() {
        let order_schema = build_order_schema();
        let validator = SchemaValidator::new();

        let valid = json!({
            "customer": "Enes",
            "status": "paid",
            "urgent": true,
            "note": null,
            "items": [{ "qty": 2, "price": 19.99 }]
        });
        assert!(validator.validate(&order_schema, &valid).is_ok());

        let invalid = json!({
            "customer": "A",
            "status": "cancelled",
            "urgent": "yes",
            "note": "not-null",
            "extra_field": 123,
            "items": [{ "qty": 1.5, "price": -5.0, "unknown": true }]
        });
        let issues = validator
            .validate(&order_schema, &invalid)
            .err()
            .unwrap_or_default();

        for (pointer, rule) in [
            ("/customer", "minLength"),
            ("/status", "enum"),
            ("/urgent", "type"),
            ("/note", "type"),
            ("/extra_field", "additionalProperties"),
            ("/items/0/qty", "type"),
            ("/items/0/price", "minimum"),
            ("/items/0/unknown", "additionalProperties"),
        ] {
            assert!(
                issues
                    .iter()
                    .any(|i| i.pointer == pointer && i.rule == rule),
                "expected ({pointer}, {rule}) in {issues:?}"
            );
        }
    }

    #[test]
    fn validates_required_max_length_max_items_and_rfc6901_pointer_escaping() {
        let schema = SchemaObject::object()
            .with_property("a/b~c", SchemaObject::string().with_max_length(3), true)
            .with_property(
                "tags",
                SchemaObject::array(SchemaObject::string())
                    .with_min_items(1)
                    .with_max_items(2),
                true,
            );
        let validator = SchemaValidator::new();

        let missing = validator
            .validate(&schema, &json!({}))
            .err()
            .unwrap_or_default();
        assert!(
            missing
                .iter()
                .any(|i| i.pointer == "/a~1b~0c" && i.rule == "required"),
            "expected escaped pointer /a~1b~0c: {missing:?}"
        );
        assert!(
            missing
                .iter()
                .any(|i| i.pointer == "/tags" && i.rule == "required"),
            "expected required issue on /tags: {missing:?}"
        );

        let oversized = validator
            .validate(
                &schema,
                &json!({
                    "a/b~c": "toolong",
                    "tags": ["one", "two", "three"]
                }),
            )
            .err()
            .unwrap_or_default();
        assert!(
            oversized
                .iter()
                .any(|i| i.pointer == "/a~1b~0c" && i.rule == "maxLength")
        );
        assert!(
            oversized
                .iter()
                .any(|i| i.pointer == "/tags" && i.rule == "maxItems")
        );
    }

    #[test]
    fn resolves_component_refs_supports_recursive_trees_and_guards_ref_cycles() {
        let tree_node = SchemaObject::object()
            .with_property("name", SchemaObject::string().with_min_length(1), true)
            .with_property(
                "children",
                SchemaObject::array(SchemaObject::component_ref("TreeNode")),
                false,
            );

        let doc = OpenApiBuilder::new("Ref API", "1.0.0")
            .schema("TreeNode", tree_node)
            .schema("CycleA", SchemaObject::component_ref("CycleB"))
            .schema("CycleB", SchemaObject::component_ref("CycleA"))
            .build();

        let validator = SchemaValidator::from_document(&doc);

        // Valid recursive tree
        let valid_tree = json!({
            "name": "root",
            "children": [
                { "name": "leaf-1" },
                { "name": "branch", "children": [{ "name": "leaf-2" }] }
            ]
        });
        assert!(validator.validate_named("TreeNode", &valid_tree).is_ok());

        // Invalid nested leaf produces deep RFC 6901 pointer
        let bad_tree = json!({
            "name": "root",
            "children": [
                { "name": "branch", "children": [{ "name": "" }] }
            ]
        });
        let tree_issues = validator
            .validate_named("TreeNode", &bad_tree)
            .err()
            .unwrap_or_default();
        assert!(
            tree_issues
                .iter()
                .any(|i| i.pointer == "/children/0/children/0/name" && i.rule == "minLength"),
            "expected deep pointer issue: {tree_issues:?}"
        );

        // Direct $ref cycle terminates cleanly with $ref issue
        let cycle_issues = validator
            .validate_named("CycleA", &json!({}))
            .err()
            .unwrap_or_default();
        assert!(
            cycle_issues
                .iter()
                .any(|i| i.rule == "$ref" && i.message.contains("cyclic")),
            "expected cyclic $ref issue: {cycle_issues:?}"
        );

        // Missing $ref reports unresolved reference
        let missing_issues = validator
            .validate_named("DoesNotExist", &json!({}))
            .err()
            .unwrap_or_default();
        assert!(
            missing_issues
                .iter()
                .any(|i| i.rule == "$ref" && i.message.contains("unresolved")),
            "expected unresolved $ref issue: {missing_issues:?}"
        );
    }

    #[test]
    fn document_linter_accepts_valid_doc_and_detects_all_integrity_errors() {
        let valid_doc = OpenApiBuilder::new("Orders API", "1.2.0")
            .schema(
                "Order",
                SchemaObject::object().with_property("id", SchemaObject::string(), true),
            )
            .add_security_scheme(SecurityScheme::http_bearer("bearerAuth", "JWT"))
            .get(
                "/orders/{orderId}",
                OperationObject::new("Fetch order")
                    .with_operation_id("getOrder")
                    .require_bearer_auth("bearerAuth")
                    .with_parameter(ParameterObject::path("orderId", SchemaObject::string()))
                    .with_json_response("200", "Order", SchemaObject::component_ref("Order")),
            )
            .build();
        assert!(validate_document(&valid_doc).is_ok());

        // Build a broken document exercising every lint rule
        let broken_doc = OpenApiBuilder::new("   ", "")
            .schema("BrokenWrapper", SchemaObject::component_ref("MissingInner"))
            .get(
                "/orders/{orderId}",
                OperationObject::new("Op 1")
                    .with_operation_id("dupOp")
                    .with_parameter(ParameterObject::path("wrongParam", SchemaObject::string()))
                    .require_bearer_auth("missingAuth")
                    .with_json_response("200", "Bad ref", SchemaObject::component_ref("Ghost")),
            )
            .post(
                "relative/{bad",
                OperationObject::new("Op 2")
                    .with_operation_id("dupOp")
                    .with_json_request_body("Body", true, SchemaObject::component_ref("GhostBody")),
            )
            .build();

        let issues = validate_document(&broken_doc).err().unwrap_or_default();
        for expected_code in [
            "empty_title",
            "empty_version",
            "duplicate_operation_id",
            "missing_path_param",
            "undeclared_path_param",
            "invalid_path_template",
            "dangling_ref",
            "dangling_security_scheme",
        ] {
            assert!(
                issues.iter().any(|i| i.code == expected_code),
                "expected lint code '{expected_code}' in {issues:?}"
            );
        }
    }
}
