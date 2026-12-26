//! Fluent builder for constructing deterministic `OpenAPI` 3.1.0 documents.

use std::collections::BTreeMap;

use crate::model::{
    ComponentsObject, HttpMethod, InfoObject, OPENAPI_VERSION, OpenApiDocument, OperationObject,
    PathItemObject, SchemaObject, SecurityScheme, ServerObject,
};

/// Fluent builder for creating an [`OpenApiDocument`] targeting `OpenAPI` `3.1.0`.
#[derive(Debug, Clone)]
pub struct OpenApiBuilder {
    info: InfoObject,
    servers: Vec<ServerObject>,
    paths: BTreeMap<String, PathItemObject>,
    components: ComponentsObject,
}

impl OpenApiBuilder {
    /// Creates a new [`OpenApiBuilder`] with API `title` and `version`.
    pub fn new(title: impl Into<String>, version: impl Into<String>) -> Self {
        Self {
            info: InfoObject {
                title: title.into(),
                version: version.into(),
                description: None,
            },
            servers: Vec::new(),
            paths: BTreeMap::new(),
            components: ComponentsObject::default(),
        }
    }

    /// Sets the API description in `info.description`.
    #[must_use]
    pub fn description(mut self, description: impl Into<String>) -> Self {
        self.info.description = Some(description.into());
        self
    }

    /// Appends a server entry to the top-level `servers` array.
    #[must_use]
    pub fn server(mut self, url: impl Into<String>, description: Option<String>) -> Self {
        self.servers.push(ServerObject {
            url: url.into(),
            description,
        });
        self
    }

    /// Registers a reusable schema under `components.schemas.<name>`.
    #[must_use]
    pub fn schema(mut self, name: impl Into<String>, schema: SchemaObject) -> Self {
        self.components.schemas.insert(name.into(), schema);
        self
    }

    /// Registers a [`SecurityScheme`] under `components.securitySchemes` using
    /// its built-in [`SecurityScheme::name`].
    #[must_use]
    pub fn add_security_scheme(mut self, scheme: SecurityScheme) -> Self {
        let key = scheme.name().to_owned();
        self.components.security_schemes.insert(key, scheme);
        self
    }

    /// Registers a [`SecurityScheme`] under an explicit component key `name`.
    #[must_use]
    pub fn security_scheme(mut self, name: impl Into<String>, scheme: SecurityScheme) -> Self {
        self.components.security_schemes.insert(name.into(), scheme);
        self
    }

    /// Registers an [`OperationObject`] for `path` and `method`.
    #[must_use]
    pub fn path_operation(
        mut self,
        path: impl Into<String>,
        method: HttpMethod,
        operation: OperationObject,
    ) -> Self {
        let entry = self.paths.entry(path.into()).or_default();
        entry.set_operation(method, operation);
        self
    }

    /// Registers a `GET` [`OperationObject`] for `path`.
    #[must_use]
    pub fn get(self, path: impl Into<String>, operation: OperationObject) -> Self {
        self.path_operation(path, HttpMethod::Get, operation)
    }

    /// Registers a `POST` [`OperationObject`] for `path`.
    #[must_use]
    pub fn post(self, path: impl Into<String>, operation: OperationObject) -> Self {
        self.path_operation(path, HttpMethod::Post, operation)
    }

    /// Registers a `PUT` [`OperationObject`] for `path`.
    #[must_use]
    pub fn put(self, path: impl Into<String>, operation: OperationObject) -> Self {
        self.path_operation(path, HttpMethod::Put, operation)
    }

    /// Registers a `DELETE` [`OperationObject`] for `path`.
    #[must_use]
    pub fn delete(self, path: impl Into<String>, operation: OperationObject) -> Self {
        self.path_operation(path, HttpMethod::Delete, operation)
    }

    /// Registers a `PATCH` [`OperationObject`] for `path`.
    #[must_use]
    pub fn patch(self, path: impl Into<String>, operation: OperationObject) -> Self {
        self.path_operation(path, HttpMethod::Patch, operation)
    }

    /// Finalizes and returns the [`OpenApiDocument`] pinned to `OpenAPI` `3.1.0`.
    pub fn build(self) -> OpenApiDocument {
        let components = if self.components.is_empty() {
            None
        } else {
            Some(self.components)
        };
        OpenApiDocument {
            openapi: OPENAPI_VERSION.to_owned(),
            info: self.info,
            servers: self.servers,
            paths: self.paths,
            components,
        }
    }
}
