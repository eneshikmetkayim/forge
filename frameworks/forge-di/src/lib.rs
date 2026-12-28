//! Idiomatic Rust dependency injection container for FORGE applications.
//!
//! `forge-di` sits in Layer 4 (`frameworks/`) of the FORGE dependency graph and
//! provides an `Arc`-based, thread-safe, zero-unsafe equivalent of
//! `Microsoft.Extensions.DependencyInjection`:
//!
//! - Three explicit lifetimes via [`ServiceLifetime`]: [`ServiceLifetime::Singleton`],
//!   [`ServiceLifetime::Scoped`], and [`ServiceLifetime::Transient`].
//! - Registration of both concrete types (`T: Send + Sync + 'static`) and trait
//!   objects (`dyn MyService + Send + Sync`) via [`ServiceCollection`].
//! - Keyed service registrations (`.NET 8/10` parity) via
//!   [`ServiceCollection::add_singleton_keyed`], [`ServiceCollection::add_scoped_keyed`],
//!   [`ServiceCollection::add_transient_keyed`], and `resolve_keyed` / `try_resolve_keyed`.
//! - Multi-registration collections (`.NET IEnumerable<IService>` equivalent) via
//!   [`ServiceCollection::add_collection_singleton`] and `resolve_all`, preserving
//!   exact registration order.
//! - Startup container graph validation via [`ServiceCollection::validate`] and
//!   [`ServiceProvider::validate`] enforcing missing-dependency, cycle, and
//!   captive-dependency (`Singleton -> Scoped`) rules before serving requests.
//! - Hierarchical resolution via [`ServiceProvider`] and [`ServiceScope`] with
//!   automatic runtime circular dependency detection and scoped-from-root / captive
//!   dependency guards.
//!
//! # Examples
//!
//! ```
//! use std::sync::Arc;
//! use forge_di::ServiceCollection;
//!
//! trait Greeter: Send + Sync {
//!     fn greet(&self, name: &str) -> String;
//! }
//!
//! struct FormalGreeter;
//! impl Greeter for FormalGreeter {
//!     fn greet(&self, name: &str) -> String {
//!         format!("Hello, {name}.")
//!     }
//! }
//!
//! let mut services = ServiceCollection::new();
//! services.add_singleton_instance::<dyn Greeter + Send + Sync>(Arc::new(FormalGreeter));
//!
//! let provider = services.build();
//! let greeter = provider.resolve::<dyn Greeter + Send + Sync>()?;
//! assert_eq!(greeter.greet("FORGE"), "Hello, FORGE.");
//! # Ok::<(), forge_foundation::ForgeError>(())
//! ```

#![forbid(unsafe_code)]
#![deny(missing_docs)]

use core::any::{Any, TypeId, type_name};
use core::fmt;
use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex, PoisonError};

use forge_foundation::{ErrorCode, ErrorDomain, ForgeError, Result};

/// Error code returned when a requested service type is not registered.
pub const ERR_SERVICE_NOT_REGISTERED: ErrorCode = ErrorCode::new(ErrorDomain::Foundation, 300);
/// Error code returned when a circular service dependency graph is detected.
pub const ERR_CIRCULAR_DEPENDENCY: ErrorCode = ErrorCode::new(ErrorDomain::Foundation, 301);
/// Error code returned when a scoped service is resolved outside a [`ServiceScope`].
pub const ERR_SCOPED_FROM_ROOT: ErrorCode = ErrorCode::new(ErrorDomain::Foundation, 302);
/// Error code returned on an internal service type downcast mismatch.
pub const ERR_INTERNAL_TYPE_MISMATCH: ErrorCode = ErrorCode::new(ErrorDomain::Foundation, 303);
/// Error code returned when a keyed DI operation receives an empty or blank key.
pub const ERR_INVALID_SERVICE_KEY: ErrorCode = ErrorCode::new(ErrorDomain::Foundation, 304);
/// Error code returned when startup container validation detects a captive dependency
/// (for example, a [`ServiceLifetime::Singleton`] depending on a [`ServiceLifetime::Scoped`] service).
pub const ERR_CAPTIVE_DEPENDENCY: ErrorCode = ErrorCode::new(ErrorDomain::Foundation, 305);

type AnyArc = Box<dyn Any + Send + Sync>;
type ServiceFactory = Arc<dyn Fn(&ServiceResolver<'_>) -> Result<AnyArc> + Send + Sync>;
type ScopeDisposer = Box<dyn FnOnce() + Send + 'static>;

/// Lifetime policy controlling how service instances are created and cached.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ServiceLifetime {
    /// One shared instance created lazily (or supplied directly) for the lifetime
    /// of the [`ServiceProvider`] and all child [`ServiceScope`]s.
    Singleton,
    /// One shared instance per [`ServiceScope`], isolated across sibling scopes.
    ///
    /// Resolving a `Scoped` service directly from the root [`ServiceProvider`] or
    /// from inside a `Singleton` factory is rejected with [`ERR_SCOPED_FROM_ROOT`].
    Scoped,
    /// A brand-new instance constructed on every resolution call.
    Transient,
}

impl fmt::Display for ServiceLifetime {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Singleton => f.write_str("singleton"),
            Self::Scoped => f.write_str("scoped"),
            Self::Transient => f.write_str("transient"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum ServiceSlot {
    Unkeyed(TypeId),
    Keyed(TypeId, String),
    Collection(TypeId),
}

#[derive(Debug, Clone)]
struct DeclaredEdge {
    target: ServiceSlot,
    target_name: &'static str,
}

#[derive(Debug, Clone)]
struct DeclaredServiceMeta {
    type_name: &'static str,
    lifetime: ServiceLifetime,
}

struct ServiceDescriptor {
    type_name: &'static str,
    lifetime: ServiceLifetime,
    factory: ServiceFactory,
    prebuilt: Option<AnyArc>,
}

fn validate_service_key(key: &str) -> Result<()> {
    if key.trim().is_empty() {
        return Err(ForgeError::new(
            ERR_INVALID_SERVICE_KEY,
            "keyed service key must not be empty or whitespace",
        ));
    }
    Ok(())
}

fn format_slot_label(slot: &ServiceSlot, name: &'static str) -> String {
    match slot {
        ServiceSlot::Unkeyed(_) => name.to_owned(),
        ServiceSlot::Keyed(_, key) => format!("{name}[key=\"{key}\"]"),
        ServiceSlot::Collection(_) => format!("collection<{name}>"),
    }
}

/// Mutable registry used to configure service lifetimes and factories before
/// building an immutable [`ServiceProvider`].
///
/// Registering the same service type (or `(type, key)` pair) more than once
/// replaces the earlier descriptor. Multi-registrations added via
/// [`Self::add_collection_singleton`] accumulate in registration order.
#[derive(Default)]
pub struct ServiceCollection {
    descriptors: HashMap<TypeId, ServiceDescriptor>,
    keyed_descriptors: HashMap<(TypeId, String), ServiceDescriptor>,
    collection_descriptors: HashMap<TypeId, Vec<ServiceDescriptor>>,
    declared_dependencies: HashMap<ServiceSlot, Vec<DeclaredEdge>>,
    declared_owner_names: HashMap<ServiceSlot, &'static str>,
}

impl ServiceCollection {
    /// Creates an empty [`ServiceCollection`].
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers a pre-built singleton instance for concrete or trait-object type `T`.
    pub fn add_singleton_instance<T>(&mut self, instance: Arc<T>) -> &mut Self
    where
        T: ?Sized + Send + Sync + 'static,
    {
        let type_id = TypeId::of::<T>();
        let cached = Arc::clone(&instance);
        let factory: ServiceFactory = Arc::new(move |_resolver| Ok(Box::new(Arc::clone(&cached))));
        self.descriptors.insert(
            type_id,
            ServiceDescriptor {
                type_name: type_name::<T>(),
                lifetime: ServiceLifetime::Singleton,
                factory,
                prebuilt: Some(Box::new(instance)),
            },
        );
        self
    }

    /// Registers a lazily-constructed singleton service factory for `T`.
    pub fn add_singleton<T, F>(&mut self, factory: F) -> &mut Self
    where
        T: ?Sized + Send + Sync + 'static,
        F: Fn(&ServiceResolver<'_>) -> Result<Arc<T>> + Send + Sync + 'static,
    {
        self.register_factory(ServiceLifetime::Singleton, factory)
    }

    /// Registers a scoped service factory for `T` (one shared instance per [`ServiceScope`]).
    pub fn add_scoped<T, F>(&mut self, factory: F) -> &mut Self
    where
        T: ?Sized + Send + Sync + 'static,
        F: Fn(&ServiceResolver<'_>) -> Result<Arc<T>> + Send + Sync + 'static,
    {
        self.register_factory(ServiceLifetime::Scoped, factory)
    }

    /// Registers a transient service factory for `T` (fresh instance per resolution).
    pub fn add_transient<T, F>(&mut self, factory: F) -> &mut Self
    where
        T: ?Sized + Send + Sync + 'static,
        F: Fn(&ServiceResolver<'_>) -> Result<Arc<T>> + Send + Sync + 'static,
    {
        self.register_factory(ServiceLifetime::Transient, factory)
    }

    /// Wraps an already-registered service `T` (Singleton, Scoped, or Transient)
    /// with an outer decorator closure in deterministic registration order.
    ///
    /// Repeated calls to [`Self::decorate`] chain outermost-last: the first
    /// decorator wraps the base registration, the second wraps the first
    /// decorator, and so on. Preserves the underlying service's
    /// [`ServiceLifetime`], circular-dependency detection, and captive-dependency
    /// lifetime enforcement.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_SERVICE_NOT_REGISTERED`] if `T` is not currently registered.
    pub fn decorate<T, F>(&mut self, decorator: F) -> Result<&mut Self>
    where
        T: ?Sized + Send + Sync + 'static,
        F: Fn(Arc<T>, &ServiceResolver<'_>) -> Result<Arc<T>> + Send + Sync + 'static,
    {
        let type_id = TypeId::of::<T>();
        let Some(descriptor) = self.descriptors.get_mut(&type_id) else {
            return Err(ForgeError::new(
                ERR_SERVICE_NOT_REGISTERED,
                format!(
                    "cannot decorate unregistered service '{}'",
                    type_name::<T>()
                ),
            )
            .with_context(type_name::<T>()));
        };

        let inner_factory = Arc::clone(&descriptor.factory);
        let expected_name = descriptor.type_name;
        let wrapped: ServiceFactory = Arc::new(move |resolver| {
            let inner_any = inner_factory(resolver)?;
            let inner_arc = downcast_arc::<T>(inner_any.as_ref(), expected_name)?;
            let decorated = decorator(inner_arc, resolver)?;
            Ok(Box::new(decorated))
        });

        descriptor.factory = wrapped;
        descriptor.prebuilt = None;
        Ok(self)
    }

    /// Wraps an already-registered keyed service `(T, key)` with an outer
    /// decorator closure in deterministic registration order.
    ///
    /// # Errors
    ///
    /// - Returns [`ERR_INVALID_SERVICE_KEY`] if `key` is empty or whitespace-only.
    /// - Returns [`ERR_SERVICE_NOT_REGISTERED`] if `(T, key)` is not registered.
    pub fn decorate_keyed<T, F>(&mut self, key: &str, decorator: F) -> Result<&mut Self>
    where
        T: ?Sized + Send + Sync + 'static,
        F: Fn(Arc<T>, &ServiceResolver<'_>) -> Result<Arc<T>> + Send + Sync + 'static,
    {
        validate_service_key(key)?;
        let cache_key = (TypeId::of::<T>(), key.to_owned());
        let Some(descriptor) = self.keyed_descriptors.get_mut(&cache_key) else {
            let label = format!("{}[key=\"{key}\"]", type_name::<T>());
            return Err(ForgeError::new(
                ERR_SERVICE_NOT_REGISTERED,
                format!("cannot decorate unregistered keyed service '{label}'"),
            )
            .with_context(label));
        };

        let inner_factory = Arc::clone(&descriptor.factory);
        let expected_name = descriptor.type_name;
        let wrapped: ServiceFactory = Arc::new(move |resolver| {
            let inner_any = inner_factory(resolver)?;
            let inner_arc = downcast_arc::<T>(inner_any.as_ref(), expected_name)?;
            let decorated = decorator(inner_arc, resolver)?;
            Ok(Box::new(decorated))
        });

        descriptor.factory = wrapped;
        descriptor.prebuilt = None;
        Ok(self)
    }

    /// Registers a pre-built keyed singleton instance for `(T, key)`.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_INVALID_SERVICE_KEY`] if `key` is empty or whitespace-only.
    pub fn add_singleton_instance_keyed<T>(
        &mut self,
        key: impl Into<String>,
        instance: Arc<T>,
    ) -> Result<&mut Self>
    where
        T: ?Sized + Send + Sync + 'static,
    {
        let key = key.into();
        validate_service_key(&key)?;
        let type_id = TypeId::of::<T>();
        let cached = Arc::clone(&instance);
        let factory: ServiceFactory = Arc::new(move |_resolver| Ok(Box::new(Arc::clone(&cached))));
        self.keyed_descriptors.insert(
            (type_id, key),
            ServiceDescriptor {
                type_name: type_name::<T>(),
                lifetime: ServiceLifetime::Singleton,
                factory,
                prebuilt: Some(Box::new(instance)),
            },
        );
        Ok(self)
    }

    /// Registers a lazily-constructed keyed singleton service factory for `(T, key)`.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_INVALID_SERVICE_KEY`] if `key` is empty or whitespace-only.
    pub fn add_singleton_keyed<T, F>(
        &mut self,
        key: impl Into<String>,
        factory: F,
    ) -> Result<&mut Self>
    where
        T: ?Sized + Send + Sync + 'static,
        F: Fn(&ServiceResolver<'_>) -> Result<Arc<T>> + Send + Sync + 'static,
    {
        self.register_keyed_factory(key, ServiceLifetime::Singleton, factory)
    }

    /// Registers a keyed scoped service factory for `(T, key)`.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_INVALID_SERVICE_KEY`] if `key` is empty or whitespace-only.
    pub fn add_scoped_keyed<T, F>(
        &mut self,
        key: impl Into<String>,
        factory: F,
    ) -> Result<&mut Self>
    where
        T: ?Sized + Send + Sync + 'static,
        F: Fn(&ServiceResolver<'_>) -> Result<Arc<T>> + Send + Sync + 'static,
    {
        self.register_keyed_factory(key, ServiceLifetime::Scoped, factory)
    }

    /// Registers a keyed transient service factory for `(T, key)`.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_INVALID_SERVICE_KEY`] if `key` is empty or whitespace-only.
    pub fn add_transient_keyed<T, F>(
        &mut self,
        key: impl Into<String>,
        factory: F,
    ) -> Result<&mut Self>
    where
        T: ?Sized + Send + Sync + 'static,
        F: Fn(&ServiceResolver<'_>) -> Result<Arc<T>> + Send + Sync + 'static,
    {
        self.register_keyed_factory(key, ServiceLifetime::Transient, factory)
    }

    /// Appends a singleton factory to the ordered multi-registration collection for `T`
    /// (resolved together via `resolve_all::<T>()`).
    pub fn add_collection_singleton<T, F>(&mut self, factory: F) -> &mut Self
    where
        T: ?Sized + Send + Sync + 'static,
        F: Fn(&ServiceResolver<'_>) -> Result<Arc<T>> + Send + Sync + 'static,
    {
        let type_id = TypeId::of::<T>();
        let wrapped: ServiceFactory = Arc::new(move |resolver| {
            let service = factory(resolver)?;
            Ok(Box::new(service))
        });
        self.collection_descriptors
            .entry(type_id)
            .or_default()
            .push(ServiceDescriptor {
                type_name: type_name::<T>(),
                lifetime: ServiceLifetime::Singleton,
                factory: wrapped,
                prebuilt: None,
            });
        self
    }

    /// Appends a pre-built singleton instance to the ordered multi-registration
    /// collection for `T`.
    pub fn add_collection_singleton_instance<T>(&mut self, instance: Arc<T>) -> &mut Self
    where
        T: ?Sized + Send + Sync + 'static,
    {
        let type_id = TypeId::of::<T>();
        let cached = Arc::clone(&instance);
        let factory: ServiceFactory = Arc::new(move |_resolver| Ok(Box::new(Arc::clone(&cached))));
        self.collection_descriptors
            .entry(type_id)
            .or_default()
            .push(ServiceDescriptor {
                type_name: type_name::<T>(),
                lifetime: ServiceLifetime::Singleton,
                factory,
                prebuilt: Some(Box::new(instance)),
            });
        self
    }

    /// Declares that service `S` depends on service `D` so [`Self::validate`] and
    /// [`ServiceProvider::validate`] can verify missing registrations, cycles, and
    /// captive-dependency lifetime rules at startup.
    pub fn declare_dependency<S, D>(&mut self) -> &mut Self
    where
        S: ?Sized + 'static,
        D: ?Sized + 'static,
    {
        let owner = ServiceSlot::Unkeyed(TypeId::of::<S>());
        let target = ServiceSlot::Unkeyed(TypeId::of::<D>());
        self.record_declared_dependency(owner, type_name::<S>(), target, type_name::<D>());
        self
    }

    /// Declares that unkeyed service `S` depends on keyed service `(D, dep_key)`.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_INVALID_SERVICE_KEY`] if `dep_key` is empty or whitespace-only.
    pub fn declare_dependency_on_keyed<S, D>(
        &mut self,
        dep_key: impl Into<String>,
    ) -> Result<&mut Self>
    where
        S: ?Sized + 'static,
        D: ?Sized + 'static,
    {
        let dep_key = dep_key.into();
        validate_service_key(&dep_key)?;
        let owner = ServiceSlot::Unkeyed(TypeId::of::<S>());
        let target = ServiceSlot::Keyed(TypeId::of::<D>(), dep_key);
        self.record_declared_dependency(owner, type_name::<S>(), target, type_name::<D>());
        Ok(self)
    }

    /// Declares that keyed service `(S, service_key)` depends on unkeyed service `D`.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_INVALID_SERVICE_KEY`] if `service_key` is empty or whitespace-only.
    pub fn declare_keyed_dependency<S, D>(
        &mut self,
        service_key: impl Into<String>,
    ) -> Result<&mut Self>
    where
        S: ?Sized + 'static,
        D: ?Sized + 'static,
    {
        let service_key = service_key.into();
        validate_service_key(&service_key)?;
        let owner = ServiceSlot::Keyed(TypeId::of::<S>(), service_key);
        let target = ServiceSlot::Unkeyed(TypeId::of::<D>());
        self.record_declared_dependency(owner, type_name::<S>(), target, type_name::<D>());
        Ok(self)
    }

    /// Declares that keyed service `(S, service_key)` depends on keyed service `(D, dep_key)`.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_INVALID_SERVICE_KEY`] if either key is empty or whitespace-only.
    pub fn declare_keyed_dependency_on_keyed<S, D>(
        &mut self,
        service_key: impl Into<String>,
        dep_key: impl Into<String>,
    ) -> Result<&mut Self>
    where
        S: ?Sized + 'static,
        D: ?Sized + 'static,
    {
        let service_key = service_key.into();
        let dep_key = dep_key.into();
        validate_service_key(&service_key)?;
        validate_service_key(&dep_key)?;
        let owner = ServiceSlot::Keyed(TypeId::of::<S>(), service_key);
        let target = ServiceSlot::Keyed(TypeId::of::<D>(), dep_key);
        self.record_declared_dependency(owner, type_name::<S>(), target, type_name::<D>());
        Ok(self)
    }

    /// Declares that multi-registered collection singleton `S` depends on `D`.
    pub fn declare_collection_dependency<S, D>(&mut self) -> &mut Self
    where
        S: ?Sized + 'static,
        D: ?Sized + 'static,
    {
        let owner = ServiceSlot::Collection(TypeId::of::<S>());
        let target = ServiceSlot::Unkeyed(TypeId::of::<D>());
        self.record_declared_dependency(owner, type_name::<S>(), target, type_name::<D>());
        self
    }

    /// Validates all declared service dependency relationships against registered
    /// lifetimes before the container begins serving requests.
    ///
    /// # Errors
    ///
    /// - [`ERR_SERVICE_NOT_REGISTERED`] if a declared owner or target dependency is missing.
    /// - [`ERR_CIRCULAR_DEPENDENCY`] if the declared dependency graph contains a cycle.
    /// - [`ERR_CAPTIVE_DEPENDENCY`] if any [`ServiceLifetime::Singleton`] directly or
    ///   transitively depends on a [`ServiceLifetime::Scoped`] service.
    pub fn validate(&self) -> Result<()> {
        let metadata = self.collect_metadata();
        validate_dependency_graph(
            &metadata,
            &self.declared_dependencies,
            &self.declared_owner_names,
        )
    }

    /// Returns `true` if `T` has been registered in this collection.
    pub fn contains<T: ?Sized + 'static>(&self) -> bool {
        self.descriptors.contains_key(&TypeId::of::<T>())
    }

    /// Returns `true` if keyed service `(T, key)` has been registered.
    pub fn contains_keyed<T: ?Sized + 'static>(&self, key: &str) -> bool {
        self.keyed_descriptors
            .contains_key(&(TypeId::of::<T>(), key.to_owned()))
    }

    /// Returns the number of multi-registered collection entries for `T`.
    pub fn collection_len<T: ?Sized + 'static>(&self) -> usize {
        self.collection_descriptors
            .get(&TypeId::of::<T>())
            .map_or(0, Vec::len)
    }

    /// Returns the configured [`ServiceLifetime`] for `T`, if registered.
    pub fn lifetime_of<T: ?Sized + 'static>(&self) -> Option<ServiceLifetime> {
        self.descriptors
            .get(&TypeId::of::<T>())
            .map(|descriptor| descriptor.lifetime)
    }

    /// Returns the configured [`ServiceLifetime`] for keyed service `(T, key)`, if registered.
    pub fn lifetime_of_keyed<T: ?Sized + 'static>(&self, key: &str) -> Option<ServiceLifetime> {
        self.keyed_descriptors
            .get(&(TypeId::of::<T>(), key.to_owned()))
            .map(|descriptor| descriptor.lifetime)
    }

    /// Returns the total number of registered service descriptors (unkeyed, keyed,
    /// and multi-registration collection items).
    pub fn len(&self) -> usize {
        let collection_count: usize = self.collection_descriptors.values().map(Vec::len).sum();
        self.descriptors.len() + self.keyed_descriptors.len() + collection_count
    }

    /// Returns `true` if no services have been registered.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Freezes this collection into a thread-safe, cloneable [`ServiceProvider`].
    pub fn build(self) -> ServiceProvider {
        let mut singletons = HashMap::new();
        let mut descriptors = HashMap::with_capacity(self.descriptors.len());

        for (type_id, mut descriptor) in self.descriptors {
            if let Some(instance) = descriptor.prebuilt.take() {
                singletons.insert(type_id, instance);
            }
            descriptors.insert(type_id, descriptor);
        }

        let mut keyed_singletons = HashMap::new();
        let mut keyed_descriptors = HashMap::with_capacity(self.keyed_descriptors.len());
        for (key, mut descriptor) in self.keyed_descriptors {
            if let Some(instance) = descriptor.prebuilt.take() {
                keyed_singletons.insert(key.clone(), instance);
            }
            keyed_descriptors.insert(key, descriptor);
        }

        let mut collection_singletons = HashMap::new();
        let mut collection_descriptors = HashMap::with_capacity(self.collection_descriptors.len());
        for (type_id, entries) in self.collection_descriptors {
            let mut moved_entries = Vec::with_capacity(entries.len());
            for (idx, mut descriptor) in entries.into_iter().enumerate() {
                if let Some(instance) = descriptor.prebuilt.take() {
                    collection_singletons.insert((type_id, idx), instance);
                }
                moved_entries.push(descriptor);
            }
            collection_descriptors.insert(type_id, moved_entries);
        }

        ServiceProvider {
            inner: Arc::new(ProviderInner {
                descriptors,
                keyed_descriptors,
                collection_descriptors,
                declared_dependencies: self.declared_dependencies,
                declared_owner_names: self.declared_owner_names,
                singletons: Mutex::new(singletons),
                keyed_singletons: Mutex::new(keyed_singletons),
                collection_singletons: Mutex::new(collection_singletons),
            }),
        }
    }

    /// Validates the declared dependency graph and freezes this collection into a
    /// [`ServiceProvider`].
    ///
    /// # Errors
    ///
    /// Propagates any validation error returned by [`Self::validate`].
    pub fn build_validated(self) -> Result<ServiceProvider> {
        self.validate()?;
        Ok(self.build())
    }

    fn collect_metadata(&self) -> HashMap<ServiceSlot, DeclaredServiceMeta> {
        collect_metadata_from_maps(
            &self.descriptors,
            &self.keyed_descriptors,
            &self.collection_descriptors,
        )
    }

    fn record_declared_dependency(
        &mut self,
        owner: ServiceSlot,
        owner_name: &'static str,
        target: ServiceSlot,
        target_name: &'static str,
    ) {
        self.declared_owner_names.insert(owner.clone(), owner_name);
        self.declared_dependencies
            .entry(owner)
            .or_default()
            .push(DeclaredEdge {
                target,
                target_name,
            });
    }

    fn register_factory<T, F>(&mut self, lifetime: ServiceLifetime, factory: F) -> &mut Self
    where
        T: ?Sized + Send + Sync + 'static,
        F: Fn(&ServiceResolver<'_>) -> Result<Arc<T>> + Send + Sync + 'static,
    {
        let type_id = TypeId::of::<T>();
        let wrapped: ServiceFactory = Arc::new(move |resolver| {
            let service = factory(resolver)?;
            Ok(Box::new(service))
        });
        self.descriptors.insert(
            type_id,
            ServiceDescriptor {
                type_name: type_name::<T>(),
                lifetime,
                factory: wrapped,
                prebuilt: None,
            },
        );
        self
    }

    fn register_keyed_factory<T, F>(
        &mut self,
        key: impl Into<String>,
        lifetime: ServiceLifetime,
        factory: F,
    ) -> Result<&mut Self>
    where
        T: ?Sized + Send + Sync + 'static,
        F: Fn(&ServiceResolver<'_>) -> Result<Arc<T>> + Send + Sync + 'static,
    {
        let key = key.into();
        validate_service_key(&key)?;
        let type_id = TypeId::of::<T>();
        let wrapped: ServiceFactory = Arc::new(move |resolver| {
            let service = factory(resolver)?;
            Ok(Box::new(service))
        });
        self.keyed_descriptors.insert(
            (type_id, key),
            ServiceDescriptor {
                type_name: type_name::<T>(),
                lifetime,
                factory: wrapped,
                prebuilt: None,
            },
        );
        Ok(self)
    }
}

impl fmt::Debug for ServiceCollection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let entries: Vec<(&'static str, ServiceLifetime)> = self
            .descriptors
            .values()
            .map(|descriptor| (descriptor.type_name, descriptor.lifetime))
            .collect();
        f.debug_struct("ServiceCollection")
            .field("services", &entries)
            .field("keyed_services", &self.keyed_descriptors.len())
            .field("collections", &self.collection_descriptors.len())
            .field("declared_dependencies", &self.declared_dependencies.len())
            .finish_non_exhaustive()
    }
}

fn collect_metadata_from_maps(
    descriptors: &HashMap<TypeId, ServiceDescriptor>,
    keyed_descriptors: &HashMap<(TypeId, String), ServiceDescriptor>,
    collection_descriptors: &HashMap<TypeId, Vec<ServiceDescriptor>>,
) -> HashMap<ServiceSlot, DeclaredServiceMeta> {
    let mut metadata = HashMap::with_capacity(
        descriptors.len() + keyed_descriptors.len() + collection_descriptors.len(),
    );
    for (type_id, desc) in descriptors {
        metadata.insert(
            ServiceSlot::Unkeyed(*type_id),
            DeclaredServiceMeta {
                type_name: desc.type_name,
                lifetime: desc.lifetime,
            },
        );
    }
    for ((type_id, key), desc) in keyed_descriptors {
        metadata.insert(
            ServiceSlot::Keyed(*type_id, key.clone()),
            DeclaredServiceMeta {
                type_name: desc.type_name,
                lifetime: desc.lifetime,
            },
        );
    }
    for (type_id, list) in collection_descriptors {
        if let Some(first) = list.first() {
            metadata.insert(
                ServiceSlot::Collection(*type_id),
                DeclaredServiceMeta {
                    type_name: first.type_name,
                    lifetime: ServiceLifetime::Singleton,
                },
            );
        }
    }
    metadata
}

fn validate_dependency_graph(
    metadata: &HashMap<ServiceSlot, DeclaredServiceMeta>,
    edges: &HashMap<ServiceSlot, Vec<DeclaredEdge>>,
    owner_names: &HashMap<ServiceSlot, &'static str>,
) -> Result<()> {
    // 1. Ensure every declared owner and target is registered.
    for (owner, deps) in edges {
        let Some(owner_meta) = metadata.get(owner) else {
            let owner_name = owner_names.get(owner).copied().unwrap_or("<unknown>");
            let label = format_slot_label(owner, owner_name);
            return Err(ForgeError::new(
                ERR_SERVICE_NOT_REGISTERED,
                format!("declared dependency owner '{label}' is not registered"),
            )
            .with_context(label));
        };

        for edge in deps {
            if !metadata.contains_key(&edge.target) {
                let owner_label = format_slot_label(owner, owner_meta.type_name);
                let target_label = format_slot_label(&edge.target, edge.target_name);
                return Err(ForgeError::new(
                    ERR_SERVICE_NOT_REGISTERED,
                    format!(
                        "service '{owner_label}' declares dependency on unregistered service '{target_label}'"
                    ),
                )
                .with_context(target_label));
            }
        }
    }

    // 2. Detect cycles and captive dependencies (Singleton -> ... -> Scoped).
    let mut path: Vec<ServiceSlot> = Vec::new();
    let mut visited_for_cycles: HashSet<ServiceSlot> = HashSet::new();
    for owner in edges.keys() {
        check_cycles_dfs(owner, metadata, edges, &mut path, &mut visited_for_cycles)?;
    }

    for (owner, owner_meta) in metadata {
        if owner_meta.lifetime == ServiceLifetime::Singleton {
            let mut chain = vec![owner.clone()];
            let mut seen = HashSet::new();
            seen.insert(owner.clone());
            check_captive_dfs(owner, owner, metadata, edges, &mut chain, &mut seen)?;
        }
    }

    Ok(())
}

fn check_cycles_dfs(
    current: &ServiceSlot,
    metadata: &HashMap<ServiceSlot, DeclaredServiceMeta>,
    edges: &HashMap<ServiceSlot, Vec<DeclaredEdge>>,
    path: &mut Vec<ServiceSlot>,
    visited: &mut HashSet<ServiceSlot>,
) -> Result<()> {
    if let Some(start_idx) = path.iter().position(|slot| slot == current) {
        let mut labels: Vec<String> = path[start_idx..]
            .iter()
            .map(|slot| {
                let name = metadata.get(slot).map_or("<unknown>", |m| m.type_name);
                format_slot_label(slot, name)
            })
            .collect();
        let cur_name = metadata.get(current).map_or("<unknown>", |m| m.type_name);
        labels.push(format_slot_label(current, cur_name));
        let cycle_desc = labels.join(" -> ");
        return Err(ForgeError::new(
            ERR_CIRCULAR_DEPENDENCY,
            format!("circular service dependency detected during validation: {cycle_desc}"),
        )
        .with_context(cycle_desc));
    }

    if visited.contains(current) {
        return Ok(());
    }

    path.push(current.clone());
    if let Some(deps) = edges.get(current) {
        for edge in deps {
            check_cycles_dfs(&edge.target, metadata, edges, path, visited)?;
        }
    }
    path.pop();
    visited.insert(current.clone());
    Ok(())
}

fn check_captive_dfs(
    root_singleton: &ServiceSlot,
    current: &ServiceSlot,
    metadata: &HashMap<ServiceSlot, DeclaredServiceMeta>,
    edges: &HashMap<ServiceSlot, Vec<DeclaredEdge>>,
    chain: &mut Vec<ServiceSlot>,
    seen: &mut HashSet<ServiceSlot>,
) -> Result<()> {
    let Some(deps) = edges.get(current) else {
        return Ok(());
    };

    for edge in deps {
        let Some(target_meta) = metadata.get(&edge.target) else {
            continue;
        };

        chain.push(edge.target.clone());
        if target_meta.lifetime == ServiceLifetime::Scoped {
            let root_name = metadata
                .get(root_singleton)
                .map_or("<unknown>", |m| m.type_name);
            let root_label = format_slot_label(root_singleton, root_name);
            let target_label = format_slot_label(&edge.target, target_meta.type_name);
            let path_desc: Vec<String> = chain
                .iter()
                .map(|slot| {
                    let name = metadata.get(slot).map_or("<unknown>", |m| m.type_name);
                    format_slot_label(slot, name)
                })
                .collect();
            let joined = path_desc.join(" -> ");
            return Err(ForgeError::new(
                ERR_CAPTIVE_DEPENDENCY,
                format!(
                    "captive dependency detected: singleton '{root_label}' cannot depend on scoped '{target_label}' ({joined})"
                ),
            )
            .with_context(joined));
        }

        if seen.insert(edge.target.clone()) {
            check_captive_dfs(root_singleton, &edge.target, metadata, edges, chain, seen)?;
        }
        chain.pop();
    }

    Ok(())
}

struct ProviderInner {
    descriptors: HashMap<TypeId, ServiceDescriptor>,
    keyed_descriptors: HashMap<(TypeId, String), ServiceDescriptor>,
    collection_descriptors: HashMap<TypeId, Vec<ServiceDescriptor>>,
    declared_dependencies: HashMap<ServiceSlot, Vec<DeclaredEdge>>,
    declared_owner_names: HashMap<ServiceSlot, &'static str>,
    singletons: Mutex<HashMap<TypeId, AnyArc>>,
    keyed_singletons: Mutex<HashMap<(TypeId, String), AnyArc>>,
    collection_singletons: Mutex<HashMap<(TypeId, usize), AnyArc>>,
}

struct DisposerState {
    hooks: Vec<ScopeDisposer>,
    disposed: bool,
}

struct ScopeCache {
    unkeyed: Mutex<HashMap<TypeId, AnyArc>>,
    keyed: Mutex<HashMap<(TypeId, String), AnyArc>>,
    disposers: Mutex<DisposerState>,
}

impl ScopeCache {
    fn new() -> Self {
        Self {
            unkeyed: Mutex::new(HashMap::new()),
            keyed: Mutex::new(HashMap::new()),
            disposers: Mutex::new(DisposerState {
                hooks: Vec::new(),
                disposed: false,
            }),
        }
    }

    fn total_len(&self) -> usize {
        let u = self
            .unkeyed
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .len();
        let k = self
            .keyed
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .len();
        u + k
    }

    fn register_disposer(&self, hook: ScopeDisposer) {
        let mut guard = self
            .disposers
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if guard.disposed {
            drop(guard);
            hook();
            return;
        }
        guard.hooks.push(hook);
    }

    fn dispose(&self) {
        let hooks = {
            let mut guard = self
                .disposers
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            if guard.disposed {
                return;
            }
            guard.disposed = true;
            core::mem::take(&mut guard.hooks)
        };

        for hook in hooks.into_iter().rev() {
            hook();
        }

        self.unkeyed
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clear();
        self.keyed
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clear();
    }

    fn is_disposed(&self) -> bool {
        self.disposers
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .disposed
    }

    fn pending_disposer_count(&self) -> usize {
        self.disposers
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .hooks
            .len()
    }
}

/// Root dependency injection container that owns singleton instances and spawns
/// isolated [`ServiceScope`]s.
///
/// Cloning a [`ServiceProvider`] is cheap and shares the same underlying registry
/// and singleton cache.
#[derive(Clone)]
pub struct ServiceProvider {
    inner: Arc<ProviderInner>,
}

impl ServiceProvider {
    /// Creates a new isolated [`ServiceScope`] backed by this provider.
    pub fn create_scope(&self) -> ServiceScope {
        ServiceScope {
            provider: self.clone(),
            scope_cache: ScopeCache::new(),
        }
    }

    /// Validates all declared dependency relationships and captive-dependency
    /// lifetime rules configured on this provider.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_SERVICE_NOT_REGISTERED`], [`ERR_CIRCULAR_DEPENDENCY`], or
    /// [`ERR_CAPTIVE_DEPENDENCY`] if validation fails.
    pub fn validate(&self) -> Result<()> {
        let metadata = collect_metadata_from_maps(
            &self.inner.descriptors,
            &self.inner.keyed_descriptors,
            &self.inner.collection_descriptors,
        );
        validate_dependency_graph(
            &metadata,
            &self.inner.declared_dependencies,
            &self.inner.declared_owner_names,
        )
    }

    /// Returns `true` if service `T` is registered in this provider.
    pub fn is_registered<T: ?Sized + 'static>(&self) -> bool {
        self.inner.descriptors.contains_key(&TypeId::of::<T>())
    }

    /// Returns `true` if keyed service `(T, key)` is registered in this provider.
    pub fn is_registered_keyed<T: ?Sized + 'static>(&self, key: &str) -> bool {
        self.inner
            .keyed_descriptors
            .contains_key(&(TypeId::of::<T>(), key.to_owned()))
    }

    /// Resolves service `T` from the root container.
    ///
    /// # Errors
    ///
    /// - [`ERR_SERVICE_NOT_REGISTERED`] if `T` is not registered.
    /// - [`ERR_SCOPED_FROM_ROOT`] if `T` (or a transitive dependency) has
    ///   [`ServiceLifetime::Scoped`].
    /// - [`ERR_CIRCULAR_DEPENDENCY`] if a dependency cycle is detected.
    /// - Any [`ForgeError`] returned by a service factory.
    pub fn resolve<T: ?Sized + Send + Sync + 'static>(&self) -> Result<Arc<T>> {
        let resolver = ServiceResolver {
            provider: &self.inner,
            scope_cache: None,
            stack: Vec::new(),
        };
        resolver.resolve::<T>()
    }

    /// Resolves service `T` if registered, returning `Ok(None)` if not registered.
    ///
    /// Resolution errors for registered services (such as circular dependencies,
    /// scoped-from-root violations, or factory failures) are still propagated as `Err`.
    ///
    /// # Errors
    ///
    /// Propagates [`ERR_SCOPED_FROM_ROOT`], [`ERR_CIRCULAR_DEPENDENCY`], or factory
    /// errors when `T` is registered.
    pub fn try_resolve<T: ?Sized + Send + Sync + 'static>(&self) -> Result<Option<Arc<T>>> {
        let resolver = ServiceResolver {
            provider: &self.inner,
            scope_cache: None,
            stack: Vec::new(),
        };
        resolver.try_resolve::<T>()
    }

    /// Resolves keyed service `(T, key)` from the root container.
    ///
    /// # Errors
    ///
    /// - [`ERR_INVALID_SERVICE_KEY`] if `key` is empty or whitespace-only.
    /// - [`ERR_SERVICE_NOT_REGISTERED`] if `(T, key)` is not registered.
    /// - [`ERR_SCOPED_FROM_ROOT`] if `(T, key)` or a dependency is scoped.
    /// - [`ERR_CIRCULAR_DEPENDENCY`] if a cycle is detected.
    pub fn resolve_keyed<T: ?Sized + Send + Sync + 'static>(&self, key: &str) -> Result<Arc<T>> {
        let resolver = ServiceResolver {
            provider: &self.inner,
            scope_cache: None,
            stack: Vec::new(),
        };
        resolver.resolve_keyed::<T>(key)
    }

    /// Resolves keyed service `(T, key)` if registered, returning `Ok(None)` if unregistered.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_INVALID_SERVICE_KEY`] if `key` is empty or whitespace-only, or
    /// propagates scope/cycle/factory errors when `(T, key)` is registered.
    pub fn try_resolve_keyed<T: ?Sized + Send + Sync + 'static>(
        &self,
        key: &str,
    ) -> Result<Option<Arc<T>>> {
        let resolver = ServiceResolver {
            provider: &self.inner,
            scope_cache: None,
            stack: Vec::new(),
        };
        resolver.try_resolve_keyed::<T>(key)
    }

    /// Resolves all multi-registered collection singletons for `T` in exact
    /// registration order.
    ///
    /// Returns an empty `Vec` if no collection registrations exist for `T`.
    ///
    /// # Errors
    ///
    /// Propagates cycle, captive-dependency, or factory errors from any item.
    pub fn resolve_all<T: ?Sized + Send + Sync + 'static>(&self) -> Result<Vec<Arc<T>>> {
        let resolver = ServiceResolver {
            provider: &self.inner,
            scope_cache: None,
            stack: Vec::new(),
        };
        resolver.resolve_all::<T>()
    }
}

impl fmt::Debug for ServiceProvider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ServiceProvider")
            .field("registered_services", &self.inner.descriptors.len())
            .field("keyed_services", &self.inner.keyed_descriptors.len())
            .field("collections", &self.inner.collection_descriptors.len())
            .finish()
    }
}

/// Isolated execution scope owning [`ServiceLifetime::Scoped`] service instances.
///
/// Singleton services resolved through a scope are shared with the parent
/// [`ServiceProvider`], while scoped services are cached per `ServiceScope` and
/// dropped when the scope is dropped.
pub struct ServiceScope {
    provider: ServiceProvider,
    scope_cache: ScopeCache,
}

impl ServiceScope {
    /// Returns a reference to the parent [`ServiceProvider`].
    pub const fn provider(&self) -> &ServiceProvider {
        &self.provider
    }

    /// Resolves service `T` within this scope.
    ///
    /// # Errors
    ///
    /// - [`ERR_SERVICE_NOT_REGISTERED`] if `T` is not registered.
    /// - [`ERR_CIRCULAR_DEPENDENCY`] if a dependency cycle is detected.
    /// - [`ERR_SCOPED_FROM_ROOT`] if a singleton dependency attempts to capture a
    ///   scoped service.
    /// - Any [`ForgeError`] returned by a service factory.
    pub fn resolve<T: ?Sized + Send + Sync + 'static>(&self) -> Result<Arc<T>> {
        let resolver = ServiceResolver {
            provider: &self.provider.inner,
            scope_cache: Some(&self.scope_cache),
            stack: Vec::new(),
        };
        resolver.resolve::<T>()
    }

    /// Resolves service `T` within this scope if registered, returning `Ok(None)` if
    /// unregistered.
    ///
    /// # Errors
    ///
    /// Propagates cycle, captive-dependency, or factory errors if `T` is registered.
    pub fn try_resolve<T: ?Sized + Send + Sync + 'static>(&self) -> Result<Option<Arc<T>>> {
        let resolver = ServiceResolver {
            provider: &self.provider.inner,
            scope_cache: Some(&self.scope_cache),
            stack: Vec::new(),
        };
        resolver.try_resolve::<T>()
    }

    /// Resolves keyed service `(T, key)` within this scope.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_INVALID_SERVICE_KEY`] if `key` is empty/whitespace,
    /// [`ERR_SERVICE_NOT_REGISTERED`] if missing, or propagates cycle/captive/factory errors.
    pub fn resolve_keyed<T: ?Sized + Send + Sync + 'static>(&self, key: &str) -> Result<Arc<T>> {
        let resolver = ServiceResolver {
            provider: &self.provider.inner,
            scope_cache: Some(&self.scope_cache),
            stack: Vec::new(),
        };
        resolver.resolve_keyed::<T>(key)
    }

    /// Resolves keyed service `(T, key)` within this scope if registered.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_INVALID_SERVICE_KEY`] if `key` is empty/whitespace, or
    /// propagates cycle/captive/factory errors if registered.
    pub fn try_resolve_keyed<T: ?Sized + Send + Sync + 'static>(
        &self,
        key: &str,
    ) -> Result<Option<Arc<T>>> {
        let resolver = ServiceResolver {
            provider: &self.provider.inner,
            scope_cache: Some(&self.scope_cache),
            stack: Vec::new(),
        };
        resolver.try_resolve_keyed::<T>(key)
    }

    /// Resolves all multi-registered collection singletons for `T` in exact
    /// registration order.
    ///
    /// # Errors
    ///
    /// Propagates cycle, captive-dependency, or factory errors.
    pub fn resolve_all<T: ?Sized + Send + Sync + 'static>(&self) -> Result<Vec<Arc<T>>> {
        let resolver = ServiceResolver {
            provider: &self.provider.inner,
            scope_cache: Some(&self.scope_cache),
            stack: Vec::new(),
        };
        resolver.resolve_all::<T>()
    }

    /// Registers a deterministic cleanup hook to run in reverse registration
    /// order (LIFO) when [`Self::dispose`] is called or when this scope is dropped.
    ///
    /// If the scope has already been disposed, `disposer` runs immediately.
    pub fn register_disposer<F>(&self, disposer: F)
    where
        F: FnOnce() + Send + 'static,
    {
        self.scope_cache.register_disposer(Box::new(disposer));
    }

    /// Deterministically runs all registered cleanup hooks in reverse (LIFO)
    /// registration order and releases cached scoped service instances.
    ///
    /// This method is strictly idempotent: repeated calls to `dispose()` and
    /// the subsequent [`Drop`] of the [`ServiceScope`] are guaranteed to run
    /// registered disposers at most once.
    pub fn dispose(&self) {
        self.scope_cache.dispose();
    }

    /// Returns `true` if [`Self::dispose`] has already been executed on this scope.
    pub fn is_disposed(&self) -> bool {
        self.scope_cache.is_disposed()
    }

    /// Returns the number of registered disposers still pending execution.
    pub fn disposer_count(&self) -> usize {
        self.scope_cache.pending_disposer_count()
    }
}

impl Drop for ServiceScope {
    fn drop(&mut self) {
        self.dispose();
    }
}

impl fmt::Debug for ServiceScope {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ServiceScope")
            .field("provider", &self.provider)
            .field("scoped_instances", &self.scope_cache.total_len())
            .finish()
    }
}

#[derive(Clone, PartialEq, Eq)]
enum ResolutionKey {
    Unkeyed(TypeId),
    Keyed(TypeId, String),
    CollectionItem(TypeId, usize),
}

#[derive(Clone)]
struct ResolutionFrame {
    key: ResolutionKey,
    label: String,
}

/// Active resolution context passed to service factories, carrying the current
/// scope (if any) and the active resolution stack for cycle detection.
pub struct ServiceResolver<'a> {
    provider: &'a ProviderInner,
    scope_cache: Option<&'a ScopeCache>,
    stack: Vec<ResolutionFrame>,
}

impl ServiceResolver<'_> {
    /// Returns `true` if service `T` is registered in the container.
    pub fn is_registered<T: ?Sized + 'static>(&self) -> bool {
        self.provider.descriptors.contains_key(&TypeId::of::<T>())
    }

    /// Returns `true` if keyed service `(T, key)` is registered in the container.
    pub fn is_registered_keyed<T: ?Sized + 'static>(&self, key: &str) -> bool {
        self.provider
            .keyed_descriptors
            .contains_key(&(TypeId::of::<T>(), key.to_owned()))
    }

    /// Registers a LIFO cleanup hook on the currently active [`ServiceScope`],
    /// returning `true` when registered in a scope or `false` when resolving
    /// outside a scope (for example at the root [`ServiceProvider`] or inside a
    /// [`ServiceLifetime::Singleton`] factory).
    pub fn register_scope_disposer<F>(&self, disposer: F) -> bool
    where
        F: FnOnce() + Send + 'static,
    {
        if let Some(scope_cache) = self.scope_cache {
            scope_cache.register_disposer(Box::new(disposer));
            true
        } else {
            false
        }
    }

    /// Resolves a dependency `T` while tracking the active resolution chain for
    /// cycle detection and scope validation.
    ///
    /// # Errors
    ///
    /// Returns structured [`ForgeError`] values under [`ErrorDomain::Foundation`] on
    /// missing registrations, circular dependencies, scoped-from-root violations, or
    /// factory failures.
    pub fn resolve<T: ?Sized + Send + Sync + 'static>(&self) -> Result<Arc<T>> {
        self.try_resolve::<T>()?.ok_or_else(|| {
            ForgeError::new(
                ERR_SERVICE_NOT_REGISTERED,
                format!("service '{}' is not registered", type_name::<T>()),
            )
            .with_context(type_name::<T>())
        })
    }

    /// Resolves a dependency `T` if registered, or returns `Ok(None)` if unregistered.
    ///
    /// # Errors
    ///
    /// Propagates cycle, scope-validation, or factory errors when `T` is registered.
    pub fn try_resolve<T: ?Sized + Send + Sync + 'static>(&self) -> Result<Option<Arc<T>>> {
        let type_id = TypeId::of::<T>();
        let Some(descriptor) = self.provider.descriptors.get(&type_id) else {
            return Ok(None);
        };

        let frame = ResolutionFrame {
            key: ResolutionKey::Unkeyed(type_id),
            label: descriptor.type_name.to_owned(),
        };
        self.check_cycle(&frame)?;

        match descriptor.lifetime {
            ServiceLifetime::Singleton => {
                if let Some(existing) = lookup_cached::<T, _>(&self.provider.singletons, &type_id)?
                {
                    return Ok(Some(existing));
                }

                // Singletons are always constructed without a child scope to enforce
                // captive-dependency validation (singletons cannot capture scoped services).
                let child = self.child_resolver(frame, None);
                let created = (descriptor.factory)(&child)?;
                let resolved =
                    insert_or_get_cached::<T, _>(&self.provider.singletons, type_id, created)?;
                Ok(Some(resolved))
            }
            ServiceLifetime::Scoped => {
                let Some(scope_cache) = self.scope_cache else {
                    return Err(ForgeError::new(
                        ERR_SCOPED_FROM_ROOT,
                        format!(
                            "cannot resolve scoped service '{}' from root ServiceProvider without an active ServiceScope",
                            descriptor.type_name
                        ),
                    )
                    .with_context(descriptor.type_name));
                };

                if let Some(existing) = lookup_cached::<T, _>(&scope_cache.unkeyed, &type_id)? {
                    return Ok(Some(existing));
                }

                let child = self.child_resolver(frame, Some(scope_cache));
                let created = (descriptor.factory)(&child)?;
                let resolved =
                    insert_or_get_cached::<T, _>(&scope_cache.unkeyed, type_id, created)?;
                Ok(Some(resolved))
            }
            ServiceLifetime::Transient => {
                let child = self.child_resolver(frame, self.scope_cache);
                let created = (descriptor.factory)(&child)?;
                let arc = downcast_arc::<T>(created.as_ref(), descriptor.type_name)?;
                Ok(Some(arc))
            }
        }
    }

    /// Resolves keyed dependency `(T, key)` while tracking cycles and scope rules.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_INVALID_SERVICE_KEY`] if `key` is empty/whitespace,
    /// [`ERR_SERVICE_NOT_REGISTERED`] if missing, or propagates cycle/scope/factory errors.
    pub fn resolve_keyed<T: ?Sized + Send + Sync + 'static>(&self, key: &str) -> Result<Arc<T>> {
        self.try_resolve_keyed::<T>(key)?.ok_or_else(|| {
            let label = format!("{}[key=\"{key}\"]", type_name::<T>());
            ForgeError::new(
                ERR_SERVICE_NOT_REGISTERED,
                format!("keyed service '{label}' is not registered"),
            )
            .with_context(label)
        })
    }

    /// Resolves keyed dependency `(T, key)` if registered, or returns `Ok(None)`.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_INVALID_SERVICE_KEY`] if `key` is empty/whitespace, or
    /// propagates cycle/scope/factory errors when registered.
    pub fn try_resolve_keyed<T: ?Sized + Send + Sync + 'static>(
        &self,
        key: &str,
    ) -> Result<Option<Arc<T>>> {
        validate_service_key(key)?;
        let cache_key = (TypeId::of::<T>(), key.to_owned());
        let Some(descriptor) = self.provider.keyed_descriptors.get(&cache_key) else {
            return Ok(None);
        };

        let label = format!("{}[key=\"{key}\"]", descriptor.type_name);
        let frame = ResolutionFrame {
            key: ResolutionKey::Keyed(cache_key.0, cache_key.1.clone()),
            label: label.clone(),
        };
        self.check_cycle(&frame)?;

        match descriptor.lifetime {
            ServiceLifetime::Singleton => {
                if let Some(existing) =
                    lookup_cached::<T, _>(&self.provider.keyed_singletons, &cache_key)?
                {
                    return Ok(Some(existing));
                }

                let child = self.child_resolver(frame, None);
                let created = (descriptor.factory)(&child)?;
                let resolved = insert_or_get_cached::<T, _>(
                    &self.provider.keyed_singletons,
                    cache_key,
                    created,
                )?;
                Ok(Some(resolved))
            }
            ServiceLifetime::Scoped => {
                let Some(scope_cache) = self.scope_cache else {
                    return Err(ForgeError::new(
                        ERR_SCOPED_FROM_ROOT,
                        format!(
                            "cannot resolve scoped keyed service '{label}' from root ServiceProvider without an active ServiceScope"
                        ),
                    )
                    .with_context(label));
                };

                if let Some(existing) = lookup_cached::<T, _>(&scope_cache.keyed, &cache_key)? {
                    return Ok(Some(existing));
                }

                let child = self.child_resolver(frame, Some(scope_cache));
                let created = (descriptor.factory)(&child)?;
                let resolved =
                    insert_or_get_cached::<T, _>(&scope_cache.keyed, cache_key, created)?;
                Ok(Some(resolved))
            }
            ServiceLifetime::Transient => {
                let child = self.child_resolver(frame, self.scope_cache);
                let created = (descriptor.factory)(&child)?;
                let arc = downcast_arc::<T>(created.as_ref(), descriptor.type_name)?;
                Ok(Some(arc))
            }
        }
    }

    /// Resolves all multi-registered collection singletons for `T` in exact
    /// registration order.
    ///
    /// # Errors
    ///
    /// Propagates cycle, captive-dependency, or factory errors.
    pub fn resolve_all<T: ?Sized + Send + Sync + 'static>(&self) -> Result<Vec<Arc<T>>> {
        let type_id = TypeId::of::<T>();
        let Some(descriptors) = self.provider.collection_descriptors.get(&type_id) else {
            return Ok(Vec::new());
        };

        let mut results = Vec::with_capacity(descriptors.len());
        for (idx, descriptor) in descriptors.iter().enumerate() {
            let cache_key = (type_id, idx);
            let frame = ResolutionFrame {
                key: ResolutionKey::CollectionItem(type_id, idx),
                label: format!("{}[{idx}]", descriptor.type_name),
            };
            self.check_cycle(&frame)?;

            if let Some(existing) =
                lookup_cached::<T, _>(&self.provider.collection_singletons, &cache_key)?
            {
                results.push(existing);
                continue;
            }

            // Collection singletons are constructed without a child scope to prevent
            // captive dependencies.
            let child = self.child_resolver(frame, None);
            let created = (descriptor.factory)(&child)?;
            let resolved = insert_or_get_cached::<T, _>(
                &self.provider.collection_singletons,
                cache_key,
                created,
            )?;
            results.push(resolved);
        }

        Ok(results)
    }

    fn check_cycle(&self, target: &ResolutionFrame) -> Result<()> {
        if let Some(start_idx) = self.stack.iter().position(|f| f.key == target.key) {
            let mut chain: Vec<&str> = self.stack[start_idx..]
                .iter()
                .map(|frame| frame.label.as_str())
                .collect();
            chain.push(target.label.as_str());
            let cycle_desc = chain.join(" -> ");
            return Err(ForgeError::new(
                ERR_CIRCULAR_DEPENDENCY,
                format!("circular service dependency detected: {cycle_desc}"),
            )
            .with_context(cycle_desc));
        }
        Ok(())
    }

    fn child_resolver<'b>(
        &'b self,
        frame: ResolutionFrame,
        scope_cache: Option<&'b ScopeCache>,
    ) -> ServiceResolver<'b> {
        let mut next_stack = Vec::with_capacity(self.stack.len() + 1);
        next_stack.extend(self.stack.iter().cloned());
        next_stack.push(frame);
        ServiceResolver {
            provider: self.provider,
            scope_cache,
            stack: next_stack,
        }
    }
}

fn downcast_arc<T: ?Sized + Send + Sync + 'static>(
    any: &(dyn Any + Send + Sync),
    expected_name: &'static str,
) -> Result<Arc<T>> {
    any.downcast_ref::<Arc<T>>().map(Arc::clone).ok_or_else(|| {
        ForgeError::new(
            ERR_INTERNAL_TYPE_MISMATCH,
            format!("internal service type mismatch while resolving '{expected_name}'"),
        )
        .with_context(expected_name)
    })
}

fn lookup_cached<T, K>(cache: &Mutex<HashMap<K, AnyArc>>, key: &K) -> Result<Option<Arc<T>>>
where
    T: ?Sized + Send + Sync + 'static,
    K: Eq + core::hash::Hash,
{
    let guard = cache.lock().unwrap_or_else(PoisonError::into_inner);
    match guard.get(key) {
        Some(boxed) => downcast_arc::<T>(boxed.as_ref(), type_name::<T>()).map(Some),
        None => Ok(None),
    }
}

fn insert_or_get_cached<T, K>(
    cache: &Mutex<HashMap<K, AnyArc>>,
    key: K,
    created: AnyArc,
) -> Result<Arc<T>>
where
    T: ?Sized + Send + Sync + 'static,
    K: Eq + core::hash::Hash,
{
    let mut guard = cache.lock().unwrap_or_else(PoisonError::into_inner);
    let stored = guard.entry(key).or_insert(created);
    downcast_arc::<T>(stored.as_ref(), type_name::<T>())
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicU64, Ordering};

    use super::*;

    struct Counter {
        id: u64,
    }

    struct ScopedContext {
        id: u64,
        singleton: Arc<Counter>,
    }

    struct TransientOp {
        id: u64,
    }

    trait Greeter: Send + Sync {
        fn greet(&self, target: &str) -> String;
    }

    struct FriendlyGreeter {
        prefix: String,
    }

    impl Greeter for FriendlyGreeter {
        fn greet(&self, target: &str) -> String {
            format!("{}, {target}!", self.prefix)
        }
    }

    #[test]
    fn singleton_scoped_and_transient_lifetimes_behave_correctly() -> Result<()> {
        let singleton_seq = Arc::new(AtomicU64::new(0));
        let scoped_seq = Arc::new(AtomicU64::new(0));
        let transient_seq = Arc::new(AtomicU64::new(0));

        let singleton_counter = Arc::clone(&singleton_seq);
        let scoped_counter = Arc::clone(&scoped_seq);
        let transient_counter = Arc::clone(&transient_seq);

        let mut services = ServiceCollection::new();
        services
            .add_singleton::<Counter, _>(move |_sp| {
                Ok(Arc::new(Counter {
                    id: singleton_counter.fetch_add(1, Ordering::SeqCst) + 1,
                }))
            })
            .add_scoped::<ScopedContext, _>(move |sp| {
                let singleton = sp.resolve::<Counter>()?;
                Ok(Arc::new(ScopedContext {
                    id: scoped_counter.fetch_add(1, Ordering::SeqCst) + 1,
                    singleton,
                }))
            })
            .add_transient::<TransientOp, _>(move |_sp| {
                Ok(Arc::new(TransientOp {
                    id: transient_counter.fetch_add(1, Ordering::SeqCst) + 1,
                }))
            });

        assert_eq!(services.len(), 3);
        assert_eq!(
            services.lifetime_of::<Counter>(),
            Some(ServiceLifetime::Singleton)
        );
        assert_eq!(
            services.lifetime_of::<ScopedContext>(),
            Some(ServiceLifetime::Scoped)
        );
        assert_eq!(
            services.lifetime_of::<TransientOp>(),
            Some(ServiceLifetime::Transient)
        );

        let provider = services.build();

        // Singleton shared across root and all child scopes.
        let root_singleton = provider.resolve::<Counter>()?;
        let first_scope = provider.create_scope();
        let second_scope = provider.create_scope();

        let first_instance = first_scope.resolve::<ScopedContext>()?;
        let first_instance_again = first_scope.resolve::<ScopedContext>()?;
        let second_instance = second_scope.resolve::<ScopedContext>()?;

        assert!(Arc::ptr_eq(&root_singleton, &first_instance.singleton));
        assert!(Arc::ptr_eq(&root_singleton, &second_instance.singleton));
        assert_eq!(root_singleton.id, 1);

        // Scoped shared within first scope, distinct across sibling second scope.
        assert!(Arc::ptr_eq(&first_instance, &first_instance_again));
        assert!(!Arc::ptr_eq(&first_instance, &second_instance));
        assert_eq!(first_instance.id, 1);
        assert_eq!(second_instance.id, 2);

        // Transient freshly created every call.
        let t1 = provider.resolve::<TransientOp>()?;
        let t2 = first_scope.resolve::<TransientOp>()?;
        let t3 = first_scope.resolve::<TransientOp>()?;
        assert_eq!((t1.id, t2.id, t3.id), (1, 2, 3));
        assert!(!Arc::ptr_eq(&t2, &t3));
        Ok(())
    }

    #[test]
    fn trait_object_registration_and_resolution_works_for_all_lifetimes() -> Result<()> {
        let mut services = ServiceCollection::new();
        services.add_singleton_instance::<dyn Greeter + Send + Sync>(Arc::new(FriendlyGreeter {
            prefix: "Welcome".to_owned(),
        }));

        let provider = services.build();
        let g1 = provider.resolve::<dyn Greeter + Send + Sync>()?;
        let g2 = provider
            .create_scope()
            .resolve::<dyn Greeter + Send + Sync>()?;

        assert!(Arc::ptr_eq(&g1, &g2));
        assert_eq!(g1.greet("FORGE"), "Welcome, FORGE!");
        Ok(())
    }

    #[test]
    fn scoped_from_root_and_captive_dependency_are_rejected() {
        struct RequestId(#[allow(dead_code)] u64);
        struct BadSingleton(#[allow(dead_code)] Arc<RequestId>);

        let mut services = ServiceCollection::new();
        services
            .add_scoped::<RequestId, _>(|_sp| Ok(Arc::new(RequestId(7))))
            .add_singleton::<BadSingleton, _>(|sp| {
                let req = sp.resolve::<RequestId>()?;
                Ok(Arc::new(BadSingleton(req)))
            });

        let provider = services.build();

        // Direct scoped resolution from root fails.
        let direct_err = provider.resolve::<RequestId>().err();
        assert!(direct_err.is_some());
        if let Some(err) = direct_err {
            assert_eq!(err.domain(), ErrorDomain::Foundation);
            assert_eq!(err.code(), ERR_SCOPED_FROM_ROOT);
        }

        // Singleton capturing a scoped service even when resolved through a scope fails.
        let scope = provider.create_scope();
        let captive_err = scope.resolve::<BadSingleton>().err();
        assert!(captive_err.is_some());
        if let Some(err) = captive_err {
            assert_eq!(err.domain(), ErrorDomain::Foundation);
            assert_eq!(err.code(), ERR_SCOPED_FROM_ROOT);
        }
    }

    #[test]
    fn circular_dependency_detection_returns_structured_cycle_error() {
        struct ServiceA(#[allow(dead_code)] Arc<ServiceB>);
        struct ServiceB(#[allow(dead_code)] Arc<ServiceC>);
        struct ServiceC(#[allow(dead_code)] Arc<ServiceA>);

        let mut services = ServiceCollection::new();
        services
            .add_transient::<ServiceA, _>(|sp| Ok(Arc::new(ServiceA(sp.resolve::<ServiceB>()?))))
            .add_transient::<ServiceB, _>(|sp| Ok(Arc::new(ServiceB(sp.resolve::<ServiceC>()?))))
            .add_transient::<ServiceC, _>(|sp| Ok(Arc::new(ServiceC(sp.resolve::<ServiceA>()?))));

        let provider = services.build();
        let err = provider.resolve::<ServiceA>().err();
        assert!(err.is_some());
        if let Some(err) = err {
            assert_eq!(err.domain(), ErrorDomain::Foundation);
            assert_eq!(err.code(), ERR_CIRCULAR_DEPENDENCY);
            assert!(err.message().contains("ServiceA"));
            assert!(err.message().contains("ServiceB"));
            assert!(err.message().contains("ServiceC"));
            assert!(err.message().contains("->"));
        }
    }

    #[test]
    fn try_resolve_returns_none_for_missing_and_err_for_registered_failure() -> Result<()> {
        struct MissingService;
        struct BrokenService;

        let mut services = ServiceCollection::new();
        services.add_transient::<BrokenService, _>(|_sp| Err(ForgeError::foundation(399, "boom")));

        let provider = services.build();
        assert!(provider.try_resolve::<MissingService>()?.is_none());

        let missing_err = provider.resolve::<MissingService>().err();
        assert!(missing_err.is_some());
        if let Some(err) = missing_err {
            assert_eq!(err.code(), ERR_SERVICE_NOT_REGISTERED);
            assert_eq!(err.domain(), ErrorDomain::Foundation);
        }

        let broken_err = provider.try_resolve::<BrokenService>().err();
        assert!(broken_err.is_some());
        if let Some(err) = broken_err {
            assert_eq!(err.code(), ErrorCode::new(ErrorDomain::Foundation, 399));
        }
        Ok(())
    }

    #[test]
    fn keyed_services_support_all_lifetimes_and_reject_empty_keys() -> Result<()> {
        let scoped_seq = Arc::new(AtomicU64::new(0));
        let transient_seq = Arc::new(AtomicU64::new(0));

        let scoped_counter = Arc::clone(&scoped_seq);
        let transient_counter = Arc::clone(&transient_seq);

        let mut services = ServiceCollection::new();
        services.add_singleton_keyed::<dyn Greeter + Send + Sync, _>("formal", |_sp| {
            let g: Arc<dyn Greeter + Send + Sync> = Arc::new(FriendlyGreeter {
                prefix: "Good day".to_owned(),
            });
            Ok(g)
        })?;
        services.add_singleton_keyed::<dyn Greeter + Send + Sync, _>("casual", |_sp| {
            let g: Arc<dyn Greeter + Send + Sync> = Arc::new(FriendlyGreeter {
                prefix: "Hey".to_owned(),
            });
            Ok(g)
        })?;
        services.add_scoped_keyed::<Counter, _>("req", move |_sp| {
            Ok(Arc::new(Counter {
                id: scoped_counter.fetch_add(1, Ordering::SeqCst) + 1,
            }))
        })?;
        services.add_transient_keyed::<TransientOp, _>("ephemeral", move |_sp| {
            Ok(Arc::new(TransientOp {
                id: transient_counter.fetch_add(1, Ordering::SeqCst) + 1,
            }))
        })?;

        // Reject empty and whitespace keys on registration.
        let empty_reg = services
            .add_singleton_keyed::<Counter, _>("", |_sp| Ok(Arc::new(Counter { id: 0 })))
            .err();
        assert!(empty_reg.is_some());
        if let Some(err) = empty_reg {
            assert_eq!(err.code(), ERR_INVALID_SERVICE_KEY);
        }
        let blank_reg = services
            .add_transient_keyed::<Counter, _>("   ", |_sp| Ok(Arc::new(Counter { id: 0 })))
            .err();
        assert!(blank_reg.is_some());
        if let Some(err) = blank_reg {
            assert_eq!(err.code(), ERR_INVALID_SERVICE_KEY);
        }

        let provider = services.build();
        assert!(provider.is_registered_keyed::<dyn Greeter + Send + Sync>("formal"));
        assert!(!provider.is_registered_keyed::<dyn Greeter + Send + Sync>("missing"));

        let formal = provider.resolve_keyed::<dyn Greeter + Send + Sync>("formal")?;
        let formal_again = provider.resolve_keyed::<dyn Greeter + Send + Sync>("formal")?;
        let casual = provider.resolve_keyed::<dyn Greeter + Send + Sync>("casual")?;
        assert!(Arc::ptr_eq(&formal, &formal_again));
        assert_eq!(formal.greet("FORGE"), "Good day, FORGE!");
        assert_eq!(casual.greet("FORGE"), "Hey, FORGE!");

        assert!(
            provider
                .try_resolve_keyed::<dyn Greeter + Send + Sync>("absent")?
                .is_none()
        );

        // Reject empty keys on resolution too.
        assert_eq!(
            provider
                .resolve_keyed::<dyn Greeter + Send + Sync>("")
                .err()
                .map(|e| e.code()),
            Some(ERR_INVALID_SERVICE_KEY)
        );
        assert_eq!(
            provider
                .try_resolve_keyed::<dyn Greeter + Send + Sync>("  ")
                .err()
                .map(|e| e.code()),
            Some(ERR_INVALID_SERVICE_KEY)
        );

        // Keyed scoped isolation + root rejection.
        assert_eq!(
            provider
                .resolve_keyed::<Counter>("req")
                .err()
                .map(|e| e.code()),
            Some(ERR_SCOPED_FROM_ROOT)
        );
        let scope_a = provider.create_scope();
        let scope_b = provider.create_scope();
        let a1 = scope_a.resolve_keyed::<Counter>("req")?;
        let a2 = scope_a.resolve_keyed::<Counter>("req")?;
        let b1 = scope_b.resolve_keyed::<Counter>("req")?;
        assert!(Arc::ptr_eq(&a1, &a2));
        assert!(!Arc::ptr_eq(&a1, &b1));
        assert_eq!((a1.id, b1.id), (1, 2));

        // Keyed transient yields fresh instances.
        let t1 = provider.resolve_keyed::<TransientOp>("ephemeral")?;
        let t2 = scope_a.resolve_keyed::<TransientOp>("ephemeral")?;
        assert_eq!((t1.id, t2.id), (1, 2));
        assert!(!Arc::ptr_eq(&t1, &t2));
        Ok(())
    }

    #[test]
    fn multi_registration_resolve_all_preserves_order_and_caches_singletons() -> Result<()> {
        trait PipelineStage: Send + Sync {
            fn label(&self) -> &str;
        }

        struct NamedStage(String);
        impl PipelineStage for NamedStage {
            fn label(&self) -> &str {
                &self.0
            }
        }

        let mut services = ServiceCollection::new();
        services
            .add_collection_singleton::<dyn PipelineStage + Send + Sync, _>(|_sp| {
                let stage: Arc<dyn PipelineStage + Send + Sync> =
                    Arc::new(NamedStage("auth".to_owned()));
                Ok(stage)
            })
            .add_collection_singleton::<dyn PipelineStage + Send + Sync, _>(|_sp| {
                let stage: Arc<dyn PipelineStage + Send + Sync> =
                    Arc::new(NamedStage("rate-limit".to_owned()));
                Ok(stage)
            })
            .add_collection_singleton_instance::<dyn PipelineStage + Send + Sync>(Arc::new(
                NamedStage("audit".to_owned()),
            ));

        assert_eq!(
            services.collection_len::<dyn PipelineStage + Send + Sync>(),
            3
        );

        let provider = services.build();
        let first = provider.resolve_all::<dyn PipelineStage + Send + Sync>()?;
        let second = provider
            .create_scope()
            .resolve_all::<dyn PipelineStage + Send + Sync>()?;

        let labels: Vec<&str> = first.iter().map(|s| s.label()).collect();
        assert_eq!(labels, vec!["auth", "rate-limit", "audit"]);
        assert_eq!(first.len(), second.len());
        for (a, b) in first.iter().zip(second.iter()) {
            assert!(Arc::ptr_eq(a, b));
        }

        // Unregistered collection type returns empty Vec.
        assert!(provider.resolve_all::<Counter>()?.is_empty());
        Ok(())
    }

    #[test]
    fn startup_validate_rejects_direct_and_transitive_captive_dependencies_and_cycles() -> Result<()>
    {
        struct DbSession;
        struct HelperTransient;
        struct CacheSingleton;

        // Valid graph: Scoped -> Singleton passes validation.
        let mut valid = ServiceCollection::new();
        valid
            .add_singleton::<CacheSingleton, _>(|_sp| Ok(Arc::new(CacheSingleton)))
            .add_scoped::<DbSession, _>(|_sp| Ok(Arc::new(DbSession)))
            .declare_dependency::<DbSession, CacheSingleton>();
        valid.validate()?;
        let valid_provider = valid.build_validated()?;
        valid_provider.validate()?;

        // Direct captive dependency: Singleton -> Scoped rejected at startup.
        let mut direct_captive = ServiceCollection::new();
        direct_captive
            .add_scoped::<DbSession, _>(|_sp| Ok(Arc::new(DbSession)))
            .add_singleton::<CacheSingleton, _>(|_sp| Ok(Arc::new(CacheSingleton)))
            .declare_dependency::<CacheSingleton, DbSession>();
        let err = direct_captive.validate().err();
        assert!(err.is_some());
        if let Some(err) = err {
            assert_eq!(err.domain(), ErrorDomain::Foundation);
            assert_eq!(err.code(), ERR_CAPTIVE_DEPENDENCY);
            assert!(err.message().contains("CacheSingleton"));
            assert!(err.message().contains("DbSession"));
        }

        // Transitive captive dependency: Singleton -> Transient -> Scoped rejected at startup.
        let mut transitive_captive = ServiceCollection::new();
        transitive_captive
            .add_scoped::<DbSession, _>(|_sp| Ok(Arc::new(DbSession)))
            .add_transient::<HelperTransient, _>(|_sp| Ok(Arc::new(HelperTransient)))
            .add_singleton::<CacheSingleton, _>(|_sp| Ok(Arc::new(CacheSingleton)))
            .declare_dependency::<HelperTransient, DbSession>()
            .declare_dependency::<CacheSingleton, HelperTransient>();
        let trans_err = transitive_captive.build_validated().err();
        assert!(trans_err.is_some());
        if let Some(err) = trans_err {
            assert_eq!(err.code(), ERR_CAPTIVE_DEPENDENCY);
            assert!(err.message().contains("HelperTransient"));
        }

        // Declared cycle detected at startup.
        let mut cyclic = ServiceCollection::new();
        cyclic
            .add_transient::<HelperTransient, _>(|_sp| Ok(Arc::new(HelperTransient)))
            .add_transient::<DbSession, _>(|_sp| Ok(Arc::new(DbSession)))
            .declare_dependency::<HelperTransient, DbSession>()
            .declare_dependency::<DbSession, HelperTransient>();
        let cycle_err = cyclic.validate().err();
        assert!(cycle_err.is_some());
        if let Some(err) = cycle_err {
            assert_eq!(err.code(), ERR_CIRCULAR_DEPENDENCY);
        }

        // Missing declared dependency detected at startup.
        let mut missing = ServiceCollection::new();
        missing
            .add_singleton::<CacheSingleton, _>(|_sp| Ok(Arc::new(CacheSingleton)))
            .declare_dependency::<CacheSingleton, DbSession>();
        let missing_err = missing.validate().err();
        assert!(missing_err.is_some());
        if let Some(err) = missing_err {
            assert_eq!(err.code(), ERR_SERVICE_NOT_REGISTERED);
        }
        Ok(())
    }
}
