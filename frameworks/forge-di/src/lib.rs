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
//! - Hierarchical resolution via [`ServiceProvider`] and [`ServiceScope`] with
//!   automatic circular dependency detection and scoped-from-root / captive
//!   dependency validation.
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
use std::collections::HashMap;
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

type AnyArc = Box<dyn Any + Send + Sync>;
type ServiceFactory = Arc<dyn Fn(&ServiceResolver<'_>) -> Result<AnyArc> + Send + Sync>;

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

struct ServiceDescriptor {
    type_name: &'static str,
    lifetime: ServiceLifetime,
    factory: ServiceFactory,
    prebuilt: Option<AnyArc>,
}

/// Mutable registry used to configure service lifetimes and factories before
/// building an immutable [`ServiceProvider`].
///
/// Registering the same service type more than once replaces the earlier descriptor.
#[derive(Default)]
pub struct ServiceCollection {
    descriptors: HashMap<TypeId, ServiceDescriptor>,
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

    /// Returns `true` if `T` has been registered in this collection.
    pub fn contains<T: ?Sized + 'static>(&self) -> bool {
        self.descriptors.contains_key(&TypeId::of::<T>())
    }

    /// Returns the configured [`ServiceLifetime`] for `T`, if registered.
    pub fn lifetime_of<T: ?Sized + 'static>(&self) -> Option<ServiceLifetime> {
        self.descriptors
            .get(&TypeId::of::<T>())
            .map(|descriptor| descriptor.lifetime)
    }

    /// Returns the number of registered service descriptors.
    pub fn len(&self) -> usize {
        self.descriptors.len()
    }

    /// Returns `true` if no services have been registered.
    pub fn is_empty(&self) -> bool {
        self.descriptors.is_empty()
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

        ServiceProvider {
            inner: Arc::new(ProviderInner {
                descriptors,
                singletons: Mutex::new(singletons),
            }),
        }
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
            .finish()
    }
}

struct ProviderInner {
    descriptors: HashMap<TypeId, ServiceDescriptor>,
    singletons: Mutex<HashMap<TypeId, AnyArc>>,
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
            scoped_instances: Mutex::new(HashMap::new()),
        }
    }

    /// Returns `true` if service `T` is registered in this provider.
    pub fn is_registered<T: ?Sized + 'static>(&self) -> bool {
        self.inner.descriptors.contains_key(&TypeId::of::<T>())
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
}

impl fmt::Debug for ServiceProvider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ServiceProvider")
            .field("registered_services", &self.inner.descriptors.len())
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
    scoped_instances: Mutex<HashMap<TypeId, AnyArc>>,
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
            scope_cache: Some(&self.scoped_instances),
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
            scope_cache: Some(&self.scoped_instances),
            stack: Vec::new(),
        };
        resolver.try_resolve::<T>()
    }
}

impl fmt::Debug for ServiceScope {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let scoped_count = self
            .scoped_instances
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .len();
        f.debug_struct("ServiceScope")
            .field("provider", &self.provider)
            .field("scoped_instances", &scoped_count)
            .finish()
    }
}

/// Active resolution context passed to service factories, carrying the current
/// scope (if any) and the active resolution stack for cycle detection.
pub struct ServiceResolver<'a> {
    provider: &'a ProviderInner,
    scope_cache: Option<&'a Mutex<HashMap<TypeId, AnyArc>>>,
    stack: Vec<(TypeId, &'static str)>,
}

impl ServiceResolver<'_> {
    /// Returns `true` if service `T` is registered in the container.
    pub fn is_registered<T: ?Sized + 'static>(&self) -> bool {
        self.provider.descriptors.contains_key(&TypeId::of::<T>())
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

        self.check_cycle(type_id, descriptor.type_name)?;

        match descriptor.lifetime {
            ServiceLifetime::Singleton => {
                if let Some(existing) = lookup_cached::<T>(&self.provider.singletons, type_id)? {
                    return Ok(Some(existing));
                }

                // Singletons are always constructed without a child scope to enforce
                // captive-dependency validation (singletons cannot capture scoped services).
                let child = self.child_resolver(type_id, descriptor.type_name, None);
                let created = (descriptor.factory)(&child)?;
                let resolved =
                    insert_or_get_cached::<T>(&self.provider.singletons, type_id, created)?;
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

                if let Some(existing) = lookup_cached::<T>(scope_cache, type_id)? {
                    return Ok(Some(existing));
                }

                let child = self.child_resolver(type_id, descriptor.type_name, Some(scope_cache));
                let created = (descriptor.factory)(&child)?;
                let resolved = insert_or_get_cached::<T>(scope_cache, type_id, created)?;
                Ok(Some(resolved))
            }
            ServiceLifetime::Transient => {
                let child = self.child_resolver(type_id, descriptor.type_name, self.scope_cache);
                let created = (descriptor.factory)(&child)?;
                let arc = downcast_arc::<T>(created.as_ref(), descriptor.type_name)?;
                Ok(Some(arc))
            }
        }
    }

    fn check_cycle(&self, target_id: TypeId, target_name: &'static str) -> Result<()> {
        if let Some(start_idx) = self.stack.iter().position(|(id, _)| *id == target_id) {
            let mut chain: Vec<&str> = self.stack[start_idx..]
                .iter()
                .map(|(_, name)| *name)
                .collect();
            chain.push(target_name);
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
        type_id: TypeId,
        name: &'static str,
        scope_cache: Option<&'b Mutex<HashMap<TypeId, AnyArc>>>,
    ) -> ServiceResolver<'b> {
        let mut next_stack = Vec::with_capacity(self.stack.len() + 1);
        next_stack.extend_from_slice(&self.stack);
        next_stack.push((type_id, name));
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

fn lookup_cached<T: ?Sized + Send + Sync + 'static>(
    cache: &Mutex<HashMap<TypeId, AnyArc>>,
    type_id: TypeId,
) -> Result<Option<Arc<T>>> {
    let guard = cache.lock().unwrap_or_else(PoisonError::into_inner);
    match guard.get(&type_id) {
        Some(boxed) => downcast_arc::<T>(boxed.as_ref(), type_name::<T>()).map(Some),
        None => Ok(None),
    }
}

fn insert_or_get_cached<T: ?Sized + Send + Sync + 'static>(
    cache: &Mutex<HashMap<TypeId, AnyArc>>,
    type_id: TypeId,
    created: AnyArc,
) -> Result<Arc<T>> {
    let mut guard = cache.lock().unwrap_or_else(PoisonError::into_inner);
    let stored = guard.entry(type_id).or_insert(created);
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
}
