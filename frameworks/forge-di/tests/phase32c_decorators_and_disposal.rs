//! Phase 32C integration tests for `forge-di`:
//! - Deterministic decorator chaining (`decorate::<T, F>` / `decorate_keyed`)
//!   across Singleton, Scoped, and Transient lifetimes with full cycle and
//!   captive-dependency enforcement.
//! - Deterministic LIFO scoped disposal (`ServiceScope::register_disposer`,
//!   explicit `scope.dispose()`, automatic `Drop`, idempotency, and
//!   factory-registered scope disposers).

#![forbid(unsafe_code)]

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use forge_di::{
    ERR_CIRCULAR_DEPENDENCY, ERR_SCOPED_FROM_ROOT, ERR_SERVICE_NOT_REGISTERED, ServiceCollection,
};
use forge_foundation::Result;

trait MessageFormatter: Send + Sync {
    fn format(&self, input: &str) -> String;
}

struct BaseFormatter;
impl MessageFormatter for BaseFormatter {
    fn format(&self, input: &str) -> String {
        input.to_owned()
    }
}

struct BracketDecorator {
    inner: Arc<dyn MessageFormatter + Send + Sync>,
    left: &'static str,
    right: &'static str,
}

impl MessageFormatter for BracketDecorator {
    fn format(&self, input: &str) -> String {
        format!("{}{}{}", self.left, self.inner.format(input), self.right)
    }
}

#[test]
fn decorator_chaining_preserves_order_and_all_three_lifetimes() -> Result<()> {
    struct ScopedTag(String);
    struct TransientCounter(usize);

    // 1. Singleton decorator chain (including decorating a prebuilt instance).
    let singleton_dec_calls = Arc::new(AtomicUsize::new(0));
    let dec_calls_clone = Arc::clone(&singleton_dec_calls);

    let mut services = ServiceCollection::new();
    services.add_singleton_instance::<dyn MessageFormatter + Send + Sync>(Arc::new(BaseFormatter));
    services.decorate::<dyn MessageFormatter + Send + Sync, _>(move |inner, _sp| {
        dec_calls_clone.fetch_add(1, Ordering::SeqCst);
        Ok(Arc::new(BracketDecorator {
            inner,
            left: "[",
            right: "]",
        }))
    })?;
    services.decorate::<dyn MessageFormatter + Send + Sync, _>(|inner, _sp| {
        Ok(Arc::new(BracketDecorator {
            inner,
            left: "<",
            right: ">",
        }))
    })?;

    let provider = services.build();
    let f1 = provider.resolve::<dyn MessageFormatter + Send + Sync>()?;
    let f2 = provider.resolve::<dyn MessageFormatter + Send + Sync>()?;
    assert!(Arc::ptr_eq(&f1, &f2));
    assert_eq!(singleton_dec_calls.load(Ordering::SeqCst), 1);
    assert_eq!(f1.format("forge"), "<[forge]>");

    // 2. Scoped & Transient decorated lifetimes.
    let scoped_runs = Arc::new(AtomicUsize::new(0));
    let scoped_runs_ref = Arc::clone(&scoped_runs);
    let transient_runs = Arc::new(AtomicUsize::new(0));
    let transient_runs_ref = Arc::clone(&transient_runs);

    let mut scoped_and_transient = ServiceCollection::new();
    scoped_and_transient
        .add_scoped::<ScopedTag, _>(move |_sp| {
            let n = scoped_runs_ref.fetch_add(1, Ordering::SeqCst) + 1;
            Ok(Arc::new(ScopedTag(format!("s{n}"))))
        })
        .add_transient::<TransientCounter, _>(move |_sp| {
            let n = transient_runs_ref.fetch_add(1, Ordering::SeqCst) + 1;
            Ok(Arc::new(TransientCounter(n)))
        });
    scoped_and_transient.decorate::<ScopedTag, _>(|inner, _sp| {
        Ok(Arc::new(ScopedTag(format!("d1({})", inner.0))))
    })?;
    scoped_and_transient.decorate::<ScopedTag, _>(|inner, _sp| {
        Ok(Arc::new(ScopedTag(format!("d2({})", inner.0))))
    })?;
    scoped_and_transient.decorate::<TransientCounter, _>(|inner, _sp| {
        Ok(Arc::new(TransientCounter(inner.0 * 10)))
    })?;

    let provider2 = scoped_and_transient.build();
    let scope_a = provider2.create_scope();
    let scope_b = provider2.create_scope();

    let sa1 = scope_a.resolve::<ScopedTag>()?;
    let sa2 = scope_a.resolve::<ScopedTag>()?;
    let sb1 = scope_b.resolve::<ScopedTag>()?;
    assert!(Arc::ptr_eq(&sa1, &sa2));
    assert_eq!(sa1.0, "d2(d1(s1))");
    assert_eq!(sb1.0, "d2(d1(s2))");

    let t1 = provider2.resolve::<TransientCounter>()?;
    let t2 = provider2.resolve::<TransientCounter>()?;
    assert_eq!(t1.0, 10);
    assert_eq!(t2.0, 20);
    Ok(())
}

#[test]
fn decorator_rejects_unregistered_service_cycles_and_captive_dependencies() -> Result<()> {
    struct Unregistered;
    struct SelfCyclic;
    struct ScopedLease;
    struct SingletonHost;

    let mut empty = ServiceCollection::new();
    let unreg_err = empty
        .decorate::<Unregistered, _>(|inner, _sp| Ok(inner))
        .err();
    assert!(unreg_err.is_some());
    if let Some(err) = unreg_err {
        assert_eq!(err.code(), ERR_SERVICE_NOT_REGISTERED);
    }

    // Cycle introduced inside a decorator must be caught with ERR_CIRCULAR_DEPENDENCY.
    let mut cyclic = ServiceCollection::new();
    cyclic.add_singleton::<SelfCyclic, _>(|_sp| Ok(Arc::new(SelfCyclic)));
    cyclic.decorate::<SelfCyclic, _>(|inner, sp| {
        let _loop = sp.resolve::<SelfCyclic>()?;
        Ok(inner)
    })?;
    let cyclic_provider = cyclic.build();
    let cycle_err = cyclic_provider.resolve::<SelfCyclic>().err();
    assert!(cycle_err.is_some());
    if let Some(err) = cycle_err {
        assert_eq!(err.code(), ERR_CIRCULAR_DEPENDENCY);
    }

    // Captive dependency introduced inside a singleton decorator must fail with ERR_SCOPED_FROM_ROOT.
    let mut captive = ServiceCollection::new();
    captive
        .add_scoped::<ScopedLease, _>(|_sp| Ok(Arc::new(ScopedLease)))
        .add_singleton::<SingletonHost, _>(|_sp| Ok(Arc::new(SingletonHost)));
    captive.decorate::<SingletonHost, _>(|inner, sp| {
        let _captured = sp.resolve::<ScopedLease>()?;
        Ok(inner)
    })?;
    let captive_provider = captive.build();
    let scope = captive_provider.create_scope();
    let captive_err = scope.resolve::<SingletonHost>().err();
    assert!(captive_err.is_some());
    if let Some(err) = captive_err {
        assert_eq!(err.code(), ERR_SCOPED_FROM_ROOT);
    }
    Ok(())
}

#[test]
fn scoped_disposal_runs_lifo_on_explicit_dispose_and_drop_idempotently() -> Result<()> {
    struct ScopedConn;

    let provider = ServiceCollection::new().build();

    // 1. Explicit dispose() runs LIFO and is strictly idempotent across repeat dispose() + Drop.
    let events = Arc::new(Mutex::new(Vec::<&'static str>::new()));
    {
        let scope = provider.create_scope();
        for label in ["first", "second", "third"] {
            let log = Arc::clone(&events);
            scope.register_disposer(move || {
                log.lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .push(label);
            });
        }
        assert_eq!(scope.disposer_count(), 3);
        assert!(!scope.is_disposed());

        scope.dispose();
        assert!(scope.is_disposed());
        assert_eq!(scope.disposer_count(), 0);

        // Second explicit dispose() must be a no-op.
        scope.dispose();
        // Dropping `scope` here must also be a no-op.
    }

    let recorded = events
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .clone();
    assert_eq!(recorded, vec!["third", "second", "first"]);

    // 2. Automatic Drop without explicit dispose() runs LIFO, including hooks
    //    registered by scoped service factories via `ServiceResolver::register_scope_disposer`.
    let drop_events = Arc::new(Mutex::new(Vec::<&'static str>::new()));
    let drop_events_factory = Arc::clone(&drop_events);

    let mut services = ServiceCollection::new();
    services.add_scoped::<ScopedConn, _>(move |resolver| {
        let log = Arc::clone(&drop_events_factory);
        let registered = resolver.register_scope_disposer(move || {
            log.lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push("factory_conn_closed");
        });
        assert!(registered);
        Ok(Arc::new(ScopedConn))
    });
    let provider_with_factory = services.build();

    {
        let scope = provider_with_factory.create_scope();
        let log_a = Arc::clone(&drop_events);
        scope.register_disposer(move || {
            log_a
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push("manual_before");
        });
        let _conn = scope.resolve::<ScopedConn>()?;
        let log_b = Arc::clone(&drop_events);
        scope.register_disposer(move || {
            log_b
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push("manual_after");
        });
    }

    let recorded_drop = drop_events
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .clone();
    assert_eq!(
        recorded_drop,
        vec!["manual_after", "factory_conn_closed", "manual_before"]
    );
    Ok(())
}
