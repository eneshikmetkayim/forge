//! High-level independent `ForgeCLR` managed execution facade (`VS-004`, `VS-005`, and
//! `Phase 5A`).
//!
//! `forge-clr` combines [`forge_pe`], [`forge_metadata`], [`forge_cil`], [`forge_gc`],
//! [`forge_cts`], and [`forge_interpreter`] into an ergonomic pure-Rust runtime capable of
//! loading real `.NET 10 LTS` (`ECMA-335`) assemblies, executing classes, inheritance,
//! virtual dispatch (`callvirt`), 1D arrays, and precise non-moving mark-sweep garbage
//! collection without hosting or invoking Microsoft's `CoreCLR`.
//!
//! # Key Types
//!
//! - [`ManagedAssembly`]: Loads and validates `PE32`/`PE32+` assemblies from bytes or disk.
//! - [`ForgeClrRuntime`]: Configures execution guardrails ([`ExecutionConfig`]),
//!   injectable [`HostIo`], and observable GC controls ([`ForgeClrRuntime::gc_stats`],
//!   [`ForgeClrRuntime::collect_garbage`]), supporting [`ForgeClrRuntime::invoke_method`]
//!   and [`ForgeClrRuntime::execute_entry_point`].
//! - [`ExecutionResult`]: Captures managed exit code, stdout, and executed `CIL` instruction
//!   count.
//!
//! # Known Limitations (Phase 5A)
//!
//! - **No Managed Exception Dispatch (`try`/`catch`/`finally`) Yet (Phase 5B):** Runtime
//!   faults surface as structured [`forge_foundation::ForgeError`] values rather than
//!   unwinding CLR EH clauses.
//! - **No Generics, Delegates, or Boxing Yet (Phase 5B):** Generic instantiations,
//!   delegates, `box`/`unbox`, and user-defined `struct` value types arrive in Phase 5B.
//!
//! # Examples
//!
//! ```
//! use forge_clr::{ExecutionConfig, ForgeClrRuntime, ManagedAssembly};
//! use forge_foundation::ErrorDomain;
//!
//! let err = ManagedAssembly::from_bytes(b"not a managed assembly").err();
//! assert!(err.is_some());
//! if let Some(err) = err {
//!     assert_eq!(err.domain(), ErrorDomain::Metadata);
//! }
//!
//! let runtime = ForgeClrRuntime::with_config(
//!     ExecutionConfig::new().with_max_steps(10_000).with_max_call_depth(32),
//! );
//! assert_eq!(runtime.config().max_steps, 10_000);
//! assert_eq!(runtime.gc_stats().live_objects, 0);
//! ```

#![forbid(unsafe_code)]
#![deny(missing_docs)]

mod assembly;
mod runtime;

pub use assembly::ManagedAssembly;
pub use forge_interpreter::{
    ArrayElementKind, BufferedHostIo, DEFAULT_GC_COLLECTION_THRESHOLD, DEFAULT_MAX_ARRAY_ELEMENTS,
    DEFAULT_MAX_CALL_DEPTH, DEFAULT_MAX_CRYPTO_OUTPUT_BYTES, DEFAULT_MAX_HEAP_BYTES,
    DEFAULT_MAX_HEAP_OBJECTS, DEFAULT_MAX_STEPS, DEFAULT_MAX_TEMP_ALLOC_BYTES, ExecutionConfig,
    GcCycleReport, GcHeap, GcPolicy, GcRef, GcStats, HeapObject, HostIo, ManagedValue,
    PInvokePolicy, PLATFORM_NEWLINE, RuntimeResourcePolicy, StandardHostIo, StaticStorage, TypeId,
    TypeTable, Value,
};
pub use forge_ir::JitEligibility;
pub use forge_jit::{
    CompileReport, DEFAULT_HOT_CALL_THRESHOLD, JitCodeCache, JitHelperTable, JitRuntimeContext,
    JitStats, JitValue, MethodCacheKey, MethodTierState, OptLevel, TierDecision, TieredConfig,
    TieredStats,
};
pub use runtime::{ExecutionMode, ExecutionResult, ForgeClrRuntime};
