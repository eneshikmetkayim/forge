//! Clean-room deterministic **non-moving Mark-Sweep Garbage Collector** with precise root
//! tracking for `ForgeCLR` (`Phase 5A`).
//!
//! `forge-gc` maintains strict separation between Rust's ownership model and the managed
//! CLR object heap:
//!
//! - All managed objects ([`HeapObject::String`], [`HeapObject::Instance`], and
//!   [`HeapObject::Array`]) live inside [`GcHeap`] behind generational [`GcRef`] handles.
//! - Each slot carries a monotonic generation tag so stale or dangling [`GcRef`] accesses
//!   fail deterministically with a structured [`forge_foundation::ForgeError`] in
//!   [`forge_foundation::ErrorDomain::Runtime`] rather than undefined behavior or panics.
//! - Collection is **non-moving** and uses iterative mark-from-roots tracing (preventing
//!   host Rust stack overflow even on deeply nested managed object graphs) followed by
//!   deterministic sweep and slot reuse, reclaiming arbitrary unreachable cycles (`A <-> B`).
//!
//! # Examples
//!
//! ```
//! use forge_gc::{GcHeap, GcPolicy, ManagedValue, TypeId};
//!
//! # fn main() -> forge_foundation::Result<()> {
//! let mut heap = GcHeap::new(GcPolicy::default());
//! let a = heap.alloc_instance(TypeId::OBJECT, vec![ManagedValue::Null])?;
//! let b = heap.alloc_instance(TypeId::OBJECT, vec![ManagedValue::Object(a)])?;
//! heap.set_field(a, 0, ManagedValue::Object(b))?; // cycle A <-> B
//!
//! let live = heap.alloc_string("retained")?;
//! let report = heap.collect(&[live])?;
//! assert_eq!(report.reclaimed_objects, 2);
//! assert_eq!(report.live_after, 1);
//! assert_eq!(heap.get_string(live)?, "retained");
//! assert!(heap.get(a).is_err());
//! # Ok(())
//! # }
//! ```

#![forbid(unsafe_code)]
#![deny(missing_docs)]

mod heap;
mod types;

pub use heap::{
    DEFAULT_COLLECTION_THRESHOLD, DEFAULT_MAX_HEAP_BYTES, DEFAULT_MAX_HEAP_OBJECTS, GcCycleReport,
    GcHeap, GcPolicy, GcStats,
};
pub use types::{
    ArrayElementKind, ArrayStorage, CompressionModeKind, CompressionStreamKind, EncodingKind,
    EnumeratorKind, GcRef, HeapObject, JsonDomNode, JsonNamingPolicyKind, JsonNodeScalar,
    JsonWriterContainer, LazyState, LinqEnumeratorState, LinqSequenceKind, ManagedValue,
    MethodHandle, MetricInstrumentKind, MetricValueKind, OrderKeySpec, RandomStateKind,
    RegexGroupData, SearchValuesKind, SpanBacking, StreamWriterTarget, StringComparerKind,
    TaskState, TypeId, XmlChild, ZipArchiveModeKind,
};
