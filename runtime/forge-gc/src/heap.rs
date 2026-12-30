//! Non-moving mark-sweep managed heap implementation with generational handles,
//! precise reference tracing, and deterministic collection statistics.

use std::collections::VecDeque;
use std::net::IpAddr;
use std::time::Instant;

use forge_foundation::{ForgeError, Result};

use crate::types::{
    ArrayElementKind, ArrayStorage, CompressionModeKind, CompressionStreamKind, EncodingKind,
    EnumeratorKind, GcRef, HeapObject, JsonDomNode, LazyState, LinqEnumeratorState,
    LinqSequenceKind, ManagedValue, MethodHandle, RandomStateKind, RegexGroupData,
    SearchValuesKind, SpanBacking, StreamWriterTarget, TaskState, TypeId, ZipArchiveModeKind,
};

/// Default maximum number of live objects allowed in [`GcHeap`].
pub const DEFAULT_MAX_HEAP_OBJECTS: usize = 65_536;
/// Default maximum live managed heap footprint in bytes (64 MiB).
pub const DEFAULT_MAX_HEAP_BYTES: usize = 64 * 1024 * 1024;
/// Default allocation count between automatic GC trigger recommendations.
pub const DEFAULT_COLLECTION_THRESHOLD: usize = 512;

/// Garbage collection policy governing heap capacity and automatic trigger thresholds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GcPolicy {
    /// Maximum number of simultaneously live objects permitted on the heap.
    pub max_heap_objects: usize,
    /// Maximum cumulative live managed byte footprint permitted on the heap.
    pub max_heap_bytes: usize,
    /// Number of allocations since the last collection after which
    /// [`GcHeap::should_collect`] returns `true`. `None` disables threshold triggers
    /// (manual collections only).
    pub collection_threshold: Option<usize>,
}

impl Default for GcPolicy {
    fn default() -> Self {
        Self {
            max_heap_objects: DEFAULT_MAX_HEAP_OBJECTS,
            max_heap_bytes: DEFAULT_MAX_HEAP_BYTES,
            collection_threshold: Some(DEFAULT_COLLECTION_THRESHOLD),
        }
    }
}

impl GcPolicy {
    /// Creates a new [`GcPolicy`] with default limits and automatic threshold.
    pub const fn new() -> Self {
        Self {
            max_heap_objects: DEFAULT_MAX_HEAP_OBJECTS,
            max_heap_bytes: DEFAULT_MAX_HEAP_BYTES,
            collection_threshold: Some(DEFAULT_COLLECTION_THRESHOLD),
        }
    }

    /// Sets the maximum number of live managed objects.
    #[must_use]
    pub const fn with_max_heap_objects(mut self, max_heap_objects: usize) -> Self {
        self.max_heap_objects = max_heap_objects;
        self
    }

    /// Sets the maximum cumulative live managed heap footprint in bytes.
    #[must_use]
    pub const fn with_max_heap_bytes(mut self, max_heap_bytes: usize) -> Self {
        self.max_heap_bytes = max_heap_bytes;
        self
    }

    /// Sets the allocation count threshold for automatic collection triggers.
    #[must_use]
    pub const fn with_collection_threshold(mut self, threshold: Option<usize>) -> Self {
        self.collection_threshold = threshold;
        self
    }
}

/// Cumulative observable statistics for a [`GcHeap`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct GcStats {
    /// Total number of managed object allocations performed over the heap's lifetime.
    pub total_allocations: u64,
    /// Current number of live (reachable / allocated) managed objects on the heap.
    pub live_objects: usize,
    /// Current estimated live managed heap footprint in bytes.
    pub live_bytes: usize,
    /// Total number of mark-sweep collection cycles executed.
    pub collections_run: u64,
    /// Total number of unreachable objects reclaimed across all collection cycles.
    pub total_reclaimed: u64,
    /// Peak number of simultaneously live objects observed.
    pub peak_live_objects: usize,
    /// Peak estimated live managed heap footprint in bytes observed.
    pub peak_live_bytes: usize,
}

/// Summary report returned by a single [`GcHeap::collect`] mark-sweep cycle.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GcCycleReport {
    /// Number of root handles provided to this collection cycle.
    pub roots_scanned: usize,
    /// Number of unique live objects marked reachable from `roots`.
    pub marked_objects: usize,
    /// Number of unreachable objects swept and reclaimed during this cycle.
    pub reclaimed_objects: usize,
    /// Number of live objects remaining on the heap immediately after sweep.
    pub live_after: usize,
}

#[derive(Debug, Clone)]
struct Slot {
    generation: u32,
    allocated_bytes: usize,
    object: Option<HeapObject>,
    /// Lazily materialized contiguous UTF-16 code-unit buffer for immutable
    /// [`HeapObject::String`] instances, cleared on sweep so JIT `String.get_Chars`
    /// and `String.get_Length` can obtain a GC-safe `(ptr, len)` view with zero `unsafe`.
    string_utf16: Option<Vec<u16>>,
}

const fn next_generation(current: u32) -> u32 {
    let next = current.wrapping_add(1);
    if next == 0 { 1 } else { next }
}

/// Deterministic non-moving mark-sweep managed heap with generational [`GcRef`] handles.
#[derive(Debug, Clone)]
pub struct GcHeap {
    policy: GcPolicy,
    slots: Vec<Slot>,
    free_list: Vec<u32>,
    stats: GcStats,
    allocations_since_last_gc: usize,
    bytes_allocated_since_last_gc: usize,
}

impl Default for GcHeap {
    fn default() -> Self {
        Self::new(GcPolicy::default())
    }
}

impl GcHeap {
    /// Creates an empty [`GcHeap`] configured with `policy`.
    pub const fn new(policy: GcPolicy) -> Self {
        Self {
            policy,
            slots: Vec::new(),
            free_list: Vec::new(),
            stats: GcStats {
                total_allocations: 0,
                live_objects: 0,
                live_bytes: 0,
                collections_run: 0,
                total_reclaimed: 0,
                peak_live_objects: 0,
                peak_live_bytes: 0,
            },
            allocations_since_last_gc: 0,
            bytes_allocated_since_last_gc: 0,
        }
    }

    /// Creates an empty [`GcHeap`] with the specified maximum live object count and
    /// default automatic collection threshold.
    pub const fn with_max_objects(max_heap_objects: usize) -> Self {
        Self::new(GcPolicy::new().with_max_heap_objects(max_heap_objects))
    }

    /// Returns the active [`GcPolicy`].
    pub const fn policy(&self) -> GcPolicy {
        self.policy
    }

    /// Replaces the active [`GcPolicy`].
    pub const fn set_policy(&mut self, policy: GcPolicy) {
        self.policy = policy;
    }

    /// Returns current cumulative [`GcStats`].
    pub const fn stats(&self) -> GcStats {
        self.stats
    }

    /// Returns the number of currently live objects on the heap.
    pub const fn len(&self) -> usize {
        self.stats.live_objects
    }

    /// Returns `true` if no live objects currently exist on the heap.
    pub const fn is_empty(&self) -> bool {
        self.stats.live_objects == 0
    }

    /// Returns `true` if the heap has reached its configured allocation threshold or
    /// capacity limit (by object count or live byte budget) since the last GC cycle and the
    /// runtime should trigger [`Self::collect`] at the next safepoint.
    pub const fn should_collect(&self) -> bool {
        if self.allocations_since_last_gc == 0 {
            return false;
        }
        if self.stats.live_objects >= self.policy.max_heap_objects
            && self.policy.max_heap_objects > 0
        {
            return true;
        }
        if self.policy.max_heap_bytes > 0 && self.stats.live_bytes >= self.policy.max_heap_bytes {
            return true;
        }
        match self.policy.collection_threshold {
            Some(threshold) if threshold > 0 => {
                if self.allocations_since_last_gc >= threshold {
                    return true;
                }
                let byte_threshold = self.policy.max_heap_bytes / 4;
                byte_threshold > 0 && self.bytes_allocated_since_last_gc >= byte_threshold
            }
            _ => false,
        }
    }

    /// Returns `true` if allocating `additional_bytes` would exceed [`GcPolicy::max_heap_bytes`].
    pub const fn would_exceed_bytes(&self, additional_bytes: usize) -> bool {
        self.policy.max_heap_bytes > 0
            && self.stats.live_bytes.saturating_add(additional_bytes) > self.policy.max_heap_bytes
    }

    /// Validates that an upcoming allocation of `additional_bytes` fits within
    /// [`GcPolicy::max_heap_objects`] and [`GcPolicy::max_heap_bytes`] before reserving memory.
    ///
    /// # Errors
    ///
    /// Returns a structured [`ForgeError`] in [`forge_foundation::ErrorDomain::Runtime`]
    /// (`code = 503`) if object-count or byte-budget limits would be exceeded.
    pub fn check_allocation_budget(&self, additional_bytes: usize) -> Result<()> {
        if self.stats.live_objects >= self.policy.max_heap_objects {
            return Err(
                ForgeError::runtime(503, "managed heap object allocation limit exceeded")
                    .with_context(format!(
                        "live_objects={}, max_heap_objects={}",
                        self.stats.live_objects, self.policy.max_heap_objects
                    )),
            );
        }
        if self.would_exceed_bytes(additional_bytes) {
            return Err(
                ForgeError::runtime(503, "managed heap byte allocation limit exceeded")
                    .with_context(format!(
                        "live_bytes={}, requested_bytes={}, max_heap_bytes={}",
                        self.stats.live_bytes, additional_bytes, self.policy.max_heap_bytes
                    )),
            );
        }
        Ok(())
    }

    /// Returns `true` if `r` currently refers to a live object with matching generation.
    pub fn is_live(&self, r: GcRef) -> bool {
        self.resolve_slot(r).is_ok()
    }

    /// Allocates an immutable managed `System.String` on the heap.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] in [`forge_foundation::ErrorDomain::Runtime`] if the heap
    /// has reached [`GcPolicy::max_heap_objects`].
    pub fn alloc_string(&mut self, value: impl Into<String>) -> Result<GcRef> {
        self.alloc(HeapObject::String(value.into()))
    }

    /// Allocates a managed class instance with `type_id` and initial `fields`.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] in [`forge_foundation::ErrorDomain::Runtime`] if the heap
    /// has reached [`GcPolicy::max_heap_objects`].
    pub fn alloc_instance(&mut self, type_id: TypeId, fields: Vec<ManagedValue>) -> Result<GcRef> {
        self.alloc(HeapObject::Instance { type_id, fields })
    }

    /// Allocates a zero-based 1D managed array of `length` elements initialized to
    /// `element_kind.default_value()`.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] in [`forge_foundation::ErrorDomain::Runtime`] if the heap
    /// has reached [`GcPolicy::max_heap_objects`], would exceed [`GcPolicy::max_heap_bytes`],
    /// or fails fallible memory reservation (`try_reserve_exact`).
    pub fn alloc_array(&mut self, element_kind: ArrayElementKind, length: usize) -> Result<GcRef> {
        let payload_bytes = length
            .checked_mul(element_kind.element_byte_size())
            .ok_or_else(|| ForgeError::runtime(503, "managed array byte size overflow"))?;
        let estimated = HeapObject::OBJECT_HEADER_BYTES.saturating_add(payload_bytes);
        self.check_allocation_budget(estimated)?;
        let elements = ArrayStorage::try_with_default(element_kind, length)?;
        self.alloc(HeapObject::Array {
            element_kind,
            elements,
        })
    }

    /// Allocates a zero-based 1D managed array with caller-supplied `elements`.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] in [`forge_foundation::ErrorDomain::Runtime`] if the heap
    /// has reached [`GcPolicy::max_heap_objects`].
    pub fn alloc_array_with_elements(
        &mut self,
        element_kind: ArrayElementKind,
        elements: Vec<ManagedValue>,
    ) -> Result<GcRef> {
        let storage = ArrayStorage::from_managed(element_kind, elements);
        self.alloc(HeapObject::Array {
            element_kind,
            elements: storage,
        })
    }

    /// Allocates a zero-based 1D managed array from an existing [`ArrayStorage`] buffer
    /// (preserving packed primitive representation without re-boxing).
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] in [`forge_foundation::ErrorDomain::Runtime`] if the heap
    /// has reached [`GcPolicy::max_heap_objects`].
    pub fn alloc_array_with_storage(
        &mut self,
        element_kind: ArrayElementKind,
        elements: ArrayStorage,
    ) -> Result<GcRef> {
        self.alloc(HeapObject::Array {
            element_kind,
            elements,
        })
    }

    /// Allocates a managed boxed value-type instance (`box <T>`).
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] in [`forge_foundation::ErrorDomain::Runtime`] if the heap
    /// has reached [`GcPolicy::max_heap_objects`].
    pub fn alloc_boxed(&mut self, type_id: TypeId, value: ManagedValue) -> Result<GcRef> {
        self.alloc(HeapObject::Boxed { type_id, value })
    }

    /// Allocates a managed delegate instance binding an optional receiver `target` to `method`.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] in [`forge_foundation::ErrorDomain::Runtime`] if the heap
    /// has reached [`GcPolicy::max_heap_objects`].
    pub fn alloc_delegate(
        &mut self,
        type_id: TypeId,
        target: Option<GcRef>,
        method: MethodHandle,
    ) -> Result<GcRef> {
        self.alloc(HeapObject::Delegate {
            type_id,
            target,
            method,
        })
    }

    /// Allocates a managed `System.Text.StringBuilder` initialized with `initial`.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] in [`forge_foundation::ErrorDomain::Runtime`] if the heap
    /// has reached [`GcPolicy::max_heap_objects`].
    pub fn alloc_string_builder(&mut self, initial: impl Into<String>) -> Result<GcRef> {
        self.alloc(HeapObject::StringBuilder {
            buffer: initial.into(),
        })
    }

    /// Returns the current contents of the `System.Text.StringBuilder` referenced by `r`.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if `r` is invalid/stale or is not a [`HeapObject::StringBuilder`].
    pub fn string_builder(&self, r: GcRef) -> Result<&str> {
        match self.get(r)? {
            HeapObject::StringBuilder { buffer } => Ok(buffer.as_str()),
            other => Err(ForgeError::runtime(
                506,
                format!("managed object {r} is not a System.Text.StringBuilder"),
            )
            .with_context(format!("actual_type={}", other.runtime_type_id()))),
        }
    }

    /// Returns mutable access to the buffer of the `System.Text.StringBuilder` referenced by `r`.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if `r` is invalid/stale or is not a [`HeapObject::StringBuilder`].
    pub fn string_builder_mut(&mut self, r: GcRef) -> Result<&mut String> {
        match self.get_mut(r)? {
            HeapObject::StringBuilder { buffer } => Ok(buffer),
            other => Err(ForgeError::runtime(
                506,
                format!("managed object {r} is not a System.Text.StringBuilder"),
            )
            .with_context(format!("actual_type={}", other.runtime_type_id()))),
        }
    }

    /// Allocates a managed `System.Collections.Generic.List<T>` with initial `capacity`.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] in [`forge_foundation::ErrorDomain::Runtime`] if the heap
    /// has reached [`GcPolicy::max_heap_objects`].
    pub fn alloc_list(
        &mut self,
        type_id: TypeId,
        element_kind: ArrayElementKind,
        capacity: usize,
    ) -> Result<GcRef> {
        self.alloc(HeapObject::List {
            type_id,
            element_kind,
            items: Vec::with_capacity(capacity.min(65_536)),
        })
    }

    /// Returns `(type_id, element_kind, count)` for the `List<T>` referenced by `r`.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if `r` is invalid/stale or is not a [`HeapObject::List`].
    pub fn list_info(&self, r: GcRef) -> Result<(TypeId, ArrayElementKind, usize)> {
        match self.get(r)? {
            HeapObject::List {
                type_id,
                element_kind,
                items,
            } => Ok((*type_id, *element_kind, items.len())),
            other => Err(ForgeError::runtime(
                506,
                format!("managed object {r} is not a System.Collections.Generic.List<T>"),
            )
            .with_context(format!("actual_type={}", other.runtime_type_id()))),
        }
    }

    /// Returns shared access to `(element_kind, items)` for the `List<T>` referenced by `r`.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if `r` is invalid/stale or is not a [`HeapObject::List`].
    pub fn list_items(&self, r: GcRef) -> Result<(ArrayElementKind, &[ManagedValue])> {
        match self.get(r)? {
            HeapObject::List {
                element_kind,
                items,
                ..
            } => Ok((*element_kind, items.as_slice())),
            other => Err(ForgeError::runtime(
                506,
                format!("managed object {r} is not a System.Collections.Generic.List<T>"),
            )
            .with_context(format!("actual_type={}", other.runtime_type_id()))),
        }
    }

    /// Returns mutable access to `(element_kind, items)` for the `List<T>` referenced by `r`.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if `r` is invalid/stale or is not a [`HeapObject::List`].
    pub fn list_items_mut(
        &mut self,
        r: GcRef,
    ) -> Result<(ArrayElementKind, &mut Vec<ManagedValue>)> {
        match self.get_mut(r)? {
            HeapObject::List {
                element_kind,
                items,
                ..
            } => Ok((*element_kind, items)),
            other => Err(ForgeError::runtime(
                506,
                format!("managed object {r} is not a System.Collections.Generic.List<T>"),
            )
            .with_context(format!("actual_type={}", other.runtime_type_id()))),
        }
    }

    /// Allocates a managed `System.Collections.Generic.Dictionary<TKey, TValue>` with
    /// initial `capacity`.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] in [`forge_foundation::ErrorDomain::Runtime`] if the heap
    /// has reached [`GcPolicy::max_heap_objects`].
    pub fn alloc_dictionary(&mut self, type_id: TypeId, capacity: usize) -> Result<GcRef> {
        self.alloc_dictionary_with_comparer(type_id, capacity, None)
    }

    /// Allocates a managed `System.Collections.Generic.Dictionary<TKey, TValue>` with
    /// initial `capacity` and optional `IEqualityComparer<TKey>` handle `comparer`.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] in [`forge_foundation::ErrorDomain::Runtime`] if the heap
    /// has reached [`GcPolicy::max_heap_objects`].
    pub fn alloc_dictionary_with_comparer(
        &mut self,
        type_id: TypeId,
        capacity: usize,
        comparer: Option<GcRef>,
    ) -> Result<GcRef> {
        self.alloc(HeapObject::Dictionary {
            type_id,
            comparer,
            entries: Vec::with_capacity(capacity.min(65_536)),
        })
    }

    /// Returns the optional `IEqualityComparer<TKey>` handle configured on the
    /// `Dictionary<TKey, TValue>` referenced by `r`.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if `r` is invalid/stale or is not a [`HeapObject::Dictionary`].
    pub fn dictionary_comparer(&self, r: GcRef) -> Result<Option<GcRef>> {
        match self.get(r)? {
            HeapObject::Dictionary { comparer, .. } => Ok(*comparer),
            other => Err(ForgeError::runtime(
                506,
                format!("managed object {r} is not a System.Collections.Generic.Dictionary<K, V>"),
            )
            .with_context(format!("actual_type={}", other.runtime_type_id()))),
        }
    }

    /// Returns `(type_id, count)` for the `Dictionary<TKey, TValue>` referenced by `r`.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if `r` is invalid/stale or is not a [`HeapObject::Dictionary`].
    pub fn dictionary_info(&self, r: GcRef) -> Result<(TypeId, usize)> {
        match self.get(r)? {
            HeapObject::Dictionary {
                type_id, entries, ..
            } => Ok((*type_id, entries.len())),
            other => Err(ForgeError::runtime(
                506,
                format!("managed object {r} is not a System.Collections.Generic.Dictionary<K, V>"),
            )
            .with_context(format!("actual_type={}", other.runtime_type_id()))),
        }
    }

    /// Returns shared access to `(key, value)` entries for the `Dictionary<TKey, TValue>`
    /// referenced by `r`.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if `r` is invalid/stale or is not a [`HeapObject::Dictionary`].
    pub fn dictionary_entries(&self, r: GcRef) -> Result<&[(ManagedValue, ManagedValue)]> {
        match self.get(r)? {
            HeapObject::Dictionary { entries, .. } => Ok(entries.as_slice()),
            other => Err(ForgeError::runtime(
                506,
                format!("managed object {r} is not a System.Collections.Generic.Dictionary<K, V>"),
            )
            .with_context(format!("actual_type={}", other.runtime_type_id()))),
        }
    }

    /// Returns mutable access to `(key, value)` entries for the `Dictionary<TKey, TValue>`
    /// referenced by `r`.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if `r` is invalid/stale or is not a [`HeapObject::Dictionary`].
    pub fn dictionary_entries_mut(
        &mut self,
        r: GcRef,
    ) -> Result<&mut Vec<(ManagedValue, ManagedValue)>> {
        match self.get_mut(r)? {
            HeapObject::Dictionary { entries, .. } => Ok(entries),
            other => Err(ForgeError::runtime(
                506,
                format!("managed object {r} is not a System.Collections.Generic.Dictionary<K, V>"),
            )
            .with_context(format!("actual_type={}", other.runtime_type_id()))),
        }
    }

    /// Allocates a managed `System.Threading.Tasks.Task` or `Task<T>` instance.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] in [`forge_foundation::ErrorDomain::Runtime`] if the heap
    /// has reached [`GcPolicy::max_heap_objects`].
    pub fn alloc_task(
        &mut self,
        type_id: TypeId,
        state: TaskState,
        result: ManagedValue,
        exception: Option<GcRef>,
    ) -> Result<GcRef> {
        self.alloc(HeapObject::Task {
            type_id,
            state,
            result,
            exception,
        })
    }

    /// Reads `(type_id, state, result, exception)` from the managed `Task` referenced by `r`.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if `r` is invalid/stale or is not a [`HeapObject::Task`].
    pub fn task_info(&self, r: GcRef) -> Result<(TypeId, TaskState, ManagedValue, Option<GcRef>)> {
        match self.get(r)? {
            HeapObject::Task {
                type_id,
                state,
                result,
                exception,
            } => Ok((*type_id, *state, *result, *exception)),
            other => Err(ForgeError::runtime(
                506,
                format!("managed object {r} is not a System.Threading.Tasks.Task"),
            )
            .with_context(format!("actual_type={}", other.runtime_type_id()))),
        }
    }

    /// Transitions the managed `Task` referenced by `r` to [`TaskState::Completed`] with
    /// `result`.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if `r` is invalid/stale or is not a [`HeapObject::Task`].
    pub fn complete_task(&mut self, r: GcRef, value: ManagedValue) -> Result<()> {
        match self.get_mut(r)? {
            HeapObject::Task {
                state,
                result,
                exception,
                ..
            } => {
                *state = TaskState::Completed;
                *result = value;
                *exception = None;
                Ok(())
            }
            other => Err(ForgeError::runtime(
                506,
                format!("managed object {r} is not a System.Threading.Tasks.Task"),
            )
            .with_context(format!("actual_type={}", other.runtime_type_id()))),
        }
    }

    /// Transitions the managed `Task` referenced by `r` to [`TaskState::Faulted`] with
    /// `ex_ref`.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if `r` is invalid/stale or is not a [`HeapObject::Task`].
    pub fn fault_task(&mut self, r: GcRef, ex_ref: GcRef) -> Result<()> {
        match self.get_mut(r)? {
            HeapObject::Task {
                state,
                result,
                exception,
                ..
            } => {
                *state = TaskState::Faulted;
                *result = ManagedValue::Null;
                *exception = Some(ex_ref);
                Ok(())
            }
            other => Err(ForgeError::runtime(
                506,
                format!("managed object {r} is not a System.Threading.Tasks.Task"),
            )
            .with_context(format!("actual_type={}", other.runtime_type_id()))),
        }
    }

    /// Transitions the managed `Task` referenced by `r` to [`TaskState::Canceled`] with an
    /// optional `OperationCanceledException` / `TaskCanceledException` object.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if `r` is invalid/stale or is not a [`HeapObject::Task`].
    pub fn cancel_task(&mut self, r: GcRef, ex_ref: Option<GcRef>) -> Result<()> {
        match self.get_mut(r)? {
            HeapObject::Task {
                state,
                result,
                exception,
                ..
            } => {
                *state = TaskState::Canceled;
                *result = ManagedValue::Null;
                *exception = ex_ref;
                Ok(())
            }
            other => Err(ForgeError::runtime(
                506,
                format!("managed object {r} is not a System.Threading.Tasks.Task"),
            )
            .with_context(format!("actual_type={}", other.runtime_type_id()))),
        }
    }

    /// Attempts to transition a [`TaskState::Pending`] `Task` to [`TaskState::Completed`].
    /// Returns `true` if the transition succeeded, or `false` if the task was already settled.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if `r` is invalid/stale or is not a [`HeapObject::Task`].
    pub fn try_complete_task(&mut self, r: GcRef, value: ManagedValue) -> Result<bool> {
        match self.get_mut(r)? {
            HeapObject::Task {
                state,
                result,
                exception,
                ..
            } => {
                if *state != TaskState::Pending {
                    return Ok(false);
                }
                *state = TaskState::Completed;
                *result = value;
                *exception = None;
                Ok(true)
            }
            other => Err(ForgeError::runtime(
                506,
                format!("managed object {r} is not a System.Threading.Tasks.Task"),
            )
            .with_context(format!("actual_type={}", other.runtime_type_id()))),
        }
    }

    /// Attempts to transition a [`TaskState::Pending`] `Task` to [`TaskState::Faulted`].
    /// Returns `true` if the transition succeeded, or `false` if the task was already settled.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if `r` is invalid/stale or is not a [`HeapObject::Task`].
    pub fn try_fault_task(&mut self, r: GcRef, ex_ref: GcRef) -> Result<bool> {
        match self.get_mut(r)? {
            HeapObject::Task {
                state,
                result,
                exception,
                ..
            } => {
                if *state != TaskState::Pending {
                    return Ok(false);
                }
                *state = TaskState::Faulted;
                *result = ManagedValue::Null;
                *exception = Some(ex_ref);
                Ok(true)
            }
            other => Err(ForgeError::runtime(
                506,
                format!("managed object {r} is not a System.Threading.Tasks.Task"),
            )
            .with_context(format!("actual_type={}", other.runtime_type_id()))),
        }
    }

    /// Attempts to transition a [`TaskState::Pending`] `Task` to [`TaskState::Canceled`].
    /// Returns `true` if the transition succeeded, or `false` if the task was already settled.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if `r` is invalid/stale or is not a [`HeapObject::Task`].
    pub fn try_cancel_task(&mut self, r: GcRef, ex_ref: Option<GcRef>) -> Result<bool> {
        match self.get_mut(r)? {
            HeapObject::Task {
                state,
                result,
                exception,
                ..
            } => {
                if *state != TaskState::Pending {
                    return Ok(false);
                }
                *state = TaskState::Canceled;
                *result = ManagedValue::Null;
                *exception = ex_ref;
                Ok(true)
            }
            other => Err(ForgeError::runtime(
                506,
                format!("managed object {r} is not a System.Threading.Tasks.Task"),
            )
            .with_context(format!("actual_type={}", other.runtime_type_id()))),
        }
    }

    /// Allocates a managed `System.Threading.CancellationTokenSource` instance.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if the heap has reached [`GcPolicy::max_heap_objects`].
    pub fn alloc_cancellation_token_source(&mut self, canceled: bool) -> Result<GcRef> {
        self.alloc(HeapObject::CancellationTokenSource {
            canceled,
            disposed: false,
            timer_generation: 0,
            next_registration_id: 1,
            callbacks: Vec::new(),
            linked_children: Vec::new(),
            linked_parents: Vec::new(),
            cancel_waiter_tasks: Vec::new(),
        })
    }

    /// Allocates a managed `System.Threading.CancellationToken` value-type handle.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if the heap has reached [`GcPolicy::max_heap_objects`].
    pub fn alloc_cancellation_token(
        &mut self,
        source: Option<GcRef>,
        always_canceled: bool,
    ) -> Result<GcRef> {
        self.alloc(HeapObject::CancellationToken {
            source,
            always_canceled,
        })
    }

    /// Reads `(source, always_canceled)` from the `CancellationToken` referenced by `r`.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if `r` is invalid/stale or is not a
    /// [`HeapObject::CancellationToken`].
    pub fn cancellation_token_info(&self, r: GcRef) -> Result<(Option<GcRef>, bool)> {
        match self.get(r)? {
            HeapObject::CancellationToken {
                source,
                always_canceled,
            } => Ok((*source, *always_canceled)),
            other => Err(ForgeError::runtime(
                506,
                format!("managed object {r} is not a System.Threading.CancellationToken"),
            )
            .with_context(format!("actual_type={}", other.runtime_type_id()))),
        }
    }

    /// Allocates a managed `System.Threading.CancellationTokenRegistration` value-type handle.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if the heap has reached [`GcPolicy::max_heap_objects`].
    pub fn alloc_cancellation_token_registration(
        &mut self,
        source: Option<GcRef>,
        registration_id: u64,
    ) -> Result<GcRef> {
        self.alloc(HeapObject::CancellationTokenRegistration {
            source,
            registration_id,
        })
    }

    /// Allocates a managed `System.Threading.Tasks.TaskCompletionSource` or
    /// `TaskCompletionSource<T>` backed by `task_ref`.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if the heap has reached [`GcPolicy::max_heap_objects`].
    pub fn alloc_task_completion_source(
        &mut self,
        type_id: TypeId,
        task_ref: GcRef,
    ) -> Result<GcRef> {
        self.alloc(HeapObject::TaskCompletionSource { type_id, task_ref })
    }

    /// Reads `(type_id, task_ref)` from the `TaskCompletionSource` referenced by `r`.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if `r` is invalid/stale or is not a
    /// [`HeapObject::TaskCompletionSource`].
    pub fn task_completion_source_info(&self, r: GcRef) -> Result<(TypeId, GcRef)> {
        match self.get(r)? {
            HeapObject::TaskCompletionSource { type_id, task_ref } => Ok((*type_id, *task_ref)),
            other => Err(ForgeError::runtime(
                506,
                format!("managed object {r} is not a System.Threading.Tasks.TaskCompletionSource"),
            )
            .with_context(format!("actual_type={}", other.runtime_type_id()))),
        }
    }

    /// Allocates a managed `System.Threading.SemaphoreSlim` concurrency gate.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if the heap has reached [`GcPolicy::max_heap_objects`].
    pub fn alloc_semaphore_slim(&mut self, initial_count: i32, max_count: i32) -> Result<GcRef> {
        self.alloc(HeapObject::SemaphoreSlim {
            current_count: initial_count,
            max_count,
            disposed: false,
            async_waiters: VecDeque::new(),
        })
    }

    /// Allocates a managed `System.Threading.Channels.Channel<T>` instance.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if the heap has reached [`GcPolicy::max_heap_objects`].
    pub fn alloc_channel(
        &mut self,
        type_id: TypeId,
        element_kind: ArrayElementKind,
        capacity: Option<usize>,
        completion_task: GcRef,
    ) -> Result<GcRef> {
        self.alloc(HeapObject::Channel {
            type_id,
            element_kind,
            capacity,
            buffer: VecDeque::new(),
            completed: false,
            completion_error: None,
            completion_task,
            pending_writers: VecDeque::new(),
            pending_readers: VecDeque::new(),
            pending_wait_to_read: VecDeque::new(),
        })
    }

    /// Allocates a managed `System.Threading.Channels.ChannelReader<T>` handle.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if the heap has reached [`GcPolicy::max_heap_objects`].
    pub fn alloc_channel_reader(&mut self, type_id: TypeId, channel: GcRef) -> Result<GcRef> {
        self.alloc(HeapObject::ChannelReader { type_id, channel })
    }

    /// Allocates a managed `System.Threading.Channels.ChannelWriter<T>` handle.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if the heap has reached [`GcPolicy::max_heap_objects`].
    pub fn alloc_channel_writer(&mut self, type_id: TypeId, channel: GcRef) -> Result<GcRef> {
        self.alloc(HeapObject::ChannelWriter { type_id, channel })
    }

    /// Allocates a managed `System.Type` runtime reflection object.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if the heap has reached [`GcPolicy::max_heap_objects`].
    pub fn alloc_runtime_type(
        &mut self,
        type_id: TypeId,
        full_name: impl Into<String>,
    ) -> Result<GcRef> {
        self.alloc(HeapObject::RuntimeType {
            type_id,
            full_name: full_name.into(),
        })
    }

    /// Reads `(type_id, full_name)` from the `System.Type` object referenced by `r`.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if `r` is invalid/stale or not a [`HeapObject::RuntimeType`].
    pub fn runtime_type_info(&self, r: GcRef) -> Result<(TypeId, &str)> {
        match self.get(r)? {
            HeapObject::RuntimeType { type_id, full_name } => Ok((*type_id, full_name.as_str())),
            other => Err(ForgeError::runtime(
                506,
                format!("managed object {r} is not a System.Type"),
            )
            .with_context(format!("actual_type={}", other.runtime_type_id()))),
        }
    }

    /// Allocates a managed `System.Reflection.MethodInfo` object.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if the heap has reached [`GcPolicy::max_heap_objects`].
    pub fn alloc_method_info(
        &mut self,
        declaring_type: TypeId,
        method_token: u32,
        name: impl Into<String>,
    ) -> Result<GcRef> {
        self.alloc(HeapObject::MethodInfo {
            declaring_type,
            method_token,
            name: name.into(),
        })
    }

    /// Reads `(declaring_type, method_token, name)` from the `MethodInfo` referenced by `r`.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if `r` is invalid/stale or not a [`HeapObject::MethodInfo`].
    pub fn method_info(&self, r: GcRef) -> Result<(TypeId, u32, &str)> {
        match self.get(r)? {
            HeapObject::MethodInfo {
                declaring_type,
                method_token,
                name,
            } => Ok((*declaring_type, *method_token, name.as_str())),
            other => Err(ForgeError::runtime(
                506,
                format!("managed object {r} is not a System.Reflection.MethodInfo"),
            )
            .with_context(format!("actual_type={}", other.runtime_type_id()))),
        }
    }

    /// Allocates a managed `System.Reflection.FieldInfo` object.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if the heap has reached [`GcPolicy::max_heap_objects`].
    pub fn alloc_field_info(
        &mut self,
        declaring_type: TypeId,
        field_slot: usize,
        name: impl Into<String>,
    ) -> Result<GcRef> {
        self.alloc(HeapObject::FieldInfo {
            declaring_type,
            field_slot,
            name: name.into(),
        })
    }

    /// Reads `(declaring_type, field_slot, name)` from the `FieldInfo` referenced by `r`.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if `r` is invalid/stale or not a [`HeapObject::FieldInfo`].
    pub fn field_info(&self, r: GcRef) -> Result<(TypeId, usize, &str)> {
        match self.get(r)? {
            HeapObject::FieldInfo {
                declaring_type,
                field_slot,
                name,
            } => Ok((*declaring_type, *field_slot, name.as_str())),
            other => Err(ForgeError::runtime(
                506,
                format!("managed object {r} is not a System.Reflection.FieldInfo"),
            )
            .with_context(format!("actual_type={}", other.runtime_type_id()))),
        }
    }

    /// Allocates a managed `System.Reflection.PropertyInfo` object.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if the heap has reached [`GcPolicy::max_heap_objects`].
    pub fn alloc_property_info(
        &mut self,
        declaring_type: TypeId,
        name: impl Into<String>,
    ) -> Result<GcRef> {
        self.alloc(HeapObject::PropertyInfo {
            declaring_type,
            name: name.into(),
        })
    }

    /// Reads `(declaring_type, name)` from the `PropertyInfo` referenced by `r`.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if `r` is invalid/stale or not a [`HeapObject::PropertyInfo`].
    pub fn property_info(&self, r: GcRef) -> Result<(TypeId, &str)> {
        match self.get(r)? {
            HeapObject::PropertyInfo {
                declaring_type,
                name,
            } => Ok((*declaring_type, name.as_str())),
            other => Err(ForgeError::runtime(
                506,
                format!("managed object {r} is not a System.Reflection.PropertyInfo"),
            )
            .with_context(format!("actual_type={}", other.runtime_type_id()))),
        }
    }

    /// Allocates a managed `System.Net.Http.HttpClient` instance.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if the heap has reached [`GcPolicy::max_heap_objects`].
    pub fn alloc_http_client(&mut self, base_address: Option<String>) -> Result<GcRef> {
        self.alloc(HeapObject::HttpClient { base_address })
    }

    /// Reads the optional `base_address` from the `HttpClient` referenced by `r`.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if `r` is invalid/stale or not a [`HeapObject::HttpClient`].
    pub fn http_client_base_address(&self, r: GcRef) -> Result<Option<&str>> {
        match self.get(r)? {
            HeapObject::HttpClient { base_address } => Ok(base_address.as_deref()),
            other => Err(ForgeError::runtime(
                506,
                format!("managed object {r} is not a System.Net.Http.HttpClient"),
            )
            .with_context(format!("actual_type={}", other.runtime_type_id()))),
        }
    }

    /// Updates the `base_address` of the `HttpClient` referenced by `r`.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if `r` is invalid/stale or not a [`HeapObject::HttpClient`].
    pub fn set_http_client_base_address(
        &mut self,
        r: GcRef,
        base_address: Option<String>,
    ) -> Result<()> {
        match self.get_mut(r)? {
            HeapObject::HttpClient { base_address: slot } => {
                *slot = base_address;
                Ok(())
            }
            other => Err(ForgeError::runtime(
                506,
                format!("managed object {r} is not a System.Net.Http.HttpClient"),
            )
            .with_context(format!("actual_type={}", other.runtime_type_id()))),
        }
    }

    /// Allocates a managed `System.Net.Http.HttpResponseMessage` instance.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if the heap has reached [`GcPolicy::max_heap_objects`].
    pub fn alloc_http_response_message(
        &mut self,
        status_code: i32,
        body: impl Into<String>,
    ) -> Result<GcRef> {
        self.alloc_http_response_message_with_content_type(status_code, body, None)
    }

    /// Allocates a managed `System.Net.Http.HttpResponseMessage` with an optional `Content-Type`.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if the heap has reached [`GcPolicy::max_heap_objects`].
    pub fn alloc_http_response_message_with_content_type(
        &mut self,
        status_code: i32,
        body: impl Into<String>,
        content_type: Option<String>,
    ) -> Result<GcRef> {
        self.alloc(HeapObject::HttpResponseMessage {
            status_code,
            body: body.into(),
            content_type,
        })
    }

    /// Reads `(status_code, body)` from the `HttpResponseMessage` referenced by `r`.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if `r` is invalid/stale or not a
    /// [`HeapObject::HttpResponseMessage`].
    pub fn http_response_message(&self, r: GcRef) -> Result<(i32, &str)> {
        match self.get(r)? {
            HeapObject::HttpResponseMessage {
                status_code, body, ..
            } => Ok((*status_code, body.as_str())),
            other => Err(ForgeError::runtime(
                506,
                format!("managed object {r} is not a System.Net.Http.HttpResponseMessage"),
            )
            .with_context(format!("actual_type={}", other.runtime_type_id()))),
        }
    }

    /// Reads the optional `Content-Type` header string from an `HttpResponseMessage`.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if `r` is invalid/stale or not an `HttpResponseMessage`.
    pub fn http_response_content_type(&self, r: GcRef) -> Result<Option<&str>> {
        match self.get(r)? {
            HeapObject::HttpResponseMessage { content_type, .. } => Ok(content_type.as_deref()),
            other => Err(ForgeError::runtime(
                506,
                format!("managed object {r} is not a System.Net.Http.HttpResponseMessage"),
            )
            .with_context(format!("actual_type={}", other.runtime_type_id()))),
        }
    }

    /// Allocates a managed `System.Net.Http.HttpContent`, `JsonContent`, or `StringContent`.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if the heap allocation limit is exceeded.
    pub fn alloc_http_content(
        &mut self,
        type_id: TypeId,
        body: impl Into<String>,
        content_type: Option<GcRef>,
    ) -> Result<GcRef> {
        self.alloc(HeapObject::HttpContent {
            type_id,
            body: body.into(),
            content_type,
        })
    }

    /// Allocates a managed `System.Net.Http.Headers.HttpContentHeaders` view over `content`.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if the heap allocation limit is exceeded.
    pub fn alloc_http_content_headers(&mut self, content: GcRef) -> Result<GcRef> {
        self.alloc(HeapObject::HttpContentHeaders { content })
    }

    /// Allocates a managed `System.Net.Http.Headers.MediaTypeHeaderValue`.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if the heap allocation limit is exceeded.
    pub fn alloc_media_type_header_value(
        &mut self,
        media_type: impl Into<String>,
        char_set: Option<String>,
    ) -> Result<GcRef> {
        self.alloc(HeapObject::MediaTypeHeaderValue {
            media_type: media_type.into(),
            char_set,
        })
    }

    /// Allocates a safe, GC-rooted `System.Span<T>` or `System.ReadOnlySpan<T>` handle.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if the heap has reached [`GcPolicy::max_heap_objects`].
    pub fn alloc_span(
        &mut self,
        type_id: TypeId,
        is_readonly: bool,
        element_kind: ArrayElementKind,
        backing: SpanBacking,
        offset: usize,
        length: usize,
    ) -> Result<GcRef> {
        self.alloc(HeapObject::Span {
            type_id,
            is_readonly,
            element_kind,
            backing,
            offset,
            length,
        })
    }

    /// Reads `(type_id, is_readonly, element_kind, backing, offset, length)` from a managed
    /// `Span<T>` or `ReadOnlySpan<T>`.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if `r` is invalid/stale or not a [`HeapObject::Span`].
    pub fn span_info(
        &self,
        r: GcRef,
    ) -> Result<(TypeId, bool, ArrayElementKind, SpanBacking, usize, usize)> {
        match self.get(r)? {
            HeapObject::Span {
                type_id,
                is_readonly,
                element_kind,
                backing,
                offset,
                length,
            } => Ok((
                *type_id,
                *is_readonly,
                *element_kind,
                *backing,
                *offset,
                *length,
            )),
            other => Err(ForgeError::runtime(
                506,
                format!("managed object {r} is not a System.Span<T> or ReadOnlySpan<T>"),
            )
            .with_context(format!("actual_type={}", other.runtime_type_id()))),
        }
    }

    /// Allocates a managed built-in or LINQ enumerator object on the heap.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if the heap has reached [`GcPolicy::max_heap_objects`].
    pub fn alloc_enumerator(&mut self, type_id: TypeId, kind: EnumeratorKind) -> Result<GcRef> {
        self.alloc(HeapObject::Enumerator { type_id, kind })
    }

    /// Returns shared access to `(type_id, kind)` for a managed [`HeapObject::Enumerator`].
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if `r` is invalid/stale or not a [`HeapObject::Enumerator`].
    pub fn enumerator(&self, r: GcRef) -> Result<(TypeId, &EnumeratorKind)> {
        match self.get(r)? {
            HeapObject::Enumerator { type_id, kind } => Ok((*type_id, kind)),
            other => Err(ForgeError::runtime(
                506,
                format!("managed object {r} is not a built-in enumerator"),
            )
            .with_context(format!("actual_type={}", other.runtime_type_id()))),
        }
    }

    /// Returns mutable access to `(type_id, kind)` for a managed [`HeapObject::Enumerator`].
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if `r` is invalid/stale or not a [`HeapObject::Enumerator`].
    pub fn enumerator_mut(&mut self, r: GcRef) -> Result<(TypeId, &mut EnumeratorKind)> {
        match self.get_mut(r)? {
            HeapObject::Enumerator { type_id, kind } => Ok((*type_id, kind)),
            other => Err(ForgeError::runtime(
                506,
                format!("managed object {r} is not a built-in enumerator"),
            )
            .with_context(format!("actual_type={}", other.runtime_type_id()))),
        }
    }

    /// Allocates a deferred `System.Linq.Enumerable` sequence object on the heap.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if the heap has reached [`GcPolicy::max_heap_objects`].
    pub fn alloc_linq_sequence(
        &mut self,
        type_id: TypeId,
        kind: LinqSequenceKind,
    ) -> Result<GcRef> {
        self.alloc(HeapObject::LinqSequence { type_id, kind })
    }

    /// Returns shared access to `(type_id, kind)` for a managed [`HeapObject::LinqSequence`].
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if `r` is invalid/stale or not a [`HeapObject::LinqSequence`].
    pub fn linq_sequence(&self, r: GcRef) -> Result<(TypeId, &LinqSequenceKind)> {
        match self.get(r)? {
            HeapObject::LinqSequence { type_id, kind } => Ok((*type_id, kind)),
            other => Err(ForgeError::runtime(
                506,
                format!("managed object {r} is not a System.Linq sequence"),
            )
            .with_context(format!("actual_type={}", other.runtime_type_id()))),
        }
    }

    /// Reads `(type_id, value)` from a boxed value-type object referenced by `r`.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if `r` is invalid/stale or does not refer to a
    /// [`HeapObject::Boxed`].
    pub fn get_boxed(&self, r: GcRef) -> Result<(TypeId, ManagedValue)> {
        match self.get(r)? {
            HeapObject::Boxed { type_id, value } => Ok((*type_id, *value)),
            other => Err(ForgeError::runtime(
                506,
                format!("managed object {r} is not a boxed value type"),
            )
            .with_context(format!("actual_type={}", other.runtime_type_id()))),
        }
    }

    /// Allocates a managed `System.Nullable<T>` value on the heap.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if the heap has reached [`GcPolicy::max_heap_objects`].
    pub fn alloc_nullable(
        &mut self,
        type_id: TypeId,
        has_value: bool,
        value: ManagedValue,
    ) -> Result<GcRef> {
        self.alloc(HeapObject::Nullable {
            type_id,
            has_value,
            value,
        })
    }

    /// Reads `(type_id, has_value, value)` from the `System.Nullable<T>` referenced by `r`.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if `r` is invalid/stale or not a [`HeapObject::Nullable`].
    pub fn get_nullable(&self, r: GcRef) -> Result<(TypeId, bool, ManagedValue)> {
        match self.get(r)? {
            HeapObject::Nullable {
                type_id,
                has_value,
                value,
            } => Ok((*type_id, *has_value, *value)),
            other => Err(ForgeError::runtime(
                506,
                format!("managed object {r} is not a System.Nullable<T>"),
            )
            .with_context(format!("actual_type={}", other.runtime_type_id()))),
        }
    }

    /// Allocates an exact 96-bit `System.Decimal` value on the heap.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if the heap has reached [`GcPolicy::max_heap_objects`].
    pub fn alloc_decimal(&mut self, lo: u32, mid: u32, hi: u32, flags: u32) -> Result<GcRef> {
        self.alloc(HeapObject::Decimal { lo, mid, hi, flags })
    }

    /// Reads `(lo, mid, hi, flags)` from the `System.Decimal` referenced by `r`.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if `r` is invalid/stale or not a [`HeapObject::Decimal`].
    pub fn get_decimal(&self, r: GcRef) -> Result<(u32, u32, u32, u32)> {
        match self.get(r)? {
            HeapObject::Decimal { lo, mid, hi, flags } => Ok((*lo, *mid, *hi, *flags)),
            other => Err(ForgeError::runtime(
                506,
                format!("managed object {r} is not a System.Decimal"),
            )
            .with_context(format!("actual_type={}", other.runtime_type_id()))),
        }
    }

    /// Allocates a `System.DateTime` value on the heap.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if the heap has reached [`GcPolicy::max_heap_objects`].
    pub fn alloc_datetime(&mut self, ticks: i64, kind: u8) -> Result<GcRef> {
        self.alloc(HeapObject::DateTime { ticks, kind })
    }

    /// Reads `(ticks, kind)` from the `System.DateTime` referenced by `r`.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if `r` is invalid/stale or not a [`HeapObject::DateTime`].
    pub fn get_datetime(&self, r: GcRef) -> Result<(i64, u8)> {
        match self.get(r)? {
            HeapObject::DateTime { ticks, kind } => Ok((*ticks, *kind)),
            other => Err(ForgeError::runtime(
                506,
                format!("managed object {r} is not a System.DateTime"),
            )
            .with_context(format!("actual_type={}", other.runtime_type_id()))),
        }
    }

    /// Allocates a `System.TimeSpan` value on the heap.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if the heap has reached [`GcPolicy::max_heap_objects`].
    pub fn alloc_timespan(&mut self, ticks: i64) -> Result<GcRef> {
        self.alloc(HeapObject::TimeSpan { ticks })
    }

    /// Reads `ticks` from the `System.TimeSpan` referenced by `r`.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if `r` is invalid/stale or not a [`HeapObject::TimeSpan`].
    pub fn get_timespan(&self, r: GcRef) -> Result<i64> {
        match self.get(r)? {
            HeapObject::TimeSpan { ticks } => Ok(*ticks),
            other => Err(ForgeError::runtime(
                506,
                format!("managed object {r} is not a System.TimeSpan"),
            )
            .with_context(format!("actual_type={}", other.runtime_type_id()))),
        }
    }

    /// Allocates a `System.DateOnly` value on the heap.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if the heap has reached [`GcPolicy::max_heap_objects`].
    pub fn alloc_dateonly(&mut self, day_number: i32) -> Result<GcRef> {
        self.alloc(HeapObject::DateOnly { day_number })
    }

    /// Reads `day_number` from the `System.DateOnly` referenced by `r`.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if `r` is invalid/stale or not a [`HeapObject::DateOnly`].
    pub fn get_dateonly(&self, r: GcRef) -> Result<i32> {
        match self.get(r)? {
            HeapObject::DateOnly { day_number } => Ok(*day_number),
            other => Err(ForgeError::runtime(
                506,
                format!("managed object {r} is not a System.DateOnly"),
            )
            .with_context(format!("actual_type={}", other.runtime_type_id()))),
        }
    }

    /// Allocates a `System.TimeOnly` value on the heap.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if the heap has reached [`GcPolicy::max_heap_objects`].
    pub fn alloc_timeonly(&mut self, ticks: i64) -> Result<GcRef> {
        self.alloc(HeapObject::TimeOnly { ticks })
    }

    /// Reads `ticks` from the `System.TimeOnly` referenced by `r`.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if `r` is invalid/stale or not a [`HeapObject::TimeOnly`].
    pub fn get_timeonly(&self, r: GcRef) -> Result<i64> {
        match self.get(r)? {
            HeapObject::TimeOnly { ticks } => Ok(*ticks),
            other => Err(ForgeError::runtime(
                506,
                format!("managed object {r} is not a System.TimeOnly"),
            )
            .with_context(format!("actual_type={}", other.runtime_type_id()))),
        }
    }

    /// Allocates a `System.DateTimeOffset` value on the heap.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if the heap has reached [`GcPolicy::max_heap_objects`].
    pub fn alloc_datetime_offset(&mut self, utc_ticks: i64, offset_minutes: i16) -> Result<GcRef> {
        self.alloc(HeapObject::DateTimeOffset {
            utc_ticks,
            offset_minutes,
        })
    }

    /// Reads `(utc_ticks, offset_minutes)` from the `System.DateTimeOffset` referenced by `r`.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if `r` is invalid/stale or not a [`HeapObject::DateTimeOffset`].
    pub fn get_datetime_offset(&self, r: GcRef) -> Result<(i64, i16)> {
        match self.get(r)? {
            HeapObject::DateTimeOffset {
                utc_ticks,
                offset_minutes,
            } => Ok((*utc_ticks, *offset_minutes)),
            other => Err(ForgeError::runtime(
                506,
                format!("managed object {r} is not a System.DateTimeOffset"),
            )
            .with_context(format!("actual_type={}", other.runtime_type_id()))),
        }
    }

    /// Allocates a `System.Threading.Tasks.ParallelOptions` instance on the heap.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if the heap has reached [`GcPolicy::max_heap_objects`].
    pub fn alloc_parallel_options(
        &mut self,
        max_degree_of_parallelism: i32,
        cancellation_token: Option<GcRef>,
    ) -> Result<GcRef> {
        self.alloc(HeapObject::ParallelOptions {
            max_degree_of_parallelism,
            cancellation_token,
        })
    }

    /// Reads `(max_degree_of_parallelism, cancellation_token)` from `ParallelOptions`.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if `r` is invalid/stale or not a [`HeapObject::ParallelOptions`].
    pub fn get_parallel_options(&self, r: GcRef) -> Result<(i32, Option<GcRef>)> {
        match self.get(r)? {
            HeapObject::ParallelOptions {
                max_degree_of_parallelism,
                cancellation_token,
            } => Ok((*max_degree_of_parallelism, *cancellation_token)),
            other => Err(ForgeError::runtime(
                506,
                format!("managed object {r} is not a System.Threading.Tasks.ParallelOptions"),
            )
            .with_context(format!("actual_type={}", other.runtime_type_id()))),
        }
    }

    /// Allocates a `System.Threading.Tasks.ParallelLoopResult` struct value on the heap.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if the heap has reached [`GcPolicy::max_heap_objects`].
    pub fn alloc_parallel_loop_result(
        &mut self,
        is_completed: bool,
        lowest_break_iteration: Option<i64>,
    ) -> Result<GcRef> {
        self.alloc(HeapObject::ParallelLoopResult {
            is_completed,
            lowest_break_iteration,
        })
    }

    /// Reads `(is_completed, lowest_break_iteration)` from `ParallelLoopResult`.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if `r` is invalid/stale or not a [`HeapObject::ParallelLoopResult`].
    pub fn get_parallel_loop_result(&self, r: GcRef) -> Result<(bool, Option<i64>)> {
        match self.get(r)? {
            HeapObject::ParallelLoopResult {
                is_completed,
                lowest_break_iteration,
            } => Ok((*is_completed, *lowest_break_iteration)),
            other => Err(ForgeError::runtime(
                506,
                format!("managed object {r} is not a System.Threading.Tasks.ParallelLoopResult"),
            )
            .with_context(format!("actual_type={}", other.runtime_type_id()))),
        }
    }

    /// Allocates a `System.Guid` value on the heap.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if the heap has reached [`GcPolicy::max_heap_objects`].
    pub fn alloc_guid(&mut self, bytes: [u8; 16]) -> Result<GcRef> {
        self.alloc(HeapObject::Guid { bytes })
    }

    /// Reads the 16-byte `.NET` GUID layout from the `System.Guid` referenced by `r`.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if `r` is invalid/stale or not a [`HeapObject::Guid`].
    pub fn get_guid(&self, r: GcRef) -> Result<[u8; 16]> {
        match self.get(r)? {
            HeapObject::Guid { bytes } => Ok(*bytes),
            other => Err(ForgeError::runtime(
                506,
                format!("managed object {r} is not a System.Guid"),
            )
            .with_context(format!("actual_type={}", other.runtime_type_id()))),
        }
    }

    /// Allocates a `System.Runtime.CompilerServices.DefaultInterpolatedStringHandler`.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if the heap has reached [`GcPolicy::max_heap_objects`].
    pub fn alloc_interpolated_string_handler(&mut self, capacity: usize) -> Result<GcRef> {
        self.alloc(HeapObject::InterpolatedStringHandler {
            buffer: String::with_capacity(capacity.min(65_536)),
        })
    }

    /// Returns shared access to the accumulated buffer of the
    /// `DefaultInterpolatedStringHandler` referenced by `r`.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if `r` is invalid/stale or not an
    /// [`HeapObject::InterpolatedStringHandler`].
    pub fn interpolated_handler(&self, r: GcRef) -> Result<&str> {
        match self.get(r)? {
            HeapObject::InterpolatedStringHandler { buffer } => Ok(buffer.as_str()),
            other => Err(ForgeError::runtime(
                506,
                format!("managed object {r} is not a DefaultInterpolatedStringHandler"),
            )
            .with_context(format!("actual_type={}", other.runtime_type_id()))),
        }
    }

    /// Returns mutable access to the accumulated buffer of the
    /// `DefaultInterpolatedStringHandler` referenced by `r`.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if `r` is invalid/stale or not an
    /// [`HeapObject::InterpolatedStringHandler`].
    pub fn interpolated_handler_mut(&mut self, r: GcRef) -> Result<&mut String> {
        match self.get_mut(r)? {
            HeapObject::InterpolatedStringHandler { buffer } => Ok(buffer),
            other => Err(ForgeError::runtime(
                506,
                format!("managed object {r} is not a DefaultInterpolatedStringHandler"),
            )
            .with_context(format!("actual_type={}", other.runtime_type_id()))),
        }
    }

    /// Allocates a managed `System.Collections.Generic.HashSet<T>`.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if the heap has reached [`GcPolicy::max_heap_objects`].
    pub fn alloc_hash_set(
        &mut self,
        type_id: TypeId,
        element_kind: ArrayElementKind,
        capacity: usize,
    ) -> Result<GcRef> {
        self.alloc_hash_set_with_comparer(type_id, element_kind, capacity, None)
    }

    /// Allocates a managed `System.Collections.Generic.HashSet<T>` with an optional
    /// `IEqualityComparer<T>` handle `comparer`.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if the heap has reached [`GcPolicy::max_heap_objects`].
    pub fn alloc_hash_set_with_comparer(
        &mut self,
        type_id: TypeId,
        element_kind: ArrayElementKind,
        capacity: usize,
        comparer: Option<GcRef>,
    ) -> Result<GcRef> {
        self.alloc(HeapObject::HashSet {
            type_id,
            element_kind,
            comparer,
            items: Vec::with_capacity(capacity.min(65_536)),
        })
    }

    /// Returns the optional `IEqualityComparer<T>` handle configured on the `HashSet<T>`
    /// referenced by `r`.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if `r` is invalid/stale or not a [`HeapObject::HashSet`].
    pub fn hash_set_comparer(&self, r: GcRef) -> Result<Option<GcRef>> {
        match self.get(r)? {
            HeapObject::HashSet { comparer, .. } => Ok(*comparer),
            other => Err(ForgeError::runtime(
                506,
                format!("managed object {r} is not a System.Collections.Generic.HashSet<T>"),
            )
            .with_context(format!("actual_type={}", other.runtime_type_id()))),
        }
    }

    /// Allocates a managed `System.Reflection.Assembly` runtime object.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if the heap has reached [`GcPolicy::max_heap_objects`].
    pub fn alloc_runtime_assembly(
        &mut self,
        assembly_index: usize,
        name: impl Into<String>,
    ) -> Result<GcRef> {
        self.alloc(HeapObject::RuntimeAssembly {
            assembly_index,
            name: name.into(),
        })
    }

    /// Returns `(assembly_index, name)` for the `System.Reflection.Assembly` referenced by `r`.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if `r` is invalid/stale or not a [`HeapObject::RuntimeAssembly`].
    pub fn runtime_assembly_info(&self, r: GcRef) -> Result<(usize, &str)> {
        match self.get(r)? {
            HeapObject::RuntimeAssembly {
                assembly_index,
                name,
            } => Ok((*assembly_index, name.as_str())),
            other => Err(ForgeError::runtime(
                506,
                format!("managed object {r} is not a System.Reflection.Assembly"),
            )
            .with_context(format!("actual_type={}", other.runtime_type_id()))),
        }
    }

    /// Allocates a managed `System.Reflection.AssemblyName` runtime object.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if the heap has reached [`GcPolicy::max_heap_objects`].
    pub fn alloc_assembly_name(&mut self, name: impl Into<String>) -> Result<GcRef> {
        self.alloc(HeapObject::AssemblyName { name: name.into() })
    }

    /// Allocates a managed `System.StringComparer` instance.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if the heap has reached [`GcPolicy::max_heap_objects`].
    pub fn alloc_string_comparer(
        &mut self,
        kind: crate::types::StringComparerKind,
    ) -> Result<GcRef> {
        self.alloc(HeapObject::StringComparer { kind })
    }

    /// Returns the [`crate::types::StringComparerKind`] if `r` references a
    /// [`HeapObject::StringComparer`], or `None` otherwise.
    pub fn string_comparer_kind(&self, r: GcRef) -> Option<crate::types::StringComparerKind> {
        match self.get(r).ok()? {
            HeapObject::StringComparer { kind } => Some(*kind),
            _ => None,
        }
    }

    /// Allocates a managed `System.Xml.Linq.XName`.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if the heap has reached [`GcPolicy::max_heap_objects`].
    pub fn alloc_xml_name(
        &mut self,
        local_name: impl Into<String>,
        namespace_name: impl Into<String>,
    ) -> Result<GcRef> {
        self.alloc(HeapObject::XmlName {
            local_name: local_name.into(),
            namespace_name: namespace_name.into(),
        })
    }

    /// Allocates a managed `System.Xml.Linq.XAttribute`.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if the heap has reached [`GcPolicy::max_heap_objects`].
    pub fn alloc_xml_attribute(&mut self, name: GcRef, value: impl Into<String>) -> Result<GcRef> {
        self.alloc(HeapObject::XmlAttribute {
            name,
            value: value.into(),
        })
    }

    /// Allocates a managed `System.Xml.Linq.XElement`.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if the heap has reached [`GcPolicy::max_heap_objects`].
    pub fn alloc_xml_element(
        &mut self,
        name: GcRef,
        attributes: Vec<GcRef>,
        children: Vec<crate::types::XmlChild>,
    ) -> Result<GcRef> {
        self.alloc(HeapObject::XmlElement {
            name,
            attributes,
            children,
        })
    }

    /// Allocates a managed `System.Xml.Linq.XDocument`.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if the heap has reached [`GcPolicy::max_heap_objects`].
    pub fn alloc_xml_document(
        &mut self,
        declaration: Option<(String, Option<String>, Option<String>)>,
        root: Option<GcRef>,
        children: Vec<crate::types::XmlChild>,
    ) -> Result<GcRef> {
        self.alloc(HeapObject::XmlDocument {
            declaration,
            root,
            children,
        })
    }

    /// Allocates a managed `System.Text.Json.JsonNamingPolicy`.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if the heap has reached [`GcPolicy::max_heap_objects`].
    pub fn alloc_json_naming_policy(
        &mut self,
        kind: crate::types::JsonNamingPolicyKind,
    ) -> Result<GcRef> {
        self.alloc(HeapObject::JsonNamingPolicy { kind })
    }

    /// Allocates a managed `System.Text.Json.JsonSerializerOptions`.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if the heap has reached [`GcPolicy::max_heap_objects`].
    pub fn alloc_json_serializer_options(&mut self) -> Result<GcRef> {
        self.alloc(HeapObject::JsonSerializerOptions {
            write_indented: false,
            property_name_case_insensitive: false,
            property_naming_policy: None,
        })
    }

    /// Allocates a managed `System.Text.Json.JsonWriterOptions`.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if the heap has reached [`GcPolicy::max_heap_objects`].
    pub fn alloc_json_writer_options(&mut self, indented: bool) -> Result<GcRef> {
        self.alloc(HeapObject::JsonWriterOptions { indented })
    }

    /// Allocates a managed `System.Text.Json.Utf8JsonWriter`.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if the heap has reached [`GcPolicy::max_heap_objects`].
    pub fn alloc_utf8_json_writer(&mut self, stream: GcRef, indented: bool) -> Result<GcRef> {
        self.alloc(HeapObject::Utf8JsonWriter {
            stream,
            indented,
            buffer: Vec::new(),
            stack: Vec::new(),
            pending_property: false,
            bytes_committed: 0,
            disposed: false,
        })
    }

    /// Allocates a managed `System.Collections.Generic.PriorityQueue<TElement, TPriority>`.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if the heap has reached [`GcPolicy::max_heap_objects`].
    pub fn alloc_priority_queue(&mut self, type_id: TypeId, capacity: usize) -> Result<GcRef> {
        self.alloc(HeapObject::PriorityQueue {
            type_id,
            nodes: Vec::with_capacity(capacity.min(65_536)),
        })
    }

    /// Returns `(type_id, count)` for the `PriorityQueue<TElement, TPriority>` referenced by `r`.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if `r` is invalid/stale or not a [`HeapObject::PriorityQueue`].
    pub fn priority_queue_info(&self, r: GcRef) -> Result<(TypeId, usize)> {
        match self.get(r)? {
            HeapObject::PriorityQueue { type_id, nodes } => Ok((*type_id, nodes.len())),
            other => Err(ForgeError::runtime(
                506,
                format!(
                    "managed object {r} is not a System.Collections.Generic.PriorityQueue<TElement, TPriority>"
                ),
            )
            .with_context(format!("actual_type={}", other.runtime_type_id()))),
        }
    }

    /// Returns shared access to the heap nodes of the `PriorityQueue` referenced by `r`.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if `r` is invalid/stale or not a [`HeapObject::PriorityQueue`].
    pub fn priority_queue_nodes(&self, r: GcRef) -> Result<&[(ManagedValue, ManagedValue)]> {
        match self.get(r)? {
            HeapObject::PriorityQueue { nodes, .. } => Ok(nodes.as_slice()),
            other => Err(ForgeError::runtime(
                506,
                format!(
                    "managed object {r} is not a System.Collections.Generic.PriorityQueue<TElement, TPriority>"
                ),
            )
            .with_context(format!("actual_type={}", other.runtime_type_id()))),
        }
    }

    /// Returns mutable access to the heap nodes of the `PriorityQueue` referenced by `r`.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if `r` is invalid/stale or not a [`HeapObject::PriorityQueue`].
    pub fn priority_queue_nodes_mut(
        &mut self,
        r: GcRef,
    ) -> Result<&mut Vec<(ManagedValue, ManagedValue)>> {
        match self.get_mut(r)? {
            HeapObject::PriorityQueue { nodes, .. } => Ok(nodes),
            other => Err(ForgeError::runtime(
                506,
                format!(
                    "managed object {r} is not a System.Collections.Generic.PriorityQueue<TElement, TPriority>"
                ),
            )
            .with_context(format!("actual_type={}", other.runtime_type_id()))),
        }
    }

    /// Allocates a managed `System.Index` value (`value >= 0`, `from_end`).
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if the heap has reached [`GcPolicy::max_heap_objects`].
    pub fn alloc_index(&mut self, value: i32, from_end: bool) -> Result<GcRef> {
        self.alloc(HeapObject::Index { value, from_end })
    }

    /// Reads `(value, from_end)` from a managed [`HeapObject::Index`].
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if `r` is invalid/stale or not a [`HeapObject::Index`].
    pub fn get_index(&self, r: GcRef) -> Result<(i32, bool)> {
        match self.get(r)? {
            HeapObject::Index { value, from_end } => Ok((*value, *from_end)),
            other => Err(ForgeError::runtime(
                506,
                format!("managed object {r} is not a System.Index"),
            )
            .with_context(format!("actual_type={}", other.runtime_type_id()))),
        }
    }

    /// Allocates a managed `System.Range` value (`start..end`).
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if the heap has reached [`GcPolicy::max_heap_objects`].
    pub fn alloc_range(
        &mut self,
        start_value: i32,
        start_from_end: bool,
        end_value: i32,
        end_from_end: bool,
    ) -> Result<GcRef> {
        self.alloc(HeapObject::Range {
            start_value,
            start_from_end,
            end_value,
            end_from_end,
        })
    }

    /// Reads `(start_value, start_from_end, end_value, end_from_end)` from a managed [`HeapObject::Range`].
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if `r` is invalid/stale or not a [`HeapObject::Range`].
    pub fn get_range(&self, r: GcRef) -> Result<(i32, bool, i32, bool)> {
        match self.get(r)? {
            HeapObject::Range {
                start_value,
                start_from_end,
                end_value,
                end_from_end,
            } => Ok((*start_value, *start_from_end, *end_value, *end_from_end)),
            other => Err(ForgeError::runtime(
                506,
                format!("managed object {r} is not a System.Range"),
            )
            .with_context(format!("actual_type={}", other.runtime_type_id()))),
        }
    }

    /// Allocates a GC-traced `System.Memory<T>` or `System.ReadOnlyMemory<T>` view.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if the heap has reached [`GcPolicy::max_heap_objects`].
    pub fn alloc_memory(
        &mut self,
        type_id: TypeId,
        is_readonly: bool,
        element_kind: ArrayElementKind,
        backing: SpanBacking,
        offset: usize,
        length: usize,
    ) -> Result<GcRef> {
        self.alloc(HeapObject::Memory {
            type_id,
            is_readonly,
            element_kind,
            backing,
            offset,
            length,
        })
    }

    /// Reads `(type_id, is_readonly, element_kind, backing, offset, length)` from a managed
    /// `Memory<T>` or `ReadOnlyMemory<T>`.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if `r` is invalid/stale or not a [`HeapObject::Memory`].
    pub fn memory_info(
        &self,
        r: GcRef,
    ) -> Result<(TypeId, bool, ArrayElementKind, SpanBacking, usize, usize)> {
        match self.get(r)? {
            HeapObject::Memory {
                type_id,
                is_readonly,
                element_kind,
                backing,
                offset,
                length,
            } => Ok((
                *type_id,
                *is_readonly,
                *element_kind,
                *backing,
                *offset,
                *length,
            )),
            other => Err(ForgeError::runtime(
                506,
                format!("managed object {r} is not a System.Memory<T> or ReadOnlyMemory<T>"),
            )
            .with_context(format!("actual_type={}", other.runtime_type_id()))),
        }
    }

    /// Allocates a GC-traced `System.ArraySegment<T>` view.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if the heap has reached [`GcPolicy::max_heap_objects`].
    pub fn alloc_array_segment(
        &mut self,
        type_id: TypeId,
        element_kind: ArrayElementKind,
        array: Option<GcRef>,
        offset: usize,
        count: usize,
    ) -> Result<GcRef> {
        self.alloc(HeapObject::ArraySegment {
            type_id,
            element_kind,
            array,
            offset,
            count,
        })
    }

    /// Reads `(type_id, element_kind, array, offset, count)` from a managed [`HeapObject::ArraySegment`].
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if `r` is invalid/stale or not a [`HeapObject::ArraySegment`].
    pub fn array_segment_info(
        &self,
        r: GcRef,
    ) -> Result<(TypeId, ArrayElementKind, Option<GcRef>, usize, usize)> {
        match self.get(r)? {
            HeapObject::ArraySegment {
                type_id,
                element_kind,
                array,
                offset,
                count,
            } => Ok((*type_id, *element_kind, *array, *offset, *count)),
            other => Err(ForgeError::runtime(
                506,
                format!("managed object {r} is not a System.ArraySegment<T>"),
            )
            .with_context(format!("actual_type={}", other.runtime_type_id()))),
        }
    }

    /// Allocates a GC-traced `System.Buffers.ArrayPool<T>` bucket pool.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if the heap has reached [`GcPolicy::max_heap_objects`].
    pub fn alloc_array_pool(
        &mut self,
        type_id: TypeId,
        element_kind: ArrayElementKind,
    ) -> Result<GcRef> {
        self.alloc(HeapObject::ArrayPool {
            type_id,
            element_kind,
            buckets: Vec::new(),
        })
    }

    /// Returns mutable access to `(element_kind, buckets)` of a managed [`HeapObject::ArrayPool`].
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if `r` is invalid/stale or not a [`HeapObject::ArrayPool`].
    pub fn array_pool_mut(&mut self, r: GcRef) -> Result<(ArrayElementKind, &mut Vec<Vec<GcRef>>)> {
        match self.get_mut(r)? {
            HeapObject::ArrayPool {
                element_kind,
                buckets,
                ..
            } => Ok((*element_kind, buckets)),
            other => Err(ForgeError::runtime(
                506,
                format!("managed object {r} is not a System.Buffers.ArrayPool<T>"),
            )
            .with_context(format!("actual_type={}", other.runtime_type_id()))),
        }
    }

    /// Allocates an immutable `System.Collections.Immutable.ImmutableArray<T>` snapshot.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if the heap has reached [`GcPolicy::max_heap_objects`].
    pub fn alloc_immutable_array(
        &mut self,
        type_id: TypeId,
        element_kind: ArrayElementKind,
        backing: Option<GcRef>,
    ) -> Result<GcRef> {
        self.alloc(HeapObject::ImmutableArray {
            type_id,
            element_kind,
            backing,
        })
    }

    /// Reads `(type_id, element_kind, backing)` from a managed [`HeapObject::ImmutableArray`].
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if `r` is invalid/stale or not a [`HeapObject::ImmutableArray`].
    pub fn immutable_array_info(
        &self,
        r: GcRef,
    ) -> Result<(TypeId, ArrayElementKind, Option<GcRef>)> {
        match self.get(r)? {
            HeapObject::ImmutableArray {
                type_id,
                element_kind,
                backing,
            } => Ok((*type_id, *element_kind, *backing)),
            other => Err(ForgeError::runtime(
                506,
                format!("managed object {r} is not an ImmutableArray<T>"),
            )
            .with_context(format!("actual_type={}", other.runtime_type_id()))),
        }
    }

    /// Allocates a mutable `System.Collections.Immutable.ImmutableArray<T>.Builder`.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if the heap has reached [`GcPolicy::max_heap_objects`].
    pub fn alloc_immutable_array_builder(
        &mut self,
        type_id: TypeId,
        element_kind: ArrayElementKind,
        capacity: usize,
    ) -> Result<GcRef> {
        self.alloc(HeapObject::ImmutableArrayBuilder {
            type_id,
            element_kind,
            items: Vec::with_capacity(capacity.min(65_536)),
            capacity,
        })
    }

    /// Allocates an immutable `System.Collections.Immutable.ImmutableList<T>` snapshot.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if the heap has reached [`GcPolicy::max_heap_objects`].
    pub fn alloc_immutable_list(
        &mut self,
        type_id: TypeId,
        element_kind: ArrayElementKind,
        items: Vec<ManagedValue>,
    ) -> Result<GcRef> {
        self.alloc(HeapObject::ImmutableList {
            type_id,
            element_kind,
            items,
        })
    }

    /// Reads `(type_id, element_kind, items)` from a managed [`HeapObject::ImmutableList`].
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if `r` is invalid/stale or not a [`HeapObject::ImmutableList`].
    pub fn immutable_list_info(
        &self,
        r: GcRef,
    ) -> Result<(TypeId, ArrayElementKind, &[ManagedValue])> {
        match self.get(r)? {
            HeapObject::ImmutableList {
                type_id,
                element_kind,
                items,
            } => Ok((*type_id, *element_kind, items.as_slice())),
            other => Err(ForgeError::runtime(
                506,
                format!("managed object {r} is not an ImmutableList<T>"),
            )
            .with_context(format!("actual_type={}", other.runtime_type_id()))),
        }
    }

    /// Allocates a mutable `System.Collections.Immutable.ImmutableList<T>.Builder`.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if the heap has reached [`GcPolicy::max_heap_objects`].
    pub fn alloc_immutable_list_builder(
        &mut self,
        type_id: TypeId,
        element_kind: ArrayElementKind,
        items: Vec<ManagedValue>,
    ) -> Result<GcRef> {
        self.alloc(HeapObject::ImmutableListBuilder {
            type_id,
            element_kind,
            items,
        })
    }

    /// Allocates an immutable `System.Collections.Immutable.ImmutableDictionary<TKey, TValue>` snapshot.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if the heap has reached [`GcPolicy::max_heap_objects`].
    pub fn alloc_immutable_dictionary(
        &mut self,
        type_id: TypeId,
        comparer: Option<GcRef>,
        entries: Vec<(ManagedValue, ManagedValue)>,
    ) -> Result<GcRef> {
        self.alloc(HeapObject::ImmutableDictionary {
            type_id,
            comparer,
            entries,
        })
    }

    /// Reads `(type_id, comparer, entries)` from a managed [`HeapObject::ImmutableDictionary`].
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if `r` is invalid/stale or not a [`HeapObject::ImmutableDictionary`].
    #[allow(clippy::type_complexity)]
    pub fn immutable_dictionary_info(
        &self,
        r: GcRef,
    ) -> Result<(TypeId, Option<GcRef>, &[(ManagedValue, ManagedValue)])> {
        match self.get(r)? {
            HeapObject::ImmutableDictionary {
                type_id,
                comparer,
                entries,
            } => Ok((*type_id, *comparer, entries.as_slice())),
            other => Err(ForgeError::runtime(
                506,
                format!("managed object {r} is not an ImmutableDictionary<TKey, TValue>"),
            )
            .with_context(format!("actual_type={}", other.runtime_type_id()))),
        }
    }

    /// Allocates a mutable `System.Collections.Immutable.ImmutableDictionary<TKey, TValue>.Builder`.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if the heap has reached [`GcPolicy::max_heap_objects`].
    pub fn alloc_immutable_dictionary_builder(
        &mut self,
        type_id: TypeId,
        comparer: Option<GcRef>,
        entries: Vec<(ManagedValue, ManagedValue)>,
    ) -> Result<GcRef> {
        self.alloc(HeapObject::ImmutableDictionaryBuilder {
            type_id,
            comparer,
            entries,
        })
    }

    /// Returns `(type_id, element_kind, count)` for the `HashSet<T>` referenced by `r`.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if `r` is invalid/stale or not a [`HeapObject::HashSet`].
    pub fn hash_set_info(&self, r: GcRef) -> Result<(TypeId, ArrayElementKind, usize)> {
        match self.get(r)? {
            HeapObject::HashSet {
                type_id,
                element_kind,
                items,
                ..
            } => Ok((*type_id, *element_kind, items.len())),
            other => Err(ForgeError::runtime(
                506,
                format!("managed object {r} is not a System.Collections.Generic.HashSet<T>"),
            )
            .with_context(format!("actual_type={}", other.runtime_type_id()))),
        }
    }

    /// Returns shared access to `(element_kind, items)` for the `HashSet<T>` referenced by `r`.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if `r` is invalid/stale or not a [`HeapObject::HashSet`].
    pub fn hash_set_items(&self, r: GcRef) -> Result<(ArrayElementKind, &[ManagedValue])> {
        match self.get(r)? {
            HeapObject::HashSet {
                element_kind,
                items,
                ..
            } => Ok((*element_kind, items.as_slice())),
            other => Err(ForgeError::runtime(
                506,
                format!("managed object {r} is not a System.Collections.Generic.HashSet<T>"),
            )
            .with_context(format!("actual_type={}", other.runtime_type_id()))),
        }
    }

    /// Returns mutable access to `(element_kind, items)` for the `HashSet<T>` referenced by `r`.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if `r` is invalid/stale or not a [`HeapObject::HashSet`].
    pub fn hash_set_items_mut(
        &mut self,
        r: GcRef,
    ) -> Result<(ArrayElementKind, &mut Vec<ManagedValue>)> {
        match self.get_mut(r)? {
            HeapObject::HashSet {
                element_kind,
                items,
                ..
            } => Ok((*element_kind, items)),
            other => Err(ForgeError::runtime(
                506,
                format!("managed object {r} is not a System.Collections.Generic.HashSet<T>"),
            )
            .with_context(format!("actual_type={}", other.runtime_type_id()))),
        }
    }

    /// Allocates a managed `System.Collections.Generic.Queue<T>`.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if the heap has reached [`GcPolicy::max_heap_objects`].
    pub fn alloc_queue(
        &mut self,
        type_id: TypeId,
        element_kind: ArrayElementKind,
        capacity: usize,
    ) -> Result<GcRef> {
        self.alloc(HeapObject::Queue {
            type_id,
            element_kind,
            items: VecDeque::with_capacity(capacity.min(65_536)),
        })
    }

    /// Returns `(type_id, element_kind, count)` for the `Queue<T>` referenced by `r`.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if `r` is invalid/stale or not a [`HeapObject::Queue`].
    pub fn queue_info(&self, r: GcRef) -> Result<(TypeId, ArrayElementKind, usize)> {
        match self.get(r)? {
            HeapObject::Queue {
                type_id,
                element_kind,
                items,
            } => Ok((*type_id, *element_kind, items.len())),
            other => Err(ForgeError::runtime(
                506,
                format!("managed object {r} is not a System.Collections.Generic.Queue<T>"),
            )
            .with_context(format!("actual_type={}", other.runtime_type_id()))),
        }
    }

    /// Returns shared access to `(element_kind, items)` for the `Queue<T>` referenced by `r`.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if `r` is invalid/stale or not a [`HeapObject::Queue`].
    pub fn queue_items(&self, r: GcRef) -> Result<(ArrayElementKind, &VecDeque<ManagedValue>)> {
        match self.get(r)? {
            HeapObject::Queue {
                element_kind,
                items,
                ..
            } => Ok((*element_kind, items)),
            other => Err(ForgeError::runtime(
                506,
                format!("managed object {r} is not a System.Collections.Generic.Queue<T>"),
            )
            .with_context(format!("actual_type={}", other.runtime_type_id()))),
        }
    }

    /// Returns mutable access to `(element_kind, items)` for the `Queue<T>` referenced by `r`.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if `r` is invalid/stale or not a [`HeapObject::Queue`].
    pub fn queue_items_mut(
        &mut self,
        r: GcRef,
    ) -> Result<(ArrayElementKind, &mut VecDeque<ManagedValue>)> {
        match self.get_mut(r)? {
            HeapObject::Queue {
                element_kind,
                items,
                ..
            } => Ok((*element_kind, items)),
            other => Err(ForgeError::runtime(
                506,
                format!("managed object {r} is not a System.Collections.Generic.Queue<T>"),
            )
            .with_context(format!("actual_type={}", other.runtime_type_id()))),
        }
    }

    /// Allocates a managed `System.Collections.Generic.Stack<T>`.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if the heap has reached [`GcPolicy::max_heap_objects`].
    pub fn alloc_stack(
        &mut self,
        type_id: TypeId,
        element_kind: ArrayElementKind,
        capacity: usize,
    ) -> Result<GcRef> {
        self.alloc(HeapObject::Stack {
            type_id,
            element_kind,
            items: Vec::with_capacity(capacity.min(65_536)),
        })
    }

    /// Returns `(type_id, element_kind, count)` for the `Stack<T>` referenced by `r`.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if `r` is invalid/stale or not a [`HeapObject::Stack`].
    pub fn stack_info(&self, r: GcRef) -> Result<(TypeId, ArrayElementKind, usize)> {
        match self.get(r)? {
            HeapObject::Stack {
                type_id,
                element_kind,
                items,
            } => Ok((*type_id, *element_kind, items.len())),
            other => Err(ForgeError::runtime(
                506,
                format!("managed object {r} is not a System.Collections.Generic.Stack<T>"),
            )
            .with_context(format!("actual_type={}", other.runtime_type_id()))),
        }
    }

    /// Returns shared access to `(element_kind, items)` for the `Stack<T>` referenced by `r`.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if `r` is invalid/stale or not a [`HeapObject::Stack`].
    pub fn stack_items(&self, r: GcRef) -> Result<(ArrayElementKind, &[ManagedValue])> {
        match self.get(r)? {
            HeapObject::Stack {
                element_kind,
                items,
                ..
            } => Ok((*element_kind, items.as_slice())),
            other => Err(ForgeError::runtime(
                506,
                format!("managed object {r} is not a System.Collections.Generic.Stack<T>"),
            )
            .with_context(format!("actual_type={}", other.runtime_type_id()))),
        }
    }

    /// Returns mutable access to `(element_kind, items)` for the `Stack<T>` referenced by `r`.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if `r` is invalid/stale or not a [`HeapObject::Stack`].
    pub fn stack_items_mut(
        &mut self,
        r: GcRef,
    ) -> Result<(ArrayElementKind, &mut Vec<ManagedValue>)> {
        match self.get_mut(r)? {
            HeapObject::Stack {
                element_kind,
                items,
                ..
            } => Ok((*element_kind, items)),
            other => Err(ForgeError::runtime(
                506,
                format!("managed object {r} is not a System.Collections.Generic.Stack<T>"),
            )
            .with_context(format!("actual_type={}", other.runtime_type_id()))),
        }
    }

    /// Allocates a managed `System.Collections.Concurrent.ConcurrentDictionary<TKey, TValue>`.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if the heap has reached [`GcPolicy::max_heap_objects`].
    pub fn alloc_concurrent_dictionary(
        &mut self,
        type_id: TypeId,
        capacity: usize,
    ) -> Result<GcRef> {
        self.alloc(HeapObject::ConcurrentDictionary {
            type_id,
            entries: Vec::with_capacity(capacity.min(65_536)),
            next_version: 1,
        })
    }

    /// Returns `(type_id, count)` for the `ConcurrentDictionary<K, V>` referenced by `r`.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if `r` is invalid/stale or not a
    /// [`HeapObject::ConcurrentDictionary`].
    pub fn concurrent_dictionary_info(&self, r: GcRef) -> Result<(TypeId, usize)> {
        match self.get(r)? {
            HeapObject::ConcurrentDictionary {
                type_id, entries, ..
            } => Ok((*type_id, entries.len())),
            other => Err(ForgeError::runtime(
                506,
                format!(
                    "managed object {r} is not a System.Collections.Concurrent.ConcurrentDictionary<K, V>"
                ),
            )
            .with_context(format!("actual_type={}", other.runtime_type_id()))),
        }
    }

    /// Returns shared access to `(key, value, version)` entries for the
    /// `ConcurrentDictionary<K, V>` referenced by `r`.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if `r` is invalid/stale or not a
    /// [`HeapObject::ConcurrentDictionary`].
    pub fn concurrent_dictionary_entries(
        &self,
        r: GcRef,
    ) -> Result<&[(ManagedValue, ManagedValue, u64)]> {
        match self.get(r)? {
            HeapObject::ConcurrentDictionary { entries, .. } => Ok(entries.as_slice()),
            other => Err(ForgeError::runtime(
                506,
                format!(
                    "managed object {r} is not a System.Collections.Concurrent.ConcurrentDictionary<K, V>"
                ),
            )
            .with_context(format!("actual_type={}", other.runtime_type_id()))),
        }
    }

    /// Returns mutable access to `(entries, next_version)` for the
    /// `ConcurrentDictionary<K, V>` referenced by `r`.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if `r` is invalid/stale or not a
    /// [`HeapObject::ConcurrentDictionary`].
    #[allow(clippy::type_complexity)]
    pub fn concurrent_dictionary_entries_mut(
        &mut self,
        r: GcRef,
    ) -> Result<(&mut Vec<(ManagedValue, ManagedValue, u64)>, &mut u64)> {
        match self.get_mut(r)? {
            HeapObject::ConcurrentDictionary {
                entries,
                next_version,
                ..
            } => Ok((entries, next_version)),
            other => Err(ForgeError::runtime(
                506,
                format!(
                    "managed object {r} is not a System.Collections.Concurrent.ConcurrentDictionary<K, V>"
                ),
            )
            .with_context(format!("actual_type={}", other.runtime_type_id()))),
        }
    }

    /// Allocates a managed `System.Text.Encoding` instance.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if the heap has reached [`GcPolicy::max_heap_objects`].
    pub fn alloc_encoding(&mut self, kind: EncodingKind) -> Result<GcRef> {
        self.alloc(HeapObject::Encoding { kind })
    }

    /// Reads the [`EncodingKind`] from the `System.Text.Encoding` referenced by `r`.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if `r` is invalid/stale or not a [`HeapObject::Encoding`].
    pub fn get_encoding(&self, r: GcRef) -> Result<EncodingKind> {
        match self.get(r)? {
            HeapObject::Encoding { kind } => Ok(*kind),
            other => Err(ForgeError::runtime(
                506,
                format!("managed object {r} is not a System.Text.Encoding"),
            )
            .with_context(format!("actual_type={}", other.runtime_type_id()))),
        }
    }

    /// Allocates a managed `System.IO.MemoryStream`.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if the heap has reached [`GcPolicy::max_heap_objects`].
    pub fn alloc_memory_stream(&mut self, buffer: Vec<u8>, writable: bool) -> Result<GcRef> {
        self.alloc(HeapObject::MemoryStream {
            buffer,
            position: 0,
            writable,
            closed: false,
        })
    }

    /// Allocates a managed `System.Numerics.BigInteger` value on the heap.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if the heap has reached [`GcPolicy::max_heap_objects`].
    pub fn alloc_bigint(&mut self, sign: i8, limbs: Vec<u32>) -> Result<GcRef> {
        self.alloc(HeapObject::BigInteger { sign, limbs })
    }

    /// Reads `(sign, limbs)` from the `System.Numerics.BigInteger` referenced by `r`.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if `r` is invalid/stale or not a [`HeapObject::BigInteger`].
    pub fn get_bigint(&self, r: GcRef) -> Result<(i8, &[u32])> {
        match self.get(r)? {
            HeapObject::BigInteger { sign, limbs } => Ok((*sign, limbs.as_slice())),
            other => Err(ForgeError::runtime(
                506,
                format!("managed object {r} is not a System.Numerics.BigInteger"),
            )
            .with_context(format!("actual_type={}", other.runtime_type_id()))),
        }
    }

    /// Allocates a managed `System.Text.Json.JsonDocument`.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if the heap has reached [`GcPolicy::max_heap_objects`].
    pub fn alloc_json_document(&mut self, nodes: Vec<JsonDomNode>, root: usize) -> Result<GcRef> {
        self.alloc(HeapObject::JsonDocument {
            nodes,
            root,
            disposed: false,
        })
    }

    /// Allocates a managed `System.Text.Json.JsonElement`.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if the heap has reached [`GcPolicy::max_heap_objects`].
    pub fn alloc_json_element(&mut self, doc: Option<GcRef>, node_index: usize) -> Result<GcRef> {
        self.alloc(HeapObject::JsonElement { doc, node_index })
    }

    /// Allocates a managed `System.Text.Json.JsonProperty`.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if the heap has reached [`GcPolicy::max_heap_objects`].
    pub fn alloc_json_property(
        &mut self,
        doc: Option<GcRef>,
        name: String,
        value_index: usize,
    ) -> Result<GcRef> {
        self.alloc(HeapObject::JsonProperty {
            doc,
            name,
            value_index,
        })
    }

    /// Allocates a managed `System.Text.Json.JsonElement+ArrayEnumerator`.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if the heap has reached [`GcPolicy::max_heap_objects`].
    pub fn alloc_json_array_enumerator(
        &mut self,
        doc: Option<GcRef>,
        elements: Vec<usize>,
    ) -> Result<GcRef> {
        self.alloc(HeapObject::JsonArrayEnumerator {
            doc,
            elements,
            cursor: -1,
        })
    }

    /// Allocates a managed `System.Text.Json.JsonElement+ObjectEnumerator`.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if the heap has reached [`GcPolicy::max_heap_objects`].
    pub fn alloc_json_object_enumerator(
        &mut self,
        doc: Option<GcRef>,
        properties: Vec<(String, usize)>,
    ) -> Result<GcRef> {
        self.alloc(HeapObject::JsonObjectEnumerator {
            doc,
            properties,
            cursor: -1,
        })
    }

    /// Allocates a managed `System.Security.Cryptography.SHA256` instance.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if the heap has reached [`GcPolicy::max_heap_objects`].
    pub fn alloc_sha256(&mut self) -> Result<GcRef> {
        self.alloc(HeapObject::Sha256 { disposed: false })
    }

    /// Allocates a managed `System.Security.Cryptography.SHA384` instance.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if the heap has reached [`GcPolicy::max_heap_objects`].
    pub fn alloc_sha384(&mut self) -> Result<GcRef> {
        self.alloc(HeapObject::Sha384 { disposed: false })
    }

    /// Allocates a managed `System.Security.Cryptography.SHA512` instance.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if the heap has reached [`GcPolicy::max_heap_objects`].
    pub fn alloc_sha512(&mut self) -> Result<GcRef> {
        self.alloc(HeapObject::Sha512 { disposed: false })
    }

    /// Allocates a managed `System.Security.Cryptography.HMACSHA256` instance.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if the heap has reached [`GcPolicy::max_heap_objects`].
    pub fn alloc_hmac_sha256(&mut self, key: Vec<u8>) -> Result<GcRef> {
        self.alloc(HeapObject::HmacSha256 {
            key,
            disposed: false,
        })
    }

    /// Allocates a managed `System.Security.Cryptography.HMACSHA384` instance.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if the heap has reached [`GcPolicy::max_heap_objects`].
    pub fn alloc_hmac_sha384(&mut self, key: Vec<u8>) -> Result<GcRef> {
        self.alloc(HeapObject::HmacSha384 {
            key,
            disposed: false,
        })
    }

    /// Allocates a managed `System.Security.Cryptography.HMACSHA512` instance.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if the heap has reached [`GcPolicy::max_heap_objects`].
    pub fn alloc_hmac_sha512(&mut self, key: Vec<u8>) -> Result<GcRef> {
        self.alloc(HeapObject::HmacSha512 {
            key,
            disposed: false,
        })
    }

    /// Allocates a managed `System.Security.Cryptography.AesGcm` instance.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if the heap has reached [`GcPolicy::max_heap_objects`].
    pub fn alloc_aes_gcm(
        &mut self,
        round_keys: Vec<u32>,
        rounds: u8,
        h_subkey: [u8; 16],
        tag_size: Option<u8>,
    ) -> Result<GcRef> {
        self.alloc(HeapObject::AesGcm {
            round_keys,
            rounds,
            h_subkey,
            tag_size,
            disposed: false,
        })
    }

    /// Allocates a managed `System.Security.Cryptography.KeySizes` descriptor.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if the heap has reached [`GcPolicy::max_heap_objects`].
    pub fn alloc_key_sizes(
        &mut self,
        min_size: i32,
        max_size: i32,
        skip_size: i32,
    ) -> Result<GcRef> {
        self.alloc(HeapObject::KeySizes {
            min_size,
            max_size,
            skip_size,
        })
    }

    /// Allocates a managed `System.Security.Cryptography.ChaCha20Poly1305` AEAD instance.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if the heap has reached [`GcPolicy::max_heap_objects`].
    pub fn alloc_chacha20_poly1305(&mut self, key: [u8; 32]) -> Result<GcRef> {
        self.alloc(HeapObject::ChaCha20Poly1305 {
            key,
            disposed: false,
        })
    }

    /// Allocates a managed `System.Threading.Lock` mutual-exclusion lock.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if the heap has reached [`GcPolicy::max_heap_objects`].
    pub fn alloc_threading_lock(&mut self) -> Result<GcRef> {
        self.alloc(HeapObject::ThreadingLock {
            owner_thread: None,
            recursion_count: 0,
        })
    }

    /// Allocates a managed `System.Threading.Lock+Scope` RAII guard.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if the heap has reached [`GcPolicy::max_heap_objects`].
    pub fn alloc_threading_lock_scope(&mut self, lock_ref: Option<GcRef>) -> Result<GcRef> {
        self.alloc(HeapObject::ThreadingLockScope { lock_ref })
    }

    /// Allocates a managed `System.Threading.ReaderWriterLockSlim` instance.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if the heap has reached [`GcPolicy::max_heap_objects`].
    pub fn alloc_reader_writer_lock_slim(&mut self, recursion_policy: i32) -> Result<GcRef> {
        self.alloc(HeapObject::ReaderWriterLockSlim {
            recursion_policy,
            read_holders: Vec::new(),
            upgradeable_holder: None,
            write_holder: None,
            waiting_write_count: 0,
            disposed: false,
        })
    }

    /// Allocates a managed `System.Threading.CountdownEvent` instance.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if the heap has reached [`GcPolicy::max_heap_objects`].
    pub fn alloc_countdown_event(&mut self, initial_count: i32) -> Result<GcRef> {
        self.alloc(HeapObject::CountdownEvent {
            initial_count,
            current_count: initial_count,
            disposed: false,
        })
    }

    /// Allocates a managed `System.Security.Cryptography.RandomNumberGenerator` instance.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if the heap has reached [`GcPolicy::max_heap_objects`].
    pub fn alloc_rng(&mut self) -> Result<GcRef> {
        self.alloc(HeapObject::RandomNumberGenerator { disposed: false })
    }

    /// Allocates a managed `System.Random` instance.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if the heap has reached [`GcPolicy::max_heap_objects`].
    pub fn alloc_random(&mut self, kind: RandomStateKind) -> Result<GcRef> {
        self.alloc(HeapObject::Random { kind })
    }

    /// Allocates a managed `System.IO.Compression.GZipStream` or `DeflateStream`.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if the heap has reached [`GcPolicy::max_heap_objects`].
    pub fn alloc_compression_stream(
        &mut self,
        kind: CompressionStreamKind,
        mode: CompressionModeKind,
        base_stream: GcRef,
        leave_open: bool,
    ) -> Result<GcRef> {
        self.alloc(HeapObject::CompressionStream {
            kind,
            mode,
            base_stream,
            leave_open,
            write_buffer: Vec::new(),
            decoded_buffer: None,
            read_pos: 0,
            closed: false,
        })
    }

    /// Allocates a managed `System.IO.FileStream` referencing an open OS file handle ID.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if the heap has reached [`GcPolicy::max_heap_objects`].
    pub fn alloc_file_stream(
        &mut self,
        handle_id: u64,
        path: String,
        can_read: bool,
        can_write: bool,
    ) -> Result<GcRef> {
        self.alloc(HeapObject::FileStream {
            handle_id,
            path,
            can_read,
            can_write,
            closed: false,
        })
    }

    /// Allocates a managed `System.IO.BinaryWriter`.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if the heap has reached [`GcPolicy::max_heap_objects`].
    pub fn alloc_binary_writer(
        &mut self,
        stream: GcRef,
        encoding: EncodingKind,
        leave_open: bool,
    ) -> Result<GcRef> {
        self.alloc(HeapObject::BinaryWriter {
            stream,
            encoding,
            leave_open,
            closed: false,
        })
    }

    /// Allocates a managed `System.IO.BinaryReader`.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if the heap has reached [`GcPolicy::max_heap_objects`].
    pub fn alloc_binary_reader(
        &mut self,
        stream: GcRef,
        encoding: EncodingKind,
        leave_open: bool,
    ) -> Result<GcRef> {
        self.alloc(HeapObject::BinaryReader {
            stream,
            encoding,
            leave_open,
            closed: false,
        })
    }

    /// Allocates a managed `System.Net.IPAddress`.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if the heap has reached [`GcPolicy::max_heap_objects`].
    pub fn alloc_ip_address(&mut self, addr: IpAddr) -> Result<GcRef> {
        self.alloc(HeapObject::IpAddress { addr })
    }

    /// Allocates a managed `System.Net.IPEndPoint`.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if the heap has reached [`GcPolicy::max_heap_objects`].
    pub fn alloc_ip_endpoint(&mut self, address: GcRef, port: i32) -> Result<GcRef> {
        self.alloc(HeapObject::IpEndPoint { address, port })
    }

    /// Allocates a managed `System.Net.Sockets.TcpListener`.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if the heap has reached [`GcPolicy::max_heap_objects`].
    pub fn alloc_tcp_listener(&mut self, bind_ip: IpAddr, bound_port: u16) -> Result<GcRef> {
        self.alloc(HeapObject::TcpListener {
            listener_id: None,
            bind_ip,
            bound_port,
            started: false,
            disposed: false,
        })
    }

    /// Allocates a managed `System.Net.Sockets.TcpClient`.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if the heap has reached [`GcPolicy::max_heap_objects`].
    pub fn alloc_tcp_client(&mut self, stream_id: Option<u64>) -> Result<GcRef> {
        self.alloc(HeapObject::TcpClient {
            stream_id,
            disposed: false,
        })
    }

    /// Allocates a managed `System.Net.Sockets.NetworkStream`.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if the heap has reached [`GcPolicy::max_heap_objects`].
    pub fn alloc_network_stream(&mut self, stream_id: u64) -> Result<GcRef> {
        self.alloc(HeapObject::NetworkStream {
            stream_id,
            closed: false,
        })
    }

    /// Allocates a managed `System.Reflection.ConstructorInfo` reflection handle.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if the heap has reached [`GcPolicy::max_heap_objects`].
    pub fn alloc_constructor_info(
        &mut self,
        declaring_type: TypeId,
        method_token: u32,
        name: impl Into<String>,
    ) -> Result<GcRef> {
        self.alloc(HeapObject::ConstructorInfo {
            declaring_type,
            method_token,
            name: name.into(),
        })
    }

    /// Returns `(declaring_type, method_token, name)` for a [`HeapObject::ConstructorInfo`].
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if `r` is invalid or is not a [`HeapObject::ConstructorInfo`].
    pub fn constructor_info(&self, r: GcRef) -> Result<(TypeId, u32, &str)> {
        match self.get(r)? {
            HeapObject::ConstructorInfo {
                declaring_type,
                method_token,
                name,
            } => Ok((*declaring_type, *method_token, name.as_str())),
            other => Err(ForgeError::runtime(
                506,
                format!("managed object {r} is not a System.Reflection.ConstructorInfo"),
            )
            .with_context(format!("actual_type={}", other.runtime_type_id()))),
        }
    }

    /// Allocates a managed `System.Uri` object.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if the heap has reached [`GcPolicy::max_heap_objects`].
    #[allow(clippy::too_many_arguments)]
    pub fn alloc_uri(
        &mut self,
        original_string: String,
        is_absolute: bool,
        scheme: String,
        user_info: String,
        host: String,
        port: i32,
        is_default_port: bool,
        absolute_path: String,
        query: String,
        fragment: String,
        absolute_uri: String,
        display_string: String,
    ) -> Result<GcRef> {
        self.alloc(HeapObject::Uri {
            original_string,
            is_absolute,
            scheme,
            user_info,
            host,
            port,
            is_default_port,
            absolute_path,
            query,
            fragment,
            absolute_uri,
            display_string,
        })
    }

    /// Allocates a managed `System.UriBuilder` object.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if the heap has reached [`GcPolicy::max_heap_objects`].
    #[allow(clippy::too_many_arguments)]
    pub fn alloc_uri_builder(
        &mut self,
        scheme: String,
        user_name: String,
        password: String,
        host: String,
        port: i32,
        path: String,
        query: String,
        fragment: String,
    ) -> Result<GcRef> {
        self.alloc(HeapObject::UriBuilder {
            scheme,
            user_name,
            password,
            host,
            port,
            path,
            query,
            fragment,
        })
    }

    /// Allocates a managed `System.IO.StreamWriter`.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if the heap has reached [`GcPolicy::max_heap_objects`].
    pub fn alloc_stream_writer(
        &mut self,
        target: StreamWriterTarget,
        encoding: EncodingKind,
    ) -> Result<GcRef> {
        self.alloc(HeapObject::StreamWriter {
            target,
            encoding,
            buffer: Vec::new(),
            closed: false,
        })
    }

    /// Allocates a managed `System.IO.StreamReader`.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if the heap has reached [`GcPolicy::max_heap_objects`].
    pub fn alloc_stream_reader(
        &mut self,
        stream: Option<GcRef>,
        leave_open: bool,
        encoding: EncodingKind,
        buffer: Vec<u8>,
    ) -> Result<GcRef> {
        self.alloc(HeapObject::StreamReader {
            stream,
            leave_open,
            encoding,
            buffer,
            byte_pos: 0,
            bom_checked: false,
            closed: false,
        })
    }

    /// Allocates a managed `System.Diagnostics.Stopwatch`.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if the heap has reached [`GcPolicy::max_heap_objects`].
    pub fn alloc_stopwatch(&mut self, started_at: Option<Instant>) -> Result<GcRef> {
        self.alloc(HeapObject::Stopwatch {
            elapsed_ticks: 0,
            started_at,
        })
    }

    /// Allocates a managed `System.Text.RegularExpressions.Regex`.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if the heap has reached [`GcPolicy::max_heap_objects`].
    pub fn alloc_regex(&mut self, pattern: String, options: i32) -> Result<GcRef> {
        self.alloc(HeapObject::Regex { pattern, options })
    }

    /// Allocates a managed `System.Text.RegularExpressions.Match`.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if the heap has reached [`GcPolicy::max_heap_objects`].
    #[allow(clippy::too_many_arguments)]
    pub fn alloc_regex_match(
        &mut self,
        success: bool,
        input: String,
        index: usize,
        length: usize,
        groups: Vec<RegexGroupData>,
        next_char_index: usize,
        pattern: String,
        options: i32,
    ) -> Result<GcRef> {
        self.alloc(HeapObject::RegexMatch {
            success,
            input,
            index,
            length,
            groups,
            next_char_index,
            pattern,
            options,
        })
    }

    /// Allocates a managed `System.Text.RegularExpressions.Group`.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if the heap has reached [`GcPolicy::max_heap_objects`].
    pub fn alloc_regex_group(
        &mut self,
        success: bool,
        value: String,
        index: usize,
        length: usize,
    ) -> Result<GcRef> {
        self.alloc(HeapObject::RegexGroup {
            success,
            value,
            index,
            length,
        })
    }

    /// Allocates a managed `System.Text.RegularExpressions.GroupCollection`.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if the heap has reached [`GcPolicy::max_heap_objects`].
    pub fn alloc_regex_group_collection(&mut self, groups: Vec<RegexGroupData>) -> Result<GcRef> {
        self.alloc(HeapObject::RegexGroupCollection { groups })
    }

    /// Allocates a managed `System.Text.RegularExpressions.MatchCollection`.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if the heap has reached [`GcPolicy::max_heap_objects`].
    pub fn alloc_regex_match_collection(&mut self, matches: Vec<GcRef>) -> Result<GcRef> {
        self.alloc(HeapObject::RegexMatchCollection { matches })
    }

    /// Reads `(type_id, target, method)` from a delegate object referenced by `r`.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if `r` is invalid/stale or does not refer to a
    /// [`HeapObject::Delegate`].
    pub fn get_delegate(&self, r: GcRef) -> Result<(TypeId, Option<GcRef>, MethodHandle)> {
        match self.get(r)? {
            HeapObject::Delegate {
                type_id,
                target,
                method,
            } => Ok((*type_id, *target, *method)),
            other => Err(
                ForgeError::runtime(506, format!("managed object {r} is not a delegate"))
                    .with_context(format!("actual_type={}", other.runtime_type_id())),
            ),
        }
    }

    /// Returns a shared reference to the live [`HeapObject`] referenced by `r`.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] in [`forge_foundation::ErrorDomain::Runtime`] if `r` is
    /// stale, swept, or out of bounds.
    pub fn get(&self, r: GcRef) -> Result<&HeapObject> {
        let idx = self.resolve_slot(r)?;
        self.slots[idx].object.as_ref().ok_or_else(|| {
            ForgeError::runtime(505, format!("dangling or swept managed handle {r}"))
        })
    }

    /// Returns a mutable reference to the live [`HeapObject`] referenced by `r`.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] in [`forge_foundation::ErrorDomain::Runtime`] if `r` is
    /// stale, swept, or out of bounds.
    pub fn get_mut(&mut self, r: GcRef) -> Result<&mut HeapObject> {
        let idx = self.resolve_slot(r)?;
        self.slots[idx].object.as_mut().ok_or_else(|| {
            ForgeError::runtime(505, format!("dangling or swept managed handle {r}"))
        })
    }

    /// Returns the runtime [`TypeId`] of the live object referenced by `r`.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if `r` is invalid or stale.
    pub fn object_type_id(&self, r: GcRef) -> Result<TypeId> {
        Ok(self.get(r)?.runtime_type_id())
    }

    /// Looks up a managed `System.String` by its [`GcRef`].
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] in [`forge_foundation::ErrorDomain::Runtime`] if `r` is
    /// stale/invalid or does not refer to a [`HeapObject::String`].
    pub fn get_string(&self, r: GcRef) -> Result<&str> {
        match self.get(r)? {
            HeapObject::String(s) => Ok(s.as_str()),
            other => Err(ForgeError::runtime(
                506,
                format!("managed object {r} is not a System.String"),
            )
            .with_context(format!("actual_type={}", other.runtime_type_id()))),
        }
    }

    /// Reads instance field `field_index` from the [`HeapObject::Instance`] referenced by `r`.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if `r` is invalid, not an instance, or `field_index` is out
    /// of bounds.
    pub fn get_field(&self, r: GcRef, field_index: usize) -> Result<ManagedValue> {
        match self.get(r)? {
            HeapObject::Instance { type_id, fields } => {
                fields.get(field_index).copied().ok_or_else(|| {
                    ForgeError::runtime(
                        507,
                        format!(
                            "field slot {field_index} out of bounds on instance {r} ({type_id})"
                        ),
                    )
                    .with_context(format!("field_count={}", fields.len()))
                })
            }
            other => Err(ForgeError::runtime(
                507,
                format!("cannot read field slot {field_index} on non-instance {r}"),
            )
            .with_context(format!("actual_type={}", other.runtime_type_id()))),
        }
    }

    /// Writes `value` into instance field `field_index` of the [`HeapObject::Instance`]
    /// referenced by `r`.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if `r` is invalid, not an instance, or `field_index` is out
    /// of bounds.
    pub fn set_field(&mut self, r: GcRef, field_index: usize, value: ManagedValue) -> Result<()> {
        match self.get_mut(r)? {
            HeapObject::Instance { type_id, fields } => {
                let type_id = *type_id;
                let field_count = fields.len();
                let slot = fields.get_mut(field_index).ok_or_else(|| {
                    ForgeError::runtime(
                        507,
                        format!(
                            "field slot {field_index} out of bounds on instance {r} ({type_id})"
                        ),
                    )
                    .with_context(format!("field_count={field_count}"))
                })?;
                *slot = value;
                Ok(())
            }
            other => Err(ForgeError::runtime(
                507,
                format!("cannot write field slot {field_index} on non-instance {r}"),
            )
            .with_context(format!("actual_type={}", other.runtime_type_id()))),
        }
    }

    /// Returns the element kind and length of the [`HeapObject::Array`] referenced by `r`.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if `r` is invalid or does not refer to an array.
    pub fn array_info(&self, r: GcRef) -> Result<(ArrayElementKind, usize)> {
        match self.get(r)? {
            HeapObject::Array {
                element_kind,
                elements,
            } => Ok((*element_kind, elements.len())),
            other => Err(
                ForgeError::runtime(506, format!("managed object {r} is not an array"))
                    .with_context(format!("actual_type={}", other.runtime_type_id())),
            ),
        }
    }

    /// Allocates a managed `System.IO.Compression.ZipArchive` instance.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if the heap has reached [`GcPolicy::max_heap_objects`].
    pub fn alloc_zip_archive(
        &mut self,
        stream: GcRef,
        mode: ZipArchiveModeKind,
        leave_open: bool,
    ) -> Result<GcRef> {
        self.alloc(HeapObject::ZipArchive {
            stream,
            mode,
            leave_open,
            entries: Vec::new(),
            disposed: false,
        })
    }

    /// Allocates a managed `System.IO.Compression.ZipArchiveEntry` instance.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if the heap has reached [`GcPolicy::max_heap_objects`].
    #[allow(clippy::too_many_arguments)]
    pub fn alloc_zip_archive_entry(
        &mut self,
        archive: GcRef,
        full_name: String,
        compression_method: u16,
        crc32: u32,
        uncompressed_length: u64,
        compressed_length: u64,
        compressed_data: Vec<u8>,
    ) -> Result<GcRef> {
        self.alloc(HeapObject::ZipArchiveEntry {
            archive,
            full_name,
            compression_method,
            crc32,
            uncompressed_length,
            compressed_length,
            compressed_data,
            deleted: false,
        })
    }

    /// Allocates a managed `System.IO.Stream` returned by `ZipArchiveEntry.Open()`.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if the heap has reached [`GcPolicy::max_heap_objects`].
    #[allow(clippy::too_many_arguments, clippy::fn_params_excessive_bools)]
    pub fn alloc_zip_entry_stream(
        &mut self,
        entry: GcRef,
        archive: GcRef,
        can_read: bool,
        can_write: bool,
        can_seek: bool,
        buffer: Vec<u8>,
        dirty: bool,
    ) -> Result<GcRef> {
        self.alloc(HeapObject::ZipEntryStream {
            entry,
            archive,
            can_read,
            can_write,
            can_seek,
            buffer,
            position: 0,
            dirty,
            closed: false,
        })
    }

    /// Allocates a managed `System.Collections.Generic.Comparer<T>` instance.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if the heap has reached [`GcPolicy::max_heap_objects`].
    pub fn alloc_comparer(&mut self, type_id: TypeId, comparison: Option<GcRef>) -> Result<GcRef> {
        self.alloc(HeapObject::Comparer {
            type_id,
            comparison,
        })
    }

    /// Allocates a managed `System.Collections.Generic.SortedDictionary<TKey, TValue>`.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if the heap has reached [`GcPolicy::max_heap_objects`].
    pub fn alloc_sorted_dictionary(
        &mut self,
        type_id: TypeId,
        comparer: Option<GcRef>,
    ) -> Result<GcRef> {
        self.alloc(HeapObject::SortedDictionary {
            type_id,
            comparer,
            entries: Vec::new(),
        })
    }

    /// Returns `(type_id, comparer, count)` for the `SortedDictionary<K, V>` referenced by `r`.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if `r` is invalid/stale or is not a [`HeapObject::SortedDictionary`].
    pub fn sorted_dictionary_info(&self, r: GcRef) -> Result<(TypeId, Option<GcRef>, usize)> {
        match self.get(r)? {
            HeapObject::SortedDictionary {
                type_id,
                comparer,
                entries,
            } => Ok((*type_id, *comparer, entries.len())),
            other => Err(ForgeError::runtime(
                506,
                format!(
                    "managed object {r} is not a System.Collections.Generic.SortedDictionary<K, V>"
                ),
            )
            .with_context(format!("actual_type={}", other.runtime_type_id()))),
        }
    }

    /// Returns shared access to entries of the `SortedDictionary<K, V>` referenced by `r`.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if `r` is invalid/stale or is not a [`HeapObject::SortedDictionary`].
    pub fn sorted_dictionary_entries(&self, r: GcRef) -> Result<&[(ManagedValue, ManagedValue)]> {
        match self.get(r)? {
            HeapObject::SortedDictionary { entries, .. } => Ok(entries.as_slice()),
            other => Err(ForgeError::runtime(
                506,
                format!(
                    "managed object {r} is not a System.Collections.Generic.SortedDictionary<K, V>"
                ),
            )
            .with_context(format!("actual_type={}", other.runtime_type_id()))),
        }
    }

    /// Returns mutable access to entries of the `SortedDictionary<K, V>` referenced by `r`.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if `r` is invalid/stale or is not a [`HeapObject::SortedDictionary`].
    pub fn sorted_dictionary_entries_mut(
        &mut self,
        r: GcRef,
    ) -> Result<&mut Vec<(ManagedValue, ManagedValue)>> {
        match self.get_mut(r)? {
            HeapObject::SortedDictionary { entries, .. } => Ok(entries),
            other => Err(ForgeError::runtime(
                506,
                format!(
                    "managed object {r} is not a System.Collections.Generic.SortedDictionary<K, V>"
                ),
            )
            .with_context(format!("actual_type={}", other.runtime_type_id()))),
        }
    }

    /// Allocates a managed `System.Collections.Generic.SortedSet<T>`.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if the heap has reached [`GcPolicy::max_heap_objects`].
    pub fn alloc_sorted_set(
        &mut self,
        type_id: TypeId,
        element_kind: ArrayElementKind,
        comparer: Option<GcRef>,
    ) -> Result<GcRef> {
        self.alloc(HeapObject::SortedSet {
            type_id,
            element_kind,
            comparer,
            items: Vec::new(),
        })
    }

    /// Returns `(type_id, element_kind, comparer, count)` for the `SortedSet<T>` referenced by `r`.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if `r` is invalid/stale or is not a [`HeapObject::SortedSet`].
    pub fn sorted_set_info(
        &self,
        r: GcRef,
    ) -> Result<(TypeId, ArrayElementKind, Option<GcRef>, usize)> {
        match self.get(r)? {
            HeapObject::SortedSet {
                type_id,
                element_kind,
                comparer,
                items,
            } => Ok((*type_id, *element_kind, *comparer, items.len())),
            other => Err(ForgeError::runtime(
                506,
                format!("managed object {r} is not a System.Collections.Generic.SortedSet<T>"),
            )
            .with_context(format!("actual_type={}", other.runtime_type_id()))),
        }
    }

    /// Returns shared access to sorted items of the `SortedSet<T>` referenced by `r`.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if `r` is invalid/stale or is not a [`HeapObject::SortedSet`].
    pub fn sorted_set_items(&self, r: GcRef) -> Result<(ArrayElementKind, &[ManagedValue])> {
        match self.get(r)? {
            HeapObject::SortedSet {
                element_kind,
                items,
                ..
            } => Ok((*element_kind, items.as_slice())),
            other => Err(ForgeError::runtime(
                506,
                format!("managed object {r} is not a System.Collections.Generic.SortedSet<T>"),
            )
            .with_context(format!("actual_type={}", other.runtime_type_id()))),
        }
    }

    /// Returns mutable access to sorted items of the `SortedSet<T>` referenced by `r`.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if `r` is invalid/stale or is not a [`HeapObject::SortedSet`].
    pub fn sorted_set_items_mut(
        &mut self,
        r: GcRef,
    ) -> Result<(ArrayElementKind, &mut Vec<ManagedValue>)> {
        match self.get_mut(r)? {
            HeapObject::SortedSet {
                element_kind,
                items,
                ..
            } => Ok((*element_kind, items)),
            other => Err(ForgeError::runtime(
                506,
                format!("managed object {r} is not a System.Collections.Generic.SortedSet<T>"),
            )
            .with_context(format!("actual_type={}", other.runtime_type_id()))),
        }
    }

    /// Allocates an empty managed `System.Collections.Generic.LinkedList<T>`.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if the heap has reached [`GcPolicy::max_heap_objects`].
    pub fn alloc_linked_list(
        &mut self,
        type_id: TypeId,
        node_type_id: TypeId,
        element_kind: ArrayElementKind,
    ) -> Result<GcRef> {
        self.alloc(HeapObject::LinkedList {
            type_id,
            node_type_id,
            element_kind,
            head: None,
            tail: None,
            count: 0,
        })
    }

    /// Allocates a managed `System.Collections.Generic.LinkedListNode<T>`.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if the heap has reached [`GcPolicy::max_heap_objects`].
    pub fn alloc_linked_list_node(
        &mut self,
        type_id: TypeId,
        list: Option<GcRef>,
        prev: Option<GcRef>,
        next: Option<GcRef>,
        value: ManagedValue,
    ) -> Result<GcRef> {
        self.alloc(HeapObject::LinkedListNode {
            type_id,
            list,
            prev,
            next,
            value,
        })
    }

    /// Allocates a managed `System.Lazy<T>` instance.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if the heap has reached [`GcPolicy::max_heap_objects`].
    pub fn alloc_lazy(
        &mut self,
        type_id: TypeId,
        state: LazyState,
        thread_safety_mode: u8,
        value_factory: Option<GcRef>,
        value: ManagedValue,
    ) -> Result<GcRef> {
        self.alloc(HeapObject::Lazy {
            type_id,
            state,
            thread_safety_mode,
            value_factory,
            value,
            cached_exception: None,
        })
    }

    /// Reads element `index` from the [`HeapObject::Array`] referenced by `r`.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if `r` is invalid, not an array, or `index` is out of bounds.
    pub fn get_array_element(
        &self,
        r: GcRef,
        index: usize,
    ) -> Result<(ArrayElementKind, ManagedValue)> {
        match self.get(r)? {
            HeapObject::Array {
                element_kind,
                elements,
            } => {
                let val = elements.get(index).ok_or_else(|| {
                    ForgeError::runtime(
                        542,
                        format!(
                            "System.IndexOutOfRangeException: array index {index} out of bounds (length={})",
                            elements.len()
                        ),
                    )
                    .with_context(format!("array={r}"))
                })?;
                Ok((*element_kind, val))
            }
            other => Err(
                ForgeError::runtime(506, format!("managed object {r} is not an array"))
                    .with_context(format!("actual_type={}", other.runtime_type_id())),
            ),
        }
    }

    /// Writes `value` into element `index` of the [`HeapObject::Array`] referenced by `r`.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if `r` is invalid, not an array, or `index` is out of bounds.
    pub fn set_array_element(&mut self, r: GcRef, index: usize, value: ManagedValue) -> Result<()> {
        match self.get_mut(r)? {
            HeapObject::Array { elements, .. } => {
                let len = elements.len();
                if !elements.set(index, value) {
                    return Err(ForgeError::runtime(
                        542,
                        format!(
                            "System.IndexOutOfRangeException: array index {index} out of bounds (length={len})"
                        ),
                    )
                    .with_context(format!("array={r}")));
                }
                Ok(())
            }
            other => Err(
                ForgeError::runtime(506, format!("managed object {r} is not an array"))
                    .with_context(format!("actual_type={}", other.runtime_type_id())),
            ),
        }
    }

    /// Returns a safe mutable backing-buffer pointer and element count `(ptr, len)` for a
    /// live packed `byte[]` array (`ArrayElementKind::U8` with [`ArrayStorage::U8`]), or
    /// `None` if `r` is stale, not an array, or has a different element kind/storage.
    pub fn array_u8_mut_view(&mut self, r: GcRef) -> Option<(*mut u8, usize)> {
        match self.get_mut(r).ok()? {
            HeapObject::Array {
                element_kind: ArrayElementKind::U8,
                elements: ArrayStorage::U8(buf),
            } => Some((buf.as_mut_ptr(), buf.len())),
            _ => None,
        }
    }

    /// Returns a safe mutable backing-buffer pointer and element count `(ptr, len)` for a
    /// live packed `char[]`/`ushort[]` array (`ArrayElementKind::U16` with [`ArrayStorage::U16`]),
    /// or `None` if `r` is stale, not an array, or has a different element kind/storage.
    pub fn array_u16_mut_view(&mut self, r: GcRef) -> Option<(*mut u16, usize)> {
        match self.get_mut(r).ok()? {
            HeapObject::Array {
                element_kind: ArrayElementKind::U16,
                elements: ArrayStorage::U16(buf),
            } => Some((buf.as_mut_ptr(), buf.len())),
            _ => None,
        }
    }

    /// Returns a safe mutable backing-buffer pointer and element count `(ptr, len)` for a
    /// live packed `int[]` array (`ArrayElementKind::I32` with [`ArrayStorage::I32`]), or
    /// `None` if `r` is stale, not an array, or has a different element kind/storage.
    pub fn array_i32_mut_view(&mut self, r: GcRef) -> Option<(*mut i32, usize)> {
        match self.get_mut(r).ok()? {
            HeapObject::Array {
                element_kind: ArrayElementKind::I32,
                elements: ArrayStorage::I32(buf),
            } => Some((buf.as_mut_ptr(), buf.len())),
            _ => None,
        }
    }

    /// Returns a safe mutable backing-buffer pointer and element count `(ptr, len)` for a
    /// live packed `long[]` array (`ArrayElementKind::I64` with [`ArrayStorage::I64`]), or
    /// `None` if `r` is stale, not an array, or has a different element kind/storage.
    pub fn array_i64_mut_view(&mut self, r: GcRef) -> Option<(*mut i64, usize)> {
        match self.get_mut(r).ok()? {
            HeapObject::Array {
                element_kind: ArrayElementKind::I64,
                elements: ArrayStorage::I64(buf),
            } => Some((buf.as_mut_ptr(), buf.len())),
            _ => None,
        }
    }

    /// Returns a safe mutable backing-buffer pointer and element count `(ptr, len)` for a
    /// live packed `float[]` array (`ArrayElementKind::F32` with [`ArrayStorage::F32`]), or
    /// `None` if `r` is stale, not an array, or has a different element kind/storage.
    pub fn array_f32_bits_mut_view(&mut self, r: GcRef) -> Option<(*mut u32, usize)> {
        match self.get_mut(r).ok()? {
            HeapObject::Array {
                element_kind: ArrayElementKind::F32,
                elements: ArrayStorage::F32(buf),
            } => Some((buf.as_mut_ptr(), buf.len())),
            _ => None,
        }
    }

    /// Returns a safe mutable backing-buffer pointer and element count `(ptr, len)` for a
    /// live packed `double[]` array (`ArrayElementKind::F64` with [`ArrayStorage::F64`]), or
    /// `None` if `r` is stale, not an array, or has a different element kind/storage.
    pub fn array_f64_bits_mut_view(&mut self, r: GcRef) -> Option<(*mut u64, usize)> {
        match self.get_mut(r).ok()? {
            HeapObject::Array {
                element_kind: ArrayElementKind::F64,
                elements: ArrayStorage::F64(buf),
            } => Some((buf.as_mut_ptr(), buf.len())),
            _ => None,
        }
    }

    /// Returns the raw backing-buffer base address and element count `(addr, len)` for a
    /// live packed primitive array (`U8`, `I32`, `I64`, `F32`, or `F64`) matching
    /// `expected_kind`, or `None` if `r` is stale, not an array, or does not match
    /// `expected_kind`.
    ///
    /// Because [`GcHeap`] is non-moving mark-sweep and managed arrays have fixed length
    /// (their backing `Vec` buffers are never reallocated or resized), the returned address
    /// remains valid for as long as `r` stays rooted and is not collected.
    pub fn array_primitive_raw_view(
        &mut self,
        r: GcRef,
        expected_kind: ArrayElementKind,
    ) -> Option<(usize, usize)> {
        match expected_kind {
            ArrayElementKind::U8 => self
                .array_u8_mut_view(r)
                .map(|(ptr, len)| (ptr.addr(), len)),
            ArrayElementKind::U16 => self
                .array_u16_mut_view(r)
                .map(|(ptr, len)| (ptr.addr(), len)),
            ArrayElementKind::I32 => self
                .array_i32_mut_view(r)
                .map(|(ptr, len)| (ptr.addr(), len)),
            ArrayElementKind::I64 => self
                .array_i64_mut_view(r)
                .map(|(ptr, len)| (ptr.addr(), len)),
            ArrayElementKind::F32 => self
                .array_f32_bits_mut_view(r)
                .map(|(ptr, len)| (ptr.addr(), len)),
            ArrayElementKind::F64 => self
                .array_f64_bits_mut_view(r)
                .map(|(ptr, len)| (ptr.addr(), len)),
            _ => None,
        }
    }

    /// Returns the raw UTF-16 code-unit backing-buffer base address and length `(addr, len)`
    /// for a live immutable [`HeapObject::String`], lazily materializing and caching a
    /// contiguous `Vec<u16>` inside the non-moving slot.
    ///
    /// Returns `None` if `r` is stale or does not refer to a [`HeapObject::String`].
    /// Because `System.String` is immutable and [`GcHeap`] is non-moving mark-sweep, the
    /// returned pointer remains valid as long as `r` remains rooted and is not swept.
    pub fn string_utf16_raw_view(&mut self, r: GcRef) -> Option<(usize, usize)> {
        let idx = self.resolve_slot(r).ok()?;
        let slot = self.slots.get_mut(idx)?;
        let Some(HeapObject::String(s)) = &slot.object else {
            return None;
        };
        let buf = slot
            .string_utf16
            .get_or_insert_with(|| s.encode_utf16().collect());
        Some((buf.as_ptr().addr(), buf.len()))
    }

    /// Returns the UTF-16 code-unit length of a live [`HeapObject::String`], populating the
    /// slot's cached UTF-16 buffer if not yet materialized.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if `r` is stale/invalid or not a [`HeapObject::String`].
    pub fn string_utf16_len(&mut self, r: GcRef) -> Result<usize> {
        let idx = self.resolve_slot(r)?;
        let slot = &mut self.slots[idx];
        let Some(HeapObject::String(s)) = &slot.object else {
            let actual = slot
                .object
                .as_ref()
                .map_or(TypeId::OBJECT, HeapObject::runtime_type_id);
            return Err(ForgeError::runtime(
                506,
                format!("managed object {r} is not a System.String"),
            )
            .with_context(format!("actual_type={actual}")));
        };
        let buf = slot
            .string_utf16
            .get_or_insert_with(|| s.encode_utf16().collect());
        Ok(buf.len())
    }

    /// Reads the UTF-16 code unit at `index` from a live [`HeapObject::String`], returning
    /// `Ok(None)` if `index` is out of bounds.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if `r` is stale/invalid or not a [`HeapObject::String`].
    pub fn string_utf16_char_at(&mut self, r: GcRef, index: usize) -> Result<Option<u16>> {
        let idx = self.resolve_slot(r)?;
        let slot = &mut self.slots[idx];
        let Some(HeapObject::String(s)) = &slot.object else {
            let actual = slot
                .object
                .as_ref()
                .map_or(TypeId::OBJECT, HeapObject::runtime_type_id);
            return Err(ForgeError::runtime(
                506,
                format!("managed object {r} is not a System.String"),
            )
            .with_context(format!("actual_type={actual}")));
        };
        let buf = slot
            .string_utf16
            .get_or_insert_with(|| s.encode_utf16().collect());
        Ok(buf.get(index).copied())
    }

    /// Allocates a managed `System.Text.CompositeFormat` object on the heap.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if the heap allocation limit is exceeded.
    pub fn alloc_composite_format(
        &mut self,
        format: String,
        min_arg_count: usize,
    ) -> Result<GcRef> {
        self.alloc(HeapObject::CompositeFormat {
            format,
            min_arg_count,
        })
    }

    /// Reads `(format, min_arg_count)` from a managed `System.Text.CompositeFormat`.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if `r` is invalid/stale or not a [`HeapObject::CompositeFormat`].
    pub fn get_composite_format(&self, r: GcRef) -> Result<(&str, usize)> {
        match self.get(r)? {
            HeapObject::CompositeFormat {
                format,
                min_arg_count,
            } => Ok((format.as_str(), *min_arg_count)),
            other => Err(ForgeError::runtime(
                506,
                format!("managed object {r} is not a System.Text.CompositeFormat"),
            )
            .with_context(format!("actual_type={}", other.runtime_type_id()))),
        }
    }

    /// Allocates a managed `System.Collections.Generic.OrderedDictionary<TKey, TValue>`.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if the heap allocation limit is exceeded.
    pub fn alloc_ordered_dictionary(
        &mut self,
        type_id: TypeId,
        capacity: usize,
        comparer: Option<GcRef>,
    ) -> Result<GcRef> {
        self.alloc(HeapObject::OrderedDictionary {
            type_id,
            comparer,
            entries: Vec::with_capacity(capacity),
        })
    }

    /// Returns `(type_id, comparer, count)` for the `OrderedDictionary<K, V>` referenced by `r`.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if `r` is invalid/stale or is not a
    /// [`HeapObject::OrderedDictionary`].
    pub fn ordered_dictionary_info(&self, r: GcRef) -> Result<(TypeId, Option<GcRef>, usize)> {
        match self.get(r)? {
            HeapObject::OrderedDictionary {
                type_id,
                comparer,
                entries,
            } => Ok((*type_id, *comparer, entries.len())),
            other => Err(ForgeError::runtime(
                506,
                format!(
                    "managed object {r} is not a System.Collections.Generic.OrderedDictionary<K, V>"
                ),
            )
            .with_context(format!("actual_type={}", other.runtime_type_id()))),
        }
    }

    /// Returns a shared slice of `(key, value)` entries for `OrderedDictionary<K, V>`.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if `r` is invalid/stale or is not an
    /// [`HeapObject::OrderedDictionary`].
    pub fn ordered_dictionary_entries(&self, r: GcRef) -> Result<&[(ManagedValue, ManagedValue)]> {
        match self.get(r)? {
            HeapObject::OrderedDictionary { entries, .. } => Ok(entries),
            other => Err(ForgeError::runtime(
                506,
                format!(
                    "managed object {r} is not a System.Collections.Generic.OrderedDictionary<K, V>"
                ),
            )
            .with_context(format!("actual_type={}", other.runtime_type_id()))),
        }
    }

    /// Returns a mutable reference to `(key, value)` entries for `OrderedDictionary<K, V>`.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if `r` is invalid/stale or is not an
    /// [`HeapObject::OrderedDictionary`].
    pub fn ordered_dictionary_entries_mut(
        &mut self,
        r: GcRef,
    ) -> Result<&mut Vec<(ManagedValue, ManagedValue)>> {
        match self.get_mut(r)? {
            HeapObject::OrderedDictionary { entries, .. } => Ok(entries),
            other => Err(ForgeError::runtime(
                506,
                format!(
                    "managed object {r} is not a System.Collections.Generic.OrderedDictionary<K, V>"
                ),
            )
            .with_context(format!("actual_type={}", other.runtime_type_id()))),
        }
    }

    /// Allocates an immutable `System.Collections.Frozen.FrozenDictionary<TKey, TValue>`.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if the heap allocation limit is exceeded.
    pub fn alloc_frozen_dictionary(
        &mut self,
        type_id: TypeId,
        comparer: Option<GcRef>,
        entries: Vec<(ManagedValue, ManagedValue)>,
    ) -> Result<GcRef> {
        self.alloc(HeapObject::FrozenDictionary {
            type_id,
            comparer,
            entries,
        })
    }

    /// Reads `(type_id, comparer, entries)` from a managed [`HeapObject::FrozenDictionary`].
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if `r` is invalid/stale or not a [`HeapObject::FrozenDictionary`].
    #[allow(clippy::type_complexity)]
    pub fn frozen_dictionary_info(
        &self,
        r: GcRef,
    ) -> Result<(TypeId, Option<GcRef>, &[(ManagedValue, ManagedValue)])> {
        match self.get(r)? {
            HeapObject::FrozenDictionary {
                type_id,
                comparer,
                entries,
            } => Ok((*type_id, *comparer, entries)),
            other => Err(ForgeError::runtime(
                506,
                format!("managed object {r} is not a FrozenDictionary<TKey, TValue>"),
            )
            .with_context(format!("actual_type={}", other.runtime_type_id()))),
        }
    }

    /// Allocates an immutable `System.Collections.Frozen.FrozenSet<T>`.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if the heap allocation limit is exceeded.
    pub fn alloc_frozen_set(
        &mut self,
        type_id: TypeId,
        element_kind: ArrayElementKind,
        comparer: Option<GcRef>,
        items: Vec<ManagedValue>,
    ) -> Result<GcRef> {
        self.alloc(HeapObject::FrozenSet {
            type_id,
            element_kind,
            comparer,
            items,
        })
    }

    /// Reads `(type_id, element_kind, comparer, items)` from a managed [`HeapObject::FrozenSet`].
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if `r` is invalid/stale or not a [`HeapObject::FrozenSet`].
    #[allow(clippy::type_complexity)]
    pub fn frozen_set_info(
        &self,
        r: GcRef,
    ) -> Result<(TypeId, ArrayElementKind, Option<GcRef>, &[ManagedValue])> {
        match self.get(r)? {
            HeapObject::FrozenSet {
                type_id,
                element_kind,
                comparer,
                items,
            } => Ok((*type_id, *element_kind, *comparer, items)),
            other => Err(ForgeError::runtime(
                506,
                format!("managed object {r} is not a FrozenSet<T>"),
            )
            .with_context(format!("actual_type={}", other.runtime_type_id()))),
        }
    }

    /// Allocates a pure-safe `System.Buffers.SearchValues<T>` lookup object.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if the heap allocation limit is exceeded.
    pub fn alloc_search_values(
        &mut self,
        type_id: TypeId,
        kind: SearchValuesKind,
    ) -> Result<GcRef> {
        self.alloc(HeapObject::SearchValues { type_id, kind })
    }

    /// Reads `(type_id, kind)` from a managed [`HeapObject::SearchValues`].
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if `r` is invalid/stale or not a [`HeapObject::SearchValues`].
    pub fn search_values_info(&self, r: GcRef) -> Result<(TypeId, &SearchValuesKind)> {
        match self.get(r)? {
            HeapObject::SearchValues { type_id, kind } => Ok((*type_id, kind)),
            other => Err(ForgeError::runtime(
                506,
                format!("managed object {r} is not a System.Buffers.SearchValues<T>"),
            )
            .with_context(format!("actual_type={}", other.runtime_type_id()))),
        }
    }

    /// Allocates a managed `System.Threading.PeriodicTimer`.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if the heap allocation limit is exceeded.
    pub fn alloc_periodic_timer(
        &mut self,
        period_ticks: i64,
        next_tick_at: Instant,
    ) -> Result<GcRef> {
        self.alloc(HeapObject::PeriodicTimer {
            period_ticks,
            next_tick_at,
            disposed: false,
            active_waiter: None,
            generation: 0,
        })
    }

    /// Allocates a managed `System.Diagnostics.ActivitySource`.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if the heap allocation limit is exceeded.
    pub fn alloc_activity_source(
        &mut self,
        name: impl Into<String>,
        version: Option<String>,
    ) -> Result<GcRef> {
        self.alloc(HeapObject::ActivitySource {
            name: name.into(),
            version,
            disposed: false,
        })
    }

    /// Allocates a managed `System.Diagnostics.ActivityListener`.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if the heap allocation limit is exceeded.
    pub fn alloc_activity_listener(&mut self) -> Result<GcRef> {
        self.alloc(HeapObject::ActivityListener {
            should_listen_to: None,
            sample: None,
            sample_using_parent_id: None,
            activity_started: None,
            activity_stopped: None,
            disposed: false,
        })
    }

    /// Allocates a managed `System.Diagnostics.Activity`.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if the heap allocation limit is exceeded.
    #[allow(clippy::too_many_arguments)]
    pub fn alloc_activity(
        &mut self,
        operation_name: impl Into<String>,
        source: Option<GcRef>,
        parent: Option<GcRef>,
        previous_current: Option<GcRef>,
        trace_id: String,
        span_id: String,
        parent_span_id: String,
        trace_flags: i32,
        kind: i32,
        is_all_data_requested: bool,
        start_time_utc_ticks: i64,
        start_instant: Option<Instant>,
        started: bool,
        matched_listeners: Vec<GcRef>,
    ) -> Result<GcRef> {
        let op = operation_name.into();
        let display_name = op.clone();
        self.alloc(HeapObject::Activity {
            operation_name: op,
            display_name,
            source,
            parent,
            previous_current,
            trace_id,
            span_id,
            parent_span_id,
            trace_flags,
            kind,
            status: 0,
            status_description: None,
            is_all_data_requested,
            tags: Vec::new(),
            events: Vec::new(),
            start_time_utc_ticks,
            start_instant,
            duration_ticks: 0,
            started,
            stopped: false,
            matched_listeners,
        })
    }

    /// Allocates a managed `System.Diagnostics.ActivityEvent`.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if the heap allocation limit is exceeded.
    pub fn alloc_activity_event(
        &mut self,
        name: impl Into<String>,
        timestamp_utc_ticks: i64,
        tags: Vec<(String, ManagedValue)>,
    ) -> Result<GcRef> {
        self.alloc(HeapObject::ActivityEvent {
            name: name.into(),
            timestamp_utc_ticks,
            tags,
        })
    }

    /// Allocates a managed `System.Diagnostics.ActivityTraceId`.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if the heap allocation limit is exceeded.
    pub fn alloc_activity_trace_id(&mut self, hex: impl Into<String>) -> Result<GcRef> {
        self.alloc(HeapObject::ActivityTraceId { hex: hex.into() })
    }

    /// Allocates a managed `System.Diagnostics.ActivitySpanId`.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if the heap allocation limit is exceeded.
    pub fn alloc_activity_span_id(&mut self, hex: impl Into<String>) -> Result<GcRef> {
        self.alloc(HeapObject::ActivitySpanId { hex: hex.into() })
    }

    /// Allocates a managed `System.Diagnostics.ActivityContext`.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if the heap allocation limit is exceeded.
    pub fn alloc_activity_context(
        &mut self,
        trace_id: String,
        span_id: String,
        trace_flags: i32,
        is_remote: bool,
    ) -> Result<GcRef> {
        self.alloc(HeapObject::ActivityContext {
            trace_id,
            span_id,
            trace_flags,
            is_remote,
        })
    }

    /// Allocates a managed `System.Diagnostics.ActivityCreationOptions<T>`.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if the heap allocation limit is exceeded.
    #[allow(clippy::too_many_arguments)]
    pub fn alloc_activity_creation_options(
        &mut self,
        type_id: TypeId,
        source: GcRef,
        name: String,
        kind: i32,
        parent_trace_id: String,
        parent_span_id: String,
        parent_trace_flags: i32,
        trace_id: String,
    ) -> Result<GcRef> {
        self.alloc(HeapObject::ActivityCreationOptions {
            type_id,
            source,
            name,
            kind,
            parent_trace_id,
            parent_span_id,
            parent_trace_flags,
            trace_id,
        })
    }

    /// Allocates a managed `System.Net.WebSockets.ClientWebSocket`.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if the heap allocation limit is exceeded.
    pub fn alloc_client_web_socket(&mut self) -> Result<GcRef> {
        self.alloc(HeapObject::ClientWebSocket {
            state: 0, // WebSocketState.None
            close_status: None,
            close_status_description: None,
            ws_id: None,
            disposed: false,
        })
    }

    /// Allocates a managed `System.Net.WebSockets.WebSocketReceiveResult`.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if the heap allocation limit is exceeded.
    pub fn alloc_web_socket_receive_result(
        &mut self,
        count: i32,
        end_of_message: bool,
        message_type: i32,
        close_status: Option<i32>,
        close_status_description: Option<String>,
    ) -> Result<GcRef> {
        self.alloc(HeapObject::WebSocketReceiveResult {
            count,
            end_of_message,
            message_type,
            close_status,
            close_status_description,
        })
    }

    /// Allocates a managed `System.Collections.Concurrent.ConcurrentQueue<T>`.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if the heap allocation limit is exceeded.
    pub fn alloc_concurrent_queue(
        &mut self,
        type_id: TypeId,
        element_kind: ArrayElementKind,
        items: VecDeque<ManagedValue>,
    ) -> Result<GcRef> {
        self.alloc(HeapObject::ConcurrentQueue {
            type_id,
            element_kind,
            items,
        })
    }

    /// Allocates a managed `System.Collections.Concurrent.ConcurrentBag<T>`.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if the heap allocation limit is exceeded.
    pub fn alloc_concurrent_bag(
        &mut self,
        type_id: TypeId,
        element_kind: ArrayElementKind,
        items: Vec<ManagedValue>,
    ) -> Result<GcRef> {
        self.alloc(HeapObject::ConcurrentBag {
            type_id,
            element_kind,
            items,
        })
    }

    /// Allocates a managed `System.Collections.Concurrent.BlockingCollection<T>`.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if the heap allocation limit is exceeded.
    pub fn alloc_blocking_collection(
        &mut self,
        type_id: TypeId,
        element_kind: ArrayElementKind,
        bounded_capacity: i32,
    ) -> Result<GcRef> {
        self.alloc(HeapObject::BlockingCollection {
            type_id,
            element_kind,
            bounded_capacity,
            items: VecDeque::new(),
            adding_completed: false,
            disposed: false,
        })
    }

    /// Allocates a managed `BlockingCollection<T>.GetConsumingEnumerable` wrapper.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if the heap allocation limit is exceeded.
    pub fn alloc_blocking_collection_consuming_enumerable(
        &mut self,
        type_id: TypeId,
        bc_ref: GcRef,
        cts_ref: Option<GcRef>,
        always_canceled: bool,
    ) -> Result<GcRef> {
        self.alloc(HeapObject::BlockingCollectionConsumingEnumerable {
            type_id,
            bc_ref,
            cts_ref,
            always_canceled,
        })
    }

    /// Allocates a managed `System.Diagnostics.Metrics.Meter`.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if the heap allocation limit is exceeded.
    pub fn alloc_meter(
        &mut self,
        name: impl Into<String>,
        version: Option<String>,
    ) -> Result<GcRef> {
        self.alloc(HeapObject::Meter {
            name: name.into(),
            version,
            instruments: Vec::new(),
            disposed: false,
        })
    }

    /// Allocates a managed `Counter<T>`, `UpDownCounter<T>`, or `Histogram<T>` instrument.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if the heap allocation limit is exceeded.
    #[allow(clippy::too_many_arguments)]
    pub fn alloc_metric_instrument(
        &mut self,
        type_id: TypeId,
        kind: crate::MetricInstrumentKind,
        value_kind: crate::MetricValueKind,
        meter: GcRef,
        name: impl Into<String>,
        unit: Option<String>,
        description: Option<String>,
    ) -> Result<GcRef> {
        self.alloc(HeapObject::MetricInstrument {
            type_id,
            kind,
            value_kind,
            meter,
            name: name.into(),
            unit,
            description,
            subscriptions: Vec::new(),
        })
    }

    /// Allocates a managed `System.Diagnostics.Metrics.MeterListener`.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if the heap allocation limit is exceeded.
    pub fn alloc_meter_listener(&mut self) -> Result<GcRef> {
        self.alloc(HeapObject::MeterListener {
            instrument_published: None,
            measurements_completed: None,
            callbacks: Vec::new(),
            enabled_instruments: Vec::new(),
            started: false,
            disposed: false,
        })
    }

    /// Allocates a managed `System.Text.Rune` Unicode scalar value.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if the heap allocation limit is exceeded.
    pub fn alloc_rune(&mut self, value: u32) -> Result<GcRef> {
        self.alloc(HeapObject::Rune { value })
    }

    /// Reads the Unicode scalar value of a managed `System.Text.Rune` handle.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if `r` is invalid/stale or not a [`HeapObject::Rune`].
    pub fn get_rune(&self, r: GcRef) -> Result<u32> {
        match self.get(r)? {
            HeapObject::Rune { value } => Ok(*value),
            other => Err(ForgeError::runtime(
                506,
                format!("managed object {r} is not a System.Text.Rune"),
            )
            .with_context(format!("actual_type={}", other.runtime_type_id()))),
        }
    }

    /// Allocates a managed `System.Text.StringRuneEnumerator` iterating over `text`.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if the heap allocation limit is exceeded.
    pub fn alloc_string_rune_enumerator(&mut self, text: Option<GcRef>) -> Result<GcRef> {
        self.alloc(HeapObject::StringRuneEnumerator {
            text,
            utf16_offset: 0,
            current: 0,
        })
    }

    /// Allocates a mutable `System.Text.Json.Nodes.JsonObject` node.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if the heap allocation limit is exceeded.
    pub fn alloc_json_object(&mut self, case_insensitive: bool) -> Result<GcRef> {
        self.alloc(HeapObject::JsonObject {
            parent: None,
            case_insensitive,
            properties: Vec::new(),
        })
    }

    /// Allocates a mutable `System.Text.Json.Nodes.JsonArray` node.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if the heap allocation limit is exceeded.
    pub fn alloc_json_array(&mut self) -> Result<GcRef> {
        self.alloc(HeapObject::JsonArray {
            parent: None,
            items: Vec::new(),
        })
    }

    /// Allocates a mutable `System.Text.Json.Nodes.JsonValue` scalar node.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if the heap allocation limit is exceeded.
    pub fn alloc_json_value(&mut self, scalar: crate::types::JsonNodeScalar) -> Result<GcRef> {
        self.alloc(HeapObject::JsonValue {
            parent: None,
            scalar,
        })
    }

    /// Allocates a `System.Text.Json.Nodes.JsonNodeOptions` value-type instance.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if the heap allocation limit is exceeded.
    pub fn alloc_json_node_options(
        &mut self,
        property_name_case_insensitive: bool,
    ) -> Result<GcRef> {
        self.alloc(HeapObject::JsonNodeOptions {
            property_name_case_insensitive,
        })
    }

    /// Allocates a `System.SequencePosition` cursor value.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if the heap allocation limit is exceeded.
    pub fn alloc_sequence_position(
        &mut self,
        object: Option<GcRef>,
        integer: i32,
    ) -> Result<GcRef> {
        self.alloc(HeapObject::SequencePosition { object, integer })
    }

    /// Allocates a single-segment `System.Buffers.ReadOnlySequence<T>`.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if the heap allocation limit is exceeded.
    pub fn alloc_readonly_sequence(
        &mut self,
        type_id: TypeId,
        element_kind: ArrayElementKind,
        data: Option<GcRef>,
        start: usize,
        length: usize,
    ) -> Result<GcRef> {
        self.alloc(HeapObject::ReadOnlySequence {
            type_id,
            element_kind,
            data,
            start,
            length,
        })
    }

    /// Allocates a `System.IO.Pipelines.PipeOptions` configuration instance.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if the heap allocation limit is exceeded.
    pub fn alloc_pipe_options(
        &mut self,
        pause_writer_threshold: i64,
        resume_writer_threshold: i64,
        minimum_segment_size: i32,
        use_synchronization_context: bool,
    ) -> Result<GcRef> {
        self.alloc(HeapObject::PipeOptions {
            pause_writer_threshold,
            resume_writer_threshold,
            minimum_segment_size,
            use_synchronization_context,
        })
    }

    /// Allocates a `System.IO.Pipelines.Pipe` bounded backpressure streaming queue.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if the heap allocation limit is exceeded.
    pub fn alloc_pipe(
        &mut self,
        pause_writer_threshold: usize,
        resume_writer_threshold: usize,
        minimum_segment_size: usize,
    ) -> Result<GcRef> {
        self.alloc(HeapObject::Pipe {
            pause_writer_threshold,
            resume_writer_threshold,
            minimum_segment_size,
            active_write_buffer: None,
            active_write_offset: 0,
            uncommitted_bytes: Vec::new(),
            unread_bytes: VecDeque::new(),
            last_examined_rel: 0,
            snapshot_data: None,
            snapshot_len: 0,
            reading_in_progress: false,
            writer_completed: false,
            writer_exception: None,
            reader_completed: false,
            reader_exception: None,
            read_canceled: false,
            flush_canceled: false,
            pending_read: None,
            pending_flushes: VecDeque::new(),
            reader_ref: None,
            writer_ref: None,
        })
    }

    /// Allocates a `System.IO.Pipelines.PipeWriter` wrapper bound to `pipe`.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if the heap allocation limit is exceeded.
    pub fn alloc_pipe_writer(&mut self, pipe: GcRef) -> Result<GcRef> {
        self.alloc(HeapObject::PipeWriter { pipe })
    }

    /// Allocates a `System.IO.Pipelines.PipeReader` wrapper bound to `pipe`.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if the heap allocation limit is exceeded.
    pub fn alloc_pipe_reader(&mut self, pipe: GcRef) -> Result<GcRef> {
        self.alloc(HeapObject::PipeReader { pipe })
    }

    /// Allocates a `System.IO.Pipelines.ReadResult` value.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if the heap allocation limit is exceeded.
    pub fn alloc_pipe_read_result(
        &mut self,
        buffer: GcRef,
        is_canceled: bool,
        is_completed: bool,
    ) -> Result<GcRef> {
        self.alloc(HeapObject::PipeReadResult {
            buffer,
            is_canceled,
            is_completed,
        })
    }

    /// Allocates a `System.IO.Pipelines.FlushResult` value.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if the heap allocation limit is exceeded.
    pub fn alloc_pipe_flush_result(
        &mut self,
        is_canceled: bool,
        is_completed: bool,
    ) -> Result<GcRef> {
        self.alloc(HeapObject::PipeFlushResult {
            is_canceled,
            is_completed,
        })
    }

    /// Returns every outgoing [`GcRef`] directly referenced by the live object `r`
    /// (visiting all [`ManagedValue::Object`] entries in `Instance.fields` and
    /// `Array.elements`).
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if `r` is invalid or stale.
    pub fn trace_references(&self, r: GcRef) -> Result<Vec<GcRef>> {
        let mut refs = Vec::new();
        Self::push_child_references(self.get(r)?, &mut refs);
        Ok(refs)
    }

    /// Runs a complete deterministic **non-moving Mark-Sweep** garbage collection cycle
    /// starting strictly from the precise `roots` set.
    ///
    /// All objects unreachable from `roots`—including cyclic object graphs (`A <-> B`)—are
    /// swept, their slot generation tags are incremented to invalidate stale handles, and
    /// their slots are returned to the free list for reuse.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] in [`forge_foundation::ErrorDomain::Runtime`] if any root
    /// or traced heap reference is stale or invalid (exposing root-tracking bugs
    /// deterministically).
    pub fn collect(&mut self, roots: &[GcRef]) -> Result<GcCycleReport> {
        let slot_count = self.slots.len();
        let mut marked = vec![false; slot_count];
        let mut worklist = Vec::with_capacity(roots.len());
        let mut marked_objects = 0usize;

        for &root in roots {
            let idx = self.resolve_slot(root)?;
            if !marked[idx] {
                marked[idx] = true;
                marked_objects += 1;
                worklist.push(idx);
            }
        }

        // Iterative mark traversal (safe for arbitrarily deep reference chains).
        let mut child_buf = Vec::new();
        while let Some(idx) = worklist.pop() {
            child_buf.clear();
            if let Some(obj) = &self.slots[idx].object {
                Self::push_child_references(obj, &mut child_buf);
            }
            for child in &child_buf {
                let child_idx = self.resolve_slot(*child)?;
                if !marked[child_idx] {
                    marked[child_idx] = true;
                    marked_objects += 1;
                    worklist.push(child_idx);
                }
            }
        }

        // Deterministic sweep phase with exact live-byte recomputation.
        let mut reclaimed_objects = 0usize;
        let mut surviving_bytes = 0usize;
        for (idx, slot) in self.slots.iter_mut().enumerate() {
            if let Some(obj) = &slot.object {
                if marked[idx] {
                    let obj_bytes = obj.estimated_bytes();
                    slot.allocated_bytes = obj_bytes;
                    surviving_bytes = surviving_bytes.saturating_add(obj_bytes);
                } else {
                    slot.object = None;
                    slot.string_utf16 = None;
                    slot.allocated_bytes = 0;
                    slot.generation = next_generation(slot.generation);
                    if let Ok(slot_u32) = u32::try_from(idx) {
                        self.free_list.push(slot_u32);
                    }
                    reclaimed_objects += 1;
                }
            }
        }

        self.stats.live_objects = marked_objects;
        self.stats.live_bytes = surviving_bytes;
        self.stats.collections_run = self.stats.collections_run.saturating_add(1);
        self.stats.total_reclaimed = self
            .stats
            .total_reclaimed
            .saturating_add(u64::try_from(reclaimed_objects).unwrap_or(u64::MAX));
        self.allocations_since_last_gc = 0;
        self.bytes_allocated_since_last_gc = 0;

        Ok(GcCycleReport {
            roots_scanned: roots.len(),
            marked_objects,
            reclaimed_objects,
            live_after: marked_objects,
        })
    }

    fn alloc(&mut self, obj: HeapObject) -> Result<GcRef> {
        let obj_bytes = obj.estimated_bytes();
        self.check_allocation_budget(obj_bytes)?;

        let gc_ref = if let Some(slot_u32) = self.free_list.pop() {
            let idx = usize::try_from(slot_u32)
                .map_err(|_| ForgeError::runtime(503, "GC free slot index exceeds usize"))?;
            let slot = self.slots.get_mut(idx).ok_or_else(|| {
                ForgeError::runtime(503, "GC internal error: free-list index out of range")
            })?;
            slot.allocated_bytes = obj_bytes;
            slot.object = Some(obj);
            slot.string_utf16 = None;
            GcRef::new(slot_u32, slot.generation)
        } else {
            let slot_u32 = u32::try_from(self.slots.len()).map_err(|_| {
                ForgeError::runtime(503, "managed heap handle space exhausted (exceeds u32)")
            })?;
            self.slots.push(Slot {
                generation: 1,
                allocated_bytes: obj_bytes,
                object: Some(obj),
                string_utf16: None,
            });
            GcRef::new(slot_u32, 1)
        };

        self.stats.total_allocations = self.stats.total_allocations.saturating_add(1);
        self.stats.live_objects += 1;
        self.stats.live_bytes = self.stats.live_bytes.saturating_add(obj_bytes);
        if self.stats.live_objects > self.stats.peak_live_objects {
            self.stats.peak_live_objects = self.stats.live_objects;
        }
        if self.stats.live_bytes > self.stats.peak_live_bytes {
            self.stats.peak_live_bytes = self.stats.live_bytes;
        }
        self.allocations_since_last_gc = self.allocations_since_last_gc.saturating_add(1);
        self.bytes_allocated_since_last_gc =
            self.bytes_allocated_since_last_gc.saturating_add(obj_bytes);

        Ok(gc_ref)
    }

    fn resolve_slot(&self, r: GcRef) -> Result<usize> {
        if r.generation() == 0 {
            return Err(ForgeError::runtime(
                504,
                format!("invalid zero-generation managed handle {r}"),
            ));
        }
        let idx = usize::try_from(r.slot())
            .map_err(|_| ForgeError::runtime(504, "GcRef slot index exceeds platform usize"))?;
        let slot = self.slots.get(idx).ok_or_else(|| {
            ForgeError::runtime(505, format!("out-of-bounds managed handle {r}"))
                .with_context(format!("slot_count={}", self.slots.len()))
        })?;
        if slot.generation != r.generation() || slot.object.is_none() {
            return Err(ForgeError::runtime(
                505,
                format!(
                    "stale or dangling managed handle {r} (slot generation={})",
                    slot.generation
                ),
            ));
        }
        Ok(idx)
    }

    #[allow(clippy::too_many_lines)]
    fn push_child_references(obj: &HeapObject, out: &mut Vec<GcRef>) {
        match obj {
            HeapObject::String(_)
            | HeapObject::StringBuilder { .. }
            | HeapObject::RuntimeType { .. }
            | HeapObject::MethodInfo { .. }
            | HeapObject::FieldInfo { .. }
            | HeapObject::PropertyInfo { .. }
            | HeapObject::HttpClient { .. }
            | HeapObject::HttpResponseMessage { .. }
            | HeapObject::Decimal { .. }
            | HeapObject::DateTime { .. }
            | HeapObject::TimeSpan { .. }
            | HeapObject::Guid { .. }
            | HeapObject::InterpolatedStringHandler { .. }
            | HeapObject::Encoding { .. }
            | HeapObject::MemoryStream { .. }
            | HeapObject::Stopwatch { .. }
            | HeapObject::Regex { .. }
            | HeapObject::RegexMatch { .. }
            | HeapObject::RegexGroup { .. }
            | HeapObject::RegexGroupCollection { .. }
            | HeapObject::BigInteger { .. }
            | HeapObject::JsonDocument { .. }
            | HeapObject::Sha256 { .. }
            | HeapObject::Sha384 { .. }
            | HeapObject::Sha512 { .. }
            | HeapObject::HmacSha256 { .. }
            | HeapObject::HmacSha384 { .. }
            | HeapObject::HmacSha512 { .. }
            | HeapObject::AesGcm { .. }
            | HeapObject::KeySizes { .. }
            | HeapObject::ChaCha20Poly1305 { .. }
            | HeapObject::ThreadingLock { .. }
            | HeapObject::ReaderWriterLockSlim { .. }
            | HeapObject::CountdownEvent { .. }
            | HeapObject::RandomNumberGenerator { .. }
            | HeapObject::Random { .. }
            | HeapObject::Uri { .. }
            | HeapObject::UriBuilder { .. }
            | HeapObject::FileStream { .. }
            | HeapObject::IpAddress { .. }
            | HeapObject::TcpListener { .. }
            | HeapObject::TcpClient { .. }
            | HeapObject::NetworkStream { .. }
            | HeapObject::ConstructorInfo { .. }
            | HeapObject::RuntimeAssembly { .. }
            | HeapObject::AssemblyName { .. }
            | HeapObject::StringComparer { .. }
            | HeapObject::XmlName { .. }
            | HeapObject::JsonNamingPolicy { .. }
            | HeapObject::JsonWriterOptions { .. }
            | HeapObject::Index { .. }
            | HeapObject::Range { .. }
            | HeapObject::DateOnly { .. }
            | HeapObject::TimeOnly { .. }
            | HeapObject::DateTimeOffset { .. }
            | HeapObject::ParallelLoopResult { .. }
            | HeapObject::SearchValues { .. }
            | HeapObject::ActivitySource { .. }
            | HeapObject::ActivityTraceId { .. }
            | HeapObject::ActivitySpanId { .. }
            | HeapObject::ActivityContext { .. }
            | HeapObject::ClientWebSocket { .. }
            | HeapObject::WebSocketReceiveResult { .. }
            | HeapObject::CompositeFormat { .. }
            | HeapObject::MediaTypeHeaderValue { .. }
            | HeapObject::Rune { .. }
            | HeapObject::JsonNodeOptions { .. }
            | HeapObject::PipeOptions { .. }
            | HeapObject::PipeFlushResult { .. } => {}
            HeapObject::JsonObject {
                parent, properties, ..
            } => {
                if let Some(p) = parent {
                    out.push(*p);
                }
                for (_, val) in properties {
                    if let Some(v) = val {
                        out.push(*v);
                    }
                }
            }
            HeapObject::JsonArray { parent, items } => {
                if let Some(p) = parent {
                    out.push(*p);
                }
                out.extend(items.iter().flatten().copied());
            }
            HeapObject::JsonValue { parent, .. } => {
                if let Some(p) = parent {
                    out.push(*p);
                }
            }
            HeapObject::SequencePosition { object, .. } => {
                if let Some(obj) = object {
                    out.push(*obj);
                }
            }
            HeapObject::ReadOnlySequence { data, .. } => {
                if let Some(d) = data {
                    out.push(*d);
                }
            }
            HeapObject::Pipe {
                active_write_buffer,
                snapshot_data,
                writer_exception,
                reader_exception,
                pending_read,
                pending_flushes,
                reader_ref,
                writer_ref,
                ..
            } => {
                if let Some(b) = active_write_buffer {
                    out.push(*b);
                }
                if let Some(s) = snapshot_data {
                    out.push(*s);
                }
                if let Some(e) = writer_exception {
                    out.push(*e);
                }
                if let Some(e) = reader_exception {
                    out.push(*e);
                }
                if let Some(r) = pending_read {
                    out.push(*r);
                }
                out.extend(pending_flushes.iter().copied());
                if let Some(r) = reader_ref {
                    out.push(*r);
                }
                if let Some(w) = writer_ref {
                    out.push(*w);
                }
            }
            HeapObject::PipeWriter { pipe } | HeapObject::PipeReader { pipe } => {
                out.push(*pipe);
            }
            HeapObject::PipeReadResult { buffer, .. } => {
                out.push(*buffer);
            }
            HeapObject::StringRuneEnumerator { text, .. } => {
                if let Some(t) = text {
                    out.push(*t);
                }
            }
            HeapObject::ThreadingLockScope { lock_ref } => {
                if let Some(r) = lock_ref {
                    out.push(*r);
                }
            }
            HeapObject::ParallelOptions {
                cancellation_token, ..
            } => {
                if let Some(ct) = cancellation_token {
                    out.push(*ct);
                }
            }
            HeapObject::ZipArchive {
                stream, entries, ..
            } => {
                out.push(*stream);
                out.extend(entries.iter().copied());
            }
            HeapObject::ZipArchiveEntry { archive, .. } => {
                out.push(*archive);
            }
            HeapObject::ZipEntryStream { entry, archive, .. } => {
                out.push(*entry);
                out.push(*archive);
            }
            HeapObject::Comparer { comparison, .. } => {
                if let Some(del) = comparison {
                    out.push(*del);
                }
            }
            HeapObject::LinkedList { head, tail, .. } => {
                if let Some(h) = head {
                    out.push(*h);
                }
                if let Some(t) = tail {
                    out.push(*t);
                }
            }
            HeapObject::LinkedListNode {
                list,
                prev,
                next,
                value,
                ..
            } => {
                if let Some(l) = list {
                    out.push(*l);
                }
                if let Some(p) = prev {
                    out.push(*p);
                }
                if let Some(n) = next {
                    out.push(*n);
                }
                if let ManagedValue::Object(child) = value {
                    out.push(*child);
                }
            }
            HeapObject::Lazy {
                value_factory,
                value,
                cached_exception,
                ..
            } => {
                if let Some(f) = value_factory {
                    out.push(*f);
                }
                if let ManagedValue::Object(child) = value {
                    out.push(*child);
                }
                if let Some(ex) = cached_exception {
                    out.push(*ex);
                }
            }
            HeapObject::Memory { backing, .. } => match backing {
                SpanBacking::Empty => {}
                SpanBacking::Array(r) | SpanBacking::String(r) => out.push(*r),
            },
            HeapObject::ArraySegment { array, .. } => {
                if let Some(arr) = array {
                    out.push(*arr);
                }
            }
            HeapObject::ArrayPool { buckets, .. } => {
                for bucket in buckets {
                    out.extend(bucket.iter().copied());
                }
            }
            HeapObject::ImmutableArray { backing, .. } => {
                if let Some(arr) = backing {
                    out.push(*arr);
                }
            }
            HeapObject::XmlAttribute { name, .. } => {
                out.push(*name);
            }
            HeapObject::XmlElement {
                name,
                attributes,
                children,
            } => {
                out.push(*name);
                out.extend(attributes.iter().copied());
                for child in children {
                    if let crate::types::XmlChild::Element(elem) = child {
                        out.push(*elem);
                    }
                }
            }
            HeapObject::XmlDocument { root, children, .. } => {
                if let Some(r) = root {
                    out.push(*r);
                }
                for child in children {
                    if let crate::types::XmlChild::Element(elem) = child {
                        out.push(*elem);
                    }
                }
            }
            HeapObject::JsonSerializerOptions {
                property_naming_policy,
                ..
            } => {
                if let Some(policy) = property_naming_policy {
                    out.push(*policy);
                }
            }
            HeapObject::PriorityQueue { nodes, .. } => {
                for (elem, prio) in nodes {
                    if let ManagedValue::Object(child) = elem {
                        out.push(*child);
                    }
                    if let ManagedValue::Object(child) = prio {
                        out.push(*child);
                    }
                }
            }
            HeapObject::Utf8JsonWriter { stream, .. }
            | HeapObject::BinaryWriter { stream, .. }
            | HeapObject::BinaryReader { stream, .. } => {
                out.push(*stream);
            }
            HeapObject::IpEndPoint { address, .. } => {
                out.push(*address);
            }
            HeapObject::JsonElement { doc, .. }
            | HeapObject::JsonProperty { doc, .. }
            | HeapObject::JsonArrayEnumerator { doc, .. }
            | HeapObject::JsonObjectEnumerator { doc, .. } => {
                if let Some(d) = doc {
                    out.push(*d);
                }
            }
            HeapObject::CompressionStream { base_stream, .. } => {
                out.push(*base_stream);
            }
            HeapObject::StreamWriter { target, .. } => {
                if let StreamWriterTarget::MemoryStream { stream, .. } = target {
                    out.push(*stream);
                }
            }
            HeapObject::StreamReader { stream, .. } => {
                if let Some(s) = stream {
                    out.push(*s);
                }
            }
            HeapObject::RegexMatchCollection { matches } => {
                out.extend(matches.iter().copied());
            }
            HeapObject::List { items, .. }
            | HeapObject::Stack { items, .. }
            | HeapObject::ImmutableArrayBuilder { items, .. }
            | HeapObject::ImmutableList { items, .. }
            | HeapObject::ImmutableListBuilder { items, .. }
            | HeapObject::ConcurrentBag { items, .. } => {
                for val in items {
                    if let ManagedValue::Object(child) = val {
                        out.push(*child);
                    }
                }
            }
            HeapObject::HashSet {
                comparer, items, ..
            }
            | HeapObject::SortedSet {
                comparer, items, ..
            }
            | HeapObject::FrozenSet {
                comparer, items, ..
            } => {
                if let Some(cmp) = comparer {
                    out.push(*cmp);
                }
                for val in items {
                    if let ManagedValue::Object(child) = val {
                        out.push(*child);
                    }
                }
            }
            HeapObject::Queue { items, .. }
            | HeapObject::ConcurrentQueue { items, .. }
            | HeapObject::BlockingCollection { items, .. } => {
                for val in items {
                    if let ManagedValue::Object(child) = val {
                        out.push(*child);
                    }
                }
            }
            HeapObject::ConcurrentDictionary { entries, .. } => {
                for (key, val, _) in entries {
                    if let ManagedValue::Object(child) = key {
                        out.push(*child);
                    }
                    if let ManagedValue::Object(child) = val {
                        out.push(*child);
                    }
                }
            }
            HeapObject::Nullable {
                has_value, value, ..
            } => {
                if *has_value && let ManagedValue::Object(child) = value {
                    out.push(*child);
                }
            }
            HeapObject::Instance { fields, .. } => {
                for val in fields {
                    if let ManagedValue::Object(child) = val {
                        out.push(*child);
                    }
                }
            }
            HeapObject::Array { elements, .. } => {
                if let ArrayStorage::Generic(items) = elements {
                    for val in items {
                        if let ManagedValue::Object(child) = val {
                            out.push(*child);
                        }
                    }
                }
            }
            HeapObject::Boxed { value, .. } => {
                if let ManagedValue::Object(child) = value {
                    out.push(*child);
                }
            }
            HeapObject::Delegate { target, .. } => {
                if let Some(child) = target {
                    out.push(*child);
                }
            }
            HeapObject::Dictionary {
                comparer, entries, ..
            }
            | HeapObject::SortedDictionary {
                comparer, entries, ..
            }
            | HeapObject::OrderedDictionary {
                comparer, entries, ..
            }
            | HeapObject::FrozenDictionary {
                comparer, entries, ..
            }
            | HeapObject::ImmutableDictionary {
                comparer, entries, ..
            }
            | HeapObject::ImmutableDictionaryBuilder {
                comparer, entries, ..
            } => {
                if let Some(cmp) = comparer {
                    out.push(*cmp);
                }
                for (key, val) in entries {
                    if let ManagedValue::Object(child) = key {
                        out.push(*child);
                    }
                    if let ManagedValue::Object(child) = val {
                        out.push(*child);
                    }
                }
            }
            HeapObject::Task {
                result, exception, ..
            } => {
                if let ManagedValue::Object(child) = result {
                    out.push(*child);
                }
                if let Some(ex) = exception {
                    out.push(*ex);
                }
            }
            HeapObject::Span { backing, .. } => match backing {
                SpanBacking::Empty => {}
                SpanBacking::Array(r) | SpanBacking::String(r) => out.push(*r),
            },
            HeapObject::Enumerator { kind, .. } => match kind {
                EnumeratorKind::Collection {
                    source, current, ..
                } => {
                    out.push(*source);
                    if let ManagedValue::Object(c) = current {
                        out.push(*c);
                    }
                }
                EnumeratorKind::Dictionary { dict, current, .. }
                | EnumeratorKind::DictionaryProjection { dict, current, .. } => {
                    out.push(*dict);
                    if let ManagedValue::Object(c) = current {
                        out.push(*c);
                    }
                }
                EnumeratorKind::StringChars { string_ref, .. } => {
                    out.push(*string_ref);
                }
                EnumeratorKind::Span { backing, .. } => match backing {
                    SpanBacking::Empty => {}
                    SpanBacking::Array(r) | SpanBacking::String(r) => out.push(*r),
                },
                EnumeratorKind::Range { .. } | EnumeratorKind::Empty => {}
                EnumeratorKind::Snapshot { items, current, .. } => {
                    for val in items {
                        if let ManagedValue::Object(child) = val {
                            out.push(*child);
                        }
                    }
                    if let ManagedValue::Object(c) = current {
                        out.push(*c);
                    }
                }
                EnumeratorKind::SnapshotKvp {
                    entries, current, ..
                } => {
                    for (k, v) in entries {
                        if let ManagedValue::Object(child) = k {
                            out.push(*child);
                        }
                        if let ManagedValue::Object(child) = v {
                            out.push(*child);
                        }
                    }
                    if let ManagedValue::Object(c) = current {
                        out.push(*c);
                    }
                }
                EnumeratorKind::LinkedList {
                    next_node, current, ..
                } => {
                    if let Some(n) = next_node {
                        out.push(*n);
                    }
                    if let ManagedValue::Object(c) = current {
                        out.push(*c);
                    }
                }
                EnumeratorKind::BlockingCollectionConsuming {
                    bc_ref,
                    cts_ref,
                    current,
                    ..
                } => {
                    out.push(*bc_ref);
                    if let Some(cts) = cts_ref {
                        out.push(*cts);
                    }
                    if let ManagedValue::Object(c) = current {
                        out.push(*c);
                    }
                }
                EnumeratorKind::Repeat {
                    element, current, ..
                } => {
                    if let ManagedValue::Object(e) = element {
                        out.push(*e);
                    }
                    if let ManagedValue::Object(c) = current {
                        out.push(*c);
                    }
                }
                EnumeratorKind::LinqOperator(state) => match state.as_ref() {
                    LinqEnumeratorState::Where {
                        source_enum,
                        predicate,
                        current,
                        ..
                    } => {
                        out.push(*source_enum);
                        out.push(*predicate);
                        if let ManagedValue::Object(c) = current {
                            out.push(*c);
                        }
                    }
                    LinqEnumeratorState::Select {
                        source_enum,
                        selector,
                        current,
                        ..
                    } => {
                        out.push(*source_enum);
                        out.push(*selector);
                        if let ManagedValue::Object(c) = current {
                            out.push(*c);
                        }
                    }
                    LinqEnumeratorState::SelectMany {
                        outer_enum,
                        inner_enum,
                        collection_selector,
                        result_selector,
                        outer_current,
                        current,
                        ..
                    } => {
                        out.push(*outer_enum);
                        if let Some(inner) = inner_enum {
                            out.push(*inner);
                        }
                        out.push(*collection_selector);
                        if let Some(res_sel) = result_selector {
                            out.push(*res_sel);
                        }
                        if let ManagedValue::Object(o) = outer_current {
                            out.push(*o);
                        }
                        if let ManagedValue::Object(c) = current {
                            out.push(*c);
                        }
                    }
                    LinqEnumeratorState::Take {
                        source_enum,
                        current,
                        ..
                    } => {
                        if let Some(se) = source_enum {
                            out.push(*se);
                        }
                        if let ManagedValue::Object(c) = current {
                            out.push(*c);
                        }
                    }
                    LinqEnumeratorState::Skip {
                        source_enum,
                        current,
                        ..
                    }
                    | LinqEnumeratorState::Chunk {
                        source_enum,
                        current,
                        ..
                    }
                    | LinqEnumeratorState::Index {
                        source_enum,
                        current,
                        ..
                    } => {
                        out.push(*source_enum);
                        if let ManagedValue::Object(c) = current {
                            out.push(*c);
                        }
                    }
                    LinqEnumeratorState::Distinct {
                        source_enum,
                        comparer,
                        seen,
                        current,
                        ..
                    } => {
                        out.push(*source_enum);
                        if let Some(cmp) = comparer {
                            out.push(*cmp);
                        }
                        for v in seen {
                            if let ManagedValue::Object(r) = v {
                                out.push(*r);
                            }
                        }
                        if let ManagedValue::Object(c) = current {
                            out.push(*c);
                        }
                    }
                    LinqEnumeratorState::Reverse {
                        source,
                        buffer,
                        current,
                        ..
                    }
                    | LinqEnumeratorState::TakeRange {
                        source,
                        buffer,
                        current,
                        ..
                    } => {
                        out.push(*source);
                        if let Some(buf) = buffer {
                            for v in buf {
                                if let ManagedValue::Object(r) = v {
                                    out.push(*r);
                                }
                            }
                        }
                        if let ManagedValue::Object(c) = current {
                            out.push(*c);
                        }
                    }
                    LinqEnumeratorState::OrderBy {
                        source,
                        keys,
                        buffer,
                        current,
                        ..
                    } => {
                        out.push(*source);
                        for spec in keys {
                            if let Some(k_sel) = spec.selector {
                                out.push(k_sel);
                            }
                            if let Some(cmp) = spec.comparer {
                                out.push(cmp);
                            }
                        }
                        if let Some(buf) = buffer {
                            for v in buf {
                                if let ManagedValue::Object(r) = v {
                                    out.push(*r);
                                }
                            }
                        }
                        if let ManagedValue::Object(c) = current {
                            out.push(*c);
                        }
                    }
                    LinqEnumeratorState::Concat {
                        first_enum,
                        second_seq,
                        second_enum,
                        current,
                        ..
                    } => {
                        if let Some(fe) = first_enum {
                            out.push(*fe);
                        }
                        out.push(*second_seq);
                        if let Some(se) = second_enum {
                            out.push(*se);
                        }
                        if let ManagedValue::Object(c) = current {
                            out.push(*c);
                        }
                    }
                    LinqEnumeratorState::DistinctBy {
                        source_enum,
                        key_selector,
                        comparer,
                        seen_keys,
                        current,
                        ..
                    } => {
                        out.push(*source_enum);
                        out.push(*key_selector);
                        if let Some(cmp) = comparer {
                            out.push(*cmp);
                        }
                        for v in seen_keys {
                            if let ManagedValue::Object(r) = v {
                                out.push(*r);
                            }
                        }
                        if let ManagedValue::Object(c) = current {
                            out.push(*c);
                        }
                    }
                    LinqEnumeratorState::ExceptBy {
                        first,
                        first_enum,
                        second,
                        key_selector,
                        comparer,
                        excluded_keys: key_set,
                        current,
                        ..
                    }
                    | LinqEnumeratorState::IntersectBy {
                        first,
                        first_enum,
                        second,
                        key_selector,
                        comparer,
                        allowed_keys: key_set,
                        current,
                        ..
                    } => {
                        out.push(*first);
                        if let Some(fe) = first_enum {
                            out.push(*fe);
                        }
                        out.push(*second);
                        out.push(*key_selector);
                        if let Some(cmp) = comparer {
                            out.push(*cmp);
                        }
                        if let Some(keys) = key_set {
                            for v in keys {
                                if let ManagedValue::Object(r) = v {
                                    out.push(*r);
                                }
                            }
                        }
                        if let ManagedValue::Object(c) = current {
                            out.push(*c);
                        }
                    }
                    LinqEnumeratorState::CountBy {
                        source,
                        key_selector,
                        comparer,
                        buffer,
                        current,
                        ..
                    } => {
                        out.push(*source);
                        out.push(*key_selector);
                        if let Some(cmp) = comparer {
                            out.push(*cmp);
                        }
                        if let Some(buf) = buffer {
                            for (k, _) in buf {
                                if let ManagedValue::Object(r) = k {
                                    out.push(*r);
                                }
                            }
                        }
                        if let ManagedValue::Object(c) = current {
                            out.push(*c);
                        }
                    }
                    LinqEnumeratorState::AggregateBy {
                        source,
                        key_selector,
                        seed_value,
                        seed_selector,
                        func,
                        comparer,
                        buffer,
                        current,
                        ..
                    } => {
                        out.push(*source);
                        out.push(*key_selector);
                        if let ManagedValue::Object(s) = seed_value {
                            out.push(*s);
                        }
                        if let Some(ss) = seed_selector {
                            out.push(*ss);
                        }
                        out.push(*func);
                        if let Some(cmp) = comparer {
                            out.push(*cmp);
                        }
                        if let Some(buf) = buffer {
                            for (k, v) in buf {
                                if let ManagedValue::Object(r) = k {
                                    out.push(*r);
                                }
                                if let ManagedValue::Object(r) = v {
                                    out.push(*r);
                                }
                            }
                        }
                        if let ManagedValue::Object(c) = current {
                            out.push(*c);
                        }
                    }
                },
            },
            HeapObject::LinqSequence { kind, .. } => match kind {
                LinqSequenceKind::Range { .. } | LinqSequenceKind::Empty => {}
                LinqSequenceKind::Repeat { element, .. } => {
                    if let ManagedValue::Object(e) = element {
                        out.push(*e);
                    }
                }
                LinqSequenceKind::Where {
                    source, predicate, ..
                } => {
                    out.push(*source);
                    out.push(*predicate);
                }
                LinqSequenceKind::Select {
                    source, selector, ..
                } => {
                    out.push(*source);
                    out.push(*selector);
                }
                LinqSequenceKind::SelectMany {
                    source,
                    collection_selector,
                    result_selector,
                } => {
                    out.push(*source);
                    out.push(*collection_selector);
                    if let Some(res_sel) = result_selector {
                        out.push(*res_sel);
                    }
                }
                LinqSequenceKind::Take { source, .. }
                | LinqSequenceKind::Skip { source, .. }
                | LinqSequenceKind::Reverse { source }
                | LinqSequenceKind::Chunk { source, .. }
                | LinqSequenceKind::Index { source, .. }
                | LinqSequenceKind::TakeRange { source, .. } => {
                    out.push(*source);
                }
                LinqSequenceKind::Distinct { source, comparer } => {
                    out.push(*source);
                    if let Some(cmp) = comparer {
                        out.push(*cmp);
                    }
                }
                LinqSequenceKind::DistinctBy {
                    source,
                    key_selector,
                    comparer,
                }
                | LinqSequenceKind::CountBy {
                    source,
                    key_selector,
                    comparer,
                    ..
                } => {
                    out.push(*source);
                    out.push(*key_selector);
                    if let Some(cmp) = comparer {
                        out.push(*cmp);
                    }
                }
                LinqSequenceKind::ExceptBy {
                    first,
                    second,
                    key_selector,
                    comparer,
                }
                | LinqSequenceKind::IntersectBy {
                    first,
                    second,
                    key_selector,
                    comparer,
                } => {
                    out.push(*first);
                    out.push(*second);
                    out.push(*key_selector);
                    if let Some(cmp) = comparer {
                        out.push(*cmp);
                    }
                }
                LinqSequenceKind::AggregateBy {
                    source,
                    key_selector,
                    seed_value,
                    seed_selector,
                    func,
                    comparer,
                    ..
                } => {
                    out.push(*source);
                    out.push(*key_selector);
                    if let ManagedValue::Object(s) = seed_value {
                        out.push(*s);
                    }
                    if let Some(ss) = seed_selector {
                        out.push(*ss);
                    }
                    out.push(*func);
                    if let Some(cmp) = comparer {
                        out.push(*cmp);
                    }
                }
                LinqSequenceKind::OrderBy { source, keys } => {
                    out.push(*source);
                    for spec in keys {
                        if let Some(k_sel) = spec.selector {
                            out.push(k_sel);
                        }
                        if let Some(cmp) = spec.comparer {
                            out.push(cmp);
                        }
                    }
                }
                LinqSequenceKind::Concat { first, second } => {
                    out.push(*first);
                    out.push(*second);
                }
                LinqSequenceKind::DictionaryKeys { dict }
                | LinqSequenceKind::DictionaryValues { dict } => {
                    out.push(*dict);
                }
            },
            HeapObject::CancellationTokenSource {
                callbacks,
                linked_children,
                linked_parents,
                cancel_waiter_tasks,
                ..
            } => {
                for &(_, cb) in callbacks {
                    out.push(cb);
                }
                out.extend(linked_children.iter().copied());
                out.extend(linked_parents.iter().copied());
                out.extend(cancel_waiter_tasks.iter().copied());
            }
            HeapObject::CancellationToken { source, .. }
            | HeapObject::CancellationTokenRegistration { source, .. } => {
                if let Some(src) = source {
                    out.push(*src);
                }
            }
            HeapObject::TaskCompletionSource { task_ref, .. } => {
                out.push(*task_ref);
            }
            HeapObject::SemaphoreSlim { async_waiters, .. } => {
                out.extend(async_waiters.iter().copied());
            }
            HeapObject::Channel {
                buffer,
                completion_error,
                completion_task,
                pending_writers,
                pending_readers,
                pending_wait_to_read,
                ..
            } => {
                for val in buffer {
                    if let ManagedValue::Object(child) = val {
                        out.push(*child);
                    }
                }
                if let Some(err) = completion_error {
                    out.push(*err);
                }
                out.push(*completion_task);
                for (val, task_ref) in pending_writers {
                    if let ManagedValue::Object(child) = val {
                        out.push(*child);
                    }
                    out.push(*task_ref);
                }
                out.extend(pending_readers.iter().copied());
                out.extend(pending_wait_to_read.iter().copied());
            }
            HeapObject::ChannelReader { channel, .. }
            | HeapObject::ChannelWriter { channel, .. } => {
                out.push(*channel);
            }
            HeapObject::PeriodicTimer { active_waiter, .. } => {
                if let Some(w) = active_waiter {
                    out.push(*w);
                }
            }
            HeapObject::ActivityListener {
                should_listen_to,
                sample,
                sample_using_parent_id,
                activity_started,
                activity_stopped,
                ..
            } => {
                if let Some(r) = should_listen_to {
                    out.push(*r);
                }
                if let Some(r) = sample {
                    out.push(*r);
                }
                if let Some(r) = sample_using_parent_id {
                    out.push(*r);
                }
                if let Some(r) = activity_started {
                    out.push(*r);
                }
                if let Some(r) = activity_stopped {
                    out.push(*r);
                }
            }
            HeapObject::Activity {
                source,
                parent,
                previous_current,
                tags,
                events,
                matched_listeners,
                ..
            } => {
                if let Some(r) = source {
                    out.push(*r);
                }
                if let Some(r) = parent {
                    out.push(*r);
                }
                if let Some(r) = previous_current {
                    out.push(*r);
                }
                for (_, val) in tags {
                    if let ManagedValue::Object(child) = val {
                        out.push(*child);
                    }
                }
                out.extend(events.iter().copied());
                out.extend(matched_listeners.iter().copied());
            }
            HeapObject::ActivityEvent { tags, .. } => {
                for (_, val) in tags {
                    if let ManagedValue::Object(child) = val {
                        out.push(*child);
                    }
                }
            }
            HeapObject::ActivityCreationOptions { source, .. } => {
                out.push(*source);
            }
            HeapObject::BlockingCollectionConsumingEnumerable {
                bc_ref, cts_ref, ..
            } => {
                out.push(*bc_ref);
                if let Some(cts) = cts_ref {
                    out.push(*cts);
                }
            }
            HeapObject::HttpContent { content_type, .. } => {
                if let Some(ct) = content_type {
                    out.push(*ct);
                }
            }
            HeapObject::HttpContentHeaders { content } => {
                out.push(*content);
            }
            HeapObject::Meter { instruments, .. } => {
                out.extend(instruments.iter().copied());
            }
            HeapObject::MetricInstrument {
                meter,
                subscriptions,
                ..
            } => {
                out.push(*meter);
                for (listener, state) in subscriptions {
                    out.push(*listener);
                    if let Some(s) = state {
                        out.push(*s);
                    }
                }
            }
            HeapObject::MeterListener {
                instrument_published,
                measurements_completed,
                callbacks,
                enabled_instruments,
                ..
            } => {
                if let Some(d) = instrument_published {
                    out.push(*d);
                }
                if let Some(d) = measurements_completed {
                    out.push(*d);
                }
                for (_, cb) in callbacks {
                    out.push(*cb);
                }
                for (inst, state) in enabled_instruments {
                    out.push(*inst);
                    if let Some(s) = state {
                        out.push(*s);
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use forge_foundation::ErrorDomain;

    use super::*;

    #[test]
    fn reclaims_unreachable_cyclic_graphs_and_preserves_rooted_cycles() -> Result<()> {
        let mut heap = GcHeap::new(GcPolicy::default());
        let node_ty = TypeId::from_raw(TypeId::FIRST_USER_TYPE_ID);

        // Unreachable 2-cycle: u1 <-> u2
        let u1 = heap.alloc_instance(node_ty, vec![ManagedValue::I32(10), ManagedValue::Null])?;
        let u2 = heap.alloc_instance(
            node_ty,
            vec![ManagedValue::I32(20), ManagedValue::Object(u1)],
        )?;
        heap.set_field(u1, 1, ManagedValue::Object(u2))?;

        // Unreachable 3-cycle: c1 -> c2 -> c3 -> c1
        let c1 = heap.alloc_instance(node_ty, vec![ManagedValue::I32(1), ManagedValue::Null])?;
        let c2 = heap.alloc_instance(
            node_ty,
            vec![ManagedValue::I32(2), ManagedValue::Object(c1)],
        )?;
        let c3 = heap.alloc_instance(
            node_ty,
            vec![ManagedValue::I32(3), ManagedValue::Object(c2)],
        )?;
        heap.set_field(c1, 1, ManagedValue::Object(c3))?;

        // Rooted 2-cycle: r1 <-> r2
        let r1 = heap.alloc_instance(node_ty, vec![ManagedValue::I32(101), ManagedValue::Null])?;
        let r2 = heap.alloc_instance(
            node_ty,
            vec![ManagedValue::I32(202), ManagedValue::Object(r1)],
        )?;
        heap.set_field(r1, 1, ManagedValue::Object(r2))?;

        assert_eq!(heap.len(), 7);
        assert_eq!(heap.trace_references(r1)?, vec![r2]);
        assert_eq!(heap.trace_references(r2)?, vec![r1]);

        let report = heap.collect(&[r1])?;
        assert_eq!(report.roots_scanned, 1);
        assert_eq!(report.marked_objects, 2);
        assert_eq!(report.reclaimed_objects, 5);
        assert_eq!(report.live_after, 2);
        assert_eq!(heap.stats().collections_run, 1);
        assert_eq!(heap.stats().total_reclaimed, 5);

        // Rooted cycle remains completely intact.
        assert_eq!(heap.get_field(r1, 0)?, ManagedValue::I32(101));
        assert_eq!(heap.get_field(r2, 0)?, ManagedValue::I32(202));
        assert_eq!(heap.get_field(r1, 1)?, ManagedValue::Object(r2));
        assert_eq!(heap.get_field(r2, 1)?, ManagedValue::Object(r1));

        // Unreachable cycle handles are rejected deterministically as stale/dangling.
        for dead in [u1, u2, c1, c2, c3] {
            assert!(!heap.is_live(dead));
            let err = heap.get(dead).err();
            assert!(err.is_some());
            if let Some(err) = err {
                assert_eq!(err.domain(), ErrorDomain::Runtime);
                assert!(err.message().contains("stale or dangling"));
            }
        }

        // Reusing swept slots bumps generation so old GcRef still fails deterministically!
        let reused = heap.alloc_string("slot-reused")?;
        assert_eq!(heap.get_string(reused)?, "slot-reused");
        for dead in [u1, u2, c1, c2, c3] {
            assert!(heap.get(dead).is_err());
        }
        Ok(())
    }

    #[test]
    fn traces_deep_chains_without_stack_overflow() -> Result<()> {
        let mut heap = GcHeap::new(
            GcPolicy::new()
                .with_max_heap_objects(20_000)
                .with_collection_threshold(None),
        );
        let node_ty = TypeId::from_raw(TypeId::FIRST_USER_TYPE_ID);

        // Build a 6,000-node linked chain.
        let chain_len: i32 = 6_000;
        let mut chain_top = ManagedValue::Null;
        for i in 0..chain_len {
            let node = heap.alloc_instance(node_ty, vec![ManagedValue::I32(i), chain_top])?;
            chain_top = ManagedValue::Object(node);
        }
        let Some(top_ref) = chain_top.as_gc_ref() else {
            return Err(ForgeError::runtime(599, "expected non-null chain head"));
        };

        // Also allocate 2,000 unrooted garbage strings.
        for i in 0..2_000 {
            let _ = heap.alloc_string(format!("garbage-{i}"))?;
        }

        let report = heap.collect(&[top_ref])?;
        assert_eq!(report.marked_objects, 6_000);
        assert_eq!(report.reclaimed_objects, 2_000);
        assert_eq!(report.live_after, 6_000);

        // Walk the entire chain and verify every field value remained intact.
        let mut cursor = Some(top_ref);
        let mut expected = chain_len - 1;
        while let Some(curr) = cursor {
            assert_eq!(heap.get_field(curr, 0)?, ManagedValue::I32(expected));
            cursor = heap.get_field(curr, 1)?.as_gc_ref();
            expected -= 1;
        }
        assert_eq!(expected, -1);

        // Drop the head root and verify all 6,000 nodes are reclaimed.
        let sweep_all = heap.collect(&[])?;
        assert_eq!(sweep_all.reclaimed_objects, 6_000);
        assert_eq!(sweep_all.live_after, 0);
        Ok(())
    }

    #[test]
    fn traces_arrays_of_objects_and_survives_repeated_stress_cycles() -> Result<()> {
        let mut heap = GcHeap::new(
            GcPolicy::new()
                .with_max_heap_objects(512)
                .with_collection_threshold(Some(128)),
        );
        let item_ty = TypeId::from_raw(TypeId::FIRST_USER_TYPE_ID);

        // Keep an array of 32 rooted objects alive while churning 4,000 cyclic garbage pairs.
        let live_arr = heap.alloc_array(ArrayElementKind::Object(item_ty), 32)?;
        for idx in 0..32usize {
            let label = heap.alloc_string(format!("item-{idx}"))?;
            let id_i32 = i32::try_from(idx).unwrap_or(0);
            let item = heap.alloc_instance(
                item_ty,
                vec![
                    ManagedValue::I32(id_i32 * 10),
                    ManagedValue::Bool(idx % 2 == 0),
                    ManagedValue::Object(label),
                ],
            )?;
            heap.set_array_element(live_arr, idx, ManagedValue::Object(item))?;
        }

        // Total live so far: 1 array + 32 items + 32 strings = 65 objects.
        assert_eq!(heap.len(), 65);

        for round in 0..2_000i32 {
            if heap.should_collect() {
                let report = heap.collect(&[live_arr])?;
                assert_eq!(report.live_after, 65);
                assert!(report.reclaimed_objects > 0);
            }
            let a =
                heap.alloc_instance(item_ty, vec![ManagedValue::I32(round), ManagedValue::Null])?;
            let b = heap.alloc_instance(
                item_ty,
                vec![ManagedValue::I32(-round), ManagedValue::Object(a)],
            )?;
            heap.set_field(a, 1, ManagedValue::Object(b))?;
        }

        let final_report = heap.collect(&[live_arr])?;
        assert_eq!(final_report.live_after, 65);

        let stats = heap.stats();
        assert_eq!(stats.total_allocations, 65 + 4_000);
        assert_eq!(stats.live_objects, 65);
        assert_eq!(stats.total_reclaimed, 4_000);
        assert!(stats.collections_run >= 30);

        // Verify every element in the rooted array kept its exact field values and strings.
        for idx in 0..32usize {
            let (kind, val) = heap.get_array_element(live_arr, idx)?;
            assert_eq!(kind, ArrayElementKind::Object(item_ty));
            let Some(item_ref) = val.as_gc_ref() else {
                return Err(ForgeError::runtime(599, "expected live item in array"));
            };
            let id_i32 = i32::try_from(idx).unwrap_or(0);
            assert_eq!(heap.get_field(item_ref, 0)?, ManagedValue::I32(id_i32 * 10));
            assert_eq!(
                heap.get_field(item_ref, 1)?,
                ManagedValue::Bool(idx % 2 == 0)
            );
            let Some(str_ref) = heap.get_field(item_ref, 2)?.as_gc_ref() else {
                return Err(ForgeError::runtime(599, "expected live label string"));
            };
            assert_eq!(heap.get_string(str_ref)?, format!("item-{idx}"));
        }

        Ok(())
    }

    #[test]
    fn enforces_max_heap_objects_and_detects_invalid_roots() -> Result<()> {
        let mut heap = GcHeap::new(
            GcPolicy::new()
                .with_max_heap_objects(2)
                .with_collection_threshold(None),
        );
        let a = heap.alloc_string("one")?;
        let b = heap.alloc_string("two")?;
        let oom = heap.alloc_string("three").err();
        assert!(oom.is_some());
        if let Some(err) = oom {
            assert_eq!(err.domain(), ErrorDomain::Runtime);
            assert!(err.message().contains("allocation limit"));
        }

        // Sweep `b`, leaving `a` live.
        let report = heap.collect(&[a])?;
        assert_eq!(report.reclaimed_objects, 1);

        // Passing stale `b` as a root fails deterministically.
        let stale_root = heap.collect(&[b]).err();
        assert!(stale_root.is_some());
        if let Some(err) = stale_root {
            assert_eq!(err.domain(), ErrorDomain::Runtime);
            assert!(err.message().contains("stale or dangling"));
        }

        // Re-allocation succeeds after sweep.
        let c = heap.alloc_string("three")?;
        assert_eq!(heap.get_string(c)?, "three");
        Ok(())
    }

    #[test]
    fn traces_and_reclaims_boxed_values_and_delegates() -> Result<()> {
        let mut heap = GcHeap::new(GcPolicy::default());
        let boxed_i32 = heap.alloc_boxed(TypeId::INT32, ManagedValue::I32(42))?;
        let target = heap.alloc_instance(
            TypeId::from_raw(TypeId::FIRST_USER_TYPE_ID),
            vec![ManagedValue::I32(7)],
        )?;
        let delegate_ty = TypeId::from_raw(TypeId::FIRST_USER_TYPE_ID + 1);
        let method = MethodHandle::from_raw(0x0600_0005);
        let del = heap.alloc_delegate(delegate_ty, Some(target), method)?;
        let unrooted_boxed = heap.alloc_boxed(TypeId::BOOLEAN, ManagedValue::Bool(true))?;

        // Rooting only the delegate keeps its bound target alive while sweeping unrooted boxed values.
        let report = heap.collect(&[del, boxed_i32])?;
        assert_eq!(report.marked_objects, 3);
        assert_eq!(report.reclaimed_objects, 1);
        assert_eq!(
            heap.get_boxed(boxed_i32)?,
            (TypeId::INT32, ManagedValue::I32(42))
        );
        assert_eq!(heap.get_delegate(del)?, (delegate_ty, Some(target), method));
        assert_eq!(heap.get_field(target, 0)?, ManagedValue::I32(7));
        assert!(!heap.is_live(unrooted_boxed));
        Ok(())
    }

    #[test]
    fn traces_and_reclaims_list_elements_and_string_builders() -> Result<()> {
        let mut heap = GcHeap::new(GcPolicy::default());
        let list_ty = TypeId::from_raw(TypeId::FIRST_USER_TYPE_ID);
        let list = heap.alloc_list(list_ty, ArrayElementKind::String, 4)?;
        let sb = heap.alloc_string_builder("hello")?;
        let kept_a = heap.alloc_string("alpha")?;
        let kept_b = heap.alloc_string("beta")?;
        let dropped = heap.alloc_string("gamma")?;

        {
            let (_, items) = heap.list_items_mut(list)?;
            items.push(ManagedValue::Object(kept_a));
            items.push(ManagedValue::Object(kept_b));
        }

        // Only root `list` and `sb`: both strings inside `list` must survive, `dropped` must sweep.
        let report = heap.collect(&[list, sb])?;
        assert_eq!(report.marked_objects, 4);
        assert_eq!(report.reclaimed_objects, 1);
        assert!(heap.is_live(kept_a));
        assert!(heap.is_live(kept_b));
        assert!(!heap.is_live(dropped));
        assert_eq!(heap.string_builder(sb)?, "hello");

        // Remove `kept_b` from the list and collect again: `kept_b` must now be reclaimed.
        {
            let (_, items) = heap.list_items_mut(list)?;
            items.remove(1);
        }
        let report2 = heap.collect(&[list])?;
        assert_eq!(report2.marked_objects, 2);
        assert_eq!(report2.reclaimed_objects, 2);
        assert!(heap.is_live(kept_a));
        assert!(!heap.is_live(kept_b));
        assert!(!heap.is_live(sb));
        Ok(())
    }

    #[test]
    fn traces_both_dictionary_keys_and_values_while_reclaiming_unreachable_cycles() -> Result<()> {
        let mut heap = GcHeap::new(
            GcPolicy::new()
                .with_max_heap_objects(4_096)
                .with_collection_threshold(None),
        );
        let dict_ty = TypeId::from_raw(TypeId::FIRST_USER_TYPE_ID);
        let obj_ty = TypeId::from_raw(TypeId::FIRST_USER_TYPE_ID + 1);
        let dict = heap.alloc_dictionary(dict_ty, 8)?;

        // Populate Dictionary<string, MyObject> with live string keys and object values
        // (each object value also owns an inner label string).
        let mut expected_pairs = Vec::new();
        for idx in 0..8i32 {
            let key_str = heap.alloc_string(format!("key-{idx}"))?;
            let val_label = heap.alloc_string(format!("payload-{idx}"))?;
            let val_obj = heap.alloc_instance(
                obj_ty,
                vec![
                    ManagedValue::I32(idx * 100),
                    ManagedValue::Object(val_label),
                ],
            )?;
            heap.dictionary_entries_mut(dict)?
                .push((ManagedValue::Object(key_str), ManagedValue::Object(val_obj)));
            expected_pairs.push((key_str, val_obj, val_label, idx));
        }

        // Verify trace_references reports BOTH keys and values (16 direct children).
        let direct_refs = heap.trace_references(dict)?;
        assert_eq!(direct_refs.len(), 16);
        for &(key_ref, val_ref, _, _) in &expected_pairs {
            assert!(direct_refs.contains(&key_ref));
            assert!(direct_refs.contains(&val_ref));
        }

        // Allocate 200 unreachable cyclic garbage pairs (A <-> B) alongside the dictionary.
        let mut garbage_refs = Vec::new();
        for g in 0..200i32 {
            let a = heap.alloc_instance(obj_ty, vec![ManagedValue::I32(g), ManagedValue::Null])?;
            let b =
                heap.alloc_instance(obj_ty, vec![ManagedValue::I32(-g), ManagedValue::Object(a)])?;
            heap.set_field(a, 1, ManagedValue::Object(b))?;
            garbage_refs.push((a, b));
        }

        // Collect with ONLY the dictionary GcRef rooted!
        // Expected live objects: 1 dict + 8 key strings + 8 val objects + 8 inner strings = 25.
        let report = heap.collect(&[dict])?;
        assert_eq!(report.roots_scanned, 1);
        assert_eq!(report.marked_objects, 25);
        assert_eq!(report.reclaimed_objects, 400);
        assert_eq!(report.live_after, 25);

        // Prove ALL keys AND values (and transitive inner strings) survived 100% intact!
        for &(key_ref, val_ref, label_ref, idx) in &expected_pairs {
            assert!(heap.is_live(key_ref));
            assert!(heap.is_live(val_ref));
            assert!(heap.is_live(label_ref));
            assert_eq!(heap.get_string(key_ref)?, format!("key-{idx}"));
            assert_eq!(heap.get_field(val_ref, 0)?, ManagedValue::I32(idx * 100));
            assert_eq!(heap.get_field(val_ref, 1)?, ManagedValue::Object(label_ref));
            assert_eq!(heap.get_string(label_ref)?, format!("payload-{idx}"));
        }

        // Prove ALL unreachable cycles were swept and invalidated.
        for &(a, b) in &garbage_refs {
            assert!(!heap.is_live(a));
            assert!(!heap.is_live(b));
        }

        // Remove entry 0 from the dictionary and collect again -> its key, value, and label sweep!
        let (removed_key, removed_val, removed_label, _) = expected_pairs[0];
        let _ = heap.dictionary_entries_mut(dict)?.remove(0);
        let report2 = heap.collect(&[dict])?;
        assert_eq!(report2.reclaimed_objects, 3);
        assert_eq!(report2.live_after, 22);
        assert!(!heap.is_live(removed_key));
        assert!(!heap.is_live(removed_val));
        assert!(!heap.is_live(removed_label));
        Ok(())
    }

    #[test]
    fn traces_task_result_and_exception_across_gc_cycles() -> Result<()> {
        let mut heap = GcHeap::new(
            GcPolicy::new()
                .with_max_heap_objects(1_024)
                .with_collection_threshold(None),
        );

        let result_str = heap.alloc_string("async-result-payload")?;
        let completed_task = heap.alloc_task(
            TypeId::TASK_OF_T,
            TaskState::Completed,
            ManagedValue::Object(result_str),
            None,
        )?;

        let ex_msg = heap.alloc_string("async-boom")?;
        let ex_obj = heap.alloc_instance(
            TypeId::INVALID_OPERATION_EXCEPTION,
            vec![ManagedValue::Object(ex_msg)],
        )?;
        let faulted_task = heap.alloc_task(
            TypeId::TASK_OF_T,
            TaskState::Faulted,
            ManagedValue::Null,
            Some(ex_obj),
        )?;

        // Unreachable garbage task with its own string payload.
        let dead_str = heap.alloc_string("unreachable-task-result")?;
        let dead_task = heap.alloc_task(
            TypeId::TASK_OF_T,
            TaskState::Completed,
            ManagedValue::Object(dead_str),
            None,
        )?;

        assert_eq!(heap.trace_references(completed_task)?, vec![result_str]);
        assert_eq!(heap.trace_references(faulted_task)?, vec![ex_obj]);

        // Collect with only the two live tasks rooted:
        // expected live: completed_task + result_str + faulted_task + ex_obj + ex_msg = 5
        // expected reclaimed: dead_task + dead_str = 2
        let report = heap.collect(&[completed_task, faulted_task])?;
        assert_eq!(report.marked_objects, 5);
        assert_eq!(report.reclaimed_objects, 2);
        assert!(heap.is_live(result_str));
        assert!(heap.is_live(ex_obj));
        assert!(heap.is_live(ex_msg));
        assert!(!heap.is_live(dead_task));
        assert!(!heap.is_live(dead_str));

        assert_eq!(heap.get_string(result_str)?, "async-result-payload");
        assert_eq!(heap.get_string(ex_msg)?, "async-boom");
        let (_, state, res, ex) = heap.task_info(faulted_task)?;
        assert_eq!(state, TaskState::Faulted);
        assert_eq!(res, ManagedValue::Null);
        assert_eq!(ex, Some(ex_obj));
        Ok(())
    }

    #[test]
    fn allocates_traces_and_sweeps_reflection_and_http_objects() -> Result<()> {
        let mut heap = GcHeap::new(
            GcPolicy::new()
                .with_max_heap_objects(1_024)
                .with_collection_threshold(None),
        );

        let rt = heap.alloc_runtime_type(TypeId::INT32, "System.Int32")?;
        let mi = heap.alloc_method_info(TypeId::OBJECT, 0x0600_0001, "Compute")?;
        let fi = heap.alloc_field_info(TypeId::OBJECT, 2, "_count")?;
        let pi = heap.alloc_property_info(TypeId::OBJECT, "Name")?;
        let client = heap.alloc_http_client(Some(String::from("http://127.0.0.1:8080")))?;
        let resp = heap.alloc_http_response_message(200, "{\"ok\":true}")?;

        assert_eq!(heap.object_type_id(rt)?, TypeId::TYPE);
        assert_eq!(heap.object_type_id(mi)?, TypeId::METHOD_INFO);
        assert_eq!(heap.object_type_id(fi)?, TypeId::FIELD_INFO);
        assert_eq!(heap.object_type_id(pi)?, TypeId::PROPERTY_INFO);
        assert_eq!(heap.object_type_id(client)?, TypeId::HTTP_CLIENT);
        assert_eq!(heap.object_type_id(resp)?, TypeId::HTTP_RESPONSE_MESSAGE);

        assert_eq!(heap.runtime_type_info(rt)?, (TypeId::INT32, "System.Int32"));
        assert_eq!(
            heap.method_info(mi)?,
            (TypeId::OBJECT, 0x0600_0001, "Compute")
        );
        assert_eq!(heap.field_info(fi)?, (TypeId::OBJECT, 2, "_count"));
        assert_eq!(heap.property_info(pi)?, (TypeId::OBJECT, "Name"));
        assert_eq!(
            heap.http_client_base_address(client)?,
            Some("http://127.0.0.1:8080")
        );
        assert_eq!(heap.http_response_message(resp)?, (200, "{\"ok\":true}"));

        for obj in [rt, mi, fi, pi, client, resp] {
            assert_eq!(heap.trace_references(obj)?, Vec::<GcRef>::new());
        }

        // Root only rt, mi, resp; fi, pi, client should be swept deterministically.
        let report = heap.collect(&[rt, mi, resp])?;
        assert_eq!(report.marked_objects, 3);
        assert_eq!(report.reclaimed_objects, 3);
        assert!(heap.is_live(rt));
        assert!(heap.is_live(mi));
        assert!(heap.is_live(resp));
        assert!(!heap.is_live(fi));
        assert!(!heap.is_live(pi));
        assert!(!heap.is_live(client));
        Ok(())
    }

    #[test]
    fn traces_and_sweeps_spans_enumerators_and_linq_sequences() -> Result<()> {
        let mut heap = GcHeap::new(
            GcPolicy::new()
                .with_max_heap_objects(1_024)
                .with_collection_threshold(None),
        );

        let backed_arr = heap.alloc_array(ArrayElementKind::I32, 4)?;
        let unrooted_arr = heap.alloc_array(ArrayElementKind::I32, 4)?;
        let span = heap.alloc_span(
            TypeId::SPAN_OF_T,
            false,
            ArrayElementKind::I32,
            SpanBacking::Array(backed_arr),
            1,
            2,
        )?;

        let backed_str = heap.alloc_string("hello-span")?;
        let ro_char_span = heap.alloc_span(
            TypeId::READONLY_SPAN_OF_T,
            true,
            ArrayElementKind::I32,
            SpanBacking::String(backed_str),
            0,
            5,
        )?;

        let list = heap.alloc_list(TypeId::LIST, ArrayElementKind::I32, 2)?;
        let enumerator = heap.alloc_enumerator(
            TypeId::LIST_ENUMERATOR,
            EnumeratorKind::Collection {
                source: list,
                index: 0,
                current: ManagedValue::I32(0),
            },
        )?;

        let seq_item = heap.alloc_string("repeated")?;
        let linq_seq = heap.alloc_linq_sequence(
            TypeId::LINQ_SEQUENCE,
            LinqSequenceKind::Repeat {
                element: ManagedValue::Object(seq_item),
                count: 3,
            },
        )?;

        // Root only `span`, `ro_char_span`, `enumerator`, and `linq_seq`:
        // their backing objects (`backed_arr`, `backed_str`, `list`, `seq_item`) MUST survive
        // while `unrooted_arr` MUST be swept!
        let report = heap.collect(&[span, ro_char_span, enumerator, linq_seq])?;
        assert_eq!(report.marked_objects, 8);
        assert_eq!(report.reclaimed_objects, 1);
        assert!(heap.is_live(backed_arr));
        assert!(heap.is_live(backed_str));
        assert!(heap.is_live(list));
        assert!(heap.is_live(seq_item));
        assert!(!heap.is_live(unrooted_arr));
        Ok(())
    }

    #[test]
    fn traces_and_sweeps_phase15c_collections_streams_and_regex_objects() -> Result<()> {
        let mut heap = GcHeap::new(
            GcPolicy::new()
                .with_max_heap_objects(1_024)
                .with_collection_threshold(None),
        );

        let hs = heap.alloc_hash_set(TypeId::HASH_SET, ArrayElementKind::String, 2)?;
        let hs_item = heap.alloc_string("set-item")?;
        heap.hash_set_items_mut(hs)?
            .1
            .push(ManagedValue::Object(hs_item));

        let q = heap.alloc_queue(TypeId::QUEUE, ArrayElementKind::String, 2)?;
        let q_item = heap.alloc_string("queue-item")?;
        heap.queue_items_mut(q)?
            .1
            .push_back(ManagedValue::Object(q_item));

        let st = heap.alloc_stack(TypeId::STACK, ArrayElementKind::String, 2)?;
        let st_item = heap.alloc_string("stack-item")?;
        heap.stack_items_mut(st)?
            .1
            .push(ManagedValue::Object(st_item));

        let cd = heap.alloc_concurrent_dictionary(TypeId::CONCURRENT_DICTIONARY, 2)?;
        let cd_key = heap.alloc_string("cd-key")?;
        let cd_val = heap.alloc_string("cd-val")?;
        heap.concurrent_dictionary_entries_mut(cd)?.0.push((
            ManagedValue::Object(cd_key),
            ManagedValue::Object(cd_val),
            1,
        ));

        let ms = heap.alloc_memory_stream(b"abc".to_vec(), true)?;
        let sw = heap.alloc_stream_writer(
            StreamWriterTarget::MemoryStream {
                stream: ms,
                leave_open: true,
            },
            EncodingKind::Utf8,
        )?;
        let sr = heap.alloc_stream_reader(Some(ms), true, EncodingKind::Utf8, Vec::new())?;

        let m_obj = heap.alloc_regex_match(
            true,
            String::from("abc"),
            0,
            3,
            vec![RegexGroupData {
                success: true,
                value: String::from("abc"),
                index: 0,
                length: 3,
            }],
            3,
            String::from("abc"),
            0,
        )?;
        let mc = heap.alloc_regex_match_collection(vec![m_obj])?;

        let garbage = heap.alloc_string("unreachable-p15c")?;

        // Root only containers/wrappers (`hs`, `q`, `st`, `cd`, `sw`, `sr`, `mc`):
        // all nested strings, `ms`, and `m_obj` MUST survive while `garbage` sweeps!
        let report = heap.collect(&[hs, q, st, cd, sw, sr, mc])?;
        assert_eq!(report.marked_objects, 14);
        assert_eq!(report.reclaimed_objects, 1);
        for live in [hs_item, q_item, st_item, cd_key, cd_val, ms, m_obj] {
            assert!(heap.is_live(live));
        }
        assert!(!heap.is_live(garbage));
        Ok(())
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn traces_and_sweeps_phase16a_cancellation_tcs_semaphore_and_channel_objects() -> Result<()> {
        let mut heap = GcHeap::new(
            GcPolicy::new()
                .with_max_heap_objects(1_024)
                .with_collection_threshold(None),
        );

        // 1. CancellationTokenSource -> callback delegate, linked child, cancel waiter task, token, registration
        let parent_cts = heap.alloc_cancellation_token_source(false)?;
        let child_cts = heap.alloc_cancellation_token_source(false)?;
        let cb_target = heap.alloc_string("cb-target")?;
        let cb_del =
            heap.alloc_delegate(TypeId::ACTION, Some(cb_target), MethodHandle::from_raw(1))?;
        let cancel_waiter =
            heap.alloc_task(TypeId::TASK, TaskState::Pending, ManagedValue::Null, None)?;
        if let HeapObject::CancellationTokenSource {
            callbacks,
            linked_children,
            cancel_waiter_tasks,
            ..
        } = heap.get_mut(parent_cts)?
        {
            callbacks.push((1, cb_del));
            linked_children.push(child_cts);
            cancel_waiter_tasks.push(cancel_waiter);
        }
        let ct = heap.alloc_cancellation_token(Some(parent_cts), false)?;
        let reg = heap.alloc_cancellation_token_registration(Some(parent_cts), 1)?;

        // 2. TaskCompletionSource -> task -> result string
        let tcs_res = heap.alloc_string("tcs-result")?;
        let tcs_task = heap.alloc_task(
            TypeId::TASK_OF_T,
            TaskState::Completed,
            ManagedValue::Object(tcs_res),
            None,
        )?;
        let tcs =
            heap.alloc_task_completion_source(TypeId::TASK_COMPLETION_SOURCE_OF_T, tcs_task)?;

        // 3. SemaphoreSlim -> async waiter task
        let sem = heap.alloc_semaphore_slim(0, 2)?;
        let sem_waiter =
            heap.alloc_task(TypeId::TASK, TaskState::Pending, ManagedValue::Null, None)?;
        if let HeapObject::SemaphoreSlim { async_waiters, .. } = heap.get_mut(sem)? {
            async_waiters.push_back(sem_waiter);
        }

        // 4. Channel<string> -> buffered item, pending writer item + task, pending reader task,
        //    wait-to-read task, completion task, reader & writer wrappers
        let comp_task =
            heap.alloc_task(TypeId::TASK, TaskState::Pending, ManagedValue::Null, None)?;
        let chan = heap.alloc_channel(
            TypeId::CHANNEL_OF_T,
            ArrayElementKind::String,
            Some(2),
            comp_task,
        )?;
        let buf_str = heap.alloc_string("buffered-msg")?;
        let pending_write_str = heap.alloc_string("blocked-write-msg")?;
        let write_task =
            heap.alloc_task(TypeId::TASK, TaskState::Pending, ManagedValue::Null, None)?;
        let read_task = heap.alloc_task(
            TypeId::TASK_OF_T,
            TaskState::Pending,
            ManagedValue::Null,
            None,
        )?;
        let wtr_task = heap.alloc_task(
            TypeId::TASK_OF_T,
            TaskState::Pending,
            ManagedValue::Bool(false),
            None,
        )?;
        if let HeapObject::Channel {
            buffer,
            pending_writers,
            pending_readers,
            pending_wait_to_read,
            ..
        } = heap.get_mut(chan)?
        {
            buffer.push_back(ManagedValue::Object(buf_str));
            pending_writers.push_back((ManagedValue::Object(pending_write_str), write_task));
            pending_readers.push_back(read_task);
            pending_wait_to_read.push_back(wtr_task);
        }
        let reader = heap.alloc_channel_reader(TypeId::CHANNEL_READER_OF_T, chan)?;
        let writer = heap.alloc_channel_writer(TypeId::CHANNEL_WRITER_OF_T, chan)?;

        let garbage = heap.alloc_string("unreachable-p16a")?;

        // Root ONLY outer handles (`ct`, `reg`, `tcs`, `sem`, `reader`, `writer`):
        // every nested CTS, callback, waiter task, buffered string, and pending writer MUST survive!
        let report = heap.collect(&[ct, reg, tcs, sem, reader, writer])?;
        assert_eq!(report.reclaimed_objects, 1);
        for live in [
            parent_cts,
            child_cts,
            cb_target,
            cb_del,
            cancel_waiter,
            tcs_res,
            tcs_task,
            sem_waiter,
            comp_task,
            chan,
            buf_str,
            pending_write_str,
            write_task,
            read_task,
            wtr_task,
        ] {
            assert!(heap.is_live(live), "expected {live} to survive GC");
        }
        assert!(!heap.is_live(garbage));
        Ok(())
    }

    #[test]
    fn packed_primitive_array_views_enforce_kind_liveness_and_gc_stability() -> Result<()> {
        let mut heap = GcHeap::new(GcPolicy::new().with_collection_threshold(None));
        let i32_arr = heap.alloc_array(ArrayElementKind::I32, 4)?;
        let f32_arr = heap.alloc_array(ArrayElementKind::F32, 3)?;
        let f64_arr = heap.alloc_array(ArrayElementKind::F64, 2)?;
        let empty_f64 = heap.alloc_array(ArrayElementKind::F64, 0)?;
        let str_arr = heap.alloc_array(ArrayElementKind::String, 2)?;
        let garbage_f64 = heap.alloc_array(ArrayElementKind::F64, 8)?;

        heap.set_array_element(i32_arr, 2, ManagedValue::I32(-77))?;
        heap.set_array_element(f32_arr, 1, ManagedValue::from_f32(3.5))?;
        heap.set_array_element(f64_arr, 0, ManagedValue::from_f64(-12.25))?;

        let (int_ptr, int_len) = heap
            .array_primitive_raw_view(i32_arr, ArrayElementKind::I32)
            .ok_or_else(|| ForgeError::runtime(599, "expected packed i32[] view"))?;
        let (single_ptr, single_len) = heap
            .array_primitive_raw_view(f32_arr, ArrayElementKind::F32)
            .ok_or_else(|| ForgeError::runtime(599, "expected packed f32[] view"))?;
        let (double_ptr, double_len) = heap
            .array_primitive_raw_view(f64_arr, ArrayElementKind::F64)
            .ok_or_else(|| ForgeError::runtime(599, "expected packed f64[] view"))?;
        let (empty_ptr, empty_len) = heap
            .array_primitive_raw_view(empty_f64, ArrayElementKind::F64)
            .ok_or_else(|| ForgeError::runtime(599, "expected packed empty f64[] view"))?;

        assert_ne!(int_ptr, 0);
        assert_eq!(int_len, 4);
        assert_ne!(single_ptr, 0);
        assert_eq!(single_len, 3);
        assert_ne!(double_ptr, 0);
        assert_eq!(double_len, 2);
        // Empty packed Vec still exposes a non-zero dangling pointer so null vs empty is distinct!
        assert_ne!(empty_ptr, 0);
        assert_eq!(empty_len, 0);

        // Wrong element kind or reference array returns None.
        assert!(
            heap.array_primitive_raw_view(i32_arr, ArrayElementKind::F64)
                .is_none()
        );
        assert!(
            heap.array_primitive_raw_view(f64_arr, ArrayElementKind::F32)
                .is_none()
        );
        assert!(
            heap.array_primitive_raw_view(str_arr, ArrayElementKind::I32)
                .is_none()
        );

        // Non-moving GC keeps rooted packed arrays at the exact same backing address while
        // reclaiming unrooted arrays and rejecting stale handles!
        let report = heap.collect(&[i32_arr, f32_arr, f64_arr, empty_f64])?;
        assert_eq!(report.reclaimed_objects, 2);
        assert_eq!(
            heap.array_primitive_raw_view(i32_arr, ArrayElementKind::I32),
            Some((int_ptr, 4))
        );
        assert_eq!(
            heap.array_primitive_raw_view(f32_arr, ArrayElementKind::F32),
            Some((single_ptr, 3))
        );
        assert_eq!(
            heap.array_primitive_raw_view(f64_arr, ArrayElementKind::F64),
            Some((double_ptr, 2))
        );
        assert!(
            heap.array_primitive_raw_view(garbage_f64, ArrayElementKind::F64)
                .is_none()
        );
        assert_eq!(
            heap.get_array_element(i32_arr, 2)?,
            (ArrayElementKind::I32, ManagedValue::I32(-77))
        );
        assert_eq!(
            heap.get_array_element(f32_arr, 1)?,
            (ArrayElementKind::F32, ManagedValue::from_f32(3.5))
        );
        assert_eq!(
            heap.get_array_element(f64_arr, 0)?,
            (ArrayElementKind::F64, ManagedValue::from_f64(-12.25))
        );
        Ok(())
    }

    #[test]
    fn traces_xml_dom_json_options_writer_and_priority_queue_precisely() -> Result<()> {
        let mut heap = GcHeap::new(GcPolicy::default());

        // XML DOM graph rooted only at XDocument
        let root_name = heap.alloc_xml_name("root", "")?;
        let attr_name = heap.alloc_xml_name("id", "")?;
        let attr = heap.alloc_xml_attribute(attr_name, "1")?;
        let child_name = heap.alloc_xml_name("child", "")?;
        let child = heap.alloc_xml_element(
            child_name,
            Vec::new(),
            vec![crate::types::XmlChild::Text(String::from("ok"))],
        )?;
        let root = heap.alloc_xml_element(
            root_name,
            vec![attr],
            vec![crate::types::XmlChild::Element(child)],
        )?;
        let doc = heap.alloc_xml_document(
            None,
            Some(root),
            vec![crate::types::XmlChild::Element(root)],
        )?;

        // JsonSerializerOptions -> JsonNamingPolicy
        let policy =
            heap.alloc_json_naming_policy(crate::types::JsonNamingPolicyKind::CamelCase)?;
        let opts = heap.alloc_json_serializer_options()?;
        if let HeapObject::JsonSerializerOptions {
            property_naming_policy,
            ..
        } = heap.get_mut(opts)?
        {
            *property_naming_policy = Some(policy);
        }

        // Utf8JsonWriter -> MemoryStream
        let stream = heap.alloc_memory_stream(Vec::new(), true)?;
        let writer = heap.alloc_utf8_json_writer(stream, true)?;

        // PriorityQueue -> string element + string priority
        let pq = heap.alloc_priority_queue(TypeId::PRIORITY_QUEUE, 4)?;
        let pq_elem = heap.alloc_string("task")?;
        let pq_prio = heap.alloc_string("p1")?;
        heap.priority_queue_nodes_mut(pq)?
            .push((ManagedValue::Object(pq_elem), ManagedValue::Object(pq_prio)));

        // Unreachable garbage objects
        let dead_xml = heap.alloc_xml_name("dead", "")?;
        let dead_str = heap.alloc_string("garbage")?;

        let report = heap.collect(&[doc, opts, writer, pq])?;
        assert_eq!(report.reclaimed_objects, 2);
        assert!(heap.get(dead_xml).is_err());
        assert!(heap.get(dead_str).is_err());
        assert!(heap.get(root_name).is_ok());
        assert!(heap.get(attr_name).is_ok());
        assert!(heap.get(attr).is_ok());
        assert!(heap.get(child_name).is_ok());
        assert!(heap.get(child).is_ok());
        assert!(heap.get(root).is_ok());
        assert!(heap.get(policy).is_ok());
        assert!(heap.get(stream).is_ok());
        assert_eq!(heap.get_string(pq_elem)?, "task");
        assert_eq!(heap.get_string(pq_prio)?, "p1");
        Ok(())
    }

    #[test]
    #[allow(clippy::too_many_lines, clippy::similar_names)]
    fn phase23a_memory_array_pool_and_immutable_collections_traced_by_gc() -> Result<()> {
        let mut heap = GcHeap::new(GcPolicy::default());

        // 1. Memory<T> -> backing array with string elements; ReadOnlyMemory<char> -> string
        let mem_item = heap.alloc_string("mem-live")?;
        let mem_arr = heap.alloc_array_with_elements(
            ArrayElementKind::String,
            vec![ManagedValue::Object(mem_item)],
        )?;
        let mem = heap.alloc_memory(
            TypeId::MEMORY_OF_T,
            false,
            ArrayElementKind::String,
            SpanBacking::Array(mem_arr),
            0,
            1,
        )?;
        let mem_str = heap.alloc_string("hello-memory")?;
        let ro_char_mem = heap.alloc_memory(
            TypeId::READONLY_MEMORY_OF_T,
            true,
            ArrayElementKind::I32,
            SpanBacking::String(mem_str),
            0,
            5,
        )?;

        // 2. ArrayPool<string> -> pooled bucket array -> contained string
        let pool = heap.alloc_array_pool(TypeId::ARRAY_POOL_OF_T, ArrayElementKind::String)?;
        let pooled_str = heap.alloc_string("pooled-elem")?;
        let pooled_arr = heap.alloc_array_with_elements(
            ArrayElementKind::String,
            vec![ManagedValue::Object(pooled_str)],
        )?;
        heap.array_pool_mut(pool)?.1.push(vec![pooled_arr]);

        // 3. ImmutableArray<string> + ImmutableArray<string>.Builder
        let ia_str = heap.alloc_string("ia-item")?;
        let ia_backing = heap.alloc_array_with_elements(
            ArrayElementKind::String,
            vec![ManagedValue::Object(ia_str)],
        )?;
        let imm_arr = heap.alloc_immutable_array(
            TypeId::IMMUTABLE_ARRAY_OF_T,
            ArrayElementKind::String,
            Some(ia_backing),
        )?;
        let iab_str = heap.alloc_string("iab-item")?;
        let imm_arr_builder = heap.alloc_immutable_array_builder(
            TypeId::IMMUTABLE_ARRAY_BUILDER,
            ArrayElementKind::String,
            4,
        )?;
        if let HeapObject::ImmutableArrayBuilder { items, .. } = heap.get_mut(imm_arr_builder)? {
            items.push(ManagedValue::Object(iab_str));
        }

        // 4. ImmutableList<string> + ImmutableList<string>.Builder
        let il_str = heap.alloc_string("il-item")?;
        let imm_list = heap.alloc_immutable_list(
            TypeId::IMMUTABLE_LIST_OF_T,
            ArrayElementKind::String,
            vec![ManagedValue::Object(il_str)],
        )?;
        let ilb_str = heap.alloc_string("ilb-item")?;
        let imm_list_builder = heap.alloc_immutable_list_builder(
            TypeId::IMMUTABLE_LIST_BUILDER,
            ArrayElementKind::String,
            vec![ManagedValue::Object(ilb_str)],
        )?;

        // 5. ImmutableDictionary<string, string> + Builder (comparer + keys + values)
        let cmp =
            heap.alloc_string_comparer(crate::types::StringComparerKind::OrdinalIgnoreCase)?;
        let id_k = heap.alloc_string("KeyA")?;
        let id_v = heap.alloc_string("ValA")?;
        let imm_dict = heap.alloc_immutable_dictionary(
            TypeId::IMMUTABLE_DICTIONARY_OF_KV,
            Some(cmp),
            vec![(ManagedValue::Object(id_k), ManagedValue::Object(id_v))],
        )?;
        let idb_k = heap.alloc_string("KeyB")?;
        let idb_v = heap.alloc_string("ValB")?;
        let imm_dict_builder = heap.alloc_immutable_dictionary_builder(
            TypeId::IMMUTABLE_DICTIONARY_BUILDER,
            Some(cmp),
            vec![(ManagedValue::Object(idb_k), ManagedValue::Object(idb_v))],
        )?;

        // 6. Unreachable objects (including Index, Range, unreachable Memory, and dead string)
        let dead_idx = heap.alloc_index(3, true)?;
        let dead_rng = heap.alloc_range(1, false, 2, true)?;
        let dead_str = heap.alloc_string("dead-garbage")?;

        let report = heap.collect(&[
            mem,
            ro_char_mem,
            pool,
            imm_arr,
            imm_arr_builder,
            imm_list,
            imm_list_builder,
            imm_dict,
            imm_dict_builder,
        ])?;
        assert_eq!(report.reclaimed_objects, 3);
        assert!(heap.get(dead_idx).is_err());
        assert!(heap.get(dead_rng).is_err());
        assert!(heap.get(dead_str).is_err());

        // All transitively referenced objects survive!
        assert_eq!(heap.get_string(mem_item)?, "mem-live");
        assert_eq!(heap.get_string(mem_str)?, "hello-memory");
        assert_eq!(heap.get_string(pooled_str)?, "pooled-elem");
        assert_eq!(heap.get_string(ia_str)?, "ia-item");
        assert_eq!(heap.get_string(iab_str)?, "iab-item");
        assert_eq!(heap.get_string(il_str)?, "il-item");
        assert_eq!(heap.get_string(ilb_str)?, "ilb-item");
        assert!(heap.get(cmp).is_ok());
        assert_eq!(heap.get_string(id_k)?, "KeyA");
        assert_eq!(heap.get_string(id_v)?, "ValA");
        assert_eq!(heap.get_string(idb_k)?, "KeyB");
        assert_eq!(heap.get_string(idb_v)?, "ValB");

        // Dropping all roots reclaims the entire graph cleanly.
        let final_report = heap.collect(&[])?;
        assert_eq!(final_report.live_after, 0);
        Ok(())
    }

    #[test]
    fn packed_i64_array_storage_and_parallel_options_gc_tracing() -> Result<()> {
        let mut heap = GcHeap::new(GcPolicy::new().with_collection_threshold(None));

        // 1. Packed ArrayStorage::I64 allocation, mutation, slice views, and raw view stability
        let arr = heap.alloc_array(ArrayElementKind::I64, 4)?;
        let expected_vals = [
            i64::MIN,
            -0x0123_4567_89AB_CDEF_i64,
            0x0123_4567_89AB_CDEF_i64,
            i64::MAX,
        ];
        for (i, &v) in expected_vals.iter().enumerate() {
            heap.set_array_element(arr, i, ManagedValue::I64(v))?;
        }
        let packed_match = matches!(
            heap.get(arr)?,
            HeapObject::Array {
                element_kind: ArrayElementKind::I64,
                elements: ArrayStorage::I64(buf),
            } if buf.as_slice() == expected_vals
        );
        assert!(packed_match, "expected packed ArrayStorage::I64");
        let (addr_before, len_before) = heap
            .array_primitive_raw_view(arr, ArrayElementKind::I64)
            .ok_or_else(|| {
            ForgeError::runtime(590, "expected raw view for ArrayElementKind::I64")
        })?;
        assert_ne!(addr_before, 0);
        assert_eq!(len_before, 4);
        assert!(
            heap.array_primitive_raw_view(arr, ArrayElementKind::F64)
                .is_none(),
            "I64 array must not resolve as F64 view"
        );

        // 2. ParallelOptions traces its CancellationToken -> CancellationTokenSource graph
        let cts = heap.alloc_cancellation_token_source(false)?;
        let ct = heap.alloc_cancellation_token(Some(cts), false)?;
        let opts = heap.alloc_parallel_options(4, Some(ct))?;
        let dead_date = heap.alloc_dateonly(738_944)?;
        let dead_time = heap.alloc_timeonly(36_000_000_000)?;
        let dead_dto = heap.alloc_datetime_offset(0, 180)?;
        let dead_res = heap.alloc_parallel_loop_result(true, None)?;

        let report = heap.collect(&[arr, opts])?;
        assert_eq!(report.reclaimed_objects, 4);
        assert!(heap.get(dead_date).is_err());
        assert!(heap.get(dead_time).is_err());
        assert!(heap.get(dead_dto).is_err());
        assert!(heap.get(dead_res).is_err());
        assert!(heap.is_live(ct));
        assert!(heap.is_live(cts));

        // Non-moving GC keeps packed I64 buffer address stable across collection.
        assert_eq!(
            heap.array_primitive_raw_view(arr, ArrayElementKind::I64),
            Some((addr_before, 4))
        );
        Ok(())
    }

    #[test]
    #[allow(clippy::too_many_lines, clippy::similar_names)]
    fn phase25a_zip_sorted_collections_linkedlist_and_lazy_traced_by_gc() -> Result<()> {
        let mut heap = GcHeap::new(GcPolicy::new().with_collection_threshold(None));

        // 1. ZipArchive -> backing stream + ZipArchiveEntry + ZipEntryStream
        let zip_ms = heap.alloc_memory_stream(Vec::new(), true)?;
        let zip_arch = heap.alloc_zip_archive(zip_ms, ZipArchiveModeKind::Update, true)?;
        let zip_entry = heap.alloc_zip_archive_entry(
            zip_arch,
            String::from("docs/hello.txt"),
            8,
            0x1234_5678,
            5,
            5,
            b"hello".to_vec(),
        )?;
        if let HeapObject::ZipArchive { entries, .. } = heap.get_mut(zip_arch)? {
            entries.push(zip_entry);
        }
        let zip_entry_stream = heap.alloc_zip_entry_stream(
            zip_entry,
            zip_arch,
            true,
            true,
            true,
            b"hello".to_vec(),
            false,
        )?;

        // 2. SortedDictionary -> comparer + keys + values
        let sd_cmp =
            heap.alloc_string_comparer(crate::types::StringComparerKind::OrdinalIgnoreCase)?;
        let sd = heap.alloc_sorted_dictionary(TypeId::SORTED_DICTIONARY, Some(sd_cmp))?;
        let sd_k = heap.alloc_string("Alpha")?;
        let sd_v = heap.alloc_string("ValueA")?;
        heap.sorted_dictionary_entries_mut(sd)?
            .push((ManagedValue::Object(sd_k), ManagedValue::Object(sd_v)));

        // 3. SortedSet -> comparer + items
        let ss_cmp = heap.alloc_comparer(TypeId::COMPARER_OF_T, None)?;
        let ss =
            heap.alloc_sorted_set(TypeId::SORTED_SET, ArrayElementKind::String, Some(ss_cmp))?;
        let ss_item = heap.alloc_string("sorted-item")?;
        heap.sorted_set_items_mut(ss)?
            .1
            .push(ManagedValue::Object(ss_item));

        // 4. LinkedList <-> doubly-linked LinkedListNode cycle + node values
        let ll = heap.alloc_linked_list(
            TypeId::LINKED_LIST,
            TypeId::LINKED_LIST_NODE,
            ArrayElementKind::String,
        )?;
        let ll_v1 = heap.alloc_string("node-1")?;
        let ll_v2 = heap.alloc_string("node-2")?;
        let n1 = heap.alloc_linked_list_node(
            TypeId::LINKED_LIST_NODE,
            Some(ll),
            None,
            None,
            ManagedValue::Object(ll_v1),
        )?;
        let n2 = heap.alloc_linked_list_node(
            TypeId::LINKED_LIST_NODE,
            Some(ll),
            Some(n1),
            None,
            ManagedValue::Object(ll_v2),
        )?;
        if let HeapObject::LinkedListNode { next, .. } = heap.get_mut(n1)? {
            *next = Some(n2);
        }
        if let HeapObject::LinkedList {
            head, tail, count, ..
        } = heap.get_mut(ll)?
        {
            *head = Some(n1);
            *tail = Some(n2);
            *count = 2;
        }

        // Unreachable cyclic LinkedList that must be swept cleanly.
        let dead_ll = heap.alloc_linked_list(
            TypeId::LINKED_LIST,
            TypeId::LINKED_LIST_NODE,
            ArrayElementKind::String,
        )?;
        let dead_v = heap.alloc_string("dead-node")?;
        let dead_n = heap.alloc_linked_list_node(
            TypeId::LINKED_LIST_NODE,
            Some(dead_ll),
            None,
            None,
            ManagedValue::Object(dead_v),
        )?;
        if let HeapObject::LinkedList {
            head, tail, count, ..
        } = heap.get_mut(dead_ll)?
        {
            *head = Some(dead_n);
            *tail = Some(dead_n);
            *count = 1;
        }

        // 5. Lazy<T>: uninitialized with factory delegate, created with value, faulted with exception
        let lazy_target = heap.alloc_string("closure-env")?;
        let lazy_factory =
            heap.alloc_delegate(TypeId::FUNC_1, Some(lazy_target), MethodHandle::from_raw(7))?;
        let lazy_uninit = heap.alloc_lazy(
            TypeId::LAZY_OF_T,
            LazyState::Uninitialized,
            2,
            Some(lazy_factory),
            ManagedValue::Null,
        )?;

        let lazy_val = heap.alloc_string("lazy-created-value")?;
        let lazy_created = heap.alloc_lazy(
            TypeId::LAZY_OF_T,
            LazyState::Created,
            2,
            None,
            ManagedValue::Object(lazy_val),
        )?;

        let lazy_ex_msg = heap.alloc_string("lazy-fault-msg")?;
        let lazy_ex = heap.alloc_instance(
            TypeId::INVALID_OPERATION_EXCEPTION,
            vec![ManagedValue::Object(lazy_ex_msg)],
        )?;
        let lazy_faulted = heap.alloc_lazy(
            TypeId::LAZY_OF_T,
            LazyState::Faulted,
            2,
            None,
            ManagedValue::Null,
        )?;
        if let HeapObject::Lazy {
            cached_exception, ..
        } = heap.get_mut(lazy_faulted)?
        {
            *cached_exception = Some(lazy_ex);
        }

        // Root ONLY top-level handles; all nested objects must survive while dead_ll cycle sweeps!
        let report = heap.collect(&[
            zip_entry_stream,
            sd,
            ss,
            ll,
            lazy_uninit,
            lazy_created,
            lazy_faulted,
        ])?;
        assert_eq!(report.reclaimed_objects, 3);
        assert!(!heap.is_live(dead_ll));
        assert!(!heap.is_live(dead_n));
        assert!(!heap.is_live(dead_v));

        for live in [
            zip_ms,
            zip_arch,
            zip_entry,
            zip_entry_stream,
            sd_cmp,
            sd_k,
            sd_v,
            ss_cmp,
            ss_item,
            n1,
            n2,
            ll_v1,
            ll_v2,
            lazy_target,
            lazy_factory,
            lazy_val,
            lazy_ex,
            lazy_ex_msg,
        ] {
            assert!(heap.is_live(live), "expected {live} to survive GC");
        }

        // Reclaiming all roots sweeps the entire cyclic graph down to 0 live objects.
        let final_report = heap.collect(&[])?;
        assert_eq!(final_report.live_after, 0);
        Ok(())
    }

    #[test]
    fn phase27a_ordered_frozen_searchvalues_and_modern_linq_gc_tracing() -> Result<()> {
        let mut heap = GcHeap::new(GcPolicy::default());

        // 1. OrderedDictionary<string, string> with comparer + entries
        let od_cmp =
            heap.alloc_string_comparer(crate::types::StringComparerKind::OrdinalIgnoreCase)?;
        let od_k = heap.alloc_string("alpha")?;
        let od_v = heap.alloc_string("one")?;
        let od = heap.alloc_ordered_dictionary(TypeId::ORDERED_DICTIONARY, 4, Some(od_cmp))?;
        heap.ordered_dictionary_entries_mut(od)?
            .push((ManagedValue::Object(od_k), ManagedValue::Object(od_v)));

        // 2. FrozenDictionary<string, string> with comparer + entries
        let fd_cmp = heap.alloc_string_comparer(crate::types::StringComparerKind::Ordinal)?;
        let fd_k = heap.alloc_string("beta")?;
        let fd_v = heap.alloc_string("two")?;
        let fd = heap.alloc_frozen_dictionary(
            TypeId::FROZEN_DICTIONARY,
            Some(fd_cmp),
            vec![(ManagedValue::Object(fd_k), ManagedValue::Object(fd_v))],
        )?;

        // 3. FrozenSet<string> with comparer + items
        let set_cmp =
            heap.alloc_string_comparer(crate::types::StringComparerKind::OrdinalIgnoreCase)?;
        let set_item = heap.alloc_string("gamma")?;
        let frozen_set = heap.alloc_frozen_set(
            TypeId::FROZEN_SET,
            ArrayElementKind::String,
            Some(set_cmp),
            vec![ManagedValue::Object(set_item)],
        )?;

        // 4. SearchValues<char> and SearchValues<byte>
        let sv_chars = heap.alloc_search_values(
            TypeId::SEARCH_VALUES_OF_T,
            SearchValuesKind::from_utf16(&['a' as u16, 'e' as u16, 0x011F]),
        )?;
        let sv_bytes = heap.alloc_search_values(
            TypeId::SEARCH_VALUES_OF_T,
            SearchValuesKind::from_bytes(&[0x0A, 0x0D, 0xFF]),
        )?;

        // 5. Modern LINQ sequences (AggregateBy with seed + selector + comparer)
        let linq_src = heap.alloc_list(TypeId::LIST, ArrayElementKind::String, 0)?;
        let linq_ks =
            heap.alloc_delegate(TypeId::DELEGATE, None, MethodHandle::from_raw(0x0600_0001))?;
        let linq_fn =
            heap.alloc_delegate(TypeId::DELEGATE, None, MethodHandle::from_raw(0x0600_0002))?;
        let linq_seed = heap.alloc_string("seed-init")?;
        let linq_cmp =
            heap.alloc_string_comparer(crate::types::StringComparerKind::OrdinalIgnoreCase)?;
        let linq_agg = heap.alloc_linq_sequence(
            TypeId::LINQ_SEQUENCE,
            LinqSequenceKind::AggregateBy {
                source: linq_src,
                key_selector: linq_ks,
                seed_value: ManagedValue::Object(linq_seed),
                seed_selector: None,
                func: linq_fn,
                comparer: Some(linq_cmp),
                kvp_type_id: TypeId::KEY_VALUE_PAIR,
            },
        )?;

        // Unreachable garbage objects that must be swept
        let dead_sv = heap.alloc_search_values(
            TypeId::SEARCH_VALUES_OF_T,
            SearchValuesKind::from_bytes(&[1, 2, 3]),
        )?;
        let dead_str = heap.alloc_string("garbage")?;

        let report = heap.collect(&[od, fd, frozen_set, sv_chars, sv_bytes, linq_agg])?;
        assert_eq!(report.reclaimed_objects, 2);
        assert!(!heap.is_live(dead_sv));
        assert!(!heap.is_live(dead_str));

        for live in [
            od, od_cmp, od_k, od_v, fd, fd_cmp, fd_k, fd_v, frozen_set, set_cmp, set_item,
            sv_chars, sv_bytes, linq_agg, linq_src, linq_ks, linq_fn, linq_seed, linq_cmp,
        ] {
            assert!(heap.is_live(live), "expected {live} to survive GC");
        }

        assert!(
            heap.search_values_info(sv_chars)?
                .1
                .contains_char('a' as u16)
        );
        assert!(heap.search_values_info(sv_chars)?.1.contains_char(0x011F));
        assert!(
            !heap
                .search_values_info(sv_chars)?
                .1
                .contains_char('z' as u16)
        );
        assert!(heap.search_values_info(sv_bytes)?.1.contains_byte(0xFF));
        assert!(!heap.search_values_info(sv_bytes)?.1.contains_byte(0x00));

        let final_report = heap.collect(&[])?;
        assert_eq!(final_report.live_after, 0);
        Ok(())
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn traces_and_sweeps_phase27c_timer_activity_ws_and_concurrent_objects() -> Result<()> {
        let mut heap = GcHeap::new(GcPolicy::default());

        // 1. PeriodicTimer with pending Task<bool> waiter
        let waiter_task = heap.alloc_task(
            TypeId::TASK_OF_T,
            TaskState::Pending,
            ManagedValue::Bool(false),
            None,
        )?;
        let timer = heap.alloc_periodic_timer(100_000, Instant::now())?;
        if let HeapObject::PeriodicTimer { active_waiter, .. } = heap.get_mut(timer)? {
            *active_waiter = Some(waiter_task);
        }

        // 2. ActivitySource, ActivityListener (with delegates), Activity (with parent, tags, events),
        //    and ActivityCreationOptions
        let src = heap.alloc_activity_source("Forge.Test", Some(String::from("1.0.0")))?;
        let d_should =
            heap.alloc_delegate(TypeId::DELEGATE, None, MethodHandle::from_raw(0x0600_0010))?;
        let d_sample =
            heap.alloc_delegate(TypeId::DELEGATE, None, MethodHandle::from_raw(0x0600_0011))?;
        let d_started =
            heap.alloc_delegate(TypeId::DELEGATE, None, MethodHandle::from_raw(0x0600_0012))?;
        let d_stopped =
            heap.alloc_delegate(TypeId::DELEGATE, None, MethodHandle::from_raw(0x0600_0013))?;
        let listener = heap.alloc_activity_listener()?;
        if let HeapObject::ActivityListener {
            should_listen_to,
            sample,
            activity_started,
            activity_stopped,
            ..
        } = heap.get_mut(listener)?
        {
            *should_listen_to = Some(d_should);
            *sample = Some(d_sample);
            *activity_started = Some(d_started);
            *activity_stopped = Some(d_stopped);
        }
        let parent_act = heap.alloc_activity(
            "parent",
            Some(src),
            None,
            None,
            String::from("0123456789abcdef0123456789abcdef"),
            String::from("1111111111111111"),
            String::from("0000000000000000"),
            1,
            1,
            true,
            0,
            None,
            true,
            vec![listener],
        )?;
        let tag_val = heap.alloc_string("tag-value")?;
        let ev_tag_val = heap.alloc_string("ev-tag")?;
        let ev = heap.alloc_activity_event(
            "db.query",
            0,
            vec![(String::from("k"), ManagedValue::Object(ev_tag_val))],
        )?;
        let child_act = heap.alloc_activity(
            "child",
            Some(src),
            Some(parent_act),
            Some(parent_act),
            String::from("0123456789abcdef0123456789abcdef"),
            String::from("2222222222222222"),
            String::from("1111111111111111"),
            1,
            2,
            true,
            0,
            None,
            true,
            vec![listener],
        )?;
        if let HeapObject::Activity { tags, events, .. } = heap.get_mut(child_act)? {
            tags.push((String::from("user"), ManagedValue::Object(tag_val)));
            events.push(ev);
        }
        let opts = heap.alloc_activity_creation_options(
            TypeId::ACTIVITY_CREATION_OPTIONS,
            src,
            String::from("child"),
            2,
            String::from("0123456789abcdef0123456789abcdef"),
            String::from("1111111111111111"),
            1,
            String::from("0123456789abcdef0123456789abcdef"),
        )?;

        // 3. ClientWebSocket & WebSocketReceiveResult
        let ws = heap.alloc_client_web_socket()?;
        let ws_res = heap.alloc_web_socket_receive_result(
            5,
            true,
            0,
            Some(1000),
            Some(String::from("bye")),
        )?;

        // 4. ConcurrentQueue, ConcurrentBag, BlockingCollection & Consuming Enumerator
        let cq_item = heap.alloc_string("q-item")?;
        let cq = heap.alloc_concurrent_queue(
            TypeId::CONCURRENT_QUEUE,
            ArrayElementKind::String,
            VecDeque::from([ManagedValue::Object(cq_item)]),
        )?;
        let cb_item = heap.alloc_string("bag-item")?;
        let cb = heap.alloc_concurrent_bag(
            TypeId::CONCURRENT_BAG,
            ArrayElementKind::String,
            vec![ManagedValue::Object(cb_item)],
        )?;
        let bc = heap.alloc_blocking_collection(
            TypeId::BLOCKING_COLLECTION,
            ArrayElementKind::String,
            4,
        )?;
        let bc_item = heap.alloc_string("bc-item")?;
        if let HeapObject::BlockingCollection { items, .. } = heap.get_mut(bc)? {
            items.push_back(ManagedValue::Object(bc_item));
        }
        let cts = heap.alloc_cancellation_token_source(false)?;
        let consuming_enum = heap.alloc_enumerator(
            TypeId::BLOCKING_COLLECTION_CONSUMING_ENUMERATOR,
            EnumeratorKind::BlockingCollectionConsuming {
                bc_ref: bc,
                cts_ref: Some(cts),
                always_canceled: false,
                current: ManagedValue::Object(bc_item),
            },
        )?;

        // Dead unreachable objects must be swept cleanly.
        let dead_ws = heap.alloc_client_web_socket()?;
        let dead_str = heap.alloc_string("dead-27c")?;

        let report = heap.collect(&[timer, child_act, opts, ws, ws_res, cq, cb, consuming_enum])?;
        assert_eq!(report.reclaimed_objects, 2);
        assert!(!heap.is_live(dead_ws));
        assert!(!heap.is_live(dead_str));

        for live in [
            timer,
            waiter_task,
            src,
            listener,
            d_should,
            d_sample,
            d_started,
            d_stopped,
            parent_act,
            child_act,
            tag_val,
            ev,
            ev_tag_val,
            opts,
            ws,
            ws_res,
            cq,
            cq_item,
            cb,
            cb_item,
            bc,
            bc_item,
            cts,
            consuming_enum,
        ] {
            assert!(heap.is_live(live), "expected {live} to survive GC");
        }

        let final_report = heap.collect(&[])?;
        assert_eq!(final_report.live_after, 0);
        Ok(())
    }

    #[test]
    fn phase28b_packed_u8_array_storage_and_composite_format_gc() -> Result<()> {
        let mut heap = GcHeap::new(GcPolicy::new().with_collection_threshold(None));

        // 1. Packed ArrayStorage::U8 allocation, unsigned 0..=255 high-byte fidelity, truncation
        //    on store, and non-moving raw view stability across GC.
        let arr = heap.alloc_array(ArrayElementKind::U8, 5)?;
        let expected_bytes = [0x00u8, 0x7Fu8, 0x80u8, 0xA5u8, 0xFFu8];
        heap.set_array_element(arr, 0, ManagedValue::I32(0x00))?;
        heap.set_array_element(arr, 1, ManagedValue::I32(0x7F))?;
        heap.set_array_element(arr, 2, ManagedValue::I32(0x80))?;
        heap.set_array_element(arr, 3, ManagedValue::I32(0x1234_56A5))?; // low 8 bits -> 0xA5
        heap.set_array_element(arr, 4, ManagedValue::I32(-1))?; // low 8 bits -> 0xFF

        let packed_match = matches!(
            heap.get(arr)?,
            HeapObject::Array {
                element_kind: ArrayElementKind::U8,
                elements: ArrayStorage::U8(buf),
            } if buf.as_slice() == expected_bytes
        );
        assert!(packed_match, "expected packed ArrayStorage::U8");
        for (i, &b) in expected_bytes.iter().enumerate() {
            assert_eq!(
                heap.get_array_element(arr, i)?,
                (ArrayElementKind::U8, ManagedValue::I32(i32::from(b)))
            );
        }

        let (addr_before, len_before) = heap
            .array_primitive_raw_view(arr, ArrayElementKind::U8)
            .ok_or_else(|| ForgeError::runtime(590, "expected raw view for U8 array"))?;
        assert_ne!(addr_before, 0);
        assert_eq!(len_before, 5);
        assert!(
            heap.array_primitive_raw_view(arr, ArrayElementKind::I32)
                .is_none(),
            "U8 array must not resolve as I32 raw view"
        );

        // 2. CompositeFormat allocation, inspection, and GC sweeping.
        let live_cf = heap.alloc_composite_format(String::from("{0}:{1:X2}"), 2)?;
        let dead_cf = heap.alloc_composite_format(String::from("dead-{0}"), 1)?;
        assert_eq!(heap.get_composite_format(live_cf)?, ("{0}:{1:X2}", 2));
        assert_eq!(heap.object_type_id(live_cf)?, TypeId::COMPOSITE_FORMAT);

        let report = heap.collect(&[arr, live_cf])?;
        assert_eq!(report.reclaimed_objects, 1);
        assert!(!heap.is_live(dead_cf));
        assert!(heap.is_live(live_cf));
        assert_eq!(
            heap.array_primitive_raw_view(arr, ArrayElementKind::U8),
            Some((addr_before, 5))
        );

        let final_report = heap.collect(&[])?;
        assert_eq!(final_report.live_after, 0);
        assert_eq!(heap.stats().live_bytes, 0);
        Ok(())
    }

    #[test]
    fn security_audit_f06_heap_byte_budget_tracking_and_sweep_reclamation() -> Result<()> {
        assert_eq!(DEFAULT_MAX_HEAP_BYTES, 64 * 1024 * 1024);

        let policy = GcPolicy::new()
            .with_max_heap_objects(1_000)
            .with_max_heap_bytes(4_096)
            .with_collection_threshold(Some(100));
        let mut heap = GcHeap::new(policy);

        let retained = heap.alloc_array(ArrayElementKind::U8, 1_024)?;
        let bytes_after_first = heap.stats().live_bytes;
        assert!(bytes_after_first >= 1_024 + HeapObject::OBJECT_HEADER_BYTES);

        let garbage = heap.alloc_array(ArrayElementKind::U8, 2_048)?;
        assert!(heap.stats().live_bytes >= 3_072 + 2 * HeapObject::OBJECT_HEADER_BYTES);
        assert!(heap.stats().peak_live_bytes >= heap.stats().live_bytes);

        // Next 2_048-byte allocation exceeds 4_096 byte limit -> rejected cleanly without corrupting heap
        let err = heap.alloc_array(ArrayElementKind::U8, 2_048);
        assert!(err.is_err());
        assert_eq!(heap.len(), 2);
        assert!(heap.is_live(retained));
        assert!(heap.is_live(garbage));

        // Sweep garbage -> live_bytes drops and the 2_048-byte allocation now succeeds!
        let report = heap.collect(&[retained])?;
        assert_eq!(report.reclaimed_objects, 1);
        assert_eq!(heap.stats().live_bytes, bytes_after_first);
        let after_gc = heap.alloc_array(ArrayElementKind::U8, 2_048)?;
        assert!(heap.is_live(after_gc));
        assert!(heap.is_live(retained));
        Ok(())
    }

    #[test]
    fn traces_and_sweeps_phase29b_metrics_and_http_json_objects() -> Result<()> {
        let mut heap = GcHeap::new(GcPolicy::new().with_collection_threshold(None));

        // 1. Meter -> MetricInstrument -> MeterListener + delegates + state (cyclic graph!)
        let meter = heap.alloc_meter("Forge.App", Some(String::from("2.0.0")))?;
        let counter = heap.alloc_metric_instrument(
            TypeId::COUNTER_OF_T,
            crate::MetricInstrumentKind::Counter,
            crate::MetricValueKind::Int64,
            meter,
            "requests.total",
            Some(String::from("req")),
            Some(String::from("Total requests")),
        )?;
        let listener = heap.alloc_meter_listener()?;
        let pub_del =
            heap.alloc_delegate(TypeId::DELEGATE, None, MethodHandle::from_raw(0x0600_0020))?;
        let done_del =
            heap.alloc_delegate(TypeId::DELEGATE, None, MethodHandle::from_raw(0x0600_0021))?;
        let cb_del =
            heap.alloc_delegate(TypeId::DELEGATE, None, MethodHandle::from_raw(0x0600_0022))?;
        let state_obj = heap.alloc_string("listener-state")?;

        if let HeapObject::Meter { instruments, .. } = heap.get_mut(meter)? {
            instruments.push(counter);
        }
        if let HeapObject::MetricInstrument { subscriptions, .. } = heap.get_mut(counter)? {
            subscriptions.push((listener, Some(state_obj)));
        }
        if let HeapObject::MeterListener {
            instrument_published,
            measurements_completed,
            callbacks,
            enabled_instruments,
            started,
            ..
        } = heap.get_mut(listener)?
        {
            *instrument_published = Some(pub_del);
            *measurements_completed = Some(done_del);
            callbacks.push((crate::MetricValueKind::Int64, cb_del));
            enabled_instruments.push((counter, Some(state_obj)));
            *started = true;
        }

        // 2. HttpContent (JsonContent) + MediaTypeHeaderValue + HttpContentHeaders
        let mt =
            heap.alloc_media_type_header_value("application/json", Some(String::from("utf-8")))?;
        let json_content =
            heap.alloc_http_content(TypeId::JSON_CONTENT, r#"{"ok":true}"#, Some(mt))?;
        let headers = heap.alloc_http_content_headers(json_content)?;

        // Dead unreachable objects that must be swept
        let dead_meter = heap.alloc_meter("Dead.Meter", None)?;
        let dead_mt = heap.alloc_media_type_header_value("text/plain", None)?;

        // Root ONLY `meter` and `headers`: transitive tracing must retain all live graphs!
        let report = heap.collect(&[meter, headers])?;
        assert_eq!(report.reclaimed_objects, 2);
        assert!(!heap.is_live(dead_meter));
        assert!(!heap.is_live(dead_mt));
        for live in [
            meter,
            counter,
            listener,
            pub_del,
            done_del,
            cb_del,
            state_obj,
            mt,
            json_content,
            headers,
        ] {
            assert!(heap.is_live(live), "expected {live} to survive GC");
        }

        // Sweeping with empty root set reclaims the entire cyclic Meter <-> Instrument <-> Listener graph!
        let final_report = heap.collect(&[])?;
        assert_eq!(final_report.live_after, 0);
        Ok(())
    }
}
