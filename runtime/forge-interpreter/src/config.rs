//! Execution guardrails and configuration for the `ForgeCLR` reference interpreter.

use forge_gc::{
    DEFAULT_COLLECTION_THRESHOLD, DEFAULT_MAX_HEAP_OBJECTS as GC_DEFAULT_MAX_HEAP, GcPolicy,
};

/// Default maximum number of `CIL` instructions executed before aborting.
pub const DEFAULT_MAX_STEPS: u64 = 1_000_000;
/// Default maximum managed call-frame nesting depth.
pub const DEFAULT_MAX_CALL_DEPTH: usize = 256;
/// Default maximum number of live objects permitted in [`forge_gc::GcHeap`].
pub const DEFAULT_MAX_HEAP_OBJECTS: usize = GC_DEFAULT_MAX_HEAP;
/// Default allocation count between automatic mark-sweep GC cycles.
pub const DEFAULT_GC_COLLECTION_THRESHOLD: usize = DEFAULT_COLLECTION_THRESHOLD;

/// Configurable execution guardrails preventing runaway loops, unbounded recursion, and
/// excessive managed heap growth.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExecutionConfig {
    /// Maximum number of `CIL` instructions executed in a single invocation.
    pub max_steps: u64,
    /// Maximum active call-frame depth (including the initial frame).
    pub max_call_depth: usize,
    /// Maximum number of live managed objects permitted in [`forge_gc::GcHeap`].
    pub max_heap_objects: usize,
    /// Number of allocations since the last GC cycle that automatically triggers a
    /// precise mark-sweep collection at the next safepoint (`None` for manual/OOM-only).
    pub gc_collection_threshold: Option<usize>,
}

impl Default for ExecutionConfig {
    fn default() -> Self {
        Self::new()
    }
}

impl ExecutionConfig {
    /// Creates a new [`ExecutionConfig`] with default guardrails and GC policy.
    pub const fn new() -> Self {
        Self {
            max_steps: DEFAULT_MAX_STEPS,
            max_call_depth: DEFAULT_MAX_CALL_DEPTH,
            max_heap_objects: DEFAULT_MAX_HEAP_OBJECTS,
            gc_collection_threshold: Some(DEFAULT_GC_COLLECTION_THRESHOLD),
        }
    }

    /// Sets the maximum number of executed `CIL` instructions.
    #[must_use]
    pub const fn with_max_steps(mut self, max_steps: u64) -> Self {
        self.max_steps = max_steps;
        self
    }

    /// Sets the maximum managed call stack depth.
    #[must_use]
    pub const fn with_max_call_depth(mut self, max_call_depth: usize) -> Self {
        self.max_call_depth = max_call_depth;
        self
    }

    /// Sets the maximum number of live managed heap objects.
    #[must_use]
    pub const fn with_max_heap_objects(mut self, max_heap_objects: usize) -> Self {
        self.max_heap_objects = max_heap_objects;
        self
    }

    /// Sets the automatic GC allocation threshold (`None` disables threshold triggers).
    #[must_use]
    pub const fn with_gc_collection_threshold(mut self, threshold: Option<usize>) -> Self {
        self.gc_collection_threshold = threshold;
        self
    }

    /// Derives the corresponding [`GcPolicy`] for [`forge_gc::GcHeap`].
    pub const fn gc_policy(&self) -> GcPolicy {
        GcPolicy::new()
            .with_max_heap_objects(self.max_heap_objects)
            .with_collection_threshold(self.gc_collection_threshold)
    }
}
