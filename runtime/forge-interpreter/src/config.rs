//! Execution guardrails and configuration for the `ForgeCLR` reference interpreter.

/// Default maximum number of `CIL` instructions executed before aborting.
pub const DEFAULT_MAX_STEPS: u64 = 1_000_000;
/// Default maximum managed call-frame nesting depth.
pub const DEFAULT_MAX_CALL_DEPTH: usize = 256;
/// Default maximum number of objects that may be allocated on the prototype managed heap.
pub const DEFAULT_MAX_HEAP_OBJECTS: usize = 65_536;

/// Configurable execution guardrails preventing runaway loops, unbounded recursion, and
/// excessive prototype heap allocations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExecutionConfig {
    /// Maximum number of `CIL` instructions executed in a single invocation.
    pub max_steps: u64,
    /// Maximum active call-frame depth (including the initial frame).
    pub max_call_depth: usize,
    /// Maximum number of managed objects allocatable in [`crate::ManagedHeap`].
    pub max_heap_objects: usize,
}

impl Default for ExecutionConfig {
    fn default() -> Self {
        Self {
            max_steps: DEFAULT_MAX_STEPS,
            max_call_depth: DEFAULT_MAX_CALL_DEPTH,
            max_heap_objects: DEFAULT_MAX_HEAP_OBJECTS,
        }
    }
}

impl ExecutionConfig {
    /// Creates a new [`ExecutionConfig`] with default guardrails.
    pub const fn new() -> Self {
        Self {
            max_steps: DEFAULT_MAX_STEPS,
            max_call_depth: DEFAULT_MAX_CALL_DEPTH,
            max_heap_objects: DEFAULT_MAX_HEAP_OBJECTS,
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

    /// Sets the maximum number of managed heap allocations.
    #[must_use]
    pub const fn with_max_heap_objects(mut self, max_heap_objects: usize) -> Self {
        self.max_heap_objects = max_heap_objects;
        self
    }
}
