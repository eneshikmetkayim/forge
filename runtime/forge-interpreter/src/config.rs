//! Execution guardrails, P/Invoke policy, and byte-oriented resource budgets for the
//! `ForgeCLR` reference interpreter.
//!
//! # Security Model (OD-01)
//!
//! `ForgeCLR` executes **trusted application code** by default and is **NOT** a process
//! sandbox. Hosts that load untrusted or partially trusted managed assemblies MUST apply
//! OS-level process isolation alongside [`ExecutionConfig::restricted`] (which sets
//! [`PInvokePolicy::Disabled`] and tightened resource limits).

use core::fmt;
use std::collections::BTreeSet;
use std::sync::{OnceLock, RwLock};

use forge_gc::{
    DEFAULT_COLLECTION_THRESHOLD, DEFAULT_MAX_HEAP_BYTES as GC_DEFAULT_MAX_HEAP_BYTES,
    DEFAULT_MAX_HEAP_OBJECTS as GC_DEFAULT_MAX_HEAP, GcPolicy,
};

/// Default maximum number of `CIL` instructions executed before aborting.
pub const DEFAULT_MAX_STEPS: u64 = 1_000_000;
/// Default maximum managed call-frame nesting depth.
pub const DEFAULT_MAX_CALL_DEPTH: usize = 256;
/// Default maximum number of live objects permitted in [`forge_gc::GcHeap`].
pub const DEFAULT_MAX_HEAP_OBJECTS: usize = GC_DEFAULT_MAX_HEAP;
/// Default maximum cumulative live managed heap footprint in bytes (64 MiB).
pub const DEFAULT_MAX_HEAP_BYTES: usize = GC_DEFAULT_MAX_HEAP_BYTES;
/// Default maximum element count permitted for a single managed array allocation.
pub const DEFAULT_MAX_ARRAY_ELEMENTS: usize = 4_194_304;
/// Default maximum byte budget for temporary `CoreLib` / runtime scratch buffers (16 MiB).
pub const DEFAULT_MAX_TEMP_ALLOC_BYTES: usize = 16 * 1024 * 1024;
/// Default maximum byte output budget for cryptographic RNG / KDF operations (1 MiB).
pub const DEFAULT_MAX_CRYPTO_OUTPUT_BYTES: usize = 1024 * 1024;
/// Default allocation count between automatic mark-sweep GC cycles.
pub const DEFAULT_GC_COLLECTION_THRESHOLD: usize = DEFAULT_COLLECTION_THRESHOLD;

static PINVOKE_ALLOWLISTS: OnceLock<RwLock<Vec<BTreeSet<String>>>> = OnceLock::new();

fn allowlist_store() -> &'static RwLock<Vec<BTreeSet<String>>> {
    PINVOKE_ALLOWLISTS.get_or_init(|| RwLock::new(Vec::new()))
}

fn intern_pinvoke_allowlist(raw: &BTreeSet<String>) -> u32 {
    let normalized: BTreeSet<String> = raw
        .iter()
        .map(|entry| PInvokePolicy::normalize_library_name(entry))
        .filter(|entry| !entry.is_empty())
        .collect();
    let store = allowlist_store();
    {
        let reader = store
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(idx) = reader.iter().position(|existing| existing == &normalized) {
            return u32::try_from(idx).unwrap_or(u32::MAX);
        }
    }
    let mut writer = store
        .write()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if let Some(idx) = writer.iter().position(|existing| existing == &normalized) {
        return u32::try_from(idx).unwrap_or(u32::MAX);
    }
    let idx = writer.len();
    writer.push(normalized);
    u32::try_from(idx).unwrap_or(u32::MAX)
}

fn lookup_pinvoke_allowlist(id: u32) -> BTreeSet<String> {
    let store = allowlist_store();
    let reader = store
        .read()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    reader
        .get(usize::try_from(id).unwrap_or(usize::MAX))
        .cloned()
        .unwrap_or_default()
}

fn allowlist_contains(id: u32, normalized_module: &str) -> bool {
    let store = allowlist_store();
    let reader = store
        .read()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    reader
        .get(usize::try_from(id).unwrap_or(usize::MAX))
        .is_some_and(|set| set.contains(normalized_module))
}

/// Policy governing whether managed `[DllImport]` P/Invoke calls may load native libraries
/// and invoke unmanaged entry points (OD-01 / `F-02`).
///
/// # Security Model
///
/// `ForgeCLR` executes trusted application code by default ([`Self::UnrestrictedTrusted`])
/// and is **NOT** a process sandbox. Use [`Self::Allowlist`] or [`Self::Disabled`] (as in
/// [`ExecutionConfig::restricted`]) to restrict or block native library loading before
/// `LoadLibraryW` is ever invoked.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum PInvokePolicy {
    /// Default policy for trusted application code: permits all `[DllImport]` calls.
    #[default]
    UnrestrictedTrusted,
    /// Permits `[DllImport]` calls only when the normalized library name is present in
    /// the allowlist (case-insensitive matching with optional `.dll` suffix normalized).
    Allowlist(BTreeSet<String>),
    /// Denies all `[DllImport]` calls before loading any native library.
    Disabled,
}

impl PInvokePolicy {
    /// Normalizes a Windows DLL / library name for case-insensitive allowlist comparison
    /// (trims whitespace, lowercases ASCII, and strips an optional trailing `.dll` suffix
    /// without stripping directory paths).
    pub fn normalize_library_name(module_name: &str) -> String {
        let trimmed = module_name.trim().to_ascii_lowercase();
        trimmed.strip_suffix(".dll").unwrap_or(&trimmed).to_owned()
    }

    /// Constructs an [`Self::Allowlist`] policy from an iterator of permitted DLL names,
    /// normalizing each entry for case-insensitive matching.
    pub fn allowlist<I, S>(libraries: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let set = libraries
            .into_iter()
            .map(|name| Self::normalize_library_name(name.as_ref()))
            .filter(|name| !name.is_empty())
            .collect();
        Self::Allowlist(set)
    }

    /// Returns `true` if invoking a `[DllImport]` entry point in `module_name` is permitted
    /// by this policy.
    pub fn is_allowed(&self, module_name: &str) -> bool {
        match self {
            Self::UnrestrictedTrusted => true,
            Self::Disabled => false,
            Self::Allowlist(allowed) => {
                let normalized = Self::normalize_library_name(module_name);
                if normalized.is_empty() {
                    return false;
                }
                allowed
                    .iter()
                    .any(|entry| Self::normalize_library_name(entry) == normalized)
            }
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum PInvokePolicyHandle {
    UnrestrictedTrusted,
    Disabled,
    Allowlist(u32),
}

impl fmt::Debug for PInvokePolicyHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnrestrictedTrusted => f.write_str("PInvokePolicy::UnrestrictedTrusted"),
            Self::Disabled => f.write_str("PInvokePolicy::Disabled"),
            Self::Allowlist(id) => f
                .debug_tuple("PInvokePolicy::Allowlist")
                .field(&lookup_pinvoke_allowlist(*id))
                .finish(),
        }
    }
}

impl PInvokePolicyHandle {
    fn from_policy(policy: &PInvokePolicy) -> Self {
        match policy {
            PInvokePolicy::UnrestrictedTrusted => Self::UnrestrictedTrusted,
            PInvokePolicy::Disabled => Self::Disabled,
            PInvokePolicy::Allowlist(set) => Self::Allowlist(intern_pinvoke_allowlist(set)),
        }
    }

    fn to_policy(self) -> PInvokePolicy {
        match self {
            Self::UnrestrictedTrusted => PInvokePolicy::UnrestrictedTrusted,
            Self::Disabled => PInvokePolicy::Disabled,
            Self::Allowlist(id) => PInvokePolicy::Allowlist(lookup_pinvoke_allowlist(id)),
        }
    }

    fn is_allowed(self, module_name: &str) -> bool {
        match self {
            Self::UnrestrictedTrusted => true,
            Self::Disabled => false,
            Self::Allowlist(id) => {
                let normalized = PInvokePolicy::normalize_library_name(module_name);
                !normalized.is_empty() && allowlist_contains(id, &normalized)
            }
        }
    }
}

/// Shared byte-oriented and count-oriented allocation guardrails enforced across
/// `forge-gc`, `forge-corelib`, `forge-jit`, and `forge-interpreter` (OD-03 / `F-06`, `F-12`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RuntimeResourcePolicy {
    /// Maximum number of simultaneously live managed objects on [`forge_gc::GcHeap`].
    pub max_live_objects: usize,
    /// Maximum cumulative live managed heap footprint in bytes (default: 64 MiB).
    pub max_heap_bytes: usize,
    /// Maximum element count permitted for a single managed array allocation (default: 4,194,304).
    pub max_array_elements: usize,
    /// Maximum byte size permitted for temporary scratch buffers (default: 16 MiB).
    pub max_temp_alloc_bytes: usize,
    /// Maximum byte output length permitted for cryptographic RNG/KDF calls (default: 1 MiB).
    pub max_crypto_output_bytes: usize,
}

impl Default for RuntimeResourcePolicy {
    fn default() -> Self {
        Self::new()
    }
}

impl RuntimeResourcePolicy {
    /// Creates a [`RuntimeResourcePolicy`] with the canonical OD-03 defaults.
    pub const fn new() -> Self {
        Self {
            max_live_objects: DEFAULT_MAX_HEAP_OBJECTS,
            max_heap_bytes: DEFAULT_MAX_HEAP_BYTES,
            max_array_elements: DEFAULT_MAX_ARRAY_ELEMENTS,
            max_temp_alloc_bytes: DEFAULT_MAX_TEMP_ALLOC_BYTES,
            max_crypto_output_bytes: DEFAULT_MAX_CRYPTO_OUTPUT_BYTES,
        }
    }

    /// Creates a tightened [`RuntimeResourcePolicy`] used by [`ExecutionConfig::restricted`].
    pub const fn restricted() -> Self {
        Self {
            max_live_objects: 16_384,
            max_heap_bytes: 16 * 1024 * 1024,
            max_array_elements: 1_048_576,
            max_temp_alloc_bytes: 4 * 1024 * 1024,
            max_crypto_output_bytes: 256 * 1024,
        }
    }

    /// Sets the maximum live managed object count.
    #[must_use]
    pub const fn with_max_live_objects(mut self, max_live_objects: usize) -> Self {
        self.max_live_objects = max_live_objects;
        self
    }

    /// Sets the maximum cumulative live managed heap footprint in bytes.
    #[must_use]
    pub const fn with_max_heap_bytes(mut self, max_heap_bytes: usize) -> Self {
        self.max_heap_bytes = max_heap_bytes;
        self
    }

    /// Sets the maximum element count for any single managed array allocation.
    #[must_use]
    pub const fn with_max_array_elements(mut self, max_array_elements: usize) -> Self {
        self.max_array_elements = max_array_elements;
        self
    }

    /// Sets the maximum byte size for temporary runtime/CoreLib buffers.
    #[must_use]
    pub const fn with_max_temp_alloc_bytes(mut self, max_temp_alloc_bytes: usize) -> Self {
        self.max_temp_alloc_bytes = max_temp_alloc_bytes;
        self
    }

    /// Sets the maximum byte output length for cryptographic RNG/KDF calls.
    #[must_use]
    pub const fn with_max_crypto_output_bytes(mut self, max_crypto_output_bytes: usize) -> Self {
        self.max_crypto_output_bytes = max_crypto_output_bytes;
        self
    }
}

/// Configurable execution guardrails preventing runaway loops, unbounded recursion,
/// excessive managed heap growth, and unauthorized native P/Invoke calls.
///
/// # Security Model
///
/// By default (`ExecutionConfig::new()` / `Default`), `ForgeCLR` executes **trusted
/// application code** with [`PInvokePolicy::UnrestrictedTrusted`]. `ForgeCLR` is **NOT**
/// a process sandbox; use [`ExecutionConfig::restricted`] for locked-down execution.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExecutionConfig {
    /// Maximum number of `CIL` instructions (or unified JIT loop/entry steps) executed in a
    /// single invocation before aborting with a step-limit error.
    pub max_steps: u64,
    /// Maximum active call-frame depth (including the initial frame).
    pub max_call_depth: usize,
    /// Maximum number of live managed objects permitted in [`forge_gc::GcHeap`].
    pub max_heap_objects: usize,
    /// Number of allocations since the last GC cycle that automatically triggers a
    /// precise mark-sweep collection at the next safepoint (`None` for manual/OOM-only).
    pub gc_collection_threshold: Option<usize>,
    /// Byte-oriented and element-count resource budgets enforced across GC, `CoreLib`, and JIT.
    pub resources: RuntimeResourcePolicy,
    pinvoke_policy: PInvokePolicyHandle,
}

impl Default for ExecutionConfig {
    fn default() -> Self {
        Self::new()
    }
}

impl ExecutionConfig {
    /// Creates a new [`ExecutionConfig`] with trusted-application defaults and OD-03 byte budgets.
    pub const fn new() -> Self {
        Self {
            max_steps: DEFAULT_MAX_STEPS,
            max_call_depth: DEFAULT_MAX_CALL_DEPTH,
            max_heap_objects: DEFAULT_MAX_HEAP_OBJECTS,
            gc_collection_threshold: Some(DEFAULT_GC_COLLECTION_THRESHOLD),
            resources: RuntimeResourcePolicy::new(),
            pinvoke_policy: PInvokePolicyHandle::UnrestrictedTrusted,
        }
    }

    /// Creates a locked-down [`ExecutionConfig`] with [`PInvokePolicy::Disabled`] and
    /// tightened step, call-depth, and memory limits.
    ///
    /// Note that `ForgeCLR` is still **not** a full OS process sandbox; combine this profile
    /// with OS-level isolation for untrusted workloads.
    pub const fn restricted() -> Self {
        let resources = RuntimeResourcePolicy::restricted();
        Self {
            max_steps: 250_000,
            max_call_depth: 128,
            max_heap_objects: resources.max_live_objects,
            gc_collection_threshold: Some(256),
            resources,
            pinvoke_policy: PInvokePolicyHandle::Disabled,
        }
    }

    /// Sets the maximum number of executed steps across Tier 0 interpreter and Tier 1/2 JIT.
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
        self.resources.max_live_objects = max_heap_objects;
        self
    }

    /// Sets the maximum cumulative live managed heap footprint in bytes.
    #[must_use]
    pub const fn with_max_heap_bytes(mut self, max_heap_bytes: usize) -> Self {
        self.resources.max_heap_bytes = max_heap_bytes;
        self
    }

    /// Sets the maximum element count permitted for a single managed array allocation.
    #[must_use]
    pub const fn with_max_array_elements(mut self, max_array_elements: usize) -> Self {
        self.resources.max_array_elements = max_array_elements;
        self
    }

    /// Sets the maximum byte size permitted for temporary runtime/CoreLib allocations.
    #[must_use]
    pub const fn with_max_temp_alloc_bytes(mut self, max_temp_alloc_bytes: usize) -> Self {
        self.resources.max_temp_alloc_bytes = max_temp_alloc_bytes;
        self
    }

    /// Sets the maximum byte output length permitted for cryptographic RNG/KDF operations.
    #[must_use]
    pub const fn with_max_crypto_output_bytes(mut self, max_crypto_output_bytes: usize) -> Self {
        self.resources.max_crypto_output_bytes = max_crypto_output_bytes;
        self
    }

    /// Sets the full [`RuntimeResourcePolicy`], keeping [`Self::max_heap_objects`] synchronized.
    #[must_use]
    pub const fn with_resources(mut self, resources: RuntimeResourcePolicy) -> Self {
        self.max_heap_objects = resources.max_live_objects;
        self.resources = resources;
        self
    }

    /// Sets the automatic GC allocation threshold (`None` disables threshold triggers).
    #[must_use]
    pub const fn with_gc_collection_threshold(mut self, threshold: Option<usize>) -> Self {
        self.gc_collection_threshold = threshold;
        self
    }

    /// Sets the `[DllImport]` [`PInvokePolicy`].
    #[must_use]
    #[allow(clippy::needless_pass_by_value)]
    pub fn with_pinvoke_policy(mut self, policy: PInvokePolicy) -> Self {
        self.pinvoke_policy = PInvokePolicyHandle::from_policy(&policy);
        self
    }

    /// Returns the active [`PInvokePolicy`].
    pub fn pinvoke_policy(&self) -> PInvokePolicy {
        self.pinvoke_policy.to_policy()
    }

    /// Returns `true` if invoking a `[DllImport]` entry point in `module_name` is permitted
    /// under this configuration's [`PInvokePolicy`].
    pub fn is_pinvoke_allowed(&self, module_name: &str) -> bool {
        self.pinvoke_policy.is_allowed(module_name)
    }

    /// Derives the corresponding [`GcPolicy`] for [`forge_gc::GcHeap`].
    pub const fn gc_policy(&self) -> GcPolicy {
        let max_objects = if self.max_heap_objects < self.resources.max_live_objects {
            self.max_heap_objects
        } else {
            self.resources.max_live_objects
        };
        GcPolicy::new()
            .with_max_heap_objects(max_objects)
            .with_max_heap_bytes(self.resources.max_heap_bytes)
            .with_collection_threshold(self.gc_collection_threshold)
    }
}
