//! Tiered Tier 0 -> Tier 1 hot-method compilation configuration, deterministic metrics,
//! and per-runtime [`JitCodeCache`] (Phase 7B).

use std::collections::HashMap;

use forge_foundation::Result;
use forge_metadata::{Metadata, MetadataToken};
use forge_pe::PeImage;

use crate::compiler::{CompileReport, OptLevel};
use crate::engine::{CompiledModule, JitCompileOutcome, JitExecutionEngine, JitStats};

/// Default hot-method call threshold at which a managed method is promoted from Tier 0
/// (`forge-interpreter`) to Tier 1 (custom Windows x64 native JIT).
pub const DEFAULT_HOT_CALL_THRESHOLD: u32 = 4;

/// Configuration governing Tier 0 -> native x64 JIT hot-method compilation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct TieredConfig {
    /// Call count at which a method is promoted from Tier 0 (`forge-interpreter`) to native
    /// x64 JIT.
    ///
    /// Calls strictly below `hot_call_threshold` execute on Tier 0 (`forge-interpreter`).
    /// When a method's call count reaches `hot_call_threshold`, it is compiled once at
    /// [`Self::opt_level`] if JIT-eligible, or permanently marked `Tier0Only` if ineligible.
    /// A value of `0` is normalized to `1` (promote on the first call).
    pub hot_call_threshold: u32,
    /// Optimization tier used when promoting hot methods (defaults to
    /// [`OptLevel::Tier1Baseline`]).
    pub opt_level: OptLevel,
}

impl Default for TieredConfig {
    fn default() -> Self {
        Self {
            hot_call_threshold: DEFAULT_HOT_CALL_THRESHOLD,
            opt_level: OptLevel::Tier1Baseline,
        }
    }
}

impl TieredConfig {
    /// Creates a [`TieredConfig`] with the specified `hot_call_threshold` targeting
    /// [`OptLevel::Tier1Baseline`].
    pub const fn new(hot_call_threshold: u32) -> Self {
        Self {
            hot_call_threshold,
            opt_level: OptLevel::Tier1Baseline,
        }
    }

    /// Overrides the target [`OptLevel`] used when promoting hot methods (e.g.
    /// [`OptLevel::Tier2Optimizing`]).
    #[must_use]
    pub const fn with_opt_level(mut self, opt_level: OptLevel) -> Self {
        self.opt_level = opt_level;
        self
    }

    /// Returns the effective positive threshold (`>= 1`).
    pub const fn effective_threshold(self) -> u32 {
        if self.hot_call_threshold == 0 {
            1
        } else {
            self.hot_call_threshold
        }
    }
}

/// Deterministic execution and promotion metrics tracked by [`JitCodeCache`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TieredStats {
    /// Total method calls executed on Tier 0 (`forge-interpreter`).
    pub tier0_calls: u64,
    /// Total method calls executed natively on Tier 1 (custom Windows x64 JIT).
    pub tier1_jit_calls: u64,
    /// Total distinct methods promoted from Tier 0 to Tier 1 native code.
    pub promoted_methods: u64,
    /// Total Tier 1 calls served directly from [`JitCodeCache`] without recompilation.
    pub jit_cache_hits: u64,
    /// Total distinct methods marked `Tier0Only` after failing JIT eligibility.
    pub tier0_only_fallbacks: u64,
    /// Total `GcHeap::collect` cycles triggered from native JIT safepoint polls.
    pub safepoint_gc_cycles: u64,
    /// Total unreachable managed objects reclaimed during native JIT safepoint GC cycles.
    pub safepoint_reclaimed_objects: u64,
    /// Total managed heap allocations (arrays and class instances) performed directly by
    /// native Tier 1 JIT code.
    pub jit_allocations: u64,
    /// Total generational write-barrier hooks executed on reference-field stores in native
    /// Tier 1 JIT code.
    pub write_barrier_hits: u64,
    /// Total managed CLR exceptions cleanly unwound from native Tier 1 JIT frames into
    /// `forge-eh`.
    pub jit_exceptions_unwound: u64,
}

/// Deterministic identity key uniquely identifying a managed `MethodDef` within a specific
/// loaded assembly image.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct MethodCacheKey {
    assembly_hash: u64,
    assembly_len: usize,
    token: MetadataToken,
}

impl MethodCacheKey {
    /// Computes a deterministic [`MethodCacheKey`] from raw assembly bytes and `token`.
    pub fn from_assembly_bytes(bytes: &[u8], token: MetadataToken) -> Self {
        Self {
            assembly_hash: fnv1a_64(bytes),
            assembly_len: bytes.len(),
            token,
        }
    }

    /// Constructs a [`MethodCacheKey`] from a precomputed [`assembly_fingerprint`] and
    /// `token` (O(1), avoiding repeated hashing on hot calls).
    pub const fn from_fingerprint(
        assembly_hash: u64,
        assembly_len: usize,
        token: MetadataToken,
    ) -> Self {
        Self {
            assembly_hash,
            assembly_len,
            token,
        }
    }

    /// Returns the `MethodDef` [`MetadataToken`] associated with this key.
    pub const fn token(self) -> MetadataToken {
        self.token
    }
}

/// Computes a deterministic 64-bit FNV-1a fingerprint of `bytes` to disambiguate assemblies
/// in [`JitCodeCache`].
pub fn assembly_fingerprint(bytes: &[u8]) -> (u64, usize) {
    (fnv1a_64(bytes), bytes.len())
}

fn fnv1a_64(bytes: &[u8]) -> u64 {
    let mut hash: u64 = 0xCBF2_9CE4_8422_2325;
    for &b in bytes {
        hash ^= u64::from(b);
        hash = hash.wrapping_mul(0x0000_0100_0000_01B3);
    }
    hash
}

/// Per-method compilation lifecycle state inside [`JitCodeCache`].
#[derive(Debug)]
pub enum MethodTierState {
    /// Method is profiling on Tier 0 (`call_count < hot_call_threshold`).
    Tier0Profiling {
        /// Number of Tier 0 calls recorded so far.
        call_count: u32,
    },
    /// Method has been promoted once to Tier 1 with its sealed W^X code and SEH table.
    Tier1Compiled {
        /// Sealed native x64 [`CompiledModule`].
        module: CompiledModule,
        /// `false` until the promoting invocation actually completes; `true` for all
        /// subsequent cache-hit invocations.
        invoked_once: bool,
    },
    /// Method is ineligible for Tier 1 JIT; stay permanently on Tier 0 without retrying.
    Tier0Only {
        /// Diagnostic reason JIT compilation was declined.
        reason: String,
    },
}

/// Dispatch outcome returned by [`JitCodeCache::prepare_call`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TierDecision {
    /// Execute this call on Tier 0 (`forge-interpreter`).
    ExecuteTier0,
    /// Execute this call natively on Tier 1 using the cached [`CompiledModule`].
    ExecuteTier1,
}

/// Per-runtime tiered JIT code cache managing invocation profiling, one-time Tier 0 -> Tier 1
/// promotion, permanent `Tier0Only` classification, and W^X [`CompiledModule`] lifetimes.
#[derive(Debug, Default)]
pub struct JitCodeCache {
    engine: JitExecutionEngine,
    entries: HashMap<MethodCacheKey, MethodTierState>,
    stats: TieredStats,
    last_unwind_entry_verified: bool,
    last_fallback_reason: Option<String>,
    force_collect_on_next_safepoint: bool,
}

impl JitCodeCache {
    /// Creates a new empty [`JitCodeCache`].
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns cumulative [`TieredStats`] recorded by this cache.
    pub const fn stats(&self) -> TieredStats {
        self.stats
    }

    /// Returns underlying [`JitStats`] from the cache's [`JitExecutionEngine`].
    pub const fn engine_stats(&self) -> JitStats {
        self.engine.stats()
    }

    /// Returns the number of methods currently compiled and cached at native JIT tiers.
    pub fn compiled_method_count(&self) -> usize {
        self.entries
            .values()
            .filter(|state| matches!(state, MethodTierState::Tier1Compiled { .. }))
            .count()
    }

    /// Returns the [`CompileReport`]s of all currently compiled native modules in this cache.
    pub fn compiled_reports(&self) -> Vec<CompileReport> {
        self.entries
            .values()
            .filter_map(|state| match state {
                MethodTierState::Tier1Compiled { module, .. } => Some(module.compile_report()),
                _ => None,
            })
            .collect()
    }

    /// Returns the current [`MethodTierState`] for `key`, if tracked.
    pub fn method_state(&self, key: MethodCacheKey) -> Option<&MethodTierState> {
        self.entries.get(&key)
    }

    /// Returns a reference to the cached Tier 1 [`CompiledModule`] for `key`, if compiled.
    pub fn get_compiled(&self, key: MethodCacheKey) -> Option<&CompiledModule> {
        match self.entries.get(&key) {
            Some(MethodTierState::Tier1Compiled { module, .. }) => Some(module),
            _ => None,
        }
    }

    /// Returns `true` if the most recent Tier 1 execution had its SEH unwind entry verified.
    pub const fn last_unwind_entry_verified(&self) -> bool {
        self.last_unwind_entry_verified
    }

    /// Returns the diagnostic fallback reason from the most recent `Tier0Only` decision.
    pub fn last_fallback_reason(&self) -> Option<&str> {
        self.last_fallback_reason.as_deref()
    }

    /// Configures whether the next Tier 1 invocation forces a deterministic GC cycle at its
    /// first [`forge_ir::IrInst::SafepointPoll`] (primarily for automated testing).
    pub const fn set_force_collect_on_next_safepoint(&mut self, force: bool) {
        self.force_collect_on_next_safepoint = force;
    }

    /// Consumes and returns the one-shot force-collect flag.
    pub const fn take_force_collect_on_next_safepoint(&mut self) -> bool {
        let v = self.force_collect_on_next_safepoint;
        self.force_collect_on_next_safepoint = false;
        v
    }

    /// Evaluates tiering for a call to `key` under `config`.
    ///
    /// - If `key` is already `Tier1Compiled`, returns [`TierDecision::ExecuteTier1`].
    /// - If `key` is already `Tier0Only`, increments `tier0_calls` and returns
    ///   [`TierDecision::ExecuteTier0`] without retrying compilation.
    /// - Otherwise increments `call_count`: if still `< threshold`, increments `tier0_calls`
    ///   and returns [`TierDecision::ExecuteTier0`]; when `call_count >= threshold`, compiles
    ///   once to Tier 1 (`promoted_methods += 1`) or permanently marks `Tier0Only`
    ///   (`tier0_only_fallbacks += 1`, `tier0_calls += 1`).
    ///
    /// Note: callers MUST invoke [`Self::record_tier1_invocation`] after actually executing
    /// Tier 1 (so `.cctor` rewinds before entry never double-count `tier1_jit_calls` or
    /// `jit_cache_hits`).
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`](forge_foundation::ForgeError) if assembly metadata/CIL is
    /// malformed or W^X sealing fails.
    pub fn prepare_call(
        &mut self,
        key: MethodCacheKey,
        config: TieredConfig,
        pe: &PeImage<'_>,
        metadata: &Metadata<'_>,
    ) -> Result<TierDecision> {
        let threshold = config.effective_threshold();

        if let Some(state) = self.entries.get(&key) {
            match state {
                MethodTierState::Tier1Compiled { .. } => {
                    return Ok(TierDecision::ExecuteTier1);
                }
                MethodTierState::Tier0Only { reason } => {
                    self.stats.tier0_calls += 1;
                    self.last_fallback_reason = Some(reason.clone());
                    return Ok(TierDecision::ExecuteTier0);
                }
                MethodTierState::Tier0Profiling { .. } => {}
            }
        }

        let next_count = match self.entries.get(&key) {
            Some(MethodTierState::Tier0Profiling { call_count }) => call_count.saturating_add(1),
            _ => 1,
        };

        if next_count < threshold {
            self.entries.insert(
                key,
                MethodTierState::Tier0Profiling {
                    call_count: next_count,
                },
            );
            self.stats.tier0_calls += 1;
            return Ok(TierDecision::ExecuteTier0);
        }

        // Hot-call threshold reached: attempt one-time compilation at the configured OptLevel.
        match self.engine.try_compile_method_with_level(
            pe,
            metadata,
            key.token,
            config.opt_level,
        )? {
            JitCompileOutcome::Compiled(module) => {
                self.last_unwind_entry_verified = module.unwind_entry_verified();
                self.entries.insert(
                    key,
                    MethodTierState::Tier1Compiled {
                        module,
                        invoked_once: false,
                    },
                );
                self.stats.promoted_methods += 1;
                Ok(TierDecision::ExecuteTier1)
            }
            JitCompileOutcome::Fallback(elig) => {
                let reason = elig
                    .unsupported_reason()
                    .unwrap_or("method ineligible for Tier 1 JIT")
                    .to_owned();
                self.last_fallback_reason = Some(reason.clone());
                self.entries
                    .insert(key, MethodTierState::Tier0Only { reason });
                self.stats.tier0_only_fallbacks += 1;
                self.stats.tier0_calls += 1;
                Ok(TierDecision::ExecuteTier0)
            }
        }
    }

    /// Records a completed (or attempted) Tier 1 native invocation for a cached method,
    /// updating `tier1_jit_calls`, `jit_cache_hits`, `safepoint_gc_cycles`,
    /// `safepoint_reclaimed_objects`, `jit_allocations`, `write_barrier_hits`, and
    /// `jit_exceptions_unwound`.
    pub fn record_tier1_invocation(
        &mut self,
        key: MethodCacheKey,
        safepoint_gc_cycles: u64,
        safepoint_reclaimed_objects: u64,
    ) -> bool {
        let mut unwind_verified = false;
        let mut allocs = 0u64;
        let mut barriers = 0u64;
        let mut exceptions = 0u64;
        if let Some(MethodTierState::Tier1Compiled {
            module,
            invoked_once,
        }) = self.entries.get_mut(&key)
        {
            unwind_verified = module.unwind_entry_verified();
            let (a, b, e) = module.take_pending_metrics();
            allocs = a;
            barriers = b;
            exceptions = e;
            if *invoked_once {
                self.stats.jit_cache_hits += 1;
            } else {
                *invoked_once = true;
            }
        }
        self.stats.tier1_jit_calls += 1;
        self.stats.safepoint_gc_cycles += safepoint_gc_cycles;
        self.stats.safepoint_reclaimed_objects += safepoint_reclaimed_objects;
        self.stats.jit_allocations += allocs;
        self.stats.write_barrier_hits += barriers;
        self.stats.jit_exceptions_unwound += exceptions;
        self.engine.record_invocation();
        self.last_unwind_entry_verified = unwind_verified;
        unwind_verified
    }

    /// Records a Tier 0 call that bypassed promotion (e.g., argument type or count outside
    /// Tier 1 ABI).
    pub fn record_tier0_call(&mut self, fallback_reason: Option<String>) {
        self.stats.tier0_calls += 1;
        if let Some(reason) = fallback_reason {
            self.last_fallback_reason = Some(reason);
        }
    }

    /// Permanently marks `key` as `Tier0Only` without attempting compilation (e.g., when
    /// signature or receiver semantics are outside Tier 1).
    pub fn mark_tier0_only(&mut self, key: MethodCacheKey, reason: String) {
        let is_new = !matches!(
            self.entries.get(&key),
            Some(MethodTierState::Tier0Only { .. })
        );
        if is_new {
            self.stats.tier0_only_fallbacks += 1;
        }
        self.last_fallback_reason = Some(reason.clone());
        self.entries
            .insert(key, MethodTierState::Tier0Only { reason });
        self.stats.tier0_calls += 1;
    }
}
