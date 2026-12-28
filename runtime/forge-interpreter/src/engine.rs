//! Core `ECMA-335` Partition I & III stack-based `CIL` interpreter engine integrated with
//! `forge-gc` (non-moving precise mark-sweep GC), `forge-cts` (CTS types, field layout,
//! `VTable` dispatch, closed generics, and static storage with `.cctor`), and `forge-eh`
//! (two-pass managed exception handling).

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use forge_cil::{CilDecoder, DecodedInstruction, Instruction};
use forge_corelib::{
    ByRefTarget, CoreLibContext, CoreLibHost, CoreLibOutcome, CoreLibResourceLimits, CoreValue,
    ForgeBigInt, ForgeDecimal, FrozenSetBulkOp, HashSetBulkOp, MAX_DATEONLY_DAY_NUMBER,
    MAX_DATETIME_TICKS, MAX_TIMEONLY_TICKS, MIN_DATEONLY_DAY_NUMBER, MIN_DATETIME_TICKS,
    MIN_TIMEONLY_TICKS, STOPWATCH_FREQUENCY, SortedSetBulkOp, UNIX_EPOCH_TICKS, apply_alignment,
    compare_managed_values_with_comparer, default_object_to_string as corelib_default_to_string,
    dispatch_activity_creation_options_instance, dispatch_array_pool_instance,
    dispatch_array_segment_instance, dispatch_array_segment_newobj, dispatch_array_segment_static,
    dispatch_blocking_collection_newobj, dispatch_buffers_extensions_generic,
    dispatch_builder_of_t_instance, dispatch_builder_of_t_static,
    dispatch_builtin_enumerator_instance, dispatch_collection_get_enumerator,
    dispatch_comparer_instance, dispatch_comparer_static, dispatch_compression_stream_newobj,
    dispatch_concurrent_bag_method, dispatch_concurrent_bag_newobj,
    dispatch_concurrent_dict_get_enumerator, dispatch_concurrent_dict_keys_or_values,
    dispatch_concurrent_dict_method, dispatch_concurrent_dict_newobj,
    dispatch_concurrent_queue_method, dispatch_concurrent_queue_newobj,
    dispatch_dictionary_get_enumerator, dispatch_dictionary_keys_or_values,
    dispatch_dictionary_method, dispatch_dictionary_newobj,
    dispatch_dictionary_projection_collection, dispatch_enum_generic_static,
    dispatch_enumerable_empty, dispatch_enumerable_range, dispatch_enumerable_repeat,
    dispatch_equality_comparer, dispatch_frozen_dict_method, dispatch_frozen_dict_static,
    dispatch_frozen_set_method, dispatch_frozen_set_static, dispatch_hash_set_method,
    dispatch_hash_set_newobj, dispatch_http_client_instance, dispatch_http_content_instance,
    dispatch_immutable_array_builder_instance, dispatch_immutable_array_instance,
    dispatch_immutable_array_static_generic, dispatch_immutable_dict_builder_instance,
    dispatch_immutable_dict_instance, dispatch_immutable_dict_static_generic,
    dispatch_immutable_list_builder_instance, dispatch_immutable_list_instance,
    dispatch_immutable_list_static_generic, dispatch_instance_method, dispatch_instrument_instance,
    dispatch_interpolated_append_generic, dispatch_json_deserialize,
    dispatch_json_node_generic_instance, dispatch_json_serialize,
    dispatch_json_value_generic_static, dispatch_kvp_instance, dispatch_kvp_newobj,
    dispatch_linked_list_get_enumerator, dispatch_linked_list_method, dispatch_linked_list_newobj,
    dispatch_linked_list_node_method, dispatch_linked_list_node_newobj, dispatch_list_method,
    dispatch_list_newobj, dispatch_math_divrem_tuple, dispatch_memory_extensions_generic,
    dispatch_memory_extensions_static, dispatch_memory_instance, dispatch_memory_newobj,
    dispatch_memory_static, dispatch_newobj, dispatch_nullable_helper_generic,
    dispatch_nullable_instance, dispatch_nullable_newobj, dispatch_nullable_static,
    dispatch_ordered_dict_method, dispatch_ordered_dict_newobj,
    dispatch_ordered_dict_projection_collection, dispatch_priority_queue_method,
    dispatch_priority_queue_newobj, dispatch_queue_method, dispatch_queue_newobj,
    dispatch_random_generic_instance, dispatch_range_instance, dispatch_readonly_sequence_instance,
    dispatch_readonly_sequence_newobj, dispatch_reflection_instance, dispatch_reflection_static,
    dispatch_rng_generic_static, dispatch_runtime_helpers_get_sub_array,
    dispatch_search_values_instance, dispatch_search_values_static, dispatch_sorted_dict_method,
    dispatch_sorted_dict_newobj, dispatch_sorted_set_method, dispatch_sorted_set_newobj,
    dispatch_span_enumerator_instance, dispatch_span_instance, dispatch_span_newobj,
    dispatch_span_static, dispatch_stack_method, dispatch_stack_newobj, dispatch_static_method,
    dispatch_string_comparer_instance, dispatch_string_format_composite_generic,
    dispatch_task_awaiter_instance, dispatch_task_generic_static, dispatch_task_of_t_instance,
    dispatch_value_task_of_t_ctor, dispatch_value_tuple2_instance, dispatch_value_tuple2_newobj,
    dispose_managed_stream_object, dispose_utf8_json_writer, dispose_zip_archive,
    find_concurrent_dict_key, format_boxed_value, format_dateonly, format_datetime,
    format_datetime_offset, format_guid, format_rune, format_timeonly, format_timespan,
    inspect_cancellation_token, is_builtin_comparer, managed_value_hash_code,
    managed_values_equal_with_types,
};
use forge_cts::{
    CctorState, FieldDescriptor, ObjectIntrinsic, StaticStorage, TypeTable, VTableTarget,
    default_value_for_element_type, substitute_element_type,
};
use forge_eh::{
    ActiveCatch, BuiltInExceptionKind, EhFrameView, ExceptionDispatcher, FilterSearchCursor,
    PendingHandler, ThrowResolution, UnwindPlan, allocate_exception, exception_message,
    resolve_clauses_in_assemblies, set_exception_message,
};
use forge_foundation::{ForgeError, Result};
use forge_gc::{
    ArrayElementKind, CompressionStreamKind, EnumeratorKind, GcCycleReport, GcHeap, GcRef, GcStats,
    HeapObject, LazyState, LinqEnumeratorState, LinqSequenceKind, ManagedValue, MethodHandle,
    OrderKeySpec, TaskState, TypeId,
};
use forge_interop::{
    PInvokeArg, PInvokeCharSet as InteropCharSet, PInvokeDispatcher, PInvokeError,
    PInvokeReturnKind, PInvokeValue,
};
use forge_jit::{
    JitCodeCache, JitRuntimeContext, JitValue, MethodCacheKey, TierDecision, TieredConfig,
    assembly_fingerprint,
};
use forge_metadata::{
    ElementType, ExceptionClause, LocalVarSig, Metadata, MetadataToken, MethodDefRow, MethodSig,
    MethodSpecSig, PInvokeCharSet as MetadataPInvokeCharSet, TableId, scope_token, unscope_token,
};
use forge_pe::PeImage;
use forge_reflection::ReflectionRegistry;
use forge_threading::{ManagedThreadId, MonitorFault, MonitorTable, ThreadIdAllocator};

use crate::config::ExecutionConfig;
use crate::frame::{CallFrame, ConcurrentDictTask, FrameCompletion};
use crate::heap::Value;
use crate::io::{HostIo, PLATFORM_NEWLINE};
use crate::linq::{
    DriveStart, LinqAction, LinqCont, LinqDriverHost, LinqSignal, LinqTask, NumericKind,
    TerminalState, drive_linq_task, value_to_managed_generic,
};
use crate::threading::{
    BlockingAction, ParallelWorkKind, PendingContinuation, RwLockMode, SignalEpoch, StwRole,
    ThreadCompletion, ThreadRegistry, WsAsyncOp, lock_unpoisoned,
};

#[path = "async_runtime.rs"]
mod async_runtime;
#[path = "p27c_runtime.rs"]
mod p27c_runtime;
#[path = "p29b_runtime.rs"]
mod p29b_runtime;
#[path = "p31c_sync.rs"]
mod p31c_sync;
#[path = "sockets_reflection.rs"]
mod sockets_reflection;

/// Result of executing a single managed method invocation via [`Interpreter::execute_method`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MethodExecutionResult {
    /// Return value of the method (`None` for `void` methods).
    pub return_value: Option<Value>,
    /// Total number of `CIL` instructions executed across all call frames.
    pub instructions_executed: u64,
}

#[derive(Debug, Clone, Copy)]
struct CompiledInstruction {
    decoded: DecodedInstruction,
    branch_target_index: Option<usize>,
    switch_range: Option<(usize, usize)>,
}

#[derive(Debug, Clone)]
struct CompiledMethod {
    token: MetadataToken,
    name: String,
    signature: MethodSig,
    max_stack: usize,
    local_types: Vec<ElementType>,
    instructions: Vec<CompiledInstruction>,
    switch_targets: Vec<usize>,
    offset_to_index: BTreeMap<usize, usize>,
    exception_clauses: Vec<ExceptionClause>,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct ResolvedMethodTarget {
    method_token: MetadataToken,
    type_args: Vec<ElementType>,
    method_args: Vec<ElementType>,
}

#[derive(Debug)]
struct TieredAttachment<'a> {
    cache: &'a mut JitCodeCache,
    config: TieredConfig,
    assembly_hash: u64,
    assembly_len: usize,
    used_tier1_in_run: bool,
    all_tier1_unwinds_verified: bool,
}

/// Level 1 shared managed runtime state protected by a `Mutex` during multi-threaded
/// execution (`Phase 11C`).
///
/// All spawned OS worker threads share this state (managed heap, static fields, dynamic
/// generic types, reflection registry, interned strings/types, delegate targets, and
/// buffered console output) while running independent per-thread [`CallFrame`] stacks.
#[derive(Debug)]
struct SharedRuntimeState {
    types: TypeTable,
    reflection: ReflectionRegistry,
    statics: StaticStorage,
    heap: GcHeap,
    interned_strings: HashMap<(usize, MetadataToken), GcRef>,
    interned_types: HashMap<TypeId, GcRef>,
    shared_array_pools: HashMap<TypeId, GcRef>,
    shared_random: Option<GcRef>,
    method_cache: HashMap<MetadataToken, CompiledMethod>,
    method_targets: Vec<ResolvedMethodTarget>,
    method_target_cache: HashMap<ResolvedMethodTarget, MethodHandle>,
    pending_continuations: HashMap<GcRef, Vec<PendingContinuation>>,
    when_any_waiters: HashMap<GcRef, Vec<GcRef>>,
    thread_objects: HashMap<ManagedThreadId, GcRef>,
    cctor_owners: HashMap<TypeId, ManagedThreadId>,
    lazy_owners: HashMap<GcRef, ManagedThreadId>,
    active_worker_threads: usize,
    pinned_worker_roots: HashMap<ManagedThreadId, Vec<GcRef>>,
    uncaught_thread_exceptions: Vec<GcRef>,
    pending_stdout: Vec<String>,
    activity_listeners: Vec<GcRef>,
    current_activities: HashMap<ManagedThreadId, Option<GcRef>>,
    active_meters: Vec<GcRef>,
    active_meter_listeners: Vec<GcRef>,
    system_time_provider: Option<GcRef>,
}

impl SharedRuntimeState {
    fn new(
        types: TypeTable,
        reflection: ReflectionRegistry,
        statics: StaticStorage,
        heap: GcHeap,
    ) -> Self {
        Self {
            types,
            reflection,
            statics,
            heap,
            interned_strings: HashMap::new(),
            interned_types: HashMap::new(),
            shared_array_pools: HashMap::new(),
            shared_random: None,
            method_cache: HashMap::new(),
            method_targets: Vec::new(),
            method_target_cache: HashMap::new(),
            pending_continuations: HashMap::new(),
            when_any_waiters: HashMap::new(),
            thread_objects: HashMap::new(),
            cctor_owners: HashMap::new(),
            lazy_owners: HashMap::new(),
            active_worker_threads: 0,
            pinned_worker_roots: HashMap::new(),
            uncaught_thread_exceptions: Vec::new(),
            pending_stdout: Vec::new(),
            activity_listeners: Vec::new(),
            current_activities: HashMap::new(),
            active_meters: Vec::new(),
            active_meter_listeners: Vec::new(),
            system_time_provider: None,
        }
    }

    fn empty_placeholder() -> Self {
        Self::new(
            TypeTable::builtin_only(),
            ReflectionRegistry::default(),
            StaticStorage::default(),
            GcHeap::default(),
        )
    }

    fn collect_shared_non_static_roots(&self, out: &mut Vec<GcRef>) {
        out.extend(self.interned_strings.values().copied());
        out.extend(self.interned_types.values().copied());
        out.extend(self.shared_array_pools.values().copied());
        if let Some(sr) = self.shared_random {
            out.push(sr);
        }
        out.extend(self.thread_objects.values().copied());
        out.extend(self.uncaught_thread_exceptions.iter().copied());
        for roots in self.pinned_worker_roots.values() {
            out.extend(roots.iter().copied());
        }
        for (&task_ref, conts) in &self.pending_continuations {
            out.push(task_ref);
            for c in conts {
                out.push(c.state_machine);
            }
        }
        for (&task_ref, waiters) in &self.when_any_waiters {
            out.push(task_ref);
            out.extend(waiters.iter().copied());
        }
        out.extend(self.activity_listeners.iter().copied());
        for act in self.current_activities.values().flatten() {
            out.push(*act);
        }
        out.extend(self.lazy_owners.keys().copied());
        out.extend(self.active_meters.iter().copied());
        out.extend(self.active_meter_listeners.iter().copied());
        if let Some(tp) = self.system_time_provider {
            out.push(tp);
        }
    }

    fn collect_shared_roots(&self, out: &mut Vec<GcRef>) {
        self.statics.collect_roots(out);
        self.collect_shared_non_static_roots(out);
    }

    fn drain_stdout_into(&mut self, host_io: &mut dyn HostIo) -> Result<()> {
        if self.pending_stdout.is_empty() {
            return Ok(());
        }
        let chunks = core::mem::take(&mut self.pending_stdout);
        for chunk in chunks {
            host_io.write_stdout(&chunk)?;
        }
        Ok(())
    }

    fn compiled_method(&self, token: MetadataToken) -> Result<&CompiledMethod> {
        self.method_cache.get(&token).ok_or_else(|| {
            ForgeError::runtime(536, format!("method {token} not loaded in method cache"))
        })
    }

    fn ensure_compiled(
        &mut self,
        pes: &[PeImage<'_>],
        metadatas: &[&Metadata<'_>],
        token: MetadataToken,
    ) -> Result<&CompiledMethod> {
        if let std::collections::hash_map::Entry::Vacant(entry) = self.method_cache.entry(token) {
            let (asm_idx, local_tok) = unscope_token(token, pes.len());
            let pe = pes.get(asm_idx).ok_or_else(|| {
                ForgeError::runtime(
                    536,
                    format!("assembly index {asm_idx} out of bounds for {token}"),
                )
            })?;
            let metadata = metadatas.get(asm_idx).copied().ok_or_else(|| {
                ForgeError::runtime(
                    536,
                    format!("metadata index {asm_idx} out of bounds for {token}"),
                )
            })?;
            let compiled = compile_method_body(
                pe,
                metadata,
                token,
                local_tok,
                asm_idx,
                &self.types,
                metadatas,
            )?;
            entry.insert(compiled);
        }
        self.compiled_method(token)
    }

    fn release_thread_cctors(&mut self, tid: ManagedThreadId, threads: &ThreadRegistry) {
        let owned: Vec<TypeId> = self
            .cctor_owners
            .iter()
            .filter_map(|(&ty, &owner)| (owner == tid).then_some(ty))
            .collect();
        for ty in owned {
            self.cctor_owners.remove(&ty);
            self.statics.mark_cctor_initialized(ty);
            threads.mark_cctor_initialized(ty);
        }
        let owned_lazies: Vec<GcRef> = self
            .lazy_owners
            .iter()
            .filter_map(|(&lazy_ref, &owner)| (owner == tid).then_some(lazy_ref))
            .collect();
        for lazy_ref in owned_lazies {
            self.lazy_owners.remove(&lazy_ref);
            if let Ok(HeapObject::Lazy { state, .. }) = self.heap.get_mut(lazy_ref)
                && *state == LazyState::Initializing
            {
                *state = LazyState::Uninitialized;
            }
            threads.complete_lazy(lazy_ref);
        }
    }
}

/// Clean-room `ECMA-335` stack-based `CIL` reference interpreter operating over one or more
/// parsed [`PeImage`] and [`Metadata`] assemblies, [`TypeTable`], [`StaticStorage`], [`GcHeap`],
/// and `forge-eh`.
#[derive(Debug)]
pub struct Interpreter<'a, H: HostIo> {
    pes: Vec<PeImage<'a>>,
    metadatas: Vec<Metadata<'a>>,
    config: ExecutionConfig,
    state: SharedRuntimeState,
    monitors: MonitorTable,
    host_io: H,
    tiered: Option<TieredAttachment<'a>>,
}

impl<'a, H: HostIo> Interpreter<'a, H> {
    /// Creates a new [`Interpreter`] with a fresh [`GcHeap`], loaded [`TypeTable`], and
    /// initialized [`StaticStorage`].
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if the assembly's `TypeDef` metadata cannot be loaded into
    /// a [`TypeTable`].
    pub fn new(
        pe: &'a PeImage<'a>,
        metadata: &'a Metadata<'a>,
        config: ExecutionConfig,
        host_io: H,
    ) -> Result<Self> {
        let gc_policy = config.gc_policy();
        Self::with_heap(pe, metadata, config, GcHeap::new(gc_policy), host_io)
    }

    /// Creates a new [`Interpreter`] using a caller-supplied [`GcHeap`].
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if the assembly's `TypeDef` metadata cannot be loaded into
    /// a [`TypeTable`].
    pub fn with_heap(
        pe: &'a PeImage<'a>,
        metadata: &'a Metadata<'a>,
        config: ExecutionConfig,
        heap: GcHeap,
        host_io: H,
    ) -> Result<Self> {
        Self::with_assemblies(
            vec![pe.clone()],
            vec![metadata.clone()],
            config,
            heap,
            host_io,
        )
    }

    /// Creates a new [`Interpreter`] loading an entry assembly (`index 0`) together with any
    /// referenced sibling user assemblies (`indices 1..`) into a unified [`TypeTable`],
    /// [`ReflectionRegistry`], and [`StaticStorage`].
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if `pes`/`metadatas` are empty, mismatched in length, or if
    /// metadata loading fails.
    pub fn with_assemblies(
        pes: Vec<PeImage<'a>>,
        metadatas: Vec<Metadata<'a>>,
        config: ExecutionConfig,
        heap: GcHeap,
        host_io: H,
    ) -> Result<Self> {
        if pes.is_empty() || pes.len() != metadatas.len() {
            return Err(ForgeError::runtime(
                550,
                "Interpreter::with_assemblies requires non-empty equal-length PE and Metadata sets",
            ));
        }
        let metadata_refs: Vec<&Metadata<'a>> = metadatas.iter().collect();
        let types = TypeTable::from_assemblies(&metadata_refs)?;
        let reflection = ReflectionRegistry::from_assemblies(&metadata_refs, &types)?;
        let statics = StaticStorage::from_type_table(&types);
        Ok(Self {
            pes,
            metadatas,
            config,
            state: SharedRuntimeState::new(types, reflection, statics, heap),
            monitors: MonitorTable::new(),
            host_io,
            tiered: None,
        })
    }

    /// Creates a new [`Interpreter`] reusing caller-supplied [`GcHeap`] and [`StaticStorage`]
    /// state (preserving static field mutations and `.cctor` initialization across calls).
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if the assembly's `TypeDef` metadata cannot be loaded into
    /// a [`TypeTable`].
    pub fn with_state(
        pe: &'a PeImage<'a>,
        metadata: &'a Metadata<'a>,
        config: ExecutionConfig,
        heap: GcHeap,
        statics: StaticStorage,
        host_io: H,
    ) -> Result<Self> {
        Self::with_assemblies_and_state(
            vec![pe.clone()],
            vec![metadata.clone()],
            config,
            heap,
            statics,
            host_io,
        )
    }

    /// Multi-assembly variant of [`Self::with_state`].
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if metadata loading fails.
    pub fn with_assemblies_and_state(
        pes: Vec<PeImage<'a>>,
        metadatas: Vec<Metadata<'a>>,
        config: ExecutionConfig,
        heap: GcHeap,
        statics: StaticStorage,
        host_io: H,
    ) -> Result<Self> {
        if pes.is_empty() || pes.len() != metadatas.len() {
            return Err(ForgeError::runtime(
                550,
                "Interpreter::with_assemblies_and_state requires non-empty equal-length PE and Metadata sets",
            ));
        }
        let metadata_refs: Vec<&Metadata<'a>> = metadatas.iter().collect();
        let types = TypeTable::from_assemblies(&metadata_refs)?;
        let reflection = ReflectionRegistry::from_assemblies(&metadata_refs, &types)?;
        Ok(Self {
            pes,
            metadatas,
            config,
            state: SharedRuntimeState::new(types, reflection, statics, heap),
            monitors: MonitorTable::new(),
            host_io,
            tiered: None,
        })
    }

    /// Attaches a per-runtime [`JitCodeCache`] and [`TieredConfig`] so hot static methods
    /// promote automatically from Tier 0 (`forge-interpreter`) to Tier 1 native Windows x64
    /// JIT code while sharing `GcHeap` and `StaticStorage`.
    #[must_use]
    pub fn with_tiered_jit(
        mut self,
        cache: &'a mut JitCodeCache,
        config: TieredConfig,
        assembly_bytes: &[u8],
    ) -> Self {
        let (assembly_hash, assembly_len) = assembly_fingerprint(assembly_bytes);
        self.tiered = Some(TieredAttachment {
            cache,
            config,
            assembly_hash,
            assembly_len,
            used_tier1_in_run: false,
            all_tier1_unwinds_verified: true,
        });
        self
    }

    /// Returns `true` if the most recent [`Self::execute_method`] invocation executed at
    /// least one call natively on Tier 1 JIT code.
    pub fn last_run_used_tier1_jit(&self) -> bool {
        self.tiered
            .as_ref()
            .is_some_and(|tiered| tiered.used_tier1_in_run)
    }

    /// Returns `true` if Tier 1 JIT executed during the most recent [`Self::execute_method`]
    /// invocation AND every executed Tier 1 module had its Windows SEH unwind entry verified.
    pub fn last_run_unwind_verified(&self) -> bool {
        self.tiered
            .as_ref()
            .is_some_and(|tiered| tiered.used_tier1_in_run && tiered.all_tier1_unwinds_verified)
    }

    /// Returns a shared reference to the interpreter's [`GcHeap`].
    pub const fn heap(&self) -> &GcHeap {
        &self.state.heap
    }

    /// Returns a mutable reference to the interpreter's [`GcHeap`].
    pub const fn heap_mut(&mut self) -> &mut GcHeap {
        &mut self.state.heap
    }

    /// Returns a shared reference to the loaded [`TypeTable`].
    pub const fn types(&self) -> &TypeTable {
        &self.state.types
    }

    /// Returns a shared reference to the assembly's [`StaticStorage`].
    pub const fn statics(&self) -> &StaticStorage {
        &self.state.statics
    }

    /// Returns current cumulative [`GcStats`] from the managed heap.
    pub const fn gc_stats(&self) -> GcStats {
        self.state.heap.stats()
    }

    /// Returns a shared reference to the managed object [`MonitorTable`].
    pub const fn monitors(&self) -> &MonitorTable {
        &self.monitors
    }

    /// Runs a deterministic mark-sweep GC cycle using all static fields and interned string
    /// literals (plus any caller-provided `extra_roots`) as the precise root set.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if any root handle is stale or invalid.
    pub fn collect_garbage(&mut self, extra_roots: &[GcRef]) -> Result<GcCycleReport> {
        let mut roots = Vec::new();
        self.state.collect_shared_roots(&mut roots);
        roots.extend_from_slice(extra_roots);
        let report = self.state.heap.collect(&roots)?;
        let heap = &self.state.heap;
        self.monitors.release_dead_objects(|r| heap.is_live(r));
        Ok(report)
    }

    /// Returns a shared reference to the configured [`HostIo`] sink.
    pub const fn host_io(&self) -> &H {
        &self.host_io
    }

    /// Returns a mutable reference to the configured [`HostIo`] sink.
    pub const fn host_io_mut(&mut self) -> &mut H {
        &mut self.host_io
    }

    /// Consumes the interpreter and returns its `(GcHeap, StaticStorage, HostIo)` state.
    pub fn into_parts(self) -> (GcHeap, StaticStorage, H) {
        (self.state.heap, self.state.statics, self.host_io)
    }

    /// Executes the managed `MethodDef` identified by `method_token` with the supplied `args`.
    ///
    /// # Errors
    ///
    /// Returns a structured [`ForgeError`] (predominantly [`forge_foundation::ErrorDomain::Runtime`])
    /// if the method token is invalid, arguments do not match the signature, an unsupported
    /// opcode or external `MemberRef` is encountered, a null dereference / bounds / cast /
    /// division-by-zero / overflow fault occurs, stack bounds or branch targets are violated,
    /// or configured step/call-depth limits are exceeded. Never panics.
    pub fn execute_method(
        &mut self,
        method_token: MetadataToken,
        args: Vec<Value>,
    ) -> Result<MethodExecutionResult> {
        if let Some(tiered) = self.tiered.as_mut() {
            tiered.used_tier1_in_run = false;
            tiered.all_tier1_unwinds_verified = true;
        }

        if self.config.max_call_depth == 0 {
            return Err(ForgeError::runtime(
                514,
                "maximum call depth is zero; cannot enter initial method frame",
            )
            .with_context(format!("token={method_token}")));
        }

        if let Some(tiered_result) = self.try_execute_root_tiered(method_token, &args)? {
            return Ok(tiered_result);
        }

        self.execute_method_tier0(method_token, args)
    }

    fn execute_method_tier0(
        &mut self,
        method_token: MetadataToken,
        args: Vec<Value>,
    ) -> Result<MethodExecutionResult> {
        let taken_state =
            core::mem::replace(&mut self.state, SharedRuntimeState::empty_placeholder());
        let shared = Arc::new(Mutex::new(taken_state));
        let thread_ids = Arc::new(ThreadIdAllocator::new());
        let threads = Arc::new(ThreadRegistry::new());
        let monitors = self.monitors.clone();
        let metadata_refs: Vec<&Metadata<'a>> = self.metadatas.iter().collect();
        let pes: &[PeImage<'a>] = &self.pes;
        let metadatas: &[&Metadata<'a>] = &metadata_refs;
        let config: &ExecutionConfig = &self.config;

        let run_result = std::thread::scope(|scope| {
            let mut main_runner = ThreadRunner::new(
                pes,
                metadatas,
                config,
                Arc::clone(&shared),
                monitors.clone(),
                Arc::clone(&thread_ids),
                Arc::clone(&threads),
                scope,
                ManagedThreadId::MAIN,
            );
            main_runner.prepare_root_call(method_token, args)?;
            let res = main_runner.run_loop(Some(&mut self.host_io), self.tiered.as_mut());
            threads.signal_shutdown();
            res
        });

        // All scoped OS threads are guaranteed joined before `std::thread::scope` returns,
        // so `Arc::try_unwrap` cleanly recovers owned `SharedRuntimeState` without cloning.
        match Arc::try_unwrap(shared) {
            Ok(mutex) => {
                self.state = mutex
                    .into_inner()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
            }
            Err(still_shared) => {
                let mut guard = lock_unpoisoned(&still_shared);
                self.state =
                    core::mem::replace(&mut *guard, SharedRuntimeState::empty_placeholder());
            }
        }
        self.state
            .pinned_worker_roots
            .remove(&ManagedThreadId::MAIN);
        let flush_res = self.state.drain_stdout_into(&mut self.host_io);
        let outcome = run_result?;
        flush_res?;
        Ok(outcome)
    }

    /// Executes the static type initializer (`.cctor`) for `owner_type` synchronously on Tier 0
    /// if it has not yet run, recording `ManagedThreadId::MAIN` in `cctor_owners` so
    /// self-referential `stsfld`/`ldsfld`/`newobj` inside the `.cctor` proceed without
    /// re-entering `.cctor` or spinning on `WaitCctor`.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if executing the `.cctor` fails.
    pub fn run_cctor_synchronously(&mut self, owner_type: TypeId) -> Result<()> {
        let Some(cctor_tok) = self
            .state
            .statics
            .needs_cctor(&self.state.types, owner_type)
        else {
            return Ok(());
        };
        self.state.statics.mark_cctor_running(owner_type);
        self.state
            .cctor_owners
            .insert(owner_type, ManagedThreadId::MAIN);
        let result = self.execute_method_tier0(cctor_tok, Vec::new());
        self.state.cctor_owners.remove(&owner_type);
        if result.is_ok() {
            self.state.statics.mark_cctor_initialized(owner_type);
        }
        result.map(|_| ())
    }

    #[allow(clippy::too_many_lines)]
    fn try_execute_root_tiered(
        &mut self,
        method_token: MetadataToken,
        args: &[Value],
    ) -> Result<Option<MethodExecutionResult>> {
        let Some((assembly_hash, assembly_len, tiered_cfg)) = self
            .tiered
            .as_ref()
            .map(|t| (t.assembly_hash, t.assembly_len, t.config))
        else {
            return Ok(None);
        };
        if self.pes.len() > 1 {
            return Ok(None);
        }

        let (has_this, generic_count, is_cctor) = {
            let metadata_refs: Vec<&Metadata<'a>> = self.metadatas.iter().collect();
            let compiled = self
                .state
                .ensure_compiled(&self.pes, &metadata_refs, method_token)?;
            (
                compiled.signature.has_this,
                compiled.signature.generic_param_count,
                compiled.name == ".cctor",
            )
        };
        if is_cctor {
            return Ok(None);
        }

        // Trigger the declaring type's `.cctor` on Tier 0 before profiling/promoting.
        if !has_this && let Some(owner_type) = self.state.types.method_owner(method_token) {
            self.run_cctor_synchronously(owner_type)?;
        }

        let key = MethodCacheKey::from_fingerprint(assembly_hash, assembly_len, method_token);
        if has_this || generic_count > 0 {
            if let Some(tiered) = self.tiered.as_mut() {
                tiered.cache.mark_tier0_only(
                    key,
                    String::from("instance or generic method stays on Tier 0"),
                );
            }
            return Ok(None);
        }

        let Some(jit_args) = convert_values_to_jit(args) else {
            if let Some(tiered) = self.tiered.as_mut() {
                tiered.cache.mark_tier0_only(
                    key,
                    String::from("arguments outside Tier 1 Win64 primitive/6-arg ABI"),
                );
            }
            return Ok(None);
        };

        let decision = {
            let Some(tiered) = self.tiered.as_mut() else {
                return Ok(None);
            };
            tiered
                .cache
                .prepare_call(key, tiered_cfg, &self.pes[0], &self.metadatas[0])?
        };

        if decision != TierDecision::ExecuteTier1 {
            return Ok(None);
        }

        // Ensure every type whose method or static field is referenced by the compiled
        // module has completed its `.cctor` before entering native Tier 1 code.
        let required_owners = collect_uninitialized_cctor_owners(
            &self.state.types,
            &self.state.statics,
            self.tiered.as_ref(),
            key,
        )?;
        for owner_type in required_owners {
            self.run_cctor_synchronously(owner_type)?;
        }

        let field_descs =
            resolve_compiled_static_fields(&self.state.types, self.tiered.as_ref(), key)?;
        let mut external_roots = Vec::new();
        for arg in args {
            if let Value::ObjectRef(r) = *arg {
                external_roots.push(r);
            }
        }
        self.state
            .collect_shared_non_static_roots(&mut external_roots);

        let (invoke_res, safepoint_cycles, safepoint_reclaimed, jit_steps_used) = {
            let Some(tiered) = self.tiered.as_mut() else {
                return Ok(None);
            };
            let force_gc = tiered.cache.take_force_collect_on_next_safepoint();
            let Some(compiled) = tiered.cache.get_compiled(key) else {
                return Ok(None);
            };
            let mut ctx = JitRuntimeContext::new(
                &mut self.state.heap,
                &mut self.state.statics,
                &field_descs,
                &external_roots,
            )
            .with_type_table(&self.state.types)
            .with_force_collect_once(force_gc)
            .with_max_array_elements(self.config.resources.max_array_elements)
            .with_step_budget(self.config.max_steps, self.config.max_steps);
            let res = compiled.invoke_with_context(&jit_args, &mut ctx);
            (
                res,
                ctx.safepoint_gc_cycles(),
                ctx.safepoint_reclaimed_objects(),
                ctx.steps_consumed().max(1),
            )
        };

        if let Some(tiered) = self.tiered.as_mut() {
            let unwind_ok =
                tiered
                    .cache
                    .record_tier1_invocation(key, safepoint_cycles, safepoint_reclaimed);
            tiered.used_tier1_in_run = true;
            tiered.all_tier1_unwinds_verified &= unwind_ok;
        }
        if safepoint_cycles > 0 {
            let heap = &self.state.heap;
            self.monitors.release_dead_objects(|r| heap.is_live(r));
        }

        let ret_val = invoke_res?;
        Ok(Some(MethodExecutionResult {
            return_value: ret_val.map(value_from_jit),
            instructions_executed: jit_steps_used,
        }))
    }
}

/// Active Pass-2 exception unwind entry tracked on a thread's unwind stack.
///
/// Covers both standard matched `Catch` unwinds (`Handled`) and host catch-all boundary
/// unwinds (`Terminal`, used by background `Task.Run` / `Thread` delegates so enclosing
/// Active `ECMA-335` Partition I §12.4.2.5 Pass-1 exception filter evaluation state.
#[derive(Debug, Clone)]
struct ActiveFilter {
    /// Original managed exception object being searched (GC-traced via `ActiveUnwind::exception_ref`).
    exception_ref: GcRef,
    /// Runtime [`TypeId`] of the original exception.
    exception_type: TypeId,
    /// Call-stack floor (`0` for top-level throws, or enclosing filter proxy frame index for nested throws).
    search_floor: usize,
    /// Number of frames belonging to the original faulting call stack (`0..base_stack_len`).
    base_stack_len: usize,
    /// Real frame index in `call_stack` that owns this filter clause.
    filter_frame_index: usize,
    /// 0-based index within `call_stack[search_floor..base_stack_len]`.
    filter_view_index: usize,
    /// Index of the `Filter` clause within `filter_frame_index`'s `resolved_clauses`.
    clause_index: usize,
    /// Index on `call_stack` of the `FilterBoundary` proxy frame executing the filter region.
    proxy_frame_index: usize,
}

/// Active Pass-2 exception unwind or Pass-1 filter evaluation state.
///
/// `Handled` carries an [`UnwindPlan`] targeting a matched `catch` / accepted `filter` handler;
/// `Terminal` unwinds all enclosing `finally`/`fault` blocks on a worker thread before terminating
/// the worker; `FilterEval` pauses Pass 1 while executing a filter block on a proxy frame without
/// unwinding intervening `finally`/`fault` blocks; `FilterAbort` unwinds any `finally`/`fault`
/// blocks inside an escaping nested exception thrown within a filter before treating the filter
/// as `0` (`exception_continue_search`).
#[derive(Debug)]
enum ActiveUnwind {
    Handled(UnwindPlan),
    Terminal {
        exception_ref: GcRef,
        exception_type: TypeId,
        pending_handlers: VecDeque<PendingHandler>,
        active_handler: Option<PendingHandler>,
    },
    FilterEval(ActiveFilter),
    FilterAbort {
        exception_ref: GcRef,
        pending_handlers: VecDeque<PendingHandler>,
        active_handler: Option<PendingHandler>,
    },
}

impl ActiveUnwind {
    const fn exception_ref(&self) -> GcRef {
        match self {
            Self::Handled(plan) => plan.exception_ref,
            Self::Terminal { exception_ref, .. } | Self::FilterAbort { exception_ref, .. } => {
                *exception_ref
            }
            Self::FilterEval(active) => active.exception_ref,
        }
    }

    const fn active_handler(&self) -> Option<PendingHandler> {
        match self {
            Self::Handled(plan) => plan.active_handler,
            Self::Terminal { active_handler, .. } | Self::FilterAbort { active_handler, .. } => {
                *active_handler
            }
            Self::FilterEval(_) => None,
        }
    }

    fn pop_next_handler(&mut self) -> Option<PendingHandler> {
        match self {
            Self::Handled(plan) => plan.pending_handlers.pop_front(),
            Self::Terminal {
                pending_handlers, ..
            }
            | Self::FilterAbort {
                pending_handlers, ..
            } => pending_handlers.pop_front(),
            Self::FilterEval(_) => None,
        }
    }

    const fn set_active_handler(&mut self, handler: Option<PendingHandler>) {
        match self {
            Self::Handled(plan) => plan.active_handler = handler,
            Self::Terminal { active_handler, .. } | Self::FilterAbort { active_handler, .. } => {
                *active_handler = handler;
            }
            Self::FilterEval(_) => {}
        }
    }
}

/// Per-OS-thread managed execution runner sharing Level 1 [`SharedRuntimeState`],
/// Level 2 [`MonitorTable`], and Level 3 [`ThreadRegistry`] across a `std::thread::scope`.
struct ThreadRunner<'a, 'scope, 'env> {
    pes: &'env [PeImage<'a>],
    metadatas: &'env [&'env Metadata<'a>],
    config: &'env ExecutionConfig,
    shared: Arc<Mutex<SharedRuntimeState>>,
    monitors: MonitorTable,
    thread_ids: Arc<ThreadIdAllocator>,
    threads: Arc<ThreadRegistry>,
    scope: &'scope std::thread::Scope<'scope, 'env>,
    thread_id: ManagedThreadId,
    call_stack: Vec<CallFrame>,
    unwind_stack: Vec<ActiveUnwind>,
    pending_constrained: Option<(usize, MetadataToken)>,
    unhandled_exception: Option<GcRef>,
}

impl<'a, 'scope, 'env> ThreadRunner<'a, 'scope, 'env>
where
    'a: 'env,
{
    #[allow(clippy::too_many_arguments)]
    fn new(
        pes: &'env [PeImage<'a>],
        metadatas: &'env [&'env Metadata<'a>],
        config: &'env ExecutionConfig,
        shared: Arc<Mutex<SharedRuntimeState>>,
        monitors: MonitorTable,
        thread_ids: Arc<ThreadIdAllocator>,
        threads: Arc<ThreadRegistry>,
        scope: &'scope std::thread::Scope<'scope, 'env>,
        thread_id: ManagedThreadId,
    ) -> Self {
        Self {
            pes,
            metadatas,
            config,
            shared,
            monitors,
            thread_ids,
            threads,
            scope,
            thread_id,
            call_stack: Vec::new(),
            unwind_stack: Vec::new(),
            pending_constrained: None,
            unhandled_exception: None,
        }
    }

    fn prepare_root_call(&mut self, method_token: MetadataToken, args: Vec<Value>) -> Result<()> {
        let mut state = lock_unpoisoned(&self.shared);
        let mut exec = StepExec::new(
            self.pes,
            self.metadatas,
            self.config,
            &mut state,
            &self.monitors,
            &self.thread_ids,
            &self.threads,
            self.thread_id,
            &mut self.unwind_stack,
            &mut self.pending_constrained,
            &mut self.unhandled_exception,
            None,
        );
        let root_frame = exec.prepare_frame(method_token, args)?;
        self.call_stack.push(root_frame);

        if let Some(owner_type) = exec.state.types.method_owner(method_token)
            && let Some(cctor_tok) = exec
                .state
                .statics
                .needs_cctor(&exec.state.types, owner_type)
            && cctor_tok != method_token
        {
            if self.call_stack.len() >= self.config.max_call_depth {
                return Err(ForgeError::runtime(
                    514,
                    format!(
                        "maximum call depth ({}) exceeded entering .cctor {cctor_tok}",
                        self.config.max_call_depth
                    ),
                ));
            }
            exec.state.statics.mark_cctor_running(owner_type);
            exec.state.cctor_owners.insert(owner_type, self.thread_id);
            self.threads.register_cctor(owner_type);
            let cctor_frame = exec
                .prepare_frame(cctor_tok, Vec::new())?
                .with_completion(FrameCompletion::MarkCctorInitialized(owner_type));
            self.call_stack.push(cctor_frame);
        }
        Ok(())
    }

    fn prepare_delegate_call(&mut self, delegate_ref: GcRef) -> Result<()> {
        self.prepare_delegate_call_with_args(delegate_ref, &[])
    }

    fn prepare_delegate_call_with_args(
        &mut self,
        delegate_ref: GcRef,
        extra_args: &[Value],
    ) -> Result<()> {
        let mut wait_cctor: Option<TypeId> = None;
        loop {
            if let Some(ty) = wait_cctor.take() {
                self.threads.wait_cctor(ty);
            }
            let mut state = lock_unpoisoned(&self.shared);
            let (_, bound_target, method_handle) = state.heap.get_delegate(delegate_ref)?;
            let target = state
                .method_targets
                .get(usize::try_from(method_handle.raw()).unwrap_or(usize::MAX))
                .cloned()
                .ok_or_else(|| {
                    ForgeError::runtime(
                        531,
                        format!("unresolved delegate target handle {method_handle}"),
                    )
                })?;

            let callee_has_this = state
                .ensure_compiled(self.pes, self.metadatas, target.method_token)?
                .signature
                .has_this;

            let mut needs_cctor_frame: Option<(TypeId, MetadataToken)> = None;
            if !callee_has_this
                && let Some(owner_type) = state.types.method_owner(target.method_token)
            {
                match state.statics.cctor_state(owner_type) {
                    CctorState::Initialized => {}
                    CctorState::Running => {
                        if state.cctor_owners.get(&owner_type) != Some(&self.thread_id) {
                            wait_cctor = Some(owner_type);
                            continue;
                        }
                    }
                    CctorState::Uninitialized => {
                        if let Some(cctor_tok) = state.statics.needs_cctor(&state.types, owner_type)
                            && cctor_tok != target.method_token
                        {
                            state.statics.mark_cctor_running(owner_type);
                            state.cctor_owners.insert(owner_type, self.thread_id);
                            self.threads.register_cctor(owner_type);
                            needs_cctor_frame = Some((owner_type, cctor_tok));
                        }
                    }
                }
            }

            let mut initial_args =
                Vec::with_capacity(usize::from(callee_has_this) + extra_args.len());
            if callee_has_this {
                match bound_target {
                    Some(t) => initial_args.push(Value::ObjectRef(t)),
                    None => initial_args.push(Value::Null),
                }
            }
            initial_args.extend(extra_args.iter().copied());

            let mut exec = StepExec::new(
                self.pes,
                self.metadatas,
                self.config,
                &mut state,
                &self.monitors,
                &self.thread_ids,
                &self.threads,
                self.thread_id,
                &mut self.unwind_stack,
                &mut self.pending_constrained,
                &mut self.unhandled_exception,
                None,
            );
            let frame = exec.prepare_frame_with_generics(
                target.method_token,
                initial_args,
                target.type_args,
                target.method_args,
            )?;
            self.call_stack.push(frame);
            if let Some((owner_type, cctor_tok)) = needs_cctor_frame {
                let cctor_frame = exec
                    .prepare_frame(cctor_tok, Vec::new())?
                    .with_completion(FrameCompletion::MarkCctorInitialized(owner_type));
                self.call_stack.push(cctor_frame);
            }
            // Pin any freshly allocated default value-type locals in the prepared frames BEFORE
            // releasing Level 1 lock and registering in `GcSafepointCoordinator`.
            let entry = state.pinned_worker_roots.entry(self.thread_id).or_default();
            for prepared in &self.call_stack {
                prepared.collect_roots(entry);
            }
            return Ok(());
        }
    }

    fn collect_thread_roots(&self, out: &mut Vec<GcRef>) {
        for frame in &self.call_stack {
            frame.collect_roots(out);
        }
        for plan in &self.unwind_stack {
            out.push(plan.exception_ref());
        }
        if let Some(ex) = self.unhandled_exception {
            out.push(ex);
        }
    }

    /// Parks this thread in the [`GcSafepointCoordinator`] with its exact live roots plus
    /// `extra_roots` published BEFORE running blocking closure `f`, and unparks (blocking if
    /// an STW GC cycle is active) immediately upon return or early exit (`F-03`).
    pub(super) fn run_parked<T>(&self, extra_roots: &[GcRef], f: impl FnOnce() -> T) -> T {
        struct UnparkGuard<'t> {
            threads: &'t ThreadRegistry,
            tid: ManagedThreadId,
        }
        impl Drop for UnparkGuard<'_> {
            fn drop(&mut self) {
                self.threads.gc_safepoint().unpark_thread(self.tid);
            }
        }
        let mut roots = Vec::new();
        self.collect_thread_roots(&mut roots);
        roots.extend_from_slice(extra_roots);
        self.threads
            .gc_safepoint()
            .park_thread(self.thread_id, roots);
        let _guard = UnparkGuard {
            threads: &self.threads,
            tid: self.thread_id,
        };
        f()
    }

    fn enter_gc_safepoint(&self) {
        let mut roots = Vec::new();
        self.collect_thread_roots(&mut roots);
        self.threads
            .gc_safepoint()
            .arrive_and_wait(self.thread_id, roots);
    }

    /// Executes a coordinated stop-the-world GC cycle across all live worker threads (`F-03`).
    /// MUST be invoked WITHOUT holding the Level 1 `SharedRuntimeState` mutex.
    fn perform_stw_gc(&self) -> Result<()> {
        struct StwFinishGuard<'t> {
            threads: &'t ThreadRegistry,
            tid: ManagedThreadId,
        }
        impl Drop for StwFinishGuard<'_> {
            fn drop(&mut self) {
                self.threads.gc_safepoint().finish_gc(self.tid);
            }
        }

        let mut my_roots = Vec::new();
        self.collect_thread_roots(&mut my_roots);
        match self
            .threads
            .gc_safepoint()
            .begin_stw_gc(self.thread_id, my_roots)
        {
            StwRole::Participated => Ok(()),
            StwRole::Collector(mut all_roots) => {
                let _finish_guard = StwFinishGuard {
                    threads: &self.threads,
                    tid: self.thread_id,
                };
                let mut state = lock_unpoisoned(&self.shared);
                state.collect_shared_roots(&mut all_roots);
                let _ = state.heap.collect(&all_roots)?;
                let heap = &state.heap;
                self.monitors.release_dead_objects(|r| heap.is_live(r));
                Ok(())
            }
        }
    }

    fn flush_stdout_if_main(&self, host_io: &mut Option<&mut dyn HostIo>) -> Result<()> {
        if let Some(io) = host_io.as_deref_mut() {
            let mut state = lock_unpoisoned(&self.shared);
            state.drain_stdout_into(io)?;
        }
        Ok(())
    }

    #[allow(clippy::too_many_lines)]
    fn run_loop(
        &mut self,
        mut host_io: Option<&mut dyn HostIo>,
        mut tiered: Option<&mut TieredAttachment<'a>>,
    ) -> Result<MethodExecutionResult> {
        struct GcThreadGuard {
            threads: Arc<ThreadRegistry>,
            tid: ManagedThreadId,
        }
        impl Drop for GcThreadGuard {
            fn drop(&mut self) {
                self.threads.gc_safepoint().unregister_thread(self.tid);
            }
        }

        self.threads.gc_safepoint().register_thread(self.thread_id);
        let _gc_thread_guard = GcThreadGuard {
            threads: Arc::clone(&self.threads),
            tid: self.thread_id,
        };

        let mut instructions_executed: u64 = 0;

        loop {
            if self.threads.gc_safepoint().is_gc_requested() {
                self.enter_gc_safepoint();
            }

            let outcome = {
                // Level 1 lock is acquired strictly for ONE non-blocking CIL step and
                // guaranteed dropped before any blocking wait, STW GC, or OS thread spawn!
                let mut state = lock_unpoisoned(&self.shared);
                if self.threads.gc_safepoint().is_gc_requested() {
                    drop(state);
                    self.enter_gc_safepoint();
                    continue;
                }
                if state.heap.should_collect() {
                    drop(state);
                    self.perform_stw_gc()?;
                    continue;
                }
                let (frame_token, frame_pc) = {
                    let Some(frame) = self.call_stack.last() else {
                        return Err(ForgeError::runtime(
                            515,
                            "interpreter internal error: call stack unexpectedly empty",
                        ));
                    };
                    (frame.method_token(), frame.pc())
                };

                let compiled_inst = {
                    let compiled = state.compiled_method(frame_token)?;
                    if frame_pc >= compiled.instructions.len() {
                        return Err(ForgeError::runtime(
                            517,
                            format!(
                                "method {} fell off end of CIL instruction stream without ret",
                                compiled.name
                            ),
                        )
                        .with_context(format!("token={frame_token}, pc={frame_pc}")));
                    }
                    compiled.instructions[frame_pc]
                };

                if instructions_executed >= self.config.max_steps {
                    return Err(ForgeError::runtime(
                        518,
                        format!(
                            "maximum instruction step limit ({}) exceeded",
                            self.config.max_steps
                        ),
                    )
                    .with_context(format!(
                        "token={frame_token}, offset=0x{:04X}",
                        compiled_inst.decoded.offset
                    )));
                }
                instructions_executed += 1;

                if let Some(frame) = self.call_stack.last_mut() {
                    frame.set_last_inst_offset(compiled_inst.decoded.offset);
                    frame.set_pc(frame_pc + 1);
                }

                let remaining_budget = self.config.max_steps.saturating_sub(instructions_executed);
                let mut exec = StepExec::new(
                    self.pes,
                    self.metadatas,
                    self.config,
                    &mut state,
                    &self.monitors,
                    &self.thread_ids,
                    &self.threads,
                    self.thread_id,
                    &mut self.unwind_stack,
                    &mut self.pending_constrained,
                    &mut self.unhandled_exception,
                    tiered.as_deref_mut(),
                )
                .with_remaining_step_budget(remaining_budget);
                let step = exec.step_instruction(&mut self.call_stack, frame_pc, compiled_inst)?;
                instructions_executed =
                    instructions_executed.saturating_add(exec.jit_steps_consumed());
                if let StepOutcome::Returned(Some(
                    Value::ObjectRef(r)
                    | Value::FieldRef(r, _)
                    | Value::ArrayElemRef(r, _)
                    | Value::StringCharRef(r, _),
                )) = step
                {
                    // Keep returned managed handles rooted across `run_loop` exit
                    // (when `GcThreadGuard` unregisters this worker from STW GC)
                    // until the spawning wrapper settles the Task/Thread result.
                    state
                        .pinned_worker_roots
                        .entry(self.thread_id)
                        .or_default()
                        .push(r);
                }
                if let Some(io) = host_io.as_deref_mut() {
                    state.drain_stdout_into(io)?;
                }
                step
            };

            match outcome {
                StepOutcome::Continue => {}
                StepOutcome::CollectGarbage => {
                    self.perform_stw_gc()?;
                }
                StepOutcome::Returned(return_value) => {
                    return Ok(MethodExecutionResult {
                        return_value,
                        instructions_executed,
                    });
                }
                StepOutcome::Block(action) => {
                    self.perform_blocking_action(action, &mut host_io)?;
                }
                StepOutcome::SpawnThread {
                    thread_id,
                    delegate_ref,
                } => {
                    self.spawn_managed_thread(thread_id, delegate_ref);
                }
                StepOutcome::SpawnTaskRun {
                    worker_tid,
                    task_ref,
                    delegate_ref,
                    result_type,
                    unwrap_inner_task,
                } => {
                    self.spawn_task_run(
                        worker_tid,
                        task_ref,
                        delegate_ref,
                        result_type,
                        unwrap_inner_task,
                    );
                }
                StepOutcome::SpawnTaskWhenAll {
                    worker_tid,
                    combined_task_ref,
                    input_tasks,
                    result_element_type,
                } => {
                    self.spawn_task_when_all(
                        worker_tid,
                        combined_task_ref,
                        input_tasks,
                        result_element_type,
                    );
                }
                StepOutcome::SpawnContinuations(conts) => {
                    self.spawn_continuations(conts);
                }
                StepOutcome::SpawnTaskDelay {
                    worker_tid,
                    task_ref,
                    millis,
                    cts_ref,
                    timer_id,
                    delay_epoch,
                } => {
                    self.spawn_task_delay(
                        worker_tid,
                        task_ref,
                        millis,
                        cts_ref,
                        timer_id,
                        delay_epoch,
                    );
                }
                StepOutcome::SpawnCtsTimer {
                    worker_tid,
                    cts_ref,
                    millis,
                    generation,
                    timer_id,
                    timer_epoch,
                } => {
                    self.spawn_cts_timer(
                        worker_tid,
                        cts_ref,
                        millis,
                        generation,
                        timer_id,
                        timer_epoch,
                    );
                }
                StepOutcome::SpawnTcpAcceptAsync {
                    worker_tid,
                    listener_id,
                    task_ref,
                } => {
                    self.spawn_tcp_accept_async(worker_tid, listener_id, task_ref);
                }
                StepOutcome::SpawnTcpConnectAsync {
                    worker_tid,
                    client_ref,
                    host,
                    port,
                    task_ref,
                } => {
                    self.spawn_tcp_connect_async(worker_tid, client_ref, host, port, task_ref);
                }
                StepOutcome::SpawnPeriodicTimerWait {
                    worker_tid,
                    timer_ref,
                    task_ref,
                    cts_ref,
                } => {
                    self.spawn_periodic_timer_wait(worker_tid, timer_ref, task_ref, cts_ref);
                }
                StepOutcome::SpawnWsOp {
                    worker_tid,
                    ws_ref,
                    task_ref,
                    op,
                } => {
                    self.spawn_ws_op(worker_tid, ws_ref, task_ref, op);
                }
            }
        }
    }

    #[allow(clippy::too_many_lines)]
    fn perform_blocking_action(
        &mut self,
        action: BlockingAction,
        host_io: &mut Option<&mut dyn HostIo>,
    ) -> Result<()> {
        let mut action_roots = Vec::new();
        action.collect_roots(&mut action_roots);
        match action {
            BlockingAction::MonitorEnter {
                obj,
                lock_taken_target,
            } => {
                match self.run_parked(&action_roots, || self.monitors.enter(obj, self.thread_id)) {
                    Ok(()) => {
                        if let Some(target) = lock_taken_target {
                            let mut state = lock_unpoisoned(&self.shared);
                            let mut exec = StepExec::new(
                                self.pes,
                                self.metadatas,
                                self.config,
                                &mut state,
                                &self.monitors,
                                &self.thread_ids,
                                &self.threads,
                                self.thread_id,
                                &mut self.unwind_stack,
                                &mut self.pending_constrained,
                                &mut self.unhandled_exception,
                                None,
                            );
                            exec.write_managed_address(
                                &mut self.call_stack,
                                Value::from_core_value(CoreValue::ByRef(target)),
                                Value::I32(1),
                                0,
                            )?;
                        }
                        Ok(())
                    }
                    Err(fault) => self.throw_monitor_fault(fault),
                }
            }
            BlockingAction::MonitorWait { obj } => {
                match self.run_parked(&action_roots, || self.monitors.wait(obj, self.thread_id)) {
                    Ok(signaled) => {
                        current_frame_mut(&mut self.call_stack)?
                            .push(Value::I32(i32::from(signaled)))?;
                        Ok(())
                    }
                    Err(fault) => self.throw_monitor_fault(fault),
                }
            }
            BlockingAction::ThreadJoin { target_thread_id } => {
                if target_thread_id == self.thread_id {
                    return Ok(());
                }
                let completion =
                    self.run_parked(&action_roots, || self.threads.join_thread(target_thread_id))?;
                self.flush_stdout_if_main(host_io)?;
                match completion {
                    ThreadCompletion::Normal => Ok(()),
                    ThreadCompletion::UncaughtException(ex_ref) => {
                        let mut state = lock_unpoisoned(&self.shared);
                        let mut exec = StepExec::new(
                            self.pes,
                            self.metadatas,
                            self.config,
                            &mut state,
                            &self.monitors,
                            &self.thread_ids,
                            &self.threads,
                            self.thread_id,
                            &mut self.unwind_stack,
                            &mut self.pending_constrained,
                            &mut self.unhandled_exception,
                            None,
                        );
                        exec.dispatch_managed_exception(&mut self.call_stack, ex_ref)
                    }
                    ThreadCompletion::HostError(msg) => Err(ForgeError::runtime(575, msg)),
                }
            }
            BlockingAction::WaitTaskForWait { task_ref } => {
                self.run_parked(&action_roots, || self.threads.wait_task(task_ref))?;
                self.flush_stdout_if_main(host_io)?;
                let mut state = lock_unpoisoned(&self.shared);
                let (_, task_state, _, exception) = state.heap.task_info(task_ref)?;
                let mut exec = StepExec::new(
                    self.pes,
                    self.metadatas,
                    self.config,
                    &mut state,
                    &self.monitors,
                    &self.thread_ids,
                    &self.threads,
                    self.thread_id,
                    &mut self.unwind_stack,
                    &mut self.pending_constrained,
                    &mut self.unhandled_exception,
                    None,
                );
                match task_state {
                    TaskState::Completed => Ok(()),
                    TaskState::Faulted | TaskState::Canceled => {
                        let msg = if let Some(ex_ref) = exception {
                            let inner =
                                exception_message(&exec.state.heap, &exec.state.types, ex_ref)?;
                            Some(format!("One or more errors occurred. ({inner})"))
                        } else if task_state == TaskState::Canceled {
                            Some(format!(
                                "One or more errors occurred. ({})",
                                BuiltInExceptionKind::TaskCanceledException.default_message()
                            ))
                        } else {
                            None
                        };
                        exec.throw_builtin_with_message(
                            &mut self.call_stack,
                            BuiltInExceptionKind::AggregateException,
                            msg.as_deref(),
                        )
                    }
                    TaskState::Pending => exec.throw_builtin_with_message(
                        &mut self.call_stack,
                        BuiltInExceptionKind::InvalidOperationException,
                        Some("Cannot synchronously complete a pending Task."),
                    ),
                }
            }
            BlockingAction::WaitTaskForResult { task_ref } => {
                self.run_parked(&action_roots, || self.threads.wait_task(task_ref))?;
                self.flush_stdout_if_main(host_io)?;
                let mut state = lock_unpoisoned(&self.shared);
                let (_, task_state, result, exception) = state.heap.task_info(task_ref)?;
                let mut exec = StepExec::new(
                    self.pes,
                    self.metadatas,
                    self.config,
                    &mut state,
                    &self.monitors,
                    &self.thread_ids,
                    &self.threads,
                    self.thread_id,
                    &mut self.unwind_stack,
                    &mut self.pending_constrained,
                    &mut self.unhandled_exception,
                    None,
                );
                match task_state {
                    TaskState::Completed => {
                        current_frame_mut(&mut self.call_stack)?.push(Value::from_managed(result))
                    }
                    TaskState::Faulted | TaskState::Canceled => {
                        let msg = if let Some(ex_ref) = exception {
                            let inner =
                                exception_message(&exec.state.heap, &exec.state.types, ex_ref)?;
                            Some(format!("One or more errors occurred. ({inner})"))
                        } else if task_state == TaskState::Canceled {
                            Some(format!(
                                "One or more errors occurred. ({})",
                                BuiltInExceptionKind::TaskCanceledException.default_message()
                            ))
                        } else {
                            None
                        };
                        exec.throw_builtin_with_message(
                            &mut self.call_stack,
                            BuiltInExceptionKind::AggregateException,
                            msg.as_deref(),
                        )
                    }
                    TaskState::Pending => exec.throw_builtin_with_message(
                        &mut self.call_stack,
                        BuiltInExceptionKind::InvalidOperationException,
                        Some("Cannot synchronously complete a pending Task."),
                    ),
                }
            }
            BlockingAction::WaitTaskForAwaiterGetResult {
                task_ref,
                is_generic,
            } => {
                self.run_parked(&action_roots, || self.threads.wait_task(task_ref))?;
                self.flush_stdout_if_main(host_io)?;
                let mut state = lock_unpoisoned(&self.shared);
                let (_, task_state, result, exception) = state.heap.task_info(task_ref)?;
                let mut exec = StepExec::new(
                    self.pes,
                    self.metadatas,
                    self.config,
                    &mut state,
                    &self.monitors,
                    &self.thread_ids,
                    &self.threads,
                    self.thread_id,
                    &mut self.unwind_stack,
                    &mut self.pending_constrained,
                    &mut self.unhandled_exception,
                    None,
                );
                match task_state {
                    TaskState::Completed => {
                        if is_generic {
                            current_frame_mut(&mut self.call_stack)?
                                .push(Value::from_managed(result))?;
                        }
                        Ok(())
                    }
                    TaskState::Faulted => match exception {
                        Some(ex_ref) => {
                            exec.dispatch_managed_exception(&mut self.call_stack, ex_ref)
                        }
                        None => exec.throw_builtin(
                            &mut self.call_stack,
                            BuiltInExceptionKind::InvalidOperationException,
                        ),
                    },
                    TaskState::Canceled => match exception {
                        Some(ex_ref) => {
                            exec.dispatch_managed_exception(&mut self.call_stack, ex_ref)
                        }
                        None => exec.throw_builtin(
                            &mut self.call_stack,
                            BuiltInExceptionKind::TaskCanceledException,
                        ),
                    },
                    TaskState::Pending => exec.throw_builtin_with_message(
                        &mut self.call_stack,
                        BuiltInExceptionKind::InvalidOperationException,
                        Some("Cannot synchronously complete a pending Task."),
                    ),
                }
            }
            BlockingAction::WaitTaskForAsyncResume {
                task_ref,
                continuation,
            } => {
                self.run_parked(&action_roots, || self.threads.wait_task(task_ref))?;
                self.flush_stdout_if_main(host_io)?;
                if self.call_stack.len() >= self.config.max_call_depth {
                    return Err(ForgeError::runtime(
                        514,
                        format!(
                            "maximum call depth ({}) exceeded resuming async state machine",
                            self.config.max_call_depth
                        ),
                    ));
                }
                let mut state = lock_unpoisoned(&self.shared);
                let mut exec = StepExec::new(
                    self.pes,
                    self.metadatas,
                    self.config,
                    &mut state,
                    &self.monitors,
                    &self.thread_ids,
                    &self.threads,
                    self.thread_id,
                    &mut self.unwind_stack,
                    &mut self.pending_constrained,
                    &mut self.unhandled_exception,
                    None,
                );
                let frame = exec.prepare_frame_with_generics(
                    continuation.move_next_token,
                    vec![Value::ObjectRef(continuation.state_machine)],
                    continuation.type_args,
                    Vec::new(),
                )?;
                self.call_stack.push(frame);
                Ok(())
            }
            BlockingAction::WaitCctor { type_id, rewind_pc } => {
                self.run_parked(&action_roots, || self.threads.wait_cctor(type_id));
                current_frame_mut(&mut self.call_stack)?.set_pc(rewind_pc);
                Ok(())
            }
            BlockingAction::WaitLazy {
                lazy_ref,
                rewind_pc,
            } => {
                self.run_parked(&action_roots, || self.threads.wait_lazy(lazy_ref));
                current_frame_mut(&mut self.call_stack)?.set_pc(rewind_pc);
                Ok(())
            }
            BlockingAction::Sleep { millis } => {
                self.run_parked(&action_roots, || {
                    if millis == 0 {
                        std::thread::yield_now();
                    } else {
                        std::thread::sleep(Duration::from_millis(millis));
                    }
                });
                Ok(())
            }
            BlockingAction::SemaphoreWait {
                sem_ref,
                timeout_ms,
                cts_ref,
                returns_bool,
            } => self.perform_semaphore_wait(sem_ref, timeout_ms, cts_ref, returns_bool),
            BlockingAction::ThreadingLockEnter {
                lock_ref,
                timeout_ms,
                returns_scope,
                returns_bool,
            } => {
                self.perform_threading_lock_enter(lock_ref, timeout_ms, returns_scope, returns_bool)
            }
            BlockingAction::RwLockAcquire {
                rwl_ref,
                mode,
                timeout_ms,
                returns_bool,
            } => self.perform_rwlock_acquire(rwl_ref, mode, timeout_ms, returns_bool),
            BlockingAction::CountdownWait {
                cd_ref,
                timeout_ms,
                cts_ref,
                returns_bool,
            } => self.perform_countdown_wait(cd_ref, timeout_ms, cts_ref, returns_bool),
            BlockingAction::TcpAccept { listener_id } => self.perform_tcp_accept(listener_id),
            BlockingAction::TcpConnect {
                client_ref,
                host,
                port,
            } => self.perform_tcp_connect(client_ref, &host, port),
            BlockingAction::NetworkWrite {
                stream_id,
                data,
                close_stream_id,
            } => self.perform_network_write(stream_id, &data, close_stream_id),
            BlockingAction::NetworkRead { stream_id, op } => {
                self.perform_network_read(stream_id, op)
            }
            BlockingAction::RunParallel {
                work,
                max_degree_of_parallelism,
                cts_ref,
                returns_loop_result,
                root_owner_tid,
            } => self.perform_run_parallel(
                &work,
                max_degree_of_parallelism,
                cts_ref,
                returns_loop_result,
                root_owner_tid,
                host_io,
            ),
            BlockingAction::BlockingCollectionAdd {
                bc_ref,
                item,
                cts_ref,
                timeout_ms,
                returns_bool,
            } => self.perform_blocking_collection_add(
                bc_ref,
                item,
                cts_ref,
                timeout_ms,
                returns_bool,
            ),
            BlockingAction::BlockingCollectionTake {
                bc_ref,
                elem_type,
                cts_ref,
                timeout_ms,
                out_target,
            } => self.perform_blocking_collection_take(
                bc_ref, &elem_type, cts_ref, timeout_ms, out_target,
            ),
            BlockingAction::BlockingCollectionConsumingMoveNext {
                enum_ref,
                bc_ref,
                cts_ref,
            } => self.perform_blocking_collection_consuming_move_next(enum_ref, bc_ref, cts_ref),
        }
    }

    #[allow(
        clippy::too_many_lines,
        clippy::cast_possible_wrap,
        clippy::cast_possible_truncation
    )]
    fn perform_run_parallel(
        &mut self,
        work: &ParallelWorkKind,
        max_degree_of_parallelism: i32,
        cts_ref: Option<GcRef>,
        returns_loop_result: bool,
        root_owner_tid: ManagedThreadId,
        host_io: &mut Option<&mut dyn HostIo>,
    ) -> Result<()> {
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

        let total_items = match work {
            ParallelWorkKind::ForI32 { count, .. } | ParallelWorkKind::ForI64 { count, .. } => {
                *count
            }
            ParallelWorkKind::ForEach { items, .. } => items.len(),
            ParallelWorkKind::Invoke { actions } => actions.len(),
        };

        let next_idx = AtomicUsize::new(0);
        let stop_requested = AtomicBool::new(false);
        let canceled_flag = AtomicBool::new(false);
        let exceptions: Mutex<Vec<GcRef>> = Mutex::new(Vec::new());
        let host_error: Mutex<Option<ForgeError>> = Mutex::new(None);

        if total_items > 0 {
            let default_dop = std::thread::available_parallelism()
                .map_or(4, std::num::NonZeroUsize::get)
                .clamp(2, 8);
            let dop = if max_degree_of_parallelism > 0 {
                usize::try_from(max_degree_of_parallelism).unwrap_or(1)
            } else {
                default_dop
            };
            let worker_count = dop.min(total_items).max(1);

            let pes = self.pes;
            let metadatas = self.metadatas;
            let config = self.config;
            let shared = Arc::clone(&self.shared);
            let monitors = self.monitors.clone();
            let thread_ids = Arc::clone(&self.thread_ids);
            let threads = Arc::clone(&self.threads);
            let outer_scope = self.scope;

            let mut worker_tids = Vec::with_capacity(worker_count);
            for _ in 0..worker_count {
                worker_tids.push(thread_ids.allocate()?);
            }

            let mut parallel_roots = Vec::new();
            match work {
                ParallelWorkKind::ForI32 { body_delegate, .. }
                | ParallelWorkKind::ForI64 { body_delegate, .. } => {
                    parallel_roots.push(*body_delegate);
                }
                ParallelWorkKind::ForEach {
                    items,
                    body_delegate,
                } => {
                    parallel_roots.push(*body_delegate);
                    for item in items {
                        if let ManagedValue::Object(r) = *item {
                            parallel_roots.push(r);
                        }
                    }
                }
                ParallelWorkKind::Invoke { actions } => {
                    parallel_roots.extend(actions.iter().copied());
                }
            }
            if let Some(cts) = cts_ref {
                parallel_roots.push(cts);
            }

            self.run_parked(&parallel_roots, || {
                std::thread::scope(|parallel_scope| {
                    for worker_tid in worker_tids {
                        let shared_ref = Arc::clone(&shared);
                        let monitors_ref = monitors.clone();
                        let thread_ids_ref = Arc::clone(&thread_ids);
                        let threads_ref = Arc::clone(&threads);
                        let work_ref = work;
                        let next_ref = &next_idx;
                        let stop_ref = &stop_requested;
                        let canceled_ref = &canceled_flag;
                        let exceptions_ref = &exceptions;
                        let host_error_ref = &host_error;

                        parallel_scope.spawn(move || {
                            loop {
                                if stop_ref.load(Ordering::Acquire) {
                                    break;
                                }
                                if let Some(cts) = cts_ref {
                                    let is_canceled = {
                                        let st = lock_unpoisoned(&shared_ref);
                                        matches!(
                                            st.heap.get(cts),
                                            Ok(HeapObject::CancellationTokenSource {
                                                canceled: true,
                                                ..
                                            })
                                        )
                                    };
                                    if is_canceled {
                                        canceled_ref.store(true, Ordering::Release);
                                        stop_ref.store(true, Ordering::Release);
                                        break;
                                    }
                                }

                                let idx = next_ref.fetch_add(1, Ordering::Relaxed);
                                if idx >= total_items {
                                    break;
                                }

                                let (delegate_ref, arg_vals) = match work_ref {
                                    ParallelWorkKind::ForI32 {
                                        from_inclusive,
                                        body_delegate,
                                        ..
                                    } => (
                                        *body_delegate,
                                        vec![Value::I32(from_inclusive.wrapping_add(idx as i32))],
                                    ),
                                    ParallelWorkKind::ForI64 {
                                        from_inclusive,
                                        body_delegate,
                                        ..
                                    } => (
                                        *body_delegate,
                                        vec![Value::I64(from_inclusive.wrapping_add(idx as i64))],
                                    ),
                                    ParallelWorkKind::ForEach {
                                        items,
                                        body_delegate,
                                    } => (*body_delegate, vec![Value::from_managed(items[idx])]),
                                    ParallelWorkKind::Invoke { actions } => {
                                        (actions[idx], Vec::new())
                                    }
                                };

                                let mut worker = ThreadRunner::new(
                                    pes,
                                    metadatas,
                                    config,
                                    Arc::clone(&shared_ref),
                                    monitors_ref.clone(),
                                    Arc::clone(&thread_ids_ref),
                                    Arc::clone(&threads_ref),
                                    outer_scope,
                                    worker_tid,
                                );
                                let run_res = worker
                                    .prepare_delegate_call_with_args(delegate_ref, &arg_vals)
                                    .and_then(|()| worker.run_loop(None, None));

                                if let Err(err) = run_res {
                                    if let Some(ex_ref) = worker.unhandled_exception {
                                        let is_matching_cancel = {
                                            let st = lock_unpoisoned(&shared_ref);
                                            let cts_is_canceled = cts_ref.is_some_and(|cts| {
                                                matches!(
                                                    st.heap.get(cts),
                                                    Ok(HeapObject::CancellationTokenSource {
                                                        canceled: true,
                                                        ..
                                                    })
                                                )
                                            });
                                            let ex_is_oce =
                                                st.heap.object_type_id(ex_ref).is_ok_and(|tid| {
                                                    st.types.is_subtype_of(
                                                        tid,
                                                        TypeId::OPERATION_CANCELED_EXCEPTION,
                                                    )
                                                });
                                            cts_is_canceled && ex_is_oce
                                        };
                                        if is_matching_cancel {
                                            canceled_ref.store(true, Ordering::Release);
                                            lock_unpoisoned(&shared_ref)
                                                .pinned_worker_roots
                                                .remove(&worker_tid);
                                        } else {
                                            {
                                                let mut st = lock_unpoisoned(&shared_ref);
                                                st.pinned_worker_roots
                                                    .entry(root_owner_tid)
                                                    .or_default()
                                                    .push(ex_ref);
                                                st.pinned_worker_roots.remove(&worker_tid);
                                            }
                                            lock_unpoisoned(exceptions_ref).push(ex_ref);
                                        }
                                        stop_ref.store(true, Ordering::Release);
                                        break;
                                    }
                                    lock_unpoisoned(&shared_ref)
                                        .pinned_worker_roots
                                        .remove(&worker_tid);
                                    let mut he = lock_unpoisoned(host_error_ref);
                                    if he.is_none() {
                                        *he = Some(err);
                                    }
                                    stop_ref.store(true, Ordering::Release);
                                    break;
                                }
                                lock_unpoisoned(&shared_ref)
                                    .pinned_worker_roots
                                    .remove(&worker_tid);
                            }

                            let mut st = lock_unpoisoned(&shared_ref);
                            st.pinned_worker_roots.remove(&worker_tid);
                            st.release_thread_cctors(worker_tid, &threads_ref);
                        });
                    }
                });
            });
        }

        self.flush_stdout_if_main(host_io)?;

        let captured_exceptions = lock_unpoisoned(&exceptions).clone();
        let captured_host_err = lock_unpoisoned(&host_error).take();
        let was_canceled = canceled_flag.load(Ordering::Acquire);

        let mut state = lock_unpoisoned(&self.shared);
        state.pinned_worker_roots.remove(&root_owner_tid);
        state.active_worker_threads = state.active_worker_threads.saturating_sub(1);

        if let Some(err) = captured_host_err {
            return Err(err);
        }

        let mut exec = StepExec::new(
            self.pes,
            self.metadatas,
            self.config,
            &mut state,
            &self.monitors,
            &self.thread_ids,
            &self.threads,
            self.thread_id,
            &mut self.unwind_stack,
            &mut self.pending_constrained,
            &mut self.unhandled_exception,
            None,
        );

        if !captured_exceptions.is_empty() {
            let mut msg = String::from("One or more errors occurred.");
            for &ex_ref in &captured_exceptions {
                let inner_msg = exception_message(&exec.state.heap, &exec.state.types, ex_ref)?;
                msg.push_str(" (");
                msg.push_str(&inner_msg);
                msg.push(')');
            }
            let agg_ref = allocate_exception(
                &mut exec.state.heap,
                &exec.state.types,
                TypeId::AGGREGATE_EXCEPTION,
                Some(&msg),
            )?;
            let inner_list_ty = exec
                .state
                .types
                .instantiate_generic_type_by_id_in_assemblies(
                    TypeId::LIST,
                    vec![ElementType::Object],
                    exec.metadatas,
                )?;
            let inner_list_ref = exec.state.heap.alloc_list(
                inner_list_ty,
                ArrayElementKind::Object(TypeId::EXCEPTION),
                captured_exceptions.len(),
            )?;
            if let HeapObject::List { items, .. } = exec.state.heap.get_mut(inner_list_ref)? {
                for &ex_ref in &captured_exceptions {
                    items.push(ManagedValue::Object(ex_ref));
                }
            }
            let _ =
                exec.state
                    .heap
                    .set_field(agg_ref, 1, ManagedValue::Object(captured_exceptions[0]));
            let _ = exec
                .state
                .heap
                .set_field(agg_ref, 2, ManagedValue::Object(inner_list_ref));
            return exec.dispatch_managed_exception(&mut self.call_stack, agg_ref);
        }

        if was_canceled {
            return exec.throw_builtin(
                &mut self.call_stack,
                BuiltInExceptionKind::OperationCanceledException,
            );
        }

        if returns_loop_result {
            let res_ref = exec.state.heap.alloc_parallel_loop_result(true, None)?;
            current_frame_mut(&mut self.call_stack)?.push(Value::ObjectRef(res_ref))?;
        }
        Ok(())
    }

    fn throw_monitor_fault(&mut self, fault: MonitorFault) -> Result<()> {
        let mut state = lock_unpoisoned(&self.shared);
        let mut exec = StepExec::new(
            self.pes,
            self.metadatas,
            self.config,
            &mut state,
            &self.monitors,
            &self.thread_ids,
            &self.threads,
            self.thread_id,
            &mut self.unwind_stack,
            &mut self.pending_constrained,
            &mut self.unhandled_exception,
            None,
        );
        match fault {
            MonitorFault::ArgumentNull { .. } => exec.throw_builtin(
                &mut self.call_stack,
                BuiltInExceptionKind::ArgumentNullException,
            ),
            MonitorFault::SynchronizationLock { .. } => exec.throw_builtin(
                &mut self.call_stack,
                BuiltInExceptionKind::SynchronizationLockException,
            ),
            other => Err(other.into_forge_error()),
        }
    }

    fn spawn_managed_thread(&self, thread_id: ManagedThreadId, delegate_ref: GcRef) {
        let pes = self.pes;
        let metadatas = self.metadatas;
        let config = self.config;
        let shared = Arc::clone(&self.shared);
        let monitors = self.monitors.clone();
        let thread_ids = Arc::clone(&self.thread_ids);
        let threads = Arc::clone(&self.threads);
        let scope = self.scope;

        scope.spawn(move || {
            let mut worker = ThreadRunner::new(
                pes,
                metadatas,
                config,
                Arc::clone(&shared),
                monitors,
                thread_ids,
                Arc::clone(&threads),
                scope,
                thread_id,
            );
            let run_res = worker
                .prepare_delegate_call(delegate_ref)
                .and_then(|()| worker.run_loop(None, None));
            let completion = match run_res {
                Ok(_) => ThreadCompletion::Normal,
                Err(err) => match worker.unhandled_exception {
                    Some(ex_ref) => ThreadCompletion::UncaughtException(ex_ref),
                    None => ThreadCompletion::HostError(err.to_string()),
                },
            };
            {
                let mut state = lock_unpoisoned(&shared);
                if let ThreadCompletion::UncaughtException(ex_ref) = completion {
                    state.uncaught_thread_exceptions.push(ex_ref);
                }
                state.pinned_worker_roots.remove(&thread_id);
                state.active_worker_threads = state.active_worker_threads.saturating_sub(1);
                state.release_thread_cctors(thread_id, &threads);
            }
            threads.complete_thread(thread_id, completion);
        });
    }

    #[allow(clippy::too_many_lines)]
    fn spawn_task_run(
        &self,
        worker_tid: ManagedThreadId,
        task_ref: GcRef,
        delegate_ref: GcRef,
        result_type: Option<ElementType>,
        unwrap_inner_task: bool,
    ) {
        let pes = self.pes;
        let metadatas = self.metadatas;
        let config = self.config;
        let shared = Arc::clone(&self.shared);
        let monitors = self.monitors.clone();
        let thread_ids = Arc::clone(&self.thread_ids);
        let threads = Arc::clone(&self.threads);
        let scope = self.scope;

        scope.spawn(move || {
            let mut worker = ThreadRunner::new(
                pes,
                metadatas,
                config,
                Arc::clone(&shared),
                monitors,
                thread_ids,
                Arc::clone(&threads),
                scope,
                worker_tid,
            );
            let run_res = worker
                .prepare_delegate_call(delegate_ref)
                .and_then(|()| worker.run_loop(None, None));

            let host_err = match run_res {
                Ok(exec_res) => {
                    if unwrap_inner_task {
                        let inner_ref = match exec_res.return_value {
                            Some(Value::ObjectRef(r)) => Some(r),
                            _ => None,
                        };
                        if let Some(inner_task) = inner_ref {
                            let need_wait = {
                                let state = lock_unpoisoned(&shared);
                                let is_pending = state
                                    .heap
                                    .task_info(inner_task)
                                    .is_ok_and(|(_, st, _, _)| st == TaskState::Pending);
                                if is_pending {
                                    threads.ensure_task_latch(inner_task);
                                }
                                is_pending
                            };
                            let wait_res = if need_wait {
                                threads.wait_task(inner_task)
                            } else {
                                Ok(())
                            };
                            if let Err(err) = wait_res {
                                Some(err.to_string())
                            } else {
                                let mut state = lock_unpoisoned(&shared);
                                let state_mut = &mut *state;
                                match state_mut.heap.task_info(inner_task) {
                                    Ok((_, TaskState::Completed, val, _)) => state_mut
                                        .heap
                                        .complete_task(task_ref, val)
                                        .err()
                                        .map(|e| e.to_string()),
                                    Ok((_, TaskState::Faulted, _, Some(ex_ref))) => state_mut
                                        .heap
                                        .fault_task(task_ref, ex_ref)
                                        .err()
                                        .map(|e| e.to_string()),
                                    Ok((_, TaskState::Canceled, _, opt_ex)) => state_mut
                                        .heap
                                        .cancel_task(task_ref, opt_ex)
                                        .err()
                                        .map(|e| e.to_string()),
                                    Ok(_) => {
                                        let alloc_res = allocate_exception(
                                            &mut state_mut.heap,
                                            &state_mut.types,
                                            TypeId::INVALID_OPERATION_EXCEPTION,
                                            Some("Inner task did not settle cleanly."),
                                        );
                                        match alloc_res {
                                            Ok(ex_ref) => state_mut
                                                .heap
                                                .fault_task(task_ref, ex_ref)
                                                .err()
                                                .map(|e| e.to_string()),
                                            Err(e) => Some(e.to_string()),
                                        }
                                    }
                                    Err(e) => Some(e.to_string()),
                                }
                            }
                        } else {
                            let mut state = lock_unpoisoned(&shared);
                            state
                                .heap
                                .complete_task(task_ref, ManagedValue::Null)
                                .err()
                                .map(|e| e.to_string())
                        }
                    } else {
                        let mut state = lock_unpoisoned(&shared);
                        let managed_res = match (exec_res.return_value, result_type.as_ref()) {
                            (Some(val), Some(res_ty)) => val.into_managed(res_ty),
                            (None, Some(res_ty)) => Ok(default_value_for_element_type(res_ty)),
                            (_, None) => Ok(ManagedValue::Null),
                        };
                        match managed_res {
                            Ok(mv) => state
                                .heap
                                .complete_task(task_ref, mv)
                                .err()
                                .map(|e| e.to_string()),
                            Err(e) => Some(e.to_string()),
                        }
                    }
                }
                Err(err) => {
                    if let Some(ex_ref) = worker.unhandled_exception {
                        let mut state = lock_unpoisoned(&shared);
                        state
                            .heap
                            .fault_task(task_ref, ex_ref)
                            .err()
                            .map(|e| e.to_string())
                    } else {
                        Some(err.to_string())
                    }
                }
            };

            let conts_to_spawn = {
                let mut state = lock_unpoisoned(&shared);
                let mut spawned = Vec::new();
                if let Ok(ready) =
                    state.settle_task_and_collect_continuations(task_ref, &threads, host_err)
                {
                    for cont in ready {
                        if let Ok(tid) = worker.thread_ids.allocate() {
                            state.active_worker_threads =
                                state.active_worker_threads.saturating_add(1);
                            state
                                .pinned_worker_roots
                                .insert(tid, vec![cont.state_machine]);
                            spawned.push((tid, cont));
                        }
                    }
                }
                state.pinned_worker_roots.remove(&worker_tid);
                state.active_worker_threads = state.active_worker_threads.saturating_sub(1);
                state.release_thread_cctors(worker_tid, &threads);
                spawned
            };
            if !conts_to_spawn.is_empty() {
                worker.spawn_continuations(conts_to_spawn);
            }
        });
    }

    fn spawn_task_when_all(
        &self,
        worker_tid: ManagedThreadId,
        combined_task_ref: GcRef,
        input_tasks: Vec<GcRef>,
        result_element_type: Option<ElementType>,
    ) {
        let pes = self.pes;
        let metadatas = self.metadatas;
        let config = self.config;
        let shared = Arc::clone(&self.shared);
        let monitors = self.monitors.clone();
        let thread_ids = Arc::clone(&self.thread_ids);
        let threads = Arc::clone(&self.threads);
        let scope = self.scope;

        scope.spawn(move || {
            let mut host_err: Option<String> = None;
            for &t in &input_tasks {
                let need_wait = {
                    let state = lock_unpoisoned(&shared);
                    let is_pending = state
                        .heap
                        .task_info(t)
                        .is_ok_and(|(_, st, _, _)| st == TaskState::Pending);
                    if is_pending {
                        threads.ensure_task_latch(t);
                    }
                    is_pending
                };
                if need_wait
                    && let Err(err) = threads.wait_task(t)
                    && host_err.is_none()
                {
                    host_err = Some(err.to_string());
                }
            }

            let conts_to_spawn = {
                let mut state = lock_unpoisoned(&shared);
                if host_err.is_none() {
                    let settle_res = settle_when_all_locked(
                        &mut state,
                        metadatas,
                        combined_task_ref,
                        &input_tasks,
                        result_element_type.as_ref(),
                    );
                    if let Err(err) = settle_res {
                        host_err = Some(err.to_string());
                    }
                }
                let mut spawned = Vec::new();
                if let Ok(ready) = state.settle_task_and_collect_continuations(
                    combined_task_ref,
                    &threads,
                    host_err,
                ) {
                    for cont in ready {
                        if let Ok(tid) = thread_ids.allocate() {
                            state.active_worker_threads =
                                state.active_worker_threads.saturating_add(1);
                            state
                                .pinned_worker_roots
                                .insert(tid, vec![cont.state_machine]);
                            spawned.push((tid, cont));
                        }
                    }
                }
                state.pinned_worker_roots.remove(&worker_tid);
                state.active_worker_threads = state.active_worker_threads.saturating_sub(1);
                spawned
            };

            if !conts_to_spawn.is_empty() {
                let spawner = ThreadRunner::new(
                    pes, metadatas, config, shared, monitors, thread_ids, threads, scope,
                    worker_tid,
                );
                spawner.spawn_continuations(conts_to_spawn);
            }
        });
    }
}

fn settle_when_all_locked(
    state: &mut SharedRuntimeState,
    metadatas: &[&Metadata<'_>],
    combined_task_ref: GcRef,
    input_tasks: &[GcRef],
    result_element_type: Option<&ElementType>,
) -> Result<()> {
    let mut first_fault: Option<Option<GcRef>> = None;
    let mut first_cancel: Option<Option<GcRef>> = None;
    let mut results = Vec::with_capacity(input_tasks.len());

    for &t in input_tasks {
        let (_, task_state, result, exception) = state.heap.task_info(t)?;
        match task_state {
            TaskState::Completed => results.push(result),
            TaskState::Faulted => {
                if first_fault.is_none() {
                    first_fault = Some(exception);
                }
            }
            TaskState::Canceled => {
                if first_cancel.is_none() {
                    first_cancel = Some(exception);
                }
            }
            TaskState::Pending => {
                return Err(ForgeError::runtime(
                    575,
                    "Task.WhenAll observed an unsettled non-background Task",
                ));
            }
        }
    }

    if let Some(opt_ex) = first_fault {
        let ex_ref = match opt_ex {
            Some(r) => r,
            None => allocate_exception(
                &mut state.heap,
                &state.types,
                TypeId::INVALID_OPERATION_EXCEPTION,
                Some("One or more tasks faulted."),
            )?,
        };
        state.heap.fault_task(combined_task_ref, ex_ref)?;
    } else if let Some(opt_ex) = first_cancel {
        let ex_ref = match opt_ex {
            Some(r) => r,
            None => allocate_exception(
                &mut state.heap,
                &state.types,
                TypeId::TASK_CANCELED_EXCEPTION,
                Some(BuiltInExceptionKind::TaskCanceledException.default_message()),
            )?,
        };
        state.heap.cancel_task(combined_task_ref, Some(ex_ref))?;
    } else if let Some(elem_ty) = result_element_type {
        let elem_kind =
            element_type_to_array_kind_in_table_multi(&mut state.types, metadatas, elem_ty)?;
        let arr_ref = state.heap.alloc_array_with_elements(elem_kind, results)?;
        state
            .heap
            .complete_task(combined_task_ref, ManagedValue::Object(arr_ref))?;
    } else {
        state
            .heap
            .complete_task(combined_task_ref, ManagedValue::Null)?;
    }
    Ok(())
}

/// Short-lived execution view holding the Level 1 [`SharedRuntimeState`] lock for a single
/// non-blocking `CIL` instruction step.
struct StepExec<'a, 'b> {
    pes: &'b [PeImage<'a>],
    metadatas: &'b [&'b Metadata<'a>],
    config: &'b ExecutionConfig,
    state: &'b mut SharedRuntimeState,
    monitors: &'b MonitorTable,
    thread_ids: &'b ThreadIdAllocator,
    threads: &'b ThreadRegistry,
    thread_id: ManagedThreadId,
    unwind_stack: &'b mut Vec<ActiveUnwind>,
    pending_constrained: &'b mut Option<(usize, MetadataToken)>,
    unhandled_exception: &'b mut Option<GcRef>,
    pending_step_override: Option<StepOutcome>,
    tiered: Option<&'b mut TieredAttachment<'a>>,
    remaining_step_budget: u64,
    jit_steps_consumed: u64,
}

impl<'a, 'b> StepExec<'a, 'b> {
    #[allow(clippy::too_many_arguments)]
    fn new(
        pes: &'b [PeImage<'a>],
        metadatas: &'b [&'b Metadata<'a>],
        config: &'b ExecutionConfig,
        state: &'b mut SharedRuntimeState,
        monitors: &'b MonitorTable,
        thread_ids: &'b ThreadIdAllocator,
        threads: &'b ThreadRegistry,
        thread_id: ManagedThreadId,
        unwind_stack: &'b mut Vec<ActiveUnwind>,
        pending_constrained: &'b mut Option<(usize, MetadataToken)>,
        unhandled_exception: &'b mut Option<GcRef>,
        tiered: Option<&'b mut TieredAttachment<'a>>,
    ) -> Self {
        Self {
            pes,
            metadatas,
            config,
            state,
            monitors,
            thread_ids,
            threads,
            thread_id,
            unwind_stack,
            pending_constrained,
            unhandled_exception,
            pending_step_override: None,
            tiered,
            remaining_step_budget: config.max_steps,
            jit_steps_consumed: 0,
        }
    }

    const fn with_remaining_step_budget(mut self, remaining_step_budget: u64) -> Self {
        self.remaining_step_budget = remaining_step_budget;
        self
    }

    const fn jit_steps_consumed(&self) -> u64 {
        self.jit_steps_consumed
    }

    fn current_asm_idx(&self, call_stack: &[CallFrame]) -> usize {
        call_stack.last().map_or(0, |f| {
            unscope_token(f.method_token(), self.metadatas.len()).0
        })
    }

    fn current_metadata(&self, call_stack: &[CallFrame]) -> &'b Metadata<'a> {
        let idx = self.current_asm_idx(call_stack);
        self.metadatas[idx]
    }

    fn maybe_collect_garbage(
        &mut self,
        call_stack: &[CallFrame],
        extra_roots: &[GcRef],
    ) -> Result<()> {
        self.maybe_collect_garbage_for_bytes(call_stack, extra_roots, 0)
    }

    fn maybe_collect_garbage_for_bytes(
        &mut self,
        call_stack: &[CallFrame],
        extra_roots: &[GcRef],
        needed_bytes: usize,
    ) -> Result<()> {
        struct ImmediateGcGuard<'t> {
            threads: &'t ThreadRegistry,
            tid: ManagedThreadId,
        }
        impl Drop for ImmediateGcGuard<'_> {
            fn drop(&mut self) {
                self.threads.gc_safepoint().finish_gc(self.tid);
            }
        }
        let needs_gc = self.state.heap.should_collect()
            || (needed_bytes > 0 && self.state.heap.would_exceed_bytes(needed_bytes));
        if !needs_gc {
            return Ok(());
        }
        // Fast path: if all other registered CIL threads are already parked/at-safepoint
        // (including single-threaded execution), collect immediately in-place under Level 1!
        // Otherwise, `ThreadRunner::run_loop` triggers full stop-the-world safepoint GC as
        // soon as this step releases Level 1 (`F-03`).
        let Some(mut roots) = self
            .threads
            .gc_safepoint()
            .try_begin_immediate_gc(self.thread_id)
        else {
            return Ok(());
        };
        let _guard = ImmediateGcGuard {
            threads: self.threads,
            tid: self.thread_id,
        };
        for frame in call_stack {
            frame.collect_roots(&mut roots);
        }
        for plan in self.unwind_stack.iter() {
            roots.push(plan.exception_ref());
        }
        if let Some(ex) = *self.unhandled_exception {
            roots.push(ex);
        }
        self.state.collect_shared_roots(&mut roots);
        roots.extend_from_slice(extra_roots);
        let _ = self.state.heap.collect(&roots)?;
        let heap = &self.state.heap;
        self.monitors.release_dead_objects(|r| heap.is_live(r));
        Ok(())
    }

    fn trigger_cctor_if_needed(
        &mut self,
        call_stack: &mut Vec<CallFrame>,
        caller_pc: usize,
        type_id: TypeId,
        current_method: Option<MetadataToken>,
    ) -> Result<bool> {
        match self.state.statics.cctor_state(type_id) {
            CctorState::Initialized => return Ok(false),
            CctorState::Running => {
                if self.state.cctor_owners.get(&type_id) == Some(&self.thread_id) {
                    return Ok(false);
                }
                self.pending_step_override = Some(StepOutcome::Block(BlockingAction::WaitCctor {
                    type_id,
                    rewind_pc: caller_pc,
                }));
                return Ok(true);
            }
            CctorState::Uninitialized => {}
        }
        let Some(cctor_tok) = self.state.statics.needs_cctor(&self.state.types, type_id) else {
            return Ok(false);
        };
        if current_method == Some(cctor_tok) {
            return Ok(false);
        }
        if call_stack.len() >= self.config.max_call_depth {
            return Err(ForgeError::runtime(
                514,
                format!(
                    "maximum call depth ({}) exceeded entering .cctor {cctor_tok}",
                    self.config.max_call_depth
                ),
            ));
        }
        // Rewind caller PC so the instruction re-executes immediately after `.cctor` returns.
        current_frame_mut(call_stack)?.set_pc(caller_pc);
        self.state.statics.mark_cctor_running(type_id);
        self.state.cctor_owners.insert(type_id, self.thread_id);
        self.threads.register_cctor(type_id);
        let cctor_frame = self
            .prepare_frame(cctor_tok, Vec::new())?
            .with_completion(FrameCompletion::MarkCctorInitialized(type_id));
        call_stack.push(cctor_frame);
        Ok(true)
    }

    #[allow(clippy::too_many_lines)]
    fn step_instruction(
        &mut self,
        call_stack: &mut Vec<CallFrame>,
        caller_pc: usize,
        compiled_inst: CompiledInstruction,
    ) -> Result<StepOutcome> {
        let inst = compiled_inst.decoded.instruction;
        let offset = compiled_inst.decoded.offset;

        match inst {
            Instruction::Nop
            | Instruction::ReadOnly
            | Instruction::Volatile
            | Instruction::Tail => {}
            Instruction::Dup => {
                let val = current_frame_mut(call_stack)?.peek()?;
                let copied = self.clone_value_type_if_needed(call_stack, val)?;
                current_frame_mut(call_stack)?.push(copied)?;
            }
            Instruction::Pop => {
                let frame = current_frame_mut(call_stack)?;
                let _ = frame.pop()?;
            }
            Instruction::LdNull => {
                let frame = current_frame_mut(call_stack)?;
                frame.push(Value::Null)?;
            }
            Instruction::LdcI4(v) => {
                let frame = current_frame_mut(call_stack)?;
                frame.push(Value::I32(v))?;
            }
            Instruction::LdcI8(v) => {
                let frame = current_frame_mut(call_stack)?;
                frame.push(Value::I64(v))?;
            }
            Instruction::LdcR4(bits) => {
                let frame = current_frame_mut(call_stack)?;
                frame.push(Value::F32(bits))?;
            }
            Instruction::LdcR8(bits) => {
                let frame = current_frame_mut(call_stack)?;
                frame.push(Value::F64(bits))?;
            }
            Instruction::LdStr(token) => {
                let gc_ref = self.resolve_user_string(call_stack, token)?;
                let frame = current_frame_mut(call_stack)?;
                frame.push(Value::ObjectRef(gc_ref))?;
            }
            Instruction::LdArg(idx) => {
                let (val, is_this) = {
                    let frame = current_frame_mut(call_stack)?;
                    (frame.load_arg(idx)?, idx == 0 && frame.has_this())
                };
                let loaded = if is_this {
                    val
                } else {
                    self.clone_value_type_if_needed(call_stack, val)?
                };
                current_frame_mut(call_stack)?.push(loaded)?;
            }
            Instruction::LdArgA(idx) => {
                let frame_idx = call_stack.len().saturating_sub(1);
                let frame = current_frame_mut(call_stack)?;
                frame.push(Value::FrameArgRef(frame_idx, idx))?;
            }
            Instruction::StArg(idx) => {
                let frame = current_frame_mut(call_stack)?;
                let val = frame.pop()?;
                frame.store_arg(idx, val)?;
            }
            Instruction::LdLoc(idx) => {
                let val = current_frame_mut(call_stack)?.load_local(idx)?;
                let loaded = self.clone_value_type_if_needed(call_stack, val)?;
                current_frame_mut(call_stack)?.push(loaded)?;
            }
            Instruction::LdLocA(idx) => {
                let frame_idx = call_stack.len().saturating_sub(1);
                let frame = current_frame_mut(call_stack)?;
                frame.push(Value::FrameLocalRef(frame_idx, idx))?;
            }
            Instruction::StLoc(idx) => {
                let frame = current_frame_mut(call_stack)?;
                let val = frame.pop()?;
                frame.store_local(idx, val)?;
            }
            Instruction::LdIndI1
            | Instruction::LdIndU1
            | Instruction::LdIndI2
            | Instruction::LdIndU2
            | Instruction::LdIndI4
            | Instruction::LdIndU4
            | Instruction::LdIndI8
            | Instruction::LdIndI
            | Instruction::LdIndR4
            | Instruction::LdIndR8
            | Instruction::LdIndRef => {
                self.execute_ldind(call_stack, inst, offset)?;
            }
            Instruction::StIndRef
            | Instruction::StIndI1
            | Instruction::StIndI2
            | Instruction::StIndI4
            | Instruction::StIndI8
            | Instruction::StIndR4
            | Instruction::StIndR8
            | Instruction::StIndI => {
                self.execute_stind(call_stack, inst, offset)?;
            }
            Instruction::Add
            | Instruction::Sub
            | Instruction::Mul
            | Instruction::AddOvf
            | Instruction::AddOvfUn
            | Instruction::SubOvf
            | Instruction::SubOvfUn
            | Instruction::MulOvf
            | Instruction::MulOvfUn
            | Instruction::Div
            | Instruction::DivUn
            | Instruction::Rem
            | Instruction::RemUn
            | Instruction::And
            | Instruction::Or
            | Instruction::Xor
            | Instruction::Shl
            | Instruction::Shr
            | Instruction::ShrUn => {
                let (lhs, rhs) = {
                    let frame = current_frame_mut(call_stack)?;
                    let rhs = frame.pop()?;
                    let lhs = frame.pop()?;
                    (lhs, rhs)
                };
                match eval_binary_arithmetic(inst, lhs, rhs, offset) {
                    Ok(result) => current_frame_mut(call_stack)?.push(result)?,
                    Err(ArithError::DivideByZero) => {
                        self.throw_builtin(
                            call_stack,
                            BuiltInExceptionKind::DivideByZeroException,
                        )?;
                    }
                    Err(ArithError::Overflow) => {
                        self.throw_builtin(call_stack, BuiltInExceptionKind::OverflowException)?;
                    }
                    Err(ArithError::Fatal(err)) => return Err(err),
                }
            }
            Instruction::Neg => {
                let frame = current_frame_mut(call_stack)?;
                let val = frame.pop()?;
                let result = match val {
                    Value::I32(v) => Value::I32(v.wrapping_neg()),
                    Value::I64(v) => Value::I64(v.wrapping_neg()),
                    Value::F32(bits) => Value::from_f32(-f32::from_bits(bits)),
                    Value::F64(bits) => Value::from_f64(-f64::from_bits(bits)),
                    other => {
                        return Err(ForgeError::runtime(
                            521,
                            format!("neg requires numeric operand, found {other}"),
                        )
                        .with_context(format!("offset=0x{offset:04X}")));
                    }
                };
                frame.push(result)?;
            }
            Instruction::Not => {
                let frame = current_frame_mut(call_stack)?;
                let val = frame.pop()?;
                let result = match val {
                    Value::I32(v) => Value::I32(!v),
                    Value::I64(v) => Value::I64(!v),
                    other => {
                        return Err(ForgeError::runtime(
                            521,
                            format!("not requires int32 or int64 operand, found {other}"),
                        )
                        .with_context(format!("offset=0x{offset:04X}")));
                    }
                };
                frame.push(result)?;
            }
            Instruction::Ceq
            | Instruction::Cgt
            | Instruction::CgtUn
            | Instruction::Clt
            | Instruction::CltUn => {
                let frame = current_frame_mut(call_stack)?;
                let rhs = frame.pop()?;
                let lhs = frame.pop()?;
                let flag = eval_comparison(inst, lhs, rhs, offset)?;
                frame.push(Value::I32(i32::from(flag)))?;
            }
            Instruction::ConvI1
            | Instruction::ConvI2
            | Instruction::ConvI4
            | Instruction::ConvI8
            | Instruction::ConvR4
            | Instruction::ConvR8
            | Instruction::ConvRUn
            | Instruction::ConvU1
            | Instruction::ConvU2
            | Instruction::ConvU4
            | Instruction::ConvU8
            | Instruction::ConvI
            | Instruction::ConvU => {
                let frame = current_frame_mut(call_stack)?;
                let val = frame.pop()?;
                let converted = eval_conversion(inst, val, offset)?;
                frame.push(converted)?;
            }
            Instruction::Br(_) => {
                let target_index = require_branch_target(compiled_inst)?;
                let frame = current_frame_mut(call_stack)?;
                frame.set_pc(target_index);
            }
            Instruction::BrFalse(_) => {
                let target_index = require_branch_target(compiled_inst)?;
                let frame = current_frame_mut(call_stack)?;
                let cond = frame.pop()?;
                if !cond.is_truthy() {
                    frame.set_pc(target_index);
                }
            }
            Instruction::BrTrue(_) => {
                let target_index = require_branch_target(compiled_inst)?;
                let frame = current_frame_mut(call_stack)?;
                let cond = frame.pop()?;
                if cond.is_truthy() {
                    frame.set_pc(target_index);
                }
            }
            Instruction::Beq(_)
            | Instruction::Bge(_)
            | Instruction::Bgt(_)
            | Instruction::Ble(_)
            | Instruction::Blt(_)
            | Instruction::BneUn(_)
            | Instruction::BgeUn(_)
            | Instruction::BgtUn(_)
            | Instruction::BleUn(_)
            | Instruction::BltUn(_) => {
                let target_index = require_branch_target(compiled_inst)?;
                let frame = current_frame_mut(call_stack)?;
                let rhs = frame.pop()?;
                let lhs = frame.pop()?;
                if eval_branch_condition(inst, lhs, rhs, offset)? {
                    frame.set_pc(target_index);
                }
            }
            Instruction::Switch(_) => {
                let (method_token, idx_val) = {
                    let frame = current_frame_mut(call_stack)?;
                    let idx_val = frame.pop()?;
                    (frame.method_token(), idx_val)
                };
                let raw_idx = idx_val.expect_i32("switch")?;
                if let Some((start, len)) = compiled_inst.switch_range
                    && let Ok(case_idx) = usize::try_from(raw_idx.cast_unsigned())
                    && case_idx < len
                {
                    let target_pc = {
                        let compiled = self.compiled_method(method_token)?;
                        compiled
                            .switch_targets
                            .get(start + case_idx)
                            .copied()
                            .ok_or_else(|| {
                                ForgeError::runtime(
                                    520,
                                    "switch target index out of compiled jump-table bounds",
                                )
                                .with_context(format!("offset=0x{offset:04X}, case={case_idx}"))
                            })?
                    };
                    current_frame_mut(call_stack)?.set_pc(target_pc);
                }
            }
            Instruction::Call(token) => {
                self.execute_call(call_stack, caller_pc, token, offset)?;
            }
            Instruction::CallVirt(token) => {
                self.execute_callvirt(call_stack, caller_pc, token, offset)?;
            }
            Instruction::LdObj(token) => {
                self.execute_ldobj(call_stack, token, offset)?;
            }
            Instruction::NewObj(token) => {
                self.execute_newobj(call_stack, caller_pc, token, offset)?;
            }
            Instruction::CastClass(token) => {
                self.execute_type_check(call_stack, token, true, offset)?;
            }
            Instruction::IsInst(token) => {
                self.execute_type_check(call_stack, token, false, offset)?;
            }
            Instruction::LdFld(token) => {
                self.execute_ldfld(call_stack, token, offset)?;
            }
            Instruction::LdFldA(token) => {
                self.execute_ldflda(call_stack, token, offset)?;
            }
            Instruction::StFld(token) => {
                self.execute_stfld(call_stack, token, offset)?;
            }
            Instruction::LdSFld(token) => {
                self.execute_ldsfld(call_stack, caller_pc, token, offset)?;
            }
            Instruction::LdSFldA(token) => {
                self.execute_ldsflda(call_stack, caller_pc, token, offset)?;
            }
            Instruction::StSFld(token) => {
                self.execute_stsfld(call_stack, caller_pc, token, offset)?;
            }
            Instruction::StObj(token) => {
                self.execute_stobj(call_stack, token, offset)?;
            }
            Instruction::NewArr(token) => {
                self.execute_newarr(call_stack, token, offset)?;
            }
            Instruction::LdLen => {
                let arr_val = current_frame_mut(call_stack)?.pop()?;
                let Some(arr_ref) = self.expect_non_null_or_throw(call_stack, arr_val, "ldlen")?
                else {
                    return Ok(StepOutcome::Continue);
                };
                let (_, len) = self.state.heap.array_info(arr_ref)?;
                let len_i32 = i32::try_from(len).map_err(|_| {
                    ForgeError::runtime(541, "array length exceeds int32 range")
                        .with_context(format!("offset=0x{offset:04X}"))
                })?;
                current_frame_mut(call_stack)?.push(Value::I32(len_i32))?;
            }
            Instruction::LdElemA(token) => {
                self.execute_ldelema(call_stack, token, offset)?;
            }
            Instruction::LdElemI1
            | Instruction::LdElemU1
            | Instruction::LdElemI2
            | Instruction::LdElemU2
            | Instruction::LdElemI4
            | Instruction::LdElemU4
            | Instruction::LdElemI8
            | Instruction::LdElemI
            | Instruction::LdElemR4
            | Instruction::LdElemR8
            | Instruction::LdElemRef => {
                self.execute_ldelem(call_stack, inst, offset)?;
            }
            Instruction::StElemI
            | Instruction::StElemI1
            | Instruction::StElemI2
            | Instruction::StElemI4
            | Instruction::StElemI8
            | Instruction::StElemR4
            | Instruction::StElemR8
            | Instruction::StElemRef => {
                self.execute_stelem(call_stack, inst, offset)?;
            }
            Instruction::LdElem(token) => {
                self.execute_ldelem_typed(call_stack, token, offset)?;
            }
            Instruction::StElem(token) => {
                self.execute_stelem_typed(call_stack, token, offset)?;
            }
            Instruction::Throw => {
                self.execute_throw(call_stack)?;
            }
            Instruction::Rethrow => {
                self.execute_rethrow(call_stack, offset)?;
            }
            Instruction::Leave(_) => {
                self.execute_leave(call_stack, compiled_inst, offset)?;
            }
            Instruction::EndFinally => {
                self.execute_endfinally(call_stack, offset)?;
            }
            Instruction::EndFilter => {
                self.execute_endfilter(call_stack, offset)?;
            }
            Instruction::Box(token) => {
                self.execute_box(call_stack, token, offset)?;
            }
            Instruction::UnboxAny(token) => {
                self.execute_unbox_any(call_stack, token, offset)?;
            }
            Instruction::LdToken(token) => {
                self.execute_ldtoken(call_stack, token, offset)?;
            }
            Instruction::LdFtn(token) => {
                self.execute_ldftn(call_stack, token, offset)?;
            }
            Instruction::LdVirtFtn(token) => {
                self.execute_ldvirtftn(call_stack, token, offset)?;
            }
            Instruction::InitObj(token) => {
                self.execute_initobj(call_stack, token, offset)?;
            }
            Instruction::Constrained(token) => {
                let asm_idx = self.current_asm_idx(call_stack);
                *self.pending_constrained = Some((asm_idx, token));
            }
            Instruction::Ret => {
                return self.execute_ret(call_stack);
            }
        }

        if let Some(override_outcome) = self.pending_step_override.take() {
            return Ok(override_outcome);
        }
        Ok(StepOutcome::Continue)
    }

    #[allow(clippy::too_many_lines)]
    fn execute_newobj(
        &mut self,
        call_stack: &mut Vec<CallFrame>,
        caller_pc: usize,
        token: MetadataToken,
        offset: usize,
    ) -> Result<()> {
        let asm_idx = self.current_asm_idx(call_stack);
        let cur_metadata = self.metadatas[asm_idx];
        match token.table() {
            Some(TableId::MethodDef) => {
                let scoped_tok = scope_token(asm_idx, token)?;
                let type_id = self.state.types.method_owner(scoped_tok).ok_or_else(|| {
                    ForgeError::runtime(
                        546,
                        format!("newobj target {scoped_tok} has no declaring TypeDef"),
                    )
                    .with_context(format!("offset=0x{offset:04X}"))
                })?;

                // Delegate constructor (`newobj MyDelegate::.ctor(object, native int)`).
                if self.state.types.is_subtype_of(type_id, TypeId::DELEGATE) {
                    return self.execute_delegate_newobj(call_stack, type_id, offset);
                }

                self.instantiate_and_call_ctor(
                    call_stack,
                    caller_pc,
                    type_id,
                    scoped_tok,
                    Vec::new(),
                    offset,
                )
            }
            Some(TableId::MemberRef) => {
                let member_ref = cur_metadata.member_ref(token.row_index())?;
                let sig = MethodSig::parse(member_ref.signature)?;
                match member_ref.class.table() {
                    Some(TableId::TypeRef) => {
                        // Cross-assembly user class/struct/delegate constructor resolution!
                        if let Ok(user_type_id) = self.state.types.resolve_type_token_in_assemblies(
                            asm_idx,
                            member_ref.class,
                            self.metadatas,
                        ) && self.state.types.get(user_type_id)?.token.is_some()
                        {
                            if self
                                .state
                                .types
                                .is_subtype_of(user_type_id, TypeId::DELEGATE)
                                && member_ref.name == ".ctor"
                            {
                                return self.execute_delegate_newobj(
                                    call_stack,
                                    user_type_id,
                                    offset,
                                );
                            }
                            let ctor_token = self
                                .state
                                .types
                                .find_method_on_type(user_type_id, member_ref.name, &sig)
                                .ok_or_else(|| {
                                    ForgeError::runtime(
                                        531,
                                        format!(
                                            "cannot resolve cross-assembly constructor `{}` on {user_type_id}",
                                            member_ref.name
                                        ),
                                    )
                                    .with_context(format!("token={token}, offset=0x{offset:04X}"))
                                })?;
                            return self.instantiate_and_call_ctor(
                                call_stack,
                                caller_pc,
                                user_type_id,
                                ctor_token,
                                Vec::new(),
                                offset,
                            );
                        }

                        let tr = cur_metadata.type_ref(member_ref.class.row_index())?;
                        if tr.type_namespace == "System"
                            && tr.type_name == "Object"
                            && member_ref.name == ".ctor"
                            && sig.params.is_empty()
                        {
                            self.maybe_collect_garbage(call_stack, &[])?;
                            let obj_ref =
                                self.state.heap.alloc_instance(TypeId::OBJECT, Vec::new())?;
                            current_frame_mut(call_stack)?.push(Value::ObjectRef(obj_ref))?;
                            return Ok(());
                        }
                        if member_ref.name == ".ctor"
                            && matches!(
                                (tr.type_namespace, tr.type_name),
                                ("System", "Action") | ("System.Threading", "ThreadStart")
                            )
                        {
                            return self.execute_delegate_newobj(
                                call_stack,
                                TypeId::ACTION,
                                offset,
                            );
                        }
                        if tr.type_namespace == "System.Threading"
                            && tr.type_name == "Thread"
                            && member_ref.name == ".ctor"
                            && sig.params.len() == 1
                        {
                            return self.execute_thread_newobj(call_stack, offset);
                        }
                        if member_ref.name == ".ctor"
                            && let Some(ex_kind) = BuiltInExceptionKind::from_namespace_and_name(
                                tr.type_namespace,
                                tr.type_name,
                            )
                        {
                            return self.execute_builtin_exception_newobj(
                                call_stack,
                                ex_kind,
                                &sig.params,
                                offset,
                            );
                        }
                        if member_ref.name == ".ctor"
                            && self.try_dispatch_tcp_newobj(
                                call_stack,
                                tr.type_namespace,
                                tr.type_name,
                                &sig,
                                offset,
                            )?
                        {
                            return Ok(());
                        }
                        if member_ref.name == ".ctor"
                            && tr.type_namespace == "System.Threading"
                            && tr.type_name == "PeriodicTimer"
                            && self.try_dispatch_periodic_timer_newobj(call_stack, &sig)?
                        {
                            return Ok(());
                        }
                        if member_ref.name == ".ctor"
                            && self.try_dispatch_p31c_sync_newobj(
                                call_stack,
                                tr.type_namespace,
                                tr.type_name,
                                &sig,
                            )?
                        {
                            return Ok(());
                        }
                        if member_ref.name == ".ctor"
                            && self.try_dispatch_async_newobj(
                                call_stack,
                                tr.type_namespace,
                                tr.type_name,
                                &sig,
                                offset,
                            )?
                        {
                            return Ok(());
                        }
                        if member_ref.name == ".ctor"
                            && tr.type_namespace == "System.IO.Compression"
                            && matches!(tr.type_name, "GZipStream" | "DeflateStream")
                        {
                            let kind = if tr.type_name == "GZipStream" {
                                CompressionStreamKind::GZip
                            } else {
                                CompressionStreamKind::Deflate
                            };
                            let is_level = matches!(
                                sig.params.get(1),
                                Some(ElementType::ValueType(tok))
                                    if matches!(
                                        self.state.types.resolve_type_token_in_assemblies(asm_idx, *tok, self.metadatas),
                                        Ok(TypeId::COMPRESSION_LEVEL)
                                    )
                            );
                            let core_args = try_pop_core_args(call_stack, sig.params.len())?;
                            let outcome = self.run_corelib(call_stack, |ctx| {
                                dispatch_compression_stream_newobj(
                                    ctx, kind, is_level, &sig, &core_args,
                                )
                            })?;
                            if self.apply_corelib_outcome(call_stack, outcome)? {
                                return Ok(());
                            }
                        }
                        if member_ref.name == ".ctor" {
                            let core_args = try_pop_core_args(call_stack, sig.params.len())?;
                            let outcome = self.run_corelib(call_stack, |ctx| {
                                dispatch_newobj(
                                    ctx,
                                    tr.type_namespace,
                                    tr.type_name,
                                    &sig,
                                    &core_args,
                                )
                            })?;
                            if tr.type_namespace == "System.Diagnostics.Metrics"
                                && tr.type_name == "Meter"
                                && let CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                                    meter_ref,
                                ))) = &outcome
                                && !self.state.active_meters.contains(meter_ref)
                            {
                                self.state.active_meters.push(*meter_ref);
                            }
                            if self.apply_corelib_outcome(call_stack, outcome)? {
                                return Ok(());
                            }
                        }
                        Err(ForgeError::runtime(
                            531,
                            format!(
                                "unsupported external newobj target: {}.{}::{} (params={:?})",
                                tr.type_namespace, tr.type_name, member_ref.name, sig.params
                            ),
                        )
                        .with_context(format!("token={token}, offset=0x{offset:04X}")))
                    }
                    Some(TableId::TypeSpec | TableId::TypeDef) => {
                        let (cur_type_args, cur_method_args) = {
                            let frame = current_frame_mut(call_stack)?;
                            (frame.type_args().to_vec(), frame.method_args().to_vec())
                        };
                        let owner_type_id = self
                            .state
                            .types
                            .resolve_type_token_in_context_in_assemblies(
                                asm_idx,
                                member_ref.class,
                                self.metadatas,
                                &cur_type_args,
                                &cur_method_args,
                            )?;
                        self.state
                            .statics
                            .ensure_type(self.state.types.get(owner_type_id)?);

                        if self.state.types.get(owner_type_id)?.generic_def
                            == Some(TypeId::TASK_COMPLETION_SOURCE_OF_T)
                            && member_ref.name == ".ctor"
                        {
                            self.execute_tcs_of_t_newobj(call_stack, owner_type_id, &sig)?;
                            return Ok(());
                        }

                        if self.state.types.get(owner_type_id)?.generic_def
                            == Some(TypeId::VALUE_TASK_OF_T)
                            && member_ref.name == ".ctor"
                        {
                            let res_ty = self
                                .state
                                .types
                                .get(owner_type_id)?
                                .generic_type_args
                                .first()
                                .cloned()
                                .unwrap_or(ElementType::Object);
                            let closed_task_id = self
                                .state
                                .types
                                .instantiate_generic_type_by_id_in_assemblies(
                                    TypeId::TASK_OF_T,
                                    vec![res_ty.clone()],
                                    self.metadatas,
                                )?;
                            let core_args = pop_core_args(call_stack, sig.params.len())?;
                            let outcome = self.run_corelib(call_stack, |ctx| {
                                dispatch_value_task_of_t_ctor(
                                    ctx,
                                    closed_task_id,
                                    &res_ty,
                                    &sig,
                                    &core_args,
                                )
                            })?;
                            if self.apply_corelib_outcome(call_stack, outcome)? {
                                return Ok(());
                            }
                        }

                        if self.state.types.get(owner_type_id)?.generic_def == Some(TypeId::LIST)
                            && member_ref.name == ".ctor"
                        {
                            let elem_ty = self
                                .state.types
                                .get(owner_type_id)?
                                .generic_type_args
                                .first()
                                .cloned()
                                .ok_or_else(|| {
                                    ForgeError::runtime(
                                        546,
                                        "List<T> instantiation missing generic element type argument",
                                    )
                                })?;
                            let elem_kind = self.element_type_to_array_kind(&elem_ty)?;
                            let core_args = pop_core_args(call_stack, sig.params.len())?;
                            let outcome = self.run_corelib(call_stack, |ctx| {
                                dispatch_list_newobj(
                                    ctx,
                                    owner_type_id,
                                    elem_kind,
                                    &sig,
                                    &core_args,
                                )
                            })?;
                            if self.apply_corelib_outcome(call_stack, outcome)? {
                                return Ok(());
                            }
                        }

                        if self.state.types.get(owner_type_id)?.generic_def
                            == Some(TypeId::DICTIONARY)
                            && member_ref.name == ".ctor"
                        {
                            let core_args = pop_core_args(call_stack, sig.params.len())?;
                            let outcome = self.run_corelib(call_stack, |ctx| {
                                dispatch_dictionary_newobj(ctx, owner_type_id, &sig, &core_args)
                            })?;
                            if self.apply_corelib_outcome(call_stack, outcome)? {
                                return Ok(());
                            }
                        }

                        if self.state.types.get(owner_type_id)?.generic_def
                            == Some(TypeId::HASH_SET)
                            && member_ref.name == ".ctor"
                        {
                            let elem_ty = self
                                .state
                                .types
                                .get(owner_type_id)?
                                .generic_type_args
                                .first()
                                .cloned()
                                .unwrap_or(ElementType::Object);
                            let elem_kind = self.element_type_to_array_kind(&elem_ty)?;
                            let first_is_enumerable = matches!(
                                sig.params.first(),
                                Some(ElementType::GenericInst { generic_type, .. })
                                    if self
                                        .state
                                        .types
                                        .resolve_type_token_in_assemblies(asm_idx, *generic_type, self.metadatas)
                                        .ok()
                                        == Some(TypeId::IENUMERABLE_OF_T)
                            );
                            if first_is_enumerable && matches!(sig.params.len(), 1 | 2) {
                                let (seq_val, comparer_opt) = if sig.params.len() == 2 {
                                    let caller = current_frame_mut(call_stack)?;
                                    let cmp_val = caller.pop()?;
                                    let seq = caller.pop()?;
                                    let cmp = match cmp_val {
                                        Value::ObjectRef(r) => Some(r),
                                        _ => None,
                                    };
                                    (seq, cmp)
                                } else {
                                    (current_frame_mut(call_stack)?.pop()?, None)
                                };
                                let Value::ObjectRef(seq_ref) = seq_val else {
                                    return self.throw_builtin_with_message(
                                        call_stack,
                                        BuiltInExceptionKind::ArgumentNullException,
                                        Some("Value cannot be null. (Parameter 'collection')"),
                                    );
                                };
                                let task = LinqTask::with_root(LinqCont::TerminalStart {
                                    state: TerminalState::ToHashSet {
                                        set_type_id: owner_type_id,
                                        elem_type: elem_ty,
                                        elem_kind,
                                        comparer: comparer_opt,
                                        items: Vec::new(),
                                    },
                                });
                                let _ = self.drive_linq_continuation(
                                    call_stack,
                                    task,
                                    DriveStart::GetEnumerator(seq_ref),
                                )?;
                                return Ok(());
                            }
                            let core_args = pop_core_args(call_stack, sig.params.len())?;
                            let outcome = self.run_corelib(call_stack, |ctx| {
                                dispatch_hash_set_newobj(
                                    ctx,
                                    owner_type_id,
                                    elem_kind,
                                    &sig,
                                    &core_args,
                                )
                            })?;
                            if self.apply_corelib_outcome(call_stack, outcome)? {
                                return Ok(());
                            }
                        }

                        if self.state.types.get(owner_type_id)?.generic_def == Some(TypeId::QUEUE)
                            && member_ref.name == ".ctor"
                        {
                            let elem_ty = self
                                .state
                                .types
                                .get(owner_type_id)?
                                .generic_type_args
                                .first()
                                .cloned()
                                .unwrap_or(ElementType::Object);
                            let elem_kind = self.element_type_to_array_kind(&elem_ty)?;
                            if matches!(sig.params.as_slice(), [ElementType::GenericInst { .. }]) {
                                let seq_val = current_frame_mut(call_stack)?.pop()?;
                                let Value::ObjectRef(seq_ref) = seq_val else {
                                    return self.throw_builtin_with_message(
                                        call_stack,
                                        BuiltInExceptionKind::ArgumentNullException,
                                        Some("Value cannot be null. (Parameter 'collection')"),
                                    );
                                };
                                let task = LinqTask::with_root(LinqCont::TerminalStart {
                                    state: TerminalState::ToQueue {
                                        queue_type_id: owner_type_id,
                                        elem_type: elem_ty,
                                        elem_kind,
                                        items: Vec::new(),
                                    },
                                });
                                let _ = self.drive_linq_continuation(
                                    call_stack,
                                    task,
                                    DriveStart::GetEnumerator(seq_ref),
                                )?;
                                return Ok(());
                            }
                            let core_args = pop_core_args(call_stack, sig.params.len())?;
                            let outcome = self.run_corelib(call_stack, |ctx| {
                                dispatch_queue_newobj(
                                    ctx,
                                    owner_type_id,
                                    elem_kind,
                                    &sig,
                                    &core_args,
                                )
                            })?;
                            if self.apply_corelib_outcome(call_stack, outcome)? {
                                return Ok(());
                            }
                        }

                        if self.state.types.get(owner_type_id)?.generic_def == Some(TypeId::STACK)
                            && member_ref.name == ".ctor"
                        {
                            let elem_ty = self
                                .state
                                .types
                                .get(owner_type_id)?
                                .generic_type_args
                                .first()
                                .cloned()
                                .unwrap_or(ElementType::Object);
                            let elem_kind = self.element_type_to_array_kind(&elem_ty)?;
                            if matches!(sig.params.as_slice(), [ElementType::GenericInst { .. }]) {
                                let seq_val = current_frame_mut(call_stack)?.pop()?;
                                let Value::ObjectRef(seq_ref) = seq_val else {
                                    return self.throw_builtin_with_message(
                                        call_stack,
                                        BuiltInExceptionKind::ArgumentNullException,
                                        Some("Value cannot be null. (Parameter 'collection')"),
                                    );
                                };
                                let task = LinqTask::with_root(LinqCont::TerminalStart {
                                    state: TerminalState::ToStack {
                                        stack_type_id: owner_type_id,
                                        elem_type: elem_ty,
                                        elem_kind,
                                        items: Vec::new(),
                                    },
                                });
                                let _ = self.drive_linq_continuation(
                                    call_stack,
                                    task,
                                    DriveStart::GetEnumerator(seq_ref),
                                )?;
                                return Ok(());
                            }
                            let core_args = pop_core_args(call_stack, sig.params.len())?;
                            let outcome = self.run_corelib(call_stack, |ctx| {
                                dispatch_stack_newobj(
                                    ctx,
                                    owner_type_id,
                                    elem_kind,
                                    &sig,
                                    &core_args,
                                )
                            })?;
                            if self.apply_corelib_outcome(call_stack, outcome)? {
                                return Ok(());
                            }
                        }

                        if self.state.types.get(owner_type_id)?.generic_def
                            == Some(TypeId::CONCURRENT_DICTIONARY)
                            && member_ref.name == ".ctor"
                        {
                            let core_args = pop_core_args(call_stack, sig.params.len())?;
                            let outcome = self.run_corelib(call_stack, |ctx| {
                                dispatch_concurrent_dict_newobj(
                                    ctx,
                                    owner_type_id,
                                    &sig,
                                    &core_args,
                                )
                            })?;
                            if self.apply_corelib_outcome(call_stack, outcome)? {
                                return Ok(());
                            }
                        }

                        if self.state.types.get(owner_type_id)?.generic_def
                            == Some(TypeId::CONCURRENT_QUEUE)
                            && member_ref.name == ".ctor"
                        {
                            let elem_ty = self
                                .state
                                .types
                                .get(owner_type_id)?
                                .generic_type_args
                                .first()
                                .cloned()
                                .unwrap_or(ElementType::Object);
                            let elem_kind = self.element_type_to_array_kind(&elem_ty)?;
                            if matches!(sig.params.as_slice(), [ElementType::GenericInst { .. }]) {
                                let seq_val = current_frame_mut(call_stack)?.pop()?;
                                let Value::ObjectRef(seq_ref) = seq_val else {
                                    return self.throw_builtin_with_message(
                                        call_stack,
                                        BuiltInExceptionKind::ArgumentNullException,
                                        Some("Value cannot be null. (Parameter 'collection')"),
                                    );
                                };
                                let task = LinqTask::with_root(LinqCont::TerminalStart {
                                    state: TerminalState::ToConcurrentQueue {
                                        queue_type_id: owner_type_id,
                                        elem_type: elem_ty,
                                        elem_kind,
                                        items: Vec::new(),
                                    },
                                });
                                let _ = self.drive_linq_continuation(
                                    call_stack,
                                    task,
                                    DriveStart::GetEnumerator(seq_ref),
                                )?;
                                return Ok(());
                            }
                            let _ = pop_core_args(call_stack, sig.params.len())?;
                            let outcome = self.run_corelib(call_stack, |ctx| {
                                dispatch_concurrent_queue_newobj(
                                    ctx,
                                    owner_type_id,
                                    elem_kind,
                                    &sig,
                                )
                            })?;
                            if self.apply_corelib_outcome(call_stack, outcome)? {
                                return Ok(());
                            }
                        }

                        if self.state.types.get(owner_type_id)?.generic_def
                            == Some(TypeId::CONCURRENT_BAG)
                            && member_ref.name == ".ctor"
                        {
                            let elem_ty = self
                                .state
                                .types
                                .get(owner_type_id)?
                                .generic_type_args
                                .first()
                                .cloned()
                                .unwrap_or(ElementType::Object);
                            let elem_kind = self.element_type_to_array_kind(&elem_ty)?;
                            if matches!(sig.params.as_slice(), [ElementType::GenericInst { .. }]) {
                                let seq_val = current_frame_mut(call_stack)?.pop()?;
                                let Value::ObjectRef(seq_ref) = seq_val else {
                                    return self.throw_builtin_with_message(
                                        call_stack,
                                        BuiltInExceptionKind::ArgumentNullException,
                                        Some("Value cannot be null. (Parameter 'collection')"),
                                    );
                                };
                                let task = LinqTask::with_root(LinqCont::TerminalStart {
                                    state: TerminalState::ToConcurrentBag {
                                        bag_type_id: owner_type_id,
                                        elem_type: elem_ty,
                                        elem_kind,
                                        items: Vec::new(),
                                    },
                                });
                                let _ = self.drive_linq_continuation(
                                    call_stack,
                                    task,
                                    DriveStart::GetEnumerator(seq_ref),
                                )?;
                                return Ok(());
                            }
                            let _ = pop_core_args(call_stack, sig.params.len())?;
                            let outcome = self.run_corelib(call_stack, |ctx| {
                                dispatch_concurrent_bag_newobj(ctx, owner_type_id, elem_kind, &sig)
                            })?;
                            if self.apply_corelib_outcome(call_stack, outcome)? {
                                return Ok(());
                            }
                        }

                        if self.state.types.get(owner_type_id)?.generic_def
                            == Some(TypeId::BLOCKING_COLLECTION)
                            && member_ref.name == ".ctor"
                        {
                            let elem_ty = self
                                .state
                                .types
                                .get(owner_type_id)?
                                .generic_type_args
                                .first()
                                .cloned()
                                .unwrap_or(ElementType::Object);
                            let elem_kind = self.element_type_to_array_kind(&elem_ty)?;
                            let core_args = pop_core_args(call_stack, sig.params.len())?;
                            let outcome = self.run_corelib(call_stack, |ctx| {
                                dispatch_blocking_collection_newobj(
                                    ctx,
                                    owner_type_id,
                                    elem_kind,
                                    &sig,
                                    &core_args,
                                )
                            })?;
                            if self.apply_corelib_outcome(call_stack, outcome)? {
                                return Ok(());
                            }
                        }

                        if self.state.types.get(owner_type_id)?.generic_def
                            == Some(TypeId::PRIORITY_QUEUE)
                            && member_ref.name == ".ctor"
                        {
                            let core_args = pop_core_args(call_stack, sig.params.len())?;
                            let outcome = self.run_corelib(call_stack, |ctx| {
                                dispatch_priority_queue_newobj(ctx, owner_type_id, &sig, &core_args)
                            })?;
                            if self.apply_corelib_outcome(call_stack, outcome)? {
                                return Ok(());
                            }
                        }

                        if self.state.types.get(owner_type_id)?.generic_def
                            == Some(TypeId::SORTED_DICTIONARY)
                            && member_ref.name == ".ctor"
                        {
                            let core_args = pop_core_args(call_stack, sig.params.len())?;
                            let outcome = self.run_corelib(call_stack, |ctx| {
                                dispatch_sorted_dict_newobj(ctx, owner_type_id, &sig, &core_args)
                            })?;
                            if self.apply_corelib_outcome(call_stack, outcome)? {
                                return Ok(());
                            }
                        }

                        if self.state.types.get(owner_type_id)?.generic_def
                            == Some(TypeId::ORDERED_DICTIONARY)
                            && member_ref.name == ".ctor"
                        {
                            let (key_ty, val_ty) = {
                                let gargs = &self.state.types.get(owner_type_id)?.generic_type_args;
                                (
                                    gargs.first().cloned().unwrap_or(ElementType::Object),
                                    gargs.get(1).cloned().unwrap_or(ElementType::Object),
                                )
                            };
                            let first_is_collection = matches!(
                                sig.params.first(),
                                Some(ElementType::GenericInst { generic_type, .. })
                                    if self
                                        .state
                                        .types
                                        .resolve_type_token_in_assemblies(
                                            asm_idx,
                                            *generic_type,
                                            self.metadatas,
                                        )
                                        .ok()
                                        != Some(TypeId::IEQUALITY_COMPARER_OF_T)
                            );
                            if first_is_collection && matches!(sig.params.len(), 1 | 2) {
                                let (seq_val, comparer_opt) = if sig.params.len() == 2 {
                                    let caller = current_frame_mut(call_stack)?;
                                    let cmp_val = caller.pop()?;
                                    let seq = caller.pop()?;
                                    let cmp = match cmp_val {
                                        Value::ObjectRef(r) => Some(r),
                                        _ => None,
                                    };
                                    (seq, cmp)
                                } else {
                                    (current_frame_mut(call_stack)?.pop()?, None)
                                };
                                let Value::ObjectRef(seq_ref) = seq_val else {
                                    self.throw_builtin_with_message(
                                        call_stack,
                                        BuiltInExceptionKind::ArgumentNullException,
                                        Some("Value cannot be null. (Parameter 'collection')"),
                                    )?;
                                    return Ok(());
                                };
                                let task = LinqTask::with_root(LinqCont::TerminalStart {
                                    state: TerminalState::ToOrderedDictionary {
                                        dict_type_id: owner_type_id,
                                        key_type: key_ty,
                                        val_type: val_ty,
                                        comparer: comparer_opt,
                                        entries: Vec::new(),
                                    },
                                });
                                let _ = self.drive_linq_continuation(
                                    call_stack,
                                    task,
                                    DriveStart::GetEnumerator(seq_ref),
                                )?;
                                return Ok(());
                            }
                            let core_args = pop_core_args(call_stack, sig.params.len())?;
                            let outcome = self.run_corelib(call_stack, |ctx| {
                                dispatch_ordered_dict_newobj(ctx, owner_type_id, &sig, &core_args)
                            })?;
                            if self.apply_corelib_outcome(call_stack, outcome)? {
                                return Ok(());
                            }
                        }

                        if self.state.types.get(owner_type_id)?.generic_def
                            == Some(TypeId::SORTED_SET)
                            && member_ref.name == ".ctor"
                        {
                            let elem_ty = self
                                .state
                                .types
                                .get(owner_type_id)?
                                .generic_type_args
                                .first()
                                .cloned()
                                .unwrap_or(ElementType::Object);
                            let elem_kind = self.element_type_to_array_kind(&elem_ty)?;
                            let first_is_enumerable = matches!(
                                sig.params.first(),
                                Some(ElementType::GenericInst { generic_type, .. })
                                    if self
                                        .state
                                        .types
                                        .resolve_type_token_in_assemblies(asm_idx, *generic_type, self.metadatas)
                                        .ok()
                                        == Some(TypeId::IENUMERABLE_OF_T)
                            );
                            if first_is_enumerable && matches!(sig.params.len(), 1 | 2) {
                                let (seq_val, comparer_opt) = if sig.params.len() == 2 {
                                    let caller = current_frame_mut(call_stack)?;
                                    let cmp_val = caller.pop()?;
                                    let seq = caller.pop()?;
                                    let cmp = match cmp_val {
                                        Value::ObjectRef(r) => Some(r),
                                        _ => None,
                                    };
                                    (seq, cmp)
                                } else {
                                    (current_frame_mut(call_stack)?.pop()?, None)
                                };
                                let Value::ObjectRef(seq_ref) = seq_val else {
                                    return self.throw_builtin_with_message(
                                        call_stack,
                                        BuiltInExceptionKind::ArgumentNullException,
                                        Some("Value cannot be null. (Parameter 'collection')"),
                                    );
                                };
                                let task = LinqTask::with_root(LinqCont::TerminalStart {
                                    state: TerminalState::ToSortedSet {
                                        set_type_id: owner_type_id,
                                        elem_type: elem_ty,
                                        elem_kind,
                                        comparer: comparer_opt,
                                        items: Vec::new(),
                                    },
                                });
                                let _ = self.drive_linq_continuation(
                                    call_stack,
                                    task,
                                    DriveStart::GetEnumerator(seq_ref),
                                )?;
                                return Ok(());
                            }
                            let core_args = pop_core_args(call_stack, sig.params.len())?;
                            let outcome = self.run_corelib(call_stack, |ctx| {
                                dispatch_sorted_set_newobj(
                                    ctx,
                                    owner_type_id,
                                    elem_kind,
                                    &sig,
                                    &core_args,
                                )
                            })?;
                            if self.apply_corelib_outcome(call_stack, outcome)? {
                                return Ok(());
                            }
                        }

                        if self.state.types.get(owner_type_id)?.generic_def
                            == Some(TypeId::LINKED_LIST)
                            && member_ref.name == ".ctor"
                        {
                            let elem_ty = self
                                .state
                                .types
                                .get(owner_type_id)?
                                .generic_type_args
                                .first()
                                .cloned()
                                .unwrap_or(ElementType::Object);
                            let elem_kind = self.element_type_to_array_kind(&elem_ty)?;
                            let node_type_id = self
                                .state
                                .types
                                .instantiate_generic_type_by_id_in_assemblies(
                                    TypeId::LINKED_LIST_NODE,
                                    vec![elem_ty.clone()],
                                    self.metadatas,
                                )?;
                            if matches!(sig.params.as_slice(), [ElementType::GenericInst { .. }]) {
                                let seq_val = current_frame_mut(call_stack)?.pop()?;
                                let Value::ObjectRef(seq_ref) = seq_val else {
                                    return self.throw_builtin_with_message(
                                        call_stack,
                                        BuiltInExceptionKind::ArgumentNullException,
                                        Some("Value cannot be null. (Parameter 'collection')"),
                                    );
                                };
                                let task = LinqTask::with_root(LinqCont::TerminalStart {
                                    state: TerminalState::ToLinkedList {
                                        list_type_id: owner_type_id,
                                        node_type_id,
                                        elem_type: elem_ty,
                                        elem_kind,
                                        items: Vec::new(),
                                    },
                                });
                                let _ = self.drive_linq_continuation(
                                    call_stack,
                                    task,
                                    DriveStart::GetEnumerator(seq_ref),
                                )?;
                                return Ok(());
                            }
                            let core_args = pop_core_args(call_stack, sig.params.len())?;
                            let outcome = self.run_corelib(call_stack, |ctx| {
                                dispatch_linked_list_newobj(
                                    ctx,
                                    owner_type_id,
                                    node_type_id,
                                    elem_kind,
                                    &sig,
                                    &core_args,
                                )
                            })?;
                            if self.apply_corelib_outcome(call_stack, outcome)? {
                                return Ok(());
                            }
                        }

                        if self.state.types.get(owner_type_id)?.generic_def
                            == Some(TypeId::LINKED_LIST_NODE)
                            && member_ref.name == ".ctor"
                        {
                            let elem_ty = self
                                .state
                                .types
                                .get(owner_type_id)?
                                .generic_type_args
                                .first()
                                .cloned()
                                .unwrap_or(ElementType::Object);
                            let core_args = pop_core_args(call_stack, sig.params.len())?;
                            let outcome = self.run_corelib(call_stack, |ctx| {
                                dispatch_linked_list_node_newobj(
                                    ctx,
                                    owner_type_id,
                                    &elem_ty,
                                    &sig,
                                    &core_args,
                                )
                            })?;
                            if self.apply_corelib_outcome(call_stack, outcome)? {
                                return Ok(());
                            }
                        }

                        if self.state.types.get(owner_type_id)?.generic_def
                            == Some(TypeId::LAZY_OF_T)
                            && member_ref.name == ".ctor"
                        {
                            self.execute_lazy_newobj(call_stack, asm_idx, owner_type_id, &sig)?;
                            return Ok(());
                        }

                        if matches!(
                            self.state.types.get(owner_type_id)?.generic_def,
                            Some(TypeId::SPAN_OF_T | TypeId::READONLY_SPAN_OF_T)
                        ) && member_ref.name == ".ctor"
                        {
                            let is_ro = self.state.types.get(owner_type_id)?.generic_def
                                == Some(TypeId::READONLY_SPAN_OF_T);
                            let elem_ty = self
                                .state
                                .types
                                .get(owner_type_id)?
                                .generic_type_args
                                .first()
                                .cloned()
                                .unwrap_or(ElementType::Object);
                            let elem_kind = self.element_type_to_array_kind(&elem_ty)?;
                            if sig.params.len() == 2 {
                                let (ptr_val, len_val) = {
                                    let caller = current_frame_mut(call_stack)?;
                                    let l = caller.pop()?;
                                    let p = caller.pop()?;
                                    (p, l)
                                };
                                let raw_len =
                                    len_val.expect_i32("ReadOnlySpan<T>..ctor(void*, int)")?;
                                let Ok(len) = usize::try_from(raw_len) else {
                                    self.throw_builtin(
                                        call_stack,
                                        BuiltInExceptionKind::ArgumentOutOfRangeException,
                                    )?;
                                    return Ok(());
                                };
                                if len == 0 {
                                    self.maybe_collect_garbage(call_stack, &[])?;
                                    let span_ref = self.state.heap.alloc_span(
                                        owner_type_id,
                                        is_ro,
                                        elem_kind,
                                        forge_gc::SpanBacking::Empty,
                                        0,
                                        0,
                                    )?;
                                    current_frame_mut(call_stack)?
                                        .push(Value::ObjectRef(span_ref))?;
                                    return Ok(());
                                }
                                if let Value::StaticFieldRef(field_owner_tid, slot_idx) = ptr_val {
                                    let field_tok = self
                                        .state
                                        .types
                                        .get(field_owner_tid)?
                                        .static_fields
                                        .get(slot_idx)
                                        .map(|f| f.token)
                                        .ok_or_else(|| {
                                            ForgeError::runtime(
                                                547,
                                                "static FieldRVA slot out of bounds in Span..ctor",
                                            )
                                        })?;
                                    let (field_asm_idx, local_field_tok) =
                                        unscope_token(field_tok, self.metadatas.len());
                                    let field_md = self.metadatas[field_asm_idx];
                                    let field_pe = &self.pes[field_asm_idx];
                                    let rva = field_md
                                        .find_field_rva(local_field_tok)?
                                        .ok_or_else(|| {
                                            ForgeError::runtime(
                                                547,
                                                format!("FieldRVA entry missing for {field_tok}"),
                                            )
                                        })?;
                                    let raw_data = field_pe.slice_from_rva(rva)?;
                                    let elements: Vec<ManagedValue> = match elem_ty {
                                        ElementType::U1 => (0..len)
                                            .map(|i| {
                                                let b =
                                                    raw_data.get(i).copied().ok_or_else(|| {
                                                        ForgeError::runtime(
                                                            541,
                                                            "truncated FieldRVA byte span",
                                                        )
                                                    })?;
                                                Ok(ManagedValue::I32(i32::from(b)))
                                            })
                                            .collect::<Result<Vec<_>>>()?,
                                        ElementType::I1 => (0..len)
                                            .map(|i| {
                                                let b =
                                                    raw_data.get(i).copied().ok_or_else(|| {
                                                        ForgeError::runtime(
                                                            541,
                                                            "truncated FieldRVA sbyte span",
                                                        )
                                                    })?;
                                                Ok(ManagedValue::I32(i32::from(i8::from_le_bytes(
                                                    [b],
                                                ))))
                                            })
                                            .collect::<Result<Vec<_>>>()?,
                                        ElementType::Boolean => (0..len)
                                            .map(|i| {
                                                let b =
                                                    raw_data.get(i).copied().ok_or_else(|| {
                                                        ForgeError::runtime(
                                                            541,
                                                            "truncated FieldRVA bool span",
                                                        )
                                                    })?;
                                                Ok(ManagedValue::Bool(b != 0))
                                            })
                                            .collect::<Result<Vec<_>>>()?,
                                        ElementType::Char | ElementType::U2 => (0..len)
                                            .map(|i| {
                                                let b = raw_data.get(i * 2..i * 2 + 2).ok_or_else(
                                                    || {
                                                        ForgeError::runtime(
                                                            541,
                                                            "truncated FieldRVA u16 span",
                                                        )
                                                    },
                                                )?;
                                                Ok(ManagedValue::I32(i32::from(
                                                    u16::from_le_bytes([b[0], b[1]]),
                                                )))
                                            })
                                            .collect::<Result<Vec<_>>>()?,
                                        ElementType::I2 => (0..len)
                                            .map(|i| {
                                                let b = raw_data.get(i * 2..i * 2 + 2).ok_or_else(
                                                    || {
                                                        ForgeError::runtime(
                                                            541,
                                                            "truncated FieldRVA i16 span",
                                                        )
                                                    },
                                                )?;
                                                Ok(ManagedValue::I32(i32::from(
                                                    i16::from_le_bytes([b[0], b[1]]),
                                                )))
                                            })
                                            .collect::<Result<Vec<_>>>()?,
                                        ElementType::I4 | ElementType::U4 => (0..len)
                                            .map(|i| {
                                                let b = raw_data.get(i * 4..i * 4 + 4).ok_or_else(
                                                    || {
                                                        ForgeError::runtime(
                                                            541,
                                                            "truncated FieldRVA i32 span",
                                                        )
                                                    },
                                                )?;
                                                Ok(ManagedValue::I32(i32::from_le_bytes([
                                                    b[0], b[1], b[2], b[3],
                                                ])))
                                            })
                                            .collect::<Result<Vec<_>>>()?,
                                        ElementType::I8 | ElementType::U8 => (0..len)
                                            .map(|i| {
                                                let b = raw_data.get(i * 8..i * 8 + 8).ok_or_else(
                                                    || {
                                                        ForgeError::runtime(
                                                            541,
                                                            "truncated FieldRVA i64 span",
                                                        )
                                                    },
                                                )?;
                                                Ok(ManagedValue::I64(i64::from_le_bytes([
                                                    b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
                                                ])))
                                            })
                                            .collect::<Result<Vec<_>>>()?,
                                        ElementType::R4 => (0..len)
                                            .map(|i| {
                                                let b = raw_data.get(i * 4..i * 4 + 4).ok_or_else(
                                                    || {
                                                        ForgeError::runtime(
                                                            541,
                                                            "truncated FieldRVA f32 span",
                                                        )
                                                    },
                                                )?;
                                                Ok(ManagedValue::F32(u32::from_le_bytes([
                                                    b[0], b[1], b[2], b[3],
                                                ])))
                                            })
                                            .collect::<Result<Vec<_>>>()?,
                                        ElementType::R8 => (0..len)
                                            .map(|i| {
                                                let b = raw_data.get(i * 8..i * 8 + 8).ok_or_else(
                                                    || {
                                                        ForgeError::runtime(
                                                            541,
                                                            "truncated FieldRVA f64 span",
                                                        )
                                                    },
                                                )?;
                                                Ok(ManagedValue::F64(u64::from_le_bytes([
                                                    b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
                                                ])))
                                            })
                                            .collect::<Result<Vec<_>>>()?,
                                        other => {
                                            return Err(ForgeError::runtime(
                                                531,
                                                format!(
                                                    "Span..ctor(void*, int) unsupported for element type {other:?}"
                                                ),
                                            ));
                                        }
                                    };
                                    self.maybe_collect_garbage(call_stack, &[])?;
                                    let arr_ref = self
                                        .state
                                        .heap
                                        .alloc_array_with_elements(elem_kind, elements)?;
                                    let span_ref = self.state.heap.alloc_span(
                                        owner_type_id,
                                        is_ro,
                                        elem_kind,
                                        forge_gc::SpanBacking::Array(arr_ref),
                                        0,
                                        len,
                                    )?;
                                    current_frame_mut(call_stack)?
                                        .push(Value::ObjectRef(span_ref))?;
                                    return Ok(());
                                }
                            }
                            let core_args = pop_core_args(call_stack, sig.params.len())?;
                            let outcome = self.run_corelib(call_stack, |ctx| {
                                dispatch_span_newobj(
                                    ctx,
                                    owner_type_id,
                                    is_ro,
                                    elem_kind,
                                    &sig,
                                    &core_args,
                                )
                            })?;
                            if self.apply_corelib_outcome(call_stack, outcome)? {
                                return Ok(());
                            }
                        }

                        if matches!(
                            self.state.types.get(owner_type_id)?.generic_def,
                            Some(TypeId::MEMORY_OF_T | TypeId::READONLY_MEMORY_OF_T)
                        ) && member_ref.name == ".ctor"
                        {
                            let is_ro = self.state.types.get(owner_type_id)?.generic_def
                                == Some(TypeId::READONLY_MEMORY_OF_T);
                            let elem_ty = self
                                .state
                                .types
                                .get(owner_type_id)?
                                .generic_type_args
                                .first()
                                .cloned()
                                .unwrap_or(ElementType::Object);
                            let elem_kind = self.element_type_to_array_kind(&elem_ty)?;
                            let core_args = pop_core_args(call_stack, sig.params.len())?;
                            let outcome = self.run_corelib(call_stack, |ctx| {
                                dispatch_memory_newobj(
                                    ctx,
                                    owner_type_id,
                                    is_ro,
                                    elem_kind,
                                    &sig,
                                    &core_args,
                                )
                            })?;
                            if self.apply_corelib_outcome(call_stack, outcome)? {
                                return Ok(());
                            }
                        }

                        if self.state.types.get(owner_type_id)?.generic_def
                            == Some(TypeId::READONLY_SEQUENCE_OF_T)
                            && member_ref.name == ".ctor"
                        {
                            let elem_ty = self
                                .state
                                .types
                                .get(owner_type_id)?
                                .generic_type_args
                                .first()
                                .cloned()
                                .unwrap_or(ElementType::U1);
                            let elem_kind = self.element_type_to_array_kind(&elem_ty)?;
                            let core_args = pop_core_args(call_stack, sig.params.len())?;
                            let outcome = self.run_corelib(call_stack, |ctx| {
                                dispatch_readonly_sequence_newobj(
                                    ctx,
                                    owner_type_id,
                                    elem_kind,
                                    &sig,
                                    &core_args,
                                )
                            })?;
                            if self.apply_corelib_outcome(call_stack, outcome)? {
                                return Ok(());
                            }
                        }

                        if self.state.types.get(owner_type_id)?.generic_def
                            == Some(TypeId::ARRAY_SEGMENT_OF_T)
                            && member_ref.name == ".ctor"
                        {
                            let elem_ty = self
                                .state
                                .types
                                .get(owner_type_id)?
                                .generic_type_args
                                .first()
                                .cloned()
                                .unwrap_or(ElementType::Object);
                            let elem_kind = self.element_type_to_array_kind(&elem_ty)?;
                            let core_args = pop_core_args(call_stack, sig.params.len())?;
                            let outcome = self.run_corelib(call_stack, |ctx| {
                                dispatch_array_segment_newobj(
                                    ctx,
                                    owner_type_id,
                                    elem_kind,
                                    &sig,
                                    &core_args,
                                )
                            })?;
                            if self.apply_corelib_outcome(call_stack, outcome)? {
                                return Ok(());
                            }
                        }

                        if self.state.types.get(owner_type_id)?.generic_def
                            == Some(TypeId::VALUE_TUPLE_2)
                            && member_ref.name == ".ctor"
                        {
                            let (t1, t2) = {
                                let gargs = &self.state.types.get(owner_type_id)?.generic_type_args;
                                (
                                    gargs.first().cloned().unwrap_or(ElementType::Object),
                                    gargs.get(1).cloned().unwrap_or(ElementType::Object),
                                )
                            };
                            let core_args = pop_core_args(call_stack, sig.params.len())?;
                            let outcome = self.run_corelib(call_stack, |ctx| {
                                dispatch_value_tuple2_newobj(
                                    ctx,
                                    owner_type_id,
                                    &t1,
                                    &t2,
                                    &sig,
                                    &core_args,
                                )
                            })?;
                            if self.apply_corelib_outcome(call_stack, outcome)? {
                                return Ok(());
                            }
                        }

                        if self.state.types.get(owner_type_id)?.generic_def
                            == Some(TypeId::KEY_VALUE_PAIR)
                            && member_ref.name == ".ctor"
                        {
                            let (key_ty, val_ty) = {
                                let gargs = &self.state.types.get(owner_type_id)?.generic_type_args;
                                (
                                    gargs.first().cloned().unwrap_or(ElementType::Object),
                                    gargs.get(1).cloned().unwrap_or(ElementType::Object),
                                )
                            };
                            let core_args = pop_core_args(call_stack, sig.params.len())?;
                            let outcome = self.run_corelib(call_stack, |ctx| {
                                dispatch_kvp_newobj(
                                    ctx,
                                    owner_type_id,
                                    &key_ty,
                                    &val_ty,
                                    &sig,
                                    &core_args,
                                )
                            })?;
                            if self.apply_corelib_outcome(call_stack, outcome)? {
                                return Ok(());
                            }
                        }

                        if self.state.types.get(owner_type_id)?.generic_def
                            == Some(TypeId::NULLABLE_OF_T)
                            && member_ref.name == ".ctor"
                        {
                            let elem_ty = self
                                .state
                                .types
                                .get(owner_type_id)?
                                .generic_type_args
                                .first()
                                .cloned()
                                .unwrap_or(ElementType::Object);
                            let core_args = pop_core_args(call_stack, sig.params.len())?;
                            let outcome = self.run_corelib(call_stack, |ctx| {
                                dispatch_nullable_newobj(
                                    ctx,
                                    owner_type_id,
                                    &elem_ty,
                                    &sig,
                                    &core_args,
                                )
                            })?;
                            if self.apply_corelib_outcome(call_stack, outcome)? {
                                return Ok(());
                            }
                        }

                        if self
                            .state
                            .types
                            .is_subtype_of(owner_type_id, TypeId::DELEGATE)
                            && member_ref.name == ".ctor"
                        {
                            return self.execute_delegate_newobj(call_stack, owner_type_id, offset);
                        }

                        let ctor_token = self
                            .state.types
                            .find_method_on_type(owner_type_id, member_ref.name, &sig)
                            .ok_or_else(|| {
                                ForgeError::runtime(
                                    531,
                                    format!(
                                        "cannot resolve generic constructor `{}` on {owner_type_id}",
                                        member_ref.name
                                    ),
                                )
                                .with_context(format!("token={token}, offset=0x{offset:04X}"))
                            })?;
                        let callee_type_args = self
                            .state
                            .types
                            .get(owner_type_id)?
                            .generic_type_args
                            .clone();
                        self.instantiate_and_call_ctor(
                            call_stack,
                            caller_pc,
                            owner_type_id,
                            ctor_token,
                            callee_type_args,
                            offset,
                        )
                    }
                    _ => Err(ForgeError::runtime(
                        531,
                        format!(
                            "unsupported newobj MemberRef parent table for `{}` (parent token {})",
                            member_ref.name, member_ref.class
                        ),
                    )
                    .with_context(format!("token={token}, offset=0x{offset:04X}"))),
                }
            }
            _ => Err(ForgeError::runtime(
                530,
                format!("unsupported newobj target metadata token {token}"),
            )
            .with_context(format!("offset=0x{offset:04X}, token={token}"))),
        }
    }

    fn execute_delegate_newobj(
        &mut self,
        call_stack: &mut [CallFrame],
        delegate_type_id: TypeId,
        offset: usize,
    ) -> Result<()> {
        let (target_val, method_val) = {
            let caller = current_frame_mut(call_stack)?;
            let method_val = caller.pop()?;
            let target_val = caller.pop()?;
            (target_val, method_val)
        };
        let method_handle = match method_val {
            Value::MethodPtr(h) => h,
            other => {
                return Err(ForgeError::runtime(
                    509,
                    format!(
                        "delegate .ctor requires method pointer from ldftn/ldvirtftn, found {other}"
                    ),
                )
                .with_context(format!("offset=0x{offset:04X}")));
            }
        };
        let target = match target_val {
            Value::Null => None,
            Value::ObjectRef(r) => Some(r),
            other => {
                return Err(ForgeError::runtime(
                    509,
                    format!(
                        "delegate .ctor target must be object reference or null, found {other}"
                    ),
                )
                .with_context(format!("offset=0x{offset:04X}")));
            }
        };
        let extra_roots: Vec<GcRef> = target.into_iter().collect();
        self.maybe_collect_garbage(call_stack, &extra_roots)?;
        let del_ref = self
            .state
            .heap
            .alloc_delegate(delegate_type_id, target, method_handle)?;
        current_frame_mut(call_stack)?.push(Value::ObjectRef(del_ref))
    }

    #[allow(clippy::too_many_lines)]
    fn execute_builtin_exception_newobj(
        &mut self,
        call_stack: &mut [CallFrame],
        kind: BuiltInExceptionKind,
        params: &[ElementType],
        offset: usize,
    ) -> Result<()> {
        match params {
            [] => {
                self.maybe_collect_garbage(call_stack, &[])?;
                let ex_ref = allocate_exception(
                    &mut self.state.heap,
                    &self.state.types,
                    kind.type_id(),
                    None,
                )?;
                current_frame_mut(call_stack)?.push(Value::ObjectRef(ex_ref))
            }
            [ElementType::String] => {
                let msg_val = current_frame_mut(call_stack)?.pop()?;
                let msg_ref = match msg_val {
                    Value::Null => None,
                    Value::ObjectRef(r) => Some(r),
                    other => {
                        return Err(ForgeError::runtime(
                            509,
                            format!(
                                "exception .ctor(string) expected string or null, found {other}"
                            ),
                        )
                        .with_context(format!("offset=0x{offset:04X}")));
                    }
                };
                let extra_roots: Vec<GcRef> = msg_ref.into_iter().collect();
                self.maybe_collect_garbage(call_stack, &extra_roots)?;
                let ex_ref = allocate_exception(
                    &mut self.state.heap,
                    &self.state.types,
                    kind.type_id(),
                    None,
                )?;
                set_exception_message(&mut self.state.heap, ex_ref, msg_ref)?;
                current_frame_mut(call_stack)?.push(Value::ObjectRef(ex_ref))
            }
            [ElementType::String, ElementType::String]
                if matches!(
                    kind,
                    BuiltInExceptionKind::ArgumentException
                        | BuiltInExceptionKind::ArgumentNullException
                        | BuiltInExceptionKind::ArgumentOutOfRangeException
                ) =>
            {
                let (first_val, second_val) = {
                    let caller = current_frame_mut(call_stack)?;
                    let second = caller.pop()?;
                    let first = caller.pop()?;
                    (first, second)
                };
                // `ArgumentException(message, paramName)` vs `ArgumentNullException(paramName, message)`.
                let msg_val = if kind == BuiltInExceptionKind::ArgumentException {
                    first_val
                } else {
                    second_val
                };
                let msg_ref = match msg_val {
                    Value::Null => None,
                    Value::ObjectRef(r) => Some(r),
                    other => {
                        return Err(ForgeError::runtime(
                            509,
                            format!(
                                "exception .ctor(string, string) expected string or null, found {other}"
                            ),
                        )
                        .with_context(format!("offset=0x{offset:04X}")));
                    }
                };
                let extra_roots: Vec<GcRef> = msg_ref.into_iter().collect();
                self.maybe_collect_garbage(call_stack, &extra_roots)?;
                let ex_ref = allocate_exception(
                    &mut self.state.heap,
                    &self.state.types,
                    kind.type_id(),
                    None,
                )?;
                set_exception_message(&mut self.state.heap, ex_ref, msg_ref)?;
                current_frame_mut(call_stack)?.push(Value::ObjectRef(ex_ref))
            }
            other
                if matches!(
                    kind,
                    BuiltInExceptionKind::OperationCanceledException
                        | BuiltInExceptionKind::TaskCanceledException
                        | BuiltInExceptionKind::SemaphoreFullException
                        | BuiltInExceptionKind::ChannelClosedException
                ) && (1..=3).contains(&other.len()) =>
            {
                let mut vals = Vec::with_capacity(other.len());
                {
                    let caller = current_frame_mut(call_stack)?;
                    for _ in 0..other.len() {
                        vals.push(caller.pop()?);
                    }
                }
                vals.reverse();
                let msg_ref = if other.first() == Some(&ElementType::String) {
                    match vals.first().copied() {
                        Some(Value::ObjectRef(r)) => Some(r),
                        _ => None,
                    }
                } else {
                    None
                };
                let extra_roots: Vec<GcRef> = msg_ref.into_iter().collect();
                self.maybe_collect_garbage(call_stack, &extra_roots)?;
                let ex_ref = allocate_exception(
                    &mut self.state.heap,
                    &self.state.types,
                    kind.type_id(),
                    None,
                )?;
                if msg_ref.is_some() {
                    set_exception_message(&mut self.state.heap, ex_ref, msg_ref)?;
                }
                current_frame_mut(call_stack)?.push(Value::ObjectRef(ex_ref))
            }
            other => Err(ForgeError::runtime(
                531,
                format!(
                    "unsupported built-in exception constructor {}::.ctor({other:?})",
                    kind.full_name()
                ),
            )
            .with_context(format!("offset=0x{offset:04X}"))),
        }
    }

    fn instantiate_and_call_ctor(
        &mut self,
        call_stack: &mut Vec<CallFrame>,
        caller_pc: usize,
        type_id: TypeId,
        ctor_token: MetadataToken,
        type_args: Vec<ElementType>,
        offset: usize,
    ) -> Result<()> {
        if self.trigger_cctor_if_needed(call_stack, caller_pc, type_id, None)? {
            return Ok(());
        }

        self.maybe_collect_garbage(call_stack, &[])?;

        if call_stack.len() >= self.config.max_call_depth {
            return Err(ForgeError::runtime(
                514,
                format!(
                    "maximum call depth ({}) exceeded invoking constructor {ctor_token}",
                    self.config.max_call_depth
                ),
            )
            .with_context(format!("offset=0x{offset:04X}, target={ctor_token}")));
        }

        let param_count = {
            let callee = self.ensure_compiled(ctor_token)?;
            if !callee.signature.has_this {
                return Err(ForgeError::runtime(
                    532,
                    format!(
                        "newobj target {} must be an instance constructor",
                        callee.name
                    ),
                )
                .with_context(format!("token={ctor_token}, offset=0x{offset:04X}")));
            }
            callee.signature.params.len()
        };

        let mut popped_args = Vec::with_capacity(param_count);
        {
            let caller = current_frame_mut(call_stack)?;
            for _ in 0..param_count {
                popped_args.push(caller.pop()?);
            }
        }
        popped_args.reverse();

        let default_fields = self.alloc_default_fields_for_type(type_id, 0)?;
        let obj_ref = self.state.heap.alloc_instance(type_id, default_fields)?;

        current_frame_mut(call_stack)?.push(Value::ObjectRef(obj_ref))?;

        let mut ctor_args = Vec::with_capacity(param_count + 1);
        ctor_args.push(Value::ObjectRef(obj_ref));
        ctor_args.extend(popped_args);

        let ctor_frame =
            self.prepare_frame_with_generics(ctor_token, ctor_args, type_args, Vec::new())?;
        call_stack.push(ctor_frame);
        Ok(())
    }

    fn resolve_field_descriptor(
        &mut self,
        call_stack: &[CallFrame],
        token: MetadataToken,
        receiver_type: Option<TypeId>,
        is_static: bool,
        offset: usize,
    ) -> Result<FieldDescriptor> {
        let asm_idx = self.current_asm_idx(call_stack);
        match token.table() {
            Some(TableId::Field) => {
                let scoped_tok = scope_token(asm_idx, token)?;
                let base = self.state.types.field_by_token(scoped_tok)?.clone();
                if !is_static
                    && let Some(rt) = receiver_type
                    && let Ok(rt_desc) = self.state.types.get(rt)
                    && let Some(sub) = rt_desc.instance_fields.find_by_token(scoped_tok)
                {
                    return Ok(sub.clone());
                }
                if is_static && let Some(frame) = call_stack.last() {
                    let type_args = frame.type_args();
                    if !type_args.is_empty()
                        && let Some(owner_tok) = self.state.types.get(base.owner_type_id)?.token
                    {
                        let closed_id = self.state.types.instantiate_generic_type_in_assemblies(
                            owner_tok,
                            type_args.to_vec(),
                            self.metadatas,
                        )?;
                        self.state
                            .statics
                            .ensure_type(self.state.types.get(closed_id)?);
                        if let Some(sub) = self
                            .state
                            .types
                            .get(closed_id)?
                            .static_fields
                            .iter()
                            .find(|f| f.token == scoped_tok)
                        {
                            return Ok(sub.clone());
                        }
                    }
                }
                Ok(base)
            }
            Some(TableId::MemberRef) => {
                let cur_metadata = self.metadatas[asm_idx];
                let member_ref = cur_metadata.member_ref(token.row_index())?;
                let (type_args, method_args) = call_stack.last().map_or_else(
                    || (Vec::new(), Vec::new()),
                    |f| (f.type_args().to_vec(), f.method_args().to_vec()),
                );
                let owner_id = self
                    .state
                    .types
                    .resolve_type_token_in_context_in_assemblies(
                        asm_idx,
                        member_ref.class,
                        self.metadatas,
                        &type_args,
                        &method_args,
                    )?;
                let desc = self.state.types.get(owner_id)?.clone();
                self.state.statics.ensure_type(&desc);
                if is_static {
                    desc.static_fields
                        .iter()
                        .find(|f| f.name == member_ref.name)
                        .cloned()
                        .ok_or_else(|| {
                            ForgeError::runtime(
                                547,
                                format!(
                                    "unresolved static field `{}` on `{}`",
                                    member_ref.name, desc.full_name
                                ),
                            )
                            .with_context(format!("token={token}, offset=0x{offset:04X}"))
                        })
                } else {
                    desc.instance_fields
                        .find_by_name(member_ref.name)
                        .cloned()
                        .ok_or_else(|| {
                            ForgeError::runtime(
                                547,
                                format!(
                                    "unresolved instance field `{}` on `{}`",
                                    member_ref.name, desc.full_name
                                ),
                            )
                            .with_context(format!("token={token}, offset=0x{offset:04X}"))
                        })
                }
            }
            _ => Err(
                ForgeError::runtime(547, format!("unsupported field metadata token {token}"))
                    .with_context(format!("offset=0x{offset:04X}")),
            ),
        }
    }

    fn read_managed_address(
        &self,
        call_stack: &[CallFrame],
        addr: Value,
        offset: usize,
    ) -> Result<Value> {
        let frame = call_stack.last().ok_or_else(|| {
            ForgeError::runtime(515, "interpreter internal error: call stack is empty")
        })?;
        match addr {
            Value::LocalRef(idx) => frame.load_local(idx),
            Value::ArgRef(idx) => frame.load_arg(idx),
            Value::FrameLocalRef(frame_idx, idx) => call_stack
                .get(frame_idx)
                .ok_or_else(|| {
                    ForgeError::runtime(515, format!("byref frame index {frame_idx} out of bounds"))
                        .with_context(format!("offset=0x{offset:04X}"))
                })?
                .load_local(idx),
            Value::FrameArgRef(frame_idx, idx) => call_stack
                .get(frame_idx)
                .ok_or_else(|| {
                    ForgeError::runtime(515, format!("byref frame index {frame_idx} out of bounds"))
                        .with_context(format!("offset=0x{offset:04X}"))
                })?
                .load_arg(idx),
            Value::FieldRef(obj_ref, slot) => {
                let mv = self.state.heap.get_field(obj_ref, slot)?;
                Ok(Value::from_managed(mv))
            }
            Value::StaticFieldRef(owner_ty, slot) => {
                let mv = self.state.statics.get_field_by_slot(owner_ty, slot)?;
                Ok(Value::from_managed(mv))
            }
            Value::ArrayElemRef(arr_ref, idx) => {
                let (_, mv) = self.state.heap.get_array_element(arr_ref, idx)?;
                Ok(Value::from_managed(mv))
            }
            Value::StringCharRef(str_ref, idx) => {
                let unit = self
                    .state
                    .heap
                    .get_string(str_ref)?
                    .encode_utf16()
                    .nth(idx)
                    .ok_or_else(|| {
                        ForgeError::runtime(
                            542,
                            format!("string char ref index {idx} out of bounds"),
                        )
                        .with_context(format!("offset=0x{offset:04X}"))
                    })?;
                Ok(Value::I32(i32::from(unit)))
            }
            other => Err(ForgeError::runtime(
                509,
                format!("expected managed address (local/arg/field ref), found {other}"),
            )
            .with_context(format!("offset=0x{offset:04X}"))),
        }
    }

    fn write_managed_address(
        &mut self,
        call_stack: &mut [CallFrame],
        addr: Value,
        val: Value,
        offset: usize,
    ) -> Result<()> {
        match addr {
            Value::LocalRef(idx) => current_frame_mut(call_stack)?.store_local(idx, val),
            Value::ArgRef(idx) => current_frame_mut(call_stack)?.store_arg(idx, val),
            Value::FrameLocalRef(frame_idx, idx) => call_stack
                .get_mut(frame_idx)
                .ok_or_else(|| {
                    ForgeError::runtime(515, format!("byref frame index {frame_idx} out of bounds"))
                        .with_context(format!("offset=0x{offset:04X}"))
                })?
                .store_local(idx, val),
            Value::FrameArgRef(frame_idx, idx) => call_stack
                .get_mut(frame_idx)
                .ok_or_else(|| {
                    ForgeError::runtime(515, format!("byref frame index {frame_idx} out of bounds"))
                        .with_context(format!("offset=0x{offset:04X}"))
                })?
                .store_arg(idx, val),
            Value::FieldRef(obj_ref, slot) => {
                let obj_ty = self.state.heap.object_type_id(obj_ref)?;
                let field_ty = self
                    .state
                    .types
                    .get(obj_ty)?
                    .instance_fields
                    .get(slot)
                    .ok_or_else(|| {
                        ForgeError::runtime(
                            507,
                            format!("field slot {slot} out of bounds on {obj_ty}"),
                        )
                        .with_context(format!("offset=0x{offset:04X}"))
                    })?
                    .field_type
                    .clone();
                let mv = val.into_managed(&field_ty)?;
                self.state.heap.set_field(obj_ref, slot, mv)
            }
            Value::StaticFieldRef(owner_ty, slot) => {
                let field_ty = self
                    .state
                    .types
                    .get(owner_ty)?
                    .static_fields
                    .get(slot)
                    .ok_or_else(|| {
                        ForgeError::runtime(
                            544,
                            format!("static field slot {slot} out of bounds on {owner_ty}"),
                        )
                        .with_context(format!("offset=0x{offset:04X}"))
                    })?
                    .field_type
                    .clone();
                let mv = val.into_managed(&field_ty)?;
                self.state.statics.set_field_by_slot(owner_ty, slot, mv)
            }
            Value::ArrayElemRef(arr_ref, idx) => {
                let (elem_kind, _) = self.state.heap.array_info(arr_ref)?;
                let elem_ty = match elem_kind {
                    ArrayElementKind::Bool => ElementType::Boolean,
                    ArrayElementKind::U8 => ElementType::U1,
                    ArrayElementKind::U16 => ElementType::U2,
                    ArrayElementKind::I32 => ElementType::I4,
                    ArrayElementKind::I64 => ElementType::I8,
                    ArrayElementKind::F32 => ElementType::R4,
                    ArrayElementKind::F64 => ElementType::R8,
                    ArrayElementKind::String => ElementType::String,
                    ArrayElementKind::Object(_) => ElementType::Object,
                };
                let mv = val.into_managed(&elem_ty)?;
                self.state.heap.set_array_element(arr_ref, idx, mv)
            }
            other => Err(ForgeError::runtime(
                509,
                format!("expected managed address (local/arg/field ref), found {other}"),
            )
            .with_context(format!("offset=0x{offset:04X}"))),
        }
    }

    fn resolve_field_receiver(
        &mut self,
        call_stack: &mut Vec<CallFrame>,
        obj_val: Value,
        field_token: MetadataToken,
        op: &str,
        offset: usize,
    ) -> Result<Option<GcRef>> {
        match obj_val {
            Value::ObjectRef(r) => Ok(Some(r)),
            Value::Null => {
                self.throw_builtin(call_stack, BuiltInExceptionKind::NullReferenceException)?;
                Ok(None)
            }
            addr @ (Value::LocalRef(_)
            | Value::ArgRef(_)
            | Value::FrameLocalRef(_, _)
            | Value::FrameArgRef(_, _)
            | Value::FieldRef(_, _)
            | Value::StaticFieldRef(_, _)
            | Value::ArrayElemRef(_, _)) => {
                let loaded = self.read_managed_address(call_stack, addr, offset)?;
                match loaded {
                    Value::ObjectRef(r) => Ok(Some(r)),
                    Value::Null => {
                        let field_desc = self.resolve_field_descriptor(
                            call_stack,
                            field_token,
                            None,
                            false,
                            offset,
                        )?;
                        let owner_id = field_desc.owner_type_id;
                        if self.state.types.get(owner_id)?.base_type == Some(TypeId::VALUE_TYPE) {
                            let default_fields = self.alloc_default_fields_for_type(owner_id, 0)?;
                            let new_ref =
                                self.state.heap.alloc_instance(owner_id, default_fields)?;
                            self.write_managed_address(
                                call_stack,
                                addr,
                                Value::ObjectRef(new_ref),
                                offset,
                            )?;
                            Ok(Some(new_ref))
                        } else {
                            self.throw_builtin(
                                call_stack,
                                BuiltInExceptionKind::NullReferenceException,
                            )?;
                            Ok(None)
                        }
                    }
                    other => Err(ForgeError::runtime(
                        509,
                        format!("expected managed object/struct reference in {op}, found {other}"),
                    )
                    .with_context(format!("offset=0x{offset:04X}"))),
                }
            }
            other => Err(ForgeError::runtime(
                509,
                format!("expected managed object reference in {op}, found {other}"),
            )
            .with_context(format!("offset=0x{offset:04X}"))),
        }
    }

    fn execute_ldfld(
        &mut self,
        call_stack: &mut Vec<CallFrame>,
        token: MetadataToken,
        offset: usize,
    ) -> Result<()> {
        let obj_val = current_frame_mut(call_stack)?.pop()?;
        let Some(obj_ref) =
            self.resolve_field_receiver(call_stack, obj_val, token, "ldfld", offset)?
        else {
            return Ok(());
        };
        let runtime_type = self.state.heap.object_type_id(obj_ref)?;
        let field =
            self.resolve_field_descriptor(call_stack, token, Some(runtime_type), false, offset)?;
        if field.is_static {
            return Err(ForgeError::runtime(
                544,
                format!("ldfld cannot read static field `{}`", field.name),
            )
            .with_context(format!("token={token}, offset=0x{offset:04X}")));
        }
        if !self.is_field_owner_compatible(runtime_type, field.owner_type_id) {
            return Err(ForgeError::runtime(
                545,
                format!(
                    "field `{}` belongs to {}, incompatible with runtime instance type {}",
                    field.name, field.owner_type_id, runtime_type
                ),
            )
            .with_context(format!("token={token}, offset=0x{offset:04X}")));
        }
        let mv = self.state.heap.get_field(obj_ref, field.slot_index)?;
        let val = if mv == ManagedValue::Null {
            let mat = self.default_value_for_element_type_alloc(&field.field_type)?;
            if mat == Value::Null {
                Value::Null
            } else {
                let mat_mv = mat.into_managed(&field.field_type)?;
                self.state
                    .heap
                    .set_field(obj_ref, field.slot_index, mat_mv)?;
                self.clone_value_type_if_needed(call_stack, mat)?
            }
        } else {
            self.clone_value_type_if_needed(call_stack, Value::from_managed(mv))?
        };
        current_frame_mut(call_stack)?.push(val)
    }

    fn execute_ldflda(
        &mut self,
        call_stack: &mut Vec<CallFrame>,
        token: MetadataToken,
        offset: usize,
    ) -> Result<()> {
        let obj_val = current_frame_mut(call_stack)?.pop()?;
        let Some(obj_ref) =
            self.resolve_field_receiver(call_stack, obj_val, token, "ldflda", offset)?
        else {
            return Ok(());
        };
        let runtime_type = self.state.heap.object_type_id(obj_ref)?;
        let field =
            self.resolve_field_descriptor(call_stack, token, Some(runtime_type), false, offset)?;
        if field.is_static {
            return Err(ForgeError::runtime(
                544,
                format!(
                    "ldflda cannot take address of static field `{}`",
                    field.name
                ),
            )
            .with_context(format!("token={token}, offset=0x{offset:04X}")));
        }
        if !self.is_field_owner_compatible(runtime_type, field.owner_type_id) {
            return Err(ForgeError::runtime(
                545,
                format!(
                    "field `{}` belongs to {}, incompatible with runtime instance type {}",
                    field.name, field.owner_type_id, runtime_type
                ),
            )
            .with_context(format!("token={token}, offset=0x{offset:04X}")));
        }
        current_frame_mut(call_stack)?.push(Value::FieldRef(obj_ref, field.slot_index))
    }

    fn execute_stfld(
        &mut self,
        call_stack: &mut Vec<CallFrame>,
        token: MetadataToken,
        offset: usize,
    ) -> Result<()> {
        let (obj_val, val) = {
            let frame = current_frame_mut(call_stack)?;
            let val = frame.pop()?;
            let obj_val = frame.pop()?;
            (obj_val, val)
        };
        let Some(obj_ref) =
            self.resolve_field_receiver(call_stack, obj_val, token, "stfld", offset)?
        else {
            return Ok(());
        };
        let runtime_type = self.state.heap.object_type_id(obj_ref)?;
        let field =
            self.resolve_field_descriptor(call_stack, token, Some(runtime_type), false, offset)?;
        if field.is_static {
            return Err(ForgeError::runtime(
                544,
                format!("stfld cannot write static field `{}`", field.name),
            )
            .with_context(format!("token={token}, offset=0x{offset:04X}")));
        }
        if !self.is_field_owner_compatible(runtime_type, field.owner_type_id) {
            return Err(ForgeError::runtime(
                545,
                format!(
                    "field `{}` belongs to {}, incompatible with runtime instance type {}",
                    field.name, field.owner_type_id, runtime_type
                ),
            )
            .with_context(format!("token={token}, offset=0x{offset:04X}")));
        }
        let mv = val.into_managed(&field.field_type)?;
        self.state.heap.set_field(obj_ref, field.slot_index, mv)
    }

    fn execute_ldobj(
        &mut self,
        call_stack: &mut [CallFrame],
        token: MetadataToken,
        offset: usize,
    ) -> Result<()> {
        let addr = current_frame_mut(call_stack)?.pop()?;
        let val = self.read_managed_address(call_stack, addr, offset)?;
        let copied = if val == Value::Null {
            let asm_idx = self.current_asm_idx(call_stack);
            let (type_args, method_args) = {
                let frame = current_frame_mut(call_stack)?;
                (frame.type_args().to_vec(), frame.method_args().to_vec())
            };
            let elem_ty = self
                .state
                .types
                .resolve_type_token_to_element_type_in_assemblies(
                    asm_idx,
                    token,
                    self.metadatas,
                    &type_args,
                    &method_args,
                )?;
            self.default_value_for_element_type_alloc(&elem_ty)?
        } else {
            self.clone_value_type_if_needed(call_stack, val)?
        };
        current_frame_mut(call_stack)?.push(copied)
    }

    fn execute_stobj(
        &mut self,
        call_stack: &mut [CallFrame],
        _token: MetadataToken,
        offset: usize,
    ) -> Result<()> {
        let (addr, val) = {
            let frame = current_frame_mut(call_stack)?;
            let val = frame.pop()?;
            let addr = frame.pop()?;
            (addr, val)
        };
        self.write_managed_address(call_stack, addr, val, offset)
    }

    fn is_field_owner_compatible(&self, runtime_type: TypeId, owner_type: TypeId) -> bool {
        if self.state.types.is_subtype_of(runtime_type, owner_type) {
            return true;
        }
        if let Ok(rt_desc) = self.state.types.get(runtime_type)
            && let Some(def_id) = rt_desc.generic_def
            && self.state.types.is_subtype_of(def_id, owner_type)
        {
            return true;
        }
        false
    }

    fn execute_ldsfld(
        &mut self,
        call_stack: &mut Vec<CallFrame>,
        caller_pc: usize,
        token: MetadataToken,
        offset: usize,
    ) -> Result<()> {
        if let Some(val) = self.try_load_bcl_static_field(call_stack, token)? {
            return current_frame_mut(call_stack)?.push(val);
        }
        let field = self.resolve_field_descriptor(call_stack, token, None, true, offset)?;
        if !field.is_static {
            return Err(ForgeError::runtime(
                544,
                format!("ldsfld cannot read instance field `{}`", field.name),
            )
            .with_context(format!("token={token}, offset=0x{offset:04X}")));
        }
        if self.trigger_cctor_if_needed(call_stack, caller_pc, field.owner_type_id, None)? {
            return Ok(());
        }
        let mv = self.state.statics.get_field(&field)?;
        let val = if mv == ManagedValue::Null {
            let mat = self.default_value_for_element_type_alloc(&field.field_type)?;
            if mat == Value::Null {
                Value::Null
            } else {
                let mat_mv = mat.into_managed(&field.field_type)?;
                self.state.statics.set_field(&field, mat_mv)?;
                self.clone_value_type_if_needed(call_stack, mat)?
            }
        } else {
            self.clone_value_type_if_needed(call_stack, Value::from_managed(mv))?
        };
        current_frame_mut(call_stack)?.push(val)
    }

    #[allow(clippy::too_many_lines)]
    fn try_load_bcl_static_field(
        &mut self,
        call_stack: &[CallFrame],
        token: MetadataToken,
    ) -> Result<Option<Value>> {
        if token.table() != Some(TableId::MemberRef) {
            return Ok(None);
        }
        let cur_metadata = self.current_metadata(call_stack);
        let mr = cur_metadata.member_ref(token.row_index())?;
        if mr.class.table() == Some(TableId::TypeSpec) && mr.name == "Empty" {
            let asm_idx = self.current_asm_idx(call_stack);
            let (type_args, method_args) = call_stack.last().map_or_else(
                || (Vec::new(), Vec::new()),
                |f| (f.type_args().to_vec(), f.method_args().to_vec()),
            );
            let owner_id = self
                .state
                .types
                .resolve_type_token_in_context_in_assemblies(
                    asm_idx,
                    mr.class,
                    self.metadatas,
                    &type_args,
                    &method_args,
                )?;
            let (generic_def, gargs) = {
                let d = self.state.types.get(owner_id)?;
                (d.generic_def, d.generic_type_args.clone())
            };
            match generic_def {
                Some(TypeId::IMMUTABLE_ARRAY_OF_T) => {
                    let elem_ty = gargs.first().cloned().unwrap_or(ElementType::Object);
                    let elem_kind = self.element_type_to_array_kind(&elem_ty)?;
                    self.maybe_collect_garbage(call_stack, &[])?;
                    let empty_arr = self.state.heap.alloc_array(elem_kind, 0)?;
                    let imm_ref = self.state.heap.alloc_immutable_array(
                        owner_id,
                        elem_kind,
                        Some(empty_arr),
                    )?;
                    return Ok(Some(Value::ObjectRef(imm_ref)));
                }
                Some(TypeId::IMMUTABLE_LIST_OF_T) => {
                    let elem_ty = gargs.first().cloned().unwrap_or(ElementType::Object);
                    let elem_kind = self.element_type_to_array_kind(&elem_ty)?;
                    self.maybe_collect_garbage(call_stack, &[])?;
                    let imm_ref =
                        self.state
                            .heap
                            .alloc_immutable_list(owner_id, elem_kind, Vec::new())?;
                    return Ok(Some(Value::ObjectRef(imm_ref)));
                }
                Some(TypeId::IMMUTABLE_DICTIONARY_OF_KV) => {
                    self.maybe_collect_garbage(call_stack, &[])?;
                    let imm_ref =
                        self.state
                            .heap
                            .alloc_immutable_dictionary(owner_id, None, Vec::new())?;
                    return Ok(Some(Value::ObjectRef(imm_ref)));
                }
                Some(TypeId::FROZEN_DICTIONARY) => {
                    self.maybe_collect_garbage(call_stack, &[])?;
                    let r = self
                        .state
                        .heap
                        .alloc_frozen_dictionary(owner_id, None, Vec::new())?;
                    return Ok(Some(Value::ObjectRef(r)));
                }
                Some(TypeId::FROZEN_SET) => {
                    let elem_ty = gargs.first().cloned().unwrap_or(ElementType::Object);
                    let elem_kind = self.element_type_to_array_kind(&elem_ty)?;
                    self.maybe_collect_garbage(call_stack, &[])?;
                    let r =
                        self.state
                            .heap
                            .alloc_frozen_set(owner_id, elem_kind, None, Vec::new())?;
                    return Ok(Some(Value::ObjectRef(r)));
                }
                Some(TypeId::READONLY_SEQUENCE_OF_T) => {
                    let elem_ty = gargs.first().cloned().unwrap_or(ElementType::U1);
                    let elem_kind = self.element_type_to_array_kind(&elem_ty)?;
                    self.maybe_collect_garbage(call_stack, &[])?;
                    let r = self
                        .state
                        .heap
                        .alloc_readonly_sequence(owner_id, elem_kind, None, 0, 0)?;
                    return Ok(Some(Value::ObjectRef(r)));
                }
                _ => return Ok(None),
            }
        }
        if mr.class.table() != Some(TableId::TypeRef) {
            return Ok(None);
        }
        let tr = cur_metadata.type_ref(mr.class.row_index())?;
        match (tr.type_namespace, tr.type_name, mr.name) {
            ("System", "String", "Empty") => {
                self.maybe_collect_garbage(call_stack, &[])?;
                let r = self.state.heap.alloc_string(String::new())?;
                Ok(Some(Value::ObjectRef(r)))
            }
            ("System", "Decimal", "Zero" | "One" | "MinusOne" | "MaxValue" | "MinValue") => {
                let d = match mr.name {
                    "Zero" => ForgeDecimal::ZERO,
                    "One" => ForgeDecimal::ONE,
                    "MinusOne" => ForgeDecimal::MINUS_ONE,
                    "MaxValue" => ForgeDecimal::MAX_VALUE,
                    _ => ForgeDecimal::MIN_VALUE,
                };
                self.maybe_collect_garbage(call_stack, &[])?;
                let (lo, mid, hi, flags) = d.to_raw();
                let r = self.state.heap.alloc_decimal(lo, mid, hi, flags)?;
                Ok(Some(Value::ObjectRef(r)))
            }
            ("System", "TimeSpan", "Zero" | "MinValue" | "MaxValue") => {
                let ticks = match mr.name {
                    "Zero" => 0,
                    "MinValue" => i64::MIN,
                    _ => i64::MAX,
                };
                self.maybe_collect_garbage(call_stack, &[])?;
                let r = self.state.heap.alloc_timespan(ticks)?;
                Ok(Some(Value::ObjectRef(r)))
            }
            ("System", "DateTime", "UnixEpoch" | "MinValue" | "MaxValue") => {
                let (ticks, kind) = match mr.name {
                    "UnixEpoch" => (UNIX_EPOCH_TICKS, 1),
                    "MinValue" => (MIN_DATETIME_TICKS, 0),
                    _ => (MAX_DATETIME_TICKS, 0),
                };
                self.maybe_collect_garbage(call_stack, &[])?;
                let r = self.state.heap.alloc_datetime(ticks, kind)?;
                Ok(Some(Value::ObjectRef(r)))
            }
            ("System", "DateOnly", "MinValue" | "MaxValue") => {
                let dn = if mr.name == "MinValue" {
                    MIN_DATEONLY_DAY_NUMBER
                } else {
                    MAX_DATEONLY_DAY_NUMBER
                };
                self.maybe_collect_garbage(call_stack, &[])?;
                let r = self.state.heap.alloc_dateonly(dn)?;
                Ok(Some(Value::ObjectRef(r)))
            }
            ("System", "TimeOnly", "MinValue" | "MaxValue") => {
                let ticks = if mr.name == "MinValue" {
                    MIN_TIMEONLY_TICKS
                } else {
                    MAX_TIMEONLY_TICKS
                };
                self.maybe_collect_garbage(call_stack, &[])?;
                let r = self.state.heap.alloc_timeonly(ticks)?;
                Ok(Some(Value::ObjectRef(r)))
            }
            ("System", "DateTimeOffset", "UnixEpoch" | "MinValue" | "MaxValue") => {
                let utc_ticks = match mr.name {
                    "UnixEpoch" => UNIX_EPOCH_TICKS,
                    "MinValue" => MIN_DATETIME_TICKS,
                    _ => MAX_DATETIME_TICKS,
                };
                self.maybe_collect_garbage(call_stack, &[])?;
                let r = self.state.heap.alloc_datetime_offset(utc_ticks, 0)?;
                Ok(Some(Value::ObjectRef(r)))
            }
            ("System", "Guid", "Empty") => {
                self.maybe_collect_garbage(call_stack, &[])?;
                let r = self.state.heap.alloc_guid([0u8; 16])?;
                Ok(Some(Value::ObjectRef(r)))
            }
            (
                "System.Numerics",
                "Complex",
                "Zero" | "One" | "ImaginaryOne" | "NaN" | "Infinity",
            ) => {
                let (re, im) = match mr.name {
                    "Zero" => (0.0_f64, 0.0_f64),
                    "One" => (1.0_f64, 0.0_f64),
                    "ImaginaryOne" => (0.0_f64, 1.0_f64),
                    "NaN" => (f64::NAN, f64::NAN),
                    _ => (f64::INFINITY, f64::INFINITY),
                };
                self.maybe_collect_garbage(call_stack, &[])?;
                let r = self.state.heap.alloc_instance(
                    TypeId::COMPLEX,
                    vec![ManagedValue::from_f64(re), ManagedValue::from_f64(im)],
                )?;
                Ok(Some(Value::ObjectRef(r)))
            }
            ("System.Diagnostics", "Stopwatch", "Frequency") => {
                Ok(Some(Value::I64(STOPWATCH_FREQUENCY)))
            }
            ("System.Diagnostics", "Stopwatch", "IsHighResolution") => Ok(Some(Value::I32(1))),
            ("System.Net", "IPAddress", field_name) => {
                if let Some(addr) = sockets_reflection::lookup_ip_address_static_field(field_name) {
                    self.maybe_collect_garbage(call_stack, &[])?;
                    let r = self.state.heap.alloc_ip_address(addr)?;
                    Ok(Some(Value::ObjectRef(r)))
                } else {
                    Ok(None)
                }
            }
            _ => Ok(None),
        }
    }

    fn execute_ldsflda(
        &mut self,
        call_stack: &mut Vec<CallFrame>,
        caller_pc: usize,
        token: MetadataToken,
        offset: usize,
    ) -> Result<()> {
        if let Some(val) = self.try_load_bcl_static_field(call_stack, token)? {
            return current_frame_mut(call_stack)?.push(val);
        }
        let field = self.resolve_field_descriptor(call_stack, token, None, true, offset)?;
        if !field.is_static {
            return Err(ForgeError::runtime(
                544,
                format!(
                    "ldsflda cannot take address of instance field `{}`",
                    field.name
                ),
            )
            .with_context(format!("token={token}, offset=0x{offset:04X}")));
        }
        if self.trigger_cctor_if_needed(call_stack, caller_pc, field.owner_type_id, None)? {
            return Ok(());
        }
        current_frame_mut(call_stack)?
            .push(Value::StaticFieldRef(field.owner_type_id, field.slot_index))
    }

    fn execute_stsfld(
        &mut self,
        call_stack: &mut Vec<CallFrame>,
        caller_pc: usize,
        token: MetadataToken,
        offset: usize,
    ) -> Result<()> {
        let field = self.resolve_field_descriptor(call_stack, token, None, true, offset)?;
        if !field.is_static {
            return Err(ForgeError::runtime(
                544,
                format!("stsfld cannot write instance field `{}`", field.name),
            )
            .with_context(format!("token={token}, offset=0x{offset:04X}")));
        }
        if self.trigger_cctor_if_needed(call_stack, caller_pc, field.owner_type_id, None)? {
            return Ok(());
        }
        let val = current_frame_mut(call_stack)?.pop()?;
        let mv = val.into_managed(&field.field_type)?;
        self.state.statics.set_field(&field, mv)
    }

    fn execute_type_check(
        &mut self,
        call_stack: &mut Vec<CallFrame>,
        token: MetadataToken,
        throw_on_failure: bool,
        offset: usize,
    ) -> Result<()> {
        let (val, type_args, method_args) = {
            let frame = current_frame_mut(call_stack)?;
            let val = frame.pop()?;
            (
                val,
                frame.type_args().to_vec(),
                frame.method_args().to_vec(),
            )
        };
        match val {
            Value::Null => current_frame_mut(call_stack)?.push(Value::Null),
            Value::ObjectRef(obj_ref) => {
                let asm_idx = self.current_asm_idx(call_stack);
                let runtime_type = self.state.heap.object_type_id(obj_ref)?;
                let target_type = self
                    .state
                    .types
                    .resolve_type_token_in_context_in_assemblies(
                        asm_idx,
                        token,
                        self.metadatas,
                        &type_args,
                        &method_args,
                    )?;
                if self.state.types.is_assignable_to(runtime_type, target_type) {
                    current_frame_mut(call_stack)?.push(Value::ObjectRef(obj_ref))
                } else if throw_on_failure {
                    self.throw_builtin(call_stack, BuiltInExceptionKind::InvalidCastException)
                } else {
                    current_frame_mut(call_stack)?.push(Value::Null)
                }
            }
            other => Err(ForgeError::runtime(
                509,
                format!("expected object reference for cast/isinst, found {other}"),
            )
            .with_context(format!("token={token}, offset=0x{offset:04X}"))),
        }
    }

    fn execute_newarr(
        &mut self,
        call_stack: &mut Vec<CallFrame>,
        token: MetadataToken,
        offset: usize,
    ) -> Result<()> {
        self.maybe_collect_garbage(call_stack, &[])?;

        let (len_val, type_args, method_args) = {
            let frame = current_frame_mut(call_stack)?;
            let len_val = frame.pop()?;
            (
                len_val,
                frame.type_args().to_vec(),
                frame.method_args().to_vec(),
            )
        };
        let len_i64 = match len_val {
            Value::I32(n) => i64::from(n),
            Value::I64(n) => n,
            other => {
                return Err(ForgeError::runtime(
                    509,
                    format!("newarr requires integer length, found {other}"),
                )
                .with_context(format!("offset=0x{offset:04X}")));
            }
        };
        if len_i64 < 0 {
            return self.throw_builtin(call_stack, BuiltInExceptionKind::OverflowException);
        }
        let Ok(len) = usize::try_from(len_i64) else {
            return self.throw_builtin(call_stack, BuiltInExceptionKind::OverflowException);
        };
        if len > self.config.resources.max_array_elements {
            return Err(ForgeError::runtime(
                541,
                format!(
                    "array length {len} exceeds configured runtime limit ({})",
                    self.config.resources.max_array_elements
                ),
            )
            .with_context(format!("offset=0x{offset:04X}")));
        }

        let asm_idx = self.current_asm_idx(call_stack);
        let elem_ty = self
            .state
            .types
            .resolve_type_token_to_element_type_in_assemblies(
                asm_idx,
                token,
                self.metadatas,
                &type_args,
                &method_args,
            )?;
        let elem_kind = self.element_type_to_array_kind(&elem_ty)?;
        let estimated_bytes = len
            .checked_mul(elem_kind.element_byte_size())
            .and_then(|b| b.checked_add(HeapObject::OBJECT_HEADER_BYTES))
            .ok_or_else(|| {
                ForgeError::runtime(503, "managed array byte size overflow")
                    .with_context(format!("offset=0x{offset:04X}"))
            })?;
        if self.state.heap.would_exceed_bytes(estimated_bytes) {
            self.maybe_collect_garbage_for_bytes(call_stack, &[], estimated_bytes)?;
        }
        let arr_ref = if self.element_type_needs_value_alloc(&elem_ty) {
            self.state.heap.check_allocation_budget(estimated_bytes)?;
            let mut elems = Vec::new();
            elems.try_reserve_exact(len).map_err(|_| {
                ForgeError::runtime(
                    503,
                    format!("managed array allocation failed to reserve {len} elements"),
                )
                .with_context(format!("offset=0x{offset:04X}"))
            })?;
            for _ in 0..len {
                let def_val = self.default_value_for_element_type_alloc(&elem_ty)?;
                elems.push(def_val.into_managed(&elem_ty)?);
            }
            self.state
                .heap
                .alloc_array_with_elements(elem_kind, elems)?
        } else {
            self.state.heap.alloc_array(elem_kind, len)?
        };
        current_frame_mut(call_stack)?.push(Value::ObjectRef(arr_ref))
    }

    fn element_type_to_array_kind(&mut self, elem_ty: &ElementType) -> Result<ArrayElementKind> {
        element_type_to_array_kind_in_table_multi(&mut self.state.types, self.metadatas, elem_ty)
    }

    fn execute_ldelema(
        &mut self,
        call_stack: &mut Vec<CallFrame>,
        _token: MetadataToken,
        offset: usize,
    ) -> Result<()> {
        let (arr_val, idx_val) = {
            let frame = current_frame_mut(call_stack)?;
            let idx_val = frame.pop()?;
            let arr_val = frame.pop()?;
            (arr_val, idx_val)
        };
        let Some(arr_ref) = self.expect_non_null_or_throw(call_stack, arr_val, "ldelema")? else {
            return Ok(());
        };
        let (_, len) = self.state.heap.array_info(arr_ref)?;
        let Some(idx) = self.extract_array_index_or_throw(call_stack, idx_val, len, offset)? else {
            return Ok(());
        };
        current_frame_mut(call_stack)?.push(Value::ArrayElemRef(arr_ref, idx))
    }

    fn execute_ldelem(
        &mut self,
        call_stack: &mut Vec<CallFrame>,
        inst: Instruction,
        offset: usize,
    ) -> Result<()> {
        let (arr_val, idx_val) = {
            let frame = current_frame_mut(call_stack)?;
            let idx_val = frame.pop()?;
            let arr_val = frame.pop()?;
            (arr_val, idx_val)
        };
        let Some(arr_ref) =
            self.expect_non_null_or_throw(call_stack, arr_val, &inst.to_string())?
        else {
            return Ok(());
        };
        let (elem_kind, len) = self.state.heap.array_info(arr_ref)?;
        let Some(idx) = self.extract_array_index_or_throw(call_stack, idx_val, len, offset)? else {
            return Ok(());
        };
        let (_, mv) = self.state.heap.get_array_element(arr_ref, idx)?;

        let value = match (inst, mv) {
            (Instruction::LdElemI1, ManagedValue::I32(v)) => {
                let b = v.to_le_bytes()[0];
                Value::I32(i32::from(i8::from_le_bytes([b])))
            }
            (Instruction::LdElemI1 | Instruction::LdElemU1, ManagedValue::Bool(b)) => {
                Value::I32(i32::from(b))
            }
            (Instruction::LdElemU1, ManagedValue::I32(v)) => Value::I32(v & 0xFF),
            (Instruction::LdElemI2, ManagedValue::I32(v)) => {
                let b = v.to_le_bytes();
                Value::I32(i32::from(i16::from_le_bytes([b[0], b[1]])))
            }
            (Instruction::LdElemU2, ManagedValue::I32(v)) => Value::I32(v & 0xFFFF),
            (Instruction::LdElemI4 | Instruction::LdElemU4, ManagedValue::I32(v)) => Value::I32(v),
            (Instruction::LdElemI8 | Instruction::LdElemI, ManagedValue::I64(v)) => Value::I64(v),
            (Instruction::LdElemI, ManagedValue::I32(v)) => Value::I64(i64::from(v)),
            (Instruction::LdElemR4, ManagedValue::F32(bits)) => Value::F32(bits),
            (Instruction::LdElemR8, ManagedValue::F64(bits)) => Value::F64(bits),
            (Instruction::LdElemRef, ManagedValue::Null) if elem_kind.is_reference() => Value::Null,
            (Instruction::LdElemRef, ManagedValue::Object(r)) if elem_kind.is_reference() => {
                Value::ObjectRef(r)
            }
            _ => {
                return Err(ForgeError::runtime(
                    509,
                    format!("incompatible array element {mv} (kind={elem_kind:?}) for `{inst}`"),
                )
                .with_context(format!("offset=0x{offset:04X}")));
            }
        };
        current_frame_mut(call_stack)?.push(value)
    }

    #[allow(clippy::too_many_lines)]
    fn execute_stelem(
        &mut self,
        call_stack: &mut Vec<CallFrame>,
        inst: Instruction,
        offset: usize,
    ) -> Result<()> {
        let (arr_val, idx_val, val) = {
            let frame = current_frame_mut(call_stack)?;
            let val = frame.pop()?;
            let idx_val = frame.pop()?;
            let arr_val = frame.pop()?;
            (arr_val, idx_val, val)
        };
        let Some(arr_ref) =
            self.expect_non_null_or_throw(call_stack, arr_val, &inst.to_string())?
        else {
            return Ok(());
        };
        let (elem_kind, len) = self.state.heap.array_info(arr_ref)?;
        let Some(idx) = self.extract_array_index_or_throw(call_stack, idx_val, len, offset)? else {
            return Ok(());
        };

        let managed = match inst {
            Instruction::StElemI1 => {
                let raw = val.expect_i32("stelem.i1")?;
                match elem_kind {
                    ArrayElementKind::Bool => ManagedValue::Bool(raw != 0),
                    ArrayElementKind::U8 => ManagedValue::I32(i32::from(raw.to_le_bytes()[0])),
                    ArrayElementKind::I32 => {
                        let b = raw.to_le_bytes()[0];
                        ManagedValue::I32(i32::from(i8::from_le_bytes([b])))
                    }
                    _ => {
                        return Err(ForgeError::runtime(
                            509,
                            format!("stelem.i1 incompatible with array kind {elem_kind:?}"),
                        )
                        .with_context(format!("offset=0x{offset:04X}")));
                    }
                }
            }
            Instruction::StElemI2 => {
                let raw = val.expect_i32("stelem.i2")?;
                let b = raw.to_le_bytes();
                match elem_kind {
                    ArrayElementKind::U16 => {
                        ManagedValue::I32(i32::from(u16::from_le_bytes([b[0], b[1]])))
                    }
                    ArrayElementKind::I32 => {
                        ManagedValue::I32(i32::from(i16::from_le_bytes([b[0], b[1]])))
                    }
                    _ => {
                        return Err(ForgeError::runtime(
                            509,
                            format!("stelem.i2 incompatible with array kind {elem_kind:?}"),
                        )
                        .with_context(format!("offset=0x{offset:04X}")));
                    }
                }
            }
            Instruction::StElemI4 => {
                let raw = val.expect_i32("stelem.i4")?;
                if elem_kind != ArrayElementKind::I32 {
                    return Err(ForgeError::runtime(
                        509,
                        format!("stelem.i4 incompatible with array kind {elem_kind:?}"),
                    )
                    .with_context(format!("offset=0x{offset:04X}")));
                }
                ManagedValue::I32(raw)
            }
            Instruction::StElemI8 => {
                let raw = val.expect_i64("stelem.i8")?;
                if elem_kind != ArrayElementKind::I64 {
                    return Err(ForgeError::runtime(
                        509,
                        format!("stelem.i8 incompatible with array kind {elem_kind:?}"),
                    )
                    .with_context(format!("offset=0x{offset:04X}")));
                }
                ManagedValue::I64(raw)
            }
            Instruction::StElemI => {
                let raw = match val {
                    Value::I64(v) => v,
                    Value::I32(v) => i64::from(v),
                    other => {
                        return Err(ForgeError::runtime(
                            509,
                            format!("stelem.i requires integer value, found {other}"),
                        )
                        .with_context(format!("offset=0x{offset:04X}")));
                    }
                };
                if elem_kind != ArrayElementKind::I64 {
                    return Err(ForgeError::runtime(
                        509,
                        format!("stelem.i incompatible with array kind {elem_kind:?}"),
                    )
                    .with_context(format!("offset=0x{offset:04X}")));
                }
                ManagedValue::I64(raw)
            }
            Instruction::StElemR4 => {
                let raw = val.expect_f32("stelem.r4")?;
                if elem_kind != ArrayElementKind::F32 {
                    return Err(ForgeError::runtime(
                        509,
                        format!("stelem.r4 incompatible with array kind {elem_kind:?}"),
                    )
                    .with_context(format!("offset=0x{offset:04X}")));
                }
                ManagedValue::from_f32(raw)
            }
            Instruction::StElemR8 => {
                let raw = val.expect_f64("stelem.r8")?;
                if elem_kind != ArrayElementKind::F64 {
                    return Err(ForgeError::runtime(
                        509,
                        format!("stelem.r8 incompatible with array kind {elem_kind:?}"),
                    )
                    .with_context(format!("offset=0x{offset:04X}")));
                }
                ManagedValue::from_f64(raw)
            }
            Instruction::StElemRef => {
                let expected_type = match elem_kind {
                    ArrayElementKind::String => TypeId::STRING,
                    ArrayElementKind::Object(ty) => ty,
                    _ => {
                        return Err(ForgeError::runtime(
                            509,
                            format!("stelem.ref incompatible with primitive array {elem_kind:?}"),
                        )
                        .with_context(format!("offset=0x{offset:04X}")));
                    }
                };
                match val {
                    Value::Null => ManagedValue::Null,
                    Value::ObjectRef(child_ref) => {
                        let child_type = self.state.heap.object_type_id(child_ref)?;
                        if !self.state.types.is_assignable_to(child_type, expected_type) {
                            return Err(ForgeError::runtime(
                                543,
                                format!(
                                    "System.ArrayTypeMismatchException: cannot store {child_type} into {expected_type}[]"
                                ),
                            )
                            .with_context(format!("offset=0x{offset:04X}")));
                        }
                        ManagedValue::Object(child_ref)
                    }
                    other => {
                        return Err(ForgeError::runtime(
                            509,
                            format!("stelem.ref requires object reference or null, found {other}"),
                        )
                        .with_context(format!("offset=0x{offset:04X}")));
                    }
                }
            }
            _ => {
                return Err(ForgeError::runtime(
                    529,
                    format!("unexpected instruction `{inst}` in execute_stelem"),
                ));
            }
        };

        self.state.heap.set_array_element(arr_ref, idx, managed)
    }

    fn execute_ldelem_typed(
        &mut self,
        call_stack: &mut Vec<CallFrame>,
        token: MetadataToken,
        offset: usize,
    ) -> Result<()> {
        let (arr_val, idx_val, type_args, method_args) = {
            let frame = current_frame_mut(call_stack)?;
            let idx_val = frame.pop()?;
            let arr_val = frame.pop()?;
            (
                arr_val,
                idx_val,
                frame.type_args().to_vec(),
                frame.method_args().to_vec(),
            )
        };
        let Some(arr_ref) = self.expect_non_null_or_throw(call_stack, arr_val, "ldelem")? else {
            return Ok(());
        };
        let (_, len) = self.state.heap.array_info(arr_ref)?;
        let Some(idx) = self.extract_array_index_or_throw(call_stack, idx_val, len, offset)? else {
            return Ok(());
        };
        let asm_idx = self.current_asm_idx(call_stack);
        let _elem_ty = self
            .state
            .types
            .resolve_type_token_to_element_type_in_assemblies(
                asm_idx,
                token,
                self.metadatas,
                &type_args,
                &method_args,
            )?;
        let (_, mv) = self.state.heap.get_array_element(arr_ref, idx)?;
        let val = self.clone_value_type_if_needed(call_stack, Value::from_managed(mv))?;
        current_frame_mut(call_stack)?.push(val)
    }

    fn execute_stelem_typed(
        &mut self,
        call_stack: &mut Vec<CallFrame>,
        token: MetadataToken,
        offset: usize,
    ) -> Result<()> {
        let (arr_val, idx_val, val, type_args, method_args) = {
            let frame = current_frame_mut(call_stack)?;
            let val = frame.pop()?;
            let idx_val = frame.pop()?;
            let arr_val = frame.pop()?;
            (
                arr_val,
                idx_val,
                val,
                frame.type_args().to_vec(),
                frame.method_args().to_vec(),
            )
        };
        let Some(arr_ref) = self.expect_non_null_or_throw(call_stack, arr_val, "stelem")? else {
            return Ok(());
        };
        let (_, len) = self.state.heap.array_info(arr_ref)?;
        let Some(idx) = self.extract_array_index_or_throw(call_stack, idx_val, len, offset)? else {
            return Ok(());
        };
        let asm_idx = self.current_asm_idx(call_stack);
        let elem_ty = self
            .state
            .types
            .resolve_type_token_to_element_type_in_assemblies(
                asm_idx,
                token,
                self.metadatas,
                &type_args,
                &method_args,
            )?;
        let mv = val.into_managed(&elem_ty)?;
        self.state.heap.set_array_element(arr_ref, idx, mv)
    }

    #[allow(clippy::too_many_lines)]
    fn execute_call(
        &mut self,
        call_stack: &mut Vec<CallFrame>,
        caller_pc: usize,
        token: MetadataToken,
        offset: usize,
    ) -> Result<()> {
        let asm_idx = self.current_asm_idx(call_stack);
        match token.table() {
            Some(TableId::MethodDef) => {
                let scoped_tok = scope_token(asm_idx, token)?;
                // Delegate `Invoke` via non-virtual `call` (rare, e.g. sealed delegate call).
                if let Some(owner_type) = self.state.types.method_owner(scoped_tok)
                    && self.state.types.is_subtype_of(owner_type, TypeId::DELEGATE)
                    && let Some(desc) = self.state.types.method_descriptor(scoped_tok)
                    && desc.name == "Invoke"
                {
                    let param_count = desc.signature.params.len();
                    return self.invoke_delegate(call_stack, caller_pc, param_count, offset);
                }
                self.invoke_method_def(
                    call_stack,
                    caller_pc,
                    scoped_tok,
                    Vec::new(),
                    Vec::new(),
                    offset,
                )
            }
            Some(TableId::MethodSpec) => {
                if self.try_execute_external_method_spec(call_stack, token, offset)? {
                    return Ok(());
                }
                let target = self.resolve_method_spec(call_stack, token, offset)?;
                self.invoke_method_def(
                    call_stack,
                    caller_pc,
                    target.method_token,
                    target.type_args,
                    target.method_args,
                    offset,
                )
            }
            Some(TableId::MemberRef) => {
                self.invoke_member_ref(call_stack, caller_pc, token, false, offset)
            }
            _ => Err(ForgeError::runtime(
                530,
                format!("unsupported call target metadata token {token}"),
            )
            .with_context(format!("offset=0x{offset:04X}, token={token}"))),
        }
    }

    #[allow(clippy::too_many_lines)]
    fn try_execute_external_method_spec(
        &mut self,
        call_stack: &mut Vec<CallFrame>,
        token: MetadataToken,
        offset: usize,
    ) -> Result<bool> {
        let asm_idx = self.current_asm_idx(call_stack);
        let cur_metadata = self.metadatas[asm_idx];
        let row = cur_metadata.method_spec(token.row_index())?;
        if row.method.table() != Some(TableId::MemberRef) {
            return Ok(false);
        }
        let member_ref = cur_metadata.member_ref(row.method.row_index())?;
        let ms_sig = MethodSpecSig::parse(row.instantiation)?;
        let (cur_type_args, cur_method_args) = call_stack.last().map_or_else(
            || (Vec::new(), Vec::new()),
            |f| (f.type_args().to_vec(), f.method_args().to_vec()),
        );
        let mut method_args = Vec::with_capacity(ms_sig.type_args.len());
        for arg in &ms_sig.type_args {
            let canonical =
                self.state
                    .types
                    .canonicalize_element_type(asm_idx, arg, self.metadatas)?;
            method_args.push(substitute_element_type(
                &canonical,
                &cur_type_args,
                &cur_method_args,
            )?);
        }

        match member_ref.class.table() {
            Some(TableId::TypeRef) => {
                // If this TypeRef targets a loaded user assembly type (cross-assembly generic method!),
                // let `resolve_method_spec` handle it as a managed MethodDef!
                if let Ok(user_id) = self.state.types.resolve_type_token_in_assemblies(
                    asm_idx,
                    member_ref.class,
                    self.metadatas,
                ) && self.state.types.get(user_id)?.token.is_some()
                {
                    return Ok(false);
                }
                let tr = cur_metadata.type_ref(member_ref.class.row_index())?;
                match (tr.type_namespace, tr.type_name, member_ref.name) {
                    (
                        "System",
                        "Enum",
                        "Parse" | "TryParse" | "GetNames" | "GetName" | "IsDefined" | "GetValues",
                    ) => {
                        let sig = MethodSig::parse(member_ref.signature)?;
                        let enum_elem = method_args.first().cloned().ok_or_else(|| {
                            ForgeError::runtime(
                                546,
                                format!(
                                    "Enum.{}<TEnum> missing generic enum argument",
                                    member_ref.name
                                ),
                            )
                        })?;
                        let enum_ty = self
                            .state
                            .types
                            .resolve_element_type_to_type_id_in_assemblies(
                                &enum_elem,
                                self.metadatas,
                            )?;
                        let core_args = pop_core_args(call_stack, sig.params.len())?;
                        let outcome = self.run_corelib(call_stack, |ctx| {
                            dispatch_enum_generic_static(
                                ctx,
                                enum_ty,
                                member_ref.name,
                                &sig,
                                &core_args,
                            )
                        })?;
                        self.apply_corelib_outcome(call_stack, outcome)
                    }
                    ("System.Threading.Tasks", "Task", "Run") => {
                        let sig = MethodSig::parse(member_ref.signature)?;
                        let result_ty = method_args.first().cloned().ok_or_else(|| {
                            ForgeError::runtime(546, "Task.Run<T> missing generic type argument")
                        })?;
                        self.execute_task_run(
                            call_stack,
                            Some(result_ty),
                            sig.params.len(),
                            offset,
                        )?;
                        Ok(true)
                    }
                    ("System.Threading.Tasks", "Parallel", "ForEach") => {
                        let sig = MethodSig::parse(member_ref.signature)?;
                        self.execute_parallel_foreach(call_stack, &sig, offset)?;
                        Ok(true)
                    }
                    ("System.Threading.Tasks", "Task", "WhenAll") => {
                        let elem_ty = method_args.first().cloned().ok_or_else(|| {
                            ForgeError::runtime(
                                546,
                                "Task.WhenAll<T> missing generic type argument",
                            )
                        })?;
                        self.execute_task_when_all(call_stack, Some(elem_ty), offset)?;
                        Ok(true)
                    }
                    ("System.Threading.Tasks", "Task", "WhenAny") => {
                        let sig = MethodSig::parse(member_ref.signature)?;
                        let elem_ty = method_args.first().cloned().ok_or_else(|| {
                            ForgeError::runtime(
                                546,
                                "Task.WhenAny<T> missing generic type argument",
                            )
                        })?;
                        self.execute_task_when_any(
                            call_stack,
                            sig.params.len(),
                            Some(&elem_ty),
                            offset,
                        )?;
                        Ok(true)
                    }
                    (
                        "System.Threading.Tasks",
                        "Task" | "ValueTask",
                        "FromResult" | "FromException" | "FromCanceled",
                    ) => {
                        let result_ty = method_args.first().cloned().ok_or_else(|| {
                            ForgeError::runtime(
                                546,
                                format!("Task.{}<T> missing generic argument", member_ref.name),
                            )
                        })?;
                        let closed_task_id = self
                            .state
                            .types
                            .instantiate_generic_type_by_id_in_assemblies(
                                TypeId::TASK_OF_T,
                                vec![result_ty.clone()],
                                self.metadatas,
                            )?;
                        let core_args = pop_core_args(call_stack, 1)?;
                        let outcome = self.run_corelib(call_stack, |ctx| {
                            dispatch_task_generic_static(
                                ctx,
                                member_ref.name,
                                closed_task_id,
                                &result_ty,
                                &core_args,
                            )
                        })?;
                        self.apply_corelib_outcome(call_stack, outcome)
                    }
                    (
                        "System.Threading.Channels",
                        "Channel",
                        "CreateUnbounded" | "CreateBounded",
                    ) => {
                        let sig = MethodSig::parse(member_ref.signature)?;
                        let elem_ty = method_args.first().cloned().ok_or_else(|| {
                            ForgeError::runtime(
                                546,
                                format!("Channel.{}<T> missing generic argument", member_ref.name),
                            )
                        })?;
                        self.execute_channel_factory(call_stack, member_ref.name, &elem_ty, &sig)
                    }
                    (
                        "System.Runtime.CompilerServices",
                        "AsyncTaskMethodBuilder" | "AsyncValueTaskMethodBuilder",
                        "Start",
                    ) => {
                        self.invoke_async_builder_start(call_stack, offset)?;
                        Ok(true)
                    }
                    (
                        "System.Runtime.CompilerServices",
                        "AsyncTaskMethodBuilder" | "AsyncValueTaskMethodBuilder",
                        "AwaitUnsafeOnCompleted" | "AwaitOnCompleted",
                    ) => {
                        self.invoke_async_builder_await(call_stack, offset)?;
                        Ok(true)
                    }
                    ("System.Text.Json", "JsonSerializer", "Serialize") => {
                        let sig = MethodSig::parse(member_ref.signature)?;
                        let target_ty = method_args.first().cloned().unwrap_or(ElementType::Object);
                        let core_args = pop_core_args(call_stack, sig.params.len())?;
                        let val_arg = core_args.first().copied().unwrap_or(CoreValue::Null);
                        let opts_arg = core_args.get(1).copied();
                        let metadata = self.metadatas[asm_idx];
                        let outcome =
                            self.run_corelib_with_reflection(call_stack, |ctx, reflection| {
                                dispatch_json_serialize(
                                    ctx, reflection, metadata, &target_ty, val_arg, opts_arg,
                                )
                            })?;
                        self.apply_corelib_outcome(call_stack, outcome)
                    }
                    ("System.Text.Json", "JsonSerializer", "Deserialize") => {
                        let sig = MethodSig::parse(member_ref.signature)?;
                        let target_ty = method_args.first().cloned().unwrap_or(ElementType::Object);
                        let core_args = pop_core_args(call_stack, sig.params.len())?;
                        let json_arg = core_args.first().copied().unwrap_or(CoreValue::Null);
                        let opts_arg = core_args.get(1).copied();
                        let mut extra_roots: Vec<GcRef> =
                            json_arg.as_gc_ref().into_iter().collect();
                        if let Some(r) = opts_arg.and_then(CoreValue::as_gc_ref) {
                            extra_roots.push(r);
                        }
                        self.maybe_collect_garbage(call_stack, &extra_roots)?;
                        let outcome = dispatch_json_deserialize(
                            &mut self.state.heap,
                            &mut self.state.types,
                            &self.state.reflection,
                            self.metadatas[asm_idx],
                            &target_ty,
                            json_arg,
                            opts_arg,
                        )?;
                        self.apply_corelib_outcome(call_stack, outcome)
                    }
                    (
                        "System.Diagnostics.Metrics",
                        "Meter",
                        "CreateCounter" | "CreateUpDownCounter" | "CreateHistogram",
                    ) => {
                        let sig = MethodSig::parse(member_ref.signature)?;
                        self.execute_meter_create_instrument(
                            call_stack,
                            member_ref.name,
                            &sig,
                            &method_args,
                        )
                    }
                    (
                        "System.Diagnostics.Metrics",
                        "MeterListener",
                        "SetMeasurementEventCallback",
                    ) => {
                        let sig = MethodSig::parse(member_ref.signature)?;
                        self.execute_meter_listener_set_callback(call_stack, &sig, &method_args)
                    }
                    ("System.Net.Http.Json", "HttpClientJsonExtensions", "GetFromJsonAsync") => {
                        let sig = MethodSig::parse(member_ref.signature)?;
                        self.execute_http_client_get_from_json_async(
                            call_stack,
                            asm_idx,
                            &sig,
                            &method_args,
                        )
                    }
                    ("System.Net.Http.Json", "HttpClientJsonExtensions", "PostAsJsonAsync") => {
                        let sig = MethodSig::parse(member_ref.signature)?;
                        self.execute_http_client_post_as_json_async(
                            call_stack,
                            asm_idx,
                            &sig,
                            &method_args,
                        )
                    }
                    ("System.Net.Http.Json", "HttpContentJsonExtensions", "ReadFromJsonAsync") => {
                        let sig = MethodSig::parse(member_ref.signature)?;
                        self.execute_http_content_read_from_json_async(
                            call_stack,
                            asm_idx,
                            &sig,
                            &method_args,
                        )
                    }
                    ("System.Net.Http.Json", "JsonContent", "Create") => {
                        let sig = MethodSig::parse(member_ref.signature)?;
                        self.execute_json_content_create(call_stack, asm_idx, &sig, &method_args)
                    }
                    ("System.Collections.Generic", "KeyValuePair", "Create") => {
                        let sig = MethodSig::parse(member_ref.signature)?;
                        let key_ty = method_args.first().cloned().unwrap_or(ElementType::Object);
                        let val_ty = method_args.get(1).cloned().unwrap_or(ElementType::Object);
                        let kvp_id = self
                            .state
                            .types
                            .instantiate_generic_type_by_id_in_assemblies(
                                TypeId::KEY_VALUE_PAIR,
                                vec![key_ty.clone(), val_ty.clone()],
                                self.metadatas,
                            )?;
                        let core_args = pop_core_args(call_stack, sig.params.len())?;
                        let outcome = self.run_corelib(call_stack, |ctx| {
                            dispatch_kvp_newobj(ctx, kvp_id, &key_ty, &val_ty, &sig, &core_args)
                        })?;
                        self.apply_corelib_outcome(call_stack, outcome)
                    }
                    ("System.Runtime.CompilerServices", "RuntimeHelpers", "GetSubArray") => {
                        let sig = MethodSig::parse(member_ref.signature)?;
                        let elem_ty = method_args.first().cloned().unwrap_or(ElementType::Object);
                        let elem_kind = self.element_type_to_array_kind(&elem_ty)?;
                        let core_args = pop_core_args(call_stack, sig.params.len())?;
                        let outcome = self.run_corelib(call_stack, |ctx| {
                            dispatch_runtime_helpers_get_sub_array(ctx, elem_kind, &core_args)
                        })?;
                        self.apply_corelib_outcome(call_stack, outcome)
                    }
                    ("System.Runtime.CompilerServices", "RuntimeHelpers", "CreateSpan") => {
                        let elem_ty = method_args.first().cloned().unwrap_or(ElementType::Object);
                        let elem_kind = self.element_type_to_array_kind(&elem_ty)?;
                        let handle_val = current_frame_mut(call_stack)?.pop()?;
                        let field_tok_raw = match handle_val {
                            Value::I64(v) => u32::try_from(v).map_err(|_| {
                                ForgeError::runtime(546, format!("invalid RuntimeFieldHandle {v}"))
                            })?,
                            Value::I32(v) => v.cast_unsigned(),
                            other => {
                                return Err(ForgeError::runtime(
                                    509,
                                    format!(
                                        "RuntimeHelpers.CreateSpan expected RuntimeFieldHandle, found {other}"
                                    ),
                                ));
                            }
                        };
                        let field_tok = MetadataToken::from_raw(field_tok_raw);
                        let (field_asm_idx, local_field_tok) =
                            unscope_token(field_tok, self.metadatas.len());
                        let field_md = self.metadatas[field_asm_idx];
                        let field_pe = &self.pes[field_asm_idx];
                        let rva = field_md.find_field_rva(local_field_tok)?.ok_or_else(|| {
                            ForgeError::runtime(
                                547,
                                format!(
                                    "FieldRVA entry missing for RuntimeFieldHandle {field_tok}"
                                ),
                            )
                        })?;
                        let raw_data = field_pe.slice_from_rva(rva)?;
                        let blob_size: usize = if local_field_tok.table() == Some(TableId::Field) {
                            field_md
                                .field(local_field_tok.row_index())
                                .ok()
                                .and_then(|f| forge_metadata::FieldSig::parse(f.signature).ok())
                                .and_then(|fs| match fs.field_type {
                                    ElementType::I1 | ElementType::U1 | ElementType::Boolean => {
                                        Some(1)
                                    }
                                    ElementType::I2 | ElementType::U2 | ElementType::Char => {
                                        Some(2)
                                    }
                                    ElementType::I4 | ElementType::U4 | ElementType::R4 => Some(4),
                                    ElementType::I8 | ElementType::U8 | ElementType::R8 => Some(8),
                                    ElementType::ValueType(tok) | ElementType::Class(tok)
                                        if tok.table() == Some(TableId::TypeDef) =>
                                    {
                                        field_md.type_def(tok.row_index()).ok().and_then(|td| {
                                            td.type_name
                                                .strip_prefix("__StaticArrayInitTypeSize=")
                                                .and_then(|rest| rest.split('_').next())
                                                .and_then(|n| n.parse::<usize>().ok())
                                        })
                                    }
                                    _ => None,
                                })
                                .unwrap_or(0)
                        } else {
                            0
                        };
                        let elements: Vec<ManagedValue> = match elem_ty {
                            ElementType::Boolean => (0..blob_size)
                                .map(|i| {
                                    raw_data
                                        .get(i)
                                        .map(|&b| ManagedValue::Bool(b != 0))
                                        .ok_or_else(|| {
                                            ForgeError::runtime(541, "truncated FieldRVA bool span")
                                        })
                                })
                                .collect::<Result<Vec<_>>>()?,
                            ElementType::I1 => (0..blob_size)
                                .map(|i| {
                                    raw_data
                                        .get(i)
                                        .map(|&b| {
                                            ManagedValue::I32(i32::from(i8::from_le_bytes([b])))
                                        })
                                        .ok_or_else(|| {
                                            ForgeError::runtime(
                                                541,
                                                "truncated FieldRVA sbyte span",
                                            )
                                        })
                                })
                                .collect::<Result<Vec<_>>>()?,
                            ElementType::U1 => (0..blob_size)
                                .map(|i| {
                                    raw_data
                                        .get(i)
                                        .map(|&b| ManagedValue::I32(i32::from(b)))
                                        .ok_or_else(|| {
                                            ForgeError::runtime(541, "truncated FieldRVA byte span")
                                        })
                                })
                                .collect::<Result<Vec<_>>>()?,
                            ElementType::I2 => (0..blob_size / 2)
                                .map(|i| {
                                    let b = raw_data.get(i * 2..i * 2 + 2).ok_or_else(|| {
                                        ForgeError::runtime(541, "truncated FieldRVA i16 span")
                                    })?;
                                    Ok(ManagedValue::I32(i32::from(i16::from_le_bytes([
                                        b[0], b[1],
                                    ]))))
                                })
                                .collect::<Result<Vec<_>>>()?,
                            ElementType::U2 | ElementType::Char => (0..blob_size / 2)
                                .map(|i| {
                                    let b = raw_data.get(i * 2..i * 2 + 2).ok_or_else(|| {
                                        ForgeError::runtime(541, "truncated FieldRVA u16/char span")
                                    })?;
                                    Ok(ManagedValue::I32(i32::from(u16::from_le_bytes([
                                        b[0], b[1],
                                    ]))))
                                })
                                .collect::<Result<Vec<_>>>()?,
                            ElementType::I4 | ElementType::U4 => (0..blob_size / 4)
                                .map(|i| {
                                    let b = raw_data.get(i * 4..i * 4 + 4).ok_or_else(|| {
                                        ForgeError::runtime(541, "truncated FieldRVA i32 span")
                                    })?;
                                    Ok(ManagedValue::I32(i32::from_le_bytes([
                                        b[0], b[1], b[2], b[3],
                                    ])))
                                })
                                .collect::<Result<Vec<_>>>()?,
                            ElementType::I8 | ElementType::U8 => (0..blob_size / 8)
                                .map(|i| {
                                    let b = raw_data.get(i * 8..i * 8 + 8).ok_or_else(|| {
                                        ForgeError::runtime(541, "truncated FieldRVA i64 span")
                                    })?;
                                    Ok(ManagedValue::I64(i64::from_le_bytes([
                                        b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
                                    ])))
                                })
                                .collect::<Result<Vec<_>>>()?,
                            ElementType::R4 => (0..blob_size / 4)
                                .map(|i| {
                                    let b = raw_data.get(i * 4..i * 4 + 4).ok_or_else(|| {
                                        ForgeError::runtime(541, "truncated FieldRVA f32 span")
                                    })?;
                                    Ok(ManagedValue::F32(u32::from_le_bytes([
                                        b[0], b[1], b[2], b[3],
                                    ])))
                                })
                                .collect::<Result<Vec<_>>>()?,
                            ElementType::R8 => (0..blob_size / 8)
                                .map(|i| {
                                    let b = raw_data.get(i * 8..i * 8 + 8).ok_or_else(|| {
                                        ForgeError::runtime(541, "truncated FieldRVA f64 span")
                                    })?;
                                    Ok(ManagedValue::F64(u64::from_le_bytes([
                                        b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
                                    ])))
                                })
                                .collect::<Result<Vec<_>>>()?,
                            other => {
                                return Err(ForgeError::runtime(
                                    531,
                                    format!(
                                        "RuntimeHelpers.CreateSpan unsupported for element type {other:?}"
                                    ),
                                ));
                            }
                        };
                        let len = elements.len();
                        let ro_span_type_id = self
                            .state
                            .types
                            .instantiate_generic_type_by_id_in_assemblies(
                                TypeId::READONLY_SPAN_OF_T,
                                vec![elem_ty],
                                self.metadatas,
                            )?;
                        self.maybe_collect_garbage(call_stack, &[])?;
                        let arr_ref = self
                            .state
                            .heap
                            .alloc_array_with_elements(elem_kind, elements)?;
                        let span_ref = self.state.heap.alloc_span(
                            ro_span_type_id,
                            true,
                            elem_kind,
                            forge_gc::SpanBacking::Array(arr_ref),
                            0,
                            len,
                        )?;
                        current_frame_mut(call_stack)?.push(Value::ObjectRef(span_ref))?;
                        Ok(true)
                    }
                    ("System.Text.Json.Nodes", "JsonValue", "Create") => {
                        let sig = MethodSig::parse(member_ref.signature)?;
                        let value_ty = method_args.first().cloned().unwrap_or(ElementType::Object);
                        let core_args = pop_core_args(call_stack, sig.params.len())?;
                        let outcome = self.run_corelib(call_stack, |ctx| {
                            dispatch_json_value_generic_static(
                                ctx,
                                member_ref.name,
                                &value_ty,
                                &core_args,
                            )
                        })?;
                        self.apply_corelib_outcome(call_stack, outcome)
                    }
                    (
                        "System.Text.Json.Nodes",
                        "JsonNode" | "JsonObject" | "JsonArray" | "JsonValue",
                        "GetValue" | "TryGetValue" | "Add",
                    ) => {
                        let sig = MethodSig::parse(member_ref.signature)?;
                        let target_ty = method_args.first().cloned().unwrap_or(ElementType::Object);
                        let (receiver, core_args) =
                            pop_core_receiver_and_args(call_stack, sig.params.len())?;
                        let outcome = self.run_corelib(call_stack, |ctx| {
                            dispatch_json_node_generic_instance(
                                ctx,
                                member_ref.name,
                                &target_ty,
                                receiver,
                                &core_args,
                            )
                        })?;
                        self.apply_corelib_outcome(call_stack, outcome)
                    }
                    ("System.Buffers", "BuffersExtensions", _) => {
                        let sig = MethodSig::parse(member_ref.signature)?;
                        let elem_ty = method_args.first().cloned().unwrap_or(ElementType::U1);
                        let elem_kind = self.element_type_to_array_kind(&elem_ty)?;
                        let nullable_seq_pos_type_id = self
                            .state
                            .types
                            .instantiate_generic_type_by_id_in_assemblies(
                                TypeId::NULLABLE_OF_T,
                                vec![ElementType::Object],
                                self.metadatas,
                            )?;
                        let core_args = pop_core_args(call_stack, sig.params.len())?;
                        let outcome = self.run_corelib(call_stack, |ctx| {
                            dispatch_buffers_extensions_generic(
                                ctx,
                                member_ref.name,
                                &elem_ty,
                                elem_kind,
                                nullable_seq_pos_type_id,
                                &core_args,
                            )
                        })?;
                        self.apply_corelib_outcome(call_stack, outcome)
                    }
                    ("System", "MemoryExtensions", _) => {
                        let sig = MethodSig::parse(member_ref.signature)?;
                        let elem_ty = method_args.first().cloned().unwrap_or(ElementType::Object);
                        let elem_kind = self.element_type_to_array_kind(&elem_ty)?;
                        let span_type_id = self
                            .state
                            .types
                            .instantiate_generic_type_by_id_in_assemblies(
                                TypeId::SPAN_OF_T,
                                vec![elem_ty.clone()],
                                self.metadatas,
                            )?;
                        let mem_type_id = self
                            .state
                            .types
                            .instantiate_generic_type_by_id_in_assemblies(
                                TypeId::MEMORY_OF_T,
                                vec![elem_ty.clone()],
                                self.metadatas,
                            )?;
                        let core_args = pop_core_args(call_stack, sig.params.len())?;
                        let outcome = self.run_corelib(call_stack, |ctx| {
                            dispatch_memory_extensions_generic(
                                ctx,
                                span_type_id,
                                mem_type_id,
                                &elem_ty,
                                elem_kind,
                                member_ref.name,
                                &sig,
                                &core_args,
                            )
                        })?;
                        self.apply_corelib_outcome(call_stack, outcome)
                    }
                    ("System.Collections.Immutable", "ImmutableArray", _) => {
                        let sig = MethodSig::parse(member_ref.signature)?;
                        let elem_ty = method_args.first().cloned().unwrap_or(ElementType::Object);
                        let elem_kind = self.element_type_to_array_kind(&elem_ty)?;
                        let imm_arr_type_id = self
                            .state
                            .types
                            .instantiate_generic_type_by_id_in_assemblies(
                                TypeId::IMMUTABLE_ARRAY_OF_T,
                                vec![elem_ty.clone()],
                                self.metadatas,
                            )?;
                        let builder_type_id = self
                            .state
                            .types
                            .instantiate_generic_type_by_id_in_assemblies(
                                TypeId::IMMUTABLE_ARRAY_BUILDER,
                                vec![elem_ty.clone()],
                                self.metadatas,
                            )?;
                        if matches!(member_ref.name, "CreateRange" | "ToImmutableArray")
                            && sig.params.len() == 1
                        {
                            let src = current_frame_mut(call_stack)?.pop()?;
                            let Value::ObjectRef(src_ref) = src else {
                                self.throw_builtin_with_message(
                                    call_stack,
                                    BuiltInExceptionKind::ArgumentNullException,
                                    Some("Value cannot be null. (Parameter 'items')"),
                                )?;
                                return Ok(true);
                            };
                            if let HeapObject::ImmutableArrayBuilder { items, .. } =
                                self.state.heap.get(src_ref)?
                            {
                                let snapshot = items.clone();
                                self.maybe_collect_garbage(call_stack, &[src_ref])?;
                                let arr_ref = self
                                    .state
                                    .heap
                                    .alloc_array_with_elements(elem_kind, snapshot)?;
                                let imm_ref = self.state.heap.alloc_immutable_array(
                                    imm_arr_type_id,
                                    elem_kind,
                                    Some(arr_ref),
                                )?;
                                current_frame_mut(call_stack)?.push(Value::ObjectRef(imm_ref))?;
                                return Ok(true);
                            }
                            let task = LinqTask::with_root(LinqCont::TerminalStart {
                                state: TerminalState::ToImmutableArray {
                                    imm_array_type_id: imm_arr_type_id,
                                    elem_type: elem_ty,
                                    elem_kind,
                                    items: Vec::new(),
                                },
                            });
                            let _ = self.drive_linq_continuation(
                                call_stack,
                                task,
                                DriveStart::GetEnumerator(src_ref),
                            )?;
                            return Ok(true);
                        }
                        let core_args = pop_core_args(call_stack, sig.params.len())?;
                        let outcome = self.run_corelib(call_stack, |ctx| {
                            dispatch_immutable_array_static_generic(
                                ctx,
                                imm_arr_type_id,
                                builder_type_id,
                                &elem_ty,
                                elem_kind,
                                member_ref.name,
                                &sig,
                                &core_args,
                            )
                        })?;
                        self.apply_corelib_outcome(call_stack, outcome)
                    }
                    ("System.Collections.Immutable", "ImmutableList", _) => {
                        let sig = MethodSig::parse(member_ref.signature)?;
                        let elem_ty = method_args.first().cloned().unwrap_or(ElementType::Object);
                        let elem_kind = self.element_type_to_array_kind(&elem_ty)?;
                        let imm_list_type_id = self
                            .state
                            .types
                            .instantiate_generic_type_by_id_in_assemblies(
                                TypeId::IMMUTABLE_LIST_OF_T,
                                vec![elem_ty.clone()],
                                self.metadatas,
                            )?;
                        let builder_type_id = self
                            .state
                            .types
                            .instantiate_generic_type_by_id_in_assemblies(
                                TypeId::IMMUTABLE_LIST_BUILDER,
                                vec![elem_ty.clone()],
                                self.metadatas,
                            )?;
                        if matches!(member_ref.name, "CreateRange" | "ToImmutableList")
                            && sig.params.len() == 1
                        {
                            let src = current_frame_mut(call_stack)?.pop()?;
                            let Value::ObjectRef(src_ref) = src else {
                                self.throw_builtin_with_message(
                                    call_stack,
                                    BuiltInExceptionKind::ArgumentNullException,
                                    Some("Value cannot be null. (Parameter 'source')"),
                                )?;
                                return Ok(true);
                            };
                            let task = LinqTask::with_root(LinqCont::TerminalStart {
                                state: TerminalState::ToImmutableList {
                                    imm_list_type_id,
                                    elem_type: elem_ty,
                                    elem_kind,
                                    items: Vec::new(),
                                },
                            });
                            let _ = self.drive_linq_continuation(
                                call_stack,
                                task,
                                DriveStart::GetEnumerator(src_ref),
                            )?;
                            return Ok(true);
                        }
                        let core_args = pop_core_args(call_stack, sig.params.len())?;
                        let outcome = self.run_corelib(call_stack, |ctx| {
                            dispatch_immutable_list_static_generic(
                                ctx,
                                imm_list_type_id,
                                builder_type_id,
                                &elem_ty,
                                elem_kind,
                                member_ref.name,
                                &sig,
                                &core_args,
                            )
                        })?;
                        self.apply_corelib_outcome(call_stack, outcome)
                    }
                    ("System.Collections.Immutable", "ImmutableDictionary", _) => {
                        let sig = MethodSig::parse(member_ref.signature)?;
                        if matches!(member_ref.name, "CreateRange" | "ToImmutableDictionary") {
                            let param_count = sig.params.len();
                            let mut args = Vec::with_capacity(param_count);
                            {
                                let caller = current_frame_mut(call_stack)?;
                                for _ in 0..param_count {
                                    args.push(caller.pop()?);
                                }
                            }
                            args.reverse();
                            let (src_val, key_sel, elem_sel, comparer, key_ty, val_ty) =
                                if member_ref.name == "CreateRange" {
                                    let key_ty =
                                        method_args.first().cloned().unwrap_or(ElementType::Object);
                                    let val_ty =
                                        method_args.get(1).cloned().unwrap_or(ElementType::Object);
                                    match param_count {
                                        1 => (args[0], None, None, None, key_ty, val_ty),
                                        2 => {
                                            let cmp = match args[0] {
                                                Value::ObjectRef(r) => Some(r),
                                                _ => None,
                                            };
                                            (args[1], None, None, cmp, key_ty, val_ty)
                                        }
                                        3 => {
                                            let cmp = match args[0] {
                                                Value::ObjectRef(r) => Some(r),
                                                _ => None,
                                            };
                                            (args[2], None, None, cmp, key_ty, val_ty)
                                        }
                                        _ => return Ok(false),
                                    }
                                } else {
                                    let is_kvp_overload = param_count == 1
                                        || (method_args.len() == 2
                                            && args.get(1).is_some_and(|v| match v {
                                                Value::ObjectRef(r) => !matches!(
                                                    self.state.heap.get(*r),
                                                    Ok(HeapObject::Delegate { .. })
                                                ),
                                                _ => false,
                                            }));
                                    if is_kvp_overload {
                                        let key_ty = method_args
                                            .first()
                                            .cloned()
                                            .unwrap_or(ElementType::Object);
                                        let val_ty = method_args
                                            .get(1)
                                            .cloned()
                                            .unwrap_or(ElementType::Object);
                                        let cmp = args.get(1).and_then(|v| match *v {
                                            Value::ObjectRef(r) => Some(r),
                                            _ => None,
                                        });
                                        (args[0], None, None, cmp, key_ty, val_ty)
                                    } else {
                                        let src_ty = method_args
                                            .first()
                                            .cloned()
                                            .unwrap_or(ElementType::Object);
                                        let key_ty = method_args
                                            .get(1)
                                            .cloned()
                                            .unwrap_or(ElementType::Object);
                                        let has_elem_sel = method_args.len() >= 3;
                                        let val_ty = if has_elem_sel {
                                            method_args
                                                .get(2)
                                                .cloned()
                                                .unwrap_or(ElementType::Object)
                                        } else {
                                            src_ty
                                        };
                                        let Value::ObjectRef(ks) = args[1] else {
                                            self.throw_builtin_with_message(
                                                call_stack,
                                                BuiltInExceptionKind::ArgumentNullException,
                                                Some("Value cannot be null. (Parameter 'keySelector')"),
                                            )?;
                                            return Ok(true);
                                        };
                                        let (es, cmp_idx) = if has_elem_sel {
                                            let Value::ObjectRef(es_ref) = args[2] else {
                                                self.throw_builtin_with_message(
                                                    call_stack,
                                                    BuiltInExceptionKind::ArgumentNullException,
                                                    Some(
                                                        "Value cannot be null. (Parameter 'elementSelector')",
                                                    ),
                                                )?;
                                                return Ok(true);
                                            };
                                            (Some(es_ref), 3usize)
                                        } else {
                                            (None, 2usize)
                                        };
                                        let cmp = args.get(cmp_idx).and_then(|v| match *v {
                                            Value::ObjectRef(r) => Some(r),
                                            _ => None,
                                        });
                                        (args[0], Some(ks), es, cmp, key_ty, val_ty)
                                    }
                                };
                            let Value::ObjectRef(src_ref) = src_val else {
                                self.throw_builtin_with_message(
                                    call_stack,
                                    BuiltInExceptionKind::ArgumentNullException,
                                    Some("Value cannot be null. (Parameter 'source')"),
                                )?;
                                return Ok(true);
                            };
                            let imm_dict_type_id = self
                                .state
                                .types
                                .instantiate_generic_type_by_id_in_assemblies(
                                    TypeId::IMMUTABLE_DICTIONARY_OF_KV,
                                    vec![key_ty.clone(), val_ty.clone()],
                                    self.metadatas,
                                )?;
                            let task = LinqTask::with_root(LinqCont::TerminalStart {
                                state: TerminalState::ToImmutableDictionary {
                                    imm_dict_type_id,
                                    key_type: key_ty,
                                    val_type: val_ty,
                                    key_selector: key_sel,
                                    elem_selector: elem_sel,
                                    comparer,
                                    entries: Vec::new(),
                                },
                            });
                            let _ = self.drive_linq_continuation(
                                call_stack,
                                task,
                                DriveStart::GetEnumerator(src_ref),
                            )?;
                            return Ok(true);
                        }
                        let key_ty = method_args.first().cloned().unwrap_or(ElementType::Object);
                        let val_ty = method_args.get(1).cloned().unwrap_or(ElementType::Object);
                        let imm_dict_type_id = self
                            .state
                            .types
                            .instantiate_generic_type_by_id_in_assemblies(
                                TypeId::IMMUTABLE_DICTIONARY_OF_KV,
                                vec![key_ty.clone(), val_ty.clone()],
                                self.metadatas,
                            )?;
                        let builder_type_id = self
                            .state
                            .types
                            .instantiate_generic_type_by_id_in_assemblies(
                                TypeId::IMMUTABLE_DICTIONARY_BUILDER,
                                vec![key_ty, val_ty],
                                self.metadatas,
                            )?;
                        let core_args = pop_core_args(call_stack, sig.params.len())?;
                        let outcome = self.run_corelib(call_stack, |ctx| {
                            dispatch_immutable_dict_static_generic(
                                ctx,
                                imm_dict_type_id,
                                builder_type_id,
                                member_ref.name,
                                &sig,
                                &core_args,
                            )
                        })?;
                        self.apply_corelib_outcome(call_stack, outcome)
                    }
                    ("System.Collections.Frozen", "FrozenDictionary", "ToFrozenDictionary") => {
                        let sig = MethodSig::parse(member_ref.signature)?;
                        let param_count = sig.params.len();
                        let mut args = Vec::with_capacity(param_count);
                        {
                            let caller = current_frame_mut(call_stack)?;
                            for _ in 0..param_count {
                                args.push(caller.pop()?);
                            }
                        }
                        args.reverse();
                        let param1_is_comparer = matches!(
                            sig.params.get(1),
                            Some(ElementType::GenericInst { generic_type, .. })
                                if self
                                    .state
                                    .types
                                    .resolve_type_token_in_assemblies(
                                        asm_idx,
                                        *generic_type,
                                        self.metadatas,
                                    )
                                    .ok()
                                    == Some(TypeId::IEQUALITY_COMPARER_OF_T)
                        );
                        let is_kvp_overload =
                            param_count == 1 || (param_count == 2 && param1_is_comparer);
                        let (src_val, key_sel, elem_sel, comparer, key_ty, val_ty) =
                            if is_kvp_overload {
                                let key_ty =
                                    method_args.first().cloned().unwrap_or(ElementType::Object);
                                let val_ty =
                                    method_args.get(1).cloned().unwrap_or(ElementType::Object);
                                let cmp = args.get(1).and_then(|v| match *v {
                                    Value::ObjectRef(r) => Some(r),
                                    _ => None,
                                });
                                (args[0], None, None, cmp, key_ty, val_ty)
                            } else {
                                let src_ty =
                                    method_args.first().cloned().unwrap_or(ElementType::Object);
                                let key_ty =
                                    method_args.get(1).cloned().unwrap_or(ElementType::Object);
                                let has_elem_sel = method_args.len() >= 3;
                                let val_ty = if has_elem_sel {
                                    method_args.get(2).cloned().unwrap_or(ElementType::Object)
                                } else {
                                    src_ty
                                };
                                let Value::ObjectRef(ks) = args[1] else {
                                    self.throw_builtin_with_message(
                                        call_stack,
                                        BuiltInExceptionKind::ArgumentNullException,
                                        Some("Value cannot be null. (Parameter 'keySelector')"),
                                    )?;
                                    return Ok(true);
                                };
                                let (es, cmp_idx) = if has_elem_sel {
                                    let Value::ObjectRef(es_ref) = args[2] else {
                                        self.throw_builtin_with_message(
                                            call_stack,
                                            BuiltInExceptionKind::ArgumentNullException,
                                            Some(
                                                "Value cannot be null. (Parameter 'elementSelector')",
                                            ),
                                        )?;
                                        return Ok(true);
                                    };
                                    (Some(es_ref), 3usize)
                                } else {
                                    (None, 2usize)
                                };
                                let cmp = args.get(cmp_idx).and_then(|v| match *v {
                                    Value::ObjectRef(r) => Some(r),
                                    _ => None,
                                });
                                (args[0], Some(ks), es, cmp, key_ty, val_ty)
                            };
                        let Value::ObjectRef(src_ref) = src_val else {
                            self.throw_builtin_with_message(
                                call_stack,
                                BuiltInExceptionKind::ArgumentNullException,
                                Some("Value cannot be null. (Parameter 'source')"),
                            )?;
                            return Ok(true);
                        };
                        let frozen_dict_type_id = self
                            .state
                            .types
                            .instantiate_generic_type_by_id_in_assemblies(
                                TypeId::FROZEN_DICTIONARY,
                                vec![key_ty.clone(), val_ty.clone()],
                                self.metadatas,
                            )?;
                        let task = LinqTask::with_root(LinqCont::TerminalStart {
                            state: TerminalState::ToFrozenDictionary {
                                dict_type_id: frozen_dict_type_id,
                                key_type: key_ty,
                                val_type: val_ty,
                                key_selector: key_sel,
                                elem_selector: elem_sel,
                                comparer,
                                entries: Vec::new(),
                            },
                        });
                        let _ = self.drive_linq_continuation(
                            call_stack,
                            task,
                            DriveStart::GetEnumerator(src_ref),
                        )?;
                        Ok(true)
                    }
                    ("System.Collections.Frozen", "FrozenSet", "ToFrozenSet") => {
                        let sig = MethodSig::parse(member_ref.signature)?;
                        let param_count = sig.params.len();
                        let mut args = Vec::with_capacity(param_count);
                        {
                            let caller = current_frame_mut(call_stack)?;
                            for _ in 0..param_count {
                                args.push(caller.pop()?);
                            }
                        }
                        args.reverse();
                        let elem_ty = method_args.first().cloned().unwrap_or(ElementType::Object);
                        let elem_kind = self.element_type_to_array_kind(&elem_ty)?;
                        let Value::ObjectRef(src_ref) = args[0] else {
                            self.throw_builtin_with_message(
                                call_stack,
                                BuiltInExceptionKind::ArgumentNullException,
                                Some("Value cannot be null. (Parameter 'source')"),
                            )?;
                            return Ok(true);
                        };
                        let comparer = args.get(1).and_then(|v| match *v {
                            Value::ObjectRef(r) => Some(r),
                            _ => None,
                        });
                        let frozen_set_type_id = self
                            .state
                            .types
                            .instantiate_generic_type_by_id_in_assemblies(
                                TypeId::FROZEN_SET,
                                vec![elem_ty.clone()],
                                self.metadatas,
                            )?;
                        let task = LinqTask::with_root(LinqCont::TerminalStart {
                            state: TerminalState::ToFrozenSet {
                                set_type_id: frozen_set_type_id,
                                elem_type: elem_ty,
                                elem_kind,
                                comparer,
                                items: Vec::new(),
                            },
                        });
                        let _ = self.drive_linq_continuation(
                            call_stack,
                            task,
                            DriveStart::GetEnumerator(src_ref),
                        )?;
                        Ok(true)
                    }
                    ("System", "Array", "Empty") => {
                        let elem_ty = method_args.first().cloned().unwrap_or(ElementType::Object);
                        let elem_kind = self.element_type_to_array_kind(&elem_ty)?;
                        self.maybe_collect_garbage(call_stack, &[])?;
                        let empty_arr = self.state.heap.alloc_array(elem_kind, 0)?;
                        current_frame_mut(call_stack)?.push(Value::ObjectRef(empty_arr))?;
                        Ok(true)
                    }
                    ("System.Linq", "Enumerable", _) => {
                        let sig = MethodSig::parse(member_ref.signature)?;
                        self.execute_linq_method(
                            call_stack,
                            member_ref.name,
                            &sig,
                            &method_args,
                            offset,
                        )
                    }
                    (
                        "System.Runtime.CompilerServices",
                        "DefaultInterpolatedStringHandler",
                        "AppendFormatted",
                    ) => {
                        let sig = MethodSig::parse(member_ref.signature)?;
                        let elem_ty = method_args.first().cloned().unwrap_or(ElementType::Object);
                        let (receiver, core_args) =
                            pop_core_receiver_and_args(call_stack, sig.params.len())?;
                        let outcome = self.run_corelib(call_stack, |ctx| {
                            dispatch_interpolated_append_generic(
                                ctx, &elem_ty, &sig, receiver, &core_args,
                            )
                        })?;
                        self.apply_corelib_outcome(call_stack, outcome)
                    }
                    ("System", "Nullable", "Equals" | "Compare") => {
                        let sig = MethodSig::parse(member_ref.signature)?;
                        let elem_ty = method_args.first().cloned().unwrap_or(ElementType::Object);
                        let core_args = pop_core_args(call_stack, sig.params.len())?;
                        let outcome = self.run_corelib(call_stack, |ctx| {
                            dispatch_nullable_helper_generic(
                                ctx,
                                member_ref.name,
                                &elem_ty,
                                &core_args,
                            )
                        })?;
                        self.apply_corelib_outcome(call_stack, outcome)
                    }
                    ("System", "String", "Join") => {
                        let sig = MethodSig::parse(member_ref.signature)?;
                        let elem_ty = method_args.first().cloned().unwrap_or(ElementType::Object);
                        self.execute_string_join_enumerable(call_stack, &sig, elem_ty, offset)?;
                        Ok(true)
                    }
                    ("System", "String", "Format") => {
                        let sig = MethodSig::parse(member_ref.signature)?;
                        let core_args = pop_core_args(call_stack, sig.params.len())?;
                        let outcome = self.run_corelib(call_stack, |ctx| {
                            dispatch_string_format_composite_generic(ctx, &method_args, &core_args)
                        })?;
                        self.apply_corelib_outcome(call_stack, outcome)
                    }
                    ("System", "Random", "Shuffle" | "GetItems") => {
                        let sig = MethodSig::parse(member_ref.signature)?;
                        let elem_ty = method_args.first().cloned().unwrap_or(ElementType::Object);
                        let elem_kind = self.element_type_to_array_kind(&elem_ty)?;
                        let core_args = pop_core_args(call_stack, sig.params.len())?;
                        let receiver = current_frame_mut(call_stack)?.pop()?.to_core_value()?;
                        let outcome = self.run_corelib(call_stack, |ctx| {
                            dispatch_random_generic_instance(
                                ctx,
                                elem_kind,
                                member_ref.name,
                                &sig,
                                receiver,
                                &core_args,
                            )
                        })?;
                        self.apply_corelib_outcome(call_stack, outcome)
                    }
                    (
                        "System.Security.Cryptography",
                        "RandomNumberGenerator",
                        "Shuffle" | "GetItems",
                    ) => {
                        let sig = MethodSig::parse(member_ref.signature)?;
                        let elem_ty = method_args.first().cloned().unwrap_or(ElementType::Object);
                        let elem_kind = self.element_type_to_array_kind(&elem_ty)?;
                        let core_args = pop_core_args(call_stack, sig.params.len())?;
                        let outcome = self.run_corelib(call_stack, |ctx| {
                            dispatch_rng_generic_static(
                                ctx,
                                elem_kind,
                                member_ref.name,
                                &sig,
                                &core_args,
                            )
                        })?;
                        self.apply_corelib_outcome(call_stack, outcome)
                    }
                    _ => Ok(false),
                }
            }
            Some(TableId::TypeSpec) => {
                let owner_id = self
                    .state
                    .types
                    .resolve_type_token_in_context_in_assemblies(
                        asm_idx,
                        member_ref.class,
                        self.metadatas,
                        &cur_type_args,
                        &cur_method_args,
                    )?;
                if matches!(
                    self.state.types.get(owner_id)?.generic_def,
                    Some(
                        TypeId::ASYNC_TASK_METHOD_BUILDER_OF_T
                            | TypeId::ASYNC_VALUE_TASK_METHOD_BUILDER_OF_T
                    )
                ) {
                    match member_ref.name {
                        "Start" => {
                            self.invoke_async_builder_start(call_stack, offset)?;
                            return Ok(true);
                        }
                        "AwaitUnsafeOnCompleted" | "AwaitOnCompleted" => {
                            self.invoke_async_builder_await(call_stack, offset)?;
                            return Ok(true);
                        }
                        _ => {}
                    }
                }
                Ok(false)
            }
            _ => Ok(false),
        }
    }

    fn resolve_state_machine_ref(
        &self,
        call_stack: &[CallFrame],
        sm_arg: Value,
        offset: usize,
    ) -> Result<GcRef> {
        let resolved = match sm_arg {
            Value::LocalRef(_)
            | Value::ArgRef(_)
            | Value::FrameLocalRef(_, _)
            | Value::FrameArgRef(_, _)
            | Value::FieldRef(_, _)
            | Value::ArrayElemRef(_, _) => self.read_managed_address(call_stack, sm_arg, offset)?,
            other => other,
        };
        resolved.expect_non_null_ref("IAsyncStateMachine")
    }

    fn find_state_machine_move_next(&self, sm_type_id: TypeId) -> Result<MetadataToken> {
        let move_next_sig = MethodSig {
            calling_convention: 0x20,
            has_this: true,
            explicit_this: false,
            generic_param_count: 0,
            return_type: ElementType::Void,
            params: Vec::new(),
        };
        self.state
            .types
            .find_method_on_type(sm_type_id, "MoveNext", &move_next_sig)
            .or_else(|| {
                self.state.types.find_method_on_type(
                    sm_type_id,
                    "System.Runtime.CompilerServices.IAsyncStateMachine.MoveNext",
                    &move_next_sig,
                )
            })
            .ok_or_else(|| {
                ForgeError::runtime(
                    531,
                    format!("async state machine type {sm_type_id} is missing MoveNext()"),
                )
            })
    }

    fn invoke_async_builder_start(
        &mut self,
        call_stack: &mut Vec<CallFrame>,
        offset: usize,
    ) -> Result<()> {
        let (sm_arg, _builder_receiver) = {
            let caller = current_frame_mut(call_stack)?;
            let sm_arg = caller.pop()?;
            let builder = caller.pop()?;
            (sm_arg, builder)
        };
        let sm_ref = self.resolve_state_machine_ref(call_stack, sm_arg, offset)?;
        let sm_type_id = self.state.heap.object_type_id(sm_ref)?;
        let move_next_tok = self.find_state_machine_move_next(sm_type_id)?;
        let sm_type_args = self.state.types.get(sm_type_id)?.generic_type_args.clone();

        if call_stack.len() >= self.config.max_call_depth {
            return Err(ForgeError::runtime(
                514,
                format!(
                    "maximum call depth ({}) exceeded starting async state machine",
                    self.config.max_call_depth
                ),
            )
            .with_context(format!("offset=0x{offset:04X}")));
        }

        let frame = self.prepare_frame_with_generics(
            move_next_tok,
            vec![Value::ObjectRef(sm_ref)],
            sm_type_args,
            Vec::new(),
        )?;
        call_stack.push(frame);
        Ok(())
    }

    fn invoke_async_builder_await(
        &mut self,
        call_stack: &mut Vec<CallFrame>,
        offset: usize,
    ) -> Result<()> {
        let (sm_arg, awaiter_arg, _builder_receiver) = {
            let caller = current_frame_mut(call_stack)?;
            let sm_arg = caller.pop()?;
            let awaiter_arg = caller.pop()?;
            let builder = caller.pop()?;
            (sm_arg, awaiter_arg, builder)
        };
        let sm_ref = self.resolve_state_machine_ref(call_stack, sm_arg, offset)?;
        let sm_type_id = self.state.heap.object_type_id(sm_ref)?;
        let move_next_tok = self.find_state_machine_move_next(sm_type_id)?;
        let sm_type_args = self.state.types.get(sm_type_id)?.generic_type_args.clone();

        let awaited_val = match awaiter_arg {
            Value::LocalRef(_)
            | Value::ArgRef(_)
            | Value::FrameLocalRef(_, _)
            | Value::FrameArgRef(_, _)
            | Value::FieldRef(_, _) => {
                self.read_managed_address(call_stack, awaiter_arg, offset)?
            }
            other => other,
        };
        let awaited_task_ref = awaited_val.expect_non_null_ref("AwaitUnsafeOnCompleted awaiter")?;
        let (_, state, _, _) = self.state.heap.task_info(awaited_task_ref)?;

        if state == TaskState::Pending {
            let cont = PendingContinuation {
                state_machine: sm_ref,
                move_next_token: move_next_tok,
                type_args: sm_type_args,
            };
            if self.thread_id == ManagedThreadId::MAIN
                && self.threads.has_task_latch(awaited_task_ref)
            {
                self.pending_step_override =
                    Some(StepOutcome::Block(BlockingAction::WaitTaskForAsyncResume {
                        task_ref: awaited_task_ref,
                        continuation: cont,
                    }));
                return Ok(());
            }
            self.state
                .pending_continuations
                .entry(awaited_task_ref)
                .or_default()
                .push(cont);
            return Ok(());
        }

        if call_stack.len() >= self.config.max_call_depth {
            return Err(ForgeError::runtime(
                514,
                format!(
                    "maximum call depth ({}) exceeded resuming async state machine",
                    self.config.max_call_depth
                ),
            )
            .with_context(format!("offset=0x{offset:04X}")));
        }

        let frame = self.prepare_frame_with_generics(
            move_next_tok,
            vec![Value::ObjectRef(sm_ref)],
            sm_type_args,
            Vec::new(),
        )?;
        call_stack.push(frame);
        Ok(())
    }

    #[allow(clippy::too_many_lines)]
    fn invoke_method_def(
        &mut self,
        call_stack: &mut Vec<CallFrame>,
        caller_pc: usize,
        token: MetadataToken,
        type_args: Vec<ElementType>,
        method_args: Vec<ElementType>,
        offset: usize,
    ) -> Result<()> {
        // Intercept `[DllImport]` native P/Invoke methods (`MethodAttributes::PInvokeImpl`)
        // before attempting to parse a CIL body (`rva == 0`).
        let (callee_asm_idx, local_token) = unscope_token(token, self.metadatas.len());
        let md_row = self.metadatas[callee_asm_idx].method_def(local_token.row_index())?;
        if md_row.is_pinvoke() {
            return self.invoke_pinvoke_method(call_stack, caller_pc, token, &md_row, offset);
        }

        let (has_this, param_count, is_cctor) = {
            let callee = self.ensure_compiled(token)?;
            (
                callee.signature.has_this,
                callee.signature.params.len(),
                callee.name == ".cctor",
            )
        };

        if !has_this
            && let Some(owner_type) = self.state.types.method_owner(token)
            && self.trigger_cctor_if_needed(call_stack, caller_pc, owner_type, Some(token))?
        {
            return Ok(());
        }

        if call_stack.len() >= self.config.max_call_depth {
            return Err(ForgeError::runtime(
                514,
                format!(
                    "maximum call depth ({}) exceeded calling {token}",
                    self.config.max_call_depth
                ),
            )
            .with_context(format!("offset=0x{offset:04X}, target={token}")));
        }

        let total_args = param_count + usize::from(has_this);
        let mut args = Vec::with_capacity(total_args);
        {
            let caller = current_frame_mut(call_stack)?;
            for _ in 0..total_args {
                args.push(caller.pop()?);
            }
        }
        args.reverse();

        // Tiered hot-method promotion for non-generic static MethodDefs (single-threaded, single-assembly).
        if !has_this
            && !is_cctor
            && callee_asm_idx == 0
            && self.metadatas.len() == 1
            && type_args.is_empty()
            && method_args.is_empty()
            && self.state.active_worker_threads == 0
            && let Some((assembly_hash, assembly_len, tiered_cfg)) = self
                .tiered
                .as_ref()
                .map(|t| (t.assembly_hash, t.assembly_len, t.config))
        {
            let key = MethodCacheKey::from_fingerprint(assembly_hash, assembly_len, token);
            if let Some(jit_args) = convert_values_to_jit(&args) {
                let decision = {
                    let Some(tiered) = self.tiered.as_mut() else {
                        return Err(ForgeError::runtime(515, "tiered state vanished"));
                    };
                    tiered
                        .cache
                        .prepare_call(key, tiered_cfg, &self.pes[0], self.metadatas[0])?
                };
                if decision == TierDecision::ExecuteTier1 {
                    let needed_cctors = collect_uninitialized_cctor_owners(
                        &self.state.types,
                        &self.state.statics,
                        self.tiered.as_deref(),
                        key,
                    )?;
                    if let Some(&owner_to_init) = needed_cctors.first() {
                        // Restore caller's evaluation stack and run `.cctor` before entering Tier 1.
                        {
                            let caller = current_frame_mut(call_stack)?;
                            for arg in args {
                                caller.push(arg)?;
                            }
                        }
                        let _ = self.trigger_cctor_if_needed(
                            call_stack,
                            caller_pc,
                            owner_to_init,
                            None,
                        )?;
                        return Ok(());
                    }

                    let field_descs = resolve_compiled_static_fields(
                        &self.state.types,
                        self.tiered.as_deref(),
                        key,
                    )?;
                    let mut external_roots = Vec::new();
                    for arg in &args {
                        if let Value::ObjectRef(r) = *arg {
                            external_roots.push(r);
                        }
                    }
                    for frame in call_stack.iter() {
                        frame.collect_roots(&mut external_roots);
                    }
                    for plan in self.unwind_stack.iter() {
                        external_roots.push(plan.exception_ref());
                    }
                    self.state
                        .collect_shared_non_static_roots(&mut external_roots);

                    let (invoke_res, safepoint_cycles, safepoint_reclaimed, jit_steps_used) = {
                        let Some(tiered) = self.tiered.as_mut() else {
                            return Err(ForgeError::runtime(515, "tiered state vanished"));
                        };
                        let force_gc = tiered.cache.take_force_collect_on_next_safepoint();
                        let Some(compiled) = tiered.cache.get_compiled(key) else {
                            return Err(ForgeError::runtime(
                                515,
                                "missing cached Tier 1 module after ExecuteTier1 decision",
                            ));
                        };
                        let mut ctx = JitRuntimeContext::new(
                            &mut self.state.heap,
                            &mut self.state.statics,
                            &field_descs,
                            &external_roots,
                        )
                        .with_type_table(&self.state.types)
                        .with_force_collect_once(force_gc)
                        .with_max_array_elements(self.config.resources.max_array_elements)
                        .with_step_budget(self.remaining_step_budget, self.config.max_steps);
                        let res = compiled.invoke_with_context(&jit_args, &mut ctx);
                        (
                            res,
                            ctx.safepoint_gc_cycles(),
                            ctx.safepoint_reclaimed_objects(),
                            ctx.steps_consumed().max(1),
                        )
                    };
                    self.jit_steps_consumed =
                        self.jit_steps_consumed.saturating_add(jit_steps_used);
                    self.remaining_step_budget =
                        self.remaining_step_budget.saturating_sub(jit_steps_used);

                    if let Some(tiered) = self.tiered.as_mut() {
                        let unwind_ok = tiered.cache.record_tier1_invocation(
                            key,
                            safepoint_cycles,
                            safepoint_reclaimed,
                        );
                        tiered.used_tier1_in_run = true;
                        tiered.all_tier1_unwinds_verified &= unwind_ok;
                    }
                    if safepoint_cycles > 0 {
                        let heap = &self.state.heap;
                        self.monitors.release_dead_objects(|r| heap.is_live(r));
                    }

                    match invoke_res {
                        Ok(Some(jit_val)) => {
                            current_frame_mut(call_stack)?.push(value_from_jit(jit_val))?;
                            return Ok(());
                        }
                        Ok(None) => return Ok(()),
                        Err(err) if err.code().number() == 522 => {
                            return self.throw_builtin(
                                call_stack,
                                BuiltInExceptionKind::DivideByZeroException,
                            );
                        }
                        Err(err) if err.code().number() == 523 => {
                            return self.throw_builtin(
                                call_stack,
                                BuiltInExceptionKind::OverflowException,
                            );
                        }
                        Err(err) if err.code().number() == 540 => {
                            return self.throw_builtin(
                                call_stack,
                                BuiltInExceptionKind::NullReferenceException,
                            );
                        }
                        Err(err) if err.code().number() == 542 => {
                            return self.throw_builtin(
                                call_stack,
                                BuiltInExceptionKind::IndexOutOfRangeException,
                            );
                        }
                        Err(err) if err.code().number() == 548 => {
                            return self.throw_builtin(
                                call_stack,
                                BuiltInExceptionKind::ArgumentException,
                            );
                        }
                        Err(err) => return Err(err),
                    }
                }
            } else if let Some(tiered) = self.tiered.as_mut() {
                tiered.cache.mark_tier0_only(
                    key,
                    String::from("arguments outside Tier 1 Win64 primitive/6-arg ABI"),
                );
            }
        }

        let new_frame = self.prepare_frame_with_generics(token, args, type_args, method_args)?;
        call_stack.push(new_frame);
        Ok(())
    }

    #[allow(clippy::too_many_lines)]
    fn invoke_pinvoke_method(
        &mut self,
        call_stack: &mut Vec<CallFrame>,
        caller_pc: usize,
        token: MetadataToken,
        md_row: &MethodDefRow<'_>,
        offset: usize,
    ) -> Result<()> {
        if let Some(owner_type) = self.state.types.method_owner(token)
            && self.trigger_cctor_if_needed(call_stack, caller_pc, owner_type, Some(token))?
        {
            return Ok(());
        }

        let sig = MethodSig::parse(md_row.signature)?;
        if sig.has_this || sig.generic_param_count > 0 {
            return Err(ForgeError::interop(
                21,
                format!(
                    "P/Invoke method `{}` ({token}) must be a non-generic static method",
                    md_row.name
                ),
            )
            .with_context(format!("offset=0x{offset:04X}")));
        }

        let (callee_asm_idx, local_token) = unscope_token(token, self.metadatas.len());
        let pinvoke_map = self.metadatas[callee_asm_idx]
            .find_pinvoke_map(local_token)?
            .ok_or_else(|| {
                ForgeError::runtime(
                    533,
                    format!(
                        "PInvokeImpl method `{}` ({token}) is missing an ImplMap metadata row",
                        md_row.name
                    ),
                )
                .with_context(format!("offset=0x{offset:04X}"))
            })?;

        // Enforce ExecutionConfig::pinvoke_policy BEFORE loading any native library (`F-02`).
        if !self.config.is_pinvoke_allowed(pinvoke_map.module_name) {
            return Err(ForgeError::interop(
                22,
                format!(
                    "P/Invoke call to `{}!{}` denied by ExecutionConfig::pinvoke_policy",
                    pinvoke_map.module_name, pinvoke_map.entry_point
                ),
            )
            .with_context(format!("token={token}, offset=0x{offset:04X}")));
        }

        let param_count = sig.params.len();
        let mut raw_args = Vec::with_capacity(param_count);
        {
            let caller = current_frame_mut(call_stack)?;
            for _ in 0..param_count {
                raw_args.push(caller.pop()?);
            }
        }
        raw_args.reverse();

        let interop_charset = match pinvoke_map.char_set {
            MetadataPInvokeCharSet::NotSpec => InteropCharSet::NotSpec,
            MetadataPInvokeCharSet::Ansi => InteropCharSet::Ansi,
            MetadataPInvokeCharSet::Unicode => InteropCharSet::Unicode,
            MetadataPInvokeCharSet::Auto => InteropCharSet::Auto,
        };

        let mut marshaled_args = Vec::with_capacity(param_count);
        for (idx, (val, param_ty)) in raw_args.iter().copied().zip(sig.params.iter()).enumerate() {
            let arg = match (val, param_ty) {
                (
                    Value::I32(v),
                    ElementType::I4
                    | ElementType::U4
                    | ElementType::I2
                    | ElementType::U2
                    | ElementType::I1
                    | ElementType::U1
                    | ElementType::Char
                    | ElementType::Boolean,
                ) => PInvokeArg::I32(v),
                (
                    Value::I64(v),
                    ElementType::I8 | ElementType::U8 | ElementType::IntPtr | ElementType::UIntPtr,
                ) => PInvokeArg::I64(v),
                (Value::I32(v), ElementType::IntPtr | ElementType::UIntPtr) => {
                    PInvokeArg::I64(i64::from(v))
                }
                (Value::Null, ElementType::String) => PInvokeArg::NullPtr,
                (Value::ObjectRef(str_ref), ElementType::String) => {
                    let text = self.state.heap.get_string(str_ref)?.to_owned();
                    if interop_charset.uses_wide_strings() {
                        PInvokeArg::Utf16Z(text)
                    } else {
                        PInvokeArg::Utf8Z(text)
                    }
                }
                (other, ty) => {
                    return Err(ForgeError::interop(
                        21,
                        format!(
                            "unsupported P/Invoke argument #{idx} for `{}!{}`: value {other} for type {ty:?}",
                            pinvoke_map.module_name, pinvoke_map.entry_point
                        ),
                    )
                    .with_context(format!("token={token}, offset=0x{offset:04X}")));
                }
            };
            marshaled_args.push(arg);
        }

        let return_kind = match sig.return_type {
            ElementType::Void => PInvokeReturnKind::Void,
            ElementType::I4
            | ElementType::U4
            | ElementType::I2
            | ElementType::U2
            | ElementType::I1
            | ElementType::U1
            | ElementType::Char
            | ElementType::Boolean => PInvokeReturnKind::I32,
            ElementType::I8 | ElementType::U8 | ElementType::IntPtr | ElementType::UIntPtr => {
                PInvokeReturnKind::I64
            }
            ref other => {
                return Err(ForgeError::interop(
                    21,
                    format!(
                        "unsupported P/Invoke return type {other:?} for `{}!{}`",
                        pinvoke_map.module_name, pinvoke_map.entry_point
                    ),
                )
                .with_context(format!("token={token}, offset=0x{offset:04X}")));
            }
        };

        match PInvokeDispatcher::invoke(
            pinvoke_map.module_name,
            pinvoke_map.entry_point,
            interop_charset,
            pinvoke_map.exact_spelling,
            &marshaled_args,
            return_kind,
        ) {
            Ok(PInvokeValue::Void) => Ok(()),
            Ok(PInvokeValue::I32(v)) => {
                let pushed = if sig.return_type == ElementType::Boolean {
                    Value::I32(i32::from(v != 0))
                } else {
                    Value::I32(v)
                };
                current_frame_mut(call_stack)?.push(pushed)?;
                Ok(())
            }
            Ok(PInvokeValue::I64(v)) => {
                current_frame_mut(call_stack)?.push(Value::I64(v))?;
                Ok(())
            }
            Err(PInvokeError::DllNotFound { module, .. }) => self.throw_builtin_with_message(
                call_stack,
                BuiltInExceptionKind::DllNotFoundException,
                Some(&format!(
                    "Unable to load DLL '{module}' or one of its dependencies."
                )),
            ),
            Err(PInvokeError::EntryPointNotFound {
                module,
                entry_point,
                ..
            }) => self.throw_builtin_with_message(
                call_stack,
                BuiltInExceptionKind::EntryPointNotFoundException,
                Some(&format!(
                    "Unable to find an entry point named '{entry_point}' in DLL '{module}'."
                )),
            ),
            Err(other) => Err(other.into_forge_error()),
        }
    }

    #[allow(clippy::too_many_lines)]
    fn execute_callvirt(
        &mut self,
        call_stack: &mut Vec<CallFrame>,
        caller_pc: usize,
        token: MetadataToken,
        offset: usize,
    ) -> Result<()> {
        let constrained_token = self.pending_constrained.take();
        let asm_idx = self.current_asm_idx(call_stack);

        match token.table() {
            Some(TableId::MethodDef) => {
                let scoped_tok = scope_token(asm_idx, token)?;
                // Delegate `Invoke` via `callvirt` (`op(x, y)`).
                if let Some(owner_type) = self.state.types.method_owner(scoped_tok)
                    && self.state.types.is_subtype_of(owner_type, TypeId::DELEGATE)
                    && let Some(desc) = self.state.types.method_descriptor(scoped_tok)
                    && desc.name == "Invoke"
                {
                    let param_count = desc.signature.params.len();
                    return self.invoke_delegate(call_stack, caller_pc, param_count, offset);
                }

                let (has_this, param_count, declared_name) =
                    self.method_def_call_info(scoped_tok)?;
                if !has_this {
                    return Err(ForgeError::runtime(
                        532,
                        format!("callvirt cannot target static method {declared_name}"),
                    )
                    .with_context(format!("token={scoped_tok}, offset=0x{offset:04X}")));
                }

                let total_args = param_count + 1;
                let mut args = Vec::with_capacity(total_args);
                {
                    let caller = current_frame_mut(call_stack)?;
                    for _ in 0..total_args {
                        args.push(caller.pop()?);
                    }
                }
                args.reverse();

                if let Some(ctok) = constrained_token {
                    args[0] = self.materialize_constrained_receiver(call_stack, args[0], ctok)?;
                }

                let Some(receiver_ref) =
                    self.expect_non_null_or_throw(call_stack, args[0], "callvirt")?
                else {
                    return Ok(());
                };
                let runtime_type = self.state.heap.object_type_id(receiver_ref)?;
                let target = self
                    .state
                    .types
                    .resolve_virtual_call(runtime_type, scoped_tok)?;
                let runtime_type_args = self
                    .state
                    .types
                    .get(runtime_type)?
                    .generic_type_args
                    .clone();

                match target {
                    VTableTarget::MethodDef(resolved_token) => {
                        if call_stack.len() >= self.config.max_call_depth {
                            return Err(ForgeError::runtime(
                                514,
                                format!(
                                    "maximum call depth ({}) exceeded calling {resolved_token}",
                                    self.config.max_call_depth
                                ),
                            )
                            .with_context(format!(
                                "offset=0x{offset:04X}, target={resolved_token}"
                            )));
                        }
                        let new_frame = self.prepare_frame_with_generics(
                            resolved_token,
                            args,
                            runtime_type_args,
                            Vec::new(),
                        )?;
                        call_stack.push(new_frame);
                        Ok(())
                    }
                    VTableTarget::Intrinsic(intrinsic) => self.execute_object_intrinsic(
                        call_stack,
                        intrinsic,
                        receiver_ref,
                        &args[1..],
                    ),
                }
            }
            Some(TableId::MethodSpec) => {
                if self.try_execute_external_method_spec(call_stack, token, offset)? {
                    return Ok(());
                }
                let target = self.resolve_method_spec(call_stack, token, offset)?;
                let (_, param_count, _) = self.method_def_call_info(target.method_token)?;
                let mut args = Vec::with_capacity(param_count + 1);
                {
                    let caller = current_frame_mut(call_stack)?;
                    for _ in 0..=param_count {
                        args.push(caller.pop()?);
                    }
                }
                args.reverse();
                if let Some(ctok) = constrained_token {
                    args[0] = self.materialize_constrained_receiver(call_stack, args[0], ctok)?;
                }
                let Some(receiver_ref) =
                    self.expect_non_null_or_throw(call_stack, args[0], "callvirt")?
                else {
                    return Ok(());
                };
                let runtime_type = self.state.heap.object_type_id(receiver_ref)?;
                let resolved_tok = match self
                    .state
                    .types
                    .resolve_virtual_call(runtime_type, target.method_token)?
                {
                    VTableTarget::MethodDef(tok) => tok,
                    VTableTarget::Intrinsic(intr) => {
                        return self.execute_object_intrinsic(
                            call_stack,
                            intr,
                            receiver_ref,
                            &args[1..],
                        );
                    }
                };
                let new_frame = self.prepare_frame_with_generics(
                    resolved_tok,
                    args,
                    target.type_args,
                    target.method_args,
                )?;
                call_stack.push(new_frame);
                Ok(())
            }
            Some(TableId::MemberRef) => {
                if let Some(ctok) = constrained_token {
                    *self.pending_constrained = Some(ctok);
                }
                self.invoke_member_ref(call_stack, caller_pc, token, true, offset)
            }
            _ => Err(ForgeError::runtime(
                530,
                format!("unsupported callvirt target metadata token {token}"),
            )
            .with_context(format!("offset=0x{offset:04X}, token={token}"))),
        }
    }

    fn invoke_delegate(
        &mut self,
        call_stack: &mut Vec<CallFrame>,
        caller_pc: usize,
        param_count: usize,
        offset: usize,
    ) -> Result<()> {
        let mut popped = Vec::with_capacity(param_count);
        let receiver_val = {
            let caller = current_frame_mut(call_stack)?;
            for _ in 0..param_count {
                popped.push(caller.pop()?);
            }
            caller.pop()?
        };
        popped.reverse();

        let Some(del_ref) =
            self.expect_non_null_or_throw(call_stack, receiver_val, "delegate Invoke")?
        else {
            return Ok(());
        };
        let (_, bound_target, method_handle) = self.state.heap.get_delegate(del_ref)?;
        let target = self
            .state
            .method_targets
            .get(usize::try_from(method_handle.raw()).unwrap_or(usize::MAX))
            .cloned()
            .ok_or_else(|| {
                ForgeError::runtime(
                    531,
                    format!("unresolved delegate target handle {method_handle}"),
                )
                .with_context(format!("offset=0x{offset:04X}"))
            })?;

        let callee_has_this = self
            .ensure_compiled(target.method_token)?
            .signature
            .has_this;
        if !callee_has_this
            && let Some(owner_type) = self.state.types.method_owner(target.method_token)
            && self.trigger_cctor_if_needed(
                call_stack,
                caller_pc,
                owner_type,
                Some(target.method_token),
            )?
        {
            // Push popped args + delegate back onto caller stack so instruction re-executes cleanly after `.cctor`.
            let caller = current_frame_mut(call_stack)?;
            caller.push(receiver_val)?;
            for arg in popped {
                caller.push(arg)?;
            }
            return Ok(());
        }

        if call_stack.len() >= self.config.max_call_depth {
            return Err(ForgeError::runtime(
                514,
                format!(
                    "maximum call depth ({}) exceeded invoking delegate target {}",
                    self.config.max_call_depth, target.method_token
                ),
            )
            .with_context(format!("offset=0x{offset:04X}")));
        }

        let mut final_args = Vec::with_capacity(popped.len() + usize::from(callee_has_this));
        if callee_has_this {
            match bound_target {
                Some(t) => final_args.push(Value::ObjectRef(t)),
                None => final_args.push(Value::Null),
            }
        }
        final_args.extend(popped);

        let frame = self.prepare_frame_with_generics(
            target.method_token,
            final_args,
            target.type_args,
            target.method_args,
        )?;
        call_stack.push(frame);
        Ok(())
    }

    fn materialize_constrained_receiver(
        &mut self,
        call_stack: &mut [CallFrame],
        addr_val: Value,
        constrained: (usize, MetadataToken),
    ) -> Result<Value> {
        let (constrained_asm_idx, constrained_tok) = constrained;
        let (raw_val, type_args, method_args) = {
            let val = match addr_val {
                Value::LocalRef(_)
                | Value::ArgRef(_)
                | Value::FrameLocalRef(_, _)
                | Value::FrameArgRef(_, _)
                | Value::FieldRef(_, _)
                | Value::StaticFieldRef(_, _)
                | Value::ArrayElemRef(_, _) => {
                    self.read_managed_address(call_stack, addr_val, 0)?
                }
                other => other,
            };
            let frame = current_frame_mut(call_stack)?;
            (
                val,
                frame.type_args().to_vec(),
                frame.method_args().to_vec(),
            )
        };
        let elem = self
            .state
            .types
            .resolve_type_token_to_element_type_in_assemblies(
                constrained_asm_idx,
                constrained_tok,
                self.metadatas,
                &type_args,
                &method_args,
            )?;
        if let Some(box_ty) = self.primitive_or_enum_box_type_id(&elem) {
            let mv = raw_val.into_managed(&elem)?;
            self.maybe_collect_garbage(call_stack, &[])?;
            let boxed = self.state.heap.alloc_boxed(box_ty, mv)?;
            Ok(Value::ObjectRef(boxed))
        } else if raw_val == Value::Null
            && let Ok(ty_id) = self
                .state
                .types
                .resolve_element_type_to_type_id_in_assemblies(&elem, self.metadatas)
            && self.state.types.get(ty_id)?.base_type == Some(TypeId::VALUE_TYPE)
        {
            let def_id = self.state.types.get(ty_id)?.generic_def.unwrap_or(ty_id);
            if matches!(
                def_id,
                TypeId::LIST_ENUMERATOR
                    | TypeId::IMMUTABLE_ARRAY_ENUMERATOR
                    | TypeId::IMMUTABLE_LIST_ENUMERATOR
                    | TypeId::IMMUTABLE_DICTIONARY_ENUMERATOR
                    | TypeId::DICTIONARY_ENUMERATOR
                    | TypeId::DICTIONARY_KEY_COLLECTION_ENUMERATOR
                    | TypeId::DICTIONARY_VALUE_COLLECTION_ENUMERATOR
                    | TypeId::ORDERED_DICTIONARY_ENUMERATOR
                    | TypeId::ORDERED_DICTIONARY_KEY_COLLECTION_ENUMERATOR
                    | TypeId::ORDERED_DICTIONARY_VALUE_COLLECTION_ENUMERATOR
                    | TypeId::FROZEN_DICTIONARY_ENUMERATOR
                    | TypeId::FROZEN_SET_ENUMERATOR
                    | TypeId::SPAN_OF_T
                    | TypeId::READONLY_SPAN_OF_T
                    | TypeId::MEMORY_OF_T
                    | TypeId::READONLY_MEMORY_OF_T
                    | TypeId::SPAN_ENUMERATOR
                    | TypeId::READONLY_SPAN_ENUMERATOR
                    | TypeId::JSON_ARRAY_ENUMERATOR
                    | TypeId::JSON_OBJECT_ENUMERATOR
            ) {
                Ok(Value::Null)
            } else {
                self.maybe_collect_garbage(call_stack, &[])?;
                self.default_value_for_element_type_alloc(&elem)
            }
        } else {
            Ok(raw_val)
        }
    }

    fn execute_object_intrinsic(
        &mut self,
        call_stack: &mut [CallFrame],
        intrinsic: ObjectIntrinsic,
        receiver: GcRef,
        extra_args: &[Value],
    ) -> Result<()> {
        match intrinsic {
            ObjectIntrinsic::ToString => {
                let result_ref = self.default_object_to_string(call_stack, receiver)?;
                current_frame_mut(call_stack)?.push(Value::ObjectRef(result_ref))
            }
            ObjectIntrinsic::Equals => {
                let other = extra_args.first().copied().unwrap_or(Value::Null);
                let other_mv = match other {
                    Value::ObjectRef(r) => ManagedValue::Object(r),
                    Value::I32(v) => ManagedValue::I32(v),
                    Value::I64(v) => ManagedValue::I64(v),
                    Value::F32(b) => ManagedValue::F32(b),
                    Value::F64(b) => ManagedValue::F64(b),
                    _ => ManagedValue::Null,
                };
                let eq = managed_values_equal_with_types(
                    &self.state.heap,
                    &self.state.types,
                    ManagedValue::Object(receiver),
                    other_mv,
                );
                current_frame_mut(call_stack)?.push(Value::I32(i32::from(eq)))
            }
            ObjectIntrinsic::GetHashCode => {
                let hash = managed_value_hash_code(
                    &self.state.heap,
                    &self.state.types,
                    ManagedValue::Object(receiver),
                );
                current_frame_mut(call_stack)?.push(Value::I32(hash))
            }
        }
    }

    fn default_object_to_string(
        &mut self,
        call_stack: &mut [CallFrame],
        receiver: GcRef,
    ) -> Result<GcRef> {
        self.run_corelib(call_stack, |ctx| corelib_default_to_string(ctx, receiver))
    }

    #[allow(clippy::too_many_lines)]
    fn execute_ret(&mut self, call_stack: &mut Vec<CallFrame>) -> Result<StepOutcome> {
        let mut frame = call_stack.pop().ok_or_else(|| {
            ForgeError::runtime(515, "interpreter internal error: empty call stack on ret")
        })?;
        if matches!(frame.completion(), FrameCompletion::FilterBoundary) {
            return Err(ForgeError::runtime(
                563,
                "ret executed inside exception filter block without endfilter",
            ));
        }
        let return_type = frame.return_type().clone();
        let method_name = frame.method_name().to_owned();
        let method_token = frame.method_token();
        let is_void = return_type == ElementType::Void;

        let return_value = if is_void {
            if frame.stack_depth() != 0 {
                return Err(ForgeError::runtime(
                    516,
                    format!(
                        "void method {method_name} returned with {} leftover stack value(s)",
                        frame.stack_depth()
                    ),
                )
                .with_context(format!("token={method_token}")));
            }
            None
        } else {
            let value = frame.pop()?;
            if !value.is_compatible_with(&return_type) {
                return Err(ForgeError::runtime(
                    519,
                    format!(
                        "method {method_name} return value {value} does not match signature {return_type:?}"
                    ),
                )
                .with_context(format!("token={method_token}")));
            }
            if frame.stack_depth() != 0 {
                return Err(ForgeError::runtime(
                    516,
                    format!(
                        "method {method_name} returned with {} extra stack value(s)",
                        frame.stack_depth()
                    ),
                )
                .with_context(format!("token={method_token}")));
            }
            Some(value)
        };

        match frame.completion().clone() {
            FrameCompletion::MarkCctorInitialized(type_id) => {
                self.state.statics.mark_cctor_initialized(type_id);
                self.state.cctor_owners.remove(&type_id);
                self.threads.mark_cctor_initialized(type_id);
                if call_stack.is_empty() {
                    return Ok(StepOutcome::Returned(None));
                }
                return Ok(StepOutcome::Continue);
            }
            FrameCompletion::PrintString { newline } => {
                let text = match return_value {
                    Some(val) => {
                        self.extract_string_or_empty(val, "System.Console::Write(object)")?
                    }
                    None => String::new(),
                };
                if !text.is_empty() {
                    self.state.pending_stdout.push(text);
                }
                if newline {
                    self.state
                        .pending_stdout
                        .push(String::from(PLATFORM_NEWLINE));
                }
                if call_stack.is_empty() {
                    return Ok(StepOutcome::Returned(None));
                }
                return Ok(StepOutcome::Continue);
            }
            FrameCompletion::AppendToInterpolatedHandler {
                handler_ref,
                alignment,
            } => {
                let text = match return_value {
                    Some(val) => {
                        self.extract_string_or_empty(val, "DefaultInterpolatedStringHandler")?
                    }
                    None => String::new(),
                };
                let aligned = apply_alignment(&text, alignment);
                self.state
                    .heap
                    .interpolated_handler_mut(handler_ref)?
                    .push_str(&aligned);
                if call_stack.is_empty() {
                    return Ok(StepOutcome::Returned(None));
                }
                return Ok(StepOutcome::Continue);
            }
            FrameCompletion::BoxReflectionReturn(expected_ret_ty) => {
                let boxed_val = if expected_ret_ty == ElementType::Void {
                    Value::Null
                } else if let Some(val) = return_value {
                    if let Some(box_ty) = primitive_box_type_id(&expected_ret_ty) {
                        let mv = val.into_managed(&expected_ret_ty)?;
                        self.maybe_collect_garbage(call_stack, &[])?;
                        let boxed_ref = self.state.heap.alloc_boxed(box_ty, mv)?;
                        Value::ObjectRef(boxed_ref)
                    } else {
                        val
                    }
                } else {
                    Value::Null
                };
                if let Some(caller) = call_stack.last_mut() {
                    caller.push(boxed_val)?;
                    return Ok(StepOutcome::Continue);
                }
                return Ok(StepOutcome::Returned(Some(boxed_val)));
            }
            FrameCompletion::IgnoreVoidReturn => {
                if call_stack.is_empty() {
                    return Ok(StepOutcome::Returned(None));
                }
                return Ok(StepOutcome::Continue);
            }
            FrameCompletion::ReturnConstructedObject(obj_ref) => {
                let val = Value::ObjectRef(obj_ref);
                if let Some(caller) = call_stack.last_mut() {
                    caller.push(val)?;
                    return Ok(StepOutcome::Continue);
                }
                return Ok(StepOutcome::Returned(Some(val)));
            }
            FrameCompletion::CustomAttributeBuild(task) => {
                return self.advance_custom_attribute_build(call_stack, *task);
            }
            FrameCompletion::LinqTask(task) => {
                return self.drive_linq_continuation(
                    call_stack,
                    *task,
                    DriveStart::Deliver(LinqSignal::CallReturn(return_value)),
                );
            }
            FrameCompletion::ConcurrentDictOp(task) => {
                return self.complete_concurrent_dict_op(call_stack, *task, return_value);
            }
            FrameCompletion::LazyInit {
                lazy_ref,
                elem_type,
            } => {
                let produced = match return_value {
                    Some(v) => v.into_managed(&elem_type)?,
                    None => default_value_for_element_type(&elem_type),
                };
                let final_val = match self.state.heap.get_mut(lazy_ref)? {
                    HeapObject::Lazy {
                        state,
                        value_factory,
                        value,
                        ..
                    } => {
                        if *state != LazyState::Created {
                            *state = LazyState::Created;
                            *value = produced;
                            *value_factory = None;
                        }
                        *value
                    }
                    _ => produced,
                };
                self.state.lazy_owners.remove(&lazy_ref);
                self.threads.complete_lazy(lazy_ref);
                let out_val = Value::from_managed(final_val);
                if let Some(caller) = call_stack.last_mut() {
                    caller.push(out_val)?;
                    return Ok(StepOutcome::Continue);
                }
                return Ok(StepOutcome::Returned(Some(out_val)));
            }
            FrameCompletion::LazyDefaultCtor {
                lazy_ref,
                instance_ref,
            } => {
                let produced = ManagedValue::Object(instance_ref);
                let final_val = match self.state.heap.get_mut(lazy_ref)? {
                    HeapObject::Lazy {
                        state,
                        value_factory,
                        value,
                        ..
                    } => {
                        if *state != LazyState::Created {
                            *state = LazyState::Created;
                            *value = produced;
                            *value_factory = None;
                        }
                        *value
                    }
                    _ => produced,
                };
                self.state.lazy_owners.remove(&lazy_ref);
                self.threads.complete_lazy(lazy_ref);
                let out_val = Value::from_managed(final_val);
                if let Some(caller) = call_stack.last_mut() {
                    caller.push(out_val)?;
                    return Ok(StepOutcome::Continue);
                }
                return Ok(StepOutcome::Returned(Some(out_val)));
            }
            FrameCompletion::ActivityDispatch(task) => {
                return self.advance_activity_dispatch(call_stack, *task, return_value);
            }
            FrameCompletion::MetricsDispatch(task) => {
                return self.advance_metrics_dispatch(call_stack, *task);
            }
            FrameCompletion::TimeProvider(task) => {
                return self.advance_time_provider_task(call_stack, task, return_value);
            }
            FrameCompletion::Normal | FrameCompletion::FilterBoundary => {}
        }

        if let Some(caller) = call_stack.last_mut() {
            if let Some(val) = return_value {
                caller.push(val)?;
            }
            Ok(StepOutcome::Continue)
        } else {
            Ok(StepOutcome::Returned(return_value))
        }
    }

    #[allow(clippy::too_many_lines)]
    fn invoke_member_ref(
        &mut self,
        call_stack: &mut Vec<CallFrame>,
        caller_pc: usize,
        token: MetadataToken,
        is_virtual: bool,
        offset: usize,
    ) -> Result<()> {
        let constrained_token = self.pending_constrained.take();
        let asm_idx = self.current_asm_idx(call_stack);
        let cur_metadata = self.metadatas[asm_idx];
        let member_ref = cur_metadata.member_ref(token.row_index())?;
        let sig = MethodSig::parse(member_ref.signature)?;

        // Intra-assembly generic or TypeDef MemberRef (`Box<int>::GetValue`, `Func<int, int>::Invoke`, etc.).
        if matches!(
            member_ref.class.table(),
            Some(TableId::TypeSpec | TableId::TypeDef)
        ) {
            let (cur_type_args, cur_method_args) = {
                let frame = current_frame_mut(call_stack)?;
                (frame.type_args().to_vec(), frame.method_args().to_vec())
            };
            let owner_type_id = self
                .state
                .types
                .resolve_type_token_in_context_in_assemblies(
                    asm_idx,
                    member_ref.class,
                    self.metadatas,
                    &cur_type_args,
                    &cur_method_args,
                )?;
            self.state
                .statics
                .ensure_type(self.state.types.get(owner_type_id)?);

            if self.state.types.get(owner_type_id)?.generic_def == Some(TypeId::LIST) {
                let elem_ty = self
                    .state
                    .types
                    .get(owner_type_id)?
                    .generic_type_args
                    .first()
                    .cloned()
                    .ok_or_else(|| {
                        ForgeError::runtime(
                            546,
                            "List<T> instantiation missing generic element type argument",
                        )
                    })?;
                if member_ref.name == "GetEnumerator" && sig.params.is_empty() {
                    let enum_type_id = self
                        .state
                        .types
                        .instantiate_generic_type_by_id_in_assemblies(
                            TypeId::LIST_ENUMERATOR,
                            vec![elem_ty.clone()],
                            self.metadatas,
                        )?;
                    let (receiver, _) = pop_core_receiver_and_args(call_stack, 0)?;
                    let outcome = self.run_corelib(call_stack, |ctx| {
                        dispatch_collection_get_enumerator(ctx, enum_type_id, &elem_ty, receiver)
                    })?;
                    if self.apply_corelib_outcome(call_stack, outcome)? {
                        return Ok(());
                    }
                }
                let (receiver, core_args) =
                    pop_core_receiver_and_args(call_stack, sig.params.len())?;
                let outcome = self.run_corelib(call_stack, |ctx| {
                    dispatch_list_method(ctx, member_ref.name, &elem_ty, &sig, receiver, &core_args)
                })?;
                if self.apply_corelib_outcome(call_stack, outcome)? {
                    return Ok(());
                }
            }

            if self.state.types.get(owner_type_id)?.generic_def == Some(TypeId::DICTIONARY) {
                let (key_ty, val_ty) = {
                    let gargs = &self.state.types.get(owner_type_id)?.generic_type_args;
                    let key = gargs.first().cloned().ok_or_else(|| {
                        ForgeError::runtime(
                            546,
                            "Dictionary<K, V> instantiation missing generic key type argument",
                        )
                    })?;
                    let val = gargs.get(1).cloned().ok_or_else(|| {
                        ForgeError::runtime(
                            546,
                            "Dictionary<K, V> instantiation missing generic value type argument",
                        )
                    })?;
                    (key, val)
                };
                if member_ref.name == "GetEnumerator" && sig.params.is_empty() {
                    let enum_type_id = self
                        .state
                        .types
                        .instantiate_generic_type_by_id_in_assemblies(
                            TypeId::DICTIONARY_ENUMERATOR,
                            vec![key_ty.clone(), val_ty.clone()],
                            self.metadatas,
                        )?;
                    let kvp_type_id = self
                        .state
                        .types
                        .instantiate_generic_type_by_id_in_assemblies(
                            TypeId::KEY_VALUE_PAIR,
                            vec![key_ty.clone(), val_ty.clone()],
                            self.metadatas,
                        )?;
                    let (receiver, _) = pop_core_receiver_and_args(call_stack, 0)?;
                    let outcome = self.run_corelib(call_stack, |ctx| {
                        dispatch_dictionary_get_enumerator(ctx, enum_type_id, kvp_type_id, receiver)
                    })?;
                    if self.apply_corelib_outcome(call_stack, outcome)? {
                        return Ok(());
                    }
                }
                if matches!(member_ref.name, "get_Keys" | "get_Values") && sig.params.is_empty() {
                    let is_values = member_ref.name == "get_Values";
                    let coll_def = if is_values {
                        TypeId::DICTIONARY_VALUE_COLLECTION
                    } else {
                        TypeId::DICTIONARY_KEY_COLLECTION
                    };
                    let coll_type_id = self
                        .state
                        .types
                        .instantiate_generic_type_by_id_in_assemblies(
                            coll_def,
                            vec![key_ty.clone(), val_ty.clone()],
                            self.metadatas,
                        )?;
                    let (receiver, _) = pop_core_receiver_and_args(call_stack, 0)?;
                    let outcome = self.run_corelib(call_stack, |ctx| {
                        dispatch_dictionary_keys_or_values(ctx, coll_type_id, is_values, receiver)
                    })?;
                    if self.apply_corelib_outcome(call_stack, outcome)? {
                        return Ok(());
                    }
                }
                let (receiver, core_args) =
                    pop_core_receiver_and_args(call_stack, sig.params.len())?;
                let outcome = self.run_corelib(call_stack, |ctx| {
                    dispatch_dictionary_method(
                        ctx,
                        member_ref.name,
                        &key_ty,
                        &val_ty,
                        &sig,
                        receiver,
                        &core_args,
                    )
                })?;
                if self.apply_corelib_outcome(call_stack, outcome)? {
                    return Ok(());
                }
            }

            if self.state.types.get(owner_type_id)?.generic_def == Some(TypeId::KEY_VALUE_PAIR) {
                let (key_ty, val_ty) = {
                    let gargs = &self.state.types.get(owner_type_id)?.generic_type_args;
                    (
                        gargs.first().cloned().unwrap_or(ElementType::Object),
                        gargs.get(1).cloned().unwrap_or(ElementType::Object),
                    )
                };
                let (receiver, core_args) =
                    pop_core_receiver_and_args(call_stack, sig.params.len())?;
                let outcome = self.run_corelib(call_stack, |ctx| {
                    dispatch_kvp_instance(
                        ctx,
                        owner_type_id,
                        &key_ty,
                        &val_ty,
                        member_ref.name,
                        &sig,
                        receiver,
                        &core_args,
                    )
                })?;
                if self.apply_corelib_outcome(call_stack, outcome)? {
                    return Ok(());
                }
            }

            if self.state.types.get(owner_type_id)?.generic_def == Some(TypeId::NULLABLE_OF_T) {
                let elem_ty = self
                    .state
                    .types
                    .get(owner_type_id)?
                    .generic_type_args
                    .first()
                    .cloned()
                    .unwrap_or(ElementType::Object);
                if sig.has_this {
                    let (receiver, core_args) =
                        pop_core_receiver_and_args(call_stack, sig.params.len())?;
                    let outcome = self.run_corelib(call_stack, |ctx| {
                        dispatch_nullable_instance(
                            ctx,
                            owner_type_id,
                            &elem_ty,
                            member_ref.name,
                            &sig,
                            receiver,
                            &core_args,
                        )
                    })?;
                    if self.apply_corelib_outcome(call_stack, outcome)? {
                        return Ok(());
                    }
                } else {
                    let core_args = pop_core_args(call_stack, sig.params.len())?;
                    let outcome = self.run_corelib(call_stack, |ctx| {
                        dispatch_nullable_static(
                            ctx,
                            owner_type_id,
                            &elem_ty,
                            member_ref.name,
                            &sig,
                            &core_args,
                        )
                    })?;
                    if self.apply_corelib_outcome(call_stack, outcome)? {
                        return Ok(());
                    }
                }
            }

            if self.state.types.get(owner_type_id)?.generic_def
                == Some(TypeId::IEQUALITY_COMPARER_OF_T)
                && sig.has_this
            {
                let (receiver, core_args) =
                    pop_core_receiver_and_args(call_stack, sig.params.len())?;
                let outcome = self.run_corelib(call_stack, |ctx| {
                    dispatch_string_comparer_instance(
                        ctx,
                        member_ref.name,
                        &sig,
                        receiver,
                        &core_args,
                    )
                })?;
                if self.apply_corelib_outcome(call_stack, outcome)? {
                    return Ok(());
                }
            }

            if self.state.types.get(owner_type_id)?.generic_def
                == Some(TypeId::EQUALITY_COMPARER_OF_T)
            {
                let elem_ty = self
                    .state
                    .types
                    .get(owner_type_id)?
                    .generic_type_args
                    .first()
                    .cloned()
                    .unwrap_or(ElementType::Object);
                if sig.has_this {
                    let (receiver, core_args) =
                        pop_core_receiver_and_args(call_stack, sig.params.len())?;
                    if let CoreValue::ObjectRef(r) = receiver
                        && self.state.heap.string_comparer_kind(r).is_some()
                    {
                        let outcome = self.run_corelib(call_stack, |ctx| {
                            dispatch_string_comparer_instance(
                                ctx,
                                member_ref.name,
                                &sig,
                                receiver,
                                &core_args,
                            )
                        })?;
                        if self.apply_corelib_outcome(call_stack, outcome)? {
                            return Ok(());
                        }
                    }
                    let outcome = self.run_corelib(call_stack, |ctx| {
                        dispatch_equality_comparer(
                            ctx,
                            owner_type_id,
                            &elem_ty,
                            member_ref.name,
                            &sig,
                            &core_args,
                        )
                    })?;
                    if self.apply_corelib_outcome(call_stack, outcome)? {
                        return Ok(());
                    }
                } else {
                    let core_args = pop_core_args(call_stack, sig.params.len())?;
                    let outcome = self.run_corelib(call_stack, |ctx| {
                        dispatch_equality_comparer(
                            ctx,
                            owner_type_id,
                            &elem_ty,
                            member_ref.name,
                            &sig,
                            &core_args,
                        )
                    })?;
                    if self.apply_corelib_outcome(call_stack, outcome)? {
                        return Ok(());
                    }
                }
            }

            if self.state.types.get(owner_type_id)?.generic_def == Some(TypeId::HASH_SET) {
                let elem_ty = self
                    .state
                    .types
                    .get(owner_type_id)?
                    .generic_type_args
                    .first()
                    .cloned()
                    .unwrap_or(ElementType::Object);
                if member_ref.name == "GetEnumerator" && sig.params.is_empty() {
                    let enum_type_id = self
                        .state
                        .types
                        .instantiate_generic_type_by_id_in_assemblies(
                            TypeId::HASH_SET_ENUMERATOR,
                            vec![elem_ty.clone()],
                            self.metadatas,
                        )?;
                    let (receiver, _) = pop_core_receiver_and_args(call_stack, 0)?;
                    let outcome = self.run_corelib(call_stack, |ctx| {
                        dispatch_collection_get_enumerator(ctx, enum_type_id, &elem_ty, receiver)
                    })?;
                    if self.apply_corelib_outcome(call_stack, outcome)? {
                        return Ok(());
                    }
                }
                if sig.params.len() == 1
                    && let Some(bulk_op) = match member_ref.name {
                        "UnionWith" => Some(HashSetBulkOp::UnionWith),
                        "IntersectWith" => Some(HashSetBulkOp::IntersectWith),
                        "ExceptWith" => Some(HashSetBulkOp::ExceptWith),
                        "IsSubsetOf" => Some(HashSetBulkOp::IsSubsetOf),
                        "SetEquals" => Some(HashSetBulkOp::SetEquals),
                        _ => None,
                    }
                {
                    let (recv_val, other_val) = {
                        let caller = current_frame_mut(call_stack)?;
                        let other = caller.pop()?;
                        let recv = caller.pop()?;
                        (recv, other)
                    };
                    let Some(set_ref) =
                        self.expect_non_null_or_throw(call_stack, recv_val, member_ref.name)?
                    else {
                        return Ok(());
                    };
                    let Value::ObjectRef(other_ref) = other_val else {
                        return self.throw_builtin_with_message(
                            call_stack,
                            BuiltInExceptionKind::ArgumentNullException,
                            Some("Value cannot be null. (Parameter 'other')"),
                        );
                    };
                    let task = LinqTask::with_root(LinqCont::TerminalStart {
                        state: TerminalState::HashSetOp {
                            set_ref,
                            op: bulk_op,
                            elem_type: elem_ty,
                            items: Vec::new(),
                        },
                    });
                    let _ = self.drive_linq_continuation(
                        call_stack,
                        task,
                        DriveStart::GetEnumerator(other_ref),
                    )?;
                    return Ok(());
                }
                let (receiver, core_args) =
                    pop_core_receiver_and_args(call_stack, sig.params.len())?;
                let outcome = self.run_corelib(call_stack, |ctx| {
                    dispatch_hash_set_method(
                        ctx,
                        member_ref.name,
                        &elem_ty,
                        &sig,
                        receiver,
                        &core_args,
                    )
                })?;
                if self.apply_corelib_outcome(call_stack, outcome)? {
                    return Ok(());
                }
            }

            if self.state.types.get(owner_type_id)?.generic_def == Some(TypeId::QUEUE) {
                let elem_ty = self
                    .state
                    .types
                    .get(owner_type_id)?
                    .generic_type_args
                    .first()
                    .cloned()
                    .unwrap_or(ElementType::Object);
                if member_ref.name == "GetEnumerator" && sig.params.is_empty() {
                    let enum_type_id = self
                        .state
                        .types
                        .instantiate_generic_type_by_id_in_assemblies(
                            TypeId::QUEUE_ENUMERATOR,
                            vec![elem_ty.clone()],
                            self.metadatas,
                        )?;
                    let (receiver, _) = pop_core_receiver_and_args(call_stack, 0)?;
                    let outcome = self.run_corelib(call_stack, |ctx| {
                        dispatch_collection_get_enumerator(ctx, enum_type_id, &elem_ty, receiver)
                    })?;
                    if self.apply_corelib_outcome(call_stack, outcome)? {
                        return Ok(());
                    }
                }
                let (receiver, core_args) =
                    pop_core_receiver_and_args(call_stack, sig.params.len())?;
                let outcome = self.run_corelib(call_stack, |ctx| {
                    dispatch_queue_method(
                        ctx,
                        member_ref.name,
                        &elem_ty,
                        &sig,
                        receiver,
                        &core_args,
                    )
                })?;
                if self.apply_corelib_outcome(call_stack, outcome)? {
                    return Ok(());
                }
            }

            if self.state.types.get(owner_type_id)?.generic_def == Some(TypeId::STACK) {
                let elem_ty = self
                    .state
                    .types
                    .get(owner_type_id)?
                    .generic_type_args
                    .first()
                    .cloned()
                    .unwrap_or(ElementType::Object);
                if member_ref.name == "GetEnumerator" && sig.params.is_empty() {
                    let enum_type_id = self
                        .state
                        .types
                        .instantiate_generic_type_by_id_in_assemblies(
                            TypeId::STACK_ENUMERATOR,
                            vec![elem_ty.clone()],
                            self.metadatas,
                        )?;
                    let (receiver, _) = pop_core_receiver_and_args(call_stack, 0)?;
                    let outcome = self.run_corelib(call_stack, |ctx| {
                        dispatch_collection_get_enumerator(ctx, enum_type_id, &elem_ty, receiver)
                    })?;
                    if self.apply_corelib_outcome(call_stack, outcome)? {
                        return Ok(());
                    }
                }
                let (receiver, core_args) =
                    pop_core_receiver_and_args(call_stack, sig.params.len())?;
                let outcome = self.run_corelib(call_stack, |ctx| {
                    dispatch_stack_method(
                        ctx,
                        member_ref.name,
                        &elem_ty,
                        &sig,
                        receiver,
                        &core_args,
                    )
                })?;
                if self.apply_corelib_outcome(call_stack, outcome)? {
                    return Ok(());
                }
            }

            if self.state.types.get(owner_type_id)?.generic_def == Some(TypeId::PRIORITY_QUEUE) {
                let (elem_ty, prio_ty) = {
                    let gargs = &self.state.types.get(owner_type_id)?.generic_type_args;
                    (
                        gargs.first().cloned().unwrap_or(ElementType::Object),
                        gargs.get(1).cloned().unwrap_or(ElementType::I4),
                    )
                };
                let (receiver, core_args) =
                    pop_core_receiver_and_args(call_stack, sig.params.len())?;
                let outcome = self.run_corelib(call_stack, |ctx| {
                    dispatch_priority_queue_method(
                        ctx,
                        member_ref.name,
                        &elem_ty,
                        &prio_ty,
                        &sig,
                        receiver,
                        &core_args,
                    )
                })?;
                if self.apply_corelib_outcome(call_stack, outcome)? {
                    return Ok(());
                }
            }

            if self.state.types.get(owner_type_id)?.generic_def
                == Some(TypeId::CONCURRENT_DICTIONARY)
            {
                let (key_ty, val_ty) = {
                    let gargs = &self.state.types.get(owner_type_id)?.generic_type_args;
                    (
                        gargs.first().cloned().unwrap_or(ElementType::Object),
                        gargs.get(1).cloned().unwrap_or(ElementType::Object),
                    )
                };
                if member_ref.name == "GetEnumerator" && sig.params.is_empty() {
                    let kvp_type_id = self
                        .state
                        .types
                        .instantiate_generic_type_by_id_in_assemblies(
                            TypeId::KEY_VALUE_PAIR,
                            vec![key_ty.clone(), val_ty.clone()],
                            self.metadatas,
                        )?;
                    let (receiver, _) = pop_core_receiver_and_args(call_stack, 0)?;
                    let outcome = self.run_corelib(call_stack, |ctx| {
                        dispatch_concurrent_dict_get_enumerator(ctx, kvp_type_id, receiver)
                    })?;
                    if self.apply_corelib_outcome(call_stack, outcome)? {
                        return Ok(());
                    }
                }
                if matches!(member_ref.name, "get_Keys" | "get_Values") && sig.params.is_empty() {
                    let is_values = member_ref.name == "get_Values";
                    let item_ty = if is_values {
                        val_ty.clone()
                    } else {
                        key_ty.clone()
                    };
                    let elem_kind = self.element_type_to_array_kind(&item_ty)?;
                    let list_type_id = self
                        .state
                        .types
                        .instantiate_generic_type_by_id_in_assemblies(
                            TypeId::LIST,
                            vec![item_ty],
                            self.metadatas,
                        )?;
                    let (receiver, _) = pop_core_receiver_and_args(call_stack, 0)?;
                    let outcome = self.run_corelib(call_stack, |ctx| {
                        dispatch_concurrent_dict_keys_or_values(
                            ctx,
                            list_type_id,
                            elem_kind,
                            is_values,
                            receiver,
                        )
                    })?;
                    if self.apply_corelib_outcome(call_stack, outcome)? {
                        return Ok(());
                    }
                }
                if member_ref.name == "GetOrAdd"
                    && sig.params.len() == 2
                    && matches!(sig.params[1], ElementType::GenericInst { .. })
                {
                    return self
                        .execute_concurrent_dict_get_or_add_factory(call_stack, &key_ty, &val_ty);
                }
                if member_ref.name == "AddOrUpdate" && sig.params.len() == 3 {
                    let has_add_factory = matches!(sig.params[1], ElementType::GenericInst { .. });
                    return self.execute_concurrent_dict_add_or_update(
                        call_stack,
                        &key_ty,
                        &val_ty,
                        has_add_factory,
                    );
                }
                let (receiver, core_args) =
                    pop_core_receiver_and_args(call_stack, sig.params.len())?;
                let outcome = self.run_corelib(call_stack, |ctx| {
                    dispatch_concurrent_dict_method(
                        ctx,
                        member_ref.name,
                        &key_ty,
                        &val_ty,
                        &sig,
                        receiver,
                        &core_args,
                    )
                })?;
                if self.apply_corelib_outcome(call_stack, outcome)? {
                    return Ok(());
                }
            }

            if self.state.types.get(owner_type_id)?.generic_def == Some(TypeId::CONCURRENT_QUEUE) {
                let elem_ty = self
                    .state
                    .types
                    .get(owner_type_id)?
                    .generic_type_args
                    .first()
                    .cloned()
                    .unwrap_or(ElementType::Object);
                let (receiver, core_args) =
                    pop_core_receiver_and_args(call_stack, sig.params.len())?;
                let outcome = self.run_corelib(call_stack, |ctx| {
                    dispatch_concurrent_queue_method(
                        ctx,
                        member_ref.name,
                        &elem_ty,
                        &sig,
                        receiver,
                        &core_args,
                    )
                })?;
                if self.apply_corelib_outcome(call_stack, outcome)? {
                    return Ok(());
                }
            }

            if self.state.types.get(owner_type_id)?.generic_def == Some(TypeId::CONCURRENT_BAG) {
                let elem_ty = self
                    .state
                    .types
                    .get(owner_type_id)?
                    .generic_type_args
                    .first()
                    .cloned()
                    .unwrap_or(ElementType::Object);
                let (receiver, core_args) =
                    pop_core_receiver_and_args(call_stack, sig.params.len())?;
                let outcome = self.run_corelib(call_stack, |ctx| {
                    dispatch_concurrent_bag_method(
                        ctx,
                        member_ref.name,
                        &elem_ty,
                        &sig,
                        receiver,
                        &core_args,
                    )
                })?;
                if self.apply_corelib_outcome(call_stack, outcome)? {
                    return Ok(());
                }
            }

            if self.state.types.get(owner_type_id)?.generic_def == Some(TypeId::BLOCKING_COLLECTION)
            {
                let elem_ty = self
                    .state
                    .types
                    .get(owner_type_id)?
                    .generic_type_args
                    .first()
                    .cloned()
                    .unwrap_or(ElementType::Object);
                if self.execute_blocking_collection_method(
                    call_stack,
                    member_ref.name,
                    &elem_ty,
                    &sig,
                )? {
                    return Ok(());
                }
            }

            if self.state.types.get(owner_type_id)?.generic_def
                == Some(TypeId::ACTIVITY_CREATION_OPTIONS)
            {
                let (receiver, _) = pop_core_receiver_and_args(call_stack, sig.params.len())?;
                let outcome = self.run_corelib(call_stack, |ctx| {
                    dispatch_activity_creation_options_instance(
                        ctx,
                        member_ref.name,
                        &sig,
                        receiver,
                    )
                })?;
                if self.apply_corelib_outcome(call_stack, outcome)? {
                    return Ok(());
                }
            }

            if matches!(
                self.state.types.get(owner_type_id)?.generic_def,
                Some(
                    TypeId::COUNTER_OF_T
                        | TypeId::UP_DOWN_COUNTER_OF_T
                        | TypeId::HISTOGRAM_OF_T
                        | TypeId::INSTRUMENT_OF_T
                )
            ) && sig.has_this
            {
                if matches!(member_ref.name, "Add" | "Record") {
                    if self.execute_metric_instrument_record(call_stack, &sig)? {
                        return Ok(());
                    }
                } else {
                    let (receiver, _) = pop_core_receiver_and_args(call_stack, sig.params.len())?;
                    let outcome = self.run_corelib(call_stack, |ctx| {
                        dispatch_instrument_instance(ctx, member_ref.name, &sig, receiver)
                    })?;
                    if self.apply_corelib_outcome(call_stack, outcome)? {
                        return Ok(());
                    }
                }
            }

            if self.state.types.get(owner_type_id)?.generic_def == Some(TypeId::COMPARER_OF_T) {
                let elem_ty = self
                    .state
                    .types
                    .get(owner_type_id)?
                    .generic_type_args
                    .first()
                    .cloned()
                    .unwrap_or(ElementType::Object);
                if sig.has_this {
                    let (receiver, core_args) =
                        pop_core_receiver_and_args(call_stack, sig.params.len())?;
                    if member_ref.name == "Compare"
                        && sig.params.len() == 2
                        && let CoreValue::ObjectRef(cmp_ref) = receiver
                        && !is_builtin_comparer(&self.state.heap, Some(cmp_ref))
                    {
                        let lhs = core_args[0].into_managed(&elem_ty)?;
                        let rhs = core_args[1].into_managed(&elem_ty)?;
                        if let Some(ord) = self.compare_with_custom_comparer_or_throw(
                            call_stack,
                            Some(cmp_ref),
                            lhs,
                            rhs,
                        )? {
                            let code = match ord {
                                core::cmp::Ordering::Less => -1,
                                core::cmp::Ordering::Equal => 0,
                                core::cmp::Ordering::Greater => 1,
                            };
                            current_frame_mut(call_stack)?.push(Value::I32(code))?;
                        }
                        return Ok(());
                    }
                    let outcome = self.run_corelib(call_stack, |ctx| {
                        dispatch_comparer_instance(
                            ctx,
                            &elem_ty,
                            member_ref.name,
                            &sig,
                            receiver,
                            &core_args,
                        )
                    })?;
                    if self.apply_corelib_outcome(call_stack, outcome)? {
                        return Ok(());
                    }
                } else {
                    let core_args = pop_core_args(call_stack, sig.params.len())?;
                    let outcome = self.run_corelib(call_stack, |ctx| {
                        dispatch_comparer_static(
                            ctx,
                            owner_type_id,
                            member_ref.name,
                            &sig,
                            &core_args,
                        )
                    })?;
                    if self.apply_corelib_outcome(call_stack, outcome)? {
                        return Ok(());
                    }
                }
            }

            if self.state.types.get(owner_type_id)?.generic_def == Some(TypeId::SORTED_DICTIONARY) {
                let (key_ty, val_ty) = {
                    let gargs = &self.state.types.get(owner_type_id)?.generic_type_args;
                    (
                        gargs.first().cloned().unwrap_or(ElementType::Object),
                        gargs.get(1).cloned().unwrap_or(ElementType::Object),
                    )
                };
                if member_ref.name == "GetEnumerator" && sig.params.is_empty() {
                    let enum_type_id = self
                        .state
                        .types
                        .instantiate_generic_type_by_id_in_assemblies(
                            TypeId::SORTED_DICTIONARY_ENUMERATOR,
                            vec![key_ty.clone(), val_ty.clone()],
                            self.metadatas,
                        )?;
                    let kvp_type_id = self
                        .state
                        .types
                        .instantiate_generic_type_by_id_in_assemblies(
                            TypeId::KEY_VALUE_PAIR,
                            vec![key_ty.clone(), val_ty.clone()],
                            self.metadatas,
                        )?;
                    let (receiver, _) = pop_core_receiver_and_args(call_stack, 0)?;
                    let outcome = self.run_corelib(call_stack, |ctx| {
                        dispatch_dictionary_get_enumerator(ctx, enum_type_id, kvp_type_id, receiver)
                    })?;
                    if self.apply_corelib_outcome(call_stack, outcome)? {
                        return Ok(());
                    }
                }
                if matches!(member_ref.name, "get_Keys" | "get_Values") && sig.params.is_empty() {
                    let is_values = member_ref.name == "get_Values";
                    let coll_def = if is_values {
                        TypeId::SORTED_DICTIONARY_VALUE_COLLECTION
                    } else {
                        TypeId::SORTED_DICTIONARY_KEY_COLLECTION
                    };
                    let coll_type_id = self
                        .state
                        .types
                        .instantiate_generic_type_by_id_in_assemblies(
                            coll_def,
                            vec![key_ty.clone(), val_ty.clone()],
                            self.metadatas,
                        )?;
                    let (receiver, _) = pop_core_receiver_and_args(call_stack, 0)?;
                    let outcome = self.run_corelib(call_stack, |ctx| {
                        dispatch_dictionary_keys_or_values(ctx, coll_type_id, is_values, receiver)
                    })?;
                    if self.apply_corelib_outcome(call_stack, outcome)? {
                        return Ok(());
                    }
                }
                let (receiver, core_args) =
                    pop_core_receiver_and_args(call_stack, sig.params.len())?;
                if let CoreValue::ObjectRef(dict_ref) = receiver
                    && let Ok((_, cmp, _)) = self.state.heap.sorted_dictionary_info(dict_ref)
                    && !is_builtin_comparer(&self.state.heap, cmp)
                    && self.try_dispatch_sorted_dict_custom_comparer(
                        call_stack,
                        dict_ref,
                        cmp,
                        member_ref.name,
                        &key_ty,
                        &val_ty,
                        &sig,
                        &core_args,
                    )?
                {
                    return Ok(());
                }
                let outcome = self.run_corelib(call_stack, |ctx| {
                    dispatch_sorted_dict_method(
                        ctx,
                        member_ref.name,
                        &key_ty,
                        &val_ty,
                        &sig,
                        receiver,
                        &core_args,
                    )
                })?;
                if self.apply_corelib_outcome(call_stack, outcome)? {
                    return Ok(());
                }
            }

            if self.state.types.get(owner_type_id)?.generic_def == Some(TypeId::SORTED_SET) {
                let elem_ty = self
                    .state
                    .types
                    .get(owner_type_id)?
                    .generic_type_args
                    .first()
                    .cloned()
                    .unwrap_or(ElementType::Object);
                if member_ref.name == "GetEnumerator" && sig.params.is_empty() {
                    let enum_type_id = self
                        .state
                        .types
                        .instantiate_generic_type_by_id_in_assemblies(
                            TypeId::SORTED_SET_ENUMERATOR,
                            vec![elem_ty.clone()],
                            self.metadatas,
                        )?;
                    let (receiver, _) = pop_core_receiver_and_args(call_stack, 0)?;
                    let outcome = self.run_corelib(call_stack, |ctx| {
                        dispatch_collection_get_enumerator(ctx, enum_type_id, &elem_ty, receiver)
                    })?;
                    if self.apply_corelib_outcome(call_stack, outcome)? {
                        return Ok(());
                    }
                }
                if sig.params.len() == 1
                    && let Some(bulk_op) = match member_ref.name {
                        "UnionWith" => Some(SortedSetBulkOp::UnionWith),
                        "IntersectWith" => Some(SortedSetBulkOp::IntersectWith),
                        "ExceptWith" => Some(SortedSetBulkOp::ExceptWith),
                        "SymmetricExceptWith" => Some(SortedSetBulkOp::SymmetricExceptWith),
                        "IsSubsetOf" => Some(SortedSetBulkOp::IsSubsetOf),
                        "IsSupersetOf" => Some(SortedSetBulkOp::IsSupersetOf),
                        "IsProperSubsetOf" => Some(SortedSetBulkOp::IsProperSubsetOf),
                        "IsProperSupersetOf" => Some(SortedSetBulkOp::IsProperSupersetOf),
                        "Overlaps" => Some(SortedSetBulkOp::Overlaps),
                        "SetEquals" => Some(SortedSetBulkOp::SetEquals),
                        _ => None,
                    }
                {
                    let (recv_val, other_val) = {
                        let caller = current_frame_mut(call_stack)?;
                        let other = caller.pop()?;
                        let recv = caller.pop()?;
                        (recv, other)
                    };
                    let Some(set_ref) =
                        self.expect_non_null_or_throw(call_stack, recv_val, member_ref.name)?
                    else {
                        return Ok(());
                    };
                    let Value::ObjectRef(other_ref) = other_val else {
                        return self.throw_builtin_with_message(
                            call_stack,
                            BuiltInExceptionKind::ArgumentNullException,
                            Some("Value cannot be null. (Parameter 'other')"),
                        );
                    };
                    let task = LinqTask::with_root(LinqCont::TerminalStart {
                        state: TerminalState::SortedSetOp {
                            set_ref,
                            op: bulk_op,
                            elem_type: elem_ty,
                            items: Vec::new(),
                        },
                    });
                    let _ = self.drive_linq_continuation(
                        call_stack,
                        task,
                        DriveStart::GetEnumerator(other_ref),
                    )?;
                    return Ok(());
                }
                let (receiver, core_args) =
                    pop_core_receiver_and_args(call_stack, sig.params.len())?;
                if let CoreValue::ObjectRef(set_ref) = receiver
                    && let Ok((_, _, cmp, _)) = self.state.heap.sorted_set_info(set_ref)
                    && !is_builtin_comparer(&self.state.heap, cmp)
                    && self.try_dispatch_sorted_set_custom_comparer(
                        call_stack,
                        set_ref,
                        cmp,
                        member_ref.name,
                        &elem_ty,
                        &sig,
                        &core_args,
                    )?
                {
                    return Ok(());
                }
                let outcome = self.run_corelib(call_stack, |ctx| {
                    dispatch_sorted_set_method(
                        ctx,
                        member_ref.name,
                        &elem_ty,
                        &sig,
                        receiver,
                        &core_args,
                    )
                })?;
                if self.apply_corelib_outcome(call_stack, outcome)? {
                    return Ok(());
                }
            }

            if self.state.types.get(owner_type_id)?.generic_def == Some(TypeId::LINKED_LIST) {
                let elem_ty = self
                    .state
                    .types
                    .get(owner_type_id)?
                    .generic_type_args
                    .first()
                    .cloned()
                    .unwrap_or(ElementType::Object);
                if member_ref.name == "GetEnumerator" && sig.params.is_empty() {
                    let enum_type_id = self
                        .state
                        .types
                        .instantiate_generic_type_by_id_in_assemblies(
                            TypeId::LINKED_LIST_ENUMERATOR,
                            vec![elem_ty.clone()],
                            self.metadatas,
                        )?;
                    let (receiver, _) = pop_core_receiver_and_args(call_stack, 0)?;
                    let outcome = self.run_corelib(call_stack, |ctx| {
                        dispatch_linked_list_get_enumerator(ctx, enum_type_id, &elem_ty, receiver)
                    })?;
                    if self.apply_corelib_outcome(call_stack, outcome)? {
                        return Ok(());
                    }
                }
                let (receiver, core_args) =
                    pop_core_receiver_and_args(call_stack, sig.params.len())?;
                let outcome = self.run_corelib(call_stack, |ctx| {
                    dispatch_linked_list_method(
                        ctx,
                        member_ref.name,
                        &elem_ty,
                        &sig,
                        receiver,
                        &core_args,
                    )
                })?;
                if self.apply_corelib_outcome(call_stack, outcome)? {
                    return Ok(());
                }
            }

            if self.state.types.get(owner_type_id)?.generic_def == Some(TypeId::LINKED_LIST_NODE) {
                let elem_ty = self
                    .state
                    .types
                    .get(owner_type_id)?
                    .generic_type_args
                    .first()
                    .cloned()
                    .unwrap_or(ElementType::Object);
                let (receiver, core_args) =
                    pop_core_receiver_and_args(call_stack, sig.params.len())?;
                let outcome = self.run_corelib(call_stack, |ctx| {
                    dispatch_linked_list_node_method(
                        ctx,
                        member_ref.name,
                        &elem_ty,
                        &sig,
                        receiver,
                        &core_args,
                    )
                })?;
                if self.apply_corelib_outcome(call_stack, outcome)? {
                    return Ok(());
                }
            }

            if self.state.types.get(owner_type_id)?.generic_def == Some(TypeId::LAZY_OF_T)
                && self.execute_lazy_instance(
                    call_stack,
                    caller_pc,
                    owner_type_id,
                    member_ref.name,
                    &sig,
                )?
            {
                return Ok(());
            }

            if matches!(
                self.state.types.get(owner_type_id)?.generic_def,
                Some(
                    TypeId::LIST_ENUMERATOR
                        | TypeId::IMMUTABLE_ARRAY_ENUMERATOR
                        | TypeId::IMMUTABLE_LIST_ENUMERATOR
                        | TypeId::IMMUTABLE_DICTIONARY_ENUMERATOR
                        | TypeId::HASH_SET_ENUMERATOR
                        | TypeId::QUEUE_ENUMERATOR
                        | TypeId::STACK_ENUMERATOR
                        | TypeId::DICTIONARY_ENUMERATOR
                        | TypeId::DICTIONARY_KEY_COLLECTION_ENUMERATOR
                        | TypeId::DICTIONARY_VALUE_COLLECTION_ENUMERATOR
                        | TypeId::SORTED_DICTIONARY_ENUMERATOR
                        | TypeId::SORTED_DICTIONARY_KEY_COLLECTION_ENUMERATOR
                        | TypeId::SORTED_DICTIONARY_VALUE_COLLECTION_ENUMERATOR
                        | TypeId::SORTED_SET_ENUMERATOR
                        | TypeId::LINKED_LIST_ENUMERATOR
                        | TypeId::ORDERED_DICTIONARY_ENUMERATOR
                        | TypeId::ORDERED_DICTIONARY_KEY_COLLECTION_ENUMERATOR
                        | TypeId::ORDERED_DICTIONARY_VALUE_COLLECTION_ENUMERATOR
                        | TypeId::FROZEN_DICTIONARY_ENUMERATOR
                        | TypeId::FROZEN_SET_ENUMERATOR
                )
            ) {
                let (receiver, _) = pop_core_receiver_and_args(call_stack, sig.params.len())?;
                let outcome = self.run_corelib(call_stack, |ctx| {
                    dispatch_builtin_enumerator_instance(ctx, member_ref.name, &sig, receiver)
                })?;
                if self.apply_corelib_outcome(call_stack, outcome)? {
                    return Ok(());
                }
            }

            if matches!(
                self.state.types.get(owner_type_id)?.generic_def,
                Some(
                    TypeId::ICOLLECTION_OF_T
                        | TypeId::IREADONLY_COLLECTION_OF_T
                        | TypeId::ILIST_OF_T
                        | TypeId::IREADONLY_LIST_OF_T
                )
            ) {
                let elem_ty = self
                    .state
                    .types
                    .get(owner_type_id)?
                    .generic_type_args
                    .first()
                    .cloned()
                    .unwrap_or(ElementType::Object);
                if self.try_dispatch_generic_collection_interface(
                    call_stack,
                    member_ref.name,
                    &elem_ty,
                    &sig,
                )? {
                    return Ok(());
                }
            }

            if matches!(
                self.state.types.get(owner_type_id)?.generic_def,
                Some(
                    TypeId::DICTIONARY_KEY_COLLECTION
                        | TypeId::DICTIONARY_VALUE_COLLECTION
                        | TypeId::SORTED_DICTIONARY_KEY_COLLECTION
                        | TypeId::SORTED_DICTIONARY_VALUE_COLLECTION
                        | TypeId::ORDERED_DICTIONARY_KEY_COLLECTION
                        | TypeId::ORDERED_DICTIONARY_VALUE_COLLECTION
                )
            ) {
                let generic_def = self.state.types.get(owner_type_id)?.generic_def;
                let is_values = matches!(
                    generic_def,
                    Some(
                        TypeId::DICTIONARY_VALUE_COLLECTION
                            | TypeId::SORTED_DICTIONARY_VALUE_COLLECTION
                            | TypeId::ORDERED_DICTIONARY_VALUE_COLLECTION
                    )
                );
                let is_ordered = matches!(
                    generic_def,
                    Some(
                        TypeId::ORDERED_DICTIONARY_KEY_COLLECTION
                            | TypeId::ORDERED_DICTIONARY_VALUE_COLLECTION
                    )
                );
                let is_sorted = matches!(
                    generic_def,
                    Some(
                        TypeId::SORTED_DICTIONARY_KEY_COLLECTION
                            | TypeId::SORTED_DICTIONARY_VALUE_COLLECTION
                    )
                );
                let gargs = self
                    .state
                    .types
                    .get(owner_type_id)?
                    .generic_type_args
                    .clone();
                let elem_ty = if is_values {
                    gargs.get(1).cloned().unwrap_or(ElementType::Object)
                } else {
                    gargs.first().cloned().unwrap_or(ElementType::Object)
                };
                if is_ordered && matches!(member_ref.name, "get_Item" | "Contains" | "IndexOf") {
                    let (receiver, core_args) =
                        pop_core_receiver_and_args(call_stack, sig.params.len())?;
                    let outcome = self.run_corelib(call_stack, |ctx| {
                        dispatch_ordered_dict_projection_collection(
                            ctx,
                            &elem_ty,
                            member_ref.name,
                            &sig,
                            receiver,
                            &core_args,
                        )
                    })?;
                    if self.apply_corelib_outcome(call_stack, outcome)? {
                        return Ok(());
                    }
                }
                let enum_def = match (is_ordered, is_sorted, is_values) {
                    (true, _, false) => TypeId::ORDERED_DICTIONARY_KEY_COLLECTION_ENUMERATOR,
                    (true, _, true) => TypeId::ORDERED_DICTIONARY_VALUE_COLLECTION_ENUMERATOR,
                    (false, true, false) => TypeId::SORTED_DICTIONARY_KEY_COLLECTION_ENUMERATOR,
                    (false, true, true) => TypeId::SORTED_DICTIONARY_VALUE_COLLECTION_ENUMERATOR,
                    (false, false, false) => TypeId::DICTIONARY_KEY_COLLECTION_ENUMERATOR,
                    (false, false, true) => TypeId::DICTIONARY_VALUE_COLLECTION_ENUMERATOR,
                };
                let enum_type_id = self
                    .state
                    .types
                    .instantiate_generic_type_by_id_in_assemblies(
                        enum_def,
                        gargs,
                        self.metadatas,
                    )?;
                let (receiver, _) = pop_core_receiver_and_args(call_stack, sig.params.len())?;
                let outcome = self.run_corelib(call_stack, |ctx| {
                    dispatch_dictionary_projection_collection(
                        ctx,
                        enum_type_id,
                        &elem_ty,
                        member_ref.name,
                        &sig,
                        receiver,
                    )
                })?;
                if self.apply_corelib_outcome(call_stack, outcome)? {
                    return Ok(());
                }
            }

            if matches!(
                self.state.types.get(owner_type_id)?.generic_def,
                Some(TypeId::SPAN_OF_T | TypeId::READONLY_SPAN_OF_T)
            ) {
                let is_ro = self.state.types.get(owner_type_id)?.generic_def
                    == Some(TypeId::READONLY_SPAN_OF_T);
                let elem_ty = self
                    .state
                    .types
                    .get(owner_type_id)?
                    .generic_type_args
                    .first()
                    .cloned()
                    .unwrap_or(ElementType::Object);
                let elem_kind = self.element_type_to_array_kind(&elem_ty)?;
                if sig.has_this {
                    let enum_def = if is_ro {
                        TypeId::READONLY_SPAN_ENUMERATOR
                    } else {
                        TypeId::SPAN_ENUMERATOR
                    };
                    let enum_type_id = self
                        .state
                        .types
                        .instantiate_generic_type_by_id_in_assemblies(
                            enum_def,
                            vec![elem_ty.clone()],
                            self.metadatas,
                        )?;
                    let (receiver, core_args) =
                        pop_core_receiver_and_args(call_stack, sig.params.len())?;
                    let outcome = self.run_corelib(call_stack, |ctx| {
                        dispatch_span_instance(
                            ctx,
                            owner_type_id,
                            is_ro,
                            enum_type_id,
                            &elem_ty,
                            elem_kind,
                            member_ref.name,
                            &sig,
                            receiver,
                            &core_args,
                        )
                    })?;
                    if self.apply_corelib_outcome(call_stack, outcome)? {
                        return Ok(());
                    }
                } else {
                    let ro_span_type_id = self
                        .state
                        .types
                        .instantiate_generic_type_by_id_in_assemblies(
                            TypeId::READONLY_SPAN_OF_T,
                            vec![elem_ty.clone()],
                            self.metadatas,
                        )?;
                    let core_args = pop_core_args(call_stack, sig.params.len())?;
                    let outcome = self.run_corelib(call_stack, |ctx| {
                        dispatch_span_static(
                            ctx,
                            owner_type_id,
                            is_ro,
                            ro_span_type_id,
                            elem_kind,
                            member_ref.name,
                            &sig,
                            &core_args,
                        )
                    })?;
                    if self.apply_corelib_outcome(call_stack, outcome)? {
                        return Ok(());
                    }
                }
            }

            if matches!(
                self.state.types.get(owner_type_id)?.generic_def,
                Some(TypeId::SPAN_ENUMERATOR | TypeId::READONLY_SPAN_ENUMERATOR)
            ) {
                let (receiver, _) = pop_core_receiver_and_args(call_stack, sig.params.len())?;
                let outcome = self.run_corelib(call_stack, |ctx| {
                    dispatch_span_enumerator_instance(ctx, member_ref.name, &sig, receiver)
                })?;
                if self.apply_corelib_outcome(call_stack, outcome)? {
                    return Ok(());
                }
            }

            if self.state.types.get(owner_type_id)?.generic_def == Some(TypeId::VALUE_TUPLE_2)
                && sig.has_this
            {
                let (t1, t2) = {
                    let gargs = &self.state.types.get(owner_type_id)?.generic_type_args;
                    (
                        gargs.first().cloned().unwrap_or(ElementType::Object),
                        gargs.get(1).cloned().unwrap_or(ElementType::Object),
                    )
                };
                let (receiver, core_args) =
                    pop_core_receiver_and_args(call_stack, sig.params.len())?;
                let outcome = self.run_corelib(call_stack, |ctx| {
                    dispatch_value_tuple2_instance(
                        ctx,
                        owner_type_id,
                        &t1,
                        &t2,
                        member_ref.name,
                        &sig,
                        receiver,
                        &core_args,
                    )
                })?;
                if self.apply_corelib_outcome(call_stack, outcome)? {
                    return Ok(());
                }
            }

            if self.state.types.get(owner_type_id)?.generic_def
                == Some(TypeId::READONLY_SEQUENCE_OF_T)
                && sig.has_this
            {
                let elem_ty = self
                    .state
                    .types
                    .get(owner_type_id)?
                    .generic_type_args
                    .first()
                    .cloned()
                    .unwrap_or(ElementType::U1);
                let elem_kind = self.element_type_to_array_kind(&elem_ty)?;
                let ro_mem_type_id = self
                    .state
                    .types
                    .instantiate_generic_type_by_id_in_assemblies(
                        TypeId::READONLY_MEMORY_OF_T,
                        vec![elem_ty.clone()],
                        self.metadatas,
                    )?;
                let ro_span_type_id = self
                    .state
                    .types
                    .instantiate_generic_type_by_id_in_assemblies(
                        TypeId::READONLY_SPAN_OF_T,
                        vec![elem_ty.clone()],
                        self.metadatas,
                    )?;
                let (receiver, core_args) =
                    pop_core_receiver_and_args(call_stack, sig.params.len())?;
                let outcome = self.run_corelib(call_stack, |ctx| {
                    dispatch_readonly_sequence_instance(
                        ctx,
                        owner_type_id,
                        ro_mem_type_id,
                        ro_span_type_id,
                        elem_kind,
                        member_ref.name,
                        &sig,
                        receiver,
                        &core_args,
                    )
                })?;
                if self.apply_corelib_outcome(call_stack, outcome)? {
                    return Ok(());
                }
            }

            if self.state.types.get(owner_type_id)?.generic_def == Some(TypeId::IBUFFER_WRITER_OF_T)
                && sig.has_this
                && self.execute_pipe_writer_method(call_stack, member_ref.name, &sig, offset)?
            {
                return Ok(());
            }

            if matches!(
                self.state.types.get(owner_type_id)?.generic_def,
                Some(TypeId::MEMORY_OF_T | TypeId::READONLY_MEMORY_OF_T)
            ) {
                let is_ro = self.state.types.get(owner_type_id)?.generic_def
                    == Some(TypeId::READONLY_MEMORY_OF_T);
                let elem_ty = self
                    .state
                    .types
                    .get(owner_type_id)?
                    .generic_type_args
                    .first()
                    .cloned()
                    .unwrap_or(ElementType::Object);
                let elem_kind = self.element_type_to_array_kind(&elem_ty)?;
                if sig.has_this {
                    let span_def = if is_ro {
                        TypeId::READONLY_SPAN_OF_T
                    } else {
                        TypeId::SPAN_OF_T
                    };
                    let span_type_id = self
                        .state
                        .types
                        .instantiate_generic_type_by_id_in_assemblies(
                            span_def,
                            vec![elem_ty.clone()],
                            self.metadatas,
                        )?;
                    let (receiver, core_args) =
                        pop_core_receiver_and_args(call_stack, sig.params.len())?;
                    let outcome = self.run_corelib(call_stack, |ctx| {
                        dispatch_memory_instance(
                            ctx,
                            owner_type_id,
                            is_ro,
                            span_type_id,
                            &elem_ty,
                            elem_kind,
                            member_ref.name,
                            &sig,
                            receiver,
                            &core_args,
                        )
                    })?;
                    if self.apply_corelib_outcome(call_stack, outcome)? {
                        return Ok(());
                    }
                } else {
                    let ro_mem_type_id = self
                        .state
                        .types
                        .instantiate_generic_type_by_id_in_assemblies(
                            TypeId::READONLY_MEMORY_OF_T,
                            vec![elem_ty.clone()],
                            self.metadatas,
                        )?;
                    let core_args = pop_core_args(call_stack, sig.params.len())?;
                    let outcome = self.run_corelib(call_stack, |ctx| {
                        dispatch_memory_static(
                            ctx,
                            owner_type_id,
                            is_ro,
                            ro_mem_type_id,
                            elem_kind,
                            member_ref.name,
                            &sig,
                            &core_args,
                        )
                    })?;
                    if self.apply_corelib_outcome(call_stack, outcome)? {
                        return Ok(());
                    }
                }
            }

            if self.state.types.get(owner_type_id)?.generic_def == Some(TypeId::ARRAY_SEGMENT_OF_T)
            {
                let elem_ty = self
                    .state
                    .types
                    .get(owner_type_id)?
                    .generic_type_args
                    .first()
                    .cloned()
                    .unwrap_or(ElementType::Object);
                let elem_kind = self.element_type_to_array_kind(&elem_ty)?;
                if sig.has_this {
                    let (receiver, core_args) =
                        pop_core_receiver_and_args(call_stack, sig.params.len())?;
                    let outcome = self.run_corelib(call_stack, |ctx| {
                        dispatch_array_segment_instance(
                            ctx,
                            owner_type_id,
                            &elem_ty,
                            elem_kind,
                            member_ref.name,
                            &sig,
                            receiver,
                            &core_args,
                        )
                    })?;
                    if self.apply_corelib_outcome(call_stack, outcome)? {
                        return Ok(());
                    }
                } else {
                    let core_args = pop_core_args(call_stack, sig.params.len())?;
                    let outcome = self.run_corelib(call_stack, |ctx| {
                        dispatch_array_segment_static(
                            ctx,
                            owner_type_id,
                            elem_kind,
                            member_ref.name,
                            &sig,
                            &core_args,
                        )
                    })?;
                    if self.apply_corelib_outcome(call_stack, outcome)? {
                        return Ok(());
                    }
                }
            }

            if self.state.types.get(owner_type_id)?.generic_def == Some(TypeId::ARRAY_POOL_OF_T) {
                let elem_ty = self
                    .state
                    .types
                    .get(owner_type_id)?
                    .generic_type_args
                    .first()
                    .cloned()
                    .unwrap_or(ElementType::Object);
                let elem_kind = self.element_type_to_array_kind(&elem_ty)?;
                if !sig.has_this && member_ref.name == "get_Shared" && sig.params.is_empty() {
                    let pool_ref = if let Some(&existing) =
                        self.state.shared_array_pools.get(&owner_type_id)
                        && self.state.heap.is_live(existing)
                    {
                        existing
                    } else {
                        self.maybe_collect_garbage(call_stack, &[])?;
                        let fresh = self.state.heap.alloc_array_pool(owner_type_id, elem_kind)?;
                        self.state.shared_array_pools.insert(owner_type_id, fresh);
                        fresh
                    };
                    current_frame_mut(call_stack)?.push(Value::ObjectRef(pool_ref))?;
                    return Ok(());
                }
                if sig.has_this {
                    let (receiver, core_args) =
                        pop_core_receiver_and_args(call_stack, sig.params.len())?;
                    let outcome = self.run_corelib(call_stack, |ctx| {
                        dispatch_array_pool_instance(
                            ctx,
                            member_ref.name,
                            &sig,
                            receiver,
                            &core_args,
                        )
                    })?;
                    if self.apply_corelib_outcome(call_stack, outcome)? {
                        return Ok(());
                    }
                }
            }

            if self.state.types.get(owner_type_id)?.generic_def
                == Some(TypeId::IMMUTABLE_ARRAY_OF_T)
                && sig.has_this
            {
                let elem_ty = self
                    .state
                    .types
                    .get(owner_type_id)?
                    .generic_type_args
                    .first()
                    .cloned()
                    .unwrap_or(ElementType::Object);
                let elem_kind = self.element_type_to_array_kind(&elem_ty)?;
                let ro_span_type_id = self
                    .state
                    .types
                    .instantiate_generic_type_by_id_in_assemblies(
                        TypeId::READONLY_SPAN_OF_T,
                        vec![elem_ty.clone()],
                        self.metadatas,
                    )?;
                let ro_mem_type_id = self
                    .state
                    .types
                    .instantiate_generic_type_by_id_in_assemblies(
                        TypeId::READONLY_MEMORY_OF_T,
                        vec![elem_ty.clone()],
                        self.metadatas,
                    )?;
                let builder_type_id = self
                    .state
                    .types
                    .instantiate_generic_type_by_id_in_assemblies(
                        TypeId::IMMUTABLE_ARRAY_BUILDER,
                        vec![elem_ty.clone()],
                        self.metadatas,
                    )?;
                let enum_type_id = self
                    .state
                    .types
                    .instantiate_generic_type_by_id_in_assemblies(
                        TypeId::IMMUTABLE_ARRAY_ENUMERATOR,
                        vec![elem_ty.clone()],
                        self.metadatas,
                    )?;
                let (receiver, core_args) =
                    pop_core_receiver_and_args(call_stack, sig.params.len())?;
                let outcome = self.run_corelib(call_stack, |ctx| {
                    dispatch_immutable_array_instance(
                        ctx,
                        owner_type_id,
                        ro_span_type_id,
                        ro_mem_type_id,
                        builder_type_id,
                        enum_type_id,
                        &elem_ty,
                        elem_kind,
                        member_ref.name,
                        &sig,
                        receiver,
                        &core_args,
                    )
                })?;
                if matches!(outcome, CoreLibOutcome::NotHandled)
                    && member_ref.name == "AddRange"
                    && sig.params.len() == 1
                {
                    let resolved_recv = match receiver {
                        CoreValue::ByRef(t) => {
                            self.run_corelib(call_stack, |ctx| ctx.load_byref(t))?
                        }
                        other => other,
                    };
                    let backing_opt = match resolved_recv {
                        CoreValue::ObjectRef(r) => self.state.heap.immutable_array_info(r)?.2,
                        _ => None,
                    };
                    let Some(arr_ref) = backing_opt else {
                        self.throw_builtin(
                            call_stack,
                            BuiltInExceptionKind::NullReferenceException,
                        )?;
                        return Ok(());
                    };
                    let Some(src_ref) = core_args.first().copied().and_then(CoreValue::as_gc_ref)
                    else {
                        self.throw_builtin(
                            call_stack,
                            BuiltInExceptionKind::ArgumentNullException,
                        )?;
                        return Ok(());
                    };
                    let (_, len) = self.state.heap.array_info(arr_ref)?;
                    let mut seed = Vec::with_capacity(len);
                    for i in 0..len {
                        seed.push(self.state.heap.get_array_element(arr_ref, i)?.1);
                    }
                    let task = LinqTask::with_root(LinqCont::TerminalStart {
                        state: TerminalState::ToImmutableArray {
                            imm_array_type_id: owner_type_id,
                            elem_type: elem_ty,
                            elem_kind,
                            items: seed,
                        },
                    });
                    let _ = self.drive_linq_continuation(
                        call_stack,
                        task,
                        DriveStart::GetEnumerator(src_ref),
                    )?;
                    return Ok(());
                }
                if self.apply_corelib_outcome(call_stack, outcome)? {
                    return Ok(());
                }
            }

            if self.state.types.get(owner_type_id)?.generic_def
                == Some(TypeId::IMMUTABLE_ARRAY_BUILDER)
                && sig.has_this
            {
                let elem_ty = self
                    .state
                    .types
                    .get(owner_type_id)?
                    .generic_type_args
                    .first()
                    .cloned()
                    .unwrap_or(ElementType::Object);
                let imm_arr_type_id = self
                    .state
                    .types
                    .instantiate_generic_type_by_id_in_assemblies(
                        TypeId::IMMUTABLE_ARRAY_OF_T,
                        vec![elem_ty.clone()],
                        self.metadatas,
                    )?;
                let enum_type_id = self
                    .state
                    .types
                    .instantiate_generic_type_by_id_in_assemblies(
                        TypeId::IMMUTABLE_ARRAY_ENUMERATOR,
                        vec![elem_ty.clone()],
                        self.metadatas,
                    )?;
                let (receiver, core_args) =
                    pop_core_receiver_and_args(call_stack, sig.params.len())?;
                if member_ref.name == "AddRange" && sig.params.len() == 1 {
                    let Some(builder_ref) = receiver.as_gc_ref() else {
                        self.throw_builtin(
                            call_stack,
                            BuiltInExceptionKind::NullReferenceException,
                        )?;
                        return Ok(());
                    };
                    let Some(src_ref) = core_args.first().copied().and_then(CoreValue::as_gc_ref)
                    else {
                        self.throw_builtin(
                            call_stack,
                            BuiltInExceptionKind::ArgumentNullException,
                        )?;
                        return Ok(());
                    };
                    let task = LinqTask::with_root(LinqCont::TerminalStart {
                        state: TerminalState::ImmutableBuilderAddRange {
                            builder_ref,
                            elem_type: elem_ty,
                            items: Vec::new(),
                        },
                    });
                    let _ = self.drive_linq_continuation(
                        call_stack,
                        task,
                        DriveStart::GetEnumerator(src_ref),
                    )?;
                    return Ok(());
                }
                let outcome = self.run_corelib(call_stack, |ctx| {
                    dispatch_immutable_array_builder_instance(
                        ctx,
                        imm_arr_type_id,
                        enum_type_id,
                        &elem_ty,
                        member_ref.name,
                        &sig,
                        receiver,
                        &core_args,
                    )
                })?;
                if self.apply_corelib_outcome(call_stack, outcome)? {
                    return Ok(());
                }
            }

            if self.state.types.get(owner_type_id)?.generic_def == Some(TypeId::IMMUTABLE_LIST_OF_T)
                && sig.has_this
            {
                let elem_ty = self
                    .state
                    .types
                    .get(owner_type_id)?
                    .generic_type_args
                    .first()
                    .cloned()
                    .unwrap_or(ElementType::Object);
                let elem_kind = self.element_type_to_array_kind(&elem_ty)?;
                let builder_type_id = self
                    .state
                    .types
                    .instantiate_generic_type_by_id_in_assemblies(
                        TypeId::IMMUTABLE_LIST_BUILDER,
                        vec![elem_ty.clone()],
                        self.metadatas,
                    )?;
                let enum_type_id = self
                    .state
                    .types
                    .instantiate_generic_type_by_id_in_assemblies(
                        TypeId::IMMUTABLE_LIST_ENUMERATOR,
                        vec![elem_ty.clone()],
                        self.metadatas,
                    )?;
                let (receiver, core_args) =
                    pop_core_receiver_and_args(call_stack, sig.params.len())?;
                if member_ref.name == "AddRange" && sig.params.len() == 1 {
                    let Some(list_ref) = receiver.as_gc_ref() else {
                        self.throw_builtin(
                            call_stack,
                            BuiltInExceptionKind::NullReferenceException,
                        )?;
                        return Ok(());
                    };
                    let Some(src_ref) = core_args.first().copied().and_then(CoreValue::as_gc_ref)
                    else {
                        self.throw_builtin(
                            call_stack,
                            BuiltInExceptionKind::ArgumentNullException,
                        )?;
                        return Ok(());
                    };
                    let seed = self.state.heap.immutable_list_info(list_ref)?.2.to_vec();
                    let task = LinqTask::with_root(LinqCont::TerminalStart {
                        state: TerminalState::ToImmutableList {
                            imm_list_type_id: owner_type_id,
                            elem_type: elem_ty,
                            elem_kind,
                            items: seed,
                        },
                    });
                    let _ = self.drive_linq_continuation(
                        call_stack,
                        task,
                        DriveStart::GetEnumerator(src_ref),
                    )?;
                    return Ok(());
                }
                let outcome = self.run_corelib(call_stack, |ctx| {
                    dispatch_immutable_list_instance(
                        ctx,
                        owner_type_id,
                        builder_type_id,
                        enum_type_id,
                        &elem_ty,
                        member_ref.name,
                        &sig,
                        receiver,
                        &core_args,
                    )
                })?;
                if self.apply_corelib_outcome(call_stack, outcome)? {
                    return Ok(());
                }
            }

            if self.state.types.get(owner_type_id)?.generic_def
                == Some(TypeId::IMMUTABLE_LIST_BUILDER)
                && sig.has_this
            {
                let elem_ty = self
                    .state
                    .types
                    .get(owner_type_id)?
                    .generic_type_args
                    .first()
                    .cloned()
                    .unwrap_or(ElementType::Object);
                let imm_list_type_id = self
                    .state
                    .types
                    .instantiate_generic_type_by_id_in_assemblies(
                        TypeId::IMMUTABLE_LIST_OF_T,
                        vec![elem_ty.clone()],
                        self.metadatas,
                    )?;
                let enum_type_id = self
                    .state
                    .types
                    .instantiate_generic_type_by_id_in_assemblies(
                        TypeId::IMMUTABLE_LIST_ENUMERATOR,
                        vec![elem_ty.clone()],
                        self.metadatas,
                    )?;
                let (receiver, core_args) =
                    pop_core_receiver_and_args(call_stack, sig.params.len())?;
                if member_ref.name == "AddRange" && sig.params.len() == 1 {
                    let Some(builder_ref) = receiver.as_gc_ref() else {
                        self.throw_builtin(
                            call_stack,
                            BuiltInExceptionKind::NullReferenceException,
                        )?;
                        return Ok(());
                    };
                    let Some(src_ref) = core_args.first().copied().and_then(CoreValue::as_gc_ref)
                    else {
                        self.throw_builtin(
                            call_stack,
                            BuiltInExceptionKind::ArgumentNullException,
                        )?;
                        return Ok(());
                    };
                    let task = LinqTask::with_root(LinqCont::TerminalStart {
                        state: TerminalState::ImmutableBuilderAddRange {
                            builder_ref,
                            elem_type: elem_ty,
                            items: Vec::new(),
                        },
                    });
                    let _ = self.drive_linq_continuation(
                        call_stack,
                        task,
                        DriveStart::GetEnumerator(src_ref),
                    )?;
                    return Ok(());
                }
                let outcome = self.run_corelib(call_stack, |ctx| {
                    dispatch_immutable_list_builder_instance(
                        ctx,
                        imm_list_type_id,
                        enum_type_id,
                        &elem_ty,
                        member_ref.name,
                        &sig,
                        receiver,
                        &core_args,
                    )
                })?;
                if self.apply_corelib_outcome(call_stack, outcome)? {
                    return Ok(());
                }
            }

            if self.state.types.get(owner_type_id)?.generic_def == Some(TypeId::ORDERED_DICTIONARY)
                && sig.has_this
            {
                let (key_ty, val_ty) = {
                    let gargs = &self.state.types.get(owner_type_id)?.generic_type_args;
                    (
                        gargs.first().cloned().unwrap_or(ElementType::Object),
                        gargs.get(1).cloned().unwrap_or(ElementType::Object),
                    )
                };
                let kvp_type_id = self
                    .state
                    .types
                    .instantiate_generic_type_by_id_in_assemblies(
                        TypeId::KEY_VALUE_PAIR,
                        vec![key_ty.clone(), val_ty.clone()],
                        self.metadatas,
                    )?;
                if member_ref.name == "GetEnumerator" && sig.params.is_empty() {
                    let enum_type_id = self
                        .state
                        .types
                        .instantiate_generic_type_by_id_in_assemblies(
                            TypeId::ORDERED_DICTIONARY_ENUMERATOR,
                            vec![key_ty.clone(), val_ty.clone()],
                            self.metadatas,
                        )?;
                    let (receiver, _) = pop_core_receiver_and_args(call_stack, 0)?;
                    let outcome = self.run_corelib(call_stack, |ctx| {
                        dispatch_dictionary_get_enumerator(ctx, enum_type_id, kvp_type_id, receiver)
                    })?;
                    if self.apply_corelib_outcome(call_stack, outcome)? {
                        return Ok(());
                    }
                }
                if matches!(member_ref.name, "get_Keys" | "get_Values") && sig.params.is_empty() {
                    let is_values = member_ref.name == "get_Values";
                    let coll_def = if is_values {
                        TypeId::ORDERED_DICTIONARY_VALUE_COLLECTION
                    } else {
                        TypeId::ORDERED_DICTIONARY_KEY_COLLECTION
                    };
                    let coll_type_id = self
                        .state
                        .types
                        .instantiate_generic_type_by_id_in_assemblies(
                            coll_def,
                            vec![key_ty.clone(), val_ty.clone()],
                            self.metadatas,
                        )?;
                    let (receiver, _) = pop_core_receiver_and_args(call_stack, 0)?;
                    let outcome = self.run_corelib(call_stack, |ctx| {
                        dispatch_dictionary_keys_or_values(ctx, coll_type_id, is_values, receiver)
                    })?;
                    if self.apply_corelib_outcome(call_stack, outcome)? {
                        return Ok(());
                    }
                }
                let (receiver, core_args) =
                    pop_core_receiver_and_args(call_stack, sig.params.len())?;
                let outcome = self.run_corelib(call_stack, |ctx| {
                    dispatch_ordered_dict_method(
                        ctx,
                        kvp_type_id,
                        member_ref.name,
                        &key_ty,
                        &val_ty,
                        &sig,
                        receiver,
                        &core_args,
                    )
                })?;
                if self.apply_corelib_outcome(call_stack, outcome)? {
                    return Ok(());
                }
            }

            if self.state.types.get(owner_type_id)?.generic_def == Some(TypeId::FROZEN_DICTIONARY) {
                if sig.has_this {
                    let (key_ty, val_ty) = {
                        let gargs = &self.state.types.get(owner_type_id)?.generic_type_args;
                        (
                            gargs.first().cloned().unwrap_or(ElementType::Object),
                            gargs.get(1).cloned().unwrap_or(ElementType::Object),
                        )
                    };
                    if member_ref.name == "GetEnumerator" && sig.params.is_empty() {
                        let enum_type_id = self
                            .state
                            .types
                            .instantiate_generic_type_by_id_in_assemblies(
                                TypeId::FROZEN_DICTIONARY_ENUMERATOR,
                                vec![key_ty.clone(), val_ty.clone()],
                                self.metadatas,
                            )?;
                        let kvp_type_id = self
                            .state
                            .types
                            .instantiate_generic_type_by_id_in_assemblies(
                                TypeId::KEY_VALUE_PAIR,
                                vec![key_ty.clone(), val_ty.clone()],
                                self.metadatas,
                            )?;
                        let (receiver, _) = pop_core_receiver_and_args(call_stack, 0)?;
                        let outcome = self.run_corelib(call_stack, |ctx| {
                            dispatch_dictionary_get_enumerator(
                                ctx,
                                enum_type_id,
                                kvp_type_id,
                                receiver,
                            )
                        })?;
                        if self.apply_corelib_outcome(call_stack, outcome)? {
                            return Ok(());
                        }
                    }
                    let keys_imm_arr_type_id = self
                        .state
                        .types
                        .instantiate_generic_type_by_id_in_assemblies(
                            TypeId::IMMUTABLE_ARRAY_OF_T,
                            vec![key_ty.clone()],
                            self.metadatas,
                        )?;
                    let vals_imm_arr_type_id = self
                        .state
                        .types
                        .instantiate_generic_type_by_id_in_assemblies(
                            TypeId::IMMUTABLE_ARRAY_OF_T,
                            vec![val_ty.clone()],
                            self.metadatas,
                        )?;
                    let keys_elem_kind = self.element_type_to_array_kind(&key_ty)?;
                    let vals_elem_kind = self.element_type_to_array_kind(&val_ty)?;
                    let (receiver, core_args) =
                        pop_core_receiver_and_args(call_stack, sig.params.len())?;
                    let outcome = self.run_corelib(call_stack, |ctx| {
                        dispatch_frozen_dict_method(
                            ctx,
                            keys_imm_arr_type_id,
                            keys_elem_kind,
                            vals_imm_arr_type_id,
                            vals_elem_kind,
                            member_ref.name,
                            &key_ty,
                            &val_ty,
                            &sig,
                            receiver,
                            &core_args,
                        )
                    })?;
                    if self.apply_corelib_outcome(call_stack, outcome)? {
                        return Ok(());
                    }
                } else {
                    let outcome = self.run_corelib(call_stack, |ctx| {
                        dispatch_frozen_dict_static(ctx, owner_type_id, member_ref.name, &sig)
                    })?;
                    if self.apply_corelib_outcome(call_stack, outcome)? {
                        return Ok(());
                    }
                }
            }

            if self.state.types.get(owner_type_id)?.generic_def == Some(TypeId::FROZEN_SET) {
                let elem_ty = self
                    .state
                    .types
                    .get(owner_type_id)?
                    .generic_type_args
                    .first()
                    .cloned()
                    .unwrap_or(ElementType::Object);
                let elem_kind = self.element_type_to_array_kind(&elem_ty)?;
                if sig.has_this {
                    if member_ref.name == "GetEnumerator" && sig.params.is_empty() {
                        let enum_type_id = self
                            .state
                            .types
                            .instantiate_generic_type_by_id_in_assemblies(
                                TypeId::FROZEN_SET_ENUMERATOR,
                                vec![elem_ty.clone()],
                                self.metadatas,
                            )?;
                        let (receiver, _) = pop_core_receiver_and_args(call_stack, 0)?;
                        let outcome = self.run_corelib(call_stack, |ctx| {
                            dispatch_collection_get_enumerator(
                                ctx,
                                enum_type_id,
                                &elem_ty,
                                receiver,
                            )
                        })?;
                        if self.apply_corelib_outcome(call_stack, outcome)? {
                            return Ok(());
                        }
                    }
                    let bulk_op = match (member_ref.name, sig.params.len()) {
                        ("IsSubsetOf", 1) => Some(FrozenSetBulkOp::IsSubsetOf),
                        ("IsSupersetOf", 1) => Some(FrozenSetBulkOp::IsSupersetOf),
                        ("IsProperSubsetOf", 1) => Some(FrozenSetBulkOp::IsProperSubsetOf),
                        ("IsProperSupersetOf", 1) => Some(FrozenSetBulkOp::IsProperSupersetOf),
                        ("Overlaps", 1) => Some(FrozenSetBulkOp::Overlaps),
                        ("SetEquals", 1) => Some(FrozenSetBulkOp::SetEquals),
                        _ => None,
                    };
                    if let Some(op) = bulk_op {
                        let (recv_val, other_val) = {
                            let caller = current_frame_mut(call_stack)?;
                            let other = caller.pop()?;
                            let recv = caller.pop()?;
                            (recv, other)
                        };
                        let Value::ObjectRef(set_ref) = recv_val else {
                            self.throw_builtin(
                                call_stack,
                                BuiltInExceptionKind::NullReferenceException,
                            )?;
                            return Ok(());
                        };
                        let Value::ObjectRef(other_ref) = other_val else {
                            self.throw_builtin_with_message(
                                call_stack,
                                BuiltInExceptionKind::ArgumentNullException,
                                Some("Value cannot be null. (Parameter 'other')"),
                            )?;
                            return Ok(());
                        };
                        let task = LinqTask::with_root(LinqCont::TerminalStart {
                            state: TerminalState::FrozenSetOp {
                                set_ref,
                                op,
                                elem_type: elem_ty,
                                items: Vec::new(),
                            },
                        });
                        let _ = self.drive_linq_continuation(
                            call_stack,
                            task,
                            DriveStart::GetEnumerator(other_ref),
                        )?;
                        return Ok(());
                    }
                    let items_imm_arr_type_id = self
                        .state
                        .types
                        .instantiate_generic_type_by_id_in_assemblies(
                            TypeId::IMMUTABLE_ARRAY_OF_T,
                            vec![elem_ty.clone()],
                            self.metadatas,
                        )?;
                    let (receiver, core_args) =
                        pop_core_receiver_and_args(call_stack, sig.params.len())?;
                    let outcome = self.run_corelib(call_stack, |ctx| {
                        dispatch_frozen_set_method(
                            ctx,
                            items_imm_arr_type_id,
                            &elem_ty,
                            elem_kind,
                            member_ref.name,
                            &sig,
                            receiver,
                            &core_args,
                        )
                    })?;
                    if self.apply_corelib_outcome(call_stack, outcome)? {
                        return Ok(());
                    }
                } else {
                    let outcome = self.run_corelib(call_stack, |ctx| {
                        dispatch_frozen_set_static(
                            ctx,
                            owner_type_id,
                            elem_kind,
                            member_ref.name,
                            &sig,
                        )
                    })?;
                    if self.apply_corelib_outcome(call_stack, outcome)? {
                        return Ok(());
                    }
                }
            }

            if self.state.types.get(owner_type_id)?.generic_def == Some(TypeId::SEARCH_VALUES_OF_T)
                && sig.has_this
            {
                let elem_ty = self
                    .state
                    .types
                    .get(owner_type_id)?
                    .generic_type_args
                    .first()
                    .cloned()
                    .unwrap_or(ElementType::Char);
                let (receiver, core_args) =
                    pop_core_receiver_and_args(call_stack, sig.params.len())?;
                let outcome = self.run_corelib(call_stack, |ctx| {
                    dispatch_search_values_instance(
                        ctx,
                        &elem_ty,
                        member_ref.name,
                        &sig,
                        receiver,
                        &core_args,
                    )
                })?;
                if self.apply_corelib_outcome(call_stack, outcome)? {
                    return Ok(());
                }
            }

            if self.state.types.get(owner_type_id)?.generic_def
                == Some(TypeId::IMMUTABLE_DICTIONARY_OF_KV)
                && sig.has_this
            {
                let (key_ty, val_ty) = {
                    let gargs = &self.state.types.get(owner_type_id)?.generic_type_args;
                    (
                        gargs.first().cloned().unwrap_or(ElementType::Object),
                        gargs.get(1).cloned().unwrap_or(ElementType::Object),
                    )
                };
                let builder_type_id = self
                    .state
                    .types
                    .instantiate_generic_type_by_id_in_assemblies(
                        TypeId::IMMUTABLE_DICTIONARY_BUILDER,
                        vec![key_ty.clone(), val_ty.clone()],
                        self.metadatas,
                    )?;
                let enum_type_id = self
                    .state
                    .types
                    .instantiate_generic_type_by_id_in_assemblies(
                        TypeId::IMMUTABLE_DICTIONARY_ENUMERATOR,
                        vec![key_ty.clone(), val_ty.clone()],
                        self.metadatas,
                    )?;
                let kvp_type_id = self
                    .state
                    .types
                    .instantiate_generic_type_by_id_in_assemblies(
                        TypeId::KEY_VALUE_PAIR,
                        vec![key_ty.clone(), val_ty.clone()],
                        self.metadatas,
                    )?;
                let (receiver, core_args) =
                    pop_core_receiver_and_args(call_stack, sig.params.len())?;
                let outcome = self.run_corelib(call_stack, |ctx| {
                    dispatch_immutable_dict_instance(
                        ctx,
                        owner_type_id,
                        builder_type_id,
                        enum_type_id,
                        kvp_type_id,
                        &key_ty,
                        &val_ty,
                        member_ref.name,
                        &sig,
                        receiver,
                        &core_args,
                    )
                })?;
                if self.apply_corelib_outcome(call_stack, outcome)? {
                    return Ok(());
                }
            }

            if self.state.types.get(owner_type_id)?.generic_def
                == Some(TypeId::IMMUTABLE_DICTIONARY_BUILDER)
                && sig.has_this
            {
                let (key_ty, val_ty) = {
                    let gargs = &self.state.types.get(owner_type_id)?.generic_type_args;
                    (
                        gargs.first().cloned().unwrap_or(ElementType::Object),
                        gargs.get(1).cloned().unwrap_or(ElementType::Object),
                    )
                };
                let imm_dict_type_id = self
                    .state
                    .types
                    .instantiate_generic_type_by_id_in_assemblies(
                        TypeId::IMMUTABLE_DICTIONARY_OF_KV,
                        vec![key_ty.clone(), val_ty.clone()],
                        self.metadatas,
                    )?;
                let enum_type_id = self
                    .state
                    .types
                    .instantiate_generic_type_by_id_in_assemblies(
                        TypeId::IMMUTABLE_DICTIONARY_ENUMERATOR,
                        vec![key_ty.clone(), val_ty.clone()],
                        self.metadatas,
                    )?;
                let kvp_type_id = self
                    .state
                    .types
                    .instantiate_generic_type_by_id_in_assemblies(
                        TypeId::KEY_VALUE_PAIR,
                        vec![key_ty.clone(), val_ty.clone()],
                        self.metadatas,
                    )?;
                let (receiver, core_args) =
                    pop_core_receiver_and_args(call_stack, sig.params.len())?;
                let outcome = self.run_corelib(call_stack, |ctx| {
                    dispatch_immutable_dict_builder_instance(
                        ctx,
                        imm_dict_type_id,
                        enum_type_id,
                        kvp_type_id,
                        &key_ty,
                        &val_ty,
                        member_ref.name,
                        &sig,
                        receiver,
                        &core_args,
                    )
                })?;
                if self.apply_corelib_outcome(call_stack, outcome)? {
                    return Ok(());
                }
            }

            if matches!(
                self.state.types.get(owner_type_id)?.generic_def,
                Some(
                    TypeId::IENUMERABLE_OF_T
                        | TypeId::IORDERED_ENUMERABLE_OF_T
                        | TypeId::IENUMERATOR_OF_T
                )
            ) {
                let iface_def = self
                    .state
                    .types
                    .get(owner_type_id)?
                    .generic_def
                    .unwrap_or(owner_type_id);
                if self.dispatch_external_interface_call(
                    call_stack,
                    iface_def,
                    member_ref.name,
                    &sig,
                    constrained_token,
                    offset,
                )? {
                    return Ok(());
                }
            }

            if self.state.types.get(owner_type_id)?.generic_def
                == Some(TypeId::IEQUALITY_COMPARER_OF_T)
                && sig.has_this
            {
                let (receiver, core_args) =
                    pop_core_receiver_and_args(call_stack, sig.params.len())?;
                if let Some(recv_ref) = receiver.as_gc_ref()
                    && matches!(
                        self.state.heap.get(recv_ref),
                        Ok(HeapObject::StringComparer { .. })
                    )
                {
                    let outcome = self.run_corelib(call_stack, |ctx| {
                        dispatch_string_comparer_instance(
                            ctx,
                            member_ref.name,
                            &sig,
                            receiver,
                            &core_args,
                        )
                    })?;
                    if self.apply_corelib_outcome(call_stack, outcome)? {
                        return Ok(());
                    }
                }
                // Restore stack and fall through to user interface dispatch if not a built-in StringComparer.
                let caller = current_frame_mut(call_stack)?;
                caller.push(Value::from_core_value(receiver))?;
                for a in core_args {
                    caller.push(Value::from_core_value(a))?;
                }
            }

            if self.state.types.get(owner_type_id)?.generic_def
                == Some(TypeId::TASK_COMPLETION_SOURCE_OF_T)
                && sig.has_this
            {
                let res_ty = self
                    .state
                    .types
                    .get(owner_type_id)?
                    .generic_type_args
                    .first()
                    .cloned()
                    .unwrap_or(ElementType::Object);
                if self.execute_tcs_instance_method(
                    call_stack,
                    member_ref.name,
                    Some(&res_ty),
                    &sig,
                )? {
                    return Ok(());
                }
            }

            if matches!(
                self.state.types.get(owner_type_id)?.generic_def,
                Some(TypeId::CHANNEL_OF_T | TypeId::CHANNEL_OF_TW_TR)
            ) && self.execute_channel_method(call_stack, owner_type_id, member_ref.name, &sig)?
            {
                return Ok(());
            }

            if self.state.types.get(owner_type_id)?.generic_def == Some(TypeId::CHANNEL_WRITER_OF_T)
                && sig.has_this
                && self.execute_channel_writer_method(
                    call_stack,
                    owner_type_id,
                    member_ref.name,
                    &sig,
                    offset,
                )?
            {
                return Ok(());
            }

            if self.state.types.get(owner_type_id)?.generic_def == Some(TypeId::CHANNEL_READER_OF_T)
                && sig.has_this
                && self.execute_channel_reader_method(
                    call_stack,
                    owner_type_id,
                    member_ref.name,
                    &sig,
                    offset,
                )?
            {
                return Ok(());
            }

            if matches!(
                self.state.types.get(owner_type_id)?.generic_def,
                Some(TypeId::TASK_OF_T | TypeId::VALUE_TASK_OF_T)
            ) {
                let (receiver, _core_args) =
                    pop_core_receiver_and_args(call_stack, sig.params.len())?;
                if matches!(member_ref.name, "get_Result" | "Wait")
                    && sig.params.is_empty()
                    && let Some(task_ref) =
                        self.resolve_pending_background_task(call_stack, receiver, offset)?
                {
                    self.pending_step_override =
                        Some(StepOutcome::Block(if member_ref.name == "get_Result" {
                            BlockingAction::WaitTaskForResult { task_ref }
                        } else {
                            BlockingAction::WaitTaskForWait { task_ref }
                        }));
                    return Ok(());
                }
                let outcome = self.run_corelib(call_stack, |ctx| {
                    dispatch_task_of_t_instance(ctx, member_ref.name, &sig, receiver)
                })?;
                if self.apply_corelib_outcome(call_stack, outcome)? {
                    return Ok(());
                }
            }

            if matches!(
                self.state.types.get(owner_type_id)?.generic_def,
                Some(TypeId::TASK_AWAITER_OF_T | TypeId::VALUE_TASK_AWAITER_OF_T)
            ) {
                let (receiver, _core_args) =
                    pop_core_receiver_and_args(call_stack, sig.params.len())?;
                if member_ref.name == "GetResult"
                    && sig.params.is_empty()
                    && let Some(task_ref) =
                        self.resolve_pending_background_task(call_stack, receiver, offset)?
                {
                    self.pending_step_override = Some(StepOutcome::Block(
                        BlockingAction::WaitTaskForAwaiterGetResult {
                            task_ref,
                            is_generic: true,
                        },
                    ));
                    return Ok(());
                }
                let outcome = self.run_corelib(call_stack, |ctx| {
                    dispatch_task_awaiter_instance(ctx, member_ref.name, true, &sig, receiver)
                })?;
                if self.apply_corelib_outcome(call_stack, outcome)? {
                    return Ok(());
                }
            }

            if matches!(
                self.state.types.get(owner_type_id)?.generic_def,
                Some(
                    TypeId::ASYNC_TASK_METHOD_BUILDER_OF_T
                        | TypeId::ASYNC_VALUE_TASK_METHOD_BUILDER_OF_T
                )
            ) {
                let result_ty = self
                    .state
                    .types
                    .get(owner_type_id)?
                    .generic_type_args
                    .first()
                    .cloned()
                    .ok_or_else(|| {
                        ForgeError::runtime(
                            546,
                            "AsyncTaskMethodBuilder<T> missing generic type argument",
                        )
                    })?;
                let closed_task_id = self
                    .state
                    .types
                    .instantiate_generic_type_by_id_in_assemblies(
                        TypeId::TASK_OF_T,
                        vec![result_ty.clone()],
                        self.metadatas,
                    )?;
                let default_res = default_value_for_element_type(&result_ty);
                if sig.has_this {
                    let (receiver, core_args) =
                        pop_core_receiver_and_args(call_stack, sig.params.len())?;
                    let outcome = self.run_corelib(call_stack, |ctx| {
                        dispatch_builder_of_t_instance(
                            ctx,
                            member_ref.name,
                            closed_task_id,
                            &result_ty,
                            &sig,
                            receiver,
                            &core_args,
                        )
                    })?;
                    if self.apply_corelib_outcome(call_stack, outcome)? {
                        return Ok(());
                    }
                } else {
                    let outcome = self.run_corelib(call_stack, |ctx| {
                        dispatch_builder_of_t_static(
                            ctx,
                            member_ref.name,
                            closed_task_id,
                            default_res,
                            &sig,
                        )
                    })?;
                    if self.apply_corelib_outcome(call_stack, outcome)? {
                        return Ok(());
                    }
                }
            }

            if self
                .state
                .types
                .is_subtype_of(owner_type_id, TypeId::DELEGATE)
                && member_ref.name == "Invoke"
            {
                return self.invoke_delegate(call_stack, caller_pc, sig.params.len(), offset);
            }

            let target_method_tok = self
                .state
                .types
                .find_method_on_type(owner_type_id, member_ref.name, &sig)
                .ok_or_else(|| {
                    ForgeError::runtime(
                        531,
                        format!(
                            "cannot resolve MemberRef `{}` on type {owner_type_id}",
                            member_ref.name
                        ),
                    )
                    .with_context(format!("token={token}, offset=0x{offset:04X}"))
                })?;
            let callee_type_args = self
                .state
                .types
                .get(owner_type_id)?
                .generic_type_args
                .clone();

            if !is_virtual || !sig.has_this {
                return self.invoke_method_def(
                    call_stack,
                    caller_pc,
                    target_method_tok,
                    callee_type_args,
                    Vec::new(),
                    offset,
                );
            }

            let total_args = sig.params.len() + 1;
            let mut args = Vec::with_capacity(total_args);
            {
                let caller = current_frame_mut(call_stack)?;
                for _ in 0..total_args {
                    args.push(caller.pop()?);
                }
            }
            args.reverse();
            if let Some(ctok) = constrained_token {
                args[0] = self.materialize_constrained_receiver(call_stack, args[0], ctok)?;
            }
            let Some(receiver_ref) =
                self.expect_non_null_or_throw(call_stack, args[0], "callvirt")?
            else {
                return Ok(());
            };
            let runtime_type = self.state.heap.object_type_id(receiver_ref)?;
            let runtime_type_args = self
                .state
                .types
                .get(runtime_type)?
                .generic_type_args
                .clone();
            let final_type_args = if runtime_type_args.is_empty() {
                callee_type_args
            } else {
                runtime_type_args
            };
            match self
                .state
                .types
                .resolve_virtual_call(runtime_type, target_method_tok)?
            {
                VTableTarget::MethodDef(resolved_tok) => {
                    if call_stack.len() >= self.config.max_call_depth {
                        return Err(ForgeError::runtime(
                            514,
                            format!(
                                "maximum call depth ({}) exceeded calling {resolved_tok}",
                                self.config.max_call_depth
                            ),
                        ));
                    }
                    let frame = self.prepare_frame_with_generics(
                        resolved_tok,
                        args,
                        final_type_args,
                        Vec::new(),
                    )?;
                    call_stack.push(frame);
                    return Ok(());
                }
                VTableTarget::Intrinsic(intr) => {
                    return self.execute_object_intrinsic(
                        call_stack,
                        intr,
                        receiver_ref,
                        &args[1..],
                    );
                }
            }
        }

        if member_ref.class.table() != Some(TableId::TypeRef) {
            return Err(ForgeError::runtime(
                531,
                format!(
                    "unsupported MemberRef parent table for `{}` (parent token {})",
                    member_ref.name, member_ref.class
                ),
            )
            .with_context(format!("token={token}, offset=0x{offset:04X}")));
        }

        // Cross-assembly user class/struct/interface/delegate method resolution!
        if let Ok(owner_type_id) = self.state.types.resolve_type_token_in_assemblies(
            asm_idx,
            member_ref.class,
            self.metadatas,
        ) && self.state.types.get(owner_type_id)?.token.is_some()
        {
            if self
                .state
                .types
                .is_subtype_of(owner_type_id, TypeId::DELEGATE)
                && member_ref.name == "Invoke"
            {
                return self.invoke_delegate(call_stack, caller_pc, sig.params.len(), offset);
            }
            let target_method_tok = self
                .state
                .types
                .find_method_on_type(owner_type_id, member_ref.name, &sig)
                .ok_or_else(|| {
                    ForgeError::runtime(
                        531,
                        format!(
                            "cannot resolve cross-assembly MemberRef `{}` on type {owner_type_id}",
                            member_ref.name
                        ),
                    )
                    .with_context(format!("token={token}, offset=0x{offset:04X}"))
                })?;

            if !is_virtual || !sig.has_this {
                return self.invoke_method_def(
                    call_stack,
                    caller_pc,
                    target_method_tok,
                    Vec::new(),
                    Vec::new(),
                    offset,
                );
            }

            let total_args = sig.params.len() + 1;
            let mut args = Vec::with_capacity(total_args);
            {
                let caller = current_frame_mut(call_stack)?;
                for _ in 0..total_args {
                    args.push(caller.pop()?);
                }
            }
            args.reverse();
            if let Some(ctok) = constrained_token {
                args[0] = self.materialize_constrained_receiver(call_stack, args[0], ctok)?;
            }
            let Some(receiver_ref) =
                self.expect_non_null_or_throw(call_stack, args[0], "callvirt")?
            else {
                return Ok(());
            };
            let runtime_type = self.state.heap.object_type_id(receiver_ref)?;
            let runtime_type_args = self
                .state
                .types
                .get(runtime_type)?
                .generic_type_args
                .clone();
            match self
                .state
                .types
                .resolve_virtual_call(runtime_type, target_method_tok)?
            {
                VTableTarget::MethodDef(resolved_tok) => {
                    if call_stack.len() >= self.config.max_call_depth {
                        return Err(ForgeError::runtime(
                            514,
                            format!(
                                "maximum call depth ({}) exceeded calling {resolved_tok}",
                                self.config.max_call_depth
                            ),
                        ));
                    }
                    let frame = self.prepare_frame_with_generics(
                        resolved_tok,
                        args,
                        runtime_type_args,
                        Vec::new(),
                    )?;
                    call_stack.push(frame);
                    return Ok(());
                }
                VTableTarget::Intrinsic(intr) => {
                    return self.execute_object_intrinsic(
                        call_stack,
                        intr,
                        receiver_ref,
                        &args[1..],
                    );
                }
            }
        }

        let type_ref = cur_metadata.type_ref(member_ref.class.row_index())?;
        let nested_qual = if type_ref.resolution_scope.table() == Some(TableId::TypeRef) {
            Some(forge_cts::resolve_type_ref_qualified_name(
                cur_metadata,
                member_ref.class,
            )?)
        } else {
            None
        };
        let (tr_namespace, tr_name): (&str, &str) = match nested_qual.as_ref() {
            Some((ns, name)) => (ns.as_str(), name.as_str()),
            None => (type_ref.type_namespace, type_ref.type_name),
        };
        let full_type = if tr_namespace.is_empty() {
            tr_name.to_owned()
        } else {
            format!("{tr_namespace}.{tr_name}")
        };

        // Instance MemberRef intrinsics (`System.Object`, `System.String`, `System.Exception`,
        // `System.Threading.Thread`, `System.Action`, `System.Threading.ThreadStart`,
        // `System.IDisposable`, `System.Collections.IEnumerable`, `System.Collections.IEnumerator`).
        if sig.has_this && sig.generic_param_count == 0 {
            if let Some(ext_iface_id) = match (type_ref.type_namespace, type_ref.type_name) {
                ("System", "IDisposable") => Some(TypeId::IDISPOSABLE),
                ("System.Collections", "IEnumerable") => Some(TypeId::IENUMERABLE),
                ("System.Collections", "IEnumerator") => Some(TypeId::IENUMERATOR),
                _ => None,
            } && self.dispatch_external_interface_call(
                call_stack,
                ext_iface_id,
                member_ref.name,
                &sig,
                constrained_token,
                offset,
            )? {
                return Ok(());
            }

            if matches!(
                (type_ref.type_namespace, type_ref.type_name),
                ("System", "Action") | ("System.Threading", "ThreadStart")
            ) && member_ref.name == "Invoke"
            {
                return self.invoke_delegate(call_stack, caller_pc, sig.params.len(), offset);
            }

            if type_ref.type_namespace == "System.Threading"
                && type_ref.type_name == "Thread"
                && self.try_dispatch_thread_instance(call_stack, member_ref.name, &sig, offset)?
            {
                return Ok(());
            }

            // `System.Runtime.CompilerServices.IAsyncStateMachine` interface calls.
            if type_ref.type_namespace == "System.Runtime.CompilerServices"
                && type_ref.type_name == "IAsyncStateMachine"
            {
                match member_ref.name {
                    "MoveNext" if sig.params.is_empty() => {
                        let mut receiver = current_frame_mut(call_stack)?.pop()?;
                        if let Some(ctok) = constrained_token {
                            receiver =
                                self.materialize_constrained_receiver(call_stack, receiver, ctok)?;
                        }
                        let sm_ref =
                            self.resolve_state_machine_ref(call_stack, receiver, offset)?;
                        let sm_type_id = self.state.heap.object_type_id(sm_ref)?;
                        let move_next_tok = self.find_state_machine_move_next(sm_type_id)?;
                        let sm_type_args =
                            self.state.types.get(sm_type_id)?.generic_type_args.clone();
                        if call_stack.len() >= self.config.max_call_depth {
                            return Err(ForgeError::runtime(
                                514,
                                format!(
                                    "maximum call depth ({}) exceeded invoking IAsyncStateMachine.MoveNext",
                                    self.config.max_call_depth
                                ),
                            ));
                        }
                        let frame = self.prepare_frame_with_generics(
                            move_next_tok,
                            vec![Value::ObjectRef(sm_ref)],
                            sm_type_args,
                            Vec::new(),
                        )?;
                        call_stack.push(frame);
                        return Ok(());
                    }
                    "SetStateMachine" if sig.params.len() == 1 => {
                        let caller = current_frame_mut(call_stack)?;
                        let _arg = caller.pop()?;
                        let _receiver = caller.pop()?;
                        return Ok(());
                    }
                    _ => {}
                }
            }

            // Built-in exception constructors (`base()` / `base(string)` inside derived exception `.ctor`).
            if member_ref.name == ".ctor"
                && BuiltInExceptionKind::from_namespace_and_name(
                    type_ref.type_namespace,
                    type_ref.type_name,
                )
                .is_some()
            {
                match sig.params.as_slice() {
                    [] => {
                        let _this = current_frame_mut(call_stack)?.pop()?;
                        return Ok(());
                    }
                    [ElementType::String] => {
                        let (this_val, msg_val) = {
                            let caller = current_frame_mut(call_stack)?;
                            let msg = caller.pop()?;
                            let this = caller.pop()?;
                            (this, msg)
                        };
                        let Some(this_ref) = self.expect_non_null_or_throw(
                            call_stack,
                            this_val,
                            "System.Exception::.ctor(string)",
                        )?
                        else {
                            return Ok(());
                        };
                        let msg_ref = match msg_val {
                            Value::Null => None,
                            Value::ObjectRef(r) => Some(r),
                            other => {
                                return Err(ForgeError::runtime(
                                    509,
                                    format!(
                                        "System.Exception::.ctor(string) expected string or null, found {other}"
                                    ),
                                ));
                            }
                        };
                        set_exception_message(&mut self.state.heap, this_ref, msg_ref)?;
                        return Ok(());
                    }
                    _ => {}
                }
            }

            // `System.Exception::get_Message()`
            if member_ref.name == "get_Message"
                && sig.params.is_empty()
                && sig.return_type == ElementType::String
                && BuiltInExceptionKind::from_namespace_and_name(
                    type_ref.type_namespace,
                    type_ref.type_name,
                )
                .is_some()
            {
                let this_val = current_frame_mut(call_stack)?.pop()?;
                let Some(this_ref) = self.expect_non_null_or_throw(
                    call_stack,
                    this_val,
                    "System.Exception::get_Message",
                )?
                else {
                    return Ok(());
                };
                if let Ok(ManagedValue::Object(existing_msg)) = self
                    .state
                    .heap
                    .get_field(this_ref, forge_cts::EXCEPTION_MESSAGE_FIELD_SLOT)
                {
                    current_frame_mut(call_stack)?.push(Value::ObjectRef(existing_msg))?;
                    return Ok(());
                }
                let text = exception_message(&self.state.heap, &self.state.types, this_ref)?;
                self.maybe_collect_garbage(call_stack, &[this_ref])?;
                let msg_ref = self.state.heap.alloc_string(text)?;
                current_frame_mut(call_stack)?.push(Value::ObjectRef(msg_ref))?;
                return Ok(());
            }

            // `System.Exception::get_InnerException()`
            if member_ref.name == "get_InnerException"
                && sig.params.is_empty()
                && BuiltInExceptionKind::from_namespace_and_name(
                    type_ref.type_namespace,
                    type_ref.type_name,
                )
                .is_some()
            {
                let this_val = current_frame_mut(call_stack)?.pop()?;
                let Some(this_ref) = self.expect_non_null_or_throw(
                    call_stack,
                    this_val,
                    "System.Exception::get_InnerException",
                )?
                else {
                    return Ok(());
                };
                let inner = match self.state.heap.get_field(this_ref, 1) {
                    Ok(ManagedValue::Object(r)) => Value::ObjectRef(r),
                    _ => Value::Null,
                };
                current_frame_mut(call_stack)?.push(inner)?;
                return Ok(());
            }

            // `System.AggregateException::get_InnerExceptions()` and `Flatten()`
            if type_ref.type_namespace == "System"
                && type_ref.type_name == "AggregateException"
                && sig.params.is_empty()
                && matches!(member_ref.name, "get_InnerExceptions" | "Flatten")
            {
                let this_val = current_frame_mut(call_stack)?.pop()?;
                let Some(this_ref) = self.expect_non_null_or_throw(
                    call_stack,
                    this_val,
                    "System.AggregateException",
                )?
                else {
                    return Ok(());
                };
                if member_ref.name == "Flatten" {
                    current_frame_mut(call_stack)?.push(Value::ObjectRef(this_ref))?;
                    return Ok(());
                }
                let list_val =
                    if let Ok(ManagedValue::Object(r)) = self.state.heap.get_field(this_ref, 2) {
                        Value::ObjectRef(r)
                    } else {
                        let empty_list_ty = self
                            .state
                            .types
                            .instantiate_generic_type_by_id_in_assemblies(
                                TypeId::LIST,
                                vec![ElementType::Object],
                                self.metadatas,
                            )?;
                        self.maybe_collect_garbage(call_stack, &[this_ref])?;
                        let r = self.state.heap.alloc_list(
                            empty_list_ty,
                            ArrayElementKind::Object(TypeId::EXCEPTION),
                            0,
                        )?;
                        Value::ObjectRef(r)
                    };
                current_frame_mut(call_stack)?.push(list_val)?;
                return Ok(());
            }

            match (
                type_ref.type_namespace,
                type_ref.type_name,
                member_ref.name,
                sig.params.as_slice(),
                &sig.return_type,
            ) {
                ("System", "Object" | "Attribute", ".ctor", [], ElementType::Void) => {
                    let _this = current_frame_mut(call_stack)?.pop()?;
                    return Ok(());
                }
                ("System", "Object", "GetType", [], _) => {
                    let mut this_val = current_frame_mut(call_stack)?.pop()?;
                    if let Some(ctok) = constrained_token {
                        this_val =
                            self.materialize_constrained_receiver(call_stack, this_val, ctok)?;
                    }
                    let Some(this_ref) = self.expect_non_null_or_throw(
                        call_stack,
                        this_val,
                        "System.Object::GetType",
                    )?
                    else {
                        return Ok(());
                    };
                    let runtime_type = self.state.heap.object_type_id(this_ref)?;
                    self.state
                        .reflection
                        .ensure_type(&self.state.types, runtime_type);
                    let rt_ref = self.intern_runtime_type_ref(call_stack, runtime_type)?;
                    current_frame_mut(call_stack)?.push(Value::ObjectRef(rt_ref))?;
                    return Ok(());
                }
                ("System", "Object", "ToString", [], ElementType::String) => {
                    let mut this_val = current_frame_mut(call_stack)?.pop()?;
                    if let Some(ctok) = constrained_token {
                        this_val =
                            self.materialize_constrained_receiver(call_stack, this_val, ctok)?;
                    }
                    let Some(this_ref) = self.expect_non_null_or_throw(
                        call_stack,
                        this_val,
                        "System.Object::ToString",
                    )?
                    else {
                        return Ok(());
                    };
                    if let HeapObject::Nullable {
                        type_id,
                        has_value,
                        value,
                    } = self.state.heap.get(this_ref)?.clone()
                    {
                        if !has_value {
                            self.maybe_collect_garbage(call_stack, &[this_ref])?;
                            let empty = self.state.heap.alloc_string(String::new())?;
                            current_frame_mut(call_stack)?.push(Value::ObjectRef(empty))?;
                            return Ok(());
                        }
                        if let ManagedValue::Object(inner_ref) = value {
                            let inner_ty = self.state.heap.object_type_id(inner_ref)?;
                            if let VTableTarget::MethodDef(override_tok) = self
                                .state
                                .types
                                .resolve_object_virtual(inner_ty, ObjectIntrinsic::ToString)?
                            {
                                let rt_type_args =
                                    self.state.types.get(inner_ty)?.generic_type_args.clone();
                                let frame = self.prepare_frame_with_generics(
                                    override_tok,
                                    vec![Value::ObjectRef(inner_ref)],
                                    rt_type_args,
                                    Vec::new(),
                                )?;
                                call_stack.push(frame);
                                return Ok(());
                            }
                        }
                        let elem_ty = self
                            .state
                            .types
                            .get(type_id)?
                            .generic_type_args
                            .first()
                            .cloned()
                            .unwrap_or(ElementType::Object);
                        let outcome = self.run_corelib(call_stack, |ctx| {
                            dispatch_nullable_instance(
                                ctx,
                                type_id,
                                &elem_ty,
                                "ToString",
                                &sig,
                                CoreValue::ObjectRef(this_ref),
                                &[],
                            )
                        })?;
                        let _ = self.apply_corelib_outcome(call_stack, outcome)?;
                        return Ok(());
                    }
                    if is_virtual {
                        let runtime_type = self.state.heap.object_type_id(this_ref)?;
                        match self
                            .state
                            .types
                            .resolve_object_virtual(runtime_type, ObjectIntrinsic::ToString)?
                        {
                            VTableTarget::MethodDef(override_tok) => {
                                if call_stack.len() >= self.config.max_call_depth {
                                    return Err(ForgeError::runtime(
                                        514,
                                        format!(
                                            "maximum call depth ({}) exceeded calling ToString",
                                            self.config.max_call_depth
                                        ),
                                    ));
                                }
                                let rt_type_args = self
                                    .state
                                    .types
                                    .get(runtime_type)?
                                    .generic_type_args
                                    .clone();
                                let frame = self.prepare_frame_with_generics(
                                    override_tok,
                                    vec![Value::ObjectRef(this_ref)],
                                    rt_type_args,
                                    Vec::new(),
                                )?;
                                call_stack.push(frame);
                                return Ok(());
                            }
                            VTableTarget::Intrinsic(intr) => {
                                return self.execute_object_intrinsic(
                                    call_stack,
                                    intr,
                                    this_ref,
                                    &[],
                                );
                            }
                        }
                    }
                    return self.execute_object_intrinsic(
                        call_stack,
                        ObjectIntrinsic::ToString,
                        this_ref,
                        &[],
                    );
                }
                ("System", "Object", "Equals", [ElementType::Object], ElementType::Boolean) => {
                    let (mut this_val, other_val) = {
                        let caller = current_frame_mut(call_stack)?;
                        let other = caller.pop()?;
                        let this = caller.pop()?;
                        (this, other)
                    };
                    if let Some(ctok) = constrained_token {
                        this_val =
                            self.materialize_constrained_receiver(call_stack, this_val, ctok)?;
                    }
                    let Some(this_ref) = self.expect_non_null_or_throw(
                        call_stack,
                        this_val,
                        "System.Object::Equals",
                    )?
                    else {
                        return Ok(());
                    };
                    if let HeapObject::Nullable { type_id, .. } = self.state.heap.get(this_ref)? {
                        let type_id = *type_id;
                        let elem_ty = self
                            .state
                            .types
                            .get(type_id)?
                            .generic_type_args
                            .first()
                            .cloned()
                            .unwrap_or(ElementType::Object);
                        let other_core = other_val.to_core_value()?;
                        let outcome = self.run_corelib(call_stack, |ctx| {
                            dispatch_nullable_instance(
                                ctx,
                                type_id,
                                &elem_ty,
                                "Equals",
                                &sig,
                                CoreValue::ObjectRef(this_ref),
                                &[other_core],
                            )
                        })?;
                        let _ = self.apply_corelib_outcome(call_stack, outcome)?;
                        return Ok(());
                    }
                    if is_virtual {
                        let runtime_type = self.state.heap.object_type_id(this_ref)?;
                        if let VTableTarget::MethodDef(override_tok) = self
                            .state
                            .types
                            .resolve_object_virtual(runtime_type, ObjectIntrinsic::Equals)?
                        {
                            if call_stack.len() >= self.config.max_call_depth {
                                return Err(ForgeError::runtime(
                                    514,
                                    format!(
                                        "maximum call depth ({}) exceeded calling Equals",
                                        self.config.max_call_depth
                                    ),
                                ));
                            }
                            let frame =
                                self.prepare_frame(override_tok, vec![this_val, other_val])?;
                            call_stack.push(frame);
                            return Ok(());
                        }
                    }
                    return self.execute_object_intrinsic(
                        call_stack,
                        ObjectIntrinsic::Equals,
                        this_ref,
                        &[other_val],
                    );
                }
                ("System", "Object", "GetHashCode", [], ElementType::I4) => {
                    let mut this_val = current_frame_mut(call_stack)?.pop()?;
                    if let Some(ctok) = constrained_token {
                        this_val =
                            self.materialize_constrained_receiver(call_stack, this_val, ctok)?;
                    }
                    let Some(this_ref) = self.expect_non_null_or_throw(
                        call_stack,
                        this_val,
                        "System.Object::GetHashCode",
                    )?
                    else {
                        return Ok(());
                    };
                    if is_virtual {
                        let runtime_type = self.state.heap.object_type_id(this_ref)?;
                        if let VTableTarget::MethodDef(override_tok) = self
                            .state
                            .types
                            .resolve_object_virtual(runtime_type, ObjectIntrinsic::GetHashCode)?
                        {
                            if call_stack.len() >= self.config.max_call_depth {
                                return Err(ForgeError::runtime(
                                    514,
                                    format!(
                                        "maximum call depth ({}) exceeded calling GetHashCode",
                                        self.config.max_call_depth
                                    ),
                                ));
                            }
                            let frame = self.prepare_frame(override_tok, vec![this_val])?;
                            call_stack.push(frame);
                            return Ok(());
                        }
                    }
                    return self.execute_object_intrinsic(
                        call_stack,
                        ObjectIntrinsic::GetHashCode,
                        this_ref,
                        &[],
                    );
                }
                _ => {}
            }

            // `System.Net.Http.HttpClient` and `HttpContent` async methods need closed `Task<T>` TypeIds.
            if type_ref.type_namespace == "System.Net.Http" && type_ref.type_name == "HttpClient" {
                let task_type_id = match member_ref.name {
                    "GetStringAsync" => self
                        .state
                        .types
                        .instantiate_generic_type_by_id_in_assemblies(
                            TypeId::TASK_OF_T,
                            vec![ElementType::String],
                            self.metadatas,
                        )?,
                    "GetAsync" | "PostAsync" => self
                        .state
                        .types
                        .instantiate_generic_type_by_id_in_assemblies(
                            TypeId::TASK_OF_T,
                            vec![ElementType::Object],
                            self.metadatas,
                        )?,
                    _ => TypeId::TASK,
                };
                if let Some((receiver, core_args)) =
                    try_pop_core_receiver_and_args(call_stack, sig.params.len())?
                {
                    let outcome = self.run_corelib(call_stack, |ctx| {
                        dispatch_http_client_instance(
                            ctx,
                            member_ref.name,
                            task_type_id,
                            &sig,
                            receiver,
                            &core_args,
                        )
                    })?;
                    if self.apply_corelib_outcome(call_stack, outcome)? {
                        return Ok(());
                    }
                }
            }

            if matches!(
                (type_ref.type_namespace, type_ref.type_name),
                ("System.Net.Http", "HttpContent" | "StringContent")
                    | ("System.Net.Http.Json", "JsonContent")
            ) {
                let task_string_id = self
                    .state
                    .types
                    .instantiate_generic_type_by_id_in_assemblies(
                        TypeId::TASK_OF_T,
                        vec![ElementType::String],
                        self.metadatas,
                    )?;
                if let Some((receiver, _core_args)) =
                    try_pop_core_receiver_and_args(call_stack, sig.params.len())?
                {
                    let outcome = self.run_corelib(call_stack, |ctx| {
                        dispatch_http_content_instance(
                            ctx,
                            member_ref.name,
                            task_string_id,
                            &sig,
                            receiver,
                        )
                    })?;
                    if self.apply_corelib_outcome(call_stack, outcome)? {
                        return Ok(());
                    }
                }
            }

            // Reflection instance intrinsics (`System.Type`, `System.Reflection.*`).
            if matches!(
                (type_ref.type_namespace, type_ref.type_name),
                ("System", "Type")
                    | (
                        "System.Reflection",
                        "MemberInfo"
                            | "MethodBase"
                            | "MethodInfo"
                            | "ConstructorInfo"
                            | "FieldInfo"
                            | "PropertyInfo"
                            | "ICustomAttributeProvider"
                            | "Assembly"
                            | "AssemblyName"
                    )
            ) && let Some((receiver, core_args)) =
                try_pop_core_receiver_and_args(call_stack, sig.params.len())?
            {
                if matches!(member_ref.name, "GetValue" | "SetValue")
                    && let Some(recv_ref) = receiver.as_gc_ref()
                    && let Ok(HeapObject::FieldInfo {
                        declaring_type,
                        name,
                        ..
                    }) = self.state.heap.get(recv_ref)
                {
                    let decl_ty = *declaring_type;
                    let is_static = self
                        .state
                        .reflection
                        .find_field(decl_ty, name, &self.state.types)
                        .is_some_and(|f| f.is_static);
                    if is_static {
                        self.state
                            .statics
                            .ensure_type(self.state.types.get(decl_ty)?);
                        let caller_pc = current_frame_mut(call_stack)?.pc().saturating_sub(1);
                        if self
                            .state
                            .statics
                            .needs_cctor(&self.state.types, decl_ty)
                            .is_some()
                            || self.state.statics.cctor_state(decl_ty) == CctorState::Running
                        {
                            let caller = current_frame_mut(call_stack)?;
                            caller.push(Value::from_core_value(receiver))?;
                            for a in &core_args {
                                caller.push(Value::from_core_value(*a))?;
                            }
                            if self.trigger_cctor_if_needed(call_stack, caller_pc, decl_ty, None)? {
                                return Ok(());
                            }
                            // Re-pop if cctor was already running on this thread
                            let _ = try_pop_core_receiver_and_args(call_stack, sig.params.len())?;
                        }
                    }
                }
                let outcome = self.run_corelib_with_reflection(call_stack, |ctx, reflection| {
                    dispatch_reflection_instance(
                        ctx,
                        reflection,
                        type_ref.type_namespace,
                        type_ref.type_name,
                        member_ref.name,
                        &sig,
                        receiver,
                        &core_args,
                    )
                })?;
                if self.apply_corelib_outcome(call_stack, outcome)? {
                    return Ok(());
                }
            }

            if self.try_dispatch_tcp_instance(
                call_stack,
                type_ref.type_namespace,
                type_ref.type_name,
                member_ref.name,
                &sig,
                offset,
            )? {
                return Ok(());
            }

            if self.try_dispatch_p31c_sync_instance(
                call_stack,
                tr_namespace,
                tr_name,
                member_ref.name,
                &sig,
                offset,
            )? {
                return Ok(());
            }

            if self.try_dispatch_async_instance(
                call_stack,
                type_ref.type_namespace,
                type_ref.type_name,
                member_ref.name,
                &sig,
                offset,
            )? {
                return Ok(());
            }

            if type_ref.type_namespace == "System.Threading"
                && type_ref.type_name == "PeriodicTimer"
                && self.try_dispatch_periodic_timer_instance(call_stack, member_ref.name, &sig)?
            {
                return Ok(());
            }

            if type_ref.type_namespace == "System.Diagnostics"
                && matches!(
                    type_ref.type_name,
                    "ActivitySource" | "Activity" | "ActivityListener"
                )
                && self.try_dispatch_diagnostics_instance(
                    call_stack,
                    type_ref.type_name,
                    member_ref.name,
                    &sig,
                )?
            {
                return Ok(());
            }

            if type_ref.type_namespace == "System.Diagnostics.Metrics"
                && matches!(type_ref.type_name, "Meter" | "MeterListener")
                && self.try_dispatch_metrics_instance(
                    call_stack,
                    type_ref.type_name,
                    member_ref.name,
                    &sig,
                )?
            {
                return Ok(());
            }

            if type_ref.type_namespace == "System"
                && type_ref.type_name == "TimeProvider"
                && self.try_dispatch_time_provider_instance(
                    call_stack,
                    member_ref.name,
                    &sig,
                    is_virtual,
                )?
            {
                return Ok(());
            }

            if type_ref.type_namespace == "System.Net.WebSockets"
                && matches!(type_ref.type_name, "ClientWebSocket" | "WebSocket")
                && self.try_dispatch_client_websocket_instance(call_stack, member_ref.name, &sig)?
            {
                return Ok(());
            }

            if type_ref.type_namespace == "System.IO.Pipelines"
                && type_ref.type_name == "PipeWriter"
                && self.execute_pipe_writer_method(call_stack, member_ref.name, &sig, offset)?
            {
                return Ok(());
            }

            if type_ref.type_namespace == "System.IO.Pipelines"
                && type_ref.type_name == "PipeReader"
                && self.execute_pipe_reader_method(call_stack, member_ref.name, &sig, offset)?
            {
                return Ok(());
            }

            if type_ref.type_namespace == "System.Text.Json.Nodes"
                && matches!(type_ref.type_name, "JsonObject" | "JsonArray")
                && member_ref.name == "GetEnumerator"
                && sig.params.is_empty()
            {
                let recv = current_frame_mut(call_stack)?.pop()?;
                let Some(recv_ref) =
                    self.expect_non_null_or_throw(call_stack, recv, type_ref.type_name)?
                else {
                    return Ok(());
                };
                let _ = self.drive_linq_continuation(
                    call_stack,
                    LinqTask::with_root(LinqCont::ReturnEnumerator),
                    DriveStart::GetEnumerator(recv_ref),
                )?;
                return Ok(());
            }

            // Delegate remaining CoreLib instance intrinsics (`System.String`,
            // `System.Text.StringBuilder`, `Task`, `TaskAwaiter`, primitive `.ToString()`)
            // to `forge-corelib`, intercepting blocking `Task.Wait` / `TaskAwaiter.GetResult`
            // on pending background tasks BEFORE acquiring/holding Level 1 across a wait!
            if let Some((mut receiver, core_args)) =
                try_pop_core_receiver_and_args(call_stack, sig.params.len())?
            {
                if let Some(ctok) = constrained_token {
                    let mat = self.materialize_constrained_receiver(
                        call_stack,
                        Value::from_core_value(receiver),
                        ctok,
                    )?;
                    receiver = mat.to_core_value()?;
                }
                if type_ref.type_namespace == "System.Threading.Tasks"
                    && type_ref.type_name == "Task"
                    && member_ref.name == "Wait"
                    && sig.params.is_empty()
                    && let Some(task_ref) =
                        self.resolve_pending_background_task(call_stack, receiver, offset)?
                {
                    self.pending_step_override =
                        Some(StepOutcome::Block(BlockingAction::WaitTaskForWait {
                            task_ref,
                        }));
                    return Ok(());
                }
                if type_ref.type_namespace == "System.Runtime.CompilerServices"
                    && matches!(type_ref.type_name, "TaskAwaiter" | "ValueTaskAwaiter")
                    && member_ref.name == "GetResult"
                    && sig.params.is_empty()
                    && let Some(task_ref) =
                        self.resolve_pending_background_task(call_stack, receiver, offset)?
                {
                    self.pending_step_override = Some(StepOutcome::Block(
                        BlockingAction::WaitTaskForAwaiterGetResult {
                            task_ref,
                            is_generic: false,
                        },
                    ));
                    return Ok(());
                }
                if tr_namespace == "System" && tr_name == "Range" {
                    let vt_int_int_type_id = self
                        .state
                        .types
                        .instantiate_generic_type_by_id_in_assemblies(
                            TypeId::VALUE_TUPLE_2,
                            vec![ElementType::I4, ElementType::I4],
                            self.metadatas,
                        )?;
                    let outcome = self.run_corelib(call_stack, |ctx| {
                        dispatch_range_instance(
                            ctx,
                            vt_int_int_type_id,
                            member_ref.name,
                            &sig,
                            receiver,
                            &core_args,
                        )
                    })?;
                    if self.apply_corelib_outcome(call_stack, outcome)? {
                        return Ok(());
                    }
                }
                let outcome = self.run_corelib(call_stack, |ctx| {
                    dispatch_instance_method(
                        ctx,
                        tr_namespace,
                        tr_name,
                        member_ref.name,
                        &sig,
                        receiver,
                        &core_args,
                    )
                })?;
                if self.apply_corelib_outcome(call_stack, outcome)? {
                    return Ok(());
                }
            }
        }

        // Static MemberRef intrinsics (`System.Console`, `System.String`, `System.Threading.Monitor`,
        // `System.Threading.Interlocked`, `System.Threading.Thread`, `System.Threading.Tasks.Task`,
        // `System.Math`, `System.Environment`, `System.Object`, `System.Type`, `JsonSerializer`,
        // `RuntimeHelpers.InitializeArray`) via `forge-corelib` / multi-threaded runtime hooks.
        if !sig.has_this && sig.generic_param_count == 0 {
            if type_ref.type_namespace == "System"
                && type_ref.type_name == "GC"
                && member_ref.name == "Collect"
            {
                match sig.params.as_slice() {
                    [] => {
                        self.pending_step_override = Some(StepOutcome::CollectGarbage);
                        return Ok(());
                    }
                    [ElementType::I4] => {
                        let _ = current_frame_mut(call_stack)?.pop()?;
                        self.pending_step_override = Some(StepOutcome::CollectGarbage);
                        return Ok(());
                    }
                    _ => {}
                }
            }

            if type_ref.type_namespace == "System.Threading"
                && type_ref.type_name == "Monitor"
                && self.try_intercept_blocking_monitor(call_stack, member_ref.name, &sig, offset)?
            {
                return Ok(());
            }

            if type_ref.type_namespace == "System.Threading"
                && type_ref.type_name == "Thread"
                && self.try_dispatch_thread_static(call_stack, member_ref.name, &sig, offset)?
            {
                return Ok(());
            }

            if type_ref.type_namespace == "System.Threading"
                && type_ref.type_name == "CancellationTokenSource"
                && self.try_dispatch_cts_static(call_stack, member_ref.name, &sig, offset)?
            {
                return Ok(());
            }

            if type_ref.type_namespace == "System.Diagnostics"
                && matches!(type_ref.type_name, "ActivitySource" | "Activity")
                && self.try_dispatch_diagnostics_static(
                    call_stack,
                    type_ref.type_name,
                    member_ref.name,
                    &sig,
                )?
            {
                return Ok(());
            }

            if type_ref.type_namespace == "System"
                && type_ref.type_name == "TimeProvider"
                && self.try_dispatch_time_provider_static(call_stack, member_ref.name, &sig)?
            {
                return Ok(());
            }

            if type_ref.type_namespace == "System.Threading.Tasks"
                && type_ref.type_name == "Parallel"
            {
                match member_ref.name {
                    "For" => {
                        self.execute_parallel_for(call_stack, &sig, offset)?;
                        return Ok(());
                    }
                    "Invoke" => {
                        self.execute_parallel_invoke(call_stack, &sig, offset)?;
                        return Ok(());
                    }
                    _ => {}
                }
            }

            if type_ref.type_namespace == "System.Threading.Tasks" && type_ref.type_name == "Task" {
                match (member_ref.name, sig.params.as_slice()) {
                    ("Run", [_] | [_, _]) => {
                        self.execute_task_run(call_stack, None, sig.params.len(), offset)?;
                        return Ok(());
                    }
                    ("WhenAll", [_]) => {
                        self.execute_task_when_all(call_stack, None, offset)?;
                        return Ok(());
                    }
                    ("WhenAny", [_] | [_, _]) => {
                        self.execute_task_when_any(call_stack, sig.params.len(), None, offset)?;
                        return Ok(());
                    }
                    ("Delay", [_] | [_, _]) => {
                        self.execute_task_delay(call_stack, sig.params.len(), offset)?;
                        return Ok(());
                    }
                    _ => {}
                }
            }

            if type_ref.type_namespace == "System.Runtime.CompilerServices"
                && type_ref.type_name == "RuntimeHelpers"
                && member_ref.name == "InitializeArray"
                && sig.params.len() == 2
            {
                let (arr_val, handle_val) = {
                    let caller = current_frame_mut(call_stack)?;
                    let handle_val = caller.pop()?;
                    let arr_val = caller.pop()?;
                    (arr_val, handle_val)
                };
                let Some(arr_ref) = self.expect_non_null_or_throw(
                    call_stack,
                    arr_val,
                    "RuntimeHelpers.InitializeArray",
                )?
                else {
                    return Ok(());
                };
                let field_tok_raw = match handle_val {
                    Value::I64(v) => u32::try_from(v).map_err(|_| {
                        ForgeError::runtime(546, format!("invalid RuntimeFieldHandle {v}"))
                    })?,
                    Value::I32(v) => v.cast_unsigned(),
                    other => {
                        return Err(ForgeError::runtime(
                            509,
                            format!(
                                "RuntimeHelpers.InitializeArray expected RuntimeFieldHandle, found {other}"
                            ),
                        ));
                    }
                };
                let field_tok = MetadataToken::from_raw(field_tok_raw);
                let (field_asm_idx, local_field_tok) =
                    unscope_token(field_tok, self.metadatas.len());
                let field_md = self.metadatas[field_asm_idx];
                let field_pe = &self.pes[field_asm_idx];
                let rva = field_md.find_field_rva(local_field_tok)?.ok_or_else(|| {
                    ForgeError::runtime(
                        547,
                        format!("FieldRVA entry missing for RuntimeFieldHandle {field_tok}"),
                    )
                })?;
                let raw_data = field_pe.slice_from_rva(rva)?;
                let (elem_kind, len) = self.state.heap.array_info(arr_ref)?;
                let field_blob_size: Option<usize> =
                    if local_field_tok.table() == Some(TableId::Field) {
                        field_md
                            .field(local_field_tok.row_index())
                            .ok()
                            .and_then(|f| forge_metadata::FieldSig::parse(f.signature).ok())
                            .and_then(|fs| match fs.field_type {
                                ElementType::I1 | ElementType::U1 | ElementType::Boolean => Some(1),
                                ElementType::I2 | ElementType::U2 | ElementType::Char => Some(2),
                                ElementType::I4 | ElementType::U4 | ElementType::R4 => Some(4),
                                ElementType::I8 | ElementType::U8 | ElementType::R8 => Some(8),
                                ElementType::ValueType(tok) | ElementType::Class(tok)
                                    if tok.table() == Some(TableId::TypeDef) =>
                                {
                                    field_md.type_def(tok.row_index()).ok().and_then(|td| {
                                        td.type_name
                                            .strip_prefix("__StaticArrayInitTypeSize=")
                                            .and_then(|n| n.parse::<usize>().ok())
                                    })
                                }
                                _ => None,
                            })
                    } else {
                        None
                    };
                match elem_kind {
                    ArrayElementKind::Bool => {
                        for idx in 0..len {
                            let byte = *raw_data.get(idx).ok_or_else(|| {
                                ForgeError::runtime(541, "truncated FieldRVA bool array data")
                            })?;
                            self.state.heap.set_array_element(
                                arr_ref,
                                idx,
                                ManagedValue::Bool(byte != 0),
                            )?;
                        }
                    }
                    ArrayElementKind::U8 => {
                        for idx in 0..len {
                            let byte = *raw_data.get(idx).ok_or_else(|| {
                                ForgeError::runtime(541, "truncated FieldRVA byte array data")
                            })?;
                            self.state.heap.set_array_element(
                                arr_ref,
                                idx,
                                ManagedValue::I32(i32::from(byte)),
                            )?;
                        }
                    }
                    ArrayElementKind::U16 => {
                        for idx in 0..len {
                            let start = idx * 2;
                            let bytes = raw_data.get(start..start + 2).ok_or_else(|| {
                                ForgeError::runtime(541, "truncated FieldRVA 16-bit array data")
                            })?;
                            let v = u16::from_le_bytes([bytes[0], bytes[1]]);
                            self.state.heap.set_array_element(
                                arr_ref,
                                idx,
                                ManagedValue::I32(i32::from(v)),
                            )?;
                        }
                    }
                    ArrayElementKind::I32 => {
                        let elem_size = if len > 0 {
                            field_blob_size.map_or(4, |sz| sz / len)
                        } else {
                            4
                        };
                        match elem_size {
                            1 => {
                                for idx in 0..len {
                                    let byte = *raw_data.get(idx).ok_or_else(|| {
                                        ForgeError::runtime(
                                            541,
                                            "truncated FieldRVA byte array data",
                                        )
                                    })?;
                                    self.state.heap.set_array_element(
                                        arr_ref,
                                        idx,
                                        ManagedValue::I32(i32::from(byte)),
                                    )?;
                                }
                            }
                            2 => {
                                for idx in 0..len {
                                    let start = idx * 2;
                                    let bytes =
                                        raw_data.get(start..start + 2).ok_or_else(|| {
                                            ForgeError::runtime(
                                                541,
                                                "truncated FieldRVA 16-bit array data",
                                            )
                                        })?;
                                    let v = u16::from_le_bytes([bytes[0], bytes[1]]);
                                    self.state.heap.set_array_element(
                                        arr_ref,
                                        idx,
                                        ManagedValue::I32(i32::from(v)),
                                    )?;
                                }
                            }
                            _ => {
                                for idx in 0..len {
                                    let start = idx * 4;
                                    let bytes =
                                        raw_data.get(start..start + 4).ok_or_else(|| {
                                            ForgeError::runtime(
                                                541,
                                                "truncated FieldRVA int32 array data",
                                            )
                                        })?;
                                    let v = i32::from_le_bytes([
                                        bytes[0], bytes[1], bytes[2], bytes[3],
                                    ]);
                                    self.state.heap.set_array_element(
                                        arr_ref,
                                        idx,
                                        ManagedValue::I32(v),
                                    )?;
                                }
                            }
                        }
                    }
                    ArrayElementKind::I64 => {
                        for idx in 0..len {
                            let start = idx * 8;
                            let bytes = raw_data.get(start..start + 8).ok_or_else(|| {
                                ForgeError::runtime(541, "truncated FieldRVA int64 array data")
                            })?;
                            let v = i64::from_le_bytes([
                                bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5],
                                bytes[6], bytes[7],
                            ]);
                            self.state.heap.set_array_element(
                                arr_ref,
                                idx,
                                ManagedValue::I64(v),
                            )?;
                        }
                    }
                    ArrayElementKind::F32 => {
                        for idx in 0..len {
                            let start = idx * 4;
                            let bytes = raw_data.get(start..start + 4).ok_or_else(|| {
                                ForgeError::runtime(541, "truncated FieldRVA float32 array data")
                            })?;
                            let bits = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
                            self.state.heap.set_array_element(
                                arr_ref,
                                idx,
                                ManagedValue::F32(bits),
                            )?;
                        }
                    }
                    ArrayElementKind::F64 => {
                        for idx in 0..len {
                            let start = idx * 8;
                            let bytes = raw_data.get(start..start + 8).ok_or_else(|| {
                                ForgeError::runtime(541, "truncated FieldRVA float64 array data")
                            })?;
                            let bits = u64::from_le_bytes([
                                bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5],
                                bytes[6], bytes[7],
                            ]);
                            self.state.heap.set_array_element(
                                arr_ref,
                                idx,
                                ManagedValue::F64(bits),
                            )?;
                        }
                    }
                    other => {
                        return Err(ForgeError::runtime(
                            531,
                            format!(
                                "RuntimeHelpers.InitializeArray unsupported for array element kind {other:?}"
                            ),
                        ));
                    }
                }
                return Ok(());
            }

            if (type_ref.type_namespace == "System"
                && matches!(
                    type_ref.type_name,
                    "Type" | "Activator" | "Attribute" | "Enum"
                ))
                || (type_ref.type_namespace == "System.Reflection"
                    && type_ref.type_name == "Assembly")
            {
                let core_args = try_pop_core_args(call_stack, sig.params.len())?;
                let outcome = self.run_corelib_with_reflection(call_stack, |ctx, reflection| {
                    dispatch_reflection_static(
                        ctx,
                        reflection,
                        type_ref.type_namespace,
                        type_ref.type_name,
                        member_ref.name,
                        &sig,
                        &core_args,
                    )
                })?;
                if self.apply_corelib_outcome(call_stack, outcome)? {
                    return Ok(());
                }
            }

            if type_ref.type_namespace == "System.Text.Json"
                && type_ref.type_name == "JsonSerializer"
                && member_ref.name == "Serialize"
                && !sig.params.is_empty()
            {
                let core_args = try_pop_core_args(call_stack, sig.params.len())?;
                let val_arg = core_args.first().copied().unwrap_or(CoreValue::Null);
                let opts_arg = core_args.iter().skip(1).copied().find(|arg| {
                    arg.as_gc_ref().is_some_and(|r| {
                        matches!(
                            self.state.heap.get(r),
                            Ok(HeapObject::JsonSerializerOptions { .. })
                        )
                    })
                });
                let metadata = self.metadatas[asm_idx];
                let outcome = self.run_corelib_with_reflection(call_stack, |ctx, reflection| {
                    dispatch_json_serialize(
                        ctx,
                        reflection,
                        metadata,
                        &ElementType::Object,
                        val_arg,
                        opts_arg,
                    )
                })?;
                if self.apply_corelib_outcome(call_stack, outcome)? {
                    return Ok(());
                }
            }

            if type_ref.type_namespace == "System.Buffers"
                && type_ref.type_name == "SearchValues"
                && member_ref.name == "Create"
            {
                let char_sv_id = self
                    .state
                    .types
                    .instantiate_generic_type_by_id_in_assemblies(
                        TypeId::SEARCH_VALUES_OF_T,
                        vec![ElementType::Char],
                        self.metadatas,
                    )?;
                let byte_sv_id = self
                    .state
                    .types
                    .instantiate_generic_type_by_id_in_assemblies(
                        TypeId::SEARCH_VALUES_OF_T,
                        vec![ElementType::U1],
                        self.metadatas,
                    )?;
                let is_char_overload = matches!(
                    &sig.return_type,
                    ElementType::GenericInst { type_args, .. }
                        if matches!(type_args.first(), Some(ElementType::Char))
                ) || matches!(sig.params.first(), Some(ElementType::String))
                    || matches!(
                        sig.params.first(),
                        Some(ElementType::GenericInst { type_args, .. })
                            if matches!(type_args.first(), Some(ElementType::Char))
                    );
                let core_args = try_pop_core_args(call_stack, sig.params.len())?;
                let outcome = self.run_corelib(call_stack, |ctx| {
                    dispatch_search_values_static(
                        ctx,
                        char_sv_id,
                        byte_sv_id,
                        is_char_overload,
                        member_ref.name,
                        &sig,
                        &core_args,
                    )
                })?;
                if self.apply_corelib_outcome(call_stack, outcome)? {
                    return Ok(());
                }
            }

            if type_ref.type_namespace == "System" && type_ref.type_name == "MemoryExtensions" {
                let ro_char_span_id = self
                    .state
                    .types
                    .instantiate_generic_type_by_id_in_assemblies(
                        TypeId::READONLY_SPAN_OF_T,
                        vec![ElementType::Char],
                        self.metadatas,
                    )?;
                let ro_char_mem_id = self
                    .state
                    .types
                    .instantiate_generic_type_by_id_in_assemblies(
                        TypeId::READONLY_MEMORY_OF_T,
                        vec![ElementType::Char],
                        self.metadatas,
                    )?;
                let core_args = try_pop_core_args(call_stack, sig.params.len())?;
                let outcome = self.run_corelib(call_stack, |ctx| {
                    dispatch_memory_extensions_static(
                        ctx,
                        ro_char_span_id,
                        ro_char_mem_id,
                        member_ref.name,
                        &sig,
                        &core_args,
                    )
                })?;
                if self.apply_corelib_outcome(call_stack, outcome)? {
                    return Ok(());
                }
            }

            if type_ref.type_namespace == "System.Linq"
                && type_ref.type_name == "Enumerable"
                && self.execute_linq_method(call_stack, member_ref.name, &sig, &[], offset)?
            {
                return Ok(());
            }

            if type_ref.type_namespace == "System"
                && type_ref.type_name == "String"
                && member_ref.name == "Join"
                && matches!(
                    sig.params.as_slice(),
                    [
                        ElementType::String | ElementType::Char,
                        ElementType::GenericInst { .. }
                    ]
                )
            {
                self.execute_string_join_enumerable(call_stack, &sig, ElementType::String, offset)?;
                return Ok(());
            }

            if type_ref.type_namespace == "System.IO"
                && type_ref.type_name == "File"
                && matches!(member_ref.name, "WriteAllLines" | "AppendAllLines")
                && matches!(
                    sig.params.as_slice(),
                    [ElementType::String, ElementType::GenericInst { .. }]
                )
            {
                let (path_val, seq_val) = {
                    let caller = current_frame_mut(call_stack)?;
                    let seq = caller.pop()?;
                    let path = caller.pop()?;
                    (path, seq)
                };
                let Value::ObjectRef(path_ref) = path_val else {
                    return self
                        .throw_builtin(call_stack, BuiltInExceptionKind::ArgumentNullException);
                };
                let path = self.state.heap.get_string(path_ref)?.to_owned();
                if path.is_empty() {
                    return self.throw_builtin_with_message(
                        call_stack,
                        BuiltInExceptionKind::ArgumentException,
                        Some("The value cannot be an empty string."),
                    );
                }
                let Value::ObjectRef(seq_ref) = seq_val else {
                    return self
                        .throw_builtin(call_stack, BuiltInExceptionKind::ArgumentNullException);
                };
                let task = LinqTask::with_root(LinqCont::TerminalStart {
                    state: TerminalState::FileWriteLines {
                        path,
                        append: member_ref.name == "AppendAllLines",
                        items: Vec::new(),
                    },
                });
                let _ = self.drive_linq_continuation(
                    call_stack,
                    task,
                    DriveStart::GetEnumerator(seq_ref),
                )?;
                return Ok(());
            }

            if type_ref.type_namespace == "System"
                && type_ref.type_name == "Math"
                && member_ref.name == "DivRem"
                && sig.params.len() == 2
                && matches!(
                    sig.params.as_slice(),
                    [ElementType::I4, ElementType::I4]
                        | [ElementType::I8, ElementType::I8]
                        | [ElementType::U4, ElementType::U4]
                        | [ElementType::U8, ElementType::U8]
                )
            {
                let elem_ty = sig.params[0].clone();
                let vt_type_id = self
                    .state
                    .types
                    .instantiate_generic_type_by_id_in_assemblies(
                        TypeId::VALUE_TUPLE_2,
                        vec![elem_ty.clone(), elem_ty],
                        self.metadatas,
                    )?;
                let core_args = try_pop_core_args(call_stack, sig.params.len())?;
                let outcome = self.run_corelib(call_stack, |ctx| {
                    dispatch_math_divrem_tuple(ctx, vt_type_id, &sig, &core_args)
                })?;
                if self.apply_corelib_outcome(call_stack, outcome)? {
                    return Ok(());
                }
            }

            let core_args = try_pop_core_args(call_stack, sig.params.len())?;
            let outcome = self.run_corelib(call_stack, |ctx| {
                dispatch_static_method(
                    ctx,
                    type_ref.type_namespace,
                    type_ref.type_name,
                    member_ref.name,
                    &sig,
                    &core_args,
                )
            })?;
            if self.apply_corelib_outcome(call_stack, outcome)? {
                return Ok(());
            }
        }

        Err(ForgeError::runtime(
            531,
            format!(
                "unsupported external MemberRef call: {full_type}::{} (params={:?}, ret={:?})",
                member_ref.name, sig.params, sig.return_type
            ),
        )
        .with_context(format!("token={token}, offset=0x{offset:04X}")))
    }

    fn run_corelib<T, F>(&mut self, call_stack: &mut [CallFrame], f: F) -> Result<T>
    where
        F: FnOnce(&mut CoreLibContext<'_>) -> Result<T>,
    {
        self.run_corelib_with_reflection(call_stack, |ctx, _| f(ctx))
    }

    fn run_corelib_with_reflection<T, F>(&mut self, call_stack: &mut [CallFrame], f: F) -> Result<T>
    where
        F: FnOnce(&mut CoreLibContext<'_>, &ReflectionRegistry) -> Result<T>,
    {
        let mut host = InterpreterCoreHost {
            pending_stdout: &mut self.state.pending_stdout,
            call_stack,
            types: &self.state.types,
            statics: &mut self.state.statics,
            interned_strings: &self.state.interned_strings,
            interned_types: &mut self.state.interned_types,
            shared_array_pools: &self.state.shared_array_pools,
            shared_random: &mut self.state.shared_random,
            thread_objects: &self.state.thread_objects,
            pinned_worker_roots: &self.state.pinned_worker_roots,
            uncaught_thread_exceptions: &self.state.uncaught_thread_exceptions,
            threads: self.threads,
            thread_id: self.thread_id,
            unwind_stack: self.unwind_stack,
            unhandled_exception: *self.unhandled_exception,
            pending_continuations: &self.state.pending_continuations,
            when_any_waiters: &self.state.when_any_waiters,
            activity_listeners: &self.state.activity_listeners,
            current_activities: &self.state.current_activities,
            lazy_owners: &self.state.lazy_owners,
            active_meters: &self.state.active_meters,
            active_meter_listeners: &self.state.active_meter_listeners,
            system_time_provider: self.state.system_time_provider,
            resource_limits: CoreLibResourceLimits {
                max_array_elements: self.config.resources.max_array_elements,
                max_temp_alloc_bytes: self.config.resources.max_temp_alloc_bytes,
                max_crypto_output_bytes: self.config.resources.max_crypto_output_bytes,
            },
        };
        let mut ctx = CoreLibContext {
            heap: &mut self.state.heap,
            types: &self.state.types,
            monitors: self.monitors,
            thread_id: self.thread_id,
            host: &mut host,
        };
        let result = f(&mut ctx, &self.state.reflection);
        let heap = &self.state.heap;
        self.monitors.release_dead_objects(|r| heap.is_live(r));
        result
    }

    fn intern_runtime_type_ref(
        &mut self,
        call_stack: &[CallFrame],
        type_id: TypeId,
    ) -> Result<GcRef> {
        if let Some(&existing) = self.state.interned_types.get(&type_id)
            && self.state.heap.is_live(existing)
        {
            return Ok(existing);
        }
        let full_name = self
            .state
            .reflection
            .get_by_type_id(type_id)
            .map(|rt| rt.full_name.clone())
            .or_else(|| {
                self.state
                    .types
                    .get(type_id)
                    .ok()
                    .map(|d| d.full_name.clone())
            })
            .ok_or_else(|| ForgeError::runtime(546, format!("unknown runtime TypeId {type_id}")))?;
        self.maybe_collect_garbage(call_stack, &[])?;
        let rt_ref = self.state.heap.alloc_runtime_type(type_id, full_name)?;
        self.state.interned_types.insert(type_id, rt_ref);
        Ok(rt_ref)
    }

    #[allow(clippy::too_many_lines)]
    fn apply_corelib_outcome(
        &mut self,
        call_stack: &mut Vec<CallFrame>,
        outcome: CoreLibOutcome,
    ) -> Result<bool> {
        match outcome {
            CoreLibOutcome::NotHandled => Ok(false),
            CoreLibOutcome::Returned(Some(val)) => {
                let stack_val =
                    self.clone_value_type_if_needed(call_stack, Value::from_core_value(val))?;
                current_frame_mut(call_stack)?.push(stack_val)?;
                Ok(true)
            }
            CoreLibOutcome::Returned(None) => Ok(true),
            CoreLibOutcome::Thrown { kind, message } => {
                self.throw_builtin_with_message(call_stack, kind, message.as_deref())?;
                Ok(true)
            }
            CoreLibOutcome::InvokeToStringAndPrint {
                receiver,
                method_token,
                newline,
            } => {
                if call_stack.len() >= self.config.max_call_depth {
                    return Err(ForgeError::runtime(
                        514,
                        format!(
                            "maximum call depth ({}) exceeded printing object via ToString",
                            self.config.max_call_depth
                        ),
                    ));
                }
                let rt_type_args = self
                    .state
                    .heap
                    .object_type_id(receiver)
                    .ok()
                    .and_then(|id| self.state.types.get(id).ok())
                    .map_or_default(|d| d.generic_type_args.clone());
                let frame = self
                    .prepare_frame_with_generics(
                        method_token,
                        vec![Value::ObjectRef(receiver)],
                        rt_type_args,
                        Vec::new(),
                    )?
                    .with_completion(FrameCompletion::PrintString { newline });
                call_stack.push(frame);
                Ok(true)
            }
            CoreLibOutcome::InvokeToStringAndAppend {
                handler_ref,
                receiver,
                method_token,
                alignment,
            } => {
                if call_stack.len() >= self.config.max_call_depth {
                    return Err(ForgeError::runtime(
                        514,
                        format!(
                            "maximum call depth ({}) exceeded formatting object via ToString",
                            self.config.max_call_depth
                        ),
                    ));
                }
                let rt_type_args = self
                    .state
                    .heap
                    .object_type_id(receiver)
                    .ok()
                    .and_then(|id| self.state.types.get(id).ok())
                    .map_or_default(|d| d.generic_type_args.clone());
                let frame = self
                    .prepare_frame_with_generics(
                        method_token,
                        vec![Value::ObjectRef(receiver)],
                        rt_type_args,
                        Vec::new(),
                    )?
                    .with_completion(FrameCompletion::AppendToInterpolatedHandler {
                        handler_ref,
                        alignment,
                    });
                call_stack.push(frame);
                Ok(true)
            }
            CoreLibOutcome::RethrowObject(ex_ref) => {
                self.dispatch_managed_exception(call_stack, ex_ref)?;
                Ok(true)
            }
            CoreLibOutcome::TaskSettled(task_ref) => {
                let conts = self.state.settle_task_and_collect_continuations(
                    task_ref,
                    self.threads,
                    None,
                )?;
                self.dispatch_settled_continuations(call_stack, conts, false)?;
                Ok(true)
            }
            CoreLibOutcome::InvokeReflectedMethod {
                method_token,
                receiver,
                args,
                return_type,
            } => {
                if call_stack.len() >= self.config.max_call_depth {
                    return Err(ForgeError::runtime(
                        514,
                        format!(
                            "maximum call depth ({}) exceeded invoking reflected method {method_token}",
                            self.config.max_call_depth
                        ),
                    ));
                }

                let mut final_args =
                    Vec::with_capacity(args.len() + usize::from(receiver.is_some()));
                let (resolved_token, type_args) = if let Some(recv_ref) = receiver {
                    let runtime_type = self.state.heap.object_type_id(recv_ref)?;
                    let rt_type_args = self
                        .state
                        .types
                        .get(runtime_type)?
                        .generic_type_args
                        .clone();
                    match self
                        .state
                        .types
                        .resolve_virtual_call(runtime_type, method_token)?
                    {
                        VTableTarget::MethodDef(tok) => {
                            final_args.push(Value::ObjectRef(recv_ref));
                            (tok, rt_type_args)
                        }
                        VTableTarget::Intrinsic(intr) => {
                            let val_args: Vec<Value> =
                                args.into_iter().map(Value::from_core_value).collect();
                            self.execute_object_intrinsic(call_stack, intr, recv_ref, &val_args)?;
                            if let Some(box_ty) = primitive_box_type_id(&return_type) {
                                let top = current_frame_mut(call_stack)?.pop()?;
                                let mv = top.into_managed(&return_type)?;
                                self.maybe_collect_garbage(call_stack, &[])?;
                                let boxed = self.state.heap.alloc_boxed(box_ty, mv)?;
                                current_frame_mut(call_stack)?.push(Value::ObjectRef(boxed))?;
                            }
                            return Ok(true);
                        }
                    }
                } else {
                    (method_token, Vec::new())
                };

                for arg in args {
                    final_args.push(Value::from_core_value(arg));
                }

                let frame = self
                    .prepare_frame_with_generics(resolved_token, final_args, type_args, Vec::new())?
                    .with_completion(FrameCompletion::BoxReflectionReturn(return_type));
                call_stack.push(frame);
                if receiver.is_none()
                    && let Some(owner_type) = self.state.types.method_owner(method_token)
                    && let Some(cctor_tok) = self
                        .state
                        .statics
                        .needs_cctor(&self.state.types, owner_type)
                    && cctor_tok != method_token
                {
                    self.state.statics.mark_cctor_running(owner_type);
                    self.state.cctor_owners.insert(owner_type, self.thread_id);
                    self.threads.register_cctor(owner_type);
                    let cctor_frame = self
                        .prepare_frame(cctor_tok, Vec::new())?
                        .with_completion(FrameCompletion::MarkCctorInitialized(owner_type));
                    call_stack.push(cctor_frame);
                }
                Ok(true)
            }
            CoreLibOutcome::InvokeReflectedVoidMethod {
                method_token,
                receiver,
                args,
            } => {
                if call_stack.len() >= self.config.max_call_depth {
                    return Err(ForgeError::runtime(
                        514,
                        format!(
                            "maximum call depth ({}) exceeded invoking reflected setter {method_token}",
                            self.config.max_call_depth
                        ),
                    ));
                }
                let mut final_args =
                    Vec::with_capacity(args.len() + usize::from(receiver.is_some()));
                let (resolved_token, type_args) = if let Some(recv_ref) = receiver {
                    let runtime_type = self.state.heap.object_type_id(recv_ref)?;
                    let rt_type_args = self
                        .state
                        .types
                        .get(runtime_type)?
                        .generic_type_args
                        .clone();
                    match self
                        .state
                        .types
                        .resolve_virtual_call(runtime_type, method_token)?
                    {
                        VTableTarget::MethodDef(tok) => {
                            final_args.push(Value::ObjectRef(recv_ref));
                            (tok, rt_type_args)
                        }
                        VTableTarget::Intrinsic(_) => {
                            return Ok(true);
                        }
                    }
                } else {
                    (method_token, Vec::new())
                };
                for arg in args {
                    final_args.push(Value::from_core_value(arg));
                }
                let frame = self
                    .prepare_frame_with_generics(resolved_token, final_args, type_args, Vec::new())?
                    .with_completion(FrameCompletion::IgnoreVoidReturn);
                call_stack.push(frame);
                if receiver.is_none()
                    && let Some(owner_type) = self.state.types.method_owner(method_token)
                {
                    self.state
                        .statics
                        .ensure_type(self.state.types.get(owner_type)?);
                    if let Some(cctor_tok) = self
                        .state
                        .statics
                        .needs_cctor(&self.state.types, owner_type)
                        && cctor_tok != method_token
                    {
                        self.state.statics.mark_cctor_running(owner_type);
                        self.state.cctor_owners.insert(owner_type, self.thread_id);
                        self.threads.register_cctor(owner_type);
                        let cctor_frame = self
                            .prepare_frame(cctor_tok, Vec::new())?
                            .with_completion(FrameCompletion::MarkCctorInitialized(owner_type));
                        call_stack.push(cctor_frame);
                    }
                }
                Ok(true)
            }
            CoreLibOutcome::InvokeReflectedConstructor {
                target_type,
                ctor_token,
                args,
            } => {
                self.state
                    .statics
                    .ensure_type(self.state.types.get(target_type)?);
                let mut roots = Vec::new();
                for a in &args {
                    if let Some(r) = a.as_gc_ref() {
                        roots.push(r);
                    }
                }
                self.maybe_collect_garbage(call_stack, &roots)?;
                let fields = self.state.types.default_instance_fields(target_type)?;
                let inst_ref = self.state.heap.alloc_instance(target_type, fields)?;
                if let Some(tok) = ctor_token {
                    let rt_type_args = self.state.types.get(target_type)?.generic_type_args.clone();
                    let mut final_args = Vec::with_capacity(args.len() + 1);
                    final_args.push(Value::ObjectRef(inst_ref));
                    for arg in args {
                        final_args.push(Value::from_core_value(arg));
                    }
                    let frame = self
                        .prepare_frame_with_generics(tok, final_args, rt_type_args, Vec::new())?
                        .with_completion(FrameCompletion::ReturnConstructedObject(inst_ref));
                    call_stack.push(frame);
                } else {
                    current_frame_mut(call_stack)?.push(Value::ObjectRef(inst_ref))?;
                }
                if let Some(cctor_tok) = self
                    .state
                    .statics
                    .needs_cctor(&self.state.types, target_type)
                {
                    self.state.statics.mark_cctor_running(target_type);
                    self.state.cctor_owners.insert(target_type, self.thread_id);
                    self.threads.register_cctor(target_type);
                    let cctor_frame = self
                        .prepare_frame(cctor_tok, Vec::new())?
                        .with_completion(FrameCompletion::MarkCctorInitialized(target_type));
                    call_stack.push(cctor_frame);
                }
                Ok(true)
            }
            CoreLibOutcome::BuildCustomAttributes { attributes } => {
                self.start_custom_attribute_build(call_stack, attributes)?;
                Ok(true)
            }
            CoreLibOutcome::NetworkStreamWrite {
                stream_id,
                data,
                close_stream_id,
            } => {
                self.pending_step_override =
                    Some(StepOutcome::Block(BlockingAction::NetworkWrite {
                        stream_id,
                        data,
                        close_stream_id,
                    }));
                Ok(true)
            }
            CoreLibOutcome::NetworkStreamRead { stream_id, op } => {
                self.pending_step_override =
                    Some(StepOutcome::Block(BlockingAction::NetworkRead {
                        stream_id,
                        op,
                    }));
                Ok(true)
            }
            CoreLibOutcome::NetworkStreamClose { stream_id } => {
                self.threads.close_tcp_stream(stream_id);
                Ok(true)
            }
        }
    }

    fn method_def_call_info(&self, token: MetadataToken) -> Result<(bool, usize, String)> {
        if let Some(desc) = self.state.types.method_descriptor(token) {
            return Ok((
                desc.signature.has_this,
                desc.signature.params.len(),
                desc.name.clone(),
            ));
        }
        let (asm_idx, local_tok) = unscope_token(token, self.metadatas.len());
        let row = self.metadatas[asm_idx].method_def(local_tok.row_index())?;
        let sig = MethodSig::parse(row.signature)?;
        Ok((sig.has_this, sig.params.len(), row.name.to_owned()))
    }

    fn extract_string_or_empty(&self, value: Value, context: &str) -> Result<String> {
        match value {
            Value::Null => Ok(String::new()),
            Value::ObjectRef(id) => Ok(self.state.heap.get_string(id)?.to_owned()),
            other => Err(ForgeError::runtime(
                509,
                format!("expected System.String or null, found {other}"),
            )
            .with_context(context.to_owned())),
        }
    }

    fn resolve_user_string(
        &mut self,
        call_stack: &[CallFrame],
        token: MetadataToken,
    ) -> Result<GcRef> {
        let asm_idx = self.current_asm_idx(call_stack);
        if let Some(&existing) = self.state.interned_strings.get(&(asm_idx, token)) {
            return Ok(existing);
        }
        self.maybe_collect_garbage(call_stack, &[])?;
        let decoded = self.metadatas[asm_idx].user_string_by_token(token)?;
        let gc_ref = self.state.heap.alloc_string(decoded)?;
        self.state.interned_strings.insert((asm_idx, token), gc_ref);
        Ok(gc_ref)
    }

    fn expect_non_null_or_throw(
        &mut self,
        call_stack: &mut Vec<CallFrame>,
        value: Value,
        context: &str,
    ) -> Result<Option<GcRef>> {
        match value {
            Value::ObjectRef(r) => Ok(Some(r)),
            Value::Null => {
                self.throw_builtin(call_stack, BuiltInExceptionKind::NullReferenceException)?;
                Ok(None)
            }
            other => Err(ForgeError::runtime(
                509,
                format!("expected managed object reference in {context}, found {other}"),
            )),
        }
    }

    fn extract_array_index_or_throw(
        &mut self,
        call_stack: &mut Vec<CallFrame>,
        idx_val: Value,
        array_len: usize,
        offset: usize,
    ) -> Result<Option<usize>> {
        let raw = match idx_val {
            Value::I32(i) => i64::from(i),
            Value::I64(i) => i,
            other => {
                return Err(ForgeError::runtime(
                    509,
                    format!("array index must be an integer, found {other}"),
                )
                .with_context(format!("offset=0x{offset:04X}")));
            }
        };
        if raw < 0 {
            self.throw_builtin(call_stack, BuiltInExceptionKind::IndexOutOfRangeException)?;
            return Ok(None);
        }
        let Ok(idx) = usize::try_from(raw) else {
            self.throw_builtin(call_stack, BuiltInExceptionKind::IndexOutOfRangeException)?;
            return Ok(None);
        };
        if idx >= array_len {
            self.throw_builtin(call_stack, BuiltInExceptionKind::IndexOutOfRangeException)?;
            return Ok(None);
        }
        Ok(Some(idx))
    }

    fn instruction_index_for_offset(
        &self,
        method_token: MetadataToken,
        byte_offset: u32,
    ) -> Result<usize> {
        let compiled = self.compiled_method(method_token)?;
        let off = usize::try_from(byte_offset).map_err(|_| {
            ForgeError::runtime(
                563,
                format!("EH byte offset 0x{byte_offset:04X} exceeds usize"),
            )
        })?;
        compiled.offset_to_index.get(&off).copied().ok_or_else(|| {
            ForgeError::runtime(
                563,
                format!(
                    "EH target byte offset 0x{byte_offset:04X} is not an instruction boundary in {}",
                    compiled.name
                ),
            )
            .with_context(format!("token={method_token}"))
        })
    }

    fn throw_builtin(
        &mut self,
        call_stack: &mut Vec<CallFrame>,
        kind: BuiltInExceptionKind,
    ) -> Result<()> {
        self.throw_builtin_with_message(call_stack, kind, None)
    }

    fn throw_builtin_with_message(
        &mut self,
        call_stack: &mut Vec<CallFrame>,
        kind: BuiltInExceptionKind,
        custom_message: Option<&str>,
    ) -> Result<()> {
        self.maybe_collect_garbage(call_stack, &[])?;
        let msg = custom_message.unwrap_or(kind.default_message());
        let ex_ref = allocate_exception(
            &mut self.state.heap,
            &self.state.types,
            kind.type_id(),
            Some(msg),
        )?;
        self.dispatch_managed_exception(call_stack, ex_ref)
    }

    fn active_filter_floor(&self) -> Option<usize> {
        self.unwind_stack.iter().rev().find_map(|entry| {
            if let ActiveUnwind::FilterEval(active) = entry {
                Some(active.proxy_frame_index)
            } else {
                None
            }
        })
    }

    fn dispatch_managed_exception(
        &mut self,
        call_stack: &mut Vec<CallFrame>,
        ex_ref: GcRef,
    ) -> Result<()> {
        let thrown_type = self.state.heap.object_type_id(ex_ref)?;
        let search_floor = self.active_filter_floor().unwrap_or(0);
        self.dispatch_managed_exception_with_cursor(
            call_stack,
            ex_ref,
            thrown_type,
            search_floor,
            None,
        )
    }

    #[allow(clippy::too_many_lines)]
    fn dispatch_managed_exception_with_cursor(
        &mut self,
        call_stack: &mut Vec<CallFrame>,
        ex_ref: GcRef,
        thrown_type: TypeId,
        search_floor: usize,
        resume_from: Option<FilterSearchCursor>,
    ) -> Result<()> {
        let views: Vec<EhFrameView<'_>> = call_stack[search_floor..]
            .iter()
            .enumerate()
            .map(|(rel_idx, frame)| EhFrameView {
                frame_index: search_floor + rel_idx,
                fault_offset: u32::try_from(frame.last_inst_offset()).unwrap_or(u32::MAX),
                clauses: frame.resolved_clauses(),
            })
            .collect();

        match ExceptionDispatcher::plan_throw_from(
            &views,
            thrown_type,
            ex_ref,
            &self.state.types,
            resume_from,
        ) {
            ThrowResolution::Unhandled {
                exception_ref,
                exception_type,
            } => {
                // ECMA-335 §I.12.4.2.5: An unhandled exception escaping a filter block is
                // intercepted by the runtime, runs any inner finally/fault blocks within the
                // filter, and causes the filter to evaluate as `0` (exception_continue_search)
                // for the original exception!
                if self.active_filter_floor() == Some(search_floor) {
                    let pending_handlers = ExceptionDispatcher::collect_unhandled_handlers(&views);
                    while let Some(top) = self.unwind_stack.last() {
                        if matches!(top, ActiveUnwind::FilterEval(_)) {
                            break;
                        }
                        let _ = self.unwind_stack.pop();
                    }
                    if !pending_handlers.is_empty() {
                        self.unwind_stack.push(ActiveUnwind::FilterAbort {
                            exception_ref,
                            pending_handlers,
                            active_handler: None,
                        });
                        return self.resume_unwind(call_stack);
                    }
                    return self.abort_active_filter(call_stack, exception_ref);
                }
                if self.thread_id != ManagedThreadId::MAIN {
                    let pending_handlers = ExceptionDispatcher::collect_unhandled_handlers(&views);
                    if !pending_handlers.is_empty() {
                        // Unhandled exception escapes any outer active finally/fault handler.
                        self.unwind_stack.clear();
                        self.unwind_stack.push(ActiveUnwind::Terminal {
                            exception_ref,
                            exception_type,
                            pending_handlers,
                            active_handler: None,
                        });
                        return self.resume_unwind(call_stack);
                    }
                }
                while let Some(popped) = call_stack.pop() {
                    self.cleanup_unwound_frame(&popped, exception_ref);
                }
                self.finish_unhandled_exception(exception_ref, exception_type)
            }
            ThrowResolution::Handled(plan) => self.begin_handled_unwind(call_stack, plan),
            ThrowResolution::EvaluateFilter(plan) => {
                let owner = call_stack.get(plan.filter_frame_index).ok_or_else(|| {
                    ForgeError::runtime(515, "exception filter owner frame missing")
                })?;
                let filter_clauses = if plan.filter_offset < plan.handler_offset {
                    owner
                        .resolved_clauses()
                        .iter()
                        .copied()
                        .filter(|c| {
                            c.try_offset >= plan.filter_offset
                                && c.try_offset.saturating_add(c.try_length) <= plan.handler_offset
                        })
                        .collect()
                } else {
                    Vec::new()
                };
                let owner_token = owner.method_token();
                let mut proxy_frame = CallFrame::new(
                    owner_token,
                    format!("{}::<filter>", owner.method_name()),
                    owner.args().to_vec(),
                    owner.locals().to_vec(),
                    owner.max_stack().max(1),
                )
                .with_context(
                    owner.type_args().to_vec(),
                    owner.method_args().to_vec(),
                    ElementType::Void,
                    filter_clauses,
                )
                .with_has_this(owner.has_this())
                .with_completion(FrameCompletion::FilterBoundary);

                let filter_pc =
                    self.instruction_index_for_offset(owner_token, plan.filter_offset)?;
                proxy_frame.set_pc(filter_pc);
                proxy_frame.set_last_inst_offset(usize::try_from(plan.filter_offset).unwrap_or(0));
                proxy_frame.push(Value::ObjectRef(plan.exception_ref))?;

                let proxy_frame_index = call_stack.len();
                call_stack.push(proxy_frame);
                self.unwind_stack
                    .push(ActiveUnwind::FilterEval(ActiveFilter {
                        exception_ref: plan.exception_ref,
                        exception_type: plan.exception_type,
                        search_floor,
                        base_stack_len: proxy_frame_index,
                        filter_frame_index: plan.filter_frame_index,
                        filter_view_index: plan.filter_view_index,
                        clause_index: plan.clause_index,
                        proxy_frame_index,
                    }));
                Ok(())
            }
        }
    }

    fn begin_handled_unwind(
        &mut self,
        call_stack: &mut Vec<CallFrame>,
        plan: UnwindPlan,
    ) -> Result<()> {
        while let Some(outer) = self.unwind_stack.last() {
            if matches!(outer, ActiveUnwind::FilterEval(_)) {
                break;
            }
            if ExceptionDispatcher::active_handler_contains_catch(
                outer.active_handler(),
                plan.catch_frame_index,
                plan.catch_handler_offset,
            ) {
                break;
            }
            let _ = self.unwind_stack.pop();
        }
        self.unwind_stack.push(ActiveUnwind::Handled(plan));
        self.resume_unwind(call_stack)
    }

    fn abort_active_filter(
        &mut self,
        call_stack: &mut Vec<CallFrame>,
        nested_ex_ref: GcRef,
    ) -> Result<()> {
        let Some(ActiveUnwind::FilterEval(active)) = self.unwind_stack.pop() else {
            return Err(ForgeError::runtime(
                563,
                "internal error: abort_active_filter without active FilterEval",
            ));
        };
        while call_stack.len() > active.proxy_frame_index + 1 {
            if let Some(popped) = call_stack.pop() {
                self.cleanup_unwound_frame(&popped, nested_ex_ref);
            }
        }
        if call_stack.len() == active.proxy_frame_index + 1
            && let Some(proxy_frame) = call_stack.pop()
            && let Some(owner) = call_stack.get_mut(active.filter_frame_index)
        {
            owner.sync_args_and_locals(proxy_frame.args().to_vec(), proxy_frame.locals().to_vec());
        }
        self.dispatch_managed_exception_with_cursor(
            call_stack,
            active.exception_ref,
            active.exception_type,
            active.search_floor,
            Some(FilterSearchCursor {
                view_index: active.filter_view_index,
                next_clause_index: active.clause_index + 1,
            }),
        )
    }

    fn execute_endfilter(&mut self, call_stack: &mut Vec<CallFrame>, offset: usize) -> Result<()> {
        let result_i32 = current_frame_mut(call_stack)?
            .pop()?
            .expect_i32("endfilter")?;
        let Some(ActiveUnwind::FilterEval(active)) = self.unwind_stack.pop() else {
            return Err(ForgeError::runtime(
                563,
                "endfilter executed outside of an active exception filter",
            )
            .with_context(format!("offset=0x{offset:04X}")));
        };
        if call_stack.len() != active.proxy_frame_index + 1 {
            return Err(ForgeError::runtime(
                563,
                "endfilter executed at mismatched call-stack depth",
            )
            .with_context(format!("offset=0x{offset:04X}")));
        }
        let proxy_frame = call_stack
            .pop()
            .ok_or_else(|| ForgeError::runtime(515, "missing filter proxy frame on endfilter"))?;
        if let Some(owner) = call_stack.get_mut(active.filter_frame_index) {
            owner.sync_args_and_locals(proxy_frame.args().to_vec(), proxy_frame.locals().to_vec());
        }

        if result_i32 != 0 {
            let views: Vec<EhFrameView<'_>> = call_stack
                [active.search_floor..active.base_stack_len]
                .iter()
                .enumerate()
                .map(|(rel_idx, frame)| EhFrameView {
                    frame_index: active.search_floor + rel_idx,
                    fault_offset: u32::try_from(frame.last_inst_offset()).unwrap_or(u32::MAX),
                    clauses: frame.resolved_clauses(),
                })
                .collect();
            let plan = ExceptionDispatcher::plan_unwind_for_clause(
                &views,
                active.exception_ref,
                active.filter_view_index,
                active.clause_index,
            )
            .ok_or_else(|| {
                ForgeError::runtime(563, "failed to plan Pass-2 unwind for accepted filter")
            })?;
            self.begin_handled_unwind(call_stack, plan)
        } else {
            self.dispatch_managed_exception_with_cursor(
                call_stack,
                active.exception_ref,
                active.exception_type,
                active.search_floor,
                Some(FilterSearchCursor {
                    view_index: active.filter_view_index,
                    next_clause_index: active.clause_index + 1,
                }),
            )
        }
    }

    fn finish_unhandled_exception(
        &mut self,
        exception_ref: GcRef,
        exception_type: TypeId,
    ) -> Result<()> {
        *self.unhandled_exception = Some(exception_ref);
        // Atomically pin `exception_ref` under the Level 1 lock BEFORE `run_loop` exits and
        // unregisters this thread from `GcSafepointCoordinator`, eliminating any STW GC race
        // window while propagating uncaught worker exceptions into `Task` / `Thread` latches.
        self.state
            .pinned_worker_roots
            .entry(self.thread_id)
            .or_default()
            .push(exception_ref);
        let type_name = self
            .state
            .types
            .get(exception_type)
            .map_or("System.Exception", |d| d.full_name.as_str());
        let msg = exception_message(&self.state.heap, &self.state.types, exception_ref)?;
        Err(ForgeError::runtime(560, format!("{type_name}: {msg}")))
    }

    fn resume_unwind(&mut self, call_stack: &mut Vec<CallFrame>) -> Result<()> {
        let Some(mut active) = self.unwind_stack.pop() else {
            return Err(ForgeError::runtime(
                561,
                "endfinally executed with no active exception unwind plan",
            ));
        };

        if let Some(next_handler) = active.pop_next_handler() {
            let ex_ref = active.exception_ref();
            while call_stack.len() > next_handler.frame_index + 1 {
                if let Some(popped) = call_stack.pop() {
                    self.cleanup_unwound_frame(&popped, ex_ref);
                }
            }
            let target_token = call_stack
                .get(next_handler.frame_index)
                .ok_or_else(|| ForgeError::runtime(515, "unwind target frame missing"))?
                .method_token();
            let handler_pc =
                self.instruction_index_for_offset(target_token, next_handler.handler_offset)?;
            if let Some(frame) = call_stack.get_mut(next_handler.frame_index) {
                frame.clear_stack();
                frame.clear_leave_stack();
                frame.set_pc(handler_pc);
            }
            active.set_active_handler(Some(next_handler));
            self.unwind_stack.push(active);
            return Ok(());
        }

        match active {
            ActiveUnwind::Terminal {
                exception_ref,
                exception_type,
                ..
            } => {
                while let Some(popped) = call_stack.pop() {
                    self.cleanup_unwound_frame(&popped, exception_ref);
                }
                self.finish_unhandled_exception(exception_ref, exception_type)
            }
            ActiveUnwind::FilterAbort { exception_ref, .. } => {
                self.abort_active_filter(call_stack, exception_ref)
            }
            ActiveUnwind::FilterEval(_) => Err(ForgeError::runtime(
                561,
                "endfinally executed with an active exception filter instead of an unwind plan",
            )),
            ActiveUnwind::Handled(plan) => {
                // All intervening `Finally`/`Fault` handlers have completed; enter the matched `Catch`!
                while call_stack.len() > plan.catch_frame_index + 1 {
                    if let Some(popped) = call_stack.pop() {
                        self.cleanup_unwound_frame(&popped, plan.exception_ref);
                    }
                }
                let catch_token = call_stack
                    .get(plan.catch_frame_index)
                    .ok_or_else(|| ForgeError::runtime(515, "catch target frame missing"))?
                    .method_token();
                let catch_pc =
                    self.instruction_index_for_offset(catch_token, plan.catch_handler_offset)?;
                if let Some(frame) = call_stack.get_mut(plan.catch_frame_index) {
                    frame.clear_stack();
                    frame.clear_leave_stack();
                    frame.prune_catches_outside(plan.catch_handler_offset);
                    frame.push_active_catch(ActiveCatch {
                        exception_ref: plan.exception_ref,
                        handler_offset: plan.catch_handler_offset,
                        handler_length: plan.catch_handler_length,
                    });
                    frame.push(Value::ObjectRef(plan.exception_ref))?;
                    frame.set_pc(catch_pc);
                }
                Ok(())
            }
        }
    }

    fn execute_throw(&mut self, call_stack: &mut Vec<CallFrame>) -> Result<()> {
        let ex_val = current_frame_mut(call_stack)?.pop()?;
        match ex_val {
            Value::Null => {
                self.throw_builtin(call_stack, BuiltInExceptionKind::NullReferenceException)
            }
            Value::ObjectRef(ex_ref) => self.dispatch_managed_exception(call_stack, ex_ref),
            other => Err(ForgeError::runtime(
                509,
                format!("throw requires managed exception object reference, found {other}"),
            )),
        }
    }

    fn execute_rethrow(&mut self, call_stack: &mut Vec<CallFrame>, offset: usize) -> Result<()> {
        let offset_u32 = u32::try_from(offset).unwrap_or(u32::MAX);
        let ex_ref = current_frame_mut(call_stack)?
            .innermost_catch_at(offset_u32)
            .ok_or_else(|| {
                ForgeError::runtime(562, "rethrow executed outside of an active catch handler")
                    .with_context(format!("offset=0x{offset:04X}"))
            })?;
        self.dispatch_managed_exception(call_stack, ex_ref)
    }

    fn execute_leave(
        &mut self,
        call_stack: &mut [CallFrame],
        compiled_inst: CompiledInstruction,
        offset: usize,
    ) -> Result<()> {
        let target_index = require_branch_target(compiled_inst)?;
        let target_offset = compiled_inst
            .decoded
            .branch_target()?
            .ok_or_else(|| ForgeError::runtime(520, "missing branch target for leave"))?;
        let leave_u32 = u32::try_from(offset).unwrap_or(u32::MAX);
        let target_u32 = u32::try_from(target_offset).unwrap_or(u32::MAX);

        let (method_token, mut plan) = {
            let frame = current_frame_mut(call_stack)?;
            frame.clear_stack();
            let plan =
                ExceptionDispatcher::plan_leave(frame.resolved_clauses(), leave_u32, target_u32);
            (frame.method_token(), plan)
        };

        if let Some(first_finally) = plan.pending_finally_offsets.pop_front() {
            let fin_pc = self.instruction_index_for_offset(method_token, first_finally)?;
            let frame = current_frame_mut(call_stack)?;
            frame.leave_stack_mut().push(plan);
            frame.set_pc(fin_pc);
        } else {
            let frame = current_frame_mut(call_stack)?;
            frame.prune_catches_outside(target_u32);
            frame.set_pc(target_index);
        }
        Ok(())
    }

    fn execute_endfinally(&mut self, call_stack: &mut Vec<CallFrame>, offset: usize) -> Result<()> {
        let (method_token, next_action) = {
            let frame = current_frame_mut(call_stack)?;
            let tok = frame.method_token();
            let action = if let Some(top_leave) = frame.leave_stack_mut().last_mut() {
                if let Some(next_fin) = top_leave.pending_finally_offsets.pop_front() {
                    Some((next_fin, false))
                } else {
                    let done = frame.leave_stack_mut().pop();
                    done.map(|plan| (plan.target_offset, true))
                }
            } else {
                None
            };
            (tok, action)
        };

        if let Some((target_byte_offset, is_final_target)) = next_action {
            let target_pc = self.instruction_index_for_offset(method_token, target_byte_offset)?;
            let frame = current_frame_mut(call_stack)?;
            frame.clear_stack();
            if is_final_target {
                frame.prune_catches_outside(target_byte_offset);
            }
            frame.set_pc(target_pc);
            return Ok(());
        }

        if matches!(
            self.unwind_stack.last(),
            Some(
                ActiveUnwind::Handled(_)
                    | ActiveUnwind::Terminal { .. }
                    | ActiveUnwind::FilterAbort { .. }
            )
        ) {
            return self.resume_unwind(call_stack);
        }

        Err(ForgeError::runtime(
            561,
            "endfinally executed with no active leave or exception unwind",
        )
        .with_context(format!("offset=0x{offset:04X}")))
    }

    #[allow(clippy::too_many_lines)]
    fn execute_box(
        &mut self,
        call_stack: &mut [CallFrame],
        token: MetadataToken,
        offset: usize,
    ) -> Result<()> {
        let asm_idx = self.current_asm_idx(call_stack);
        let (val, type_args, method_args) = {
            let frame = current_frame_mut(call_stack)?;
            let val = frame.pop()?;
            (
                val,
                frame.type_args().to_vec(),
                frame.method_args().to_vec(),
            )
        };
        let elem_ty = self
            .state
            .types
            .resolve_type_token_to_element_type_in_assemblies(
                asm_idx,
                token,
                self.metadatas,
                &type_args,
                &method_args,
            )?;

        // ECMA-335 III.4.1: `box Nullable<T>` yields `null` when `!HasValue` and a boxed `T`
        // when `HasValue`!
        if let Ok(resolved_ty) = self
            .state
            .types
            .resolve_element_type_to_type_id_in_assemblies(&elem_ty, self.metadatas)
            && self.state.types.get(resolved_ty)?.generic_def == Some(TypeId::NULLABLE_OF_T)
        {
            let inner_ty = self
                .state
                .types
                .get(resolved_ty)?
                .generic_type_args
                .first()
                .cloned()
                .unwrap_or(ElementType::Object);
            match val {
                Value::Null => return current_frame_mut(call_stack)?.push(Value::Null),
                Value::ObjectRef(null_ref) => {
                    let (_, has_value, inner_mv) = self.state.heap.get_nullable(null_ref)?;
                    if !has_value {
                        return current_frame_mut(call_stack)?.push(Value::Null);
                    }
                    if let Some(box_ty) = self.primitive_or_enum_box_type_id(&inner_ty) {
                        self.maybe_collect_garbage(call_stack, &[null_ref])?;
                        let boxed_ref = self.state.heap.alloc_boxed(box_ty, inner_mv)?;
                        return current_frame_mut(call_stack)?.push(Value::ObjectRef(boxed_ref));
                    }
                    let inner_val =
                        self.clone_value_type_if_needed(call_stack, Value::from_managed(inner_mv))?;
                    return current_frame_mut(call_stack)?.push(inner_val);
                }
                other => {
                    return Err(ForgeError::runtime(
                        509,
                        format!("box Nullable<T> expected Nullable<T> value, found {other}"),
                    )
                    .with_context(format!("token={token}, offset=0x{offset:04X}")));
                }
            }
        }

        if let Some(boxed_type_id) = self.primitive_or_enum_box_type_id(&elem_ty) {
            let mv = val.into_managed(&elem_ty)?;
            self.maybe_collect_garbage(call_stack, &[])?;
            let boxed_ref = self.state.heap.alloc_boxed(boxed_type_id, mv)?;
            current_frame_mut(call_stack)?.push(Value::ObjectRef(boxed_ref))
        } else {
            // ECMA-335 III.4.1: `box` on a custom struct boxes a copy; on a reference type leaves
            // the reference unchanged.
            match val {
                Value::Null => {
                    if self.element_type_needs_value_alloc(&elem_ty) {
                        let def = self.default_value_for_element_type_alloc(&elem_ty)?;
                        current_frame_mut(call_stack)?.push(def)
                    } else {
                        current_frame_mut(call_stack)?.push(Value::Null)
                    }
                }
                Value::ObjectRef(_) => {
                    let boxed = self.clone_value_type_if_needed(call_stack, val)?;
                    current_frame_mut(call_stack)?.push(boxed)
                }
                other => Err(ForgeError::runtime(
                    509,
                    format!("box on type {elem_ty:?} expected object ref, found {other}"),
                )
                .with_context(format!("token={token}, offset=0x{offset:04X}"))),
            }
        }
    }

    #[allow(clippy::too_many_lines)]
    fn execute_unbox_any(
        &mut self,
        call_stack: &mut Vec<CallFrame>,
        token: MetadataToken,
        offset: usize,
    ) -> Result<()> {
        let asm_idx = self.current_asm_idx(call_stack);
        let (val, type_args, method_args) = {
            let frame = current_frame_mut(call_stack)?;
            let val = frame.pop()?;
            (
                val,
                frame.type_args().to_vec(),
                frame.method_args().to_vec(),
            )
        };
        let elem_ty = self
            .state
            .types
            .resolve_type_token_to_element_type_in_assemblies(
                asm_idx,
                token,
                self.metadatas,
                &type_args,
                &method_args,
            )?;

        // ECMA-335 III.4.33: `unbox.any Nullable<T>` maps `null` -> `Nullable<T>(has_value=false)`
        // and boxed `T` -> `Nullable<T>(has_value=true, value)` (or throws `InvalidCastException`).
        if let Ok(resolved_ty) = self
            .state
            .types
            .resolve_element_type_to_type_id_in_assemblies(&elem_ty, self.metadatas)
            && self.state.types.get(resolved_ty)?.generic_def == Some(TypeId::NULLABLE_OF_T)
        {
            let inner_ty = self
                .state
                .types
                .get(resolved_ty)?
                .generic_type_args
                .first()
                .cloned()
                .unwrap_or(ElementType::Object);
            match val {
                Value::Null => {
                    self.maybe_collect_garbage(call_stack, &[])?;
                    let def_inner = default_value_for_element_type(&inner_ty);
                    let null_ref = self
                        .state
                        .heap
                        .alloc_nullable(resolved_ty, false, def_inner)?;
                    return current_frame_mut(call_stack)?.push(Value::ObjectRef(null_ref));
                }
                Value::ObjectRef(obj_ref) => {
                    if let Some(expected_box_ty) = self.primitive_or_enum_box_type_id(&inner_ty) {
                        match self.state.heap.get(obj_ref)?.clone() {
                            HeapObject::Boxed { type_id, value } if type_id == expected_box_ty => {
                                self.maybe_collect_garbage(call_stack, &[obj_ref])?;
                                let null_ref =
                                    self.state.heap.alloc_nullable(resolved_ty, true, value)?;
                                return current_frame_mut(call_stack)?
                                    .push(Value::ObjectRef(null_ref));
                            }
                            _ => {
                                return self.throw_builtin(
                                    call_stack,
                                    BuiltInExceptionKind::InvalidCastException,
                                );
                            }
                        }
                    }
                    let inner_type_id = self
                        .state
                        .types
                        .resolve_element_type_to_type_id_in_assemblies(&inner_ty, self.metadatas)?;
                    let runtime_type = self.state.heap.object_type_id(obj_ref)?;
                    if runtime_type == inner_type_id {
                        let cloned =
                            self.clone_value_type_if_needed(call_stack, Value::ObjectRef(obj_ref))?;
                        let mv = cloned.into_managed(&inner_ty)?;
                        self.maybe_collect_garbage(call_stack, &[obj_ref])?;
                        let null_ref = self.state.heap.alloc_nullable(resolved_ty, true, mv)?;
                        return current_frame_mut(call_stack)?.push(Value::ObjectRef(null_ref));
                    }
                    return self
                        .throw_builtin(call_stack, BuiltInExceptionKind::InvalidCastException);
                }
                other => {
                    return Err(ForgeError::runtime(
                        509,
                        format!("unbox.any Nullable<T> expected object ref or null, found {other}"),
                    )
                    .with_context(format!("token={token}, offset=0x{offset:04X}")));
                }
            }
        }

        if let Some(expected_type_id) = self.primitive_or_enum_box_type_id(&elem_ty) {
            match val {
                Value::Null => {
                    self.throw_builtin(call_stack, BuiltInExceptionKind::NullReferenceException)
                }
                Value::ObjectRef(obj_ref) => match self.state.heap.get(obj_ref)? {
                    HeapObject::Boxed { type_id, value } if *type_id == expected_type_id => {
                        let stack_val = Value::from_managed(*value);
                        current_frame_mut(call_stack)?.push(stack_val)
                    }
                    _ => self.throw_builtin(call_stack, BuiltInExceptionKind::InvalidCastException),
                },
                other => Err(ForgeError::runtime(
                    509,
                    format!("unbox.any requires boxed object reference, found {other}"),
                )
                .with_context(format!("token={token}, offset=0x{offset:04X}"))),
            }
        } else if self.element_type_needs_value_alloc(&elem_ty) {
            // Non-nullable value type (custom struct, Decimal, DateTime, TimeSpan, Guid).
            match val {
                Value::Null => {
                    self.throw_builtin(call_stack, BuiltInExceptionKind::NullReferenceException)
                }
                Value::ObjectRef(obj_ref) => {
                    let runtime_type = self.state.heap.object_type_id(obj_ref)?;
                    let target_type = self
                        .state
                        .types
                        .resolve_element_type_to_type_id_in_assemblies(&elem_ty, self.metadatas)?;
                    if runtime_type == target_type {
                        let cloned =
                            self.clone_value_type_if_needed(call_stack, Value::ObjectRef(obj_ref))?;
                        current_frame_mut(call_stack)?.push(cloned)
                    } else {
                        self.throw_builtin(call_stack, BuiltInExceptionKind::InvalidCastException)
                    }
                }
                other => Err(ForgeError::runtime(
                    509,
                    format!("unbox.any on value type expected object ref, found {other}"),
                )
                .with_context(format!("token={token}, offset=0x{offset:04X}"))),
            }
        } else {
            // ECMA-335 III.4.33: `unbox.any` on a reference type behaves like `castclass`.
            match val {
                Value::Null => current_frame_mut(call_stack)?.push(Value::Null),
                Value::ObjectRef(obj_ref) => {
                    let runtime_type = self.state.heap.object_type_id(obj_ref)?;
                    let target_type = self
                        .state
                        .types
                        .resolve_element_type_to_type_id_in_assemblies(&elem_ty, self.metadatas)?;
                    if self.state.types.is_assignable_to(runtime_type, target_type) {
                        current_frame_mut(call_stack)?.push(Value::ObjectRef(obj_ref))
                    } else {
                        self.throw_builtin(call_stack, BuiltInExceptionKind::InvalidCastException)
                    }
                }
                other => Err(ForgeError::runtime(
                    509,
                    format!("unbox.any on reference type expected object ref, found {other}"),
                )
                .with_context(format!("token={token}, offset=0x{offset:04X}"))),
            }
        }
    }

    fn execute_ldtoken(
        &mut self,
        call_stack: &mut [CallFrame],
        token: MetadataToken,
        _offset: usize,
    ) -> Result<()> {
        let asm_idx = self.current_asm_idx(call_stack);
        let handle_raw = match token.table() {
            Some(TableId::TypeDef | TableId::TypeRef | TableId::TypeSpec) => {
                let (type_args, method_args) = {
                    let frame = current_frame_mut(call_stack)?;
                    (frame.type_args().to_vec(), frame.method_args().to_vec())
                };
                let type_id = self
                    .state
                    .types
                    .resolve_type_token_in_context_in_assemblies(
                        asm_idx,
                        token,
                        self.metadatas,
                        &type_args,
                        &method_args,
                    )?;
                self.state
                    .reflection
                    .ensure_type(&self.state.types, type_id);
                i64::from(type_id.raw())
            }
            Some(TableId::Field | TableId::MethodDef) => {
                let scoped = scope_token(asm_idx, token)?;
                i64::from(scoped.raw())
            }
            _ => i64::from(token.raw()),
        };
        current_frame_mut(call_stack)?.push(Value::I64(handle_raw))
    }

    fn execute_ldftn(
        &mut self,
        call_stack: &mut [CallFrame],
        token: MetadataToken,
        offset: usize,
    ) -> Result<()> {
        let target = self.resolve_function_token(call_stack, token, offset)?;
        let handle = self.intern_method_target(target)?;
        current_frame_mut(call_stack)?.push(Value::MethodPtr(handle))
    }

    fn execute_ldvirtftn(
        &mut self,
        call_stack: &mut Vec<CallFrame>,
        token: MetadataToken,
        offset: usize,
    ) -> Result<()> {
        let obj_val = current_frame_mut(call_stack)?.pop()?;
        let Some(obj_ref) = self.expect_non_null_or_throw(call_stack, obj_val, "ldvirtftn")? else {
            return Ok(());
        };
        let declared = self.resolve_function_token(call_stack, token, offset)?;
        let runtime_type = self.state.heap.object_type_id(obj_ref)?;
        let resolved_tok = match self
            .state
            .types
            .resolve_virtual_call(runtime_type, declared.method_token)?
        {
            VTableTarget::MethodDef(tok) => tok,
            VTableTarget::Intrinsic(intr) => {
                return Err(ForgeError::runtime(
                    531,
                    format!(
                        "ldvirtftn targeting built-in Object intrinsic `{}` is not yet supported",
                        intr.method_name()
                    ),
                )
                .with_context(format!("token={token}, offset=0x{offset:04X}")));
            }
        };
        let runtime_type_args = self
            .state
            .types
            .get(runtime_type)?
            .generic_type_args
            .clone();
        let type_args = if runtime_type_args.is_empty() {
            declared.type_args
        } else {
            runtime_type_args
        };
        let handle = self.intern_method_target(ResolvedMethodTarget {
            method_token: resolved_tok,
            type_args,
            method_args: declared.method_args,
        })?;
        current_frame_mut(call_stack)?.push(Value::MethodPtr(handle))
    }

    fn primitive_or_enum_box_type_id(&mut self, elem: &ElementType) -> Option<TypeId> {
        if let Some(prim) = primitive_box_type_id(elem) {
            return Some(prim);
        }
        if let ElementType::ValueType(tok) = elem
            && let Ok(ty_id) = self
                .state
                .types
                .resolve_scoped_type_token(*tok, self.metadatas)
            && self
                .state
                .types
                .get(ty_id)
                .is_ok_and(forge_cts::TypeDescriptor::is_enum)
        {
            return Some(ty_id);
        }
        None
    }

    fn element_type_needs_value_alloc(&mut self, elem_ty: &ElementType) -> bool {
        match elem_ty {
            ElementType::ValueType(tok) => {
                if let Ok(ty_id) = self
                    .state
                    .types
                    .resolve_scoped_type_token(*tok, self.metadatas)
                {
                    if matches!(
                        ty_id,
                        TypeId::DECIMAL
                            | TypeId::DATE_TIME
                            | TypeId::TIME_SPAN
                            | TypeId::DATE_ONLY
                            | TypeId::TIME_ONLY
                            | TypeId::DATE_TIME_OFFSET
                            | TypeId::PARALLEL_LOOP_RESULT
                            | TypeId::GUID
                            | TypeId::RUNE
                            | TypeId::STRING_RUNE_ENUMERATOR
                            | TypeId::INDEX
                            | TypeId::RANGE
                            | TypeId::DEFAULT_INTERPOLATED_STRING_HANDLER
                            | TypeId::BIG_INTEGER
                            | TypeId::JSON_ELEMENT
                            | TypeId::JSON_PROPERTY
                            | TypeId::JSON_ARRAY_ENUMERATOR
                            | TypeId::JSON_OBJECT_ENUMERATOR
                            | TypeId::JSON_NODE_OPTIONS
                            | TypeId::SEQUENCE_POSITION
                            | TypeId::PIPE_READ_RESULT
                            | TypeId::PIPE_FLUSH_RESULT
                    ) {
                        return true;
                    }
                    if let Ok(desc) = self.state.types.get(ty_id)
                        && desc.token.is_some()
                        && desc.base_type == Some(TypeId::VALUE_TYPE)
                    {
                        return true;
                    }
                }
                false
            }
            ElementType::GenericInst {
                is_value_type: true,
                generic_type,
                ..
            } => {
                if let Ok(ty_id) = self
                    .state
                    .types
                    .resolve_scoped_type_token(*generic_type, self.metadatas)
                {
                    if matches!(
                        ty_id,
                        TypeId::NULLABLE_OF_T
                            | TypeId::VALUE_TUPLE_2
                            | TypeId::MEMORY_OF_T
                            | TypeId::READONLY_MEMORY_OF_T
                            | TypeId::READONLY_SEQUENCE_OF_T
                            | TypeId::IMMUTABLE_ARRAY_OF_T
                    ) {
                        return true;
                    }
                    if let Ok(desc) = self.state.types.get(ty_id)
                        && desc.token.is_some()
                        && desc.base_type == Some(TypeId::VALUE_TYPE)
                    {
                        return true;
                    }
                }
                false
            }
            _ => false,
        }
    }

    fn alloc_default_fields_for_type(
        &mut self,
        type_id: TypeId,
        depth: usize,
    ) -> Result<Vec<ManagedValue>> {
        if depth > 32 {
            return self.state.types.default_instance_fields(type_id);
        }
        let field_defs: Vec<(ElementType, ManagedValue)> = self
            .state
            .types
            .get(type_id)?
            .instance_fields
            .fields()
            .iter()
            .map(|f| (f.field_type.clone(), f.default_value))
            .collect();
        let mut out = Vec::with_capacity(field_defs.len());
        for (field_ty, def_mv) in field_defs {
            if def_mv == ManagedValue::Null && self.element_type_needs_value_alloc(&field_ty) {
                let val = self.default_value_for_element_type_alloc_depth(&field_ty, depth + 1)?;
                out.push(val.into_managed(&field_ty)?);
            } else {
                out.push(def_mv);
            }
        }
        Ok(out)
    }

    fn default_value_for_element_type_alloc(&mut self, elem_ty: &ElementType) -> Result<Value> {
        self.default_value_for_element_type_alloc_depth(elem_ty, 0)
    }

    #[allow(clippy::too_many_lines)]
    fn default_value_for_element_type_alloc_depth(
        &mut self,
        elem_ty: &ElementType,
        depth: usize,
    ) -> Result<Value> {
        match elem_ty {
            ElementType::ValueType(tok) => {
                if let Ok(type_id) = self
                    .state
                    .types
                    .resolve_scoped_type_token(*tok, self.metadatas)
                {
                    if let Ok(desc) = self.state.types.get(type_id)
                        && desc.is_enum()
                    {
                        return Ok(match desc.enum_underlying_type {
                            Some(ElementType::I8 | ElementType::U8) => Value::I64(0),
                            _ => Value::I32(0),
                        });
                    }
                    match type_id {
                        TypeId::DECIMAL => {
                            let r = self.state.heap.alloc_decimal(0, 0, 0, 0)?;
                            return Ok(Value::ObjectRef(r));
                        }
                        TypeId::DATE_TIME => {
                            let r = self.state.heap.alloc_datetime(0, 0)?;
                            return Ok(Value::ObjectRef(r));
                        }
                        TypeId::TIME_SPAN => {
                            let r = self.state.heap.alloc_timespan(0)?;
                            return Ok(Value::ObjectRef(r));
                        }
                        TypeId::DATE_ONLY => {
                            let r = self.state.heap.alloc_dateonly(0)?;
                            return Ok(Value::ObjectRef(r));
                        }
                        TypeId::TIME_ONLY => {
                            let r = self.state.heap.alloc_timeonly(0)?;
                            return Ok(Value::ObjectRef(r));
                        }
                        TypeId::DATE_TIME_OFFSET => {
                            let r = self.state.heap.alloc_datetime_offset(0, 0)?;
                            return Ok(Value::ObjectRef(r));
                        }
                        TypeId::PARALLEL_LOOP_RESULT => {
                            let r = self.state.heap.alloc_parallel_loop_result(false, None)?;
                            return Ok(Value::ObjectRef(r));
                        }
                        TypeId::GUID => {
                            let r = self.state.heap.alloc_guid([0u8; 16])?;
                            return Ok(Value::ObjectRef(r));
                        }
                        TypeId::RUNE => {
                            let r = self.state.heap.alloc_rune(0)?;
                            return Ok(Value::ObjectRef(r));
                        }
                        TypeId::STRING_RUNE_ENUMERATOR => {
                            let r = self.state.heap.alloc_string_rune_enumerator(None)?;
                            return Ok(Value::ObjectRef(r));
                        }
                        TypeId::INDEX => {
                            let r = self.state.heap.alloc_index(0, false)?;
                            return Ok(Value::ObjectRef(r));
                        }
                        TypeId::RANGE => {
                            let r = self.state.heap.alloc_range(0, false, 0, false)?;
                            return Ok(Value::ObjectRef(r));
                        }
                        TypeId::BIG_INTEGER => {
                            let r = self.state.heap.alloc_bigint(0, Vec::new())?;
                            return Ok(Value::ObjectRef(r));
                        }
                        TypeId::COMPLEX
                        | TypeId::VECTOR2
                        | TypeId::VECTOR3
                        | TypeId::VECTOR4
                        | TypeId::MATRIX4X4
                        | TypeId::QUATERNION
                        | TypeId::HASH_ALGORITHM_NAME => {
                            let fields = self.alloc_default_fields_for_type(type_id, depth + 1)?;
                            let obj_ref = self.state.heap.alloc_instance(type_id, fields)?;
                            return Ok(Value::ObjectRef(obj_ref));
                        }
                        TypeId::JSON_ELEMENT => {
                            let r = self.state.heap.alloc_json_element(None, 0)?;
                            return Ok(Value::ObjectRef(r));
                        }
                        TypeId::JSON_PROPERTY => {
                            let r = self
                                .state
                                .heap
                                .alloc_json_property(None, String::new(), 0)?;
                            return Ok(Value::ObjectRef(r));
                        }
                        TypeId::JSON_ARRAY_ENUMERATOR => {
                            let r = self
                                .state
                                .heap
                                .alloc_json_array_enumerator(None, Vec::new())?;
                            return Ok(Value::ObjectRef(r));
                        }
                        TypeId::JSON_OBJECT_ENUMERATOR => {
                            let r = self
                                .state
                                .heap
                                .alloc_json_object_enumerator(None, Vec::new())?;
                            return Ok(Value::ObjectRef(r));
                        }
                        TypeId::JSON_DOCUMENT_OPTIONS => {
                            return Ok(Value::Null);
                        }
                        TypeId::JSON_WRITER_OPTIONS => {
                            let r = self.state.heap.alloc_json_writer_options(false)?;
                            return Ok(Value::ObjectRef(r));
                        }
                        TypeId::JSON_NODE_OPTIONS => {
                            let r = self.state.heap.alloc_json_node_options(false)?;
                            return Ok(Value::ObjectRef(r));
                        }
                        TypeId::SEQUENCE_POSITION => {
                            let r = self.state.heap.alloc_sequence_position(None, 0)?;
                            return Ok(Value::ObjectRef(r));
                        }
                        TypeId::PIPE_READ_RESULT => {
                            let seq_ty = self
                                .state
                                .types
                                .instantiate_generic_type_by_id_in_assemblies(
                                    TypeId::READONLY_SEQUENCE_OF_T,
                                    vec![ElementType::U1],
                                    self.metadatas,
                                )?;
                            let empty_seq = self.state.heap.alloc_readonly_sequence(
                                seq_ty,
                                ArrayElementKind::U8,
                                None,
                                0,
                                0,
                            )?;
                            let r = self
                                .state
                                .heap
                                .alloc_pipe_read_result(empty_seq, false, false)?;
                            return Ok(Value::ObjectRef(r));
                        }
                        TypeId::PIPE_FLUSH_RESULT => {
                            let r = self.state.heap.alloc_pipe_flush_result(false, false)?;
                            return Ok(Value::ObjectRef(r));
                        }
                        TypeId::DEFAULT_INTERPOLATED_STRING_HANDLER => {
                            let r = self.state.heap.alloc_interpolated_string_handler(0)?;
                            return Ok(Value::ObjectRef(r));
                        }
                        TypeId::CANCELLATION_TOKEN => {
                            let r = self.state.heap.alloc_cancellation_token(None, false)?;
                            return Ok(Value::ObjectRef(r));
                        }
                        TypeId::THREADING_LOCK_SCOPE => {
                            let r = self.state.heap.alloc_threading_lock_scope(None)?;
                            return Ok(Value::ObjectRef(r));
                        }
                        TypeId::CANCELLATION_TOKEN_REGISTRATION => {
                            let r = self
                                .state
                                .heap
                                .alloc_cancellation_token_registration(None, 0)?;
                            return Ok(Value::ObjectRef(r));
                        }
                        TypeId::VALUE_TASK => {
                            let r = self.state.heap.alloc_task(
                                TypeId::TASK,
                                TaskState::Completed,
                                ManagedValue::Null,
                                None,
                            )?;
                            return Ok(Value::ObjectRef(r));
                        }
                        TypeId::DAY_OF_WEEK
                        | TypeId::DATE_TIME_KIND
                        | TypeId::STRING_COMPARISON
                        | TypeId::STRING_SPLIT_OPTIONS
                        | TypeId::MIDPOINT_ROUNDING
                        | TypeId::BOUNDED_CHANNEL_FULL_MODE
                        | TypeId::TASK_CREATION_OPTIONS
                        | TypeId::JSON_VALUE_KIND
                        | TypeId::COMPRESSION_MODE
                        | TypeId::COMPRESSION_LEVEL => {
                            return Ok(Value::I32(0));
                        }
                        _ if self.state.types.get(type_id)?.token.is_some()
                            && self.state.types.get(type_id)?.base_type
                                == Some(TypeId::VALUE_TYPE) =>
                        {
                            let fields = self.alloc_default_fields_for_type(type_id, depth + 1)?;
                            let obj_ref = self.state.heap.alloc_instance(type_id, fields)?;
                            return Ok(Value::ObjectRef(obj_ref));
                        }
                        _ => {}
                    }
                }
            }
            ElementType::GenericInst {
                is_value_type: true,
                generic_type,
                type_args,
            } => {
                if let Ok(def_id) = self
                    .state
                    .types
                    .resolve_scoped_type_token(*generic_type, self.metadatas)
                {
                    if def_id == TypeId::NULLABLE_OF_T {
                        let closed_id = self
                            .state
                            .types
                            .resolve_element_type_to_type_id_in_assemblies(
                                elem_ty,
                                self.metadatas,
                            )?;
                        let inner_ty = type_args.first().cloned().unwrap_or(ElementType::Object);
                        let def_inner = default_value_for_element_type(&inner_ty);
                        let r = self
                            .state
                            .heap
                            .alloc_nullable(closed_id, false, def_inner)?;
                        return Ok(Value::ObjectRef(r));
                    }
                    if def_id == TypeId::VALUE_TASK_OF_T {
                        let inner_ty = type_args.first().cloned().unwrap_or(ElementType::Object);
                        let closed_task_id = self
                            .state
                            .types
                            .instantiate_generic_type_by_id_in_assemblies(
                                TypeId::TASK_OF_T,
                                vec![inner_ty.clone()],
                                self.metadatas,
                            )?;
                        let def_inner = default_value_for_element_type(&inner_ty);
                        let r = self.state.heap.alloc_task(
                            closed_task_id,
                            TaskState::Completed,
                            def_inner,
                            None,
                        )?;
                        return Ok(Value::ObjectRef(r));
                    }
                    if def_id == TypeId::VALUE_TUPLE_2 {
                        let closed_id = self
                            .state
                            .types
                            .resolve_element_type_to_type_id_in_assemblies(
                                elem_ty,
                                self.metadatas,
                            )?;
                        let fields = self.alloc_default_fields_for_type(closed_id, depth + 1)?;
                        let obj_ref = self.state.heap.alloc_instance(closed_id, fields)?;
                        return Ok(Value::ObjectRef(obj_ref));
                    }
                    if matches!(def_id, TypeId::MEMORY_OF_T | TypeId::READONLY_MEMORY_OF_T) {
                        let closed_id = self
                            .state
                            .types
                            .resolve_element_type_to_type_id_in_assemblies(
                                elem_ty,
                                self.metadatas,
                            )?;
                        let inner_ty = type_args.first().cloned().unwrap_or(ElementType::Object);
                        let elem_kind = self.element_type_to_array_kind(&inner_ty)?;
                        let r = self.state.heap.alloc_memory(
                            closed_id,
                            def_id == TypeId::READONLY_MEMORY_OF_T,
                            elem_kind,
                            forge_gc::SpanBacking::Empty,
                            0,
                            0,
                        )?;
                        return Ok(Value::ObjectRef(r));
                    }
                    if def_id == TypeId::READONLY_SEQUENCE_OF_T {
                        let closed_id = self
                            .state
                            .types
                            .resolve_element_type_to_type_id_in_assemblies(
                                elem_ty,
                                self.metadatas,
                            )?;
                        let inner_ty = type_args.first().cloned().unwrap_or(ElementType::U1);
                        let elem_kind = self.element_type_to_array_kind(&inner_ty)?;
                        let r = self
                            .state
                            .heap
                            .alloc_readonly_sequence(closed_id, elem_kind, None, 0, 0)?;
                        return Ok(Value::ObjectRef(r));
                    }
                    if def_id == TypeId::IMMUTABLE_ARRAY_OF_T {
                        let closed_id = self
                            .state
                            .types
                            .resolve_element_type_to_type_id_in_assemblies(
                                elem_ty,
                                self.metadatas,
                            )?;
                        let inner_ty = type_args.first().cloned().unwrap_or(ElementType::Object);
                        let elem_kind = self.element_type_to_array_kind(&inner_ty)?;
                        let r = self
                            .state
                            .heap
                            .alloc_immutable_array(closed_id, elem_kind, None)?;
                        return Ok(Value::ObjectRef(r));
                    }
                    if self.state.types.get(def_id)?.token.is_some() {
                        let closed_id = self
                            .state
                            .types
                            .resolve_element_type_to_type_id_in_assemblies(
                                elem_ty,
                                self.metadatas,
                            )?;
                        if self.state.types.get(closed_id)?.base_type == Some(TypeId::VALUE_TYPE) {
                            let fields =
                                self.alloc_default_fields_for_type(closed_id, depth + 1)?;
                            let obj_ref = self.state.heap.alloc_instance(closed_id, fields)?;
                            return Ok(Value::ObjectRef(obj_ref));
                        }
                    }
                }
            }
            _ => {}
        }
        Value::default_for_element_type(elem_ty)
    }

    fn clone_value_type_if_needed(
        &mut self,
        call_stack: &[CallFrame],
        val: Value,
    ) -> Result<Value> {
        let Value::ObjectRef(obj_ref) = val else {
            return Ok(val);
        };
        let needs_clone = match self.state.heap.get(obj_ref)? {
            HeapObject::Instance { type_id, .. } => {
                let desc = self.state.types.get(*type_id)?;
                desc.base_type == Some(TypeId::VALUE_TYPE)
                    && desc.generic_def != Some(TypeId::EQUALITY_COMPARER_OF_T)
            }
            HeapObject::Nullable {
                has_value: true,
                value: ManagedValue::Object(inner),
                ..
            } => matches!(
                self.state.heap.get(*inner),
                Ok(HeapObject::Instance { type_id, .. })
                    if self
                        .state
                        .types
                        .get(*type_id)
                        .is_ok_and(|d| d.base_type == Some(TypeId::VALUE_TYPE))
            ),
            _ => false,
        };
        if !needs_clone {
            return Ok(val);
        }
        self.maybe_collect_garbage(call_stack, &[obj_ref])?;
        let cloned_mv = self.clone_managed_value_if_struct(ManagedValue::Object(obj_ref), 0)?;
        Ok(Value::from_managed(cloned_mv))
    }

    fn clone_managed_value_if_struct(
        &mut self,
        mv: ManagedValue,
        depth: usize,
    ) -> Result<ManagedValue> {
        if depth > 32 {
            return Ok(mv);
        }
        let ManagedValue::Object(obj_ref) = mv else {
            return Ok(mv);
        };
        match self.state.heap.get(obj_ref)?.clone() {
            HeapObject::Instance { type_id, fields }
                if self.state.types.get(type_id)?.base_type == Some(TypeId::VALUE_TYPE) =>
            {
                let mut cloned_fields = Vec::with_capacity(fields.len());
                for f in fields {
                    cloned_fields.push(self.clone_managed_value_if_struct(f, depth + 1)?);
                }
                let new_ref = self.state.heap.alloc_instance(type_id, cloned_fields)?;
                Ok(ManagedValue::Object(new_ref))
            }
            HeapObject::Nullable {
                type_id,
                has_value: true,
                value,
            } => {
                let cloned_inner = self.clone_managed_value_if_struct(value, depth + 1)?;
                let new_ref = self
                    .state
                    .heap
                    .alloc_nullable(type_id, true, cloned_inner)?;
                Ok(ManagedValue::Object(new_ref))
            }
            _ => Ok(mv),
        }
    }

    fn execute_string_join_enumerable(
        &mut self,
        call_stack: &mut Vec<CallFrame>,
        sig: &MethodSig,
        elem_ty: ElementType,
        offset: usize,
    ) -> Result<()> {
        let (sep_val, enumerable_val) = {
            let caller = current_frame_mut(call_stack)?;
            let seq = caller.pop()?;
            let sep = caller.pop()?;
            (sep, seq)
        };
        let separator = if sig.params.first() == Some(&ElementType::Char) {
            let raw = sep_val.expect_i32("String::Join(char, IEnumerable<T>)")?;
            let ch = char::from_u32(u32::from(u16::try_from(raw & 0xFFFF).unwrap_or(0)))
                .unwrap_or(char::REPLACEMENT_CHARACTER);
            ch.to_string()
        } else {
            match sep_val {
                Value::Null => String::new(),
                Value::ObjectRef(s) => self.state.heap.get_string(s)?.to_owned(),
                other => {
                    return Err(ForgeError::runtime(
                        509,
                        format!("String::Join expected string separator, found {other}"),
                    )
                    .with_context(format!("offset=0x{offset:04X}")));
                }
            }
        };
        let Value::ObjectRef(seq_ref) = enumerable_val else {
            return self.throw_builtin(call_stack, BuiltInExceptionKind::ArgumentNullException);
        };
        let task = LinqTask::with_root(LinqCont::TerminalStart {
            state: TerminalState::StringJoin {
                separator,
                elem_type: elem_ty,
                items: Vec::new(),
            },
        });
        let _ =
            self.drive_linq_continuation(call_stack, task, DriveStart::GetEnumerator(seq_ref))?;
        Ok(())
    }

    fn push_concurrent_dict_delegate_frame(
        &mut self,
        call_stack: &mut Vec<CallFrame>,
        delegate_ref: GcRef,
        args: Vec<Value>,
        task: ConcurrentDictTask,
    ) -> Result<()> {
        let (_, bound_target, method_handle) = self.state.heap.get_delegate(delegate_ref)?;
        let target = self
            .state
            .method_targets
            .get(usize::try_from(method_handle.raw()).unwrap_or(usize::MAX))
            .cloned()
            .ok_or_else(|| {
                ForgeError::runtime(
                    531,
                    format!("unresolved ConcurrentDictionary delegate target {method_handle}"),
                )
            })?;
        let callee_has_this = self
            .ensure_compiled(target.method_token)?
            .signature
            .has_this;
        if call_stack.len() >= self.config.max_call_depth {
            return Err(ForgeError::runtime(
                514,
                format!(
                    "maximum call depth ({}) exceeded invoking ConcurrentDictionary delegate {}",
                    self.config.max_call_depth, target.method_token
                ),
            ));
        }
        let mut final_args = Vec::with_capacity(args.len() + usize::from(callee_has_this));
        if callee_has_this {
            match bound_target {
                Some(t) => final_args.push(Value::ObjectRef(t)),
                None => final_args.push(Value::Null),
            }
        }
        final_args.extend(args);
        let frame = self
            .prepare_frame_with_generics(
                target.method_token,
                final_args,
                target.type_args,
                target.method_args,
            )?
            .with_completion(FrameCompletion::ConcurrentDictOp(Box::new(task)));
        call_stack.push(frame);
        if !callee_has_this
            && let Some(owner_type) = self.state.types.method_owner(target.method_token)
            && let Some(cctor_tok) = self
                .state
                .statics
                .needs_cctor(&self.state.types, owner_type)
            && cctor_tok != target.method_token
        {
            self.state.statics.mark_cctor_running(owner_type);
            self.state.cctor_owners.insert(owner_type, self.thread_id);
            self.threads.register_cctor(owner_type);
            let cctor_frame = self
                .prepare_frame(cctor_tok, Vec::new())?
                .with_completion(FrameCompletion::MarkCctorInitialized(owner_type));
            call_stack.push(cctor_frame);
        }
        Ok(())
    }

    fn execute_concurrent_dict_get_or_add_factory(
        &mut self,
        call_stack: &mut Vec<CallFrame>,
        key_ty: &ElementType,
        val_ty: &ElementType,
    ) -> Result<()> {
        let (recv_val, key_val, factory_val) = {
            let caller = current_frame_mut(call_stack)?;
            let factory = caller.pop()?;
            let key = caller.pop()?;
            let recv = caller.pop()?;
            (recv, key, factory)
        };
        let Some(dict_ref) =
            self.expect_non_null_or_throw(call_stack, recv_val, "ConcurrentDictionary.GetOrAdd")?
        else {
            return Ok(());
        };
        let key_mv = key_val.into_managed(key_ty)?;
        if key_mv.is_null() {
            return self.throw_builtin_with_message(
                call_stack,
                BuiltInExceptionKind::ArgumentNullException,
                Some("Value cannot be null. (Parameter 'key')"),
            );
        }
        let Value::ObjectRef(factory_ref) = factory_val else {
            return self.throw_builtin_with_message(
                call_stack,
                BuiltInExceptionKind::ArgumentNullException,
                Some("Value cannot be null. (Parameter 'valueFactory')"),
            );
        };
        if let Some(idx) =
            find_concurrent_dict_key(&self.state.heap, &self.state.types, dict_ref, key_mv)?
        {
            let (_, existing, _) = self.state.heap.concurrent_dictionary_entries(dict_ref)?[idx];
            current_frame_mut(call_stack)?.push(Value::from_managed(existing))?;
            return Ok(());
        }
        let task = ConcurrentDictTask::GetOrAdd {
            dict_ref,
            key: key_mv,
            val_type: val_ty.clone(),
        };
        self.push_concurrent_dict_delegate_frame(
            call_stack,
            factory_ref,
            vec![Value::from_managed(key_mv)],
            task,
        )
    }

    #[allow(clippy::too_many_lines)]
    fn execute_concurrent_dict_add_or_update(
        &mut self,
        call_stack: &mut Vec<CallFrame>,
        key_ty: &ElementType,
        val_ty: &ElementType,
        has_add_factory: bool,
    ) -> Result<()> {
        let (recv_val, key_val, add_arg, update_val) = {
            let caller = current_frame_mut(call_stack)?;
            let upd = caller.pop()?;
            let add = caller.pop()?;
            let key = caller.pop()?;
            let recv = caller.pop()?;
            (recv, key, add, upd)
        };
        let Some(dict_ref) = self.expect_non_null_or_throw(
            call_stack,
            recv_val,
            "ConcurrentDictionary.AddOrUpdate",
        )?
        else {
            return Ok(());
        };
        let key_mv = key_val.into_managed(key_ty)?;
        if key_mv.is_null() {
            return self.throw_builtin_with_message(
                call_stack,
                BuiltInExceptionKind::ArgumentNullException,
                Some("Value cannot be null. (Parameter 'key')"),
            );
        }
        let Value::ObjectRef(update_factory) = update_val else {
            return self.throw_builtin_with_message(
                call_stack,
                BuiltInExceptionKind::ArgumentNullException,
                Some("Value cannot be null. (Parameter 'updateValueFactory')"),
            );
        };

        if has_add_factory {
            let Value::ObjectRef(add_factory) = add_arg else {
                return self.throw_builtin_with_message(
                    call_stack,
                    BuiltInExceptionKind::ArgumentNullException,
                    Some("Value cannot be null. (Parameter 'addValueFactory')"),
                );
            };
            if let Some(idx) =
                find_concurrent_dict_key(&self.state.heap, &self.state.types, dict_ref, key_mv)?
            {
                let (_, cur_val, cur_ver) =
                    self.state.heap.concurrent_dictionary_entries(dict_ref)?[idx];
                let task = ConcurrentDictTask::AddOrUpdateUpdate {
                    dict_ref,
                    key: key_mv,
                    val_type: val_ty.clone(),
                    expected_version: cur_ver,
                    add_value: None,
                    add_factory: Some(add_factory),
                    update_factory,
                };
                self.push_concurrent_dict_delegate_frame(
                    call_stack,
                    update_factory,
                    vec![Value::from_managed(key_mv), Value::from_managed(cur_val)],
                    task,
                )
            } else {
                let task = ConcurrentDictTask::AddOrUpdateAdd {
                    dict_ref,
                    key: key_mv,
                    val_type: val_ty.clone(),
                    add_factory,
                    update_factory,
                };
                self.push_concurrent_dict_delegate_frame(
                    call_stack,
                    add_factory,
                    vec![Value::from_managed(key_mv)],
                    task,
                )
            }
        } else {
            let add_mv = add_arg.into_managed(val_ty)?;
            if let Some(idx) =
                find_concurrent_dict_key(&self.state.heap, &self.state.types, dict_ref, key_mv)?
            {
                let (_, cur_val, cur_ver) =
                    self.state.heap.concurrent_dictionary_entries(dict_ref)?[idx];
                let task = ConcurrentDictTask::AddOrUpdateUpdate {
                    dict_ref,
                    key: key_mv,
                    val_type: val_ty.clone(),
                    expected_version: cur_ver,
                    add_value: Some(add_mv),
                    add_factory: None,
                    update_factory,
                };
                self.push_concurrent_dict_delegate_frame(
                    call_stack,
                    update_factory,
                    vec![Value::from_managed(key_mv), Value::from_managed(cur_val)],
                    task,
                )
            } else {
                let (entries, next_ver) = self
                    .state
                    .heap
                    .concurrent_dictionary_entries_mut(dict_ref)?;
                let ver = *next_ver;
                *next_ver = next_ver.wrapping_add(1).max(1);
                entries.push((key_mv, add_mv, ver));
                current_frame_mut(call_stack)?.push(Value::from_managed(add_mv))?;
                Ok(())
            }
        }
    }

    #[allow(clippy::too_many_lines)]
    fn complete_concurrent_dict_op(
        &mut self,
        call_stack: &mut Vec<CallFrame>,
        task: ConcurrentDictTask,
        return_value: Option<Value>,
    ) -> Result<StepOutcome> {
        let produced_val = return_value.unwrap_or(Value::Null);
        match task {
            ConcurrentDictTask::GetOrAdd {
                dict_ref,
                key,
                val_type,
            } => {
                let final_val = if let Some(idx) =
                    find_concurrent_dict_key(&self.state.heap, &self.state.types, dict_ref, key)?
                {
                    let (_, existing, _) =
                        self.state.heap.concurrent_dictionary_entries(dict_ref)?[idx];
                    existing
                } else {
                    let mv = produced_val.into_managed(&val_type)?;
                    let (entries, next_ver) = self
                        .state
                        .heap
                        .concurrent_dictionary_entries_mut(dict_ref)?;
                    let ver = *next_ver;
                    *next_ver = next_ver.wrapping_add(1).max(1);
                    entries.push((key, mv, ver));
                    mv
                };
                if let Some(caller) = call_stack.last_mut() {
                    caller.push(Value::from_managed(final_val))?;
                    Ok(StepOutcome::Continue)
                } else {
                    Ok(StepOutcome::Returned(Some(Value::from_managed(final_val))))
                }
            }
            ConcurrentDictTask::AddOrUpdateAdd {
                dict_ref,
                key,
                val_type,
                add_factory,
                update_factory,
            } => {
                if let Some(idx) =
                    find_concurrent_dict_key(&self.state.heap, &self.state.types, dict_ref, key)?
                {
                    // Another thread inserted `key` while `add_factory` ran -> switch to update!
                    let (_, cur_val, cur_ver) =
                        self.state.heap.concurrent_dictionary_entries(dict_ref)?[idx];
                    let retry_task = ConcurrentDictTask::AddOrUpdateUpdate {
                        dict_ref,
                        key,
                        val_type,
                        expected_version: cur_ver,
                        add_value: None,
                        add_factory: Some(add_factory),
                        update_factory,
                    };
                    self.push_concurrent_dict_delegate_frame(
                        call_stack,
                        update_factory,
                        vec![Value::from_managed(key), Value::from_managed(cur_val)],
                        retry_task,
                    )?;
                    Ok(StepOutcome::Continue)
                } else {
                    let mv = produced_val.into_managed(&val_type)?;
                    let (entries, next_ver) = self
                        .state
                        .heap
                        .concurrent_dictionary_entries_mut(dict_ref)?;
                    let ver = *next_ver;
                    *next_ver = next_ver.wrapping_add(1).max(1);
                    entries.push((key, mv, ver));
                    if let Some(caller) = call_stack.last_mut() {
                        caller.push(Value::from_managed(mv))?;
                        Ok(StepOutcome::Continue)
                    } else {
                        Ok(StepOutcome::Returned(Some(Value::from_managed(mv))))
                    }
                }
            }
            ConcurrentDictTask::AddOrUpdateUpdate {
                dict_ref,
                key,
                val_type,
                expected_version,
                add_value,
                add_factory,
                update_factory,
            } => {
                if let Some(idx) =
                    find_concurrent_dict_key(&self.state.heap, &self.state.types, dict_ref, key)?
                {
                    let (_, cur_val, cur_ver) =
                        self.state.heap.concurrent_dictionary_entries(dict_ref)?[idx];
                    if cur_ver == expected_version {
                        // Lock-free CAS succeeds: entry was not modified concurrently!
                        let mv = produced_val.into_managed(&val_type)?;
                        let (entries, next_ver) = self
                            .state
                            .heap
                            .concurrent_dictionary_entries_mut(dict_ref)?;
                        let ver = *next_ver;
                        *next_ver = next_ver.wrapping_add(1).max(1);
                        entries[idx].1 = mv;
                        entries[idx].2 = ver;
                        if let Some(caller) = call_stack.last_mut() {
                            caller.push(Value::from_managed(mv))?;
                            Ok(StepOutcome::Continue)
                        } else {
                            Ok(StepOutcome::Returned(Some(Value::from_managed(mv))))
                        }
                    } else {
                        // Concurrent modification detected: retry `update_factory` with fresh value!
                        let retry_task = ConcurrentDictTask::AddOrUpdateUpdate {
                            dict_ref,
                            key,
                            val_type,
                            expected_version: cur_ver,
                            add_value,
                            add_factory,
                            update_factory,
                        };
                        self.push_concurrent_dict_delegate_frame(
                            call_stack,
                            update_factory,
                            vec![Value::from_managed(key), Value::from_managed(cur_val)],
                            retry_task,
                        )?;
                        Ok(StepOutcome::Continue)
                    }
                } else if let Some(av) = add_value {
                    // Key was concurrently removed: insert constant `add_value`.
                    let (entries, next_ver) = self
                        .state
                        .heap
                        .concurrent_dictionary_entries_mut(dict_ref)?;
                    let ver = *next_ver;
                    *next_ver = next_ver.wrapping_add(1).max(1);
                    entries.push((key, av, ver));
                    if let Some(caller) = call_stack.last_mut() {
                        caller.push(Value::from_managed(av))?;
                        Ok(StepOutcome::Continue)
                    } else {
                        Ok(StepOutcome::Returned(Some(Value::from_managed(av))))
                    }
                } else if let Some(af) = add_factory {
                    let retry_task = ConcurrentDictTask::AddOrUpdateAdd {
                        dict_ref,
                        key,
                        val_type,
                        add_factory: af,
                        update_factory,
                    };
                    self.push_concurrent_dict_delegate_frame(
                        call_stack,
                        af,
                        vec![Value::from_managed(key)],
                        retry_task,
                    )?;
                    Ok(StepOutcome::Continue)
                } else {
                    Err(ForgeError::runtime(
                        515,
                        "ConcurrentDictionary.AddOrUpdate retry state missing add value/factory",
                    ))
                }
            }
        }
    }

    fn cleanup_unwound_frame(&mut self, frame: &CallFrame, ex_ref: GcRef) {
        match frame.completion() {
            FrameCompletion::LazyInit { lazy_ref, .. }
            | FrameCompletion::LazyDefaultCtor { lazy_ref, .. } => {
                let lr = *lazy_ref;
                if let Ok(HeapObject::Lazy {
                    state,
                    thread_safety_mode,
                    value_factory,
                    cached_exception,
                    ..
                }) = self.state.heap.get_mut(lr)
                    && *state != LazyState::Created
                {
                    if *thread_safety_mode == 1 {
                        // LazyThreadSafetyMode.PublicationOnly does not cache exceptions.
                        *state = LazyState::Uninitialized;
                    } else {
                        *state = LazyState::Faulted;
                        *cached_exception = Some(ex_ref);
                        *value_factory = None;
                    }
                }
                self.state.lazy_owners.remove(&lr);
                self.threads.complete_lazy(lr);
            }
            _ => {}
        }
    }

    #[allow(clippy::too_many_lines)]
    fn execute_lazy_newobj(
        &mut self,
        call_stack: &mut Vec<CallFrame>,
        asm_idx: usize,
        owner_type_id: TypeId,
        sig: &MethodSig,
    ) -> Result<()> {
        let elem_ty = self
            .state
            .types
            .get(owner_type_id)?
            .generic_type_args
            .first()
            .cloned()
            .unwrap_or(ElementType::Object);
        let default_mv = default_value_for_element_type(&elem_ty);

        let is_func_param = |p: &ElementType| -> bool {
            matches!(
                p,
                ElementType::GenericInst { generic_type, .. }
                    if self
                        .state
                        .types
                        .resolve_type_token_in_assemblies(asm_idx, *generic_type, self.metadatas)
                        .ok()
                        == Some(TypeId::FUNC_1)
            )
        };
        let is_mode_param = |p: &ElementType| -> bool {
            matches!(
                p,
                ElementType::ValueType(tok)
                    if self
                        .state
                        .types
                        .resolve_type_token_in_assemblies(asm_idx, *tok, self.metadatas)
                        .ok()
                        == Some(TypeId::LAZY_THREAD_SAFETY_MODE)
            )
        };

        let (state, mode, factory_opt, init_val) = match sig.params.as_slice() {
            [] => (LazyState::Uninitialized, 2u8, None, default_mv),
            [ElementType::Boolean] => {
                let raw = current_frame_mut(call_stack)?
                    .pop()?
                    .expect_i32("Lazy<T>..ctor(bool)")?;
                let mode = if raw != 0 { 2u8 } else { 0u8 };
                (LazyState::Uninitialized, mode, None, default_mv)
            }
            [p] if is_mode_param(p) => {
                let raw = current_frame_mut(call_stack)?
                    .pop()?
                    .expect_i32("Lazy<T>..ctor(LazyThreadSafetyMode)")?;
                let Ok(m) = u8::try_from(raw) else {
                    return self.throw_builtin(
                        call_stack,
                        BuiltInExceptionKind::ArgumentOutOfRangeException,
                    );
                };
                if m > 2 {
                    return self.throw_builtin(
                        call_stack,
                        BuiltInExceptionKind::ArgumentOutOfRangeException,
                    );
                }
                (LazyState::Uninitialized, m, None, default_mv)
            }
            [p] if is_func_param(p) => {
                let factory_val = current_frame_mut(call_stack)?.pop()?;
                let Value::ObjectRef(f_ref) = factory_val else {
                    return self.throw_builtin_with_message(
                        call_stack,
                        BuiltInExceptionKind::ArgumentNullException,
                        Some("Value cannot be null. (Parameter 'valueFactory')"),
                    );
                };
                (LazyState::Uninitialized, 2u8, Some(f_ref), default_mv)
            }
            [p, ElementType::Boolean] if is_func_param(p) => {
                let (factory_val, is_ts_val) = {
                    let caller = current_frame_mut(call_stack)?;
                    let is_ts = caller.pop()?;
                    let f = caller.pop()?;
                    (f, is_ts)
                };
                let Value::ObjectRef(f_ref) = factory_val else {
                    return self.throw_builtin_with_message(
                        call_stack,
                        BuiltInExceptionKind::ArgumentNullException,
                        Some("Value cannot be null. (Parameter 'valueFactory')"),
                    );
                };
                let mode = if is_ts_val.expect_i32("Lazy<T>..ctor(Func<T>, bool)")? != 0 {
                    2u8
                } else {
                    0u8
                };
                (LazyState::Uninitialized, mode, Some(f_ref), default_mv)
            }
            [p, m_param] if is_func_param(p) && is_mode_param(m_param) => {
                let (factory_val, mode_val) = {
                    let caller = current_frame_mut(call_stack)?;
                    let mv = caller.pop()?;
                    let f = caller.pop()?;
                    (f, mv)
                };
                let Value::ObjectRef(f_ref) = factory_val else {
                    return self.throw_builtin_with_message(
                        call_stack,
                        BuiltInExceptionKind::ArgumentNullException,
                        Some("Value cannot be null. (Parameter 'valueFactory')"),
                    );
                };
                let raw = mode_val.expect_i32("Lazy<T>..ctor(Func<T>, LazyThreadSafetyMode)")?;
                let Ok(m) = u8::try_from(raw) else {
                    return self.throw_builtin(
                        call_stack,
                        BuiltInExceptionKind::ArgumentOutOfRangeException,
                    );
                };
                if m > 2 {
                    return self.throw_builtin(
                        call_stack,
                        BuiltInExceptionKind::ArgumentOutOfRangeException,
                    );
                }
                (LazyState::Uninitialized, m, Some(f_ref), default_mv)
            }
            [_] => {
                // `.NET 6+` `new Lazy<T>(T value)` pre-created constructor.
                let val = current_frame_mut(call_stack)?.pop()?;
                let mv = val.into_managed(&elem_ty)?;
                (LazyState::Created, 2u8, None, mv)
            }
            other => {
                return Err(ForgeError::runtime(
                    531,
                    format!("unsupported System.Lazy<T>..ctor signature: {other:?}"),
                ));
            }
        };

        let mut extra = Vec::new();
        if let Some(f) = factory_opt {
            extra.push(f);
        }
        if let ManagedValue::Object(r) = init_val {
            extra.push(r);
        }
        self.maybe_collect_garbage(call_stack, &extra)?;
        let lazy_ref =
            self.state
                .heap
                .alloc_lazy(owner_type_id, state, mode, factory_opt, init_val)?;
        current_frame_mut(call_stack)?.push(Value::ObjectRef(lazy_ref))?;
        Ok(())
    }

    fn push_lazy_delegate_frame(
        &mut self,
        call_stack: &mut Vec<CallFrame>,
        delegate_ref: GcRef,
        lazy_ref: GcRef,
        elem_type: ElementType,
    ) -> Result<()> {
        let (_, bound_target, method_handle) = self.state.heap.get_delegate(delegate_ref)?;
        let target = self
            .state
            .method_targets
            .get(usize::try_from(method_handle.raw()).unwrap_or(usize::MAX))
            .cloned()
            .ok_or_else(|| {
                ForgeError::runtime(
                    531,
                    format!("unresolved Lazy<T> valueFactory target {method_handle}"),
                )
            })?;
        let callee_has_this = self
            .ensure_compiled(target.method_token)?
            .signature
            .has_this;
        if call_stack.len() >= self.config.max_call_depth {
            return Err(ForgeError::runtime(
                514,
                format!(
                    "maximum call depth ({}) exceeded invoking Lazy<T> valueFactory {}",
                    self.config.max_call_depth, target.method_token
                ),
            ));
        }
        let mut final_args = Vec::with_capacity(usize::from(callee_has_this));
        if callee_has_this {
            match bound_target {
                Some(t) => final_args.push(Value::ObjectRef(t)),
                None => final_args.push(Value::Null),
            }
        }
        let frame = self
            .prepare_frame_with_generics(
                target.method_token,
                final_args,
                target.type_args,
                target.method_args,
            )?
            .with_completion(FrameCompletion::LazyInit {
                lazy_ref,
                elem_type,
            });
        call_stack.push(frame);
        if !callee_has_this
            && let Some(owner_type) = self.state.types.method_owner(target.method_token)
            && let Some(cctor_tok) = self
                .state
                .statics
                .needs_cctor(&self.state.types, owner_type)
            && cctor_tok != target.method_token
        {
            self.state.statics.mark_cctor_running(owner_type);
            self.state.cctor_owners.insert(owner_type, self.thread_id);
            self.threads.register_cctor(owner_type);
            let cctor_frame = self
                .prepare_frame(cctor_tok, Vec::new())?
                .with_completion(FrameCompletion::MarkCctorInitialized(owner_type));
            call_stack.push(cctor_frame);
        }
        Ok(())
    }

    #[allow(clippy::too_many_lines)]
    fn execute_lazy_instance(
        &mut self,
        call_stack: &mut Vec<CallFrame>,
        caller_pc: usize,
        owner_type_id: TypeId,
        method_name: &str,
        sig: &MethodSig,
    ) -> Result<bool> {
        if !sig.has_this || !sig.params.is_empty() {
            return Ok(false);
        }
        match method_name {
            "get_IsValueCreated" => {
                let recv = current_frame_mut(call_stack)?.pop()?;
                let Some(lazy_ref) =
                    self.expect_non_null_or_throw(call_stack, recv, "Lazy<T>.IsValueCreated")?
                else {
                    return Ok(true);
                };
                let created = matches!(
                    self.state.heap.get(lazy_ref)?,
                    HeapObject::Lazy {
                        state: LazyState::Created,
                        ..
                    }
                );
                current_frame_mut(call_stack)?.push(Value::I32(i32::from(created)))?;
                Ok(true)
            }
            "ToString" => {
                let (receiver, _) = pop_core_receiver_and_args(call_stack, 0)?;
                let CoreValue::ObjectRef(lazy_ref) = receiver else {
                    self.throw_builtin(call_stack, BuiltInExceptionKind::NullReferenceException)?;
                    return Ok(true);
                };
                let outcome = self.run_corelib(call_stack, |ctx| {
                    let s = corelib_default_to_string(ctx, lazy_ref)?;
                    Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(s))))
                })?;
                let _ = self.apply_corelib_outcome(call_stack, outcome)?;
                Ok(true)
            }
            "get_Value" => {
                let recv = current_frame_mut(call_stack)?.pop()?;
                let Some(lazy_ref) =
                    self.expect_non_null_or_throw(call_stack, recv, "Lazy<T>.Value")?
                else {
                    return Ok(true);
                };
                let (state, mode, factory_opt, value, cached_ex) = match self
                    .state
                    .heap
                    .get(lazy_ref)?
                {
                    HeapObject::Lazy {
                        state,
                        thread_safety_mode,
                        value_factory,
                        value,
                        cached_exception,
                        ..
                    } => (
                        *state,
                        *thread_safety_mode,
                        *value_factory,
                        *value,
                        *cached_exception,
                    ),
                    other => {
                        return Err(ForgeError::runtime(
                            506,
                            format!("expected System.Lazy<T>, found {}", other.runtime_type_id()),
                        ));
                    }
                };

                match state {
                    LazyState::Created => {
                        current_frame_mut(call_stack)?.push(Value::from_managed(value))?;
                        return Ok(true);
                    }
                    LazyState::Faulted => {
                        if let Some(ex_ref) = cached_ex {
                            self.dispatch_managed_exception(call_stack, ex_ref)?;
                        } else {
                            self.throw_builtin_with_message(
                                call_stack,
                                BuiltInExceptionKind::InvalidOperationException,
                                Some("Lazy<T> initialization previously failed."),
                            )?;
                        }
                        return Ok(true);
                    }
                    LazyState::Initializing => {
                        if self.state.lazy_owners.get(&lazy_ref) == Some(&self.thread_id) {
                            self.throw_builtin_with_message(
                                call_stack,
                                BuiltInExceptionKind::InvalidOperationException,
                                Some(
                                    "ValueFactory attempted to access the Value property of this instance.",
                                ),
                            )?;
                            return Ok(true);
                        }
                        // Another OS thread is executing the factory under ExecutionAndPublication:
                        // restore receiver onto stack and block outside Level 1 lock until settled.
                        current_frame_mut(call_stack)?.push(Value::ObjectRef(lazy_ref))?;
                        self.threads.register_lazy(lazy_ref);
                        self.pending_step_override =
                            Some(StepOutcome::Block(BlockingAction::WaitLazy {
                                lazy_ref,
                                rewind_pc: caller_pc,
                            }));
                        return Ok(true);
                    }
                    LazyState::Uninitialized => {}
                }

                let elem_ty = self
                    .state
                    .types
                    .get(owner_type_id)?
                    .generic_type_args
                    .first()
                    .cloned()
                    .unwrap_or(ElementType::Object);

                if mode != 1 {
                    if let HeapObject::Lazy { state: st_mut, .. } =
                        self.state.heap.get_mut(lazy_ref)?
                    {
                        *st_mut = LazyState::Initializing;
                    }
                    self.state.lazy_owners.insert(lazy_ref, self.thread_id);
                    if mode == 2 {
                        self.threads.register_lazy(lazy_ref);
                    }
                }

                if let Some(factory_ref) = factory_opt {
                    self.push_lazy_delegate_frame(call_stack, factory_ref, lazy_ref, elem_ty)?;
                    return Ok(true);
                }

                // Parameterless `new Lazy<T>()` default activation.
                if let Ok(target_ty) = self
                    .state
                    .types
                    .resolve_element_type_to_type_id_in_assemblies(&elem_ty, self.metadatas)
                {
                    // Check for a user-defined class/struct with a parameterless `.ctor`.
                    let ctor_tok_opt = self.state.types.get(target_ty).ok().and_then(|desc| {
                        desc.methods
                            .iter()
                            .find(|m| {
                                !m.is_static() && m.name == ".ctor" && m.signature.params.is_empty()
                            })
                            .map(|m| m.token)
                    });
                    if let Some(ctor_tok) = ctor_tok_opt {
                        let fields = self
                            .state
                            .types
                            .get(target_ty)?
                            .instance_fields
                            .default_values();
                        let type_args = self.state.types.get(target_ty)?.generic_type_args.clone();
                        self.maybe_collect_garbage(call_stack, &[lazy_ref])?;
                        let inst_ref = self.state.heap.alloc_instance(target_ty, fields)?;
                        let ctor_frame = self
                            .prepare_frame_with_generics(
                                ctor_tok,
                                vec![Value::ObjectRef(inst_ref)],
                                type_args,
                                Vec::new(),
                            )?
                            .with_completion(FrameCompletion::LazyDefaultCtor {
                                lazy_ref,
                                instance_ref: inst_ref,
                            });
                        call_stack.push(ctor_frame);
                        return Ok(true);
                    }

                    // Built-in default-constructible reference types.
                    let builtin_inst: Option<GcRef> = match target_ty {
                        TypeId::OBJECT => {
                            self.maybe_collect_garbage(call_stack, &[lazy_ref])?;
                            Some(self.state.heap.alloc_instance(TypeId::OBJECT, Vec::new())?)
                        }
                        TypeId::STRING_BUILDER => {
                            self.maybe_collect_garbage(call_stack, &[lazy_ref])?;
                            Some(self.state.heap.alloc_string_builder(String::new())?)
                        }
                        _ => match self
                            .state
                            .types
                            .get(target_ty)
                            .ok()
                            .and_then(|d| d.generic_def)
                        {
                            Some(TypeId::LIST) => {
                                let inner = self
                                    .state
                                    .types
                                    .get(target_ty)?
                                    .generic_type_args
                                    .first()
                                    .cloned()
                                    .unwrap_or(ElementType::Object);
                                let ek = self.element_type_to_array_kind(&inner)?;
                                self.maybe_collect_garbage(call_stack, &[lazy_ref])?;
                                Some(self.state.heap.alloc_list(target_ty, ek, 0)?)
                            }
                            Some(TypeId::DICTIONARY) => {
                                self.maybe_collect_garbage(call_stack, &[lazy_ref])?;
                                Some(self.state.heap.alloc_dictionary(target_ty, 0)?)
                            }
                            Some(TypeId::HASH_SET) => {
                                let inner = self
                                    .state
                                    .types
                                    .get(target_ty)?
                                    .generic_type_args
                                    .first()
                                    .cloned()
                                    .unwrap_or(ElementType::Object);
                                let ek = self.element_type_to_array_kind(&inner)?;
                                self.maybe_collect_garbage(call_stack, &[lazy_ref])?;
                                Some(self.state.heap.alloc_hash_set(target_ty, ek, 0)?)
                            }
                            Some(TypeId::SORTED_DICTIONARY) => {
                                self.maybe_collect_garbage(call_stack, &[lazy_ref])?;
                                Some(self.state.heap.alloc_sorted_dictionary(target_ty, None)?)
                            }
                            Some(TypeId::ORDERED_DICTIONARY) => {
                                self.maybe_collect_garbage(call_stack, &[lazy_ref])?;
                                Some(
                                    self.state
                                        .heap
                                        .alloc_ordered_dictionary(target_ty, 0, None)?,
                                )
                            }
                            Some(TypeId::SORTED_SET) => {
                                let inner = self
                                    .state
                                    .types
                                    .get(target_ty)?
                                    .generic_type_args
                                    .first()
                                    .cloned()
                                    .unwrap_or(ElementType::Object);
                                let ek = self.element_type_to_array_kind(&inner)?;
                                self.maybe_collect_garbage(call_stack, &[lazy_ref])?;
                                Some(self.state.heap.alloc_sorted_set(target_ty, ek, None)?)
                            }
                            Some(TypeId::LINKED_LIST) => {
                                let inner = self
                                    .state
                                    .types
                                    .get(target_ty)?
                                    .generic_type_args
                                    .first()
                                    .cloned()
                                    .unwrap_or(ElementType::Object);
                                let ek = self.element_type_to_array_kind(&inner)?;
                                let node_ty = self
                                    .state
                                    .types
                                    .instantiate_generic_type_by_id_in_assemblies(
                                        TypeId::LINKED_LIST_NODE,
                                        vec![inner],
                                        self.metadatas,
                                    )?;
                                self.maybe_collect_garbage(call_stack, &[lazy_ref])?;
                                Some(self.state.heap.alloc_linked_list(target_ty, node_ty, ek)?)
                            }
                            _ => None,
                        },
                    };

                    if let Some(r) = builtin_inst {
                        let mv = ManagedValue::Object(r);
                        if let HeapObject::Lazy {
                            state: st_mut,
                            value: val_mut,
                            ..
                        } = self.state.heap.get_mut(lazy_ref)?
                        {
                            *st_mut = LazyState::Created;
                            *val_mut = mv;
                        }
                        self.state.lazy_owners.remove(&lazy_ref);
                        self.threads.complete_lazy(lazy_ref);
                        current_frame_mut(call_stack)?.push(Value::ObjectRef(r))?;
                        return Ok(true);
                    }
                }

                // Value types / primitives without explicit parameterless `.ctor` initialize to default(T).
                let is_value_type = !matches!(
                    elem_ty,
                    ElementType::String
                        | ElementType::Object
                        | ElementType::Class(_)
                        | ElementType::SzArray(_)
                ) && !matches!(
                    elem_ty,
                    ElementType::GenericInst {
                        is_value_type: false,
                        ..
                    }
                );
                if is_value_type {
                    let mv = default_value_for_element_type(&elem_ty);
                    if let HeapObject::Lazy {
                        state: st_mut,
                        value: val_mut,
                        ..
                    } = self.state.heap.get_mut(lazy_ref)?
                    {
                        *st_mut = LazyState::Created;
                        *val_mut = mv;
                    }
                    self.state.lazy_owners.remove(&lazy_ref);
                    self.threads.complete_lazy(lazy_ref);
                    current_frame_mut(call_stack)?.push(Value::from_managed(mv))?;
                    return Ok(true);
                }

                // No parameterless constructor found for reference type T.
                self.state.lazy_owners.remove(&lazy_ref);
                self.threads.complete_lazy(lazy_ref);
                self.throw_builtin_with_message(
                    call_stack,
                    BuiltInExceptionKind::MissingMethodException,
                    Some("No parameterless constructor defined for type."),
                )?;
                Ok(true)
            }
            _ => Ok(false),
        }
    }

    #[allow(clippy::too_many_lines)]
    fn compare_with_custom_comparer_or_throw(
        &mut self,
        call_stack: &mut Vec<CallFrame>,
        comparer: Option<GcRef>,
        lhs: ManagedValue,
        rhs: ManagedValue,
    ) -> Result<Option<core::cmp::Ordering>> {
        if is_builtin_comparer(&self.state.heap, comparer) {
            let ord = compare_managed_values_with_comparer(&self.state.heap, comparer, lhs, rhs)?;
            return Ok(Some(ord));
        }
        let Some(cmp_ref) = comparer else {
            let ord = compare_managed_values_with_comparer(&self.state.heap, None, lhs, rhs)?;
            return Ok(Some(ord));
        };

        // Resolve either a `Comparer<T>` delegate (`Comparison<T>`) or a user `IComparer<T>.Compare(x, y)`.
        let (method_token, args, type_args, method_args) = match self.state.heap.get(cmp_ref)? {
            HeapObject::Comparer {
                comparison: Some(del_ref),
                ..
            } => {
                let (_, bound_target, method_handle) = self.state.heap.get_delegate(*del_ref)?;
                let target = self
                    .state
                    .method_targets
                    .get(usize::try_from(method_handle.raw()).unwrap_or(usize::MAX))
                    .cloned()
                    .ok_or_else(|| {
                        ForgeError::runtime(
                            531,
                            format!("unresolved Comparison<T> delegate target {method_handle}"),
                        )
                    })?;
                let callee_has_this = self
                    .ensure_compiled(target.method_token)?
                    .signature
                    .has_this;
                let mut f_args = Vec::with_capacity(2 + usize::from(callee_has_this));
                if callee_has_this {
                    f_args.push(bound_target.map_or(Value::Null, Value::ObjectRef));
                }
                f_args.push(Value::from_managed(lhs));
                f_args.push(Value::from_managed(rhs));
                (
                    target.method_token,
                    f_args,
                    target.type_args,
                    target.method_args,
                )
            }
            HeapObject::Instance { type_id, .. } => {
                let ty_id = *type_id;
                let method_tok = self
                    .state
                    .types
                    .resolve_external_interface_method(ty_id, TypeId::ICOMPARER_OF_T, "Compare", 2)
                    .ok_or_else(|| {
                        ForgeError::runtime(
                            531,
                            format!("IComparer<T> implementation {ty_id} missing Compare(T, T)"),
                        )
                    })?;
                let t_args = self.state.types.get(ty_id)?.generic_type_args.clone();
                (
                    method_tok,
                    vec![
                        Value::ObjectRef(cmp_ref),
                        Value::from_managed(lhs),
                        Value::from_managed(rhs),
                    ],
                    t_args,
                    Vec::new(),
                )
            }
            _ => {
                let ord = compare_managed_values_with_comparer(&self.state.heap, None, lhs, rhs)?;
                return Ok(Some(ord));
            }
        };

        let frame = self.prepare_frame_with_generics(method_token, args, type_args, method_args)?;
        let mut mini_stack = vec![frame];
        let mut mini_unwind = Vec::new();
        let mut mini_constrained = None;
        let mut mini_unhandled = None;
        // Temporarily suppress automatic GC sweeps while executing the nested comparer frame
        // so outer `call_stack` roots remain live without duplicating root enumeration.
        self.state.active_worker_threads = self.state.active_worker_threads.saturating_add(1);
        let res = {
            let mut mini_exec = StepExec::new(
                self.pes,
                self.metadatas,
                self.config,
                self.state,
                self.monitors,
                self.thread_ids,
                self.threads,
                self.thread_id,
                &mut mini_unwind,
                &mut mini_constrained,
                &mut mini_unhandled,
                None,
            );
            let mut steps: u64 = 0;
            loop {
                steps += 1;
                if steps > mini_exec.config.max_steps {
                    break Err(ForgeError::runtime(
                        515,
                        "custom IComparer<T>.Compare exceeded instruction budget",
                    ));
                }
                let Some(top_frame) = mini_stack.last() else {
                    break Ok(None);
                };
                let cur_pc = top_frame.pc();
                let cur_tok = top_frame.method_token();
                let inst_opt = mini_exec
                    .ensure_compiled(cur_tok)?
                    .instructions
                    .get(cur_pc)
                    .copied();
                let Some(compiled_inst) = inst_opt else {
                    break Err(ForgeError::runtime(
                        515,
                        "custom IComparer<T>.Compare PC out of bounds",
                    ));
                };
                if let Some(f) = mini_stack.last_mut() {
                    f.set_last_inst_offset(compiled_inst.decoded.offset);
                    f.set_pc(cur_pc + 1);
                }
                match mini_exec.step_instruction(&mut mini_stack, cur_pc, compiled_inst) {
                    Ok(StepOutcome::Continue) => {}
                    Ok(StepOutcome::Returned(ret)) => break Ok(ret),
                    Ok(_) => {
                        break Err(ForgeError::runtime(
                            515,
                            "custom IComparer<T>.Compare cannot perform blocking/spawn operations",
                        ));
                    }
                    Err(e) => break Err(e),
                }
            }
        };
        self.state.active_worker_threads = self.state.active_worker_threads.saturating_sub(1);

        if let Some(ex_ref) = mini_unhandled {
            self.dispatch_managed_exception(call_stack, ex_ref)?;
            return Ok(None);
        }
        let ret_val = res?;
        let cmp_i32 = match ret_val {
            Some(Value::I32(n)) => n,
            _ => 0,
        };
        Ok(Some(cmp_i32.cmp(&0)))
    }

    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    fn try_dispatch_sorted_dict_custom_comparer(
        &mut self,
        call_stack: &mut Vec<CallFrame>,
        dict_ref: GcRef,
        comparer: Option<GcRef>,
        method_name: &str,
        key_type: &ElementType,
        val_type: &ElementType,
        sig: &MethodSig,
        args: &[CoreValue],
    ) -> Result<bool> {
        let mut search_key = |this: &mut Self,
                              key: ManagedValue|
         -> Result<Option<core::result::Result<usize, usize>>> {
            let entries: Vec<ManagedValue> = this
                .state
                .heap
                .sorted_dictionary_entries(dict_ref)?
                .iter()
                .map(|&(k, _)| k)
                .collect();
            let mut lo = 0usize;
            let mut hi = entries.len();
            while lo < hi {
                let mid = lo + (hi - lo) / 2;
                let Some(ord) = this.compare_with_custom_comparer_or_throw(
                    call_stack,
                    comparer,
                    entries[mid],
                    key,
                )?
                else {
                    return Ok(None);
                };
                match ord {
                    core::cmp::Ordering::Less => lo = mid + 1,
                    core::cmp::Ordering::Greater => hi = mid,
                    core::cmp::Ordering::Equal => return Ok(Some(Ok(mid))),
                }
            }
            Ok(Some(Err(lo)))
        };

        match (method_name, sig.params.len()) {
            ("Add", 2) => {
                let key = args[0].into_managed(key_type)?;
                if key.is_null() {
                    self.throw_builtin_with_message(
                        call_stack,
                        BuiltInExceptionKind::ArgumentNullException,
                        Some("Value cannot be null. (Parameter 'key')"),
                    )?;
                    return Ok(true);
                }
                let val = args[1].into_managed(val_type)?;
                let Some(pos_res) = search_key(self, key)? else {
                    return Ok(true);
                };
                match pos_res {
                    Ok(_) => self.throw_builtin_with_message(
                        call_stack,
                        BuiltInExceptionKind::ArgumentException,
                        Some("An item with the same key has already been added."),
                    )?,
                    Err(pos) => {
                        self.state
                            .heap
                            .sorted_dictionary_entries_mut(dict_ref)?
                            .insert(pos, (key, val));
                    }
                }
                Ok(true)
            }
            ("set_Item", 2) => {
                let key = args[0].into_managed(key_type)?;
                if key.is_null() {
                    self.throw_builtin_with_message(
                        call_stack,
                        BuiltInExceptionKind::ArgumentNullException,
                        Some("Value cannot be null. (Parameter 'key')"),
                    )?;
                    return Ok(true);
                }
                let val = args[1].into_managed(val_type)?;
                let Some(pos_res) = search_key(self, key)? else {
                    return Ok(true);
                };
                match pos_res {
                    Ok(idx) => {
                        self.state.heap.sorted_dictionary_entries_mut(dict_ref)?[idx].1 = val;
                    }
                    Err(pos) => {
                        self.state
                            .heap
                            .sorted_dictionary_entries_mut(dict_ref)?
                            .insert(pos, (key, val));
                    }
                }
                Ok(true)
            }
            ("get_Item", 1) => {
                let key = args[0].into_managed(key_type)?;
                if key.is_null() {
                    self.throw_builtin_with_message(
                        call_stack,
                        BuiltInExceptionKind::ArgumentNullException,
                        Some("Value cannot be null. (Parameter 'key')"),
                    )?;
                    return Ok(true);
                }
                let Some(pos_res) = search_key(self, key)? else {
                    return Ok(true);
                };
                match pos_res {
                    Ok(idx) => {
                        let v = self.state.heap.sorted_dictionary_entries(dict_ref)?[idx].1;
                        current_frame_mut(call_stack)?.push(Value::from_managed(v))?;
                    }
                    Err(_) => self.throw_builtin_with_message(
                        call_stack,
                        BuiltInExceptionKind::KeyNotFoundException,
                        Some("The given key was not present in the dictionary."),
                    )?,
                }
                Ok(true)
            }
            ("ContainsKey", 1) => {
                let key = args[0].into_managed(key_type)?;
                if key.is_null() {
                    self.throw_builtin_with_message(
                        call_stack,
                        BuiltInExceptionKind::ArgumentNullException,
                        Some("Value cannot be null. (Parameter 'key')"),
                    )?;
                    return Ok(true);
                }
                let Some(pos_res) = search_key(self, key)? else {
                    return Ok(true);
                };
                current_frame_mut(call_stack)?.push(Value::I32(i32::from(pos_res.is_ok())))?;
                Ok(true)
            }
            ("Remove", 1) => {
                let key = args[0].into_managed(key_type)?;
                if key.is_null() {
                    self.throw_builtin_with_message(
                        call_stack,
                        BuiltInExceptionKind::ArgumentNullException,
                        Some("Value cannot be null. (Parameter 'key')"),
                    )?;
                    return Ok(true);
                }
                let Some(pos_res) = search_key(self, key)? else {
                    return Ok(true);
                };
                let removed = match pos_res {
                    Ok(idx) => {
                        let _ = self
                            .state
                            .heap
                            .sorted_dictionary_entries_mut(dict_ref)?
                            .remove(idx);
                        true
                    }
                    Err(_) => false,
                };
                current_frame_mut(call_stack)?.push(Value::I32(i32::from(removed)))?;
                Ok(true)
            }
            ("TryGetValue", 2) => {
                let key = args[0].into_managed(key_type)?;
                if key.is_null() {
                    self.throw_builtin_with_message(
                        call_stack,
                        BuiltInExceptionKind::ArgumentNullException,
                        Some("Value cannot be null. (Parameter 'key')"),
                    )?;
                    return Ok(true);
                }
                let out_target = args[1].expect_byref("SortedDictionary.TryGetValue(K, out V)")?;
                let Some(pos_res) = search_key(self, key)? else {
                    return Ok(true);
                };
                let (found, val) = match pos_res {
                    Ok(idx) => (
                        true,
                        self.state.heap.sorted_dictionary_entries(dict_ref)?[idx].1,
                    ),
                    Err(_) => (false, default_value_for_element_type(val_type)),
                };
                let outcome = self.run_corelib(call_stack, |ctx| {
                    ctx.store_byref(out_target, CoreValue::from_managed(val))?;
                    Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(i32::from(
                        found,
                    )))))
                })?;
                let _ = self.apply_corelib_outcome(call_stack, outcome)?;
                Ok(true)
            }
            _ => Ok(false),
        }
    }

    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    fn try_dispatch_sorted_set_custom_comparer(
        &mut self,
        call_stack: &mut Vec<CallFrame>,
        set_ref: GcRef,
        comparer: Option<GcRef>,
        method_name: &str,
        elem_type: &ElementType,
        sig: &MethodSig,
        args: &[CoreValue],
    ) -> Result<bool> {
        let mut search_item = |this: &mut Self,
                               needle: ManagedValue|
         -> Result<Option<core::result::Result<usize, usize>>> {
            let items: Vec<ManagedValue> = this.state.heap.sorted_set_items(set_ref)?.1.to_vec();
            let mut lo = 0usize;
            let mut hi = items.len();
            while lo < hi {
                let mid = lo + (hi - lo) / 2;
                let Some(ord) = this.compare_with_custom_comparer_or_throw(
                    call_stack, comparer, items[mid], needle,
                )?
                else {
                    return Ok(None);
                };
                match ord {
                    core::cmp::Ordering::Less => lo = mid + 1,
                    core::cmp::Ordering::Greater => hi = mid,
                    core::cmp::Ordering::Equal => return Ok(Some(Ok(mid))),
                }
            }
            Ok(Some(Err(lo)))
        };

        match (method_name, sig.params.len()) {
            ("Add", 1) => {
                let item = args[0].into_managed(elem_type)?;
                let Some(pos_res) = search_item(self, item)? else {
                    return Ok(true);
                };
                let added = match pos_res {
                    Ok(_) => false,
                    Err(pos) => {
                        self.state
                            .heap
                            .sorted_set_items_mut(set_ref)?
                            .1
                            .insert(pos, item);
                        true
                    }
                };
                current_frame_mut(call_stack)?.push(Value::I32(i32::from(added)))?;
                Ok(true)
            }
            ("Remove", 1) => {
                let item = args[0].into_managed(elem_type)?;
                let Some(pos_res) = search_item(self, item)? else {
                    return Ok(true);
                };
                let removed = match pos_res {
                    Ok(idx) => {
                        let _ = self.state.heap.sorted_set_items_mut(set_ref)?.1.remove(idx);
                        true
                    }
                    Err(_) => false,
                };
                current_frame_mut(call_stack)?.push(Value::I32(i32::from(removed)))?;
                Ok(true)
            }
            ("Contains", 1) => {
                let item = args[0].into_managed(elem_type)?;
                let Some(pos_res) = search_item(self, item)? else {
                    return Ok(true);
                };
                current_frame_mut(call_stack)?.push(Value::I32(i32::from(pos_res.is_ok())))?;
                Ok(true)
            }
            ("GetViewBetween", 2) => {
                let lower = args[0].into_managed(elem_type)?;
                let upper = args[1].into_managed(elem_type)?;
                let Some(lu_ord) =
                    self.compare_with_custom_comparer_or_throw(call_stack, comparer, lower, upper)?
                else {
                    return Ok(true);
                };
                if lu_ord == core::cmp::Ordering::Greater {
                    self.throw_builtin_with_message(
                        call_stack,
                        BuiltInExceptionKind::ArgumentException,
                        Some("Lower bound is greater than upper bound."),
                    )?;
                    return Ok(true);
                }
                let (set_ty, elem_kind, _, _) = self.state.heap.sorted_set_info(set_ref)?;
                let items = self.state.heap.sorted_set_items(set_ref)?.1.to_vec();
                let mut sub = Vec::new();
                for it in items {
                    let Some(c_lo) = self
                        .compare_with_custom_comparer_or_throw(call_stack, comparer, it, lower)?
                    else {
                        return Ok(true);
                    };
                    if c_lo == core::cmp::Ordering::Less {
                        continue;
                    }
                    let Some(c_hi) = self
                        .compare_with_custom_comparer_or_throw(call_stack, comparer, it, upper)?
                    else {
                        return Ok(true);
                    };
                    if c_hi != core::cmp::Ordering::Greater {
                        sub.push(it);
                    }
                }
                self.maybe_collect_garbage(call_stack, &[set_ref])?;
                let view_ref = self
                    .state
                    .heap
                    .alloc_sorted_set(set_ty, elem_kind, comparer)?;
                *self.state.heap.sorted_set_items_mut(view_ref)?.1 = sub;
                current_frame_mut(call_stack)?.push(Value::ObjectRef(view_ref))?;
                Ok(true)
            }
            _ => Ok(false),
        }
    }

    #[allow(clippy::too_many_lines)]
    fn try_dispatch_generic_collection_interface(
        &mut self,
        call_stack: &mut Vec<CallFrame>,
        method_name: &str,
        elem_ty: &ElementType,
        sig: &MethodSig,
    ) -> Result<bool> {
        if !sig.has_this {
            return Ok(false);
        }
        match (method_name, sig.params.len()) {
            ("get_Count", 0) => {
                let recv = current_frame_mut(call_stack)?.pop()?;
                let Some(obj_ref) = self.expect_non_null_or_throw(call_stack, recv, "get_Count")?
                else {
                    return Ok(true);
                };
                let count = match self.state.heap.get(obj_ref)? {
                    HeapObject::List { items, .. }
                    | HeapObject::HashSet { items, .. }
                    | HeapObject::SortedSet { items, .. }
                    | HeapObject::FrozenSet { items, .. }
                    | HeapObject::Stack { items, .. }
                    | HeapObject::ImmutableArrayBuilder { items, .. }
                    | HeapObject::ImmutableList { items, .. }
                    | HeapObject::ImmutableListBuilder { items, .. }
                    | HeapObject::ConcurrentBag { items, .. } => items.len(),
                    HeapObject::LinkedList { count, .. }
                    | HeapObject::ArraySegment { count, .. } => *count,
                    HeapObject::ImmutableArray { backing, .. } => match *backing {
                        Some(arr_ref) => self.state.heap.array_info(arr_ref)?.1,
                        None => 0,
                    },
                    HeapObject::Queue { items, .. }
                    | HeapObject::ConcurrentQueue { items, .. }
                    | HeapObject::BlockingCollection { items, .. } => items.len(),
                    HeapObject::Array { elements, .. } => elements.len(),
                    HeapObject::Dictionary { entries, .. }
                    | HeapObject::SortedDictionary { entries, .. }
                    | HeapObject::OrderedDictionary { entries, .. }
                    | HeapObject::FrozenDictionary { entries, .. }
                    | HeapObject::ImmutableDictionary { entries, .. }
                    | HeapObject::ImmutableDictionaryBuilder { entries, .. } => entries.len(),
                    HeapObject::ConcurrentDictionary { entries, .. } => entries.len(),
                    HeapObject::RegexMatchCollection { matches } => matches.len(),
                    HeapObject::RegexGroupCollection { groups } => groups.len(),
                    _ => return Ok(false),
                };
                let count_i32 = i32::try_from(count).unwrap_or(i32::MAX);
                current_frame_mut(call_stack)?.push(Value::I32(count_i32))?;
                Ok(true)
            }
            ("Contains", 1) => {
                let (receiver, core_args) = pop_core_receiver_and_args(call_stack, 1)?;
                let CoreValue::ObjectRef(obj_ref) = receiver else {
                    if receiver == CoreValue::Null {
                        self.throw_builtin(
                            call_stack,
                            BuiltInExceptionKind::NullReferenceException,
                        )?;
                        return Ok(true);
                    }
                    return Ok(false);
                };
                let outcome = match self.state.heap.get(obj_ref)? {
                    HeapObject::List { .. } => self.run_corelib(call_stack, |ctx| {
                        dispatch_list_method(ctx, "Contains", elem_ty, sig, receiver, &core_args)
                    })?,
                    HeapObject::HashSet { .. } => self.run_corelib(call_stack, |ctx| {
                        dispatch_hash_set_method(
                            ctx, "Contains", elem_ty, sig, receiver, &core_args,
                        )
                    })?,
                    HeapObject::SortedSet { .. } => self.run_corelib(call_stack, |ctx| {
                        dispatch_sorted_set_method(
                            ctx, "Contains", elem_ty, sig, receiver, &core_args,
                        )
                    })?,
                    HeapObject::LinkedList { .. } => self.run_corelib(call_stack, |ctx| {
                        dispatch_linked_list_method(
                            ctx, "Contains", elem_ty, sig, receiver, &core_args,
                        )
                    })?,
                    HeapObject::Queue { .. } => self.run_corelib(call_stack, |ctx| {
                        dispatch_queue_method(ctx, "Contains", elem_ty, sig, receiver, &core_args)
                    })?,
                    HeapObject::Stack { .. } => self.run_corelib(call_stack, |ctx| {
                        dispatch_stack_method(ctx, "Contains", elem_ty, sig, receiver, &core_args)
                    })?,
                    HeapObject::Array { .. } => {
                        let needle = core_args[0].into_managed(elem_ty)?;
                        let found = match self.state.heap.get(obj_ref)? {
                            HeapObject::Array { elements, .. } => {
                                elements.iter_managed().any(|it| {
                                    managed_values_equal_with_types(
                                        &self.state.heap,
                                        &self.state.types,
                                        it,
                                        needle,
                                    )
                                })
                            }
                            _ => false,
                        };
                        CoreLibOutcome::Returned(Some(CoreValue::I32(i32::from(found))))
                    }
                    _ => return Ok(false),
                };
                self.apply_corelib_outcome(call_stack, outcome)
            }
            ("get_Item", 1) => {
                let (receiver, core_args) = pop_core_receiver_and_args(call_stack, 1)?;
                let CoreValue::ObjectRef(obj_ref) = receiver else {
                    if receiver == CoreValue::Null {
                        self.throw_builtin(
                            call_stack,
                            BuiltInExceptionKind::NullReferenceException,
                        )?;
                        return Ok(true);
                    }
                    return Ok(false);
                };
                let outcome = match self.state.heap.get(obj_ref)? {
                    HeapObject::List { .. } => self.run_corelib(call_stack, |ctx| {
                        dispatch_list_method(ctx, "get_Item", elem_ty, sig, receiver, &core_args)
                    })?,
                    HeapObject::Array { .. } => {
                        let idx = core_args[0].expect_i32("IList<T>.get_Item")?;
                        let Ok(u) = usize::try_from(idx) else {
                            return self.apply_corelib_outcome(
                                call_stack,
                                CoreLibOutcome::throw(
                                    BuiltInExceptionKind::ArgumentOutOfRangeException,
                                ),
                            );
                        };
                        match self.state.heap.get_array_element(obj_ref, u) {
                            Ok((_, mv)) => {
                                CoreLibOutcome::Returned(Some(CoreValue::from_managed(mv)))
                            }
                            Err(_) => CoreLibOutcome::throw(
                                BuiltInExceptionKind::ArgumentOutOfRangeException,
                            ),
                        }
                    }
                    HeapObject::ImmutableArray { backing, .. } => {
                        let Some(arr_ref) = *backing else {
                            return self.apply_corelib_outcome(
                                call_stack,
                                CoreLibOutcome::throw(BuiltInExceptionKind::NullReferenceException),
                            );
                        };
                        let idx = core_args[0].expect_i32("IReadOnlyList<T>.get_Item")?;
                        let Ok(u) = usize::try_from(idx) else {
                            return self.apply_corelib_outcome(
                                call_stack,
                                CoreLibOutcome::throw(
                                    BuiltInExceptionKind::IndexOutOfRangeException,
                                ),
                            );
                        };
                        match self.state.heap.get_array_element(arr_ref, u) {
                            Ok((_, mv)) => {
                                CoreLibOutcome::Returned(Some(CoreValue::from_managed(mv)))
                            }
                            Err(_) => CoreLibOutcome::throw(
                                BuiltInExceptionKind::IndexOutOfRangeException,
                            ),
                        }
                    }
                    HeapObject::ImmutableList { items, .. }
                    | HeapObject::ImmutableListBuilder { items, .. }
                    | HeapObject::ImmutableArrayBuilder { items, .. } => {
                        let idx = core_args[0].expect_i32("IReadOnlyList<T>.get_Item")?;
                        let Ok(u) = usize::try_from(idx) else {
                            return self.apply_corelib_outcome(
                                call_stack,
                                CoreLibOutcome::throw(
                                    BuiltInExceptionKind::ArgumentOutOfRangeException,
                                ),
                            );
                        };
                        match items.get(u).copied() {
                            Some(mv) => CoreLibOutcome::Returned(Some(CoreValue::from_managed(mv))),
                            None => CoreLibOutcome::throw(
                                BuiltInExceptionKind::ArgumentOutOfRangeException,
                            ),
                        }
                    }
                    HeapObject::RegexMatchCollection { .. } => {
                        self.run_corelib(call_stack, |ctx| {
                            dispatch_instance_method(
                                ctx,
                                "System.Text.RegularExpressions",
                                "MatchCollection",
                                "get_Item",
                                sig,
                                receiver,
                                &core_args,
                            )
                        })?
                    }
                    _ => return Ok(false),
                };
                self.apply_corelib_outcome(call_stack, outcome)
            }
            _ => Ok(false),
        }
    }

    fn execute_initobj(
        &mut self,
        call_stack: &mut [CallFrame],
        token: MetadataToken,
        offset: usize,
    ) -> Result<()> {
        let asm_idx = self.current_asm_idx(call_stack);
        let (addr, type_args, method_args) = {
            let frame = current_frame_mut(call_stack)?;
            let addr = frame.pop()?;
            (
                addr,
                frame.type_args().to_vec(),
                frame.method_args().to_vec(),
            )
        };
        let elem_ty = self
            .state
            .types
            .resolve_type_token_to_element_type_in_assemblies(
                asm_idx,
                token,
                self.metadatas,
                &type_args,
                &method_args,
            )?;
        let default_val = self.default_value_for_element_type_alloc(&elem_ty)?;
        self.write_managed_address(call_stack, addr, default_val, offset)
    }

    fn resolve_function_token(
        &mut self,
        call_stack: &[CallFrame],
        token: MetadataToken,
        offset: usize,
    ) -> Result<ResolvedMethodTarget> {
        let asm_idx = self.current_asm_idx(call_stack);
        match token.table() {
            Some(TableId::MethodDef) => Ok(ResolvedMethodTarget {
                method_token: scope_token(asm_idx, token)?,
                type_args: Vec::new(),
                method_args: Vec::new(),
            }),
            Some(TableId::MethodSpec) => self.resolve_method_spec(call_stack, token, offset),
            Some(TableId::MemberRef) => {
                let member_ref = self.metadatas[asm_idx].member_ref(token.row_index())?;
                let sig = MethodSig::parse(member_ref.signature)?;
                let (cur_type_args, cur_method_args) = call_stack.last().map_or_else(
                    || (Vec::new(), Vec::new()),
                    |f| (f.type_args().to_vec(), f.method_args().to_vec()),
                );
                let owner_id = self
                    .state
                    .types
                    .resolve_type_token_in_context_in_assemblies(
                        asm_idx,
                        member_ref.class,
                        self.metadatas,
                        &cur_type_args,
                        &cur_method_args,
                    )?;
                let method_token = self
                    .state
                    .types
                    .find_method_on_type(owner_id, member_ref.name, &sig)
                    .ok_or_else(|| {
                        ForgeError::runtime(
                            531,
                            format!(
                                "cannot resolve function pointer target `{}` on {owner_id}",
                                member_ref.name
                            ),
                        )
                        .with_context(format!("token={token}, offset=0x{offset:04X}"))
                    })?;
                let type_args = self.state.types.get(owner_id)?.generic_type_args.clone();
                Ok(ResolvedMethodTarget {
                    method_token,
                    type_args,
                    method_args: Vec::new(),
                })
            }
            _ => Err(ForgeError::runtime(
                530,
                format!("unsupported ldftn/ldvirtftn metadata token {token}"),
            )
            .with_context(format!("offset=0x{offset:04X}"))),
        }
    }

    fn resolve_method_spec(
        &mut self,
        call_stack: &[CallFrame],
        token: MetadataToken,
        offset: usize,
    ) -> Result<ResolvedMethodTarget> {
        let asm_idx = self.current_asm_idx(call_stack);
        let row = self.metadatas[asm_idx].method_spec(token.row_index())?;
        let ms_sig = MethodSpecSig::parse(row.instantiation)?;
        let (cur_type_args, cur_method_args) = call_stack.last().map_or_else(
            || (Vec::new(), Vec::new()),
            |f| (f.type_args().to_vec(), f.method_args().to_vec()),
        );
        let mut callee_method_args = Vec::with_capacity(ms_sig.type_args.len());
        for arg in &ms_sig.type_args {
            let canon = self
                .state
                .types
                .canonicalize_element_type(asm_idx, arg, self.metadatas)?;
            callee_method_args.push(substitute_element_type(
                &canon,
                &cur_type_args,
                &cur_method_args,
            )?);
        }

        match row.method.table() {
            Some(TableId::MethodDef) => Ok(ResolvedMethodTarget {
                method_token: scope_token(asm_idx, row.method)?,
                type_args: Vec::new(),
                method_args: callee_method_args,
            }),
            Some(TableId::MemberRef) => {
                let mut base = self.resolve_function_token(call_stack, row.method, offset)?;
                base.method_args = callee_method_args;
                Ok(base)
            }
            _ => Err(ForgeError::runtime(
                530,
                format!(
                    "unsupported MethodSpec underlying method token {}",
                    row.method
                ),
            )
            .with_context(format!("token={token}, offset=0x{offset:04X}"))),
        }
    }

    fn intern_method_target(&mut self, target: ResolvedMethodTarget) -> Result<MethodHandle> {
        if let Some(&existing) = self.state.method_target_cache.get(&target) {
            return Ok(existing);
        }
        let idx = u32::try_from(self.state.method_targets.len()).map_err(|_| {
            ForgeError::runtime(531, "delegate method handle table exceeded u32 capacity")
        })?;
        let handle = MethodHandle::from_raw(idx);
        self.state.method_targets.push(target.clone());
        self.state.method_target_cache.insert(target, handle);
        Ok(handle)
    }

    fn prepare_frame(&mut self, token: MetadataToken, args: Vec<Value>) -> Result<CallFrame> {
        self.prepare_frame_with_generics(token, args, Vec::new(), Vec::new())
    }

    fn prepare_frame_with_generics(
        &mut self,
        token: MetadataToken,
        args: Vec<Value>,
        type_args: Vec<ElementType>,
        method_args: Vec<ElementType>,
    ) -> Result<CallFrame> {
        let compiled = self.ensure_compiled(token)?.clone();
        let expected_generic_count =
            usize::try_from(compiled.signature.generic_param_count).unwrap_or(usize::MAX);
        if expected_generic_count != method_args.len() {
            return Err(ForgeError::runtime(
                533,
                format!(
                    "generic arity mismatch invoking {}: expected {expected_generic_count} method type args, got {}",
                    compiled.name,
                    method_args.len()
                ),
            )
            .with_context(format!("token={token}")));
        }

        let expected_len =
            compiled.signature.params.len() + usize::from(compiled.signature.has_this);
        if args.len() != expected_len {
            return Err(ForgeError::runtime(
                534,
                format!(
                    "argument count mismatch invoking {}: expected {expected_len}, got {}",
                    compiled.name,
                    args.len()
                ),
            )
            .with_context(format!("token={token}")));
        }

        let param_slice = if compiled.signature.has_this {
            match args[0] {
                Value::ObjectRef(_)
                | Value::Null
                | Value::LocalRef(_)
                | Value::ArgRef(_)
                | Value::FrameLocalRef(_, _)
                | Value::FrameArgRef(_, _)
                | Value::FieldRef(_, _)
                | Value::StaticFieldRef(_, _)
                | Value::ArrayElemRef(_, _) => &args[1..],
                other => {
                    return Err(ForgeError::runtime(
                        535,
                        format!(
                            "instance method {} requires object or value-type receiver `this`, found {other}",
                            compiled.name
                        ),
                    )
                    .with_context(format!("token={token}")));
                }
            }
        } else {
            &args[..]
        };

        for (idx, (arg, raw_ty)) in param_slice
            .iter()
            .zip(&compiled.signature.params)
            .enumerate()
        {
            let expected_ty = substitute_element_type(raw_ty, &type_args, &method_args)?;
            if !arg.is_compatible_with(&expected_ty) {
                return Err(ForgeError::runtime(
                    535,
                    format!(
                        "argument {idx} type mismatch invoking {}: value {arg} incompatible with {expected_ty:?}",
                        compiled.name
                    ),
                )
                .with_context(format!("token={token}")));
            }
        }

        let return_type =
            substitute_element_type(&compiled.signature.return_type, &type_args, &method_args)?;

        let mut local_defaults = Vec::with_capacity(compiled.local_types.len());
        for raw_local_ty in &compiled.local_types {
            let sub_ty = substitute_element_type(raw_local_ty, &type_args, &method_args)?;
            local_defaults.push(self.default_value_for_element_type_alloc(&sub_ty)?);
        }

        let (callee_asm_idx, _) = unscope_token(token, self.metadatas.len());
        let resolved_clauses = resolve_clauses_in_assemblies(
            callee_asm_idx,
            &compiled.exception_clauses,
            &mut self.state.types,
            self.metadatas,
            &type_args,
            &method_args,
        )?;

        Ok(CallFrame::new(
            compiled.token,
            compiled.name,
            args,
            local_defaults,
            compiled.max_stack,
        )
        .with_has_this(compiled.signature.has_this)
        .with_context(type_args, method_args, return_type, resolved_clauses))
    }

    fn compiled_method(&self, token: MetadataToken) -> Result<&CompiledMethod> {
        self.state.compiled_method(token)
    }

    fn ensure_compiled(&mut self, token: MetadataToken) -> Result<&CompiledMethod> {
        self.state.ensure_compiled(self.pes, self.metadatas, token)
    }

    fn execute_thread_newobj(
        &mut self,
        call_stack: &mut Vec<CallFrame>,
        offset: usize,
    ) -> Result<()> {
        let start_val = current_frame_mut(call_stack)?.pop()?;
        let del_ref = match start_val {
            Value::Null => {
                return self.throw_builtin_with_message(
                    call_stack,
                    BuiltInExceptionKind::ArgumentNullException,
                    Some("Value cannot be null. (Parameter 'start')"),
                );
            }
            Value::ObjectRef(r) => r,
            other => {
                return Err(ForgeError::runtime(
                    509,
                    format!("Thread..ctor(ThreadStart) expected delegate, found {other}"),
                )
                .with_context(format!("offset=0x{offset:04X}")));
            }
        };
        let _ = self.state.heap.get_delegate(del_ref)?;
        let tid = self.thread_ids.allocate()?;
        self.maybe_collect_garbage(call_stack, &[del_ref])?;
        let thread_ref = self.state.heap.alloc_instance(
            TypeId::THREAD,
            vec![
                ManagedValue::I32(tid.raw().cast_signed()),
                ManagedValue::Object(del_ref),
            ],
        )?;
        self.threads.register_thread(tid);
        self.state.thread_objects.insert(tid, thread_ref);
        current_frame_mut(call_stack)?.push(Value::ObjectRef(thread_ref))
    }

    fn try_dispatch_thread_instance(
        &mut self,
        call_stack: &mut Vec<CallFrame>,
        method_name: &str,
        sig: &MethodSig,
        offset: usize,
    ) -> Result<bool> {
        if !sig.params.is_empty() {
            return Ok(false);
        }
        match method_name {
            "Start" => {
                let recv = current_frame_mut(call_stack)?.pop()?;
                let Some(thread_ref) =
                    self.expect_non_null_or_throw(call_stack, recv, "Thread.Start")?
                else {
                    return Ok(true);
                };
                let tid = self.read_thread_id_field(thread_ref, offset)?;
                let del_mv = self.state.heap.get_field(thread_ref, 1)?;
                let ManagedValue::Object(del_ref) = del_mv else {
                    return Err(ForgeError::runtime(
                        576,
                        format!("Thread {tid} missing start delegate"),
                    ));
                };
                if !self.threads.try_start_thread(tid) {
                    self.throw_builtin_with_message(
                        call_stack,
                        BuiltInExceptionKind::InvalidOperationException,
                        Some("Thread is running or terminated; it can not restart."),
                    )?;
                    return Ok(true);
                }
                self.state.active_worker_threads =
                    self.state.active_worker_threads.saturating_add(1);
                self.state
                    .pinned_worker_roots
                    .insert(tid, vec![thread_ref, del_ref]);
                self.pending_step_override = Some(StepOutcome::SpawnThread {
                    thread_id: tid,
                    delegate_ref: del_ref,
                });
                Ok(true)
            }
            "Join" => {
                let recv = current_frame_mut(call_stack)?.pop()?;
                let Some(thread_ref) =
                    self.expect_non_null_or_throw(call_stack, recv, "Thread.Join")?
                else {
                    return Ok(true);
                };
                let tid = self.read_thread_id_field(thread_ref, offset)?;
                self.pending_step_override = Some(StepOutcome::Block(BlockingAction::ThreadJoin {
                    target_thread_id: tid,
                }));
                Ok(true)
            }
            "get_ManagedThreadId" => {
                let recv = current_frame_mut(call_stack)?.pop()?;
                let Some(thread_ref) =
                    self.expect_non_null_or_throw(call_stack, recv, "Thread.ManagedThreadId")?
                else {
                    return Ok(true);
                };
                let tid = self.read_thread_id_field(thread_ref, offset)?;
                current_frame_mut(call_stack)?.push(Value::I32(tid.raw().cast_signed()))?;
                Ok(true)
            }
            "get_IsAlive" => {
                let recv = current_frame_mut(call_stack)?.pop()?;
                let Some(thread_ref) =
                    self.expect_non_null_or_throw(call_stack, recv, "Thread.IsAlive")?
                else {
                    return Ok(true);
                };
                let tid = self.read_thread_id_field(thread_ref, offset)?;
                let alive = self.threads.is_thread_alive(tid);
                current_frame_mut(call_stack)?.push(Value::I32(i32::from(alive)))?;
                Ok(true)
            }
            _ => Ok(false),
        }
    }

    fn try_dispatch_thread_static(
        &mut self,
        call_stack: &mut Vec<CallFrame>,
        method_name: &str,
        sig: &MethodSig,
        offset: usize,
    ) -> Result<bool> {
        match (method_name, sig.params.as_slice()) {
            ("get_CurrentThread", []) => {
                let tid = self.thread_id;
                let existing = self
                    .state
                    .thread_objects
                    .get(&tid)
                    .copied()
                    .filter(|&r| self.state.heap.is_live(r));
                let thread_ref = if let Some(r) = existing {
                    r
                } else {
                    self.maybe_collect_garbage(call_stack, &[])?;
                    let r = self.state.heap.alloc_instance(
                        TypeId::THREAD,
                        vec![
                            ManagedValue::I32(tid.raw().cast_signed()),
                            ManagedValue::Null,
                        ],
                    )?;
                    self.state.thread_objects.insert(tid, r);
                    r
                };
                current_frame_mut(call_stack)?.push(Value::ObjectRef(thread_ref))?;
                Ok(true)
            }
            ("Sleep", [ElementType::I4]) => {
                let ms = current_frame_mut(call_stack)?
                    .pop()?
                    .expect_i32("Thread.Sleep(int)")?;
                if ms < -1 {
                    self.throw_builtin(
                        call_stack,
                        BuiltInExceptionKind::ArgumentOutOfRangeException,
                    )?;
                    return Ok(true);
                }
                let millis = u64::try_from(ms.max(0)).map_err(|_| {
                    ForgeError::runtime(509, "invalid Thread.Sleep duration")
                        .with_context(format!("offset=0x{offset:04X}"))
                })?;
                self.pending_step_override =
                    Some(StepOutcome::Block(BlockingAction::Sleep { millis }));
                Ok(true)
            }
            ("Yield", []) => {
                std::thread::yield_now();
                current_frame_mut(call_stack)?.push(Value::I32(1))?;
                Ok(true)
            }
            _ => Ok(false),
        }
    }

    fn read_thread_id_field(&self, thread_ref: GcRef, offset: usize) -> Result<ManagedThreadId> {
        match self.state.heap.get_field(thread_ref, 0)? {
            ManagedValue::I32(raw) if raw > 0 => Ok(ManagedThreadId::from_raw(raw.cast_unsigned())),
            other => Err(ForgeError::runtime(
                576,
                format!("corrupt Thread._managedThreadId field on {thread_ref}: {other}"),
            )
            .with_context(format!("offset=0x{offset:04X}"))),
        }
    }

    fn try_intercept_blocking_monitor(
        &mut self,
        call_stack: &mut Vec<CallFrame>,
        method_name: &str,
        sig: &MethodSig,
        offset: usize,
    ) -> Result<bool> {
        match (method_name, sig.params.as_slice(), &sig.return_type) {
            ("Enter", [ElementType::Object], ElementType::Void) => {
                let obj_val = current_frame_mut(call_stack)?.pop()?;
                let obj = extract_nullable_object_ref(
                    obj_val,
                    "System.Threading.Monitor::Enter(object)",
                    offset,
                )?;
                self.pending_step_override =
                    Some(StepOutcome::Block(BlockingAction::MonitorEnter {
                        obj,
                        lock_taken_target: None,
                    }));
                Ok(true)
            }
            ("Enter", [ElementType::Object, ElementType::ByRef(inner)], ElementType::Void)
                if **inner == ElementType::Boolean =>
            {
                let (obj_val, flag_val) = {
                    let caller = current_frame_mut(call_stack)?;
                    let flag_val = caller.pop()?;
                    let obj_val = caller.pop()?;
                    (obj_val, flag_val)
                };
                let obj = extract_nullable_object_ref(
                    obj_val,
                    "System.Threading.Monitor::Enter(object, ref bool)",
                    offset,
                )?;
                let flag_target = flag_val
                    .to_core_value()?
                    .expect_byref("System.Threading.Monitor::Enter(object, ref bool)")?;
                let current_flag = self
                    .read_managed_address(call_stack, flag_val, offset)?
                    .expect_i32("Monitor.Enter ref bool lockTaken")?;
                if current_flag != 0 {
                    self.throw_builtin_with_message(
                        call_stack,
                        BuiltInExceptionKind::ArgumentException,
                        Some("Argument must be initialized to false"),
                    )?;
                    return Ok(true);
                }
                self.pending_step_override =
                    Some(StepOutcome::Block(BlockingAction::MonitorEnter {
                        obj,
                        lock_taken_target: Some(flag_target),
                    }));
                Ok(true)
            }
            ("Wait", [ElementType::Object], ElementType::Boolean) => {
                let obj_val = current_frame_mut(call_stack)?.pop()?;
                let obj = extract_nullable_object_ref(
                    obj_val,
                    "System.Threading.Monitor::Wait(object)",
                    offset,
                )?;
                self.pending_step_override =
                    Some(StepOutcome::Block(BlockingAction::MonitorWait { obj }));
                Ok(true)
            }
            _ => Ok(false),
        }
    }

    fn resolve_pending_background_task(
        &self,
        call_stack: &[CallFrame],
        receiver: CoreValue,
        offset: usize,
    ) -> Result<Option<GcRef>> {
        let val = Value::from_core_value(receiver);
        let raw = match val {
            Value::LocalRef(_)
            | Value::ArgRef(_)
            | Value::FrameLocalRef(_, _)
            | Value::FrameArgRef(_, _)
            | Value::FieldRef(_, _)
            | Value::StaticFieldRef(_, _)
            | Value::ArrayElemRef(_, _) => self.read_managed_address(call_stack, val, offset)?,
            other => other,
        };
        let Value::ObjectRef(task_ref) = raw else {
            return Ok(None);
        };
        let (_, state, _, _) = self.state.heap.task_info(task_ref)?;
        if state == TaskState::Pending
            && (self.threads.has_task_latch(task_ref) || self.state.active_worker_threads > 0)
        {
            self.threads.ensure_task_latch(task_ref);
            Ok(Some(task_ref))
        } else {
            Ok(None)
        }
    }

    #[allow(clippy::too_many_lines)]
    fn execute_task_run(
        &mut self,
        call_stack: &mut Vec<CallFrame>,
        result_type: Option<ElementType>,
        param_count: usize,
        offset: usize,
    ) -> Result<()> {
        let (del_val, ct_opt) = {
            let frame = current_frame_mut(call_stack)?;
            if param_count == 2 {
                let ct = frame.pop()?;
                let del = frame.pop()?;
                (del, Some(ct))
            } else {
                let del = frame.pop()?;
                (del, None)
            }
        };
        let del_ref = match del_val {
            Value::Null => {
                return self.throw_builtin_with_message(
                    call_stack,
                    BuiltInExceptionKind::ArgumentNullException,
                    Some("Value cannot be null. (Parameter 'action')"),
                );
            }
            Value::ObjectRef(r) => r,
            other => {
                return Err(ForgeError::runtime(
                    509,
                    format!("Task.Run expected delegate, found {other}"),
                )
                .with_context(format!("offset=0x{offset:04X}")));
            }
        };

        if let Some(ct_val) = ct_opt {
            let (_, is_canceled, _) =
                inspect_cancellation_token(&self.state.heap, ct_val.to_core_value()?)?;
            if is_canceled {
                let closed_task_id = if let Some(ref res_ty) = result_type {
                    self.state
                        .types
                        .instantiate_generic_type_by_id_in_assemblies(
                            TypeId::TASK_OF_T,
                            vec![res_ty.clone()],
                            self.metadatas,
                        )?
                } else {
                    TypeId::TASK
                };
                self.maybe_collect_garbage(call_stack, &[])?;
                let ex_ref = allocate_exception(
                    &mut self.state.heap,
                    &self.state.types,
                    TypeId::TASK_CANCELED_EXCEPTION,
                    Some(BuiltInExceptionKind::TaskCanceledException.default_message()),
                )?;
                let task_ref = self.state.heap.alloc_task(
                    closed_task_id,
                    TaskState::Canceled,
                    ManagedValue::Null,
                    Some(ex_ref),
                )?;
                current_frame_mut(call_stack)?.push(Value::ObjectRef(task_ref))?;
                return Ok(());
            }
        }

        let (_, _, method_handle) = self.state.heap.get_delegate(del_ref)?;
        let target = self
            .state
            .method_targets
            .get(usize::try_from(method_handle.raw()).unwrap_or(usize::MAX))
            .cloned()
            .ok_or_else(|| {
                ForgeError::runtime(
                    531,
                    format!("unresolved Task.Run delegate target handle {method_handle}"),
                )
                .with_context(format!("offset=0x{offset:04X}"))
            })?;

        let compiled_ret_ty = {
            let compiled = self.ensure_compiled(target.method_token)?;
            substitute_element_type(
                &compiled.signature.return_type,
                &target.type_args,
                &target.method_args,
            )?
        };

        let unwrap_inner_task = match (&result_type, &compiled_ret_ty) {
            (None, ElementType::Void) => false,
            (None, _) => true,
            (Some(res_ty), delegate_ret_ty) => {
                if let ElementType::GenericInst { generic_type, .. } = delegate_ret_ty {
                    let is_task_of_t = self
                        .state
                        .types
                        .resolve_scoped_type_token(*generic_type, self.metadatas)
                        .ok()
                        == Some(TypeId::TASK_OF_T);
                    is_task_of_t && delegate_ret_ty != res_ty
                } else {
                    false
                }
            }
        };

        let (closed_task_id, default_res) = if let Some(ref res_ty) = result_type {
            let closed = self
                .state
                .types
                .instantiate_generic_type_by_id_in_assemblies(
                    TypeId::TASK_OF_T,
                    vec![res_ty.clone()],
                    self.metadatas,
                )?;
            (closed, default_value_for_element_type(res_ty))
        } else {
            (TypeId::TASK, ManagedValue::Null)
        };

        let worker_tid = self.thread_ids.allocate()?;
        self.maybe_collect_garbage(call_stack, &[del_ref])?;
        let task_ref =
            self.state
                .heap
                .alloc_task(closed_task_id, TaskState::Pending, default_res, None)?;
        self.threads.register_task(task_ref);
        self.state.active_worker_threads = self.state.active_worker_threads.saturating_add(1);
        self.state
            .pinned_worker_roots
            .insert(worker_tid, vec![task_ref, del_ref]);
        current_frame_mut(call_stack)?.push(Value::ObjectRef(task_ref))?;
        self.pending_step_override = Some(StepOutcome::SpawnTaskRun {
            worker_tid,
            task_ref,
            delegate_ref: del_ref,
            result_type,
            unwrap_inner_task,
        });
        Ok(())
    }

    fn inspect_parallel_options(
        &mut self,
        call_stack: &mut Vec<CallFrame>,
        opts_val: Option<Value>,
    ) -> Result<Option<(i32, Option<GcRef>, bool)>> {
        let Some(val) = opts_val else {
            return Ok(Some((-1, None, false)));
        };
        let opts_ref = match val {
            Value::Null => {
                self.throw_builtin_with_message(
                    call_stack,
                    BuiltInExceptionKind::ArgumentNullException,
                    Some("Value cannot be null. (Parameter 'parallelOptions')"),
                )?;
                return Ok(None);
            }
            Value::ObjectRef(r) => r,
            other => {
                return Err(ForgeError::runtime(
                    509,
                    format!("expected ParallelOptions, found {other}"),
                ));
            }
        };
        let (dop, ct_opt) = self.state.heap.get_parallel_options(opts_ref)?;
        if dop == 0 || dop < -1 {
            self.throw_builtin(
                call_stack,
                BuiltInExceptionKind::ArgumentOutOfRangeException,
            )?;
            return Ok(None);
        }
        let (cts_ref, is_canceled) = if let Some(ct_ref) = ct_opt {
            let (cts, canceled, _) =
                inspect_cancellation_token(&self.state.heap, CoreValue::ObjectRef(ct_ref))?;
            (cts, canceled)
        } else {
            (None, false)
        };
        if is_canceled {
            self.throw_builtin(call_stack, BuiltInExceptionKind::OperationCanceledException)?;
            return Ok(None);
        }
        Ok(Some((dop, cts_ref, false)))
    }

    #[allow(clippy::too_many_lines)]
    fn execute_parallel_for(
        &mut self,
        call_stack: &mut Vec<CallFrame>,
        sig: &MethodSig,
        offset: usize,
    ) -> Result<()> {
        let (from_val, to_val, opts_val, body_val, is_i64) = match sig.params.as_slice() {
            [ElementType::I4, ElementType::I4, _] => {
                let frame = current_frame_mut(call_stack)?;
                let body = frame.pop()?;
                let to = frame.pop()?;
                let from = frame.pop()?;
                (from, to, None, body, false)
            }
            [ElementType::I4, ElementType::I4, _, _] => {
                let frame = current_frame_mut(call_stack)?;
                let body = frame.pop()?;
                let opts = frame.pop()?;
                let to = frame.pop()?;
                let from = frame.pop()?;
                (from, to, Some(opts), body, false)
            }
            [ElementType::I8, ElementType::I8, _] => {
                let frame = current_frame_mut(call_stack)?;
                let body = frame.pop()?;
                let to = frame.pop()?;
                let from = frame.pop()?;
                (from, to, None, body, true)
            }
            [ElementType::I8, ElementType::I8, _, _] => {
                let frame = current_frame_mut(call_stack)?;
                let body = frame.pop()?;
                let opts = frame.pop()?;
                let to = frame.pop()?;
                let from = frame.pop()?;
                (from, to, Some(opts), body, true)
            }
            other => {
                return Err(ForgeError::runtime(
                    546,
                    format!("unsupported Parallel.For overload {other:?} at offset 0x{offset:04X}"),
                ));
            }
        };

        let body_ref = match body_val {
            Value::Null => {
                return self.throw_builtin_with_message(
                    call_stack,
                    BuiltInExceptionKind::ArgumentNullException,
                    Some("Value cannot be null. (Parameter 'body')"),
                );
            }
            Value::ObjectRef(r) => r,
            other => {
                return Err(ForgeError::runtime(
                    509,
                    format!("Parallel.For expected Action delegate, found {other}"),
                ));
            }
        };

        let Some((dop, cts_ref, _)) = self.inspect_parallel_options(call_stack, opts_val)? else {
            return Ok(());
        };

        let work = if is_i64 {
            let from = from_val.expect_i64("Parallel.For(long, long)")?;
            let to = to_val.expect_i64("Parallel.For(long, long)")?;
            let diff = i128::from(to) - i128::from(from);
            let count = if diff <= 0 {
                0usize
            } else {
                usize::try_from(diff).map_err(|_| {
                    ForgeError::runtime(541, "Parallel.For range exceeds platform usize")
                })?
            };
            ParallelWorkKind::ForI64 {
                from_inclusive: from,
                count,
                body_delegate: body_ref,
            }
        } else {
            let from = from_val.expect_i32("Parallel.For(int, int)")?;
            let to = to_val.expect_i32("Parallel.For(int, int)")?;
            let diff = i64::from(to) - i64::from(from);
            let count = if diff <= 0 {
                0usize
            } else {
                usize::try_from(diff).unwrap_or(0)
            };
            ParallelWorkKind::ForI32 {
                from_inclusive: from,
                count,
                body_delegate: body_ref,
            }
        };

        let root_owner_tid = self.thread_ids.allocate()?;
        let mut pinned = vec![body_ref];
        if let Some(cts) = cts_ref {
            pinned.push(cts);
        }
        self.state
            .pinned_worker_roots
            .insert(root_owner_tid, pinned);
        self.state.active_worker_threads = self.state.active_worker_threads.saturating_add(1);
        self.pending_step_override = Some(StepOutcome::Block(BlockingAction::RunParallel {
            work,
            max_degree_of_parallelism: dop,
            cts_ref,
            returns_loop_result: true,
            root_owner_tid,
        }));
        Ok(())
    }

    #[allow(
        clippy::too_many_lines,
        clippy::cast_possible_wrap,
        clippy::cast_possible_truncation
    )]
    fn extract_parallel_foreach_items(&self, source_ref: GcRef) -> Result<Vec<ManagedValue>> {
        match self.state.heap.get(source_ref)? {
            HeapObject::Array { elements, .. } => Ok(elements.to_managed_vec()),
            HeapObject::List { items, .. }
            | HeapObject::HashSet { items, .. }
            | HeapObject::SortedSet { items, .. }
            | HeapObject::ImmutableList { items, .. }
            | HeapObject::ConcurrentBag { items, .. } => Ok(items.clone()),
            HeapObject::LinkedList { head, .. } => {
                let mut out = Vec::new();
                let mut cur = *head;
                while let Some(node_ref) = cur {
                    match self.state.heap.get(node_ref)? {
                        HeapObject::LinkedListNode { value, next, .. } => {
                            out.push(*value);
                            cur = *next;
                        }
                        _ => break,
                    }
                }
                Ok(out)
            }
            HeapObject::Queue { items, .. }
            | HeapObject::ConcurrentQueue { items, .. }
            | HeapObject::BlockingCollection { items, .. } => Ok(items.iter().copied().collect()),
            HeapObject::Stack { items, .. } => Ok(items.iter().rev().copied().collect()),
            HeapObject::ImmutableArray { backing, .. } => {
                if let Some(arr) = backing {
                    match self.state.heap.get(*arr)? {
                        HeapObject::Array { elements, .. } => Ok(elements.to_managed_vec()),
                        _ => Ok(Vec::new()),
                    }
                } else {
                    Ok(Vec::new())
                }
            }
            HeapObject::ArraySegment {
                array,
                offset,
                count,
                ..
            } => {
                if let Some(arr) = array {
                    match self.state.heap.get(*arr)? {
                        HeapObject::Array { elements, .. } => {
                            Ok(elements.slice_to_managed_vec(*offset, *offset + *count))
                        }
                        _ => Ok(Vec::new()),
                    }
                } else {
                    Ok(Vec::new())
                }
            }
            HeapObject::String(s) => Ok(s
                .encode_utf16()
                .map(|u| ManagedValue::I32(i32::from(u)))
                .collect()),
            HeapObject::LinqSequence { kind, .. } => match kind {
                LinqSequenceKind::Range { start, count } => Ok((0..*count)
                    .map(|i| ManagedValue::I32(start.wrapping_add(i as i32)))
                    .collect()),
                LinqSequenceKind::Repeat { element, count } => Ok(vec![*element; *count]),
                LinqSequenceKind::Empty => Ok(Vec::new()),
                LinqSequenceKind::DictionaryKeys { dict } => match self.state.heap.get(*dict)? {
                    HeapObject::Dictionary { entries, .. }
                    | HeapObject::SortedDictionary { entries, .. }
                    | HeapObject::OrderedDictionary { entries, .. }
                    | HeapObject::FrozenDictionary { entries, .. } => {
                        Ok(entries.iter().map(|(k, _)| *k).collect())
                    }
                    HeapObject::ConcurrentDictionary { entries, .. } => {
                        Ok(entries.iter().map(|(k, _, _)| *k).collect())
                    }
                    _ => Ok(Vec::new()),
                },
                LinqSequenceKind::DictionaryValues { dict } => match self.state.heap.get(*dict)? {
                    HeapObject::Dictionary { entries, .. }
                    | HeapObject::SortedDictionary { entries, .. }
                    | HeapObject::OrderedDictionary { entries, .. }
                    | HeapObject::FrozenDictionary { entries, .. } => {
                        Ok(entries.iter().map(|(_, v)| *v).collect())
                    }
                    HeapObject::ConcurrentDictionary { entries, .. } => {
                        Ok(entries.iter().map(|(_, v, _)| *v).collect())
                    }
                    _ => Ok(Vec::new()),
                },
                other => Err(ForgeError::runtime(
                    546,
                    format!("Parallel.ForEach unsupported deferred LINQ source {other:?}"),
                )),
            },
            other => Err(ForgeError::runtime(
                509,
                format!(
                    "Parallel.ForEach unsupported IEnumerable source type {}",
                    other.runtime_type_id()
                ),
            )),
        }
    }

    fn execute_parallel_foreach(
        &mut self,
        call_stack: &mut Vec<CallFrame>,
        sig: &MethodSig,
        offset: usize,
    ) -> Result<()> {
        let (source_val, opts_val, body_val) = match sig.params.len() {
            2 => {
                let frame = current_frame_mut(call_stack)?;
                let body = frame.pop()?;
                let source = frame.pop()?;
                (source, None, body)
            }
            3 => {
                let frame = current_frame_mut(call_stack)?;
                let body = frame.pop()?;
                let opts = frame.pop()?;
                let source = frame.pop()?;
                (source, Some(opts), body)
            }
            n => {
                return Err(ForgeError::runtime(
                    546,
                    format!("unsupported Parallel.ForEach arity {n} at offset 0x{offset:04X}"),
                ));
            }
        };

        let source_ref = match source_val {
            Value::Null => {
                return self.throw_builtin_with_message(
                    call_stack,
                    BuiltInExceptionKind::ArgumentNullException,
                    Some("Value cannot be null. (Parameter 'source')"),
                );
            }
            Value::ObjectRef(r) => r,
            other => {
                return Err(ForgeError::runtime(
                    509,
                    format!("Parallel.ForEach expected IEnumerable source, found {other}"),
                ));
            }
        };

        let body_ref = match body_val {
            Value::Null => {
                return self.throw_builtin_with_message(
                    call_stack,
                    BuiltInExceptionKind::ArgumentNullException,
                    Some("Value cannot be null. (Parameter 'body')"),
                );
            }
            Value::ObjectRef(r) => r,
            other => {
                return Err(ForgeError::runtime(
                    509,
                    format!("Parallel.ForEach expected Action<T> body, found {other}"),
                ));
            }
        };

        let Some((dop, cts_ref, _)) = self.inspect_parallel_options(call_stack, opts_val)? else {
            return Ok(());
        };

        let items = self.extract_parallel_foreach_items(source_ref)?;
        let root_owner_tid = self.thread_ids.allocate()?;
        let mut pinned = vec![source_ref, body_ref];
        if let Some(cts) = cts_ref {
            pinned.push(cts);
        }
        for mv in &items {
            if let ManagedValue::Object(r) = *mv {
                pinned.push(r);
            }
        }
        self.state
            .pinned_worker_roots
            .insert(root_owner_tid, pinned);
        self.state.active_worker_threads = self.state.active_worker_threads.saturating_add(1);
        self.pending_step_override = Some(StepOutcome::Block(BlockingAction::RunParallel {
            work: ParallelWorkKind::ForEach {
                items,
                body_delegate: body_ref,
            },
            max_degree_of_parallelism: dop,
            cts_ref,
            returns_loop_result: true,
            root_owner_tid,
        }));
        Ok(())
    }

    fn execute_parallel_invoke(
        &mut self,
        call_stack: &mut Vec<CallFrame>,
        sig: &MethodSig,
        offset: usize,
    ) -> Result<()> {
        let (opts_val, actions_val) = match sig.params.len() {
            1 => {
                let actions = current_frame_mut(call_stack)?.pop()?;
                (None, actions)
            }
            2 => {
                let frame = current_frame_mut(call_stack)?;
                let actions = frame.pop()?;
                let opts = frame.pop()?;
                (Some(opts), actions)
            }
            n => {
                return Err(ForgeError::runtime(
                    546,
                    format!("unsupported Parallel.Invoke arity {n} at offset 0x{offset:04X}"),
                ));
            }
        };

        let actions_ref = match actions_val {
            Value::Null => {
                return self.throw_builtin_with_message(
                    call_stack,
                    BuiltInExceptionKind::ArgumentNullException,
                    Some("Value cannot be null. (Parameter 'actions')"),
                );
            }
            Value::ObjectRef(r) => r,
            other => {
                return Err(ForgeError::runtime(
                    509,
                    format!("Parallel.Invoke expected Action[], found {other}"),
                ));
            }
        };

        let raw_actions = match self.state.heap.get(actions_ref)? {
            HeapObject::Array { elements, .. } => elements.to_managed_vec(),
            other => {
                return Err(ForgeError::runtime(
                    509,
                    format!(
                        "Parallel.Invoke expected Action[], found {}",
                        other.runtime_type_id()
                    ),
                ));
            }
        };

        let mut actions = Vec::with_capacity(raw_actions.len());
        for mv in raw_actions {
            match mv {
                ManagedValue::Object(r) => actions.push(r),
                ManagedValue::Null => {
                    return self.throw_builtin_with_message(
                        call_stack,
                        BuiltInExceptionKind::ArgumentException,
                        Some("The actions array contains at least one null element."),
                    );
                }
                other => {
                    return Err(ForgeError::runtime(
                        509,
                        format!("Parallel.Invoke expected Action delegate element, found {other}"),
                    ));
                }
            }
        }

        let Some((dop, cts_ref, _)) = self.inspect_parallel_options(call_stack, opts_val)? else {
            return Ok(());
        };

        let root_owner_tid = self.thread_ids.allocate()?;
        let mut pinned = Vec::with_capacity(actions.len() + 2);
        pinned.push(actions_ref);
        pinned.extend(actions.iter().copied());
        if let Some(cts) = cts_ref {
            pinned.push(cts);
        }
        self.state
            .pinned_worker_roots
            .insert(root_owner_tid, pinned);
        self.state.active_worker_threads = self.state.active_worker_threads.saturating_add(1);
        self.pending_step_override = Some(StepOutcome::Block(BlockingAction::RunParallel {
            work: ParallelWorkKind::Invoke { actions },
            max_degree_of_parallelism: dop,
            cts_ref,
            returns_loop_result: false,
            root_owner_tid,
        }));
        Ok(())
    }

    #[allow(clippy::too_many_lines)]
    fn execute_task_when_all(
        &mut self,
        call_stack: &mut Vec<CallFrame>,
        result_element_type: Option<ElementType>,
        offset: usize,
    ) -> Result<()> {
        let tasks_val = current_frame_mut(call_stack)?.pop()?;
        let tasks_ref = match tasks_val {
            Value::Null => {
                return self.throw_builtin_with_message(
                    call_stack,
                    BuiltInExceptionKind::ArgumentNullException,
                    Some("Value cannot be null. (Parameter 'tasks')"),
                );
            }
            Value::ObjectRef(r) => r,
            other => {
                return Err(ForgeError::runtime(
                    509,
                    format!("Task.WhenAll expected Task[] or List<Task>, found {other}"),
                )
                .with_context(format!("offset=0x{offset:04X}")));
            }
        };

        let raw_items: Vec<ManagedValue> = match self.state.heap.get(tasks_ref)? {
            HeapObject::Array { elements, .. } => elements.to_managed_vec(),
            HeapObject::List { items, .. } => items.clone(),
            HeapObject::Span {
                backing,
                offset: sp_off,
                length,
                ..
            } => match *backing {
                forge_gc::SpanBacking::Empty => Vec::new(),
                forge_gc::SpanBacking::Array(arr_ref) => match self.state.heap.get(arr_ref)? {
                    HeapObject::Array { elements, .. } => {
                        let end = sp_off.saturating_add(*length).min(elements.len());
                        elements.slice_to_managed_vec(*sp_off, end)
                    }
                    other => {
                        return Err(ForgeError::runtime(
                            509,
                            format!(
                                "Task.WhenAll span backing expected Array, found type {}",
                                other.runtime_type_id()
                            ),
                        )
                        .with_context(format!("offset=0x{offset:04X}")));
                    }
                },
                forge_gc::SpanBacking::String(_) => {
                    return Err(ForgeError::runtime(
                        509,
                        "Task.WhenAll expected Task span, found string span",
                    )
                    .with_context(format!("offset=0x{offset:04X}")));
                }
            },
            other => {
                return Err(ForgeError::runtime(
                    509,
                    format!(
                        "Task.WhenAll expected Task array or List, found type {}",
                        other.runtime_type_id()
                    ),
                )
                .with_context(format!("offset=0x{offset:04X}")));
            }
        };

        let mut input_tasks = Vec::with_capacity(raw_items.len());
        let mut any_pending = false;
        for mv in raw_items {
            match mv {
                ManagedValue::Null => {
                    return self.throw_builtin_with_message(
                        call_stack,
                        BuiltInExceptionKind::ArgumentException,
                        Some("The tasks array included at least one null element."),
                    );
                }
                ManagedValue::Object(t_ref) => {
                    let (_, st, _, _) = self.state.heap.task_info(t_ref)?;
                    if st == TaskState::Pending {
                        any_pending = true;
                    }
                    input_tasks.push(t_ref);
                }
                other => {
                    return Err(ForgeError::runtime(
                        509,
                        format!("Task.WhenAll element must be a Task object, found {other}"),
                    )
                    .with_context(format!("offset=0x{offset:04X}")));
                }
            }
        }

        let closed_task_id = if let Some(ref elem_ty) = result_element_type {
            self.state
                .types
                .instantiate_generic_type_by_id_in_assemblies(
                    TypeId::TASK_OF_T,
                    vec![ElementType::SzArray(Box::new(elem_ty.clone()))],
                    self.metadatas,
                )?
        } else {
            TypeId::TASK
        };

        let mut extra_roots = Vec::with_capacity(input_tasks.len() + 1);
        extra_roots.push(tasks_ref);
        extra_roots.extend_from_slice(&input_tasks);
        self.maybe_collect_garbage(call_stack, &extra_roots)?;

        let combined_task_ref = self.state.heap.alloc_task(
            closed_task_id,
            TaskState::Pending,
            ManagedValue::Null,
            None,
        )?;

        if !any_pending {
            settle_when_all_locked(
                self.state,
                self.metadatas,
                combined_task_ref,
                &input_tasks,
                result_element_type.as_ref(),
            )?;
            current_frame_mut(call_stack)?.push(Value::ObjectRef(combined_task_ref))?;
            return Ok(());
        }

        let worker_tid = self.thread_ids.allocate()?;
        self.threads.register_task(combined_task_ref);
        self.state.active_worker_threads = self.state.active_worker_threads.saturating_add(1);
        let mut pinned = Vec::with_capacity(input_tasks.len() + 1);
        pinned.push(combined_task_ref);
        pinned.extend_from_slice(&input_tasks);
        self.state.pinned_worker_roots.insert(worker_tid, pinned);
        current_frame_mut(call_stack)?.push(Value::ObjectRef(combined_task_ref))?;
        self.pending_step_override = Some(StepOutcome::SpawnTaskWhenAll {
            worker_tid,
            combined_task_ref,
            input_tasks,
            result_element_type,
        });
        Ok(())
    }

    fn execute_ldind(
        &self,
        call_stack: &mut [CallFrame],
        inst: Instruction,
        offset: usize,
    ) -> Result<()> {
        let addr = current_frame_mut(call_stack)?.pop()?;
        let loaded = self.read_managed_address(call_stack, addr, offset)?;
        let result = match inst {
            Instruction::LdIndI1 => {
                let raw = loaded.expect_i32("ldind.i1")?;
                let b = raw.to_le_bytes()[0];
                Value::I32(i32::from(i8::from_le_bytes([b])))
            }
            Instruction::LdIndU1 => Value::I32(loaded.expect_i32("ldind.u1")? & 0xFF),
            Instruction::LdIndI2 => {
                let raw = loaded.expect_i32("ldind.i2")?;
                let b = raw.to_le_bytes();
                Value::I32(i32::from(i16::from_le_bytes([b[0], b[1]])))
            }
            Instruction::LdIndU2 => Value::I32(loaded.expect_i32("ldind.u2")? & 0xFFFF),
            Instruction::LdIndI4 | Instruction::LdIndU4 => {
                Value::I32(loaded.expect_i32("ldind.i4")?)
            }
            Instruction::LdIndI8 => Value::I64(loaded.expect_i64("ldind.i8")?),
            Instruction::LdIndR4 => Value::from_f32(loaded.expect_f32("ldind.r4")?),
            Instruction::LdIndR8 => Value::from_f64(loaded.expect_f64("ldind.r8")?),
            Instruction::LdIndI => match loaded {
                Value::I64(v) => Value::I64(v),
                Value::I32(v) => Value::I64(i64::from(v)),
                other => {
                    return Err(ForgeError::runtime(
                        509,
                        format!("ldind.i requires integer value, found {other}"),
                    )
                    .with_context(format!("offset=0x{offset:04X}")));
                }
            },
            Instruction::LdIndRef => match loaded {
                Value::Null | Value::ObjectRef(_) => loaded,
                other => {
                    return Err(ForgeError::runtime(
                        509,
                        format!("ldind.ref requires object reference or null, found {other}"),
                    )
                    .with_context(format!("offset=0x{offset:04X}")));
                }
            },
            _ => {
                return Err(ForgeError::runtime(
                    529,
                    format!("unexpected instruction `{inst}` in execute_ldind"),
                ));
            }
        };
        current_frame_mut(call_stack)?.push(result)
    }

    fn execute_stind(
        &mut self,
        call_stack: &mut [CallFrame],
        inst: Instruction,
        offset: usize,
    ) -> Result<()> {
        let (addr, val) = {
            let frame = current_frame_mut(call_stack)?;
            let val = frame.pop()?;
            let addr = frame.pop()?;
            (addr, val)
        };
        let stored = match inst {
            Instruction::StIndI1 => Value::I32(val.expect_i32("stind.i1")? & 0xFF),
            Instruction::StIndI2 => Value::I32(val.expect_i32("stind.i2")? & 0xFFFF),
            Instruction::StIndI4 => Value::I32(val.expect_i32("stind.i4")?),
            Instruction::StIndI8 => Value::I64(val.expect_i64("stind.i8")?),
            Instruction::StIndR4 => Value::from_f32(val.expect_f32("stind.r4")?),
            Instruction::StIndR8 => Value::from_f64(val.expect_f64("stind.r8")?),
            Instruction::StIndI => match val {
                Value::I64(v) => Value::I64(v),
                Value::I32(v) => Value::I64(i64::from(v)),
                other => {
                    return Err(ForgeError::runtime(
                        509,
                        format!("stind.i requires integer value, found {other}"),
                    )
                    .with_context(format!("offset=0x{offset:04X}")));
                }
            },
            Instruction::StIndRef => match val {
                Value::Null | Value::ObjectRef(_) => val,
                other => {
                    return Err(ForgeError::runtime(
                        509,
                        format!("stind.ref requires object reference or null, found {other}"),
                    )
                    .with_context(format!("offset=0x{offset:04X}")));
                }
            },
            _ => {
                return Err(ForgeError::runtime(
                    529,
                    format!("unexpected instruction `{inst}` in execute_stind"),
                ));
            }
        };
        self.write_managed_address(call_stack, addr, stored, offset)
    }

    #[allow(clippy::too_many_lines)]
    fn dispatch_external_interface_call(
        &mut self,
        call_stack: &mut Vec<CallFrame>,
        iface_def: TypeId,
        method_name: &str,
        sig: &MethodSig,
        constrained_token: Option<(usize, MetadataToken)>,
        offset: usize,
    ) -> Result<bool> {
        if !sig.has_this || !sig.params.is_empty() {
            return Ok(false);
        }
        let mut receiver = current_frame_mut(call_stack)?.pop()?;
        if let Some(ctok) = constrained_token {
            receiver = self.materialize_constrained_receiver(call_stack, receiver, ctok)?;
            // `constrained. <struct>; callvirt IDisposable::Dispose()` on a default-initialized
            // built-in struct enumerator is a no-op (never throws NullReferenceException).
            if receiver == Value::Null
                && iface_def == TypeId::IDISPOSABLE
                && method_name == "Dispose"
            {
                return Ok(true);
            }
        }
        let Some(recv_ref) = self.expect_non_null_or_throw(call_stack, receiver, method_name)?
        else {
            return Ok(true);
        };

        match (iface_def, method_name) {
            (TypeId::IDISPOSABLE, "Dispose") => match self.state.heap.get(recv_ref)? {
                HeapObject::MemoryStream { .. }
                | HeapObject::FileStream { .. }
                | HeapObject::NetworkStream { .. }
                | HeapObject::CompressionStream { .. }
                | HeapObject::ZipEntryStream { .. }
                | HeapObject::BinaryWriter { .. }
                | HeapObject::BinaryReader { .. }
                | HeapObject::StreamWriter { .. }
                | HeapObject::StreamReader { .. } => {
                    let outcome = self.run_corelib(call_stack, |ctx| {
                        dispose_managed_stream_object(ctx, recv_ref)
                    })?;
                    let _ = self.apply_corelib_outcome(call_stack, outcome)?;
                    Ok(true)
                }
                HeapObject::ZipArchive { .. } => {
                    let outcome =
                        self.run_corelib(call_stack, |ctx| dispose_zip_archive(ctx, recv_ref))?;
                    let _ = self.apply_corelib_outcome(call_stack, outcome)?;
                    Ok(true)
                }
                HeapObject::TcpListener { .. } => {
                    let lid_opt = match self.state.heap.get_mut(recv_ref)? {
                        HeapObject::TcpListener {
                            listener_id,
                            started,
                            disposed,
                            ..
                        } => {
                            *started = false;
                            *disposed = true;
                            listener_id.take()
                        }
                        _ => None,
                    };
                    if let Some(lid) = lid_opt {
                        self.threads.close_tcp_listener(lid);
                    }
                    Ok(true)
                }
                HeapObject::TcpClient { .. } => {
                    let sid_opt = match self.state.heap.get_mut(recv_ref)? {
                        HeapObject::TcpClient {
                            stream_id,
                            disposed,
                        } => {
                            *disposed = true;
                            stream_id.take()
                        }
                        _ => None,
                    };
                    if let Some(sid) = sid_opt {
                        self.threads.close_tcp_stream(sid);
                    }
                    Ok(true)
                }
                HeapObject::JsonDocument { .. } => {
                    if let HeapObject::JsonDocument { disposed, .. } =
                        self.state.heap.get_mut(recv_ref)?
                    {
                        *disposed = true;
                    }
                    Ok(true)
                }
                HeapObject::Utf8JsonWriter { .. } => {
                    let outcome = self
                        .run_corelib(call_stack, |ctx| dispose_utf8_json_writer(ctx, recv_ref))?;
                    let _ = self.apply_corelib_outcome(call_stack, outcome)?;
                    Ok(true)
                }
                HeapObject::Sha256 { .. }
                | HeapObject::Sha384 { .. }
                | HeapObject::Sha512 { .. } => {
                    match self.state.heap.get_mut(recv_ref)? {
                        HeapObject::Sha256 { disposed }
                        | HeapObject::Sha384 { disposed }
                        | HeapObject::Sha512 { disposed } => {
                            *disposed = true;
                        }
                        _ => {}
                    }
                    Ok(true)
                }
                HeapObject::HmacSha256 { .. }
                | HeapObject::HmacSha384 { .. }
                | HeapObject::HmacSha512 { .. }
                | HeapObject::AesGcm { .. }
                | HeapObject::ChaCha20Poly1305 { .. } => {
                    let outcome = self.run_corelib(call_stack, |ctx| {
                        forge_corelib::dispose_crypto_object(ctx, recv_ref)?;
                        Ok(CoreLibOutcome::Returned(None))
                    })?;
                    let _ = self.apply_corelib_outcome(call_stack, outcome)?;
                    Ok(true)
                }
                HeapObject::RandomNumberGenerator { .. } => {
                    if let HeapObject::RandomNumberGenerator { disposed } =
                        self.state.heap.get_mut(recv_ref)?
                    {
                        *disposed = true;
                    }
                    Ok(true)
                }
                HeapObject::CancellationTokenSource { .. } => {
                    self.state.dispose_cts_locked(recv_ref, self.threads)?;
                    Ok(true)
                }
                HeapObject::CancellationTokenRegistration { .. } => {
                    let _ = self.state.dispose_cts_registration_locked(recv_ref)?;
                    Ok(true)
                }
                HeapObject::SemaphoreSlim { .. } => {
                    if let HeapObject::SemaphoreSlim { disposed, .. } =
                        self.state.heap.get_mut(recv_ref)?
                    {
                        *disposed = true;
                    }
                    self.threads.notify_semaphore(recv_ref);
                    Ok(true)
                }
                HeapObject::ReaderWriterLockSlim { .. } => {
                    self.dispose_rwlock_locked(call_stack, recv_ref)?;
                    Ok(true)
                }
                HeapObject::CountdownEvent { .. } => {
                    if let HeapObject::CountdownEvent { disposed, .. } =
                        self.state.heap.get_mut(recv_ref)?
                    {
                        *disposed = true;
                    }
                    self.threads.notify_sync_object(recv_ref);
                    Ok(true)
                }
                HeapObject::PeriodicTimer { .. } => {
                    self.dispose_periodic_timer_locked(recv_ref)?;
                    Ok(true)
                }
                HeapObject::ActivitySource { .. } => {
                    if let HeapObject::ActivitySource { disposed, .. } =
                        self.state.heap.get_mut(recv_ref)?
                    {
                        *disposed = true;
                    }
                    Ok(true)
                }
                HeapObject::ActivityListener { .. } => {
                    self.dispose_activity_listener_locked(recv_ref)?;
                    Ok(true)
                }
                HeapObject::Meter { .. } => {
                    let _ = self.dispose_meter_locked(call_stack, recv_ref)?;
                    Ok(true)
                }
                HeapObject::MeterListener { .. } => {
                    let _ = self.dispose_meter_listener_locked(call_stack, recv_ref)?;
                    Ok(true)
                }
                HeapObject::Activity { .. } => {
                    let _ = self.start_activity_stop_pipeline(call_stack, recv_ref)?;
                    Ok(true)
                }
                HeapObject::ClientWebSocket { .. } => {
                    self.dispose_client_websocket_locked(recv_ref)?;
                    Ok(true)
                }
                HeapObject::BlockingCollection { .. } => {
                    self.dispose_blocking_collection_locked(recv_ref)?;
                    Ok(true)
                }
                HeapObject::HttpClient { .. }
                | HeapObject::HttpResponseMessage { .. }
                | HeapObject::HttpContent { .. }
                | HeapObject::Instance {
                    type_id: TypeId::HTTP_CONTENT,
                    ..
                } => Ok(true),
                HeapObject::Enumerator { kind, .. } => {
                    if matches!(kind, EnumeratorKind::LinqOperator(_)) {
                        let _ = self.drive_linq_continuation(
                            call_stack,
                            LinqTask::with_root(LinqCont::ReturnVoid),
                            DriveStart::Dispose(recv_ref),
                        )?;
                    }
                    Ok(true)
                }
                HeapObject::Instance { type_id, .. } => {
                    let runtime_type = *type_id;
                    if let Some(body_tok) = self.state.types.resolve_external_interface_method(
                        runtime_type,
                        TypeId::IDISPOSABLE,
                        "Dispose",
                        0,
                    ) {
                        if call_stack.len() >= self.config.max_call_depth {
                            return Err(ForgeError::runtime(
                                514,
                                format!(
                                    "maximum call depth ({}) exceeded invoking IDisposable.Dispose",
                                    self.config.max_call_depth
                                ),
                            ));
                        }
                        let rt_type_args = self
                            .state
                            .types
                            .get(runtime_type)?
                            .generic_type_args
                            .clone();
                        let frame = self.prepare_frame_with_generics(
                            body_tok,
                            vec![Value::ObjectRef(recv_ref)],
                            rt_type_args,
                            Vec::new(),
                        )?;
                        call_stack.push(frame);
                        Ok(true)
                    } else {
                        Ok(true)
                    }
                }
                _ => Ok(true),
            },
            (
                TypeId::IENUMERABLE | TypeId::IENUMERABLE_OF_T | TypeId::IORDERED_ENUMERABLE_OF_T,
                "GetEnumerator",
            ) => {
                let _ = self.drive_linq_continuation(
                    call_stack,
                    LinqTask::with_root(LinqCont::ReturnEnumerator),
                    DriveStart::GetEnumerator(recv_ref),
                )?;
                Ok(true)
            }
            (TypeId::IENUMERATOR, "MoveNext") => match self.state.heap.get(recv_ref)? {
                HeapObject::Enumerator { kind, .. } => {
                    if matches!(kind, EnumeratorKind::LinqOperator(_)) {
                        let _ = self.drive_linq_continuation(
                            call_stack,
                            LinqTask::with_root(LinqCont::ReturnMoveNextBool),
                            DriveStart::PullNext(recv_ref),
                        )?;
                        Ok(true)
                    } else if matches!(kind, EnumeratorKind::BlockingCollectionConsuming { .. }) {
                        self.execute_blocking_collection_consuming_move_next(call_stack, recv_ref)
                    } else {
                        let outcome = self.run_corelib(call_stack, |ctx| {
                            dispatch_builtin_enumerator_instance(
                                ctx,
                                "MoveNext",
                                sig,
                                CoreValue::ObjectRef(recv_ref),
                            )
                        })?;
                        self.apply_corelib_outcome(call_stack, outcome)
                    }
                }
                HeapObject::Instance { type_id, .. } => {
                    let runtime_type = *type_id;
                    let body_tok = self
                        .state
                        .types
                        .resolve_external_interface_method(
                            runtime_type,
                            TypeId::IENUMERATOR,
                            "MoveNext",
                            0,
                        )
                        .ok_or_else(|| {
                            ForgeError::runtime(
                                548,
                                format!(
                                    "runtime type {runtime_type} does not implement IEnumerator.MoveNext"
                                ),
                            )
                            .with_context(format!("offset=0x{offset:04X}"))
                        })?;
                    let rt_type_args = self
                        .state
                        .types
                        .get(runtime_type)?
                        .generic_type_args
                        .clone();
                    if call_stack.len() >= self.config.max_call_depth {
                        return Err(ForgeError::runtime(
                            514,
                            format!(
                                "maximum call depth ({}) exceeded invoking MoveNext",
                                self.config.max_call_depth
                            ),
                        ));
                    }
                    let frame = self.prepare_frame_with_generics(
                        body_tok,
                        vec![Value::ObjectRef(recv_ref)],
                        rt_type_args,
                        Vec::new(),
                    )?;
                    call_stack.push(frame);
                    Ok(true)
                }
                _ => Ok(false),
            },
            (TypeId::IENUMERATOR | TypeId::IENUMERATOR_OF_T, "get_Current") => {
                match self.state.heap.get(recv_ref)? {
                    HeapObject::Enumerator { kind, .. } => {
                        if let EnumeratorKind::LinqOperator(state) = kind {
                            let current_mv = match state.as_ref() {
                                LinqEnumeratorState::Where { current, .. }
                                | LinqEnumeratorState::Select { current, .. }
                                | LinqEnumeratorState::SelectMany { current, .. }
                                | LinqEnumeratorState::Take { current, .. }
                                | LinqEnumeratorState::Skip { current, .. }
                                | LinqEnumeratorState::Distinct { current, .. }
                                | LinqEnumeratorState::Reverse { current, .. }
                                | LinqEnumeratorState::OrderBy { current, .. }
                                | LinqEnumeratorState::Concat { current, .. }
                                | LinqEnumeratorState::Chunk { current, .. }
                                | LinqEnumeratorState::DistinctBy { current, .. }
                                | LinqEnumeratorState::ExceptBy { current, .. }
                                | LinqEnumeratorState::IntersectBy { current, .. }
                                | LinqEnumeratorState::CountBy { current, .. }
                                | LinqEnumeratorState::AggregateBy { current, .. }
                                | LinqEnumeratorState::Index { current, .. }
                                | LinqEnumeratorState::TakeRange { current, .. } => *current,
                            };
                            let val = if sig.return_type == ElementType::Object {
                                self.box_managed_if_primitive_for_stack(call_stack, current_mv)?
                            } else {
                                Value::from_managed(current_mv)
                            };
                            current_frame_mut(call_stack)?.push(val)?;
                            Ok(true)
                        } else {
                            let outcome = self.run_corelib(call_stack, |ctx| {
                                dispatch_builtin_enumerator_instance(
                                    ctx,
                                    "get_Current",
                                    sig,
                                    CoreValue::ObjectRef(recv_ref),
                                )
                            })?;
                            self.apply_corelib_outcome(call_stack, outcome)
                        }
                    }
                    HeapObject::Instance { type_id, .. } => {
                        let runtime_type = *type_id;
                        let body_tok = self
                            .state
                            .types
                            .resolve_external_interface_method(
                                runtime_type,
                                iface_def,
                                "get_Current",
                                0,
                            )
                            .or_else(|| {
                                let fallback = if iface_def == TypeId::IENUMERATOR_OF_T {
                                    TypeId::IENUMERATOR
                                } else {
                                    TypeId::IENUMERATOR_OF_T
                                };
                                self.state.types.resolve_external_interface_method(
                                    runtime_type,
                                    fallback,
                                    "get_Current",
                                    0,
                                )
                            })
                            .ok_or_else(|| {
                                ForgeError::runtime(
                                    548,
                                    format!(
                                        "runtime type {runtime_type} does not implement get_Current"
                                    ),
                                )
                                .with_context(format!("offset=0x{offset:04X}"))
                            })?;
                        let rt_type_args = self
                            .state
                            .types
                            .get(runtime_type)?
                            .generic_type_args
                            .clone();
                        if call_stack.len() >= self.config.max_call_depth {
                            return Err(ForgeError::runtime(
                                514,
                                format!(
                                    "maximum call depth ({}) exceeded invoking get_Current",
                                    self.config.max_call_depth
                                ),
                            ));
                        }
                        let frame = self.prepare_frame_with_generics(
                            body_tok,
                            vec![Value::ObjectRef(recv_ref)],
                            rt_type_args,
                            Vec::new(),
                        )?;
                        call_stack.push(frame);
                        Ok(true)
                    }
                    _ => Ok(false),
                }
            }
            (TypeId::IENUMERATOR, "Reset") => match self.state.heap.get(recv_ref)? {
                HeapObject::Enumerator { .. } => {
                    self.throw_builtin(call_stack, BuiltInExceptionKind::NotSupportedException)?;
                    Ok(true)
                }
                HeapObject::Instance { type_id, .. } => {
                    let runtime_type = *type_id;
                    if let Some(body_tok) = self.state.types.resolve_external_interface_method(
                        runtime_type,
                        TypeId::IENUMERATOR,
                        "Reset",
                        0,
                    ) {
                        let rt_type_args = self
                            .state
                            .types
                            .get(runtime_type)?
                            .generic_type_args
                            .clone();
                        let frame = self.prepare_frame_with_generics(
                            body_tok,
                            vec![Value::ObjectRef(recv_ref)],
                            rt_type_args,
                            Vec::new(),
                        )?;
                        call_stack.push(frame);
                        Ok(true)
                    } else {
                        self.throw_builtin(
                            call_stack,
                            BuiltInExceptionKind::NotSupportedException,
                        )?;
                        Ok(true)
                    }
                }
                _ => Ok(false),
            },
            _ => Ok(false),
        }
    }

    fn box_managed_if_primitive_for_stack(
        &mut self,
        call_stack: &[CallFrame],
        mv: ManagedValue,
    ) -> Result<Value> {
        let box_ty = match mv {
            ManagedValue::Null => return Ok(Value::Null),
            ManagedValue::Object(r) => return Ok(Value::ObjectRef(r)),
            ManagedValue::Bool(_) => TypeId::BOOLEAN,
            ManagedValue::I32(_) => TypeId::INT32,
            ManagedValue::I64(_) => TypeId::INT64,
            ManagedValue::F32(_) => TypeId::SINGLE,
            ManagedValue::F64(_) => TypeId::DOUBLE,
        };
        self.maybe_collect_garbage(call_stack, &[])?;
        let boxed = self.state.heap.alloc_boxed(box_ty, mv)?;
        Ok(Value::ObjectRef(boxed))
    }

    #[allow(clippy::too_many_lines)]
    fn drive_linq_continuation(
        &mut self,
        call_stack: &mut Vec<CallFrame>,
        task: LinqTask,
        start: DriveStart,
    ) -> Result<StepOutcome> {
        let action = {
            let mut host = EngineLinqHost {
                state: self.state,
                metadatas: self.metadatas,
            };
            drive_linq_task(&mut host, task, start)?
        };

        match action {
            LinqAction::Finish(opt_val) => {
                if let Some(caller) = call_stack.last_mut() {
                    if let Some(val) = opt_val {
                        caller.push(val)?;
                    }
                    Ok(StepOutcome::Continue)
                } else {
                    Ok(StepOutcome::Returned(opt_val))
                }
            }
            LinqAction::Throw { kind, message } => {
                self.throw_builtin_with_message(call_stack, kind, message.as_deref())?;
                Ok(StepOutcome::Continue)
            }
            LinqAction::InvokeExternalInterface {
                receiver,
                interface_id,
                method_name,
                task,
            } => {
                let runtime_type = self.state.heap.object_type_id(receiver)?;
                let body_tok = self
                    .state
                    .types
                    .resolve_external_interface_method(runtime_type, interface_id, method_name, 0)
                    .or_else(|| {
                        let fallback = match interface_id {
                            TypeId::IENUMERABLE_OF_T => Some(TypeId::IENUMERABLE),
                            TypeId::IENUMERATOR_OF_T => Some(TypeId::IENUMERATOR),
                            _ => None,
                        }?;
                        self.state.types.resolve_external_interface_method(
                            runtime_type,
                            fallback,
                            method_name,
                            0,
                        )
                    })
                    .ok_or_else(|| {
                        ForgeError::runtime(
                            548,
                            format!(
                                "runtime type {runtime_type} does not implement {interface_id}::{method_name}"
                            ),
                        )
                    })?;
                if call_stack.len() >= self.config.max_call_depth {
                    return Err(ForgeError::runtime(
                        514,
                        format!(
                            "maximum call depth ({}) exceeded invoking {method_name}",
                            self.config.max_call_depth
                        ),
                    ));
                }
                let rt_type_args = self
                    .state
                    .types
                    .get(runtime_type)?
                    .generic_type_args
                    .clone();
                let frame = self
                    .prepare_frame_with_generics(
                        body_tok,
                        vec![Value::ObjectRef(receiver)],
                        rt_type_args,
                        Vec::new(),
                    )?
                    .with_completion(FrameCompletion::LinqTask(Box::new(task)));
                call_stack.push(frame);
                Ok(StepOutcome::Continue)
            }
            LinqAction::InvokeDelegate {
                delegate_ref,
                args,
                task,
            } => {
                let (_, bound_target, method_handle) =
                    self.state.heap.get_delegate(delegate_ref)?;
                let target = self
                    .state
                    .method_targets
                    .get(usize::try_from(method_handle.raw()).unwrap_or(usize::MAX))
                    .cloned()
                    .ok_or_else(|| {
                        ForgeError::runtime(
                            531,
                            format!("unresolved LINQ delegate target handle {method_handle}"),
                        )
                    })?;
                let callee_has_this = self
                    .ensure_compiled(target.method_token)?
                    .signature
                    .has_this;
                if call_stack.len() >= self.config.max_call_depth {
                    return Err(ForgeError::runtime(
                        514,
                        format!(
                            "maximum call depth ({}) exceeded invoking LINQ delegate {}",
                            self.config.max_call_depth, target.method_token
                        ),
                    ));
                }
                let mut final_args = Vec::with_capacity(args.len() + usize::from(callee_has_this));
                if callee_has_this {
                    match bound_target {
                        Some(t) => final_args.push(Value::ObjectRef(t)),
                        None => final_args.push(Value::Null),
                    }
                }
                final_args.extend(args);
                let frame = self
                    .prepare_frame_with_generics(
                        target.method_token,
                        final_args,
                        target.type_args,
                        target.method_args,
                    )?
                    .with_completion(FrameCompletion::LinqTask(Box::new(task)));
                call_stack.push(frame);

                if !callee_has_this
                    && let Some(owner_type) = self.state.types.method_owner(target.method_token)
                    && let Some(cctor_tok) = self
                        .state
                        .statics
                        .needs_cctor(&self.state.types, owner_type)
                    && cctor_tok != target.method_token
                {
                    self.state.statics.mark_cctor_running(owner_type);
                    self.state.cctor_owners.insert(owner_type, self.thread_id);
                    self.threads.register_cctor(owner_type);
                    let cctor_frame = self
                        .prepare_frame(cctor_tok, Vec::new())?
                        .with_completion(FrameCompletion::MarkCctorInitialized(owner_type));
                    call_stack.push(cctor_frame);
                }
                Ok(StepOutcome::Continue)
            }
        }
    }

    #[allow(clippy::too_many_lines)]
    fn execute_linq_method(
        &mut self,
        call_stack: &mut Vec<CallFrame>,
        method_name: &str,
        sig: &MethodSig,
        method_args: &[ElementType],
        offset: usize,
    ) -> Result<bool> {
        // Generators (`Range`, `Repeat`, `Empty`) do not take a `source` enumerable.
        match (method_name, sig.params.len()) {
            ("Range", 2) => {
                let core_args = pop_core_args(call_stack, 2)?;
                let outcome =
                    self.run_corelib(call_stack, |ctx| dispatch_enumerable_range(ctx, &core_args))?;
                return self.apply_corelib_outcome(call_stack, outcome);
            }
            ("Repeat", 2) => {
                let elem_ty = method_args.first().cloned().unwrap_or(ElementType::Object);
                let core_args = pop_core_args(call_stack, 2)?;
                let outcome = self.run_corelib(call_stack, |ctx| {
                    dispatch_enumerable_repeat(ctx, &elem_ty, &core_args)
                })?;
                return self.apply_corelib_outcome(call_stack, outcome);
            }
            ("Empty", 0) => {
                let outcome = self.run_corelib(call_stack, dispatch_enumerable_empty)?;
                return self.apply_corelib_outcome(call_stack, outcome);
            }
            _ => {}
        }

        // Check if this is one of the supported `System.Linq.Enumerable` operators.
        if !matches!(
            method_name,
            "Where"
                | "Select"
                | "SelectMany"
                | "Take"
                | "Skip"
                | "Distinct"
                | "DistinctBy"
                | "ExceptBy"
                | "IntersectBy"
                | "UnionBy"
                | "Chunk"
                | "CountBy"
                | "AggregateBy"
                | "Index"
                | "Reverse"
                | "Order"
                | "OrderDescending"
                | "OrderBy"
                | "OrderByDescending"
                | "ThenBy"
                | "ThenByDescending"
                | "Concat"
                | "Cast"
                | "ToList"
                | "ToArray"
                | "ToHashSet"
                | "ToDictionary"
                | "First"
                | "FirstOrDefault"
                | "Last"
                | "LastOrDefault"
                | "Single"
                | "SingleOrDefault"
                | "ElementAt"
                | "ElementAtOrDefault"
                | "Any"
                | "All"
                | "Contains"
                | "Count"
                | "LongCount"
                | "Sum"
                | "Min"
                | "Max"
                | "MinBy"
                | "MaxBy"
                | "Average"
                | "Aggregate"
        ) {
            return Ok(false);
        }

        let param_count = sig.params.len();
        let mut args = Vec::with_capacity(param_count);
        {
            let caller = current_frame_mut(call_stack)?;
            for _ in 0..param_count {
                args.push(caller.pop()?);
            }
        }
        args.reverse();

        let source_val = args.first().copied().unwrap_or(Value::Null);
        let source_ref = match source_val {
            Value::Null => {
                self.throw_builtin_with_message(
                    call_stack,
                    BuiltInExceptionKind::ArgumentNullException,
                    Some("Value cannot be null. (Parameter 'source')"),
                )?;
                return Ok(true);
            }
            Value::ObjectRef(r) => r,
            other => {
                return Err(ForgeError::runtime(
                    509,
                    format!(
                        "Enumerable.{method_name} expected IEnumerable<T> source, found {other}"
                    ),
                )
                .with_context(format!("offset=0x{offset:04X}")));
            }
        };

        let mut extra_roots: Vec<GcRef> = args
            .iter()
            .filter_map(|v| match *v {
                Value::ObjectRef(r) => Some(r),
                _ => None,
            })
            .collect();

        // Helper for validating non-null delegate arguments immediately (`.NET 10` eager validation).
        let require_delegate =
            |arg: Value, param_name: &str| -> core::result::Result<GcRef, String> {
                match arg {
                    Value::ObjectRef(r) => Ok(r),
                    Value::Null => Err(format!("Value cannot be null. (Parameter '{param_name}')")),
                    _ => Err(format!("Invalid delegate argument for '{param_name}'")),
                }
            };

        // --- Deferred sequence operators ---
        match (method_name, param_count) {
            ("Cast", 1) => {
                current_frame_mut(call_stack)?.push(Value::ObjectRef(source_ref))?;
                return Ok(true);
            }
            ("Where", 2) => {
                let pred = match require_delegate(args[1], "predicate") {
                    Ok(r) => r,
                    Err(msg) => {
                        self.throw_builtin_with_message(
                            call_stack,
                            BuiltInExceptionKind::ArgumentNullException,
                            Some(&msg),
                        )?;
                        return Ok(true);
                    }
                };
                let indexed = is_indexed_func_param(&sig.params[1]);
                self.maybe_collect_garbage(call_stack, &extra_roots)?;
                let seq = self.state.heap.alloc_linq_sequence(
                    TypeId::LINQ_SEQUENCE,
                    LinqSequenceKind::Where {
                        source: source_ref,
                        predicate: pred,
                        indexed,
                    },
                )?;
                current_frame_mut(call_stack)?.push(Value::ObjectRef(seq))?;
                return Ok(true);
            }
            ("Select", 2) => {
                let sel = match require_delegate(args[1], "selector") {
                    Ok(r) => r,
                    Err(msg) => {
                        self.throw_builtin_with_message(
                            call_stack,
                            BuiltInExceptionKind::ArgumentNullException,
                            Some(&msg),
                        )?;
                        return Ok(true);
                    }
                };
                let indexed = is_indexed_func_param(&sig.params[1]);
                self.maybe_collect_garbage(call_stack, &extra_roots)?;
                let seq = self.state.heap.alloc_linq_sequence(
                    TypeId::LINQ_SEQUENCE,
                    LinqSequenceKind::Select {
                        source: source_ref,
                        selector: sel,
                        indexed,
                    },
                )?;
                current_frame_mut(call_stack)?.push(Value::ObjectRef(seq))?;
                return Ok(true);
            }
            ("SelectMany", 2 | 3) => {
                let coll_sel = match require_delegate(args[1], "selector") {
                    Ok(r) => r,
                    Err(msg) => {
                        self.throw_builtin_with_message(
                            call_stack,
                            BuiltInExceptionKind::ArgumentNullException,
                            Some(&msg),
                        )?;
                        return Ok(true);
                    }
                };
                let res_sel = if param_count == 3 {
                    match require_delegate(args[2], "resultSelector") {
                        Ok(r) => Some(r),
                        Err(msg) => {
                            self.throw_builtin_with_message(
                                call_stack,
                                BuiltInExceptionKind::ArgumentNullException,
                                Some(&msg),
                            )?;
                            return Ok(true);
                        }
                    }
                } else {
                    None
                };
                self.maybe_collect_garbage(call_stack, &extra_roots)?;
                let seq = self.state.heap.alloc_linq_sequence(
                    TypeId::LINQ_SEQUENCE,
                    LinqSequenceKind::SelectMany {
                        source: source_ref,
                        collection_selector: coll_sel,
                        result_selector: res_sel,
                    },
                )?;
                current_frame_mut(call_stack)?.push(Value::ObjectRef(seq))?;
                return Ok(true);
            }
            ("Take", 2) => {
                if matches!(sig.params.get(1), Some(ElementType::I4)) {
                    let raw_count = args[1].expect_i32("Enumerable.Take(source, int)")?;
                    let count = usize::try_from(raw_count.max(0)).unwrap_or(0);
                    self.maybe_collect_garbage(call_stack, &extra_roots)?;
                    let seq = self.state.heap.alloc_linq_sequence(
                        TypeId::LINQ_SEQUENCE,
                        LinqSequenceKind::Take {
                            source: source_ref,
                            count,
                        },
                    )?;
                    current_frame_mut(call_stack)?.push(Value::ObjectRef(seq))?;
                } else {
                    let (sv, sfe, ev, efe) = match args[1] {
                        Value::Null => (0, false, 0, false),
                        Value::ObjectRef(r) => self.state.heap.get_range(r)?,
                        other => {
                            return Err(ForgeError::runtime(
                                509,
                                format!(
                                    "Enumerable.Take(source, Range) expected Range, found {other}"
                                ),
                            ));
                        }
                    };
                    self.maybe_collect_garbage(call_stack, &extra_roots)?;
                    let seq = self.state.heap.alloc_linq_sequence(
                        TypeId::LINQ_SEQUENCE,
                        LinqSequenceKind::TakeRange {
                            source: source_ref,
                            start_value: sv,
                            start_from_end: sfe,
                            end_value: ev,
                            end_from_end: efe,
                        },
                    )?;
                    current_frame_mut(call_stack)?.push(Value::ObjectRef(seq))?;
                }
                return Ok(true);
            }
            ("Skip", 2) => {
                let raw_count = args[1].expect_i32("Enumerable.Skip(source, int)")?;
                let count = usize::try_from(raw_count.max(0)).unwrap_or(0);
                self.maybe_collect_garbage(call_stack, &extra_roots)?;
                let seq = self.state.heap.alloc_linq_sequence(
                    TypeId::LINQ_SEQUENCE,
                    LinqSequenceKind::Skip {
                        source: source_ref,
                        count,
                    },
                )?;
                current_frame_mut(call_stack)?.push(Value::ObjectRef(seq))?;
                return Ok(true);
            }
            ("Distinct", 1 | 2) => {
                let comparer = args.get(1).and_then(|v| match *v {
                    Value::ObjectRef(r) => Some(r),
                    _ => None,
                });
                self.maybe_collect_garbage(call_stack, &extra_roots)?;
                let seq = self.state.heap.alloc_linq_sequence(
                    TypeId::LINQ_SEQUENCE,
                    LinqSequenceKind::Distinct {
                        source: source_ref,
                        comparer,
                    },
                )?;
                current_frame_mut(call_stack)?.push(Value::ObjectRef(seq))?;
                return Ok(true);
            }
            ("Reverse", 1) => {
                self.maybe_collect_garbage(call_stack, &extra_roots)?;
                let seq = self.state.heap.alloc_linq_sequence(
                    TypeId::LINQ_SEQUENCE,
                    LinqSequenceKind::Reverse { source: source_ref },
                )?;
                current_frame_mut(call_stack)?.push(Value::ObjectRef(seq))?;
                return Ok(true);
            }
            ("Order" | "OrderDescending", 1 | 2) => {
                let desc = method_name == "OrderDescending";
                let comparer = args.get(1).and_then(|v| match *v {
                    Value::ObjectRef(r) => Some(r),
                    _ => None,
                });
                self.maybe_collect_garbage(call_stack, &extra_roots)?;
                let seq = self.state.heap.alloc_linq_sequence(
                    TypeId::LINQ_SEQUENCE,
                    LinqSequenceKind::OrderBy {
                        source: source_ref,
                        keys: vec![OrderKeySpec {
                            selector: None,
                            descending: desc,
                            comparer,
                        }],
                    },
                )?;
                current_frame_mut(call_stack)?.push(Value::ObjectRef(seq))?;
                return Ok(true);
            }
            ("OrderBy" | "OrderByDescending", 2 | 3) => {
                let key_sel = match require_delegate(args[1], "keySelector") {
                    Ok(r) => r,
                    Err(msg) => {
                        self.throw_builtin_with_message(
                            call_stack,
                            BuiltInExceptionKind::ArgumentNullException,
                            Some(&msg),
                        )?;
                        return Ok(true);
                    }
                };
                let desc = method_name == "OrderByDescending";
                let comparer = args.get(2).and_then(|v| match *v {
                    Value::ObjectRef(r) => Some(r),
                    _ => None,
                });
                self.maybe_collect_garbage(call_stack, &extra_roots)?;
                let seq = self.state.heap.alloc_linq_sequence(
                    TypeId::LINQ_SEQUENCE,
                    LinqSequenceKind::OrderBy {
                        source: source_ref,
                        keys: vec![OrderKeySpec {
                            selector: Some(key_sel),
                            descending: desc,
                            comparer,
                        }],
                    },
                )?;
                current_frame_mut(call_stack)?.push(Value::ObjectRef(seq))?;
                return Ok(true);
            }
            ("ThenBy" | "ThenByDescending", 2 | 3) => {
                let key_sel = match require_delegate(args[1], "keySelector") {
                    Ok(r) => r,
                    Err(msg) => {
                        self.throw_builtin_with_message(
                            call_stack,
                            BuiltInExceptionKind::ArgumentNullException,
                            Some(&msg),
                        )?;
                        return Ok(true);
                    }
                };
                let desc = method_name == "ThenByDescending";
                let comparer = args.get(2).and_then(|v| match *v {
                    Value::ObjectRef(r) => Some(r),
                    _ => None,
                });
                let (base_source, mut keys) =
                    if let Ok((_, LinqSequenceKind::OrderBy { source, keys })) =
                        self.state.heap.linq_sequence(source_ref)
                    {
                        (*source, keys.clone())
                    } else {
                        (source_ref, Vec::new())
                    };
                keys.push(OrderKeySpec {
                    selector: Some(key_sel),
                    descending: desc,
                    comparer,
                });
                extra_roots.push(base_source);
                for spec in &keys {
                    if let Some(k) = spec.selector {
                        extra_roots.push(k);
                    }
                    if let Some(c) = spec.comparer {
                        extra_roots.push(c);
                    }
                }
                self.maybe_collect_garbage(call_stack, &extra_roots)?;
                let seq = self.state.heap.alloc_linq_sequence(
                    TypeId::LINQ_SEQUENCE,
                    LinqSequenceKind::OrderBy {
                        source: base_source,
                        keys,
                    },
                )?;
                current_frame_mut(call_stack)?.push(Value::ObjectRef(seq))?;
                return Ok(true);
            }
            ("Chunk", 2) => {
                let raw_size = args[1].expect_i32("Enumerable.Chunk(source, int)")?;
                if raw_size <= 0 {
                    self.throw_builtin_with_message(
                        call_stack,
                        BuiltInExceptionKind::ArgumentOutOfRangeException,
                        Some("size must be greater than zero. (Parameter 'size')"),
                    )?;
                    return Ok(true);
                }
                let size = usize::try_from(raw_size).unwrap_or(1);
                let elem_ty = method_args.first().cloned().unwrap_or(ElementType::Object);
                let elem_kind = self.element_type_to_array_kind(&elem_ty)?;
                self.maybe_collect_garbage(call_stack, &extra_roots)?;
                let seq = self.state.heap.alloc_linq_sequence(
                    TypeId::LINQ_SEQUENCE,
                    LinqSequenceKind::Chunk {
                        source: source_ref,
                        size,
                        elem_kind,
                    },
                )?;
                current_frame_mut(call_stack)?.push(Value::ObjectRef(seq))?;
                return Ok(true);
            }
            ("DistinctBy", 2 | 3) => {
                let key_sel = match require_delegate(args[1], "keySelector") {
                    Ok(r) => r,
                    Err(msg) => {
                        self.throw_builtin_with_message(
                            call_stack,
                            BuiltInExceptionKind::ArgumentNullException,
                            Some(&msg),
                        )?;
                        return Ok(true);
                    }
                };
                let comparer = args.get(2).and_then(|v| match *v {
                    Value::ObjectRef(r) => Some(r),
                    _ => None,
                });
                self.maybe_collect_garbage(call_stack, &extra_roots)?;
                let seq = self.state.heap.alloc_linq_sequence(
                    TypeId::LINQ_SEQUENCE,
                    LinqSequenceKind::DistinctBy {
                        source: source_ref,
                        key_selector: key_sel,
                        comparer,
                    },
                )?;
                current_frame_mut(call_stack)?.push(Value::ObjectRef(seq))?;
                return Ok(true);
            }
            ("ExceptBy" | "IntersectBy" | "UnionBy", 3 | 4) => {
                let second_ref = match args[1] {
                    Value::ObjectRef(r) => r,
                    Value::Null => {
                        self.throw_builtin_with_message(
                            call_stack,
                            BuiltInExceptionKind::ArgumentNullException,
                            Some("Value cannot be null. (Parameter 'second')"),
                        )?;
                        return Ok(true);
                    }
                    other => {
                        return Err(ForgeError::runtime(
                            509,
                            format!(
                                "Enumerable.{method_name} expected second sequence, found {other}"
                            ),
                        ));
                    }
                };
                let key_sel = match require_delegate(args[2], "keySelector") {
                    Ok(r) => r,
                    Err(msg) => {
                        self.throw_builtin_with_message(
                            call_stack,
                            BuiltInExceptionKind::ArgumentNullException,
                            Some(&msg),
                        )?;
                        return Ok(true);
                    }
                };
                let comparer = args.get(3).and_then(|v| match *v {
                    Value::ObjectRef(r) => Some(r),
                    _ => None,
                });
                self.maybe_collect_garbage(call_stack, &extra_roots)?;
                let seq = match method_name {
                    "ExceptBy" => self.state.heap.alloc_linq_sequence(
                        TypeId::LINQ_SEQUENCE,
                        LinqSequenceKind::ExceptBy {
                            first: source_ref,
                            second: second_ref,
                            key_selector: key_sel,
                            comparer,
                        },
                    )?,
                    "IntersectBy" => self.state.heap.alloc_linq_sequence(
                        TypeId::LINQ_SEQUENCE,
                        LinqSequenceKind::IntersectBy {
                            first: source_ref,
                            second: second_ref,
                            key_selector: key_sel,
                            comparer,
                        },
                    )?,
                    _ => {
                        let concat_seq = self.state.heap.alloc_linq_sequence(
                            TypeId::LINQ_SEQUENCE,
                            LinqSequenceKind::Concat {
                                first: source_ref,
                                second: second_ref,
                            },
                        )?;
                        self.state.heap.alloc_linq_sequence(
                            TypeId::LINQ_SEQUENCE,
                            LinqSequenceKind::DistinctBy {
                                source: concat_seq,
                                key_selector: key_sel,
                                comparer,
                            },
                        )?
                    }
                };
                current_frame_mut(call_stack)?.push(Value::ObjectRef(seq))?;
                return Ok(true);
            }
            ("CountBy", 2 | 3) => {
                let key_sel = match require_delegate(args[1], "keySelector") {
                    Ok(r) => r,
                    Err(msg) => {
                        self.throw_builtin_with_message(
                            call_stack,
                            BuiltInExceptionKind::ArgumentNullException,
                            Some(&msg),
                        )?;
                        return Ok(true);
                    }
                };
                let comparer = args.get(2).and_then(|v| match *v {
                    Value::ObjectRef(r) => Some(r),
                    _ => None,
                });
                let key_ty = method_args.get(1).cloned().unwrap_or(ElementType::Object);
                let kvp_type_id = self
                    .state
                    .types
                    .instantiate_generic_type_by_id_in_assemblies(
                        TypeId::KEY_VALUE_PAIR,
                        vec![key_ty, ElementType::I4],
                        self.metadatas,
                    )?;
                self.maybe_collect_garbage(call_stack, &extra_roots)?;
                let seq = self.state.heap.alloc_linq_sequence(
                    TypeId::LINQ_SEQUENCE,
                    LinqSequenceKind::CountBy {
                        source: source_ref,
                        key_selector: key_sel,
                        comparer,
                        kvp_type_id,
                    },
                )?;
                current_frame_mut(call_stack)?.push(Value::ObjectRef(seq))?;
                return Ok(true);
            }
            ("AggregateBy", 4 | 5) => {
                let key_sel = match require_delegate(args[1], "keySelector") {
                    Ok(r) => r,
                    Err(msg) => {
                        self.throw_builtin_with_message(
                            call_stack,
                            BuiltInExceptionKind::ArgumentNullException,
                            Some(&msg),
                        )?;
                        return Ok(true);
                    }
                };
                let is_seed_factory =
                    matches!(sig.params.get(2), Some(ElementType::GenericInst { .. }));
                let (seed_value, seed_selector) = if is_seed_factory {
                    match require_delegate(args[2], "seedSelector") {
                        Ok(r) => (ManagedValue::Null, Some(r)),
                        Err(msg) => {
                            self.throw_builtin_with_message(
                                call_stack,
                                BuiltInExceptionKind::ArgumentNullException,
                                Some(&msg),
                            )?;
                            return Ok(true);
                        }
                    }
                } else {
                    (value_to_managed_generic(args[2]), None)
                };
                let func = match require_delegate(args[3], "func") {
                    Ok(r) => r,
                    Err(msg) => {
                        self.throw_builtin_with_message(
                            call_stack,
                            BuiltInExceptionKind::ArgumentNullException,
                            Some(&msg),
                        )?;
                        return Ok(true);
                    }
                };
                let comparer = args.get(4).and_then(|v| match *v {
                    Value::ObjectRef(r) => Some(r),
                    _ => None,
                });
                let key_ty = method_args.get(1).cloned().unwrap_or(ElementType::Object);
                let acc_ty = method_args.get(2).cloned().unwrap_or(ElementType::Object);
                let kvp_type_id = self
                    .state
                    .types
                    .instantiate_generic_type_by_id_in_assemblies(
                        TypeId::KEY_VALUE_PAIR,
                        vec![key_ty, acc_ty],
                        self.metadatas,
                    )?;
                self.maybe_collect_garbage(call_stack, &extra_roots)?;
                let seq = self.state.heap.alloc_linq_sequence(
                    TypeId::LINQ_SEQUENCE,
                    LinqSequenceKind::AggregateBy {
                        source: source_ref,
                        key_selector: key_sel,
                        seed_value,
                        seed_selector,
                        func,
                        comparer,
                        kvp_type_id,
                    },
                )?;
                current_frame_mut(call_stack)?.push(Value::ObjectRef(seq))?;
                return Ok(true);
            }
            ("Index", 1) => {
                let elem_ty = method_args.first().cloned().unwrap_or(ElementType::Object);
                let tuple_type_id = self
                    .state
                    .types
                    .instantiate_generic_type_by_id_in_assemblies(
                        TypeId::VALUE_TUPLE_2,
                        vec![ElementType::I4, elem_ty],
                        self.metadatas,
                    )?;
                self.maybe_collect_garbage(call_stack, &extra_roots)?;
                let seq = self.state.heap.alloc_linq_sequence(
                    TypeId::LINQ_SEQUENCE,
                    LinqSequenceKind::Index {
                        source: source_ref,
                        tuple_type_id,
                    },
                )?;
                current_frame_mut(call_stack)?.push(Value::ObjectRef(seq))?;
                return Ok(true);
            }
            ("Concat", 2) => {
                let second_ref = match args[1] {
                    Value::ObjectRef(r) => r,
                    Value::Null => {
                        self.throw_builtin_with_message(
                            call_stack,
                            BuiltInExceptionKind::ArgumentNullException,
                            Some("Value cannot be null. (Parameter 'second')"),
                        )?;
                        return Ok(true);
                    }
                    other => {
                        return Err(ForgeError::runtime(
                            509,
                            format!("Enumerable.Concat expected second sequence, found {other}"),
                        ));
                    }
                };
                self.maybe_collect_garbage(call_stack, &extra_roots)?;
                let seq = self.state.heap.alloc_linq_sequence(
                    TypeId::LINQ_SEQUENCE,
                    LinqSequenceKind::Concat {
                        first: source_ref,
                        second: second_ref,
                    },
                )?;
                current_frame_mut(call_stack)?.push(Value::ObjectRef(seq))?;
                return Ok(true);
            }
            _ => {}
        }

        // --- Terminal operators ---
        let elem_ty = method_args.first().cloned().unwrap_or(ElementType::Object);
        let default_elem_val = self.default_value_for_element_type_alloc(&elem_ty)?;

        let terminal_state = match (method_name, param_count) {
            ("ToList", 1) => {
                let list_type_id = self
                    .state
                    .types
                    .instantiate_generic_type_by_id_in_assemblies(
                        TypeId::LIST,
                        vec![elem_ty.clone()],
                        self.metadatas,
                    )?;
                let elem_kind = self.element_type_to_array_kind(&elem_ty)?;
                TerminalState::ToList {
                    list_type_id,
                    elem_type: elem_ty,
                    elem_kind,
                    items: Vec::new(),
                }
            }
            ("ToArray", 1) => {
                let elem_kind = self.element_type_to_array_kind(&elem_ty)?;
                TerminalState::ToArray {
                    elem_type: elem_ty,
                    elem_kind,
                    items: Vec::new(),
                }
            }
            ("ToHashSet", 1 | 2) => {
                let comparer = args.get(1).and_then(|v| match *v {
                    Value::ObjectRef(r) => Some(r),
                    _ => None,
                });
                let set_type_id = self
                    .state
                    .types
                    .instantiate_generic_type_by_id_in_assemblies(
                        TypeId::HASH_SET,
                        vec![elem_ty.clone()],
                        self.metadatas,
                    )?;
                let elem_kind = self.element_type_to_array_kind(&elem_ty)?;
                TerminalState::ToHashSet {
                    set_type_id,
                    elem_type: elem_ty,
                    elem_kind,
                    comparer,
                    items: Vec::new(),
                }
            }
            ("ToDictionary", 2..=4) => {
                let key_sel = match require_delegate(args[1], "keySelector") {
                    Ok(r) => r,
                    Err(msg) => {
                        self.throw_builtin_with_message(
                            call_stack,
                            BuiltInExceptionKind::ArgumentNullException,
                            Some(&msg),
                        )?;
                        return Ok(true);
                    }
                };
                // Distinguish 3-arg `(source, keySel, IEqualityComparer<TKey>)` (`method_args.len() == 2`)
                // from `(source, keySel, elementSelector)` (`method_args.len() == 3`), and handle
                // 4-arg `(source, keySel, elementSelector, IEqualityComparer<TKey>)`.
                let has_elem_sel = param_count == 4 || (param_count == 3 && method_args.len() >= 3);
                let elem_sel = if has_elem_sel {
                    match require_delegate(args[2], "elementSelector") {
                        Ok(r) => Some(r),
                        Err(msg) => {
                            self.throw_builtin_with_message(
                                call_stack,
                                BuiltInExceptionKind::ArgumentNullException,
                                Some(&msg),
                            )?;
                            return Ok(true);
                        }
                    }
                } else {
                    None
                };
                let comparer = if param_count == 4 {
                    match args[3] {
                        Value::ObjectRef(r) => Some(r),
                        _ => None,
                    }
                } else if param_count == 3 && !has_elem_sel {
                    match args[2] {
                        Value::ObjectRef(r) => Some(r),
                        _ => None,
                    }
                } else {
                    None
                };
                let key_ty = method_args.get(1).cloned().unwrap_or(ElementType::Object);
                let val_ty = if has_elem_sel {
                    method_args.get(2).cloned().unwrap_or(ElementType::Object)
                } else {
                    elem_ty
                };
                let dict_type_id = self
                    .state
                    .types
                    .instantiate_generic_type_by_id_in_assemblies(
                        TypeId::DICTIONARY,
                        vec![key_ty.clone(), val_ty.clone()],
                        self.metadatas,
                    )?;
                TerminalState::ToDictionary {
                    dict_type_id,
                    key_type: key_ty,
                    val_type: val_ty,
                    key_selector: key_sel,
                    elem_selector: elem_sel,
                    comparer,
                    entries: Vec::new(),
                }
            }
            ("First" | "FirstOrDefault", 1..=3) => {
                let require_match = method_name == "First";
                let (predicate, default_val) =
                    match parse_predicate_and_default(sig, &args, default_elem_val) {
                        Ok(pair) => pair,
                        Err(msg) => {
                            self.throw_builtin_with_message(
                                call_stack,
                                BuiltInExceptionKind::ArgumentNullException,
                                Some(&msg),
                            )?;
                            return Ok(true);
                        }
                    };
                TerminalState::First {
                    require_match,
                    default_val,
                    predicate,
                }
            }
            ("Last" | "LastOrDefault", 1..=3) => {
                let require_match = method_name == "Last";
                let (predicate, default_val) =
                    match parse_predicate_and_default(sig, &args, default_elem_val) {
                        Ok(pair) => pair,
                        Err(msg) => {
                            self.throw_builtin_with_message(
                                call_stack,
                                BuiltInExceptionKind::ArgumentNullException,
                                Some(&msg),
                            )?;
                            return Ok(true);
                        }
                    };
                TerminalState::Last {
                    require_match,
                    default_val,
                    predicate,
                    found: None,
                }
            }
            ("Single" | "SingleOrDefault", 1..=3) => {
                let require_match = method_name == "Single";
                let (predicate, default_val) =
                    match parse_predicate_and_default(sig, &args, default_elem_val) {
                        Ok(pair) => pair,
                        Err(msg) => {
                            self.throw_builtin_with_message(
                                call_stack,
                                BuiltInExceptionKind::ArgumentNullException,
                                Some(&msg),
                            )?;
                            return Ok(true);
                        }
                    };
                TerminalState::Single {
                    require_match,
                    default_val,
                    predicate,
                    found: None,
                }
            }
            ("ElementAt" | "ElementAtOrDefault", 2) => {
                let require_match = method_name == "ElementAt";
                let idx = args[1].expect_i32("Enumerable.ElementAt(source, int)")?;
                let Ok(target_index) = usize::try_from(idx) else {
                    if require_match {
                        self.throw_builtin(
                            call_stack,
                            BuiltInExceptionKind::ArgumentOutOfRangeException,
                        )?;
                    } else {
                        current_frame_mut(call_stack)?.push(default_elem_val)?;
                    }
                    return Ok(true);
                };
                TerminalState::ElementAt {
                    target_index,
                    current_index: 0,
                    require_match,
                    default_val: default_elem_val,
                }
            }
            ("Any", 1) => TerminalState::Any { predicate: None },
            ("Any", 2) => {
                let pred = match require_delegate(args[1], "predicate") {
                    Ok(r) => r,
                    Err(msg) => {
                        self.throw_builtin_with_message(
                            call_stack,
                            BuiltInExceptionKind::ArgumentNullException,
                            Some(&msg),
                        )?;
                        return Ok(true);
                    }
                };
                TerminalState::Any {
                    predicate: Some(pred),
                }
            }
            ("All", 2) => {
                let pred = match require_delegate(args[1], "predicate") {
                    Ok(r) => r,
                    Err(msg) => {
                        self.throw_builtin_with_message(
                            call_stack,
                            BuiltInExceptionKind::ArgumentNullException,
                            Some(&msg),
                        )?;
                        return Ok(true);
                    }
                };
                TerminalState::All { predicate: pred }
            }
            ("Contains", 2) => {
                let needle = args[1]
                    .into_managed(&elem_ty)
                    .unwrap_or_else(|_| value_to_managed_generic(args[1]));
                TerminalState::Contains { needle }
            }
            ("Count" | "LongCount", 1 | 2) => {
                let is_long = method_name == "LongCount";
                let predicate = if param_count == 2 {
                    match require_delegate(args[1], "predicate") {
                        Ok(r) => Some(r),
                        Err(msg) => {
                            self.throw_builtin_with_message(
                                call_stack,
                                BuiltInExceptionKind::ArgumentNullException,
                                Some(&msg),
                            )?;
                            return Ok(true);
                        }
                    }
                } else {
                    None
                };
                TerminalState::Count {
                    is_long,
                    predicate,
                    count: 0,
                }
            }
            ("Sum", 1 | 2) => {
                let selector = if param_count == 2 {
                    match require_delegate(args[1], "selector") {
                        Ok(r) => Some(r),
                        Err(msg) => {
                            self.throw_builtin_with_message(
                                call_stack,
                                BuiltInExceptionKind::ArgumentNullException,
                                Some(&msg),
                            )?;
                            return Ok(true);
                        }
                    }
                } else {
                    None
                };
                let asm_idx = self.current_asm_idx(call_stack);
                let Some(kind) = self.numeric_kind_from_element(asm_idx, &sig.return_type) else {
                    return Ok(false);
                };
                TerminalState::Sum {
                    kind,
                    selector,
                    acc_i32: 0,
                    acc_i64: 0,
                    acc_f64_bits: 0.0f64.to_bits(),
                    acc_decimal: ForgeDecimal::from_i32(0),
                }
            }
            ("Average", 1 | 2) => {
                let selector = if param_count == 2 {
                    match require_delegate(args[1], "selector") {
                        Ok(r) => Some(r),
                        Err(msg) => {
                            self.throw_builtin_with_message(
                                call_stack,
                                BuiltInExceptionKind::ArgumentNullException,
                                Some(&msg),
                            )?;
                            return Ok(true);
                        }
                    }
                } else {
                    None
                };
                let asm_idx = self.current_asm_idx(call_stack);
                let Some(kind) = self.detect_average_numeric_kind(asm_idx, sig) else {
                    return Ok(false);
                };
                TerminalState::Average {
                    kind,
                    selector,
                    sum_i64: 0,
                    sum_f64_bits: 0.0f64.to_bits(),
                    sum_decimal: ForgeDecimal::from_i32(0),
                    count: 0,
                }
            }
            ("MinBy" | "MaxBy", 2 | 3) => {
                let is_max = method_name == "MaxBy";
                let key_sel = match require_delegate(args[1], "keySelector") {
                    Ok(r) => r,
                    Err(msg) => {
                        self.throw_builtin_with_message(
                            call_stack,
                            BuiltInExceptionKind::ArgumentNullException,
                            Some(&msg),
                        )?;
                        return Ok(true);
                    }
                };
                let comparer = args.get(2).and_then(|v| match *v {
                    Value::ObjectRef(r) => Some(r),
                    _ => None,
                });
                let asm_idx = self.current_asm_idx(call_stack);
                let is_nullable_elem = matches!(
                    &elem_ty,
                    ElementType::GenericInst { generic_type, .. }
                        if self
                            .state
                            .types
                            .resolve_type_token_in_assemblies(asm_idx, *generic_type, self.metadatas)
                            .ok()
                            == Some(TypeId::NULLABLE_OF_T)
                );
                let is_value_type = is_value_type_element(&elem_ty) && !is_nullable_elem;
                TerminalState::MinMaxBy {
                    is_max,
                    is_value_type,
                    key_selector: key_sel,
                    comparer,
                    best_item: None,
                    best_key: None,
                }
            }
            ("Min" | "Max", 1 | 2) => {
                let is_max = method_name == "Max";
                let selector = if param_count == 2 {
                    match require_delegate(args[1], "selector") {
                        Ok(r) => Some(r),
                        Err(msg) => {
                            self.throw_builtin_with_message(
                                call_stack,
                                BuiltInExceptionKind::ArgumentNullException,
                                Some(&msg),
                            )?;
                            return Ok(true);
                        }
                    }
                } else {
                    None
                };
                let result_ty = substitute_element_type(&sig.return_type, &[], method_args)
                    .unwrap_or_else(|_| sig.return_type.clone());
                let is_value_type = is_value_type_element(&result_ty);
                TerminalState::MinMax {
                    is_max,
                    is_value_type,
                    selector,
                    best: None,
                }
            }
            ("Aggregate", 2) => {
                let func = match require_delegate(args[1], "func") {
                    Ok(r) => r,
                    Err(msg) => {
                        self.throw_builtin_with_message(
                            call_stack,
                            BuiltInExceptionKind::ArgumentNullException,
                            Some(&msg),
                        )?;
                        return Ok(true);
                    }
                };
                TerminalState::Aggregate {
                    func,
                    result_selector: None,
                    acc: None,
                }
            }
            ("Aggregate", 3 | 4) => {
                let seed = value_to_managed_generic(args[1]);
                let func = match require_delegate(args[2], "func") {
                    Ok(r) => r,
                    Err(msg) => {
                        self.throw_builtin_with_message(
                            call_stack,
                            BuiltInExceptionKind::ArgumentNullException,
                            Some(&msg),
                        )?;
                        return Ok(true);
                    }
                };
                let result_selector = if param_count == 4 {
                    match require_delegate(args[3], "resultSelector") {
                        Ok(r) => Some(r),
                        Err(msg) => {
                            self.throw_builtin_with_message(
                                call_stack,
                                BuiltInExceptionKind::ArgumentNullException,
                                Some(&msg),
                            )?;
                            return Ok(true);
                        }
                    }
                } else {
                    None
                };
                TerminalState::Aggregate {
                    func,
                    result_selector,
                    acc: Some(seed),
                }
            }
            _ => return Ok(false),
        };

        let _ = self.drive_linq_continuation(
            call_stack,
            LinqTask::with_root(LinqCont::TerminalStart {
                state: terminal_state,
            }),
            DriveStart::GetEnumerator(source_ref),
        )?;
        Ok(true)
    }

    fn numeric_kind_from_element(&self, asm_idx: usize, ty: &ElementType) -> Option<NumericKind> {
        match ty {
            ElementType::I4 => Some(NumericKind::I32),
            ElementType::I8 => Some(NumericKind::I64),
            ElementType::R4 => Some(NumericKind::F32),
            ElementType::R8 => Some(NumericKind::F64),
            ElementType::ValueType(tok) => {
                if self
                    .state
                    .types
                    .resolve_type_token_in_assemblies(asm_idx, *tok, self.metadatas)
                    .ok()
                    == Some(TypeId::DECIMAL)
                {
                    Some(NumericKind::Decimal)
                } else {
                    None
                }
            }
            _ => None,
        }
    }

    fn detect_average_numeric_kind(&self, asm_idx: usize, sig: &MethodSig) -> Option<NumericKind> {
        if sig.params.len() == 2 {
            if let ElementType::GenericInst { type_args, .. } = &sig.params[1]
                && let Some(ret) = type_args.last()
            {
                return self.numeric_kind_from_element(asm_idx, ret);
            }
        } else if sig.params.len() == 1
            && let ElementType::GenericInst { type_args, .. } = &sig.params[0]
            && let Some(elem) = type_args.first()
        {
            return self.numeric_kind_from_element(asm_idx, elem);
        }
        self.numeric_kind_from_element(asm_idx, &sig.return_type)
    }
}

fn is_indexed_func_param(param: &ElementType) -> bool {
    matches!(
        param,
        ElementType::GenericInst { type_args, .. } if type_args.len() == 3
    )
}

fn parse_predicate_and_default(
    sig: &MethodSig,
    args: &[Value],
    default_elem_val: Value,
) -> core::result::Result<(Option<GcRef>, Value), String> {
    match args.len() {
        2 => {
            if matches!(sig.params.get(1), Some(ElementType::GenericInst { .. })) {
                match args[1] {
                    Value::ObjectRef(r) => Ok((Some(r), default_elem_val)),
                    Value::Null => Err(String::from(
                        "Value cannot be null. (Parameter 'predicate')",
                    )),
                    _ => Err(String::from("Invalid predicate argument")),
                }
            } else {
                Ok((None, args[1]))
            }
        }
        3 => {
            let pred = match args[1] {
                Value::ObjectRef(r) => r,
                Value::Null => {
                    return Err(String::from(
                        "Value cannot be null. (Parameter 'predicate')",
                    ));
                }
                _ => return Err(String::from("Invalid predicate argument")),
            };
            Ok((Some(pred), args[2]))
        }
        _ => Ok((None, default_elem_val)),
    }
}

const fn is_value_type_element(ty: &ElementType) -> bool {
    matches!(
        ty,
        ElementType::Boolean
            | ElementType::Char
            | ElementType::I1
            | ElementType::U1
            | ElementType::I2
            | ElementType::U2
            | ElementType::I4
            | ElementType::U4
            | ElementType::I8
            | ElementType::U8
            | ElementType::R4
            | ElementType::R8
            | ElementType::IntPtr
            | ElementType::UIntPtr
            | ElementType::ValueType(_)
            | ElementType::GenericInst {
                is_value_type: true,
                ..
            }
    )
}

struct EngineLinqHost<'a, 'b> {
    state: &'b mut SharedRuntimeState,
    metadatas: &'b [&'b Metadata<'a>],
}

impl LinqDriverHost for EngineLinqHost<'_, '_> {
    fn heap_mut(&mut self) -> &mut GcHeap {
        &mut self.state.heap
    }

    fn format_managed_value(
        &mut self,
        value: ManagedValue,
        elem_type: &ElementType,
    ) -> Result<String> {
        match value {
            ManagedValue::Null => Ok(String::new()),
            ManagedValue::I32(v) => {
                if let ElementType::ValueType(tok) = elem_type
                    && let Ok(desc) = self.state.types.resolve_type_def(*tok)
                    && desc.is_enum()
                {
                    return Ok(self.state.types.format_enum_value(desc.id, i64::from(v)));
                }
                match elem_type {
                    ElementType::Boolean => Ok(String::from(if v != 0 { "True" } else { "False" })),
                    ElementType::Char => {
                        let ch = char::from_u32(u32::from(u16::try_from(v & 0xFFFF).unwrap_or(0)))
                            .unwrap_or(char::REPLACEMENT_CHARACTER);
                        Ok(ch.to_string())
                    }
                    ElementType::U1 | ElementType::U2 | ElementType::U4 => {
                        Ok(v.cast_unsigned().to_string())
                    }
                    _ => Ok(v.to_string()),
                }
            }
            ManagedValue::I64(v) => {
                if let ElementType::ValueType(tok) = elem_type
                    && let Ok(desc) = self.state.types.resolve_type_def(*tok)
                    && desc.is_enum()
                {
                    return Ok(self.state.types.format_enum_value(desc.id, v));
                }
                match elem_type {
                    ElementType::U8 | ElementType::UIntPtr => Ok(v.cast_unsigned().to_string()),
                    _ => Ok(v.to_string()),
                }
            }
            ManagedValue::F32(b) => Ok(forge_corelib::format_f32_invariant(f32::from_bits(b))),
            ManagedValue::F64(b) => Ok(forge_corelib::format_f64_invariant(f64::from_bits(b))),
            ManagedValue::Bool(b) => Ok(String::from(if b { "True" } else { "False" })),
            ManagedValue::Object(r) => match self.state.heap.get(r)?.clone() {
                HeapObject::String(s) => Ok(s),
                HeapObject::Decimal { lo, mid, hi, flags } => {
                    Ok(ForgeDecimal::from_raw(lo, mid, hi, flags).format_invariant())
                }
                HeapObject::BigInteger { sign, limbs } => {
                    Ok(ForgeBigInt::from_parts(sign, limbs).to_decimal_string())
                }
                HeapObject::DateTime { ticks, kind } => Ok(format_datetime(ticks, kind, None)),
                HeapObject::TimeSpan { ticks } => Ok(format_timespan(ticks)),
                HeapObject::DateOnly { day_number } => Ok(format_dateonly(day_number, None)),
                HeapObject::TimeOnly { ticks } => Ok(format_timeonly(ticks, None)),
                HeapObject::DateTimeOffset {
                    utc_ticks,
                    offset_minutes,
                } => Ok(format_datetime_offset(utc_ticks, offset_minutes, None)),
                HeapObject::Guid { bytes } => Ok(format_guid(bytes, None).unwrap_or_default()),
                HeapObject::Rune { value } => Ok(format_rune(value)),
                HeapObject::Boxed { type_id, value } => {
                    if self
                        .state
                        .types
                        .get(type_id)
                        .is_ok_and(forge_cts::TypeDescriptor::is_enum)
                    {
                        let raw = match value {
                            ManagedValue::I32(v) => i64::from(v),
                            ManagedValue::I64(v) => v,
                            ManagedValue::Bool(b) => i64::from(b),
                            _ => 0,
                        };
                        return Ok(self.state.types.format_enum_value(type_id, raw));
                    }
                    Ok(format_boxed_value(type_id, value))
                }
                HeapObject::Nullable {
                    has_value,
                    value,
                    type_id,
                } => {
                    if has_value {
                        let inner_ty = self
                            .state
                            .types
                            .get(type_id)
                            .ok()
                            .and_then(|d| d.generic_type_args.first().cloned())
                            .unwrap_or(ElementType::Object);
                        self.format_managed_value(value, &inner_ty)
                    } else {
                        Ok(String::new())
                    }
                }
                HeapObject::RegexMatch { groups, .. } => {
                    Ok(groups.first().map_or_else(String::new, |g| g.value.clone()))
                }
                HeapObject::RegexGroup { value, .. } => Ok(value),
                other => Ok(self.state.types.get(other.runtime_type_id()).map_or_else(
                    |_| other.runtime_type_id().to_string(),
                    |d| d.full_name.clone(),
                )),
            },
        }
    }

    fn heap(&self) -> &GcHeap {
        &self.state.heap
    }

    fn types(&self) -> &TypeTable {
        &self.state.types
    }

    fn heap_mut_and_types(&mut self) -> (&mut GcHeap, &TypeTable) {
        (&mut self.state.heap, &self.state.types)
    }

    fn resolve_kvp_type_for_dictionary(&mut self, dict_type_id: TypeId) -> Result<TypeId> {
        let gargs = self
            .state
            .types
            .get(dict_type_id)?
            .generic_type_args
            .clone();
        let key_ty = gargs.first().cloned().unwrap_or(ElementType::Object);
        let val_ty = gargs.get(1).cloned().unwrap_or(ElementType::Object);
        self.state
            .types
            .instantiate_generic_type_by_id_in_assemblies(
                TypeId::KEY_VALUE_PAIR,
                vec![key_ty, val_ty],
                self.metadatas,
            )
    }

    fn resolve_kvp_type_for_json_object(&mut self) -> Result<TypeId> {
        self.state
            .types
            .instantiate_generic_type_by_id_in_assemblies(
                TypeId::KEY_VALUE_PAIR,
                vec![ElementType::String, ElementType::Object],
                self.metadatas,
            )
    }

    fn has_managed_dispose(&self, instance_ref: GcRef) -> bool {
        let Ok(ty) = self.state.heap.object_type_id(instance_ref) else {
            return false;
        };
        self.state
            .types
            .resolve_external_interface_method(ty, TypeId::IDISPOSABLE, "Dispose", 0)
            .is_some()
    }
}

enum StepOutcome {
    Continue,
    CollectGarbage,
    Returned(Option<Value>),
    Block(BlockingAction),
    SpawnThread {
        thread_id: ManagedThreadId,
        delegate_ref: GcRef,
    },
    SpawnTaskRun {
        worker_tid: ManagedThreadId,
        task_ref: GcRef,
        delegate_ref: GcRef,
        result_type: Option<ElementType>,
        unwrap_inner_task: bool,
    },
    SpawnTaskWhenAll {
        worker_tid: ManagedThreadId,
        combined_task_ref: GcRef,
        input_tasks: Vec<GcRef>,
        result_element_type: Option<ElementType>,
    },
    SpawnContinuations(Vec<(ManagedThreadId, PendingContinuation)>),
    SpawnTaskDelay {
        worker_tid: ManagedThreadId,
        task_ref: GcRef,
        millis: Option<u64>,
        cts_ref: Option<GcRef>,
        timer_id: u64,
        delay_epoch: Arc<SignalEpoch>,
    },
    SpawnCtsTimer {
        worker_tid: ManagedThreadId,
        cts_ref: GcRef,
        millis: u64,
        generation: u64,
        timer_id: u64,
        timer_epoch: Arc<SignalEpoch>,
    },
    SpawnTcpAcceptAsync {
        worker_tid: ManagedThreadId,
        listener_id: u64,
        task_ref: GcRef,
    },
    SpawnTcpConnectAsync {
        worker_tid: ManagedThreadId,
        client_ref: GcRef,
        host: String,
        port: u16,
        task_ref: GcRef,
    },
    SpawnPeriodicTimerWait {
        worker_tid: ManagedThreadId,
        timer_ref: GcRef,
        task_ref: GcRef,
        cts_ref: Option<GcRef>,
    },
    SpawnWsOp {
        worker_tid: ManagedThreadId,
        ws_ref: GcRef,
        task_ref: GcRef,
        op: WsAsyncOp,
    },
}

fn extract_nullable_object_ref(
    value: Value,
    context: &str,
    offset: usize,
) -> Result<Option<GcRef>> {
    match value {
        Value::Null => Ok(None),
        Value::ObjectRef(r) => Ok(Some(r)),
        other => Err(ForgeError::runtime(
            509,
            format!("{context} expected object reference or null, found {other}"),
        )
        .with_context(format!("offset=0x{offset:04X}"))),
    }
}

pub(super) fn element_type_to_array_kind_in_table_multi(
    types: &mut TypeTable,
    metadatas: &[&Metadata<'_>],
    elem_ty: &ElementType,
) -> Result<ArrayElementKind> {
    match elem_ty {
        ElementType::Boolean => Ok(ArrayElementKind::Bool),
        ElementType::U1 => Ok(ArrayElementKind::U8),
        ElementType::Char | ElementType::U2 => Ok(ArrayElementKind::U16),
        ElementType::I1 | ElementType::I2 | ElementType::I4 | ElementType::U4 => {
            Ok(ArrayElementKind::I32)
        }
        ElementType::I8 | ElementType::U8 | ElementType::IntPtr | ElementType::UIntPtr => {
            Ok(ArrayElementKind::I64)
        }
        ElementType::R4 => Ok(ArrayElementKind::F32),
        ElementType::R8 => Ok(ArrayElementKind::F64),
        ElementType::String => Ok(ArrayElementKind::String),
        ElementType::Object => Ok(ArrayElementKind::Object(TypeId::OBJECT)),
        ElementType::SzArray(_) => Ok(ArrayElementKind::Object(TypeId::ARRAY)),
        ElementType::Class(_) | ElementType::ValueType(_) | ElementType::GenericInst { .. } => {
            let id = types.resolve_element_type_to_type_id_in_assemblies(elem_ty, metadatas)?;
            if let Ok(desc) = types.get(id)
                && desc.is_enum()
            {
                return Ok(match desc.enum_underlying_type {
                    Some(ElementType::I8 | ElementType::U8) => ArrayElementKind::I64,
                    _ => ArrayElementKind::I32,
                });
            }
            Ok(ArrayElementKind::Object(id))
        }
        other => Err(ForgeError::runtime(
            546,
            format!("unsupported array element type {other:?}"),
        )),
    }
}

fn collect_uninitialized_cctor_owners(
    types: &TypeTable,
    statics: &StaticStorage,
    tiered: Option<&TieredAttachment<'_>>,
    key: MethodCacheKey,
) -> Result<Vec<TypeId>> {
    let Some(compiled) = tiered.and_then(|t| t.cache.get_compiled(key)) else {
        return Ok(Vec::new());
    };
    let mut needed = Vec::new();
    for &m_tok in compiled.method_tokens() {
        if let Some(owner) = types.method_owner(m_tok)
            && statics.needs_cctor(types, owner).is_some()
            && !needed.contains(&owner)
        {
            needed.push(owner);
        }
    }
    for sf in compiled.static_fields() {
        let field = types.field_by_token(sf.token)?;
        if statics.needs_cctor(types, field.owner_type_id).is_some()
            && !needed.contains(&field.owner_type_id)
        {
            needed.push(field.owner_type_id);
        }
    }
    Ok(needed)
}

fn resolve_compiled_static_fields(
    types: &TypeTable,
    tiered: Option<&TieredAttachment<'_>>,
    key: MethodCacheKey,
) -> Result<Vec<FieldDescriptor>> {
    let Some(compiled) = tiered.and_then(|t| t.cache.get_compiled(key)) else {
        return Ok(Vec::new());
    };
    let mut descs = Vec::with_capacity(compiled.static_fields().len());
    for sf in compiled.static_fields() {
        descs.push(types.field_by_token(sf.token)?.clone());
    }
    Ok(descs)
}

#[allow(clippy::too_many_lines)]
fn compile_method_body(
    pe: &PeImage<'_>,
    metadata: &Metadata<'_>,
    scoped_token: MetadataToken,
    local_token: MetadataToken,
    asm_idx: usize,
    types: &TypeTable,
    metadatas: &[&Metadata<'_>],
) -> Result<CompiledMethod> {
    if local_token.table() != Some(TableId::MethodDef) || local_token.is_null() {
        return Err(ForgeError::runtime(
            537,
            format!("expected non-null MethodDef token, got {scoped_token}"),
        ));
    }

    let row = metadata.method_def(local_token.row_index())?;
    if row.rva == 0 {
        return Err(ForgeError::runtime(
            538,
            format!(
                "method {} has RVA 0 (abstract, extern, or runtime-implemented)",
                row.name
            ),
        )
        .with_context(format!("token={scoped_token}")));
    }

    let mut signature = MethodSig::parse(row.signature)?;
    signature.return_type =
        types.canonicalize_element_type(asm_idx, &signature.return_type, metadatas)?;
    for p in &mut signature.params {
        *p = types.canonicalize_element_type(asm_idx, p, metadatas)?;
    }
    let body = metadata.method_body(pe, row.rva)?;
    let decoded = CilDecoder::decode_all(body.code)?;

    let mut offset_to_index = BTreeMap::new();
    for (idx, inst) in decoded.iter().enumerate() {
        offset_to_index.insert(inst.offset, idx);
    }

    let mut instructions = Vec::with_capacity(decoded.len());
    let mut switch_targets = Vec::new();
    for inst in decoded {
        let branch_target_index = if inst.instruction.branch_delta().is_some() {
            let target_offset = inst
                .branch_target()
                .map_err(|err| {
                    ForgeError::runtime(
                        520,
                        format!(
                            "invalid branch target in method {} at offset 0x{:04X}",
                            row.name, inst.offset
                        ),
                    )
                    .with_context(format!("token={scoped_token}"))
                    .with_source(err)
                })?
                .ok_or_else(|| {
                    ForgeError::runtime(520, "missing branch target for branch instruction")
                })?;

            let &target_idx = offset_to_index.get(&target_offset).ok_or_else(|| {
                ForgeError::runtime(
                    520,
                    format!(
                        "branch target 0x{target_offset:04X} does not point to an instruction boundary in method {}",
                        row.name
                    ),
                )
                .with_context(format!("token={scoped_token}, offset=0x{:04X}", inst.offset))
            })?;
            Some(target_idx)
        } else {
            None
        };

        let switch_range = if matches!(inst.instruction, Instruction::Switch(_)) {
            let raw_targets = inst.switch_targets(body.code).map_err(|err| {
                ForgeError::runtime(
                    520,
                    format!(
                        "invalid switch jump table in method {} at offset 0x{:04X}",
                        row.name, inst.offset
                    ),
                )
                .with_context(format!("token={scoped_token}"))
                .with_source(err)
            })?;
            let start = switch_targets.len();
            for target_offset in raw_targets {
                let &target_idx = offset_to_index.get(&target_offset).ok_or_else(|| {
                    ForgeError::runtime(
                        520,
                        format!(
                            "switch target 0x{target_offset:04X} does not point to an instruction boundary in method {}",
                            row.name
                        ),
                    )
                    .with_context(format!("token={scoped_token}, offset=0x{:04X}", inst.offset))
                })?;
                switch_targets.push(target_idx);
            }
            let len = switch_targets.len() - start;
            Some((start, len))
        } else {
            None
        };

        instructions.push(CompiledInstruction {
            decoded: inst,
            branch_target_index,
            switch_range,
        });
    }

    let local_types = if body.local_var_sig_token.is_null() {
        Vec::new()
    } else {
        if body.local_var_sig_token.table() != Some(TableId::StandAloneSig) {
            return Err(ForgeError::runtime(
                539,
                format!(
                    "method {} LocalVarSig token {} is not a StandAloneSig",
                    row.name, body.local_var_sig_token
                ),
            )
            .with_context(format!("token={scoped_token}")));
        }
        let stand_alone = metadata.stand_alone_sig(body.local_var_sig_token.row_index())?;
        let raw_locals = LocalVarSig::parse(stand_alone.signature)?.locals;
        let mut canon_locals = Vec::with_capacity(raw_locals.len());
        for ty in &raw_locals {
            canon_locals.push(types.canonicalize_element_type(asm_idx, ty, metadatas)?);
        }
        canon_locals
    };

    Ok(CompiledMethod {
        token: scoped_token,
        name: row.name.to_owned(),
        signature,
        max_stack: usize::from(body.max_stack),
        local_types,
        instructions,
        switch_targets,
        offset_to_index,
        exception_clauses: body.exception_clauses,
    })
}

enum ArithError {
    DivideByZero,
    Overflow,
    Fatal(ForgeError),
}

const fn primitive_box_type_id(elem: &ElementType) -> Option<TypeId> {
    match elem {
        ElementType::Boolean => Some(TypeId::BOOLEAN),
        ElementType::Char => Some(TypeId::CHAR),
        ElementType::I1 => Some(TypeId::SBYTE),
        ElementType::U1 => Some(TypeId::BYTE),
        ElementType::I2 => Some(TypeId::INT16),
        ElementType::U2 => Some(TypeId::UINT16),
        ElementType::I4 => Some(TypeId::INT32),
        ElementType::U4 => Some(TypeId::UINT32),
        ElementType::I8 => Some(TypeId::INT64),
        ElementType::U8 => Some(TypeId::UINT64),
        ElementType::R4 => Some(TypeId::SINGLE),
        ElementType::R8 => Some(TypeId::DOUBLE),
        ElementType::IntPtr => Some(TypeId::INT_PTR),
        ElementType::UIntPtr => Some(TypeId::UINT_PTR),
        _ => None,
    }
}

struct InterpreterCoreHost<'a> {
    pending_stdout: &'a mut Vec<String>,
    call_stack: &'a mut [CallFrame],
    types: &'a TypeTable,
    statics: &'a mut StaticStorage,
    interned_strings: &'a HashMap<(usize, MetadataToken), GcRef>,
    interned_types: &'a mut HashMap<TypeId, GcRef>,
    shared_array_pools: &'a HashMap<TypeId, GcRef>,
    shared_random: &'a mut Option<GcRef>,
    thread_objects: &'a HashMap<ManagedThreadId, GcRef>,
    pinned_worker_roots: &'a HashMap<ManagedThreadId, Vec<GcRef>>,
    uncaught_thread_exceptions: &'a [GcRef],
    threads: &'a ThreadRegistry,
    thread_id: ManagedThreadId,
    unwind_stack: &'a [ActiveUnwind],
    unhandled_exception: Option<GcRef>,
    pending_continuations: &'a HashMap<GcRef, Vec<PendingContinuation>>,
    when_any_waiters: &'a HashMap<GcRef, Vec<GcRef>>,
    activity_listeners: &'a [GcRef],
    current_activities: &'a HashMap<ManagedThreadId, Option<GcRef>>,
    lazy_owners: &'a HashMap<GcRef, ManagedThreadId>,
    active_meters: &'a [GcRef],
    active_meter_listeners: &'a [GcRef],
    system_time_provider: Option<GcRef>,
    resource_limits: CoreLibResourceLimits,
}

impl CoreLibHost for InterpreterCoreHost<'_> {
    fn write_stdout(&mut self, text: &str) -> Result<()> {
        if !text.is_empty() {
            self.pending_stdout.push(text.to_owned());
        }
        Ok(())
    }

    fn write_stdout_line(&mut self, text: &str) -> Result<()> {
        if !text.is_empty() {
            self.pending_stdout.push(text.to_owned());
        }
        self.pending_stdout.push(String::from(PLATFORM_NEWLINE));
        Ok(())
    }

    fn load_byref(&self, target: ByRefTarget) -> Result<CoreValue> {
        let frame = self.call_stack.last().ok_or_else(|| {
            ForgeError::runtime(515, "interpreter internal error: call stack is empty")
        })?;
        let val = match target {
            ByRefTarget::Local(idx) => frame.load_local(idx)?,
            ByRefTarget::Arg(idx) => frame.load_arg(idx)?,
            ByRefTarget::FrameLocal(frame_idx, idx) => self
                .call_stack
                .get(frame_idx)
                .ok_or_else(|| {
                    ForgeError::runtime(515, format!("byref frame index {frame_idx} out of bounds"))
                })?
                .load_local(idx)?,
            ByRefTarget::FrameArg(frame_idx, idx) => self
                .call_stack
                .get(frame_idx)
                .ok_or_else(|| {
                    ForgeError::runtime(515, format!("byref frame index {frame_idx} out of bounds"))
                })?
                .load_arg(idx)?,
            ByRefTarget::StaticField(owner_ty, slot) => {
                let mv = self.statics.get_field_by_slot(owner_ty, slot)?;
                Value::from_managed(mv)
            }
            ByRefTarget::Field(obj, slot) => {
                return Err(ForgeError::runtime(
                    515,
                    format!("field byref ({obj}#{slot}) must be loaded via CoreLibContext"),
                ));
            }
            ByRefTarget::ArrayElem(arr, idx) => {
                return Err(ForgeError::runtime(
                    515,
                    format!("array element byref ({arr}[{idx}]) must be loaded via CoreLibContext"),
                ));
            }
            ByRefTarget::StringChar(s, idx) => {
                return Err(ForgeError::runtime(
                    515,
                    format!("string char byref ({s}[{idx}]) must be loaded via CoreLibContext"),
                ));
            }
        };
        val.to_core_value()
    }

    fn store_byref(&mut self, target: ByRefTarget, value: CoreValue) -> Result<()> {
        let val = Value::from_core_value(value);
        match target {
            ByRefTarget::Local(idx) => current_frame_mut(self.call_stack)?.store_local(idx, val),
            ByRefTarget::Arg(idx) => current_frame_mut(self.call_stack)?.store_arg(idx, val),
            ByRefTarget::FrameLocal(frame_idx, idx) => self
                .call_stack
                .get_mut(frame_idx)
                .ok_or_else(|| {
                    ForgeError::runtime(515, format!("byref frame index {frame_idx} out of bounds"))
                })?
                .store_local(idx, val),
            ByRefTarget::FrameArg(frame_idx, idx) => self
                .call_stack
                .get_mut(frame_idx)
                .ok_or_else(|| {
                    ForgeError::runtime(515, format!("byref frame index {frame_idx} out of bounds"))
                })?
                .store_arg(idx, val),
            ByRefTarget::StaticField(owner_ty, slot) => {
                let field_ty = self
                    .types
                    .get(owner_ty)?
                    .static_fields
                    .get(slot)
                    .ok_or_else(|| {
                        ForgeError::runtime(
                            544,
                            format!("static field slot {slot} out of bounds on {owner_ty}"),
                        )
                    })?
                    .field_type
                    .clone();
                let mv = val.into_managed(&field_ty)?;
                self.statics.set_field_by_slot(owner_ty, slot, mv)
            }
            ByRefTarget::Field(obj, slot) => Err(ForgeError::runtime(
                515,
                format!("field byref ({obj}#{slot}) must be stored via CoreLibContext"),
            )),
            ByRefTarget::ArrayElem(arr, idx) => Err(ForgeError::runtime(
                515,
                format!("array element byref ({arr}[{idx}]) must be stored via CoreLibContext"),
            )),
            ByRefTarget::StringChar(_, _) => Err(ForgeError::runtime(
                509,
                "cannot mutate immutable System.String via ReadOnlySpan<char> reference",
            )),
        }
    }

    fn maybe_collect_garbage(&mut self, heap: &mut GcHeap, extra_roots: &[GcRef]) -> Result<()> {
        struct ImmediateGcGuard<'t> {
            threads: &'t ThreadRegistry,
            tid: ManagedThreadId,
        }
        impl Drop for ImmediateGcGuard<'_> {
            fn drop(&mut self) {
                self.threads.gc_safepoint().finish_gc(self.tid);
            }
        }
        if !heap.should_collect() {
            return Ok(());
        }
        let Some(mut roots) = self
            .threads
            .gc_safepoint()
            .try_begin_immediate_gc(self.thread_id)
        else {
            return Ok(());
        };
        let _guard = ImmediateGcGuard {
            threads: self.threads,
            tid: self.thread_id,
        };
        for frame in self.call_stack.iter() {
            frame.collect_roots(&mut roots);
        }
        for plan in self.unwind_stack {
            roots.push(plan.exception_ref());
        }
        if let Some(ex) = self.unhandled_exception {
            roots.push(ex);
        }
        for (&task_ref, conts) in self.pending_continuations {
            roots.push(task_ref);
            for c in conts {
                roots.push(c.state_machine);
            }
        }
        for (&task_ref, waiters) in self.when_any_waiters {
            roots.push(task_ref);
            roots.extend(waiters.iter().copied());
        }
        self.statics.collect_roots(&mut roots);
        roots.extend(self.interned_strings.values().copied());
        roots.extend(self.interned_types.values().copied());
        roots.extend(self.shared_array_pools.values().copied());
        if let Some(sr) = *self.shared_random {
            roots.push(sr);
        }
        roots.extend(self.thread_objects.values().copied());
        roots.extend(self.uncaught_thread_exceptions.iter().copied());
        for pinned in self.pinned_worker_roots.values() {
            roots.extend(pinned.iter().copied());
        }
        roots.extend(self.activity_listeners.iter().copied());
        for act in self.current_activities.values().flatten() {
            roots.push(*act);
        }
        roots.extend(self.lazy_owners.keys().copied());
        roots.extend(self.active_meters.iter().copied());
        roots.extend(self.active_meter_listeners.iter().copied());
        if let Some(tp) = self.system_time_provider {
            roots.push(tp);
        }
        roots.extend_from_slice(extra_roots);
        let _ = heap.collect(&roots)?;
        Ok(())
    }

    fn intern_runtime_type(
        &mut self,
        heap: &mut GcHeap,
        type_id: TypeId,
        full_name: &str,
    ) -> Result<GcRef> {
        if let Some(&existing) = self.interned_types.get(&type_id)
            && heap.is_live(existing)
        {
            return Ok(existing);
        }
        let rt_ref = heap.alloc_runtime_type(type_id, full_name)?;
        self.interned_types.insert(type_id, rt_ref);
        Ok(rt_ref)
    }

    fn shared_random_instance(&mut self, heap: &mut GcHeap) -> Result<GcRef> {
        if let Some(existing) = *self.shared_random
            && heap.is_live(existing)
        {
            return Ok(existing);
        }
        let fresh = heap.alloc_random(forge_gc::RandomStateKind::Shared)?;
        *self.shared_random = Some(fresh);
        Ok(fresh)
    }

    fn current_assembly_index(&self) -> usize {
        self.call_stack.last().map_or(0, |frame| {
            unscope_token(frame.method_token(), self.types.assembly_count()).0
        })
    }

    fn calling_assembly_index(&self) -> usize {
        if self.call_stack.len() >= 2 {
            let caller = &self.call_stack[self.call_stack.len() - 2];
            unscope_token(caller.method_token(), self.types.assembly_count()).0
        } else {
            self.current_assembly_index()
        }
    }

    fn resource_limits(&self) -> CoreLibResourceLimits {
        self.resource_limits
    }
}

fn try_pop_core_args(call_stack: &mut [CallFrame], count: usize) -> Result<Vec<CoreValue>> {
    let caller = current_frame_mut(call_stack)?;
    if caller.stack_depth() < count {
        return Ok(Vec::new());
    }
    let mut args = Vec::with_capacity(count);
    for _ in 0..count {
        args.push(caller.pop()?.to_core_value()?);
    }
    args.reverse();
    Ok(args)
}

fn try_pop_core_receiver_and_args(
    call_stack: &mut [CallFrame],
    param_count: usize,
) -> Result<Option<(CoreValue, Vec<CoreValue>)>> {
    let caller = current_frame_mut(call_stack)?;
    if caller.stack_depth() < param_count + 1 {
        return Ok(None);
    }
    let mut args = Vec::with_capacity(param_count);
    for _ in 0..param_count {
        args.push(caller.pop()?.to_core_value()?);
    }
    args.reverse();
    let receiver = caller.pop()?.to_core_value()?;
    Ok(Some((receiver, args)))
}

fn pop_core_args(call_stack: &mut [CallFrame], count: usize) -> Result<Vec<CoreValue>> {
    let caller = current_frame_mut(call_stack)?;
    let mut args = Vec::with_capacity(count);
    for _ in 0..count {
        args.push(caller.pop()?.to_core_value()?);
    }
    args.reverse();
    Ok(args)
}

fn pop_core_receiver_and_args(
    call_stack: &mut [CallFrame],
    param_count: usize,
) -> Result<(CoreValue, Vec<CoreValue>)> {
    let caller = current_frame_mut(call_stack)?;
    let mut args = Vec::with_capacity(param_count);
    for _ in 0..param_count {
        args.push(caller.pop()?.to_core_value()?);
    }
    args.reverse();
    let receiver = caller.pop()?.to_core_value()?;
    Ok((receiver, args))
}

fn current_frame_mut(call_stack: &mut [CallFrame]) -> Result<&mut CallFrame> {
    call_stack
        .last_mut()
        .ok_or_else(|| ForgeError::runtime(515, "interpreter internal error: call stack is empty"))
}

fn require_branch_target(compiled_inst: CompiledInstruction) -> Result<usize> {
    compiled_inst.branch_target_index.ok_or_else(|| {
        ForgeError::runtime(
            520,
            format!(
                "missing validated branch target for `{}` at offset 0x{:04X}",
                compiled_inst.decoded.instruction, compiled_inst.decoded.offset
            ),
        )
    })
}

const fn truncate_i64_to_i32(value: i64) -> i32 {
    let bytes = value.to_le_bytes();
    i32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]])
}

#[allow(clippy::too_many_lines)]
fn eval_binary_arithmetic(
    inst: Instruction,
    lhs: Value,
    rhs: Value,
    offset: usize,
) -> core::result::Result<Value, ArithError> {
    match inst {
        Instruction::Add => match (lhs, rhs) {
            (Value::I32(a), Value::I32(b)) => Ok(Value::I32(a.wrapping_add(b))),
            (Value::I64(a), Value::I64(b)) => Ok(Value::I64(a.wrapping_add(b))),
            (Value::F32(a), Value::F32(b)) => {
                Ok(Value::from_f32(f32::from_bits(a) + f32::from_bits(b)))
            }
            (Value::F64(a), Value::F64(b)) => {
                Ok(Value::from_f64(f64::from_bits(a) + f64::from_bits(b)))
            }
            (Value::F32(a), Value::F64(b)) => Ok(Value::from_f64(
                f64::from(f32::from_bits(a)) + f64::from_bits(b),
            )),
            (Value::F64(a), Value::F32(b)) => Ok(Value::from_f64(
                f64::from_bits(a) + f64::from(f32::from_bits(b)),
            )),
            _ => Err(ArithError::Fatal(operand_type_error(
                inst, lhs, rhs, offset,
            ))),
        },
        Instruction::Sub => match (lhs, rhs) {
            (Value::I32(a), Value::I32(b)) => Ok(Value::I32(a.wrapping_sub(b))),
            (Value::I64(a), Value::I64(b)) => Ok(Value::I64(a.wrapping_sub(b))),
            (Value::F32(a), Value::F32(b)) => {
                Ok(Value::from_f32(f32::from_bits(a) - f32::from_bits(b)))
            }
            (Value::F64(a), Value::F64(b)) => {
                Ok(Value::from_f64(f64::from_bits(a) - f64::from_bits(b)))
            }
            (Value::F32(a), Value::F64(b)) => Ok(Value::from_f64(
                f64::from(f32::from_bits(a)) - f64::from_bits(b),
            )),
            (Value::F64(a), Value::F32(b)) => Ok(Value::from_f64(
                f64::from_bits(a) - f64::from(f32::from_bits(b)),
            )),
            _ => Err(ArithError::Fatal(operand_type_error(
                inst, lhs, rhs, offset,
            ))),
        },
        Instruction::Mul => match (lhs, rhs) {
            (Value::I32(a), Value::I32(b)) => Ok(Value::I32(a.wrapping_mul(b))),
            (Value::I64(a), Value::I64(b)) => Ok(Value::I64(a.wrapping_mul(b))),
            (Value::F32(a), Value::F32(b)) => {
                Ok(Value::from_f32(f32::from_bits(a) * f32::from_bits(b)))
            }
            (Value::F64(a), Value::F64(b)) => {
                Ok(Value::from_f64(f64::from_bits(a) * f64::from_bits(b)))
            }
            (Value::F32(a), Value::F64(b)) => Ok(Value::from_f64(
                f64::from(f32::from_bits(a)) * f64::from_bits(b),
            )),
            (Value::F64(a), Value::F32(b)) => Ok(Value::from_f64(
                f64::from_bits(a) * f64::from(f32::from_bits(b)),
            )),
            _ => Err(ArithError::Fatal(operand_type_error(
                inst, lhs, rhs, offset,
            ))),
        },
        Instruction::AddOvf => match (lhs, rhs) {
            (Value::I32(a), Value::I32(b)) => {
                a.checked_add(b).map(Value::I32).ok_or(ArithError::Overflow)
            }
            (Value::I64(a), Value::I64(b)) => {
                a.checked_add(b).map(Value::I64).ok_or(ArithError::Overflow)
            }
            _ => Err(ArithError::Fatal(operand_type_error(
                inst, lhs, rhs, offset,
            ))),
        },
        Instruction::AddOvfUn => match (lhs, rhs) {
            (Value::I32(a), Value::I32(b)) => a
                .cast_unsigned()
                .checked_add(b.cast_unsigned())
                .map(|v| Value::I32(v.cast_signed()))
                .ok_or(ArithError::Overflow),
            (Value::I64(a), Value::I64(b)) => a
                .cast_unsigned()
                .checked_add(b.cast_unsigned())
                .map(|v| Value::I64(v.cast_signed()))
                .ok_or(ArithError::Overflow),
            _ => Err(ArithError::Fatal(operand_type_error(
                inst, lhs, rhs, offset,
            ))),
        },
        Instruction::SubOvf => match (lhs, rhs) {
            (Value::I32(a), Value::I32(b)) => {
                a.checked_sub(b).map(Value::I32).ok_or(ArithError::Overflow)
            }
            (Value::I64(a), Value::I64(b)) => {
                a.checked_sub(b).map(Value::I64).ok_or(ArithError::Overflow)
            }
            _ => Err(ArithError::Fatal(operand_type_error(
                inst, lhs, rhs, offset,
            ))),
        },
        Instruction::SubOvfUn => match (lhs, rhs) {
            (Value::I32(a), Value::I32(b)) => a
                .cast_unsigned()
                .checked_sub(b.cast_unsigned())
                .map(|v| Value::I32(v.cast_signed()))
                .ok_or(ArithError::Overflow),
            (Value::I64(a), Value::I64(b)) => a
                .cast_unsigned()
                .checked_sub(b.cast_unsigned())
                .map(|v| Value::I64(v.cast_signed()))
                .ok_or(ArithError::Overflow),
            _ => Err(ArithError::Fatal(operand_type_error(
                inst, lhs, rhs, offset,
            ))),
        },
        Instruction::MulOvf => match (lhs, rhs) {
            (Value::I32(a), Value::I32(b)) => {
                a.checked_mul(b).map(Value::I32).ok_or(ArithError::Overflow)
            }
            (Value::I64(a), Value::I64(b)) => {
                a.checked_mul(b).map(Value::I64).ok_or(ArithError::Overflow)
            }
            _ => Err(ArithError::Fatal(operand_type_error(
                inst, lhs, rhs, offset,
            ))),
        },
        Instruction::MulOvfUn => match (lhs, rhs) {
            (Value::I32(a), Value::I32(b)) => a
                .cast_unsigned()
                .checked_mul(b.cast_unsigned())
                .map(|v| Value::I32(v.cast_signed()))
                .ok_or(ArithError::Overflow),
            (Value::I64(a), Value::I64(b)) => a
                .cast_unsigned()
                .checked_mul(b.cast_unsigned())
                .map(|v| Value::I64(v.cast_signed()))
                .ok_or(ArithError::Overflow),
            _ => Err(ArithError::Fatal(operand_type_error(
                inst, lhs, rhs, offset,
            ))),
        },
        Instruction::Div => match (lhs, rhs) {
            (Value::I32(_), Value::I32(0)) | (Value::I64(_), Value::I64(0)) => {
                Err(ArithError::DivideByZero)
            }
            (Value::I32(i32::MIN), Value::I32(-1)) | (Value::I64(i64::MIN), Value::I64(-1)) => {
                Err(ArithError::Overflow)
            }
            (Value::I32(a), Value::I32(b)) => {
                a.checked_div(b).map(Value::I32).ok_or(ArithError::Overflow)
            }
            (Value::I64(a), Value::I64(b)) => {
                a.checked_div(b).map(Value::I64).ok_or(ArithError::Overflow)
            }
            (Value::F32(a), Value::F32(b)) => {
                Ok(Value::from_f32(f32::from_bits(a) / f32::from_bits(b)))
            }
            (Value::F64(a), Value::F64(b)) => {
                Ok(Value::from_f64(f64::from_bits(a) / f64::from_bits(b)))
            }
            (Value::F32(a), Value::F64(b)) => Ok(Value::from_f64(
                f64::from(f32::from_bits(a)) / f64::from_bits(b),
            )),
            (Value::F64(a), Value::F32(b)) => Ok(Value::from_f64(
                f64::from_bits(a) / f64::from(f32::from_bits(b)),
            )),
            _ => Err(ArithError::Fatal(operand_type_error(
                inst, lhs, rhs, offset,
            ))),
        },
        Instruction::DivUn => match (lhs, rhs) {
            (Value::I32(_), Value::I32(0)) | (Value::I64(_), Value::I64(0)) => {
                Err(ArithError::DivideByZero)
            }
            (Value::I32(a), Value::I32(b)) => a
                .cast_unsigned()
                .checked_div(b.cast_unsigned())
                .map(|q| Value::I32(q.cast_signed()))
                .ok_or(ArithError::DivideByZero),
            (Value::I64(a), Value::I64(b)) => a
                .cast_unsigned()
                .checked_div(b.cast_unsigned())
                .map(|q| Value::I64(q.cast_signed()))
                .ok_or(ArithError::DivideByZero),
            _ => Err(ArithError::Fatal(operand_type_error(
                inst, lhs, rhs, offset,
            ))),
        },
        Instruction::Rem => match (lhs, rhs) {
            (Value::I32(_), Value::I32(0)) | (Value::I64(_), Value::I64(0)) => {
                Err(ArithError::DivideByZero)
            }
            (Value::I32(i32::MIN), Value::I32(-1)) | (Value::I64(i64::MIN), Value::I64(-1)) => {
                Err(ArithError::Overflow)
            }
            (Value::I32(a), Value::I32(b)) => {
                a.checked_rem(b).map(Value::I32).ok_or(ArithError::Overflow)
            }
            (Value::I64(a), Value::I64(b)) => {
                a.checked_rem(b).map(Value::I64).ok_or(ArithError::Overflow)
            }
            (Value::F32(a), Value::F32(b)) => {
                Ok(Value::from_f32(f32::from_bits(a) % f32::from_bits(b)))
            }
            (Value::F64(a), Value::F64(b)) => {
                Ok(Value::from_f64(f64::from_bits(a) % f64::from_bits(b)))
            }
            (Value::F32(a), Value::F64(b)) => Ok(Value::from_f64(
                f64::from(f32::from_bits(a)) % f64::from_bits(b),
            )),
            (Value::F64(a), Value::F32(b)) => Ok(Value::from_f64(
                f64::from_bits(a) % f64::from(f32::from_bits(b)),
            )),
            _ => Err(ArithError::Fatal(operand_type_error(
                inst, lhs, rhs, offset,
            ))),
        },
        Instruction::RemUn => match (lhs, rhs) {
            (Value::I32(_), Value::I32(0)) | (Value::I64(_), Value::I64(0)) => {
                Err(ArithError::DivideByZero)
            }
            (Value::I32(a), Value::I32(b)) => a
                .cast_unsigned()
                .checked_rem(b.cast_unsigned())
                .map(|r| Value::I32(r.cast_signed()))
                .ok_or(ArithError::DivideByZero),
            (Value::I64(a), Value::I64(b)) => a
                .cast_unsigned()
                .checked_rem(b.cast_unsigned())
                .map(|r| Value::I64(r.cast_signed()))
                .ok_or(ArithError::DivideByZero),
            _ => Err(ArithError::Fatal(operand_type_error(
                inst, lhs, rhs, offset,
            ))),
        },
        Instruction::And => match (lhs, rhs) {
            (Value::I32(a), Value::I32(b)) => Ok(Value::I32(a & b)),
            (Value::I64(a), Value::I64(b)) => Ok(Value::I64(a & b)),
            _ => Err(ArithError::Fatal(operand_type_error(
                inst, lhs, rhs, offset,
            ))),
        },
        Instruction::Or => match (lhs, rhs) {
            (Value::I32(a), Value::I32(b)) => Ok(Value::I32(a | b)),
            (Value::I64(a), Value::I64(b)) => Ok(Value::I64(a | b)),
            _ => Err(ArithError::Fatal(operand_type_error(
                inst, lhs, rhs, offset,
            ))),
        },
        Instruction::Xor => match (lhs, rhs) {
            (Value::I32(a), Value::I32(b)) => Ok(Value::I32(a ^ b)),
            (Value::I64(a), Value::I64(b)) => Ok(Value::I64(a ^ b)),
            _ => Err(ArithError::Fatal(operand_type_error(
                inst, lhs, rhs, offset,
            ))),
        },
        Instruction::Shl => match (lhs, rhs) {
            (Value::I32(a), Value::I32(s)) => Ok(Value::I32(a.wrapping_shl(s.cast_unsigned()))),
            (Value::I64(a), Value::I32(s)) => Ok(Value::I64(a.wrapping_shl(s.cast_unsigned()))),
            (Value::I64(a), Value::I64(s)) => Ok(Value::I64(
                a.wrapping_shl(truncate_i64_to_i32(s).cast_unsigned()),
            )),
            _ => Err(ArithError::Fatal(operand_type_error(
                inst, lhs, rhs, offset,
            ))),
        },
        Instruction::Shr => match (lhs, rhs) {
            (Value::I32(a), Value::I32(s)) => Ok(Value::I32(a.wrapping_shr(s.cast_unsigned()))),
            (Value::I64(a), Value::I32(s)) => Ok(Value::I64(a.wrapping_shr(s.cast_unsigned()))),
            (Value::I64(a), Value::I64(s)) => Ok(Value::I64(
                a.wrapping_shr(truncate_i64_to_i32(s).cast_unsigned()),
            )),
            _ => Err(ArithError::Fatal(operand_type_error(
                inst, lhs, rhs, offset,
            ))),
        },
        Instruction::ShrUn => match (lhs, rhs) {
            (Value::I32(a), Value::I32(s)) => Ok(Value::I32(
                a.cast_unsigned()
                    .wrapping_shr(s.cast_unsigned())
                    .cast_signed(),
            )),
            (Value::I64(a), Value::I32(s)) => Ok(Value::I64(
                a.cast_unsigned()
                    .wrapping_shr(s.cast_unsigned())
                    .cast_signed(),
            )),
            (Value::I64(a), Value::I64(s)) => Ok(Value::I64(
                a.cast_unsigned()
                    .wrapping_shr(truncate_i64_to_i32(s).cast_unsigned())
                    .cast_signed(),
            )),
            _ => Err(ArithError::Fatal(operand_type_error(
                inst, lhs, rhs, offset,
            ))),
        },
        _ => Err(ArithError::Fatal(operand_type_error(
            inst, lhs, rhs, offset,
        ))),
    }
}

fn extract_float_pair(lhs: Value, rhs: Value) -> Option<(f64, f64)> {
    match (lhs, rhs) {
        (Value::F32(a), Value::F32(b)) => {
            Some((f64::from(f32::from_bits(a)), f64::from(f32::from_bits(b))))
        }
        (Value::F64(a), Value::F64(b)) => Some((f64::from_bits(a), f64::from_bits(b))),
        (Value::F32(a), Value::F64(b)) => Some((f64::from(f32::from_bits(a)), f64::from_bits(b))),
        (Value::F64(a), Value::F32(b)) => Some((f64::from_bits(a), f64::from(f32::from_bits(b)))),
        _ => None,
    }
}

#[allow(clippy::float_cmp)]
fn eval_comparison(inst: Instruction, lhs: Value, rhs: Value, offset: usize) -> Result<bool> {
    if let Some((a, b)) = extract_float_pair(lhs, rhs) {
        let unordered = a.is_nan() || b.is_nan();
        return match inst {
            Instruction::Ceq => Ok(!unordered && a == b),
            Instruction::Cgt => Ok(!unordered && a > b),
            Instruction::CgtUn => Ok(unordered || a > b),
            Instruction::Clt => Ok(!unordered && a < b),
            Instruction::CltUn => Ok(unordered || a < b),
            _ => Err(operand_type_error(inst, lhs, rhs, offset)),
        };
    }
    match inst {
        Instruction::Ceq => eval_equality(lhs, rhs, inst, offset),
        Instruction::Cgt => match (lhs, rhs) {
            (Value::I32(a), Value::I32(b)) => Ok(a > b),
            (Value::I64(a), Value::I64(b)) => Ok(a > b),
            _ => Err(operand_type_error(inst, lhs, rhs, offset)),
        },
        Instruction::CgtUn => match (lhs, rhs) {
            (Value::I32(a), Value::I32(b)) => Ok(a.cast_unsigned() > b.cast_unsigned()),
            (Value::I64(a), Value::I64(b)) => Ok(a.cast_unsigned() > b.cast_unsigned()),
            // ECMA-335 III.3.20: `cgt.un` is also emitted for `obj != null` (`ldnull; cgt.un`).
            (Value::ObjectRef(_), Value::Null) => Ok(true),
            (Value::Null, Value::Null | Value::ObjectRef(_)) => Ok(false),
            (Value::ObjectRef(a), Value::ObjectRef(b)) => Ok(a.order_key() > b.order_key()),
            _ => Err(operand_type_error(inst, lhs, rhs, offset)),
        },
        Instruction::Clt => match (lhs, rhs) {
            (Value::I32(a), Value::I32(b)) => Ok(a < b),
            (Value::I64(a), Value::I64(b)) => Ok(a < b),
            _ => Err(operand_type_error(inst, lhs, rhs, offset)),
        },
        Instruction::CltUn => match (lhs, rhs) {
            (Value::I32(a), Value::I32(b)) => Ok(a.cast_unsigned() < b.cast_unsigned()),
            (Value::I64(a), Value::I64(b)) => Ok(a.cast_unsigned() < b.cast_unsigned()),
            _ => Err(operand_type_error(inst, lhs, rhs, offset)),
        },
        _ => Err(operand_type_error(inst, lhs, rhs, offset)),
    }
}

#[allow(clippy::float_cmp)]
fn eval_branch_condition(inst: Instruction, lhs: Value, rhs: Value, offset: usize) -> Result<bool> {
    if let Some((a, b)) = extract_float_pair(lhs, rhs) {
        let unordered = a.is_nan() || b.is_nan();
        return match inst {
            Instruction::Beq(_) => Ok(!unordered && a == b),
            Instruction::BneUn(_) => Ok(unordered || a != b),
            Instruction::Bge(_) => Ok(!unordered && a >= b),
            Instruction::Bgt(_) => Ok(!unordered && a > b),
            Instruction::Ble(_) => Ok(!unordered && a <= b),
            Instruction::Blt(_) => Ok(!unordered && a < b),
            Instruction::BgeUn(_) => Ok(unordered || a >= b),
            Instruction::BgtUn(_) => Ok(unordered || a > b),
            Instruction::BleUn(_) => Ok(unordered || a <= b),
            Instruction::BltUn(_) => Ok(unordered || a < b),
            _ => Err(operand_type_error(inst, lhs, rhs, offset)),
        };
    }
    match inst {
        Instruction::Beq(_) => eval_equality(lhs, rhs, inst, offset),
        Instruction::BneUn(_) => Ok(!eval_equality(lhs, rhs, inst, offset)?),
        Instruction::Bge(_) => match (lhs, rhs) {
            (Value::I32(a), Value::I32(b)) => Ok(a >= b),
            (Value::I64(a), Value::I64(b)) => Ok(a >= b),
            _ => Err(operand_type_error(inst, lhs, rhs, offset)),
        },
        Instruction::Bgt(_) => match (lhs, rhs) {
            (Value::I32(a), Value::I32(b)) => Ok(a > b),
            (Value::I64(a), Value::I64(b)) => Ok(a > b),
            _ => Err(operand_type_error(inst, lhs, rhs, offset)),
        },
        Instruction::Ble(_) => match (lhs, rhs) {
            (Value::I32(a), Value::I32(b)) => Ok(a <= b),
            (Value::I64(a), Value::I64(b)) => Ok(a <= b),
            _ => Err(operand_type_error(inst, lhs, rhs, offset)),
        },
        Instruction::Blt(_) => match (lhs, rhs) {
            (Value::I32(a), Value::I32(b)) => Ok(a < b),
            (Value::I64(a), Value::I64(b)) => Ok(a < b),
            _ => Err(operand_type_error(inst, lhs, rhs, offset)),
        },
        Instruction::BgeUn(_) => match (lhs, rhs) {
            (Value::I32(a), Value::I32(b)) => Ok(a.cast_unsigned() >= b.cast_unsigned()),
            (Value::I64(a), Value::I64(b)) => Ok(a.cast_unsigned() >= b.cast_unsigned()),
            _ => Err(operand_type_error(inst, lhs, rhs, offset)),
        },
        Instruction::BgtUn(_) => match (lhs, rhs) {
            (Value::I32(a), Value::I32(b)) => Ok(a.cast_unsigned() > b.cast_unsigned()),
            (Value::I64(a), Value::I64(b)) => Ok(a.cast_unsigned() > b.cast_unsigned()),
            _ => Err(operand_type_error(inst, lhs, rhs, offset)),
        },
        Instruction::BleUn(_) => match (lhs, rhs) {
            (Value::I32(a), Value::I32(b)) => Ok(a.cast_unsigned() <= b.cast_unsigned()),
            (Value::I64(a), Value::I64(b)) => Ok(a.cast_unsigned() <= b.cast_unsigned()),
            _ => Err(operand_type_error(inst, lhs, rhs, offset)),
        },
        Instruction::BltUn(_) => match (lhs, rhs) {
            (Value::I32(a), Value::I32(b)) => Ok(a.cast_unsigned() < b.cast_unsigned()),
            (Value::I64(a), Value::I64(b)) => Ok(a.cast_unsigned() < b.cast_unsigned()),
            _ => Err(operand_type_error(inst, lhs, rhs, offset)),
        },
        _ => Err(operand_type_error(inst, lhs, rhs, offset)),
    }
}

#[allow(clippy::float_cmp)]
fn eval_equality(lhs: Value, rhs: Value, inst: Instruction, offset: usize) -> Result<bool> {
    if let Some((a, b)) = extract_float_pair(lhs, rhs) {
        return Ok(!a.is_nan() && !b.is_nan() && a == b);
    }
    match (lhs, rhs) {
        (Value::I32(a), Value::I32(b)) => Ok(a == b),
        (Value::I64(a), Value::I64(b)) => Ok(a == b),
        (Value::Null, Value::Null) => Ok(true),
        (Value::ObjectRef(a), Value::ObjectRef(b)) => Ok(a == b),
        (Value::Null, Value::ObjectRef(_)) | (Value::ObjectRef(_), Value::Null) => Ok(false),
        _ => Err(operand_type_error(inst, lhs, rhs, offset)),
    }
}

/// Converts an `f64` to `i32` matching x64 SSE2 `cvttsd2si eax, xmm` / `.NET 10` x64 semantics.
#[allow(clippy::cast_possible_truncation)]
fn f64_to_i32_x64(v: f64) -> i32 {
    if v.is_nan() || v >= 2_147_483_648.0 || v < -2_147_483_648.0 {
        i32::MIN
    } else {
        v as i32
    }
}

/// Converts an `f64` to `i64` matching x64 SSE2 `cvttsd2si rax, xmm` / `.NET 10` x64 semantics.
#[allow(clippy::cast_possible_truncation)]
fn f64_to_i64_x64(v: f64) -> i64 {
    if v.is_nan() || v >= 9_223_372_036_854_775_808.0 || v < -9_223_372_036_854_775_808.0 {
        i64::MIN
    } else {
        v as i64
    }
}

/// Converts an `f64` to `u32` (bit-cast to `i32`) matching `.NET 10` x64 `conv.u4`.
#[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
fn f64_to_u32_x64(v: f64) -> i32 {
    if v.is_nan() || !(0.0..4_294_967_296.0).contains(&v) {
        truncate_i64_to_i32(f64_to_i64_x64(v))
    } else {
        (v as u32).cast_signed()
    }
}

/// Converts an `f64` to `u64` (bit-cast to `i64`) matching `.NET 10` x64 `conv.u8`.
#[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
fn f64_to_u64_x64(v: f64) -> i64 {
    if v.is_nan() || !(0.0..18_446_744_073_709_551_616.0).contains(&v) {
        f64_to_i64_x64(v)
    } else {
        (v as u64).cast_signed()
    }
}

#[allow(
    clippy::too_many_lines,
    clippy::cast_possible_truncation,
    clippy::cast_precision_loss
)]
fn eval_conversion(inst: Instruction, value: Value, offset: usize) -> Result<Value> {
    match (inst, value) {
        (Instruction::ConvR4, Value::I32(v)) => Ok(Value::from_f32(v as f32)),
        (Instruction::ConvR4, Value::I64(v)) => Ok(Value::from_f32(v as f32)),
        (Instruction::ConvR4, Value::F32(bits)) => Ok(Value::F32(bits)),
        (Instruction::ConvR4, Value::F64(bits)) => Ok(Value::from_f32(f64::from_bits(bits) as f32)),
        (Instruction::ConvR8, Value::I32(v)) => Ok(Value::from_f64(f64::from(v))),
        (Instruction::ConvR8, Value::I64(v)) => Ok(Value::from_f64(v as f64)),
        (Instruction::ConvR8 | Instruction::ConvRUn, Value::F32(bits)) => {
            Ok(Value::from_f64(f64::from(f32::from_bits(bits))))
        }
        (Instruction::ConvR8 | Instruction::ConvRUn, Value::F64(bits)) => Ok(Value::F64(bits)),
        (Instruction::ConvRUn, Value::I32(v)) => Ok(Value::from_f64(f64::from(v.cast_unsigned()))),
        (Instruction::ConvRUn, Value::I64(v)) => Ok(Value::from_f64(v.cast_unsigned() as f64)),
        (Instruction::ConvI1, Value::I32(v)) => {
            let b = v.to_le_bytes()[0];
            Ok(Value::I32(i32::from(i8::from_le_bytes([b]))))
        }
        (Instruction::ConvI1, Value::I64(v)) => {
            let b = v.to_le_bytes()[0];
            Ok(Value::I32(i32::from(i8::from_le_bytes([b]))))
        }
        (Instruction::ConvI1, Value::F32(bits)) => {
            let b = f64_to_i32_x64(f64::from(f32::from_bits(bits))).to_le_bytes()[0];
            Ok(Value::I32(i32::from(i8::from_le_bytes([b]))))
        }
        (Instruction::ConvI1, Value::F64(bits)) => {
            let b = f64_to_i32_x64(f64::from_bits(bits)).to_le_bytes()[0];
            Ok(Value::I32(i32::from(i8::from_le_bytes([b]))))
        }
        (Instruction::ConvU1, Value::I32(v)) => Ok(Value::I32(v & 0xFF)),
        (Instruction::ConvU1, Value::I64(v)) => Ok(Value::I32(truncate_i64_to_i32(v) & 0xFF)),
        (Instruction::ConvU1, Value::F32(bits)) => Ok(Value::I32(
            f64_to_u32_x64(f64::from(f32::from_bits(bits))) & 0xFF,
        )),
        (Instruction::ConvU1, Value::F64(bits)) => {
            Ok(Value::I32(f64_to_u32_x64(f64::from_bits(bits)) & 0xFF))
        }
        (Instruction::ConvI2, Value::I32(v)) => {
            let b = v.to_le_bytes();
            Ok(Value::I32(i32::from(i16::from_le_bytes([b[0], b[1]]))))
        }
        (Instruction::ConvI2, Value::I64(v)) => {
            let b = v.to_le_bytes();
            Ok(Value::I32(i32::from(i16::from_le_bytes([b[0], b[1]]))))
        }
        (Instruction::ConvI2, Value::F32(bits)) => {
            let b = f64_to_i32_x64(f64::from(f32::from_bits(bits))).to_le_bytes();
            Ok(Value::I32(i32::from(i16::from_le_bytes([b[0], b[1]]))))
        }
        (Instruction::ConvI2, Value::F64(bits)) => {
            let b = f64_to_i32_x64(f64::from_bits(bits)).to_le_bytes();
            Ok(Value::I32(i32::from(i16::from_le_bytes([b[0], b[1]]))))
        }
        (Instruction::ConvU2, Value::I32(v)) => Ok(Value::I32(v & 0xFFFF)),
        (Instruction::ConvU2, Value::I64(v)) => Ok(Value::I32(truncate_i64_to_i32(v) & 0xFFFF)),
        (Instruction::ConvU2, Value::F32(bits)) => Ok(Value::I32(
            f64_to_u32_x64(f64::from(f32::from_bits(bits))) & 0xFFFF,
        )),
        (Instruction::ConvU2, Value::F64(bits)) => {
            Ok(Value::I32(f64_to_u32_x64(f64::from_bits(bits)) & 0xFFFF))
        }
        (Instruction::ConvI4 | Instruction::ConvU4, Value::I32(v)) => Ok(Value::I32(v)),
        (Instruction::ConvI4 | Instruction::ConvU4, Value::I64(v)) => {
            Ok(Value::I32(truncate_i64_to_i32(v)))
        }
        (Instruction::ConvI4, Value::F32(bits)) => {
            Ok(Value::I32(f64_to_i32_x64(f64::from(f32::from_bits(bits)))))
        }
        (Instruction::ConvI4, Value::F64(bits)) => {
            Ok(Value::I32(f64_to_i32_x64(f64::from_bits(bits))))
        }
        (Instruction::ConvU4, Value::F32(bits)) => {
            Ok(Value::I32(f64_to_u32_x64(f64::from(f32::from_bits(bits)))))
        }
        (Instruction::ConvU4, Value::F64(bits)) => {
            Ok(Value::I32(f64_to_u32_x64(f64::from_bits(bits))))
        }
        // ECMA-335 Table III.8: conv.i8 / conv.i sign-extend int32 -> int64.
        (Instruction::ConvI8 | Instruction::ConvI, Value::I32(v)) => Ok(Value::I64(i64::from(v))),
        (
            Instruction::ConvI8 | Instruction::ConvU8 | Instruction::ConvI | Instruction::ConvU,
            Value::I64(v),
        ) => Ok(Value::I64(v)),
        (Instruction::ConvI8 | Instruction::ConvI, Value::F32(bits)) => {
            Ok(Value::I64(f64_to_i64_x64(f64::from(f32::from_bits(bits)))))
        }
        (Instruction::ConvI8 | Instruction::ConvI, Value::F64(bits)) => {
            Ok(Value::I64(f64_to_i64_x64(f64::from_bits(bits))))
        }
        // ECMA-335 Table III.8: conv.u8 / conv.u zero-extend int32 -> uint64 (pushed as int64 bits).
        (Instruction::ConvU8 | Instruction::ConvU, Value::I32(v)) => {
            Ok(Value::I64(u64::from(v.cast_unsigned()).cast_signed()))
        }
        (Instruction::ConvU8 | Instruction::ConvU, Value::F32(bits)) => {
            Ok(Value::I64(f64_to_u64_x64(f64::from(f32::from_bits(bits)))))
        }
        (Instruction::ConvU8 | Instruction::ConvU, Value::F64(bits)) => {
            Ok(Value::I64(f64_to_u64_x64(f64::from_bits(bits))))
        }
        _ => Err(ForgeError::runtime(
            524,
            format!("invalid operand {value} for conversion `{inst}`"),
        )
        .with_context(format!("offset=0x{offset:04X}"))),
    }
}

fn operand_type_error(inst: Instruction, lhs: Value, rhs: Value, offset: usize) -> ForgeError {
    ForgeError::runtime(
        521,
        format!("incompatible stack operands ({lhs}, {rhs}) for `{inst}`"),
    )
    .with_context(format!("offset=0x{offset:04X}"))
}

fn convert_values_to_jit(args: &[Value]) -> Option<Vec<JitValue>> {
    if args.len() > 6 {
        return None;
    }
    let mut out = Vec::with_capacity(args.len());
    for arg in args {
        match *arg {
            Value::I32(v) => out.push(JitValue::I32(v)),
            Value::I64(v) => out.push(JitValue::I64(v)),
            Value::F32(bits) => out.push(JitValue::F32(bits)),
            Value::F64(bits) => out.push(JitValue::F64(bits)),
            Value::ObjectRef(r) => out.push(JitValue::GcRef(Some(r))),
            Value::Null => out.push(JitValue::GcRef(None)),
            _ => return None,
        }
    }
    Some(out)
}

const fn value_from_jit(val: JitValue) -> Value {
    match val {
        JitValue::I32(v) => Value::I32(v),
        JitValue::I64(v) => Value::I64(v),
        JitValue::F32(bits) => Value::F32(bits),
        JitValue::F64(bits) => Value::F64(bits),
        JitValue::GcRef(Some(r)) => Value::ObjectRef(r),
        JitValue::GcRef(None) => Value::Null,
    }
}
