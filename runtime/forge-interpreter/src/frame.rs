//! Explicit managed call frame and bounded `ECMA-335` evaluation stack with precise
//! GC root enumeration, generic type/method specialization context, and EH state.

use std::collections::VecDeque;

use forge_eh::{ActiveCatch, LeavePlan, ResolvedClause};
use forge_foundation::{ForgeError, Result};
use forge_gc::{GcRef, ManagedValue, TypeId};
use forge_metadata::{ElementType, MetadataToken};

use crate::heap::Value;
use crate::linq::LinqTask;

/// Single initialization step queued while instantiating `ECMA-335` custom attributes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PendingAttrStep {
    /// Invoke the attribute's `.ctor` method with `this = instance` and `args`.
    InvokeCtor {
        /// Allocated attribute instance handle.
        instance: GcRef,
        /// Attribute `.ctor` `MethodDef` metadata token.
        ctor_token: MetadataToken,
        /// Unboxed positional constructor arguments (excluding `this`).
        args: Vec<Value>,
    },
    /// Invoke a named property's setter method with `this = instance` and `value`.
    InvokeSetter {
        /// Allocated attribute instance handle.
        instance: GcRef,
        /// Property setter `MethodDef` metadata token.
        setter_token: MetadataToken,
        /// Unboxed property value.
        value: Value,
    },
    /// Assign a named instance field directly on `instance`.
    SetField {
        /// Allocated attribute instance handle.
        instance: GcRef,
        /// Instance field slot index.
        slot: usize,
        /// Value to store into `slot`.
        value: ManagedValue,
    },
}

impl PendingAttrStep {
    /// Appends all live [`GcRef`] handles owned by this step to `out`.
    pub fn collect_roots(&self, out: &mut Vec<GcRef>) {
        match self {
            Self::InvokeCtor { instance, args, .. } => {
                out.push(*instance);
                for a in args {
                    if let Value::ObjectRef(r) = *a {
                        out.push(r);
                    }
                }
            }
            Self::InvokeSetter {
                instance, value, ..
            } => {
                out.push(*instance);
                if let Value::ObjectRef(r) = *value {
                    out.push(r);
                }
            }
            Self::SetField {
                instance, value, ..
            } => {
                out.push(*instance);
                if let ManagedValue::Object(r) = *value {
                    out.push(r);
                }
            }
        }
    }
}

/// Continuation state driving multi-step instantiation of `ECMA-335` custom attribute
/// objects (`MemberInfo.GetCustomAttributes`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CustomAttributeBuildTask {
    /// Allocated attribute instances to return in the final `object[]` array.
    pub results: Vec<ManagedValue>,
    /// Remaining constructor / property-setter / field-assignment steps.
    pub pending_steps: VecDeque<PendingAttrStep>,
}

impl CustomAttributeBuildTask {
    /// Appends all live [`GcRef`] handles owned by this task to `out`.
    pub fn collect_roots(&self, out: &mut Vec<GcRef>) {
        for mv in &self.results {
            if let ManagedValue::Object(r) = *mv {
                out.push(r);
            }
        }
        for step in &self.pending_steps {
            step.collect_roots(out);
        }
    }
}

/// Continuation state for delegate-invoking `ConcurrentDictionary<TKey, TValue>` methods
/// (`GetOrAdd(K, Func<K, V>)` and `AddOrUpdate`) with lock-free per-entry CAS retry
/// semantics across concurrent threads.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConcurrentDictTask {
    /// Waiting for `valueFactory(key)` to return in `GetOrAdd(key, valueFactory)`.
    GetOrAdd {
        /// Target `ConcurrentDictionary<K, V>` handle.
        dict_ref: GcRef,
        /// Target key.
        key: ManagedValue,
        /// Concrete `TValue` element type.
        val_type: ElementType,
    },
    /// Waiting for `addValueFactory(key)` to return in
    /// `AddOrUpdate(key, addValueFactory, updateValueFactory)`.
    AddOrUpdateAdd {
        /// Target `ConcurrentDictionary<K, V>` handle.
        dict_ref: GcRef,
        /// Target key.
        key: ManagedValue,
        /// Concrete `TValue` element type.
        val_type: ElementType,
        /// Add-value factory delegate `Func<K, V>`.
        add_factory: GcRef,
        /// Update-value factory delegate `Func<K, V, V>`.
        update_factory: GcRef,
    },
    /// Waiting for `updateValueFactory(key, oldVal)` to return in `AddOrUpdate`.
    AddOrUpdateUpdate {
        /// Target `ConcurrentDictionary<K, V>` handle.
        dict_ref: GcRef,
        /// Target key.
        key: ManagedValue,
        /// Concrete `TValue` element type.
        val_type: ElementType,
        /// Entry version captured before invoking `update_factory` (for CAS validation).
        expected_version: u64,
        /// Constant `addValue` when invoked from the `(K, V, Func<K, V, V>)` overload.
        add_value: Option<ManagedValue>,
        /// Factory `addValueFactory` when invoked from the `(K, Func<K, V>, Func<K, V, V>)` overload.
        add_factory: Option<GcRef>,
        /// Update-value factory delegate `Func<K, V, V>`.
        update_factory: GcRef,
    },
}

impl ConcurrentDictTask {
    /// Appends all live [`GcRef`] handles owned by this task to `out`.
    pub fn collect_roots(&self, out: &mut Vec<GcRef>) {
        match self {
            Self::GetOrAdd { dict_ref, key, .. } => {
                out.push(*dict_ref);
                if let ManagedValue::Object(r) = key {
                    out.push(*r);
                }
            }
            Self::AddOrUpdateAdd {
                dict_ref,
                key,
                add_factory,
                update_factory,
                ..
            } => {
                out.push(*dict_ref);
                if let ManagedValue::Object(r) = key {
                    out.push(*r);
                }
                out.push(*add_factory);
                out.push(*update_factory);
            }
            Self::AddOrUpdateUpdate {
                dict_ref,
                key,
                add_value,
                add_factory,
                update_factory,
                ..
            } => {
                out.push(*dict_ref);
                if let ManagedValue::Object(r) = key {
                    out.push(*r);
                }
                if let Some(ManagedValue::Object(r)) = add_value {
                    out.push(*r);
                }
                if let Some(af) = add_factory {
                    out.push(*af);
                }
                out.push(*update_factory);
            }
        }
    }
}

/// Phase of a synchronous `ActivitySource.StartActivity` / `Activity.Stop` listener
/// callback state machine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ActivityDispatchPhase {
    /// Evaluating `listener.ShouldListenTo(source)` -> `bool`.
    ShouldListenTo,
    /// Evaluating `listener.Sample(ref options)` -> `ActivitySamplingResult`.
    Sample,
    /// Invoking `listener.ActivityStarted(activity)` -> `void`.
    NotifyStarted,
    /// Invoking `listener.ActivityStopped(activity)` -> `void`, then restoring `Activity.Current`.
    NotifyStopped,
}

/// Continuation state driving `ActivitySource.StartActivity` and `Activity.Stop`/`Dispose`
/// listener callbacks (`ShouldListenTo`, `Sample`, `ActivityStarted`, `ActivityStopped`)
/// on the active thread call stack with full GC root tracking.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActivityDispatchTask {
    /// Current dispatch phase.
    pub phase: ActivityDispatchPhase,
    /// Owning `ActivitySource` handle (for `StartActivity`).
    pub source_ref: Option<GcRef>,
    /// Requested operation name (for `StartActivity`).
    pub name: String,
    /// Requested `ActivityKind` (for `StartActivity`).
    pub kind: i32,
    /// Snapshot of registered `ActivityListener` handles to evaluate or notify.
    pub listeners: Vec<GcRef>,
    /// Current listener index in `listeners`.
    pub index: usize,
    /// Listeners that matched `ShouldListenTo` (saved on the created `Activity` for `Stop`).
    pub matched_listeners: Vec<GcRef>,
    /// Maximum `ActivitySamplingResult` returned across matching listeners.
    pub max_sampling: i32,
    /// Created or stopping `Activity` handle.
    pub activity_ref: Option<GcRef>,
    /// 1-element array cell holding `ActivityCreationOptions<ActivityContext>` passed byref to `Sample`.
    pub options_cell: Option<GcRef>,
    /// Parent `Activity` handle captured at `StartActivity` entry.
    pub parent_ref: Option<GcRef>,
    /// Pre-generated 32-hex W3C `TraceId` (or parent's `TraceId`).
    pub trace_id: String,
    /// Parent 16-hex W3C `SpanId` (or `"0000000000000000"`).
    pub parent_span_id: String,
    /// Parent `ActivityTraceFlags`.
    pub parent_trace_flags: i32,
    /// Previous `Activity.Current` to restore once `NotifyStopped` finishes.
    pub restore_current: Option<GcRef>,
}

impl ActivityDispatchTask {
    /// Appends all live [`GcRef`] handles owned by this task to `out`.
    pub fn collect_roots(&self, out: &mut Vec<GcRef>) {
        if let Some(r) = self.source_ref {
            out.push(r);
        }
        out.extend(self.listeners.iter().copied());
        out.extend(self.matched_listeners.iter().copied());
        if let Some(r) = self.activity_ref {
            out.push(r);
        }
        if let Some(r) = self.options_cell {
            out.push(r);
        }
        if let Some(r) = self.parent_ref {
            out.push(r);
        }
        if let Some(r) = self.restore_current {
            out.push(r);
        }
    }
}

/// Synchronous callback pipeline for `System.Diagnostics.Metrics` (`Meter`, `Instrument`,
/// `MeterListener`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MetricsDispatchTask {
    /// Invoking `MeterListener.InstrumentPublished(instrument, listener)` for each
    /// `(instrument_ref, listener_ref)` pair, optionally pushing `return_instrument` when done.
    Publish {
        /// Ordered `(instrument_ref, listener_ref)` pairs to notify.
        pairs: Vec<(GcRef, GcRef)>,
        /// Next pair index.
        index: usize,
        /// Optional instrument handle to push onto the caller stack upon completion.
        return_instrument: Option<GcRef>,
    },
    /// Invoking `MeasurementCallback<T>(instrument, measurement, tags_span, state)` for each
    /// subscribed `(delegate_ref, optional_state_ref)` pair.
    Record {
        /// Instrument handle being recorded.
        instrument_ref: GcRef,
        /// Numeric measurement value passed directly to `MeasurementCallback<T>`.
        measurement: Value,
        /// `ReadOnlySpan<KeyValuePair<string, object?>>` handle for tags.
        tags_span_ref: GcRef,
        /// Snapshot of `(callback_delegate_ref, optional_state_ref)` entries.
        callbacks: Vec<(GcRef, Option<GcRef>)>,
        /// Next callback index.
        index: usize,
    },
    /// Invoking `MeterListener.MeasurementsCompleted(instrument, state)` on disposal.
    Completed {
        /// Snapshot of `(delegate_ref, instrument_ref, optional_state_ref)` entries.
        items: Vec<(GcRef, GcRef, Option<GcRef>)>,
        /// Next entry index.
        index: usize,
    },
}

impl MetricsDispatchTask {
    /// Appends all live [`GcRef`] handles owned by this task to `out`.
    pub fn collect_roots(&self, out: &mut Vec<GcRef>) {
        match self {
            Self::Publish {
                pairs,
                return_instrument,
                ..
            } => {
                for (inst, listener) in pairs {
                    out.push(*inst);
                    out.push(*listener);
                }
                if let Some(inst) = return_instrument {
                    out.push(*inst);
                }
            }
            Self::Record {
                instrument_ref,
                measurement,
                tags_span_ref,
                callbacks,
                ..
            } => {
                out.push(*instrument_ref);
                if let Value::ObjectRef(r) = measurement {
                    out.push(*r);
                }
                out.push(*tags_span_ref);
                for (cb, state) in callbacks {
                    out.push(*cb);
                    if let Some(s) = state {
                        out.push(*s);
                    }
                }
            }
            Self::Completed { items, .. } => {
                for (cb, inst, state) in items {
                    out.push(*cb);
                    out.push(*inst);
                    if let Some(s) = state {
                        out.push(*s);
                    }
                }
            }
        }
    }
}

/// Continuation state for `System.TimeProvider` helper methods that invoke virtual overrides
/// on managed subclasses (e.g., `FakeTimeProvider`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TimeProviderTask {
    /// Resumes `GetElapsedTime(long startingTimestamp)` after virtual `GetTimestamp()` returns.
    ElapsedAfterTimestamp {
        /// Target `TimeProvider` subclass handle (GC-traced).
        receiver: GcRef,
        /// Starting timestamp captured by caller.
        starting_timestamp: i64,
    },
    /// Resumes `GetElapsedTime(long, long)` after virtual `get_TimestampFrequency()` returns.
    ElapsedAfterFrequency {
        /// Starting timestamp.
        starting_timestamp: i64,
        /// Ending timestamp.
        ending_timestamp: i64,
    },
    /// Resumes `GetLocalNow()` after virtual `GetUtcNow()` returns a `DateTimeOffset`.
    LocalNowAfterUtc,
}

impl TimeProviderTask {
    /// Appends all live [`GcRef`] handles owned by this task to `out`.
    pub fn collect_roots(&self, out: &mut Vec<GcRef>) {
        if let Self::ElapsedAfterTimestamp { receiver, .. } = self {
            out.push(*receiver);
        }
    }
}

/// Action executed by the interpreter when a [`CallFrame`] returns.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FrameCompletion {
    /// Standard return: push return value (if non-void) onto caller's stack.
    Normal,
    /// Mark `type_id`'s static constructor (`.cctor`) as initialized on return.
    MarkCctorInitialized(TypeId),
    /// Intercept the returned `System.String` (from virtual `ToString()`) and print it to
    /// host stdout (`System.Console::Write` / `WriteLine(object)`).
    PrintString {
        /// Whether to append a platform newline after printing.
        newline: bool,
    },
    /// Intercept the returned `System.String` (from virtual `ToString()`) and append it
    /// (with optional alignment) to a `DefaultInterpolatedStringHandler`.
    AppendToInterpolatedHandler {
        /// Target `DefaultInterpolatedStringHandler` handle.
        handler_ref: GcRef,
        /// Optional composite alignment (`0` for none).
        alignment: i32,
    },
    /// Marshal the return value of a reflected invocation (`MethodBase.Invoke` or
    /// `PropertyInfo.GetValue`) into `System.Object` (boxing primitives or pushing `null`
    /// for `void`).
    BoxReflectionReturn(ElementType),
    /// Ignore the void return of a reflected setter invocation (`PropertyInfo.SetValue`).
    IgnoreVoidReturn,
    /// Push the constructed managed object reference onto the caller's stack when a
    /// reflected `.ctor` finishes (`ConstructorInfo.Invoke` / `Activator.CreateInstance`).
    ReturnConstructedObject(GcRef),
    /// Drive the next step of a `MemberInfo.GetCustomAttributes` attribute construction pipeline.
    CustomAttributeBuild(Box<CustomAttributeBuildTask>),
    /// Resume an active deferred `System.Linq.Enumerable` / `IEnumerable<T>` continuation
    /// task using this frame's return value.
    LinqTask(Box<LinqTask>),
    /// Resume a `ConcurrentDictionary<K, V>` factory delegate operation (`GetOrAdd` / `AddOrUpdate`).
    ConcurrentDictOp(Box<ConcurrentDictTask>),
    /// Publish the return value of a `System.Lazy<T>` value factory delegate and wake waiters.
    LazyInit {
        /// Target `System.Lazy<T>` handle.
        lazy_ref: GcRef,
        /// Concrete `T` element type of this `Lazy<T>`.
        elem_type: ElementType,
    },
    /// Publish a default-constructed `T` instance for `new Lazy<T>()` and wake waiters.
    LazyDefaultCtor {
        /// Target `System.Lazy<T>` handle.
        lazy_ref: GcRef,
        /// Newly allocated instance whose parameterless `.ctor` is executing.
        instance_ref: GcRef,
    },
    /// Resume an `ActivitySource.StartActivity` or `Activity.Stop`/`Dispose` listener callback pipeline.
    ActivityDispatch(Box<ActivityDispatchTask>),
    /// Resume a `System.Diagnostics.Metrics` callback dispatch pipeline.
    MetricsDispatch(Box<MetricsDispatchTask>),
    /// Resume a `System.TimeProvider` helper (`GetElapsedTime` / `GetLocalNow`) after virtual dispatch.
    TimeProvider(TimeProviderTask),
    /// Boundary frame executing an `ECMA-335` exception filter region (`endfilter` exits it).
    FilterBoundary,
}

/// Active activation record for a single managed method invocation.
///
/// Each `CallFrame` maintains its own argument vector, zero-initialized local variable
/// slots, bounded evaluation stack enforcing the method header's `.maxstack`, instruction
/// program counter, last executed instruction byte offset (for two-pass EH fault sites),
/// concrete generic type/method arguments, resolved EH clauses, pending `leave` finally
/// continuations, active `catch` contexts, and completion action.
#[derive(Debug, Clone)]
pub struct CallFrame {
    method_token: MetadataToken,
    method_name: String,
    args: Vec<Value>,
    locals: Vec<Value>,
    stack: Vec<Value>,
    max_stack: usize,
    pc: usize,
    last_inst_offset: usize,
    completion: FrameCompletion,
    type_args: Vec<ElementType>,
    method_args: Vec<ElementType>,
    return_type: ElementType,
    has_this: bool,
    resolved_clauses: Vec<ResolvedClause>,
    leave_stack: Vec<LeavePlan>,
    active_catches: Vec<ActiveCatch>,
}

impl CallFrame {
    /// Constructs a new [`CallFrame`] for a method invocation.
    pub fn new(
        method_token: MetadataToken,
        method_name: impl Into<String>,
        args: Vec<Value>,
        locals: Vec<Value>,
        max_stack: usize,
    ) -> Self {
        Self {
            method_token,
            method_name: method_name.into(),
            args,
            locals,
            stack: Vec::with_capacity(max_stack.min(64)),
            max_stack,
            pc: 0,
            last_inst_offset: 0,
            completion: FrameCompletion::Normal,
            type_args: Vec::new(),
            method_args: Vec::new(),
            return_type: ElementType::Void,
            has_this: false,
            resolved_clauses: Vec::new(),
            leave_stack: Vec::new(),
            active_catches: Vec::new(),
        }
    }

    /// Attaches generic specialization arguments, substituted return type, and resolved EH
    /// clauses to this frame.
    #[must_use]
    pub fn with_context(
        mut self,
        type_args: Vec<ElementType>,
        method_args: Vec<ElementType>,
        return_type: ElementType,
        resolved_clauses: Vec<ResolvedClause>,
    ) -> Self {
        self.type_args = type_args;
        self.method_args = method_args;
        self.return_type = return_type;
        self.resolved_clauses = resolved_clauses;
        self
    }

    /// Sets whether this frame represents an instance method (`has_this`).
    #[must_use]
    pub const fn with_has_this(mut self, has_this: bool) -> Self {
        self.has_this = has_this;
        self
    }

    /// Returns `true` if this frame represents an instance method (`arg 0` is `this`).
    pub const fn has_this(&self) -> bool {
        self.has_this
    }

    /// Sets the [`FrameCompletion`] action executed when this frame returns.
    #[must_use]
    pub fn with_completion(mut self, completion: FrameCompletion) -> Self {
        self.completion = completion;
        self
    }

    /// Returns the [`FrameCompletion`] action configured for this frame.
    pub const fn completion(&self) -> &FrameCompletion {
        &self.completion
    }

    /// Returns the `MethodDef` token executed by this frame.
    pub const fn method_token(&self) -> MetadataToken {
        self.method_token
    }

    /// Returns the managed method name executed by this frame.
    pub fn method_name(&self) -> &str {
        &self.method_name
    }

    /// Returns the current instruction index (program counter).
    pub const fn pc(&self) -> usize {
        self.pc
    }

    /// Updates the program counter to `next_pc`.
    pub const fn set_pc(&mut self, next_pc: usize) {
        self.pc = next_pc;
    }

    /// Returns the byte offset of the most recently dispatched instruction in this frame.
    pub const fn last_inst_offset(&self) -> usize {
        self.last_inst_offset
    }

    /// Updates the byte offset of the most recently dispatched instruction in this frame.
    pub const fn set_last_inst_offset(&mut self, offset: usize) {
        self.last_inst_offset = offset;
    }

    /// Returns the concrete generic type arguments for this frame's declaring type.
    pub fn type_args(&self) -> &[ElementType] {
        &self.type_args
    }

    /// Returns the concrete generic method arguments for this invocation.
    pub fn method_args(&self) -> &[ElementType] {
        &self.method_args
    }

    /// Returns the substituted concrete return type of this frame.
    pub const fn return_type(&self) -> &ElementType {
        &self.return_type
    }

    /// Returns the resolved `ECMA-335` exception-handling clauses for this frame.
    pub fn resolved_clauses(&self) -> &[ResolvedClause] {
        &self.resolved_clauses
    }

    /// Returns mutable access to the stack of pending `leave` finally continuations.
    pub const fn leave_stack_mut(&mut self) -> &mut Vec<LeavePlan> {
        &mut self.leave_stack
    }

    /// Clears all pending normal-exit `leave` continuations (called when an exception unwinds
    /// into or through this frame).
    pub fn clear_leave_stack(&mut self) {
        self.leave_stack.clear();
    }

    /// Pushes an active `catch` context onto this frame (used by `rethrow` and GC root tracing).
    pub fn push_active_catch(&mut self, catch: ActiveCatch) {
        self.active_catches.push(catch);
    }

    /// Removes active `catch` contexts whose handler range no longer covers `target_offset`.
    pub fn prune_catches_outside(&mut self, target_offset: u32) {
        self.active_catches.retain(|c| c.covers(target_offset));
    }

    /// Returns the innermost active caught exception [`GcRef`] covering `byte_offset`, if any.
    pub fn innermost_catch_at(&self, byte_offset: u32) -> Option<GcRef> {
        self.active_catches
            .iter()
            .rev()
            .find(|c| c.covers(byte_offset))
            .map(|c| c.exception_ref)
    }

    /// Clears all values on this frame's evaluation stack (used on `leave` and EH dispatch).
    pub fn clear_stack(&mut self) {
        self.stack.clear();
    }

    /// Returns the current number of values on the evaluation stack.
    pub const fn stack_depth(&self) -> usize {
        self.stack.len()
    }

    /// Returns the configured maximum evaluation stack depth (`.maxstack`).
    pub const fn max_stack(&self) -> usize {
        self.max_stack
    }

    /// Appends every live [`GcRef`] residing in this frame's arguments, locals, evaluation
    /// stack, and active `catch` handlers to `out` for precise garbage collection root scanning.
    pub fn collect_roots(&self, out: &mut Vec<GcRef>) {
        for val in self.args.iter().chain(&self.locals).chain(&self.stack) {
            match *val {
                Value::ObjectRef(r)
                | Value::FieldRef(r, _)
                | Value::ArrayElemRef(r, _)
                | Value::StringCharRef(r, _) => {
                    out.push(r);
                }
                _ => {}
            }
        }
        for catch in &self.active_catches {
            out.push(catch.exception_ref);
        }
        match &self.completion {
            FrameCompletion::LinqTask(task) => task.collect_roots(out),
            FrameCompletion::ConcurrentDictOp(task) => task.collect_roots(out),
            FrameCompletion::CustomAttributeBuild(task) => task.collect_roots(out),
            FrameCompletion::ReturnConstructedObject(obj) => out.push(*obj),
            FrameCompletion::AppendToInterpolatedHandler { handler_ref, .. } => {
                out.push(*handler_ref);
            }
            FrameCompletion::LazyInit { lazy_ref, .. } => {
                out.push(*lazy_ref);
            }
            FrameCompletion::LazyDefaultCtor {
                lazy_ref,
                instance_ref,
            } => {
                out.push(*lazy_ref);
                out.push(*instance_ref);
            }
            FrameCompletion::ActivityDispatch(task) => task.collect_roots(out),
            FrameCompletion::MetricsDispatch(task) => task.collect_roots(out),
            FrameCompletion::TimeProvider(task) => task.collect_roots(out),
            _ => {}
        }
    }

    /// Pushes `value` onto the evaluation stack, enforcing `.maxstack`.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] in [`forge_foundation::ErrorDomain::Runtime`] if pushing
    /// would exceed `self.max_stack`.
    pub fn push(&mut self, value: Value) -> Result<()> {
        if self.stack.len() >= self.max_stack {
            return Err(ForgeError::runtime(
                510,
                format!(
                    "evaluation stack overflow in method {} (max_stack={})",
                    self.method_name, self.max_stack
                ),
            )
            .with_context(format!("token={}", self.method_token)));
        }
        self.stack.push(value);
        Ok(())
    }

    /// Pops and returns the top value from the evaluation stack.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] in [`forge_foundation::ErrorDomain::Runtime`] if the
    /// evaluation stack is empty.
    pub fn pop(&mut self) -> Result<Value> {
        self.stack.pop().ok_or_else(|| {
            ForgeError::runtime(
                511,
                format!("evaluation stack underflow in method {}", self.method_name),
            )
            .with_context(format!("token={}, pc={}", self.method_token, self.pc))
        })
    }

    /// Returns the top value of the evaluation stack without popping it.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] in [`forge_foundation::ErrorDomain::Runtime`] if the
    /// evaluation stack is empty.
    pub fn peek(&self) -> Result<Value> {
        self.stack.last().copied().ok_or_else(|| {
            ForgeError::runtime(
                511,
                format!("evaluation stack underflow in method {}", self.method_name),
            )
            .with_context(format!("token={}, pc={}", self.method_token, self.pc))
        })
    }

    /// Returns a read-only slice of this frame's argument slots.
    pub fn args(&self) -> &[Value] {
        &self.args
    }

    /// Returns a read-only slice of this frame's local variable slots.
    pub fn locals(&self) -> &[Value] {
        &self.locals
    }

    /// Synchronizes modified argument and local slots back into this frame (used when a
    /// `FilterBoundary` proxy frame exits via `endfilter` or nested exception abort).
    pub fn sync_args_and_locals(&mut self, args: Vec<Value>, locals: Vec<Value>) {
        self.args = args;
        self.locals = locals;
    }

    /// Loads the argument at `index`.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] in [`forge_foundation::ErrorDomain::Runtime`] if `index`
    /// is out of bounds.
    pub fn load_arg(&self, index: u16) -> Result<Value> {
        self.args.get(usize::from(index)).copied().ok_or_else(|| {
            ForgeError::runtime(
                512,
                format!(
                    "argument index {index} out of bounds in method {}",
                    self.method_name
                ),
            )
            .with_context(format!(
                "token={}, arg_count={}",
                self.method_token,
                self.args.len()
            ))
        })
    }

    /// Stores `value` into the argument slot at `index`.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] in [`forge_foundation::ErrorDomain::Runtime`] if `index`
    /// is out of bounds.
    pub fn store_arg(&mut self, index: u16, value: Value) -> Result<()> {
        let arg_count = self.args.len();
        let slot = self.args.get_mut(usize::from(index)).ok_or_else(|| {
            ForgeError::runtime(
                512,
                format!(
                    "argument index {index} out of bounds in method {}",
                    self.method_name
                ),
            )
            .with_context(format!(
                "token={}, arg_count={arg_count}",
                self.method_token
            ))
        })?;
        *slot = value;
        Ok(())
    }

    /// Loads the local variable at `index`.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] in [`forge_foundation::ErrorDomain::Runtime`] if `index`
    /// is out of bounds.
    pub fn load_local(&self, index: u16) -> Result<Value> {
        self.locals.get(usize::from(index)).copied().ok_or_else(|| {
            ForgeError::runtime(
                513,
                format!(
                    "local index {index} out of bounds in method {}",
                    self.method_name
                ),
            )
            .with_context(format!(
                "token={}, local_count={}",
                self.method_token,
                self.locals.len()
            ))
        })
    }

    /// Stores `value` into the local variable slot at `index`.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] in [`forge_foundation::ErrorDomain::Runtime`] if `index`
    /// is out of bounds.
    pub fn store_local(&mut self, index: u16, value: Value) -> Result<()> {
        let local_count = self.locals.len();
        let slot = self.locals.get_mut(usize::from(index)).ok_or_else(|| {
            ForgeError::runtime(
                513,
                format!(
                    "local index {index} out of bounds in method {}",
                    self.method_name
                ),
            )
            .with_context(format!(
                "token={}, local_count={local_count}",
                self.method_token
            ))
        })?;
        *slot = value;
        Ok(())
    }
}
