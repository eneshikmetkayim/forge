//! Phase 29B managed runtime orchestration inside `forge-interpreter`:
//!
//! 1. `System.Diagnostics.Metrics` (`Meter`, `Counter<T>`, `UpDownCounter<T>`, `Histogram<T>`,
//!    `MeterListener`) synchronous `InstrumentPublished`, `MeasurementCallback<T>`, and
//!    `MeasurementsCompleted` delegate pipelines with precise GC rooting.
//! 2. `System.TimeProvider` (`TimeProvider.System` singleton, `GetUtcNow`, `GetLocalNow`,
//!    `GetTimestamp`, `TimestampFrequency`, `GetElapsedTime`) with full managed C# subclass
//!    virtual override dispatch (supporting deterministic `FakeTimeProvider` subclasses).
//! 3. `System.Net.Http.Json` (`HttpClientJsonExtensions`, `HttpContentJsonExtensions`,
//!    `JsonContent`) generic `MethodSpec` wiring onto `forge-corelib`'s loopback `HttpClient`
//!    and `System.Text.Json.JsonSerializer`.

use forge_corelib::{
    CoreLibOutcome, CoreValue, alloc_current_utc_datetime_offset, alloc_elapsed_timespan,
    default_get_timestamp, default_timestamp_frequency, dispatch_http_client_get_from_json_async,
    dispatch_http_client_post_as_json_async, dispatch_http_content_read_from_json_async,
    dispatch_json_content_create, dispatch_meter_listener_set_callback,
    element_type_to_metric_value_kind,
};
use forge_eh::BuiltInExceptionKind;
use forge_foundation::{ForgeError, Result};
use forge_gc::{
    ArrayElementKind, GcRef, HeapObject, ManagedValue, MetricInstrumentKind, SpanBacking, TypeId,
};
use forge_metadata::{ElementType, MethodSig};

use super::{
    CallFrame, StepExec, StepOutcome, Value, current_frame_mut, pop_core_args,
    pop_core_receiver_and_args,
};
use crate::frame::{FrameCompletion, MetricsDispatchTask, TimeProviderTask};

// ============================================================================
// 1. System.Diagnostics.Metrics (Meter / Instrument / MeterListener)
// ============================================================================

impl StepExec<'_, '_> {
    /// Dispatches `Meter.CreateCounter<T>`, `CreateUpDownCounter<T>`, and `CreateHistogram<T>`.
    #[allow(clippy::too_many_lines)]
    pub(super) fn execute_meter_create_instrument(
        &mut self,
        call_stack: &mut Vec<CallFrame>,
        method_name: &str,
        sig: &MethodSig,
        method_args: &[ElementType],
    ) -> Result<bool> {
        let kind = match method_name {
            "CreateCounter" => MetricInstrumentKind::Counter,
            "CreateUpDownCounter" => MetricInstrumentKind::UpDownCounter,
            "CreateHistogram" => MetricInstrumentKind::Histogram,
            _ => return Ok(false),
        };
        if !(1..=4).contains(&sig.params.len()) {
            return Ok(false);
        }
        let elem_ty = method_args.first().cloned().ok_or_else(|| {
            ForgeError::runtime(
                546,
                format!("Meter.{method_name}<T> missing generic type argument"),
            )
        })?;
        let Some(value_kind) =
            element_type_to_metric_value_kind(&elem_ty, &mut self.state.types, self.metadatas)
        else {
            return Err(ForgeError::runtime(
                509,
                format!("unsupported Meter.{method_name}<T> measurement type {elem_ty:?}"),
            ));
        };

        let (recv, args) = pop_core_receiver_and_args(call_stack, sig.params.len())?;
        let Some(meter_ref) = self.expect_non_null_or_throw(
            call_stack,
            Value::from_core_value(recv),
            "Meter.CreateInstrument",
        )?
        else {
            return Ok(true);
        };

        let name = match args.first().copied().unwrap_or(CoreValue::Null) {
            CoreValue::Null => {
                let _ = self.apply_corelib_outcome(
                    call_stack,
                    CoreLibOutcome::throw_with_message(
                        BuiltInExceptionKind::ArgumentNullException,
                        "Value cannot be null. (Parameter 'name')",
                    ),
                )?;
                return Ok(true);
            }
            CoreValue::ObjectRef(r) => self.state.heap.get_string(r)?.to_owned(),
            other => {
                return Err(ForgeError::runtime(
                    509,
                    format!("Meter.{method_name} expected string name, found {other}"),
                ));
            }
        };
        let unit = match args.get(1).copied().unwrap_or(CoreValue::Null) {
            CoreValue::Null => None,
            CoreValue::ObjectRef(r) => Some(self.state.heap.get_string(r)?.to_owned()),
            other => {
                return Err(ForgeError::runtime(
                    509,
                    format!("Meter.{method_name} expected string unit, found {other}"),
                ));
            }
        };
        let description = match args.get(2).copied().unwrap_or(CoreValue::Null) {
            CoreValue::Null => None,
            CoreValue::ObjectRef(r) => Some(self.state.heap.get_string(r)?.to_owned()),
            other => {
                return Err(ForgeError::runtime(
                    509,
                    format!("Meter.{method_name} expected string description, found {other}"),
                ));
            }
        };

        let def_id = match kind {
            MetricInstrumentKind::Counter => TypeId::COUNTER_OF_T,
            MetricInstrumentKind::UpDownCounter => TypeId::UP_DOWN_COUNTER_OF_T,
            MetricInstrumentKind::Histogram => TypeId::HISTOGRAM_OF_T,
        };
        let closed_ty = self
            .state
            .types
            .instantiate_generic_type_by_id_in_assemblies(def_id, vec![elem_ty], self.metadatas)?;

        let mut extra_roots = vec![meter_ref];
        for arg in &args {
            if let Some(r) = arg.as_gc_ref() {
                extra_roots.push(r);
            }
        }
        self.maybe_collect_garbage(call_stack, &extra_roots)?;

        let inst_ref = self.state.heap.alloc_metric_instrument(
            closed_ty,
            kind,
            value_kind,
            meter_ref,
            name,
            unit,
            description,
        )?;

        let meter_disposed = match self.state.heap.get_mut(meter_ref)? {
            HeapObject::Meter {
                instruments,
                disposed,
                ..
            } => {
                if !*disposed {
                    instruments.push(inst_ref);
                }
                *disposed
            }
            other => {
                return Err(ForgeError::runtime(
                    506,
                    format!("expected Meter, found {}", other.runtime_type_id()),
                ));
            }
        };

        if meter_disposed {
            current_frame_mut(call_stack)?.push(Value::ObjectRef(inst_ref))?;
            return Ok(true);
        }

        let pairs: Vec<(GcRef, GcRef)> = self
            .state
            .active_meter_listeners
            .iter()
            .copied()
            .filter(|&lr| {
                matches!(
                    self.state.heap.get(lr),
                    Ok(HeapObject::MeterListener {
                        started: true,
                        disposed: false,
                        instrument_published: Some(_),
                        ..
                    })
                )
            })
            .map(|lr| (inst_ref, lr))
            .collect();

        if pairs.is_empty() {
            current_frame_mut(call_stack)?.push(Value::ObjectRef(inst_ref))?;
            return Ok(true);
        }

        let task = MetricsDispatchTask::Publish {
            pairs,
            index: 0,
            return_instrument: Some(inst_ref),
        };
        let _ = self.advance_metrics_dispatch(call_stack, task)?;
        Ok(true)
    }

    /// Dispatches `MeterListener.SetMeasurementEventCallback<T>(MeasurementCallback<T>?)`.
    pub(super) fn execute_meter_listener_set_callback(
        &mut self,
        call_stack: &mut Vec<CallFrame>,
        sig: &MethodSig,
        method_args: &[ElementType],
    ) -> Result<bool> {
        if sig.params.len() != 1 {
            return Ok(false);
        }
        let elem_ty = method_args.first().cloned().ok_or_else(|| {
            ForgeError::runtime(
                546,
                "MeterListener.SetMeasurementEventCallback<T> missing generic type argument",
            )
        })?;
        let Some(value_kind) =
            element_type_to_metric_value_kind(&elem_ty, &mut self.state.types, self.metadatas)
        else {
            return Err(ForgeError::runtime(
                509,
                format!("unsupported SetMeasurementEventCallback<T> element type {elem_ty:?}"),
            ));
        };
        let (recv, args) = pop_core_receiver_and_args(call_stack, 1)?;
        let outcome = self.run_corelib(call_stack, |ctx| {
            dispatch_meter_listener_set_callback(ctx, value_kind, recv, &args)
        })?;
        self.apply_corelib_outcome(call_stack, outcome)
    }

    /// Dispatches `Meter.Dispose`, `MeterListener.Start`, and `MeterListener.Dispose`.
    pub(super) fn try_dispatch_metrics_instance(
        &mut self,
        call_stack: &mut Vec<CallFrame>,
        type_name: &str,
        method_name: &str,
        sig: &MethodSig,
    ) -> Result<bool> {
        match (type_name, method_name, sig.params.len()) {
            ("Meter", "Dispose", 0) => {
                let recv = current_frame_mut(call_stack)?.pop()?;
                let Some(meter_ref) =
                    self.expect_non_null_or_throw(call_stack, recv, "Meter.Dispose")?
                else {
                    return Ok(true);
                };
                let _ = self.dispose_meter_locked(call_stack, meter_ref)?;
                Ok(true)
            }
            ("MeterListener", "Start", 0) => {
                let recv = current_frame_mut(call_stack)?.pop()?;
                let Some(listener_ref) =
                    self.expect_non_null_or_throw(call_stack, recv, "MeterListener.Start")?
                else {
                    return Ok(true);
                };
                let should_start = match self.state.heap.get_mut(listener_ref)? {
                    HeapObject::MeterListener {
                        started, disposed, ..
                    } => {
                        if *started || *disposed {
                            false
                        } else {
                            *started = true;
                            true
                        }
                    }
                    other => {
                        return Err(ForgeError::runtime(
                            506,
                            format!("expected MeterListener, found {}", other.runtime_type_id()),
                        ));
                    }
                };
                if !should_start {
                    return Ok(true);
                }
                if !self.state.active_meter_listeners.contains(&listener_ref) {
                    self.state.active_meter_listeners.push(listener_ref);
                }
                let has_published_cb = matches!(
                    self.state.heap.get(listener_ref)?,
                    HeapObject::MeterListener {
                        instrument_published: Some(_),
                        ..
                    }
                );
                if !has_published_cb {
                    return Ok(true);
                }

                let mut pairs = Vec::new();
                for &meter_ref in &self.state.active_meters {
                    if let Ok(HeapObject::Meter {
                        disposed: false,
                        instruments,
                        ..
                    }) = self.state.heap.get(meter_ref)
                    {
                        for &inst_ref in instruments {
                            pairs.push((inst_ref, listener_ref));
                        }
                    }
                }
                if !pairs.is_empty() {
                    let task = MetricsDispatchTask::Publish {
                        pairs,
                        index: 0,
                        return_instrument: None,
                    };
                    let _ = self.advance_metrics_dispatch(call_stack, task)?;
                }
                Ok(true)
            }
            ("MeterListener", "Dispose", 0) => {
                let recv = current_frame_mut(call_stack)?.pop()?;
                let Some(listener_ref) =
                    self.expect_non_null_or_throw(call_stack, recv, "MeterListener.Dispose")?
                else {
                    return Ok(true);
                };
                let _ = self.dispose_meter_listener_locked(call_stack, listener_ref)?;
                Ok(true)
            }
            _ => Ok(false),
        }
    }

    /// Disposes a `System.Diagnostics.Metrics.Meter`, detaching active subscriptions and
    /// firing `MeasurementsCompleted` callbacks.
    pub(super) fn dispose_meter_locked(
        &mut self,
        call_stack: &mut Vec<CallFrame>,
        meter_ref: GcRef,
    ) -> Result<StepOutcome> {
        let instruments = match self.state.heap.get_mut(meter_ref)? {
            HeapObject::Meter {
                instruments,
                disposed,
                ..
            } => {
                if *disposed {
                    return Ok(StepOutcome::Continue);
                }
                *disposed = true;
                instruments.clone()
            }
            _ => return Ok(StepOutcome::Continue),
        };
        self.state.active_meters.retain(|&r| r != meter_ref);

        let mut completion_items = Vec::new();
        for inst_ref in instruments {
            let subs = if let Ok(HeapObject::MetricInstrument { subscriptions, .. }) =
                self.state.heap.get_mut(inst_ref)
            {
                core::mem::take(subscriptions)
            } else {
                Vec::new()
            };
            for (listener_ref, state_opt) in subs {
                let completed_cb = if let Ok(HeapObject::MeterListener {
                    measurements_completed,
                    enabled_instruments,
                    disposed,
                    ..
                }) = self.state.heap.get_mut(listener_ref)
                {
                    enabled_instruments.retain(|(ir, _)| *ir != inst_ref);
                    if *disposed {
                        None
                    } else {
                        *measurements_completed
                    }
                } else {
                    None
                };
                if let Some(cb) = completed_cb {
                    completion_items.push((cb, inst_ref, state_opt));
                }
            }
        }

        if completion_items.is_empty() {
            return Ok(StepOutcome::Continue);
        }
        let task = MetricsDispatchTask::Completed {
            items: completion_items,
            index: 0,
        };
        self.advance_metrics_dispatch(call_stack, task)
    }

    /// Disposes a `System.Diagnostics.Metrics.MeterListener`, detaching all enabled
    /// instruments and firing `MeasurementsCompleted` callbacks.
    pub(super) fn dispose_meter_listener_locked(
        &mut self,
        call_stack: &mut Vec<CallFrame>,
        listener_ref: GcRef,
    ) -> Result<StepOutcome> {
        let (completed_cb, enabled) = match self.state.heap.get_mut(listener_ref)? {
            HeapObject::MeterListener {
                disposed,
                measurements_completed,
                enabled_instruments,
                ..
            } => {
                if *disposed {
                    return Ok(StepOutcome::Continue);
                }
                *disposed = true;
                (
                    *measurements_completed,
                    core::mem::take(enabled_instruments),
                )
            }
            _ => return Ok(StepOutcome::Continue),
        };
        self.state
            .active_meter_listeners
            .retain(|&r| r != listener_ref);

        let mut completion_items = Vec::new();
        for (inst_ref, state_opt) in enabled {
            if let Ok(HeapObject::MetricInstrument { subscriptions, .. }) =
                self.state.heap.get_mut(inst_ref)
            {
                subscriptions.retain(|(lr, _)| *lr != listener_ref);
            }
            if let Some(cb) = completed_cb {
                completion_items.push((cb, inst_ref, state_opt));
            }
        }

        if completion_items.is_empty() {
            return Ok(StepOutcome::Continue);
        }
        let task = MetricsDispatchTask::Completed {
            items: completion_items,
            index: 0,
        };
        self.advance_metrics_dispatch(call_stack, task)
    }

    /// Dispatches `Counter<T>.Add`, `UpDownCounter<T>.Add`, and `Histogram<T>.Record`.
    #[allow(clippy::too_many_lines)]
    pub(super) fn execute_metric_instrument_record(
        &mut self,
        call_stack: &mut Vec<CallFrame>,
        sig: &MethodSig,
    ) -> Result<bool> {
        if sig.params.is_empty() {
            return Ok(false);
        }
        let (recv, args) = pop_core_receiver_and_args(call_stack, sig.params.len())?;
        let Some(inst_ref) = self.expect_non_null_or_throw(
            call_stack,
            Value::from_core_value(recv),
            "Instrument.RecordMeasurement",
        )?
        else {
            return Ok(true);
        };

        let (value_kind, meter_ref, subs) = match self.state.heap.get(inst_ref)? {
            HeapObject::MetricInstrument {
                value_kind,
                meter,
                subscriptions,
                ..
            } => (*value_kind, *meter, subscriptions.clone()),
            other => {
                return Err(ForgeError::runtime(
                    506,
                    format!(
                        "expected MetricInstrument, found {}",
                        other.runtime_type_id()
                    ),
                ));
            }
        };

        let meter_disposed = matches!(
            self.state.heap.get(meter_ref)?,
            HeapObject::Meter { disposed: true, .. }
        );
        if meter_disposed || subs.is_empty() {
            return Ok(true);
        }

        let mut callbacks = Vec::new();
        for (listener_ref, state_opt) in subs {
            if let Ok(HeapObject::MeterListener {
                started: true,
                disposed: false,
                callbacks: cb_list,
                ..
            }) = self.state.heap.get(listener_ref)
                && let Some((_, cb_ref)) = cb_list.iter().find(|(k, _)| *k == value_kind)
            {
                callbacks.push((*cb_ref, state_opt));
            }
        }
        if callbacks.is_empty() {
            return Ok(true);
        }

        let measurement = Value::from_core_value(args[0]);
        let kvp_type_id = self
            .state
            .types
            .instantiate_generic_type_by_id_in_assemblies(
                TypeId::KEY_VALUE_PAIR,
                vec![ElementType::String, ElementType::Object],
                self.metadatas,
            )?;
        let ro_span_kvp_type_id = self
            .state
            .types
            .instantiate_generic_type_by_id_in_assemblies(
                TypeId::READONLY_SPAN_OF_T,
                vec![ElementType::GenericInst {
                    is_value_type: true,
                    generic_type: self
                        .state
                        .types
                        .get(TypeId::KEY_VALUE_PAIR)?
                        .token
                        .unwrap_or(forge_metadata::MetadataToken::NULL),
                    type_args: vec![ElementType::String, ElementType::Object],
                }],
                self.metadatas,
            )?;

        let mut roots = vec![inst_ref];
        for arg in &args {
            if let Some(r) = arg.as_gc_ref() {
                roots.push(r);
            }
        }
        for &(cb, st) in &callbacks {
            roots.push(cb);
            if let Some(s) = st {
                roots.push(s);
            }
        }
        self.maybe_collect_garbage(call_stack, &roots)?;

        let elem_kind = ArrayElementKind::Object(kvp_type_id);
        let tag_args = &args[1..];
        let tags_span_ref = match tag_args.len() {
            0 => self.state.heap.alloc_span(
                ro_span_kvp_type_id,
                true,
                elem_kind,
                SpanBacking::Empty,
                0,
                0,
            )?,
            1 => match tag_args[0] {
                CoreValue::Null => self.state.heap.alloc_span(
                    ro_span_kvp_type_id,
                    true,
                    elem_kind,
                    SpanBacking::Empty,
                    0,
                    0,
                )?,
                CoreValue::ObjectRef(r) => match self.state.heap.get(r)? {
                    HeapObject::Span {
                        backing,
                        offset,
                        length,
                        ..
                    } => {
                        let (backing, offset, length) = (*backing, *offset, *length);
                        self.state.heap.alloc_span(
                            ro_span_kvp_type_id,
                            true,
                            elem_kind,
                            backing,
                            offset,
                            length,
                        )?
                    }
                    HeapObject::Array { elements, .. } => {
                        let len = elements.len();
                        self.state.heap.alloc_span(
                            ro_span_kvp_type_id,
                            true,
                            elem_kind,
                            SpanBacking::Array(r),
                            0,
                            len,
                        )?
                    }
                    _ => {
                        let arr_ref = self
                            .state
                            .heap
                            .alloc_array_with_elements(elem_kind, vec![ManagedValue::Object(r)])?;
                        self.state.heap.alloc_span(
                            ro_span_kvp_type_id,
                            true,
                            elem_kind,
                            SpanBacking::Array(arr_ref),
                            0,
                            1,
                        )?
                    }
                },
                other => {
                    return Err(ForgeError::runtime(
                        509,
                        format!("unsupported metric tag argument {other}"),
                    ));
                }
            },
            _ => {
                let mut elems = Vec::with_capacity(tag_args.len());
                for &ta in tag_args {
                    match ta {
                        CoreValue::Null => elems.push(ManagedValue::Null),
                        CoreValue::ObjectRef(r) => elems.push(ManagedValue::Object(r)),
                        other => {
                            return Err(ForgeError::runtime(
                                509,
                                format!("unsupported metric tag argument {other}"),
                            ));
                        }
                    }
                }
                let len = elems.len();
                let arr_ref = self
                    .state
                    .heap
                    .alloc_array_with_elements(elem_kind, elems)?;
                self.state.heap.alloc_span(
                    ro_span_kvp_type_id,
                    true,
                    elem_kind,
                    SpanBacking::Array(arr_ref),
                    0,
                    len,
                )?
            }
        };

        let task = MetricsDispatchTask::Record {
            instrument_ref: inst_ref,
            measurement,
            tags_span_ref,
            callbacks,
            index: 0,
        };
        let _ = self.advance_metrics_dispatch(call_stack, task)?;
        Ok(true)
    }

    fn push_metrics_delegate_frame(
        &mut self,
        call_stack: &mut Vec<CallFrame>,
        delegate_ref: GcRef,
        args: Vec<Value>,
        task: MetricsDispatchTask,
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
                    format!("unresolved MeterListener delegate target {method_handle}"),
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
                    "maximum call depth ({}) exceeded invoking MeterListener delegate",
                    self.config.max_call_depth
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
            .with_completion(FrameCompletion::MetricsDispatch(Box::new(task)));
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

    /// Advances an active [`MetricsDispatchTask`] until it pushes the next managed delegate
    /// callback frame or finishes.
    pub(super) fn advance_metrics_dispatch(
        &mut self,
        call_stack: &mut Vec<CallFrame>,
        mut task: MetricsDispatchTask,
    ) -> Result<StepOutcome> {
        loop {
            match &mut task {
                MetricsDispatchTask::Publish {
                    pairs,
                    index,
                    return_instrument,
                } => {
                    if *index >= pairs.len() {
                        if let Some(inst_ref) = *return_instrument {
                            let val = Value::ObjectRef(inst_ref);
                            if let Some(caller) = call_stack.last_mut() {
                                caller.push(val)?;
                                return Ok(StepOutcome::Continue);
                            }
                            return Ok(StepOutcome::Returned(Some(val)));
                        }
                        return Ok(StepOutcome::Continue);
                    }
                    let (inst_ref, listener_ref) = pairs[*index];
                    *index += 1;
                    let pub_del = match self.state.heap.get(listener_ref)? {
                        HeapObject::MeterListener {
                            disposed: false,
                            instrument_published,
                            ..
                        } => *instrument_published,
                        _ => None,
                    };
                    if let Some(del_ref) = pub_del {
                        self.push_metrics_delegate_frame(
                            call_stack,
                            del_ref,
                            vec![Value::ObjectRef(inst_ref), Value::ObjectRef(listener_ref)],
                            task,
                        )?;
                        return Ok(StepOutcome::Continue);
                    }
                }
                MetricsDispatchTask::Record {
                    instrument_ref,
                    measurement,
                    tags_span_ref,
                    callbacks,
                    index,
                } => {
                    if *index >= callbacks.len() {
                        return Ok(StepOutcome::Continue);
                    }
                    let (cb_ref, state_opt) = callbacks[*index];
                    let inst = *instrument_ref;
                    let meas = *measurement;
                    let tags = *tags_span_ref;
                    *index += 1;
                    let state_val = state_opt.map_or(Value::Null, Value::ObjectRef);
                    self.push_metrics_delegate_frame(
                        call_stack,
                        cb_ref,
                        vec![
                            Value::ObjectRef(inst),
                            meas,
                            Value::ObjectRef(tags),
                            state_val,
                        ],
                        task,
                    )?;
                    return Ok(StepOutcome::Continue);
                }
                MetricsDispatchTask::Completed { items, index } => {
                    if *index >= items.len() {
                        return Ok(StepOutcome::Continue);
                    }
                    let (cb_ref, inst_ref, state_opt) = items[*index];
                    *index += 1;
                    let state_val = state_opt.map_or(Value::Null, Value::ObjectRef);
                    self.push_metrics_delegate_frame(
                        call_stack,
                        cb_ref,
                        vec![Value::ObjectRef(inst_ref), state_val],
                        task,
                    )?;
                    return Ok(StepOutcome::Continue);
                }
            }
        }
    }
}

// ============================================================================
// 2. System.TimeProvider (TimeProvider.System + Managed Subclass Dispatch)
// ============================================================================

impl StepExec<'_, '_> {
    fn find_time_provider_override(
        &self,
        runtime_type: TypeId,
        method_name: &str,
    ) -> Option<forge_metadata::MetadataToken> {
        if runtime_type == TypeId::TIME_PROVIDER {
            return None;
        }
        let probe = MethodSig {
            calling_convention: 0x20,
            has_this: true,
            explicit_this: false,
            generic_param_count: 0,
            params: Vec::new(),
            return_type: ElementType::Void,
        };
        self.state
            .types
            .find_method_on_type(runtime_type, method_name, &probe)
    }

    fn push_time_provider_override(
        &mut self,
        call_stack: &mut Vec<CallFrame>,
        override_tok: forge_metadata::MetadataToken,
        receiver: GcRef,
        completion: FrameCompletion,
    ) -> Result<()> {
        if call_stack.len() >= self.config.max_call_depth {
            return Err(ForgeError::runtime(
                514,
                format!(
                    "maximum call depth ({}) exceeded invoking TimeProvider override",
                    self.config.max_call_depth
                ),
            ));
        }
        let runtime_type = self.state.heap.object_type_id(receiver)?;
        let rt_type_args = self
            .state
            .types
            .get(runtime_type)?
            .generic_type_args
            .clone();
        let frame = self
            .prepare_frame_with_generics(
                override_tok,
                vec![Value::ObjectRef(receiver)],
                rt_type_args,
                Vec::new(),
            )?
            .with_completion(completion);
        call_stack.push(frame);
        Ok(())
    }

    /// Dispatches static properties on `System.TimeProvider` (`TimeProvider.System`).
    pub(super) fn try_dispatch_time_provider_static(
        &mut self,
        call_stack: &mut [CallFrame],
        method_name: &str,
        sig: &MethodSig,
    ) -> Result<bool> {
        if method_name == "get_System" && sig.params.is_empty() {
            let sys_ref = if let Some(existing) = self.state.system_time_provider {
                existing
            } else {
                self.maybe_collect_garbage(call_stack, &[])?;
                let created = self
                    .state
                    .heap
                    .alloc_instance(TypeId::TIME_PROVIDER, Vec::new())?;
                self.state.system_time_provider = Some(created);
                created
            };
            current_frame_mut(call_stack)?.push(Value::ObjectRef(sys_ref))?;
            return Ok(true);
        }
        Ok(false)
    }

    /// Dispatches instance methods on `System.TimeProvider` with managed subclass virtual
    /// dispatch (`GetUtcNow`, `GetLocalNow`, `GetTimestamp`, `get_TimestampFrequency`,
    /// `GetElapsedTime`).
    #[allow(clippy::too_many_lines)]
    pub(super) fn try_dispatch_time_provider_instance(
        &mut self,
        call_stack: &mut Vec<CallFrame>,
        method_name: &str,
        sig: &MethodSig,
        is_virtual: bool,
    ) -> Result<bool> {
        match (method_name, sig.params.len()) {
            (".ctor", 0) => {
                let _this = current_frame_mut(call_stack)?.pop()?;
                Ok(true)
            }
            ("get_TimestampFrequency", 0) => {
                let recv = current_frame_mut(call_stack)?.pop()?;
                let Some(this_ref) = self.expect_non_null_or_throw(
                    call_stack,
                    recv,
                    "TimeProvider.get_TimestampFrequency",
                )?
                else {
                    return Ok(true);
                };
                if is_virtual {
                    let runtime_type = self.state.heap.object_type_id(this_ref)?;
                    if let Some(tok) =
                        self.find_time_provider_override(runtime_type, "get_TimestampFrequency")
                    {
                        self.push_time_provider_override(
                            call_stack,
                            tok,
                            this_ref,
                            FrameCompletion::Normal,
                        )?;
                        return Ok(true);
                    }
                }
                current_frame_mut(call_stack)?.push(Value::I64(default_timestamp_frequency()))?;
                Ok(true)
            }
            ("GetUtcNow", 0) => {
                let recv = current_frame_mut(call_stack)?.pop()?;
                let Some(this_ref) =
                    self.expect_non_null_or_throw(call_stack, recv, "TimeProvider.GetUtcNow")?
                else {
                    return Ok(true);
                };
                if is_virtual {
                    let runtime_type = self.state.heap.object_type_id(this_ref)?;
                    if let Some(tok) = self.find_time_provider_override(runtime_type, "GetUtcNow") {
                        self.push_time_provider_override(
                            call_stack,
                            tok,
                            this_ref,
                            FrameCompletion::Normal,
                        )?;
                        return Ok(true);
                    }
                }
                let outcome = self.run_corelib(call_stack, |ctx| {
                    alloc_current_utc_datetime_offset(ctx, &[this_ref])
                })?;
                self.apply_corelib_outcome(call_stack, outcome)
            }
            ("GetLocalNow", 0) => {
                let recv = current_frame_mut(call_stack)?.pop()?;
                let Some(this_ref) =
                    self.expect_non_null_or_throw(call_stack, recv, "TimeProvider.GetLocalNow")?
                else {
                    return Ok(true);
                };
                let runtime_type = self.state.heap.object_type_id(this_ref)?;
                if let Some(tok) = self.find_time_provider_override(runtime_type, "GetUtcNow") {
                    self.push_time_provider_override(
                        call_stack,
                        tok,
                        this_ref,
                        FrameCompletion::TimeProvider(TimeProviderTask::LocalNowAfterUtc),
                    )?;
                    return Ok(true);
                }
                let outcome = self.run_corelib(call_stack, |ctx| {
                    alloc_current_utc_datetime_offset(ctx, &[this_ref])
                })?;
                self.apply_corelib_outcome(call_stack, outcome)
            }
            ("GetTimestamp", 0) => {
                let recv = current_frame_mut(call_stack)?.pop()?;
                let Some(this_ref) =
                    self.expect_non_null_or_throw(call_stack, recv, "TimeProvider.GetTimestamp")?
                else {
                    return Ok(true);
                };
                if is_virtual {
                    let runtime_type = self.state.heap.object_type_id(this_ref)?;
                    if let Some(tok) =
                        self.find_time_provider_override(runtime_type, "GetTimestamp")
                    {
                        self.push_time_provider_override(
                            call_stack,
                            tok,
                            this_ref,
                            FrameCompletion::Normal,
                        )?;
                        return Ok(true);
                    }
                }
                current_frame_mut(call_stack)?.push(Value::I64(default_get_timestamp()))?;
                Ok(true)
            }
            ("GetElapsedTime", 1) => {
                let (recv, args) = pop_core_receiver_and_args(call_stack, 1)?;
                let Some(this_ref) = self.expect_non_null_or_throw(
                    call_stack,
                    Value::from_core_value(recv),
                    "TimeProvider.GetElapsedTime",
                )?
                else {
                    return Ok(true);
                };
                let starting_timestamp = args[0].expect_i64("TimeProvider.GetElapsedTime(long)")?;
                let runtime_type = self.state.heap.object_type_id(this_ref)?;
                if let Some(tok) = self.find_time_provider_override(runtime_type, "GetTimestamp") {
                    self.push_time_provider_override(
                        call_stack,
                        tok,
                        this_ref,
                        FrameCompletion::TimeProvider(TimeProviderTask::ElapsedAfterTimestamp {
                            receiver: this_ref,
                            starting_timestamp,
                        }),
                    )?;
                    return Ok(true);
                }
                let ending_timestamp = default_get_timestamp();
                self.finish_time_provider_elapsed(
                    call_stack,
                    this_ref,
                    starting_timestamp,
                    ending_timestamp,
                )?;
                Ok(true)
            }
            ("GetElapsedTime", 2) => {
                let (recv, args) = pop_core_receiver_and_args(call_stack, 2)?;
                let Some(this_ref) = self.expect_non_null_or_throw(
                    call_stack,
                    Value::from_core_value(recv),
                    "TimeProvider.GetElapsedTime",
                )?
                else {
                    return Ok(true);
                };
                let starting_timestamp = args[0].expect_i64("TimeProvider.GetElapsedTime start")?;
                let ending_timestamp = args[1].expect_i64("TimeProvider.GetElapsedTime end")?;
                self.finish_time_provider_elapsed(
                    call_stack,
                    this_ref,
                    starting_timestamp,
                    ending_timestamp,
                )?;
                Ok(true)
            }
            _ => Ok(false),
        }
    }

    fn finish_time_provider_elapsed(
        &mut self,
        call_stack: &mut Vec<CallFrame>,
        receiver: GcRef,
        starting_timestamp: i64,
        ending_timestamp: i64,
    ) -> Result<()> {
        let runtime_type = self.state.heap.object_type_id(receiver)?;
        if let Some(tok) = self.find_time_provider_override(runtime_type, "get_TimestampFrequency")
        {
            self.push_time_provider_override(
                call_stack,
                tok,
                receiver,
                FrameCompletion::TimeProvider(TimeProviderTask::ElapsedAfterFrequency {
                    starting_timestamp,
                    ending_timestamp,
                }),
            )?;
            return Ok(());
        }
        let outcome = self.run_corelib(call_stack, |ctx| {
            alloc_elapsed_timespan(
                ctx,
                starting_timestamp,
                ending_timestamp,
                default_timestamp_frequency(),
                &[receiver],
            )
        })?;
        let _ = self.apply_corelib_outcome(call_stack, outcome)?;
        Ok(())
    }

    /// Resumes a [`TimeProviderTask`] continuation once its virtual override frame returns.
    pub(super) fn advance_time_provider_task(
        &mut self,
        call_stack: &mut Vec<CallFrame>,
        task: TimeProviderTask,
        return_value: Option<Value>,
    ) -> Result<StepOutcome> {
        match task {
            TimeProviderTask::ElapsedAfterTimestamp {
                receiver,
                starting_timestamp,
            } => {
                let ending_timestamp = match return_value {
                    Some(Value::I64(v)) => v,
                    Some(Value::I32(v)) => i64::from(v),
                    other => {
                        return Err(ForgeError::runtime(
                            509,
                            format!(
                                "TimeProvider.GetTimestamp override expected int64, found {other:?}"
                            ),
                        ));
                    }
                };
                self.finish_time_provider_elapsed(
                    call_stack,
                    receiver,
                    starting_timestamp,
                    ending_timestamp,
                )?;
                Ok(StepOutcome::Continue)
            }
            TimeProviderTask::ElapsedAfterFrequency {
                starting_timestamp,
                ending_timestamp,
            } => {
                let frequency = match return_value {
                    Some(Value::I64(v)) => v,
                    Some(Value::I32(v)) => i64::from(v),
                    other => {
                        return Err(ForgeError::runtime(
                            509,
                            format!(
                                "TimeProvider.TimestampFrequency override expected int64, found {other:?}"
                            ),
                        ));
                    }
                };
                let outcome = self.run_corelib(call_stack, |ctx| {
                    alloc_elapsed_timespan(
                        ctx,
                        starting_timestamp,
                        ending_timestamp,
                        frequency,
                        &[],
                    )
                })?;
                let _ = self.apply_corelib_outcome(call_stack, outcome)?;
                Ok(StepOutcome::Continue)
            }
            TimeProviderTask::LocalNowAfterUtc => {
                let dto_val = if let Some(Value::ObjectRef(r)) = return_value {
                    Value::ObjectRef(r)
                } else {
                    self.maybe_collect_garbage(call_stack, &[])?;
                    let zero = self.state.heap.alloc_datetime_offset(0, 0)?;
                    Value::ObjectRef(zero)
                };
                if let Some(caller) = call_stack.last_mut() {
                    caller.push(dto_val)?;
                    Ok(StepOutcome::Continue)
                } else {
                    Ok(StepOutcome::Returned(Some(dto_val)))
                }
            }
        }
    }
}

// ============================================================================
// 3. System.Net.Http.Json (HttpClientJsonExtensions / HttpContentJsonExtensions / JsonContent)
// ============================================================================

impl StepExec<'_, '_> {
    /// Dispatches `HttpClientJsonExtensions.GetFromJsonAsync<TValue>(...)`.
    pub(super) fn execute_http_client_get_from_json_async(
        &mut self,
        call_stack: &mut Vec<CallFrame>,
        asm_idx: usize,
        sig: &MethodSig,
        method_args: &[ElementType],
    ) -> Result<bool> {
        let target_ty = method_args.first().cloned().unwrap_or(ElementType::Object);
        let task_t_id = self
            .state
            .types
            .instantiate_generic_type_by_id_in_assemblies(
                TypeId::TASK_OF_T,
                vec![target_ty.clone()],
                self.metadatas,
            )?;
        let core_args = pop_core_args(call_stack, sig.params.len())?;
        let extra_roots: Vec<GcRef> = core_args.iter().filter_map(|a| a.as_gc_ref()).collect();
        self.maybe_collect_garbage(call_stack, &extra_roots)?;
        let outcome = dispatch_http_client_get_from_json_async(
            &mut self.state.heap,
            &mut self.state.types,
            &self.state.reflection,
            self.metadatas[asm_idx],
            &target_ty,
            task_t_id,
            &core_args,
        )?;
        self.apply_corelib_outcome(call_stack, outcome)
    }

    /// Dispatches `HttpClientJsonExtensions.PostAsJsonAsync<TValue>(...)`.
    pub(super) fn execute_http_client_post_as_json_async(
        &mut self,
        call_stack: &mut Vec<CallFrame>,
        asm_idx: usize,
        sig: &MethodSig,
        method_args: &[ElementType],
    ) -> Result<bool> {
        let value_ty = method_args.first().cloned().unwrap_or(ElementType::Object);
        let task_resp_id = self
            .state
            .types
            .instantiate_generic_type_by_id_in_assemblies(
                TypeId::TASK_OF_T,
                vec![ElementType::Object],
                self.metadatas,
            )?;
        let core_args = pop_core_args(call_stack, sig.params.len())?;
        let metadata = self.metadatas[asm_idx];
        let outcome = self.run_corelib_with_reflection(call_stack, |ctx, reflection| {
            dispatch_http_client_post_as_json_async(
                ctx,
                reflection,
                metadata,
                &value_ty,
                task_resp_id,
                &core_args,
            )
        })?;
        self.apply_corelib_outcome(call_stack, outcome)
    }

    /// Dispatches `HttpContentJsonExtensions.ReadFromJsonAsync<TValue>(...)`.
    pub(super) fn execute_http_content_read_from_json_async(
        &mut self,
        call_stack: &mut Vec<CallFrame>,
        asm_idx: usize,
        sig: &MethodSig,
        method_args: &[ElementType],
    ) -> Result<bool> {
        let target_ty = method_args.first().cloned().unwrap_or(ElementType::Object);
        let task_t_id = self
            .state
            .types
            .instantiate_generic_type_by_id_in_assemblies(
                TypeId::TASK_OF_T,
                vec![target_ty.clone()],
                self.metadatas,
            )?;
        let core_args = pop_core_args(call_stack, sig.params.len())?;
        let extra_roots: Vec<GcRef> = core_args.iter().filter_map(|a| a.as_gc_ref()).collect();
        self.maybe_collect_garbage(call_stack, &extra_roots)?;
        let outcome = dispatch_http_content_read_from_json_async(
            &mut self.state.heap,
            &mut self.state.types,
            &self.state.reflection,
            self.metadatas[asm_idx],
            &target_ty,
            task_t_id,
            &core_args,
        )?;
        self.apply_corelib_outcome(call_stack, outcome)
    }

    /// Dispatches `JsonContent.Create<T>(T inputValue, MediaTypeHeaderValue?, JsonSerializerOptions?)`.
    pub(super) fn execute_json_content_create(
        &mut self,
        call_stack: &mut Vec<CallFrame>,
        asm_idx: usize,
        sig: &MethodSig,
        method_args: &[ElementType],
    ) -> Result<bool> {
        let value_ty = method_args.first().cloned().unwrap_or(ElementType::Object);
        let core_args = pop_core_args(call_stack, sig.params.len())?;
        let metadata = self.metadatas[asm_idx];
        let outcome = self.run_corelib_with_reflection(call_stack, |ctx, reflection| {
            dispatch_json_content_create(ctx, reflection, metadata, &value_ty, &core_args)
        })?;
        self.apply_corelib_outcome(call_stack, outcome)
    }
}
