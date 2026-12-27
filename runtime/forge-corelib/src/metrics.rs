//! Clean-room pure-safe `System.Diagnostics.Metrics` runtime intrinsics (`Meter`,
//! `Instrument`, `Counter<T>`, `UpDownCounter<T>`, `Histogram<T>`, `MeterListener`).
//!
//! All managed metric state lives on the GC heap (`HeapObject::Meter`,
//! `HeapObject::MetricInstrument`, `HeapObject::MeterListener`) with precise reference
//! tracing across meters, instruments, listeners, callbacks, and optional state objects.

use forge_eh::BuiltInExceptionKind;
use forge_foundation::{ForgeError, Result};
use forge_gc::{GcRef, HeapObject, MetricValueKind, TypeId};
use forge_metadata::{ElementType, MethodSig};

use crate::{CoreLibContext, CoreLibOutcome, CoreValue, collect_roots, require_arg};

/// Maps a managed generic argument [`ElementType`] to a supported [`MetricValueKind`].
pub fn element_type_to_metric_value_kind(
    ty: &ElementType,
    types: &mut forge_cts::TypeTable,
    metadatas: &[&forge_metadata::Metadata<'_>],
) -> Option<MetricValueKind> {
    match ty {
        ElementType::U1 => Some(MetricValueKind::Byte),
        ElementType::I2 => Some(MetricValueKind::Int16),
        ElementType::I4 => Some(MetricValueKind::Int32),
        ElementType::I8 => Some(MetricValueKind::Int64),
        ElementType::R4 => Some(MetricValueKind::Single),
        ElementType::R8 => Some(MetricValueKind::Double),
        ElementType::ValueType(_) => {
            if let Ok(tid) = types.resolve_element_type_to_type_id_in_assemblies(ty, metadatas)
                && tid == TypeId::DECIMAL
            {
                return Some(MetricValueKind::Decimal);
            }
            None
        }
        _ => None,
    }
}

/// Extracts an optional managed `string` argument (`Null` -> `None`).
pub(crate) fn read_optional_string(
    ctx: &CoreLibContext<'_>,
    val: CoreValue,
    context: &str,
) -> Result<Option<String>> {
    match val {
        CoreValue::Null => Ok(None),
        CoreValue::ObjectRef(r) => Ok(Some(ctx.heap.get_string(r)?.to_owned())),
        other => Err(ForgeError::runtime(
            509,
            format!("{context} expected string or null, found {other}"),
        )),
    }
}

/// Dispatches `newobj` for `System.Diagnostics.Metrics.Meter`.
pub(crate) fn dispatch_meter_newobj(
    ctx: &mut CoreLibContext<'_>,
    sig: &MethodSig,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    let roots = collect_roots(None, args);
    match sig.params.len() {
        1 => {
            let name_arg = require_arg(args, 0)?;
            let name = match name_arg {
                CoreValue::Null => {
                    return Ok(CoreLibOutcome::throw_with_message(
                        BuiltInExceptionKind::ArgumentNullException,
                        "Value cannot be null. (Parameter 'name')",
                    ));
                }
                CoreValue::ObjectRef(r) => ctx.heap.get_string(r)?.to_owned(),
                other => {
                    return Err(ForgeError::runtime(
                        509,
                        format!("Meter..ctor expected string name, found {other}"),
                    ));
                }
            };
            ctx.maybe_gc(&roots)?;
            let meter_ref = ctx.heap.alloc_meter(name, None)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                meter_ref,
            ))))
        }
        2 | 3 => {
            let name_arg = require_arg(args, 0)?;
            let name = match name_arg {
                CoreValue::Null => {
                    return Ok(CoreLibOutcome::throw_with_message(
                        BuiltInExceptionKind::ArgumentNullException,
                        "Value cannot be null. (Parameter 'name')",
                    ));
                }
                CoreValue::ObjectRef(r) => ctx.heap.get_string(r)?.to_owned(),
                other => {
                    return Err(ForgeError::runtime(
                        509,
                        format!("Meter..ctor expected string name, found {other}"),
                    ));
                }
            };
            let version = read_optional_string(ctx, require_arg(args, 1)?, "Meter..ctor(version)")?;
            ctx.maybe_gc(&roots)?;
            let meter_ref = ctx.heap.alloc_meter(name, version)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                meter_ref,
            ))))
        }
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}

/// Dispatches property getters on `System.Diagnostics.Metrics.Meter` (`Name`, `Version`).
pub(crate) fn dispatch_meter_instance(
    ctx: &mut CoreLibContext<'_>,
    method_name: &str,
    sig: &MethodSig,
    receiver: CoreValue,
) -> Result<CoreLibOutcome> {
    let CoreValue::ObjectRef(meter_ref) = receiver else {
        if receiver == CoreValue::Null {
            return Ok(CoreLibOutcome::throw(
                BuiltInExceptionKind::NullReferenceException,
            ));
        }
        return Err(ForgeError::runtime(
            509,
            format!("Meter::{method_name} requires object receiver, found {receiver}"),
        ));
    };
    match (method_name, sig.params.len()) {
        ("get_Name", 0) => {
            let name = match ctx.heap.get(meter_ref)? {
                HeapObject::Meter { name, .. } => name.clone(),
                other => {
                    return Err(ForgeError::runtime(
                        506,
                        format!("expected Meter, found {}", other.runtime_type_id()),
                    ));
                }
            };
            ctx.maybe_gc(&[meter_ref])?;
            let s = ctx.heap.alloc_string(name)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(s))))
        }
        ("get_Version", 0) => {
            let version = match ctx.heap.get(meter_ref)? {
                HeapObject::Meter { version, .. } => version.clone(),
                other => {
                    return Err(ForgeError::runtime(
                        506,
                        format!("expected Meter, found {}", other.runtime_type_id()),
                    ));
                }
            };
            if let Some(v) = version {
                ctx.maybe_gc(&[meter_ref])?;
                let s = ctx.heap.alloc_string(v)?;
                Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(s))))
            } else {
                Ok(CoreLibOutcome::Returned(Some(CoreValue::Null)))
            }
        }
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}

/// Dispatches property getters on `System.Diagnostics.Metrics.Instrument` and its subclasses
/// (`Name`, `Unit`, `Description`, `Meter`, `Enabled`, `IsObservable`).
///
/// # Errors
///
/// Returns a [`ForgeError`] if receiver types mismatch or heap allocation fails.
#[allow(clippy::too_many_lines)]
pub fn dispatch_instrument_instance(
    ctx: &mut CoreLibContext<'_>,
    method_name: &str,
    sig: &MethodSig,
    receiver: CoreValue,
) -> Result<CoreLibOutcome> {
    if !sig.params.is_empty() {
        return Ok(CoreLibOutcome::NotHandled);
    }
    let CoreValue::ObjectRef(inst_ref) = receiver else {
        if receiver == CoreValue::Null {
            return Ok(CoreLibOutcome::throw(
                BuiltInExceptionKind::NullReferenceException,
            ));
        }
        return Err(ForgeError::runtime(
            509,
            format!("Instrument::{method_name} requires object receiver, found {receiver}"),
        ));
    };

    match method_name {
        "get_Name" => {
            let name = match ctx.heap.get(inst_ref)? {
                HeapObject::MetricInstrument { name, .. } => name.clone(),
                other => {
                    return Err(ForgeError::runtime(
                        506,
                        format!("expected Instrument, found {}", other.runtime_type_id()),
                    ));
                }
            };
            ctx.maybe_gc(&[inst_ref])?;
            let s = ctx.heap.alloc_string(name)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(s))))
        }
        "get_Unit" => {
            let unit = match ctx.heap.get(inst_ref)? {
                HeapObject::MetricInstrument { unit, .. } => unit.clone(),
                other => {
                    return Err(ForgeError::runtime(
                        506,
                        format!("expected Instrument, found {}", other.runtime_type_id()),
                    ));
                }
            };
            if let Some(u) = unit {
                ctx.maybe_gc(&[inst_ref])?;
                let s = ctx.heap.alloc_string(u)?;
                Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(s))))
            } else {
                Ok(CoreLibOutcome::Returned(Some(CoreValue::Null)))
            }
        }
        "get_Description" => {
            let desc = match ctx.heap.get(inst_ref)? {
                HeapObject::MetricInstrument { description, .. } => description.clone(),
                other => {
                    return Err(ForgeError::runtime(
                        506,
                        format!("expected Instrument, found {}", other.runtime_type_id()),
                    ));
                }
            };
            if let Some(d) = desc {
                ctx.maybe_gc(&[inst_ref])?;
                let s = ctx.heap.alloc_string(d)?;
                Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(s))))
            } else {
                Ok(CoreLibOutcome::Returned(Some(CoreValue::Null)))
            }
        }
        "get_Meter" => {
            let meter_ref = match ctx.heap.get(inst_ref)? {
                HeapObject::MetricInstrument { meter, .. } => *meter,
                other => {
                    return Err(ForgeError::runtime(
                        506,
                        format!("expected Instrument, found {}", other.runtime_type_id()),
                    ));
                }
            };
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                meter_ref,
            ))))
        }
        "get_Enabled" => {
            let (meter_ref, subs) = match ctx.heap.get(inst_ref)? {
                HeapObject::MetricInstrument {
                    meter,
                    subscriptions,
                    ..
                } => (*meter, subscriptions.clone()),
                other => {
                    return Err(ForgeError::runtime(
                        506,
                        format!("expected Instrument, found {}", other.runtime_type_id()),
                    ));
                }
            };
            let meter_disposed = matches!(
                ctx.heap.get(meter_ref)?,
                HeapObject::Meter { disposed: true, .. }
            );
            let has_active_listener = !meter_disposed
                && subs.iter().any(|(lr, _)| {
                    matches!(
                        ctx.heap.get(*lr),
                        Ok(HeapObject::MeterListener {
                            started: true,
                            disposed: false,
                            ..
                        })
                    )
                });
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(i32::from(
                has_active_listener,
            )))))
        }
        "get_IsObservable" => Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(0)))),
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}

/// Dispatches `newobj` for `System.Diagnostics.Metrics.MeterListener`.
pub(crate) fn dispatch_meter_listener_newobj(
    ctx: &mut CoreLibContext<'_>,
    sig: &MethodSig,
) -> Result<CoreLibOutcome> {
    if !sig.params.is_empty() {
        return Ok(CoreLibOutcome::NotHandled);
    }
    ctx.maybe_gc(&[])?;
    let listener = ctx.heap.alloc_meter_listener()?;
    Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
        listener,
    ))))
}

/// Dispatches non-Start/non-Dispose methods and properties on
/// `System.Diagnostics.Metrics.MeterListener`.
#[allow(clippy::too_many_lines)]
pub(crate) fn dispatch_meter_listener_instance(
    ctx: &mut CoreLibContext<'_>,
    method_name: &str,
    sig: &MethodSig,
    receiver: CoreValue,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    let CoreValue::ObjectRef(listener_ref) = receiver else {
        if receiver == CoreValue::Null {
            return Ok(CoreLibOutcome::throw(
                BuiltInExceptionKind::NullReferenceException,
            ));
        }
        return Err(ForgeError::runtime(
            509,
            format!("MeterListener::{method_name} requires object receiver, found {receiver}"),
        ));
    };

    let read_opt_ref = |arg: CoreValue| -> Result<Option<GcRef>> {
        match arg {
            CoreValue::Null => Ok(None),
            CoreValue::ObjectRef(r) => Ok(Some(r)),
            other => Err(ForgeError::runtime(
                509,
                format!("MeterListener::{method_name} expected object or null, found {other}"),
            )),
        }
    };

    match (method_name, sig.params.len()) {
        ("get_InstrumentPublished", 0) => {
            let HeapObject::MeterListener {
                instrument_published,
                ..
            } = ctx.heap.get(listener_ref)?
            else {
                return Err(ForgeError::runtime(506, "expected MeterListener"));
            };
            Ok(CoreLibOutcome::Returned(Some(
                instrument_published.map_or(CoreValue::Null, CoreValue::ObjectRef),
            )))
        }
        ("set_InstrumentPublished", 1) => {
            let val = read_opt_ref(require_arg(args, 0)?)?;
            if let HeapObject::MeterListener {
                instrument_published,
                ..
            } = ctx.heap.get_mut(listener_ref)?
            {
                *instrument_published = val;
            }
            Ok(CoreLibOutcome::Returned(None))
        }
        ("get_MeasurementsCompleted", 0) => {
            let HeapObject::MeterListener {
                measurements_completed,
                ..
            } = ctx.heap.get(listener_ref)?
            else {
                return Err(ForgeError::runtime(506, "expected MeterListener"));
            };
            Ok(CoreLibOutcome::Returned(Some(
                measurements_completed.map_or(CoreValue::Null, CoreValue::ObjectRef),
            )))
        }
        ("set_MeasurementsCompleted", 1) => {
            let val = read_opt_ref(require_arg(args, 0)?)?;
            if let HeapObject::MeterListener {
                measurements_completed,
                ..
            } = ctx.heap.get_mut(listener_ref)?
            {
                *measurements_completed = val;
            }
            Ok(CoreLibOutcome::Returned(None))
        }
        ("EnableMeasurementEvents", 1 | 2) => {
            let inst_arg = require_arg(args, 0)?;
            let CoreValue::ObjectRef(inst_ref) = inst_arg else {
                return Ok(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::ArgumentNullException,
                    "Value cannot be null. (Parameter 'instrument')",
                ));
            };
            let state_ref = if args.len() >= 2 {
                read_opt_ref(require_arg(args, 1)?)?
            } else {
                None
            };
            let listener_disposed = matches!(
                ctx.heap.get(listener_ref)?,
                HeapObject::MeterListener { disposed: true, .. }
            );
            if listener_disposed {
                return Ok(CoreLibOutcome::Returned(None));
            }
            let meter_ref = match ctx.heap.get(inst_ref)? {
                HeapObject::MetricInstrument { meter, .. } => *meter,
                other => {
                    return Err(ForgeError::runtime(
                        506,
                        format!(
                            "MeterListener.EnableMeasurementEvents expected Instrument, found {}",
                            other.runtime_type_id()
                        ),
                    ));
                }
            };
            let meter_disposed = matches!(
                ctx.heap.get(meter_ref)?,
                HeapObject::Meter { disposed: true, .. }
            );
            if meter_disposed {
                return Ok(CoreLibOutcome::Returned(None));
            }

            if let HeapObject::MetricInstrument { subscriptions, .. } =
                ctx.heap.get_mut(inst_ref)?
            {
                if let Some(entry) = subscriptions.iter_mut().find(|(lr, _)| *lr == listener_ref) {
                    entry.1 = state_ref;
                } else {
                    subscriptions.push((listener_ref, state_ref));
                }
            }
            if let HeapObject::MeterListener {
                enabled_instruments,
                ..
            } = ctx.heap.get_mut(listener_ref)?
            {
                if let Some(entry) = enabled_instruments
                    .iter_mut()
                    .find(|(ir, _)| *ir == inst_ref)
                {
                    entry.1 = state_ref;
                } else {
                    enabled_instruments.push((inst_ref, state_ref));
                }
            }
            Ok(CoreLibOutcome::Returned(None))
        }
        ("DisableMeasurementEvents", 1) => {
            let inst_arg = require_arg(args, 0)?;
            let CoreValue::ObjectRef(inst_ref) = inst_arg else {
                return Ok(CoreLibOutcome::Returned(Some(CoreValue::Null)));
            };
            let mut prev_state = None;
            if let HeapObject::MetricInstrument { subscriptions, .. } =
                ctx.heap.get_mut(inst_ref)?
                && let Some(pos) = subscriptions.iter().position(|(lr, _)| *lr == listener_ref)
            {
                prev_state = subscriptions.remove(pos).1;
            }
            if let HeapObject::MeterListener {
                enabled_instruments,
                ..
            } = ctx.heap.get_mut(listener_ref)?
            {
                enabled_instruments.retain(|(ir, _)| *ir != inst_ref);
            }
            Ok(CoreLibOutcome::Returned(Some(
                prev_state.map_or(CoreValue::Null, CoreValue::ObjectRef),
            )))
        }
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}

/// Registers or clears `MeterListener.SetMeasurementEventCallback<T>(MeasurementCallback<T>?)`.
///
/// # Errors
///
/// Returns a [`ForgeError`] if receiver or argument types mismatch.
pub fn dispatch_meter_listener_set_callback(
    ctx: &mut CoreLibContext<'_>,
    value_kind: MetricValueKind,
    receiver: CoreValue,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    let CoreValue::ObjectRef(listener_ref) = receiver else {
        if receiver == CoreValue::Null {
            return Ok(CoreLibOutcome::throw(
                BuiltInExceptionKind::NullReferenceException,
            ));
        }
        return Err(ForgeError::runtime(
            509,
            format!(
                "MeterListener.SetMeasurementEventCallback requires receiver, found {receiver}"
            ),
        ));
    };
    let cb_opt = match require_arg(args, 0)? {
        CoreValue::Null => None,
        CoreValue::ObjectRef(r) => Some(r),
        other => {
            return Err(ForgeError::runtime(
                509,
                format!(
                    "MeterListener.SetMeasurementEventCallback expected delegate or null, found {other}"
                ),
            ));
        }
    };
    if let HeapObject::MeterListener { callbacks, .. } = ctx.heap.get_mut(listener_ref)? {
        callbacks.retain(|(k, _)| *k != value_kind);
        if let Some(cb_ref) = cb_opt {
            callbacks.push((value_kind, cb_ref));
        }
    } else {
        return Err(ForgeError::runtime(506, "expected MeterListener"));
    }
    Ok(CoreLibOutcome::Returned(None))
}
