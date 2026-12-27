//! `System.Console` `Write` / `WriteLine` intrinsics routed through [`crate::CoreLibHost`].

use forge_cts::{ObjectIntrinsic, VTableTarget};
use forge_foundation::{ForgeError, Result};
use forge_metadata::{ElementType, MethodSig};

use crate::float::{format_f32_invariant, format_f64_invariant};
use crate::object::default_object_to_string;
use crate::{CoreLibContext, CoreLibOutcome, CoreValue, require_arg};

fn write_text(ctx: &mut CoreLibContext<'_>, text: &str, newline: bool) -> Result<()> {
    if newline {
        ctx.host.write_stdout_line(text)
    } else {
        ctx.host.write_stdout(text)
    }
}

fn write_object(
    ctx: &mut CoreLibContext<'_>,
    arg: CoreValue,
    newline: bool,
) -> Result<CoreLibOutcome> {
    match arg {
        CoreValue::Null => {
            write_text(ctx, "", newline)?;
            Ok(CoreLibOutcome::Returned(None))
        }
        CoreValue::ObjectRef(obj_ref) => {
            let runtime_type = ctx.heap.object_type_id(obj_ref)?;
            match ctx
                .types
                .resolve_object_virtual(runtime_type, ObjectIntrinsic::ToString)?
            {
                VTableTarget::MethodDef(method_token) => {
                    Ok(CoreLibOutcome::InvokeToStringAndPrint {
                        receiver: obj_ref,
                        method_token,
                        newline,
                    })
                }
                VTableTarget::Intrinsic(_) => {
                    let str_ref = default_object_to_string(ctx, obj_ref)?;
                    let text = ctx.heap.get_string(str_ref)?.to_owned();
                    write_text(ctx, &text, newline)?;
                    Ok(CoreLibOutcome::Returned(None))
                }
            }
        }
        other => Err(ForgeError::runtime(
            509,
            format!("expected object reference or null for Console.Write(object), found {other}"),
        )),
    }
}

pub(crate) fn dispatch_static(
    ctx: &mut CoreLibContext<'_>,
    method_name: &str,
    sig: &MethodSig,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    if sig.return_type != ElementType::Void {
        return Ok(CoreLibOutcome::NotHandled);
    }
    let newline = match method_name {
        "WriteLine" => true,
        "Write" => false,
        _ => return Ok(CoreLibOutcome::NotHandled),
    };

    match sig.params.as_slice() {
        [] if newline => {
            ctx.host.write_stdout_line("")?;
            Ok(CoreLibOutcome::Returned(None))
        }
        [ElementType::String] => {
            let text = match require_arg(args, 0)? {
                CoreValue::Null => String::new(),
                CoreValue::ObjectRef(r) => ctx.heap.get_string(r)?.to_owned(),
                other => {
                    return Err(ForgeError::runtime(
                        509,
                        format!(
                            "expected System.String or null in Console.{method_name}, found {other}"
                        ),
                    ));
                }
            };
            write_text(ctx, &text, newline)?;
            Ok(CoreLibOutcome::Returned(None))
        }
        [ElementType::Object] => write_object(ctx, require_arg(args, 0)?, newline),
        [ElementType::I4] => {
            let val = require_arg(args, 0)?.expect_i32("System.Console::Write(int32)")?;
            write_text(ctx, &val.to_string(), newline)?;
            Ok(CoreLibOutcome::Returned(None))
        }
        [ElementType::U4] => {
            let val = require_arg(args, 0)?.expect_i32("System.Console::Write(uint32)")?;
            write_text(ctx, &val.cast_unsigned().to_string(), newline)?;
            Ok(CoreLibOutcome::Returned(None))
        }
        [ElementType::I8] => {
            let val = require_arg(args, 0)?.expect_i64("System.Console::Write(int64)")?;
            write_text(ctx, &val.to_string(), newline)?;
            Ok(CoreLibOutcome::Returned(None))
        }
        [ElementType::U8] => {
            let val = require_arg(args, 0)?.expect_i64("System.Console::Write(uint64)")?;
            write_text(ctx, &val.cast_unsigned().to_string(), newline)?;
            Ok(CoreLibOutcome::Returned(None))
        }
        [ElementType::R4] => {
            let val = require_arg(args, 0)?.expect_f32("System.Console::Write(float)")?;
            write_text(ctx, &format_f32_invariant(val), newline)?;
            Ok(CoreLibOutcome::Returned(None))
        }
        [ElementType::R8] => {
            let val = require_arg(args, 0)?.expect_f64("System.Console::Write(double)")?;
            write_text(ctx, &format_f64_invariant(val), newline)?;
            Ok(CoreLibOutcome::Returned(None))
        }
        [ElementType::Boolean] => {
            let val = require_arg(args, 0)?.expect_i32("System.Console::Write(bool)")?;
            let text = if val != 0 { "True" } else { "False" };
            write_text(ctx, text, newline)?;
            Ok(CoreLibOutcome::Returned(None))
        }
        [ElementType::Char] => {
            let raw = require_arg(args, 0)?.expect_i32("System.Console::Write(char)")?;
            let code_unit = u32::from(u16::try_from(raw & 0xFFFF).unwrap_or(0));
            let ch = char::from_u32(code_unit).unwrap_or(char::REPLACEMENT_CHARACTER);
            let mut buf = [0u8; 4];
            write_text(ctx, ch.encode_utf8(&mut buf), newline)?;
            Ok(CoreLibOutcome::Returned(None))
        }
        [ElementType::ValueType(_)] => {
            // `System.Console::Write(decimal)` / `WriteLine(decimal)`
            let arg = require_arg(args, 0)?;
            if arg == CoreValue::Null {
                write_text(ctx, "0", newline)?;
                return Ok(CoreLibOutcome::Returned(None));
            }
            write_object(ctx, arg, newline)
        }
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}
