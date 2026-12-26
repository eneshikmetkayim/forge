//! `System.Environment` intrinsics (`NewLine`, `CurrentManagedThreadId`, `GetEnvironmentVariable`).

use forge_eh::BuiltInExceptionKind;
use forge_foundation::{ForgeError, Result};
use forge_metadata::{ElementType, MethodSig};

use crate::{CoreLibContext, CoreLibOutcome, CoreValue, PLATFORM_NEWLINE, require_arg};

pub(crate) fn dispatch_static(
    ctx: &mut CoreLibContext<'_>,
    method_name: &str,
    sig: &MethodSig,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    match (method_name, sig.params.as_slice(), &sig.return_type) {
        ("get_NewLine", [], ElementType::String) => {
            ctx.maybe_gc(&[])?;
            let id = ctx.heap.alloc_string(PLATFORM_NEWLINE)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(id))))
        }
        ("get_CurrentManagedThreadId", [], ElementType::I4) => {
            let tid = ctx.thread_id.raw().cast_signed();
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(tid))))
        }
        ("GetEnvironmentVariable", [ElementType::String], ElementType::String) => {
            let arg = require_arg(args, 0)?;
            let name = match arg {
                CoreValue::Null => {
                    return Ok(CoreLibOutcome::throw_with_message(
                        BuiltInExceptionKind::ArgumentNullException,
                        "Value cannot be null. (Parameter 'variable')",
                    ));
                }
                CoreValue::ObjectRef(r) => ctx.heap.get_string(r)?.to_owned(),
                other => {
                    return Err(ForgeError::runtime(
                        509,
                        format!(
                            "Environment.GetEnvironmentVariable expected string, found {other}"
                        ),
                    ));
                }
            };
            match std::env::var(&name) {
                Ok(val) => {
                    ctx.maybe_gc(&[])?;
                    let str_ref = ctx.heap.alloc_string(val)?;
                    Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                        str_ref,
                    ))))
                }
                Err(_) => Ok(CoreLibOutcome::Returned(Some(CoreValue::Null))),
            }
        }
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}
