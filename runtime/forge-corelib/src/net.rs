//! `System.Net.IPAddress` and `System.Net.IPEndPoint` clean-room BCL intrinsics (`Phase 18A`).

use std::net::{IpAddr, Ipv4Addr};

use forge_eh::BuiltInExceptionKind;
use forge_foundation::{ForgeError, Result};
use forge_gc::{GcHeap, GcRef, HeapObject};
use forge_metadata::{ElementType, MethodSig};

use crate::encoding::alloc_byte_array;
use crate::{CoreLibContext, CoreLibOutcome, CoreValue, collect_roots, require_arg};

/// Formats an [`IpAddr`] to its `.NET` `IPAddress.ToString()` string.
pub(crate) fn format_ip_address(addr: IpAddr) -> String {
    addr.to_string()
}

/// Formats an `IPEndPoint` (`(addr, port)`) to its `.NET` `IPEndPoint.ToString()` string.
pub(crate) fn format_ip_endpoint(addr: IpAddr, port: i32) -> String {
    match addr {
        IpAddr::V4(v4) => format!("{v4}:{port}"),
        IpAddr::V6(v6) => format!("[{v6}]:{port}"),
    }
}

/// Checks `.NET` `IPAddress` value equality.
pub(crate) fn ip_addresses_equal(heap: &GcHeap, a: GcRef, b: GcRef) -> bool {
    if a == b {
        return true;
    }
    matches!(
        (heap.get(a), heap.get(b)),
        (
            Ok(HeapObject::IpAddress { addr: aa }),
            Ok(HeapObject::IpAddress { addr: bb })
        ) if aa == bb
    )
}

/// Checks `.NET` `IPEndPoint` value equality.
pub(crate) fn ip_endpoints_equal(heap: &GcHeap, a: GcRef, b: GcRef) -> bool {
    if a == b {
        return true;
    }
    let (Ok(oa), Ok(ob)) = (heap.get(a), heap.get(b)) else {
        return false;
    };
    match (oa, ob) {
        (
            HeapObject::IpEndPoint {
                address: addr_a,
                port: port_a,
            },
            HeapObject::IpEndPoint {
                address: addr_b,
                port: port_b,
            },
        ) => port_a == port_b && ip_addresses_equal(heap, *addr_a, *addr_b),
        _ => false,
    }
}

pub(crate) fn dispatch_ip_address_static(
    ctx: &mut CoreLibContext<'_>,
    method_name: &str,
    sig: &MethodSig,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    let roots = collect_roots(None, args);
    match (method_name, sig.params.as_slice()) {
        ("Parse", [ElementType::String]) => {
            let CoreValue::ObjectRef(str_ref) = require_arg(args, 0)? else {
                return Ok(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::ArgumentNullException,
                    "Value cannot be null. (Parameter 'ipString')",
                ));
            };
            let text = ctx.heap.get_string(str_ref)?.to_owned();
            let Ok(addr) = text.parse::<IpAddr>() else {
                return Ok(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::FormatException,
                    "An invalid IP address was specified.",
                ));
            };
            ctx.maybe_gc(&roots)?;
            let r = ctx.heap.alloc_ip_address(addr)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))))
        }
        ("TryParse", [ElementType::String, ElementType::ByRef(_)]) => {
            let str_arg = require_arg(args, 0)?;
            let out_target = require_arg(args, 1)?.expect_byref("IPAddress.TryParse out")?;
            let CoreValue::ObjectRef(str_ref) = str_arg else {
                ctx.store_byref(out_target, CoreValue::Null)?;
                return Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(0))));
            };
            let text = ctx.heap.get_string(str_ref)?.to_owned();
            if let Ok(addr) = text.parse::<IpAddr>() {
                ctx.maybe_gc(&roots)?;
                let r = ctx.heap.alloc_ip_address(addr)?;
                ctx.store_byref(out_target, CoreValue::ObjectRef(r))?;
                Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(1))))
            } else {
                ctx.store_byref(out_target, CoreValue::Null)?;
                Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(0))))
            }
        }
        ("IsLoopback", [ElementType::Class(_)]) => {
            let CoreValue::ObjectRef(ip_ref) = require_arg(args, 0)? else {
                return Ok(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::ArgumentNullException,
                    "Value cannot be null. (Parameter 'address')",
                ));
            };
            let HeapObject::IpAddress { addr } = ctx.heap.get(ip_ref)? else {
                return Err(ForgeError::runtime(506, "expected System.Net.IPAddress"));
            };
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(i32::from(
                addr.is_loopback(),
            )))))
        }
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}

pub(crate) fn dispatch_ip_address_instance(
    ctx: &mut CoreLibContext<'_>,
    method_name: &str,
    sig: &MethodSig,
    receiver: CoreValue,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    let CoreValue::ObjectRef(ip_ref) = receiver else {
        if receiver == CoreValue::Null {
            return Ok(CoreLibOutcome::throw(
                BuiltInExceptionKind::NullReferenceException,
            ));
        }
        return Err(ForgeError::runtime(
            509,
            format!("IPAddress::{method_name} requires object receiver, found {receiver}"),
        ));
    };
    let roots = collect_roots(Some(receiver), args);
    let HeapObject::IpAddress { addr } = *ctx.heap.get(ip_ref)? else {
        return Err(ForgeError::runtime(506, "expected System.Net.IPAddress"));
    };

    match (method_name, sig.params.as_slice()) {
        ("ToString", []) => {
            ctx.maybe_gc(&roots)?;
            let s = ctx.heap.alloc_string(format_ip_address(addr))?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(s))))
        }
        ("Equals", [_]) => {
            let eq = match require_arg(args, 0)? {
                CoreValue::ObjectRef(other) => ip_addresses_equal(ctx.heap, ip_ref, other),
                _ => false,
            };
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(i32::from(
                eq,
            )))))
        }
        ("GetAddressBytes", []) => {
            let bytes: Vec<u8> = match addr {
                IpAddr::V4(v4) => v4.octets().to_vec(),
                IpAddr::V6(v6) => v6.octets().to_vec(),
            };
            let arr = alloc_byte_array(ctx, &bytes, &roots)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(arr))))
        }
        ("get_AddressFamily", []) => {
            let af = match addr {
                IpAddr::V4(_) => 2,  // AddressFamily.InterNetwork
                IpAddr::V6(_) => 23, // AddressFamily.InterNetworkV6
            };
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(af))))
        }
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}

pub(crate) fn dispatch_ip_endpoint_ctor(
    ctx: &mut CoreLibContext<'_>,
    sig: &MethodSig,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    let roots = collect_roots(None, args);
    match sig.params.as_slice() {
        [ElementType::Class(_), ElementType::I4] => {
            let CoreValue::ObjectRef(addr_ref) = require_arg(args, 0)? else {
                return Ok(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::ArgumentNullException,
                    "Value cannot be null. (Parameter 'address')",
                ));
            };
            if !matches!(ctx.heap.get(addr_ref)?, HeapObject::IpAddress { .. }) {
                return Err(ForgeError::runtime(
                    506,
                    "IPEndPoint..ctor expected System.Net.IPAddress",
                ));
            }
            let port = require_arg(args, 1)?.expect_i32("IPEndPoint..ctor(IPAddress, int)")?;
            if !(0..=65535).contains(&port) {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentOutOfRangeException,
                ));
            }
            ctx.maybe_gc(&roots)?;
            let r = ctx.heap.alloc_ip_endpoint(addr_ref, port)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))))
        }
        [ElementType::I8, ElementType::I4] => {
            let raw_addr = require_arg(args, 0)?.expect_i64("IPEndPoint..ctor(long, int)")?;
            let port = require_arg(args, 1)?.expect_i32("IPEndPoint..ctor(long, int)")?;
            if !(0..=0xFFFF_FFFF).contains(&raw_addr) || !(0..=65535).contains(&port) {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentOutOfRangeException,
                ));
            }
            #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
            let bytes = (raw_addr as u32).to_le_bytes();
            let ip = IpAddr::V4(Ipv4Addr::from(bytes));
            ctx.maybe_gc(&roots)?;
            let ip_ref = ctx.heap.alloc_ip_address(ip)?;
            let ep_ref = ctx.heap.alloc_ip_endpoint(ip_ref, port)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(ep_ref))))
        }
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}

pub(crate) fn dispatch_ip_endpoint_instance(
    ctx: &mut CoreLibContext<'_>,
    method_name: &str,
    sig: &MethodSig,
    receiver: CoreValue,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    let CoreValue::ObjectRef(ep_ref) = receiver else {
        if receiver == CoreValue::Null {
            return Ok(CoreLibOutcome::throw(
                BuiltInExceptionKind::NullReferenceException,
            ));
        }
        return Err(ForgeError::runtime(
            509,
            format!("IPEndPoint::{method_name} requires object receiver, found {receiver}"),
        ));
    };
    let roots = collect_roots(Some(receiver), args);

    match (method_name, sig.params.as_slice()) {
        ("get_Address", []) => {
            let HeapObject::IpEndPoint { address, .. } = *ctx.heap.get(ep_ref)? else {
                return Err(ForgeError::runtime(506, "expected System.Net.IPEndPoint"));
            };
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                address,
            ))))
        }
        ("set_Address", [ElementType::Class(_)]) => {
            let CoreValue::ObjectRef(addr_ref) = require_arg(args, 0)? else {
                return Ok(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::ArgumentNullException,
                    "Value cannot be null. (Parameter 'value')",
                ));
            };
            if let HeapObject::IpEndPoint { address, .. } = ctx.heap.get_mut(ep_ref)? {
                *address = addr_ref;
            }
            Ok(CoreLibOutcome::Returned(None))
        }
        ("get_Port", []) => {
            let HeapObject::IpEndPoint { port, .. } = *ctx.heap.get(ep_ref)? else {
                return Err(ForgeError::runtime(506, "expected System.Net.IPEndPoint"));
            };
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(port))))
        }
        ("set_Port", [ElementType::I4]) => {
            let new_port = require_arg(args, 0)?.expect_i32("IPEndPoint.set_Port")?;
            if !(0..=65535).contains(&new_port) {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentOutOfRangeException,
                ));
            }
            if let HeapObject::IpEndPoint { port, .. } = ctx.heap.get_mut(ep_ref)? {
                *port = new_port;
            }
            Ok(CoreLibOutcome::Returned(None))
        }
        ("ToString", []) => {
            let HeapObject::IpEndPoint {
                address: addr_ref,
                port,
            } = *ctx.heap.get(ep_ref)?
            else {
                return Err(ForgeError::runtime(506, "expected System.Net.IPEndPoint"));
            };
            let HeapObject::IpAddress { addr } = *ctx.heap.get(addr_ref)? else {
                return Err(ForgeError::runtime(506, "expected System.Net.IPAddress"));
            };
            ctx.maybe_gc(&roots)?;
            let s = ctx.heap.alloc_string(format_ip_endpoint(addr, port))?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(s))))
        }
        ("Equals", [_]) => {
            let eq = match require_arg(args, 0)? {
                CoreValue::ObjectRef(other) => ip_endpoints_equal(ctx.heap, ep_ref, other),
                _ => false,
            };
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(i32::from(
                eq,
            )))))
        }
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}
