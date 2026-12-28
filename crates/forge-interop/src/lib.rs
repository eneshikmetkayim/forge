//! Explicit C ABI types, generational opaque handles, UTF-8/UTF-16 buffer marshaling,
//! and zero-panic `extern "C"` boundary enforcement for **FORGE**.
//!
//! `forge-interop` sits at Layer 1 (`crates/`) of the FORGE workspace dependency graph.
//! It implements FORGE's explicit interop safety contract:
//!
//! - Pure-safe `#[repr(C)]` boundary types ([`ForgeStatusCode`], [`ForgeFfiResult`],
//!   [`OpaqueHandle`], [`ForgeByteSlice`], [`ForgeOwnedBuffer`], [`ForgeOwnedUtf16Buffer`]).
//! - A pure-safe generational [`HandleTable`] that deterministically rejects
//!   [`OpaqueHandle::NULL`], out-of-bounds indices, use-after-free, and double-free.
//! - Narrowly scoped `unsafe` UTF-8 and UTF-16 (`u16` Windows wide-string) marshaling
//!   primitives with explicit ownership transfer and `BufferTooSmall` reporting.
//! - Zero-panic `extern "C"` unwind guards ([`catch_ffi_unwind`], [`catch_ffi_result`])
//!   and concrete C ABI handle-store entry points guaranteeing that Rust panics never
//!   unwind across an FFI boundary.
//!
//! # Examples
//!
//! ```
//! use forge_interop::{ForgeStatusCode, HandleTable, OpaqueHandle, catch_ffi_unwind};
//!
//! let mut table = HandleTable::new();
//! let handle = table.insert(String::from("hello forge"))?;
//! assert_eq!(table.get(handle)?.as_str(), "hello forge");
//!
//! let removed = table.remove(handle)?;
//! assert_eq!(removed, "hello forge");
//! assert!(table.get(handle).is_err());
//! assert!(table.get(OpaqueHandle::NULL).is_err());
//!
//! let status = catch_ffi_unwind(|| ForgeStatusCode::Ok);
//! assert_eq!(status, ForgeStatusCode::Ok);
//! # Ok::<(), forge_foundation::ForgeError>(())
//! ```

#![deny(missing_docs)]

pub mod abi;
pub mod boundary;
pub mod c_header;
pub mod handles;
pub mod handshake;
pub mod pinvoke;
pub mod types;

use forge_foundation::{ErrorCode, ErrorDomain};

pub use abi::{
    free_owned_buffer, free_owned_utf16_buffer, into_owned_buffer, into_owned_utf8_buffer,
    into_owned_utf16_buffer, read_byte_slice, read_utf8_slice, read_utf16_slice,
    write_utf8_into_caller_buffer, write_utf16_into_caller_buffer,
};
pub use boundary::{
    FfiStringStore, catch_ffi_result, catch_ffi_unwind, forge_interop_buffer_free,
    forge_interop_store_create, forge_interop_store_destroy, forge_interop_store_insert_utf8,
    forge_interop_store_insert_utf16, forge_interop_store_read_utf8,
    forge_interop_store_read_utf16, forge_interop_store_remove,
    forge_interop_store_take_owned_utf8, forge_interop_utf16_buffer_free,
};
pub use c_header::{FORGE_INTEROP_HEADER_GUARD, generate_c_header};
pub use handles::HandleTable;
pub use handshake::{
    AbiCapabilities, AbiHandshakeError, AbiHandshakeRequest, AbiHandshakeResponse, AbiVersion,
    CURRENT_ABI_VERSION, ForgeAbiVersion, HandshakeSide, NegotiatedAbi, negotiate_abi,
    negotiate_abi_response,
};
pub use pinvoke::{
    NativeLibrary, PInvokeArg, PInvokeCharSet, PInvokeDispatcher, PInvokeError, PInvokeReturnKind,
    PInvokeValue,
};
pub use types::{
    ForgeByteSlice, ForgeFfiResult, ForgeOwnedBuffer, ForgeOwnedUtf16Buffer, ForgeStatusCode,
    ForgeStringView, OpaqueHandle,
};

/// Error code for invalid FFI arguments (e.g., misaligned pointer or inconsistent length).
pub const ERR_INTEROP_INVALID_ARGUMENT: ErrorCode = ErrorCode::new(ErrorDomain::Interop, 10);
/// Error code for unexpected null pointers passed across an FFI boundary.
pub const ERR_INTEROP_NULL_POINTER: ErrorCode = ErrorCode::new(ErrorDomain::Interop, 11);
/// Error code for null, out-of-bounds, stale, or double-freed opaque handles.
pub const ERR_INTEROP_STALE_HANDLE: ErrorCode = ErrorCode::new(ErrorDomain::Interop, 12);
/// Error code when a caller-provided FFI output buffer is smaller than required.
pub const ERR_INTEROP_BUFFER_TOO_SMALL: ErrorCode = ErrorCode::new(ErrorDomain::Interop, 13);
/// Error code for invalid UTF-8 byte sequences crossing an FFI boundary.
pub const ERR_INTEROP_INVALID_UTF8: ErrorCode = ErrorCode::new(ErrorDomain::Interop, 14);
/// Error code for invalid UTF-16 code unit sequences (e.g., unpaired surrogates).
pub const ERR_INTEROP_INVALID_UTF16: ErrorCode = ErrorCode::new(ErrorDomain::Interop, 15);
/// Error code for generic runtime errors surfaced across an FFI boundary.
pub const ERR_INTEROP_RUNTIME_ERROR: ErrorCode = ErrorCode::new(ErrorDomain::Interop, 16);
/// Error code reported when a Rust panic is trapped at an `extern "C"` boundary.
pub const ERR_INTEROP_PANIC_TRAPPED: ErrorCode = ErrorCode::new(ErrorDomain::Interop, 17);
/// Error code when an interop handle table or buffer exceeds configured capacity limits.
pub const ERR_INTEROP_CAPACITY_EXCEEDED: ErrorCode = ErrorCode::new(ErrorDomain::Interop, 18);
/// Error code when a P/Invoke native DLL cannot be loaded (`DllNotFoundException`).
pub const ERR_INTEROP_DLL_NOT_FOUND: ErrorCode = ErrorCode::new(ErrorDomain::Interop, 19);
/// Error code when a P/Invoke native entry point cannot be resolved (`EntryPointNotFoundException`).
pub const ERR_INTEROP_ENTRY_POINT_NOT_FOUND: ErrorCode = ErrorCode::new(ErrorDomain::Interop, 20);
/// Error code when a P/Invoke signature or calling convention is unsupported.
pub const ERR_INTEROP_PINVOKE_UNSUPPORTED: ErrorCode = ErrorCode::new(ErrorDomain::Interop, 21);
/// Error code when an ABI handshake fails version or capability negotiation.
pub const ERR_INTEROP_ABI_MISMATCH: ErrorCode = ErrorCode::new(ErrorDomain::Interop, 22);
