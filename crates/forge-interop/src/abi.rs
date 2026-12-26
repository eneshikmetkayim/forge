//! Narrowly scoped `unsafe` UTF-8, UTF-16, and owned-buffer C ABI marshaling primitives.
//!
//! All `unsafe` pointer/slice operations in `forge-interop` marshaling are isolated here
//! with explicit `// SAFETY:` comments documenting pointer validity, alignment, and
//! ownership transfer invariants.

#![allow(unsafe_code)]

use core::mem::{ManuallyDrop, align_of, size_of};
use core::ptr;
use core::slice;

use forge_foundation::{ForgeError, Result};

use crate::types::{
    ForgeByteSlice, ForgeFfiResult, ForgeOwnedBuffer, ForgeOwnedUtf16Buffer, ForgeStatusCode,
};
use crate::{
    ERR_INTEROP_INVALID_ARGUMENT, ERR_INTEROP_INVALID_UTF8, ERR_INTEROP_INVALID_UTF16,
    ERR_INTEROP_NULL_POINTER,
};

/// Transfers ownership of a Rust `Vec<u8>` into a C ABI [`ForgeOwnedBuffer`].
///
/// Empty vectors with zero capacity normalize to [`ForgeOwnedBuffer::EMPTY`] (`ptr = null`).
/// The caller MUST release non-empty buffers exactly once using [`free_owned_buffer`].
pub fn into_owned_buffer(bytes: Vec<u8>) -> ForgeOwnedBuffer {
    if bytes.capacity() == 0 {
        return ForgeOwnedBuffer::EMPTY;
    }
    let mut owned = ManuallyDrop::new(bytes);
    ForgeOwnedBuffer {
        ptr: owned.as_mut_ptr(),
        len: owned.len(),
        cap: owned.capacity(),
    }
}

/// Transfers ownership of a Rust `String` (as UTF-8 bytes) into a [`ForgeOwnedBuffer`].
///
/// The caller MUST release the returned buffer exactly once using [`free_owned_buffer`].
pub fn into_owned_utf8_buffer(text: String) -> ForgeOwnedBuffer {
    into_owned_buffer(text.into_bytes())
}

/// Releases a [`ForgeOwnedBuffer`] previously created by [`into_owned_buffer`] or
/// [`into_owned_utf8_buffer`].
///
/// Releasing [`ForgeOwnedBuffer::EMPTY`] is a safe no-op returning [`ForgeStatusCode::Ok`].
///
/// # Safety
///
/// If `buffer.ptr` is non-null, `(buffer.ptr, buffer.len, buffer.cap)` MUST have been
/// produced by [`into_owned_buffer`] (or [`into_owned_utf8_buffer`]) and MUST NOT have
/// been freed previously.
// Intentionally takes `ForgeOwnedBuffer` by value to consume ownership and prevent
// Rust-side double-free.
#[allow(clippy::needless_pass_by_value)]
pub unsafe fn free_owned_buffer(buffer: ForgeOwnedBuffer) -> ForgeStatusCode {
    if buffer.ptr.is_null() {
        return if buffer.len == 0 && buffer.cap == 0 {
            ForgeStatusCode::Ok
        } else {
            ForgeStatusCode::NullPointer
        };
    }
    if buffer.len > buffer.cap {
        return ForgeStatusCode::InvalidArgument;
    }
    // SAFETY: Caller guarantees `buffer` originated from `into_owned_buffer` with matching
    // `(ptr, len, cap)` from Rust's global allocator and has not already been freed.
    let reclaimed = unsafe { Vec::from_raw_parts(buffer.ptr, buffer.len, buffer.cap) };
    drop(reclaimed);
    ForgeStatusCode::Ok
}

/// Encodes `text` as UTF-16 (`u16` code units, without NUL terminator) and transfers
/// ownership into a C ABI [`ForgeOwnedUtf16Buffer`].
///
/// The caller MUST release non-empty buffers exactly once via [`free_owned_utf16_buffer`].
pub fn into_owned_utf16_buffer(text: &str) -> ForgeOwnedUtf16Buffer {
    let units: Vec<u16> = text.encode_utf16().collect();
    if units.capacity() == 0 {
        return ForgeOwnedUtf16Buffer::EMPTY;
    }
    let mut owned = ManuallyDrop::new(units);
    ForgeOwnedUtf16Buffer {
        ptr: owned.as_mut_ptr(),
        len: owned.len(),
        cap: owned.capacity(),
    }
}

/// Releases a [`ForgeOwnedUtf16Buffer`] previously created by [`into_owned_utf16_buffer`].
///
/// # Safety
///
/// If `buffer.ptr` is non-null, `(buffer.ptr, buffer.len, buffer.cap)` MUST have been
/// produced by [`into_owned_utf16_buffer`] and MUST NOT have been freed previously.
// Intentionally takes `ForgeOwnedUtf16Buffer` by value to consume ownership and prevent
// Rust-side double-free.
#[allow(clippy::needless_pass_by_value)]
pub unsafe fn free_owned_utf16_buffer(buffer: ForgeOwnedUtf16Buffer) -> ForgeStatusCode {
    if buffer.ptr.is_null() {
        return if buffer.len == 0 && buffer.cap == 0 {
            ForgeStatusCode::Ok
        } else {
            ForgeStatusCode::NullPointer
        };
    }
    if buffer.len > buffer.cap || !(buffer.ptr as usize).is_multiple_of(align_of::<u16>()) {
        return ForgeStatusCode::InvalidArgument;
    }
    // SAFETY: Caller guarantees `buffer` originated from `into_owned_utf16_buffer` with
    // matching `(ptr, len, cap)` and has not been freed previously.
    let reclaimed = unsafe { Vec::from_raw_parts(buffer.ptr, buffer.len, buffer.cap) };
    drop(reclaimed);
    ForgeStatusCode::Ok
}

/// Borrows a validated byte slice from a C ABI [`ForgeByteSlice`].
///
/// A zero-length descriptor (`len == 0`) yields an empty slice `&[]` even if `ptr` is null.
///
/// # Errors
///
/// - Returns [`ERR_INTEROP_NULL_POINTER`] if `slice.len > 0` and `slice.ptr` is null.
/// - Returns [`ERR_INTEROP_INVALID_ARGUMENT`] if `slice.len` exceeds `isize::MAX`.
///
/// # Safety
///
/// When `slice.len > 0`, `slice.ptr` MUST point to `slice.len` readable, initialized
/// bytes that remain immutable for the lifetime `'a`.
pub unsafe fn read_byte_slice<'a>(slice: ForgeByteSlice) -> Result<&'a [u8]> {
    if slice.len == 0 {
        return Ok(&[]);
    }
    if slice.ptr.is_null() {
        return Err(ForgeError::new(
            ERR_INTEROP_NULL_POINTER,
            "non-empty ForgeByteSlice had a null data pointer",
        ));
    }
    if isize::try_from(slice.len).is_err() {
        return Err(ForgeError::new(
            ERR_INTEROP_INVALID_ARGUMENT,
            "ForgeByteSlice length exceeds isize::MAX",
        ));
    }
    // SAFETY: `slice.ptr` is non-null, `u8` has alignment 1, `slice.len <= isize::MAX`,
    // and caller guarantees `slice.len` initialized immutable bytes for lifetime `'a`.
    Ok(unsafe { slice::from_raw_parts(slice.ptr, slice.len) })
}

/// Borrows and validates a UTF-8 string slice from a C ABI [`ForgeByteSlice`].
///
/// # Errors
///
/// - Returns [`ERR_INTEROP_NULL_POINTER`] if `slice.len > 0` and `slice.ptr` is null.
/// - Returns [`ERR_INTEROP_INVALID_ARGUMENT`] if `slice.len` exceeds `isize::MAX`.
/// - Returns [`ERR_INTEROP_INVALID_UTF8`] if the bytes are not valid UTF-8.
///
/// # Safety
///
/// Same pointer validity and lifetime invariants as [`read_byte_slice`].
pub unsafe fn read_utf8_slice<'a>(slice: ForgeByteSlice) -> Result<&'a str> {
    // SAFETY: Preconditions are forwarded directly to `read_byte_slice`.
    let bytes = unsafe { read_byte_slice(slice)? };
    core::str::from_utf8(bytes).map_err(|err| {
        ForgeError::new(
            ERR_INTEROP_INVALID_UTF8,
            "FFI byte slice is not valid UTF-8",
        )
        .with_source(err)
    })
}

/// Decodes a borrowed UTF-16 (`u16` Windows wide-string) slice into an owned Rust `String`.
///
/// A zero-length slice (`len == 0`) yields an empty `String` even when `ptr` is null.
///
/// # Errors
///
/// - Returns [`ERR_INTEROP_NULL_POINTER`] if `len > 0` and `ptr` is null.
/// - Returns [`ERR_INTEROP_INVALID_ARGUMENT`] if `ptr` is not `u16`-aligned or `len * 2 > isize::MAX`.
/// - Returns [`ERR_INTEROP_INVALID_UTF16`] if the code units contain unpaired surrogates.
///
/// # Safety
///
/// When `len > 0`, `ptr` MUST point to `len` readable, initialized `u16` code units for
/// the duration of this call.
pub unsafe fn read_utf16_slice(ptr: *const u16, len: usize) -> Result<String> {
    if len == 0 {
        return Ok(String::new());
    }
    if ptr.is_null() {
        return Err(ForgeError::new(
            ERR_INTEROP_NULL_POINTER,
            "non-empty UTF-16 slice had a null data pointer",
        ));
    }
    if !(ptr as usize).is_multiple_of(align_of::<u16>()) {
        return Err(ForgeError::new(
            ERR_INTEROP_INVALID_ARGUMENT,
            "UTF-16 pointer is not 2-byte aligned",
        ));
    }
    let byte_len = len.checked_mul(size_of::<u16>()).ok_or_else(|| {
        ForgeError::new(
            ERR_INTEROP_INVALID_ARGUMENT,
            "UTF-16 slice byte length overflowed usize",
        )
    })?;
    if isize::try_from(byte_len).is_err() {
        return Err(ForgeError::new(
            ERR_INTEROP_INVALID_ARGUMENT,
            "UTF-16 slice byte length exceeds isize::MAX",
        ));
    }
    // SAFETY: `ptr` is non-null and 2-byte aligned, `len * 2 <= isize::MAX`, and caller
    // guarantees `len` readable initialized `u16` code units for this call.
    let units = unsafe { slice::from_raw_parts(ptr, len) };
    String::from_utf16(units).map_err(|err| {
        ForgeError::new(
            ERR_INTEROP_INVALID_UTF16,
            "FFI UTF-16 slice contained invalid surrogate sequence",
        )
        .with_source(err)
    })
}

/// Copies `text` as UTF-8 bytes into a caller-provided output buffer.
///
/// - If `out_ptr` is null, returns [`ForgeStatusCode::NullPointer`] (even when `text` is
///   empty if `out_cap > 0`, or when `text` is non-empty).
/// - If `out_cap < text.len()`, writes nothing and returns
///   [`ForgeFfiResult::buffer_too_small`] with `detail_len = text.len()`.
/// - On success, copies `text.len()` bytes into `out_ptr` and returns
///   [`ForgeFfiResult::ok`] with `detail_len = text.len()`.
///
/// # Safety
///
/// If `out_ptr` is non-null and `out_cap > 0`, `out_ptr` MUST point to at least `out_cap`
/// writable bytes that do not overlap `text`.
pub unsafe fn write_utf8_into_caller_buffer(
    text: &str,
    out_ptr: *mut u8,
    out_cap: usize,
) -> ForgeFfiResult {
    let bytes = text.as_bytes();
    if out_ptr.is_null() {
        return if bytes.is_empty() && out_cap == 0 {
            ForgeFfiResult::ok(0)
        } else {
            ForgeFfiResult::err(ForgeStatusCode::NullPointer)
        };
    }
    if out_cap < bytes.len() {
        return ForgeFfiResult::buffer_too_small(bytes.len());
    }
    if !bytes.is_empty() {
        // SAFETY: `out_ptr` is non-null and caller guarantees `out_cap >= bytes.len()`
        // writable non-overlapping bytes.
        unsafe {
            ptr::copy_nonoverlapping(bytes.as_ptr(), out_ptr, bytes.len());
        }
    }
    ForgeFfiResult::ok(bytes.len())
}

/// Copies `text` as UTF-16 (`u16` code units) into a caller-provided output buffer.
///
/// - If `out_ptr` is null, returns [`ForgeStatusCode::NullPointer`] (unless both the
///   encoded length and `out_cap` are zero).
/// - If `out_ptr` is not 2-byte aligned, returns [`ForgeStatusCode::InvalidArgument`].
/// - If `out_cap < utf16_len`, writes nothing and returns
///   [`ForgeFfiResult::buffer_too_small`] with `detail_len = utf16_len`.
/// - On success, writes `utf16_len` `u16` units and returns [`ForgeFfiResult::ok`].
///
/// # Safety
///
/// If `out_ptr` is non-null and `out_cap > 0`, `out_ptr` MUST be 2-byte aligned and point
/// to at least `out_cap` writable `u16` elements.
pub unsafe fn write_utf16_into_caller_buffer(
    text: &str,
    out_ptr: *mut u16,
    out_cap: usize,
) -> ForgeFfiResult {
    let units: Vec<u16> = text.encode_utf16().collect();
    if out_ptr.is_null() {
        return if units.is_empty() && out_cap == 0 {
            ForgeFfiResult::ok(0)
        } else {
            ForgeFfiResult::err(ForgeStatusCode::NullPointer)
        };
    }
    if !(out_ptr as usize).is_multiple_of(align_of::<u16>()) {
        return ForgeFfiResult::err(ForgeStatusCode::InvalidArgument);
    }
    if out_cap < units.len() {
        return ForgeFfiResult::buffer_too_small(units.len());
    }
    if !units.is_empty() {
        // SAFETY: `out_ptr` is non-null, 2-byte aligned, and caller guarantees `out_cap >=
        // units.len()` writable non-overlapping `u16` elements.
        unsafe {
            ptr::copy_nonoverlapping(units.as_ptr(), out_ptr, units.len());
        }
    }
    ForgeFfiResult::ok(units.len())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn owned_utf8_and_utf16_buffer_round_trip_and_free() -> Result<()> {
        let owned = into_owned_utf8_buffer(String::from("FORGE-interop-🚀"));
        assert!(!owned.is_empty());
        // SAFETY: `owned` holds valid initialized UTF-8 bytes until freed below.
        let slice = unsafe {
            read_utf8_slice(ForgeByteSlice {
                ptr: owned.ptr.cast_const(),
                len: owned.len,
            })?
        };
        assert_eq!(slice, "FORGE-interop-🚀");
        // SAFETY: `owned` was produced by `into_owned_utf8_buffer` and freed once here.
        assert_eq!(unsafe { free_owned_buffer(owned) }, ForgeStatusCode::Ok);

        // Empty buffers normalize to EMPTY and free cleanly.
        let empty = into_owned_buffer(Vec::new());
        assert_eq!(empty, ForgeOwnedBuffer::EMPTY);
        // SAFETY: Empty buffer is a documented safe no-op.
        assert_eq!(unsafe { free_owned_buffer(empty) }, ForgeStatusCode::Ok);

        // UTF-16 round-trip including surrogate pair (emoji).
        let owned16 = into_owned_utf16_buffer("Windows-11-🦀");
        // SAFETY: `owned16` holds valid initialized UTF-16 code units until freed below.
        let decoded = unsafe { read_utf16_slice(owned16.ptr.cast_const(), owned16.len)? };
        assert_eq!(decoded, "Windows-11-🦀");
        // SAFETY: `owned16` was produced by `into_owned_utf16_buffer` and freed once here.
        assert_eq!(
            unsafe { free_owned_utf16_buffer(owned16) },
            ForgeStatusCode::Ok
        );
        Ok(())
    }

    #[test]
    fn rejects_invalid_utf8_invalid_utf16_and_null_pointers() {
        let bad_utf8 = [0xFF_u8, 0xFE, 0x80];
        // SAFETY: `bad_utf8` is a valid stack slice.
        let err = unsafe { read_utf8_slice(ForgeByteSlice::from_slice(&bad_utf8)) }.err();
        assert!(err.is_some());
        if let Some(err) = err {
            assert_eq!(err.code(), ERR_INTEROP_INVALID_UTF8);
        }

        // Unpaired high surrogate (0xD800) must fail with InvalidUtf16.
        let bad_utf16 = [0x0041_u16, 0xD800_u16];
        // SAFETY: `bad_utf16` is a valid aligned stack slice.
        let err16 = unsafe { read_utf16_slice(bad_utf16.as_ptr(), bad_utf16.len()) }.err();
        assert!(err16.is_some());
        if let Some(err) = err16 {
            assert_eq!(err.code(), ERR_INTEROP_INVALID_UTF16);
        }

        // Null pointer with non-zero length must fail with NullPointer.
        // SAFETY: Null pointer rejection is tested explicitly.
        let null_err = unsafe {
            read_utf8_slice(ForgeByteSlice {
                ptr: ptr::null(),
                len: 4,
            })
        }
        .err();
        assert!(null_err.is_some());
        if let Some(err) = null_err {
            assert_eq!(err.code(), ERR_INTEROP_NULL_POINTER);
        }
    }

    #[test]
    fn caller_buffer_reports_buffer_too_small_and_writes_on_retry() {
        let message = "deterministic-ffi-buffer";
        let mut small = [0_u8; 4];
        // SAFETY: `small` has 4 writable bytes.
        let first =
            unsafe { write_utf8_into_caller_buffer(message, small.as_mut_ptr(), small.len()) };
        assert_eq!(first.status, ForgeStatusCode::BufferTooSmall);
        assert_eq!(first.detail_len, message.len());
        assert_eq!(small, [0_u8; 4]);

        let mut exact = vec![0_u8; first.detail_len];
        // SAFETY: `exact` has `first.detail_len` writable bytes.
        let second =
            unsafe { write_utf8_into_caller_buffer(message, exact.as_mut_ptr(), exact.len()) };
        assert_eq!(second, ForgeFfiResult::ok(message.len()));
        assert_eq!(exact.as_slice(), message.as_bytes());

        // Null pointer for non-empty text returns NullPointer.
        // SAFETY: Null output pointer is explicitly validated.
        let null_res = unsafe { write_utf8_into_caller_buffer(message, ptr::null_mut(), 16) };
        assert_eq!(null_res.status, ForgeStatusCode::NullPointer);
    }
}
