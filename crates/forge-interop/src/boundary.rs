//! Zero-panic `extern "C"` unwind guards and concrete C ABI handle-store entry points.
//!
//! Every `extern "C"` function in this module traps any Rust panic via
//! [`catch_ffi_unwind`] or [`catch_ffi_result`], guaranteeing zero unwinding across the
//! C ABI boundary.

#![allow(unsafe_code)]

use core::panic::{AssertUnwindSafe, UnwindSafe};
use core::ptr;
use std::panic::catch_unwind;

use crate::abi::{
    free_owned_buffer, free_owned_utf16_buffer, into_owned_utf8_buffer, read_utf8_slice,
    read_utf16_slice, write_utf8_into_caller_buffer, write_utf16_into_caller_buffer,
};
use crate::handles::HandleTable;
use crate::types::{
    ForgeByteSlice, ForgeFfiResult, ForgeOwnedBuffer, ForgeOwnedUtf16Buffer, ForgeStatusCode,
    OpaqueHandle,
};

/// Executes `f` inside [`std::panic::catch_unwind`], converting any trapped Rust panic
/// into [`ForgeStatusCode::PanicTrapped`] so no panic can ever unwind across `extern "C"`.
pub fn catch_ffi_unwind<F>(f: F) -> ForgeStatusCode
where
    F: FnOnce() -> ForgeStatusCode + UnwindSafe,
{
    catch_unwind(f).unwrap_or(ForgeStatusCode::PanicTrapped)
}

/// Executes `f` inside [`std::panic::catch_unwind`], converting any trapped Rust panic
/// into `ForgeFfiResult::err(ForgeStatusCode::PanicTrapped)`.
pub fn catch_ffi_result<F>(f: F) -> ForgeFfiResult
where
    F: FnOnce() -> ForgeFfiResult + UnwindSafe,
{
    catch_unwind(f).unwrap_or_else(|_| ForgeFfiResult::err(ForgeStatusCode::PanicTrapped))
}

/// Opaque C ABI handle-store owning UTF-8 strings behind generational [`OpaqueHandle`]s.
///
/// Created via [`forge_interop_store_create`] and destroyed via
/// [`forge_interop_store_destroy`].
#[derive(Debug, Default)]
pub struct FfiStringStore {
    table: HandleTable<String>,
}

impl FfiStringStore {
    /// Creates an empty [`FfiStringStore`].
    pub const fn new() -> Self {
        Self {
            table: HandleTable::new(),
        }
    }

    /// Returns the number of live string handles stored.
    pub const fn len(&self) -> usize {
        self.table.len()
    }

    /// Returns `true` when no handles are live.
    pub const fn is_empty(&self) -> bool {
        self.table.is_empty()
    }
}

/// Allocates a new [`FfiStringStore`] on the Rust heap and returns an opaque pointer.
///
/// Must be destroyed exactly once via [`forge_interop_store_destroy`]. Returns null if an
/// unexpected panic is trapped.
// SAFETY: Exported C ABI symbol name `forge_interop_store_create` is unique across the
// workspace and matches the documented FORGE C ABI contract.
#[unsafe(no_mangle)]
pub extern "C" fn forge_interop_store_create() -> *mut FfiStringStore {
    catch_unwind(|| Box::into_raw(Box::new(FfiStringStore::new()))).unwrap_or(ptr::null_mut())
}

/// Destroys an [`FfiStringStore`] previously allocated by [`forge_interop_store_create`].
///
/// Returns [`ForgeStatusCode::NullPointer`] if `store` is null.
///
/// # Safety
///
/// `store` MUST either be null or a valid pointer returned by
/// [`forge_interop_store_create`] that has not already been destroyed and is not
/// concurrently accessed from another thread.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn forge_interop_store_destroy(
    store: *mut FfiStringStore,
) -> ForgeStatusCode {
    catch_ffi_unwind(AssertUnwindSafe(|| {
        if store.is_null() {
            return ForgeStatusCode::NullPointer;
        }
        // SAFETY: Caller guarantees `store` was allocated by `Box::into_raw` in
        // `forge_interop_store_create` and is destroyed exclusively once here.
        let boxed = unsafe { Box::from_raw(store) };
        drop(boxed);
        ForgeStatusCode::Ok
    }))
}

/// Inserts a UTF-8 [`ForgeByteSlice`] into `store` and writes the resulting
/// [`OpaqueHandle`] into `out_handle`.
///
/// # Safety
///
/// - `store` MUST be a valid exclusive pointer from [`forge_interop_store_create`].
/// - `out_handle` MUST be a valid aligned writable pointer to [`OpaqueHandle`].
/// - `input` MUST satisfy [`read_utf8_slice`] preconditions.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn forge_interop_store_insert_utf8(
    store: *mut FfiStringStore,
    input: ForgeByteSlice,
    out_handle: *mut OpaqueHandle,
) -> ForgeStatusCode {
    catch_ffi_unwind(AssertUnwindSafe(|| {
        if store.is_null() || out_handle.is_null() {
            return ForgeStatusCode::NullPointer;
        }
        // SAFETY: `input` validity is guaranteed by caller; null/UTF-8 checked by helper.
        let text = match unsafe { read_utf8_slice(input) } {
            Ok(s) => s.to_owned(),
            Err(err) => return ForgeStatusCode::from_error(&err),
        };
        // SAFETY: `store` is non-null and caller guarantees exclusive access.
        let store_ref = unsafe { &mut *store };
        match store_ref.table.insert(text) {
            Ok(handle) => {
                // SAFETY: `out_handle` is non-null and caller guarantees valid writable storage.
                unsafe {
                    out_handle.write(handle);
                }
                ForgeStatusCode::Ok
            }
            Err(err) => ForgeStatusCode::from_error(&err),
        }
    }))
}

/// Inserts a UTF-16 (`u16` code unit) slice into `store` and writes the resulting
/// [`OpaqueHandle`] into `out_handle`.
///
/// # Safety
///
/// - `store` MUST be a valid exclusive pointer from [`forge_interop_store_create`].
/// - `out_handle` MUST be a valid aligned writable pointer to [`OpaqueHandle`].
/// - `(ptr, len)` MUST satisfy [`read_utf16_slice`] preconditions.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn forge_interop_store_insert_utf16(
    store: *mut FfiStringStore,
    ptr: *const u16,
    len: usize,
    out_handle: *mut OpaqueHandle,
) -> ForgeStatusCode {
    catch_ffi_unwind(AssertUnwindSafe(|| {
        if store.is_null() || out_handle.is_null() {
            return ForgeStatusCode::NullPointer;
        }
        // SAFETY: `(ptr, len)` validity is guaranteed by caller; alignment/UTF-16 checked.
        let text = match unsafe { read_utf16_slice(ptr, len) } {
            Ok(s) => s,
            Err(err) => return ForgeStatusCode::from_error(&err),
        };
        // SAFETY: `store` is non-null and caller guarantees exclusive access.
        let store_ref = unsafe { &mut *store };
        match store_ref.table.insert(text) {
            Ok(handle) => {
                // SAFETY: `out_handle` is non-null and caller guarantees valid writable storage.
                unsafe {
                    out_handle.write(handle);
                }
                ForgeStatusCode::Ok
            }
            Err(err) => ForgeStatusCode::from_error(&err),
        }
    }))
}

/// Copies the UTF-8 string identified by `handle` into the caller buffer `(out_buf, out_cap)`.
///
/// Returns [`ForgeStatusCode::BufferTooSmall`] with `detail_len` set to the required byte
/// count if `out_cap` is insufficient.
///
/// # Safety
///
/// - `store` MUST be a valid shared pointer from [`forge_interop_store_create`].
/// - `(out_buf, out_cap)` MUST satisfy [`write_utf8_into_caller_buffer`] preconditions.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn forge_interop_store_read_utf8(
    store: *const FfiStringStore,
    handle: OpaqueHandle,
    out_buf: *mut u8,
    out_cap: usize,
) -> ForgeFfiResult {
    catch_ffi_result(AssertUnwindSafe(|| {
        if store.is_null() {
            return ForgeFfiResult::err(ForgeStatusCode::NullPointer);
        }
        // SAFETY: `store` is non-null and caller guarantees valid shared access.
        let store_ref = unsafe { &*store };
        match store_ref.table.get(handle) {
            Ok(text) => {
                // SAFETY: `(out_buf, out_cap)` preconditions guaranteed by caller.
                unsafe { write_utf8_into_caller_buffer(text, out_buf, out_cap) }
            }
            Err(err) => ForgeFfiResult::err(ForgeStatusCode::from_error(&err)),
        }
    }))
}

/// Copies the string identified by `handle` as UTF-16 (`u16` code units) into the caller
/// buffer `(out_buf, out_cap)`.
///
/// # Safety
///
/// - `store` MUST be a valid shared pointer from [`forge_interop_store_create`].
/// - `(out_buf, out_cap)` MUST satisfy [`write_utf16_into_caller_buffer`] preconditions.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn forge_interop_store_read_utf16(
    store: *const FfiStringStore,
    handle: OpaqueHandle,
    out_buf: *mut u16,
    out_cap: usize,
) -> ForgeFfiResult {
    catch_ffi_result(AssertUnwindSafe(|| {
        if store.is_null() {
            return ForgeFfiResult::err(ForgeStatusCode::NullPointer);
        }
        // SAFETY: `store` is non-null and caller guarantees valid shared access.
        let store_ref = unsafe { &*store };
        match store_ref.table.get(handle) {
            Ok(text) => {
                // SAFETY: `(out_buf, out_cap)` preconditions guaranteed by caller.
                unsafe { write_utf16_into_caller_buffer(text, out_buf, out_cap) }
            }
            Err(err) => ForgeFfiResult::err(ForgeStatusCode::from_error(&err)),
        }
    }))
}

/// Removes `handle` from `store` and transfers ownership of its UTF-8 bytes into
/// `out_buf`, which the caller must later free via [`forge_interop_buffer_free`].
///
/// # Safety
///
/// - `store` MUST be a valid exclusive pointer from [`forge_interop_store_create`].
/// - `out_buf` MUST be a valid writable pointer to [`ForgeOwnedBuffer`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn forge_interop_store_take_owned_utf8(
    store: *mut FfiStringStore,
    handle: OpaqueHandle,
    out_buf: *mut ForgeOwnedBuffer,
) -> ForgeStatusCode {
    catch_ffi_unwind(AssertUnwindSafe(|| {
        if store.is_null() || out_buf.is_null() {
            return ForgeStatusCode::NullPointer;
        }
        // SAFETY: `store` is non-null and caller guarantees exclusive access.
        let store_ref = unsafe { &mut *store };
        match store_ref.table.remove(handle) {
            Ok(text) => {
                let owned = into_owned_utf8_buffer(text);
                // SAFETY: `out_buf` is non-null and caller guarantees valid writable storage.
                unsafe {
                    out_buf.write(owned);
                }
                ForgeStatusCode::Ok
            }
            Err(err) => ForgeStatusCode::from_error(&err),
        }
    }))
}

/// Removes `handle` from `store`, invalidating the handle against future use or double-free.
///
/// # Safety
///
/// `store` MUST be a valid exclusive pointer from [`forge_interop_store_create`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn forge_interop_store_remove(
    store: *mut FfiStringStore,
    handle: OpaqueHandle,
) -> ForgeStatusCode {
    catch_ffi_unwind(AssertUnwindSafe(|| {
        if store.is_null() {
            return ForgeStatusCode::NullPointer;
        }
        // SAFETY: `store` is non-null and caller guarantees exclusive access.
        let store_ref = unsafe { &mut *store };
        match store_ref.table.remove(handle) {
            Ok(_) => ForgeStatusCode::Ok,
            Err(err) => ForgeStatusCode::from_error(&err),
        }
    }))
}

/// C ABI entry point freeing a [`ForgeOwnedBuffer`] allocated by FORGE.
///
/// # Safety
///
/// Same ownership preconditions as [`free_owned_buffer`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn forge_interop_buffer_free(buffer: ForgeOwnedBuffer) -> ForgeStatusCode {
    catch_ffi_unwind(AssertUnwindSafe(|| {
        // SAFETY: Ownership preconditions are forwarded from the caller.
        unsafe { free_owned_buffer(buffer) }
    }))
}

/// C ABI entry point freeing a [`ForgeOwnedUtf16Buffer`] allocated by FORGE.
///
/// # Safety
///
/// Same ownership preconditions as [`free_owned_utf16_buffer`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn forge_interop_utf16_buffer_free(
    buffer: ForgeOwnedUtf16Buffer,
) -> ForgeStatusCode {
    catch_ffi_unwind(AssertUnwindSafe(|| {
        // SAFETY: Ownership preconditions are forwarded from the caller.
        unsafe { free_owned_utf16_buffer(buffer) }
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extern_c_store_utf8_utf16_round_trip_and_owned_buffer_free() {
        let store = forge_interop_store_create();
        assert!(!store.is_null());

        // UTF-8 insert & read with BufferTooSmall -> exact retry.
        let utf8_text = "FORGE C ABI boundary ✓";
        let mut h_utf8 = OpaqueHandle::NULL;
        // SAFETY: `store` and `h_utf8` are valid pointers; `utf8_text` outlives the call.
        let ins_status = unsafe {
            forge_interop_store_insert_utf8(
                store,
                ForgeByteSlice::from_slice(utf8_text.as_bytes()),
                &raw mut h_utf8,
            )
        };
        assert_eq!(ins_status, ForgeStatusCode::Ok);
        assert!(!h_utf8.is_null());

        let mut tiny = [0_u8; 2];
        // SAFETY: `store` and `tiny` are valid pointers.
        let too_small = unsafe {
            forge_interop_store_read_utf8(store.cast_const(), h_utf8, tiny.as_mut_ptr(), tiny.len())
        };
        assert_eq!(too_small.status, ForgeStatusCode::BufferTooSmall);
        assert_eq!(too_small.detail_len, utf8_text.len());

        let mut exact = vec![0_u8; too_small.detail_len];
        // SAFETY: `store` and `exact` are valid pointers with required capacity.
        let read_ok = unsafe {
            forge_interop_store_read_utf8(
                store.cast_const(),
                h_utf8,
                exact.as_mut_ptr(),
                exact.len(),
            )
        };
        assert_eq!(read_ok, ForgeFfiResult::ok(utf8_text.len()));
        assert_eq!(exact.as_slice(), utf8_text.as_bytes());

        // UTF-16 insert & read round-trip.
        let utf16_source: Vec<u16> = "Win32-UTF16-🔥".encode_utf16().collect();
        let mut h_utf16 = OpaqueHandle::NULL;
        // SAFETY: `store`, `utf16_source`, and `h_utf16` are valid pointers.
        let ins16 = unsafe {
            forge_interop_store_insert_utf16(
                store,
                utf16_source.as_ptr(),
                utf16_source.len(),
                &raw mut h_utf16,
            )
        };
        assert_eq!(ins16, ForgeStatusCode::Ok);

        let mut out16 = vec![0_u16; utf16_source.len()];
        // SAFETY: `store` and `out16` are valid aligned pointers.
        let read16 = unsafe {
            forge_interop_store_read_utf16(
                store.cast_const(),
                h_utf16,
                out16.as_mut_ptr(),
                out16.len(),
            )
        };
        assert_eq!(read16, ForgeFfiResult::ok(utf16_source.len()));
        assert_eq!(out16, utf16_source);

        // Take owned UTF-8 buffer and free it via C ABI entry point.
        let mut owned = ForgeOwnedBuffer::EMPTY;
        // SAFETY: `store` and `owned` are valid pointers.
        let take_status =
            unsafe { forge_interop_store_take_owned_utf8(store, h_utf8, &raw mut owned) };
        assert_eq!(take_status, ForgeStatusCode::Ok);
        assert_eq!(owned.len, utf8_text.len());
        // SAFETY: `owned` was produced by `forge_interop_store_take_owned_utf8`.
        assert_eq!(
            unsafe { forge_interop_buffer_free(owned) },
            ForgeStatusCode::Ok
        );

        // Using `h_utf8` after take must return StaleHandle (use-after-free & double-free).
        // SAFETY: `store` is valid.
        let stale_read = unsafe {
            forge_interop_store_read_utf8(
                store.cast_const(),
                h_utf8,
                exact.as_mut_ptr(),
                exact.len(),
            )
        };
        assert_eq!(stale_read.status, ForgeStatusCode::StaleHandle);

        // SAFETY: `store` is valid.
        let double_remove = unsafe { forge_interop_store_remove(store, h_utf8) };
        assert_eq!(double_remove, ForgeStatusCode::StaleHandle);

        // SAFETY: `store` is valid and destroyed once here.
        assert_eq!(
            unsafe { forge_interop_store_destroy(store) },
            ForgeStatusCode::Ok
        );
    }

    #[test]
    fn extern_c_rejects_null_pointers_and_null_handles() {
        // SAFETY: Null pointers are explicitly rejected by every C ABI function.
        unsafe {
            assert_eq!(
                forge_interop_store_destroy(ptr::null_mut()),
                ForgeStatusCode::NullPointer
            );
            assert_eq!(
                forge_interop_store_insert_utf8(
                    ptr::null_mut(),
                    ForgeByteSlice::empty(),
                    ptr::null_mut()
                ),
                ForgeStatusCode::NullPointer
            );
            assert_eq!(
                forge_interop_store_remove(ptr::null_mut(), OpaqueHandle::NULL),
                ForgeStatusCode::NullPointer
            );
            let read_null =
                forge_interop_store_read_utf8(ptr::null(), OpaqueHandle::NULL, ptr::null_mut(), 0);
            assert_eq!(read_null.status, ForgeStatusCode::NullPointer);
        }

        let store = forge_interop_store_create();
        assert!(!store.is_null());
        let mut buf = [0_u8; 8];
        // SAFETY: `store` and `buf` are valid pointers; `OpaqueHandle::NULL` must be rejected.
        let res = unsafe {
            forge_interop_store_read_utf8(
                store.cast_const(),
                OpaqueHandle::NULL,
                buf.as_mut_ptr(),
                buf.len(),
            )
        };
        assert_eq!(res.status, ForgeStatusCode::StaleHandle);
        // SAFETY: `store` is valid and destroyed once here.
        assert_eq!(
            unsafe { forge_interop_store_destroy(store) },
            ForgeStatusCode::Ok
        );
    }

    #[test]
    fn extern_c_rejects_invalid_utf8_utf16_and_bumps_generation_on_reuse() {
        let store = forge_interop_store_create();
        assert!(!store.is_null());

        let mut h = OpaqueHandle::NULL;
        let bad_utf8 = [0xC3_u8, 0x28];
        // SAFETY: `store`, `bad_utf8`, and `h` are valid pointers.
        let s_utf8 = unsafe {
            forge_interop_store_insert_utf8(
                store,
                ForgeByteSlice::from_slice(&bad_utf8),
                &raw mut h,
            )
        };
        assert_eq!(s_utf8, ForgeStatusCode::InvalidUtf8);

        let bad_utf16 = [0xD800_u16];
        // SAFETY: `store`, `bad_utf16`, and `h` are valid aligned pointers.
        let s_utf16 = unsafe {
            forge_interop_store_insert_utf16(store, bad_utf16.as_ptr(), bad_utf16.len(), &raw mut h)
        };
        assert_eq!(s_utf16, ForgeStatusCode::InvalidUtf16);

        // Insert, remove, and re-insert to confirm generation increment rejects stale handle.
        let mut h1 = OpaqueHandle::NULL;
        // SAFETY: Valid store and pointers.
        assert_eq!(
            unsafe {
                forge_interop_store_insert_utf8(
                    store,
                    ForgeByteSlice::from_slice(b"first"),
                    &raw mut h1,
                )
            },
            ForgeStatusCode::Ok
        );
        // SAFETY: Valid store.
        assert_eq!(
            unsafe { forge_interop_store_remove(store, h1) },
            ForgeStatusCode::Ok
        );

        let mut h2 = OpaqueHandle::NULL;
        // SAFETY: Valid store and pointers.
        assert_eq!(
            unsafe {
                forge_interop_store_insert_utf8(
                    store,
                    ForgeByteSlice::from_slice(b"second"),
                    &raw mut h2,
                )
            },
            ForgeStatusCode::Ok
        );
        assert_eq!(h2.index, h1.index);
        assert!(h2.generation > h1.generation);

        let mut out16 = [0_u16; 2];
        // SAFETY: Valid store and output buffer.
        let small16 = unsafe {
            forge_interop_store_read_utf16(store.cast_const(), h2, out16.as_mut_ptr(), out16.len())
        };
        assert_eq!(small16.status, ForgeStatusCode::BufferTooSmall);
        assert_eq!(small16.detail_len, 6);

        // Old handle `h1` pointing to reused slot must fail with StaleHandle.
        // SAFETY: Valid store and output buffer.
        let stale = unsafe {
            forge_interop_store_read_utf16(store.cast_const(), h1, out16.as_mut_ptr(), out16.len())
        };
        assert_eq!(stale.status, ForgeStatusCode::StaleHandle);

        // SAFETY: Destroy store once.
        assert_eq!(
            unsafe { forge_interop_store_destroy(store) },
            ForgeStatusCode::Ok
        );
    }

    #[test]
    #[allow(clippy::panic)]
    fn extern_c_traps_rust_panic_without_unwinding() {
        extern "C" fn panicking_ffi_entry() -> ForgeStatusCode {
            catch_ffi_unwind(|| {
                panic!("simulated Rust panic inside extern \"C\" boundary");
            })
        }

        extern "C" fn panicking_ffi_result_entry() -> ForgeFfiResult {
            catch_ffi_result(|| {
                panic!("simulated Rust panic inside ForgeFfiResult boundary");
            })
        }

        assert_eq!(panicking_ffi_entry(), ForgeStatusCode::PanicTrapped);
        assert_eq!(
            panicking_ffi_result_entry(),
            ForgeFfiResult::err(ForgeStatusCode::PanicTrapped)
        );
    }
}
