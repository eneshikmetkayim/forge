//! Pure-safe `#[repr(C)]` FFI types shared across FORGE C ABI boundaries.

#![forbid(unsafe_code)]

use core::fmt;
use core::ptr;

use forge_foundation::{ErrorCode, ForgeError};
use serde::{Deserialize, Serialize};

use crate::{
    ERR_INTEROP_BUFFER_TOO_SMALL, ERR_INTEROP_CAPACITY_EXCEEDED, ERR_INTEROP_INVALID_ARGUMENT,
    ERR_INTEROP_INVALID_UTF8, ERR_INTEROP_INVALID_UTF16, ERR_INTEROP_NULL_POINTER,
    ERR_INTEROP_PANIC_TRAPPED, ERR_INTEROP_RUNTIME_ERROR, ERR_INTEROP_STALE_HANDLE,
};

/// Stable C ABI status code returned by FORGE `extern "C"` functions.
#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ForgeStatusCode {
    /// Operation completed successfully.
    Ok = 0,
    /// Caller passed an invalid argument (e.g., inconsistent length or misalignment).
    InvalidArgument = 1,
    /// Caller passed a null pointer where a valid pointer was required.
    NullPointer = 2,
    /// Handle was null, out of bounds, stale (use-after-free), or already freed.
    StaleHandle = 3,
    /// Caller-provided output buffer was smaller than the required size.
    BufferTooSmall = 4,
    /// Input byte slice did not contain valid UTF-8.
    InvalidUtf8 = 5,
    /// Input `u16` slice did not contain valid UTF-16.
    InvalidUtf16 = 6,
    /// Underlying runtime or domain error occurred.
    RuntimeError = 7,
    /// A Rust panic was trapped before unwinding across an `extern "C"` boundary.
    PanicTrapped = 8,
    /// A handle table or resource pool reached its configured capacity limit.
    CapacityExceeded = 9,
}

impl ForgeStatusCode {
    /// Returns `true` when this status equals [`ForgeStatusCode::Ok`].
    pub const fn is_ok(self) -> bool {
        matches!(self, Self::Ok)
    }

    /// Returns the stable `u32` discriminant for C callers.
    pub const fn as_u32(self) -> u32 {
        self as u32
    }

    /// Decodes a raw `u32` discriminant into a [`ForgeStatusCode`], if valid.
    pub const fn from_u32(value: u32) -> Option<Self> {
        match value {
            0 => Some(Self::Ok),
            1 => Some(Self::InvalidArgument),
            2 => Some(Self::NullPointer),
            3 => Some(Self::StaleHandle),
            4 => Some(Self::BufferTooSmall),
            5 => Some(Self::InvalidUtf8),
            6 => Some(Self::InvalidUtf16),
            7 => Some(Self::RuntimeError),
            8 => Some(Self::PanicTrapped),
            9 => Some(Self::CapacityExceeded),
            _ => None,
        }
    }

    /// Maps a non-`Ok` status code to its corresponding [`ErrorCode`].
    pub const fn to_error_code(self) -> Option<ErrorCode> {
        match self {
            Self::Ok => None,
            Self::InvalidArgument => Some(ERR_INTEROP_INVALID_ARGUMENT),
            Self::NullPointer => Some(ERR_INTEROP_NULL_POINTER),
            Self::StaleHandle => Some(ERR_INTEROP_STALE_HANDLE),
            Self::BufferTooSmall => Some(ERR_INTEROP_BUFFER_TOO_SMALL),
            Self::InvalidUtf8 => Some(ERR_INTEROP_INVALID_UTF8),
            Self::InvalidUtf16 => Some(ERR_INTEROP_INVALID_UTF16),
            Self::RuntimeError => Some(ERR_INTEROP_RUNTIME_ERROR),
            Self::PanicTrapped => Some(ERR_INTEROP_PANIC_TRAPPED),
            Self::CapacityExceeded => Some(ERR_INTEROP_CAPACITY_EXCEEDED),
        }
    }

    /// Maps a [`ForgeError`] into the closest C ABI [`ForgeStatusCode`].
    pub fn from_error(err: &ForgeError) -> Self {
        let code = err.code();
        if code == ERR_INTEROP_INVALID_ARGUMENT {
            Self::InvalidArgument
        } else if code == ERR_INTEROP_NULL_POINTER {
            Self::NullPointer
        } else if code == ERR_INTEROP_STALE_HANDLE {
            Self::StaleHandle
        } else if code == ERR_INTEROP_BUFFER_TOO_SMALL {
            Self::BufferTooSmall
        } else if code == ERR_INTEROP_INVALID_UTF8 {
            Self::InvalidUtf8
        } else if code == ERR_INTEROP_INVALID_UTF16 {
            Self::InvalidUtf16
        } else if code == ERR_INTEROP_PANIC_TRAPPED {
            Self::PanicTrapped
        } else if code == ERR_INTEROP_CAPACITY_EXCEEDED {
            Self::CapacityExceeded
        } else {
            Self::RuntimeError
        }
    }

    /// Converts a non-`Ok` status code into a structured [`ForgeError`].
    pub fn into_error(self, message: impl Into<String>) -> Option<ForgeError> {
        self.to_error_code()
            .map(|code| ForgeError::new(code, message))
    }
}

impl fmt::Display for ForgeStatusCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let name = match self {
            Self::Ok => "ok",
            Self::InvalidArgument => "invalid_argument",
            Self::NullPointer => "null_pointer",
            Self::StaleHandle => "stale_handle",
            Self::BufferTooSmall => "buffer_too_small",
            Self::InvalidUtf8 => "invalid_utf8",
            Self::InvalidUtf16 => "invalid_utf16",
            Self::RuntimeError => "runtime_error",
            Self::PanicTrapped => "panic_trapped",
            Self::CapacityExceeded => "capacity_exceeded",
        };
        f.write_str(name)
    }
}

/// C ABI return struct pairing a [`ForgeStatusCode`] with a byte/unit length detail.
///
/// On [`ForgeStatusCode::Ok`], `detail_len` holds the number of bytes or UTF-16 code units
/// written into the caller buffer. On [`ForgeStatusCode::BufferTooSmall`], `detail_len`
/// holds the exact buffer length required so the caller can resize and retry.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ForgeFfiResult {
    /// Outcome status code of the FFI operation.
    pub status: ForgeStatusCode,
    /// Written length on success or required length on `BufferTooSmall`.
    pub detail_len: usize,
}

impl ForgeFfiResult {
    /// Constructs a successful [`ForgeFfiResult`] reporting `written_len`.
    pub const fn ok(written_len: usize) -> Self {
        Self {
            status: ForgeStatusCode::Ok,
            detail_len: written_len,
        }
    }

    /// Constructs a failing [`ForgeFfiResult`] with `detail_len = 0`.
    pub const fn err(status: ForgeStatusCode) -> Self {
        Self {
            status,
            detail_len: 0,
        }
    }

    /// Constructs a [`ForgeStatusCode::BufferTooSmall`] result reporting `required_len`.
    pub const fn buffer_too_small(required_len: usize) -> Self {
        Self {
            status: ForgeStatusCode::BufferTooSmall,
            detail_len: required_len,
        }
    }

    /// Returns `true` when `self.status` is [`ForgeStatusCode::Ok`].
    pub const fn is_ok(self) -> bool {
        self.status.is_ok()
    }
}

/// Generational opaque handle passed safely across C ABI boundaries.
///
/// Valid handles allocated by [`crate::HandleTable`] always carry a non-zero `generation`.
/// [`OpaqueHandle::NULL`] (`index = 0, generation = 0`) represents an absent handle.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub struct OpaqueHandle {
    /// Zero-based slot index inside the owning [`crate::HandleTable`].
    pub index: u32,
    /// Monotonic non-zero generation counter guarding against use-after-free.
    pub generation: u32,
}

impl OpaqueHandle {
    /// Sentinel null handle (`index = 0, generation = 0`).
    pub const NULL: Self = Self {
        index: 0,
        generation: 0,
    };

    /// Creates a handle from an explicit `index` and `generation`.
    pub const fn new(index: u32, generation: u32) -> Self {
        Self { index, generation }
    }

    /// Returns `true` if the handle is null (`generation == 0`).
    pub const fn is_null(self) -> bool {
        self.generation == 0
    }
}

/// Borrowed C ABI byte slice descriptor (`ptr`, `len`).
///
/// Ownership remains with the caller for the duration of the FFI call.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ForgeByteSlice {
    /// Pointer to the first byte, or null when `len == 0`.
    pub ptr: *const u8,
    /// Number of valid bytes starting at `ptr`.
    pub len: usize,
}

impl ForgeByteSlice {
    /// Returns an empty [`ForgeByteSlice`] (`ptr = null`, `len = 0`).
    pub const fn empty() -> Self {
        Self {
            ptr: ptr::null(),
            len: 0,
        }
    }

    /// Wraps a Rust byte slice as a borrowed [`ForgeByteSlice`].
    ///
    /// The returned descriptor is only valid while `bytes` remains alive and unmoved.
    pub const fn from_slice(bytes: &[u8]) -> Self {
        if bytes.is_empty() {
            Self::empty()
        } else {
            Self {
                ptr: bytes.as_ptr(),
                len: bytes.len(),
            }
        }
    }

    /// Returns `true` when `len == 0`.
    pub const fn is_empty(self) -> bool {
        self.len == 0
    }
}

/// Borrowed C ABI UTF-8 string view descriptor (`ptr`, `len`).
///
/// Shares the exact two-word `(const uint8_t*, size_t)` layout of [`ForgeByteSlice`]
/// while documenting that the referenced bytes are valid UTF-8 and not NUL-terminated.
/// Ownership remains with the caller for the duration of the FFI call.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ForgeStringView {
    /// Pointer to the first UTF-8 byte, or null when `len == 0`.
    pub ptr: *const u8,
    /// Number of valid UTF-8 bytes starting at `ptr`.
    pub len: usize,
}

impl ForgeStringView {
    /// Returns an empty [`ForgeStringView`] (`ptr = null`, `len = 0`).
    pub const fn empty() -> Self {
        Self {
            ptr: ptr::null(),
            len: 0,
        }
    }

    /// Wraps a Rust `&str` as a borrowed [`ForgeStringView`].
    ///
    /// The returned descriptor is only valid while `text` remains alive and unmoved.
    pub const fn from_str(text: &str) -> Self {
        if text.is_empty() {
            Self::empty()
        } else {
            Self {
                ptr: text.as_ptr(),
                len: text.len(),
            }
        }
    }

    /// Converts this view into a borrowed [`ForgeByteSlice`] with identical `(ptr, len)`.
    pub const fn as_byte_slice(self) -> ForgeByteSlice {
        ForgeByteSlice {
            ptr: self.ptr,
            len: self.len,
        }
    }

    /// Returns `true` when `len == 0`.
    pub const fn is_empty(self) -> bool {
        self.len == 0
    }
}

/// Owned C ABI byte buffer transferred from Rust across an FFI boundary.
///
/// Intentionally does **not** implement `Copy` or `Clone` to prevent accidental
/// double-free. Must be released exactly once via [`crate::free_owned_buffer`] or
/// [`crate::forge_interop_buffer_free`].
#[repr(C)]
#[derive(Debug, PartialEq, Eq)]
pub struct ForgeOwnedBuffer {
    /// Heap pointer allocated by Rust's global allocator, or null when empty.
    pub ptr: *mut u8,
    /// Number of initialized bytes in the buffer.
    pub len: usize,
    /// Total allocated capacity in bytes.
    pub cap: usize,
}

impl ForgeOwnedBuffer {
    /// Empty owned buffer requiring no deallocation.
    pub const EMPTY: Self = Self {
        ptr: ptr::null_mut(),
        len: 0,
        cap: 0,
    };

    /// Returns `true` when `len == 0`.
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }
}

/// Owned C ABI UTF-16 (`u16` code unit) buffer transferred across an FFI boundary.
///
/// Must be released exactly once via [`crate::free_owned_utf16_buffer`] or
/// [`crate::forge_interop_utf16_buffer_free`].
#[repr(C)]
#[derive(Debug, PartialEq, Eq)]
pub struct ForgeOwnedUtf16Buffer {
    /// Heap pointer to `u16` code units allocated by Rust's global allocator, or null when empty.
    pub ptr: *mut u16,
    /// Number of initialized UTF-16 code units.
    pub len: usize,
    /// Total allocated capacity in `u16` code units.
    pub cap: usize,
}

impl ForgeOwnedUtf16Buffer {
    /// Empty owned UTF-16 buffer requiring no deallocation.
    pub const EMPTY: Self = Self {
        ptr: ptr::null_mut(),
        len: 0,
        cap: 0,
    };

    /// Returns `true` when `len == 0`.
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn status_code_round_trip_and_error_mapping() {
        let all = [
            ForgeStatusCode::Ok,
            ForgeStatusCode::InvalidArgument,
            ForgeStatusCode::NullPointer,
            ForgeStatusCode::StaleHandle,
            ForgeStatusCode::BufferTooSmall,
            ForgeStatusCode::InvalidUtf8,
            ForgeStatusCode::InvalidUtf16,
            ForgeStatusCode::RuntimeError,
            ForgeStatusCode::PanicTrapped,
            ForgeStatusCode::CapacityExceeded,
        ];

        for (expected, status) in all.into_iter().enumerate() {
            assert_eq!(usize::try_from(status.as_u32()), Ok(expected));
            assert_eq!(ForgeStatusCode::from_u32(status.as_u32()), Some(status));
            if status == ForgeStatusCode::Ok {
                assert!(status.is_ok());
                assert!(status.to_error_code().is_none());
                assert!(status.into_error("ok").is_none());
            } else {
                assert!(!status.is_ok());
                let err = status.into_error("ffi failure");
                assert!(err.is_some());
                if let Some(err) = err {
                    assert_eq!(ForgeStatusCode::from_error(&err), status);
                }
            }
        }
        assert_eq!(ForgeStatusCode::from_u32(99), None);
    }

    #[test]
    fn opaque_handle_null_and_ffi_result_helpers() {
        assert!(OpaqueHandle::NULL.is_null());
        assert_eq!(OpaqueHandle::default(), OpaqueHandle::NULL);
        assert!(!OpaqueHandle::new(0, 1).is_null());

        let ok = ForgeFfiResult::ok(12);
        assert!(ok.is_ok());
        assert_eq!(ok.detail_len, 12);

        let small = ForgeFfiResult::buffer_too_small(64);
        assert!(!small.is_ok());
        assert_eq!(small.status, ForgeStatusCode::BufferTooSmall);
        assert_eq!(small.detail_len, 64);
    }
}
