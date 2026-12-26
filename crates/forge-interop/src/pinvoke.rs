//! Safe native dynamic library loader and Win64 C ABI P/Invoke dispatcher for **FORGE**.
//!
//! All `unsafe` Win32 dynamic-loading calls (`LoadLibraryW`, `GetProcAddress`, `FreeLibrary`)
//! and C ABI function-pointer invocations are strictly isolated inside this module with
//! explicit `// SAFETY:` invariants, zero-panic unwind guards, and structured
//! [`PInvokeError`] / [`ForgeError`] classification.

#![allow(unsafe_code)]

use core::ffi::c_void;
use core::fmt;
use core::panic::AssertUnwindSafe;
use std::panic::catch_unwind;

use forge_foundation::ForgeError;

use crate::{
    ERR_INTEROP_DLL_NOT_FOUND, ERR_INTEROP_ENTRY_POINT_NOT_FOUND, ERR_INTEROP_INVALID_ARGUMENT,
    ERR_INTEROP_PANIC_TRAPPED, ERR_INTEROP_PINVOKE_UNSUPPORTED,
};

// SAFETY: Function signatures match the documented Windows x64 `kernel32.dll` Win32 ABI
// prototypes (`LoadLibraryW`, `GetProcAddress`, `FreeLibrary`, `GetLastError`).
#[cfg(windows)]
#[link(name = "kernel32")]
unsafe extern "system" {
    fn LoadLibraryW(lp_lib_file_name: *const u16) -> *mut c_void;
    fn GetProcAddress(h_module: *mut c_void, lp_proc_name: *const u8) -> *const c_void;
    fn FreeLibrary(h_module: *mut c_void) -> i32;
    fn GetLastError() -> u32;
}

/// Character-set marshaling and symbol-probing rule for a P/Invoke call.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PInvokeCharSet {
    /// Unspecified character set (ANSI semantics on Windows).
    NotSpec,
    /// Single-byte ANSI / UTF-8 string marshaling and `A` suffix fallback.
    Ansi,
    /// UTF-16LE wide-string marshaling (`LPWSTR`) and `W` suffix probing.
    Unicode,
    /// Platform-selected character set (`Unicode` on Windows).
    Auto,
}

impl PInvokeCharSet {
    /// Returns `true` when strings should be marshaled as UTF-16LE (`LPWSTR`) on Windows.
    pub const fn uses_wide_strings(self) -> bool {
        matches!(self, Self::Unicode | Self::Auto)
    }
}

/// Typed argument marshaled across a native Win64 C ABI P/Invoke call.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PInvokeArg {
    /// 32-bit signed/unsigned integer argument (`int`, `uint`, `short`, `bool`, `char`).
    I32(i32),
    /// 64-bit signed/unsigned integer or pointer-sized argument (`long`, `ulong`, `nint`).
    I64(i64),
    /// Null-terminated UTF-8 / ANSI C string (`LPCSTR`), kept alive for the native call.
    Utf8Z(String),
    /// Null-terminated UTF-16LE wide string (`LPCWSTR`), kept alive for the native call.
    Utf16Z(String),
    /// Explicit null pointer (`NULL`, e.g., managed `null` passed to a `string` parameter).
    NullPtr,
}

/// Expected native C ABI return classification for a P/Invoke call.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PInvokeReturnKind {
    /// Native function returns `void`.
    Void,
    /// Native function returns a 32-bit integer value (`EAX`).
    I32,
    /// Native function returns a 64-bit integer or pointer value (`RAX`).
    I64,
}

/// Typed value returned from a native Win64 C ABI P/Invoke call.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PInvokeValue {
    /// Native `void` return.
    Void,
    /// 32-bit integer return value.
    I32(i32),
    /// 64-bit integer or pointer return value.
    I64(i64),
}

/// Structured P/Invoke loading, symbol resolution, and invocation errors.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PInvokeError {
    /// Native dynamic library could not be loaded (`LoadLibraryW` returned null).
    DllNotFound {
        /// Requested module name.
        module: String,
        /// Win32 `GetLastError()` status code (`0` on non-Windows).
        os_error: u32,
    },
    /// Exported symbol could not be resolved (`GetProcAddress` returned null).
    EntryPointNotFound {
        /// Loaded module name.
        module: String,
        /// Requested entry-point name.
        entry_point: String,
        /// Win32 `GetLastError()` status code (`0` on non-Windows).
        os_error: u32,
    },
    /// Signature arity, argument type, return type, or target platform is unsupported.
    UnsupportedSignature {
        /// Diagnostic explanation.
        reason: String,
    },
    /// Invalid P/Invoke metadata input (e.g., empty name or embedded NUL character).
    InvalidArgument {
        /// Diagnostic explanation.
        reason: String,
    },
    /// A Rust panic was trapped before unwinding across the native boundary.
    PanicTrapped,
}

impl PInvokeError {
    /// Converts this [`PInvokeError`] into a structured [`ForgeError`] in
    /// [`forge_foundation::ErrorDomain::Interop`].
    pub fn into_forge_error(&self) -> ForgeError {
        match self {
            Self::DllNotFound { module, os_error } => ForgeError::new(
                ERR_INTEROP_DLL_NOT_FOUND,
                format!("Unable to load DLL '{module}' or one of its dependencies."),
            )
            .with_context(format!("module={module}, os_error={os_error}")),
            Self::EntryPointNotFound {
                module,
                entry_point,
                os_error,
            } => ForgeError::new(
                ERR_INTEROP_ENTRY_POINT_NOT_FOUND,
                format!("Unable to find an entry point named '{entry_point}' in DLL '{module}'."),
            )
            .with_context(format!(
                "module={module}, entry_point={entry_point}, os_error={os_error}"
            )),
            Self::UnsupportedSignature { reason } => {
                ForgeError::new(ERR_INTEROP_PINVOKE_UNSUPPORTED, reason.clone())
            }
            Self::InvalidArgument { reason } => {
                ForgeError::new(ERR_INTEROP_INVALID_ARGUMENT, reason.clone())
            }
            Self::PanicTrapped => ForgeError::new(
                ERR_INTEROP_PANIC_TRAPPED,
                "Rust panic trapped at P/Invoke boundary",
            ),
        }
    }
}

impl fmt::Display for PInvokeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::DllNotFound { module, os_error } => {
                write!(
                    f,
                    "DllNotFound: unable to load '{module}' (os_error={os_error})"
                )
            }
            Self::EntryPointNotFound {
                module,
                entry_point,
                os_error,
            } => write!(
                f,
                "EntryPointNotFound: unable to find '{entry_point}' in '{module}' (os_error={os_error})"
            ),
            Self::UnsupportedSignature { reason } => write!(f, "UnsupportedSignature: {reason}"),
            Self::InvalidArgument { reason } => write!(f, "InvalidArgument: {reason}"),
            Self::PanicTrapped => f.write_str("PanicTrapped: Rust panic trapped at FFI boundary"),
        }
    }
}

impl std::error::Error for PInvokeError {}

/// RAII handle owning a dynamically loaded native Win32 module (`LoadLibraryW` / `FreeLibrary`).
#[derive(Debug)]
pub struct NativeLibrary {
    module_name: String,
    handle: *mut c_void,
}

impl NativeLibrary {
    /// Loads a native dynamic library by name using Win32 `LoadLibraryW`.
    ///
    /// # Errors
    ///
    /// Returns [`PInvokeError::InvalidArgument`] if `module_name` is empty or contains an
    /// embedded NUL character, [`PInvokeError::DllNotFound`] if the OS cannot load the DLL,
    /// or [`PInvokeError::UnsupportedSignature`] on non-Windows targets.
    pub fn load(module_name: &str) -> Result<Self, PInvokeError> {
        if module_name.is_empty() || module_name.contains('\0') {
            return Err(PInvokeError::InvalidArgument {
                reason: String::from(
                    "P/Invoke module name must be non-empty and contain no NUL characters",
                ),
            });
        }

        #[cfg(windows)]
        {
            let mut wide: Vec<u16> = module_name.encode_utf16().collect();
            wide.push(0);
            // SAFETY: `wide` is a valid, NUL-terminated UTF-16LE buffer that outlives the
            // synchronous `LoadLibraryW` call. A null return is handled safely below.
            let handle = unsafe { LoadLibraryW(wide.as_ptr()) };
            if handle.is_null() {
                // SAFETY: `GetLastError` reads thread-local Win32 error state and has no
                // memory-safety preconditions.
                let os_error = unsafe { GetLastError() };
                return Err(PInvokeError::DllNotFound {
                    module: module_name.to_owned(),
                    os_error,
                });
            }
            Ok(Self {
                module_name: module_name.to_owned(),
                handle,
            })
        }

        #[cfg(not(windows))]
        {
            let _ = module_name;
            Err(PInvokeError::UnsupportedSignature {
                reason: String::from("NativeLibrary Win32 P/Invoke requires Windows x64"),
            })
        }
    }

    /// Returns the requested module name.
    pub fn module_name(&self) -> &str {
        &self.module_name
    }

    /// Resolves an exported native symbol address via `GetProcAddress`, applying `.NET`
    /// `ExactSpelling` and `CharSet` (`A`/`W`) probing rules.
    ///
    /// # Errors
    ///
    /// Returns [`PInvokeError::InvalidArgument`] if `entry_point` is empty or contains NUL,
    /// or [`PInvokeError::EntryPointNotFound`] if no candidate symbol exists in the module.
    pub fn resolve_symbol(
        &self,
        entry_point: &str,
        char_set: PInvokeCharSet,
        exact_spelling: bool,
    ) -> Result<*const c_void, PInvokeError> {
        if entry_point.is_empty() || entry_point.contains('\0') {
            return Err(PInvokeError::InvalidArgument {
                reason: String::from(
                    "P/Invoke entry point name must be non-empty and contain no NUL characters",
                ),
            });
        }

        let candidates: Vec<String> = if exact_spelling {
            vec![entry_point.to_owned()]
        } else {
            match char_set {
                PInvokeCharSet::Unicode | PInvokeCharSet::Auto => {
                    vec![format!("{entry_point}W"), entry_point.to_owned()]
                }
                PInvokeCharSet::Ansi | PInvokeCharSet::NotSpec => {
                    vec![entry_point.to_owned(), format!("{entry_point}A")]
                }
            }
        };

        #[cfg(windows)]
        {
            let mut last_err = 0u32;
            for candidate in &candidates {
                let mut bytes = Vec::with_capacity(candidate.len() + 1);
                bytes.extend_from_slice(candidate.as_bytes());
                bytes.push(0);
                // SAFETY: `self.handle` is a valid loaded HMODULE owned by `self` until
                // `Drop`, and `bytes` is a valid NUL-terminated ASCII/UTF-8 symbol name.
                let proc = unsafe { GetProcAddress(self.handle, bytes.as_ptr()) };
                if !proc.is_null() {
                    return Ok(proc);
                }
                // SAFETY: `GetLastError` reads thread-local Win32 error state.
                last_err = unsafe { GetLastError() };
            }
            Err(PInvokeError::EntryPointNotFound {
                module: self.module_name.clone(),
                entry_point: entry_point.to_owned(),
                os_error: last_err,
            })
        }

        #[cfg(not(windows))]
        {
            let _ = candidates;
            Err(PInvokeError::UnsupportedSignature {
                reason: String::from("NativeLibrary symbol resolution requires Windows x64"),
            })
        }
    }
}

impl Drop for NativeLibrary {
    fn drop(&mut self) {
        #[cfg(windows)]
        if !self.handle.is_null() {
            // SAFETY: `self.handle` was obtained from a successful `LoadLibraryW` call and
            // is freed exactly once here when `NativeLibrary` is dropped.
            let _ = unsafe { FreeLibrary(self.handle) };
            self.handle = core::ptr::null_mut();
        }
    }
}

/// Safe Win64 C ABI P/Invoke dispatcher supporting 0..=4 typed arguments.
#[derive(Debug, Default, Clone, Copy)]
pub struct PInvokeDispatcher;

impl PInvokeDispatcher {
    /// Maximum number of arguments supported by the Phase 6B Win64 register-ABI dispatcher.
    pub const MAX_ARGS: usize = 4;

    /// Loads `module`, resolves `entry_point` (honoring `char_set` and `exact_spelling`),
    /// marshals `args` into Win64 C ABI registers with owned NUL-terminated string buffers
    /// kept alive across the call, invokes the native entry point, and returns the decoded
    /// [`PInvokeValue`].
    ///
    /// Any unexpected Rust panic inside the marshaling/dispatch wrapper is trapped via
    /// [`std::panic::catch_unwind`] and reported as [`PInvokeError::PanicTrapped`].
    ///
    /// # Errors
    ///
    /// Returns a structured [`PInvokeError`] for missing DLLs, missing entry points,
    /// invalid names, or unsupported arity (`> 4` arguments).
    pub fn invoke(
        module: &str,
        entry_point: &str,
        char_set: PInvokeCharSet,
        exact_spelling: bool,
        args: &[PInvokeArg],
        return_kind: PInvokeReturnKind,
    ) -> Result<PInvokeValue, PInvokeError> {
        catch_unwind(AssertUnwindSafe(|| {
            Self::invoke_inner(
                module,
                entry_point,
                char_set,
                exact_spelling,
                args,
                return_kind,
            )
        }))
        .unwrap_or(Err(PInvokeError::PanicTrapped))
    }

    fn invoke_inner(
        module: &str,
        entry_point: &str,
        char_set: PInvokeCharSet,
        exact_spelling: bool,
        args: &[PInvokeArg],
        return_kind: PInvokeReturnKind,
    ) -> Result<PInvokeValue, PInvokeError> {
        if args.len() > Self::MAX_ARGS {
            return Err(PInvokeError::UnsupportedSignature {
                reason: format!(
                    "P/Invoke call `{module}!{entry_point}` has {} arguments; maximum supported is {}",
                    args.len(),
                    Self::MAX_ARGS
                ),
            });
        }

        let library = NativeLibrary::load(module)?;
        let proc_addr = library.resolve_symbol(entry_point, char_set, exact_spelling)?;

        // Keep owned NUL-terminated UTF-8 / UTF-16 buffers pinned in stable heap allocations
        // until AFTER the synchronous native call returns (storing boxed slices ensures their
        // backing data addresses remain invariant for the entire call).
        let mut owned_utf8: Vec<Box<[u8]>> = Vec::with_capacity(args.len());
        let mut owned_utf16: Vec<Box<[u16]>> = Vec::with_capacity(args.len());
        let mut raw_args: [u64; Self::MAX_ARGS] = [0; Self::MAX_ARGS];

        for (slot, arg) in raw_args.iter_mut().zip(args.iter()) {
            *slot = match arg {
                PInvokeArg::I32(v) => i64::from(*v).cast_unsigned(),
                PInvokeArg::I64(v) => v.cast_unsigned(),
                PInvokeArg::NullPtr => 0,
                PInvokeArg::Utf8Z(s) => {
                    let mut buf = Vec::with_capacity(s.len() + 1);
                    buf.extend_from_slice(s.as_bytes());
                    buf.push(0);
                    let boxed = buf.into_boxed_slice();
                    let ptr_val = boxed.as_ptr() as usize as u64;
                    owned_utf8.push(boxed);
                    ptr_val
                }
                PInvokeArg::Utf16Z(s) => {
                    let mut buf: Vec<u16> = s.encode_utf16().collect();
                    buf.push(0);
                    let boxed = buf.into_boxed_slice();
                    let ptr_val = boxed.as_ptr() as usize as u64;
                    owned_utf16.push(boxed);
                    ptr_val
                }
            };
        }

        // SAFETY:
        // - `proc_addr` is a non-null exported function pointer resolved from `library`
        //   which remains loaded for the entire duration of the call.
        // - On Windows x64, `extern "system"` passes the first 4 integer/pointer arguments
        //   in `RCX`, `RDX`, `R8`, `R9` with 32-byte shadow space and returns 32-bit values
        //   in `EAX` or 64-bit values in `RAX`.
        // - Every pointer stored in `raw_args` points into a boxed slice held in
        //   `owned_utf8` or `owned_utf16`, which is not mutated or dropped until after the
        //   call returns.
        let value = unsafe { invoke_win64_raw(proc_addr, &raw_args[..args.len()], return_kind) }?;

        // Explicitly keep buffers and library alive until after the native call completes.
        drop(owned_utf8);
        drop(owned_utf16);
        drop(library);
        Ok(value)
    }
}

/// Invokes a resolved native function pointer on Windows x64 with `0..=4` register arguments.
///
/// # Safety
///
/// - `proc_addr` MUST be a valid, non-null native function pointer compatible with the Win64
///   `extern "system"` ABI for the given argument count, argument payloads, and `return_kind`.
/// - Any pointer argument encoded inside `args` MUST remain valid for the entire call.
#[cfg(all(windows, target_arch = "x86_64"))]
unsafe fn invoke_win64_raw(
    proc_addr: *const c_void,
    args: &[u64],
    return_kind: PInvokeReturnKind,
) -> Result<PInvokeValue, PInvokeError> {
    use core::mem::transmute;

    match (args.len(), return_kind) {
        (0, PInvokeReturnKind::Void) => {
            // SAFETY: Caller guarantees `proc_addr` matches `extern "system" fn()`.
            let f: unsafe extern "system" fn() = unsafe { transmute(proc_addr) };
            // SAFETY: Preconditions upheld by caller.
            unsafe { f() };
            Ok(PInvokeValue::Void)
        }
        (0, PInvokeReturnKind::I32) => {
            // SAFETY: Caller guarantees `proc_addr` matches `extern "system" fn() -> i32`.
            let f: unsafe extern "system" fn() -> i32 = unsafe { transmute(proc_addr) };
            // SAFETY: Preconditions upheld by caller.
            Ok(PInvokeValue::I32(unsafe { f() }))
        }
        (0, PInvokeReturnKind::I64) => {
            // SAFETY: Caller guarantees `proc_addr` matches `extern "system" fn() -> i64`.
            let f: unsafe extern "system" fn() -> i64 = unsafe { transmute(proc_addr) };
            // SAFETY: Preconditions upheld by caller.
            Ok(PInvokeValue::I64(unsafe { f() }))
        }
        (1, PInvokeReturnKind::Void) => {
            // SAFETY: Caller guarantees `proc_addr` matches 1-arg Win64 void ABI.
            let f: unsafe extern "system" fn(u64) = unsafe { transmute(proc_addr) };
            // SAFETY: Preconditions upheld by caller.
            unsafe { f(args[0]) };
            Ok(PInvokeValue::Void)
        }
        (1, PInvokeReturnKind::I32) => {
            // SAFETY: Caller guarantees `proc_addr` matches 1-arg Win64 i32 ABI.
            let f: unsafe extern "system" fn(u64) -> i32 = unsafe { transmute(proc_addr) };
            // SAFETY: Preconditions upheld by caller.
            Ok(PInvokeValue::I32(unsafe { f(args[0]) }))
        }
        (1, PInvokeReturnKind::I64) => {
            // SAFETY: Caller guarantees `proc_addr` matches 1-arg Win64 i64 ABI.
            let f: unsafe extern "system" fn(u64) -> i64 = unsafe { transmute(proc_addr) };
            // SAFETY: Preconditions upheld by caller.
            Ok(PInvokeValue::I64(unsafe { f(args[0]) }))
        }
        (2, PInvokeReturnKind::Void) => {
            // SAFETY: Caller guarantees `proc_addr` matches 2-arg Win64 void ABI.
            let f: unsafe extern "system" fn(u64, u64) = unsafe { transmute(proc_addr) };
            // SAFETY: Preconditions upheld by caller.
            unsafe { f(args[0], args[1]) };
            Ok(PInvokeValue::Void)
        }
        (2, PInvokeReturnKind::I32) => {
            // SAFETY: Caller guarantees `proc_addr` matches 2-arg Win64 i32 ABI.
            let f: unsafe extern "system" fn(u64, u64) -> i32 = unsafe { transmute(proc_addr) };
            // SAFETY: Preconditions upheld by caller.
            Ok(PInvokeValue::I32(unsafe { f(args[0], args[1]) }))
        }
        (2, PInvokeReturnKind::I64) => {
            // SAFETY: Caller guarantees `proc_addr` matches 2-arg Win64 i64 ABI.
            let f: unsafe extern "system" fn(u64, u64) -> i64 = unsafe { transmute(proc_addr) };
            // SAFETY: Preconditions upheld by caller.
            Ok(PInvokeValue::I64(unsafe { f(args[0], args[1]) }))
        }
        (3, PInvokeReturnKind::Void) => {
            // SAFETY: Caller guarantees `proc_addr` matches 3-arg Win64 void ABI.
            let f: unsafe extern "system" fn(u64, u64, u64) = unsafe { transmute(proc_addr) };
            // SAFETY: Preconditions upheld by caller.
            unsafe { f(args[0], args[1], args[2]) };
            Ok(PInvokeValue::Void)
        }
        (3, PInvokeReturnKind::I32) => {
            // SAFETY: Caller guarantees `proc_addr` matches 3-arg Win64 i32 ABI.
            let f: unsafe extern "system" fn(u64, u64, u64) -> i32 =
                unsafe { transmute(proc_addr) };
            // SAFETY: Preconditions upheld by caller.
            Ok(PInvokeValue::I32(unsafe { f(args[0], args[1], args[2]) }))
        }
        (3, PInvokeReturnKind::I64) => {
            // SAFETY: Caller guarantees `proc_addr` matches 3-arg Win64 i64 ABI.
            let f: unsafe extern "system" fn(u64, u64, u64) -> i64 =
                unsafe { transmute(proc_addr) };
            // SAFETY: Preconditions upheld by caller.
            Ok(PInvokeValue::I64(unsafe { f(args[0], args[1], args[2]) }))
        }
        (4, PInvokeReturnKind::Void) => {
            // SAFETY: Caller guarantees `proc_addr` matches 4-arg Win64 void ABI.
            let f: unsafe extern "system" fn(u64, u64, u64, u64) = unsafe { transmute(proc_addr) };
            // SAFETY: Preconditions upheld by caller.
            unsafe { f(args[0], args[1], args[2], args[3]) };
            Ok(PInvokeValue::Void)
        }
        (4, PInvokeReturnKind::I32) => {
            // SAFETY: Caller guarantees `proc_addr` matches 4-arg Win64 i32 ABI.
            let f: unsafe extern "system" fn(u64, u64, u64, u64) -> i32 =
                unsafe { transmute(proc_addr) };
            // SAFETY: Preconditions upheld by caller.
            Ok(PInvokeValue::I32(unsafe {
                f(args[0], args[1], args[2], args[3])
            }))
        }
        (4, PInvokeReturnKind::I64) => {
            // SAFETY: Caller guarantees `proc_addr` matches 4-arg Win64 i64 ABI.
            let f: unsafe extern "system" fn(u64, u64, u64, u64) -> i64 =
                unsafe { transmute(proc_addr) };
            // SAFETY: Preconditions upheld by caller.
            Ok(PInvokeValue::I64(unsafe {
                f(args[0], args[1], args[2], args[3])
            }))
        }
        (other, _) => Err(PInvokeError::UnsupportedSignature {
            reason: format!("unsupported P/Invoke argument count {other}"),
        }),
    }
}

// SAFETY: Non-Windows fallback never dereferences `proc_addr` and always returns an
// `UnsupportedSignature` error.
#[cfg(not(all(windows, target_arch = "x86_64")))]
unsafe fn invoke_win64_raw(
    _proc_addr: *const c_void,
    _args: &[u64],
    _return_kind: PInvokeReturnKind,
) -> Result<PInvokeValue, PInvokeError> {
    Err(PInvokeError::UnsupportedSignature {
        reason: String::from("Win64 P/Invoke dispatcher is only supported on Windows x86_64"),
    })
}

#[cfg(test)]
mod tests {
    use forge_foundation::ErrorDomain;

    use super::*;

    #[test]
    fn invokes_real_kernel32_muldiv_lstrlen_and_get_current_process_id() -> Result<(), PInvokeError>
    {
        // MulDiv(10, 20, 4) == 50
        let mul = PInvokeDispatcher::invoke(
            "kernel32.dll",
            "MulDiv",
            PInvokeCharSet::NotSpec,
            true,
            &[PInvokeArg::I32(10), PInvokeArg::I32(20), PInvokeArg::I32(4)],
            PInvokeReturnKind::I32,
        )?;
        assert_eq!(mul, PInvokeValue::I32(50));

        // lstrlenW("FORGE") == 5 (exact spelling)
        let wlen = PInvokeDispatcher::invoke(
            "kernel32.dll",
            "lstrlenW",
            PInvokeCharSet::Unicode,
            true,
            &[PInvokeArg::Utf16Z(String::from("FORGE"))],
            PInvokeReturnKind::I32,
        )?;
        assert_eq!(wlen, PInvokeValue::I32(5));

        // lstrlen("FORGE 2026") with CharSet::Unicode & exact_spelling=false -> probes lstrlenW
        let wlen_auto = PInvokeDispatcher::invoke(
            "kernel32.dll",
            "lstrlen",
            PInvokeCharSet::Unicode,
            false,
            &[PInvokeArg::Utf16Z(String::from("FORGE 2026"))],
            PInvokeReturnKind::I32,
        )?;
        assert_eq!(wlen_auto, PInvokeValue::I32(10));

        // lstrlenA("FORGE") == 5
        let alen = PInvokeDispatcher::invoke(
            "kernel32.dll",
            "lstrlenA",
            PInvokeCharSet::Ansi,
            true,
            &[PInvokeArg::Utf8Z(String::from("FORGE"))],
            PInvokeReturnKind::I32,
        )?;
        assert_eq!(alen, PInvokeValue::I32(5));

        // GetCurrentProcessId() > 0 and matches std::process::id()
        let pid_val = PInvokeDispatcher::invoke(
            "kernel32.dll",
            "GetCurrentProcessId",
            PInvokeCharSet::NotSpec,
            true,
            &[],
            PInvokeReturnKind::I32,
        )?;
        match pid_val {
            PInvokeValue::I32(pid) => {
                assert!(pid > 0);
                assert_eq!(pid.cast_unsigned(), std::process::id());
            }
            other => {
                return Err(PInvokeError::UnsupportedSignature {
                    reason: format!("unexpected return variant {other:?}"),
                });
            }
        }
        Ok(())
    }

    #[test]
    fn reports_dll_not_found_entry_point_not_found_and_unsupported_arity() {
        let missing_dll = PInvokeDispatcher::invoke(
            "forge_definitely_missing_library_99999.dll",
            "Foo",
            PInvokeCharSet::NotSpec,
            true,
            &[],
            PInvokeReturnKind::I32,
        );
        assert!(matches!(missing_dll, Err(PInvokeError::DllNotFound { .. })));
        if let Err(err) = missing_dll {
            let fe = err.into_forge_error();
            assert_eq!(fe.domain(), ErrorDomain::Interop);
            assert_eq!(fe.code(), ERR_INTEROP_DLL_NOT_FOUND);
        }

        let missing_sym = PInvokeDispatcher::invoke(
            "kernel32.dll",
            "ForgeDefinitelyNonExistentKernel32Export_99999",
            PInvokeCharSet::Unicode,
            false,
            &[],
            PInvokeReturnKind::I32,
        );
        assert!(matches!(
            missing_sym,
            Err(PInvokeError::EntryPointNotFound { .. })
        ));
        if let Err(err) = missing_sym {
            let fe = err.into_forge_error();
            assert_eq!(fe.domain(), ErrorDomain::Interop);
            assert_eq!(fe.code(), ERR_INTEROP_ENTRY_POINT_NOT_FOUND);
        }

        // > 4 arguments must be rejected deterministically with UnsupportedSignature (never UB).
        let too_many = PInvokeDispatcher::invoke(
            "kernel32.dll",
            "MulDiv",
            PInvokeCharSet::NotSpec,
            true,
            &[
                PInvokeArg::I32(1),
                PInvokeArg::I32(2),
                PInvokeArg::I32(3),
                PInvokeArg::I32(4),
                PInvokeArg::I32(5),
            ],
            PInvokeReturnKind::I32,
        );
        assert!(matches!(
            too_many,
            Err(PInvokeError::UnsupportedSignature { .. })
        ));
        if let Err(err) = too_many {
            let fe = err.into_forge_error();
            assert_eq!(fe.domain(), ErrorDomain::Interop);
            assert_eq!(fe.code(), ERR_INTEROP_PINVOKE_UNSUPPORTED);
        }

        // Embedded NUL or empty names rejected cleanly.
        assert!(matches!(
            NativeLibrary::load(""),
            Err(PInvokeError::InvalidArgument { .. })
        ));
        assert!(matches!(
            NativeLibrary::load("kernel32\0.dll"),
            Err(PInvokeError::InvalidArgument { .. })
        ));
    }
}
