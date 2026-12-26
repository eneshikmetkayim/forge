//! Strict W^X (`PAGE_READWRITE` -> `PAGE_EXECUTE_READ`) executable code memory and
//! Windows x64 SEH dynamic unwind table registration (`RtlAddFunctionTable` /
//! `RtlDeleteFunctionTable` / `RtlLookupFunctionEntry`).
//!
//! # Security Invariants
//!
//! - **Zero RWX:** `PAGE_EXECUTE_READWRITE` (`0x40`) is NEVER requested or used.
//! - **Two-Phase Lifecycle:** Machine code and PE32+ `UNWIND_INFO` metadata are written
//!   exclusively into a [`WritableCodeBuffer`] mapped `PAGE_READWRITE`, then atomically
//!   transitioned to `PAGE_EXECUTE_READ` via [`WritableCodeBuffer::seal`] followed by
//!   `FlushInstructionCache` and optional `RtlAddFunctionTable`.
//! - **Safe Teardown Order:** Dropping an [`ExecutableCodeRegion`] ALWAYS unregisters its
//!   dynamic SEH function table via `RtlDeleteFunctionTable` BEFORE releasing virtual
//!   memory via `VirtualFree(..., 0, MEM_RELEASE)`.

use crate::error::{PLATFORM_CODE_JIT_MEM, platform_message};

/// Page granularity used for W^X virtual memory allocations on Windows x64 (4 KiB).
pub const JIT_PAGE_SIZE: usize = 4096;

/// Unwind registration descriptor for a single compiled function inside a JIT code region.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnwindFunctionSpec {
    /// Byte offset from the start of the executable code region where the function begins.
    pub begin_offset: u32,
    /// Byte offset from the start of the executable code region where the function ends
    /// (exclusive; must be strictly greater than `begin_offset`).
    pub end_offset: u32,
    /// Encoded PE32+ x64 `UNWIND_INFO` bytes matching the function's prologue.
    pub unwind_info: Vec<u8>,
}

/// Collection of Windows x64 SEH unwind descriptors to register when sealing a JIT code
/// region via [`WritableCodeBuffer::seal`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct UnwindRegistrationSpec {
    /// Per-function unwind descriptors (must be non-overlapping and within written code).
    pub functions: Vec<UnwindFunctionSpec>,
}

impl UnwindRegistrationSpec {
    /// Creates an [`UnwindRegistrationSpec`] containing a single function descriptor.
    pub fn single(begin_offset: u32, end_offset: u32, unwind_info: Vec<u8>) -> Self {
        Self {
            functions: vec![UnwindFunctionSpec {
                begin_offset,
                end_offset,
                unwind_info,
            }],
        }
    }

    /// Creates an [`UnwindRegistrationSpec`] from a list of function descriptors.
    pub const fn new(functions: Vec<UnwindFunctionSpec>) -> Self {
        Self { functions }
    }
}

/// Writable, non-executable (`PAGE_READWRITE`) page-aligned code staging buffer.
///
/// Dropping a [`WritableCodeBuffer`] without sealing cleanly releases its virtual memory
/// via `VirtualFree`.
#[derive(Debug)]
pub struct WritableCodeBuffer {
    raw: ffi::RawWritableBuffer,
    written: usize,
}

impl WritableCodeBuffer {
    /// Allocates a page-aligned `PAGE_READWRITE` buffer capable of holding at least
    /// `min_size` bytes.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`](forge_foundation::ForgeError) in
    /// [`ErrorDomain::Platform`](forge_foundation::ErrorDomain::Platform) if `min_size` is
    /// zero, overflows page alignment, or `VirtualAlloc` fails.
    pub fn allocate(min_size: usize) -> forge_foundation::Result<Self> {
        if min_size == 0 {
            return Err(platform_message(
                PLATFORM_CODE_JIT_MEM,
                "WritableCodeBuffer::allocate",
                "JIT code buffer allocation size must be greater than zero",
            ));
        }
        let alloc_size = align_up(min_size, JIT_PAGE_SIZE)?;
        let raw = ffi::RawWritableBuffer::allocate(alloc_size)?;
        Ok(Self { raw, written: 0 })
    }

    /// Returns the total page-aligned byte capacity of the underlying `PAGE_READWRITE`
    /// allocation.
    pub const fn capacity(&self) -> usize {
        self.raw.capacity()
    }

    /// Returns the number of machine-code bytes currently written into this buffer.
    pub const fn len(&self) -> usize {
        self.written
    }

    /// Returns `true` if no machine-code bytes have been written yet.
    pub const fn is_empty(&self) -> bool {
        self.written == 0
    }

    /// Returns an immutable slice over the entire allocated `PAGE_READWRITE` buffer.
    pub fn as_slice(&self) -> &[u8] {
        self.raw.as_slice()
    }

    /// Returns a mutable slice over the entire allocated `PAGE_READWRITE` buffer.
    pub fn as_mut_slice(&mut self) -> &mut [u8] {
        self.raw.as_mut_slice()
    }

    /// Copies `code` bytes into the beginning of this staging buffer and records `len()`.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`](forge_foundation::ForgeError) in
    /// [`ErrorDomain::Platform`](forge_foundation::ErrorDomain::Platform) if `code` is empty
    /// or exceeds [`Self::capacity`].
    pub fn write_code(&mut self, code: &[u8]) -> forge_foundation::Result<()> {
        if code.is_empty() {
            return Err(platform_message(
                PLATFORM_CODE_JIT_MEM,
                "WritableCodeBuffer::write_code",
                "machine code payload must not be empty",
            ));
        }
        if code.len() > self.capacity() {
            return Err(platform_message(
                PLATFORM_CODE_JIT_MEM,
                "WritableCodeBuffer::write_code",
                format!(
                    "machine code length ({}) exceeds buffer capacity ({})",
                    code.len(),
                    self.capacity()
                ),
            ));
        }
        self.raw.as_mut_slice()[..code.len()].copy_from_slice(code);
        self.written = code.len();
        Ok(())
    }

    /// Seals this staging buffer into an immutable, executable (`PAGE_EXECUTE_READ`)
    /// [`ExecutableCodeRegion`], flushes the CPU instruction cache, and optionally
    /// registers Windows x64 SEH unwind tables via `RtlAddFunctionTable`.
    ///
    /// The `UNWIND_INFO` payloads and `IMAGE_RUNTIME_FUNCTION_ENTRY` table are embedded
    /// inside the sealed `PAGE_EXECUTE_READ` region so all pointers remain valid until the
    /// returned [`ExecutableCodeRegion`] is dropped.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`](forge_foundation::ForgeError) in
    /// [`ErrorDomain::Platform`](forge_foundation::ErrorDomain::Platform) if no code has
    /// been written, any unwind descriptor is invalid or out of bounds, `VirtualProtect`
    /// fails, `FlushInstructionCache` fails, or `RtlAddFunctionTable` fails.
    pub fn seal(
        self,
        unwind_spec: Option<&UnwindRegistrationSpec>,
    ) -> forge_foundation::Result<ExecutableCodeRegion> {
        let code_len = self.written;
        if code_len == 0 {
            return Err(platform_message(
                PLATFORM_CODE_JIT_MEM,
                "WritableCodeBuffer::seal",
                "cannot seal an empty code buffer; write machine code first",
            ));
        }

        let validated_funcs = match unwind_spec {
            Some(spec) if !spec.functions.is_empty() => {
                validate_and_sort_unwind_specs(&spec.functions, code_len)?
            }
            _ => Vec::new(),
        };

        let raw_exec = ffi::seal_buffer(self.raw, code_len, &validated_funcs)?;
        Ok(ExecutableCodeRegion { raw: raw_exec })
    }
}

/// Sealed, immutable, strictly W^X (`PAGE_EXECUTE_READ`) executable code region with
/// optional registered Windows x64 SEH unwind table.
///
/// On [`Drop`], any registered SEH function table is unregistered via
/// `RtlDeleteFunctionTable` strictly BEFORE releasing virtual memory via `VirtualFree`.
#[derive(Debug)]
pub struct ExecutableCodeRegion {
    raw: ffi::RawExecutableRegion,
}

impl ExecutableCodeRegion {
    /// Returns the base virtual address of the executable machine code region.
    pub fn code_addr(&self) -> usize {
        self.raw.code_addr()
    }

    /// Returns the byte length of the executable machine code payload.
    pub const fn code_len(&self) -> usize {
        self.raw.code_len()
    }

    /// Returns the total page-aligned virtual allocation size in bytes.
    pub const fn alloc_size(&self) -> usize {
        self.raw.alloc_size()
    }

    /// Returns `true` if a Windows x64 SEH function table is actively registered for this
    /// region via `RtlAddFunctionTable`.
    pub const fn has_registered_unwind_table(&self) -> bool {
        self.raw.has_registered_unwind_table()
    }

    /// Queries the OS page protection (`VirtualQuery`) for this region and returns `true`
    /// strictly iff the page protection is `PAGE_EXECUTE_READ` (not writable / not RWX).
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`](forge_foundation::ForgeError) in
    /// [`ErrorDomain::Platform`](forge_foundation::ErrorDomain::Platform) if `VirtualQuery`
    /// fails.
    pub fn is_execute_read_only(&self) -> forge_foundation::Result<bool> {
        self.raw.is_execute_read_only()
    }

    /// Queries Windows OS SEH tables (`RtlLookupFunctionEntry`) for `code_addr() + offset`.
    pub fn lookup_unwind_entry_at(&self, offset: usize) -> bool {
        self.code_addr()
            .checked_add(offset)
            .is_some_and(lookup_registered_function)
    }
}

/// Queries the Windows x64 OS unwind dispatcher (`RtlLookupFunctionEntry`) to check
/// whether an active `RUNTIME_FUNCTION` entry is registered covering instruction pointer
/// `pc`.
pub fn lookup_registered_function(pc: usize) -> bool {
    ffi::lookup_registered_function(pc)
}

fn align_up(value: usize, align: usize) -> forge_foundation::Result<usize> {
    let mask = align.saturating_sub(1);
    value.checked_add(mask).map(|v| v & !mask).ok_or_else(|| {
        platform_message(
            PLATFORM_CODE_JIT_MEM,
            "align_up",
            format!("alignment overflow for value={value}, align={align}"),
        )
    })
}

fn validate_and_sort_unwind_specs(
    funcs: &[UnwindFunctionSpec],
    code_len: usize,
) -> forge_foundation::Result<Vec<UnwindFunctionSpec>> {
    let mut sorted = funcs.to_vec();
    sorted.sort_by_key(|f| (f.begin_offset, f.end_offset));

    let code_len_u32 = u32::try_from(code_len).map_err(|_| {
        platform_message(
            PLATFORM_CODE_JIT_MEM,
            "UnwindRegistrationSpec",
            "JIT code region length exceeds u32::MAX",
        )
    })?;

    let mut prev_end = 0u32;
    for (idx, func) in sorted.iter().enumerate() {
        if func.begin_offset >= func.end_offset {
            return Err(platform_message(
                PLATFORM_CODE_JIT_MEM,
                "UnwindRegistrationSpec",
                format!(
                    "unwind function #{idx} has invalid range [{}..{})",
                    func.begin_offset, func.end_offset
                ),
            ));
        }
        if func.end_offset > code_len_u32 {
            return Err(platform_message(
                PLATFORM_CODE_JIT_MEM,
                "UnwindRegistrationSpec",
                format!(
                    "unwind function #{idx} end_offset ({}) exceeds code length ({code_len_u32})",
                    func.end_offset
                ),
            ));
        }
        if idx > 0 && func.begin_offset < prev_end {
            return Err(platform_message(
                PLATFORM_CODE_JIT_MEM,
                "UnwindRegistrationSpec",
                format!(
                    "unwind function #{idx} overlaps previous entry (begin={} < prev_end={prev_end})",
                    func.begin_offset
                ),
            ));
        }
        if func.unwind_info.len() < 4 {
            return Err(platform_message(
                PLATFORM_CODE_JIT_MEM,
                "UnwindRegistrationSpec",
                format!(
                    "unwind function #{idx} UNWIND_INFO must be at least 4 bytes (got {})",
                    func.unwind_info.len()
                ),
            ));
        }
        prev_end = func.end_offset;
    }

    Ok(sorted)
}

#[allow(unsafe_code)]
mod ffi {
    use core::ffi::c_void;
    use core::mem::{ManuallyDrop, size_of};
    use core::ptr::NonNull;
    use core::slice;

    use windows::Win32::System::Diagnostics::Debug::{
        FlushInstructionCache, IMAGE_RUNTIME_FUNCTION_ENTRY, IMAGE_RUNTIME_FUNCTION_ENTRY_0,
        RtlAddFunctionTable, RtlDeleteFunctionTable, RtlLookupFunctionEntry,
    };
    use windows::Win32::System::Memory::{
        MEM_COMMIT, MEM_RELEASE, MEM_RESERVE, MEMORY_BASIC_INFORMATION, PAGE_EXECUTE_READ,
        PAGE_PROTECTION_FLAGS, PAGE_READWRITE, VirtualAlloc, VirtualFree, VirtualProtect,
        VirtualQuery,
    };
    use windows::Win32::System::Threading::GetCurrentProcess;

    use super::{JIT_PAGE_SIZE, UnwindFunctionSpec, align_up};
    use crate::error::{PLATFORM_CODE_JIT_MEM, from_windows_error, platform_message};

    #[derive(Debug)]
    pub(super) struct RawWritableBuffer {
        base: NonNull<u8>,
        capacity: usize,
    }

    // SAFETY: `RawWritableBuffer` has exclusive ownership of its `VirtualAlloc` region and
    // is never shared concurrently across threads without Rust's standard `&mut` / `Send`
    // guarantees.
    unsafe impl Send for RawWritableBuffer {}

    impl RawWritableBuffer {
        pub(super) fn allocate(alloc_size: usize) -> forge_foundation::Result<Self> {
            // SAFETY: Requesting a fresh private commit+reserve allocation with strictly
            // non-executable `PAGE_READWRITE` protection (never RWX). Null return is checked
            // immediately.
            let ptr =
                unsafe { VirtualAlloc(None, alloc_size, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE) };
            let Some(base) = NonNull::new(ptr.cast::<u8>()) else {
                return Err(from_windows_error(
                    PLATFORM_CODE_JIT_MEM,
                    "VirtualAlloc(PAGE_READWRITE)",
                    windows_core::Error::from_thread(),
                ));
            };
            Ok(Self {
                base,
                capacity: alloc_size,
            })
        }

        pub(super) const fn capacity(&self) -> usize {
            self.capacity
        }

        pub(super) fn as_slice(&self) -> &[u8] {
            // SAFETY: `self.base` points to a valid committed `PAGE_READWRITE` allocation of
            // `self.capacity` zero-initialized bytes owned exclusively by `self`.
            unsafe { slice::from_raw_parts(self.base.as_ptr(), self.capacity) }
        }

        pub(super) fn as_mut_slice(&mut self) -> &mut [u8] {
            // SAFETY: `self.base` points to a valid committed `PAGE_READWRITE` allocation of
            // `self.capacity` bytes with exclusive `&mut self` access.
            unsafe { slice::from_raw_parts_mut(self.base.as_ptr(), self.capacity) }
        }
    }

    impl Drop for RawWritableBuffer {
        fn drop(&mut self) {
            // SAFETY: `self.base` was returned by `VirtualAlloc(..., MEM_COMMIT | MEM_RESERVE, ...)`
            // and is freed exactly once with `dwSize = 0` and `MEM_RELEASE`.
            unsafe {
                let _ = VirtualFree(self.base.as_ptr().cast::<c_void>(), 0, MEM_RELEASE);
            }
        }
    }

    #[derive(Debug)]
    pub(super) struct RawExecutableRegion {
        base: NonNull<u8>,
        alloc_size: usize,
        code_len: usize,
        runtime_table: Option<NonNull<IMAGE_RUNTIME_FUNCTION_ENTRY>>,
    }

    // SAFETY: `RawExecutableRegion` owns an immutable `PAGE_EXECUTE_READ` memory region and
    // its registered OS SEH table. Shared read/execute access across threads is race-free,
    // and `Drop` requires exclusive ownership (`&mut self`).
    unsafe impl Send for RawExecutableRegion {}
    // SAFETY: Sealed `PAGE_EXECUTE_READ` memory is strictly immutable after `seal_buffer`.
    unsafe impl Sync for RawExecutableRegion {}

    impl RawExecutableRegion {
        pub(super) fn code_addr(&self) -> usize {
            self.base.as_ptr().addr()
        }

        pub(super) const fn code_len(&self) -> usize {
            self.code_len
        }

        pub(super) const fn alloc_size(&self) -> usize {
            self.alloc_size
        }

        pub(super) const fn has_registered_unwind_table(&self) -> bool {
            self.runtime_table.is_some()
        }

        pub(super) fn is_execute_read_only(&self) -> forge_foundation::Result<bool> {
            let mut mbi = MEMORY_BASIC_INFORMATION::default();
            // SAFETY: `self.base` points to our live `VirtualAlloc` region and `mbi` is a
            // valid stack-allocated output struct of exact size `size_of::<MEMORY_BASIC_INFORMATION>()`.
            let written = unsafe {
                VirtualQuery(
                    Some(self.base.as_ptr().cast::<c_void>()),
                    &raw mut mbi,
                    size_of::<MEMORY_BASIC_INFORMATION>(),
                )
            };
            if written == 0 {
                return Err(from_windows_error(
                    PLATFORM_CODE_JIT_MEM,
                    "VirtualQuery",
                    windows_core::Error::from_thread(),
                ));
            }
            Ok(mbi.Protect == PAGE_EXECUTE_READ)
        }
    }

    impl Drop for RawExecutableRegion {
        fn drop(&mut self) {
            if let Some(table_ptr) = self.runtime_table.take() {
                // SAFETY: `table_ptr` was previously registered with `RtlAddFunctionTable`
                // and still points into our live `PAGE_EXECUTE_READ` allocation. We MUST
                // unregister it BEFORE calling `VirtualFree` below so the OS unwind table
                // never holds a dangling pointer.
                unsafe {
                    let _ = RtlDeleteFunctionTable(table_ptr.as_ptr());
                }
            }
            // SAFETY: `self.base` was allocated via `VirtualAlloc(..., MEM_COMMIT | MEM_RESERVE, ...)`
            // and is no longer referenced by any OS unwind table.
            unsafe {
                let _ = VirtualFree(self.base.as_ptr().cast::<c_void>(), 0, MEM_RELEASE);
            }
        }
    }

    #[allow(clippy::too_many_lines)]
    pub(super) fn seal_buffer(
        buffer: RawWritableBuffer,
        code_len: usize,
        unwind_funcs: &[UnwindFunctionSpec],
    ) -> forge_foundation::Result<RawExecutableRegion> {
        let layout = compute_region_layout(code_len, unwind_funcs)?;

        // Reuse the existing RW allocation if it already fits code + unwind metadata;
        // otherwise stage into a larger RW allocation and drop the smaller RW buffer.
        let mut target = if layout.total_bytes <= buffer.capacity {
            buffer
        } else {
            let alloc_size = align_up(layout.total_bytes, JIT_PAGE_SIZE)?;
            let mut grown = RawWritableBuffer::allocate(alloc_size)?;
            grown.as_mut_slice()[..code_len].copy_from_slice(&buffer.as_slice()[..code_len]);
            drop(buffer);
            grown
        };

        let table_info = if unwind_funcs.is_empty() {
            None
        } else {
            let slice = target.as_mut_slice();
            let mut entries = Vec::with_capacity(unwind_funcs.len());
            for (func, &unwind_offset) in unwind_funcs.iter().zip(layout.unwind_offsets.iter()) {
                let end = unwind_offset + func.unwind_info.len();
                slice[unwind_offset..end].copy_from_slice(&func.unwind_info);
                let unwind_rva = u32::try_from(unwind_offset).map_err(|_| {
                    platform_message(
                        PLATFORM_CODE_JIT_MEM,
                        "seal_buffer",
                        "UNWIND_INFO RVA exceeds u32::MAX",
                    )
                })?;
                entries.push(IMAGE_RUNTIME_FUNCTION_ENTRY {
                    BeginAddress: func.begin_offset,
                    EndAddress: func.end_offset,
                    Anonymous: IMAGE_RUNTIME_FUNCTION_ENTRY_0 {
                        UnwindInfoAddress: unwind_rva,
                    },
                });
            }

            let table_offset = layout.table_offset;
            let entry_bytes_len = entries.len() * size_of::<IMAGE_RUNTIME_FUNCTION_ENTRY>();
            // Write each `IMAGE_RUNTIME_FUNCTION_ENTRY` as 3 little-endian u32s so we stay
            // completely free of unaligned pointer casts in safe slice indexing.
            for (idx, entry) in entries.iter().enumerate() {
                let off = table_offset + idx * size_of::<IMAGE_RUNTIME_FUNCTION_ENTRY>();
                // SAFETY: We constructed `entry.Anonymous` with `UnwindInfoAddress` above.
                let unwind_rva = unsafe { entry.Anonymous.UnwindInfoAddress };
                slice[off..off + 4].copy_from_slice(&entry.BeginAddress.to_le_bytes());
                slice[off + 4..off + 8].copy_from_slice(&entry.EndAddress.to_le_bytes());
                slice[off + 8..off + 12].copy_from_slice(&unwind_rva.to_le_bytes());
            }

            debug_assert_eq!(entry_bytes_len, entries.len() * 12);
            Some((table_offset, entries.len()))
        };

        // Transition strictly from `PAGE_READWRITE` -> `PAGE_EXECUTE_READ` (W^X enforced!).
        let mut old_protect = PAGE_PROTECTION_FLAGS(0);
        // SAFETY: `target.base` is a valid `VirtualAlloc` base pointer covering `target.capacity`
        // bytes, transitioning strictly to non-writable `PAGE_EXECUTE_READ`.
        unsafe {
            VirtualProtect(
                target.base.as_ptr().cast::<c_void>(),
                target.capacity,
                PAGE_EXECUTE_READ,
                &raw mut old_protect,
            )
        }
        .map_err(|err| {
            from_windows_error(
                PLATFORM_CODE_JIT_MEM,
                "VirtualProtect(PAGE_EXECUTE_READ)",
                err,
            )
        })?;

        // Flush CPU instruction cache after transitioning to RX.
        // SAFETY: `GetCurrentProcess()` returns the current-process pseudo-handle and
        // `target.base..target.base + target.capacity` is our committed executable region.
        unsafe {
            FlushInstructionCache(
                GetCurrentProcess(),
                Some(target.base.as_ptr().cast::<c_void>()),
                target.capacity,
            )
        }
        .map_err(|err| from_windows_error(PLATFORM_CODE_JIT_MEM, "FlushInstructionCache", err))?;

        // Transfer ownership of the `VirtualAlloc` region before SEH registration so any
        // error path cleanly releases the memory via `Drop`.
        let md = ManuallyDrop::new(target);
        let mut region = RawExecutableRegion {
            base: md.base,
            alloc_size: md.capacity,
            code_len,
            runtime_table: None,
        };

        if let Some((table_offset, entry_count)) = table_info {
            // SAFETY: `region.base` is page-aligned (4096 bytes) from `VirtualAlloc` and
            // `table_offset` is 8-byte aligned (`>= align_of::<IMAGE_RUNTIME_FUNCTION_ENTRY>()`),
            // strictly within `region.alloc_size`, containing `entry_count` valid entries.
            #[allow(clippy::cast_ptr_alignment)]
            let table_ptr = unsafe {
                region
                    .base
                    .as_ptr()
                    .add(table_offset)
                    .cast::<IMAGE_RUNTIME_FUNCTION_ENTRY>()
            };
            let table_slice =
                // SAFETY: `table_ptr` is non-null, properly aligned (8-byte >= 4-byte align),
                // and points to `entry_count` initialized `IMAGE_RUNTIME_FUNCTION_ENTRY` values
                // that remain immutable for the entire lifetime of `region`.
                unsafe { slice::from_raw_parts(table_ptr, entry_count) };

            let base_addr = region.base.as_ptr() as usize as u64;
            // SAFETY: `table_slice` resides inside `region` (which stays allocated until
            // `RtlDeleteFunctionTable` runs in `RawExecutableRegion::drop`), and all RVAs
            // are relative to `base_addr`.
            let registered = unsafe { RtlAddFunctionTable(table_slice, base_addr) };
            if registered == 0 {
                return Err(platform_message(
                    PLATFORM_CODE_JIT_MEM,
                    "RtlAddFunctionTable",
                    "Windows RtlAddFunctionTable returned FALSE (0)",
                ));
            }
            region.runtime_table = NonNull::new(table_ptr);
        }

        Ok(region)
    }

    pub(super) fn lookup_registered_function(pc: usize) -> bool {
        let mut image_base: u64 = 0;
        // SAFETY: `RtlLookupFunctionEntry` safely inspects the process's dynamic and static
        // x64 function tables for any `u64` control PC without dereferencing `pc`.
        let entry = unsafe { RtlLookupFunctionEntry(pc as u64, &raw mut image_base, None) };
        !entry.is_null()
    }

    struct RegionLayout {
        unwind_offsets: Vec<usize>,
        table_offset: usize,
        total_bytes: usize,
    }

    fn compute_region_layout(
        code_len: usize,
        unwind_funcs: &[UnwindFunctionSpec],
    ) -> forge_foundation::Result<RegionLayout> {
        let mut cursor = align_up(code_len, 4)?;
        let mut unwind_offsets = Vec::with_capacity(unwind_funcs.len());
        for func in unwind_funcs {
            cursor = align_up(cursor, 4)?;
            unwind_offsets.push(cursor);
            cursor = cursor.checked_add(func.unwind_info.len()).ok_or_else(|| {
                platform_message(
                    PLATFORM_CODE_JIT_MEM,
                    "compute_region_layout",
                    "UNWIND_INFO layout size overflow",
                )
            })?;
        }
        let table_offset = align_up(cursor, 8)?;
        let table_bytes = unwind_funcs
            .len()
            .checked_mul(size_of::<IMAGE_RUNTIME_FUNCTION_ENTRY>())
            .ok_or_else(|| {
                platform_message(
                    PLATFORM_CODE_JIT_MEM,
                    "compute_region_layout",
                    "RUNTIME_FUNCTION table size overflow",
                )
            })?;
        let total_bytes = table_offset.checked_add(table_bytes).ok_or_else(|| {
            platform_message(
                PLATFORM_CODE_JIT_MEM,
                "compute_region_layout",
                "total executable region size overflow",
            )
        })?;
        Ok(RegionLayout {
            unwind_offsets,
            table_offset,
            total_bytes,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Minimal valid PE32+ `UNWIND_INFO` for a leaf/frame-less function (`Version=1`,
    /// `Flags=0`, `SizeOfProlog=0`, `CountOfCodes=0`, `FrameReg=0`, `FrameOffset=0`).
    fn minimal_unwind_info() -> Vec<u8> {
        vec![0x01, 0x00, 0x00, 0x00]
    }

    #[test]
    fn strict_wx_seal_and_seh_lifecycle() -> forge_foundation::Result<()> {
        // x86-64: `mov eax, 42; ret` => B8 2A 00 00 00 C3
        let stub = [0xB8u8, 0x2A, 0x00, 0x00, 0x00, 0xC3];
        let mut writable = WritableCodeBuffer::allocate(stub.len())?;
        assert!(writable.capacity() >= JIT_PAGE_SIZE);
        assert!(writable.is_empty());

        writable.write_code(&stub)?;
        assert_eq!(writable.len(), stub.len());

        let unwind = UnwindRegistrationSpec::single(
            0,
            u32::try_from(stub.len()).unwrap_or(0),
            minimal_unwind_info(),
        );
        let region = writable.seal(Some(&unwind))?;
        let pc = region.code_addr();

        assert_ne!(pc, 0);
        assert_eq!(region.code_len(), stub.len());
        assert!(region.has_registered_unwind_table());
        assert!(
            region.is_execute_read_only()?,
            "sealed region MUST be strictly PAGE_EXECUTE_READ (never RWX)"
        );

        // Windows OS unwind dispatcher MUST resolve our registered RUNTIME_FUNCTION!
        assert!(
            lookup_registered_function(pc),
            "RtlLookupFunctionEntry must find registered JIT function while alive"
        );
        assert!(region.lookup_unwind_entry_at(0));
        assert!(region.lookup_unwind_entry_at(stub.len() - 1));

        // Dropping the region MUST call RtlDeleteFunctionTable BEFORE VirtualFree.
        drop(region);

        assert!(
            !lookup_registered_function(pc),
            "RtlLookupFunctionEntry must return false after Drop unregisters SEH table"
        );
        Ok(())
    }

    #[test]
    fn rejects_zero_allocation_empty_seal_and_bad_unwind_ranges() {
        assert!(WritableCodeBuffer::allocate(0).is_err());

        let empty = WritableCodeBuffer::allocate(64);
        assert!(empty.is_ok());
        if let Ok(buf) = empty {
            assert!(buf.seal(None).is_err());
        }

        let buf = WritableCodeBuffer::allocate(64);
        assert!(buf.is_ok());
        if let Ok(mut buf) = buf {
            assert!(buf.write_code(&[0xC3]).is_ok());
            // end_offset beyond code_len
            let bad = UnwindRegistrationSpec::single(0, 10, minimal_unwind_info());
            assert!(buf.seal(Some(&bad)).is_err());
        }
    }
}
