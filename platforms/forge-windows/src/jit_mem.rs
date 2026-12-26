//! Safe `#![forbid(unsafe_code)]` facade over strict W^X executable code memory and
//! Windows x64 SEH dynamic unwind registration (`forge-win32::jit_mem`).

use forge_foundation::Result;
use forge_win32::jit_mem::{
    ExecutableCodeRegion, UnwindFunctionSpec as Win32UnwindFunctionSpec,
    UnwindRegistrationSpec as Win32UnwindRegistrationSpec,
    WritableCodeBuffer as Win32WritableCodeBuffer, lookup_registered_function,
};

/// Re-exported Windows x64 page granularity for JIT executable memory regions.
pub use forge_win32::JIT_PAGE_SIZE;

/// Safe descriptor for a single compiled function's PE32+ x64 `UNWIND_INFO` entry inside
/// an [`ExecutableCodeBuffer`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnwindFunctionEntry {
    /// Byte offset from the start of the executable code region where the function starts.
    pub begin_offset: u32,
    /// Byte offset from the start of the executable code region where the function ends.
    pub end_offset: u32,
    /// Encoded PE32+ x64 `UNWIND_INFO` bytes matching the emitted function prologue.
    pub unwind_info: Vec<u8>,
}

/// Safe Windows x64 SEH unwind table registration specification for [`ExecutableCodeBuffer`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct UnwindRegionSpec {
    /// Function unwind descriptors belonging to the sealed code region.
    pub functions: Vec<UnwindFunctionEntry>,
}

impl UnwindRegionSpec {
    /// Creates an [`UnwindRegionSpec`] describing a single compiled function.
    pub fn single(begin_offset: u32, end_offset: u32, unwind_info: Vec<u8>) -> Self {
        Self {
            functions: vec![UnwindFunctionEntry {
                begin_offset,
                end_offset,
                unwind_info,
            }],
        }
    }

    /// Creates an [`UnwindRegionSpec`] from multiple function unwind descriptors.
    pub const fn new(functions: Vec<UnwindFunctionEntry>) -> Self {
        Self { functions }
    }

    fn to_win32(&self) -> Win32UnwindRegistrationSpec {
        Win32UnwindRegistrationSpec::new(
            self.functions
                .iter()
                .map(|entry| Win32UnwindFunctionSpec {
                    begin_offset: entry.begin_offset,
                    end_offset: entry.end_offset,
                    unwind_info: entry.unwind_info.clone(),
                })
                .collect(),
        )
    }
}

/// Safe, sealed, strictly W^X (`PAGE_EXECUTE_READ`) executable code buffer with optional
/// Windows x64 SEH unwind table registration (`RtlAddFunctionTable`).
///
/// Never exposes raw Win32 handles or requires `unsafe` to allocate, seal, inspect, or
/// drop. On `Drop`, the registered SEH table is removed via `RtlDeleteFunctionTable`
/// before virtual memory is freed.
#[derive(Debug)]
pub struct ExecutableCodeBuffer {
    inner: ExecutableCodeRegion,
}

impl ExecutableCodeBuffer {
    /// Stages `machine_code` in a strictly non-executable `PAGE_READWRITE` buffer, seals it
    /// to `PAGE_EXECUTE_READ`, flushes the CPU instruction cache, and registers any supplied
    /// Windows x64 SEH [`UnwindRegionSpec`] via `RtlAddFunctionTable`.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`](forge_foundation::ForgeError) in
    /// [`ErrorDomain::Platform`](forge_foundation::ErrorDomain::Platform) if `machine_code`
    /// is empty, unwind descriptors are invalid, or any Win32 memory/SEH call fails.
    pub fn from_machine_code(
        machine_code: &[u8],
        unwind_spec: Option<&UnwindRegionSpec>,
    ) -> Result<Self> {
        let mut writable = Win32WritableCodeBuffer::allocate(machine_code.len())?;
        writable.write_code(machine_code)?;
        let win32_spec = unwind_spec.map(UnwindRegionSpec::to_win32);
        let inner = writable.seal(win32_spec.as_ref())?;
        Ok(Self { inner })
    }

    /// Returns the base virtual address of the sealed executable code buffer.
    pub fn code_addr(&self) -> usize {
        self.inner.code_addr()
    }

    /// Returns the byte length of the sealed machine code payload.
    pub const fn code_len(&self) -> usize {
        self.inner.code_len()
    }

    /// Returns the total page-aligned virtual allocation size in bytes.
    pub const fn alloc_size(&self) -> usize {
        self.inner.alloc_size()
    }

    /// Returns `true` if a Windows x64 SEH function table is currently registered for this
    /// buffer.
    pub const fn has_registered_unwind_table(&self) -> bool {
        self.inner.has_registered_unwind_table()
    }

    /// Queries the OS page protection and confirms this buffer is strictly
    /// `PAGE_EXECUTE_READ` (zero RWX).
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`](forge_foundation::ForgeError) if `VirtualQuery` fails.
    pub fn is_execute_read_only(&self) -> Result<bool> {
        self.inner.is_execute_read_only()
    }

    /// Verifies via Windows `RtlLookupFunctionEntry` that an active SEH unwind entry covers
    /// `code_addr() + offset`.
    pub fn verify_unwind_entry_at(&self, offset: usize) -> bool {
        self.inner.lookup_unwind_entry_at(offset)
    }
}

/// Verifies via Windows `RtlLookupFunctionEntry` whether an active x64 `RUNTIME_FUNCTION`
/// entry is registered covering instruction pointer `pc`.
pub fn verify_unwind_entry_registered(pc: usize) -> bool {
    lookup_registered_function(pc)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn executable_code_buffer_enforces_wx_and_seh_lifecycle() -> Result<()> {
        let code = [0xB8u8, 0x07, 0x00, 0x00, 0x00, 0xC3];
        let spec = UnwindRegionSpec::single(0, 6, vec![0x01, 0x00, 0x00, 0x00]);
        let buf = ExecutableCodeBuffer::from_machine_code(&code, Some(&spec))?;
        let addr = buf.code_addr();

        assert!(buf.is_execute_read_only()?);
        assert!(buf.has_registered_unwind_table());
        assert!(buf.verify_unwind_entry_at(0));
        assert!(verify_unwind_entry_registered(addr));

        drop(buf);
        assert!(!verify_unwind_entry_registered(addr));
        Ok(())
    }
}
