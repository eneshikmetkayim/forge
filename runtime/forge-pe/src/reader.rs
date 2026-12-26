//! Bounds-checked little-endian binary reading helpers for `forge-pe`.

use forge_foundation::{ForgeError, Result};

/// Zero-copy, bounds-checked byte reader that reports all failures as
/// [`forge_foundation::ErrorDomain::Metadata`] errors.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Reader<'a> {
    data: &'a [u8],
    offset: usize,
}

impl<'a> Reader<'a> {
    /// Creates a new reader positioned at byte offset 0.
    pub(crate) const fn new(data: &'a [u8]) -> Self {
        Self { data, offset: 0 }
    }

    /// Creates a new reader positioned at `offset`, returning an error if `offset > data.len()`.
    pub(crate) fn at(data: &'a [u8], offset: usize, context: &str) -> Result<Self> {
        if offset > data.len() {
            return Err(
                ForgeError::metadata(100, "offset exceeds input buffer length")
                    .with_context(format!("{context}: offset={offset}, len={}", data.len())),
            );
        }
        Ok(Self { data, offset })
    }

    /// Returns the current byte position within the underlying slice.
    pub(crate) const fn position(&self) -> usize {
        self.offset
    }

    /// Returns the number of unread bytes remaining.
    pub(crate) const fn remaining(&self) -> usize {
        self.data.len().saturating_sub(self.offset)
    }

    /// Reads an exact subslice of `len` bytes and advances the cursor.
    pub(crate) fn read_bytes(&mut self, len: usize, context: &str) -> Result<&'a [u8]> {
        let end = self.offset.checked_add(len).ok_or_else(|| {
            ForgeError::metadata(101, "byte range arithmetic overflow")
                .with_context(format!("{context}: offset={}, len={len}", self.offset))
        })?;
        let slice = self.data.get(self.offset..end).ok_or_else(|| {
            ForgeError::metadata(102, "unexpected end of input while reading bytes").with_context(
                format!(
                    "{context}: need {len} bytes at offset {}, total len={}",
                    self.offset,
                    self.data.len()
                ),
            )
        })?;
        self.offset = end;
        Ok(slice)
    }

    /// Reads a fixed-size byte array `[u8; N]`.
    pub(crate) fn read_array<const N: usize>(&mut self, context: &str) -> Result<[u8; N]> {
        let bytes = self.read_bytes(N, context)?;
        let mut out = [0u8; N];
        out.copy_from_slice(bytes);
        Ok(out)
    }

    /// Reads a little-endian `u16`.
    pub(crate) fn read_u16(&mut self, context: &str) -> Result<u16> {
        Ok(u16::from_le_bytes(self.read_array::<2>(context)?))
    }

    /// Reads a little-endian `u32`.
    pub(crate) fn read_u32(&mut self, context: &str) -> Result<u32> {
        Ok(u32::from_le_bytes(self.read_array::<4>(context)?))
    }

    /// Reads a little-endian `u64`.
    pub(crate) fn read_u64(&mut self, context: &str) -> Result<u64> {
        Ok(u64::from_le_bytes(self.read_array::<8>(context)?))
    }

    /// Advances the cursor by `count` bytes after verifying bounds.
    pub(crate) fn skip(&mut self, count: usize, context: &str) -> Result<()> {
        let _ = self.read_bytes(count, context)?;
        Ok(())
    }
}

/// Returns a bounded subslice `data[offset..offset + len]` without panicking.
pub(crate) fn bounded_slice<'a>(
    data: &'a [u8],
    offset: usize,
    len: usize,
    context: &str,
) -> Result<&'a [u8]> {
    let end = offset.checked_add(len).ok_or_else(|| {
        ForgeError::metadata(101, "slice end offset overflow")
            .with_context(format!("{context}: offset={offset}, len={len}"))
    })?;
    data.get(offset..end).ok_or_else(|| {
        ForgeError::metadata(102, "slice exceeds buffer bounds").with_context(format!(
            "{context}: range={offset}..{end}, buffer_len={}",
            data.len()
        ))
    })
}
