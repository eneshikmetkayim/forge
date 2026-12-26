//! `ECMA-335` Partition II metadata heap readers (`#Strings`, `#US`, `#Blob`, `#GUID`).

use forge_foundation::{ForgeError, Result};

use crate::token::read_compressed_uint;

/// Read-only reader over the `#Strings` UTF-8 null-terminated heap (`ECMA-335` II.24.2.3).
#[derive(Debug, Clone, Copy, Default)]
pub struct StringsHeap<'a> {
    bytes: &'a [u8],
}

impl<'a> StringsHeap<'a> {
    /// Creates a new `#Strings` heap view from raw stream bytes.
    pub const fn new(bytes: &'a [u8]) -> Self {
        Self { bytes }
    }

    /// Returns the raw underlying heap bytes.
    pub const fn bytes(&self) -> &'a [u8] {
        self.bytes
    }

    /// Reads the null-terminated UTF-8 string at `index`. Index `0` always yields `""`.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if `index` is out of bounds, no terminating NUL byte is
    /// present, or the bytes are not valid UTF-8.
    pub fn get(&self, index: u32) -> Result<&'a str> {
        if index == 0 {
            return Ok("");
        }
        let start = usize::try_from(index).map_err(|_| {
            ForgeError::metadata(210, "#Strings index exceeds platform usize")
                .with_context(format!("index={index}"))
        })?;
        let tail = self.bytes.get(start..).ok_or_else(|| {
            ForgeError::metadata(211, "#Strings heap index out of bounds")
                .with_context(format!("index={start}, len={}", self.bytes.len()))
        })?;
        let nul_offset = tail.iter().position(|&byte| byte == 0).ok_or_else(|| {
            ForgeError::metadata(212, "unterminated string in #Strings heap")
                .with_context(format!("index={start}"))
        })?;
        core::str::from_utf8(&tail[..nul_offset]).map_err(|err| {
            ForgeError::metadata(213, "invalid UTF-8 string in #Strings heap")
                .with_context(format!("index={start}"))
                .with_source(err)
        })
    }
}

/// Read-only reader over the `#US` UTF-16LE user string heap (`ECMA-335` II.24.2.4).
#[derive(Debug, Clone, Copy, Default)]
pub struct UserStringsHeap<'a> {
    bytes: &'a [u8],
}

impl<'a> UserStringsHeap<'a> {
    /// Creates a new `#US` heap view from raw stream bytes.
    pub const fn new(bytes: &'a [u8]) -> Self {
        Self { bytes }
    }

    /// Returns the raw underlying heap bytes.
    pub const fn bytes(&self) -> &'a [u8] {
        self.bytes
    }

    /// Reads and decodes the UTF-16LE user string at byte offset `index`.
    /// Index `0` always yields an empty [`String`].
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if `index` is out of bounds, the compressed byte length is
    /// malformed or exceeds heap bounds, or the payload contains invalid UTF-16 code units.
    pub fn get(&self, index: u32) -> Result<String> {
        if index == 0 {
            return Ok(String::new());
        }
        let start = usize::try_from(index).map_err(|_| {
            ForgeError::metadata(214, "#US index exceeds platform usize")
                .with_context(format!("index={index}"))
        })?;
        let tail = self.bytes.get(start..).ok_or_else(|| {
            ForgeError::metadata(215, "#US heap index out of bounds")
                .with_context(format!("index={start}, len={}", self.bytes.len()))
        })?;
        let (byte_len_u32, prefix_len) = read_compressed_uint(tail)?;
        let byte_len = usize::try_from(byte_len_u32).map_err(|_| {
            ForgeError::metadata(216, "#US string length exceeds platform usize")
                .with_context(format!("index={start}, len={byte_len_u32}"))
        })?;
        if byte_len == 0 {
            return Ok(String::new());
        }

        let payload_end = prefix_len.checked_add(byte_len).ok_or_else(|| {
            ForgeError::metadata(217, "#US payload end overflow")
                .with_context(format!("index={start}, byte_len={byte_len}"))
        })?;
        let payload = tail.get(prefix_len..payload_end).ok_or_else(|| {
            ForgeError::metadata(218, "#US string extends beyond heap bounds").with_context(
                format!(
                    "index={start}, need={payload_end}, remaining={}",
                    tail.len()
                ),
            )
        })?;

        // ECMA-335 II.24.2.4: non-empty #US entries have 2*N UTF-16LE bytes + 1 terminal byte.
        if byte_len % 2 == 0 {
            return Err(ForgeError::metadata(
                219,
                "#US entry has even byte length (missing terminal byte)",
            )
            .with_context(format!("index={start}, byte_len={byte_len}")));
        }
        let utf16_bytes = &payload[..byte_len - 1];
        let (chunks, _) = utf16_bytes.as_chunks::<2>();
        let mut units = Vec::with_capacity(chunks.len());
        for &[lo, hi] in chunks {
            units.push(u16::from_le_bytes([lo, hi]));
        }
        String::from_utf16(&units).map_err(|err| {
            ForgeError::metadata(220, "invalid UTF-16LE sequence in #US heap")
                .with_context(format!("index={start}"))
                .with_source(err)
        })
    }
}

/// Read-only reader over the `#Blob` heap (`ECMA-335` II.24.2.4).
#[derive(Debug, Clone, Copy, Default)]
pub struct BlobHeap<'a> {
    bytes: &'a [u8],
}

impl<'a> BlobHeap<'a> {
    /// Creates a new `#Blob` heap view from raw stream bytes.
    pub const fn new(bytes: &'a [u8]) -> Self {
        Self { bytes }
    }

    /// Returns the raw underlying heap bytes.
    pub const fn bytes(&self) -> &'a [u8] {
        self.bytes
    }

    /// Reads the length-prefixed byte slice at `index`. Index `0` always yields `&[]`.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if `index` is out of bounds or the blob extends past the heap.
    pub fn get(&self, index: u32) -> Result<&'a [u8]> {
        if index == 0 {
            return Ok(&[]);
        }
        let start = usize::try_from(index).map_err(|_| {
            ForgeError::metadata(221, "#Blob index exceeds platform usize")
                .with_context(format!("index={index}"))
        })?;
        let tail = self.bytes.get(start..).ok_or_else(|| {
            ForgeError::metadata(222, "#Blob heap index out of bounds")
                .with_context(format!("index={start}, len={}", self.bytes.len()))
        })?;
        let (len_u32, prefix_len) = read_compressed_uint(tail)?;
        let len = usize::try_from(len_u32).map_err(|_| {
            ForgeError::metadata(223, "#Blob length exceeds platform usize")
                .with_context(format!("index={start}, len={len_u32}"))
        })?;
        let end = prefix_len.checked_add(len).ok_or_else(|| {
            ForgeError::metadata(224, "#Blob slice end overflow")
                .with_context(format!("index={start}, len={len}"))
        })?;
        tail.get(prefix_len..end).ok_or_else(|| {
            ForgeError::metadata(225, "#Blob entry extends beyond heap bounds").with_context(
                format!("index={start}, need={end}, remaining={}", tail.len()),
            )
        })
    }
}

/// Read-only reader over the 1-based `#GUID` heap (`ECMA-335` II.24.2.5).
#[derive(Debug, Clone, Copy, Default)]
pub struct GuidHeap<'a> {
    bytes: &'a [u8],
}

impl<'a> GuidHeap<'a> {
    /// Creates a new `#GUID` heap view from raw stream bytes.
    pub const fn new(bytes: &'a [u8]) -> Self {
        Self { bytes }
    }

    /// Returns the raw underlying heap bytes.
    pub const fn bytes(&self) -> &'a [u8] {
        self.bytes
    }

    /// Reads the 16-byte GUID at 1-based `index`. Index `0` returns `Ok(None)`.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if `(index - 1) * 16 + 16` exceeds the heap length.
    pub fn get(&self, index: u32) -> Result<Option<[u8; 16]>> {
        if index == 0 {
            return Ok(None);
        }
        let zero_based = usize::try_from(index - 1).map_err(|_| {
            ForgeError::metadata(226, "#GUID index exceeds platform usize")
                .with_context(format!("index={index}"))
        })?;
        let start = zero_based.checked_mul(16).ok_or_else(|| {
            ForgeError::metadata(227, "#GUID byte offset overflow")
                .with_context(format!("index={index}"))
        })?;
        let end = start.checked_add(16).ok_or_else(|| {
            ForgeError::metadata(227, "#GUID slice end overflow")
                .with_context(format!("index={index}"))
        })?;
        let slice = self.bytes.get(start..end).ok_or_else(|| {
            ForgeError::metadata(228, "#GUID index out of bounds").with_context(format!(
                "index={index}, range={start}..{end}, len={}",
                self.bytes.len()
            ))
        })?;
        let mut guid = [0u8; 16];
        guid.copy_from_slice(slice);
        Ok(Some(guid))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn heap_readers_decode_valid_entries_and_reject_bad_indices() -> Result<()> {
        // #Strings
        let strings = StringsHeap::new(b"\0Program\0Main\0");
        assert_eq!(strings.get(0)?, "");
        assert_eq!(strings.get(1)?, "Program");
        assert_eq!(strings.get(9)?, "Main");
        assert!(strings.get(99).is_err());

        // #US ("Hi" -> UTF-16LE [0x48, 0x00, 0x69, 0x00], terminal 0x00 -> len 5)
        let us = UserStringsHeap::new(&[0x00, 0x05, 0x48, 0x00, 0x69, 0x00, 0x00]);
        assert_eq!(us.get(0)?, "");
        assert_eq!(us.get(1)?, "Hi");
        assert!(us.get(50).is_err());

        // #Blob
        let blob = BlobHeap::new(&[0x00, 0x03, 0x00, 0x00, 0x01]);
        assert_eq!(blob.get(0)?, &[]);
        assert_eq!(blob.get(1)?, &[0x00, 0x00, 0x01]);
        assert!(blob.get(20).is_err());

        // #GUID (1-based)
        let mut guid_bytes = [0u8; 16];
        guid_bytes[0] = 0xAA;
        guid_bytes[15] = 0x55;
        let guids = GuidHeap::new(&guid_bytes);
        assert_eq!(guids.get(0)?, None);
        assert_eq!(guids.get(1)?, Some(guid_bytes));
        assert!(guids.get(2).is_err());

        Ok(())
    }
}
