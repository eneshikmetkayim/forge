//! Pure-safe, deterministic, IEEE CRC32-checksummed binary cache snapshots
//! (`FGCS` v1 format) with atomic `.tmp` + `sync_data` + rename persistence.

use core::hash::Hash;
use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use forge_foundation::{ForgeError, Result};
use serde::{Deserialize, Serialize};

use crate::cache::MemoryCache;
use crate::clock::Clock;
use crate::{ERR_CACHE_SNAPSHOT_CORRUPT, ERR_CACHE_SNAPSHOT_IO};

/// Magic 4-byte header identifying a FORGE Cache Snapshot (`FGCS`).
pub const SNAPSHOT_MAGIC: [u8; 4] = *b"FGCS";
/// Binary snapshot format version supported by this build.
pub const SNAPSHOT_VERSION: u16 = 1;
const SNAPSHOT_HEADER_LEN: usize = 12; // 4 magic + 2 version + 2 flags + 4 entry_count
const SNAPSHOT_TRAILER_LEN: usize = 4; // 4 CRC32

static TMP_FILE_COUNTER: AtomicU64 = AtomicU64::new(1);

const CRC32_TABLE: [u32; 256] = build_crc32_table();

const fn build_crc32_table() -> [u32; 256] {
    let mut table = [0_u32; 256];
    let mut i = 0_u16;
    while i < 256 {
        let mut crc = i as u32;
        let mut bit = 0_u8;
        while bit < 8 {
            if (crc & 1) != 0 {
                crc = (crc >> 1) ^ 0xEDB8_8320;
            } else {
                crc >>= 1;
            }
            bit += 1;
        }
        table[i as usize] = crc;
        i += 1;
    }
    table
}

/// Computes the standard IEEE 802.3 CRC32 checksum (polynomial `0xEDB8_8320`).
pub fn ieee_crc32(bytes: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFF_u32;
    for &byte in bytes {
        let idx = ((crc ^ u32::from(byte)) & 0xFF) as usize;
        crc = (crc >> 8) ^ CRC32_TABLE[idx];
    }
    !crc
}

/// Deterministic binary codec implemented by cache keys and values that support
/// checksummed snapshot export and import.
pub trait SnapshotCodec: Sized {
    /// Encodes `self` into a deterministic byte buffer.
    fn encode_snapshot(&self) -> Vec<u8>;

    /// Decodes `Self` from bytes previously produced by [`Self::encode_snapshot`].
    ///
    /// # Errors
    ///
    /// Returns [`ERR_CACHE_SNAPSHOT_CORRUPT`] if `bytes` is invalid or malformed.
    fn decode_snapshot(bytes: &[u8]) -> Result<Self>;
}

impl SnapshotCodec for String {
    fn encode_snapshot(&self) -> Vec<u8> {
        self.as_bytes().to_vec()
    }

    fn decode_snapshot(bytes: &[u8]) -> Result<Self> {
        Self::from_utf8(bytes.to_vec()).map_err(|err| {
            ForgeError::new(
                ERR_CACHE_SNAPSHOT_CORRUPT,
                "invalid UTF-8 string in cache snapshot",
            )
            .with_source(err)
        })
    }
}

impl SnapshotCodec for Vec<u8> {
    fn encode_snapshot(&self) -> Vec<u8> {
        self.clone()
    }

    fn decode_snapshot(bytes: &[u8]) -> Result<Self> {
        Ok(bytes.to_vec())
    }
}

impl SnapshotCodec for bool {
    fn encode_snapshot(&self) -> Vec<u8> {
        vec![u8::from(*self)]
    }

    fn decode_snapshot(bytes: &[u8]) -> Result<Self> {
        match bytes {
            [0] => Ok(false),
            [1] => Ok(true),
            _ => Err(ForgeError::new(
                ERR_CACHE_SNAPSHOT_CORRUPT,
                "invalid bool encoding in cache snapshot",
            )),
        }
    }
}

macro_rules! impl_int_snapshot_codec {
    ($($ty:ty => $size:literal),* $(,)?) => {
        $(
            impl SnapshotCodec for $ty {
                fn encode_snapshot(&self) -> Vec<u8> {
                    self.to_le_bytes().to_vec()
                }

                fn decode_snapshot(bytes: &[u8]) -> Result<Self> {
                    let arr: [u8; $size] = bytes.try_into().map_err(|_| {
                        ForgeError::new(
                            ERR_CACHE_SNAPSHOT_CORRUPT,
                            concat!("invalid ", stringify!($ty), " byte length in cache snapshot"),
                        )
                    })?;
                    Ok(Self::from_le_bytes(arr))
                }
            }
        )*
    };
}

impl_int_snapshot_codec!(
    u8 => 1,
    u16 => 2,
    u32 => 4,
    u64 => 8,
    i32 => 4,
    i64 => 8,
);

/// Summary returned after saving or loading a checksummed cache snapshot.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotSummary {
    /// Number of live cache entries serialized or restored.
    pub entry_count: usize,
    /// Total encoded snapshot size in bytes (including header and CRC32 trailer).
    pub byte_len: usize,
    /// IEEE CRC32 checksum verified for the snapshot payload.
    pub crc32: u32,
}

impl<K, V, C> MemoryCache<K, V, C>
where
    K: Eq + Hash + Clone + SnapshotCodec,
    V: Clone + SnapshotCodec,
    C: Clock,
{
    /// Exports all currently non-expired entries (preserving LRU order, remaining
    /// TTLs in milliseconds, and tags) into the deterministic `FGCS` v1 binary format
    /// protected by a trailing IEEE CRC32 checksum.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_CACHE_SNAPSHOT_CORRUPT`] if an entry count or encoded field
    /// exceeds the `u32` wire-format length limit.
    pub fn export_snapshot_bytes(&self) -> Result<Vec<u8>> {
        let entries = self.snapshot_live_entries();
        let entry_count = u32::try_from(entries.len()).map_err(|_| {
            ForgeError::new(
                ERR_CACHE_SNAPSHOT_CORRUPT,
                "cache snapshot entry count exceeds u32::MAX",
            )
        })?;

        let mut buf = Vec::with_capacity(SNAPSHOT_HEADER_LEN + SNAPSHOT_TRAILER_LEN);
        buf.extend_from_slice(&SNAPSHOT_MAGIC);
        buf.extend_from_slice(&SNAPSHOT_VERSION.to_le_bytes());
        buf.extend_from_slice(&0_u16.to_le_bytes()); // reserved flags = 0
        buf.extend_from_slice(&entry_count.to_le_bytes());

        for (key, value, remaining_ttl_ms, tags) in entries {
            let key_bytes = key.encode_snapshot();
            let val_bytes = value.encode_snapshot();

            write_len_prefixed(&mut buf, &key_bytes)?;
            write_len_prefixed(&mut buf, &val_bytes)?;

            match remaining_ttl_ms {
                None => buf.push(0),
                Some(ttl_ms) => {
                    buf.push(1);
                    buf.extend_from_slice(&ttl_ms.to_le_bytes());
                }
            }

            let tag_count = u32::try_from(tags.len()).map_err(|_| {
                ForgeError::new(
                    ERR_CACHE_SNAPSHOT_CORRUPT,
                    "cache snapshot tag count exceeds u32::MAX",
                )
            })?;
            buf.extend_from_slice(&tag_count.to_le_bytes());
            for tag in tags {
                write_len_prefixed(&mut buf, tag.as_bytes())?;
            }
        }

        let crc = ieee_crc32(&buf);
        buf.extend_from_slice(&crc.to_le_bytes());
        Ok(buf)
    }

    /// Exports a snapshot and atomically writes it to `path` using a sibling
    /// `.tmp` file, [`File::sync_data`], and [`fs::rename`].
    ///
    /// # Errors
    ///
    /// - [`ERR_CACHE_SNAPSHOT_CORRUPT`] if encoding exceeds wire limits.
    /// - [`ERR_CACHE_SNAPSHOT_IO`] if writing, syncing, or atomically renaming fails.
    pub fn save_snapshot_file(&self, path: impl AsRef<Path>) -> Result<SnapshotSummary> {
        let target = path.as_ref();
        let bytes = self.export_snapshot_bytes()?;
        let entry_count = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]) as usize;
        let crc_offset = bytes.len() - SNAPSHOT_TRAILER_LEN;
        let crc32 = u32::from_le_bytes([
            bytes[crc_offset],
            bytes[crc_offset + 1],
            bytes[crc_offset + 2],
            bytes[crc_offset + 3],
        ]);

        let tmp_path = sibling_temp_path(target);
        let write_result = (|| -> std::io::Result<()> {
            let mut file = File::create(&tmp_path)?;
            file.write_all(&bytes)?;
            file.sync_data()?;
            drop(file);
            fs::rename(&tmp_path, target)?;
            Ok(())
        })();

        if let Err(err) = write_result {
            let _ = fs::remove_file(&tmp_path);
            return Err(ForgeError::new(
                ERR_CACHE_SNAPSHOT_IO,
                format!(
                    "failed to save cache snapshot atomically to '{}'",
                    target.display()
                ),
            )
            .with_context(target.display().to_string())
            .with_source(err));
        }

        Ok(SnapshotSummary {
            entry_count,
            byte_len: bytes.len(),
            crc32,
        })
    }

    /// Validates and decodes an `FGCS` v1 snapshot buffer and atomically replaces
    /// the cache contents with the restored entries (including remaining TTLs and tags).
    ///
    /// **Atomicity Guarantee:** Magic bytes, version, flags, IEEE CRC32 checksum,
    /// field bounds, key/value codecs, and UTF-8 tags are fully verified **before**
    /// mutating the cache. Any truncated or corrupted payload returns
    /// [`ERR_CACHE_SNAPSHOT_CORRUPT`] while leaving existing cache state completely
    /// untouched.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_CACHE_SNAPSHOT_CORRUPT`] if `bytes` fails any structural or
    /// checksum check.
    pub fn import_snapshot_bytes(&self, bytes: &[u8]) -> Result<SnapshotSummary> {
        if bytes.len() < SNAPSHOT_HEADER_LEN + SNAPSHOT_TRAILER_LEN {
            return Err(ForgeError::new(
                ERR_CACHE_SNAPSHOT_CORRUPT,
                "cache snapshot is truncated below minimum header/trailer length",
            ));
        }

        let (body, trailer) = bytes.split_at(bytes.len() - SNAPSHOT_TRAILER_LEN);
        let stored_crc = u32::from_le_bytes([trailer[0], trailer[1], trailer[2], trailer[3]]);
        let computed_crc = ieee_crc32(body);

        if &body[0..4] != SNAPSHOT_MAGIC.as_slice() {
            return Err(ForgeError::new(
                ERR_CACHE_SNAPSHOT_CORRUPT,
                "invalid cache snapshot magic header (expected FGCS)",
            ));
        }

        if stored_crc != computed_crc {
            return Err(ForgeError::new(
                ERR_CACHE_SNAPSHOT_CORRUPT,
                format!(
                    "cache snapshot CRC32 mismatch: expected 0x{computed_crc:08X}, found 0x{stored_crc:08X}"
                ),
            ));
        }

        let mut cursor = ByteCursor::new(&body[4..]);
        let version = cursor.read_u16()?;
        if version != SNAPSHOT_VERSION {
            return Err(ForgeError::new(
                ERR_CACHE_SNAPSHOT_CORRUPT,
                format!(
                    "unsupported cache snapshot version {version}; expected {SNAPSHOT_VERSION}"
                ),
            ));
        }

        let flags = cursor.read_u16()?;
        if flags != 0 {
            return Err(ForgeError::new(
                ERR_CACHE_SNAPSHOT_CORRUPT,
                format!("unsupported cache snapshot flags 0x{flags:04X}; expected 0"),
            ));
        }

        let entry_count = cursor.read_u32()? as usize;
        // Each entry consumes at least 13 bytes (key_len + val_len + has_ttl + tag_count).
        if entry_count > cursor.remaining() / 13 {
            return Err(ForgeError::new(
                ERR_CACHE_SNAPSHOT_CORRUPT,
                "cache snapshot entry_count exceeds remaining payload bounds",
            ));
        }

        let mut decoded = Vec::with_capacity(entry_count);
        for _ in 0..entry_count {
            decoded.push(decode_snapshot_entry::<K, V>(&mut cursor)?);
        }

        if cursor.remaining() != 0 {
            return Err(ForgeError::new(
                ERR_CACHE_SNAPSHOT_CORRUPT,
                format!(
                    "cache snapshot contains {} trailing unexpected bytes",
                    cursor.remaining()
                ),
            ));
        }

        let restored_count = decoded.len();
        self.restore_snapshot_entries(decoded);

        Ok(SnapshotSummary {
            entry_count: restored_count,
            byte_len: bytes.len(),
            crc32: stored_crc,
        })
    }

    /// Loads and verifies a checksummed cache snapshot from `path` without
    /// mutating existing cache state if the file cannot be read or fails validation.
    ///
    /// # Errors
    ///
    /// - [`ERR_CACHE_SNAPSHOT_IO`] if reading `path` fails.
    /// - [`ERR_CACHE_SNAPSHOT_CORRUPT`] if the file contents fail validation or CRC32.
    pub fn load_snapshot_file(&self, path: impl AsRef<Path>) -> Result<SnapshotSummary> {
        let target = path.as_ref();
        let bytes = fs::read(target).map_err(|err| {
            ForgeError::new(
                ERR_CACHE_SNAPSHOT_IO,
                format!("failed to read cache snapshot file '{}'", target.display()),
            )
            .with_context(target.display().to_string())
            .with_source(err)
        })?;
        self.import_snapshot_bytes(&bytes)
    }
}

fn decode_snapshot_entry<K: SnapshotCodec, V: SnapshotCodec>(
    cursor: &mut ByteCursor<'_>,
) -> Result<(K, V, Option<u64>, Vec<String>)> {
    let key_bytes = cursor.read_len_prefixed()?;
    let key = K::decode_snapshot(key_bytes)?;

    let val_bytes = cursor.read_len_prefixed()?;
    let value = V::decode_snapshot(val_bytes)?;

    let has_ttl = cursor.read_u8()?;
    let remaining_ttl_ms = match has_ttl {
        0 => None,
        1 => {
            let ttl_ms = cursor.read_u64()?;
            if ttl_ms == 0 {
                return Err(ForgeError::new(
                    ERR_CACHE_SNAPSHOT_CORRUPT,
                    "cache snapshot entry has zero remaining_ttl_ms",
                ));
            }
            Some(ttl_ms)
        }
        other => {
            return Err(ForgeError::new(
                ERR_CACHE_SNAPSHOT_CORRUPT,
                format!("invalid cache snapshot has_ttl flag {other}"),
            ));
        }
    };

    let tag_count = cursor.read_u32()? as usize;
    if tag_count > cursor.remaining() / 4 {
        return Err(ForgeError::new(
            ERR_CACHE_SNAPSHOT_CORRUPT,
            "cache snapshot tag_count exceeds remaining payload bounds",
        ));
    }
    let mut tags = Vec::with_capacity(tag_count);
    for _ in 0..tag_count {
        let tag_bytes = cursor.read_len_prefixed()?;
        let tag = core::str::from_utf8(tag_bytes).map_err(|err| {
            ForgeError::new(
                ERR_CACHE_SNAPSHOT_CORRUPT,
                "invalid UTF-8 tag in cache snapshot",
            )
            .with_source(err)
        })?;
        tags.push(tag.to_owned());
    }

    Ok((key, value, remaining_ttl_ms, tags))
}

fn write_len_prefixed(buf: &mut Vec<u8>, slice: &[u8]) -> Result<()> {
    let len = u32::try_from(slice.len()).map_err(|_| {
        ForgeError::new(
            ERR_CACHE_SNAPSHOT_CORRUPT,
            "cache snapshot field exceeds u32::MAX bytes",
        )
    })?;
    buf.extend_from_slice(&len.to_le_bytes());
    buf.extend_from_slice(slice);
    Ok(())
}

fn sibling_temp_path(target: &Path) -> PathBuf {
    let pid = std::process::id();
    let seq = TMP_FILE_COUNTER.fetch_add(1, Ordering::Relaxed);
    let file_name = target
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("snapshot");
    let tmp_name = format!("{file_name}.{pid}.{seq}.tmp");
    match target.parent() {
        Some(parent) => parent.join(tmp_name),
        None => PathBuf::from(tmp_name),
    }
}

struct ByteCursor<'a> {
    data: &'a [u8],
    offset: usize,
}

impl<'a> ByteCursor<'a> {
    const fn new(data: &'a [u8]) -> Self {
        Self { data, offset: 0 }
    }

    const fn remaining(&self) -> usize {
        self.data.len().saturating_sub(self.offset)
    }

    fn read_slice(&mut self, len: usize) -> Result<&'a [u8]> {
        if len > self.remaining() {
            return Err(ForgeError::new(
                ERR_CACHE_SNAPSHOT_CORRUPT,
                "unexpected EOF while decoding cache snapshot",
            ));
        }
        let start = self.offset;
        let end = start + len;
        self.offset = end;
        Ok(&self.data[start..end])
    }

    fn read_u8(&mut self) -> Result<u8> {
        let s = self.read_slice(1)?;
        Ok(s[0])
    }

    fn read_u16(&mut self) -> Result<u16> {
        let s = self.read_slice(2)?;
        Ok(u16::from_le_bytes([s[0], s[1]]))
    }

    fn read_u32(&mut self) -> Result<u32> {
        let s = self.read_slice(4)?;
        Ok(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
    }

    fn read_u64(&mut self) -> Result<u64> {
        let s = self.read_slice(8)?;
        Ok(u64::from_le_bytes([
            s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
        ]))
    }

    fn read_len_prefixed(&mut self) -> Result<&'a [u8]> {
        let len = self.read_u32()? as usize;
        self.read_slice(len)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ieee_crc32_matches_standard_check_vector() {
        assert_eq!(ieee_crc32(b"123456789"), 0xCBF4_3926);
        assert_eq!(ieee_crc32(b""), 0x0000_0000);
    }
}
