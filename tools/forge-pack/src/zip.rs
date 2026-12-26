//! Pure-Rust deterministic stored ZIP writer, reader, and IEEE 802.3 CRC-32 verifier.
//!
//! Identical entry sets always produce byte-for-byte identical ZIP archives because:
//! - Every entry path is normalized to forward-slash relative UTF-8 paths.
//! - Entries are sorted lexicographically by normalized path before emission.
//! - Every local and central directory header uses the fixed DOS timestamp
//!   `1980-01-01 00:00:00` (`FIXED_DOS_TIME = 0x0000`, `FIXED_DOS_DATE = 0x0021`).
//! - All entries use Stored (method `0`) with UTF-8 flag bit `0x0800` and IEEE CRC-32.

use std::collections::BTreeSet;

use forge_foundation::{ForgeError, Result};

use crate::{ERR_PACK_INVALID_ARGUMENT, ERR_PACK_INVALID_ZIP};

const LOCAL_FILE_HEADER_SIG: u32 = 0x0403_4B50;
const CENTRAL_DIR_HEADER_SIG: u32 = 0x0201_4B50;
const EOCD_SIG: u32 = 0x0605_4B50;

const ZIP_VERSION_20: u16 = 20;
const ZIP_FLAG_UTF8: u16 = 0x0800;
const ZIP_METHOD_STORED: u16 = 0;

const LOCAL_HEADER_FIXED_LEN: usize = 30;
const CENTRAL_HEADER_FIXED_LEN: usize = 46;
const EOCD_FIXED_LEN: usize = 22;

/// Fixed MS-DOS modification time corresponding to `00:00:00`.
pub const FIXED_DOS_TIME: u16 = 0x0000;

/// Fixed MS-DOS modification date corresponding to `1980-01-01`.
///
/// Encoding: `((1980 - 1980) << 9) | (1 << 5) | 1 = 0x0021`.
pub const FIXED_DOS_DATE: u16 = 0x0021;

/// Single file entry stored in or extracted from a deterministic ZIP archive.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ZipEntry {
    /// Normalized forward-slash relative path within the archive.
    pub path: String,
    /// Raw uncompressed file payload bytes.
    pub data: Vec<u8>,
    /// IEEE 802.3 CRC-32 checksum of `data`.
    pub crc32: u32,
}

impl ZipEntry {
    /// Constructs a validated [`ZipEntry`] with normalized path and computed IEEE CRC-32.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_PACK_INVALID_ARGUMENT`] if `path` is empty, absolute, contains `..`,
    /// or contains NUL/control characters.
    pub fn new(path: &str, data: Vec<u8>) -> Result<Self> {
        let normalized = normalize_archive_path(path)?;
        let crc32 = crc32_ieee(&data);
        Ok(Self {
            path: normalized,
            data,
            crc32,
        })
    }
}

/// Computes the standard IEEE 802.3 CRC-32 checksum (reflected polynomial `0xEDB8_8320`)
/// used by PKZIP archives.
///
/// # Examples
///
/// ```
/// assert_eq!(forge_pack::crc32_ieee(b"123456789"), 0xCBF4_3926);
/// ```
pub fn crc32_ieee(bytes: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFF_u32;
    for &byte in bytes {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            if (crc & 1) != 0 {
                crc = (crc >> 1) ^ 0xEDB8_8320;
            } else {
                crc >>= 1;
            }
        }
    }
    !crc
}

/// Normalizes a relative archive entry path to forward-slash UTF-8 format and rejects
/// unsafe paths (empty, absolute, Windows drive letters, `.`, `..`, or control chars).
///
/// # Errors
///
/// Returns [`ERR_PACK_INVALID_ARGUMENT`] when the path violates archive safety rules.
pub fn normalize_archive_path(raw: &str) -> Result<String> {
    if raw.is_empty() {
        return Err(ForgeError::new(
            ERR_PACK_INVALID_ARGUMENT,
            "archive entry path must not be empty",
        ));
    }
    if raw.starts_with('/') || raw.starts_with('\\') {
        return Err(ForgeError::new(
            ERR_PACK_INVALID_ARGUMENT,
            format!("archive entry path must be relative: `{raw}`"),
        ));
    }
    if raw.chars().any(char::is_control) {
        return Err(ForgeError::new(
            ERR_PACK_INVALID_ARGUMENT,
            format!("archive entry path contains control characters: `{raw}`"),
        ));
    }
    let normalized_slashes = raw.replace('\\', "/");
    if normalized_slashes.contains(':') {
        return Err(ForgeError::new(
            ERR_PACK_INVALID_ARGUMENT,
            format!("archive entry path must not contain drive or colon syntax: `{raw}`"),
        ));
    }
    let mut segments = Vec::new();
    for segment in normalized_slashes.split('/') {
        if segment.is_empty() || segment == "." || segment == ".." {
            return Err(ForgeError::new(
                ERR_PACK_INVALID_ARGUMENT,
                format!("archive entry path contains unsafe segment: `{raw}`"),
            ));
        }
        segments.push(segment);
    }
    let joined = segments.join("/");
    if u16::try_from(joined.len()).is_err() {
        return Err(ForgeError::new(
            ERR_PACK_INVALID_ARGUMENT,
            format!("archive entry path exceeds 65535 bytes: `{joined}`"),
        ));
    }
    Ok(joined)
}

/// Serializes `entries` into a deterministic, uncompressed (Stored) ZIP archive.
///
/// Entries are validated, deduplicated, and sorted lexicographically by normalized UTF-8
/// path before writing, guaranteeing identical byte output regardless of filesystem
/// enumeration order.
///
/// # Errors
///
/// Returns [`ERR_PACK_INVALID_ARGUMENT`] if any path is invalid, duplicated, or exceeds
/// classic 32-bit ZIP limits (`u16::MAX` entries or `u32::MAX` byte offsets/sizes).
pub fn write_deterministic_zip(entries: &[ZipEntry]) -> Result<Vec<u8>> {
    let entry_count = u16::try_from(entries.len()).map_err(|_| {
        ForgeError::new(
            ERR_PACK_INVALID_ARGUMENT,
            format!(
                "ZIP entry count ({}) exceeds classic ZIP limit (65535)",
                entries.len()
            ),
        )
    })?;

    let mut normalized_paths: Vec<String> = Vec::with_capacity(entries.len());
    for entry in entries {
        normalized_paths.push(normalize_archive_path(&entry.path)?);
    }
    let mut sorted: Vec<(&str, &[u8], u32)> = entries
        .iter()
        .zip(normalized_paths.iter())
        .map(|(entry, norm)| {
            (
                norm.as_str(),
                entry.data.as_slice(),
                crc32_ieee(&entry.data),
            )
        })
        .collect();
    sorted.sort_by(|a, b| a.0.cmp(b.0));

    let mut seen = BTreeSet::new();
    for &(path, _, _) in &sorted {
        if !seen.insert(path) {
            return Err(ForgeError::new(
                ERR_PACK_INVALID_ARGUMENT,
                format!("duplicate archive entry path: `{path}`"),
            ));
        }
    }

    let mut out = Vec::new();
    let mut central_records = Vec::with_capacity(sorted.len());
    for &(path, data, crc) in &sorted {
        let record = write_local_entry(&mut out, path, data, crc)?;
        central_records.push(record);
    }

    let cd_offset = u32::try_from(out.len()).map_err(|_| {
        ForgeError::new(
            ERR_PACK_INVALID_ARGUMENT,
            "ZIP central directory offset exceeds 32-bit classic ZIP limit",
        )
    })?;

    for (local_offset, path, crc, data_len) in central_records {
        write_central_entry(&mut out, local_offset, path, crc, data_len)?;
    }

    let cd_end = u32::try_from(out.len()).map_err(|_| {
        ForgeError::new(
            ERR_PACK_INVALID_ARGUMENT,
            "ZIP archive size exceeds 32-bit classic ZIP limit",
        )
    })?;
    let cd_size = cd_end.checked_sub(cd_offset).ok_or_else(|| {
        ForgeError::new(
            ERR_PACK_INVALID_ARGUMENT,
            "ZIP central directory size underflow",
        )
    })?;

    write_eocd(&mut out, entry_count, cd_size, cd_offset);
    Ok(out)
}

fn write_local_entry<'a>(
    out: &mut Vec<u8>,
    path: &'a str,
    data: &[u8],
    crc: u32,
) -> Result<(u32, &'a str, u32, u32)> {
    let local_offset = u32::try_from(out.len()).map_err(|_| {
        ForgeError::new(
            ERR_PACK_INVALID_ARGUMENT,
            "ZIP archive offset exceeds 32-bit classic ZIP limit",
        )
    })?;
    let name_bytes = path.as_bytes();
    let name_len = u16::try_from(name_bytes.len()).map_err(|_| {
        ForgeError::new(
            ERR_PACK_INVALID_ARGUMENT,
            format!("entry filename too long: `{path}`"),
        )
    })?;
    let data_len = u32::try_from(data.len()).map_err(|_| {
        ForgeError::new(
            ERR_PACK_INVALID_ARGUMENT,
            format!("entry `{path}` exceeds 32-bit classic ZIP size limit"),
        )
    })?;

    out.extend_from_slice(&LOCAL_FILE_HEADER_SIG.to_le_bytes());
    out.extend_from_slice(&ZIP_VERSION_20.to_le_bytes());
    out.extend_from_slice(&ZIP_FLAG_UTF8.to_le_bytes());
    out.extend_from_slice(&ZIP_METHOD_STORED.to_le_bytes());
    out.extend_from_slice(&FIXED_DOS_TIME.to_le_bytes());
    out.extend_from_slice(&FIXED_DOS_DATE.to_le_bytes());
    out.extend_from_slice(&crc.to_le_bytes());
    out.extend_from_slice(&data_len.to_le_bytes());
    out.extend_from_slice(&data_len.to_le_bytes());
    out.extend_from_slice(&name_len.to_le_bytes());
    out.extend_from_slice(&0_u16.to_le_bytes());
    out.extend_from_slice(name_bytes);
    out.extend_from_slice(data);

    Ok((local_offset, path, crc, data_len))
}

fn write_central_entry(
    out: &mut Vec<u8>,
    local_offset: u32,
    path: &str,
    crc: u32,
    data_len: u32,
) -> Result<()> {
    let name_bytes = path.as_bytes();
    let name_len = u16::try_from(name_bytes.len()).map_err(|_| {
        ForgeError::new(
            ERR_PACK_INVALID_ARGUMENT,
            format!("entry filename too long: `{path}`"),
        )
    })?;

    out.extend_from_slice(&CENTRAL_DIR_HEADER_SIG.to_le_bytes());
    out.extend_from_slice(&ZIP_VERSION_20.to_le_bytes());
    out.extend_from_slice(&ZIP_VERSION_20.to_le_bytes());
    out.extend_from_slice(&ZIP_FLAG_UTF8.to_le_bytes());
    out.extend_from_slice(&ZIP_METHOD_STORED.to_le_bytes());
    out.extend_from_slice(&FIXED_DOS_TIME.to_le_bytes());
    out.extend_from_slice(&FIXED_DOS_DATE.to_le_bytes());
    out.extend_from_slice(&crc.to_le_bytes());
    out.extend_from_slice(&data_len.to_le_bytes());
    out.extend_from_slice(&data_len.to_le_bytes());
    out.extend_from_slice(&name_len.to_le_bytes());
    out.extend_from_slice(&0_u16.to_le_bytes());
    out.extend_from_slice(&0_u16.to_le_bytes());
    out.extend_from_slice(&0_u16.to_le_bytes());
    out.extend_from_slice(&0_u16.to_le_bytes());
    out.extend_from_slice(&0_u32.to_le_bytes());
    out.extend_from_slice(&local_offset.to_le_bytes());
    out.extend_from_slice(name_bytes);
    Ok(())
}

fn write_eocd(out: &mut Vec<u8>, entry_count: u16, cd_size: u32, cd_offset: u32) {
    out.extend_from_slice(&EOCD_SIG.to_le_bytes());
    out.extend_from_slice(&0_u16.to_le_bytes());
    out.extend_from_slice(&0_u16.to_le_bytes());
    out.extend_from_slice(&entry_count.to_le_bytes());
    out.extend_from_slice(&entry_count.to_le_bytes());
    out.extend_from_slice(&cd_size.to_le_bytes());
    out.extend_from_slice(&cd_offset.to_le_bytes());
    out.extend_from_slice(&0_u16.to_le_bytes());
}

/// Parses and rigorously verifies a Stored ZIP archive, checking EOCD, Central Directory,
/// Local File Headers, safe relative paths, and IEEE 802.3 CRC-32 for every entry.
///
/// # Errors
///
/// Returns [`ERR_PACK_INVALID_ZIP`] if any header signature, length, offset, compression
/// method, path rule, or CRC-32 checksum is invalid or tampered.
pub fn read_zip_archive(bytes: &[u8]) -> Result<Vec<ZipEntry>> {
    let (eocd_offset, entries_total, cd_offset) = parse_eocd(bytes)?;

    let mut cursor = cd_offset;
    let mut entries = Vec::with_capacity(usize::from(entries_total));
    let mut seen_paths = BTreeSet::new();

    for idx in 0..entries_total {
        let (entry, next_cursor) =
            parse_central_entry(bytes, cursor, cd_offset, eocd_offset, idx, &mut seen_paths)?;
        entries.push(entry);
        cursor = next_cursor;
    }

    if cursor != eocd_offset {
        return Err(ForgeError::new(
            ERR_PACK_INVALID_ZIP,
            "trailing unparsed bytes inside ZIP central directory",
        ));
    }

    Ok(entries)
}

fn parse_eocd(bytes: &[u8]) -> Result<(usize, u16, usize)> {
    if bytes.len() < EOCD_FIXED_LEN {
        return Err(ForgeError::new(
            ERR_PACK_INVALID_ZIP,
            "ZIP archive is truncated (smaller than 22-byte EOCD record)",
        ));
    }

    let eocd_offset = bytes.len() - EOCD_FIXED_LEN;
    let sig = read_u32_le(bytes, eocd_offset)?;
    if sig != EOCD_SIG {
        return Err(ForgeError::new(
            ERR_PACK_INVALID_ZIP,
            format!("missing EOCD signature at offset {eocd_offset} (found 0x{sig:08X})"),
        ));
    }

    let disk_number = read_u16_le(bytes, eocd_offset + 4)?;
    let start_disk = read_u16_le(bytes, eocd_offset + 6)?;
    let entries_disk = read_u16_le(bytes, eocd_offset + 8)?;
    let entries_total = read_u16_le(bytes, eocd_offset + 10)?;
    let cd_size = usize::try_from(read_u32_le(bytes, eocd_offset + 12)?).map_err(|_| {
        ForgeError::new(ERR_PACK_INVALID_ZIP, "ZIP central directory size overflow")
    })?;
    let cd_offset = usize::try_from(read_u32_le(bytes, eocd_offset + 16)?).map_err(|_| {
        ForgeError::new(
            ERR_PACK_INVALID_ZIP,
            "ZIP central directory offset overflow",
        )
    })?;
    let comment_len = usize::from(read_u16_le(bytes, eocd_offset + 20)?);

    if disk_number != 0 || start_disk != 0 || entries_disk != entries_total || comment_len != 0 {
        return Err(ForgeError::new(
            ERR_PACK_INVALID_ZIP,
            "multi-disk or non-canonical EOCD ZIP archive is not supported",
        ));
    }

    let expected_eocd = cd_offset.checked_add(cd_size).ok_or_else(|| {
        ForgeError::new(ERR_PACK_INVALID_ZIP, "ZIP central directory range overflow")
    })?;
    if expected_eocd != eocd_offset {
        return Err(ForgeError::new(
            ERR_PACK_INVALID_ZIP,
            format!(
                "ZIP central directory end ({expected_eocd}) does not match EOCD offset ({eocd_offset})"
            ),
        ));
    }

    Ok((eocd_offset, entries_total, cd_offset))
}

fn parse_central_entry(
    bytes: &[u8],
    cursor: usize,
    cd_offset: usize,
    eocd_offset: usize,
    idx: u16,
    seen_paths: &mut BTreeSet<String>,
) -> Result<(ZipEntry, usize)> {
    let cd_end = cursor
        .checked_add(CENTRAL_HEADER_FIXED_LEN)
        .ok_or_else(|| {
            ForgeError::new(ERR_PACK_INVALID_ZIP, "central directory cursor overflow")
        })?;
    if cd_end > eocd_offset {
        return Err(ForgeError::new(
            ERR_PACK_INVALID_ZIP,
            format!("truncated central directory header at entry #{idx}"),
        ));
    }

    let cd_sig = read_u32_le(bytes, cursor)?;
    if cd_sig != CENTRAL_DIR_HEADER_SIG {
        return Err(ForgeError::new(
            ERR_PACK_INVALID_ZIP,
            format!("invalid central directory signature at entry #{idx}: 0x{cd_sig:08X}"),
        ));
    }

    let method = read_u16_le(bytes, cursor + 10)?;
    if method != ZIP_METHOD_STORED {
        return Err(ForgeError::new(
            ERR_PACK_INVALID_ZIP,
            format!("unsupported ZIP compression method {method} at entry #{idx}"),
        ));
    }

    let cd_crc = read_u32_le(bytes, cursor + 16)?;
    let cd_comp_size = read_u32_le(bytes, cursor + 20)?;
    let cd_uncomp_size = read_u32_le(bytes, cursor + 24)?;
    if cd_comp_size != cd_uncomp_size {
        return Err(ForgeError::new(
            ERR_PACK_INVALID_ZIP,
            format!("stored ZIP entry #{idx} has mismatched compressed/uncompressed sizes"),
        ));
    }

    let name_len = usize::from(read_u16_le(bytes, cursor + 28)?);
    let extra_len = usize::from(read_u16_le(bytes, cursor + 30)?);
    let entry_comment_len = usize::from(read_u16_le(bytes, cursor + 32)?);
    let local_offset = usize::try_from(read_u32_le(bytes, cursor + 42)?)
        .map_err(|_| ForgeError::new(ERR_PACK_INVALID_ZIP, "ZIP local header offset overflow"))?;

    let name_end = cd_end
        .checked_add(name_len)
        .ok_or_else(|| ForgeError::new(ERR_PACK_INVALID_ZIP, "entry name length overflow"))?;
    let next_cursor = name_end
        .checked_add(extra_len)
        .and_then(|v| v.checked_add(entry_comment_len))
        .ok_or_else(|| ForgeError::new(ERR_PACK_INVALID_ZIP, "central entry length overflow"))?;
    if next_cursor > eocd_offset {
        return Err(ForgeError::new(
            ERR_PACK_INVALID_ZIP,
            format!("truncated central directory variable fields at entry #{idx}"),
        ));
    }

    let raw_name = core::str::from_utf8(&bytes[cd_end..name_end]).map_err(|err| {
        ForgeError::new(
            ERR_PACK_INVALID_ZIP,
            format!("entry #{idx} filename is not valid UTF-8"),
        )
        .with_source(err)
    })?;
    let path = normalize_archive_path(raw_name).map_err(|err| {
        ForgeError::new(
            ERR_PACK_INVALID_ZIP,
            format!("entry #{idx} contains unsafe path `{raw_name}`"),
        )
        .with_source(err)
    })?;
    if !seen_paths.insert(path.clone()) {
        return Err(ForgeError::new(
            ERR_PACK_INVALID_ZIP,
            format!("duplicate entry `{path}` in ZIP archive"),
        ));
    }

    let data = read_and_verify_local_entry(
        bytes,
        local_offset,
        cd_offset,
        &path,
        cd_crc,
        cd_uncomp_size,
    )?;
    Ok((
        ZipEntry {
            path,
            data,
            crc32: cd_crc,
        },
        next_cursor,
    ))
}

fn read_and_verify_local_entry(
    bytes: &[u8],
    local_offset: usize,
    cd_offset: usize,
    expected_path: &str,
    expected_crc: u32,
    expected_size: u32,
) -> Result<Vec<u8>> {
    let header_end = local_offset
        .checked_add(LOCAL_HEADER_FIXED_LEN)
        .ok_or_else(|| ForgeError::new(ERR_PACK_INVALID_ZIP, "local header offset overflow"))?;
    if header_end > cd_offset {
        return Err(ForgeError::new(
            ERR_PACK_INVALID_ZIP,
            format!("local file header for `{expected_path}` extends past central directory"),
        ));
    }

    let sig = read_u32_le(bytes, local_offset)?;
    if sig != LOCAL_FILE_HEADER_SIG {
        return Err(ForgeError::new(
            ERR_PACK_INVALID_ZIP,
            format!("invalid local file header signature for `{expected_path}`: 0x{sig:08X}"),
        ));
    }

    let method = read_u16_le(bytes, local_offset + 8)?;
    let local_crc = read_u32_le(bytes, local_offset + 14)?;
    let local_comp = read_u32_le(bytes, local_offset + 18)?;
    let local_uncomp = read_u32_le(bytes, local_offset + 22)?;
    let name_len = usize::from(read_u16_le(bytes, local_offset + 26)?);
    let extra_len = usize::from(read_u16_le(bytes, local_offset + 28)?);

    if method != ZIP_METHOD_STORED
        || local_crc != expected_crc
        || local_comp != expected_size
        || local_uncomp != expected_size
    {
        return Err(ForgeError::new(
            ERR_PACK_INVALID_ZIP,
            format!("local header metadata mismatch for `{expected_path}`"),
        ));
    }

    let name_end = header_end
        .checked_add(name_len)
        .ok_or_else(|| ForgeError::new(ERR_PACK_INVALID_ZIP, "local header name overflow"))?;
    let data_start = name_end
        .checked_add(extra_len)
        .ok_or_else(|| ForgeError::new(ERR_PACK_INVALID_ZIP, "local header extra overflow"))?;
    let expected_size_usize = usize::try_from(expected_size)
        .map_err(|_| ForgeError::new(ERR_PACK_INVALID_ZIP, "entry size exceeds usize"))?;
    let data_end = data_start
        .checked_add(expected_size_usize)
        .ok_or_else(|| ForgeError::new(ERR_PACK_INVALID_ZIP, "local entry data range overflow"))?;

    if data_end > cd_offset {
        return Err(ForgeError::new(
            ERR_PACK_INVALID_ZIP,
            format!("payload for `{expected_path}` extends past central directory"),
        ));
    }

    let local_name = core::str::from_utf8(&bytes[header_end..name_end]).map_err(|err| {
        ForgeError::new(
            ERR_PACK_INVALID_ZIP,
            format!("local header filename for `{expected_path}` is not valid UTF-8"),
        )
        .with_source(err)
    })?;
    if local_name != expected_path {
        return Err(ForgeError::new(
            ERR_PACK_INVALID_ZIP,
            format!(
                "local header filename `{local_name}` disagrees with central directory `{expected_path}`"
            ),
        ));
    }

    let data = &bytes[data_start..data_end];
    let actual_crc = crc32_ieee(data);
    if actual_crc != expected_crc {
        return Err(ForgeError::new(
            ERR_PACK_INVALID_ZIP,
            format!(
                "CRC-32 mismatch for `{expected_path}`: expected 0x{expected_crc:08X}, computed 0x{actual_crc:08X}"
            ),
        ));
    }

    Ok(data.to_vec())
}

fn read_u16_le(bytes: &[u8], offset: usize) -> Result<u16> {
    let slice = bytes
        .get(offset..offset + 2)
        .ok_or_else(|| ForgeError::new(ERR_PACK_INVALID_ZIP, "unexpected EOF reading u16"))?;
    Ok(u16::from_le_bytes([slice[0], slice[1]]))
}

fn read_u32_le(bytes: &[u8], offset: usize) -> Result<u32> {
    let slice = bytes
        .get(offset..offset + 4)
        .ok_or_else(|| ForgeError::new(ERR_PACK_INVALID_ZIP, "unexpected EOF reading u32"))?;
    Ok(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crc32_matches_ieee_standard_test_vector() {
        assert_eq!(crc32_ieee(b""), 0x0000_0000);
        assert_eq!(crc32_ieee(b"123456789"), 0xCBF4_3926);
    }

    #[test]
    fn deterministic_zip_is_order_independent_and_round_trips() -> Result<()> {
        let a = ZipEntry::new("bin\\forge.exe", b"MZ-FORGE-BIN".to_vec())?;
        let b = ZipEntry::new("README.txt", b"FORGE Portable Bundle\n".to_vec())?;

        let zip1 = write_deterministic_zip(&[a.clone(), b.clone()])?;
        let zip2 = write_deterministic_zip(&[b, a])?;
        assert_eq!(zip1, zip2, "ZIP bytes must be independent of input order");

        let parsed = read_zip_archive(&zip1)?;
        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed[0].path, "README.txt");
        assert_eq!(parsed[0].data, b"FORGE Portable Bundle\n");
        assert_eq!(parsed[1].path, "bin/forge.exe");
        assert_eq!(parsed[1].data, b"MZ-FORGE-BIN");
        Ok(())
    }

    #[test]
    fn rejects_unsafe_paths_and_corrupted_crc() -> Result<()> {
        assert!(normalize_archive_path("").is_err());
        assert!(normalize_archive_path("../escape.txt").is_err());
        assert!(normalize_archive_path("a/../b.txt").is_err());
        assert!(normalize_archive_path("/abs/path.txt").is_err());
        assert!(normalize_archive_path("C:\\Windows\\cmd.exe").is_err());

        let entry = ZipEntry::new("hello.txt", b"integrity-check".to_vec())?;
        let mut archive = write_deterministic_zip(&[entry])?;
        // Flip 1 byte in the payload region (right after 30-byte local header + 9-byte name)
        archive[39] ^= 0x01;
        let err = read_zip_archive(&archive).err();
        assert!(err.is_some());
        if let Some(e) = err {
            assert_eq!(e.code(), ERR_PACK_INVALID_ZIP);
        }
        Ok(())
    }
}
