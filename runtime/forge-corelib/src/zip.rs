//! Pure-safe PKWARE ZIP archive codec and `System.IO.Compression.ZipArchive`,
//! `ZipArchiveEntry`, and `ZipFile` BCL intrinsics (`#![forbid(unsafe_code)]`, zero external
//! crates).
//!
//! Built directly on `ForgeCLR`'s pure-safe RFC 1951 DEFLATE/INFLATE codec and IEEE 802.3
//! CRC-32 checksum in [`crate::compression`] for full bidirectional `.NET 10` interoperability.

use std::fs;
use std::path::{Component, Path, PathBuf};

use forge_eh::BuiltInExceptionKind;
use forge_foundation::{ForgeError, Result};
use forge_gc::{ArrayElementKind, GcRef, HeapObject, ManagedValue, TypeId, ZipArchiveModeKind};
use forge_metadata::{ElementType, MethodSig};

use crate::compression::{crc32, deflate_raw, inflate_raw};
use crate::streams::{
    check_stream_can_read, check_stream_can_write, dispose_managed_stream_object,
    open_file_stream_direct, stream_overwrite_all, stream_read_all_from_start,
    write_bytes_to_local_stream,
};
use crate::{CoreLibContext, CoreLibOutcome, CoreValue, collect_roots, require_arg};

const LFH_SIG: u32 = 0x0403_4B50;
const CDFH_SIG: u32 = 0x0201_4B50;
const EOCD_SIG: u32 = 0x0605_4B50;

const METHOD_STORED: u16 = 0;
const METHOD_DEFLATE: u16 = 8;

/// General-purpose bit flag 11 indicating UTF-8 encoded filename/comment.
const FLAG_UTF8: u16 = 0x0800;
/// MS-DOS date `1980-01-01` (day=1, month=1, year=0).
const DEFAULT_DOS_DATE: u16 = 0x0021;
/// MS-DOS time `00:00:00`.
const DEFAULT_DOS_TIME: u16 = 0x0000;

/// Parsed PKWARE ZIP archive entry record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedZipEntry {
    /// Entry path stored inside the archive (UTF-8).
    pub full_name: String,
    /// Compression method (`0` = Stored, `8` = Deflate).
    pub compression_method: u16,
    /// Expected IEEE 802.3 CRC-32 checksum of the uncompressed payload.
    pub crc32: u32,
    /// Expected uncompressed payload size in bytes.
    pub uncompressed_length: u64,
    /// Compressed payload size in bytes.
    pub compressed_length: u64,
    /// Raw compressed (or stored) payload bytes.
    pub compressed_data: Vec<u8>,
}

/// Entry descriptor used when serializing a PKWARE ZIP archive.
#[derive(Debug, Clone)]
pub struct ZipWriteEntry<'a> {
    /// Entry path inside the archive.
    pub full_name: &'a str,
    /// Compression method (`0` = Stored, `8` = Deflate).
    pub compression_method: u16,
    /// IEEE 802.3 CRC-32 checksum of the uncompressed payload.
    pub crc32: u32,
    /// Uncompressed payload size in bytes.
    pub uncompressed_length: u64,
    /// Compressed (or stored) payload bytes.
    pub compressed_data: &'a [u8],
}

fn read_u16_le(data: &[u8], offset: usize) -> Option<u16> {
    let slice = data.get(offset..offset + 2)?;
    Some(u16::from_le_bytes([slice[0], slice[1]]))
}

fn read_u32_le(data: &[u8], offset: usize) -> Option<u32> {
    let slice = data.get(offset..offset + 4)?;
    Some(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

/// Parses a PKWARE ZIP byte buffer via its End of Central Directory (EOCD) and Central
/// Directory records, validating signatures, bounds, and Local File Headers.
///
/// Supports both Stored (`method 0`) and Deflate (`method 8`, including `.NET 10` dynamic
/// Huffman `BTYPE=2` and data-descriptor bit 3 entries).
///
/// # Errors
///
/// Returns an error string if the archive is truncated, corrupt, or missing a valid EOCD /
/// Central Directory / Local File Header.
#[allow(clippy::too_many_lines)]
pub fn parse_zip_archive(data: &[u8]) -> core::result::Result<Vec<ParsedZipEntry>, String> {
    if data.len() < 22 {
        return Err(String::from(
            "End of Central Directory record could not be found.",
        ));
    }

    // Locate EOCD scanning backwards within the maximum 64 KiB comment window.
    let min_eocd_pos = data.len().saturating_sub(22 + 65_535);
    let mut eocd_pos = None;
    let mut pos = data.len() - 22;
    loop {
        if read_u32_le(data, pos) == Some(EOCD_SIG)
            && let Some(comment_len) = read_u16_le(data, pos + 20)
            && pos + 22 + usize::from(comment_len) == data.len()
        {
            eocd_pos = Some(pos);
            break;
        }
        if pos == min_eocd_pos {
            break;
        }
        pos -= 1;
    }

    let Some(eocd) = eocd_pos else {
        return Err(String::from(
            "End of Central Directory record could not be found.",
        ));
    };

    let disk_num = read_u16_le(data, eocd + 4).unwrap_or(0);
    let cd_start_disk = read_u16_le(data, eocd + 6).unwrap_or(0);
    let entries_on_disk = read_u16_le(data, eocd + 8).unwrap_or(0);
    let total_entries = read_u16_le(data, eocd + 10).unwrap_or(0);
    let cd_size = read_u32_le(data, eocd + 12).unwrap_or(0) as usize;
    let cd_offset = read_u32_le(data, eocd + 16).unwrap_or(0) as usize;

    if disk_num != 0 || cd_start_disk != 0 || entries_on_disk != total_entries {
        return Err(String::from("Multi-disk ZIP archives are not supported."));
    }
    let Some(cd_end) = cd_offset.checked_add(cd_size) else {
        return Err(String::from("Central Directory offset/size overflow."));
    };
    if cd_end > eocd {
        return Err(String::from(
            "Central Directory extends past End of Central Directory record.",
        ));
    }

    let mut entries = Vec::with_capacity(usize::from(total_entries));
    let mut cursor = cd_offset;
    for _ in 0..total_entries {
        if cursor + 46 > cd_end {
            return Err(String::from("Truncated Central Directory File Header."));
        }
        if read_u32_le(data, cursor) != Some(CDFH_SIG) {
            return Err(String::from(
                "Invalid Central Directory File Header signature.",
            ));
        }
        let compression_method = read_u16_le(data, cursor + 10).unwrap_or(0);
        let entry_crc = read_u32_le(data, cursor + 16).unwrap_or(0);
        let comp_size = read_u32_le(data, cursor + 20).unwrap_or(0);
        let uncomp_size = read_u32_le(data, cursor + 24).unwrap_or(0);
        let name_len = usize::from(read_u16_le(data, cursor + 28).unwrap_or(0));
        let extra_len = usize::from(read_u16_le(data, cursor + 30).unwrap_or(0));
        let comment_len = usize::from(read_u16_le(data, cursor + 32).unwrap_or(0));
        let lfh_offset = read_u32_le(data, cursor + 42).unwrap_or(0) as usize;

        let name_start = cursor + 46;
        let Some(name_end) = name_start.checked_add(name_len) else {
            return Err(String::from("Central Directory filename length overflow."));
        };
        let Some(next_cursor) = name_end
            .checked_add(extra_len)
            .and_then(|v| v.checked_add(comment_len))
        else {
            return Err(String::from(
                "Central Directory extra/comment length overflow.",
            ));
        };
        if next_cursor > cd_end {
            return Err(String::from(
                "Central Directory entry extends past Central Directory end.",
            ));
        }
        let name_bytes = &data[name_start..name_end];
        let full_name = String::from_utf8_lossy(name_bytes).into_owned();

        // Validate Local File Header and slice out the exact compressed payload.
        if lfh_offset + 30 > cd_offset {
            return Err(String::from("Local File Header offset out of bounds."));
        }
        if read_u32_le(data, lfh_offset) != Some(LFH_SIG) {
            return Err(String::from("Invalid Local File Header signature."));
        }
        let lfh_name_len = usize::from(read_u16_le(data, lfh_offset + 26).unwrap_or(0));
        let lfh_extra_len = usize::from(read_u16_le(data, lfh_offset + 28).unwrap_or(0));
        let Some(payload_start) = lfh_offset
            .checked_add(30)
            .and_then(|v| v.checked_add(lfh_name_len))
            .and_then(|v| v.checked_add(lfh_extra_len))
        else {
            return Err(String::from("Local File Header size overflow."));
        };
        let comp_len_usize = comp_size as usize;
        let Some(payload_end) = payload_start.checked_add(comp_len_usize) else {
            return Err(String::from("ZIP entry payload range overflow."));
        };
        if payload_end > cd_offset {
            return Err(String::from(
                "ZIP entry payload extends past Central Directory start.",
            ));
        }
        let compressed_data = data[payload_start..payload_end].to_vec();

        entries.push(ParsedZipEntry {
            full_name,
            compression_method,
            crc32: entry_crc,
            uncompressed_length: u64::from(uncomp_size),
            compressed_length: u64::from(comp_size),
            compressed_data,
        });

        cursor = next_cursor;
    }

    Ok(entries)
}

/// Decompresses a single ZIP entry payload (`Stored` or `Deflate`) and validates both
/// uncompressed byte length and IEEE 802.3 CRC-32 checksum.
///
/// # Errors
///
/// Returns an error string if the compression method is unsupported, DEFLATE decoding
/// fails, the uncompressed length mismatches, or CRC-32 verification fails.
pub fn decompress_zip_entry(
    compression_method: u16,
    compressed_data: &[u8],
    expected_uncompressed_length: u64,
    expected_crc32: u32,
) -> core::result::Result<Vec<u8>, String> {
    let raw = match compression_method {
        METHOD_STORED => compressed_data.to_vec(),
        METHOD_DEFLATE => inflate_raw(compressed_data)?,
        other => {
            return Err(format!(
                "Unsupported ZIP compression method {other} (expected Stored=0 or Deflate=8)."
            ));
        }
    };

    if raw.len() as u64 != expected_uncompressed_length {
        return Err(format!(
            "ZIP entry uncompressed length mismatch: expected {expected_uncompressed_length}, actual {}.",
            raw.len()
        ));
    }
    let actual_crc = crc32(&raw);
    if actual_crc != expected_crc32 {
        return Err(format!(
            "ZIP entry CRC-32 mismatch: expected 0x{expected_crc32:08X}, computed 0x{actual_crc:08X}."
        ));
    }
    Ok(raw)
}

/// Encodes an uncompressed entry payload according to `compression_method` (`0` = Stored,
/// `8` = Deflate), returning `(crc32, uncompressed_len, compressed_bytes)`.
pub fn encode_zip_entry_payload(compression_method: u16, raw: &[u8]) -> (u32, u64, Vec<u8>) {
    let checksum = crc32(raw);
    let uncompressed_len = raw.len() as u64;
    let compressed = match compression_method {
        METHOD_STORED => raw.to_vec(),
        _ => deflate_raw(raw),
    };
    (checksum, uncompressed_len, compressed)
}

/// Serializes a list of [`ZipWriteEntry`] records into a complete, standard-compliant
/// PKWARE ZIP byte image (Local File Headers + Central Directory + EOCD).
///
/// # Errors
///
/// Returns an error string if entry counts, filenames, or offsets exceed 32-bit ZIP limits.
pub fn serialize_zip_archive(
    entries: &[ZipWriteEntry<'_>],
) -> core::result::Result<Vec<u8>, String> {
    let entry_count = u16::try_from(entries.len())
        .map_err(|_| String::from("ZIP archive exceeds 65535 entries."))?;

    let mut out = Vec::new();
    let mut local_offsets: Vec<u32> = Vec::with_capacity(entries.len());

    // 1. Write Local File Headers + compressed payloads.
    for entry in entries {
        let lfh_offset = u32::try_from(out.len())
            .map_err(|_| String::from("ZIP archive exceeds 4 GiB 32-bit offset limit."))?;
        local_offsets.push(lfh_offset);

        let name_bytes = entry.full_name.as_bytes();
        let name_len = u16::try_from(name_bytes.len())
            .map_err(|_| String::from("ZIP entry name exceeds 65535 bytes."))?;
        let comp_len = u32::try_from(entry.compressed_data.len())
            .map_err(|_| String::from("ZIP entry compressed payload exceeds 4 GiB."))?;
        let uncomp_len = u32::try_from(entry.uncompressed_length)
            .map_err(|_| String::from("ZIP entry uncompressed payload exceeds 4 GiB."))?;
        let flags = if entry.full_name.is_ascii() {
            0u16
        } else {
            FLAG_UTF8
        };

        out.extend_from_slice(&LFH_SIG.to_le_bytes());
        out.extend_from_slice(&20u16.to_le_bytes()); // version needed: 2.0
        out.extend_from_slice(&flags.to_le_bytes());
        out.extend_from_slice(&entry.compression_method.to_le_bytes());
        out.extend_from_slice(&DEFAULT_DOS_TIME.to_le_bytes());
        out.extend_from_slice(&DEFAULT_DOS_DATE.to_le_bytes());
        out.extend_from_slice(&entry.crc32.to_le_bytes());
        out.extend_from_slice(&comp_len.to_le_bytes());
        out.extend_from_slice(&uncomp_len.to_le_bytes());
        out.extend_from_slice(&name_len.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes()); // extra len = 0
        out.extend_from_slice(name_bytes);
        out.extend_from_slice(entry.compressed_data);
    }

    // 2. Write Central Directory File Headers.
    let cd_offset = u32::try_from(out.len())
        .map_err(|_| String::from("ZIP Central Directory offset exceeds 4 GiB."))?;

    for (entry, &lfh_offset) in entries.iter().zip(local_offsets.iter()) {
        let name_bytes = entry.full_name.as_bytes();
        #[allow(clippy::cast_possible_truncation)]
        let name_len = name_bytes.len() as u16;
        #[allow(clippy::cast_possible_truncation)]
        let comp_len = entry.compressed_data.len() as u32;
        #[allow(clippy::cast_possible_truncation)]
        let uncomp_len = entry.uncompressed_length as u32;
        let flags = if entry.full_name.is_ascii() {
            0u16
        } else {
            FLAG_UTF8
        };

        out.extend_from_slice(&CDFH_SIG.to_le_bytes());
        out.extend_from_slice(&20u16.to_le_bytes()); // version made by: 2.0
        out.extend_from_slice(&20u16.to_le_bytes()); // version needed: 2.0
        out.extend_from_slice(&flags.to_le_bytes());
        out.extend_from_slice(&entry.compression_method.to_le_bytes());
        out.extend_from_slice(&DEFAULT_DOS_TIME.to_le_bytes());
        out.extend_from_slice(&DEFAULT_DOS_DATE.to_le_bytes());
        out.extend_from_slice(&entry.crc32.to_le_bytes());
        out.extend_from_slice(&comp_len.to_le_bytes());
        out.extend_from_slice(&uncomp_len.to_le_bytes());
        out.extend_from_slice(&name_len.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes()); // extra len
        out.extend_from_slice(&0u16.to_le_bytes()); // comment len
        out.extend_from_slice(&0u16.to_le_bytes()); // disk number start
        out.extend_from_slice(&0u16.to_le_bytes()); // internal file attributes
        out.extend_from_slice(&0u32.to_le_bytes()); // external file attributes
        out.extend_from_slice(&lfh_offset.to_le_bytes());
        out.extend_from_slice(name_bytes);
    }

    let cd_size = u32::try_from(out.len() - cd_offset as usize)
        .map_err(|_| String::from("ZIP Central Directory size exceeds 4 GiB."))?;

    // 3. Write End of Central Directory Record (EOCD).
    out.extend_from_slice(&EOCD_SIG.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes()); // disk number
    out.extend_from_slice(&0u16.to_le_bytes()); // start disk
    out.extend_from_slice(&entry_count.to_le_bytes());
    out.extend_from_slice(&entry_count.to_le_bytes());
    out.extend_from_slice(&cd_size.to_le_bytes());
    out.extend_from_slice(&cd_offset.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes()); // comment length

    Ok(out)
}

fn entry_file_name(full_name: &str) -> &str {
    match full_name.rfind(['/', '\\']) {
        Some(idx) => &full_name[idx + 1..],
        None => full_name,
    }
}

const fn compression_level_to_method(level: i32) -> core::result::Result<u16, ()> {
    match level {
        0 | 1 | 3 => Ok(METHOD_DEFLATE), // Optimal, Fastest, SmallestSize
        2 => Ok(METHOD_STORED),          // NoCompression
        _ => Err(()),
    }
}

const fn parse_zip_archive_mode(raw: i32) -> Option<ZipArchiveModeKind> {
    match raw {
        0 => Some(ZipArchiveModeKind::Read),
        1 => Some(ZipArchiveModeKind::Create),
        2 => Some(ZipArchiveModeKind::Update),
        _ => None,
    }
}

/// Commits any buffered writes from a [`HeapObject::ZipEntryStream`] into its owning
/// [`HeapObject::ZipArchiveEntry`].
///
/// # Errors
///
/// Returns a [`ForgeError`] if heap handles are invalid.
pub(crate) fn commit_zip_entry_stream(
    ctx: &mut CoreLibContext<'_>,
    stream_ref: GcRef,
) -> Result<()> {
    let commit_data = match ctx.heap.get_mut(stream_ref)? {
        HeapObject::ZipEntryStream {
            entry,
            buffer,
            dirty,
            ..
        } => {
            if !*dirty {
                return Ok(());
            }
            *dirty = false;
            (*entry, buffer.clone())
        }
        _ => return Ok(()),
    };

    let (entry_ref, raw_bytes) = commit_data;
    let method = match ctx.heap.get(entry_ref)? {
        HeapObject::ZipArchiveEntry {
            compression_method, ..
        } => *compression_method,
        _ => return Ok(()),
    };
    let (checksum, uncomp_len, comp_bytes) = encode_zip_entry_payload(method, &raw_bytes);
    if let HeapObject::ZipArchiveEntry {
        crc32: entry_crc,
        uncompressed_length,
        compressed_length,
        compressed_data,
        ..
    } = ctx.heap.get_mut(entry_ref)?
    {
        *entry_crc = checksum;
        *uncompressed_length = uncomp_len;
        *compressed_length = comp_bytes.len() as u64;
        *compressed_data = comp_bytes;
    }
    Ok(())
}

/// Disposes a managed `System.IO.Compression.ZipArchive`, serializing all live entries to
/// the backing stream in `Create`/`Update` mode and respecting `leaveOpen`.
///
/// # Errors
///
/// Returns a [`ForgeError`] if heap inspection fails.
pub fn dispose_zip_archive(
    ctx: &mut CoreLibContext<'_>,
    archive_ref: GcRef,
) -> Result<CoreLibOutcome> {
    let (stream_ref, mode, leave_open, entry_refs) = match ctx.heap.get_mut(archive_ref)? {
        HeapObject::ZipArchive {
            stream,
            mode,
            leave_open,
            entries,
            disposed,
        } => {
            if *disposed {
                return Ok(CoreLibOutcome::Returned(None));
            }
            *disposed = true;
            (*stream, *mode, *leave_open, entries.clone())
        }
        other => {
            return Err(ForgeError::runtime(
                506,
                format!("expected ZipArchive, found {}", other.runtime_type_id()),
            ));
        }
    };

    let mut outcome = CoreLibOutcome::Returned(None);

    if matches!(
        mode,
        ZipArchiveModeKind::Create | ZipArchiveModeKind::Update
    ) {
        // Snapshot all non-deleted entries into owned tuples before serialization.
        let mut owned_entries: Vec<(String, u16, u32, u64, Vec<u8>)> =
            Vec::with_capacity(entry_refs.len());
        for entry_ref in entry_refs {
            if let HeapObject::ZipArchiveEntry {
                full_name,
                compression_method,
                crc32: entry_crc,
                uncompressed_length,
                compressed_data,
                deleted,
                ..
            } = ctx.heap.get(entry_ref)?
                && !*deleted
            {
                owned_entries.push((
                    full_name.clone(),
                    *compression_method,
                    *entry_crc,
                    *uncompressed_length,
                    compressed_data.clone(),
                ));
            }
        }
        let write_entries: Vec<ZipWriteEntry<'_>> = owned_entries
            .iter()
            .map(
                |(full_name, method, entry_crc, uncomp_len, comp_data)| ZipWriteEntry {
                    full_name: full_name.as_str(),
                    compression_method: *method,
                    crc32: *entry_crc,
                    uncompressed_length: *uncomp_len,
                    compressed_data: comp_data.as_slice(),
                },
            )
            .collect();

        match serialize_zip_archive(&write_entries) {
            Ok(zip_bytes) => {
                outcome = match mode {
                    ZipArchiveModeKind::Create => {
                        write_bytes_to_local_stream(ctx, stream_ref, &zip_bytes)?
                    }
                    ZipArchiveModeKind::Update => {
                        stream_overwrite_all(ctx, stream_ref, &zip_bytes)?
                    }
                    ZipArchiveModeKind::Read => CoreLibOutcome::Returned(None),
                };
            }
            Err(msg) => {
                outcome =
                    CoreLibOutcome::throw_with_message(BuiltInExceptionKind::IoException, msg);
            }
        }
    }

    if !leave_open {
        let close_out = dispose_managed_stream_object(ctx, stream_ref)?;
        if matches!(outcome, CoreLibOutcome::Returned(_)) {
            outcome = close_out;
        }
    }

    Ok(outcome)
}

// ============================================================================
// CoreLib Dispatch: System.IO.Compression.ZipArchive
// ============================================================================

/// Dispatches `newobj` for `System.IO.Compression.ZipArchive`.
///
/// # Errors
///
/// Returns a [`ForgeError`] if arguments mismatch or heap allocation fails.
pub(crate) fn dispatch_zip_archive_ctor(
    ctx: &mut CoreLibContext<'_>,
    sig: &MethodSig,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    let (stream_val, mode_raw, leave_open) = match sig.params.as_slice() {
        [ElementType::Class(_)] => (require_arg(args, 0)?, 0i32, false),
        [ElementType::Class(_), ElementType::ValueType(_)] => (
            require_arg(args, 0)?,
            require_arg(args, 1)?.expect_i32("ZipArchive..ctor(Stream, ZipArchiveMode)")?,
            false,
        ),
        [
            ElementType::Class(_),
            ElementType::ValueType(_),
            ElementType::Boolean,
        ] => (
            require_arg(args, 0)?,
            require_arg(args, 1)?.expect_i32("ZipArchive..ctor(Stream, ZipArchiveMode, bool)")?,
            require_arg(args, 2)?.expect_i32("ZipArchive..ctor leaveOpen")? != 0,
        ),
        // (Stream, ZipArchiveMode, bool leaveOpen, Encoding entryNameEncoding)
        [
            ElementType::Class(_),
            ElementType::ValueType(_),
            ElementType::Boolean,
            ElementType::Class(_),
        ] => (
            require_arg(args, 0)?,
            require_arg(args, 1)?
                .expect_i32("ZipArchive..ctor(Stream, ZipArchiveMode, bool, Encoding)")?,
            require_arg(args, 2)?.expect_i32("ZipArchive..ctor leaveOpen")? != 0,
        ),
        _ => return Ok(CoreLibOutcome::NotHandled),
    };

    let CoreValue::ObjectRef(stream_ref) = stream_val else {
        return Ok(CoreLibOutcome::throw_with_message(
            BuiltInExceptionKind::ArgumentNullException,
            "Value cannot be null. (Parameter 'stream')",
        ));
    };
    let Some(mode) = parse_zip_archive_mode(mode_raw) else {
        return Ok(CoreLibOutcome::throw_with_message(
            BuiltInExceptionKind::ArgumentOutOfRangeException,
            "Specified argument was out of the range of valid values. (Parameter 'mode')",
        ));
    };

    create_zip_archive_object(
        ctx,
        stream_ref,
        mode,
        leave_open,
        &collect_roots(None, args),
    )
}

fn create_zip_archive_object(
    ctx: &mut CoreLibContext<'_>,
    stream_ref: GcRef,
    mode: ZipArchiveModeKind,
    leave_open: bool,
    extra_roots: &[GcRef],
) -> Result<CoreLibOutcome> {
    // Validate stream capabilities according to `.NET 10` ZipArchive rules.
    match mode {
        ZipArchiveModeKind::Read => {
            if let Err(outcome) = check_stream_can_read(ctx, stream_ref)? {
                return Ok(outcome);
            }
        }
        ZipArchiveModeKind::Create => {
            if let Err(outcome) = check_stream_can_write(ctx, stream_ref)? {
                return Ok(outcome);
            }
        }
        ZipArchiveModeKind::Update => {
            if let Err(outcome) = check_stream_can_read(ctx, stream_ref)? {
                return Ok(outcome);
            }
            if let Err(outcome) = check_stream_can_write(ctx, stream_ref)? {
                return Ok(outcome);
            }
        }
    }

    let parsed_entries = match mode {
        ZipArchiveModeKind::Create => Vec::new(),
        ZipArchiveModeKind::Read => {
            let bytes = match stream_read_all_from_start(ctx, stream_ref)? {
                Ok(b) => b,
                Err(outcome) => return Ok(outcome),
            };
            match parse_zip_archive(&bytes) {
                Ok(entries) => entries,
                Err(msg) => {
                    return Ok(CoreLibOutcome::throw_with_message(
                        BuiltInExceptionKind::InvalidDataException,
                        msg,
                    ));
                }
            }
        }
        ZipArchiveModeKind::Update => {
            let bytes = match stream_read_all_from_start(ctx, stream_ref)? {
                Ok(b) => b,
                Err(outcome) => return Ok(outcome),
            };
            if bytes.is_empty() {
                Vec::new()
            } else {
                match parse_zip_archive(&bytes) {
                    Ok(entries) => entries,
                    Err(msg) => {
                        return Ok(CoreLibOutcome::throw_with_message(
                            BuiltInExceptionKind::InvalidDataException,
                            msg,
                        ));
                    }
                }
            }
        }
    };

    let mut roots = extra_roots.to_vec();
    roots.push(stream_ref);
    ctx.maybe_gc(&roots)?;
    let archive_ref = ctx.heap.alloc_zip_archive(stream_ref, mode, leave_open)?;
    roots.push(archive_ref);

    let mut entry_refs = Vec::with_capacity(parsed_entries.len());
    for entry in parsed_entries {
        let entry_ref = ctx.heap.alloc_zip_archive_entry(
            archive_ref,
            entry.full_name,
            entry.compression_method,
            entry.crc32,
            entry.uncompressed_length,
            entry.compressed_length,
            entry.compressed_data,
        )?;
        entry_refs.push(entry_ref);
    }

    if let HeapObject::ZipArchive { entries, .. } = ctx.heap.get_mut(archive_ref)? {
        *entries = entry_refs;
    }

    Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
        archive_ref,
    ))))
}

/// Dispatches instance methods/properties on `System.IO.Compression.ZipArchive`.
///
/// # Errors
///
/// Returns a [`ForgeError`] if receiver/arguments mismatch or heap access fails.
#[allow(clippy::too_many_lines)]
pub(crate) fn dispatch_zip_archive_instance(
    ctx: &mut CoreLibContext<'_>,
    method_name: &str,
    sig: &MethodSig,
    receiver: CoreValue,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    let CoreValue::ObjectRef(archive_ref) = receiver else {
        if receiver == CoreValue::Null {
            return Ok(CoreLibOutcome::throw(
                BuiltInExceptionKind::NullReferenceException,
            ));
        }
        return Err(ForgeError::runtime(
            509,
            format!("ZipArchive::{method_name} requires object receiver, found {receiver}"),
        ));
    };

    if method_name == "Dispose" && sig.params.is_empty() {
        return dispose_zip_archive(ctx, archive_ref);
    }

    let (mode, disposed, entries_snapshot) = match ctx.heap.get(archive_ref)? {
        HeapObject::ZipArchive {
            mode,
            disposed,
            entries,
            ..
        } => (*mode, *disposed, entries.clone()),
        other => {
            return Err(ForgeError::runtime(
                506,
                format!("expected ZipArchive, found {}", other.runtime_type_id()),
            ));
        }
    };

    if method_name == "get_Mode" && sig.params.is_empty() {
        let mode_i32 = match mode {
            ZipArchiveModeKind::Read => 0,
            ZipArchiveModeKind::Create => 1,
            ZipArchiveModeKind::Update => 2,
        };
        return Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(mode_i32))));
    }

    if disposed {
        return Ok(CoreLibOutcome::throw(
            BuiltInExceptionKind::ObjectDisposedException,
        ));
    }

    let roots = collect_roots(Some(receiver), args);

    match (method_name, sig.params.as_slice()) {
        ("get_Entries", []) => {
            if mode == ZipArchiveModeKind::Create {
                return Ok(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::NotSupportedException,
                    "Cannot access entries in Create mode.",
                ));
            }
            let mut live_items = Vec::with_capacity(entries_snapshot.len());
            for entry_ref in entries_snapshot {
                if let HeapObject::ZipArchiveEntry { deleted: false, .. } =
                    ctx.heap.get(entry_ref)?
                {
                    live_items.push(ManagedValue::Object(entry_ref));
                }
            }
            ctx.maybe_gc(&roots)?;
            let list_ref = ctx.heap.alloc_list(
                TypeId::LIST,
                ArrayElementKind::Object(TypeId::ZIP_ARCHIVE_ENTRY),
                live_items.len(),
            )?;
            ctx.heap.list_items_mut(list_ref)?.1.extend(live_items);
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                list_ref,
            ))))
        }
        ("GetEntry", [ElementType::String]) => {
            if mode == ZipArchiveModeKind::Create {
                return Ok(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::NotSupportedException,
                    "Cannot access entries in Create mode.",
                ));
            }
            let CoreValue::ObjectRef(name_ref) = require_arg(args, 0)? else {
                return Ok(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::ArgumentNullException,
                    "Value cannot be null. (Parameter 'entryName')",
                ));
            };
            let needle = ctx.heap.get_string(name_ref)?.to_owned();
            for entry_ref in entries_snapshot {
                if let HeapObject::ZipArchiveEntry {
                    full_name,
                    deleted: false,
                    ..
                } = ctx.heap.get(entry_ref)?
                    && full_name == &needle
                {
                    return Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                        entry_ref,
                    ))));
                }
            }
            Ok(CoreLibOutcome::Returned(Some(CoreValue::Null)))
        }
        (
            "CreateEntry",
            [ElementType::String] | [ElementType::String, ElementType::ValueType(_)],
        ) => {
            if mode == ZipArchiveModeKind::Read {
                return Ok(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::NotSupportedException,
                    "Cannot create entries on an archive opened in read mode.",
                ));
            }
            let CoreValue::ObjectRef(name_ref) = require_arg(args, 0)? else {
                return Ok(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::ArgumentNullException,
                    "Value cannot be null. (Parameter 'entryName')",
                ));
            };
            let full_name = ctx.heap.get_string(name_ref)?.to_owned();
            if full_name.is_empty() {
                return Ok(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::ArgumentException,
                    "String cannot be empty. (Parameter 'entryName')",
                ));
            }
            let method = if sig.params.len() == 2 {
                let raw_level = require_arg(args, 1)?
                    .expect_i32("ZipArchive.CreateEntry(string, CompressionLevel)")?;
                match compression_level_to_method(raw_level) {
                    Ok(m) => m,
                    Err(()) => {
                        return Ok(CoreLibOutcome::throw_with_message(
                            BuiltInExceptionKind::ArgumentOutOfRangeException,
                            "Invalid CompressionLevel value.",
                        ));
                    }
                }
            } else {
                METHOD_DEFLATE
            };
            // Initialize empty entry payload properly so even an entry that is never opened
            // serializes with valid empty Stored or Deflate bytes!
            let (empty_crc, _, empty_comp) = encode_zip_entry_payload(method, &[]);
            ctx.maybe_gc(&roots)?;
            let entry_ref = ctx.heap.alloc_zip_archive_entry(
                archive_ref,
                full_name,
                method,
                empty_crc,
                0,
                empty_comp.len() as u64,
                empty_comp,
            )?;
            if let HeapObject::ZipArchive { entries, .. } = ctx.heap.get_mut(archive_ref)? {
                entries.push(entry_ref);
            }
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                entry_ref,
            ))))
        }
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}

// ============================================================================
// CoreLib Dispatch: System.IO.Compression.ZipArchiveEntry
// ============================================================================

/// Dispatches instance methods/properties on `System.IO.Compression.ZipArchiveEntry`.
///
/// # Errors
///
/// Returns a [`ForgeError`] if receiver/arguments mismatch or heap access fails.
#[allow(clippy::too_many_lines)]
pub(crate) fn dispatch_zip_archive_entry_instance(
    ctx: &mut CoreLibContext<'_>,
    method_name: &str,
    sig: &MethodSig,
    receiver: CoreValue,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    let CoreValue::ObjectRef(entry_ref) = receiver else {
        if receiver == CoreValue::Null {
            return Ok(CoreLibOutcome::throw(
                BuiltInExceptionKind::NullReferenceException,
            ));
        }
        return Err(ForgeError::runtime(
            509,
            format!("ZipArchiveEntry::{method_name} requires object receiver, found {receiver}"),
        ));
    };

    let (
        archive_ref,
        full_name,
        compression_method,
        entry_crc,
        uncompressed_length,
        compressed_length,
        compressed_data,
        deleted,
    ) = match ctx.heap.get(entry_ref)? {
        HeapObject::ZipArchiveEntry {
            archive,
            full_name,
            compression_method,
            crc32: entry_crc,
            uncompressed_length,
            compressed_length,
            compressed_data,
            deleted,
        } => (
            *archive,
            full_name.clone(),
            *compression_method,
            *entry_crc,
            *uncompressed_length,
            *compressed_length,
            compressed_data.clone(),
            *deleted,
        ),
        other => {
            return Err(ForgeError::runtime(
                506,
                format!(
                    "expected ZipArchiveEntry, found {}",
                    other.runtime_type_id()
                ),
            ));
        }
    };

    let (archive_mode, archive_disposed) = match ctx.heap.get(archive_ref)? {
        HeapObject::ZipArchive { mode, disposed, .. } => (*mode, *disposed),
        _ => (ZipArchiveModeKind::Read, true),
    };

    let roots = collect_roots(Some(receiver), args);

    match (method_name, sig.params.as_slice()) {
        ("get_Archive", []) => Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
            archive_ref,
        )))),
        ("get_FullName" | "ToString", []) => {
            ctx.maybe_gc(&roots)?;
            let s = ctx.heap.alloc_string(full_name)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(s))))
        }
        ("get_Name", []) => {
            let name = entry_file_name(&full_name).to_owned();
            ctx.maybe_gc(&roots)?;
            let s = ctx.heap.alloc_string(name)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(s))))
        }
        ("get_Length", []) => Ok(CoreLibOutcome::Returned(Some(CoreValue::I64(
            uncompressed_length.cast_signed(),
        )))),
        ("get_CompressedLength", []) => Ok(CoreLibOutcome::Returned(Some(CoreValue::I64(
            compressed_length.cast_signed(),
        )))),
        ("get_Crc32", []) => Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(
            entry_crc.cast_signed(),
        )))),
        ("Delete", []) => {
            if archive_disposed {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ObjectDisposedException,
                ));
            }
            if archive_mode != ZipArchiveModeKind::Update {
                return Ok(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::NotSupportedException,
                    "Delete can only be used when the archive is in Update mode.",
                ));
            }
            if !deleted {
                if let HeapObject::ZipArchiveEntry { deleted: del, .. } =
                    ctx.heap.get_mut(entry_ref)?
                {
                    *del = true;
                }
                if let HeapObject::ZipArchive { entries, .. } = ctx.heap.get_mut(archive_ref)? {
                    entries.retain(|&e| e != entry_ref);
                }
            }
            Ok(CoreLibOutcome::Returned(None))
        }
        ("Open", []) => {
            if archive_disposed {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ObjectDisposedException,
                ));
            }
            if deleted {
                return Ok(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::InvalidOperationException,
                    "Cannot open a deleted entry.",
                ));
            }
            let (can_read, can_write, can_seek, buffer, dirty) = match archive_mode {
                ZipArchiveModeKind::Read => {
                    match decompress_zip_entry(
                        compression_method,
                        &compressed_data,
                        uncompressed_length,
                        entry_crc,
                    ) {
                        Ok(raw) => (true, false, false, raw, false),
                        Err(msg) => {
                            return Ok(CoreLibOutcome::throw_with_message(
                                BuiltInExceptionKind::InvalidDataException,
                                msg,
                            ));
                        }
                    }
                }
                ZipArchiveModeKind::Create => (false, true, false, Vec::new(), true),
                ZipArchiveModeKind::Update => {
                    let raw = if uncompressed_length == 0 && compressed_data.is_empty() {
                        Vec::new()
                    } else {
                        match decompress_zip_entry(
                            compression_method,
                            &compressed_data,
                            uncompressed_length,
                            entry_crc,
                        ) {
                            Ok(bytes) => bytes,
                            Err(msg) => {
                                return Ok(CoreLibOutcome::throw_with_message(
                                    BuiltInExceptionKind::InvalidDataException,
                                    msg,
                                ));
                            }
                        }
                    };
                    (true, true, true, raw, false)
                }
            };
            ctx.maybe_gc(&roots)?;
            let entry_stream = ctx.heap.alloc_zip_entry_stream(
                entry_ref,
                archive_ref,
                can_read,
                can_write,
                can_seek,
                buffer,
                dirty,
            )?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                entry_stream,
            ))))
        }
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}

// ============================================================================
// CoreLib Dispatch: System.IO.Compression.ZipFile (static helpers)
// ============================================================================

fn collect_directory_files(
    cur_dir: &Path,
    prefix: &str,
    out: &mut Vec<(String, PathBuf)>,
) -> std::io::Result<()> {
    let mut entries: Vec<_> = fs::read_dir(cur_dir)?.collect::<std::io::Result<Vec<_>>>()?;
    entries.sort_by_key(fs::DirEntry::file_name);
    for entry in entries {
        let path = entry.path();
        let file_name = entry.file_name().to_string_lossy().into_owned();
        let rel = if prefix.is_empty() {
            file_name
        } else {
            format!("{prefix}/{file_name}")
        };
        if path.is_dir() {
            collect_directory_files(&path, &rel, out)?;
        } else if path.is_file() {
            out.push((rel, path));
        }
    }
    Ok(())
}

fn sanitize_zip_extract_path(dest_root: &Path, entry_name: &str) -> Option<PathBuf> {
    let mut target = dest_root.to_path_buf();
    for segment in entry_name.split(['/', '\\']) {
        if segment.is_empty() || segment == "." {
            continue;
        }
        if segment == ".." {
            return None;
        }
        let p = Path::new(segment);
        if p.components().any(|c| {
            matches!(
                c,
                Component::ParentDir | Component::RootDir | Component::Prefix(_)
            )
        }) {
            return None;
        }
        target.push(segment);
    }
    Some(target)
}

/// Dispatches static methods on `System.IO.Compression.ZipFile` (`OpenRead`, `Open`,
/// `CreateFromDirectory`, `ExtractToDirectory`).
///
/// # Errors
///
/// Returns a [`ForgeError`] if arguments mismatch or heap allocation fails.
#[allow(clippy::too_many_lines)]
pub(crate) fn dispatch_zip_file_static(
    ctx: &mut CoreLibContext<'_>,
    method_name: &str,
    sig: &MethodSig,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    let roots = collect_roots(None, args);
    match (method_name, sig.params.as_slice()) {
        ("OpenRead", [ElementType::String]) => {
            let CoreValue::ObjectRef(path_ref) = require_arg(args, 0)? else {
                return Ok(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::ArgumentNullException,
                    "Value cannot be null. (Parameter 'archiveFileName')",
                ));
            };
            let path = ctx.heap.get_string(path_ref)?.to_owned();
            let fs_ref = match open_file_stream_direct(ctx, &path, 3, 1, &roots)? {
                Ok(r) => r,
                Err(outcome) => return Ok(outcome),
            };
            create_zip_archive_object(ctx, fs_ref, ZipArchiveModeKind::Read, false, &roots)
        }
        ("Open", [ElementType::String, ElementType::ValueType(_)]) => {
            let CoreValue::ObjectRef(path_ref) = require_arg(args, 0)? else {
                return Ok(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::ArgumentNullException,
                    "Value cannot be null. (Parameter 'archiveFileName')",
                ));
            };
            let mode_raw =
                require_arg(args, 1)?.expect_i32("ZipFile.Open(string, ZipArchiveMode)")?;
            let Some(mode) = parse_zip_archive_mode(mode_raw) else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentOutOfRangeException,
                ));
            };
            let path = ctx.heap.get_string(path_ref)?.to_owned();
            let (file_mode, file_access) = match mode {
                ZipArchiveModeKind::Read => (3, 1),   // Open, Read
                ZipArchiveModeKind::Create => (1, 2), // CreateNew, Write
                ZipArchiveModeKind::Update => (4, 3), // OpenOrCreate, ReadWrite
            };
            let fs_ref = match open_file_stream_direct(ctx, &path, file_mode, file_access, &roots)?
            {
                Ok(r) => r,
                Err(outcome) => return Ok(outcome),
            };
            create_zip_archive_object(ctx, fs_ref, mode, false, &roots)
        }
        (
            "CreateFromDirectory",
            [ElementType::String, ElementType::String]
            | [
                ElementType::String,
                ElementType::String,
                ElementType::ValueType(_),
                ElementType::Boolean,
            ],
        ) => {
            let CoreValue::ObjectRef(src_ref) = require_arg(args, 0)? else {
                return Ok(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::ArgumentNullException,
                    "Value cannot be null. (Parameter 'sourceDirectoryName')",
                ));
            };
            let CoreValue::ObjectRef(dst_ref) = require_arg(args, 1)? else {
                return Ok(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::ArgumentNullException,
                    "Value cannot be null. (Parameter 'destinationArchiveFileName')",
                ));
            };
            let src_dir = ctx.heap.get_string(src_ref)?.to_owned();
            let dst_file = ctx.heap.get_string(dst_ref)?.to_owned();
            let (method, include_base) = if sig.params.len() == 4 {
                let raw_level = require_arg(args, 2)?
                    .expect_i32("ZipFile.CreateFromDirectory compressionLevel")?;
                let Ok(m) = compression_level_to_method(raw_level) else {
                    return Ok(CoreLibOutcome::throw(
                        BuiltInExceptionKind::ArgumentOutOfRangeException,
                    ));
                };
                let inc = require_arg(args, 3)?
                    .expect_i32("ZipFile.CreateFromDirectory includeBaseDirectory")?
                    != 0;
                (m, inc)
            } else {
                (METHOD_DEFLATE, false)
            };

            let src_path = Path::new(&src_dir);
            if !src_path.is_dir() {
                return Ok(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::DirectoryNotFoundException,
                    format!("Could not find a part of the path '{src_dir}'."),
                ));
            }
            let base_prefix = if include_base {
                src_path
                    .file_name()
                    .map_or_default(|n| n.to_string_lossy().into_owned())
            } else {
                String::new()
            };
            let mut files = Vec::new();
            if let Err(err) = collect_directory_files(src_path, &base_prefix, &mut files) {
                return Ok(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::IoException,
                    err.to_string(),
                ));
            }
            let mut encoded: Vec<(String, u16, u32, u64, Vec<u8>)> =
                Vec::with_capacity(files.len());
            for (rel_name, file_path) in files {
                let raw = match fs::read(&file_path) {
                    Ok(b) => b,
                    Err(err) => {
                        return Ok(CoreLibOutcome::throw_with_message(
                            BuiltInExceptionKind::IoException,
                            err.to_string(),
                        ));
                    }
                };
                let (checksum, uncomp_len, comp) = encode_zip_entry_payload(method, &raw);
                encoded.push((rel_name, method, checksum, uncomp_len, comp));
            }
            let write_entries: Vec<ZipWriteEntry<'_>> = encoded
                .iter()
                .map(|(n, m, c, u, d)| ZipWriteEntry {
                    full_name: n.as_str(),
                    compression_method: *m,
                    crc32: *c,
                    uncompressed_length: *u,
                    compressed_data: d.as_slice(),
                })
                .collect();
            let zip_bytes = match serialize_zip_archive(&write_entries) {
                Ok(b) => b,
                Err(msg) => {
                    return Ok(CoreLibOutcome::throw_with_message(
                        BuiltInExceptionKind::IoException,
                        msg,
                    ));
                }
            };
            if let Err(err) = fs::write(&dst_file, &zip_bytes) {
                return Ok(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::IoException,
                    err.to_string(),
                ));
            }
            Ok(CoreLibOutcome::Returned(None))
        }
        (
            "ExtractToDirectory",
            [ElementType::String, ElementType::String]
            | [
                ElementType::String,
                ElementType::String,
                ElementType::Boolean,
            ],
        ) => {
            let CoreValue::ObjectRef(src_ref) = require_arg(args, 0)? else {
                return Ok(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::ArgumentNullException,
                    "Value cannot be null. (Parameter 'sourceArchiveFileName')",
                ));
            };
            let CoreValue::ObjectRef(dst_ref) = require_arg(args, 1)? else {
                return Ok(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::ArgumentNullException,
                    "Value cannot be null. (Parameter 'destinationDirectoryName')",
                ));
            };
            let overwrite = if sig.params.len() == 3 {
                require_arg(args, 2)?.expect_i32("ZipFile.ExtractToDirectory overwriteFiles")? != 0
            } else {
                false
            };
            let src_file = ctx.heap.get_string(src_ref)?.to_owned();
            let dst_dir = ctx.heap.get_string(dst_ref)?.to_owned();
            let zip_bytes = match fs::read(&src_file) {
                Ok(b) => b,
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                    return Ok(CoreLibOutcome::throw_with_message(
                        BuiltInExceptionKind::FileNotFoundException,
                        format!("Could not find file '{src_file}'."),
                    ));
                }
                Err(err) => {
                    return Ok(CoreLibOutcome::throw_with_message(
                        BuiltInExceptionKind::IoException,
                        err.to_string(),
                    ));
                }
            };
            let entries = match parse_zip_archive(&zip_bytes) {
                Ok(e) => e,
                Err(msg) => {
                    return Ok(CoreLibOutcome::throw_with_message(
                        BuiltInExceptionKind::InvalidDataException,
                        msg,
                    ));
                }
            };
            let dst_root = Path::new(&dst_dir);
            if let Err(err) = fs::create_dir_all(dst_root) {
                return Ok(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::IoException,
                    err.to_string(),
                ));
            }
            for entry in entries {
                let Some(target) = sanitize_zip_extract_path(dst_root, &entry.full_name) else {
                    return Ok(CoreLibOutcome::throw_with_message(
                        BuiltInExceptionKind::IoException,
                        "Extracting Zip entry would have resulted in a file outside the specified destination directory.",
                    ));
                };
                if entry.full_name.ends_with('/') || entry.full_name.ends_with('\\') {
                    if let Err(err) = fs::create_dir_all(&target) {
                        return Ok(CoreLibOutcome::throw_with_message(
                            BuiltInExceptionKind::IoException,
                            err.to_string(),
                        ));
                    }
                    continue;
                }
                if let Some(parent) = target.parent()
                    && let Err(err) = fs::create_dir_all(parent)
                {
                    return Ok(CoreLibOutcome::throw_with_message(
                        BuiltInExceptionKind::IoException,
                        err.to_string(),
                    ));
                }
                if !overwrite && target.exists() {
                    return Ok(CoreLibOutcome::throw_with_message(
                        BuiltInExceptionKind::IoException,
                        format!("The file '{}' already exists.", target.display()),
                    ));
                }
                let raw = match decompress_zip_entry(
                    entry.compression_method,
                    &entry.compressed_data,
                    entry.uncompressed_length,
                    entry.crc32,
                ) {
                    Ok(b) => b,
                    Err(msg) => {
                        return Ok(CoreLibOutcome::throw_with_message(
                            BuiltInExceptionKind::InvalidDataException,
                            msg,
                        ));
                    }
                };
                if let Err(err) = fs::write(&target, &raw) {
                    return Ok(CoreLibOutcome::throw_with_message(
                        BuiltInExceptionKind::IoException,
                        err.to_string(),
                    ));
                }
            }
            Ok(CoreLibOutcome::Returned(None))
        }
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}
