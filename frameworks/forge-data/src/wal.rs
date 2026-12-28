//! Pure-safe, IEEE CRC32-checksummed Write-Ahead Log (WAL), atomic snapshot
//! persistence, and deterministic binary codec for `forge-data`.
//!
//! # WAL Binary Format
//!
//! Every WAL file starts with a 6-byte header:
//! - `WAL_MAGIC`: `b"FGWL"` (4 bytes)
//! - `WAL_FORMAT_VERSION`: `u16` little-endian (`1`)
//!
//! Followed by zero or more length-delimited, CRC32-protected frames:
//! - `frame_len`: `u32` little-endian (`17 + payload.len()`, covering `lsn`, `tx_id`, `tag`, `payload`)
//! - `lsn`: `u64` little-endian, strictly monotonic across the file
//! - `tx_id`: `u64` little-endian (`0` for non-transactional markers such as checkpoints)
//! - `tag`: `u8` ([`WalRecordTag`])
//! - `payload`: `[u8; frame_len - 17]`
//! - `crc32`: `u32` little-endian IEEE 802.3 CRC32 (`0xEDB88320`) over
//!   `[frame_len | lsn | tx_id | tag | payload]`
//!
//! # Crash-Recovery Semantics
//!
//! - Committed transactions (closed with [`WalRecordTag::CommitTx`]) are replayed
//!   in commit order.
//! - Uncommitted transactions (missing [`WalRecordTag::CommitTx`]) and explicitly
//!   rolled-back transactions ([`WalRecordTag::RollbackTx`]) are discarded.
//! - An incomplete or checksum-mismatched **final** tail frame is treated as a
//!   crash-induced torn write and cleanly truncated (`truncated_tail_bytes`).
//! - Corruption in any **non-tail** mid-log frame fails recovery deterministically
//!   with [`ERR_DATA_WAL_CORRUPTION`].

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use forge_foundation::{ForgeError, Result};
use serde::{Deserialize, Serialize};

use crate::concurrency::RowVersion;
use crate::ddl::{
    ColumnDef as DdlColumnDef, ColumnType as DdlColumnType, DefaultValue, ForeignKeyDef,
    ReferentialAction,
};
use crate::identifier::Identifier;
use crate::query::ParamValue;
use crate::store::Row;
use crate::{ERR_DATA_WAL_CORRUPTION, ERR_DATA_WAL_IO};

/// 4-byte magic prefix identifying a FORGE WAL file.
pub const WAL_MAGIC: [u8; 4] = *b"FGWL";

/// Current binary format version for FORGE WAL files.
pub const WAL_FORMAT_VERSION: u16 = 1;

/// Byte length of the WAL file header (`WAL_MAGIC` + `WAL_FORMAT_VERSION`).
pub const WAL_FILE_HEADER_LEN: usize = 6;

/// 4-byte magic prefix identifying a FORGE atomic snapshot file.
pub const SNAPSHOT_MAGIC: [u8; 4] = *b"FGSN";

/// Current binary format version for FORGE atomic snapshot files.
pub const SNAPSHOT_FORMAT_VERSION: u16 = 1;

/// Minimum body length of a WAL frame (`lsn: 8` + `tx_id: 8` + `tag: 1`).
const WAL_FRAME_MIN_BODY_LEN: u32 = 17;

/// Frame framing overhead (`frame_len: 4` + `crc32: 4`).
const WAL_FRAME_OVERHEAD: usize = 8;

/// Maximum permitted body length of a single WAL frame (64 MiB).
pub const MAX_WAL_FRAME_LEN: u32 = 64 * 1024 * 1024;

/// Maximum permitted payload length of a snapshot file (256 MiB).
pub const MAX_SNAPSHOT_PAYLOAD_LEN: u32 = 256 * 1024 * 1024;

/// Reflected IEEE 802.3 CRC32 polynomial (`0xEDB88320`).
const CRC32_IEEE_POLY: u32 = 0xEDB8_8320;

const fn build_crc32_table() -> [u32; 256] {
    let mut table = [0_u32; 256];
    let mut idx = 0_usize;
    let mut byte_val = 0_u32;
    while idx < 256 {
        let mut crc = byte_val;
        let mut bit = 0_u8;
        while bit < 8 {
            if (crc & 1) != 0 {
                crc = (crc >> 1) ^ CRC32_IEEE_POLY;
            } else {
                crc >>= 1;
            }
            bit += 1;
        }
        table[idx] = crc;
        idx += 1;
        byte_val += 1;
    }
    table
}

const CRC32_TABLE: [u32; 256] = build_crc32_table();

/// Computes the standard IEEE 802.3 CRC32 (`0xEDB88320`) checksum of `data`
/// in pure safe Rust.
pub fn crc32_ieee(data: &[u8]) -> u32 {
    crc32_ieee_update(0, data)
}

/// Incrementally extends an existing IEEE 802.3 CRC32 checksum with `data`.
pub fn crc32_ieee_update(previous_crc: u32, data: &[u8]) -> u32 {
    let mut crc = !previous_crc;
    for &byte in data {
        let idx = usize::from((crc ^ u32::from(byte)).to_le_bytes()[0]);
        crc = (crc >> 8) ^ CRC32_TABLE[idx];
    }
    !crc
}

/// Operation tag recorded in each WAL frame.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum WalRecordTag {
    /// Create a table with its full DDL specification.
    CreateTable = 1,
    /// Drop an existing table.
    DropTable = 2,
    /// Insert a new versioned row.
    InsertRow = 3,
    /// Update an existing versioned row.
    UpdateRow = 4,
    /// Delete an existing row by internal row identifier.
    DeleteRow = 5,
    /// Mark the start of a transaction.
    BeginTx = 6,
    /// Mark the durable commit of a transaction.
    CommitTx = 7,
    /// Mark an explicit rollback of a transaction.
    RollbackTx = 8,
    /// Record a completed snapshot checkpoint marker.
    Checkpoint = 9,
    /// Create a secondary B-Tree index with its full specification.
    CreateIndex = 10,
    /// Drop an existing secondary B-Tree index.
    DropIndex = 11,
    /// Create a full-text search (BM25) index with its full specification.
    CreateFtsIndex = 12,
    /// Drop an existing full-text search (BM25) index.
    DropFtsIndex = 13,
}

impl WalRecordTag {
    /// Converts a raw byte tag into a [`WalRecordTag`].
    pub const fn from_u8(raw: u8) -> Option<Self> {
        match raw {
            1 => Some(Self::CreateTable),
            2 => Some(Self::DropTable),
            3 => Some(Self::InsertRow),
            4 => Some(Self::UpdateRow),
            5 => Some(Self::DeleteRow),
            6 => Some(Self::BeginTx),
            7 => Some(Self::CommitTx),
            8 => Some(Self::RollbackTx),
            9 => Some(Self::Checkpoint),
            10 => Some(Self::CreateIndex),
            11 => Some(Self::DropIndex),
            12 => Some(Self::CreateFtsIndex),
            13 => Some(Self::DropFtsIndex),
            _ => None,
        }
    }

    /// Returns the raw wire tag byte.
    pub const fn as_u8(self) -> u8 {
        self as u8
    }
}

/// A decoded WAL frame record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WalRecord {
    /// Strictly monotonic log sequence number.
    pub lsn: u64,
    /// Transaction identifier (`0` for non-transactional checkpoint records).
    pub tx_id: u64,
    /// Record operation tag.
    pub tag: WalRecordTag,
    /// Operation-specific binary payload.
    pub payload: Vec<u8>,
}

/// A committed transaction reconstructed during WAL replay.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommittedTx {
    /// Transaction identifier.
    pub tx_id: u64,
    /// LSN of the transaction's [`WalRecordTag::CommitTx`] record.
    pub commit_lsn: u64,
    /// Operation records belonging to this transaction in LSN order.
    pub records: Vec<WalRecord>,
}

/// Diagnostics collected while recovering a WAL (and optional snapshot).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecoveryStats {
    /// Number of committed transactions replayed from the WAL.
    pub committed_txs: u64,
    /// Number of incomplete/uncommitted transactions discarded during replay.
    pub discarded_uncommitted_txs: u64,
    /// Number of corrupted/incomplete trailing tail bytes truncated from the WAL.
    pub truncated_tail_bytes: u64,
    /// Highest valid LSN observed across snapshot and WAL.
    pub last_lsn: u64,
    /// Checkpoint LSN loaded from snapshot or WAL checkpoint marker, if any.
    pub last_checkpoint_lsn: Option<u64>,
    /// Whether recovery started from a persisted snapshot file.
    pub replayed_from_snapshot: bool,
}

/// Full output produced by [`WalReader::replay`] or [`WalFile::replay`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReplayResult {
    /// Committed transactions in commit LSN order.
    pub committed: Vec<CommittedTx>,
    /// Recovery counters and metadata.
    pub stats: RecoveryStats,
    /// Byte offset immediately after the last valid WAL frame (truncation point).
    pub valid_end_offset: u64,
    /// Highest `tx_id` observed in valid WAL frames.
    pub max_tx_id: u64,
}

/// Handle to a WAL file on disk supporting recovery, writing, and checkpoint rotation.
#[derive(Debug, Clone)]
pub struct WalFile {
    path: PathBuf,
}

impl WalFile {
    /// Creates a [`WalFile`] handle pointing to `path`.
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into() }
    }

    /// Returns the filesystem path of this WAL file.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Replays this WAL file in read-only mode without modifying it on disk.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_DATA_WAL_IO`] on filesystem errors or [`ERR_DATA_WAL_CORRUPTION`]
    /// if the file header or any non-tail mid-log frame is corrupted.
    pub fn replay(&self) -> Result<ReplayResult> {
        let reader = self.open_reader()?;
        reader.replay()
    }

    /// Opens (or initializes) the WAL file for writing, replaying existing frames
    /// and truncating any torn tail before returning the active [`WalWriter`].
    ///
    /// # Errors
    ///
    /// Returns [`ERR_DATA_WAL_IO`] on I/O failure or [`ERR_DATA_WAL_CORRUPTION`]
    /// if the header or any non-tail mid-log frame is corrupted.
    pub fn open_writer(&self) -> Result<(WalWriter, ReplayResult)> {
        if let Some(parent) = self.path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent).map_err(|err| wal_io_error("create WAL directory", &err))?;
        }

        let mut file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&self.path)
            .map_err(|err| wal_io_error("open WAL file", &err))?;

        let initial_len = file
            .metadata()
            .map_err(|err| wal_io_error("stat WAL file", &err))?
            .len();

        if initial_len == 0 {
            let header = encode_wal_header();
            file.write_all(&header)
                .map_err(|err| wal_io_error("write WAL header", &err))?;
            file.sync_data()
                .map_err(|err| wal_io_error("sync WAL header", &err))?;
            let valid_end = u64::try_from(WAL_FILE_HEADER_LEN).unwrap_or(6);
            let replay = ReplayResult {
                committed: Vec::new(),
                stats: RecoveryStats::default(),
                valid_end_offset: valid_end,
                max_tx_id: 0,
            };
            let writer = WalWriter {
                path: self.path.clone(),
                file,
                last_lsn: 0,
                file_len: valid_end,
            };
            return Ok((writer, replay));
        }

        let mut raw = Vec::new();
        file.seek(SeekFrom::Start(0))
            .map_err(|err| wal_io_error("seek WAL start", &err))?;
        file.read_to_end(&mut raw)
            .map_err(|err| wal_io_error("read WAL contents", &err))?;

        let replay = replay_buffer(&raw)?;
        if replay.stats.truncated_tail_bytes > 0 {
            file.set_len(replay.valid_end_offset)
                .map_err(|err| wal_io_error("truncate torn WAL tail", &err))?;
            file.sync_data()
                .map_err(|err| wal_io_error("sync truncated WAL", &err))?;
        }

        file.seek(SeekFrom::Start(replay.valid_end_offset))
            .map_err(|err| wal_io_error("seek WAL append offset", &err))?;

        let writer = WalWriter {
            path: self.path.clone(),
            file,
            last_lsn: replay.stats.last_lsn,
            file_len: replay.valid_end_offset,
        };
        Ok((writer, replay))
    }

    /// Opens a read-only [`WalReader`] for this WAL file.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_DATA_WAL_IO`] if the file cannot be opened.
    pub fn open_reader(&self) -> Result<WalReader> {
        WalReader::open(&self.path)
    }

    /// Atomically rotates the WAL file to a fresh compacted log containing a
    /// single [`WalRecordTag::Checkpoint`] marker at `marker_lsn` recording
    /// `checkpoint_lsn`.
    ///
    /// Callers must drop any open [`WalWriter`] on this path before calling
    /// this method so atomic replacement succeeds on Windows.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_DATA_WAL_IO`] if creating, syncing, renaming, or reopening
    /// the rotated WAL fails.
    pub fn rotate_with_checkpoint(
        &self,
        checkpoint_lsn: u64,
        marker_lsn: u64,
    ) -> Result<(WalWriter, u64)> {
        let tmp_path = temp_sibling_path(&self.path, "tmp");
        let mut payload_enc = BinaryEncoder::new();
        payload_enc.write_u64(checkpoint_lsn);
        let frame = encode_wal_frame(
            marker_lsn,
            0,
            WalRecordTag::Checkpoint,
            payload_enc.as_bytes(),
        )?;

        {
            let mut tmp = OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .open(&tmp_path)
                .map_err(|err| wal_io_error("create rotated WAL temp file", &err))?;
            tmp.write_all(&encode_wal_header())
                .map_err(|err| wal_io_error("write rotated WAL header", &err))?;
            tmp.write_all(&frame)
                .map_err(|err| wal_io_error("write checkpoint WAL frame", &err))?;
            tmp.sync_data()
                .map_err(|err| wal_io_error("sync rotated WAL temp file", &err))?;
        }

        fs::rename(&tmp_path, &self.path)
            .map_err(|err| wal_io_error("atomically replace rotated WAL file", &err))?;

        let mut file = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&self.path)
            .map_err(|err| wal_io_error("reopen rotated WAL file", &err))?;
        let file_len = file
            .seek(SeekFrom::End(0))
            .map_err(|err| wal_io_error("seek rotated WAL end", &err))?;

        let writer = WalWriter {
            path: self.path.clone(),
            file,
            last_lsn: marker_lsn,
            file_len,
        };
        Ok((writer, file_len))
    }
}

/// Append-only, CRC32-checksummed WAL writer with `sync_data` durability.
#[derive(Debug)]
pub struct WalWriter {
    path: PathBuf,
    file: File,
    last_lsn: u64,
    file_len: u64,
}

impl WalWriter {
    /// Returns the path of the underlying WAL file.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Returns the last LSN written by this writer.
    pub const fn last_lsn(&self) -> u64 {
        self.last_lsn
    }

    /// Sets the minimum LSN floor (for example after loading a snapshot whose
    /// `checkpoint_lsn` is higher than an empty WAL).
    pub const fn advance_lsn_floor(&mut self, floor_lsn: u64) {
        if floor_lsn > self.last_lsn {
            self.last_lsn = floor_lsn;
        }
    }

    /// Returns the current byte length of the WAL file.
    pub const fn file_len(&self) -> u64 {
        self.file_len
    }

    /// Appends a single checksummed WAL frame and calls [`File::sync_data`]
    /// before returning the assigned monotonic LSN.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_DATA_WAL_IO`] on write/sync failure or [`ERR_DATA_WAL_CORRUPTION`]
    /// if the payload exceeds [`MAX_WAL_FRAME_LEN`] or LSN overflows `u64::MAX`.
    pub fn append_and_sync(
        &mut self,
        tx_id: u64,
        tag: WalRecordTag,
        payload: &[u8],
    ) -> Result<u64> {
        let lsn = self.append_buffered(tx_id, tag, payload)?;
        self.sync_data()?;
        Ok(lsn)
    }

    /// Appends a sequence of frames for `tx_id` and flushes them durably with a
    /// single [`File::sync_data`] call, returning the final frame's LSN.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_DATA_WAL_IO`] on write/sync failure or [`ERR_DATA_WAL_CORRUPTION`]
    /// if any frame exceeds [`MAX_WAL_FRAME_LEN`] or LSN overflows `u64::MAX`.
    pub fn append_batch_and_sync(
        &mut self,
        tx_id: u64,
        frames: &[(WalRecordTag, Vec<u8>)],
    ) -> Result<u64> {
        let mut combined = Vec::new();
        let mut next_lsn = self.last_lsn;
        for (tag, payload) in frames {
            next_lsn = next_lsn.checked_add(1).ok_or_else(|| {
                ForgeError::new(
                    ERR_DATA_WAL_CORRUPTION,
                    "WAL LSN counter overflowed u64::MAX",
                )
            })?;
            let encoded = encode_wal_frame(next_lsn, tx_id, *tag, payload)?;
            combined.extend_from_slice(&encoded);
        }

        if combined.is_empty() {
            return Ok(self.last_lsn);
        }

        self.file
            .write_all(&combined)
            .map_err(|err| wal_io_error("write WAL transaction batch", &err))?;
        self.file
            .sync_data()
            .map_err(|err| wal_io_error("sync WAL transaction batch", &err))?;

        let written = u64::try_from(combined.len()).unwrap_or(u64::MAX);
        self.file_len = self.file_len.saturating_add(written);
        self.last_lsn = next_lsn;
        Ok(next_lsn)
    }

    /// Appends a single checksummed WAL frame without calling `sync_data`.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_DATA_WAL_IO`] on write failure or [`ERR_DATA_WAL_CORRUPTION`]
    /// if the payload exceeds [`MAX_WAL_FRAME_LEN`] or LSN overflows `u64::MAX`.
    pub fn append_buffered(
        &mut self,
        tx_id: u64,
        tag: WalRecordTag,
        payload: &[u8],
    ) -> Result<u64> {
        let next_lsn = self.last_lsn.checked_add(1).ok_or_else(|| {
            ForgeError::new(
                ERR_DATA_WAL_CORRUPTION,
                "WAL LSN counter overflowed u64::MAX",
            )
        })?;
        let frame = encode_wal_frame(next_lsn, tx_id, tag, payload)?;
        self.file
            .write_all(&frame)
            .map_err(|err| wal_io_error("write WAL frame", &err))?;
        let written = u64::try_from(frame.len()).unwrap_or(u64::MAX);
        self.file_len = self.file_len.saturating_add(written);
        self.last_lsn = next_lsn;
        Ok(next_lsn)
    }

    /// Forces all buffered WAL writes to stable storage via [`File::sync_data`].
    ///
    /// # Errors
    ///
    /// Returns [`ERR_DATA_WAL_IO`] if `sync_data` fails.
    pub fn sync_data(&mut self) -> Result<()> {
        self.file
            .sync_data()
            .map_err(|err| wal_io_error("sync WAL data", &err))
    }
}

/// Read-only WAL frame scanner and crash-recovery replayer.
#[derive(Debug, Clone)]
pub struct WalReader {
    path: PathBuf,
}

impl WalReader {
    /// Opens a [`WalReader`] for `path`.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_DATA_WAL_IO`] if the file does not exist or cannot be inspected.
    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref().to_path_buf();
        let _ = fs::metadata(&path).map_err(|err| wal_io_error("open WAL reader", &err))?;
        Ok(Self { path })
    }

    /// Reads and validates all WAL frames, classifying committed transactions,
    /// discarding uncommitted/rolled-back transactions, ignoring a torn tail
    /// frame, and failing on mid-log corruption.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_DATA_WAL_IO`] on read failure or [`ERR_DATA_WAL_CORRUPTION`]
    /// if the WAL header or any non-tail mid-log frame is corrupted.
    pub fn replay(&self) -> Result<ReplayResult> {
        let raw = fs::read(&self.path).map_err(|err| wal_io_error("read WAL file", &err))?;
        replay_buffer(&raw)
    }
}

/// Checksummed atomic snapshot envelope persisted alongside a WAL file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnapshotEnvelope {
    /// Highest committed LSN captured in this snapshot.
    pub checkpoint_lsn: u64,
    /// Next transaction identifier to allocate after restoring this snapshot.
    pub next_tx_id: u64,
    /// Serialized database state payload.
    pub payload: Vec<u8>,
}

/// Writes `envelope` to `<snap_path>.tmp`, calls `sync_data`, and atomically
/// replaces `snap_path`, returning the written snapshot size in bytes.
///
/// # Errors
///
/// Returns [`ERR_DATA_WAL_CORRUPTION`] if the payload exceeds
/// [`MAX_SNAPSHOT_PAYLOAD_LEN`], or [`ERR_DATA_WAL_IO`] on filesystem errors.
pub fn write_snapshot_atomic(snap_path: &Path, envelope: &SnapshotEnvelope) -> Result<u64> {
    let payload_len = u32::try_from(envelope.payload.len()).map_err(|_| {
        ForgeError::new(
            ERR_DATA_WAL_CORRUPTION,
            "snapshot payload exceeds u32 length limit",
        )
    })?;
    if payload_len > MAX_SNAPSHOT_PAYLOAD_LEN {
        return Err(ForgeError::new(
            ERR_DATA_WAL_CORRUPTION,
            format!(
                "snapshot payload size {payload_len} exceeds maximum {MAX_SNAPSHOT_PAYLOAD_LEN}"
            ),
        ));
    }

    if let Some(parent) = snap_path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)
            .map_err(|err| wal_io_error("create snapshot directory", &err))?;
    }

    let mut bytes = Vec::with_capacity(30 + envelope.payload.len());
    bytes.extend_from_slice(&SNAPSHOT_MAGIC);
    bytes.extend_from_slice(&SNAPSHOT_FORMAT_VERSION.to_le_bytes());
    bytes.extend_from_slice(&envelope.checkpoint_lsn.to_le_bytes());
    bytes.extend_from_slice(&envelope.next_tx_id.to_le_bytes());
    bytes.extend_from_slice(&payload_len.to_le_bytes());
    bytes.extend_from_slice(&envelope.payload);
    let crc = crc32_ieee(&bytes);
    bytes.extend_from_slice(&crc.to_le_bytes());

    let tmp_path = temp_sibling_path(snap_path, "tmp");
    {
        let mut tmp_file = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(&tmp_path)
            .map_err(|err| wal_io_error("create snapshot temp file", &err))?;
        tmp_file
            .write_all(&bytes)
            .map_err(|err| wal_io_error("write snapshot temp file", &err))?;
        tmp_file
            .sync_data()
            .map_err(|err| wal_io_error("sync snapshot temp file", &err))?;
    }

    fs::rename(&tmp_path, snap_path)
        .map_err(|err| wal_io_error("atomically replace snapshot file", &err))?;

    Ok(u64::try_from(bytes.len()).unwrap_or(u64::MAX))
}

/// Reads and verifies a checksummed snapshot file at `snap_path`.
///
/// Returns `Ok(None)` if `snap_path` does not exist.
///
/// # Errors
///
/// Returns [`ERR_DATA_WAL_IO`] on filesystem errors or [`ERR_DATA_WAL_CORRUPTION`]
/// if the snapshot header, length, or IEEE CRC32 checksum is invalid.
pub fn read_snapshot(snap_path: &Path) -> Result<Option<SnapshotEnvelope>> {
    let raw = match fs::read(snap_path) {
        Ok(data) => data,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(wal_io_error("read snapshot file", &err)),
    };

    // Header (4+2+8+8+4 = 26) + trailing CRC32 (4) = 30 bytes minimum.
    if raw.len() < 30 {
        return Err(wal_corruption(format!(
            "snapshot file is truncated ({} bytes, minimum 30)",
            raw.len()
        )));
    }
    if raw[0..4] != SNAPSHOT_MAGIC {
        return Err(wal_corruption("snapshot file has invalid magic header"));
    }
    let version = u16::from_le_bytes([raw[4], raw[5]]);
    if version != SNAPSHOT_FORMAT_VERSION {
        return Err(wal_corruption(format!(
            "unsupported snapshot format version {version} (expected {SNAPSHOT_FORMAT_VERSION})"
        )));
    }

    let checkpoint_lsn = read_le_u64(&raw[6..14])?;
    let next_tx_id = read_le_u64(&raw[14..22])?;
    let payload_len = read_le_u32(&raw[22..26])?;
    if payload_len > MAX_SNAPSHOT_PAYLOAD_LEN {
        return Err(wal_corruption(format!(
            "snapshot payload length {payload_len} exceeds limit {MAX_SNAPSHOT_PAYLOAD_LEN}"
        )));
    }

    let expected_total = 30_usize
        .checked_add(usize::try_from(payload_len).unwrap_or(usize::MAX))
        .ok_or_else(|| wal_corruption("snapshot length overflow"))?;
    if raw.len() != expected_total {
        return Err(wal_corruption(format!(
            "snapshot length mismatch: file has {} bytes, header declares {expected_total}",
            raw.len()
        )));
    }

    let body_end = raw.len() - 4;
    let stored_crc = read_le_u32(&raw[body_end..])?;
    let computed_crc = crc32_ieee(&raw[..body_end]);
    if stored_crc != computed_crc {
        return Err(wal_corruption(format!(
            "snapshot CRC32 checksum mismatch: stored 0x{stored_crc:08X}, computed 0x{computed_crc:08X}"
        )));
    }

    Ok(Some(SnapshotEnvelope {
        checkpoint_lsn,
        next_tx_id,
        payload: raw[26..body_end].to_vec(),
    }))
}

/// Encodes a single WAL frame into bytes `[frame_len | lsn | tx_id | tag | payload | crc32]`.
///
/// # Errors
///
/// Returns [`ERR_DATA_WAL_CORRUPTION`] if the resulting frame body exceeds
/// [`MAX_WAL_FRAME_LEN`].
pub fn encode_wal_frame(
    lsn: u64,
    tx_id: u64,
    tag: WalRecordTag,
    payload: &[u8],
) -> Result<Vec<u8>> {
    let body_len_usize = usize::try_from(WAL_FRAME_MIN_BODY_LEN)
        .unwrap_or(17)
        .checked_add(payload.len())
        .ok_or_else(|| wal_corruption("WAL frame body length overflow"))?;
    let body_len = u32::try_from(body_len_usize)
        .map_err(|_| wal_corruption("WAL frame exceeds u32 length limit"))?;
    if body_len > MAX_WAL_FRAME_LEN {
        return Err(wal_corruption(format!(
            "WAL frame size {body_len} exceeds maximum {MAX_WAL_FRAME_LEN}"
        )));
    }

    let mut out = Vec::with_capacity(WAL_FRAME_OVERHEAD + body_len_usize);
    out.extend_from_slice(&body_len.to_le_bytes());
    out.extend_from_slice(&lsn.to_le_bytes());
    out.extend_from_slice(&tx_id.to_le_bytes());
    out.push(tag.as_u8());
    out.extend_from_slice(payload);
    let crc = crc32_ieee(&out);
    out.extend_from_slice(&crc.to_le_bytes());
    Ok(out)
}

/// Encodes the 6-byte WAL file header (`WAL_MAGIC` + `WAL_FORMAT_VERSION`).
pub fn encode_wal_header() -> [u8; WAL_FILE_HEADER_LEN] {
    let ver = WAL_FORMAT_VERSION.to_le_bytes();
    [
        WAL_MAGIC[0],
        WAL_MAGIC[1],
        WAL_MAGIC[2],
        WAL_MAGIC[3],
        ver[0],
        ver[1],
    ]
}

fn temp_sibling_path(path: &Path, suffix: &str) -> PathBuf {
    let mut os = path.as_os_str().to_os_string();
    os.push(".");
    os.push(suffix);
    PathBuf::from(os)
}

fn replay_buffer(raw: &[u8]) -> Result<ReplayResult> {
    if raw.len() < WAL_FILE_HEADER_LEN {
        return Err(wal_corruption(format!(
            "WAL file header is truncated ({} bytes, expected {WAL_FILE_HEADER_LEN})",
            raw.len()
        )));
    }
    if raw[0..4] != WAL_MAGIC {
        return Err(wal_corruption("WAL file has invalid magic header"));
    }
    let version = u16::from_le_bytes([raw[4], raw[5]]);
    if version != WAL_FORMAT_VERSION {
        return Err(wal_corruption(format!(
            "unsupported WAL format version {version} (expected {WAL_FORMAT_VERSION})"
        )));
    }

    let (records, valid_end_offset, truncated_tail_bytes) = scan_wal_frames(raw)?;
    Ok(group_wal_records(
        records,
        valid_end_offset,
        truncated_tail_bytes,
    ))
}

fn scan_wal_frames(raw: &[u8]) -> Result<(Vec<WalRecord>, u64, u64)> {
    let mut records = Vec::new();
    let mut offset = WAL_FILE_HEADER_LEN;
    let mut last_lsn = 0_u64;
    let mut truncated_tail_bytes = 0_u64;

    while offset < raw.len() {
        let remaining = raw.len() - offset;
        if remaining < 4 {
            truncated_tail_bytes = u64::try_from(remaining).unwrap_or(u64::MAX);
            break;
        }

        let body_len = read_le_u32(&raw[offset..offset + 4])?;
        let total_size_opt = usize::try_from(body_len)
            .ok()
            .and_then(|b| b.checked_add(WAL_FRAME_OVERHEAD));

        let length_valid = (WAL_FRAME_MIN_BODY_LEN..=MAX_WAL_FRAME_LEN).contains(&body_len);
        let Some(total_size) = total_size_opt.filter(|_| length_valid) else {
            if contains_later_valid_frame(&raw[offset + 1..], last_lsn) {
                return Err(wal_corruption(format!(
                    "mid-log WAL frame length corruption at offset {offset} (declared body length {body_len})"
                )));
            }
            truncated_tail_bytes = u64::try_from(remaining).unwrap_or(u64::MAX);
            break;
        };

        if offset + total_size > raw.len() {
            if contains_later_valid_frame(&raw[offset + 1..], last_lsn) {
                return Err(wal_corruption(format!(
                    "mid-log WAL frame length overshoot at offset {offset} (declared body length {body_len})"
                )));
            }
            truncated_tail_bytes = u64::try_from(remaining).unwrap_or(u64::MAX);
            break;
        }

        let is_final_frame = offset + total_size == raw.len();
        let frame_slice = &raw[offset..offset + total_size];
        match decode_verified_frame(frame_slice, last_lsn) {
            Ok(record) => {
                last_lsn = record.lsn;
                records.push(record);
                offset += total_size;
            }
            Err(err) => {
                if is_final_frame {
                    truncated_tail_bytes = u64::try_from(remaining).unwrap_or(u64::MAX);
                    break;
                }
                return Err(err.with_context(format!("offset={offset}")));
            }
        }
    }

    let valid_end = u64::try_from(offset).unwrap_or(u64::MAX);
    Ok((records, valid_end, truncated_tail_bytes))
}

fn decode_verified_frame(frame: &[u8], last_lsn: u64) -> Result<WalRecord> {
    let crc_offset = frame.len() - 4;
    let stored_crc = read_le_u32(&frame[crc_offset..])?;
    let computed_crc = crc32_ieee(&frame[..crc_offset]);
    if stored_crc != computed_crc {
        return Err(wal_corruption(format!(
            "WAL frame CRC32 checksum mismatch: stored 0x{stored_crc:08X}, computed 0x{computed_crc:08X}"
        )));
    }

    let lsn = read_le_u64(&frame[4..12])?;
    if lsn <= last_lsn {
        return Err(wal_corruption(format!(
            "WAL frame LSN {lsn} is not strictly greater than previous LSN {last_lsn}"
        )));
    }

    let tx_id = read_le_u64(&frame[12..20])?;
    let tag = WalRecordTag::from_u8(frame[20])
        .ok_or_else(|| wal_corruption(format!("unknown WAL record tag {}", frame[20])))?;

    Ok(WalRecord {
        lsn,
        tx_id,
        tag,
        payload: frame[21..crc_offset].to_vec(),
    })
}

/// Scans `tail` for any intact WAL frame with valid CRC32, valid tag, and an LSN
/// strictly greater than `last_lsn`. Used only when an invalid/oversized `frame_len`
/// is encountered so mid-log length corruption is never misclassified as a torn tail.
fn contains_later_valid_frame(tail: &[u8], last_lsn: u64) -> bool {
    let min_frame = usize::try_from(WAL_FRAME_MIN_BODY_LEN).unwrap_or(17) + WAL_FRAME_OVERHEAD;
    if tail.len() < min_frame {
        return false;
    }

    let max_start = tail.len() - min_frame;
    for pos in 0..=max_start {
        let Ok(body_len) = read_le_u32(&tail[pos..pos + 4]) else {
            continue;
        };
        if !(WAL_FRAME_MIN_BODY_LEN..=MAX_WAL_FRAME_LEN).contains(&body_len) {
            continue;
        }
        let Some(total) = usize::try_from(body_len)
            .ok()
            .and_then(|b| b.checked_add(WAL_FRAME_OVERHEAD))
        else {
            continue;
        };
        if pos + total > tail.len() {
            continue;
        }
        if decode_verified_frame(&tail[pos..pos + total], last_lsn).is_ok() {
            return true;
        }
    }
    false
}

fn group_wal_records(
    records: Vec<WalRecord>,
    valid_end_offset: u64,
    truncated_tail_bytes: u64,
) -> ReplayResult {
    let mut pending: BTreeMap<u64, Vec<WalRecord>> = BTreeMap::new();
    let mut rolled_back: BTreeSet<u64> = BTreeSet::new();
    let mut committed = Vec::new();
    let mut last_lsn = 0_u64;
    let mut max_tx_id = 0_u64;
    let mut last_checkpoint_lsn = None;

    for record in records {
        last_lsn = record.lsn;
        if record.tx_id > max_tx_id {
            max_tx_id = record.tx_id;
        }

        match record.tag {
            WalRecordTag::Checkpoint => {
                if record.payload.len() >= 8
                    && let Ok(cp_lsn) = read_le_u64(&record.payload[..8])
                {
                    last_checkpoint_lsn = Some(cp_lsn);
                }
            }
            WalRecordTag::BeginTx => {
                pending.entry(record.tx_id).or_default();
            }
            WalRecordTag::CommitTx => {
                let tx_records = pending.remove(&record.tx_id).unwrap_or_default();
                committed.push(CommittedTx {
                    tx_id: record.tx_id,
                    commit_lsn: record.lsn,
                    records: tx_records,
                });
            }
            WalRecordTag::RollbackTx => {
                pending.remove(&record.tx_id);
                rolled_back.insert(record.tx_id);
            }
            WalRecordTag::CreateTable
            | WalRecordTag::DropTable
            | WalRecordTag::InsertRow
            | WalRecordTag::UpdateRow
            | WalRecordTag::DeleteRow
            | WalRecordTag::CreateIndex
            | WalRecordTag::DropIndex
            | WalRecordTag::CreateFtsIndex
            | WalRecordTag::DropFtsIndex => {
                if !rolled_back.contains(&record.tx_id) {
                    pending.entry(record.tx_id).or_default().push(record);
                }
            }
        }
    }

    let committed_txs = u64::try_from(committed.len()).unwrap_or(u64::MAX);
    let discarded_uncommitted_txs = u64::try_from(pending.len()).unwrap_or(u64::MAX);

    ReplayResult {
        committed,
        stats: RecoveryStats {
            committed_txs,
            discarded_uncommitted_txs,
            truncated_tail_bytes,
            last_lsn,
            last_checkpoint_lsn,
            replayed_from_snapshot: false,
        },
        valid_end_offset,
        max_tx_id,
    }
}

fn wal_io_error(action: &str, err: &io::Error) -> ForgeError {
    ForgeError::new(
        ERR_DATA_WAL_IO,
        format!("WAL I/O error during {action}: {err}"),
    )
}

fn wal_corruption(message: impl Into<String>) -> ForgeError {
    ForgeError::new(ERR_DATA_WAL_CORRUPTION, message)
}

fn read_le_u32(slice: &[u8]) -> Result<u32> {
    let bytes: [u8; 4] = slice
        .try_into()
        .map_err(|_| wal_corruption("unexpected EOF reading u32"))?;
    Ok(u32::from_le_bytes(bytes))
}

fn read_le_u64(slice: &[u8]) -> Result<u64> {
    let bytes: [u8; 8] = slice
        .try_into()
        .map_err(|_| wal_corruption("unexpected EOF reading u64"))?;
    Ok(u64::from_le_bytes(bytes))
}

// ============================================================================
// Pure-safe deterministic binary codec for WAL & Snapshot payloads
// ============================================================================

#[derive(Debug, Default)]
pub(crate) struct BinaryEncoder {
    buf: Vec<u8>,
}

impl BinaryEncoder {
    pub(crate) fn new() -> Self {
        Self { buf: Vec::new() }
    }

    pub(crate) fn as_bytes(&self) -> &[u8] {
        &self.buf
    }

    pub(crate) fn into_bytes(self) -> Vec<u8> {
        self.buf
    }

    pub(crate) fn write_u8(&mut self, value: u8) {
        self.buf.push(value);
    }

    pub(crate) fn write_bool(&mut self, value: bool) {
        self.write_u8(u8::from(value));
    }

    pub(crate) fn write_u32(&mut self, value: u32) {
        self.buf.extend_from_slice(&value.to_le_bytes());
    }

    pub(crate) fn write_u64(&mut self, value: u64) {
        self.buf.extend_from_slice(&value.to_le_bytes());
    }

    pub(crate) fn write_i64(&mut self, value: i64) {
        self.buf.extend_from_slice(&value.to_le_bytes());
    }

    pub(crate) fn write_f64(&mut self, value: f64) {
        self.buf.extend_from_slice(&value.to_bits().to_le_bytes());
    }

    pub(crate) fn write_bytes(&mut self, bytes: &[u8]) -> Result<()> {
        let len = u32::try_from(bytes.len())
            .map_err(|_| wal_corruption("binary field exceeds u32 length limit"))?;
        self.write_u32(len);
        self.buf.extend_from_slice(bytes);
        Ok(())
    }

    pub(crate) fn write_str(&mut self, text: &str) -> Result<()> {
        self.write_bytes(text.as_bytes())
    }

    pub(crate) fn write_identifier(&mut self, ident: &Identifier) -> Result<()> {
        self.write_str(ident.as_str())
    }

    pub(crate) fn write_row_version(&mut self, version: RowVersion) {
        self.write_u64(version.as_u64());
    }

    pub(crate) fn write_param_value(&mut self, value: &ParamValue) -> Result<()> {
        match value {
            ParamValue::Null => self.write_u8(0),
            ParamValue::Bool(b) => {
                self.write_u8(1);
                self.write_bool(*b);
            }
            ParamValue::I64(i) => {
                self.write_u8(2);
                self.write_i64(*i);
            }
            ParamValue::F64(f) => {
                self.write_u8(3);
                self.write_f64(*f);
            }
            ParamValue::Text(s) => {
                self.write_u8(4);
                self.write_str(s)?;
            }
            ParamValue::Bytes(b) => {
                self.write_u8(5);
                self.write_bytes(b)?;
            }
        }
        Ok(())
    }

    pub(crate) fn write_row(&mut self, row: &Row) -> Result<()> {
        let count = u32::try_from(row.columns().len())
            .map_err(|_| wal_corruption("row column count exceeds u32 limit"))?;
        self.write_u32(count);
        for (col, val) in row.columns() {
            self.write_identifier(col)?;
            self.write_param_value(val)?;
        }
        Ok(())
    }

    pub(crate) fn write_ddl_column_type(&mut self, col_type: DdlColumnType) {
        match col_type {
            DdlColumnType::Integer => self.write_u8(1),
            DdlColumnType::BigInt => self.write_u8(2),
            DdlColumnType::Text => self.write_u8(3),
            DdlColumnType::VarChar(len) => {
                self.write_u8(4);
                self.write_u32(len);
            }
            DdlColumnType::Boolean => self.write_u8(5),
            DdlColumnType::Double => self.write_u8(6),
            DdlColumnType::Decimal { precision, scale } => {
                self.write_u8(7);
                self.write_u8(precision);
                self.write_u8(scale);
            }
            DdlColumnType::Blob => self.write_u8(8),
            DdlColumnType::TimestampUtc => self.write_u8(9),
        }
    }

    pub(crate) fn write_default_value(&mut self, default: Option<&DefaultValue>) -> Result<()> {
        match default {
            None => self.write_u8(0),
            Some(DefaultValue::Null) => self.write_u8(1),
            Some(DefaultValue::Bool(b)) => {
                self.write_u8(2);
                self.write_bool(*b);
            }
            Some(DefaultValue::Int(i)) => {
                self.write_u8(3);
                self.write_i64(*i);
            }
            Some(DefaultValue::Float(f)) => {
                self.write_u8(4);
                self.write_f64(*f);
            }
            Some(DefaultValue::Text(s)) => {
                self.write_u8(5);
                self.write_str(s)?;
            }
            Some(DefaultValue::CurrentTimestamp) => self.write_u8(6),
        }
        Ok(())
    }

    pub(crate) fn write_ddl_column_def(&mut self, col: &DdlColumnDef) -> Result<()> {
        self.write_identifier(&col.name)?;
        self.write_ddl_column_type(col.col_type);
        self.write_bool(col.nullable);
        self.write_bool(col.primary_key);
        self.write_bool(col.unique);
        self.write_default_value(col.default.as_ref())?;
        Ok(())
    }

    pub(crate) fn write_referential_action(&mut self, action: Option<ReferentialAction>) {
        let code = match action {
            None => 0,
            Some(ReferentialAction::NoAction) => 1,
            Some(ReferentialAction::Restrict) => 2,
            Some(ReferentialAction::Cascade) => 3,
            Some(ReferentialAction::SetNull) => 4,
        };
        self.write_u8(code);
    }

    pub(crate) fn write_foreign_key_def(&mut self, fk: &ForeignKeyDef) -> Result<()> {
        match &fk.constraint_name {
            None => self.write_bool(false),
            Some(name) => {
                self.write_bool(true);
                self.write_identifier(name)?;
            }
        }
        let col_len = u32::try_from(fk.columns.len())
            .map_err(|_| wal_corruption("foreign key column count exceeds u32"))?;
        self.write_u32(col_len);
        for col in &fk.columns {
            self.write_identifier(col)?;
        }
        self.write_identifier(&fk.ref_table)?;
        let ref_len = u32::try_from(fk.ref_columns.len())
            .map_err(|_| wal_corruption("foreign key ref column count exceeds u32"))?;
        self.write_u32(ref_len);
        for col in &fk.ref_columns {
            self.write_identifier(col)?;
        }
        self.write_referential_action(fk.on_delete);
        self.write_referential_action(fk.on_update);
        Ok(())
    }
}

#[derive(Debug)]
pub(crate) struct BinaryDecoder<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> BinaryDecoder<'a> {
    pub(crate) const fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    pub(crate) const fn is_eof(&self) -> bool {
        self.pos == self.data.len()
    }

    pub(crate) fn ensure_eof(&self) -> Result<()> {
        if self.pos != self.data.len() {
            return Err(wal_corruption(format!(
                "unexpected trailing bytes in binary payload ({} unread bytes)",
                self.data.len() - self.pos
            )));
        }
        Ok(())
    }

    fn take(&mut self, count: usize) -> Result<&'a [u8]> {
        let end = self
            .pos
            .checked_add(count)
            .ok_or_else(|| wal_corruption("binary decode offset overflow"))?;
        if end > self.data.len() {
            return Err(wal_corruption("unexpected EOF in binary payload"));
        }
        let slice = &self.data[self.pos..end];
        self.pos = end;
        Ok(slice)
    }

    pub(crate) fn read_u8(&mut self) -> Result<u8> {
        Ok(self.take(1)?[0])
    }

    pub(crate) fn read_bool(&mut self) -> Result<bool> {
        match self.read_u8()? {
            0 => Ok(false),
            1 => Ok(true),
            other => Err(wal_corruption(format!("invalid boolean byte {other}"))),
        }
    }

    pub(crate) fn read_u32(&mut self) -> Result<u32> {
        let bytes: [u8; 4] = self
            .take(4)?
            .try_into()
            .map_err(|_| wal_corruption("failed reading u32"))?;
        Ok(u32::from_le_bytes(bytes))
    }

    pub(crate) fn read_u64(&mut self) -> Result<u64> {
        let bytes: [u8; 8] = self
            .take(8)?
            .try_into()
            .map_err(|_| wal_corruption("failed reading u64"))?;
        Ok(u64::from_le_bytes(bytes))
    }

    pub(crate) fn read_i64(&mut self) -> Result<i64> {
        let bytes: [u8; 8] = self
            .take(8)?
            .try_into()
            .map_err(|_| wal_corruption("failed reading i64"))?;
        Ok(i64::from_le_bytes(bytes))
    }

    pub(crate) fn read_f64(&mut self) -> Result<f64> {
        Ok(f64::from_bits(self.read_u64()?))
    }

    pub(crate) fn read_bytes(&mut self) -> Result<Vec<u8>> {
        let len = usize::try_from(self.read_u32()?)
            .map_err(|_| wal_corruption("binary length exceeds platform usize"))?;
        Ok(self.take(len)?.to_vec())
    }

    pub(crate) fn read_string(&mut self) -> Result<String> {
        let raw = self.read_bytes()?;
        String::from_utf8(raw).map_err(|_| wal_corruption("invalid UTF-8 string in binary payload"))
    }

    pub(crate) fn read_identifier(&mut self) -> Result<Identifier> {
        let s = self.read_string()?;
        Identifier::new(s)
            .map_err(|err| wal_corruption("invalid identifier in WAL payload").with_source(err))
    }

    pub(crate) fn read_row_version(&mut self) -> Result<RowVersion> {
        Ok(RowVersion::new(self.read_u64()?))
    }

    pub(crate) fn read_param_value(&mut self) -> Result<ParamValue> {
        match self.read_u8()? {
            0 => Ok(ParamValue::Null),
            1 => Ok(ParamValue::Bool(self.read_bool()?)),
            2 => Ok(ParamValue::I64(self.read_i64()?)),
            3 => Ok(ParamValue::F64(self.read_f64()?)),
            4 => Ok(ParamValue::Text(self.read_string()?)),
            5 => Ok(ParamValue::Bytes(self.read_bytes()?)),
            tag => Err(wal_corruption(format!("unknown ParamValue tag {tag}"))),
        }
    }

    pub(crate) fn read_row(&mut self) -> Result<Row> {
        let count = usize::try_from(self.read_u32()?)
            .map_err(|_| wal_corruption("row column count exceeds usize"))?;
        let mut row = Row::new();
        for _ in 0..count {
            let col = self.read_identifier()?;
            let val = self.read_param_value()?;
            row.insert(col, val);
        }
        Ok(row)
    }

    pub(crate) fn read_ddl_column_type(&mut self) -> Result<DdlColumnType> {
        let col_type = match self.read_u8()? {
            1 => DdlColumnType::Integer,
            2 => DdlColumnType::BigInt,
            3 => DdlColumnType::Text,
            4 => DdlColumnType::VarChar(self.read_u32()?),
            5 => DdlColumnType::Boolean,
            6 => DdlColumnType::Double,
            7 => DdlColumnType::Decimal {
                precision: self.read_u8()?,
                scale: self.read_u8()?,
            },
            8 => DdlColumnType::Blob,
            9 => DdlColumnType::TimestampUtc,
            tag => return Err(wal_corruption(format!("unknown DdlColumnType tag {tag}"))),
        };
        col_type
            .validate()
            .map_err(|err| wal_corruption("invalid DdlColumnType in WAL").with_source(err))?;
        Ok(col_type)
    }

    pub(crate) fn read_default_value(&mut self) -> Result<Option<DefaultValue>> {
        match self.read_u8()? {
            0 => Ok(None),
            1 => Ok(Some(DefaultValue::Null)),
            2 => Ok(Some(DefaultValue::Bool(self.read_bool()?))),
            3 => Ok(Some(DefaultValue::Int(self.read_i64()?))),
            4 => Ok(Some(DefaultValue::Float(self.read_f64()?))),
            5 => Ok(Some(DefaultValue::Text(self.read_string()?))),
            6 => Ok(Some(DefaultValue::CurrentTimestamp)),
            tag => Err(wal_corruption(format!("unknown DefaultValue tag {tag}"))),
        }
    }

    pub(crate) fn read_ddl_column_def(&mut self) -> Result<DdlColumnDef> {
        let name = self.read_identifier()?;
        let col_type = self.read_ddl_column_type()?;
        let nullable = self.read_bool()?;
        let primary_key = self.read_bool()?;
        let unique = self.read_bool()?;
        let default = self.read_default_value()?;
        Ok(DdlColumnDef {
            name,
            col_type,
            nullable,
            primary_key,
            unique,
            default,
        })
    }

    pub(crate) fn read_referential_action(&mut self) -> Result<Option<ReferentialAction>> {
        match self.read_u8()? {
            0 => Ok(None),
            1 => Ok(Some(ReferentialAction::NoAction)),
            2 => Ok(Some(ReferentialAction::Restrict)),
            3 => Ok(Some(ReferentialAction::Cascade)),
            4 => Ok(Some(ReferentialAction::SetNull)),
            code => Err(wal_corruption(format!(
                "unknown ReferentialAction code {code}"
            ))),
        }
    }

    pub(crate) fn read_foreign_key_def(&mut self) -> Result<ForeignKeyDef> {
        let constraint_name = if self.read_bool()? {
            Some(self.read_identifier()?)
        } else {
            None
        };
        let col_count = usize::try_from(self.read_u32()?)
            .map_err(|_| wal_corruption("FK column count exceeds usize"))?;
        let mut columns = Vec::with_capacity(col_count);
        for _ in 0..col_count {
            columns.push(self.read_identifier()?);
        }
        let ref_table = self.read_identifier()?;
        let ref_count = usize::try_from(self.read_u32()?)
            .map_err(|_| wal_corruption("FK ref column count exceeds usize"))?;
        let mut ref_columns = Vec::with_capacity(ref_count);
        for _ in 0..ref_count {
            ref_columns.push(self.read_identifier()?);
        }
        let on_delete = self.read_referential_action()?;
        let on_update = self.read_referential_action()?;
        Ok(ForeignKeyDef {
            constraint_name,
            columns,
            ref_table,
            ref_columns,
            on_delete,
            on_update,
        })
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{SystemTime, UNIX_EPOCH};

    use super::*;

    struct TempDirGuard {
        path: PathBuf,
    }

    impl TempDirGuard {
        fn new(label: &str) -> Result<Self> {
            static COUNTER: AtomicU64 = AtomicU64::new(0);
            let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos());
            let dir = std::env::temp_dir().join(format!(
                "forge-data-wal-test-{label}-{}-{nanos}-{seq}",
                std::process::id()
            ));
            fs::create_dir_all(&dir).map_err(|e| wal_io_error("create test dir", &e))?;
            Ok(Self { path: dir })
        }

        fn path(&self) -> &Path {
            &self.path
        }
    }

    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    #[test]
    fn crc32_ieee_matches_standard_check_vector() {
        assert_eq!(crc32_ieee(b""), 0x0000_0000);
        assert_eq!(crc32_ieee(b"123456789"), 0xCBF4_3926);
        let incremental = crc32_ieee_update(crc32_ieee(b"1234"), b"56789");
        assert_eq!(incremental, 0xCBF4_3926);
    }

    #[test]
    fn wal_roundtrip_torn_tail_and_midlog_corruption_detection() -> Result<()> {
        let dir = TempDirGuard::new("frames")?;
        let wal_path = dir.path().join("test.wal");
        let wal = WalFile::new(&wal_path);

        // Write 1 committed tx and 1 uncommitted tx.
        {
            let (mut writer, replay) = wal.open_writer()?;
            assert_eq!(replay.committed.len(), 0);
            let _ = writer.append_batch_and_sync(
                1,
                &[
                    (WalRecordTag::BeginTx, Vec::new()),
                    (WalRecordTag::InsertRow, b"row-1".to_vec()),
                    (WalRecordTag::CommitTx, Vec::new()),
                ],
            )?;
            let _ = writer.append_batch_and_sync(
                2,
                &[
                    (WalRecordTag::BeginTx, Vec::new()),
                    (WalRecordTag::InsertRow, b"uncommitted".to_vec()),
                ],
            )?;
        }

        // Append a torn final frame (truncated bytes).
        {
            let mut f = OpenOptions::new()
                .append(true)
                .open(&wal_path)
                .map_err(|e| wal_io_error("append torn tail", &e))?;
            let partial = encode_wal_frame(6, 2, WalRecordTag::CommitTx, &[])?;
            f.write_all(&partial[..12])
                .map_err(|e| wal_io_error("write partial frame", &e))?;
        }

        // Reopen truncates torn tail, recovers tx 1, discards uncommitted tx 2.
        let (mut writer, replay) = wal.open_writer()?;
        assert_eq!(replay.stats.committed_txs, 1);
        assert_eq!(replay.stats.discarded_uncommitted_txs, 1);
        assert_eq!(replay.stats.truncated_tail_bytes, 12);
        assert_eq!(replay.committed[0].tx_id, 1);
        assert_eq!(replay.committed[0].records.len(), 1);
        assert_eq!(replay.committed[0].records[0].payload, b"row-1");

        // Append another committed tx after recovery.
        let _ = writer.append_batch_and_sync(
            3,
            &[
                (WalRecordTag::BeginTx, Vec::new()),
                (WalRecordTag::InsertRow, b"row-2".to_vec()),
                (WalRecordTag::CommitTx, Vec::new()),
            ],
        )?;
        drop(writer);

        // Flip a byte inside an earlier committed frame -> MUST fail with ERR_DATA_WAL_CORRUPTION.
        let mut raw = fs::read(&wal_path).map_err(|e| wal_io_error("read wal", &e))?;
        // Offset 6 is start of frame 1 (BeginTx), frame 2 starts shortly after; flip byte 15 inside frame 1.
        raw[15] ^= 0x55;
        fs::write(&wal_path, &raw).map_err(|e| wal_io_error("write corrupt wal", &e))?;

        let err = wal.replay().err();
        assert!(matches!(err, Some(e) if e.code() == ERR_DATA_WAL_CORRUPTION));
        Ok(())
    }

    #[test]
    fn snapshot_atomic_write_and_corruption_detection() -> Result<()> {
        let dir = TempDirGuard::new("snap")?;
        let snap_path = dir.path().join("db.snap");

        assert!(read_snapshot(&snap_path)?.is_none());

        let env = SnapshotEnvelope {
            checkpoint_lsn: 42,
            next_tx_id: 9,
            payload: b"deterministic-snapshot-bytes".to_vec(),
        };
        let written = write_snapshot_atomic(&snap_path, &env)?;
        assert_eq!(written, 30 + 28);

        let loaded = read_snapshot(&snap_path)?;
        assert_eq!(loaded, Some(env));

        // Corrupt a byte in the snapshot payload -> checksum error.
        let mut bytes = fs::read(&snap_path).map_err(|e| wal_io_error("read snap", &e))?;
        bytes[28] ^= 0xFF;
        fs::write(&snap_path, &bytes).map_err(|e| wal_io_error("write corrupt snap", &e))?;

        let err = read_snapshot(&snap_path).err();
        assert!(matches!(err, Some(e) if e.code() == ERR_DATA_WAL_CORRUPTION));
        Ok(())
    }
}
