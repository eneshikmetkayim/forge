//! `IMAGE_COR20_HEADER` (`CLI` header) and `BSJB` metadata root parsing (`ECMA-335` II.24 & II.25).

use forge_foundation::{ForgeError, Result};

use crate::pe::DataDirectory;
use crate::reader::{Reader, bounded_slice};

/// Minimum valid size of `IMAGE_COR20_HEADER` (`cb >= 72`).
const CLI_HEADER_MIN_SIZE: u32 = 72;
/// Canonical `BSJB` metadata root signature (`0x424A_5342`, little-endian `"BSJB"`).
pub const METADATA_ROOT_SIGNATURE: u32 = 0x424A_5342;
/// Maximum allowed stream name length per `ECMA-335` II.24.2.2 (including NUL terminator).
const MAX_STREAM_NAME_LEN: usize = 32;

/// Parsed `IMAGE_COR20_HEADER` (`ECMA-335` II.25.3.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CliHeader {
    /// Size of the header in bytes (minimum `72`).
    pub cb: u32,
    /// Minimum major runtime version required.
    pub major_runtime_version: u16,
    /// Minimum minor runtime version required.
    pub minor_runtime_version: u16,
    /// `RVA` and size of the `BSJB` metadata root.
    pub metadata: DataDirectory,
    /// `COMIMAGE_FLAGS_*` runtime flags.
    pub flags: u32,
    /// Managed entry point metadata token (`MethodDef` or `File`) or native entry point `RVA`.
    pub entry_point_token: u32,
    /// Managed resources data directory.
    pub resources: DataDirectory,
    /// Strong-name signature hash data directory.
    pub strong_name_signature: DataDirectory,
    /// Reserved code manager table data directory.
    pub code_manager_table: DataDirectory,
    /// V-table fixups data directory.
    pub vtable_fixups: DataDirectory,
    /// Export address table jumps data directory.
    pub export_address_table_jumps: DataDirectory,
    /// Managed native header data directory.
    pub managed_native_header: DataDirectory,
}

impl CliHeader {
    /// Parses an `IMAGE_COR20_HEADER` from raw bytes.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] in [`forge_foundation::ErrorDomain::Metadata`] if the
    /// buffer is smaller than 72 bytes or `cb < 72`.
    pub fn parse(bytes: &[u8]) -> Result<Self> {
        let mut reader = Reader::new(bytes);
        let cb = reader.read_u32("CLI header cb")?;
        if cb < CLI_HEADER_MIN_SIZE {
            return Err(
                ForgeError::metadata(140, "CLI header cb is smaller than 72 bytes")
                    .with_context(format!("cb={cb}")),
            );
        }
        let required_len = usize::try_from(CLI_HEADER_MIN_SIZE).unwrap_or(72);
        if bytes.len() < required_len {
            return Err(ForgeError::metadata(141, "truncated CLI header buffer")
                .with_context(format!("len={}, min={required_len}", bytes.len())));
        }

        let major_runtime_version = reader.read_u16("CLI major_runtime_version")?;
        let minor_runtime_version = reader.read_u16("CLI minor_runtime_version")?;
        let metadata = read_data_directory(&mut reader, "CLI metadata")?;
        let flags = reader.read_u32("CLI flags")?;
        let entry_point_token = reader.read_u32("CLI entry_point_token")?;
        let resources = read_data_directory(&mut reader, "CLI resources")?;
        let strong_name_signature = read_data_directory(&mut reader, "CLI strong_name_signature")?;
        let code_manager_table = read_data_directory(&mut reader, "CLI code_manager_table")?;
        let vtable_fixups = read_data_directory(&mut reader, "CLI vtable_fixups")?;
        let export_address_table_jumps =
            read_data_directory(&mut reader, "CLI export_address_table_jumps")?;
        let managed_native_header = read_data_directory(&mut reader, "CLI managed_native_header")?;

        Ok(Self {
            cb,
            major_runtime_version,
            minor_runtime_version,
            metadata,
            flags,
            entry_point_token,
            resources,
            strong_name_signature,
            code_manager_table,
            vtable_fixups,
            export_address_table_jumps,
            managed_native_header,
        })
    }
}

/// Parsed metadata stream header (`ECMA-335` II.24.2.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StreamHeader {
    /// Byte offset of the stream from the start of the `BSJB` metadata root.
    pub offset: u32,
    /// Size of the stream in bytes.
    pub size: u32,
    /// Stream name (for example `#~`, `#-`, `#Strings`, `#US`, `#Blob`, `#GUID`).
    pub name: String,
}

/// Parsed `BSJB` metadata root and validated stream table (`ECMA-335` II.24.2.1).
#[derive(Debug, Clone)]
pub struct MetadataRoot<'a> {
    bytes: &'a [u8],
    /// Metadata root major version (typically `1`).
    pub major_version: u16,
    /// Metadata root minor version (typically `1`).
    pub minor_version: u16,
    /// UTF-8 runtime version string (for example `"v4.0.30319"`).
    pub version: String,
    /// Reserved flags field (typically `0`).
    pub flags: u16,
    /// Parsed metadata stream headers.
    pub streams: Vec<StreamHeader>,
}

impl<'a> MetadataRoot<'a> {
    /// Parses a `BSJB` metadata root and validates all stream header byte ranges.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] in [`forge_foundation::ErrorDomain::Metadata`] if the
    /// `BSJB` magic does not match, the version string or stream table is truncated or
    /// invalid UTF-8, or any stream offset/size exceeds the metadata root buffer.
    pub fn parse(bytes: &'a [u8]) -> Result<Self> {
        let mut reader = Reader::new(bytes);
        let signature = reader.read_u32("metadata root signature")?;
        if signature != METADATA_ROOT_SIGNATURE {
            return Err(ForgeError::metadata(
                150,
                "invalid metadata root signature (expected BSJB / 0x424A5342)",
            )
            .with_context(format!("found=0x{signature:08X}")));
        }

        let major_version = reader.read_u16("metadata root major_version")?;
        let minor_version = reader.read_u16("metadata root minor_version")?;
        let _reserved = reader.read_u32("metadata root reserved")?;
        let version_len_u32 = reader.read_u32("metadata root version length")?;
        let version_len = usize::try_from(version_len_u32).map_err(|_| {
            ForgeError::metadata(151, "metadata version length exceeds platform usize")
                .with_context(format!("version_len={version_len_u32}"))
        })?;

        let raw_version = reader.read_bytes(version_len, "metadata root version string")?;
        let version_end = raw_version
            .iter()
            .position(|&byte| byte == 0)
            .unwrap_or(raw_version.len());
        let version = core::str::from_utf8(&raw_version[..version_end])
            .map_err(|err| {
                ForgeError::metadata(152, "metadata root version string is not valid UTF-8")
                    .with_source(err)
            })?
            .to_owned();

        let flags = reader.read_u16("metadata root flags")?;
        let stream_count = usize::from(reader.read_u16("metadata root stream count")?);
        // Each ECMA-335 stream header requires at least 12 bytes (offset + size + 4-byte padded name).
        let min_stream_table_bytes = stream_count.saturating_mul(12);
        if reader.remaining() < min_stream_table_bytes {
            return Err(
                ForgeError::metadata(155, "truncated metadata stream header table").with_context(
                    format!(
                        "stream_count={stream_count}, min_bytes={min_stream_table_bytes}, remaining={}",
                        reader.remaining()
                    ),
                ),
            );
        }

        let mut streams = Vec::with_capacity(stream_count);
        for index in 0..stream_count {
            let offset = reader.read_u32("stream header offset")?;
            let size = reader.read_u32("stream header size")?;
            let name = read_padded_stream_name(&mut reader, bytes, index)?;

            let offset_usize = usize::try_from(offset).map_err(|_| {
                ForgeError::metadata(153, "stream offset exceeds platform usize")
                    .with_context(format!("stream={name}, offset={offset}"))
            })?;
            let size_usize = usize::try_from(size).map_err(|_| {
                ForgeError::metadata(154, "stream size exceeds platform usize")
                    .with_context(format!("stream={name}, size={size}"))
            })?;
            let _ = bounded_slice(bytes, offset_usize, size_usize, &format!("stream {name}"))?;

            streams.push(StreamHeader { offset, size, name });
        }

        Ok(Self {
            bytes,
            major_version,
            minor_version,
            version,
            flags,
            streams,
        })
    }

    /// Returns the raw byte slice of the entire metadata root.
    pub const fn bytes(&self) -> &'a [u8] {
        self.bytes
    }

    /// Finds a stream header by exact name (for example `"#~"`, `"#Strings"`, `"#US"`).
    pub fn stream(&self, name: &str) -> Option<&StreamHeader> {
        self.streams.iter().find(|stream| stream.name == name)
    }

    /// Returns the raw byte slice for the named stream, or `None` if absent.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if the stream header bounds are invalid (defensive check).
    pub fn stream_bytes(&self, name: &str) -> Result<Option<&'a [u8]>> {
        let Some(header) = self.stream(name) else {
            return Ok(None);
        };
        let offset = usize::try_from(header.offset).map_err(|_| {
            ForgeError::metadata(153, "stream offset exceeds platform usize")
                .with_context(format!("stream={name}"))
        })?;
        let size = usize::try_from(header.size).map_err(|_| {
            ForgeError::metadata(154, "stream size exceeds platform usize")
                .with_context(format!("stream={name}"))
        })?;
        bounded_slice(self.bytes, offset, size, &format!("stream {name}")).map(Some)
    }
}

fn read_data_directory(reader: &mut Reader<'_>, context: &str) -> Result<DataDirectory> {
    let virtual_address = reader.read_u32(context)?;
    let size = reader.read_u32(context)?;
    Ok(DataDirectory {
        virtual_address,
        size,
    })
}

fn read_padded_stream_name(
    reader: &mut Reader<'_>,
    full_bytes: &[u8],
    index: usize,
) -> Result<String> {
    let start = reader.position();
    let tail = full_bytes.get(start..).ok_or_else(|| {
        ForgeError::metadata(155, "truncated stream header name")
            .with_context(format!("stream_index={index}, offset={start}"))
    })?;
    let search_window = &tail[..tail.len().min(MAX_STREAM_NAME_LEN)];
    let nul_pos = search_window
        .iter()
        .position(|&byte| byte == 0)
        .ok_or_else(|| {
            ForgeError::metadata(
                156,
                "unterminated metadata stream name (missing NUL within 32 bytes)",
            )
            .with_context(format!("stream_index={index}, offset={start}"))
        })?;

    let name_str = core::str::from_utf8(&search_window[..nul_pos])
        .map_err(|err| {
            ForgeError::metadata(157, "metadata stream name is not valid UTF-8")
                .with_context(format!("stream_index={index}"))
                .with_source(err)
        })?
        .to_owned();

    // Name plus NUL terminator, padded up to a 4-byte boundary (ECMA-335 II.24.2.2).
    let raw_len = nul_pos + 1;
    let padded_len = (raw_len + 3) & !3;
    reader.skip(padded_len, &format!("stream[{index}] padded name"))?;
    Ok(name_str)
}

#[cfg(test)]
mod tests {
    use forge_foundation::ErrorDomain;

    use super::*;
    use crate::pe::{PeFormat, PeImage};

    /// Builds a minimal valid synthetic PE32 or PE32+ image containing a CLI header
    /// and a BSJB metadata root inside a `.text` section.
    fn build_synthetic_pe(pe32_plus: bool) -> Vec<u8> {
        let mut img = vec![0u8; 0x600];

        // DOS header: "MZ" and e_lfanew = 0x80
        img[0..2].copy_from_slice(b"MZ");
        img[0x3C..0x40].copy_from_slice(&0x80u32.to_le_bytes());

        // PE signature at 0x80
        img[0x80..0x84].copy_from_slice(b"PE\0\0");

        // COFF header at 0x84 (20 bytes)
        let opt_size: u16 = if pe32_plus { 240 } else { 224 };
        img[0x84..0x86].copy_from_slice(&0x014Cu16.to_le_bytes()); // machine
        img[0x86..0x88].copy_from_slice(&1u16.to_le_bytes()); // 1 section
        img[0x94..0x96].copy_from_slice(&opt_size.to_le_bytes()); // size_of_optional_header
        img[0x96..0x98].copy_from_slice(&0x2022u16.to_le_bytes()); // characteristics

        // Optional header at 0x98
        let opt_start = 0x98usize;
        let magic: u16 = if pe32_plus { 0x020B } else { 0x010B };
        img[opt_start..opt_start + 2].copy_from_slice(&magic.to_le_bytes());
        let num_rva_offset = opt_start + if pe32_plus { 108 } else { 92 };
        img[num_rva_offset..num_rva_offset + 4].copy_from_slice(&16u32.to_le_bytes());

        // Data Directory #14 (CLR Runtime Header) -> RVA 0x2000, size 72
        let dd_start = num_rva_offset + 4;
        let clr_dd = dd_start + 14 * 8;
        img[clr_dd..clr_dd + 4].copy_from_slice(&0x2000u32.to_le_bytes());
        img[clr_dd + 4..clr_dd + 8].copy_from_slice(&72u32.to_le_bytes());

        // Section header `.text` immediately after optional header
        let sec_start = opt_start + usize::from(opt_size);
        img[sec_start..sec_start + 5].copy_from_slice(b".text");
        img[sec_start + 8..sec_start + 12].copy_from_slice(&0x300u32.to_le_bytes()); // virtual_size
        img[sec_start + 12..sec_start + 16].copy_from_slice(&0x2000u32.to_le_bytes()); // virtual_address
        img[sec_start + 16..sec_start + 20].copy_from_slice(&0x300u32.to_le_bytes()); // size_of_raw_data
        img[sec_start + 20..sec_start + 24].copy_from_slice(&0x200u32.to_le_bytes()); // pointer_to_raw_data

        // CLI header at file offset 0x200 (RVA 0x2000)
        let cli_off = 0x200usize;
        img[cli_off..cli_off + 4].copy_from_slice(&72u32.to_le_bytes()); // cb
        img[cli_off + 4..cli_off + 6].copy_from_slice(&2u16.to_le_bytes()); // major
        img[cli_off + 6..cli_off + 8].copy_from_slice(&5u16.to_le_bytes()); // minor
        img[cli_off + 8..cli_off + 12].copy_from_slice(&0x2080u32.to_le_bytes()); // metadata RVA
        img[cli_off + 12..cli_off + 16].copy_from_slice(&0x80u32.to_le_bytes()); // metadata size
        img[cli_off + 16..cli_off + 20].copy_from_slice(&0x0000_0001u32.to_le_bytes()); // ILONLY
        img[cli_off + 20..cli_off + 24].copy_from_slice(&0x0600_0001u32.to_le_bytes()); // entry point token

        // BSJB metadata root at file offset 0x280 (RVA 0x2080)
        let md_off = 0x280usize;
        img[md_off..md_off + 4].copy_from_slice(&METADATA_ROOT_SIGNATURE.to_le_bytes());
        img[md_off + 4..md_off + 6].copy_from_slice(&1u16.to_le_bytes()); // major
        img[md_off + 6..md_off + 8].copy_from_slice(&1u16.to_le_bytes()); // minor
        // version string "v4.0.30319\0\0" (12 bytes)
        img[md_off + 12..md_off + 16].copy_from_slice(&12u32.to_le_bytes());
        img[md_off + 16..md_off + 28].copy_from_slice(b"v4.0.30319\0\0");
        // flags = 0, number_of_streams = 2
        img[md_off + 28..md_off + 30].copy_from_slice(&0u16.to_le_bytes());
        img[md_off + 30..md_off + 32].copy_from_slice(&2u16.to_le_bytes());

        // Stream 0: "#~\0\0" at offset 0x40, size 0x10
        img[md_off + 32..md_off + 36].copy_from_slice(&0x40u32.to_le_bytes());
        img[md_off + 36..md_off + 40].copy_from_slice(&0x10u32.to_le_bytes());
        img[md_off + 40..md_off + 44].copy_from_slice(b"#~\0\0");

        // Stream 1: "#Strings\0\0\0\0" at offset 0x50, size 0x10
        img[md_off + 44..md_off + 48].copy_from_slice(&0x50u32.to_le_bytes());
        img[md_off + 48..md_off + 52].copy_from_slice(&0x10u32.to_le_bytes());
        img[md_off + 52..md_off + 64].copy_from_slice(b"#Strings\0\0\0\0");

        // Payload inside #Strings
        img[md_off + 0x50..md_off + 0x56].copy_from_slice(b"\0Demo\0");

        img
    }

    #[test]
    fn parses_valid_pe32_and_pe32_plus_images() -> Result<()> {
        for (pe32_plus, expected_format) in [(false, PeFormat::Pe32), (true, PeFormat::Pe32Plus)] {
            let bytes = build_synthetic_pe(pe32_plus);
            let image = PeImage::parse(&bytes)?;
            assert_eq!(image.optional_header().format, expected_format);
            assert_eq!(image.sections().len(), 1);
            assert_eq!(image.sections()[0].name(), ".text");
            assert_eq!(image.rva_to_offset(0x2000)?, 0x200);
            assert_eq!(image.rva_to_offset(0x2080)?, 0x280);

            let cli = image.cli_header()?;
            assert_eq!(cli.cb, 72);
            assert_eq!(cli.major_runtime_version, 2);
            assert_eq!(cli.minor_runtime_version, 5);
            assert_eq!(cli.entry_point_token, 0x0600_0001);

            let root = image.metadata_root()?;
            assert_eq!(root.version, "v4.0.30319");
            assert_eq!(root.streams.len(), 2);
            assert_eq!(root.streams[0].name, "#~");
            assert_eq!(root.streams[1].name, "#Strings");
            let strings = root.stream_bytes("#Strings")?;
            assert_eq!(strings.map(|s| &s[..6]), Some(&b"\0Demo\0"[..]));
        }
        Ok(())
    }

    #[test]
    fn rejects_malformed_and_truncated_inputs_without_panicking() {
        // Empty and truncated buffers
        for len in [0usize, 1, 2, 63, 64, 128] {
            let buf = vec![0u8; len];
            let err = PeImage::parse(&buf).err();
            assert!(err.is_some());
            if let Some(err) = err {
                assert_eq!(err.domain(), ErrorDomain::Metadata);
            }
        }

        // Overflowing e_lfanew
        let mut bad_lfanew = build_synthetic_pe(false);
        bad_lfanew[0x3C..0x40].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(PeImage::parse(&bad_lfanew).is_err());

        // Bad PE signature
        let mut bad_pe_sig = build_synthetic_pe(false);
        bad_pe_sig[0x80..0x84].copy_from_slice(b"NE\0\0");
        assert!(PeImage::parse(&bad_pe_sig).is_err());

        // Bad optional magic
        let mut bad_opt = build_synthetic_pe(false);
        bad_opt[0x98..0x9A].copy_from_slice(&0x9999u16.to_le_bytes());
        assert!(PeImage::parse(&bad_opt).is_err());

        // Bad BSJB signature
        let mut bad_bsjb = build_synthetic_pe(true);
        bad_bsjb[0x280..0x284].copy_from_slice(b"NOPE");
        if let Ok(img) = PeImage::parse(&bad_bsjb) {
            assert!(img.metadata_root().is_err());
        }

        // Stream header out-of-bounds size
        let mut bad_stream = build_synthetic_pe(true);
        bad_stream[0x280 + 36..0x280 + 40].copy_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
        if let Ok(img) = PeImage::parse(&bad_stream) {
            assert!(img.metadata_root().is_err());
        }

        // Unmapped RVA
        if let Ok(img) = PeImage::parse(&build_synthetic_pe(false)) {
            assert!(img.rva_to_offset(0x9000).is_err());
            assert!(img.slice_rva(0x2000, 0xFFFF).is_err());
        }

        // Crafted BSJB header claiming u16::MAX streams in a tiny 32-byte buffer must be rejected
        // immediately without allocating a 65,535-element Vec.
        let mut tiny_stream_bomb = Vec::new();
        tiny_stream_bomb.extend_from_slice(&METADATA_ROOT_SIGNATURE.to_le_bytes());
        tiny_stream_bomb.extend_from_slice(&1u16.to_le_bytes());
        tiny_stream_bomb.extend_from_slice(&1u16.to_le_bytes());
        tiny_stream_bomb.extend_from_slice(&0u32.to_le_bytes());
        tiny_stream_bomb.extend_from_slice(&4u32.to_le_bytes());
        tiny_stream_bomb.extend_from_slice(b"v4\0\0");
        tiny_stream_bomb.extend_from_slice(&0u16.to_le_bytes());
        tiny_stream_bomb.extend_from_slice(&u16::MAX.to_le_bytes());
        assert!(MetadataRoot::parse(&tiny_stream_bomb).is_err());
    }

    #[test]
    fn truncating_synthetic_pe_at_every_byte_never_panics() {
        let valid = build_synthetic_pe(true);
        for cut in 0..valid.len() {
            let prefix = &valid[..cut];
            if let Ok(img) = PeImage::parse(prefix) {
                let _ = img.cli_header();
                let _ = img.metadata_root();
                let _ = img.rva_to_offset(0x2000);
                let _ = img.slice_from_rva(0x2000);
            }
        }
    }
}
