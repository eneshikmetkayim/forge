//! `PE32` / `PE32+` headers, sections, and `RVA` mapping (`ECMA-335` II.25).

use forge_foundation::{ForgeError, Result};

use crate::cli::{CliHeader, MetadataRoot};
use crate::reader::{Reader, bounded_slice};

/// DOS header magic bytes (`"MZ"`).
const DOS_MAGIC: [u8; 2] = *b"MZ";
/// Minimum DOS header size containing `e_lfanew` at offset `0x3C`.
const DOS_HEADER_MIN_LEN: usize = 0x40;
/// Offset of `e_lfanew` within the DOS header.
const DOS_LFANEW_OFFSET: usize = 0x3C;
/// PE signature bytes (`"PE\0\0"`).
const PE_SIGNATURE: [u8; 4] = *b"PE\0\0";
/// COFF File Header size in bytes.
const COFF_HEADER_LEN: usize = 20;
/// PE Optional Header magic for `PE32` (`0x010B`).
const OPTIONAL_MAGIC_PE32: u16 = 0x010B;
/// PE Optional Header magic for `PE32+` (`0x020B`).
const OPTIONAL_MAGIC_PE32_PLUS: u16 = 0x020B;
/// Minimum `PE32` optional header size up to the start of data directories.
const OPTIONAL_PE32_FIXED_LEN: usize = 96;
/// Minimum `PE32+` optional header size up to the start of data directories.
const OPTIONAL_PE32_PLUS_FIXED_LEN: usize = 112;
/// Size of each data directory entry in bytes.
const DATA_DIRECTORY_LEN: usize = 8;
/// Maximum number of standard PE data directories accepted before clamping.
const MAX_DATA_DIRECTORIES: usize = 16;
/// Size of each PE section header in bytes.
const SECTION_HEADER_LEN: usize = 40;

/// Data directory index of the `CLR` runtime header (`IMAGE_COR20_HEADER`, `#14`).
pub const CLR_RUNTIME_HEADER_DIRECTORY_INDEX: usize = 14;

/// Identifies whether a PE image uses the 32-bit `PE32` or 64-bit `PE32+` optional header.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PeFormat {
    /// `PE32` optional header (`0x010B`).
    Pe32,
    /// `PE32+` optional header (`0x020B`).
    Pe32Plus,
}

/// Parsed fields from the MS-DOS header (`ECMA-335` II.25.2.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DosHeader {
    /// File offset (`e_lfanew`) of the `"PE\0\0"` signature.
    pub pe_header_offset: u32,
}

/// Parsed COFF File Header (`ECMA-335` II.25.2.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CoffHeader {
    /// Target machine architecture identifier.
    pub machine: u16,
    /// Number of sections in the section table.
    pub number_of_sections: u16,
    /// File creation timestamp (Unix epoch seconds).
    pub time_date_stamp: u32,
    /// File offset of the COFF symbol table (0 for CLI images).
    pub pointer_to_symbol_table: u32,
    /// Number of symbols in the COFF symbol table (0 for CLI images).
    pub number_of_symbols: u32,
    /// Size in bytes of the PE Optional Header immediately following this header.
    pub size_of_optional_header: u16,
    /// Image characteristics flags.
    pub characteristics: u16,
}

/// PE Data Directory entry (`RVA` and size in bytes, `ECMA-335` II.25.2.3.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct DataDirectory {
    /// Relative virtual address of the directory table or header.
    pub virtual_address: u32,
    /// Size in bytes of the directory table or header.
    pub size: u32,
}

impl DataDirectory {
    /// Returns `true` if this directory entry is empty (`virtual_address == 0` or `size == 0`).
    pub const fn is_empty(self) -> bool {
        self.virtual_address == 0 || self.size == 0
    }
}

/// Parsed PE Optional Header (`PE32` or `PE32+`, `ECMA-335` II.25.2.3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OptionalHeader {
    /// `PE32` (`0x010B`) or `PE32+` (`0x020B`).
    pub format: PeFormat,
    /// Linker major version number.
    pub major_linker_version: u8,
    /// Linker minor version number.
    pub minor_linker_version: u8,
    /// Relative virtual address of the native entry point stub.
    pub address_of_entry_point: u32,
    /// Preferred image load address.
    pub image_base: u64,
    /// Alignment of sections when loaded into memory.
    pub section_alignment: u32,
    /// Alignment of raw section data in the PE file.
    pub file_alignment: u32,
    /// Target subsystem identifier.
    pub subsystem: u16,
    /// DLL characteristics flags.
    pub dll_characteristics: u16,
    /// Number of data directory entries declared in the optional header.
    pub number_of_rva_and_sizes: u32,
    /// Parsed PE data directories (index 14 is the `CLR` runtime header).
    pub data_directories: Vec<DataDirectory>,
}

impl OptionalHeader {
    /// Returns the data directory at `index`, if present.
    pub fn data_directory(&self, index: usize) -> Option<DataDirectory> {
        self.data_directories.get(index).copied()
    }

    /// Returns the `CLR` runtime header data directory (index `#14`), if present and non-empty.
    pub fn clr_runtime_header_directory(&self) -> Option<DataDirectory> {
        self.data_directory(CLR_RUNTIME_HEADER_DIRECTORY_INDEX)
            .filter(|dir| !dir.is_empty())
    }
}

/// Parsed PE Section Header (`ECMA-335` II.25.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SectionHeader {
    /// Raw 8-byte UTF-8/ASCII section name padded with NUL bytes.
    pub raw_name: [u8; 8],
    /// Total size of the section when loaded into memory.
    pub virtual_size: u32,
    /// Starting `RVA` of the section.
    pub virtual_address: u32,
    /// Size of the initialized raw data on disk.
    pub size_of_raw_data: u32,
    /// File offset to the first page of section raw data.
    pub pointer_to_raw_data: u32,
    /// Section characteristics flags.
    pub characteristics: u32,
}

impl SectionHeader {
    /// Returns the section name trimmed of trailing NUL bytes, if valid UTF-8.
    pub fn name(&self) -> &str {
        let len = self
            .raw_name
            .iter()
            .position(|&byte| byte == 0)
            .unwrap_or(self.raw_name.len());
        core::str::from_utf8(&self.raw_name[..len]).unwrap_or("<non-utf8>")
    }

    /// Returns the effective virtual span of this section.
    const fn virtual_span(&self) -> u32 {
        if self.virtual_size > 0 {
            self.virtual_size
        } else {
            self.size_of_raw_data
        }
    }

    /// Maps `rva` to a relative offset within this section's raw data, if `rva` falls inside it.
    fn contains_rva_in_raw(&self, rva: u32) -> Option<u32> {
        let delta = rva.checked_sub(self.virtual_address)?;
        let span = self.virtual_span();
        if delta < span && delta < self.size_of_raw_data {
            Some(delta)
        } else {
            None
        }
    }
}

/// Read-only view over a parsed `PE32` or `PE32+` image.
#[derive(Debug, Clone)]
pub struct PeImage<'a> {
    bytes: &'a [u8],
    dos_header: DosHeader,
    coff_header: CoffHeader,
    optional_header: OptionalHeader,
    sections: Vec<SectionHeader>,
}

impl<'a> PeImage<'a> {
    /// Parses a `PE32` or `PE32+` image from raw bytes without panicking.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] in [`forge_foundation::ErrorDomain::Metadata`] if the
    /// DOS header, PE signature, COFF header, Optional header, or Section table is
    /// truncated, malformed, or contains overflowing offsets.
    pub fn parse(bytes: &'a [u8]) -> Result<Self> {
        let dos_header = parse_dos_header(bytes)?;
        let pe_offset = usize::try_from(dos_header.pe_header_offset).map_err(|_| {
            ForgeError::metadata(110, "e_lfanew exceeds platform addressable range")
                .with_context(format!("e_lfanew=0x{:08X}", dos_header.pe_header_offset))
        })?;

        let mut reader = Reader::at(bytes, pe_offset, "PE signature")?;
        let signature = reader.read_array::<4>("PE signature")?;
        if signature != PE_SIGNATURE {
            return Err(
                ForgeError::metadata(111, "invalid PE signature (expected PE\\0\\0)")
                    .with_context(format!("offset=0x{pe_offset:X}, found={signature:02X?}")),
            );
        }

        let coff_header = parse_coff_header(&mut reader)?;
        let optional_len = usize::from(coff_header.size_of_optional_header);
        let optional_bytes = reader.read_bytes(optional_len, "PE optional header")?;
        let optional_header = parse_optional_header(optional_bytes)?;

        let section_count = usize::from(coff_header.number_of_sections);
        let total_section_bytes =
            section_count
                .checked_mul(SECTION_HEADER_LEN)
                .ok_or_else(|| {
                    ForgeError::metadata(112, "section table size overflow")
                        .with_context(format!("number_of_sections={section_count}"))
                })?;
        if reader.remaining() < total_section_bytes {
            return Err(
                ForgeError::metadata(113, "truncated PE section header table").with_context(
                    format!(
                        "need {total_section_bytes} bytes for {section_count} sections, remaining={}",
                        reader.remaining()
                    ),
                ),
            );
        }

        let mut sections = Vec::with_capacity(section_count);
        for index in 0..section_count {
            sections.push(parse_section_header(&mut reader, index)?);
        }

        Ok(Self {
            bytes,
            dos_header,
            coff_header,
            optional_header,
            sections,
        })
    }

    /// Returns the raw underlying PE image bytes.
    pub const fn bytes(&self) -> &'a [u8] {
        self.bytes
    }

    /// Returns the parsed DOS header.
    pub const fn dos_header(&self) -> DosHeader {
        self.dos_header
    }

    /// Returns the parsed COFF File Header.
    pub const fn coff_header(&self) -> CoffHeader {
        self.coff_header
    }

    /// Returns the parsed PE Optional Header.
    pub const fn optional_header(&self) -> &OptionalHeader {
        &self.optional_header
    }

    /// Returns all parsed PE section headers.
    pub fn sections(&self) -> &[SectionHeader] {
        &self.sections
    }

    /// Translates a relative virtual address (`RVA`) into a verified file byte offset.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if no section maps `rva` into raw file data or if the
    /// resulting file offset overflows or falls outside the image buffer.
    pub fn rva_to_offset(&self, rva: u32) -> Result<usize> {
        let (offset, _) = self.locate_rva(rva)?;
        Ok(offset)
    }

    /// Returns a bounds-checked slice of `size` bytes starting at `rva` within its
    /// containing section's raw data.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if `rva` cannot be mapped or if `rva..rva + size` extends
    /// past either the section's raw data or the PE image buffer.
    pub fn slice_rva(&self, rva: u32, size: u32) -> Result<&'a [u8]> {
        if size == 0 {
            return Ok(&[]);
        }
        let (file_offset, remaining_in_section) = self.locate_rva(rva)?;
        let requested = usize::try_from(size).map_err(|_| {
            ForgeError::metadata(120, "requested RVA slice size exceeds platform usize")
                .with_context(format!("rva=0x{rva:08X}, size={size}"))
        })?;
        if requested > remaining_in_section {
            return Err(
                ForgeError::metadata(121, "RVA slice extends beyond section raw data")
                    .with_context(format!(
                        "rva=0x{rva:08X}, size={size}, available_in_section={remaining_in_section}"
                    )),
            );
        }
        bounded_slice(self.bytes, file_offset, requested, "RVA slice")
    }

    /// Returns a bounds-checked slice from `rva` to the end of its containing section's
    /// raw data. Useful for variable-length structures such as CIL method bodies.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if `rva` does not map into any section's raw data.
    pub fn slice_from_rva(&self, rva: u32) -> Result<&'a [u8]> {
        let (file_offset, remaining_in_section) = self.locate_rva(rva)?;
        let max_in_file = self.bytes.len().saturating_sub(file_offset);
        let available = remaining_in_section.min(max_in_file);
        bounded_slice(self.bytes, file_offset, available, "RVA tail slice")
    }

    /// Parses the `IMAGE_COR20_HEADER` (`CLI` runtime header) located via Data Directory `#14`.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if Data Directory `#14` is missing/empty, cannot be mapped,
    /// or contains a malformed CLI header.
    pub fn cli_header(&self) -> Result<CliHeader> {
        let dir = self
            .optional_header
            .clr_runtime_header_directory()
            .ok_or_else(|| {
                ForgeError::metadata(
                    130,
                    "PE image does not contain a CLR runtime header (Data Directory #14)",
                )
            })?;
        let header_bytes = self.slice_rva(dir.virtual_address, dir.size)?;
        CliHeader::parse(header_bytes)
    }

    /// Parses the `BSJB` metadata root referenced by the `CLI` runtime header.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if the CLI header is missing/invalid, the metadata directory
    /// is empty or out of bounds, or the `BSJB` metadata root or its stream headers are
    /// malformed.
    pub fn metadata_root(&self) -> Result<MetadataRoot<'a>> {
        let cli = self.cli_header()?;
        if cli.metadata.is_empty() {
            return Err(ForgeError::metadata(
                131,
                "CLI header metadata directory is empty",
            ));
        }
        let metadata_bytes = self.slice_rva(cli.metadata.virtual_address, cli.metadata.size)?;
        MetadataRoot::parse(metadata_bytes)
    }

    /// Returns `(file_offset, remaining_bytes_in_section_raw_data)` for `rva`.
    fn locate_rva(&self, rva: u32) -> Result<(usize, usize)> {
        for section in &self.sections {
            if let Some(delta) = section.contains_rva_in_raw(rva) {
                let raw_offset_u32 =
                    section
                        .pointer_to_raw_data
                        .checked_add(delta)
                        .ok_or_else(|| {
                            ForgeError::metadata(122, "section file offset arithmetic overflow")
                                .with_context(format!(
                                    "section={}, ptr=0x{:08X}, delta=0x{delta:08X}",
                                    section.name(),
                                    section.pointer_to_raw_data
                                ))
                        })?;
                let file_offset = usize::try_from(raw_offset_u32).map_err(|_| {
                    ForgeError::metadata(123, "file offset exceeds platform usize")
                        .with_context(format!("offset=0x{raw_offset_u32:08X}"))
                })?;
                if file_offset >= self.bytes.len() {
                    return Err(ForgeError::metadata(
                        124,
                        "mapped RVA file offset exceeds image length",
                    )
                    .with_context(format!(
                        "rva=0x{rva:08X}, file_offset=0x{file_offset:X}, image_len=0x{:X}",
                        self.bytes.len()
                    )));
                }
                let remaining_u32 = section.size_of_raw_data.saturating_sub(delta);
                let remaining = usize::try_from(remaining_u32).unwrap_or(usize::MAX);
                return Ok((file_offset, remaining));
            }
        }
        Err(
            ForgeError::metadata(125, "RVA does not fall within any section raw data")
                .with_context(format!("rva=0x{rva:08X}")),
        )
    }
}

fn parse_dos_header(bytes: &[u8]) -> Result<DosHeader> {
    if bytes.len() < DOS_HEADER_MIN_LEN {
        return Err(
            ForgeError::metadata(105, "input is smaller than minimum 64-byte DOS header")
                .with_context(format!("len={}", bytes.len())),
        );
    }
    let mut reader = Reader::new(bytes);
    let magic = reader.read_array::<2>("DOS magic")?;
    if magic != DOS_MAGIC {
        return Err(
            ForgeError::metadata(106, "invalid DOS header magic (expected MZ)")
                .with_context(format!("found={magic:02X?}")),
        );
    }
    let mut lfanew_reader = Reader::at(bytes, DOS_LFANEW_OFFSET, "DOS e_lfanew")?;
    let pe_header_offset = lfanew_reader.read_u32("DOS e_lfanew")?;
    Ok(DosHeader { pe_header_offset })
}

fn parse_coff_header(reader: &mut Reader<'_>) -> Result<CoffHeader> {
    if reader.remaining() < COFF_HEADER_LEN {
        return Err(
            ForgeError::metadata(114, "truncated COFF file header").with_context(format!(
                "remaining={}, need={COFF_HEADER_LEN}",
                reader.remaining()
            )),
        );
    }
    Ok(CoffHeader {
        machine: reader.read_u16("COFF machine")?,
        number_of_sections: reader.read_u16("COFF number_of_sections")?,
        time_date_stamp: reader.read_u32("COFF time_date_stamp")?,
        pointer_to_symbol_table: reader.read_u32("COFF pointer_to_symbol_table")?,
        number_of_symbols: reader.read_u32("COFF number_of_symbols")?,
        size_of_optional_header: reader.read_u16("COFF size_of_optional_header")?,
        characteristics: reader.read_u16("COFF characteristics")?,
    })
}

fn parse_optional_header(bytes: &[u8]) -> Result<OptionalHeader> {
    let mut reader = Reader::new(bytes);
    let magic = reader.read_u16("PE optional header magic")?;
    let (format, min_fixed_len) = match magic {
        OPTIONAL_MAGIC_PE32 => (PeFormat::Pe32, OPTIONAL_PE32_FIXED_LEN),
        OPTIONAL_MAGIC_PE32_PLUS => (PeFormat::Pe32Plus, OPTIONAL_PE32_PLUS_FIXED_LEN),
        other => {
            return Err(ForgeError::metadata(
                115,
                "unsupported PE optional header magic (expected PE32 0x010B or PE32+ 0x020B)",
            )
            .with_context(format!("magic=0x{other:04X}")));
        }
    };

    if bytes.len() < min_fixed_len {
        return Err(
            ForgeError::metadata(116, "truncated PE optional header").with_context(format!(
                "format={format:?}, len={}, min={min_fixed_len}",
                bytes.len()
            )),
        );
    }

    let linker_bytes = reader.read_array::<2>("optional header linker version")?;
    let major_linker_version = linker_bytes[0];
    let minor_linker_version = linker_bytes[1];

    // Skip size_of_code (4), size_of_initialized_data (4), size_of_uninitialized_data (4).
    reader.skip(12, "optional header code/data sizes")?;
    let address_of_entry_point = reader.read_u32("address_of_entry_point")?;
    // Skip base_of_code (4).
    reader.skip(4, "base_of_code")?;

    let image_base = match format {
        PeFormat::Pe32 => {
            // Skip base_of_data (4).
            reader.skip(4, "PE32 base_of_data")?;
            u64::from(reader.read_u32("PE32 image_base")?)
        }
        PeFormat::Pe32Plus => reader.read_u64("PE32+ image_base")?,
    };

    let section_alignment = reader.read_u32("section_alignment")?;
    let file_alignment = reader.read_u32("file_alignment")?;
    // Skip OS/image/subsystem versions (12), win32_version_value (4), size_of_image (4),
    // size_of_headers (4), checksum (4) = 28 bytes.
    reader.skip(
        28,
        "optional header Windows-specific version and size fields",
    )?;
    let subsystem = reader.read_u16("subsystem")?;
    let dll_characteristics = reader.read_u16("dll_characteristics")?;

    // Skip stack/heap reserve & commit (16 bytes for PE32, 32 bytes for PE32+) + loader_flags (4).
    let stack_heap_and_loader_len = match format {
        PeFormat::Pe32 => 20,
        PeFormat::Pe32Plus => 36,
    };
    reader.skip(
        stack_heap_and_loader_len,
        "optional header stack/heap/loader fields",
    )?;

    let number_of_rva_and_sizes = reader.read_u32("number_of_rva_and_sizes")?;
    let declared_dirs = usize::try_from(number_of_rva_and_sizes).unwrap_or(MAX_DATA_DIRECTORIES);
    let max_fit_dirs = reader.remaining() / DATA_DIRECTORY_LEN;
    let dir_count = declared_dirs.min(MAX_DATA_DIRECTORIES).min(max_fit_dirs);

    let mut data_directories = Vec::with_capacity(dir_count);
    for _ in 0..dir_count {
        let virtual_address = reader.read_u32("data directory virtual_address")?;
        let size = reader.read_u32("data directory size")?;
        data_directories.push(DataDirectory {
            virtual_address,
            size,
        });
    }

    Ok(OptionalHeader {
        format,
        major_linker_version,
        minor_linker_version,
        address_of_entry_point,
        image_base,
        section_alignment,
        file_alignment,
        subsystem,
        dll_characteristics,
        number_of_rva_and_sizes,
        data_directories,
    })
}

fn parse_section_header(reader: &mut Reader<'_>, index: usize) -> Result<SectionHeader> {
    let raw_name = reader.read_array::<8>("section name")?;
    let virtual_size = reader.read_u32("section virtual_size")?;
    let virtual_address = reader.read_u32("section virtual_address")?;
    let size_of_raw_data = reader.read_u32("section size_of_raw_data")?;
    let pointer_to_raw_data = reader.read_u32("section pointer_to_raw_data")?;
    // Skip pointer_to_relocations (4), pointer_to_linenumbers (4),
    // number_of_relocations (2), number_of_linenumbers (2) = 12 bytes.
    reader.skip(
        12,
        &format!("section[{index}] relocation/linenumber fields"),
    )?;
    let characteristics = reader.read_u32("section characteristics")?;

    Ok(SectionHeader {
        raw_name,
        virtual_size,
        virtual_address,
        size_of_raw_data,
        pointer_to_raw_data,
        characteristics,
    })
}
