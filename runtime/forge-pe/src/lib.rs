//! Clean-room pure-Rust `PE32` / `PE32+` parser targeting `ECMA-335` Partition II,
//! Section II.25.
//!
//! `forge-pe` parses managed PE assemblies without invoking `CoreCLR` or any unsafe code,
//! providing bounds-checked access to:
//!
//! - DOS, COFF, Optional (`PE32` `0x10B` and `PE32+` `0x20B`), and Section headers
//! - Exact `RVA`-to-file-offset translation ([`PeImage::rva_to_offset`])
//! - The `IMAGE_COR20_HEADER` CLI runtime header ([`CliHeader`])
//! - The `BSJB` metadata root ([`MetadataRoot`]) and named metadata streams ([`StreamHeader`])
//!
//! All malformed, truncated, or overflowing inputs return structured
//! [`forge_foundation::ForgeError`] values in [`forge_foundation::ErrorDomain::Metadata`]
//! and never panic.
//!
//! # Examples
//!
//! ```
//! use forge_foundation::ErrorDomain;
//! use forge_pe::PeImage;
//!
//! let err = PeImage::parse(b"not a PE image").err();
//! assert!(err.is_some());
//! if let Some(err) = err {
//!     assert_eq!(err.domain(), ErrorDomain::Metadata);
//! }
//! ```

#![forbid(unsafe_code)]
#![deny(missing_docs)]

mod cli;
mod pe;
mod reader;

pub use cli::{CliHeader, METADATA_ROOT_SIGNATURE, MetadataRoot, StreamHeader};
pub use pe::{
    CLR_RUNTIME_HEADER_DIRECTORY_INDEX, CoffHeader, DataDirectory, DosHeader, OptionalHeader,
    PeFormat, PeImage, SectionHeader,
};
