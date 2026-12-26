//! Implementation of `forge inspect <path-to-dll> [--disasm] [--json]`.
//!
//! Text mode delegates directly to [`forge_inspect::inspect_assembly_path`], while JSON mode
//! projects [`forge_pe::PeImage`], [`forge_metadata::Metadata`], and [`forge_cil::CilDecoder`]
//! directly into deterministic serializable structs with zero duplicated parsing logic.

use std::fs;
use std::path::Path;

use forge_cil::{CilDecoder, Instruction};
use forge_foundation::{ForgeError, Result};
use forge_metadata::{ElementType, Metadata, MetadataToken, MethodSig};
use forge_pe::PeImage;
use serde::{Deserialize, Serialize};

/// Assembly identity metadata from the `Assembly` table.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AssemblyIdentitySummary {
    /// Assembly simple name.
    pub name: String,
    /// Four-part assembly version (`major.minor.build.revision`).
    pub version: String,
    /// Raw assembly flags bitmask.
    pub flags: u32,
}

/// Summary of the PE `COR20` CLI runtime header.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CliHeaderSummary {
    /// CLI major runtime version.
    pub major_runtime_version: u16,
    /// CLI minor runtime version.
    pub minor_runtime_version: u16,
    /// Raw `COMIMAGE_FLAGS` bitmask.
    pub flags: u32,
    /// Entry point metadata token formatted as `0xXXXXXXXX`.
    pub entry_point_token: String,
}

/// Summary of the `BSJB` metadata root header.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MetadataRootSummary {
    /// Metadata runtime version string (for example `"v4.0.30319"`).
    pub version: String,
    /// Number of metadata streams present in the header.
    pub stream_count: usize,
}

/// Summary of one `AssemblyRef` metadata table row.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AssemblyRefSummary {
    /// 1-based metadata table row index.
    pub row_index: u32,
    /// Referenced assembly simple name.
    pub name: String,
    /// Referenced assembly version string.
    pub version: String,
}

/// Summary of one `TypeDef` metadata table row.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TypeDefSummary {
    /// 1-based metadata table row index.
    pub row_index: u32,
    /// Namespace string (may be empty).
    pub namespace: String,
    /// Unqualified type name.
    pub name: String,
    /// Qualified full type name.
    pub full_name: String,
    /// Raw `TypeAttributes` bitmask.
    pub flags: u32,
    /// Number of declared fields owned by this type.
    pub field_count: u32,
    /// Number of declared methods owned by this type.
    pub method_count: u32,
}

/// Single decoded `CIL` instruction within a [`MethodDisasmSummary`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DisassembledInstruction {
    /// Byte offset from the start of the method body.
    pub offset: usize,
    /// Formatted `CIL` instruction text.
    pub text: String,
    /// Optional inline annotation (resolved `#US` string literal or branch target offset).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub comment: Option<String>,
}

/// Optional decoded `CIL` disassembly attached to a [`MethodDefSummary`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MethodDisasmSummary {
    /// Maximum evaluation stack depth declared in the method header.
    pub max_stack: u16,
    /// Byte length of the raw `CIL` instruction stream.
    pub code_size: usize,
    /// `StandAloneSig` token for local variables (`0x00000000` if none).
    pub local_var_sig_token: String,
    /// Whether the CLR must zero-initialize local variables.
    pub init_locals: bool,
    /// Decoded `CIL` instructions in offset order.
    pub instructions: Vec<DisassembledInstruction>,
}

/// Summary of one `MethodDef` metadata table row.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MethodDefSummary {
    /// Metadata token formatted as `0x06XXXXXX`.
    pub token: String,
    /// Method simple name.
    pub name: String,
    /// Human-readable decoded signature summary.
    pub signature: String,
    /// Relative Virtual Address of the method body (`0` if abstract/extern).
    pub rva: u32,
    /// Raw `MethodAttributes` bitmask.
    pub flags: u16,
    /// Optional `CIL` disassembly when `--disasm` is requested and `rva != 0`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disasm: Option<MethodDisasmSummary>,
}

/// Structured machine-readable output of `forge inspect --json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InspectReport {
    /// Input assembly file path.
    pub path: String,
    /// PE optional header format (`Pe32` or `Pe32Plus`).
    pub pe_format: String,
    /// Assembly identity, if present (`None` for netmodules).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub assembly: Option<AssemblyIdentitySummary>,
    /// CLI runtime header fields.
    pub cli_header: CliHeaderSummary,
    /// Metadata root header summary.
    pub metadata_root: MetadataRootSummary,
    /// Referenced assemblies (`AssemblyRef` rows).
    pub assembly_refs: Vec<AssemblyRefSummary>,
    /// Declared types (`TypeDef` rows).
    pub type_defs: Vec<TypeDefSummary>,
    /// Declared methods (`MethodDef` rows).
    pub method_defs: Vec<MethodDefSummary>,
}

/// Renders the human-readable inspection report by delegating directly to
/// [`forge_inspect::inspect_assembly_path`].
///
/// # Errors
///
/// Returns a [`ForgeError`] if reading or parsing the managed assembly fails.
pub fn inspect_text(path: &Path, disasm: bool) -> Result<String> {
    forge_inspect::inspect_assembly_path(path, disasm)
}

/// Loads and parses a managed assembly from `path` into a structured [`InspectReport`].
///
/// # Errors
///
/// Returns a [`ForgeError`] if reading the file or parsing PE/metadata/CIL fails.
pub fn inspect_structured(path: &Path, disasm: bool) -> Result<InspectReport> {
    let bytes = fs::read(path).map_err(|err| {
        ForgeError::tooling(730, "failed to read assembly file")
            .with_context(path.display().to_string())
            .with_source(err)
    })?;
    inspect_structured_bytes(&path.display().to_string(), &bytes, disasm)
}

/// Parses raw managed assembly bytes into a structured [`InspectReport`].
///
/// # Errors
///
/// Returns a [`ForgeError`] if parsing PE/CLI/metadata/CIL fails.
pub fn inspect_structured_bytes(label: &str, bytes: &[u8], disasm: bool) -> Result<InspectReport> {
    let pe = PeImage::parse(bytes)?;
    let cli = pe.cli_header()?;
    let metadata = Metadata::from_pe(&pe)?;

    let assembly = metadata.assembly()?.map(|asm| AssemblyIdentitySummary {
        name: asm.name.to_owned(),
        version: asm.version.to_string(),
        flags: asm.flags,
    });

    let assembly_refs = metadata
        .assembly_refs()?
        .into_iter()
        .map(|aref| AssemblyRefSummary {
            row_index: aref.row_index,
            name: aref.name.to_owned(),
            version: aref.version.to_string(),
        })
        .collect();

    let type_defs = metadata
        .type_defs()?
        .into_iter()
        .map(|td| {
            let full_name = if td.type_namespace.is_empty() {
                td.type_name.to_owned()
            } else {
                format!("{}.{}", td.type_namespace, td.type_name)
            };
            TypeDefSummary {
                row_index: td.row_index,
                namespace: td.type_namespace.to_owned(),
                name: td.type_name.to_owned(),
                full_name,
                flags: td.flags,
                field_count: td.fields.end.saturating_sub(td.fields.start),
                method_count: td.methods.end.saturating_sub(td.methods.start),
            }
        })
        .collect();

    let mut method_defs = Vec::new();
    for md in metadata.method_defs()? {
        method_defs.push(build_method_def_summary(&pe, &metadata, &md, disasm)?);
    }

    Ok(InspectReport {
        path: label.to_owned(),
        pe_format: format!("{:?}", pe.optional_header().format),
        assembly,
        cli_header: CliHeaderSummary {
            major_runtime_version: cli.major_runtime_version,
            minor_runtime_version: cli.minor_runtime_version,
            flags: cli.flags,
            entry_point_token: MetadataToken::from_raw(cli.entry_point_token).to_string(),
        },
        metadata_root: MetadataRootSummary {
            version: metadata.root().version.clone(),
            stream_count: metadata.root().streams.len(),
        },
        assembly_refs,
        type_defs,
        method_defs,
    })
}

fn build_method_def_summary(
    pe: &PeImage<'_>,
    metadata: &Metadata<'_>,
    md: &forge_metadata::MethodDefRow<'_>,
    disasm: bool,
) -> Result<MethodDefSummary> {
    let token = md.token()?;
    let signature = MethodSig::parse(md.signature).map_or_else(
        |_| String::from("<unparsed-sig>"),
        |sig| format_method_sig(&sig),
    );

    let method_disasm = if disasm && md.rva != 0 {
        let body = metadata.method_body(pe, md.rva)?;
        let decoded = CilDecoder::decode_all(body.code)?;
        let instructions = decoded
            .into_iter()
            .map(|inst| {
                let comment = if let Instruction::LdStr(str_tok) = inst.instruction {
                    metadata
                        .user_string_by_token(str_tok)
                        .ok()
                        .map(|literal| format!("{literal:?}"))
                } else if let Ok(Some(target)) = inst.branch_target() {
                    Some(format!("-> IL_{target:04X}"))
                } else {
                    None
                };
                DisassembledInstruction {
                    offset: inst.offset,
                    text: inst.to_string(),
                    comment,
                }
            })
            .collect();

        Some(MethodDisasmSummary {
            max_stack: body.max_stack,
            code_size: body.code.len(),
            local_var_sig_token: body.local_var_sig_token.to_string(),
            init_locals: body.init_locals,
            instructions,
        })
    } else {
        None
    };

    Ok(MethodDefSummary {
        token: token.to_string(),
        name: md.name.to_owned(),
        signature,
        rva: md.rva,
        flags: md.flags,
        disasm: method_disasm,
    })
}

fn format_method_sig(sig: &MethodSig) -> String {
    let params: Vec<String> = sig.params.iter().map(format_element_type).collect();
    let prefix = if sig.has_this { "instance " } else { "" };
    format!(
        "{prefix}{}({})",
        format_element_type(&sig.return_type),
        params.join(", ")
    )
}

fn format_element_type(elem: &ElementType) -> String {
    match elem {
        ElementType::Void => String::from("void"),
        ElementType::Boolean => String::from("bool"),
        ElementType::Char => String::from("char"),
        ElementType::I1 => String::from("int8"),
        ElementType::U1 => String::from("uint8"),
        ElementType::I2 => String::from("int16"),
        ElementType::U2 => String::from("uint16"),
        ElementType::I4 => String::from("int32"),
        ElementType::U4 => String::from("uint32"),
        ElementType::I8 => String::from("int64"),
        ElementType::U8 => String::from("uint64"),
        ElementType::R4 => String::from("float32"),
        ElementType::R8 => String::from("float64"),
        ElementType::String => String::from("string"),
        ElementType::Object => String::from("object"),
        ElementType::IntPtr => String::from("nint"),
        ElementType::UIntPtr => String::from("nuint"),
        ElementType::TypedByRef => String::from("typedref"),
        ElementType::Class(tok) => format!("class({tok})"),
        ElementType::ValueType(tok) => format!("valuetype({tok})"),
        ElementType::Ptr(inner) => format!("{}*", format_element_type(inner)),
        ElementType::ByRef(inner) => format!("ref {}", format_element_type(inner)),
        ElementType::SzArray(inner) => format!("{}[]", format_element_type(inner)),
        ElementType::Var(idx) => format!("!{idx}"),
        ElementType::MVar(idx) => format!("!!{idx}"),
        ElementType::GenericInst {
            generic_type,
            type_args,
            ..
        } => {
            let args: Vec<String> = type_args.iter().map(format_element_type).collect();
            format!("generic({generic_type})<{}>", args.join(", "))
        }
        ElementType::Unsupported(tag) => format!("unsupported(0x{tag:02X})"),
    }
}
