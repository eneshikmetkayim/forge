//! Library core for the `forge-inspect` managed assembly inspection and `CIL`
//! disassembly CLI tool.

#![forbid(unsafe_code)]
#![deny(missing_docs)]

use core::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};

use forge_cil::{CilDecoder, Instruction};
use forge_foundation::{ForgeError, Result};
use forge_metadata::{ElementType, Metadata, MetadataToken, MethodSig};
use forge_pe::PeImage;

/// Parsed CLI options for `forge-inspect`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InspectOptions {
    /// Path to the managed `.dll` or `.exe` assembly.
    pub path: PathBuf,
    /// When `true`, decode and print `CIL` instructions for every method with a non-zero `RVA`.
    pub disasm: bool,
}

/// Parses command-line arguments (`<path-to-dll> [--disasm]`).
///
/// # Errors
///
/// Returns a [`ForgeError`] in [`forge_foundation::ErrorDomain::Tooling`] if required
/// arguments are missing, duplicated, or unrecognized.
pub fn parse_args<I, S>(args: I) -> Result<InspectOptions>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let mut path: Option<PathBuf> = None;
    let mut disasm = false;

    for raw_arg in args {
        let arg = raw_arg.as_ref();
        match arg {
            "--disasm" => disasm = true,
            flag if flag.starts_with('-') => {
                return Err(
                    ForgeError::tooling(401, format!("unrecognized option: {flag}"))
                        .with_context("usage: forge-inspect <path-to-dll> [--disasm]"),
                );
            }
            positional => {
                if path.is_some() {
                    return Err(ForgeError::tooling(
                        402,
                        format!("unexpected extra positional argument: {positional}"),
                    )
                    .with_context("usage: forge-inspect <path-to-dll> [--disasm]"));
                }
                path = Some(PathBuf::from(positional));
            }
        }
    }

    let path = path.ok_or_else(|| {
        ForgeError::tooling(400, "missing assembly path argument")
            .with_context("usage: forge-inspect <path-to-dll> [--disasm]")
    })?;

    Ok(InspectOptions { path, disasm })
}

/// Loads a managed assembly from `path` and renders a structured metadata (and optional
/// `CIL` disassembly) report.
///
/// # Errors
///
/// Returns a [`ForgeError`] if reading the file fails or if `PE` / metadata / `CIL`
/// decoding fails.
pub fn inspect_assembly_path(path: &Path, disasm: bool) -> Result<String> {
    let bytes = fs::read(path).map_err(|err| {
        ForgeError::tooling(403, "failed to read assembly file")
            .with_context(path.display().to_string())
            .with_source(err)
    })?;
    inspect_assembly_bytes(&bytes, disasm)
}

/// Inspects raw managed assembly bytes and renders a structured metadata (and optional
/// `CIL` disassembly) report.
///
/// # Errors
///
/// Returns a [`ForgeError`] if `PE`, CLI header, metadata table, method body, or `CIL`
/// decoding fails.
pub fn inspect_assembly_bytes(bytes: &[u8], disasm: bool) -> Result<String> {
    let pe = PeImage::parse(bytes)?;
    let cli = pe.cli_header()?;
    let metadata = Metadata::from_pe(&pe)?;

    let mut out = String::new();
    let _ = writeln!(out, "=== FORGE Assembly Inspection ===");
    let _ = writeln!(out, "PE Format: {:?}", pe.optional_header().format);

    if let Some(asm) = metadata.assembly()? {
        let _ = writeln!(out, "Assembly: {} (Version {})", asm.name, asm.version);
        let _ = writeln!(out, "Assembly Flags: 0x{:08X}", asm.flags);
    } else {
        let _ = writeln!(out, "Assembly: <none (netmodule)>");
    }

    let _ = writeln!(
        out,
        "CLI Runtime Header: v{}.{} (Flags: 0x{:08X}, EntryPoint: {})",
        cli.major_runtime_version,
        cli.minor_runtime_version,
        cli.flags,
        MetadataToken::from_raw(cli.entry_point_token)
    );
    let _ = writeln!(
        out,
        "Metadata Root: {} ({} streams)",
        metadata.root().version,
        metadata.root().streams.len()
    );

    let asm_refs = metadata.assembly_refs()?;
    let _ = writeln!(out, "\nAssemblyRefs ({}):", asm_refs.len());
    for aref in &asm_refs {
        let _ = writeln!(
            out,
            "  [{:04}] {} v{}",
            aref.row_index, aref.name, aref.version
        );
    }

    let type_defs = metadata.type_defs()?;
    let _ = writeln!(out, "\nTypeDefs ({}):", type_defs.len());
    for td in &type_defs {
        let full_name = if td.type_namespace.is_empty() {
            td.type_name.to_owned()
        } else {
            format!("{}.{}", td.type_namespace, td.type_name)
        };
        let field_count = td.fields.end.saturating_sub(td.fields.start);
        let method_count = td.methods.end.saturating_sub(td.methods.start);
        let _ = writeln!(
            out,
            "  [{:04}] {} (Flags: 0x{:08X}, Fields: {}, Methods: {})",
            td.row_index, full_name, td.flags, field_count, method_count
        );
    }

    let method_defs = metadata.method_defs()?;
    let _ = writeln!(out, "\nMethodDefs ({}):", method_defs.len());
    for md in &method_defs {
        let token = md.token()?;
        let sig_summary = match MethodSig::parse(md.signature) {
            Ok(sig) => format_method_sig(&sig),
            Err(_) => String::from("<unparsed-sig>"),
        };
        let _ = writeln!(
            out,
            "  [{}] {} {} (RVA: 0x{:08X}, Flags: 0x{:04X})",
            token, md.name, sig_summary, md.rva, md.flags
        );

        if disasm && md.rva != 0 {
            let body = metadata.method_body(&pe, md.rva)?;
            let instructions = CilDecoder::decode_all(body.code)?;
            let _ = writeln!(
                out,
                "    .maxstack {}  // code_size={}, locals={}, init_locals={}",
                body.max_stack,
                body.code.len(),
                body.local_var_sig_token,
                body.init_locals
            );
            for inst in &instructions {
                if let Instruction::LdStr(str_tok) = inst.instruction
                    && let Ok(literal) = metadata.user_string_by_token(str_tok)
                {
                    let _ = writeln!(out, "    {inst}  // {literal:?}");
                    continue;
                }
                if let Ok(Some(target)) = inst.branch_target() {
                    let _ = writeln!(out, "    {inst}  // -> IL_{target:04X}");
                } else {
                    let _ = writeln!(out, "    {inst}");
                }
            }
        }
    }

    Ok(out)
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_cli_arguments_and_rejects_invalid_invocations() -> Result<()> {
        let opts = parse_args(["sample.dll"])?;
        assert_eq!(opts.path, PathBuf::from("sample.dll"));
        assert!(!opts.disasm);

        let opts_disasm = parse_args(["sample.dll", "--disasm"])?;
        assert_eq!(opts_disasm.path, PathBuf::from("sample.dll"));
        assert!(opts_disasm.disasm);

        assert!(parse_args::<[&str; 0], &str>([]).is_err());
        assert!(parse_args(["--unknown", "sample.dll"]).is_err());
        assert!(parse_args(["a.dll", "b.dll"]).is_err());
        Ok(())
    }
}
