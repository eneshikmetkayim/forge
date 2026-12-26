//! End-to-end integration test compiling a real `.NET 10 LTS` (`net10.0`) C# console
//! assembly using the locally installed `dotnet` SDK and verifying `forge-pe`,
//! `forge-metadata`, `forge-cil`, and the `forge-inspect` CLI against it.

#![forbid(unsafe_code)]

use std::error::Error;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

use forge_cil::{CilDecoder, Instruction};
use forge_metadata::{ElementType, LocalVarSig, Metadata, MetadataToken, MethodSig, TableId};
use forge_pe::{PeFormat, PeImage};

/// RAII cleanup guard for the temporary `.NET 10` fixture directory.
struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    fn create(prefix: &str) -> Result<Self, Box<dyn Error>> {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let dir =
            std::env::temp_dir().join(format!("forge_{prefix}_{}_{nanos}", std::process::id()));
        fs::create_dir_all(&dir)?;
        Ok(Self { path: dir })
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn build_dotnet10_sample(temp_dir: &Path) -> Result<PathBuf, Box<dyn Error>> {
    let csproj = r#"<Project Sdk="Microsoft.NET.Sdk">
  <PropertyGroup>
    <OutputType>Exe</OutputType>
    <TargetFramework>net10.0</TargetFramework>
    <ImplicitUsings>disable</ImplicitUsings>
    <Nullable>disable</Nullable>
    <AssemblyName>ForgeSampleApp</AssemblyName>
    <Version>1.2.3.4</Version>
    <AssemblyVersion>1.2.3.4</AssemblyVersion>
  </PropertyGroup>
</Project>
"#;

    let program_cs = r#"using System;

namespace ForgeSample
{
    public static class Program
    {
        public static int BaseOffset = 10;

        public static int Add(int a, int b)
        {
            return a + b;
        }

        public static int SumUpTo(int n)
        {
            int acc = 0;
            int i = 1;
            while (i <= n)
            {
                acc = acc + i;
                i = i + 1;
            }
            return acc;
        }

        public static int Main(string[] args)
        {
            string greeting = "Hello from FORGE .NET 10";
            Console.WriteLine(greeting);
            int total = Add(BaseOffset, SumUpTo(5));
            return total - 25;
        }
    }
}
"#;

    let csproj_path = temp_dir.join("ForgeSampleApp.csproj");
    let program_path = temp_dir.join("Program.cs");
    fs::write(&csproj_path, csproj)?;
    fs::write(&program_path, program_cs)?;

    let out_dir = temp_dir.join("out");
    let build_output = Command::new("dotnet")
        .args(["build", "--configuration", "Release", "--output"])
        .arg(&out_dir)
        .arg(&csproj_path)
        .output()?;

    assert!(
        build_output.status.success(),
        "dotnet build failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&build_output.stdout),
        String::from_utf8_lossy(&build_output.stderr)
    );

    Ok(out_dir.join("ForgeSampleApp.dll"))
}

fn verify_metadata_tables(metadata: &Metadata<'_>) -> Result<(), Box<dyn Error>> {
    let asm = metadata.assembly()?;
    assert!(asm.is_some());
    if let Some(asm) = asm {
        assert_eq!(asm.name, "ForgeSampleApp");
        assert_eq!(asm.version.to_string(), "1.2.3.4");
    }

    let asm_refs = metadata.assembly_refs()?;
    assert!(
        asm_refs.iter().any(|r| r.name == "System.Runtime"),
        "expected System.Runtime in AssemblyRef table, found: {asm_refs:?}"
    );

    let defined_types = metadata.type_defs()?;
    let program_td = defined_types
        .iter()
        .find(|td| td.type_name == "Program" && td.type_namespace == "ForgeSample");
    assert!(program_td.is_some(), "expected ForgeSample.Program TypeDef");
    if let Some(program_td) = program_td {
        let field_rows: Vec<_> = program_td
            .fields
            .clone()
            .map(|idx| metadata.field(idx))
            .collect::<forge_foundation::Result<Vec<_>>>()?;
        assert!(
            field_rows.iter().any(|f| f.name == "BaseOffset"),
            "expected BaseOffset field on Program"
        );
    }

    let referenced_types = metadata.type_refs()?;
    assert!(
        referenced_types
            .iter()
            .any(|tr| tr.type_namespace == "System" && tr.type_name == "Console"),
        "expected System.Console TypeRef"
    );

    let member_refs = metadata.member_refs()?;
    assert!(
        member_refs.iter().any(|mr| mr.name == "WriteLine"),
        "expected WriteLine MemberRef"
    );
    Ok(())
}

fn verify_method_bodies_and_cil(
    pe: &PeImage<'_>,
    metadata: &Metadata<'_>,
    entry_token: MetadataToken,
) -> Result<(), Box<dyn Error>> {
    let method_defs = metadata.method_defs()?;
    let find_method = |name: &str| method_defs.iter().find(|m| m.name == name);

    let main_md = find_method("Main");
    let add_md = find_method("Add");
    let sum_md = find_method("SumUpTo");
    assert!(main_md.is_some());
    assert!(add_md.is_some());
    assert!(sum_md.is_some());

    if let (Some(main_md), Some(add_md), Some(sum_md)) = (main_md, add_md, sum_md) {
        assert_eq!(main_md.token()?, entry_token);

        let add_sig = MethodSig::parse(add_md.signature)?;
        assert!(!add_sig.has_this);
        assert_eq!(add_sig.return_type, ElementType::I4);
        assert_eq!(add_sig.params, vec![ElementType::I4, ElementType::I4]);

        let add_param_names: Vec<_> = add_md
            .params
            .clone()
            .map(|idx| Ok(metadata.param(idx)?.name))
            .collect::<forge_foundation::Result<Vec<_>>>()?;
        assert_eq!(add_param_names, vec!["a", "b"]);

        let main_sig = MethodSig::parse(main_md.signature)?;
        assert_eq!(main_sig.return_type, ElementType::I4);
        assert_eq!(
            main_sig.params,
            vec![ElementType::SzArray(Box::new(ElementType::String))]
        );

        let add_body = metadata.method_body(pe, add_md.rva)?;
        let add_il = CilDecoder::decode_all(add_body.code)?;
        assert!(add_il.iter().any(|i| i.instruction == Instruction::Add));
        assert!(add_il.iter().any(|i| i.instruction == Instruction::Ret));

        let sum_body = metadata.method_body(pe, sum_md.rva)?;
        assert!(!sum_body.local_var_sig_token.is_null());
        assert_eq!(
            sum_body.local_var_sig_token.table(),
            Some(TableId::StandAloneSig)
        );
        let stand_alone = metadata.stand_alone_sig(sum_body.local_var_sig_token.row_index())?;
        let local_sig = LocalVarSig::parse(stand_alone.signature)?;
        assert!(local_sig.locals.len() >= 2);
        assert!(local_sig.locals.iter().all(|ty| *ty == ElementType::I4));

        let sum_il = CilDecoder::decode_all(sum_body.code)?;
        assert!(
            sum_il
                .iter()
                .any(|i| i.instruction.branch_delta().is_some())
        );
        assert!(sum_il.iter().any(|i| i.instruction == Instruction::Add));

        let main_body = metadata.method_body(pe, main_md.rva)?;
        let main_il = CilDecoder::decode_all(main_body.code)?;
        let ldstr_token = main_il.iter().find_map(|i| match i.instruction {
            Instruction::LdStr(tok) => Some(tok),
            _ => None,
        });
        assert!(ldstr_token.is_some(), "expected ldstr in Main CIL body");
        if let Some(tok) = ldstr_token {
            assert_eq!(
                metadata.user_string_by_token(tok)?,
                "Hello from FORGE .NET 10"
            );
        }
        assert!(
            main_il
                .iter()
                .any(|i| matches!(i.instruction, Instruction::Call(_)))
        );
    }

    Ok(())
}

fn verify_cli_disasm(dll_path: &Path) -> Result<(), Box<dyn Error>> {
    let inspect_bin = env!("CARGO_BIN_EXE_forge-inspect");
    let cli_output = Command::new(inspect_bin)
        .arg(dll_path)
        .arg("--disasm")
        .output()?;

    let stdout = String::from_utf8_lossy(&cli_output.stdout);
    let stderr = String::from_utf8_lossy(&cli_output.stderr);
    assert!(
        cli_output.status.success(),
        "forge-inspect exited with failure:\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
    assert!(stdout.contains("Assembly: ForgeSampleApp (Version 1.2.3.4)"));
    assert!(stdout.contains("System.Runtime"));
    assert!(stdout.contains("ForgeSample.Program"));
    assert!(stdout.contains("Main"));
    assert!(stdout.contains("Add"));
    assert!(stdout.contains("SumUpTo"));
    assert!(stdout.contains("IL_0000:"));
    assert!(stdout.contains("Hello from FORGE .NET 10"));
    Ok(())
}

#[test]
fn inspects_and_disassembles_real_dotnet10_console_assembly() -> Result<(), Box<dyn Error>> {
    let temp = TempDirGuard::create("vs002_vs003_net10")?;
    let dll_path = build_dotnet10_sample(&temp.path)?;
    let bytes = fs::read(&dll_path)?;

    // 1. Verify forge-pe parses the real PE32/PE32+ file, CLI header, and BSJB root.
    let pe = PeImage::parse(&bytes)?;
    assert!(matches!(
        pe.optional_header().format,
        PeFormat::Pe32 | PeFormat::Pe32Plus
    ));
    let cli = pe.cli_header()?;
    assert!(cli.cb >= 72);
    assert_ne!(cli.entry_point_token, 0);
    let entry_token = MetadataToken::from_raw(cli.entry_point_token);
    assert_eq!(entry_token.table(), Some(TableId::MethodDef));

    let root = pe.metadata_root()?;
    assert_ne!(root.version, "");
    assert!(root.stream("#~").is_some());
    assert!(root.stream("#Strings").is_some());
    assert!(root.stream("#US").is_some());
    assert!(root.stream("#Blob").is_some());
    assert!(root.stream("#GUID").is_some());

    // 2 & 3. Verify forge-metadata and forge-cil.
    let metadata = Metadata::from_pe(&pe)?;
    verify_metadata_tables(&metadata)?;
    verify_method_bodies_and_cil(&pe, &metadata, entry_token)?;

    // 4. Verify forge-inspect CLI.
    verify_cli_disasm(&dll_path)?;
    Ok(())
}
