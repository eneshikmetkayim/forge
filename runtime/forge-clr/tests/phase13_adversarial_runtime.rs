//! Phase 13 / P13-04 deterministic adversarial runtime verification, EH clause, IR/JIT
//! compiler, and seeded corpus hardening suite (`#![forbid(unsafe_code)]`).
//!
//! Exercises hostile/malformed inputs across:
//! 1. Malformed `ECMA-335` Small/Fat EH tables (`MethodBody::parse`), adversarial
//!    `ResolvedClause` topologies (`ExceptionDispatcher::plan_throw` / `plan_leave` /
//!    `collect_unhandled_handlers`), and real mutated `.NET 10` assemblies with invalid catch
//!    tokens, out-of-bounds/overlapping handlers, deep nested rethrows, and uncaught teardown;
//! 2. Adversarial CIL verification (stack underflow, invalid branch targets, fall-off-end,
//!    CFG merge height/type conflicts, and GC-reference type-confusion forgery attempts)
//!    fed to `forge-ir`, Tier 1 & Tier 2 `forge-jit`, and `ForgeClrRuntime`;
//! 3. Hand-crafted malformed `IrFunction` / `IrModule` graphs fed to `validate()`,
//!    `optimize_module()`, and `JitExecutionEngine` (Tier 1 & Tier 2);
//! 4. Deterministic seeded `xorshift64` mutation corpus (`FORGE_STRESS_SCALE` scalable)
//!    exercising the full PE -> Metadata -> `TypeTable` -> CIL -> IR -> Opt -> JIT -> Runtime
//!    pipeline with ZERO panics and ZERO hangs.

#![forbid(unsafe_code)]

use std::collections::HashMap;
use std::error::Error;
use std::fs;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use forge_cil::CilDecoder;
use forge_clr::{
    ExecutionConfig, ExecutionMode, ForgeClrRuntime, ManagedAssembly, OptLevel, TieredConfig,
};
use forge_cts::TypeTable;
use forge_eh::{
    BuiltInExceptionKind, EhFrameView, ExceptionDispatcher, ResolvedClause, ResolvedClauseKind,
    ThrowResolution, allocate_exception,
};
use forge_gc::{GcHeap, GcPolicy, TypeId};
use forge_ir::{
    BasicBlock, BlockId, CondBranchKind, IrFunction, IrInst, IrModule, IrType, LoweringOutcome,
    SafepointId, SafepointMetadata, Terminator, ValueId, lower_assembly_method_group,
    lower_cil_instructions, optimize_function, optimize_module,
};
use forge_jit::JitExecutionEngine;
use forge_metadata::{Metadata, MetadataToken, MethodBody};
use forge_pe::PeImage;

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

fn stress_scale() -> usize {
    std::env::var("FORGE_STRESS_SCALE")
        .ok()
        .and_then(|v| v.trim().parse::<usize>().ok())
        .map_or(1, |n| n.clamp(1, 50))
}

struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    fn create(prefix: &str) -> Result<Self, Box<dyn Error>> {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let seq = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "forge_{prefix}_{}_{nanos}_{seq}",
            std::process::id()
        ));
        fs::create_dir_all(&dir)?;
        Ok(Self { path: dir })
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn compile_csharp_dll(
    temp_dir: &Path,
    project_name: &str,
    program_cs: &str,
    configuration: &str,
) -> Result<Vec<u8>, Box<dyn Error>> {
    let csproj = format!(
        r#"<Project Sdk="Microsoft.NET.Sdk">
  <PropertyGroup>
    <OutputType>Exe</OutputType>
    <TargetFramework>net10.0</TargetFramework>
    <ImplicitUsings>disable</ImplicitUsings>
    <Nullable>disable</Nullable>
    <AssemblyName>{project_name}</AssemblyName>
  </PropertyGroup>
</Project>
"#
    );
    let csproj_path = temp_dir.join(format!("{project_name}.csproj"));
    let program_path = temp_dir.join("Program.cs");
    fs::write(&csproj_path, csproj)?;
    fs::write(&program_path, program_cs)?;

    let out_dir = temp_dir.join("out");
    let output = Command::new("dotnet")
        .args(["build", "--configuration", configuration, "--output"])
        .arg(&out_dir)
        .arg(&csproj_path)
        .output()?;

    assert!(
        output.status.success(),
        "dotnet build ({configuration}) failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );

    Ok(fs::read(out_dir.join(format!("{project_name}.dll")))?)
}

#[derive(Debug, Clone, Copy)]
struct XorShift64 {
    state: u64,
}

impl XorShift64 {
    const fn new(seed: u64) -> Self {
        Self {
            state: if seed == 0 {
                0x9E37_79B9_7F4A_7C15
            } else {
                seed
            },
        }
    }

    const fn next_u64(&mut self) -> u64 {
        let mut x = self.state;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.state = x;
        x
    }

    const fn next_u8(&mut self) -> u8 {
        (self.next_u64() & 0xFF) as u8
    }

    fn next_usize(&mut self, bound: usize) -> usize {
        if bound == 0 {
            return 0;
        }
        let bound_u64 = u64::try_from(bound).unwrap_or(u64::MAX);
        usize::try_from(self.next_u64() % bound_u64).unwrap_or(0)
    }

    fn fill_bytes(&mut self, buf: &mut [u8]) {
        for b in buf {
            *b = self.next_u8();
        }
    }
}

/// Builds a Fat `ECMA-335` method body header (`12` bytes) + `code` + 4-byte alignment +
/// `extra_section` bytes for deterministic EH parser testing.
fn build_fat_method_body(code: &[u8], max_stack: u16, extra_section: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    // Fat header: flags = CorILMethod_FatFormat (0x03) | CorILMethod_MoreSects (0x08) | size=3 (3 << 12)
    let flags_and_size: u16 = 0x300B;
    out.extend_from_slice(&flags_and_size.to_le_bytes());
    out.extend_from_slice(&max_stack.to_le_bytes());
    out.extend_from_slice(&u32::try_from(code.len()).unwrap_or(0).to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes()); // local_var_sig_token = null
    out.extend_from_slice(code);
    while !out.len().is_multiple_of(4) {
        out.push(0);
    }
    out.extend_from_slice(extra_section);
    out
}

#[test]
#[allow(clippy::too_many_lines)]
fn adversarial_eh_clauses_binary_dispatcher_and_deep_rethrow_teardown() -> Result<(), Box<dyn Error>>
{
    // 1. Malformed Fat/Small EH binary blobs fed to MethodBody::parse (must return Err, never panic).
    let minimal_code = [0x00u8, 0x2A]; // nop; ret
    let bad_sections: Vec<(&str, Vec<u8>)> = vec![
        ("truncated_header", vec![0x01, 0x10]),
        ("small_data_size_lt_4", vec![0x01, 0x02, 0x00, 0x00]),
        ("fat_data_size_zero", vec![0x41, 0x00, 0x00, 0x00]),
        (
            "small_non_multiple_12",
            vec![0x01, 0x0A, 0x00, 0x00, 0, 0, 0, 0, 0, 0],
        ),
        (
            "fat_non_multiple_24",
            vec![0x41, 0x10, 0x00, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
        ),
        (
            "invalid_clause_flags",
            vec![
                0x01, 0x10, 0x00,
                0x00, // small EH section, 16 bytes (header + 1 small clause)
                0xFF, 0x00, // invalid flags = 0x00FF
                0x00, 0x00, // try_offset
                0x01, // try_length
                0x01, 0x00, // handler_offset
                0x01, // handler_length
                0x00, 0x00, 0x00, 0x01, // token
            ],
        ),
        (
            "truncated_more_sects_chain",
            vec![
                0x81, 0x10, 0x00, 0x00, // MoreSects | EH table, 16 bytes
                0x02, 0x00, // Finally
                0x00, 0x00, 0x01, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00,
                0x00,
                // missing second section header!
            ],
        ),
    ];

    for (label, section) in &bad_sections {
        let blob = build_fat_method_body(&minimal_code, 4, section);
        let res = catch_unwind(AssertUnwindSafe(|| MethodBody::parse(&blob)));
        assert!(res.is_ok(), "MethodBody::parse panicked on {label}");
        assert!(
            res.is_ok_and(|inner| inner.is_err()),
            "MethodBody::parse must reject malformed EH section `{label}`"
        );
    }

    // 2. Adversarial ResolvedClause topologies fed to ExceptionDispatcher (overlapping,
    //    inverted/u32::MAX overflow ranges, zero-length, deep 16-frame nesting).
    let types = TypeTable::builtin_only();
    let mut heap = GcHeap::new(GcPolicy::default());
    let ex_ref = allocate_exception(
        &mut heap,
        &types,
        BuiltInExceptionKind::InvalidOperationException.type_id(),
        Some("adv-eh"),
    )?;

    let adversarial_clauses = [
        // Overflowing try_offset + try_length (u32::MAX wrap-around) -> covers_try must be false!
        ResolvedClause {
            kind: ResolvedClauseKind::Catch(TypeId::EXCEPTION),
            try_offset: u32::MAX - 2,
            try_length: 100,
            handler_offset: 10,
            handler_length: 4,
        },
        // Zero-length try block -> covers_try must be false!
        ResolvedClause {
            kind: ResolvedClauseKind::Finally,
            try_offset: 5,
            try_length: 0,
            handler_offset: 20,
            handler_length: 4,
        },
        // Overlapping try and handler (handler sits inside its own try range!)
        ResolvedClause {
            kind: ResolvedClauseKind::Finally,
            try_offset: 0,
            try_length: 40,
            handler_offset: 10,
            handler_length: 10,
        },
        // Handler precedes try ("inverted" layout)
        ResolvedClause {
            kind: ResolvedClauseKind::Fault,
            try_offset: 30,
            try_length: 10,
            handler_offset: 2,
            handler_length: 4,
        },
        // Out-of-order enclosing Catch
        ResolvedClause {
            kind: ResolvedClauseKind::Catch(TypeId::EXCEPTION),
            try_offset: 0,
            try_length: 100,
            handler_offset: 100,
            handler_length: 12,
        },
    ];

    assert!(!adversarial_clauses[0].covers_try(u32::MAX - 1));
    assert!(!adversarial_clauses[1].covers_try(5));

    let frames_16: Vec<EhFrameView<'_>> = (0..16)
        .map(|idx| EhFrameView {
            frame_index: idx,
            fault_offset: 35,
            clauses: &adversarial_clauses,
        })
        .collect();

    let throw_res = ExceptionDispatcher::plan_throw(
        &frames_16,
        TypeId::INVALID_OPERATION_EXCEPTION,
        ex_ref,
        &types,
    );
    assert!(matches!(throw_res, ThrowResolution::Handled(plan) if plan.catch_frame_index == 15));

    let leave_plan = ExceptionDispatcher::plan_leave(&adversarial_clauses, 35, 200);
    assert_eq!(leave_plan.target_offset, 200);
    // Fault clause MUST be skipped on normal leave; overlapping Finally is queued once.
    assert_eq!(leave_plan.pending_finally_offsets.len(), 1);
    assert_eq!(leave_plan.pending_finally_offsets[0], 10);

    let unhandled_handlers = ExceptionDispatcher::collect_unhandled_handlers(&frames_16);
    assert_eq!(unhandled_handlers.len(), 32); // 16 frames * (1 Finally + 1 Fault)

    // 3. Real .NET 10 assembly exercising deep nested exception rethrows + finally + uncaught
    //    teardown, plus targeted binary mutation of its EH clause table!
    let eh_program_cs = r#"using System;

namespace Phase13AdvEhApp
{
    public static class Program
    {
        private static int _finallyCount = 0;

        private static void RethrowDepth(int depth)
        {
            try
            {
                if (depth <= 0)
                {
                    throw new InvalidOperationException("deep-root");
                }
                RethrowDepth(depth - 1);
            }
            catch (InvalidOperationException)
            {
                if (depth > 0)
                {
                    throw;
                }
                throw new InvalidOperationException("rethrow-leaf");
            }
            finally
            {
                _finallyCount++;
            }
        }

        public static int UncaughtEntry()
        {
            try
            {
                throw new InvalidOperationException("uncaught-boom");
            }
            finally
            {
                _finallyCount += 100;
            }
        }

        public static int Main()
        {
            string caught = "";
            try
            {
                RethrowDepth(6);
            }
            catch (InvalidOperationException ex)
            {
                caught = ex.Message;
            }
            Console.WriteLine("caught=" + caught + ",fin=" + _finallyCount.ToString());
            return (caught == "rethrow-leaf" && _finallyCount == 7) ? 0 : 1;
        }
    }
}
"#;

    let temp = TempDirGuard::create("p13_adv_eh")?;
    let dll_bytes = compile_csharp_dll(&temp.path, "Phase13AdvEhApp", eh_program_cs, "Release")?;

    // Baseline execution succeeds with exact nested rethrow + finally accounting.
    let asm = ManagedAssembly::from_bytes(&dll_bytes)?;
    let mut rt = ForgeClrRuntime::with_config(
        ExecutionConfig::new()
            .with_max_steps(20_000)
            .with_max_call_depth(32),
    );
    let ok_res = rt.execute_entry_point(&asm)?;
    assert_eq!(ok_res.exit_code, 0);
    assert!(ok_res.stdout.contains("caught=rethrow-leaf,fin=7"));

    // Uncaught exception teardown MUST return structured Err (never panic).
    let uncaught_err = rt.invoke_method(&asm, "UncaughtEntry", &[]).err();
    assert!(uncaught_err.is_some());
    if let Some(err) = uncaught_err {
        assert!(err.message().contains("uncaught-boom"));
    }

    // Mutate the EH section bytes inside RethrowDepth (corrupt catch token, handler offset,
    // overlapping try/handler range) and verify clean structured Err with ZERO panics or hangs!
    let pe = PeImage::parse(&dll_bytes)?;
    let md = Metadata::from_pe(&pe)?;
    let rethrow_rva = md
        .method_defs()?
        .into_iter()
        .find(|m| m.name == "RethrowDepth")
        .map(|m| m.rva)
        .ok_or("RethrowDepth MethodDef not found")?;
    let body_file_off = pe.rva_to_offset(rethrow_rva)?;
    let body = md.method_body(&pe, rethrow_rva)?;
    assert_ne!(body.exception_clauses.len(), 0);

    // Fat header is 12 bytes; EH section begins at 4-byte aligned offset after code.
    let eh_rel = (12 + body.code.len() + 3) & !3;
    let eh_file_off = body_file_off + eh_rel;
    let eh_window_end = (eh_file_off + 64).min(dll_bytes.len());

    let mut rng = XorShift64::new(0xE4_1304_2026_0001);
    let tight_cfg = ExecutionConfig::new()
        .with_max_steps(4_000)
        .with_max_call_depth(24)
        .with_max_heap_objects(1_024);

    let eh_mutations = 48 * stress_scale();
    let mut rejected = 0usize;
    for case_idx in 0..eh_mutations {
        let mut mutated = dll_bytes.clone();
        if eh_file_off + 8 < eh_window_end {
            match case_idx % 4 {
                0 => {
                    // Corrupt catch token to out-of-bounds TypeRef row 0x01FFFFFF.
                    let pos = eh_file_off + 4 + rng.next_usize(eh_window_end - eh_file_off - 8);
                    mutated[pos..pos + 4].copy_from_slice(&0x01FF_FFFFu32.to_le_bytes());
                }
                1 => {
                    // Corrupt handler/try offsets to u32::MAX / inverted offsets.
                    let pos = eh_file_off + 4 + rng.next_usize(eh_window_end - eh_file_off - 8);
                    mutated[pos..pos + 4].copy_from_slice(&0xFFFF_FFFEu32.to_le_bytes());
                }
                2 => {
                    // Zero out EH clause bytes (overlapping/zero-length try/handler).
                    let pos = eh_file_off + 4 + rng.next_usize(eh_window_end - eh_file_off - 8);
                    mutated[pos..pos + 4].copy_from_slice(&0u32.to_le_bytes());
                }
                _ => {
                    // Random bit flips inside EH section.
                    for _ in 0..3 {
                        let pos = eh_file_off + rng.next_usize(eh_window_end - eh_file_off);
                        mutated[pos] ^= 1u8 << (rng.next_u8() & 7);
                    }
                }
            }
        }

        let outcome = catch_unwind(AssertUnwindSafe(|| {
            if let Ok(m_asm) = ManagedAssembly::from_bytes(&mutated) {
                let mut m_rt = ForgeClrRuntime::with_config(tight_cfg);
                m_rt.execute_entry_point(&m_asm).is_err()
            } else {
                true
            }
        }));
        assert!(
            outcome.is_ok(),
            "PANIC on adversarial EH mutation case #{case_idx}"
        );
        if outcome.unwrap_or(false) {
            rejected += 1;
        }
    }
    assert!(
        rejected > 0,
        "expected adversarial EH mutations to trigger structured Err rejections"
    );

    Ok(())
}

#[test]
#[allow(clippy::too_many_lines)]
fn adversarial_cil_verification_type_confusion_and_malformed_ir_rejected_cleanly()
-> Result<(), Box<dyn Error>> {
    type BadCilCase = (
        &'static str,
        Vec<IrType>,
        Option<IrType>,
        Vec<IrType>,
        Vec<u8>,
    );
    // 1. Adversarial CIL bytecode streams fed into `lower_cil_instructions`:
    //    MUST fail cleanly with structured `ForgeError` (never panic, never produce forged GC refs!).
    let bad_cil_cases: Vec<BadCilCase> = vec![
        // Stack underflow on binary add
        (
            "underflow_add",
            vec![],
            Some(IrType::I32),
            vec![],
            vec![0x58, 0x2A],
        ),
        // Stack underflow on pop
        ("underflow_pop", vec![], None, vec![], vec![0x26, 0x2A]),
        // Stack underflow on ret expecting i32
        (
            "underflow_ret",
            vec![],
            Some(IrType::I32),
            vec![],
            vec![0x2A],
        ),
        // Leftover value on stack at void ret
        ("leftover_stack_ret", vec![], None, vec![], vec![0x16, 0x2A]),
        // Fall off end of method without ret
        (
            "fall_off_end_nop",
            vec![],
            None,
            vec![],
            vec![0x00, 0x16, 0x26],
        ),
        // Conditional branch falling off end of method
        (
            "cond_br_fall_off_end",
            vec![IrType::I32],
            None,
            vec![],
            vec![0x02, 0x2C, 0xFE],
        ),
        // Branch into middle of a multi-byte ldc.i4 instruction (IL_0001)
        (
            "mid_instruction_branch",
            vec![],
            Some(IrType::I32),
            vec![],
            vec![0x2B, 0x01, 0x20, 0x01, 0x02, 0x03, 0x04, 0x2A],
        ),
        // Out-of-bounds forward branch target
        (
            "oob_forward_branch",
            vec![],
            None,
            vec![],
            vec![0x2B, 0x7F, 0x2A],
        ),
        // Out-of-bounds negative branch target (underflows offset 0)
        (
            "oob_negative_branch",
            vec![],
            None,
            vec![],
            vec![0x2B, 0x80, 0x2A],
        ),
        // Out-of-bounds ldarg.3 when 0 params declared
        (
            "oob_ldarg",
            vec![],
            Some(IrType::I32),
            vec![],
            vec![0x05, 0x2A],
        ),
        // Out-of-bounds stloc.0 when 0 locals declared
        ("oob_stloc", vec![], None, vec![], vec![0x16, 0x0A, 0x2A]),
        // CFG stack height mismatch across branches
        (
            "cfg_height_mismatch",
            vec![IrType::I32],
            Some(IrType::I32),
            vec![],
            vec![
                0x02, // ldarg.0
                0x2C, 0x02, // brfalse.s +2 -> IL_0005
                0x17, // ldc.i4.1
                0x18, // ldc.i4.2 (height=2)
                0x2A, // ret (merged with height=0 from brfalse!)
            ],
        ),
        // CFG stack type mismatch across branches (I32 vs I64)
        (
            "cfg_type_mismatch_i32_i64",
            vec![IrType::I32],
            Some(IrType::I32),
            vec![],
            vec![
                0x02, // ldarg.0
                0x2C, 0x03, // brfalse.s +3 -> IL_0006
                0x17, // ldc.i4.1 (I32)
                0x2B, 0x09, // br.s +9 -> IL_000F (ret)
                0x21, 1, 0, 0, 0, 0, 0, 0, 0,    // ldc.i8 1 (I64)
                0x2A, // ret
            ],
        ),
        // TYPE CONFUSION: forge GC_REF by storing I64 constant into GC_REF local!
        (
            "type_confusion_i64_into_gcref_local",
            vec![],
            None,
            vec![IrType::GC_REF],
            vec![0x21, 0, 0, 0, 0, 1, 0, 0, 0, 0x0A, 0x2A],
        ),
        // TYPE CONFUSION: store GC_REF into I64 local!
        (
            "type_confusion_gcref_into_i64_local",
            vec![IrType::GC_REF],
            None,
            vec![IrType::I64],
            vec![0x02, 0x0A, 0x2A],
        ),
        // TYPE CONFUSION: arithmetic on two GC_REFs (`ldnull; ldnull; add; pop; ret`)
        (
            "type_confusion_gcref_add",
            vec![],
            None,
            vec![],
            vec![0x14, 0x14, 0x58, 0x26, 0x2A],
        ),
        // TYPE CONFUSION: bitwise NOT on GC_REF (`ldnull; not; pop; ret`)
        (
            "type_confusion_gcref_not",
            vec![],
            None,
            vec![],
            vec![0x14, 0x66, 0x26, 0x2A],
        ),
        // TYPE CONFUSION: shift GC_REF (`ldnull; ldc.i4.1; shl; pop; ret`)
        (
            "type_confusion_gcref_shl",
            vec![],
            None,
            vec![],
            vec![0x14, 0x17, 0x62, 0x26, 0x2A],
        ),
        // TYPE CONFUSION: shift integer by GC_REF shift amount (`ldc.i4.1; ldnull; shl; pop; ret`)
        (
            "type_confusion_shift_amount_gcref",
            vec![],
            None,
            vec![],
            vec![0x17, 0x14, 0x62, 0x26, 0x2A],
        ),
        // TYPE CONFUSION: convert GC_REF to raw i64 (`ldnull; conv.i8; ret`)
        (
            "type_confusion_gcref_conv_i8",
            vec![],
            Some(IrType::I64),
            vec![],
            vec![0x14, 0x6A, 0x2A],
        ),
        // TYPE CONFUSION: ordered comparison on GC_REF (`ldnull; ldnull; cgt; ret`)
        (
            "type_confusion_gcref_ordered_cgt",
            vec![],
            Some(IrType::I32),
            vec![],
            vec![0x14, 0x14, 0xFE, 0x02, 0x2A],
        ),
        // TYPE CONFUSION: ldlen on integer instead of GC_REF (`ldc.i4.1; ldlen; ret`)
        (
            "type_confusion_ldlen_on_i32",
            vec![],
            Some(IrType::I32),
            vec![],
            vec![0x17, 0x8E, 0x2A],
        ),
        // TYPE CONFUSION: return GC_REF from I64 method
        (
            "type_confusion_ret_gcref_as_i64",
            vec![],
            Some(IrType::I64),
            vec![],
            vec![0x14, 0x2A],
        ),
    ];

    for (name, params, ret, locals, cil) in bad_cil_cases {
        let decoded = CilDecoder::decode_all(&cil)?;
        let res = catch_unwind(AssertUnwindSafe(|| {
            lower_cil_instructions(name, params, ret, locals, &decoded, &HashMap::new())
        }));
        assert!(res.is_ok(), "lower_cil_instructions panicked on `{name}`");
        let lowered = res.map_err(|_| "panic")?;
        assert!(
            lowered.is_err(),
            "expected structured Err for adversarial CIL case `{name}`, got {lowered:?}"
        );
    }

    // Confirm valid Roslyn `obj != null` (`ldarg.0; ldnull; cgt.un; ret`) STILL lowers cleanly!
    let valid_not_null_cil = [0x02u8, 0x14, 0xFE, 0x03, 0x2A];
    let valid_decoded = CilDecoder::decode_all(&valid_not_null_cil)?;
    let valid_ir = lower_cil_instructions(
        "IsNonNull",
        vec![IrType::GC_REF],
        Some(IrType::I32),
        Vec::new(),
        &valid_decoded,
        &HashMap::new(),
    )?;
    assert!(matches!(valid_ir, LoweringOutcome::Lowered(_)));

    // 2. Adversarial hand-crafted IrFunction / IrModule graphs fed directly to `validate()`,
    //    `optimize_function()`, and `JitExecutionEngine` (Tier 1 & Tier 2): MUST return Err!
    let malformed_ir_functions: Vec<(&str, IrFunction)> = vec![
        (
            "empty_blocks",
            IrFunction {
                name: String::from("Empty"),
                params: Vec::new(),
                return_type: None,
                locals: Vec::new(),
                value_types: Vec::new(),
                blocks: Vec::new(),
                safepoints: Vec::new(),
            },
        ),
        (
            "oob_block_target",
            IrFunction {
                name: String::from("OobBlock"),
                params: Vec::new(),
                return_type: None,
                locals: Vec::new(),
                value_types: Vec::new(),
                blocks: vec![BasicBlock {
                    id: BlockId(0),
                    il_start_offset: 0,
                    instructions: Vec::new(),
                    terminator: Terminator::Br {
                        target: BlockId(99),
                    },
                }],
                safepoints: Vec::new(),
            },
        ),
        (
            "gcref_binary_add",
            IrFunction {
                name: String::from("GcAdd"),
                params: vec![IrType::GC_REF],
                return_type: Some(IrType::GC_REF),
                locals: Vec::new(),
                value_types: vec![IrType::GC_REF, IrType::GC_REF],
                blocks: vec![BasicBlock {
                    id: BlockId(0),
                    il_start_offset: 0,
                    instructions: vec![
                        IrInst::LoadArg {
                            dst: ValueId(0),
                            index: 0,
                            ty: IrType::GC_REF,
                        },
                        IrInst::Add {
                            dst: ValueId(1),
                            lhs: ValueId(0),
                            rhs: ValueId(0),
                            ty: IrType::GC_REF,
                        },
                    ],
                    terminator: Terminator::Ret(Some((ValueId(1), IrType::GC_REF))),
                }],
                safepoints: Vec::new(),
            },
        ),
        (
            "store_i32_into_gcref_local",
            IrFunction {
                name: String::from("ForgeLocal"),
                params: Vec::new(),
                return_type: None,
                locals: vec![IrType::GC_REF],
                value_types: vec![IrType::I32],
                blocks: vec![BasicBlock {
                    id: BlockId(0),
                    il_start_offset: 0,
                    instructions: vec![
                        IrInst::ConstI32 {
                            dst: ValueId(0),
                            value: 0x1234,
                        },
                        IrInst::StoreLocal {
                            index: 0,
                            value: ValueId(0),
                            ty: IrType::GC_REF,
                        },
                    ],
                    terminator: Terminator::Ret(None),
                }],
                safepoints: Vec::new(),
            },
        ),
        (
            "ldlen_on_i32_value",
            IrFunction {
                name: String::from("LdLenInt"),
                params: vec![IrType::I32],
                return_type: Some(IrType::I32),
                locals: Vec::new(),
                value_types: vec![IrType::I32, IrType::I32],
                blocks: vec![BasicBlock {
                    id: BlockId(0),
                    il_start_offset: 0,
                    instructions: vec![
                        IrInst::LoadArg {
                            dst: ValueId(0),
                            index: 0,
                            ty: IrType::I32,
                        },
                        IrInst::LoadArrayLen {
                            dst: ValueId(1),
                            array: ValueId(0),
                        },
                    ],
                    terminator: Terminator::Ret(Some((ValueId(1), IrType::I32))),
                }],
                safepoints: Vec::new(),
            },
        ),
        (
            "oob_safepoint_slot",
            IrFunction {
                name: String::from("BadSafepoint"),
                params: Vec::new(),
                return_type: None,
                locals: Vec::new(),
                value_types: Vec::new(),
                blocks: vec![BasicBlock {
                    id: BlockId(0),
                    il_start_offset: 0,
                    instructions: vec![IrInst::SafepointPoll {
                        id: SafepointId(0),
                        live_gc_slots: vec![5],
                    }],
                    terminator: Terminator::Ret(None),
                }],
                safepoints: vec![SafepointMetadata {
                    id: SafepointId(0),
                    block: BlockId(0),
                    il_offset: 0,
                    live_gc_slots: vec![5],
                }],
            },
        ),
        (
            "oob_condbr_value",
            IrFunction {
                name: String::from("BadCondBr"),
                params: Vec::new(),
                return_type: None,
                locals: Vec::new(),
                value_types: vec![IrType::I32],
                blocks: vec![BasicBlock {
                    id: BlockId(0),
                    il_start_offset: 0,
                    instructions: Vec::new(),
                    terminator: Terminator::CondBr {
                        kind: CondBranchKind::Beq,
                        lhs: ValueId(0),
                        rhs: ValueId(99),
                        operand_ty: IrType::I32,
                        target: BlockId(0),
                        fallthrough: BlockId(0),
                    },
                }],
                safepoints: Vec::new(),
            },
        ),
    ];

    let mut jit = JitExecutionEngine::new();
    for (name, func) in malformed_ir_functions {
        assert!(
            func.validate().is_err(),
            "IrFunction::validate must reject `{name}`"
        );
        let mut clone_for_opt = func.clone();
        assert!(
            optimize_function(&mut clone_for_opt).is_err(),
            "optimize_function must reject `{name}`"
        );
        let module = IrModule {
            functions: vec![func],
            entry_index: 0,
            method_tokens: Vec::new(),
            static_fields: Vec::new(),
        };
        for level in [OptLevel::Tier1Baseline, OptLevel::Tier2Optimizing] {
            let compile_res = catch_unwind(AssertUnwindSafe(|| {
                jit.compile_ir_module_with_level(&module, level)
            }));
            assert!(
                compile_res.is_ok(),
                "JIT ({level:?}) panicked on malformed IR `{name}`"
            );
            assert!(
                compile_res.is_ok_and(|inner| inner.is_err()),
                "JIT ({level:?}) must reject malformed IR `{name}`"
            );
        }
    }

    // Module-level call argument type confusion (`I32` passed where callee expects `GC_REF`).
    let bad_call_module = IrModule {
        functions: vec![
            IrFunction {
                name: String::from("Caller"),
                params: Vec::new(),
                return_type: Some(IrType::I32),
                locals: Vec::new(),
                value_types: vec![IrType::I32, IrType::I32],
                blocks: vec![BasicBlock {
                    id: BlockId(0),
                    il_start_offset: 0,
                    instructions: vec![
                        IrInst::ConstI32 {
                            dst: ValueId(0),
                            value: 7,
                        },
                        IrInst::Call {
                            dst: Some(ValueId(1)),
                            callee_index: 1,
                            args: vec![ValueId(0)],
                            return_type: Some(IrType::I32),
                        },
                    ],
                    terminator: Terminator::Ret(Some((ValueId(1), IrType::I32))),
                }],
                safepoints: Vec::new(),
            },
            IrFunction {
                name: String::from("Callee"),
                params: vec![IrType::GC_REF],
                return_type: Some(IrType::I32),
                locals: Vec::new(),
                value_types: vec![IrType::I32],
                blocks: vec![BasicBlock {
                    id: BlockId(0),
                    il_start_offset: 0,
                    instructions: vec![IrInst::ConstI32 {
                        dst: ValueId(0),
                        value: 1,
                    }],
                    terminator: Terminator::Ret(Some((ValueId(0), IrType::I32))),
                }],
                safepoints: Vec::new(),
            },
        ],
        entry_index: 0,
        method_tokens: Vec::new(),
        static_fields: Vec::new(),
    };
    assert!(bad_call_module.validate().is_err());
    assert!(jit.compile_ir_module(&bad_call_module).is_err());

    Ok(())
}

#[test]
#[allow(clippy::too_many_lines)]
fn adversarial_seeded_corpus_full_pipeline_ir_jit_and_tiered_runtime() -> Result<(), Box<dyn Error>>
{
    let seed_cs = r"using System;

namespace Phase13CorpusSeed
{
    public sealed class BoxNode
    {
        public int Val;
        public BoxNode Next;
        public BoxNode(int v, BoxNode n) { Val = v; Next = n; }
    }

    public static class Program
    {
        public static int HotKernel(int n)
        {
            int[] arr = new int[n];
            int acc = 0;
            for (int i = 0; i < arr.Length; i++)
            {
                arr[i] = (i * 3) + 1;
                acc += arr[i];
            }
            BoxNode b = new BoxNode(acc, null);
            return b.Val;
        }

        public static int Main()
        {
            int total = 0;
            try
            {
                for (int i = 1; i <= 4; i++)
                {
                    total += HotKernel(i);
                }
            }
            catch (Exception)
            {
                total = -1;
            }
            return total;
        }
    }
}
";

    let temp = TempDirGuard::create("p13_adv_corpus")?;
    let seed_dll = compile_csharp_dll(&temp.path, "Phase13CorpusSeed", seed_cs, "Release")?;

    let scale = stress_scale();
    let total_cases = 160 * scale;
    let mut rng = XorShift64::new(0xFA13_0404_2026_1304);

    let guardrail = ExecutionConfig::new()
        .with_max_steps(3_000)
        .with_max_call_depth(24)
        .with_max_heap_objects(1_024)
        .with_gc_collection_threshold(Some(16));

    // Locate HotKernel & Main method body regions for targeted bytecode/header mutation.
    let mut method_ranges = Vec::new();
    if let Ok(pe) = PeImage::parse(&seed_dll)
        && let Ok(md) = Metadata::from_pe(&pe)
        && let Ok(methods) = md.method_defs()
    {
        for m in methods {
            if m.rva != 0
                && let Ok(off) = pe.rva_to_offset(m.rva)
                && let Ok(body) = md.method_body(&pe, m.rva)
            {
                let span = body
                    .code
                    .len()
                    .saturating_add(12)
                    .min(seed_dll.len().saturating_sub(off));
                if span > 0 {
                    method_ranges.push((off, span));
                }
            }
        }
    }

    let mut jit = JitExecutionEngine::new();
    let mut structured_rejections = 0usize;

    for case_idx in 0..total_cases {
        let mut mutated = if case_idx.is_multiple_of(8) {
            // Pure random noise blob.
            let len = rng.next_usize(512);
            let mut raw = vec![0u8; len];
            rng.fill_bytes(&mut raw);
            raw
        } else {
            let mut buf = seed_dll.clone();
            match case_idx % 4 {
                0 if !method_ranges.is_empty() => {
                    let (off, span) = method_ranges[rng.next_usize(method_ranges.len())];
                    let edits = 1 + rng.next_usize(4);
                    for _ in 0..edits {
                        let pos = off + rng.next_usize(span);
                        buf[pos] = if (rng.next_u8() & 1) == 0 {
                            buf[pos] ^ (1u8 << (rng.next_u8() & 7))
                        } else {
                            rng.next_u8()
                        };
                    }
                }
                1 => {
                    // Truncate at deterministic offset.
                    let cut = rng.next_usize(buf.len());
                    buf.truncate(cut);
                }
                2 => {
                    // Targeted bit flips across whole PE/metadata image.
                    let edits = 1 + rng.next_usize(6);
                    for _ in 0..edits {
                        let pos = rng.next_usize(buf.len());
                        buf[pos] ^= 1u8 << (rng.next_u8() & 7);
                    }
                }
                _ => {
                    // Corrupt u32 field at random offset.
                    if buf.len() >= 4 {
                        let pos = rng.next_usize(buf.len() - 3);
                        let extremes = [0u32, 1, 0xFFFF, 0x7FFF_FFFF, u32::MAX];
                        let val = extremes[rng.next_usize(extremes.len())];
                        buf[pos..pos + 4].copy_from_slice(&val.to_le_bytes());
                    }
                }
            }
            buf
        };

        let opt_level = if (case_idx & 1) == 0 {
            OptLevel::Tier1Baseline
        } else {
            OptLevel::Tier2Optimizing
        };

        let res = catch_unwind(AssertUnwindSafe(|| {
            // Exercise PE -> Metadata -> TypeTable -> IR lowering -> Optimizer -> JIT compiler
            if let Ok(pe) = PeImage::parse(&mutated)
                && let Ok(md) = Metadata::from_pe(&pe)
            {
                let _ = TypeTable::from_metadata(&md);
                if let Ok(methods) = md.method_defs() {
                    for (idx, m) in methods.iter().take(4).enumerate() {
                        if let Ok(row_u32) = u32::try_from(idx + 1)
                            && let Ok(tok) = MetadataToken::for_table(
                                forge_metadata::TableId::MethodDef,
                                row_u32,
                            )
                            && m.rva != 0
                            && let Ok(LoweringOutcome::Lowered(mut ir_mod)) =
                                lower_assembly_method_group(&pe, &md, tok)
                        {
                            let _ = optimize_module(&mut ir_mod);
                            let _ = jit.compile_ir_module_with_level(&ir_mod, opt_level);
                        }
                    }
                }
            }

            // Exercise full ForgeClrRuntime execution under TieredJit (Tier 1 & Tier 2)
            match ManagedAssembly::from_bytes(&mutated) {
                Ok(asm) => {
                    let mut rt = ForgeClrRuntime::with_config(guardrail).with_execution_mode(
                        ExecutionMode::TieredJit(TieredConfig::new(2).with_opt_level(opt_level)),
                    );
                    rt.execute_entry_point(&asm).is_err()
                }
                Err(_) => true,
            }
        }));

        assert!(
            res.is_ok(),
            "PANIC in full-pipeline adversarial corpus case #{case_idx} (level={opt_level:?})"
        );
        if res.unwrap_or(false) {
            structured_rejections += 1;
        }
        mutated.clear();
    }

    assert!(
        structured_rejections > 0,
        "expected seeded adversarial mutations to exercise structured Err paths"
    );
    Ok(())
}
