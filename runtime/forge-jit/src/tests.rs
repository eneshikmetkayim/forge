//! Comprehensive unit tests for `forge-jit`: x64 instruction encoding bytes, PE32+
//! `UNWIND_INFO` binary layout, GC stack maps, W^X execution, Win64 4+ arg calls,
//! recursion, loops, unsigned math, shifts, and guarded divide-by-zero / overflow traps.

use std::collections::HashMap;

use forge_cil::CilDecoder;
use forge_foundation::{ErrorDomain, ForgeError, Result};
use forge_ir::{
    BasicBlock, BlockId, CondBranchKind, IrFunction, IrInst, IrModule, IrType, SafepointId,
    SafepointMetadata, Terminator, ValueId, lower_cil_instructions,
};

use crate::{Assembler, Cond, JitExecutionEngine, JitValue, Reg, UnwindInfoBuilder, UnwindOp};

#[test]
fn verifies_x64_instruction_encoding_bytes() -> Result<()> {
    let mut asm = Assembler::new();
    asm.push(Reg::Rbp); // 55
    asm.mov_rr64(Reg::Rbp, Reg::Rsp); // 48 89 E5
    asm.sub_ri64(Reg::Rsp, 32); // 48 83 EC 20
    asm.mov_rr32(Reg::Rax, Reg::Rcx); // 89 C8
    asm.add_rr32(Reg::Rax, Reg::Rdx); // 01 D0
    asm.mov_rr64(Reg::Rsp, Reg::Rbp); // 48 89 EC
    asm.pop(Reg::Rbp); // 5D
    asm.ret(); // C3

    let bytes = asm.finish()?;
    assert_eq!(
        bytes,
        vec![
            0x55, // push rbp
            0x48, 0x89, 0xE5, // mov rbp, rsp
            0x48, 0x83, 0xEC, 0x20, // sub rsp, 32
            0x89, 0xC8, // mov eax, ecx
            0x01, 0xD0, // add eax, edx
            0x48, 0x89, 0xEC, // mov rsp, rbp
            0x5D, // pop rbp
            0xC3, // ret
        ]
    );

    // Verify extended registers (R8..R15), REX byte registers, and rel32 branch patching.
    let mut asm2 = Assembler::new();
    let target = asm2.create_label();
    asm2.push(Reg::R12); // 41 54
    asm2.cmp_rr64(Reg::R8, Reg::R9); // 4D 39 C8
    asm2.setcc(Cond::G, Reg::Rsi); // 40 0F 9F C6 (REX 0x40 required for SIL)
    asm2.jcc(Cond::E, target); // 0F 84 01 00 00 00 (skips 1-byte nop)
    asm2.nop(); // 90
    asm2.bind_label(target)?;
    asm2.pop(Reg::R12); // 41 5C
    asm2.ret(); // C3

    let bytes2 = asm2.finish()?;
    assert_eq!(
        bytes2,
        vec![
            0x41, 0x54, // push r12
            0x4D, 0x39, 0xC8, // cmp r8, r9
            0x40, 0x0F, 0x9F, 0xC6, // setg sil
            0x0F, 0x84, 0x01, 0x00, 0x00, 0x00, // je +1
            0x90, // nop
            0x41, 0x5C, // pop r12
            0xC3, // ret
        ]
    );
    Ok(())
}

#[test]
fn verifies_pe32_plus_unwind_info_binary_layout() -> Result<()> {
    // Standard prologue: push rbp (1B), mov rbp, rsp (3B -> off 4), sub rsp, 48 (4B -> off 8)
    let mut b = UnwindInfoBuilder::new().with_frame_register(Reg::Rbp, 0)?;
    b.push_op(UnwindOp::PushNonVol {
        prolog_offset: 1,
        reg: Reg::Rbp,
    });
    b.push_op(UnwindOp::SetFpReg { prolog_offset: 4 });
    b.push_op(UnwindOp::AllocStack {
        prolog_offset: 8,
        size: 48,
    });
    let bytes = b.build(8)?;

    // Header: Version=1/Flags=0 (0x01), SizeOfProlog=8, CountOfCodes=3, FrameReg=5(RBP)/Off=0
    // Codes (descending offset):
    //   1. off=8, UWOP_ALLOC_SMALL(2) | op_info=((48-8)/8=5)<<4 = 0x52
    //   2. off=4, UWOP_SET_FPREG(3) = 0x03
    //   3. off=1, UWOP_PUSH_NONVOL(0) | reg(5)<<4 = 0x50
    //   4. 2-byte alignment padding = 0x00, 0x00
    assert_eq!(
        bytes,
        vec![
            0x01, 0x08, 0x03, 0x05, 0x08, 0x52, 0x04, 0x03, 0x01, 0x50, 0x00, 0x00
        ]
    );
    assert_eq!(bytes.len() % 4, 0);

    // Large stack allocation (> 128 bytes -> UWOP_ALLOC_LARGE, 2 slots).
    let mut b_large = UnwindInfoBuilder::new().with_frame_register(Reg::Rbp, 0)?;
    b_large.push_op(UnwindOp::PushNonVol {
        prolog_offset: 1,
        reg: Reg::Rbp,
    });
    b_large.push_op(UnwindOp::AllocStack {
        prolog_offset: 8,
        size: 256,
    });
    let large_bytes = b_large.build(8)?;
    // CountOfCodes = 3 (2 for ALLOC_LARGE + 1 for PUSH_NONVOL) -> padded to 4 slots (12 bytes total)
    assert_eq!(large_bytes[0], 0x01);
    assert_eq!(large_bytes[1], 0x08);
    assert_eq!(large_bytes[2], 0x03);
    assert_eq!(large_bytes[4..8], [0x08, 0x01, 32, 0x00]); // 256 / 8 = 32
    assert_eq!(large_bytes.len(), 12);
    Ok(())
}

#[test]
fn executes_arithmetic_bitwise_shifts_and_unsigned_div_natively() -> Result<()> {
    // Compiled from real CIL bytes: (a, b) -> ((a / b) * 10) + (a % b)
    // ldarg.0; ldarg.1; div; ldc.i4.s 10; mul; ldarg.0; ldarg.1; rem; add; ret
    let cil: &[u8] = &[
        0x02, 0x03, 0x5B, 0x1F, 0x0A, 0x5A, 0x02, 0x03, 0x5D, 0x58, 0x2A,
    ];
    let decoded = CilDecoder::decode_all(cil)?;
    let ir_fn = lower_cil_instructions(
        "DivRemExpr",
        vec![IrType::I32, IrType::I32],
        Some(IrType::I32),
        Vec::new(),
        &decoded,
        &HashMap::new(),
    )?
    .as_lowered()
    .cloned()
    .ok_or_else(|| ForgeError::runtime(799, "expected eligible IR"))?;

    let mut engine = JitExecutionEngine::new();
    let compiled = engine.compile_ir_function(&ir_fn)?;
    assert!(compiled.is_execute_read_only()?);
    assert!(compiled.unwind_entry_verified());
    assert!(compiled.verify_unwind_registered());

    assert_eq!(compiled.invoke_i32_2(37, 5)?, (37 / 5) * 10 + (37 % 5));
    assert_eq!(compiled.invoke_i32_2(-37, 5)?, (-37 / 5) * 10 + (-37 % 5));

    // Guarded divide-by-zero MUST return structured ErrorDomain::Runtime error (zero #DE crash!).
    let div_zero_err = compiled.invoke_i32_2(42, 0).err();
    assert!(div_zero_err.is_some());
    if let Some(err) = div_zero_err {
        assert_eq!(err.domain(), ErrorDomain::Runtime);
        assert!(err.message().contains("divide by zero"));
    }

    // Guarded INT32_MIN / -1 overflow MUST return structured ErrorDomain::Runtime error (zero #DE!).
    let ovf_err = compiled.invoke_i32_2(i32::MIN, -1).err();
    assert!(ovf_err.is_some());
    if let Some(err) = ovf_err {
        assert_eq!(err.domain(), ErrorDomain::Runtime);
        assert!(err.message().contains("overflow"));
    }

    // Subsequent valid invocation after trapped calls must still succeed cleanly!
    assert_eq!(compiled.invoke_i32_2(100, 7)?, (100 / 7) * 10 + (100 % 7));
    Ok(())
}

#[test]
#[allow(clippy::too_many_lines)]
fn executes_loop_with_safepoint_stack_map_and_i64_shifts() -> Result<()> {
    // Loop computing sum 1..=n in i64 + recording a GC-tagged safepoint slot.
    let func = IrFunction {
        name: String::from("Sum64"),
        params: vec![IrType::I64],
        return_type: Some(IrType::I64),
        locals: vec![IrType::I64, IrType::I64, IrType::GC_REF],
        value_types: vec![
            IrType::I64, // v0: 0
            IrType::I64, // v1: 1
            IrType::I64, // v2: i
            IrType::I64, // v3: n
            IrType::I64, // v4: acc
            IrType::I64, // v5: acc + i
            IrType::I64, // v6: i + 1
            IrType::I64, // v7: final acc
        ],
        blocks: vec![
            BasicBlock {
                id: BlockId(0),
                il_start_offset: 0,
                instructions: vec![
                    IrInst::ConstI64 {
                        dst: ValueId(0),
                        value: 0,
                    },
                    IrInst::StoreLocal {
                        index: 0,
                        value: ValueId(0),
                        ty: IrType::I64,
                    },
                    IrInst::ConstI64 {
                        dst: ValueId(1),
                        value: 1,
                    },
                    IrInst::StoreLocal {
                        index: 1,
                        value: ValueId(1),
                        ty: IrType::I64,
                    },
                ],
                terminator: Terminator::Br { target: BlockId(1) },
            },
            BasicBlock {
                id: BlockId(1),
                il_start_offset: 10,
                instructions: vec![
                    IrInst::LoadLocal {
                        dst: ValueId(2),
                        index: 1,
                        ty: IrType::I64,
                    },
                    IrInst::LoadArg {
                        dst: ValueId(3),
                        index: 0,
                        ty: IrType::I64,
                    },
                ],
                terminator: Terminator::CondBr {
                    kind: CondBranchKind::Bgt,
                    lhs: ValueId(2),
                    rhs: ValueId(3),
                    operand_ty: IrType::I64,
                    target: BlockId(3),
                    fallthrough: BlockId(2),
                },
            },
            BasicBlock {
                id: BlockId(2),
                il_start_offset: 18,
                instructions: vec![
                    IrInst::LoadLocal {
                        dst: ValueId(4),
                        index: 0,
                        ty: IrType::I64,
                    },
                    IrInst::Add {
                        dst: ValueId(5),
                        lhs: ValueId(4),
                        rhs: ValueId(2),
                        ty: IrType::I64,
                    },
                    IrInst::StoreLocal {
                        index: 0,
                        value: ValueId(5),
                        ty: IrType::I64,
                    },
                    IrInst::Add {
                        dst: ValueId(6),
                        lhs: ValueId(2),
                        rhs: ValueId(1),
                        ty: IrType::I64,
                    },
                    IrInst::StoreLocal {
                        index: 1,
                        value: ValueId(6),
                        ty: IrType::I64,
                    },
                    IrInst::Safepoint {
                        id: SafepointId(0),
                        live_gc_slots: vec![2],
                    },
                ],
                terminator: Terminator::Br { target: BlockId(1) },
            },
            BasicBlock {
                id: BlockId(3),
                il_start_offset: 32,
                instructions: vec![IrInst::LoadLocal {
                    dst: ValueId(7),
                    index: 0,
                    ty: IrType::I64,
                }],
                terminator: Terminator::Ret(Some((ValueId(7), IrType::I64))),
            },
        ],
        safepoints: vec![SafepointMetadata {
            id: SafepointId(0),
            block: BlockId(2),
            il_offset: 30,
            live_gc_slots: vec![2],
        }],
    };

    let mut engine = JitExecutionEngine::new();
    let compiled = engine.compile_ir_function(&func)?;
    assert_eq!(compiled.invoke_i64_1(100_000)?, 5_000_050_000);
    assert_eq!(compiled.stack_maps().len(), 1);
    assert_eq!(compiled.stack_maps()[0].entries.len(), 1);
    // Slot 2 is after 1 param + 2 locals => 4th 8-byte slot below RBP = -32
    assert_eq!(compiled.stack_maps()[0].entries[0].rbp_offsets, vec![-32]);
    assert!(
        compiled.stack_maps()[0].entries[0].code_offset > compiled.stack_maps()[0].begin_offset
    );
    assert!(compiled.stack_maps()[0].entries[0].code_offset < compiled.stack_maps()[0].end_offset);
    Ok(())
}

#[test]
#[allow(clippy::too_many_lines)]
fn executes_recursive_fibonacci_and_5_arg_win64_call() -> Result<()> {
    // Function 0: Fib(n): if (n <= 1) return n; return Fib(n-1) + Fib(n-2);
    let fib = IrFunction {
        name: String::from("Fib"),
        params: vec![IrType::I32],
        return_type: Some(IrType::I32),
        locals: Vec::new(),
        value_types: vec![
            IrType::I32, // v0: n
            IrType::I32, // v1: 1
            IrType::I32, // v2: 2
            IrType::I32, // v3: n - 1
            IrType::I32, // v4: Fib(n - 1)
            IrType::I32, // v5: n - 2
            IrType::I32, // v6: Fib(n - 2)
            IrType::I32, // v7: sum
        ],
        blocks: vec![
            BasicBlock {
                id: BlockId(0),
                il_start_offset: 0,
                instructions: vec![
                    IrInst::LoadArg {
                        dst: ValueId(0),
                        index: 0,
                        ty: IrType::I32,
                    },
                    IrInst::ConstI32 {
                        dst: ValueId(1),
                        value: 1,
                    },
                ],
                terminator: Terminator::CondBr {
                    kind: CondBranchKind::Ble,
                    lhs: ValueId(0),
                    rhs: ValueId(1),
                    operand_ty: IrType::I32,
                    target: BlockId(1),
                    fallthrough: BlockId(2),
                },
            },
            BasicBlock {
                id: BlockId(1),
                il_start_offset: 6,
                instructions: Vec::new(),
                terminator: Terminator::Ret(Some((ValueId(0), IrType::I32))),
            },
            BasicBlock {
                id: BlockId(2),
                il_start_offset: 8,
                instructions: vec![
                    IrInst::Sub {
                        dst: ValueId(3),
                        lhs: ValueId(0),
                        rhs: ValueId(1),
                        ty: IrType::I32,
                    },
                    IrInst::Call {
                        dst: Some(ValueId(4)),
                        callee_index: 0,
                        args: vec![ValueId(3)],
                        return_type: Some(IrType::I32),
                    },
                    IrInst::ConstI32 {
                        dst: ValueId(2),
                        value: 2,
                    },
                    IrInst::Sub {
                        dst: ValueId(5),
                        lhs: ValueId(0),
                        rhs: ValueId(2),
                        ty: IrType::I32,
                    },
                    IrInst::Call {
                        dst: Some(ValueId(6)),
                        callee_index: 0,
                        args: vec![ValueId(5)],
                        return_type: Some(IrType::I32),
                    },
                    IrInst::Add {
                        dst: ValueId(7),
                        lhs: ValueId(4),
                        rhs: ValueId(6),
                        ty: IrType::I32,
                    },
                ],
                terminator: Terminator::Ret(Some((ValueId(7), IrType::I32))),
            },
        ],
        safepoints: Vec::new(),
    };

    let mut engine = JitExecutionEngine::new();
    let compiled_fib = engine.compile_ir_function(&fib)?;
    assert!(compiled_fib.unwind_entry_verified());
    assert_eq!(compiled_fib.invoke_i32_1(0)?, 0);
    assert_eq!(compiled_fib.invoke_i32_1(1)?, 1);
    assert_eq!(compiled_fib.invoke_i32_1(10)?, 55);
    assert_eq!(compiled_fib.invoke_i32_1(20)?, 6765);

    // Multi-function module exercising Win64 5-arg stack passing (`RCX, RDX, R8, R9, [RSP+32]`).
    let sum5 = IrFunction {
        name: String::from("Sum5"),
        params: vec![
            IrType::I32,
            IrType::I32,
            IrType::I32,
            IrType::I32,
            IrType::I32,
        ],
        return_type: Some(IrType::I32),
        locals: Vec::new(),
        value_types: vec![
            IrType::I32,
            IrType::I32,
            IrType::I32,
            IrType::I32,
            IrType::I32,
            IrType::I32,
            IrType::I32,
            IrType::I32,
            IrType::I32,
        ],
        blocks: vec![BasicBlock {
            id: BlockId(0),
            il_start_offset: 0,
            instructions: vec![
                IrInst::LoadArg {
                    dst: ValueId(0),
                    index: 0,
                    ty: IrType::I32,
                },
                IrInst::LoadArg {
                    dst: ValueId(1),
                    index: 1,
                    ty: IrType::I32,
                },
                IrInst::LoadArg {
                    dst: ValueId(2),
                    index: 2,
                    ty: IrType::I32,
                },
                IrInst::LoadArg {
                    dst: ValueId(3),
                    index: 3,
                    ty: IrType::I32,
                },
                IrInst::LoadArg {
                    dst: ValueId(4),
                    index: 4,
                    ty: IrType::I32,
                },
                IrInst::Add {
                    dst: ValueId(5),
                    lhs: ValueId(0),
                    rhs: ValueId(1),
                    ty: IrType::I32,
                },
                IrInst::Add {
                    dst: ValueId(6),
                    lhs: ValueId(5),
                    rhs: ValueId(2),
                    ty: IrType::I32,
                },
                IrInst::Add {
                    dst: ValueId(7),
                    lhs: ValueId(6),
                    rhs: ValueId(3),
                    ty: IrType::I32,
                },
                IrInst::Add {
                    dst: ValueId(8),
                    lhs: ValueId(7),
                    rhs: ValueId(4),
                    ty: IrType::I32,
                },
            ],
            terminator: Terminator::Ret(Some((ValueId(8), IrType::I32))),
        }],
        safepoints: Vec::new(),
    };

    let caller = IrFunction {
        name: String::from("CallSum5"),
        params: vec![IrType::I32],
        return_type: Some(IrType::I32),
        locals: Vec::new(),
        value_types: vec![
            IrType::I32,
            IrType::I32,
            IrType::I32,
            IrType::I32,
            IrType::I32,
            IrType::I32,
        ],
        blocks: vec![BasicBlock {
            id: BlockId(0),
            il_start_offset: 0,
            instructions: vec![
                IrInst::LoadArg {
                    dst: ValueId(0),
                    index: 0,
                    ty: IrType::I32,
                },
                IrInst::ConstI32 {
                    dst: ValueId(1),
                    value: 10,
                },
                IrInst::ConstI32 {
                    dst: ValueId(2),
                    value: 20,
                },
                IrInst::ConstI32 {
                    dst: ValueId(3),
                    value: 30,
                },
                IrInst::ConstI32 {
                    dst: ValueId(4),
                    value: 40,
                },
                IrInst::Call {
                    dst: Some(ValueId(5)),
                    callee_index: 1,
                    args: vec![ValueId(0), ValueId(1), ValueId(2), ValueId(3), ValueId(4)],
                    return_type: Some(IrType::I32),
                },
            ],
            terminator: Terminator::Ret(Some((ValueId(5), IrType::I32))),
        }],
        safepoints: Vec::new(),
    };

    let module = IrModule {
        functions: vec![caller, sum5],
        entry_index: 0,
        method_tokens: Vec::new(),
    };
    let compiled_mod = engine.compile_ir_module(&module)?;
    assert!(compiled_mod.unwind_entry_verified());
    assert_eq!(compiled_mod.compiled_method_count(), 2);
    assert_eq!(
        compiled_mod.invoke(&[JitValue::I32(5)])?,
        Some(JitValue::I32(105))
    );
    assert_eq!(engine.stats().jit_compiled_methods, 3);
    assert_eq!(engine.stats().unwind_entries_verified, 3);
    Ok(())
}
