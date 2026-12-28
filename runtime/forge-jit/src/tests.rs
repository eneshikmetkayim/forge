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
    asm2.call_reg(Reg::Rax); // FF D0
    asm2.call_reg(Reg::R11); // 41 FF D3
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
            0xFF, 0xD0, // call rax
            0x41, 0xFF, 0xD3, // call r11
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
        static_fields: Vec::new(),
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

#[test]
#[allow(clippy::too_many_lines)]
fn executes_static_field_load_store_helpers_with_win64_abi() -> Result<()> {
    use forge_cts::{FieldDescriptor, StaticStorage, TypeDescriptor, TypeTable, VTable};
    use forge_gc::{GcHeap, GcPolicy, ManagedValue, TypeId};
    use forge_metadata::{ElementType, MetadataToken, TableId};

    use crate::JitRuntimeContext;

    let owner_id = TypeId::from_raw(TypeId::FIRST_USER_TYPE_ID);
    let field0 = FieldDescriptor {
        token: MetadataToken::for_table(TableId::Field, 1)?,
        owner_type_id: owner_id,
        name: String::from("Counter32"),
        flags: 0x0010,
        is_static: true,
        slot_index: 0,
        field_type: ElementType::I4,
        default_value: ManagedValue::I32(10),
    };
    let field1 = FieldDescriptor {
        token: MetadataToken::for_table(TableId::Field, 2)?,
        owner_type_id: owner_id,
        name: String::from("Total64"),
        flags: 0x0010,
        is_static: true,
        slot_index: 1,
        field_type: ElementType::I8,
        default_value: ManagedValue::I64(1000),
    };

    let mut statics = StaticStorage::from_type_table(&TypeTable::builtin_only());
    statics.ensure_type(&TypeDescriptor {
        id: owner_id,
        token: None,
        namespace: String::from("Test"),
        name: String::from("Statics"),
        full_name: String::from("Test.Statics"),
        flags: 0,
        base_type: Some(TypeId::OBJECT),
        external_base: None,
        instance_fields: forge_cts::FieldLayout::new(),
        static_fields: vec![field0.clone(), field1.clone()],
        methods: Vec::new(),
        vtable: VTable::system_object(),
        interfaces: Vec::new(),
        interface_dispatch: HashMap::new(),
        cctor: None,
        generic_def: None,
        generic_type_args: Vec::new(),
        assembly_index: 0,
        assembly_name: String::new(),
        enum_underlying_type: None,
        enum_members: Vec::new(),
        is_flags_enum: false,
    });
    let field_descs = [field0.clone(), field1.clone()];

    // Function: Counter32 += arg0; Total64 += (long)Counter32; return Total64;
    let func = IrFunction {
        name: String::from("AdvanceStatics"),
        params: vec![IrType::I32],
        return_type: Some(IrType::I64),
        locals: Vec::new(),
        value_types: vec![
            IrType::I32, // v0: arg0
            IrType::I32, // v1: Counter32
            IrType::I32, // v2: Counter32 + arg0
            IrType::I64, // v3: Total64
            IrType::I64, // v4: (i64)v2
            IrType::I64, // v5: Total64 + v4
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
                IrInst::LoadStaticI32 {
                    dst: ValueId(1),
                    field_slot: 0,
                },
                IrInst::Add {
                    dst: ValueId(2),
                    lhs: ValueId(1),
                    rhs: ValueId(0),
                    ty: IrType::I32,
                },
                IrInst::StoreStaticI32 {
                    field_slot: 0,
                    value: ValueId(2),
                },
                IrInst::LoadStaticI64 {
                    dst: ValueId(3),
                    field_slot: 1,
                },
                IrInst::ConvI8 {
                    dst: ValueId(4),
                    src: ValueId(2),
                    src_ty: IrType::I32,
                },
                IrInst::Add {
                    dst: ValueId(5),
                    lhs: ValueId(3),
                    rhs: ValueId(4),
                    ty: IrType::I64,
                },
                IrInst::StoreStaticI64 {
                    field_slot: 1,
                    value: ValueId(5),
                },
            ],
            terminator: Terminator::Ret(Some((ValueId(5), IrType::I64))),
        }],
        safepoints: Vec::new(),
    };

    let mut engine = JitExecutionEngine::new();
    let compiled = engine.compile_ir_function(&func)?;
    assert!(compiled.is_execute_read_only()?);
    assert!(compiled.unwind_entry_verified());

    // Calling without a JitRuntimeContext traps cleanly (never crashes/panics).
    let no_ctx_err = compiled.invoke(&[JitValue::I32(5)]).err();
    assert!(no_ctx_err.is_some());
    if let Some(err) = no_ctx_err {
        assert_eq!(err.domain(), ErrorDomain::Runtime);
    }

    let mut heap = GcHeap::new(GcPolicy::default());
    {
        let mut ctx = JitRuntimeContext::new(&mut heap, &mut statics, &field_descs, &[]);
        // Call 1: Counter32 = 10 + 5 = 15, Total64 = 1000 + 15 = 1015
        assert_eq!(
            compiled.invoke_with_context(&[JitValue::I32(5)], &mut ctx)?,
            Some(JitValue::I64(1015))
        );
        // Call 2: Counter32 = 15 + (-20) = -5, Total64 = 1015 + (-5) = 1010
        assert_eq!(
            compiled.invoke_with_context(&[JitValue::I32(-20)], &mut ctx)?,
            Some(JitValue::I64(1010))
        );
    }

    assert_eq!(statics.get_field(&field0)?, ManagedValue::I32(-5));
    assert_eq!(statics.get_field(&field1)?, ManagedValue::I64(1010));
    Ok(())
}

#[test]
#[allow(clippy::too_many_lines)]
fn proves_live_gc_safepoint_preserves_jit_frame_roots_and_reclaims_cyclic_garbage() -> Result<()> {
    use forge_cts::StaticStorage;
    use forge_gc::{GcHeap, GcPolicy, ManagedValue, TypeId};

    use crate::JitRuntimeContext;

    // 1. Allocate live objects rooted ONLY inside the native x64 JIT stack frame's
    //    safepoint slots, plus unreachable cyclic garbage (A <-> B) in the same GcHeap.
    let mut heap = GcHeap::new(GcPolicy::new().with_collection_threshold(None));
    let mut statics = StaticStorage::default();

    let live_str = heap.alloc_string("ForgeJIT-Rooted-String")?;
    let transitive_child = heap.alloc_string("ForgeJIT-Transitive-Child")?;
    let live_instance = heap.alloc_instance(
        TypeId::from_raw(100),
        vec![
            ManagedValue::I32(1337),
            ManagedValue::Object(transitive_child),
        ],
    )?;

    // Unreachable cyclic garbage A <-> B (not in statics, not in external_roots, not in JIT frame).
    let cycle_a = heap.alloc_instance(TypeId::from_raw(101), vec![ManagedValue::Null])?;
    let cycle_b =
        heap.alloc_instance(TypeId::from_raw(101), vec![ManagedValue::Object(cycle_a)])?;
    heap.set_field(cycle_a, 0, ManagedValue::Object(cycle_b))?;
    assert_eq!(heap.stats().live_objects, 5);

    // 2. Build a native x64 JIT function that holds `live_str` and `live_instance` in GC-tagged
    //    local slots 0 and 1, hits `SafepointPoll { live_gc_slots: [0, 1] }`, and returns 42.
    let func = IrFunction {
        name: String::from("HoldRootsAcrossSafepoint"),
        params: vec![IrType::GC_REF, IrType::GC_REF],
        return_type: Some(IrType::I32),
        locals: vec![IrType::GC_REF, IrType::GC_REF],
        value_types: vec![
            IrType::GC_REF, // v0: param 0 (live_str)
            IrType::GC_REF, // v1: param 1 (live_instance)
            IrType::I32,    // v2: return 42
        ],
        blocks: vec![BasicBlock {
            id: BlockId(0),
            il_start_offset: 0,
            instructions: vec![
                IrInst::LoadArg {
                    dst: ValueId(0),
                    index: 0,
                    ty: IrType::GC_REF,
                },
                IrInst::StoreLocal {
                    index: 0,
                    value: ValueId(0),
                    ty: IrType::GC_REF,
                },
                IrInst::LoadArg {
                    dst: ValueId(1),
                    index: 1,
                    ty: IrType::GC_REF,
                },
                IrInst::StoreLocal {
                    index: 1,
                    value: ValueId(1),
                    ty: IrType::GC_REF,
                },
                IrInst::SafepointPoll {
                    id: SafepointId(0),
                    live_gc_slots: vec![0, 1],
                },
                IrInst::ConstI32 {
                    dst: ValueId(2),
                    value: 42,
                },
            ],
            terminator: Terminator::Ret(Some((ValueId(2), IrType::I32))),
        }],
        safepoints: vec![SafepointMetadata {
            id: SafepointId(0),
            block: BlockId(0),
            il_offset: 8,
            live_gc_slots: vec![0, 1],
        }],
    };

    let mut engine = JitExecutionEngine::new();
    let compiled = engine.compile_ir_function(&func)?;
    assert!(compiled.is_execute_read_only()?);
    assert!(compiled.unwind_entry_verified());

    // Exact RBP offsets for locals 0 & 1 (after 2 params -> slots 2 and 3 -> -24, -32).
    assert_eq!(compiled.stack_maps().len(), 1);
    assert_eq!(compiled.stack_maps()[0].entries.len(), 1);
    assert_eq!(
        compiled.stack_maps()[0].entries[0].rbp_offsets,
        vec![-24, -32]
    );

    // 3. Execute natively with EMPTY external_roots: the ONLY GC roots are inside the live
    //    Windows x64 JIT stack frame passed across Win64 ABI to `helper_safepoint_poll`!
    let (ret, polls, cycles, reclaimed) = {
        let mut ctx =
            JitRuntimeContext::new(&mut heap, &mut statics, &[], &[]).with_force_collect_once(true);
        let ret = compiled.invoke_with_context(
            &[
                JitValue::GcRef(Some(live_str)),
                JitValue::GcRef(Some(live_instance)),
            ],
            &mut ctx,
        )?;
        (
            ret,
            ctx.safepoint_polls(),
            ctx.safepoint_gc_cycles(),
            ctx.safepoint_reclaimed_objects(),
        )
    };

    assert_eq!(ret, Some(JitValue::I32(42)));
    assert_eq!(polls, 1);
    assert_eq!(cycles, 1);
    assert_eq!(reclaimed, 2);
    assert_eq!(heap.stats().collections_run, 1);
    assert_eq!(heap.stats().total_reclaimed, 2);
    assert_eq!(heap.stats().live_objects, 3);

    // 4. Every live object rooted from the JIT frame (plus its transitive child) survived intact!
    assert!(heap.is_live(live_str));
    assert_eq!(heap.get_string(live_str)?, "ForgeJIT-Rooted-String");
    assert!(heap.is_live(live_instance));
    assert_eq!(heap.get_field(live_instance, 0)?, ManagedValue::I32(1337));
    assert_eq!(
        heap.get_field(live_instance, 1)?,
        ManagedValue::Object(transitive_child)
    );
    assert!(heap.is_live(transitive_child));
    assert_eq!(
        heap.get_string(transitive_child)?,
        "ForgeJIT-Transitive-Child"
    );

    // 5. Unreachable cyclic garbage A <-> B was cleanly reclaimed!
    assert!(!heap.is_live(cycle_a));
    assert!(!heap.is_live(cycle_b));
    Ok(())
}

#[test]
#[allow(clippy::too_many_lines)]
fn executes_jit_array_alloc_mutation_gc_survival_and_fault_guards() -> Result<()> {
    use forge_cts::StaticStorage;
    use forge_gc::{GcHeap, GcPolicy, ManagedValue, TypeId};

    use crate::{JitFaultKind, JitRuntimeContext};

    // Function: AllocAndRead(len: i32, idx: i32) -> i32
    // Allocates `int[len]`, stores `len * 10 + 7` at slot 0, triggers a second allocation
    // while holding the first array in local 0 (testing live GC survival across allocation!),
    // returns `arr1[idx] + arr1.Length`.
    let func = IrFunction {
        name: String::from("AllocAndRead"),
        params: vec![IrType::I32, IrType::I32],
        return_type: Some(IrType::I32),
        locals: vec![IrType::GC_REF],
        value_types: vec![
            IrType::I32,    // v0: len
            IrType::I32,    // v1: idx
            IrType::GC_REF, // v2: arr1
            IrType::I32,    // v3: 0
            IrType::I32,    // v4: 10
            IrType::I32,    // v5: len * 10
            IrType::I32,    // v6: 7
            IrType::I32,    // v7: len * 10 + 7
            IrType::I32,    // v8: 2 (len for arr2)
            IrType::GC_REF, // v9: arr2 (triggers forced GC while arr1 is rooted!)
            IrType::GC_REF, // v10: reloaded arr1
            IrType::I32,    // v11: arr1.Length
            IrType::I32,    // v12: arr1[idx]
            IrType::I32,    // v13: arr1[idx] + arr1.Length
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
                IrInst::AllocArrayI32 {
                    dst: ValueId(2),
                    length: ValueId(0),
                },
                IrInst::StoreLocal {
                    index: 0,
                    value: ValueId(2),
                    ty: IrType::GC_REF,
                },
                IrInst::ConstI32 {
                    dst: ValueId(3),
                    value: 0,
                },
                IrInst::ConstI32 {
                    dst: ValueId(4),
                    value: 10,
                },
                IrInst::Mul {
                    dst: ValueId(5),
                    lhs: ValueId(0),
                    rhs: ValueId(4),
                    ty: IrType::I32,
                },
                IrInst::ConstI32 {
                    dst: ValueId(6),
                    value: 7,
                },
                IrInst::Add {
                    dst: ValueId(7),
                    lhs: ValueId(5),
                    rhs: ValueId(6),
                    ty: IrType::I32,
                },
                IrInst::StoreArrayElemI32 {
                    array: ValueId(2),
                    index: ValueId(3),
                    value: ValueId(7),
                },
                IrInst::ConstI32 {
                    dst: ValueId(8),
                    value: 2,
                },
                IrInst::AllocArrayI32 {
                    dst: ValueId(9),
                    length: ValueId(8),
                },
                IrInst::LoadLocal {
                    dst: ValueId(10),
                    index: 0,
                    ty: IrType::GC_REF,
                },
                IrInst::LoadArrayLen {
                    dst: ValueId(11),
                    array: ValueId(10),
                },
                IrInst::LoadArrayElemI32 {
                    dst: ValueId(12),
                    array: ValueId(10),
                    index: ValueId(1),
                },
                IrInst::Add {
                    dst: ValueId(13),
                    lhs: ValueId(12),
                    rhs: ValueId(11),
                    ty: IrType::I32,
                },
            ],
            terminator: Terminator::Ret(Some((ValueId(13), IrType::I32))),
        }],
        safepoints: Vec::new(),
    };

    let mut engine = JitExecutionEngine::new();
    let compiled = engine.compile_ir_function(&func)?;
    assert!(compiled.is_execute_read_only()?);
    assert!(compiled.unwind_entry_verified());

    // Seed unreachable cyclic garbage on the heap.
    let mut heap = GcHeap::new(GcPolicy::new().with_collection_threshold(None));
    let mut statics = StaticStorage::default();
    let cyc_a = heap.alloc_instance(TypeId::OBJECT, vec![ManagedValue::Null])?;
    let cyc_b = heap.alloc_instance(TypeId::OBJECT, vec![ManagedValue::Object(cyc_a)])?;
    heap.set_field(cyc_a, 0, ManagedValue::Object(cyc_b))?;

    // 1. Happy path with forced GC during allocation: arr1 survives, cyclic garbage reclaimed!
    {
        let mut ctx =
            JitRuntimeContext::new(&mut heap, &mut statics, &[], &[]).with_force_collect_once(true);
        let ret = compiled.invoke_with_context(&[JitValue::I32(4), JitValue::I32(0)], &mut ctx)?;
        assert_eq!(ret, Some(JitValue::I32(47 + 4)));
        assert_eq!(ctx.jit_allocations(), 2);
        assert_eq!(ctx.safepoint_gc_cycles(), 1);
        assert!(ctx.safepoint_reclaimed_objects() >= 2);
        assert_eq!(ctx.fault(), JitFaultKind::None);
    }
    assert!(!heap.is_live(cyc_a));
    assert!(!heap.is_live(cyc_b));

    // 2. Negative array length -> JitFaultKind::NegativeArrayLength (code 523), zero panics!
    {
        let mut ctx = JitRuntimeContext::new(&mut heap, &mut statics, &[], &[]);
        let err = compiled
            .invoke_with_context(&[JitValue::I32(-3), JitValue::I32(0)], &mut ctx)
            .err()
            .ok_or_else(|| ForgeError::runtime(799, "expected NegativeArrayLength fault"))?;
        assert_eq!(err.code().number(), 523);
        assert_eq!(ctx.fault(), JitFaultKind::NegativeArrayLength);
        assert_eq!(ctx.jit_exceptions_unwound(), 1);
    }

    // 3. Out-of-bounds index -> JitFaultKind::IndexOutOfRange (code 542), zero panics!
    {
        let mut ctx = JitRuntimeContext::new(&mut heap, &mut statics, &[], &[]);
        let err = compiled
            .invoke_with_context(&[JitValue::I32(4), JitValue::I32(99)], &mut ctx)
            .err()
            .ok_or_else(|| ForgeError::runtime(799, "expected IndexOutOfRange fault"))?;
        assert_eq!(err.code().number(), 542);
        assert_eq!(ctx.fault(), JitFaultKind::IndexOutOfRange);
        assert_eq!(ctx.jit_exceptions_unwound(), 1);
    }

    Ok(())
}

#[test]
#[allow(clippy::too_many_lines)]
fn executes_jit_instance_alloc_write_barrier_gc_survival_and_null_guard() -> Result<()> {
    use forge_cts::StaticStorage;
    use forge_gc::{GcHeap, GcPolicy};

    use crate::{JitFaultKind, JitRuntimeContext};

    // Allocates `child` (slot0 = val, slot1 = null), allocates `parent` (slot0 = 100, slot1 = child),
    // triggers a GC safepoint with ONLY `parent` in local 0, then reads `parent.slot1.slot0 + parent.slot0`.
    let func = IrFunction {
        name: String::from("LinkAndRead"),
        params: vec![IrType::I32],
        return_type: Some(IrType::I32),
        locals: vec![IrType::GC_REF],
        value_types: vec![
            IrType::I32,    // v0: arg val
            IrType::GC_REF, // v1: child
            IrType::GC_REF, // v2: parent
            IrType::GC_REF, // v3: null
            IrType::I32,    // v4: 100
            IrType::GC_REF, // v5: reloaded parent
            IrType::GC_REF, // v6: parent.slot1 (child)
            IrType::I32,    // v7: child.slot0
            IrType::I32,    // v8: parent.slot0
            IrType::I32,    // v9: sum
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
                IrInst::AllocInstance {
                    dst: ValueId(1),
                    type_id: 64,
                    field_count: 2,
                },
                IrInst::StoreFieldI32 {
                    object: ValueId(1),
                    field_slot: 0,
                    value: ValueId(0),
                },
                IrInst::ConstNull { dst: ValueId(3) },
                IrInst::StoreFieldRef {
                    object: ValueId(1),
                    field_slot: 1,
                    value: ValueId(3),
                },
                IrInst::AllocInstance {
                    dst: ValueId(2),
                    type_id: 64,
                    field_count: 2,
                },
                IrInst::ConstI32 {
                    dst: ValueId(4),
                    value: 100,
                },
                IrInst::StoreFieldI32 {
                    object: ValueId(2),
                    field_slot: 0,
                    value: ValueId(4),
                },
                IrInst::StoreFieldRef {
                    object: ValueId(2),
                    field_slot: 1,
                    value: ValueId(1),
                },
                IrInst::StoreLocal {
                    index: 0,
                    value: ValueId(2),
                    ty: IrType::GC_REF,
                },
                IrInst::SafepointPoll {
                    id: SafepointId(0),
                    live_gc_slots: vec![0],
                },
                IrInst::LoadLocal {
                    dst: ValueId(5),
                    index: 0,
                    ty: IrType::GC_REF,
                },
                IrInst::LoadFieldRef {
                    dst: ValueId(6),
                    object: ValueId(5),
                    field_slot: 1,
                },
                IrInst::LoadFieldI32 {
                    dst: ValueId(7),
                    object: ValueId(6),
                    field_slot: 0,
                },
                IrInst::LoadFieldI32 {
                    dst: ValueId(8),
                    object: ValueId(5),
                    field_slot: 0,
                },
                IrInst::Add {
                    dst: ValueId(9),
                    lhs: ValueId(7),
                    rhs: ValueId(8),
                    ty: IrType::I32,
                },
            ],
            terminator: Terminator::Ret(Some((ValueId(9), IrType::I32))),
        }],
        safepoints: vec![SafepointMetadata {
            id: SafepointId(0),
            block: BlockId(0),
            il_offset: 20,
            live_gc_slots: vec![0],
        }],
    };

    let mut engine = JitExecutionEngine::new();
    let compiled = engine.compile_ir_function(&func)?;
    assert!(compiled.is_execute_read_only()?);
    assert!(compiled.unwind_entry_verified());

    let mut heap = GcHeap::new(GcPolicy::new().with_collection_threshold(None));
    let mut statics = StaticStorage::default();
    let mut ctx =
        JitRuntimeContext::new(&mut heap, &mut statics, &[], &[]).with_force_collect_once(true);
    let ret = compiled.invoke_with_context(&[JitValue::I32(23)], &mut ctx)?;
    assert_eq!(ret, Some(JitValue::I32(123)));
    assert_eq!(ctx.jit_allocations(), 2);
    assert_eq!(ctx.write_barrier_hits(), 2);
    assert_eq!(ctx.safepoint_gc_cycles(), 1);
    assert_eq!(ctx.fault(), JitFaultKind::None);

    // Null dereference guard via LoadFieldI32 on ConstNull -> NullReference (code 540).
    let null_fn = IrFunction {
        name: String::from("DerefNull"),
        params: Vec::new(),
        return_type: Some(IrType::I32),
        locals: Vec::new(),
        value_types: vec![IrType::GC_REF, IrType::I32],
        blocks: vec![BasicBlock {
            id: BlockId(0),
            il_start_offset: 0,
            instructions: vec![
                IrInst::ConstNull { dst: ValueId(0) },
                IrInst::LoadFieldI32 {
                    dst: ValueId(1),
                    object: ValueId(0),
                    field_slot: 0,
                },
            ],
            terminator: Terminator::Ret(Some((ValueId(1), IrType::I32))),
        }],
        safepoints: Vec::new(),
    };
    let compiled_null = engine.compile_ir_function(&null_fn)?;
    let mut ctx2 = JitRuntimeContext::new(&mut heap, &mut statics, &[], &[]);
    let err = compiled_null
        .invoke_with_context(&[], &mut ctx2)
        .err()
        .ok_or_else(|| ForgeError::runtime(799, "expected NullReference fault"))?;
    assert_eq!(err.code().number(), 540);
    assert_eq!(ctx2.fault(), JitFaultKind::NullReference);
    assert_eq!(ctx2.jit_exceptions_unwound(), 1);
    Ok(())
}

#[test]
fn verifies_tier2_x64_immediate_and_shift_encodings() -> Result<()> {
    let mut asm = Assembler::new();
    asm.add_ri32(Reg::R12, 1); // 41 83 C4 01
    asm.sub_ri32(Reg::Rbx, 2); // 83 EB 02
    asm.and_ri32(Reg::Rax, 0x7F); // 83 E0 7F
    asm.or_ri64(Reg::R13, 4); // 49 83 CD 04
    asm.xor_ri32(Reg::Rcx, 1); // 83 F1 01
    asm.imul_rri64(Reg::Rax, Reg::Rcx, 3); // 48 6B C1 03
    asm.shl_ri32(Reg::Rax, 1); // D1 E0
    asm.shl_ri64(Reg::Rax, 3); // 48 C1 E0 03
    asm.sar_ri64(Reg::R9, 1); // 49 D1 F9
    asm.shr_ri32(Reg::Rax, 4); // C1 E8 04
    asm.ret(); // C3

    let bytes = asm.finish()?;
    assert_eq!(
        bytes,
        vec![
            0x41, 0x83, 0xC4, 0x01, // add r12d, 1
            0x83, 0xEB, 0x02, // sub ebx, 2
            0x83, 0xE0, 0x7F, // and eax, 0x7F
            0x49, 0x83, 0xCD, 0x04, // or r13, 4
            0x83, 0xF1, 0x01, // xor ecx, 1
            0x48, 0x6B, 0xC1, 0x03, // imul rax, rcx, 3
            0xD1, 0xE0, // shl eax, 1
            0x48, 0xC1, 0xE0, 0x03, // shl rax, 3
            0x49, 0xD1, 0xF9, // sar r9, 1
            0xC1, 0xE8, 0x04, // shr eax, 4
            0xC3, // ret
        ]
    );
    Ok(())
}

#[test]
#[allow(clippy::too_many_lines)]
fn tier2_regalloc_assigns_nonvol_for_hot_loop_and_spills_gc_refs() -> Result<()> {
    use crate::{SlotLocation, ValueLocation, allocate_registers};

    let func = IrFunction {
        name: String::from("LoopWithGcSlot"),
        params: vec![IrType::I32, IrType::GC_REF],
        return_type: Some(IrType::I32),
        locals: vec![IrType::I32, IrType::I32, IrType::GC_REF],
        value_types: vec![
            IrType::I32,    // v0: 0
            IrType::I32,    // v1: 1
            IrType::I32,    // v2: i
            IrType::I32,    // v3: n
            IrType::I32,    // v4: acc
            IrType::I32,    // v5: acc + i
            IrType::I32,    // v6: i + 1
            IrType::I32,    // v7: final acc
            IrType::GC_REF, // v8: gc param load
        ],
        blocks: vec![
            BasicBlock {
                id: BlockId(0),
                il_start_offset: 0,
                instructions: vec![
                    IrInst::LoadArg {
                        dst: ValueId(8),
                        index: 1,
                        ty: IrType::GC_REF,
                    },
                    IrInst::StoreLocal {
                        index: 2,
                        value: ValueId(8),
                        ty: IrType::GC_REF,
                    },
                    IrInst::ConstI32 {
                        dst: ValueId(0),
                        value: 0,
                    },
                    IrInst::StoreLocal {
                        index: 0,
                        value: ValueId(0),
                        ty: IrType::I32,
                    },
                    IrInst::ConstI32 {
                        dst: ValueId(1),
                        value: 1,
                    },
                    IrInst::StoreLocal {
                        index: 1,
                        value: ValueId(1),
                        ty: IrType::I32,
                    },
                ],
                terminator: Terminator::Br { target: BlockId(1) },
            },
            BasicBlock {
                id: BlockId(1),
                il_start_offset: 8,
                instructions: vec![
                    IrInst::LoadLocal {
                        dst: ValueId(2),
                        index: 1,
                        ty: IrType::I32,
                    },
                    IrInst::LoadArg {
                        dst: ValueId(3),
                        index: 0,
                        ty: IrType::I32,
                    },
                ],
                terminator: Terminator::CondBr {
                    kind: CondBranchKind::Bgt,
                    lhs: ValueId(2),
                    rhs: ValueId(3),
                    operand_ty: IrType::I32,
                    target: BlockId(3),
                    fallthrough: BlockId(2),
                },
            },
            BasicBlock {
                id: BlockId(2),
                il_start_offset: 16,
                instructions: vec![
                    IrInst::LoadLocal {
                        dst: ValueId(4),
                        index: 0,
                        ty: IrType::I32,
                    },
                    IrInst::Add {
                        dst: ValueId(5),
                        lhs: ValueId(4),
                        rhs: ValueId(2),
                        ty: IrType::I32,
                    },
                    IrInst::StoreLocal {
                        index: 0,
                        value: ValueId(5),
                        ty: IrType::I32,
                    },
                    IrInst::Add {
                        dst: ValueId(6),
                        lhs: ValueId(2),
                        rhs: ValueId(1),
                        ty: IrType::I32,
                    },
                    IrInst::StoreLocal {
                        index: 1,
                        value: ValueId(6),
                        ty: IrType::I32,
                    },
                    IrInst::SafepointPoll {
                        id: SafepointId(0),
                        live_gc_slots: vec![2],
                    },
                ],
                terminator: Terminator::Br { target: BlockId(1) },
            },
            BasicBlock {
                id: BlockId(3),
                il_start_offset: 28,
                instructions: vec![IrInst::LoadLocal {
                    dst: ValueId(7),
                    index: 0,
                    ty: IrType::I32,
                }],
                terminator: Terminator::Ret(Some((ValueId(7), IrType::I32))),
            },
        ],
        safepoints: vec![SafepointMetadata {
            id: SafepointId(0),
            block: BlockId(2),
            il_offset: 24,
            live_gc_slots: vec![2],
        }],
    };
    func.validate()?;

    let plan = allocate_registers(&func, true);
    assert!(plan.registers_allocated >= 3);
    assert!(matches!(plan.param_locs[0], SlotLocation::Reg(_)));
    assert_eq!(plan.param_locs[1], SlotLocation::Stack);
    assert!(matches!(plan.local_locs[0], SlotLocation::Reg(_)));
    assert!(matches!(plan.local_locs[1], SlotLocation::Reg(_)));
    assert_eq!(plan.local_locs[2], SlotLocation::Stack);
    assert_eq!(plan.value_locs[8], ValueLocation::Stack);
    Ok(())
}

#[test]
fn tier2_compiles_cil_loop_smaller_than_tier1_with_seh_lifecycle() -> Result<()> {
    use crate::{JitCompiler, OptLevel};

    // Real CIL for: int acc = 0; while (n > 0) { acc += (n * 4) + 0; n -= 1; } return acc;
    // 00: ldc.i4.0 (0x16)
    // 01: stloc.0  (0x0A)
    // 02: ldarg.0  (0x02)         <-- loop header
    // 03: ldc.i4.0 (0x16)
    // 04: ble.s +15 (0x31, 0x0F)  --> target = 0x06 + 15 = 0x15
    // 06: ldloc.0  (0x06)
    // 07: ldarg.0  (0x02)
    // 08: ldc.i4.4 (0x1A)
    // 09: mul      (0x5A)
    // 0A: ldc.i4.0 (0x16)
    // 0B: add      (0x58)
    // 0C: add      (0x58)
    // 0D: stloc.0  (0x0A)
    // 0E: ldarg.0  (0x02)
    // 0F: ldc.i4.1 (0x17)
    // 10: sub      (0x59)
    // 11: starg.s 0 (0x10, 0x00)
    // 13: br.s -19 (0x2B, 0xED)   --> target = 0x15 - 19 = 0x02
    // 15: ldloc.0  (0x06)
    // 16: ret      (0x2A)
    let cil: &[u8] = &[
        0x16, 0x0A, 0x02, 0x16, 0x31, 0x0F, 0x06, 0x02, 0x1A, 0x5A, 0x16, 0x58, 0x58, 0x0A, 0x02,
        0x17, 0x59, 0x10, 0x00, 0x2B, 0xED, 0x06, 0x2A,
    ];
    let decoded = CilDecoder::decode_all(cil)?;
    let ir_fn = lower_cil_instructions(
        "SumScaledDown",
        vec![IrType::I32],
        Some(IrType::I32),
        vec![IrType::I32],
        &decoded,
        &HashMap::new(),
    )?
    .as_lowered()
    .cloned()
    .ok_or_else(|| ForgeError::runtime(799, "expected eligible IR"))?;

    let ir_mod = IrModule {
        functions: vec![ir_fn.clone()],
        entry_index: 0,
        method_tokens: Vec::new(),
        static_fields: Vec::new(),
    };
    let art_t1 = JitCompiler::compile_with_level(&ir_mod, 0, OptLevel::Tier1Baseline)?;
    let art_t2 = JitCompiler::compile_with_level(&ir_mod, 0, OptLevel::Tier2Optimizing)?;
    assert_eq!(art_t1.opt_level, OptLevel::Tier1Baseline);
    assert_eq!(art_t2.opt_level, OptLevel::Tier2Optimizing);
    assert!(art_t2.registers_allocated > 0);
    assert!(art_t2.opt_stats.total_optimizations() > 0);
    assert!(
        art_t2.machine_code.len() < art_t1.machine_code.len(),
        "expected Tier 2 code ({}B) to be smaller than Tier 1 ({}B)",
        art_t2.machine_code.len(),
        art_t1.machine_code.len()
    );

    let mut engine = JitExecutionEngine::new();
    let (m1, r1) = engine.compile_ir_function_with_level(&ir_fn, OptLevel::Tier1Baseline)?;
    let (m2, r2) = engine.compile_ir_function_with_level(&ir_fn, OptLevel::Tier2Optimizing)?;

    assert!(r1.unwind_entry_verified);
    assert!(r2.unwind_entry_verified);
    assert!(r2.registers_allocated > 0);
    assert!(r2.code_size_bytes < r1.code_size_bytes);
    assert!(m2.is_execute_read_only()?);

    for n in [0, 1, 5, 10, 100, 1000] {
        let expected = 4 * (n * (n + 1) / 2);
        let v1 = m1.invoke_i32_1(n)?;
        let v2 = m2.invoke_i32_1(n)?;
        assert_eq!(v1, expected);
        assert_eq!(v2, expected);
    }

    // Verify Windows OS RtlLookupFunctionEntry lifecycle: true while alive -> Drop -> false!
    let addr = m2.code_addr();
    assert!(forge_windows::verify_unwind_entry_registered(addr));
    drop(m2);
    assert!(!forge_windows::verify_unwind_entry_registered(addr));
    Ok(())
}

#[test]
#[allow(clippy::too_many_lines)]
fn tier2_recursion_and_guarded_div_zero_parity_with_tier1() -> Result<()> {
    use crate::OptLevel;

    // Recursive Fib(n) in IR: if (n <= 1) return n; return Fib(n-1) + Fib(n-2);
    let fib_fn = IrFunction {
        name: String::from("RecFib"),
        params: vec![IrType::I32],
        return_type: Some(IrType::I32),
        locals: Vec::new(),
        value_types: vec![
            IrType::I32, // v0: n
            IrType::I32, // v1: 1
            IrType::I32, // v2: n - 1
            IrType::I32, // v3: Fib(n - 1)
            IrType::I32, // v4: 2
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
                        dst: ValueId(2),
                        lhs: ValueId(0),
                        rhs: ValueId(1),
                        ty: IrType::I32,
                    },
                    IrInst::Call {
                        dst: Some(ValueId(3)),
                        callee_index: 0,
                        args: vec![ValueId(2)],
                        return_type: Some(IrType::I32),
                    },
                    IrInst::ConstI32 {
                        dst: ValueId(4),
                        value: 2,
                    },
                    IrInst::Sub {
                        dst: ValueId(5),
                        lhs: ValueId(0),
                        rhs: ValueId(4),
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
                        lhs: ValueId(3),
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
    let (fib_t1, _) = engine.compile_ir_function_with_level(&fib_fn, OptLevel::Tier1Baseline)?;
    let (fib_t2, fib_report) =
        engine.compile_ir_function_with_level(&fib_fn, OptLevel::Tier2Optimizing)?;
    assert!(fib_report.registers_allocated > 0);
    assert!(fib_report.unwind_entry_verified);
    for (n, expected) in [(0, 0), (1, 1), (2, 1), (10, 55), (18, 2584)] {
        assert_eq!(fib_t1.invoke_i32_1(n)?, expected);
        assert_eq!(fib_t2.invoke_i32_1(n)?, expected);
    }

    // Guarded divide-by-zero and MIN / -1 overflow in Tier 2.
    let div_fn = IrFunction {
        name: String::from("GuardedDiv"),
        params: vec![IrType::I32, IrType::I32],
        return_type: Some(IrType::I32),
        locals: Vec::new(),
        value_types: vec![IrType::I32, IrType::I32, IrType::I32],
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
                IrInst::Div {
                    dst: ValueId(2),
                    lhs: ValueId(0),
                    rhs: ValueId(1),
                    ty: IrType::I32,
                },
            ],
            terminator: Terminator::Ret(Some((ValueId(2), IrType::I32))),
        }],
        safepoints: Vec::new(),
    };
    let (div_mod, div_report) =
        engine.compile_ir_function_with_level(&div_fn, OptLevel::Tier2Optimizing)?;
    assert!(div_report.unwind_entry_verified);
    assert_eq!(div_mod.invoke_i32_2(42, 6)?, 7);
    let dz_err = div_mod
        .invoke_i32_2(42, 0)
        .err()
        .ok_or_else(|| ForgeError::runtime(799, "expected divide-by-zero"))?;
    assert_eq!(dz_err.code().number(), 522);
    let ovf_err = div_mod
        .invoke_i32_2(i32::MIN, -1)
        .err()
        .ok_or_else(|| ForgeError::runtime(799, "expected overflow"))?;
    assert_eq!(ovf_err.code().number(), 523);
    assert_eq!(div_mod.invoke_i32_2(-100, 3)?, -33);
    Ok(())
}

#[test]
fn tier2_gc_array_allocation_and_safepoint_gc_safety() -> Result<()> {
    use forge_cts::StaticStorage;
    use forge_gc::{GcHeap, GcPolicy};

    use crate::{JitFaultKind, JitRuntimeContext, OptLevel};

    // Allocates int[len], stores 11 at [0], triggers forced GC safepoint poll, reads back [0] + len.
    let arr_fn = IrFunction {
        name: String::from("Tier2ArraySafepoint"),
        params: vec![IrType::I32],
        return_type: Some(IrType::I32),
        locals: vec![IrType::GC_REF],
        value_types: vec![
            IrType::I32,    // v0: len
            IrType::GC_REF, // v1: arr
            IrType::I32,    // v2: 0
            IrType::I32,    // v3: 11
            IrType::GC_REF, // v4: loaded arr
            IrType::I32,    // v5: arr[0]
            IrType::I32,    // v6: arr.Length
            IrType::I32,    // v7: arr[0] + arr.Length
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
                IrInst::AllocArrayI32 {
                    dst: ValueId(1),
                    length: ValueId(0),
                },
                IrInst::StoreLocal {
                    index: 0,
                    value: ValueId(1),
                    ty: IrType::GC_REF,
                },
                IrInst::ConstI32 {
                    dst: ValueId(2),
                    value: 0,
                },
                IrInst::ConstI32 {
                    dst: ValueId(3),
                    value: 11,
                },
                IrInst::StoreArrayElemI32 {
                    array: ValueId(1),
                    index: ValueId(2),
                    value: ValueId(3),
                },
                IrInst::SafepointPoll {
                    id: SafepointId(0),
                    live_gc_slots: vec![0],
                },
                IrInst::LoadLocal {
                    dst: ValueId(4),
                    index: 0,
                    ty: IrType::GC_REF,
                },
                IrInst::LoadArrayElemI32 {
                    dst: ValueId(5),
                    array: ValueId(4),
                    index: ValueId(2),
                },
                IrInst::LoadArrayLen {
                    dst: ValueId(6),
                    array: ValueId(4),
                },
                IrInst::Add {
                    dst: ValueId(7),
                    lhs: ValueId(5),
                    rhs: ValueId(6),
                    ty: IrType::I32,
                },
            ],
            terminator: Terminator::Ret(Some((ValueId(7), IrType::I32))),
        }],
        safepoints: vec![SafepointMetadata {
            id: SafepointId(0),
            block: BlockId(0),
            il_offset: 12,
            live_gc_slots: vec![0],
        }],
    };

    let mut engine = JitExecutionEngine::new();
    let (compiled, report) =
        engine.compile_ir_function_with_level(&arr_fn, OptLevel::Tier2Optimizing)?;
    assert!(report.unwind_entry_verified);
    assert!(report.registers_allocated > 0);
    assert!(compiled.is_execute_read_only()?);

    let mut heap = GcHeap::new(GcPolicy::new().with_collection_threshold(None));
    let mut statics = StaticStorage::default();
    let mut ctx =
        JitRuntimeContext::new(&mut heap, &mut statics, &[], &[]).with_force_collect_once(true);
    let ret = compiled.invoke_with_context(&[JitValue::I32(8)], &mut ctx)?;
    assert_eq!(ret, Some(JitValue::I32(19)));
    assert_eq!(ctx.jit_allocations(), 1);
    assert_eq!(ctx.safepoint_gc_cycles(), 1);
    assert_eq!(ctx.fault(), JitFaultKind::None);
    Ok(())
}

#[test]
#[allow(clippy::too_many_lines)]
fn shadow_root_stack_preserves_outer_frame_roots_across_sparse_inner_calls() -> Result<()> {
    use forge_cts::StaticStorage;
    use forge_gc::{GcHeap, GcPolicy, TypeId};

    use crate::{JitRuntimeContext, OptLevel};

    // 1. Direct unit regression for JitRuntimeContext::push_frame_roots / pop_frame_roots:
    //    Outer pushes 1 live root; inner pushes 0 non-null roots (simulating null slots filtered
    //    out by decode_raw_roots) and pops; outer root MUST survive forced GC while unrooted
    //    garbage is reclaimed.
    let mut heap = GcHeap::new(GcPolicy::new().with_collection_threshold(None));
    let outer_live = heap.alloc_instance(TypeId::OBJECT, Vec::new())?;
    let garbage = heap.alloc_instance(TypeId::OBJECT, Vec::new())?;
    let mut statics = StaticStorage::default();
    {
        let mut ctx =
            JitRuntimeContext::new(&mut heap, &mut statics, &[], &[]).with_force_collect_once(true);
        ctx.push_frame_roots(&[outer_live]);
        ctx.push_frame_roots(&[]);
        ctx.pop_frame_roots();
        ctx.poll_safepoint(&[])?;
        assert_eq!(ctx.safepoint_gc_cycles(), 1);
        ctx.pop_frame_roots();
    }
    assert!(
        heap.is_live(outer_live),
        "outer frame GC root must not be over-popped by inner frame with null slots"
    );
    assert!(
        !heap.is_live(garbage),
        "unrooted garbage should be reclaimed during safepoint GC"
    );

    // 2. End-to-end nested JIT-to-JIT regression across BOTH Tier 1 and Tier 2:
    //    Outer allocates `arr` (length 4, arr[0] = 77), calls Inner while `arr` is live;
    //    Inner has 3 null GC locals + calls Leaf (triggering push_roots with nulls + pop_roots)
    //    then allocates garbage array forcing GC; Outer reads back arr[0] + arr.Length == 81.
    let leaf_fn = IrFunction {
        name: String::from("Leaf"),
        params: vec![IrType::I32],
        return_type: Some(IrType::I32),
        locals: Vec::new(),
        value_types: vec![IrType::I32],
        blocks: vec![BasicBlock {
            id: BlockId(0),
            il_start_offset: 0,
            instructions: vec![IrInst::LoadArg {
                dst: ValueId(0),
                index: 0,
                ty: IrType::I32,
            }],
            terminator: Terminator::Ret(Some((ValueId(0), IrType::I32))),
        }],
        safepoints: Vec::new(),
    };
    let inner_fn = IrFunction {
        name: String::from("Inner"),
        params: vec![IrType::I32],
        return_type: Some(IrType::I32),
        locals: vec![IrType::GC_REF, IrType::GC_REF, IrType::GC_REF],
        value_types: vec![
            IrType::I32,    // v0: arg
            IrType::I32,    // v1: leaf ret
            IrType::GC_REF, // v2: temp garbage array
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
                IrInst::Call {
                    dst: Some(ValueId(1)),
                    callee_index: 2,
                    args: vec![ValueId(0)],
                    return_type: Some(IrType::I32),
                },
                IrInst::AllocArrayI32 {
                    dst: ValueId(2),
                    length: ValueId(1),
                },
            ],
            terminator: Terminator::Ret(Some((ValueId(1), IrType::I32))),
        }],
        safepoints: Vec::new(),
    };
    let outer_fn = IrFunction {
        name: String::from("Outer"),
        params: Vec::new(),
        return_type: Some(IrType::I32),
        locals: vec![IrType::GC_REF],
        value_types: vec![
            IrType::I32,    // v0: 4
            IrType::GC_REF, // v1: arr
            IrType::I32,    // v2: 0
            IrType::I32,    // v3: 77
            IrType::I32,    // v4: inner ret
            IrType::GC_REF, // v5: reloaded arr
            IrType::I32,    // v6: arr[0]
            IrType::I32,    // v7: arr.Length
            IrType::I32,    // v8: sum
        ],
        blocks: vec![BasicBlock {
            id: BlockId(0),
            il_start_offset: 0,
            instructions: vec![
                IrInst::ConstI32 {
                    dst: ValueId(0),
                    value: 4,
                },
                IrInst::AllocArrayI32 {
                    dst: ValueId(1),
                    length: ValueId(0),
                },
                IrInst::StoreLocal {
                    index: 0,
                    value: ValueId(1),
                    ty: IrType::GC_REF,
                },
                IrInst::ConstI32 {
                    dst: ValueId(2),
                    value: 0,
                },
                IrInst::ConstI32 {
                    dst: ValueId(3),
                    value: 77,
                },
                IrInst::StoreArrayElemI32 {
                    array: ValueId(1),
                    index: ValueId(2),
                    value: ValueId(3),
                },
                IrInst::Call {
                    dst: Some(ValueId(4)),
                    callee_index: 1,
                    args: vec![ValueId(0)],
                    return_type: Some(IrType::I32),
                },
                IrInst::LoadLocal {
                    dst: ValueId(5),
                    index: 0,
                    ty: IrType::GC_REF,
                },
                IrInst::LoadArrayElemI32 {
                    dst: ValueId(6),
                    array: ValueId(5),
                    index: ValueId(2),
                },
                IrInst::LoadArrayLen {
                    dst: ValueId(7),
                    array: ValueId(5),
                },
                IrInst::Add {
                    dst: ValueId(8),
                    lhs: ValueId(6),
                    rhs: ValueId(7),
                    ty: IrType::I32,
                },
            ],
            terminator: Terminator::Ret(Some((ValueId(8), IrType::I32))),
        }],
        safepoints: Vec::new(),
    };

    let module = IrModule {
        functions: vec![outer_fn, inner_fn, leaf_fn],
        entry_index: 0,
        method_tokens: Vec::new(),
        static_fields: Vec::new(),
    };

    for level in [OptLevel::Tier1Baseline, OptLevel::Tier2Optimizing] {
        let mut engine = JitExecutionEngine::new();
        let (compiled, report) = engine.compile_ir_module_with_level(&module, level)?;
        assert!(report.unwind_entry_verified);

        let mut mod_heap = GcHeap::new(GcPolicy::new().with_collection_threshold(Some(1)));
        let mut mod_statics = StaticStorage::default();
        let mut ctx = JitRuntimeContext::new(&mut mod_heap, &mut mod_statics, &[], &[]);
        let ret = compiled.invoke_with_context(&[], &mut ctx)?;
        assert_eq!(ret, Some(JitValue::I32(81)), "level={level:?}");
        assert!(ctx.safepoint_gc_cycles() >= 1, "level={level:?}");
    }
    Ok(())
}

#[test]
fn verifies_sse2_x64_encodings_and_uwop_save_xmm128() -> Result<()> {
    use crate::x64::Xmm;

    let mut asm = Assembler::new();
    asm.addsd(Xmm::Xmm0, Xmm::Xmm1); // F2 0F 58 C1
    asm.subss(Xmm::Xmm2, Xmm::Xmm3); // F3 0F 5C D3
    asm.mulsd(Xmm::Xmm6, Xmm::Xmm7); // F2 0F 59 F7
    asm.divsd(Xmm::Xmm8, Xmm::Xmm9); // F2 45 0F 5E C1
    asm.sqrtsd(Xmm::Xmm0, Xmm::Xmm6); // F2 0F 51 C6
    asm.ucomisd(Xmm::Xmm0, Xmm::Xmm1); // 66 0F 2E C1
    asm.movaps_mr(Reg::Rsp, 32, Xmm::Xmm6); // 0F 29 74 24 20
    asm.movaps_rm(Xmm::Xmm6, Reg::Rsp, 32); // 0F 28 74 24 20
    asm.ret();

    let bytes = asm.finish()?;
    assert_eq!(
        bytes,
        vec![
            0xF2, 0x0F, 0x58, 0xC1, // addsd xmm0, xmm1
            0xF3, 0x0F, 0x5C, 0xD3, // subss xmm2, xmm3
            0xF2, 0x0F, 0x59, 0xF7, // mulsd xmm6, xmm7
            0xF2, 0x45, 0x0F, 0x5E, 0xC1, // divsd xmm8, xmm9
            0xF2, 0x0F, 0x51, 0xC6, // sqrtsd xmm0, xmm6
            0x66, 0x0F, 0x2E, 0xC1, // ucomisd xmm0, xmm1
            0x0F, 0x29, 0x74, 0x24, 0x20, // movaps [rsp+32], xmm6
            0x0F, 0x28, 0x74, 0x24, 0x20, // movaps xmm6, [rsp+32]
            0xC3, // ret
        ]
    );

    // Verify PE32+ UWOP_SAVE_XMM128 (op = 8, 2 slots: code + offset/16).
    let mut b = UnwindInfoBuilder::new();
    b.push_op(UnwindOp::PushNonVol {
        prolog_offset: 1,
        reg: Reg::Rbp,
    });
    b.push_op(UnwindOp::AllocStack {
        prolog_offset: 5,
        size: 64,
    });
    b.push_op(UnwindOp::SaveXmm128 {
        prolog_offset: 10,
        xmm: Xmm::Xmm6,
        offset: 32,
    });
    let unwind_bytes = b.build(10)?;
    // CountOfCodes = 4 (2 for SaveXmm128 + 1 for AllocStack + 1 for PushNonVol).
    assert_eq!(unwind_bytes[2], 4);
    // First code in descending order: SaveXmm128 at off=10, op=8 | (6<<4) = 0x68, scaled=32/16=2
    assert_eq!(unwind_bytes[4..8], [10, 0x68, 2, 0]);
    assert_eq!(unwind_bytes.len() % 4, 0);
    Ok(())
}

#[test]
#[allow(clippy::too_many_lines)]
fn executes_tier1_and_tier2_sse2_float_double_nan_frem_and_arrays() -> Result<()> {
    use forge_cts::StaticStorage;
    use forge_gc::{GcHeap, GcPolicy};

    use crate::{JitRuntimeContext, OptLevel};

    // Hot double loop: allocates double[n], fills a[i] = sqrt(abs(x + i)), sums + rem(sum, y).
    let func = IrFunction {
        name: String::from("HotFloatLoop"),
        params: vec![IrType::I32, IrType::F64, IrType::F64],
        return_type: Some(IrType::F64),
        locals: vec![IrType::GC_REF, IrType::I32, IrType::F64],
        value_types: vec![
            IrType::I32,    // v0: n
            IrType::GC_REF, // v1: arr
            IrType::I32,    // v2: 0
            IrType::F64,    // v3: 0.0
            IrType::I32,    // v4: i
            IrType::I32,    // v5: n (header)
            IrType::F64,    // v6: (double)i
            IrType::F64,    // v7: x
            IrType::F64,    // v8: x + i
            IrType::F64,    // v9: abs(x + i)
            IrType::F64,    // v10: sqrt(abs(x + i))
            IrType::GC_REF, // v11: arr
            IrType::F64,    // v12: loaded elem
            IrType::F64,    // v13: acc
            IrType::F64,    // v14: acc + elem
            IrType::I32,    // v15: 1
            IrType::I32,    // v16: i + 1
            IrType::F64,    // v17: final acc
            IrType::F64,    // v18: y
            IrType::F64,    // v19: rem(acc, y)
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
                    IrInst::AllocArrayF64 {
                        dst: ValueId(1),
                        length: ValueId(0),
                    },
                    IrInst::StoreLocal {
                        index: 0,
                        value: ValueId(1),
                        ty: IrType::GC_REF,
                    },
                    IrInst::ConstI32 {
                        dst: ValueId(2),
                        value: 0,
                    },
                    IrInst::StoreLocal {
                        index: 1,
                        value: ValueId(2),
                        ty: IrType::I32,
                    },
                    IrInst::ConstF64 {
                        dst: ValueId(3),
                        bits: 0.0f64.to_bits(),
                    },
                    IrInst::StoreLocal {
                        index: 2,
                        value: ValueId(3),
                        ty: IrType::F64,
                    },
                ],
                terminator: Terminator::Br { target: BlockId(1) },
            },
            BasicBlock {
                id: BlockId(1),
                il_start_offset: 10,
                instructions: vec![
                    IrInst::LoadLocal {
                        dst: ValueId(4),
                        index: 1,
                        ty: IrType::I32,
                    },
                    IrInst::LoadArg {
                        dst: ValueId(5),
                        index: 0,
                        ty: IrType::I32,
                    },
                ],
                terminator: Terminator::CondBr {
                    kind: CondBranchKind::Bge,
                    lhs: ValueId(4),
                    rhs: ValueId(5),
                    operand_ty: IrType::I32,
                    target: BlockId(3),
                    fallthrough: BlockId(2),
                },
            },
            BasicBlock {
                id: BlockId(2),
                il_start_offset: 20,
                instructions: vec![
                    IrInst::ConvR8 {
                        dst: ValueId(6),
                        src: ValueId(4),
                        src_ty: IrType::I32,
                    },
                    IrInst::LoadArg {
                        dst: ValueId(7),
                        index: 1,
                        ty: IrType::F64,
                    },
                    IrInst::Add {
                        dst: ValueId(8),
                        lhs: ValueId(7),
                        rhs: ValueId(6),
                        ty: IrType::F64,
                    },
                    IrInst::FAbs {
                        dst: ValueId(9),
                        src: ValueId(8),
                        ty: IrType::F64,
                    },
                    IrInst::Sqrt {
                        dst: ValueId(10),
                        src: ValueId(9),
                        ty: IrType::F64,
                    },
                    IrInst::LoadLocal {
                        dst: ValueId(11),
                        index: 0,
                        ty: IrType::GC_REF,
                    },
                    IrInst::StoreArrayElemF64 {
                        array: ValueId(11),
                        index: ValueId(4),
                        value: ValueId(10),
                    },
                    IrInst::LoadArrayElemF64 {
                        dst: ValueId(12),
                        array: ValueId(11),
                        index: ValueId(4),
                    },
                    IrInst::LoadLocal {
                        dst: ValueId(13),
                        index: 2,
                        ty: IrType::F64,
                    },
                    IrInst::Add {
                        dst: ValueId(14),
                        lhs: ValueId(13),
                        rhs: ValueId(12),
                        ty: IrType::F64,
                    },
                    IrInst::StoreLocal {
                        index: 2,
                        value: ValueId(14),
                        ty: IrType::F64,
                    },
                    IrInst::ConstI32 {
                        dst: ValueId(15),
                        value: 1,
                    },
                    IrInst::Add {
                        dst: ValueId(16),
                        lhs: ValueId(4),
                        rhs: ValueId(15),
                        ty: IrType::I32,
                    },
                    IrInst::StoreLocal {
                        index: 1,
                        value: ValueId(16),
                        ty: IrType::I32,
                    },
                    IrInst::SafepointPoll {
                        id: SafepointId(0),
                        live_gc_slots: vec![0],
                    },
                ],
                terminator: Terminator::Br { target: BlockId(1) },
            },
            BasicBlock {
                id: BlockId(3),
                il_start_offset: 40,
                instructions: vec![
                    IrInst::LoadLocal {
                        dst: ValueId(17),
                        index: 2,
                        ty: IrType::F64,
                    },
                    IrInst::LoadArg {
                        dst: ValueId(18),
                        index: 2,
                        ty: IrType::F64,
                    },
                    IrInst::Rem {
                        dst: ValueId(19),
                        lhs: ValueId(17),
                        rhs: ValueId(18),
                        ty: IrType::F64,
                    },
                ],
                terminator: Terminator::Ret(Some((ValueId(19), IrType::F64))),
            },
        ],
        safepoints: vec![SafepointMetadata {
            id: SafepointId(0),
            block: BlockId(2),
            il_offset: 38,
            live_gc_slots: vec![0],
        }],
    };

    let module = IrModule {
        functions: vec![func],
        entry_index: 0,
        method_tokens: Vec::new(),
        static_fields: Vec::new(),
    };

    let mut expected = 0.0f64;
    for i in 0..16 {
        expected += (-3.25f64 + f64::from(i)).abs().sqrt();
    }
    expected %= 2.5f64;

    for level in [OptLevel::Tier1Baseline, OptLevel::Tier2Optimizing] {
        let mut engine = JitExecutionEngine::new();
        let (compiled, report) = engine.compile_ir_module_with_level(&module, level)?;
        assert!(compiled.is_execute_read_only()?);
        assert!(report.unwind_entry_verified);
        if level == OptLevel::Tier2Optimizing {
            assert!(
                report.registers_allocated > 0,
                "Tier 2 must allocate registers on hot float loop"
            );
        }

        let mut heap = GcHeap::new(GcPolicy::new().with_collection_threshold(Some(1)));
        let mut statics = StaticStorage::default();
        let mut ctx =
            JitRuntimeContext::new(&mut heap, &mut statics, &[], &[]).with_force_collect_once(true);
        let ret = compiled.invoke_with_context(
            &[
                JitValue::I32(16),
                JitValue::from_f64(-3.25),
                JitValue::from_f64(2.5),
            ],
            &mut ctx,
        )?;
        assert_eq!(ret, Some(JitValue::from_f64(expected)), "level={level:?}");
    }

    // Verify NaN ordered vs unordered comparison semantics in both Tier 1 and Tier 2.
    let nan_cmp_fn = IrFunction {
        name: String::from("NanCompareBits"),
        params: vec![IrType::F64, IrType::F64],
        return_type: Some(IrType::I32),
        locals: Vec::new(),
        value_types: vec![
            IrType::F64, // v0: a
            IrType::F64, // v1: b
            IrType::I32, // v2: ceq
            IrType::I32, // v3: clt
            IrType::I32, // v4: clt.un
            IrType::I32, // v5: cgt
            IrType::I32, // v6: cgt.un
            IrType::I32, // v7..v14: bitmask combine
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
                    ty: IrType::F64,
                },
                IrInst::LoadArg {
                    dst: ValueId(1),
                    index: 1,
                    ty: IrType::F64,
                },
                IrInst::Ceq {
                    dst: ValueId(2),
                    lhs: ValueId(0),
                    rhs: ValueId(1),
                    operand_ty: IrType::F64,
                },
                IrInst::Clt {
                    dst: ValueId(3),
                    lhs: ValueId(0),
                    rhs: ValueId(1),
                    operand_ty: IrType::F64,
                },
                IrInst::CltUn {
                    dst: ValueId(4),
                    lhs: ValueId(0),
                    rhs: ValueId(1),
                    operand_ty: IrType::F64,
                },
                IrInst::Cgt {
                    dst: ValueId(5),
                    lhs: ValueId(0),
                    rhs: ValueId(1),
                    operand_ty: IrType::F64,
                },
                IrInst::CgtUn {
                    dst: ValueId(6),
                    lhs: ValueId(0),
                    rhs: ValueId(1),
                    operand_ty: IrType::F64,
                },
                IrInst::ConstI32 {
                    dst: ValueId(7),
                    value: 1,
                },
                IrInst::Shl {
                    dst: ValueId(8),
                    lhs: ValueId(3),
                    rhs: ValueId(7),
                    ty: IrType::I32,
                },
                IrInst::Or {
                    dst: ValueId(9),
                    lhs: ValueId(2),
                    rhs: ValueId(8),
                    ty: IrType::I32,
                },
                IrInst::ConstI32 {
                    dst: ValueId(10),
                    value: 2,
                },
                IrInst::Shl {
                    dst: ValueId(11),
                    lhs: ValueId(4),
                    rhs: ValueId(10),
                    ty: IrType::I32,
                },
                IrInst::Or {
                    dst: ValueId(12),
                    lhs: ValueId(9),
                    rhs: ValueId(11),
                    ty: IrType::I32,
                },
                IrInst::ConstI32 {
                    dst: ValueId(13),
                    value: 4,
                },
                IrInst::Shl {
                    dst: ValueId(14),
                    lhs: ValueId(6),
                    rhs: ValueId(13),
                    ty: IrType::I32,
                },
            ],
            terminator: Terminator::Ret(Some((ValueId(12), IrType::I32))),
        }],
        safepoints: Vec::new(),
    };
    let nan_mod = IrModule {
        functions: vec![nan_cmp_fn],
        entry_index: 0,
        method_tokens: Vec::new(),
        static_fields: Vec::new(),
    };
    for level in [OptLevel::Tier1Baseline, OptLevel::Tier2Optimizing] {
        let mut engine = JitExecutionEngine::new();
        let (compiled, report) = engine.compile_ir_module_with_level(&nan_mod, level)?;
        assert!(report.unwind_entry_verified);
        // NaN vs 1.0: ceq=0, clt=0, clt.un=1 => 0b100 = 4!
        assert_eq!(
            compiled.invoke(&[JitValue::from_f64(f64::NAN), JitValue::from_f64(1.0)])?,
            Some(JitValue::I32(4)),
            "NaN ordered/unordered mismatch at {level:?}"
        );
        // -0.0 vs +0.0: ceq=1, clt=0, clt.un=0 => 0b001 = 1!
        assert_eq!(
            compiled.invoke(&[JitValue::from_f64(-0.0), JitValue::from_f64(0.0)])?,
            Some(JitValue::I32(1)),
            "-0.0 == +0.0 mismatch at {level:?}"
        );
        // 1.0 vs 2.0: ceq=0, clt=1, clt.un=1 => 0b110 = 6!
        assert_eq!(
            compiled.invoke(&[JitValue::from_f64(1.0), JitValue::from_f64(2.0)])?,
            Some(JitValue::I32(6)),
            "1.0 < 2.0 mismatch at {level:?}"
        );
    }
    Ok(())
}

#[test]
#[allow(clippy::too_many_lines)]
fn phase16d_sse2_minmax_sqrt_abs_encodings_and_bit_exact_execution() -> Result<()> {
    use crate::OptLevel;
    use crate::x64::Xmm;

    // 1. Verify raw SSE2 x64 instruction byte encodings for sqrtsd, sqrtss, minsd, maxsd,
    //    minss, maxss, andpd, andps, orpd, orps.
    let mut asm = Assembler::new();
    asm.sqrtsd(Xmm::Xmm0, Xmm::Xmm1); // F2 0F 51 C1
    asm.sqrtss(Xmm::Xmm2, Xmm::Xmm3); // F3 0F 51 D3
    asm.minsd(Xmm::Xmm0, Xmm::Xmm1); // F2 0F 5D C1
    asm.maxsd(Xmm::Xmm0, Xmm::Xmm1); // F2 0F 5F C1
    asm.minss(Xmm::Xmm2, Xmm::Xmm3); // F3 0F 5D D3
    asm.maxss(Xmm::Xmm2, Xmm::Xmm3); // F3 0F 5F D3
    asm.andpd(Xmm::Xmm0, Xmm::Xmm1); // 66 0F 54 C1
    asm.andps(Xmm::Xmm0, Xmm::Xmm1); // 0F 54 C1
    asm.orpd(Xmm::Xmm0, Xmm::Xmm1); // 66 0F 56 C1
    asm.orps(Xmm::Xmm0, Xmm::Xmm1); // 0F 56 C1
    let code = asm.finish()?;
    assert_eq!(
        code,
        vec![
            0xF2, 0x0F, 0x51, 0xC1, // sqrtsd xmm0, xmm1
            0xF3, 0x0F, 0x51, 0xD3, // sqrtss xmm2, xmm3
            0xF2, 0x0F, 0x5D, 0xC1, // minsd xmm0, xmm1
            0xF2, 0x0F, 0x5F, 0xC1, // maxsd xmm0, xmm1
            0xF3, 0x0F, 0x5D, 0xD3, // minss xmm2, xmm3
            0xF3, 0x0F, 0x5F, 0xD3, // maxss xmm2, xmm3
            0x66, 0x0F, 0x54, 0xC1, // andpd xmm0, xmm1
            0x0F, 0x54, 0xC1, // andps xmm0, xmm1
            0x66, 0x0F, 0x56, 0xC1, // orpd xmm0, xmm1
            0x0F, 0x56, 0xC1, // orps xmm0, xmm1
        ]
    );

    // 2. Execute FMin/FMax (F64 & F32) across normal, -0.0/+0.0, +/-Inf, and distinct NaNs
    //    at BOTH Tier 1 & Tier 2, verifying 100% bit-exact IEEE-754-2019 / .NET 10 parity!
    let make_minmax_mod = |is_max: bool, ty: IrType| IrModule {
        functions: vec![IrFunction {
            name: String::from(if is_max { "FMaxTest" } else { "FMinTest" }),
            params: vec![ty, ty],
            return_type: Some(ty),
            locals: Vec::new(),
            value_types: vec![ty, ty, ty],
            blocks: vec![BasicBlock {
                id: BlockId(0),
                il_start_offset: 0,
                instructions: vec![
                    IrInst::LoadArg {
                        dst: ValueId(0),
                        index: 0,
                        ty,
                    },
                    IrInst::LoadArg {
                        dst: ValueId(1),
                        index: 1,
                        ty,
                    },
                    if is_max {
                        IrInst::FMax {
                            dst: ValueId(2),
                            lhs: ValueId(0),
                            rhs: ValueId(1),
                            ty,
                        }
                    } else {
                        IrInst::FMin {
                            dst: ValueId(2),
                            lhs: ValueId(0),
                            rhs: ValueId(1),
                            ty,
                        }
                    },
                ],
                terminator: Terminator::Ret(Some((ValueId(2), ty))),
            }],
            safepoints: Vec::new(),
        }],
        entry_index: 0,
        method_tokens: Vec::new(),
        static_fields: Vec::new(),
    };

    let neg_nan_f64: u64 = 0xFFF8_0000_0000_0000; // .NET double.NaN
    let pos_nan_f64: u64 = 0x7FF8_0000_0000_0042; // custom payload qNaN
    let f64_cases: &[(u64, u64, u64, u64)] = &[
        // (a_bits, b_bits, expected_min_bits, expected_max_bits)
        (
            1.5f64.to_bits(),
            3.25f64.to_bits(),
            1.5f64.to_bits(),
            3.25f64.to_bits(),
        ),
        (
            3.25f64.to_bits(),
            1.5f64.to_bits(),
            1.5f64.to_bits(),
            3.25f64.to_bits(),
        ),
        (
            (-0.0f64).to_bits(),
            0.0f64.to_bits(),
            (-0.0f64).to_bits(),
            0.0f64.to_bits(),
        ),
        (
            0.0f64.to_bits(),
            (-0.0f64).to_bits(),
            (-0.0f64).to_bits(),
            0.0f64.to_bits(),
        ),
        (
            f64::NEG_INFINITY.to_bits(),
            f64::INFINITY.to_bits(),
            f64::NEG_INFINITY.to_bits(),
            f64::INFINITY.to_bits(),
        ),
        (neg_nan_f64, 1.0f64.to_bits(), neg_nan_f64, neg_nan_f64),
        (1.0f64.to_bits(), neg_nan_f64, neg_nan_f64, neg_nan_f64),
        (neg_nan_f64, pos_nan_f64, neg_nan_f64, neg_nan_f64),
        (pos_nan_f64, neg_nan_f64, pos_nan_f64, pos_nan_f64),
    ];

    for level in [OptLevel::Tier1Baseline, OptLevel::Tier2Optimizing] {
        let mut engine = JitExecutionEngine::new();
        let (min_m, min_r) =
            engine.compile_ir_module_with_level(&make_minmax_mod(false, IrType::F64), level)?;
        let (max_m, max_r) =
            engine.compile_ir_module_with_level(&make_minmax_mod(true, IrType::F64), level)?;
        assert!(min_r.unwind_entry_verified && max_r.unwind_entry_verified);
        assert!(min_m.is_execute_read_only()? && max_m.is_execute_read_only()?);

        for &(a, b, exp_min, exp_max) in f64_cases {
            assert_eq!(
                min_m.invoke(&[JitValue::F64(a), JitValue::F64(b)])?,
                Some(JitValue::F64(exp_min)),
                "FMin(0x{a:016X}, 0x{b:016X}) mismatch at {level:?}"
            );
            assert_eq!(
                max_m.invoke(&[JitValue::F64(a), JitValue::F64(b)])?,
                Some(JitValue::F64(exp_max)),
                "FMax(0x{a:016X}, 0x{b:016X}) mismatch at {level:?}"
            );
        }

        let (min_f32, _) =
            engine.compile_ir_module_with_level(&make_minmax_mod(false, IrType::F32), level)?;
        let (max_f32, _) =
            engine.compile_ir_module_with_level(&make_minmax_mod(true, IrType::F32), level)?;
        let neg_nan_f32: u32 = 0xFFC0_0000;
        let f32_cases: &[(u32, u32, u32, u32)] = &[
            (
                (-0.0f32).to_bits(),
                0.0f32.to_bits(),
                (-0.0f32).to_bits(),
                0.0f32.to_bits(),
            ),
            (
                0.0f32.to_bits(),
                (-0.0f32).to_bits(),
                (-0.0f32).to_bits(),
                0.0f32.to_bits(),
            ),
            (neg_nan_f32, 2.5f32.to_bits(), neg_nan_f32, neg_nan_f32),
            (2.5f32.to_bits(), neg_nan_f32, neg_nan_f32, neg_nan_f32),
            (
                (-4.0f32).to_bits(),
                2.5f32.to_bits(),
                (-4.0f32).to_bits(),
                2.5f32.to_bits(),
            ),
        ];
        for &(a, b, exp_min, exp_max) in f32_cases {
            assert_eq!(
                min_f32.invoke(&[JitValue::F32(a), JitValue::F32(b)])?,
                Some(JitValue::F32(exp_min)),
                "FMin32(0x{a:08X}, 0x{b:08X}) mismatch at {level:?}"
            );
            assert_eq!(
                max_f32.invoke(&[JitValue::F32(a), JitValue::F32(b)])?,
                Some(JitValue::F32(exp_max)),
                "FMax32(0x{a:08X}, 0x{b:08X}) mismatch at {level:?}"
            );
        }
    }
    Ok(())
}

#[test]
#[allow(clippy::too_many_lines)]
fn phase16d_double_float_array_jit_bounds_and_null_traps() -> Result<()> {
    use forge_cts::StaticStorage;
    use forge_foundation::ForgeError;
    use forge_gc::{GcHeap, GcPolicy, ManagedValue};
    use forge_ir::JitFaultKind;

    use crate::{JitRuntimeContext, OptLevel};

    // Function: double ReadAt(double[] arr, int idx) => arr[idx];
    let read_f64_mod = IrModule {
        functions: vec![IrFunction {
            name: String::from("ReadDoubleAt"),
            params: vec![IrType::GC_REF, IrType::I32],
            return_type: Some(IrType::F64),
            locals: Vec::new(),
            value_types: vec![IrType::GC_REF, IrType::I32, IrType::F64],
            blocks: vec![BasicBlock {
                id: BlockId(0),
                il_start_offset: 0,
                instructions: vec![
                    IrInst::LoadArg {
                        dst: ValueId(0),
                        index: 0,
                        ty: IrType::GC_REF,
                    },
                    IrInst::LoadArg {
                        dst: ValueId(1),
                        index: 1,
                        ty: IrType::I32,
                    },
                    IrInst::LoadArrayElemF64 {
                        dst: ValueId(2),
                        array: ValueId(0),
                        index: ValueId(1),
                    },
                ],
                terminator: Terminator::Ret(Some((ValueId(2), IrType::F64))),
            }],
            safepoints: Vec::new(),
        }],
        entry_index: 0,
        method_tokens: Vec::new(),
        static_fields: Vec::new(),
    };

    // Function: float AllocAndWrite(int len, int idx, float val)
    let write_f32_mod = IrModule {
        functions: vec![IrFunction {
            name: String::from("AllocAndWriteFloat"),
            params: vec![IrType::I32, IrType::I32, IrType::F32],
            return_type: Some(IrType::F32),
            locals: vec![IrType::GC_REF],
            value_types: vec![
                IrType::I32,    // v0: len
                IrType::GC_REF, // v1: float[]
                IrType::I32,    // v2: idx
                IrType::F32,    // v3: val
                IrType::F32,    // v4: loaded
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
                    IrInst::AllocArrayF32 {
                        dst: ValueId(1),
                        length: ValueId(0),
                    },
                    IrInst::StoreLocal {
                        index: 0,
                        value: ValueId(1),
                        ty: IrType::GC_REF,
                    },
                    IrInst::LoadArg {
                        dst: ValueId(2),
                        index: 1,
                        ty: IrType::I32,
                    },
                    IrInst::LoadArg {
                        dst: ValueId(3),
                        index: 2,
                        ty: IrType::F32,
                    },
                    IrInst::StoreArrayElemF32 {
                        array: ValueId(1),
                        index: ValueId(2),
                        value: ValueId(3),
                    },
                    IrInst::LoadArrayElemF32 {
                        dst: ValueId(4),
                        array: ValueId(1),
                        index: ValueId(2),
                    },
                ],
                terminator: Terminator::Ret(Some((ValueId(4), IrType::F32))),
            }],
            safepoints: Vec::new(),
        }],
        entry_index: 0,
        method_tokens: Vec::new(),
        static_fields: Vec::new(),
    };

    for level in [OptLevel::Tier1Baseline, OptLevel::Tier2Optimizing] {
        let mut engine = JitExecutionEngine::new();
        let (read_m, read_r) = engine.compile_ir_module_with_level(&read_f64_mod, level)?;
        let (write_m, write_r) = engine.compile_ir_module_with_level(&write_f32_mod, level)?;
        assert!(read_r.unwind_entry_verified && write_r.unwind_entry_verified);

        let mut heap = GcHeap::new(GcPolicy::new().with_collection_threshold(None));
        let mut statics = StaticStorage::default();
        let arr = heap.alloc_array(forge_gc::ArrayElementKind::F64, 3)?;
        heap.set_array_element(arr, 1, ManagedValue::from_f64(-42.5))?;
        let roots = [arr];

        // Valid double[] read succeeds.
        {
            let mut ctx = JitRuntimeContext::new(&mut heap, &mut statics, &[], &roots);
            let val = read_m
                .invoke_with_context(&[JitValue::GcRef(Some(arr)), JitValue::I32(1)], &mut ctx)?;
            assert_eq!(ctx.fault(), JitFaultKind::None);
            assert_eq!(val, Some(JitValue::from_f64(-42.5)));
        }

        // Null double[] read traps cleanly with NullReferenceException (code 540).
        {
            let mut ctx = JitRuntimeContext::new(&mut heap, &mut statics, &[], &roots);
            let err = read_m
                .invoke_with_context(&[JitValue::GcRef(None), JitValue::I32(0)], &mut ctx)
                .err()
                .ok_or_else(|| ForgeError::runtime(799, "expected NullReferenceException"))?;
            assert_eq!(ctx.fault(), JitFaultKind::NullReference);
            assert_eq!(err.code().number(), 540);
        }

        // Out-of-bounds double[] read (both negative and >= length) traps with IndexOutOfRange (542).
        for bad_idx in [-1, 3] {
            let mut ctx = JitRuntimeContext::new(&mut heap, &mut statics, &[], &roots);
            let err = read_m
                .invoke_with_context(
                    &[JitValue::GcRef(Some(arr)), JitValue::I32(bad_idx)],
                    &mut ctx,
                )
                .err()
                .ok_or_else(|| ForgeError::runtime(799, "expected IndexOutOfRangeException"))?;
            assert_eq!(ctx.fault(), JitFaultKind::IndexOutOfRange);
            assert_eq!(err.code().number(), 542);
        }

        // Valid float[] alloc + store + load with forced GC succeeds.
        {
            let mut ctx = JitRuntimeContext::new(&mut heap, &mut statics, &[], &roots)
                .with_force_collect_once(true);
            let val = write_m.invoke_with_context(
                &[JitValue::I32(4), JitValue::I32(2), JitValue::from_f32(3.75)],
                &mut ctx,
            )?;
            assert_eq!(ctx.fault(), JitFaultKind::None);
            assert_eq!(val, Some(JitValue::from_f32(3.75)));
            assert!(ctx.safepoint_gc_cycles() >= 1);
        }

        // Negative float[] length traps with NegativeArrayLength (OverflowException 523).
        {
            let mut ctx = JitRuntimeContext::new(&mut heap, &mut statics, &[], &roots);
            let err = write_m
                .invoke_with_context(
                    &[JitValue::I32(-2), JitValue::I32(0), JitValue::from_f32(1.0)],
                    &mut ctx,
                )
                .err()
                .ok_or_else(|| ForgeError::runtime(799, "expected OverflowException"))?;
            assert_eq!(ctx.fault(), JitFaultKind::NegativeArrayLength);
            assert_eq!(err.code().number(), 523);
        }

        // OOB float[] write traps with IndexOutOfRangeException (542).
        {
            let mut ctx = JitRuntimeContext::new(&mut heap, &mut statics, &[], &roots);
            let err = write_m
                .invoke_with_context(
                    &[JitValue::I32(2), JitValue::I32(5), JitValue::from_f32(1.0)],
                    &mut ctx,
                )
                .err()
                .ok_or_else(|| ForgeError::runtime(799, "expected IndexOutOfRangeException"))?;
            assert_eq!(ctx.fault(), JitFaultKind::IndexOutOfRange);
            assert_eq!(err.code().number(), 542);
        }
    }
    Ok(())
}

#[test]
fn phase18d_x64_indexed_sib_rex_encodings() -> Result<()> {
    use crate::x64::{Assembler, Reg, Xmm};

    // 1. mov eax, [rbx + rcx*4] -> 8B 04 8B
    let mut asm = Assembler::new();
    asm.mov_rm32_indexed(Reg::Rax, Reg::Rbx, Reg::Rcx, 4)?;
    assert_eq!(asm.finish()?, vec![0x8B, 0x04, 0x8B]);

    // 2. mov r8d, [r13 + r12*4] (REX.R=1, REX.X=1, REX.B=1, R13 mod=01 disp8=0, R12 as index!)
    let mut asm = Assembler::new();
    asm.mov_rm32_indexed(Reg::R8, Reg::R13, Reg::R12, 4)?;
    assert_eq!(asm.finish()?, vec![0x47, 0x8B, 0x44, 0xA5, 0x00]);

    // 3. mov [r12 + rax*4], r9d (REX.R=1, REX.B=1, R12 as base with mod=00)
    let mut asm = Assembler::new();
    asm.mov_mr32_indexed(Reg::R12, Reg::Rax, 4, Reg::R9)?;
    assert_eq!(asm.finish()?, vec![0x45, 0x89, 0x0C, 0x84]);

    // 4. movsd xmm2, [r12 + rax*8] -> F2 41 0F 10 14 C4
    let mut asm = Assembler::new();
    asm.movsd_rm_indexed(Xmm::Xmm2, Reg::R12, Reg::Rax, 8)?;
    assert_eq!(asm.finish()?, vec![0xF2, 0x41, 0x0F, 0x10, 0x14, 0xC4]);

    // 5. movsd [rbp + r15*8], xmm9 (RBP mod=01 disp8=0, REX.R=1, REX.X=1)
    let mut asm = Assembler::new();
    asm.movsd_mr_indexed(Reg::Rbp, Reg::R15, 8, Xmm::Xmm9)?;
    assert_eq!(
        asm.finish()?,
        vec![0xF2, 0x46, 0x0F, 0x11, 0x4C, 0xFD, 0x00]
    );

    // 6. movss xmm10, [r14 + r11*4] (REX.R=1, REX.X=1, REX.B=1)
    let mut asm = Assembler::new();
    asm.movss_rm_indexed(Xmm::Xmm10, Reg::R14, Reg::R11, 4)?;
    assert_eq!(asm.finish()?, vec![0xF3, 0x47, 0x0F, 0x10, 0x14, 0x9E]);

    // 7. movss [r13 + r8*4], xmm1 (R13 mod=01 disp8=0, REX.X=1, REX.B=1)
    let mut asm = Assembler::new();
    asm.movss_mr_indexed(Reg::R13, Reg::R8, 4, Xmm::Xmm1)?;
    assert_eq!(
        asm.finish()?,
        vec![0xF3, 0x43, 0x0F, 0x11, 0x4C, 0x85, 0x00]
    );

    // 8. Guardrails: index == RSP and invalid scale must return structured errors (never panic).
    let mut asm = Assembler::new();
    assert!(
        asm.mov_rm32_indexed(Reg::Rax, Reg::Rbx, Reg::Rsp, 4)
            .is_err()
    );
    assert!(
        asm.movsd_rm_indexed(Xmm::Xmm0, Reg::Rbx, Reg::Rsp, 8)
            .is_err()
    );
    assert!(
        asm.movss_mr_indexed(Reg::Rbx, Reg::Rax, 3, Xmm::Xmm0)
            .is_err()
    );
    Ok(())
}

#[test]
#[allow(clippy::too_many_lines)]
fn phase18d_tier2_fast_array_loops_bounds_null_and_zero_trip_traps() -> Result<()> {
    use forge_cts::StaticStorage;
    use forge_foundation::ForgeError;
    use forge_gc::{ArrayElementKind, GcHeap, GcPolicy, ManagedValue};
    use forge_ir::JitFaultKind;

    use crate::{JitRuntimeContext, OptLevel};

    // Helper building a counted loop:
    //   double SumRangeF64(double[] arr, int start, int end)
    //   {
    //       double acc = 0.0;
    //       for (int i = start; i < end; i++) {
    //           arr[i] = arr[i] + 1.0;
    //           acc += arr[i];
    //       }
    //       return acc;
    //   }
    let f64_loop_mod = IrModule {
        functions: vec![IrFunction {
            name: String::from("SumRangeF64"),
            params: vec![IrType::GC_REF, IrType::I32, IrType::I32],
            return_type: Some(IrType::F64),
            locals: vec![IrType::I32, IrType::F64],
            value_types: vec![
                IrType::I32,    // v0: start
                IrType::F64,    // v1: 0.0
                IrType::I32,    // v2: i
                IrType::I32,    // v3: end
                IrType::GC_REF, // v4: arr
                IrType::F64,    // v5: arr[i]
                IrType::F64,    // v6: 1.0
                IrType::F64,    // v7: arr[i] + 1.0
                IrType::F64,    // v8: acc
                IrType::F64,    // v9: acc + v7
                IrType::I32,    // v10: 1
                IrType::I32,    // v11: i + 1
                IrType::F64,    // v12: ret acc
            ],
            blocks: vec![
                BasicBlock {
                    id: BlockId(0),
                    il_start_offset: 0,
                    instructions: vec![
                        IrInst::LoadArg {
                            dst: ValueId(0),
                            index: 1,
                            ty: IrType::I32,
                        },
                        IrInst::StoreLocal {
                            index: 0,
                            value: ValueId(0),
                            ty: IrType::I32,
                        },
                        IrInst::ConstF64 {
                            dst: ValueId(1),
                            bits: 0.0f64.to_bits(),
                        },
                        IrInst::StoreLocal {
                            index: 1,
                            value: ValueId(1),
                            ty: IrType::F64,
                        },
                    ],
                    terminator: Terminator::Br { target: BlockId(1) },
                },
                BasicBlock {
                    id: BlockId(1),
                    il_start_offset: 4,
                    instructions: vec![
                        IrInst::LoadLocal {
                            dst: ValueId(2),
                            index: 0,
                            ty: IrType::I32,
                        },
                        IrInst::LoadArg {
                            dst: ValueId(3),
                            index: 2,
                            ty: IrType::I32,
                        },
                    ],
                    terminator: Terminator::CondBr {
                        kind: CondBranchKind::Blt,
                        lhs: ValueId(2),
                        rhs: ValueId(3),
                        operand_ty: IrType::I32,
                        target: BlockId(2),
                        fallthrough: BlockId(3),
                    },
                },
                BasicBlock {
                    id: BlockId(2),
                    il_start_offset: 12,
                    instructions: vec![
                        IrInst::LoadArg {
                            dst: ValueId(4),
                            index: 0,
                            ty: IrType::GC_REF,
                        },
                        IrInst::LoadArrayElemF64 {
                            dst: ValueId(5),
                            array: ValueId(4),
                            index: ValueId(2),
                        },
                        IrInst::ConstF64 {
                            dst: ValueId(6),
                            bits: 1.0f64.to_bits(),
                        },
                        IrInst::Add {
                            dst: ValueId(7),
                            lhs: ValueId(5),
                            rhs: ValueId(6),
                            ty: IrType::F64,
                        },
                        IrInst::StoreArrayElemF64 {
                            array: ValueId(4),
                            index: ValueId(2),
                            value: ValueId(7),
                        },
                        IrInst::LoadLocal {
                            dst: ValueId(8),
                            index: 1,
                            ty: IrType::F64,
                        },
                        IrInst::Add {
                            dst: ValueId(9),
                            lhs: ValueId(8),
                            rhs: ValueId(7),
                            ty: IrType::F64,
                        },
                        IrInst::StoreLocal {
                            index: 1,
                            value: ValueId(9),
                            ty: IrType::F64,
                        },
                        IrInst::ConstI32 {
                            dst: ValueId(10),
                            value: 1,
                        },
                        IrInst::Add {
                            dst: ValueId(11),
                            lhs: ValueId(2),
                            rhs: ValueId(10),
                            ty: IrType::I32,
                        },
                        IrInst::StoreLocal {
                            index: 0,
                            value: ValueId(11),
                            ty: IrType::I32,
                        },
                    ],
                    terminator: Terminator::Br { target: BlockId(1) },
                },
                BasicBlock {
                    id: BlockId(3),
                    il_start_offset: 32,
                    instructions: vec![IrInst::LoadLocal {
                        dst: ValueId(12),
                        index: 1,
                        ty: IrType::F64,
                    }],
                    terminator: Terminator::Ret(Some((ValueId(12), IrType::F64))),
                },
            ],
            safepoints: Vec::new(),
        }],
        entry_index: 0,
        method_tokens: Vec::new(),
        static_fields: Vec::new(),
    };

    // Similar fast loops for float[] and int[].
    let i32_loop_mod = IrModule {
        functions: vec![IrFunction {
            name: String::from("SumRangeI32"),
            params: vec![IrType::GC_REF, IrType::I32, IrType::I32],
            return_type: Some(IrType::I32),
            locals: vec![IrType::I32, IrType::I32],
            value_types: vec![
                IrType::I32,
                IrType::I32,
                IrType::I32,
                IrType::I32,
                IrType::GC_REF,
                IrType::I32,
                IrType::I32,
                IrType::I32,
                IrType::I32,
                IrType::I32,
                IrType::I32,
                IrType::I32,
            ],
            blocks: vec![
                BasicBlock {
                    id: BlockId(0),
                    il_start_offset: 0,
                    instructions: vec![
                        IrInst::LoadArg {
                            dst: ValueId(0),
                            index: 1,
                            ty: IrType::I32,
                        },
                        IrInst::StoreLocal {
                            index: 0,
                            value: ValueId(0),
                            ty: IrType::I32,
                        },
                        IrInst::ConstI32 {
                            dst: ValueId(1),
                            value: 0,
                        },
                        IrInst::StoreLocal {
                            index: 1,
                            value: ValueId(1),
                            ty: IrType::I32,
                        },
                    ],
                    terminator: Terminator::Br { target: BlockId(1) },
                },
                BasicBlock {
                    id: BlockId(1),
                    il_start_offset: 4,
                    instructions: vec![
                        IrInst::LoadLocal {
                            dst: ValueId(2),
                            index: 0,
                            ty: IrType::I32,
                        },
                        IrInst::LoadArg {
                            dst: ValueId(3),
                            index: 2,
                            ty: IrType::I32,
                        },
                    ],
                    terminator: Terminator::CondBr {
                        kind: CondBranchKind::Blt,
                        lhs: ValueId(2),
                        rhs: ValueId(3),
                        operand_ty: IrType::I32,
                        target: BlockId(2),
                        fallthrough: BlockId(3),
                    },
                },
                BasicBlock {
                    id: BlockId(2),
                    il_start_offset: 12,
                    instructions: vec![
                        IrInst::LoadArg {
                            dst: ValueId(4),
                            index: 0,
                            ty: IrType::GC_REF,
                        },
                        IrInst::LoadArrayElemI32 {
                            dst: ValueId(5),
                            array: ValueId(4),
                            index: ValueId(2),
                        },
                        IrInst::ConstI32 {
                            dst: ValueId(6),
                            value: 10,
                        },
                        IrInst::Add {
                            dst: ValueId(7),
                            lhs: ValueId(5),
                            rhs: ValueId(6),
                            ty: IrType::I32,
                        },
                        IrInst::StoreArrayElemI32 {
                            array: ValueId(4),
                            index: ValueId(2),
                            value: ValueId(7),
                        },
                        IrInst::LoadLocal {
                            dst: ValueId(8),
                            index: 1,
                            ty: IrType::I32,
                        },
                        IrInst::Add {
                            dst: ValueId(9),
                            lhs: ValueId(8),
                            rhs: ValueId(7),
                            ty: IrType::I32,
                        },
                        IrInst::StoreLocal {
                            index: 1,
                            value: ValueId(9),
                            ty: IrType::I32,
                        },
                        IrInst::ConstI32 {
                            dst: ValueId(10),
                            value: 1,
                        },
                        IrInst::Add {
                            dst: ValueId(11),
                            lhs: ValueId(2),
                            rhs: ValueId(10),
                            ty: IrType::I32,
                        },
                        IrInst::StoreLocal {
                            index: 0,
                            value: ValueId(11),
                            ty: IrType::I32,
                        },
                    ],
                    terminator: Terminator::Br { target: BlockId(1) },
                },
                BasicBlock {
                    id: BlockId(3),
                    il_start_offset: 32,
                    instructions: vec![IrInst::LoadLocal {
                        dst: ValueId(1),
                        index: 1,
                        ty: IrType::I32,
                    }],
                    terminator: Terminator::Ret(Some((ValueId(1), IrType::I32))),
                },
            ],
            safepoints: Vec::new(),
        }],
        entry_index: 0,
        method_tokens: Vec::new(),
        static_fields: Vec::new(),
    };

    let f32_loop_mod = IrModule {
        functions: vec![IrFunction {
            name: String::from("SumRangeF32"),
            params: vec![IrType::GC_REF, IrType::I32, IrType::I32],
            return_type: Some(IrType::F32),
            locals: vec![IrType::I32, IrType::F32],
            value_types: vec![
                IrType::I32,
                IrType::F32,
                IrType::I32,
                IrType::I32,
                IrType::GC_REF,
                IrType::F32,
                IrType::F32,
                IrType::F32,
                IrType::F32,
                IrType::F32,
                IrType::I32,
                IrType::I32,
                IrType::F32,
            ],
            blocks: vec![
                BasicBlock {
                    id: BlockId(0),
                    il_start_offset: 0,
                    instructions: vec![
                        IrInst::LoadArg {
                            dst: ValueId(0),
                            index: 1,
                            ty: IrType::I32,
                        },
                        IrInst::StoreLocal {
                            index: 0,
                            value: ValueId(0),
                            ty: IrType::I32,
                        },
                        IrInst::ConstF32 {
                            dst: ValueId(1),
                            bits: 0.0f32.to_bits(),
                        },
                        IrInst::StoreLocal {
                            index: 1,
                            value: ValueId(1),
                            ty: IrType::F32,
                        },
                    ],
                    terminator: Terminator::Br { target: BlockId(1) },
                },
                BasicBlock {
                    id: BlockId(1),
                    il_start_offset: 4,
                    instructions: vec![
                        IrInst::LoadLocal {
                            dst: ValueId(2),
                            index: 0,
                            ty: IrType::I32,
                        },
                        IrInst::LoadArg {
                            dst: ValueId(3),
                            index: 2,
                            ty: IrType::I32,
                        },
                    ],
                    terminator: Terminator::CondBr {
                        kind: CondBranchKind::Blt,
                        lhs: ValueId(2),
                        rhs: ValueId(3),
                        operand_ty: IrType::I32,
                        target: BlockId(2),
                        fallthrough: BlockId(3),
                    },
                },
                BasicBlock {
                    id: BlockId(2),
                    il_start_offset: 12,
                    instructions: vec![
                        IrInst::LoadArg {
                            dst: ValueId(4),
                            index: 0,
                            ty: IrType::GC_REF,
                        },
                        IrInst::LoadArrayElemF32 {
                            dst: ValueId(5),
                            array: ValueId(4),
                            index: ValueId(2),
                        },
                        IrInst::ConstF32 {
                            dst: ValueId(6),
                            bits: 0.5f32.to_bits(),
                        },
                        IrInst::Add {
                            dst: ValueId(7),
                            lhs: ValueId(5),
                            rhs: ValueId(6),
                            ty: IrType::F32,
                        },
                        IrInst::StoreArrayElemF32 {
                            array: ValueId(4),
                            index: ValueId(2),
                            value: ValueId(7),
                        },
                        IrInst::LoadLocal {
                            dst: ValueId(8),
                            index: 1,
                            ty: IrType::F32,
                        },
                        IrInst::Add {
                            dst: ValueId(9),
                            lhs: ValueId(8),
                            rhs: ValueId(7),
                            ty: IrType::F32,
                        },
                        IrInst::StoreLocal {
                            index: 1,
                            value: ValueId(9),
                            ty: IrType::F32,
                        },
                        IrInst::ConstI32 {
                            dst: ValueId(10),
                            value: 1,
                        },
                        IrInst::Add {
                            dst: ValueId(11),
                            lhs: ValueId(2),
                            rhs: ValueId(10),
                            ty: IrType::I32,
                        },
                        IrInst::StoreLocal {
                            index: 0,
                            value: ValueId(11),
                            ty: IrType::I32,
                        },
                    ],
                    terminator: Terminator::Br { target: BlockId(1) },
                },
                BasicBlock {
                    id: BlockId(3),
                    il_start_offset: 32,
                    instructions: vec![IrInst::LoadLocal {
                        dst: ValueId(12),
                        index: 1,
                        ty: IrType::F32,
                    }],
                    terminator: Terminator::Ret(Some((ValueId(12), IrType::F32))),
                },
            ],
            safepoints: Vec::new(),
        }],
        entry_index: 0,
        method_tokens: Vec::new(),
        static_fields: Vec::new(),
    };

    let mut engine = JitExecutionEngine::new();
    let (double_mod, double_rep) =
        engine.compile_ir_module_with_level(&f64_loop_mod, OptLevel::Tier2Optimizing)?;
    let (single_mod, single_rep) =
        engine.compile_ir_module_with_level(&f32_loop_mod, OptLevel::Tier2Optimizing)?;
    let (int_mod, int_rep) =
        engine.compile_ir_module_with_level(&i32_loop_mod, OptLevel::Tier2Optimizing)?;
    assert!(double_rep.opt_stats.array_views_hoisted >= 1);
    assert!(single_rep.opt_stats.array_views_hoisted >= 1);
    assert!(int_rep.opt_stats.array_views_hoisted >= 1);
    assert!(double_mod.is_execute_read_only()? && double_mod.unwind_entry_verified());
    assert!(single_mod.is_execute_read_only()? && single_mod.unwind_entry_verified());
    assert!(int_mod.is_execute_read_only()? && int_mod.unwind_entry_verified());

    let mut heap = GcHeap::new(GcPolicy::new().with_collection_threshold(None));
    let mut statics = StaticStorage::default();
    let double_arr = heap.alloc_array(ArrayElementKind::F64, 4)?;
    for idx in 0..4u16 {
        heap.set_array_element(
            double_arr,
            usize::from(idx),
            ManagedValue::from_f64(f64::from(idx) * 2.0),
        )?;
    }
    let empty_f64 = heap.alloc_array(ArrayElementKind::F64, 0)?;
    let single_arr = heap.alloc_array(ArrayElementKind::F32, 4)?;
    for idx in 0..4u16 {
        heap.set_array_element(
            single_arr,
            usize::from(idx),
            ManagedValue::from_f32(f32::from(idx)),
        )?;
    }
    let int_arr = heap.alloc_array(ArrayElementKind::I32, 4)?;
    for idx in 0..4u16 {
        heap.set_array_element(int_arr, usize::from(idx), ManagedValue::I32(i32::from(idx)))?;
    }
    let roots = [double_arr, empty_f64, single_arr, int_arr];

    // 1. Valid in-bounds double[], float[], and int[] loops succeed and mutate backing storage!
    {
        let mut ctx = JitRuntimeContext::new(&mut heap, &mut statics, &[], &roots);
        let res = double_mod.invoke_with_context(
            &[
                JitValue::GcRef(Some(double_arr)),
                JitValue::I32(0),
                JitValue::I32(4),
            ],
            &mut ctx,
        )?;
        // (0+1) + (2+1) + (4+1) + (6+1) = 16.0
        assert_eq!(res, Some(JitValue::from_f64(16.0)));
        assert_eq!(ctx.fault(), JitFaultKind::None);
    }
    assert_eq!(
        heap.get_array_element(double_arr, 3)?,
        (ArrayElementKind::F64, ManagedValue::from_f64(7.0))
    );

    {
        let mut ctx = JitRuntimeContext::new(&mut heap, &mut statics, &[], &roots);
        let res = single_mod.invoke_with_context(
            &[
                JitValue::GcRef(Some(single_arr)),
                JitValue::I32(0),
                JitValue::I32(4),
            ],
            &mut ctx,
        )?;
        // (0+0.5) + (1+0.5) + (2+0.5) + (3+0.5) = 8.0
        assert_eq!(res, Some(JitValue::from_f32(8.0)));
        assert_eq!(ctx.fault(), JitFaultKind::None);
    }
    assert_eq!(
        heap.get_array_element(single_arr, 3)?,
        (ArrayElementKind::F32, ManagedValue::from_f32(3.5))
    );

    // Null & OOB traps on float[] fast-path loop.
    {
        let mut ctx = JitRuntimeContext::new(&mut heap, &mut statics, &[], &roots);
        let err = single_mod
            .invoke_with_context(
                &[JitValue::GcRef(None), JitValue::I32(0), JitValue::I32(1)],
                &mut ctx,
            )
            .err()
            .ok_or_else(|| ForgeError::runtime(799, "expected NullReferenceException"))?;
        assert_eq!(ctx.fault(), JitFaultKind::NullReference);
        assert_eq!(err.code().number(), 540);
    }
    for (start, end) in [(-1, 1), (0, 5)] {
        let mut ctx = JitRuntimeContext::new(&mut heap, &mut statics, &[], &roots);
        let err = single_mod
            .invoke_with_context(
                &[
                    JitValue::GcRef(Some(single_arr)),
                    JitValue::I32(start),
                    JitValue::I32(end),
                ],
                &mut ctx,
            )
            .err()
            .ok_or_else(|| ForgeError::runtime(799, "expected IndexOutOfRangeException"))?;
        assert_eq!(ctx.fault(), JitFaultKind::IndexOutOfRange);
        assert_eq!(err.code().number(), 542);
    }

    {
        let mut ctx = JitRuntimeContext::new(&mut heap, &mut statics, &[], &roots);
        let res = int_mod.invoke_with_context(
            &[
                JitValue::GcRef(Some(int_arr)),
                JitValue::I32(0),
                JitValue::I32(4),
            ],
            &mut ctx,
        )?;
        // (0+10) + (1+10) + (2+10) + (3+10) = 46
        assert_eq!(res, Some(JitValue::I32(46)));
        assert_eq!(ctx.fault(), JitFaultKind::None);
    }
    assert_eq!(
        heap.get_array_element(int_arr, 2)?,
        (ArrayElementKind::I32, ManagedValue::I32(12))
    );

    // 2. Zero-trip loop with `null` array MUST NOT trap (non-throwing preheader resolve!).
    {
        let mut ctx = JitRuntimeContext::new(&mut heap, &mut statics, &[], &roots);
        let res = double_mod.invoke_with_context(
            &[JitValue::GcRef(None), JitValue::I32(0), JitValue::I32(0)],
            &mut ctx,
        )?;
        assert_eq!(res, Some(JitValue::from_f64(0.0)));
        assert_eq!(ctx.fault(), JitFaultKind::None);
    }

    // 3. Non-zero trip loop with `null` array MUST trap with exact NullReferenceException (540).
    {
        let mut ctx = JitRuntimeContext::new(&mut heap, &mut statics, &[], &roots);
        let err = double_mod
            .invoke_with_context(
                &[JitValue::GcRef(None), JitValue::I32(0), JitValue::I32(1)],
                &mut ctx,
            )
            .err()
            .ok_or_else(|| ForgeError::runtime(799, "expected NullReferenceException"))?;
        assert_eq!(ctx.fault(), JitFaultKind::NullReference);
        assert_eq!(ctx.jit_exceptions_unwound(), 1);
        assert_eq!(err.code().number(), 540);
    }

    // 4. Negative index (-1), index == len (4), and index 0 on empty array (len == 0) MUST
    //    ALL trap cleanly with exact IndexOutOfRangeException (542)!
    for (target_arr, start, end) in [(double_arr, -1, 1), (double_arr, 0, 5), (empty_f64, 0, 1)] {
        let mut ctx = JitRuntimeContext::new(&mut heap, &mut statics, &[], &roots);
        let err = double_mod
            .invoke_with_context(
                &[
                    JitValue::GcRef(Some(target_arr)),
                    JitValue::I32(start),
                    JitValue::I32(end),
                ],
                &mut ctx,
            )
            .err()
            .ok_or_else(|| ForgeError::runtime(799, "expected IndexOutOfRangeException"))?;
        assert_eq!(ctx.fault(), JitFaultKind::IndexOutOfRange);
        assert_eq!(ctx.jit_exceptions_unwound(), 1);
        assert_eq!(err.code().number(), 542);
    }

    for (start, end) in [(-1, 1), (0, 5)] {
        let mut ctx = JitRuntimeContext::new(&mut heap, &mut statics, &[], &roots);
        let err = int_mod
            .invoke_with_context(
                &[
                    JitValue::GcRef(Some(int_arr)),
                    JitValue::I32(start),
                    JitValue::I32(end),
                ],
                &mut ctx,
            )
            .err()
            .ok_or_else(|| ForgeError::runtime(799, "expected IndexOutOfRangeException"))?;
        assert_eq!(ctx.fault(), JitFaultKind::IndexOutOfRange);
        assert_eq!(err.code().number(), 542);
    }

    Ok(())
}

#[test]
#[allow(clippy::too_many_lines)]
fn phase18d_interleaved_newarr_gc_stress_never_uses_stale_pointer() -> Result<()> {
    use forge_cts::StaticStorage;
    use forge_gc::{GcHeap, GcPolicy};
    use forge_ir::{JitFaultKind, SafepointId, SafepointMetadata};

    use crate::{JitRuntimeContext, OptLevel};

    // Nested loop:
    //   double StressRealloc(int rounds, int len)
    //   {
    //       double total = 0.0;
    //       for (int r = 0; r < rounds; r++) {
    //           double[] arr = new double[len];   // <-- interleaved GC allocation inside outer loop!
    //           for (int i = 0; i < arr.Length; i++) {
    //               arr[i] = (double)(r + i);
    //               total += arr[i];
    //           }
    //       }
    //       return total;
    //   }
    // Under aggressive GC (threshold = 4), previous rounds' arrays are continuously swept!
    // Outer loop MUST NOT hoist `arr` across `AllocArrayF64`, while inner loop MUST hoist a
    // fresh `(data_ptr, len)` view for each newly allocated `arr` on every outer round!
    let stress_mod = IrModule {
        functions: vec![IrFunction {
            name: String::from("StressRealloc"),
            params: vec![IrType::I32, IrType::I32],
            return_type: Some(IrType::F64),
            locals: vec![
                IrType::I32,    // l0: r
                IrType::I32,    // l1: i
                IrType::F64,    // l2: total
                IrType::GC_REF, // l3: arr
            ],
            value_types: vec![
                IrType::I32,    // v0: 0
                IrType::F64,    // v1: 0.0
                IrType::I32,    // v2: r
                IrType::I32,    // v3: rounds
                IrType::I32,    // v4: len
                IrType::GC_REF, // v5: new double[len]
                IrType::I32,    // v6: 0 (init i)
                IrType::I32,    // v7: i
                IrType::GC_REF, // v8: arr (len)
                IrType::I32,    // v9: arr.Length
                IrType::I32,    // v10: r (inner)
                IrType::I32,    // v11: r + i
                IrType::F64,    // v12: (double)(r + i)
                IrType::GC_REF, // v13: arr (store)
                IrType::GC_REF, // v14: arr (load)
                IrType::F64,    // v15: arr[i]
                IrType::F64,    // v16: total
                IrType::F64,    // v17: total + arr[i]
                IrType::I32,    // v18: 1
                IrType::I32,    // v19: i + 1
                IrType::I32,    // v20: r (latch)
                IrType::I32,    // v21: 1
                IrType::I32,    // v22: r + 1
                IrType::F64,    // v23: ret total
            ],
            blocks: vec![
                // bb0: entry
                BasicBlock {
                    id: BlockId(0),
                    il_start_offset: 0,
                    instructions: vec![
                        IrInst::ConstI32 {
                            dst: ValueId(0),
                            value: 0,
                        },
                        IrInst::StoreLocal {
                            index: 0,
                            value: ValueId(0),
                            ty: IrType::I32,
                        },
                        IrInst::ConstF64 {
                            dst: ValueId(1),
                            bits: 0.0f64.to_bits(),
                        },
                        IrInst::StoreLocal {
                            index: 2,
                            value: ValueId(1),
                            ty: IrType::F64,
                        },
                    ],
                    terminator: Terminator::Br { target: BlockId(1) },
                },
                // bb1: outer header (r < rounds)
                BasicBlock {
                    id: BlockId(1),
                    il_start_offset: 4,
                    instructions: vec![
                        IrInst::LoadLocal {
                            dst: ValueId(2),
                            index: 0,
                            ty: IrType::I32,
                        },
                        IrInst::LoadArg {
                            dst: ValueId(3),
                            index: 0,
                            ty: IrType::I32,
                        },
                    ],
                    terminator: Terminator::CondBr {
                        kind: CondBranchKind::Blt,
                        lhs: ValueId(2),
                        rhs: ValueId(3),
                        operand_ty: IrType::I32,
                        target: BlockId(2),
                        fallthrough: BlockId(6),
                    },
                },
                // bb2: outer body / inner preheader (allocates fresh double[len] every round!)
                BasicBlock {
                    id: BlockId(2),
                    il_start_offset: 10,
                    instructions: vec![
                        IrInst::LoadArg {
                            dst: ValueId(4),
                            index: 1,
                            ty: IrType::I32,
                        },
                        IrInst::AllocArrayF64 {
                            dst: ValueId(5),
                            length: ValueId(4),
                        },
                        IrInst::StoreLocal {
                            index: 3,
                            value: ValueId(5),
                            ty: IrType::GC_REF,
                        },
                        IrInst::ConstI32 {
                            dst: ValueId(6),
                            value: 0,
                        },
                        IrInst::StoreLocal {
                            index: 1,
                            value: ValueId(6),
                            ty: IrType::I32,
                        },
                    ],
                    terminator: Terminator::Br { target: BlockId(3) },
                },
                // bb3: inner header (i < arr.Length)
                BasicBlock {
                    id: BlockId(3),
                    il_start_offset: 20,
                    instructions: vec![
                        IrInst::LoadLocal {
                            dst: ValueId(7),
                            index: 1,
                            ty: IrType::I32,
                        },
                        IrInst::LoadLocal {
                            dst: ValueId(8),
                            index: 3,
                            ty: IrType::GC_REF,
                        },
                        IrInst::LoadArrayLen {
                            dst: ValueId(9),
                            array: ValueId(8),
                        },
                    ],
                    terminator: Terminator::CondBr {
                        kind: CondBranchKind::Blt,
                        lhs: ValueId(7),
                        rhs: ValueId(9),
                        operand_ty: IrType::I32,
                        target: BlockId(4),
                        fallthrough: BlockId(5),
                    },
                },
                // bb4: inner body (write + read arr[i] + SafepointPoll)
                BasicBlock {
                    id: BlockId(4),
                    il_start_offset: 28,
                    instructions: vec![
                        IrInst::LoadLocal {
                            dst: ValueId(10),
                            index: 0,
                            ty: IrType::I32,
                        },
                        IrInst::Add {
                            dst: ValueId(11),
                            lhs: ValueId(10),
                            rhs: ValueId(7),
                            ty: IrType::I32,
                        },
                        IrInst::ConvR8 {
                            dst: ValueId(12),
                            src: ValueId(11),
                            src_ty: IrType::I32,
                        },
                        IrInst::LoadLocal {
                            dst: ValueId(13),
                            index: 3,
                            ty: IrType::GC_REF,
                        },
                        IrInst::StoreArrayElemF64 {
                            array: ValueId(13),
                            index: ValueId(7),
                            value: ValueId(12),
                        },
                        IrInst::LoadLocal {
                            dst: ValueId(14),
                            index: 3,
                            ty: IrType::GC_REF,
                        },
                        IrInst::LoadArrayElemF64 {
                            dst: ValueId(15),
                            array: ValueId(14),
                            index: ValueId(7),
                        },
                        IrInst::LoadLocal {
                            dst: ValueId(16),
                            index: 2,
                            ty: IrType::F64,
                        },
                        IrInst::Add {
                            dst: ValueId(17),
                            lhs: ValueId(16),
                            rhs: ValueId(15),
                            ty: IrType::F64,
                        },
                        IrInst::StoreLocal {
                            index: 2,
                            value: ValueId(17),
                            ty: IrType::F64,
                        },
                        IrInst::ConstI32 {
                            dst: ValueId(18),
                            value: 1,
                        },
                        IrInst::Add {
                            dst: ValueId(19),
                            lhs: ValueId(7),
                            rhs: ValueId(18),
                            ty: IrType::I32,
                        },
                        IrInst::StoreLocal {
                            index: 1,
                            value: ValueId(19),
                            ty: IrType::I32,
                        },
                        IrInst::SafepointPoll {
                            id: SafepointId(0),
                            live_gc_slots: vec![3],
                        },
                    ],
                    terminator: Terminator::Br { target: BlockId(3) },
                },
                // bb5: outer latch (r++)
                BasicBlock {
                    id: BlockId(5),
                    il_start_offset: 56,
                    instructions: vec![
                        IrInst::LoadLocal {
                            dst: ValueId(20),
                            index: 0,
                            ty: IrType::I32,
                        },
                        IrInst::ConstI32 {
                            dst: ValueId(21),
                            value: 1,
                        },
                        IrInst::Add {
                            dst: ValueId(22),
                            lhs: ValueId(20),
                            rhs: ValueId(21),
                            ty: IrType::I32,
                        },
                        IrInst::StoreLocal {
                            index: 0,
                            value: ValueId(22),
                            ty: IrType::I32,
                        },
                        IrInst::SafepointPoll {
                            id: SafepointId(1),
                            live_gc_slots: vec![3],
                        },
                    ],
                    terminator: Terminator::Br { target: BlockId(1) },
                },
                // bb6: exit
                BasicBlock {
                    id: BlockId(6),
                    il_start_offset: 68,
                    instructions: vec![IrInst::LoadLocal {
                        dst: ValueId(23),
                        index: 2,
                        ty: IrType::F64,
                    }],
                    terminator: Terminator::Ret(Some((ValueId(23), IrType::F64))),
                },
            ],
            safepoints: vec![
                SafepointMetadata {
                    id: SafepointId(0),
                    block: BlockId(4),
                    il_offset: 52,
                    live_gc_slots: vec![3],
                },
                SafepointMetadata {
                    id: SafepointId(1),
                    block: BlockId(5),
                    il_offset: 64,
                    live_gc_slots: vec![3],
                },
            ],
        }],
        entry_index: 0,
        method_tokens: Vec::new(),
        static_fields: Vec::new(),
    };

    let mut engine = JitExecutionEngine::new();
    let (compiled, report) =
        engine.compile_ir_module_with_level(&stress_mod, OptLevel::Tier2Optimizing)?;
    assert_eq!(
        report.opt_stats.array_views_hoisted, 1,
        "inner loop must hoist fresh view into post-newarr preheader"
    );
    assert!(compiled.is_execute_read_only()? && compiled.unwind_entry_verified());

    // Aggressive GC threshold = 4 so collections fire continuously across 40 rounds!
    let mut heap = GcHeap::new(
        GcPolicy::new()
            .with_max_heap_objects(128)
            .with_collection_threshold(Some(4)),
    );
    let mut statics = StaticStorage::default();
    let rounds = 40i32;
    let len = 16i32;

    let (res, cycles, reclaimed, allocs) = {
        let mut ctx = JitRuntimeContext::new(&mut heap, &mut statics, &[], &[]);
        let res =
            compiled.invoke_with_context(&[JitValue::I32(rounds), JitValue::I32(len)], &mut ctx)?;
        assert_eq!(ctx.fault(), JitFaultKind::None);
        (
            res,
            ctx.safepoint_gc_cycles(),
            ctx.safepoint_reclaimed_objects(),
            ctx.jit_allocations(),
        )
    };

    let mut expected = 0.0f64;
    for r in 0..rounds {
        for i in 0..len {
            expected += f64::from(r + i);
        }
    }
    assert_eq!(res, Some(JitValue::from_f64(expected)));
    assert_eq!(allocs, 40);
    assert!(
        cycles >= 8,
        "expected aggressive GC threshold=4 to trigger >= 8 cycles, got {cycles}"
    );
    assert!(
        reclaimed >= 30,
        "expected prior rounds' arrays to be reclaimed, got {reclaimed}"
    );
    Ok(())
}

#[test]
#[allow(clippy::too_many_lines, clippy::similar_names)]
fn phase21c_x64_rol_ror_bsr_bsf_encodings_and_execution() -> Result<()> {
    use crate::OptLevel;
    // 1. Verify exact x86-64 machine code byte encodings for ROL/ROR (imm1, imm8, CL, R8..R15)
    //    and BSF/BSR.
    let mut asm = Assembler::new();
    asm.rol_ri32(Reg::Rax, 1); // D1 C0
    asm.rol_ri32(Reg::R8, 5); // 41 C1 C0 05
    asm.rol_ri64(Reg::R15, 13); // 49 C1 C7 0D
    asm.rol_cl32(Reg::R8); // 41 D3 C0
    asm.rol_cl64(Reg::R15); // 49 D3 C7
    asm.ror_ri32(Reg::Rax, 1); // D1 C8
    asm.ror_ri32(Reg::R9, 7); // 41 C1 C9 07
    asm.ror_ri64(Reg::R14, 19); // 49 C1 CE 13
    asm.ror_cl32(Reg::R10); // 41 D3 CA
    asm.ror_cl64(Reg::R12); // 49 D3 CC
    asm.bsf32(Reg::Rax, Reg::R8); // 41 0F BC C0
    asm.bsr64(Reg::R11, Reg::R15); // 4D 0F BD DF
    let code = asm.finish()?;
    assert_eq!(
        code,
        vec![
            0xD1, 0xC0, // rol eax, 1
            0x41, 0xC1, 0xC0, 0x05, // rol r8d, 5
            0x49, 0xC1, 0xC7, 0x0D, // rol r15, 13
            0x41, 0xD3, 0xC0, // rol r8d, cl
            0x49, 0xD3, 0xC7, // rol r15, cl
            0xD1, 0xC8, // ror eax, 1
            0x41, 0xC1, 0xC9, 0x07, // ror r9d, 7
            0x49, 0xC1, 0xCE, 0x13, // ror r14, 19
            0x41, 0xD3, 0xCA, // ror r10d, cl
            0x49, 0xD3, 0xCC, // ror r12, cl
            0x41, 0x0F, 0xBC, 0xC0, // bsf eax, r8d
            0x4D, 0x0F, 0xBD, 0xDF, // bsr r11, r15
        ]
    );

    // 2. Live execution across Tier 1 & Tier 2 for Rol/Ror/PopCount/Lzc/Tzc/BitLog2
    //    with edge cases (0, 1, u32::MAX, u64::MAX, negative offsets).
    let make_rot_mod = |is_rol: bool, ty: IrType| IrModule {
        functions: vec![IrFunction {
            name: String::from("Rot"),
            params: vec![ty, IrType::I32],
            return_type: Some(ty),
            locals: Vec::new(),
            value_types: vec![ty, IrType::I32, ty],
            blocks: vec![BasicBlock {
                id: BlockId(0),
                il_start_offset: 0,
                instructions: vec![
                    IrInst::LoadArg {
                        dst: ValueId(0),
                        index: 0,
                        ty,
                    },
                    IrInst::LoadArg {
                        dst: ValueId(1),
                        index: 1,
                        ty: IrType::I32,
                    },
                    if is_rol {
                        IrInst::Rol {
                            dst: ValueId(2),
                            lhs: ValueId(0),
                            rhs: ValueId(1),
                            ty,
                        }
                    } else {
                        IrInst::Ror {
                            dst: ValueId(2),
                            lhs: ValueId(0),
                            rhs: ValueId(1),
                            ty,
                        }
                    },
                ],
                terminator: Terminator::Ret(Some((ValueId(2), ty))),
            }],
            safepoints: Vec::new(),
        }],
        entry_index: 0,
        method_tokens: Vec::new(),
        static_fields: Vec::new(),
    };

    let mut engine = JitExecutionEngine::new();
    for level in [OptLevel::Tier1Baseline, OptLevel::Tier2Optimizing] {
        let (rol32, _) =
            engine.compile_ir_module_with_level(&make_rot_mod(true, IrType::I32), level)?;
        let (ror32, _) =
            engine.compile_ir_module_with_level(&make_rot_mod(false, IrType::I32), level)?;
        let (rol64, _) =
            engine.compile_ir_module_with_level(&make_rot_mod(true, IrType::I64), level)?;
        let (ror64, _) =
            engine.compile_ir_module_with_level(&make_rot_mod(false, IrType::I64), level)?;
        assert!(rol32.is_execute_read_only()? && rol32.unwind_entry_verified());
        assert!(ror64.is_execute_read_only()? && ror64.unwind_entry_verified());

        for val in [0u32, 1, 0x1234_5678, 0x8000_0001, u32::MAX] {
            for amt in [-33i32, -1, 0, 1, 7, 31, 32, 37] {
                let exp_l = val.rotate_left(amt.cast_unsigned() & 31).cast_signed();
                let exp_r = val.rotate_right(amt.cast_unsigned() & 31).cast_signed();
                assert_eq!(
                    rol32.invoke(&[JitValue::I32(val.cast_signed()), JitValue::I32(amt)])?,
                    Some(JitValue::I32(exp_l))
                );
                assert_eq!(
                    ror32.invoke(&[JitValue::I32(val.cast_signed()), JitValue::I32(amt)])?,
                    Some(JitValue::I32(exp_r))
                );
            }
        }
        for val in [
            0u64,
            1,
            0x0123_4567_89AB_CDEF,
            0x8000_0000_0000_0001,
            u64::MAX,
        ] {
            for amt in [-65i32, -1, 0, 1, 13, 63, 64, 71] {
                let exp_l = val.rotate_left(amt.cast_unsigned() & 63).cast_signed();
                let exp_r = val.rotate_right(amt.cast_unsigned() & 63).cast_signed();
                assert_eq!(
                    rol64.invoke(&[JitValue::I64(val.cast_signed()), JitValue::I32(amt)])?,
                    Some(JitValue::I64(exp_l))
                );
                assert_eq!(
                    ror64.invoke(&[JitValue::I64(val.cast_signed()), JitValue::I32(amt)])?,
                    Some(JitValue::I64(exp_r))
                );
            }
        }
    }

    // 3. PopCount / LeadingZeroCount / TrailingZeroCount / BitLog2 edge cases (0, 1, MAX).
    let make_bit_unary_mod = |kind: u8, src_ty: IrType| IrModule {
        functions: vec![IrFunction {
            name: String::from("BitUnary"),
            params: vec![src_ty],
            return_type: Some(IrType::I32),
            locals: Vec::new(),
            value_types: vec![src_ty, IrType::I32],
            blocks: vec![BasicBlock {
                id: BlockId(0),
                il_start_offset: 0,
                instructions: vec![
                    IrInst::LoadArg {
                        dst: ValueId(0),
                        index: 0,
                        ty: src_ty,
                    },
                    match kind {
                        0 => IrInst::PopCount {
                            dst: ValueId(1),
                            src: ValueId(0),
                            src_ty,
                        },
                        1 => IrInst::LeadingZeroCount {
                            dst: ValueId(1),
                            src: ValueId(0),
                            src_ty,
                        },
                        2 => IrInst::TrailingZeroCount {
                            dst: ValueId(1),
                            src: ValueId(0),
                            src_ty,
                        },
                        _ => IrInst::BitLog2 {
                            dst: ValueId(1),
                            src: ValueId(0),
                            src_ty,
                        },
                    },
                ],
                terminator: Terminator::Ret(Some((ValueId(1), IrType::I32))),
            }],
            safepoints: Vec::new(),
        }],
        entry_index: 0,
        method_tokens: Vec::new(),
        static_fields: Vec::new(),
    };

    for level in [OptLevel::Tier1Baseline, OptLevel::Tier2Optimizing] {
        let (pop32, _) =
            engine.compile_ir_module_with_level(&make_bit_unary_mod(0, IrType::I32), level)?;
        let (lzc32, _) =
            engine.compile_ir_module_with_level(&make_bit_unary_mod(1, IrType::I32), level)?;
        let (tzc32, _) =
            engine.compile_ir_module_with_level(&make_bit_unary_mod(2, IrType::I32), level)?;
        let (log32, _) =
            engine.compile_ir_module_with_level(&make_bit_unary_mod(3, IrType::I32), level)?;
        for u in [0u32, 1, 2, 0x0001_0000, 0x8000_0000, 0xA5A5_5A5A, u32::MAX] {
            let arg = [JitValue::I32(u.cast_signed())];
            assert_eq!(
                pop32.invoke(&arg)?,
                Some(JitValue::I32(u.count_ones().cast_signed()))
            );
            assert_eq!(
                lzc32.invoke(&arg)?,
                Some(JitValue::I32(u.leading_zeros().cast_signed()))
            );
            assert_eq!(
                tzc32.invoke(&arg)?,
                Some(JitValue::I32(u.trailing_zeros().cast_signed()))
            );
            let exp_log = if u == 0 { 0 } else { u.ilog2().cast_signed() };
            assert_eq!(log32.invoke(&arg)?, Some(JitValue::I32(exp_log)));
        }

        let (pop64, _) =
            engine.compile_ir_module_with_level(&make_bit_unary_mod(0, IrType::I64), level)?;
        let (lzc64, _) =
            engine.compile_ir_module_with_level(&make_bit_unary_mod(1, IrType::I64), level)?;
        let (tzc64, _) =
            engine.compile_ir_module_with_level(&make_bit_unary_mod(2, IrType::I64), level)?;
        let (log64, _) =
            engine.compile_ir_module_with_level(&make_bit_unary_mod(3, IrType::I64), level)?;
        for u in [
            0u64,
            1,
            2,
            1u64 << 32,
            1u64 << 63,
            0xF0F0_0F0F_A5A5_5A5A,
            u64::MAX,
        ] {
            let arg = [JitValue::I64(u.cast_signed())];
            assert_eq!(
                pop64.invoke(&arg)?,
                Some(JitValue::I32(u.count_ones().cast_signed()))
            );
            assert_eq!(
                lzc64.invoke(&arg)?,
                Some(JitValue::I32(u.leading_zeros().cast_signed()))
            );
            assert_eq!(
                tzc64.invoke(&arg)?,
                Some(JitValue::I32(u.trailing_zeros().cast_signed()))
            );
            let exp_log = if u == 0 { 0 } else { u.ilog2().cast_signed() };
            assert_eq!(log64.invoke(&arg)?, Some(JitValue::I32(exp_log)));
        }
    }
    Ok(())
}

#[test]
#[allow(clippy::too_many_lines)]
fn phase21c_tier2_bce_soundness_traps_null_and_mismatched_arrays() -> Result<()> {
    use crate::{JitFaultKind, JitRuntimeContext, OptLevel};
    use forge_cts::StaticStorage;
    use forge_gc::{ArrayElementKind, GcHeap, GcPolicy, ManagedValue};
    // Function: `for (int i = 0; i < a.Length; i++) acc += a[i] + b[i];`
    // BCE MUST eliminate `a[i]`'s bounds check (bounds_checks_eliminated == 1),
    // MUST keep `b[i]` checked (different parameter array!), AND MUST still trap
    // NullReferenceException when `a == null` or `b == null` and IndexOutOfRangeException
    // when `b.Length < a.Length`!
    let pair_mod = IrModule {
        functions: vec![IrFunction {
            name: String::from("SumPair"),
            params: vec![IrType::GC_REF, IrType::GC_REF],
            return_type: Some(IrType::I32),
            locals: vec![IrType::I32, IrType::I32],
            value_types: vec![
                IrType::I32,    // v0: 0
                IrType::I32,    // v1: 0
                IrType::I32,    // v2: i (hdr)
                IrType::GC_REF, // v3: a (hdr)
                IrType::I32,    // v4: a.Length
                IrType::GC_REF, // v5: a (body)
                IrType::I32,    // v6: i (body)
                IrType::I32,    // v7: a[i]
                IrType::GC_REF, // v8: b (body)
                IrType::I32,    // v9: b[i]
                IrType::I32,    // v10: a[i] + b[i]
                IrType::I32,    // v11: acc
                IrType::I32,    // v12: acc + pair
                IrType::I32,    // v13: i (step)
                IrType::I32,    // v14: 1
                IrType::I32,    // v15: i + 1
                IrType::I32,    // v16: ret acc
            ],
            blocks: vec![
                BasicBlock {
                    id: BlockId(0),
                    il_start_offset: 0,
                    instructions: vec![
                        IrInst::ConstI32 {
                            dst: ValueId(0),
                            value: 0,
                        },
                        IrInst::StoreLocal {
                            index: 0,
                            value: ValueId(0),
                            ty: IrType::I32,
                        },
                        IrInst::ConstI32 {
                            dst: ValueId(1),
                            value: 0,
                        },
                        IrInst::StoreLocal {
                            index: 1,
                            value: ValueId(1),
                            ty: IrType::I32,
                        },
                    ],
                    terminator: Terminator::Br { target: BlockId(1) },
                },
                BasicBlock {
                    id: BlockId(1),
                    il_start_offset: 8,
                    instructions: vec![
                        IrInst::LoadLocal {
                            dst: ValueId(2),
                            index: 0,
                            ty: IrType::I32,
                        },
                        IrInst::LoadArg {
                            dst: ValueId(3),
                            index: 0,
                            ty: IrType::GC_REF,
                        },
                        IrInst::LoadArrayLen {
                            dst: ValueId(4),
                            array: ValueId(3),
                        },
                    ],
                    terminator: Terminator::CondBr {
                        kind: CondBranchKind::Blt,
                        lhs: ValueId(2),
                        rhs: ValueId(4),
                        operand_ty: IrType::I32,
                        target: BlockId(2),
                        fallthrough: BlockId(3),
                    },
                },
                BasicBlock {
                    id: BlockId(2),
                    il_start_offset: 16,
                    instructions: vec![
                        IrInst::LoadArg {
                            dst: ValueId(5),
                            index: 0,
                            ty: IrType::GC_REF,
                        },
                        IrInst::LoadLocal {
                            dst: ValueId(6),
                            index: 0,
                            ty: IrType::I32,
                        },
                        IrInst::LoadArrayElemI32 {
                            dst: ValueId(7),
                            array: ValueId(5),
                            index: ValueId(6),
                        },
                        IrInst::LoadArg {
                            dst: ValueId(8),
                            index: 1,
                            ty: IrType::GC_REF,
                        },
                        IrInst::LoadArrayElemI32 {
                            dst: ValueId(9),
                            array: ValueId(8),
                            index: ValueId(6),
                        },
                        IrInst::Add {
                            dst: ValueId(10),
                            lhs: ValueId(7),
                            rhs: ValueId(9),
                            ty: IrType::I32,
                        },
                        IrInst::LoadLocal {
                            dst: ValueId(11),
                            index: 1,
                            ty: IrType::I32,
                        },
                        IrInst::Add {
                            dst: ValueId(12),
                            lhs: ValueId(11),
                            rhs: ValueId(10),
                            ty: IrType::I32,
                        },
                        IrInst::StoreLocal {
                            index: 1,
                            value: ValueId(12),
                            ty: IrType::I32,
                        },
                        IrInst::LoadLocal {
                            dst: ValueId(13),
                            index: 0,
                            ty: IrType::I32,
                        },
                        IrInst::ConstI32 {
                            dst: ValueId(14),
                            value: 1,
                        },
                        IrInst::Add {
                            dst: ValueId(15),
                            lhs: ValueId(13),
                            rhs: ValueId(14),
                            ty: IrType::I32,
                        },
                        IrInst::StoreLocal {
                            index: 0,
                            value: ValueId(15),
                            ty: IrType::I32,
                        },
                    ],
                    terminator: Terminator::Br { target: BlockId(1) },
                },
                BasicBlock {
                    id: BlockId(3),
                    il_start_offset: 40,
                    instructions: vec![IrInst::LoadLocal {
                        dst: ValueId(16),
                        index: 1,
                        ty: IrType::I32,
                    }],
                    terminator: Terminator::Ret(Some((ValueId(16), IrType::I32))),
                },
            ],
            safepoints: Vec::new(),
        }],
        entry_index: 0,
        method_tokens: Vec::new(),
        static_fields: Vec::new(),
    };

    let mut engine = JitExecutionEngine::new();
    let (compiled, report) =
        engine.compile_ir_module_with_level(&pair_mod, OptLevel::Tier2Optimizing)?;
    assert_eq!(report.opt_stats.array_views_hoisted, 2);
    assert_eq!(
        report.opt_stats.bounds_checks_eliminated, 1,
        "only `a[i]` is proven by `i < a.Length`; `b[i]` MUST remain bounds-checked!"
    );

    let mut heap = GcHeap::new(GcPolicy::new().with_collection_threshold(None));
    let a = heap.alloc_array(ArrayElementKind::I32, 4)?;
    let b_ok = heap.alloc_array(ArrayElementKind::I32, 4)?;
    let b_short = heap.alloc_array(ArrayElementKind::I32, 2)?;
    for i in 0..4usize {
        let i_i32 = i32::try_from(i).unwrap_or(0);
        heap.set_array_element(a, i, ManagedValue::I32(i_i32 + 1))?;
        heap.set_array_element(b_ok, i, ManagedValue::I32(i_i32 * 10))?;
    }
    let mut statics = StaticStorage::default();

    // 1. Valid equal-length arrays succeed.
    {
        let mut ctx = JitRuntimeContext::new(&mut heap, &mut statics, &[], &[]);
        let res = compiled.invoke_with_context(
            &[JitValue::GcRef(Some(a)), JitValue::GcRef(Some(b_ok))],
            &mut ctx,
        )?;
        assert_eq!(ctx.fault(), JitFaultKind::None);
        assert_eq!(res, Some(JitValue::I32((1 + 2 + 3 + 4) + (10 + 20 + 30))));
    }

    // 2. Shorter `b` traps with exact IndexOutOfRangeException!
    {
        let mut ctx = JitRuntimeContext::new(&mut heap, &mut statics, &[], &[]);
        let _ = compiled.invoke_with_context(
            &[JitValue::GcRef(Some(a)), JitValue::GcRef(Some(b_short))],
            &mut ctx,
        );
        assert_eq!(ctx.fault(), JitFaultKind::IndexOutOfRange);
    }

    // 3. Null `a` traps with exact NullReferenceException!
    {
        let mut ctx = JitRuntimeContext::new(&mut heap, &mut statics, &[], &[]);
        let _ = compiled.invoke_with_context(
            &[JitValue::GcRef(None), JitValue::GcRef(Some(b_ok))],
            &mut ctx,
        );
        assert_eq!(ctx.fault(), JitFaultKind::NullReference);
    }

    // 4. Null `b` traps with exact NullReferenceException!
    {
        let mut ctx = JitRuntimeContext::new(&mut heap, &mut statics, &[], &[]);
        let _ = compiled
            .invoke_with_context(&[JitValue::GcRef(Some(a)), JitValue::GcRef(None)], &mut ctx);
        assert_eq!(ctx.fault(), JitFaultKind::NullReference);
    }
    Ok(())
}

#[test]
#[allow(clippy::too_many_lines)]
fn phase23c_jit_i64_array_fast_path_bce_and_traps() -> Result<()> {
    use crate::{JitRuntimeContext, OptLevel};
    use forge_cts::StaticStorage;
    use forge_gc::{ArrayElementKind, GcHeap, GcPolicy, ManagedValue};
    use forge_ir::JitFaultKind;
    // Function: `long PairMix(long[] a, long[] b)`:
    //   for (int i = 0; i < a.Length; i++) {
    //       long v = a[i] ^ b[i];
    //       b[i] = v + 0x0100_0000_0000_0001L;
    //       acc += b[i];
    //   }
    //   return acc;
    // Proves:
    //   - `a[i]` has `bounds_proven = true` (1 BCE elimination).
    //   - `b[i]` read & write remain bounds-checked (exact OOB / NullRef traps!).
    //   - Exact 64-bit upper & lower half values survive native `mov r64, [base+idx*8]` / store!
    let pair_i64_mod = IrModule {
        functions: vec![IrFunction {
            name: "PairMixI64".to_owned(),
            params: vec![IrType::GC_REF, IrType::GC_REF],
            return_type: Some(IrType::I64),
            locals: vec![IrType::I32, IrType::I64],
            value_types: vec![
                IrType::I32,    // v0: 0
                IrType::I64,    // v1: 0L
                IrType::I32,    // v2: load i (header)
                IrType::GC_REF, // v3: load a (header)
                IrType::I32,    // v4: a.Length
                IrType::GC_REF, // v5: load a (body)
                IrType::I32,    // v6: load i (body)
                IrType::I64,    // v7: a[i]
                IrType::GC_REF, // v8: load b (body)
                IrType::I32,    // v9: load i (body)
                IrType::I64,    // v10: b[i]
                IrType::I64,    // v11: a[i] ^ b[i]
                IrType::I64,    // v12: const 0x0100_0000_0000_0001
                IrType::I64,    // v13: v11 + v12
                IrType::GC_REF, // v14: load b (store)
                IrType::I32,    // v15: load i (store)
                IrType::I64,    // v16: load acc
                IrType::I64,    // v17: acc + v13
                IrType::I32,    // v18: load i (step)
                IrType::I32,    // v19: 1
                IrType::I32,    // v20: i + 1
                IrType::I64,    // v21: ret acc
            ],
            blocks: vec![
                BasicBlock {
                    id: BlockId(0),
                    il_start_offset: 0,
                    instructions: vec![
                        IrInst::ConstI32 {
                            dst: ValueId(0),
                            value: 0,
                        },
                        IrInst::StoreLocal {
                            index: 0,
                            value: ValueId(0),
                            ty: IrType::I32,
                        },
                        IrInst::ConstI64 {
                            dst: ValueId(1),
                            value: 0,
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
                    il_start_offset: 8,
                    instructions: vec![
                        IrInst::LoadLocal {
                            dst: ValueId(2),
                            index: 0,
                            ty: IrType::I32,
                        },
                        IrInst::LoadArg {
                            dst: ValueId(3),
                            index: 0,
                            ty: IrType::GC_REF,
                        },
                        IrInst::LoadArrayLen {
                            dst: ValueId(4),
                            array: ValueId(3),
                        },
                    ],
                    terminator: Terminator::CondBr {
                        kind: CondBranchKind::Blt,
                        lhs: ValueId(2),
                        rhs: ValueId(4),
                        operand_ty: IrType::I32,
                        target: BlockId(2),
                        fallthrough: BlockId(3),
                    },
                },
                BasicBlock {
                    id: BlockId(2),
                    il_start_offset: 16,
                    instructions: vec![
                        IrInst::LoadArg {
                            dst: ValueId(5),
                            index: 0,
                            ty: IrType::GC_REF,
                        },
                        IrInst::LoadLocal {
                            dst: ValueId(6),
                            index: 0,
                            ty: IrType::I32,
                        },
                        IrInst::LoadArrayElemI64 {
                            dst: ValueId(7),
                            array: ValueId(5),
                            index: ValueId(6),
                        },
                        IrInst::LoadArg {
                            dst: ValueId(8),
                            index: 1,
                            ty: IrType::GC_REF,
                        },
                        IrInst::LoadLocal {
                            dst: ValueId(9),
                            index: 0,
                            ty: IrType::I32,
                        },
                        IrInst::LoadArrayElemI64 {
                            dst: ValueId(10),
                            array: ValueId(8),
                            index: ValueId(9),
                        },
                        IrInst::Xor {
                            dst: ValueId(11),
                            lhs: ValueId(7),
                            rhs: ValueId(10),
                            ty: IrType::I64,
                        },
                        IrInst::ConstI64 {
                            dst: ValueId(12),
                            value: 0x0100_0000_0000_0001_i64,
                        },
                        IrInst::Add {
                            dst: ValueId(13),
                            lhs: ValueId(11),
                            rhs: ValueId(12),
                            ty: IrType::I64,
                        },
                        IrInst::LoadArg {
                            dst: ValueId(14),
                            index: 1,
                            ty: IrType::GC_REF,
                        },
                        IrInst::LoadLocal {
                            dst: ValueId(15),
                            index: 0,
                            ty: IrType::I32,
                        },
                        IrInst::StoreArrayElemI64 {
                            array: ValueId(14),
                            index: ValueId(15),
                            value: ValueId(13),
                        },
                        IrInst::LoadLocal {
                            dst: ValueId(16),
                            index: 1,
                            ty: IrType::I64,
                        },
                        IrInst::Add {
                            dst: ValueId(17),
                            lhs: ValueId(16),
                            rhs: ValueId(13),
                            ty: IrType::I64,
                        },
                        IrInst::StoreLocal {
                            index: 1,
                            value: ValueId(17),
                            ty: IrType::I64,
                        },
                        IrInst::LoadLocal {
                            dst: ValueId(18),
                            index: 0,
                            ty: IrType::I32,
                        },
                        IrInst::ConstI32 {
                            dst: ValueId(19),
                            value: 1,
                        },
                        IrInst::Add {
                            dst: ValueId(20),
                            lhs: ValueId(18),
                            rhs: ValueId(19),
                            ty: IrType::I32,
                        },
                        IrInst::StoreLocal {
                            index: 0,
                            value: ValueId(20),
                            ty: IrType::I32,
                        },
                    ],
                    terminator: Terminator::Br { target: BlockId(1) },
                },
                BasicBlock {
                    id: BlockId(3),
                    il_start_offset: 48,
                    instructions: vec![IrInst::LoadLocal {
                        dst: ValueId(21),
                        index: 1,
                        ty: IrType::I64,
                    }],
                    terminator: Terminator::Ret(Some((ValueId(21), IrType::I64))),
                },
            ],
            safepoints: Vec::new(),
        }],
        entry_index: 0,
        method_tokens: Vec::new(),
        static_fields: Vec::new(),
    };

    let mut engine = JitExecutionEngine::new();
    let (m1, r1) = engine.compile_ir_module_with_level(&pair_i64_mod, OptLevel::Tier1Baseline)?;
    assert!(r1.unwind_entry_verified);
    assert!(m1.is_execute_read_only()?);

    let (m2, r2) = engine.compile_ir_module_with_level(&pair_i64_mod, OptLevel::Tier2Optimizing)?;
    assert!(r2.unwind_entry_verified);
    assert!(m2.is_execute_read_only()?);
    assert_eq!(r2.opt_stats.array_views_hoisted, 2);
    assert_eq!(r2.opt_stats.bounds_checks_eliminated, 1);

    let a_vals = [
        0x1122_3344_5566_7788_i64,
        -0x7000_0000_1234_5678_i64,
        0x00FF_EE00_CCAA_BB99_i64,
        i64::MIN,
    ];
    let b_init = [
        0x0102_0304_0506_0708_i64,
        0x55AA_55AA_55AA_55AA_i64,
        -1_i64,
        0x0000_0001_0000_0002_i64,
    ];
    let mut expected_sum = 0i64;
    let mut expected_b = [0i64; 4];
    for i in 0..4 {
        let out = (a_vals[i] ^ b_init[i]).wrapping_add(0x0100_0000_0000_0001_i64);
        expected_b[i] = out;
        expected_sum = expected_sum.wrapping_add(out);
    }

    for compiled in [&m1, &m2] {
        let mut heap = GcHeap::new(GcPolicy::new().with_collection_threshold(None));
        let a = heap.alloc_array(ArrayElementKind::I64, 4)?;
        let b = heap.alloc_array(ArrayElementKind::I64, 4)?;
        let b_short = heap.alloc_array(ArrayElementKind::I64, 2)?;
        for i in 0..4 {
            heap.set_array_element(a, i, ManagedValue::I64(a_vals[i]))?;
            heap.set_array_element(b, i, ManagedValue::I64(b_init[i]))?;
        }
        let mut statics = StaticStorage::default();

        // 1. Valid 64-bit fast-path load/store & accumulation
        {
            let mut ctx = JitRuntimeContext::new(&mut heap, &mut statics, &[], &[]);
            let res = compiled.invoke_with_context(
                &[JitValue::GcRef(Some(a)), JitValue::GcRef(Some(b))],
                &mut ctx,
            )?;
            assert_eq!(ctx.fault(), JitFaultKind::None);
            assert_eq!(res, Some(JitValue::I64(expected_sum)));
            for (i, &exp) in expected_b.iter().enumerate() {
                assert_eq!(heap.get_array_element(b, i)?.1, ManagedValue::I64(exp));
            }
        }
        // 2. Shorter `b` traps with exact IndexOutOfRange
        {
            let mut ctx = JitRuntimeContext::new(&mut heap, &mut statics, &[], &[]);
            let _ = compiled.invoke_with_context(
                &[JitValue::GcRef(Some(a)), JitValue::GcRef(Some(b_short))],
                &mut ctx,
            );
            assert_eq!(ctx.fault(), JitFaultKind::IndexOutOfRange);
        }
        // 3. Null `a` traps with NullReference
        {
            let mut ctx = JitRuntimeContext::new(&mut heap, &mut statics, &[], &[]);
            let _ = compiled
                .invoke_with_context(&[JitValue::GcRef(None), JitValue::GcRef(Some(b))], &mut ctx);
            assert_eq!(ctx.fault(), JitFaultKind::NullReference);
        }
        // 4. Null `b` traps with NullReference
        {
            let mut ctx = JitRuntimeContext::new(&mut heap, &mut statics, &[], &[]);
            let _ = compiled
                .invoke_with_context(&[JitValue::GcRef(Some(a)), JitValue::GcRef(None)], &mut ctx);
            assert_eq!(ctx.fault(), JitFaultKind::NullReference);
        }
    }
    Ok(())
}

#[test]
#[allow(clippy::too_many_lines)]
fn phase25c_jit_clamp_sign_fround_tier1_and_tier2_bit_exact() -> Result<()> {
    use crate::OptLevel;
    use forge_ir::FloatRoundMode;

    let single_mod = |f: IrFunction| IrModule {
        functions: vec![f],
        entry_index: 0,
        method_tokens: Vec::new(),
        static_fields: Vec::new(),
    };

    let mut engine = JitExecutionEngine::new();

    // 1. FRound (Floor, Ceiling, Truncate) for BOTH f64 and f32 across all IEEE-754 edge cases.
    let f64_cases: &[f64] = &[
        0.0,
        -0.0,
        0.1,
        -0.1,
        0.5,
        -0.5,
        0.999_999,
        -0.999_999,
        1.0,
        -1.0,
        1.5,
        -1.5,
        2.0,
        -2.0,
        4_503_599_627_370_495.5,
        -4_503_599_627_370_495.5,
        4_503_599_627_370_496.0,
        -4_503_599_627_370_496.0,
        1e20,
        -1e20,
        f64::INFINITY,
        f64::NEG_INFINITY,
        f64::NAN,
    ];
    let f32_cases: &[f32] = &[
        0.0,
        -0.0,
        0.1,
        -0.1,
        0.5,
        -0.5,
        0.999,
        -0.999,
        1.0,
        -1.0,
        1.5,
        -1.5,
        8_388_607.5,
        -8_388_607.5,
        8_388_608.0,
        -8_388_608.0,
        1e12,
        -1e12,
        f32::INFINITY,
        f32::NEG_INFINITY,
        f32::NAN,
    ];

    for mode in [
        FloatRoundMode::Floor,
        FloatRoundMode::Ceiling,
        FloatRoundMode::Truncate,
    ] {
        let f64_fn = IrFunction {
            name: format!("RoundF64_{mode}"),
            params: vec![IrType::F64],
            return_type: Some(IrType::F64),
            locals: Vec::new(),
            value_types: vec![IrType::F64, IrType::F64],
            blocks: vec![BasicBlock {
                id: BlockId(0),
                il_start_offset: 0,
                instructions: vec![
                    IrInst::LoadArg {
                        dst: ValueId(0),
                        index: 0,
                        ty: IrType::F64,
                    },
                    IrInst::FRound {
                        dst: ValueId(1),
                        src: ValueId(0),
                        ty: IrType::F64,
                        mode,
                    },
                ],
                terminator: Terminator::Ret(Some((ValueId(1), IrType::F64))),
            }],
            safepoints: Vec::new(),
        };
        let f64_mod = single_mod(f64_fn);
        let (m1, r1) = engine.compile_ir_module_with_level(&f64_mod, OptLevel::Tier1Baseline)?;
        let (m2, r2) = engine.compile_ir_module_with_level(&f64_mod, OptLevel::Tier2Optimizing)?;
        assert!(r1.unwind_entry_verified && r2.unwind_entry_verified);
        assert!(m1.is_execute_read_only()? && m2.is_execute_read_only()?);

        for &x in f64_cases {
            let expected = match mode {
                FloatRoundMode::Floor => x.floor(),
                FloatRoundMode::Ceiling => x.ceil(),
                FloatRoundMode::Truncate => x.trunc(),
            };
            for m in [&m1, &m2] {
                let got = m.invoke(&[JitValue::from_f64(x)])?;
                assert!(
                    matches!(got, Some(JitValue::F64(_))),
                    "expected F64 result for {mode}({x})"
                );
                let Some(JitValue::F64(bits)) = got else {
                    continue;
                };
                if expected.is_nan() {
                    assert!(f64::from_bits(bits).is_nan());
                } else {
                    assert_eq!(
                        bits,
                        expected.to_bits(),
                        "f64 {mode}({x}) mismatch: got {}, expected {}",
                        f64::from_bits(bits),
                        expected
                    );
                }
            }
        }

        let f32_fn = IrFunction {
            name: format!("RoundF32_{mode}"),
            params: vec![IrType::F32],
            return_type: Some(IrType::F32),
            locals: Vec::new(),
            value_types: vec![IrType::F32, IrType::F32],
            blocks: vec![BasicBlock {
                id: BlockId(0),
                il_start_offset: 0,
                instructions: vec![
                    IrInst::LoadArg {
                        dst: ValueId(0),
                        index: 0,
                        ty: IrType::F32,
                    },
                    IrInst::FRound {
                        dst: ValueId(1),
                        src: ValueId(0),
                        ty: IrType::F32,
                        mode,
                    },
                ],
                terminator: Terminator::Ret(Some((ValueId(1), IrType::F32))),
            }],
            safepoints: Vec::new(),
        };
        let f32_mod = single_mod(f32_fn);
        let (m1, _) = engine.compile_ir_module_with_level(&f32_mod, OptLevel::Tier1Baseline)?;
        let (m2, _) = engine.compile_ir_module_with_level(&f32_mod, OptLevel::Tier2Optimizing)?;
        for &x in f32_cases {
            let expected = match mode {
                FloatRoundMode::Floor => x.floor(),
                FloatRoundMode::Ceiling => x.ceil(),
                FloatRoundMode::Truncate => x.trunc(),
            };
            for m in [&m1, &m2] {
                let got = m.invoke(&[JitValue::from_f32(x)])?;
                assert!(
                    matches!(got, Some(JitValue::F32(_))),
                    "expected F32 result for {mode}({x})"
                );
                let Some(JitValue::F32(bits)) = got else {
                    continue;
                };
                if expected.is_nan() {
                    assert!(f32::from_bits(bits).is_nan());
                } else {
                    assert_eq!(
                        bits,
                        expected.to_bits(),
                        "f32 {mode}({x}) mismatch: got {}, expected {}",
                        f32::from_bits(bits),
                        expected
                    );
                }
            }
        }
    }

    // 2. Clamp (i32, i64, f64) + min > max Argument trap.
    let clamp_i32 = IrFunction {
        name: String::from("ClampI32"),
        params: vec![IrType::I32, IrType::I32, IrType::I32],
        return_type: Some(IrType::I32),
        locals: Vec::new(),
        value_types: vec![IrType::I32; 4],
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
                IrInst::Clamp {
                    dst: ValueId(3),
                    value: ValueId(0),
                    min: ValueId(1),
                    max: ValueId(2),
                    ty: IrType::I32,
                },
            ],
            terminator: Terminator::Ret(Some((ValueId(3), IrType::I32))),
        }],
        safepoints: Vec::new(),
    };
    let clamp_mod = single_mod(clamp_i32);
    let (c1, _) = engine.compile_ir_module_with_level(&clamp_mod, OptLevel::Tier1Baseline)?;
    let (c2, _) = engine.compile_ir_module_with_level(&clamp_mod, OptLevel::Tier2Optimizing)?;
    for m in [&c1, &c2] {
        assert_eq!(
            m.invoke(&[JitValue::I32(-10), JitValue::I32(-5), JitValue::I32(5)])?,
            Some(JitValue::I32(-5))
        );
        assert_eq!(
            m.invoke(&[JitValue::I32(3), JitValue::I32(-5), JitValue::I32(5)])?,
            Some(JitValue::I32(3))
        );
        assert_eq!(
            m.invoke(&[JitValue::I32(99), JitValue::I32(-5), JitValue::I32(5)])?,
            Some(JitValue::I32(5))
        );
        let res = m.invoke(&[JitValue::I32(0), JitValue::I32(10), JitValue::I32(5)]);
        assert!(
            matches!(res, Err(ref e) if e.code().number() == 548),
            "min > max must trap ArgumentException (548), got {res:?}"
        );
    }

    // 3. Sign (i64)
    let sign_i64 = IrFunction {
        name: String::from("SignI64"),
        params: vec![IrType::I64],
        return_type: Some(IrType::I32),
        locals: Vec::new(),
        value_types: vec![IrType::I64, IrType::I32],
        blocks: vec![BasicBlock {
            id: BlockId(0),
            il_start_offset: 0,
            instructions: vec![
                IrInst::LoadArg {
                    dst: ValueId(0),
                    index: 0,
                    ty: IrType::I64,
                },
                IrInst::Sign {
                    dst: ValueId(1),
                    src: ValueId(0),
                    src_ty: IrType::I64,
                },
            ],
            terminator: Terminator::Ret(Some((ValueId(1), IrType::I32))),
        }],
        safepoints: Vec::new(),
    };
    let sign_mod = single_mod(sign_i64);
    let (s1, _) = engine.compile_ir_module_with_level(&sign_mod, OptLevel::Tier1Baseline)?;
    let (s2, _) = engine.compile_ir_module_with_level(&sign_mod, OptLevel::Tier2Optimizing)?;
    for m in [&s1, &s2] {
        for (v, exp) in [(i64::MIN, -1), (-1, -1), (0, 0), (1, 1), (i64::MAX, 1)] {
            assert_eq!(m.invoke(&[JitValue::I64(v)])?, Some(JitValue::I32(exp)));
        }
    }
    Ok(())
}

#[test]
#[allow(clippy::too_many_lines)]
fn phase28b_x64_byte_indexed_rex_encodings_and_u8_jit_bce_traps() -> Result<()> {
    use crate::x64::{Assembler, Reg};
    use crate::{JitRuntimeContext, OptLevel};
    use forge_cts::StaticStorage;
    use forge_gc::{ArrayElementKind, GcHeap, GcPolicy, ManagedValue};
    use forge_ir::JitFaultKind;

    // 1. Verify exact x64 encodings for `movzx r32, byte [base + idx]` and
    //    `mov byte [base + idx], r8` including forced REX for `sil`/`dil`/`bpl`/`r8b..r15b`!
    let mut asm = Assembler::new();
    // movzx ecx, byte ptr [rdx + rax*1] => 0F B6 0C 02
    asm.movzx_rm8_indexed(Reg::Rcx, Reg::Rdx, Reg::Rax, 1)?;
    // movzx r14d, byte ptr [r13 + r15*1 + 0] => 47 0F B6 74 3D 00
    asm.movzx_rm8_indexed(Reg::R14, Reg::R13, Reg::R15, 1)?;
    // mov byte ptr [rdx + rax*1], cl => 88 0C 02 (no REX needed for cl)
    asm.mov_mr8_indexed(Reg::Rdx, Reg::Rax, 1, Reg::Rcx)?;
    // mov byte ptr [rdx + rax*1], sil => 40 88 34 02 (REX=0x40 REQUIRED for sil, NOT dh!)
    asm.mov_mr8_indexed(Reg::Rdx, Reg::Rax, 1, Reg::Rsi)?;
    // mov byte ptr [rdx + rax*1], dil => 40 88 3C 02 (REX=0x40 REQUIRED for dil, NOT bh!)
    asm.mov_mr8_indexed(Reg::Rdx, Reg::Rax, 1, Reg::Rdi)?;
    // mov byte ptr [r13 + r15*1 + 0], r14b => 47 88 74 3D 00
    asm.mov_mr8_indexed(Reg::R13, Reg::R15, 1, Reg::R14)?;
    let bytes = asm.finish()?;
    assert_eq!(
        bytes,
        vec![
            0x0F, 0xB6, 0x0C, 0x02, // movzx ecx, byte [rdx + rax]
            0x47, 0x0F, 0xB6, 0x74, 0x3D, 0x00, // movzx r14d, byte [r13 + r15 + 0]
            0x88, 0x0C, 0x02, // mov byte [rdx + rax], cl
            0x40, 0x88, 0x34, 0x02, // mov byte [rdx + rax], sil
            0x40, 0x88, 0x3C, 0x02, // mov byte [rdx + rax], dil
            0x47, 0x88, 0x74, 0x3D, 0x00, // mov byte [r13 + r15 + 0], r14b
        ]
    );

    // 2. Compile & execute a counted byte[] loop (`PairXorStoreU8(byte[] a, byte[] b) -> i32`)
    //    using high bytes 0x80..=0xFF so sign-extension vs unsigned `movzx` is decisively tested!
    //    for (int i = 0; i < a.Length; i++) {
    //        int v = (a[i] ^ b[i]) + 0x100; // high bits must truncate on store!
    //        b[i] = v;
    //        acc += a[i] + b[i];            // verifies unsigned 0..=255 zero-extension!
    //    }
    let u8_mod = IrModule {
        functions: vec![IrFunction {
            name: String::from("PairXorStoreU8"),
            params: vec![IrType::GC_REF, IrType::GC_REF],
            return_type: Some(IrType::I32),
            locals: vec![IrType::I32, IrType::I32],
            value_types: vec![
                IrType::I32,    // v0: 0
                IrType::I32,    // v1: 0
                IrType::I32,    // v2: load i (header)
                IrType::GC_REF, // v3: load a (header)
                IrType::I32,    // v4: a.Length
                IrType::GC_REF, // v5: load a
                IrType::I32,    // v6: load i
                IrType::I32,    // v7: a[i]
                IrType::GC_REF, // v8: load b
                IrType::I32,    // v9: load i
                IrType::I32,    // v10: b[i]
                IrType::I32,    // v11: a[i] ^ b[i]
                IrType::I32,    // v12: 0x300 (non-zero high bits to verify 8-bit truncation)
                IrType::I32,    // v13: v11 + 0x300
                IrType::GC_REF, // v14: load b (store)
                IrType::I32,    // v15: load i (store)
                IrType::GC_REF, // v16: load b (reload after store)
                IrType::I32,    // v17: load i (reload)
                IrType::I32,    // v18: reloaded b[i] (must be 0..=255!)
                IrType::I32,    // v19: a[i] + reloaded b[i]
                IrType::I32,    // v20: load acc
                IrType::I32,    // v21: acc + v19
                IrType::I32,    // v22: load i (step)
                IrType::I32,    // v23: 1
                IrType::I32,    // v24: i + 1
                IrType::I32,    // v25: ret acc
            ],
            blocks: vec![
                BasicBlock {
                    id: BlockId(0),
                    il_start_offset: 0,
                    instructions: vec![
                        IrInst::ConstI32 {
                            dst: ValueId(0),
                            value: 0,
                        },
                        IrInst::StoreLocal {
                            index: 0,
                            value: ValueId(0),
                            ty: IrType::I32,
                        },
                        IrInst::ConstI32 {
                            dst: ValueId(1),
                            value: 0,
                        },
                        IrInst::StoreLocal {
                            index: 1,
                            value: ValueId(1),
                            ty: IrType::I32,
                        },
                    ],
                    terminator: Terminator::Br { target: BlockId(1) },
                },
                BasicBlock {
                    id: BlockId(1),
                    il_start_offset: 8,
                    instructions: vec![
                        IrInst::LoadLocal {
                            dst: ValueId(2),
                            index: 0,
                            ty: IrType::I32,
                        },
                        IrInst::LoadArg {
                            dst: ValueId(3),
                            index: 0,
                            ty: IrType::GC_REF,
                        },
                        IrInst::LoadArrayLen {
                            dst: ValueId(4),
                            array: ValueId(3),
                        },
                    ],
                    terminator: Terminator::CondBr {
                        kind: CondBranchKind::Blt,
                        lhs: ValueId(2),
                        rhs: ValueId(4),
                        operand_ty: IrType::I32,
                        target: BlockId(2),
                        fallthrough: BlockId(3),
                    },
                },
                BasicBlock {
                    id: BlockId(2),
                    il_start_offset: 16,
                    instructions: vec![
                        IrInst::LoadArg {
                            dst: ValueId(5),
                            index: 0,
                            ty: IrType::GC_REF,
                        },
                        IrInst::LoadLocal {
                            dst: ValueId(6),
                            index: 0,
                            ty: IrType::I32,
                        },
                        IrInst::LoadArrayElemU8 {
                            dst: ValueId(7),
                            array: ValueId(5),
                            index: ValueId(6),
                        },
                        IrInst::LoadArg {
                            dst: ValueId(8),
                            index: 1,
                            ty: IrType::GC_REF,
                        },
                        IrInst::LoadLocal {
                            dst: ValueId(9),
                            index: 0,
                            ty: IrType::I32,
                        },
                        IrInst::LoadArrayElemU8 {
                            dst: ValueId(10),
                            array: ValueId(8),
                            index: ValueId(9),
                        },
                        IrInst::Xor {
                            dst: ValueId(11),
                            lhs: ValueId(7),
                            rhs: ValueId(10),
                            ty: IrType::I32,
                        },
                        IrInst::ConstI32 {
                            dst: ValueId(12),
                            value: 0x0300,
                        },
                        IrInst::Add {
                            dst: ValueId(13),
                            lhs: ValueId(11),
                            rhs: ValueId(12),
                            ty: IrType::I32,
                        },
                        IrInst::LoadArg {
                            dst: ValueId(14),
                            index: 1,
                            ty: IrType::GC_REF,
                        },
                        IrInst::LoadLocal {
                            dst: ValueId(15),
                            index: 0,
                            ty: IrType::I32,
                        },
                        IrInst::StoreArrayElemU8 {
                            array: ValueId(14),
                            index: ValueId(15),
                            value: ValueId(13),
                        },
                        IrInst::LoadArg {
                            dst: ValueId(16),
                            index: 1,
                            ty: IrType::GC_REF,
                        },
                        IrInst::LoadLocal {
                            dst: ValueId(17),
                            index: 0,
                            ty: IrType::I32,
                        },
                        IrInst::LoadArrayElemU8 {
                            dst: ValueId(18),
                            array: ValueId(16),
                            index: ValueId(17),
                        },
                        IrInst::Add {
                            dst: ValueId(19),
                            lhs: ValueId(7),
                            rhs: ValueId(18),
                            ty: IrType::I32,
                        },
                        IrInst::LoadLocal {
                            dst: ValueId(20),
                            index: 1,
                            ty: IrType::I32,
                        },
                        IrInst::Add {
                            dst: ValueId(21),
                            lhs: ValueId(20),
                            rhs: ValueId(19),
                            ty: IrType::I32,
                        },
                        IrInst::StoreLocal {
                            index: 1,
                            value: ValueId(21),
                            ty: IrType::I32,
                        },
                        IrInst::LoadLocal {
                            dst: ValueId(22),
                            index: 0,
                            ty: IrType::I32,
                        },
                        IrInst::ConstI32 {
                            dst: ValueId(23),
                            value: 1,
                        },
                        IrInst::Add {
                            dst: ValueId(24),
                            lhs: ValueId(22),
                            rhs: ValueId(23),
                            ty: IrType::I32,
                        },
                        IrInst::StoreLocal {
                            index: 0,
                            value: ValueId(24),
                            ty: IrType::I32,
                        },
                    ],
                    terminator: Terminator::Br { target: BlockId(1) },
                },
                BasicBlock {
                    id: BlockId(3),
                    il_start_offset: 48,
                    instructions: vec![IrInst::LoadLocal {
                        dst: ValueId(25),
                        index: 1,
                        ty: IrType::I32,
                    }],
                    terminator: Terminator::Ret(Some((ValueId(25), IrType::I32))),
                },
            ],
            safepoints: Vec::new(),
        }],
        entry_index: 0,
        method_tokens: Vec::new(),
        static_fields: Vec::new(),
    };

    let mut engine = JitExecutionEngine::new();
    let (m1, r1) = engine.compile_ir_module_with_level(&u8_mod, OptLevel::Tier1Baseline)?;
    assert!(r1.unwind_entry_verified);
    assert!(m1.is_execute_read_only()?);

    let (m2, r2) = engine.compile_ir_module_with_level(&u8_mod, OptLevel::Tier2Optimizing)?;
    assert!(r2.unwind_entry_verified);
    assert!(m2.is_execute_read_only()?);
    assert_eq!(r2.opt_stats.array_views_hoisted, 2);
    assert_eq!(r2.opt_stats.bounds_checks_eliminated, 1);

    let a_vals: [u8; 5] = [0x00, 0x7F, 0x80, 0xFE, 0xFF];
    let b_init: [u8; 5] = [0xFF, 0x80, 0x01, 0x55, 0xAA];
    let mut expected_b = [0u8; 5];
    let mut expected_sum = 0i32;
    for i in 0..5 {
        let out = a_vals[i] ^ b_init[i];
        expected_b[i] = out;
        expected_sum += i32::from(a_vals[i]) + i32::from(out);
    }

    for compiled in [&m1, &m2] {
        let mut heap = GcHeap::new(GcPolicy::new().with_collection_threshold(None));
        let a = heap.alloc_array(ArrayElementKind::U8, 5)?;
        let b = heap.alloc_array(ArrayElementKind::U8, 5)?;
        let b_short = heap.alloc_array(ArrayElementKind::U8, 2)?;
        for i in 0..5 {
            heap.set_array_element(a, i, ManagedValue::I32(i32::from(a_vals[i])))?;
            heap.set_array_element(b, i, ManagedValue::I32(i32::from(b_init[i])))?;
        }
        let mut statics = StaticStorage::default();

        // 1. Valid high-byte (0x80..=0xFF) unsigned load & truncated store
        {
            let mut ctx = JitRuntimeContext::new(&mut heap, &mut statics, &[], &[]);
            let res = compiled.invoke_with_context(
                &[JitValue::GcRef(Some(a)), JitValue::GcRef(Some(b))],
                &mut ctx,
            )?;
            assert_eq!(ctx.fault(), JitFaultKind::None);
            assert_eq!(res, Some(JitValue::I32(expected_sum)));
            for (i, &exp) in expected_b.iter().enumerate() {
                assert_eq!(
                    heap.get_array_element(b, i)?.1,
                    ManagedValue::I32(i32::from(exp))
                );
            }
        }
        // 2. Shorter `b` traps IndexOutOfRange
        {
            let mut ctx = JitRuntimeContext::new(&mut heap, &mut statics, &[], &[]);
            let _ = compiled.invoke_with_context(
                &[JitValue::GcRef(Some(a)), JitValue::GcRef(Some(b_short))],
                &mut ctx,
            );
            assert_eq!(ctx.fault(), JitFaultKind::IndexOutOfRange);
        }
        // 3. Null `a` traps NullReference
        {
            let mut ctx = JitRuntimeContext::new(&mut heap, &mut statics, &[], &[]);
            let _ = compiled
                .invoke_with_context(&[JitValue::GcRef(None), JitValue::GcRef(Some(b))], &mut ctx);
            assert_eq!(ctx.fault(), JitFaultKind::NullReference);
        }
        // 4. Null `b` traps NullReference
        {
            let mut ctx = JitRuntimeContext::new(&mut heap, &mut statics, &[], &[]);
            let _ = compiled
                .invoke_with_context(&[JitValue::GcRef(Some(a)), JitValue::GcRef(None)], &mut ctx);
            assert_eq!(ctx.fault(), JitFaultKind::NullReference);
        }
    }
    Ok(())
}

#[test]
fn security_audit_f05_jit_step_budget_stops_infinite_loop_in_tier1_and_tier2() -> Result<()> {
    use forge_cts::StaticStorage;
    use forge_gc::{GcHeap, GcPolicy};
    use forge_ir::JitFaultKind;

    use crate::{JitRuntimeContext, OptLevel};

    // Construct an infinite loop IR function with a back-edge SafepointPoll:
    //   bb0: br bb1
    //   bb1: safepoint_poll; br bb1
    let func = IrFunction {
        name: String::from("InfiniteLoop"),
        params: Vec::new(),
        return_type: Some(IrType::I32),
        locals: Vec::new(),
        value_types: Vec::new(),
        blocks: vec![
            BasicBlock {
                id: BlockId(0),
                il_start_offset: 0,
                instructions: Vec::new(),
                terminator: Terminator::Br { target: BlockId(1) },
            },
            BasicBlock {
                id: BlockId(1),
                il_start_offset: 2,
                instructions: vec![IrInst::SafepointPoll {
                    id: SafepointId(0),
                    live_gc_slots: Vec::new(),
                }],
                terminator: Terminator::Br { target: BlockId(1) },
            },
        ],
        safepoints: vec![SafepointMetadata {
            id: SafepointId(0),
            block: BlockId(1),
            il_offset: 2,
            live_gc_slots: Vec::new(),
        }],
    };

    for level in [OptLevel::Tier1Baseline, OptLevel::Tier2Optimizing] {
        let mut engine = JitExecutionEngine::new();
        let (compiled, _) = engine.compile_ir_function_with_level(&func, level)?;
        let mut heap = GcHeap::new(GcPolicy::default());
        let mut statics = StaticStorage::default();
        let mut ctx =
            JitRuntimeContext::new(&mut heap, &mut statics, &[], &[]).with_step_budget(250, 250);
        let Err(err) = compiled.invoke_with_context(&[], &mut ctx) else {
            return Err(ForgeError::runtime(
                590,
                "infinite JIT loop must terminate via max_steps budget",
            ));
        };
        assert_eq!(
            err.code().number(),
            518,
            "unexpected error for {level:?}: {err}"
        );
        assert_eq!(ctx.fault(), JitFaultKind::StepBudgetExceeded);
        assert!(ctx.budget_exhausted());
        assert_eq!(ctx.steps_consumed(), 250);
    }
    Ok(())
}

#[test]
#[allow(clippy::too_many_lines)]
fn phase31a_jit_checked_overflow_all_ops_tier1_and_tier2() -> Result<()> {
    use forge_cts::StaticStorage;
    use forge_gc::{GcHeap, GcPolicy};
    use forge_ir::{CheckedBinOpKind, JitFaultKind};

    use crate::{JitRuntimeContext, OptLevel};

    let i32_cases: &[(CheckedBinOpKind, i32, i32, Option<i32>)] = &[
        (CheckedBinOpKind::AddSigned, 100, 250, Some(350)),
        (CheckedBinOpKind::AddSigned, i32::MAX, 1, None),
        (CheckedBinOpKind::AddSigned, i32::MIN, -1, None),
        (
            CheckedBinOpKind::AddUnsigned,
            0x7FFF_FFFF,
            1,
            Some(i32::MIN),
        ),
        (CheckedBinOpKind::AddUnsigned, -1, 1, None), // u32::MAX + 1
        (CheckedBinOpKind::SubSigned, 50, 80, Some(-30)),
        (CheckedBinOpKind::SubSigned, i32::MIN, 1, None),
        (CheckedBinOpKind::SubUnsigned, 10, 10, Some(0)),
        (CheckedBinOpKind::SubUnsigned, 0, 1, None),
        (CheckedBinOpKind::MulSigned, -12, 30, Some(-360)),
        (CheckedBinOpKind::MulSigned, i32::MAX, 2, None),
        (CheckedBinOpKind::MulSigned, i32::MIN, -1, None),
        (CheckedBinOpKind::MulUnsigned, 65_535, 65_537, Some(-1)), // 0xFFFF_FFFF
        (CheckedBinOpKind::MulUnsigned, 65_536, 65_536, None),     // 2^32 overflows u32
    ];

    let i64_cases: &[(CheckedBinOpKind, i64, i64, Option<i64>)] = &[
        (
            CheckedBinOpKind::AddSigned,
            1_000_000_000_000,
            42,
            Some(1_000_000_000_042),
        ),
        (CheckedBinOpKind::AddSigned, i64::MAX, 1, None),
        (CheckedBinOpKind::AddUnsigned, -1, 1, None),
        (CheckedBinOpKind::SubSigned, i64::MIN, 1, None),
        (CheckedBinOpKind::SubUnsigned, 0, 1, None),
        (CheckedBinOpKind::MulSigned, i64::MAX, 2, None),
        (CheckedBinOpKind::MulUnsigned, 1i64 << 32, 1i64 << 32, None),
        (
            CheckedBinOpKind::MulUnsigned,
            1i64 << 32,
            (1i64 << 32) - 1,
            Some((1i64 << 32).wrapping_mul((1i64 << 32) - 1)),
        ),
    ];

    for level in [OptLevel::Tier1Baseline, OptLevel::Tier2Optimizing] {
        for &(op, a, b, expected) in i32_cases {
            let func = IrFunction {
                name: format!("CheckedI32_{op:?}"),
                params: vec![IrType::I32, IrType::I32],
                return_type: Some(IrType::I32),
                locals: Vec::new(),
                value_types: vec![IrType::I32, IrType::I32, IrType::I32],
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
                        IrInst::CheckedBinOp {
                            dst: ValueId(2),
                            lhs: ValueId(0),
                            rhs: ValueId(1),
                            ty: IrType::I32,
                            op,
                        },
                    ],
                    terminator: Terminator::Ret(Some((ValueId(2), IrType::I32))),
                }],
                safepoints: Vec::new(),
            };
            let mut engine = JitExecutionEngine::new();
            let (compiled, _) = engine.compile_ir_function_with_level(&func, level)?;
            assert!(compiled.unwind_entry_verified());
            let mut heap = GcHeap::new(GcPolicy::default());
            let mut statics = StaticStorage::default();
            let mut ctx = JitRuntimeContext::new(&mut heap, &mut statics, &[], &[]);
            let res = compiled.invoke_with_context(&[JitValue::I32(a), JitValue::I32(b)], &mut ctx);
            if let Some(want) = expected {
                assert_eq!(
                    res?,
                    Some(JitValue::I32(want)),
                    "{level:?} {op:?}({a}, {b})"
                );
                assert_eq!(ctx.fault(), JitFaultKind::None);
            } else {
                let err = res.err().ok_or_else(|| {
                    ForgeError::runtime(799, format!("expected overflow for {op:?}({a}, {b})"))
                })?;
                assert_eq!(err.code().number(), 523);
                assert_eq!(ctx.fault(), JitFaultKind::ArithmeticOverflow);
            }
        }

        for &(op, a, b, expected) in i64_cases {
            let func = IrFunction {
                name: format!("CheckedI64_{op:?}"),
                params: vec![IrType::I64, IrType::I64],
                return_type: Some(IrType::I64),
                locals: Vec::new(),
                value_types: vec![IrType::I64, IrType::I64, IrType::I64],
                blocks: vec![BasicBlock {
                    id: BlockId(0),
                    il_start_offset: 0,
                    instructions: vec![
                        IrInst::LoadArg {
                            dst: ValueId(0),
                            index: 0,
                            ty: IrType::I64,
                        },
                        IrInst::LoadArg {
                            dst: ValueId(1),
                            index: 1,
                            ty: IrType::I64,
                        },
                        IrInst::CheckedBinOp {
                            dst: ValueId(2),
                            lhs: ValueId(0),
                            rhs: ValueId(1),
                            ty: IrType::I64,
                            op,
                        },
                    ],
                    terminator: Terminator::Ret(Some((ValueId(2), IrType::I64))),
                }],
                safepoints: Vec::new(),
            };
            let mut engine = JitExecutionEngine::new();
            let (compiled, _) = engine.compile_ir_function_with_level(&func, level)?;
            assert!(compiled.unwind_entry_verified());
            let mut heap = GcHeap::new(GcPolicy::default());
            let mut statics = StaticStorage::default();
            let mut ctx = JitRuntimeContext::new(&mut heap, &mut statics, &[], &[]);
            let res = compiled.invoke_with_context(&[JitValue::I64(a), JitValue::I64(b)], &mut ctx);
            if let Some(want) = expected {
                assert_eq!(
                    res?,
                    Some(JitValue::I64(want)),
                    "{level:?} {op:?}({a}, {b})"
                );
                assert_eq!(ctx.fault(), JitFaultKind::None);
            } else {
                let err = res.err().ok_or_else(|| {
                    ForgeError::runtime(799, format!("expected overflow for {op:?}({a}, {b})"))
                })?;
                assert_eq!(err.code().number(), 523);
                assert_eq!(ctx.fault(), JitFaultKind::ArithmeticOverflow);
            }
        }
    }
    Ok(())
}
