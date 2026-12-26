//! Unit tests for `forge-ir` IR validation, CFG splitting, stack discipline, and
//! safepoint extraction.

use forge_foundation::Result;

use crate::{
    BasicBlock, BlockId, CondBranchKind, IrFunction, IrInst, IrModule, IrType, JitEligibility,
    SafepointId, SafepointMetadata, Terminator, ValueId,
};

#[test]
#[allow(clippy::too_many_lines)]
fn validates_looping_cfg_with_safepoint_metadata() -> Result<()> {
    // Models a loop summing 1..=n with an explicit back-edge safepoint.
    let func = IrFunction {
        name: String::from("SumLoop"),
        params: vec![IrType::I32],
        return_type: Some(IrType::I32),
        locals: vec![IrType::I32, IrType::I32, IrType::GC_REF],
        value_types: vec![
            IrType::I32, // v0: 0
            IrType::I32, // v1: 1
            IrType::I32, // v2: i
            IrType::I32, // v3: n
            IrType::I32, // v4: acc
            IrType::I32, // v5: acc + i
            IrType::I32, // v6: i + 1
            IrType::I32, // v7: final acc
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
                il_start_offset: 14,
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
                    IrInst::Safepoint {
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
            il_offset: 26,
            live_gc_slots: vec![2],
        }],
    };

    func.validate()?;
    assert!(func.locals[2].is_gc_ref());
    assert_eq!(func.safepoints[0].live_gc_slots, vec![2]);
    Ok(())
}

#[test]
fn rejects_invalid_branch_target_and_return_mismatch() {
    let bad_target = IrFunction {
        name: String::from("BadBranch"),
        params: Vec::new(),
        return_type: None,
        locals: Vec::new(),
        value_types: Vec::new(),
        blocks: vec![BasicBlock {
            id: BlockId(0),
            il_start_offset: 0,
            instructions: Vec::new(),
            terminator: Terminator::Br { target: BlockId(9) },
        }],
        safepoints: Vec::new(),
    };
    assert!(bad_target.validate().is_err());

    let bad_ret = IrFunction {
        name: String::from("BadRet"),
        params: Vec::new(),
        return_type: Some(IrType::I32),
        locals: Vec::new(),
        value_types: Vec::new(),
        blocks: vec![BasicBlock {
            id: BlockId(0),
            il_start_offset: 0,
            instructions: Vec::new(),
            terminator: Terminator::Ret(None),
        }],
        safepoints: Vec::new(),
    };
    assert!(bad_ret.validate().is_err());
}

#[test]
fn validates_multi_function_ir_module_and_rejects_bad_callee() -> Result<()> {
    let helper = IrFunction {
        name: String::from("Double"),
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
                IrInst::Add {
                    dst: ValueId(1),
                    lhs: ValueId(0),
                    rhs: ValueId(0),
                    ty: IrType::I32,
                },
            ],
            terminator: Terminator::Ret(Some((ValueId(1), IrType::I32))),
        }],
        safepoints: Vec::new(),
    };

    let caller = IrFunction {
        name: String::from("Caller"),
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
    };

    let module = IrModule {
        functions: vec![caller, helper],
        entry_index: 0,
        method_tokens: Vec::new(),
        static_fields: Vec::new(),
    };
    module.validate()?;

    let mut bad_module = module;
    bad_module.functions[0].blocks[0].instructions[1] = IrInst::Call {
        dst: Some(ValueId(1)),
        callee_index: 99,
        args: vec![ValueId(0)],
        return_type: Some(IrType::I32),
    };
    assert!(bad_module.validate().is_err());

    let elig = JitEligibility::Unsupported {
        reason: String::from("ldstr"),
    };
    assert!(!elig.is_eligible());
    assert_eq!(elig.unsupported_reason(), Some("ldstr"));
    Ok(())
}

#[test]
fn lowers_cil_loop_with_cfg_splitting_and_backedge_safepoint() -> Result<()> {
    use std::collections::HashMap;

    use forge_cil::CilDecoder;

    // CIL for: int acc = 0; while (n > 0) { acc += n; n -= 1; } return acc;
    // 00: ldc.i4.0 (0x16)
    // 01: stloc.0  (0x0A)
    // 02: ldarg.0  (0x02)         <-- loop header
    // 03: ldc.i4.0 (0x16)
    // 04: ble.s +12 (0x31, 0x0C)  --> target = 0x06 + 12 = 0x12 (18)
    // 06: ldloc.0  (0x06)
    // 07: ldarg.0  (0x02)
    // 08: add      (0x58)
    // 09: stloc.0  (0x0A)
    // 0A: ldarg.0  (0x02)
    // 0B: ldc.i4.1 (0x17)
    // 0C: sub      (0x59)
    // 0D: starg.s 0 (0x10, 0x00)
    // 0F: br.s -15 (0x2B, 0xF1)   --> target = 0x11 - 15 = 0x02
    // 11: nop      (0x00)         (unreachable dead byte? wait: target of ble is 0x12!)
    // Actually let's set ble.s delta to +11 -> 0x06 + 11 = 0x11:
    // 11: ldloc.0  (0x06)
    // 12: ret      (0x2A)
    let cil: &[u8] = &[
        0x16, 0x0A, 0x02, 0x16, 0x31, 0x0B, 0x06, 0x02, 0x58, 0x0A, 0x02, 0x17, 0x59, 0x10, 0x00,
        0x2B, 0xF1, 0x06, 0x2A,
    ];
    let decoded = CilDecoder::decode_all(cil)?;
    let outcome = crate::lower_cil_instructions(
        "SumDown",
        vec![IrType::I32],
        Some(IrType::I32),
        vec![IrType::I32],
        &decoded,
        &HashMap::new(),
    )?;

    let Some(ir_fn) = outcome.as_lowered() else {
        return Err(forge_foundation::ForgeError::runtime(
            799,
            "expected SumDown to be JIT-eligible",
        ));
    };

    // Expect 4 blocks: entry (IL_0000), loop header (IL_0002), loop body (IL_0006), exit (IL_0011)
    assert_eq!(ir_fn.blocks.len(), 4);
    assert_eq!(ir_fn.blocks[0].il_start_offset, 0x00);
    assert_eq!(ir_fn.blocks[1].il_start_offset, 0x02);
    assert_eq!(ir_fn.blocks[2].il_start_offset, 0x06);
    assert_eq!(ir_fn.blocks[3].il_start_offset, 0x11);
    // Loop back-edge at IL_000F must have emitted an active SafepointPoll!
    assert_eq!(ir_fn.safepoints.len(), 1);
    assert_eq!(ir_fn.safepoints[0].il_offset, 0x0F);
    assert!(
        ir_fn.blocks[2]
            .instructions
            .iter()
            .any(|inst| matches!(inst, IrInst::SafepointPoll { .. }))
    );
    Ok(())
}

#[test]
fn validates_static_field_load_store_and_safepoint_poll_ir() -> Result<()> {
    use forge_metadata::{MetadataToken, TableId};

    let tok_i32 = MetadataToken::for_table(TableId::Field, 1)?;
    let tok_i64 = MetadataToken::for_table(TableId::Field, 2)?;
    let func = IrFunction {
        name: String::from("MutateStatics"),
        params: vec![IrType::I32],
        return_type: Some(IrType::I64),
        locals: vec![IrType::GC_REF],
        value_types: vec![
            IrType::I32, // v0: old i32 static
            IrType::I32, // v1: delta
            IrType::I32, // v2: new i32 static
            IrType::I64, // v3: old i64 static
            IrType::I64, // v4: widened i32
            IrType::I64, // v5: new i64 static
        ],
        blocks: vec![BasicBlock {
            id: BlockId(0),
            il_start_offset: 0,
            instructions: vec![
                IrInst::LoadStaticI32 {
                    dst: ValueId(0),
                    field_slot: 0,
                },
                IrInst::LoadArg {
                    dst: ValueId(1),
                    index: 0,
                    ty: IrType::I32,
                },
                IrInst::Add {
                    dst: ValueId(2),
                    lhs: ValueId(0),
                    rhs: ValueId(1),
                    ty: IrType::I32,
                },
                IrInst::StoreStaticI32 {
                    field_slot: 0,
                    value: ValueId(2),
                },
                IrInst::SafepointPoll {
                    id: SafepointId(0),
                    live_gc_slots: vec![0],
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
        safepoints: vec![SafepointMetadata {
            id: SafepointId(0),
            block: BlockId(0),
            il_offset: 12,
            live_gc_slots: vec![0],
        }],
    };

    let module = IrModule {
        functions: vec![func],
        entry_index: 0,
        method_tokens: Vec::new(),
        static_fields: vec![
            crate::StaticFieldRef {
                token: tok_i32,
                ty: IrType::I32,
            },
            crate::StaticFieldRef {
                token: tok_i64,
                ty: IrType::I64,
            },
        ],
    };
    module.validate()?;

    // Mismatched static slot type must fail validation.
    let mut bad_module = module;
    bad_module.static_fields[0].ty = IrType::I64;
    assert!(bad_module.validate().is_err());
    Ok(())
}

#[test]
fn lowers_cil_ternary_with_non_empty_merge_stack() -> Result<()> {
    use std::collections::HashMap;

    use forge_cil::CilDecoder;

    // CIL for: return (arg0 != 0) ? 10 : 20;
    // 00: ldarg.0   (0x02)
    // 01: brfalse.s +4 (0x2C, 0x04) -> target = 0x03 + 4 = 0x07
    // 03: ldc.i4.s 10 (0x1F, 0x0A)
    // 05: br.s +2   (0x2B, 0x02)    -> target = 0x07 + 2 = 0x09
    // 07: ldc.i4.s 20 (0x1F, 0x14)
    // 09: ret       (0x2A)
    let cil: &[u8] = &[0x02, 0x2C, 0x04, 0x1F, 0x0A, 0x2B, 0x02, 0x1F, 0x14, 0x2A];
    let decoded = CilDecoder::decode_all(cil)?;
    let outcome = crate::lower_cil_instructions(
        "Ternary",
        vec![IrType::I32],
        Some(IrType::I32),
        Vec::new(),
        &decoded,
        &HashMap::new(),
    )?;

    let Some(ir_fn) = outcome.as_lowered() else {
        return Err(forge_foundation::ForgeError::runtime(
            799,
            "expected Ternary to be JIT-eligible",
        ));
    };

    // Synthetic spill slot allocated for the merged value at IL_0009.
    assert_eq!(ir_fn.locals.len(), 1);
    assert_eq!(ir_fn.blocks.len(), 4);
    Ok(())
}

#[test]
fn reports_unsupported_for_ldstr_and_errors_on_stack_underflow() -> Result<()> {
    use std::collections::HashMap;

    use forge_cil::CilDecoder;

    // ldstr 0x70000001; pop; ret
    let ldstr_cil: &[u8] = &[0x72, 0x01, 0x00, 0x00, 0x70, 0x26, 0x2A];
    let decoded = CilDecoder::decode_all(ldstr_cil)?;
    let outcome = crate::lower_cil_instructions(
        "UsesString",
        Vec::new(),
        None,
        Vec::new(),
        &decoded,
        &HashMap::new(),
    )?;
    assert!(!outcome.eligibility().is_eligible());

    // add; ret (stack underflow)
    let bad_cil: &[u8] = &[0x58, 0x2A];
    let bad_decoded = CilDecoder::decode_all(bad_cil)?;
    let err = crate::lower_cil_instructions(
        "Underflow",
        Vec::new(),
        Some(IrType::I32),
        Vec::new(),
        &bad_decoded,
        &HashMap::new(),
    );
    assert!(err.is_err());
    Ok(())
}

#[test]
#[allow(clippy::too_many_lines)]
fn validates_phase7c_array_object_field_ir_and_fault_kinds() -> Result<()> {
    use forge_metadata::{ElementType, MetadataToken, TableId};

    // ElementType mapping supports int[], Object, Class as GC_REF while excluding String/string[].
    assert_eq!(
        IrType::from_element_type(&ElementType::SzArray(Box::new(ElementType::I4))),
        Some(IrType::GC_REF)
    );
    assert_eq!(
        IrType::from_element_type(&ElementType::Object),
        Some(IrType::GC_REF)
    );
    let class_tok = MetadataToken::for_table(TableId::TypeDef, 2)?;
    assert_eq!(
        IrType::from_element_type(&ElementType::Class(class_tok)),
        Some(IrType::GC_REF)
    );
    assert_eq!(IrType::from_element_type(&ElementType::String), None);
    assert_eq!(
        IrType::from_element_type(&ElementType::SzArray(Box::new(ElementType::String))),
        None
    );

    // JitFaultKind round-trips cleanly and maps to canonical runtime codes.
    for fault in [
        crate::JitFaultKind::None,
        crate::JitFaultKind::DivideByZero,
        crate::JitFaultKind::ArithmeticOverflow,
        crate::JitFaultKind::NullReference,
        crate::JitFaultKind::IndexOutOfRange,
        crate::JitFaultKind::NegativeArrayLength,
        crate::JitFaultKind::RuntimeError,
    ] {
        assert_eq!(crate::JitFaultKind::from_u32(fault.as_u32()), fault);
    }
    assert_eq!(
        crate::JitFaultKind::DivideByZero.runtime_error_code(),
        Some(522)
    );
    assert_eq!(
        crate::JitFaultKind::NullReference.runtime_error_code(),
        Some(540)
    );
    assert_eq!(
        crate::JitFaultKind::IndexOutOfRange.runtime_error_code(),
        Some(542)
    );
    assert_eq!(
        crate::JitFaultKind::NegativeArrayLength.runtime_error_code(),
        Some(523)
    );

    // Valid IR using array allocation/len/load/store + instance alloc/fields + write barrier.
    let func = IrFunction {
        name: String::from("AllocAndMutate"),
        params: vec![IrType::I32],
        return_type: Some(IrType::I32),
        locals: vec![IrType::GC_REF, IrType::GC_REF],
        value_types: vec![
            IrType::I32,    // v0: len
            IrType::GC_REF, // v1: int[]
            IrType::I32,    // v2: idx 0
            IrType::I32,    // v3: val 77
            IrType::I32,    // v4: arr.Length
            IrType::I32,    // v5: arr[0]
            IrType::GC_REF, // v6: obj1
            IrType::GC_REF, // v7: obj2
            IrType::GC_REF, // v8: null
            IrType::GC_REF, // v9: loaded ref
            IrType::I32,    // v10: loaded field i32
            IrType::I32,    // v11: sum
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
                    value: 77,
                },
                IrInst::StoreArrayElemI32 {
                    array: ValueId(1),
                    index: ValueId(2),
                    value: ValueId(3),
                },
                IrInst::LoadArrayLen {
                    dst: ValueId(4),
                    array: ValueId(1),
                },
                IrInst::LoadArrayElemI32 {
                    dst: ValueId(5),
                    array: ValueId(1),
                    index: ValueId(2),
                },
                IrInst::AllocInstance {
                    dst: ValueId(6),
                    type_id: 64,
                    field_count: 2,
                },
                IrInst::AllocInstance {
                    dst: ValueId(7),
                    type_id: 64,
                    field_count: 2,
                },
                IrInst::ConstNull { dst: ValueId(8) },
                IrInst::StoreFieldI32 {
                    object: ValueId(7),
                    field_slot: 0,
                    value: ValueId(5),
                },
                IrInst::StoreFieldRef {
                    object: ValueId(7),
                    field_slot: 1,
                    value: ValueId(8),
                },
                IrInst::StoreFieldRef {
                    object: ValueId(6),
                    field_slot: 1,
                    value: ValueId(7),
                },
                IrInst::StoreLocal {
                    index: 1,
                    value: ValueId(6),
                    ty: IrType::GC_REF,
                },
                IrInst::LoadFieldRef {
                    dst: ValueId(9),
                    object: ValueId(6),
                    field_slot: 1,
                },
                IrInst::LoadFieldI32 {
                    dst: ValueId(10),
                    object: ValueId(9),
                    field_slot: 0,
                },
                IrInst::Add {
                    dst: ValueId(11),
                    lhs: ValueId(4),
                    rhs: ValueId(10),
                    ty: IrType::I32,
                },
            ],
            terminator: Terminator::Ret(Some((ValueId(11), IrType::I32))),
        }],
        safepoints: Vec::new(),
    };
    func.validate()?;

    // Validator MUST reject non-GC_REF destination on AllocArrayI32 / AllocInstance.
    let mut bad = func;
    bad.value_types[1] = IrType::I64;
    assert!(bad.validate().is_err());
    Ok(())
}
