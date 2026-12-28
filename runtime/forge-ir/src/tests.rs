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

    // ElementType mapping supports int[], Object, Class, String as GC_REF while excluding string[].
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
    assert_eq!(
        IrType::from_element_type(&ElementType::String),
        Some(IrType::GC_REF)
    );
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

#[test]
#[allow(clippy::too_many_lines)]
fn opt_constant_folding_handles_ops_and_preserves_trapping_divisions() -> Result<()> {
    // Computes: ((10 + 20) * 3 - 5) / 5 + (1 << 4) + (0xFF & 0x0F) + (100 > 50 ? 1 : 0)
    // = (90 - 5) / 5 + 16 + 15 + 1 = 17 + 16 + 15 + 1 = 49
    // Also includes a guarded div-by-zero and MIN / -1 that MUST NOT be folded!
    let mut func = IrFunction {
        name: String::from("ConstFoldExpr"),
        params: Vec::new(),
        return_type: Some(IrType::I32),
        locals: Vec::new(),
        value_types: vec![
            IrType::I32, // v0: 10
            IrType::I32, // v1: 20
            IrType::I32, // v2: 10 + 20 = 30
            IrType::I32, // v3: 3
            IrType::I32, // v4: 30 * 3 = 90
            IrType::I32, // v5: 5
            IrType::I32, // v6: 90 - 5 = 85
            IrType::I32, // v7: 85 / 5 = 17
            IrType::I32, // v8: 1
            IrType::I32, // v9: 4
            IrType::I32, // v10: 1 << 4 = 16
            IrType::I32, // v11: 17 + 16 = 33
            IrType::I32, // v12: 0xFF
            IrType::I32, // v13: 0x0F
            IrType::I32, // v14: 0xFF & 0x0F = 15
            IrType::I32, // v15: 33 + 15 = 48
            IrType::I32, // v16: 100
            IrType::I32, // v17: 50
            IrType::I32, // v18: 100 > 50 = 1
            IrType::I32, // v19: 48 + 1 = 49
        ],
        blocks: vec![BasicBlock {
            id: BlockId(0),
            il_start_offset: 0,
            instructions: vec![
                IrInst::ConstI32 {
                    dst: ValueId(0),
                    value: 10,
                },
                IrInst::ConstI32 {
                    dst: ValueId(1),
                    value: 20,
                },
                IrInst::Add {
                    dst: ValueId(2),
                    lhs: ValueId(0),
                    rhs: ValueId(1),
                    ty: IrType::I32,
                },
                IrInst::ConstI32 {
                    dst: ValueId(3),
                    value: 3,
                },
                IrInst::Mul {
                    dst: ValueId(4),
                    lhs: ValueId(2),
                    rhs: ValueId(3),
                    ty: IrType::I32,
                },
                IrInst::ConstI32 {
                    dst: ValueId(5),
                    value: 5,
                },
                IrInst::Sub {
                    dst: ValueId(6),
                    lhs: ValueId(4),
                    rhs: ValueId(5),
                    ty: IrType::I32,
                },
                IrInst::Div {
                    dst: ValueId(7),
                    lhs: ValueId(6),
                    rhs: ValueId(5),
                    ty: IrType::I32,
                },
                IrInst::ConstI32 {
                    dst: ValueId(8),
                    value: 1,
                },
                IrInst::ConstI32 {
                    dst: ValueId(9),
                    value: 4,
                },
                IrInst::Shl {
                    dst: ValueId(10),
                    lhs: ValueId(8),
                    rhs: ValueId(9),
                    ty: IrType::I32,
                },
                IrInst::Add {
                    dst: ValueId(11),
                    lhs: ValueId(7),
                    rhs: ValueId(10),
                    ty: IrType::I32,
                },
                IrInst::ConstI32 {
                    dst: ValueId(12),
                    value: 0xFF,
                },
                IrInst::ConstI32 {
                    dst: ValueId(13),
                    value: 0x0F,
                },
                IrInst::And {
                    dst: ValueId(14),
                    lhs: ValueId(12),
                    rhs: ValueId(13),
                    ty: IrType::I32,
                },
                IrInst::Add {
                    dst: ValueId(15),
                    lhs: ValueId(11),
                    rhs: ValueId(14),
                    ty: IrType::I32,
                },
                IrInst::ConstI32 {
                    dst: ValueId(16),
                    value: 100,
                },
                IrInst::ConstI32 {
                    dst: ValueId(17),
                    value: 50,
                },
                IrInst::Cgt {
                    dst: ValueId(18),
                    lhs: ValueId(16),
                    rhs: ValueId(17),
                    operand_ty: IrType::I32,
                },
                IrInst::Add {
                    dst: ValueId(19),
                    lhs: ValueId(15),
                    rhs: ValueId(18),
                    ty: IrType::I32,
                },
            ],
            terminator: Terminator::Ret(Some((ValueId(19), IrType::I32))),
        }],
        safepoints: Vec::new(),
    };

    let stats = crate::optimize_function(&mut func)?;
    assert!(stats.constants_folded >= 10);
    assert!(stats.dead_instructions_removed >= 10);
    assert_eq!(func.blocks[0].instructions.len(), 1);
    assert_eq!(
        func.blocks[0].instructions[0],
        IrInst::ConstI32 {
            dst: ValueId(0),
            value: 49
        }
    );

    // Guarded divide-by-zero and MIN / -1 MUST remain un-folded and un-eliminated!
    let mut div_trap = IrFunction {
        name: String::from("TrapDiv"),
        params: Vec::new(),
        return_type: Some(IrType::I32),
        locals: Vec::new(),
        value_types: vec![
            IrType::I32, // v0: i32::MIN
            IrType::I32, // v1: -1
            IrType::I32, // v2: MIN / -1 (unused, still side-effecting!)
            IrType::I32, // v3: 0
            IrType::I32, // v4: 1 / 0 (returned)
        ],
        blocks: vec![BasicBlock {
            id: BlockId(0),
            il_start_offset: 0,
            instructions: vec![
                IrInst::ConstI32 {
                    dst: ValueId(0),
                    value: i32::MIN,
                },
                IrInst::ConstI32 {
                    dst: ValueId(1),
                    value: -1,
                },
                IrInst::Div {
                    dst: ValueId(2),
                    lhs: ValueId(0),
                    rhs: ValueId(1),
                    ty: IrType::I32,
                },
                IrInst::ConstI32 {
                    dst: ValueId(3),
                    value: 0,
                },
                IrInst::Div {
                    dst: ValueId(4),
                    lhs: ValueId(1),
                    rhs: ValueId(3),
                    ty: IrType::I32,
                },
            ],
            terminator: Terminator::Ret(Some((ValueId(4), IrType::I32))),
        }],
        safepoints: Vec::new(),
    };
    let trap_stats = crate::optimize_function(&mut div_trap)?;
    assert_eq!(trap_stats.constants_folded, 0);
    let div_count = div_trap.blocks[0]
        .instructions
        .iter()
        .filter(|i| matches!(i, IrInst::Div { .. }))
        .count();
    assert_eq!(
        div_count, 2,
        "trapping divisions must never be folded or eliminated"
    );
    Ok(())
}

#[test]
#[allow(clippy::too_many_lines)]
fn opt_algebraic_identities_strength_reduction_and_branch_pruning() -> Result<()> {
    // f(x):
    //   a = ((x + 0) - 0) * 1
    //   b = (a | 0) ^ 0
    //   c = (b & -1) / 1
    //   d = c * 8          --> c << 3
    //   e = (x - x) + (x ^ x) + (x * 0)  --> 0
    //   if (1 != 0) goto bb1 else goto bb2 (unreachable!)
    //   bb1: return d + e  --> d
    //   bb2: return 999
    let mut func = IrFunction {
        name: String::from("AlgebraicAndPrune"),
        params: vec![IrType::I32],
        return_type: Some(IrType::I32),
        locals: Vec::new(),
        value_types: vec![IrType::I32; 19],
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
                        value: 0,
                    },
                    IrInst::ConstI32 {
                        dst: ValueId(2),
                        value: 1,
                    },
                    IrInst::ConstI32 {
                        dst: ValueId(3),
                        value: -1,
                    },
                    IrInst::ConstI32 {
                        dst: ValueId(4),
                        value: 8,
                    },
                    IrInst::Add {
                        dst: ValueId(5),
                        lhs: ValueId(0),
                        rhs: ValueId(1),
                        ty: IrType::I32,
                    },
                    IrInst::Sub {
                        dst: ValueId(6),
                        lhs: ValueId(5),
                        rhs: ValueId(1),
                        ty: IrType::I32,
                    },
                    IrInst::Mul {
                        dst: ValueId(7),
                        lhs: ValueId(6),
                        rhs: ValueId(2),
                        ty: IrType::I32,
                    },
                    IrInst::Or {
                        dst: ValueId(8),
                        lhs: ValueId(7),
                        rhs: ValueId(1),
                        ty: IrType::I32,
                    },
                    IrInst::Xor {
                        dst: ValueId(9),
                        lhs: ValueId(8),
                        rhs: ValueId(1),
                        ty: IrType::I32,
                    },
                    IrInst::And {
                        dst: ValueId(10),
                        lhs: ValueId(9),
                        rhs: ValueId(3),
                        ty: IrType::I32,
                    },
                    IrInst::Div {
                        dst: ValueId(11),
                        lhs: ValueId(10),
                        rhs: ValueId(2),
                        ty: IrType::I32,
                    },
                    IrInst::Mul {
                        dst: ValueId(12),
                        lhs: ValueId(11),
                        rhs: ValueId(4),
                        ty: IrType::I32,
                    },
                    IrInst::Sub {
                        dst: ValueId(13),
                        lhs: ValueId(0),
                        rhs: ValueId(0),
                        ty: IrType::I32,
                    },
                    IrInst::Xor {
                        dst: ValueId(14),
                        lhs: ValueId(0),
                        rhs: ValueId(0),
                        ty: IrType::I32,
                    },
                    IrInst::Mul {
                        dst: ValueId(15),
                        lhs: ValueId(0),
                        rhs: ValueId(1),
                        ty: IrType::I32,
                    },
                    IrInst::Add {
                        dst: ValueId(16),
                        lhs: ValueId(13),
                        rhs: ValueId(14),
                        ty: IrType::I32,
                    },
                    IrInst::Add {
                        dst: ValueId(17),
                        lhs: ValueId(16),
                        rhs: ValueId(15),
                        ty: IrType::I32,
                    },
                ],
                terminator: Terminator::BrTrue {
                    cond: ValueId(2),
                    cond_ty: IrType::I32,
                    target: BlockId(1),
                    fallthrough: BlockId(2),
                },
            },
            BasicBlock {
                id: BlockId(1),
                il_start_offset: 32,
                instructions: vec![IrInst::Add {
                    dst: ValueId(18),
                    lhs: ValueId(12),
                    rhs: ValueId(17),
                    ty: IrType::I32,
                }],
                terminator: Terminator::Ret(Some((ValueId(18), IrType::I32))),
            },
            BasicBlock {
                id: BlockId(2),
                il_start_offset: 48,
                instructions: vec![IrInst::ConstI32 {
                    dst: ValueId(18),
                    value: 999,
                }],
                terminator: Terminator::Ret(Some((ValueId(18), IrType::I32))),
            },
        ],
        safepoints: Vec::new(),
    };

    let stats = crate::optimize_function(&mut func)?;
    assert!(stats.algebraic_simplifications >= 10);
    assert!(stats.constants_folded >= 1);
    assert!(stats.dead_instructions_removed >= 2);
    // Unreachable bb2 must be pruned cleanly!
    assert_eq!(func.blocks.len(), 2);
    assert_eq!(
        func.blocks[0].terminator,
        Terminator::Br { target: BlockId(1) }
    );
    // x * 8 must be strength-reduced to Shl by 3!
    assert!(
        func.blocks[0]
            .instructions
            .iter()
            .any(|inst| matches!(inst, IrInst::Shl { .. })),
        "expected Mul by 8 to be strength-reduced to Shl"
    );
    assert!(
        !func.blocks[0]
            .instructions
            .iter()
            .any(|inst| matches!(inst, IrInst::Mul { .. })),
        "expected all Mul instructions eliminated"
    );
    Ok(())
}

#[test]
fn opt_local_promotion_copy_propagation_and_cil_lowering() -> Result<()> {
    use std::collections::HashMap;

    use forge_cil::CilDecoder;

    // CIL:
    //   loc0 = arg0 + 0;
    //   loc1 = loc0 * 4;
    //   return loc1 + loc0;
    // 00: ldarg.0    (0x02)
    // 01: ldc.i4.0   (0x16)
    // 02: add        (0x58)
    // 03: stloc.0    (0x0A)
    // 04: ldloc.0    (0x06)
    // 05: ldc.i4.4   (0x1A)
    // 06: mul        (0x5A)
    // 07: stloc.1    (0x0B)
    // 08: ldloc.1    (0x07)
    // 09: ldloc.0    (0x06)
    // 0A: add        (0x58)
    // 0B: ret        (0x2A)
    let cil: &[u8] = &[
        0x02, 0x16, 0x58, 0x0A, 0x06, 0x1A, 0x5A, 0x0B, 0x07, 0x06, 0x58, 0x2A,
    ];
    let decoded = CilDecoder::decode_all(cil)?;
    let mut ir_fn = crate::lower_cil_instructions(
        "LocalCopyProp",
        vec![IrType::I32],
        Some(IrType::I32),
        vec![IrType::I32, IrType::I32],
        &decoded,
        &HashMap::new(),
    )?
    .as_lowered()
    .cloned()
    .ok_or_else(|| forge_foundation::ForgeError::runtime(799, "expected eligible IR"))?;

    let stats = crate::optimize_function(&mut ir_fn)?;
    assert!(stats.copies_propagated >= 3);
    assert!(stats.algebraic_simplifications >= 2);
    assert!(stats.dead_instructions_removed >= 2);
    assert!(stats.passes_run >= 1);

    // All redundant LoadLocal / StoreLocal pairs should be eliminated!
    assert!(
        !ir_fn.blocks[0]
            .instructions
            .iter()
            .any(|i| matches!(i, IrInst::LoadLocal { .. } | IrInst::StoreLocal { .. })),
        "expected all single-block scalar locals promoted to SSA: {:?}",
        ir_fn.blocks[0].instructions
    );
    assert!(
        ir_fn.blocks[0]
            .instructions
            .iter()
            .any(|i| matches!(i, IrInst::Shl { .. })),
        "expected * 4 strength-reduced to Shl"
    );
    Ok(())
}

#[test]
fn validates_ieee754_float_double_ir_and_rejects_gc_ref_type_confusion() -> Result<()> {
    let valid_fn = IrFunction {
        name: String::from("FloatArrayNorm"),
        params: vec![IrType::I32, IrType::F64],
        return_type: Some(IrType::F64),
        locals: vec![IrType::GC_REF],
        value_types: vec![
            IrType::I32,    // v0: len
            IrType::GC_REF, // v1: double[]
            IrType::I32,    // v2: 0
            IrType::F64,    // v3: arg1
            IrType::F64,    // v4: abs(arg1)
            IrType::F64,    // v5: sqrt(abs(arg1))
            IrType::F64,    // v6: loaded elem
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
                IrInst::LoadArg {
                    dst: ValueId(3),
                    index: 1,
                    ty: IrType::F64,
                },
                IrInst::FAbs {
                    dst: ValueId(4),
                    src: ValueId(3),
                    ty: IrType::F64,
                },
                IrInst::Sqrt {
                    dst: ValueId(5),
                    src: ValueId(4),
                    ty: IrType::F64,
                },
                IrInst::StoreArrayElemF64 {
                    array: ValueId(1),
                    index: ValueId(2),
                    value: ValueId(5),
                },
                IrInst::LoadArrayElemF64 {
                    dst: ValueId(6),
                    array: ValueId(1),
                    index: ValueId(2),
                },
            ],
            terminator: Terminator::Ret(Some((ValueId(6), IrType::F64))),
        }],
        safepoints: Vec::new(),
    };
    valid_fn.validate()?;

    // Reject storing F64 into a GC_REF local (type confusion!).
    let mut bad_gc_confusion = valid_fn.clone();
    bad_gc_confusion.blocks[0]
        .instructions
        .push(IrInst::StoreLocal {
            index: 0,
            value: ValueId(3),
            ty: IrType::F64,
        });
    assert!(bad_gc_confusion.validate().is_err());

    // Reject F64 arithmetic consuming an I32 value.
    let mut bad_arith = valid_fn;
    bad_arith.blocks[0].instructions.push(IrInst::Add {
        dst: ValueId(6),
        lhs: ValueId(3),
        rhs: ValueId(0),
        ty: IrType::F64,
    });
    assert!(bad_arith.validate().is_err());
    Ok(())
}

#[test]
#[allow(clippy::too_many_lines)]
fn opt_preserves_ieee754_nan_and_signed_zero_semantics() -> Result<()> {
    // Function computing: ((x + 0.0) * 1.0) + (x * 0.0) + (x - x)
    // For IEEE-754 F64, NONE of these may be algebraically simplified because:
    //   (-0.0) + (+0.0) = +0.0 != -0.0, NaN * 0.0 = NaN, Inf - Inf = NaN.
    let mut func = IrFunction {
        name: String::from("Ieee754NoUnsafeFold"),
        params: vec![IrType::F64],
        return_type: Some(IrType::F64),
        locals: Vec::new(),
        value_types: vec![
            IrType::F64, // v0: x
            IrType::F64, // v1: 0.0
            IrType::F64, // v2: 1.0
            IrType::F64, // v3: x + 0.0
            IrType::F64, // v4: (x + 0.0) * 1.0
            IrType::F64, // v5: x * 0.0
            IrType::F64, // v6: x - x
            IrType::F64, // v7: v4 + v5
            IrType::F64, // v8: v7 + v6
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
                IrInst::ConstF64 {
                    dst: ValueId(1),
                    bits: 0.0f64.to_bits(),
                },
                IrInst::ConstF64 {
                    dst: ValueId(2),
                    bits: 1.0f64.to_bits(),
                },
                IrInst::Add {
                    dst: ValueId(3),
                    lhs: ValueId(0),
                    rhs: ValueId(1),
                    ty: IrType::F64,
                },
                IrInst::Mul {
                    dst: ValueId(4),
                    lhs: ValueId(3),
                    rhs: ValueId(2),
                    ty: IrType::F64,
                },
                IrInst::Mul {
                    dst: ValueId(5),
                    lhs: ValueId(0),
                    rhs: ValueId(1),
                    ty: IrType::F64,
                },
                IrInst::Sub {
                    dst: ValueId(6),
                    lhs: ValueId(0),
                    rhs: ValueId(0),
                    ty: IrType::F64,
                },
                IrInst::Add {
                    dst: ValueId(7),
                    lhs: ValueId(4),
                    rhs: ValueId(5),
                    ty: IrType::F64,
                },
                IrInst::Add {
                    dst: ValueId(8),
                    lhs: ValueId(7),
                    rhs: ValueId(6),
                    ty: IrType::F64,
                },
            ],
            terminator: Terminator::Ret(Some((ValueId(8), IrType::F64))),
        }],
        safepoints: Vec::new(),
    };

    let stats = crate::optimize_function(&mut func)?;
    assert_eq!(stats.algebraic_simplifications, 0);
    assert!(
        func.blocks[0].instructions.iter().any(|i| matches!(
            i,
            IrInst::Sub {
                ty: IrType::F64,
                ..
            }
        )),
        "x - x must NOT be simplified to 0.0 for IEEE-754 floats"
    );
    assert!(
        func.blocks[0]
            .instructions
            .iter()
            .filter(|i| matches!(
                i,
                IrInst::Mul {
                    ty: IrType::F64,
                    ..
                }
            ))
            .count()
            == 2,
        "x * 1.0 and x * 0.0 must NOT be algebraically simplified for IEEE-754 floats"
    );

    // Exact constant folding (2.5 + 3.5 == 6.0 and NaN == NaN -> 0) MUST work!
    let mut const_fn = IrFunction {
        name: String::from("Ieee754ExactConstFold"),
        params: Vec::new(),
        return_type: Some(IrType::I32),
        locals: Vec::new(),
        value_types: vec![
            IrType::F64, // v0: NaN
            IrType::F64, // v1: 2.5
            IrType::F64, // v2: 3.5
            IrType::F64, // v3: 6.0
            IrType::I32, // v4: NaN == NaN -> 0
            IrType::I32, // v5: (2.5 + 3.5) == 6.0 -> 1
            IrType::I32, // v6: v4 + v5
        ],
        blocks: vec![BasicBlock {
            id: BlockId(0),
            il_start_offset: 0,
            instructions: vec![
                IrInst::ConstF64 {
                    dst: ValueId(0),
                    bits: f64::NAN.to_bits(),
                },
                IrInst::ConstF64 {
                    dst: ValueId(1),
                    bits: 2.5f64.to_bits(),
                },
                IrInst::ConstF64 {
                    dst: ValueId(2),
                    bits: 3.5f64.to_bits(),
                },
                IrInst::Add {
                    dst: ValueId(3),
                    lhs: ValueId(1),
                    rhs: ValueId(2),
                    ty: IrType::F64,
                },
                IrInst::Ceq {
                    dst: ValueId(4),
                    lhs: ValueId(0),
                    rhs: ValueId(0),
                    operand_ty: IrType::F64,
                },
                IrInst::Ceq {
                    dst: ValueId(5),
                    lhs: ValueId(3),
                    rhs: ValueId(3),
                    operand_ty: IrType::F64,
                },
                IrInst::Add {
                    dst: ValueId(6),
                    lhs: ValueId(4),
                    rhs: ValueId(5),
                    ty: IrType::I32,
                },
            ],
            terminator: Terminator::Ret(Some((ValueId(6), IrType::I32))),
        }],
        safepoints: Vec::new(),
    };
    let cstats = crate::optimize_function(&mut const_fn)?;
    assert!(cstats.constants_folded >= 4);
    assert!(
        const_fn.blocks[0]
            .instructions
            .iter()
            .any(|i| matches!(i, IrInst::ConstI32 { value: 1, .. })),
        "expected constant-folded result 1"
    );
    Ok(())
}

#[test]
#[allow(clippy::too_many_lines)]
fn opt_phase16d_inlining_licm_strength_reduction_and_trapping_div_safety() -> Result<()> {
    // 1. Small-leaf inlining: caller calls a pure single-block leaf helper and a pure
    //    multi-block leaf helper; recursive function is NOT inlined.
    let leaf_single = IrFunction {
        name: String::from("ScalePlusOne"),
        params: vec![IrType::I32],
        return_type: Some(IrType::I32),
        locals: Vec::new(),
        value_types: vec![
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
                    value: 8,
                },
                IrInst::Mul {
                    dst: ValueId(2),
                    lhs: ValueId(0),
                    rhs: ValueId(1),
                    ty: IrType::I32,
                },
                IrInst::ConstI32 {
                    dst: ValueId(3),
                    value: 1,
                },
                IrInst::Add {
                    dst: ValueId(4),
                    lhs: ValueId(2),
                    rhs: ValueId(3),
                    ty: IrType::I32,
                },
            ],
            terminator: Terminator::Ret(Some((ValueId(4), IrType::I32))),
        }],
        safepoints: Vec::new(),
    };

    let leaf_branch = IrFunction {
        name: String::from("ClampNonNeg"),
        params: vec![IrType::I32],
        return_type: Some(IrType::I32),
        locals: Vec::new(),
        value_types: vec![IrType::I32, IrType::I32, IrType::I32],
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
                        value: 0,
                    },
                ],
                terminator: Terminator::CondBr {
                    kind: CondBranchKind::Blt,
                    lhs: ValueId(0),
                    rhs: ValueId(1),
                    operand_ty: IrType::I32,
                    target: BlockId(1),
                    fallthrough: BlockId(2),
                },
            },
            BasicBlock {
                id: BlockId(1),
                il_start_offset: 8,
                instructions: vec![IrInst::ConstI32 {
                    dst: ValueId(2),
                    value: 0,
                }],
                terminator: Terminator::Ret(Some((ValueId(2), IrType::I32))),
            },
            BasicBlock {
                id: BlockId(2),
                il_start_offset: 12,
                instructions: Vec::new(),
                terminator: Terminator::Ret(Some((ValueId(0), IrType::I32))),
            },
        ],
        safepoints: Vec::new(),
    };

    let caller = IrFunction {
        name: String::from("Caller"),
        params: vec![IrType::I32],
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
                IrInst::Call {
                    dst: Some(ValueId(1)),
                    callee_index: 1,
                    args: vec![ValueId(0)],
                    return_type: Some(IrType::I32),
                },
                IrInst::Call {
                    dst: Some(ValueId(2)),
                    callee_index: 2,
                    args: vec![ValueId(1)],
                    return_type: Some(IrType::I32),
                },
            ],
            terminator: Terminator::Ret(Some((ValueId(2), IrType::I32))),
        }],
        safepoints: Vec::new(),
    };

    let mut module = IrModule {
        functions: vec![caller, leaf_single, leaf_branch],
        entry_index: 0,
        method_tokens: Vec::new(),
        static_fields: Vec::new(),
    };
    let mod_stats = crate::optimize_module(&mut module)?;
    assert_eq!(mod_stats.functions_inlined, 2);
    assert!(mod_stats.strength_reductions >= 1);
    assert!(
        !module.functions[0].blocks.iter().any(|b| b
            .instructions
            .iter()
            .any(|i| matches!(i, IrInst::Call { .. }))),
        "expected both leaf calls inlined out of Caller"
    );

    // 2. Recursive function must NOT be inlined into itself.
    let rec_fn = IrFunction {
        name: String::from("SelfRec"),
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
                    callee_index: 0,
                    args: vec![ValueId(0)],
                    return_type: Some(IrType::I32),
                },
            ],
            terminator: Terminator::Ret(Some((ValueId(1), IrType::I32))),
        }],
        safepoints: Vec::new(),
    };
    let mut rec_mod = IrModule {
        functions: vec![rec_fn],
        entry_index: 0,
        method_tokens: Vec::new(),
        static_fields: Vec::new(),
    };
    assert_eq!(crate::inline_small_leaf_calls(&mut rec_mod)?, 0);

    // 3. LICM hoists pure loop-invariant expressions into the preheader,
    //    and NEVER hoists trapping integer Div!
    // Preheader bb0 -> Header bb1 (loop: i < n) -> Body bb2 -> Header bb1, Exit bb3.
    let mut licm_fn = IrFunction {
        name: String::from("LicmLoop"),
        params: vec![IrType::I32, IrType::I32, IrType::I32], // a, b, n
        return_type: Some(IrType::I32),
        locals: vec![IrType::I32, IrType::I32], // i, acc
        value_types: vec![
            IrType::I32, // v0: i
            IrType::I32, // v1: n
            IrType::I32, // v2: a (invariant)
            IrType::I32, // v3: b (invariant)
            IrType::I32, // v4: a * 3 (pure invariant -> HOIST!)
            IrType::I32, // v5: 3
            IrType::I32, // v6: v4 + b (pure invariant -> HOIST!)
            IrType::I32, // v7: a / b (trapping! MUST NOT HOIST!)
            IrType::I32, // v8: v6 + v7
            IrType::I32, // v9: acc
            IrType::I32, // v10: acc + v8
            IrType::I32, // v11: i_body
            IrType::I32, // v12: 1
            IrType::I32, // v13: i + 1
            IrType::I32, // v14: acc_ret
        ],
        blocks: vec![
            BasicBlock {
                id: BlockId(0),
                il_start_offset: 0,
                instructions: Vec::new(),
                terminator: Terminator::Br { target: BlockId(1) },
            },
            BasicBlock {
                id: BlockId(1),
                il_start_offset: 4,
                instructions: vec![
                    IrInst::LoadLocal {
                        dst: ValueId(0),
                        index: 0,
                        ty: IrType::I32,
                    },
                    IrInst::LoadArg {
                        dst: ValueId(1),
                        index: 2,
                        ty: IrType::I32,
                    },
                ],
                terminator: Terminator::CondBr {
                    kind: CondBranchKind::Blt,
                    lhs: ValueId(0),
                    rhs: ValueId(1),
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
                        dst: ValueId(2),
                        index: 0,
                        ty: IrType::I32,
                    },
                    IrInst::LoadArg {
                        dst: ValueId(3),
                        index: 1,
                        ty: IrType::I32,
                    },
                    IrInst::ConstI32 {
                        dst: ValueId(5),
                        value: 3,
                    },
                    IrInst::Mul {
                        dst: ValueId(4),
                        lhs: ValueId(2),
                        rhs: ValueId(5),
                        ty: IrType::I32,
                    },
                    IrInst::Add {
                        dst: ValueId(6),
                        lhs: ValueId(4),
                        rhs: ValueId(3),
                        ty: IrType::I32,
                    },
                    IrInst::Div {
                        dst: ValueId(7),
                        lhs: ValueId(2),
                        rhs: ValueId(3),
                        ty: IrType::I32,
                    },
                    IrInst::Add {
                        dst: ValueId(8),
                        lhs: ValueId(6),
                        rhs: ValueId(7),
                        ty: IrType::I32,
                    },
                    IrInst::LoadLocal {
                        dst: ValueId(9),
                        index: 1,
                        ty: IrType::I32,
                    },
                    IrInst::Add {
                        dst: ValueId(10),
                        lhs: ValueId(9),
                        rhs: ValueId(8),
                        ty: IrType::I32,
                    },
                    IrInst::StoreLocal {
                        index: 1,
                        value: ValueId(10),
                        ty: IrType::I32,
                    },
                    IrInst::LoadLocal {
                        dst: ValueId(11),
                        index: 0,
                        ty: IrType::I32,
                    },
                    IrInst::ConstI32 {
                        dst: ValueId(12),
                        value: 1,
                    },
                    IrInst::Add {
                        dst: ValueId(13),
                        lhs: ValueId(11),
                        rhs: ValueId(12),
                        ty: IrType::I32,
                    },
                    IrInst::StoreLocal {
                        index: 0,
                        value: ValueId(13),
                        ty: IrType::I32,
                    },
                ],
                terminator: Terminator::Br { target: BlockId(1) },
            },
            BasicBlock {
                id: BlockId(3),
                il_start_offset: 40,
                instructions: vec![IrInst::LoadLocal {
                    dst: ValueId(14),
                    index: 1,
                    ty: IrType::I32,
                }],
                terminator: Terminator::Ret(Some((ValueId(14), IrType::I32))),
            },
        ],
        safepoints: Vec::new(),
    };

    let licm_stats = crate::optimize_function(&mut licm_fn)?;
    assert!(
        licm_stats.loop_invariants_hoisted >= 2,
        "expected Mul + Add hoisted into preheader, got {licm_stats:?}"
    );
    // Preheader bb0 must now contain Mul (a * 3) and must NOT contain trapping Div!
    assert!(
        licm_fn.blocks[0]
            .instructions
            .iter()
            .any(|i| matches!(i, IrInst::Mul { .. })),
        "expected loop-invariant Mul hoisted into bb0 preheader"
    );
    assert!(
        !licm_fn.blocks[0]
            .instructions
            .iter()
            .any(|i| matches!(i, IrInst::Div { .. })),
        "trapping integer Div MUST NOT be hoisted into preheader!"
    );
    assert!(
        licm_fn.blocks[2]
            .instructions
            .iter()
            .any(|i| matches!(i, IrInst::Div { .. })),
        "trapping integer Div must remain inside loop body bb2"
    );

    // 4. Strength reductions: x * 16, x << 0, x >> 0, x /_u 8, x %_u 16.
    let mut sr_fn = IrFunction {
        name: String::from("StrengthReductions"),
        params: vec![IrType::I32],
        return_type: Some(IrType::I32),
        locals: Vec::new(),
        value_types: vec![
            IrType::I32, // v0: x
            IrType::I32, // v1: 16
            IrType::I32, // v2: 0
            IrType::I32, // v3: 8
            IrType::I32, // v4: x * 16 -> x << 4
            IrType::I32, // v5: v4 << 0 -> v4
            IrType::I32, // v6: v5 >> 0 -> v5
            IrType::I32, // v7: v6 /_u 8 -> v6 >>> 3
            IrType::I32, // v8: v7 %_u 16 -> v7 & 15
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
                    value: 16,
                },
                IrInst::ConstI32 {
                    dst: ValueId(2),
                    value: 0,
                },
                IrInst::ConstI32 {
                    dst: ValueId(3),
                    value: 8,
                },
                IrInst::Mul {
                    dst: ValueId(4),
                    lhs: ValueId(0),
                    rhs: ValueId(1),
                    ty: IrType::I32,
                },
                IrInst::Shl {
                    dst: ValueId(5),
                    lhs: ValueId(4),
                    rhs: ValueId(2),
                    ty: IrType::I32,
                },
                IrInst::Shr {
                    dst: ValueId(6),
                    lhs: ValueId(5),
                    rhs: ValueId(2),
                    ty: IrType::I32,
                },
                IrInst::DivUn {
                    dst: ValueId(7),
                    lhs: ValueId(6),
                    rhs: ValueId(3),
                    ty: IrType::I32,
                },
                IrInst::RemUn {
                    dst: ValueId(8),
                    lhs: ValueId(7),
                    rhs: ValueId(1),
                    ty: IrType::I32,
                },
            ],
            terminator: Terminator::Ret(Some((ValueId(8), IrType::I32))),
        }],
        safepoints: Vec::new(),
    };
    let sr_stats = crate::optimize_function(&mut sr_fn)?;
    assert!(
        sr_stats.strength_reductions >= 5,
        "expected >= 5 strength reductions, got {sr_stats:?}"
    );
    assert!(
        !sr_fn.blocks[0].instructions.iter().any(|i| matches!(
            i,
            IrInst::Mul { .. } | IrInst::DivUn { .. } | IrInst::RemUn { .. }
        )),
        "expected Mul/DivUn/RemUn by powers of two strength-reduced away"
    );

    // 5. FMin / FMax validation and bit-exact IEEE-754-2019 constant folding.
    let mut minmax_fn = IrFunction {
        name: String::from("FMinMaxFold"),
        params: Vec::new(),
        return_type: Some(IrType::F64),
        locals: Vec::new(),
        value_types: vec![IrType::F64, IrType::F64, IrType::F64],
        blocks: vec![BasicBlock {
            id: BlockId(0),
            il_start_offset: 0,
            instructions: vec![
                IrInst::ConstF64 {
                    dst: ValueId(0),
                    bits: 0.0f64.to_bits(),
                },
                IrInst::ConstF64 {
                    dst: ValueId(1),
                    bits: (-0.0f64).to_bits(),
                },
                IrInst::FMin {
                    dst: ValueId(2),
                    lhs: ValueId(0),
                    rhs: ValueId(1),
                    ty: IrType::F64,
                },
            ],
            terminator: Terminator::Ret(Some((ValueId(2), IrType::F64))),
        }],
        safepoints: Vec::new(),
    };
    let mm_stats = crate::optimize_function(&mut minmax_fn)?;
    assert!(mm_stats.constants_folded >= 1);
    assert!(
        minmax_fn.blocks[0].instructions.iter().any(|i| matches!(
            i,
            IrInst::ConstF64 { bits, .. } if *bits == (-0.0f64).to_bits()
        )),
        "expected FMin(+0.0, -0.0) to fold to bit-exact -0.0"
    );
    Ok(())
}

#[test]
#[allow(clippy::too_many_lines)]
fn opt_phase18d_hoist_array_views_and_gc_allocation_barrier() -> Result<()> {
    use crate::FastArrayElemKind;

    // 1. Allocation-free loop reading & writing a loop-invariant double[] local MUST hoist
    //    ResolveArrayDataPtr + ResolveArrayLen into the preheader and rewrite array ops to Fast*.
    let mut fast_loop = IrFunction {
        name: String::from("FastDoubleLoop"),
        params: vec![IrType::GC_REF],
        return_type: Some(IrType::F64),
        locals: vec![IrType::I32, IrType::F64],
        value_types: vec![
            IrType::I32,    // v0: 0
            IrType::F64,    // v1: 0.0
            IrType::I32,    // v2: i
            IrType::GC_REF, // v3: arr (for len)
            IrType::I32,    // v4: arr.Length
            IrType::GC_REF, // v5: arr (for elem)
            IrType::I32,    // v6: i
            IrType::F64,    // v7: arr[i]
            IrType::F64,    // v8: acc
            IrType::F64,    // v9: acc + arr[i]
            IrType::I32,    // v10: 1
            IrType::I32,    // v11: i + 1
            IrType::F64,    // v12: ret acc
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
                il_start_offset: 12,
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
                    IrInst::LoadArrayElemF64 {
                        dst: ValueId(7),
                        array: ValueId(5),
                        index: ValueId(6),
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
                        lhs: ValueId(6),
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
                il_start_offset: 24,
                instructions: vec![IrInst::LoadLocal {
                    dst: ValueId(12),
                    index: 1,
                    ty: IrType::F64,
                }],
                terminator: Terminator::Ret(Some((ValueId(12), IrType::F64))),
            },
        ],
        safepoints: Vec::new(),
    };

    let stats = crate::optimize_function(&mut fast_loop)?;
    assert_eq!(stats.array_views_hoisted, 1);
    assert!(fast_loop.blocks[0].instructions.iter().any(|i| matches!(
        i,
        IrInst::ResolveArrayDataPtr {
            elem_kind: FastArrayElemKind::F64,
            ..
        }
    )));
    assert!(fast_loop.blocks[0].instructions.iter().any(|i| matches!(
        i,
        IrInst::ResolveArrayLen {
            elem_kind: FastArrayElemKind::F64,
            ..
        }
    )));
    assert!(
        fast_loop.blocks[1]
            .instructions
            .iter()
            .any(|i| matches!(i, IrInst::FastLoadArrayLen { .. })),
        "expected LoadArrayLen in header rewritten to FastLoadArrayLen"
    );
    assert!(
        fast_loop.blocks[2]
            .instructions
            .iter()
            .any(|i| matches!(i, IrInst::FastLoadArrayElemF64 { .. })),
        "expected LoadArrayElemF64 in body rewritten to FastLoadArrayElemF64"
    );

    // 2. Loop containing `AllocArrayF64` (newarr) MUST NOT hoist array views across the
    //    GC allocation barrier!
    let mut alloc_loop = IrFunction {
        name: String::from("AllocInsideLoop"),
        params: vec![IrType::GC_REF, IrType::I32],
        return_type: Some(IrType::F64),
        locals: vec![IrType::I32, IrType::F64, IrType::GC_REF],
        value_types: vec![
            IrType::I32,    // v0: 0
            IrType::F64,    // v1: 0.0
            IrType::I32,    // v2: i
            IrType::I32,    // v3: count
            IrType::I32,    // v4: alloc len 4
            IrType::GC_REF, // v5: temp array
            IrType::GC_REF, // v6: arg arr
            IrType::F64,    // v7: arr[0]
            IrType::F64,    // v8: acc
            IrType::F64,    // v9: acc + arr[0]
            IrType::I32,    // v10: 1
            IrType::I32,    // v11: i + 1
            IrType::F64,    // v12: ret acc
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
                        index: 1,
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
                    IrInst::ConstI32 {
                        dst: ValueId(4),
                        value: 4,
                    },
                    IrInst::AllocArrayF64 {
                        dst: ValueId(5),
                        length: ValueId(4),
                    },
                    IrInst::StoreLocal {
                        index: 2,
                        value: ValueId(5),
                        ty: IrType::GC_REF,
                    },
                    IrInst::LoadArg {
                        dst: ValueId(6),
                        index: 0,
                        ty: IrType::GC_REF,
                    },
                    IrInst::LoadArrayElemF64 {
                        dst: ValueId(7),
                        array: ValueId(6),
                        index: ValueId(0),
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
                il_start_offset: 28,
                instructions: vec![IrInst::LoadLocal {
                    dst: ValueId(12),
                    index: 1,
                    ty: IrType::F64,
                }],
                terminator: Terminator::Ret(Some((ValueId(12), IrType::F64))),
            },
        ],
        safepoints: Vec::new(),
    };

    let alloc_stats = crate::optimize_function(&mut alloc_loop)?;
    assert_eq!(
        alloc_stats.array_views_hoisted, 0,
        "loop containing AllocArrayF64 must NOT hoist raw array views"
    );
    assert!(
        alloc_loop.blocks[2]
            .instructions
            .iter()
            .any(|i| matches!(i, IrInst::LoadArrayElemF64 { .. })),
        "allocating loop must retain safe helper-backed LoadArrayElemF64"
    );

    // 3. Structural validation rejects non-RAW_PTR data_ptr on ResolveArrayDataPtr / FastLoad.
    let bad_view = IrFunction {
        name: String::from("BadFastView"),
        params: vec![IrType::GC_REF],
        return_type: None,
        locals: Vec::new(),
        value_types: vec![IrType::GC_REF, IrType::I64],
        blocks: vec![BasicBlock {
            id: BlockId(0),
            il_start_offset: 0,
            instructions: vec![
                IrInst::LoadArg {
                    dst: ValueId(0),
                    index: 0,
                    ty: IrType::GC_REF,
                },
                IrInst::ResolveArrayDataPtr {
                    dst: ValueId(1),
                    array: ValueId(0),
                    elem_kind: FastArrayElemKind::F64,
                },
            ],
            terminator: Terminator::Ret(None),
        }],
        safepoints: Vec::new(),
    };
    assert!(bad_view.validate().is_err());
    Ok(())
}

#[test]
#[allow(clippy::too_many_lines)]
fn phase21c_dominator_cse_deduplicates_pure_and_respects_siblings_and_barriers() -> Result<()> {
    // 1. Dominated duplicate pure ops + cascading CSE + integer commutativity (a+b == b+a).
    let mut dom_fn = IrFunction {
        name: String::from("DomCse"),
        params: vec![IrType::I32, IrType::I32, IrType::I32],
        return_type: Some(IrType::I32),
        locals: Vec::new(),
        value_types: vec![
            IrType::I32, // v0: a
            IrType::I32, // v1: b
            IrType::I32, // v2: c
            IrType::I32, // v3: a + b
            IrType::I32, // v4: b + a (commuted duplicate of v3!)
            IrType::I32, // v5: v3 * c
            IrType::I32, // v6: v4 * c (cascading duplicate of v5!)
            IrType::I32, // v7: v5 + v6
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
                    IrInst::Add {
                        dst: ValueId(3),
                        lhs: ValueId(0),
                        rhs: ValueId(1),
                        ty: IrType::I32,
                    },
                    IrInst::Mul {
                        dst: ValueId(5),
                        lhs: ValueId(3),
                        rhs: ValueId(2),
                        ty: IrType::I32,
                    },
                ],
                terminator: Terminator::Br { target: BlockId(1) },
            },
            BasicBlock {
                id: BlockId(1),
                il_start_offset: 12,
                instructions: vec![
                    IrInst::Add {
                        dst: ValueId(4),
                        lhs: ValueId(1),
                        rhs: ValueId(0),
                        ty: IrType::I32,
                    },
                    IrInst::Mul {
                        dst: ValueId(6),
                        lhs: ValueId(4),
                        rhs: ValueId(2),
                        ty: IrType::I32,
                    },
                    IrInst::Add {
                        dst: ValueId(7),
                        lhs: ValueId(5),
                        rhs: ValueId(6),
                        ty: IrType::I32,
                    },
                ],
                terminator: Terminator::Ret(Some((ValueId(7), IrType::I32))),
            },
        ],
        safepoints: Vec::new(),
    };

    let eliminated = crate::cse_pure_ops(&mut dom_fn)?;
    assert_eq!(
        eliminated, 2,
        "expected both commuted Add and cascading Mul eliminated across dominator edge"
    );
    dom_fn.validate()?;

    // 2. Non-dominating sibling branches MUST NOT be falsely merged!
    let mut diamond_fn = IrFunction {
        name: String::from("SiblingBranchesNoCse"),
        params: vec![IrType::I32, IrType::I32, IrType::I32],
        return_type: Some(IrType::I32),
        locals: vec![IrType::I32],
        value_types: vec![
            IrType::I32, // v0: cond
            IrType::I32, // v1: a
            IrType::I32, // v2: b
            IrType::I32, // v3: left a + b
            IrType::I32, // v4: right a + b (sibling branch - NOT dominated by bb1!)
            IrType::I32, // v5: ret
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
                ],
                terminator: Terminator::BrTrue {
                    cond: ValueId(0),
                    cond_ty: IrType::I32,
                    target: BlockId(1),
                    fallthrough: BlockId(2),
                },
            },
            BasicBlock {
                id: BlockId(1),
                il_start_offset: 8,
                instructions: vec![
                    IrInst::Add {
                        dst: ValueId(3),
                        lhs: ValueId(1),
                        rhs: ValueId(2),
                        ty: IrType::I32,
                    },
                    IrInst::StoreLocal {
                        index: 0,
                        value: ValueId(3),
                        ty: IrType::I32,
                    },
                ],
                terminator: Terminator::Br { target: BlockId(3) },
            },
            BasicBlock {
                id: BlockId(2),
                il_start_offset: 16,
                instructions: vec![
                    IrInst::Add {
                        dst: ValueId(4),
                        lhs: ValueId(1),
                        rhs: ValueId(2),
                        ty: IrType::I32,
                    },
                    IrInst::StoreLocal {
                        index: 0,
                        value: ValueId(4),
                        ty: IrType::I32,
                    },
                ],
                terminator: Terminator::Br { target: BlockId(3) },
            },
            BasicBlock {
                id: BlockId(3),
                il_start_offset: 24,
                instructions: vec![IrInst::LoadLocal {
                    dst: ValueId(5),
                    index: 0,
                    ty: IrType::I32,
                }],
                terminator: Terminator::Ret(Some((ValueId(5), IrType::I32))),
            },
        ],
        safepoints: Vec::new(),
    };
    let sibling_elim = crate::cse_pure_ops(&mut diamond_fn)?;
    assert_eq!(
        sibling_elim, 0,
        "sibling branches in diamond CFG must NEVER merge expressions"
    );

    // 3. Intervening GC allocation barrier invalidates ResolveArrayDataPtr CSE, whereas
    //    adjacent ResolveArrayDataPtr / FastLoadArrayLen without a barrier IS deduplicated.
    let mut barrier_fn = IrFunction {
        name: String::from("BarrierArrayViewCse"),
        params: vec![IrType::GC_REF],
        return_type: Some(IrType::I32),
        locals: Vec::new(),
        value_types: vec![
            IrType::GC_REF,  // v0: arr
            IrType::RAW_PTR, // v1: ptr1
            IrType::RAW_PTR, // v2: ptr2 (same before barrier -> CSE!)
            IrType::I32,     // v3: len1
            IrType::I32,     // v4: flen1
            IrType::I32,     // v5: flen2 (duplicate FastLoadArrayLen -> CSE!)
            IrType::I32,     // v6: const 4
            IrType::GC_REF,  // v7: alloc barrier
            IrType::RAW_PTR, // v8: ptr3 after barrier -> MUST NOT CSE!
            IrType::I32,     // v9: len2 after barrier -> MUST NOT CSE!
            IrType::I32,     // v10: flen1 + flen2 + len2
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
                IrInst::ResolveArrayDataPtr {
                    dst: ValueId(1),
                    array: ValueId(0),
                    elem_kind: crate::FastArrayElemKind::I32,
                },
                IrInst::ResolveArrayDataPtr {
                    dst: ValueId(2),
                    array: ValueId(0),
                    elem_kind: crate::FastArrayElemKind::I32,
                },
                IrInst::ResolveArrayLen {
                    dst: ValueId(3),
                    array: ValueId(0),
                    elem_kind: crate::FastArrayElemKind::I32,
                },
                IrInst::FastLoadArrayLen {
                    dst: ValueId(4),
                    array: ValueId(0),
                    data_ptr: ValueId(1),
                    len: ValueId(3),
                },
                IrInst::FastLoadArrayLen {
                    dst: ValueId(5),
                    array: ValueId(0),
                    data_ptr: ValueId(2),
                    len: ValueId(3),
                },
                IrInst::ConstI32 {
                    dst: ValueId(6),
                    value: 4,
                },
                IrInst::AllocArrayI32 {
                    dst: ValueId(7),
                    length: ValueId(6),
                },
                IrInst::ResolveArrayDataPtr {
                    dst: ValueId(8),
                    array: ValueId(0),
                    elem_kind: crate::FastArrayElemKind::I32,
                },
                IrInst::ResolveArrayLen {
                    dst: ValueId(9),
                    array: ValueId(0),
                    elem_kind: crate::FastArrayElemKind::I32,
                },
                IrInst::Add {
                    dst: ValueId(10),
                    lhs: ValueId(4),
                    rhs: ValueId(5),
                    ty: IrType::I32,
                },
            ],
            terminator: Terminator::Ret(Some((ValueId(10), IrType::I32))),
        }],
        safepoints: Vec::new(),
    };
    let barrier_elim = crate::cse_pure_ops(&mut barrier_fn)?;
    assert_eq!(
        barrier_elim, 2,
        "expected ptr2 and flen2 CSE'd before barrier, while post-barrier resolves survive"
    );
    let post_barrier_resolves = barrier_fn.blocks[0]
        .instructions
        .iter()
        .filter(|i| {
            matches!(
                i,
                IrInst::ResolveArrayDataPtr { .. } | IrInst::ResolveArrayLen { .. }
            )
        })
        .count();
    assert_eq!(post_barrier_resolves, 4);
    Ok(())
}

#[test]
#[allow(clippy::too_many_lines)]
fn phase21c_bce_soundness_positive_and_negative_cases() -> Result<()> {
    // Helper building `for (int i = start; i <op> a.Length; i += step) acc += target_arr[i + idx_delta]`
    let make_loop = |name: &str,
                     start: i32,
                     cmp_kind: CondBranchKind,
                     step: i32,
                     idx_delta: i32,
                     use_second_array: bool|
     -> IrFunction {
        let mut body_insts = vec![
            IrInst::LoadArg {
                dst: ValueId(5),
                index: u16::from(use_second_array),
                ty: IrType::GC_REF,
            },
            IrInst::LoadLocal {
                dst: ValueId(6),
                index: 0,
                ty: IrType::I32,
            },
        ];
        let elem_idx_val = if idx_delta == 0 {
            ValueId(6)
        } else {
            body_insts.push(IrInst::ConstI32 {
                dst: ValueId(14),
                value: idx_delta,
            });
            body_insts.push(IrInst::Add {
                dst: ValueId(15),
                lhs: ValueId(6),
                rhs: ValueId(14),
                ty: IrType::I32,
            });
            ValueId(15)
        };
        body_insts.extend([
            IrInst::LoadArrayElemI32 {
                dst: ValueId(7),
                array: ValueId(5),
                index: elem_idx_val,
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
            IrInst::LoadLocal {
                dst: ValueId(10),
                index: 0,
                ty: IrType::I32,
            },
            IrInst::ConstI32 {
                dst: ValueId(11),
                value: step,
            },
            IrInst::Add {
                dst: ValueId(12),
                lhs: ValueId(10),
                rhs: ValueId(11),
                ty: IrType::I32,
            },
            IrInst::StoreLocal {
                index: 0,
                value: ValueId(12),
                ty: IrType::I32,
            },
        ]);

        IrFunction {
            name: String::from(name),
            params: vec![IrType::GC_REF, IrType::GC_REF],
            return_type: Some(IrType::I32),
            locals: vec![IrType::I32, IrType::I32],
            value_types: vec![
                IrType::I32,    // v0: start
                IrType::I32,    // v1: 0 (acc)
                IrType::I32,    // v2: i (hdr)
                IrType::GC_REF, // v3: a (hdr)
                IrType::I32,    // v4: a.Length
                IrType::GC_REF, // v5: target arr
                IrType::I32,    // v6: i (body)
                IrType::I32,    // v7: arr[idx]
                IrType::I32,    // v8: acc
                IrType::I32,    // v9: acc + elem
                IrType::I32,    // v10: i (step)
                IrType::I32,    // v11: step const
                IrType::I32,    // v12: i + step
                IrType::I32,    // v13: ret acc
                IrType::I32,    // v14: delta const
                IrType::I32,    // v15: i + delta
            ],
            blocks: vec![
                BasicBlock {
                    id: BlockId(0),
                    il_start_offset: 0,
                    instructions: vec![
                        IrInst::ConstI32 {
                            dst: ValueId(0),
                            value: start,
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
                        kind: cmp_kind,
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
                    instructions: body_insts,
                    terminator: Terminator::Br { target: BlockId(1) },
                },
                BasicBlock {
                    id: BlockId(3),
                    il_start_offset: 32,
                    instructions: vec![IrInst::LoadLocal {
                        dst: ValueId(13),
                        index: 1,
                        ty: IrType::I32,
                    }],
                    terminator: Terminator::Ret(Some((ValueId(13), IrType::I32))),
                },
            ],
            safepoints: Vec::new(),
        }
    };

    // Positive: canonical `0..a.Length`, step +1, direct `a[i]` -> BCE proves bounds!
    let mut canonical = make_loop("CanonicalOk", 0, CondBranchKind::Blt, 1, 0, false);
    let stats_ok = crate::optimize_function(&mut canonical)?;
    assert_eq!(stats_ok.bounds_checks_eliminated, 1);
    assert!(canonical.blocks[2].instructions.iter().any(|i| matches!(
        i,
        IrInst::FastLoadArrayElemI32 {
            bounds_proven: true,
            ..
        }
    )));
    // Preheader/header null guard MUST still exist (`FastLoadArrayLen` checks `data_ptr != 0`).
    assert!(
        canonical.blocks[1]
            .instructions
            .iter()
            .any(|i| matches!(i, IrInst::FastLoadArrayLen { .. }))
    );

    // Negative 1: `i <= a.Length` MUST NOT eliminate bounds check!
    let mut le_loop = make_loop("InvalidLe", 0, CondBranchKind::Ble, 1, 0, false);
    let stats_le = crate::optimize_function(&mut le_loop)?;
    assert_eq!(stats_le.bounds_checks_eliminated, 0);

    // Negative 2: `a[i - 1]` MUST NOT eliminate bounds check!
    let mut minus1_loop = make_loop("InvalidMinus1", 0, CondBranchKind::Blt, 1, -1, false);
    let stats_minus_one = crate::optimize_function(&mut minus1_loop)?;
    assert_eq!(stats_minus_one.bounds_checks_eliminated, 0);

    // Negative 3: `a[i + 1]` MUST NOT eliminate bounds check!
    let mut plus1_loop = make_loop("InvalidPlus1", 0, CondBranchKind::Blt, 1, 1, false);
    let stats_plus_one = crate::optimize_function(&mut plus1_loop)?;
    assert_eq!(stats_plus_one.bounds_checks_eliminated, 0);

    // Negative 4: negative start `i = -1` MUST NOT eliminate bounds check!
    let mut neg_start = make_loop("InvalidNegStart", -1, CondBranchKind::Blt, 1, 0, false);
    let stats_neg_start = crate::optimize_function(&mut neg_start)?;
    assert_eq!(stats_neg_start.bounds_checks_eliminated, 0);

    // Negative 5: non-unit step `i += 2` MUST NOT eliminate bounds check!
    let mut step2 = make_loop("InvalidStep2", 0, CondBranchKind::Blt, 2, 0, false);
    let stats_step_two = crate::optimize_function(&mut step2)?;
    assert_eq!(stats_step_two.bounds_checks_eliminated, 0);

    // Negative 6: mismatched second array `b[i]` when loop guards `a.Length` MUST NOT eliminate!
    let mut mismatched = make_loop("InvalidMismatchedB", 0, CondBranchKind::Blt, 1, 0, true);
    let stats_mismatch = crate::optimize_function(&mut mismatched)?;
    assert_eq!(stats_mismatch.bounds_checks_eliminated, 0);

    // Structural validator rejects forged `bounds_proven: true` without ResolveArrayDataPtr/Len.
    let forged = IrFunction {
        name: String::from("ForgedBce"),
        params: vec![IrType::GC_REF, IrType::RAW_PTR, IrType::I32],
        return_type: Some(IrType::I32),
        locals: Vec::new(),
        value_types: vec![IrType::GC_REF, IrType::RAW_PTR, IrType::I32, IrType::I32],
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
                    ty: IrType::RAW_PTR,
                },
                IrInst::LoadArg {
                    dst: ValueId(2),
                    index: 2,
                    ty: IrType::I32,
                },
                IrInst::FastLoadArrayElemI32 {
                    dst: ValueId(3),
                    array: ValueId(0),
                    data_ptr: ValueId(1),
                    len: ValueId(2),
                    index: ValueId(2),
                    bounds_proven: true,
                },
            ],
            terminator: Terminator::Ret(Some((ValueId(3), IrType::I32))),
        }],
        safepoints: Vec::new(),
    };
    assert!(forged.validate().is_err());
    Ok(())
}

#[test]
#[allow(clippy::too_many_lines)]
fn phase21c_bit_ops_constant_folding_and_identity() -> Result<()> {
    let mut func = IrFunction {
        name: String::from("BitOpsFold"),
        params: vec![IrType::I32],
        return_type: Some(IrType::I32),
        locals: Vec::new(),
        value_types: vec![
            IrType::I32, // v0: param x
            IrType::I32, // v1: 0
            IrType::I32, // v2: rol(x, 0) -> x
            IrType::I32, // v3: 0x8000_0001
            IrType::I32, // v4: 1
            IrType::I32, // v5: rol(0x8000_0001, 1) -> 3
            IrType::I32, // v6: popcount(v5) -> 2
            IrType::I32, // v7: lzc(0) -> 32
            IrType::I32, // v8: tzc(0) -> 32
            IrType::I32, // v9: log2(0) -> 0
            IrType::I32, // v10: v2 + v6
            IrType::I32, // v11: v10 + v7
            IrType::I32, // v12: v11 + v8
            IrType::I32, // v13: v12 + v9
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
                    value: 0,
                },
                IrInst::Rol {
                    dst: ValueId(2),
                    lhs: ValueId(0),
                    rhs: ValueId(1),
                    ty: IrType::I32,
                },
                IrInst::ConstI32 {
                    dst: ValueId(3),
                    value: 0x8000_0001_u32.cast_signed(),
                },
                IrInst::ConstI32 {
                    dst: ValueId(4),
                    value: 1,
                },
                IrInst::Rol {
                    dst: ValueId(5),
                    lhs: ValueId(3),
                    rhs: ValueId(4),
                    ty: IrType::I32,
                },
                IrInst::PopCount {
                    dst: ValueId(6),
                    src: ValueId(5),
                    src_ty: IrType::I32,
                },
                IrInst::LeadingZeroCount {
                    dst: ValueId(7),
                    src: ValueId(1),
                    src_ty: IrType::I32,
                },
                IrInst::TrailingZeroCount {
                    dst: ValueId(8),
                    src: ValueId(1),
                    src_ty: IrType::I32,
                },
                IrInst::BitLog2 {
                    dst: ValueId(9),
                    src: ValueId(1),
                    src_ty: IrType::I32,
                },
                IrInst::Add {
                    dst: ValueId(10),
                    lhs: ValueId(2),
                    rhs: ValueId(6),
                    ty: IrType::I32,
                },
                IrInst::Add {
                    dst: ValueId(11),
                    lhs: ValueId(10),
                    rhs: ValueId(7),
                    ty: IrType::I32,
                },
                IrInst::Add {
                    dst: ValueId(12),
                    lhs: ValueId(11),
                    rhs: ValueId(8),
                    ty: IrType::I32,
                },
                IrInst::Add {
                    dst: ValueId(13),
                    lhs: ValueId(12),
                    rhs: ValueId(9),
                    ty: IrType::I32,
                },
            ],
            terminator: Terminator::Ret(Some((ValueId(13), IrType::I32))),
        }],
        safepoints: Vec::new(),
    };

    let stats = crate::optimize_function(&mut func)?;
    assert!(stats.constants_folded >= 5);
    assert!(stats.strength_reductions >= 1);
    // All bit ops should have folded away completely!
    assert!(!func.blocks[0].instructions.iter().any(|i| matches!(
        i,
        IrInst::Rol { .. }
            | IrInst::Ror { .. }
            | IrInst::PopCount { .. }
            | IrInst::LeadingZeroCount { .. }
            | IrInst::TrailingZeroCount { .. }
            | IrInst::BitLog2 { .. }
    )));
    Ok(())
}

#[test]
#[allow(clippy::too_many_lines)]
fn phase23c_i64_array_fast_path_hoisting_and_bce_soundness() -> Result<()> {
    // Build a counted `for (int i = 0; i < arr.Length; i++) { arr[i] = arr[i] + 1L; }` loop
    // over `long[]` (`IrInst::LoadArrayElemI64` / `StoreArrayElemI64`) and verify:
    // 1. Preheader view hoisting resolves `FastArrayElemKind::I64`.
    // 2. Inductive BCE proves BOTH `FastLoadArrayElemI64` and `FastStoreArrayElemI64`!
    // 3. Forged `bounds_proven = true` with mismatched elem_kind fails `validate()`.
    let mut func = IrFunction {
        name: "IncI64Array".to_owned(),
        params: vec![IrType::GC_REF],
        return_type: Some(IrType::I64),
        locals: vec![IrType::I32, IrType::I64],
        value_types: vec![
            IrType::I32,    // v0: 0
            IrType::I64,    // v1: 0L
            IrType::I32,    // v2: load i (header)
            IrType::GC_REF, // v3: load arr (header)
            IrType::I32,    // v4: arr.Length
            IrType::GC_REF, // v5: load arr (body)
            IrType::I32,    // v6: load i (body)
            IrType::I64,    // v7: arr[i]
            IrType::I64,    // v8: 1L
            IrType::I64,    // v9: arr[i] + 1L
            IrType::GC_REF, // v10: load arr (store)
            IrType::I32,    // v11: load i (store)
            IrType::I64,    // v12: load acc
            IrType::I64,    // v13: acc + v9
            IrType::I32,    // v14: load i (step)
            IrType::I32,    // v15: 1
            IrType::I32,    // v16: i + 1
            IrType::I64,    // v17: ret acc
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
                    IrInst::ConstI64 {
                        dst: ValueId(8),
                        value: 1,
                    },
                    IrInst::Add {
                        dst: ValueId(9),
                        lhs: ValueId(7),
                        rhs: ValueId(8),
                        ty: IrType::I64,
                    },
                    IrInst::LoadArg {
                        dst: ValueId(10),
                        index: 0,
                        ty: IrType::GC_REF,
                    },
                    IrInst::LoadLocal {
                        dst: ValueId(11),
                        index: 0,
                        ty: IrType::I32,
                    },
                    IrInst::StoreArrayElemI64 {
                        array: ValueId(10),
                        index: ValueId(11),
                        value: ValueId(9),
                    },
                    IrInst::LoadLocal {
                        dst: ValueId(12),
                        index: 1,
                        ty: IrType::I64,
                    },
                    IrInst::Add {
                        dst: ValueId(13),
                        lhs: ValueId(12),
                        rhs: ValueId(9),
                        ty: IrType::I64,
                    },
                    IrInst::StoreLocal {
                        index: 1,
                        value: ValueId(13),
                        ty: IrType::I64,
                    },
                    IrInst::LoadLocal {
                        dst: ValueId(14),
                        index: 0,
                        ty: IrType::I32,
                    },
                    IrInst::ConstI32 {
                        dst: ValueId(15),
                        value: 1,
                    },
                    IrInst::Add {
                        dst: ValueId(16),
                        lhs: ValueId(14),
                        rhs: ValueId(15),
                        ty: IrType::I32,
                    },
                    IrInst::StoreLocal {
                        index: 0,
                        value: ValueId(16),
                        ty: IrType::I32,
                    },
                ],
                terminator: Terminator::Br { target: BlockId(1) },
            },
            BasicBlock {
                id: BlockId(3),
                il_start_offset: 40,
                instructions: vec![IrInst::LoadLocal {
                    dst: ValueId(17),
                    index: 1,
                    ty: IrType::I64,
                }],
                terminator: Terminator::Ret(Some((ValueId(17), IrType::I64))),
            },
        ],
        safepoints: Vec::new(),
    };

    let stats = crate::optimize_function(&mut func)?;
    assert_eq!(stats.array_views_hoisted, 1);
    assert_eq!(stats.bounds_checks_eliminated, 2);
    assert!(func.blocks[0].instructions.iter().any(|i| matches!(
        i,
        IrInst::ResolveArrayDataPtr {
            elem_kind: crate::FastArrayElemKind::I64,
            ..
        }
    )));
    assert!(func.blocks[2].instructions.iter().any(|i| matches!(
        i,
        IrInst::FastLoadArrayElemI64 {
            bounds_proven: true,
            ..
        }
    )));
    assert!(func.blocks[2].instructions.iter().any(|i| matches!(
        i,
        IrInst::FastStoreArrayElemI64 {
            bounds_proven: true,
            ..
        }
    )));

    // Corrupting elem_kind on ResolveArrayDataPtr to F64 must be rejected by validate().
    for inst in &mut func.blocks[0].instructions {
        if let IrInst::ResolveArrayDataPtr { elem_kind, .. } = inst {
            *elem_kind = crate::FastArrayElemKind::F64;
        }
    }
    assert!(func.validate().is_err());
    Ok(())
}

#[test]
#[allow(clippy::too_many_lines)]
fn phase25c_ir_clamp_sign_fround_validate_and_optimize() -> Result<()> {
    // 1. Pure FRound + Sign + valid Clamp fold and CSE cleanly.
    let mut func = IrFunction {
        name: String::from("ClampSignRoundFold"),
        params: vec![IrType::F64, IrType::I32],
        return_type: Some(IrType::F64),
        locals: Vec::new(),
        value_types: vec![
            IrType::F64, // v0: arg0
            IrType::F64, // v1: floor(v0)
            IrType::F64, // v2: floor(v0) (CSE duplicate!)
            IrType::F64, // v3: v1 + v2
            IrType::F64, // v4: const -5.0
            IrType::F64, // v5: const 5.0
            IrType::F64, // v6: clamp(v3, -5.0, 5.0)
            IrType::I32, // v7: const -42
            IrType::I32, // v8: sign(-42) -> folds to -1
            IrType::F64, // v9: (double)v8
            IrType::F64, // v10: v6 + v9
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
                IrInst::FRound {
                    dst: ValueId(1),
                    src: ValueId(0),
                    ty: IrType::F64,
                    mode: crate::FloatRoundMode::Floor,
                },
                IrInst::FRound {
                    dst: ValueId(2),
                    src: ValueId(0),
                    ty: IrType::F64,
                    mode: crate::FloatRoundMode::Floor,
                },
                IrInst::Add {
                    dst: ValueId(3),
                    lhs: ValueId(1),
                    rhs: ValueId(2),
                    ty: IrType::F64,
                },
                IrInst::ConstF64 {
                    dst: ValueId(4),
                    bits: (-5.0_f64).to_bits(),
                },
                IrInst::ConstF64 {
                    dst: ValueId(5),
                    bits: (5.0_f64).to_bits(),
                },
                IrInst::Clamp {
                    dst: ValueId(6),
                    value: ValueId(3),
                    min: ValueId(4),
                    max: ValueId(5),
                    ty: IrType::F64,
                },
                IrInst::ConstI32 {
                    dst: ValueId(7),
                    value: -42,
                },
                IrInst::Sign {
                    dst: ValueId(8),
                    src: ValueId(7),
                    src_ty: IrType::I32,
                },
                IrInst::ConvR8 {
                    dst: ValueId(9),
                    src: ValueId(8),
                    src_ty: IrType::I32,
                },
                IrInst::Add {
                    dst: ValueId(10),
                    lhs: ValueId(6),
                    rhs: ValueId(9),
                    ty: IrType::F64,
                },
            ],
            terminator: Terminator::Ret(Some((ValueId(10), IrType::F64))),
        }],
        safepoints: Vec::new(),
    };
    func.validate()?;
    let stats = crate::optimize_function(&mut func)?;
    func.validate()?;
    assert!(
        stats.cse_eliminated >= 1,
        "expected duplicate FRound to be CSE-eliminated: {stats:?}"
    );
    assert!(
        stats.constants_folded >= 1,
        "expected Sign(-42) to constant-fold: {stats:?}"
    );

    // 2. Unused Clamp with min > max MUST NOT be folded or dead-code-eliminated!
    let mut bad_clamp = IrFunction {
        name: String::from("InvalidClampMustTrap"),
        params: vec![IrType::I32],
        return_type: Some(IrType::I32),
        locals: Vec::new(),
        value_types: vec![IrType::I32, IrType::I32, IrType::I32, IrType::I32],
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
                    value: 5,
                },
                IrInst::Clamp {
                    dst: ValueId(3),
                    value: ValueId(0),
                    min: ValueId(1),
                    max: ValueId(2),
                    ty: IrType::I32,
                },
            ],
            terminator: Terminator::Ret(Some((ValueId(0), IrType::I32))),
        }],
        safepoints: Vec::new(),
    };
    bad_clamp.validate()?;
    let _ = crate::optimize_function(&mut bad_clamp)?;
    assert!(
        bad_clamp.blocks[0]
            .instructions
            .iter()
            .any(|i| matches!(i, IrInst::Clamp { .. })),
        "invalid min > max Clamp must be preserved for ArgumentException trap"
    );
    Ok(())
}

#[test]
#[allow(clippy::too_many_lines)]
fn phase28b_u8_array_fast_path_hoisting_and_bce_soundness() -> Result<()> {
    // Counted loop: `for (int i = 0; i < buf.Length; i++) { buf[i] = (byte)(buf[i] ^ 0xA5); acc += buf[i]; }`
    let mut func = IrFunction {
        name: String::from("XorTransformU8"),
        params: vec![IrType::GC_REF],
        return_type: Some(IrType::I32),
        locals: vec![IrType::I32, IrType::I32],
        value_types: vec![
            IrType::I32,    // v0: 0
            IrType::I32,    // v1: 0
            IrType::I32,    // v2: load i (header)
            IrType::GC_REF, // v3: load buf (header)
            IrType::I32,    // v4: buf.Length
            IrType::GC_REF, // v5: load buf (load)
            IrType::I32,    // v6: load i (load)
            IrType::I32,    // v7: buf[i] (u8 -> i32 0..=255)
            IrType::I32,    // v8: 0xA5
            IrType::I32,    // v9: buf[i] ^ 0xA5
            IrType::GC_REF, // v10: load buf (store)
            IrType::I32,    // v11: load i (store)
            IrType::I32,    // v12: load acc
            IrType::I32,    // v13: acc + v9
            IrType::I32,    // v14: load i (step)
            IrType::I32,    // v15: 1
            IrType::I32,    // v16: i + 1
            IrType::I32,    // v17: ret acc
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
                    IrInst::ConstI32 {
                        dst: ValueId(8),
                        value: 0xA5,
                    },
                    IrInst::Xor {
                        dst: ValueId(9),
                        lhs: ValueId(7),
                        rhs: ValueId(8),
                        ty: IrType::I32,
                    },
                    IrInst::LoadArg {
                        dst: ValueId(10),
                        index: 0,
                        ty: IrType::GC_REF,
                    },
                    IrInst::LoadLocal {
                        dst: ValueId(11),
                        index: 0,
                        ty: IrType::I32,
                    },
                    IrInst::StoreArrayElemU8 {
                        array: ValueId(10),
                        index: ValueId(11),
                        value: ValueId(9),
                    },
                    IrInst::LoadLocal {
                        dst: ValueId(12),
                        index: 1,
                        ty: IrType::I32,
                    },
                    IrInst::Add {
                        dst: ValueId(13),
                        lhs: ValueId(12),
                        rhs: ValueId(9),
                        ty: IrType::I32,
                    },
                    IrInst::StoreLocal {
                        index: 1,
                        value: ValueId(13),
                        ty: IrType::I32,
                    },
                    IrInst::LoadLocal {
                        dst: ValueId(14),
                        index: 0,
                        ty: IrType::I32,
                    },
                    IrInst::ConstI32 {
                        dst: ValueId(15),
                        value: 1,
                    },
                    IrInst::Add {
                        dst: ValueId(16),
                        lhs: ValueId(14),
                        rhs: ValueId(15),
                        ty: IrType::I32,
                    },
                    IrInst::StoreLocal {
                        index: 0,
                        value: ValueId(16),
                        ty: IrType::I32,
                    },
                ],
                terminator: Terminator::Br { target: BlockId(1) },
            },
            BasicBlock {
                id: BlockId(3),
                il_start_offset: 40,
                instructions: vec![IrInst::LoadLocal {
                    dst: ValueId(17),
                    index: 1,
                    ty: IrType::I32,
                }],
                terminator: Terminator::Ret(Some((ValueId(17), IrType::I32))),
            },
        ],
        safepoints: Vec::new(),
    };

    let stats = crate::optimize_function(&mut func)?;
    func.validate()?;
    assert_eq!(stats.array_views_hoisted, 1);
    assert_eq!(stats.bounds_checks_eliminated, 2);
    assert!(func.blocks[0].instructions.iter().any(|i| matches!(
        i,
        IrInst::ResolveArrayDataPtr {
            elem_kind: crate::FastArrayElemKind::U8,
            ..
        }
    )));
    assert!(func.blocks[2].instructions.iter().any(|i| matches!(
        i,
        IrInst::FastLoadArrayElemU8 {
            bounds_proven: true,
            ..
        }
    )));
    assert!(func.blocks[2].instructions.iter().any(|i| matches!(
        i,
        IrInst::FastStoreArrayElemU8 {
            bounds_proven: true,
            ..
        }
    )));

    // Mismatched elem_kind (I32 vs U8) on ResolveArrayDataPtr must fail `validate()`.
    for inst in &mut func.blocks[0].instructions {
        if let IrInst::ResolveArrayDataPtr { elem_kind, .. } = inst {
            *elem_kind = crate::FastArrayElemKind::I32;
        }
    }
    assert!(func.validate().is_err());
    Ok(())
}

#[test]
fn phase31a_checked_binop_constant_folding_preserves_overflow_traps() -> Result<()> {
    // 1. Non-overflowing checked arithmetic folds cleanly to a constant.
    let mut safe_fn = IrFunction {
        name: String::from("CheckedSafeFold"),
        params: Vec::new(),
        return_type: Some(IrType::I32),
        locals: Vec::new(),
        value_types: vec![IrType::I32, IrType::I32, IrType::I32],
        blocks: vec![BasicBlock {
            id: BlockId(0),
            il_start_offset: 0,
            instructions: vec![
                IrInst::ConstI32 {
                    dst: ValueId(0),
                    value: 1000,
                },
                IrInst::ConstI32 {
                    dst: ValueId(1),
                    value: 2000,
                },
                IrInst::CheckedBinOp {
                    dst: ValueId(2),
                    lhs: ValueId(0),
                    rhs: ValueId(1),
                    ty: IrType::I32,
                    op: crate::CheckedBinOpKind::MulSigned,
                },
            ],
            terminator: Terminator::Ret(Some((ValueId(2), IrType::I32))),
        }],
        safepoints: Vec::new(),
    };
    let safe_stats = crate::optimize_function(&mut safe_fn)?;
    safe_fn.validate()?;
    assert!(safe_stats.constants_folded >= 1);
    assert!(
        !safe_fn.blocks[0]
            .instructions
            .iter()
            .any(|i| matches!(i, IrInst::CheckedBinOp { .. })),
        "non-overflowing CheckedBinOp should constant-fold"
    );

    // 2. Overflowing checked arithmetic MUST NEVER fold or be DCE'd!
    let mut ovf_fn = IrFunction {
        name: String::from("CheckedOvfMustTrap"),
        params: Vec::new(),
        return_type: Some(IrType::I32),
        locals: Vec::new(),
        value_types: vec![IrType::I32, IrType::I32, IrType::I32, IrType::I32],
        blocks: vec![BasicBlock {
            id: BlockId(0),
            il_start_offset: 0,
            instructions: vec![
                IrInst::ConstI32 {
                    dst: ValueId(0),
                    value: i32::MAX,
                },
                IrInst::ConstI32 {
                    dst: ValueId(1),
                    value: 1,
                },
                // Unused result, yet overflowing -> DCE MUST preserve the trap!
                IrInst::CheckedBinOp {
                    dst: ValueId(2),
                    lhs: ValueId(0),
                    rhs: ValueId(1),
                    ty: IrType::I32,
                    op: crate::CheckedBinOpKind::AddSigned,
                },
                IrInst::ConstI32 {
                    dst: ValueId(3),
                    value: 42,
                },
            ],
            terminator: Terminator::Ret(Some((ValueId(3), IrType::I32))),
        }],
        safepoints: Vec::new(),
    };
    let _ = crate::optimize_function(&mut ovf_fn)?;
    ovf_fn.validate()?;
    assert!(
        ovf_fn.blocks[0]
            .instructions
            .iter()
            .any(|i| matches!(i, IrInst::CheckedBinOp { .. })),
        "overflowing CheckedBinOp must NEVER be folded or dropped by DCE"
    );
    Ok(())
}
