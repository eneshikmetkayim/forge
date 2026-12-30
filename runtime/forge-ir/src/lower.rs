//! Verified `ECMA-335` `CIL`-to-`forge-ir` lowering, CFG basic-block construction,
//! stack-discipline verification, GC safepoint insertion, and clean fallback reporting.

use std::collections::hash_map::Entry;
use std::collections::{BTreeSet, HashMap, HashSet, VecDeque};
use std::hash::BuildHasher;

use forge_cil::{CilDecoder, DecodedInstruction, Instruction};
use forge_foundation::{ForgeError, Result};
use forge_metadata::{
    ElementType, FieldSig, LocalVarSig, Metadata, MetadataToken, MethodBody, MethodDefRow,
    MethodSig, TableId,
};
use forge_pe::PeImage;

use crate::ir::{
    BasicBlock, CheckedBinOpKind, CondBranchKind, FloatRoundMode, IrFunction, IrInst, IrModule,
    StaticFieldRef, Terminator,
};
use crate::types::{BlockId, IrType, JitEligibility, SafepointId, SafepointMetadata, ValueId};

/// `ECMA-335` II.23.1.5 `FieldAttributes::Static`.
const FIELD_ATTR_STATIC: u16 = 0x0010;
/// `ECMA-335` II.23.1.5 `FieldAttributes::Literal`.
const FIELD_ATTR_LITERAL: u16 = 0x0040;
/// `ECMA-335` II.23.1.15 `TypeAttributes::Interface`.
const TYPE_ATTR_INTERFACE: u32 = 0x0000_0020;
/// Built-in runtime `TypeId` of `System.Object` (matches `forge_gc::TypeId::OBJECT`).
const TYPE_ID_OBJECT: u32 = 1;
/// First user-defined runtime `TypeId` (matches `forge_gc::TypeId::FIRST_USER_TYPE_ID`).
const FIRST_USER_TYPE_ID: u32 = 366;

/// Result of attempting to lower a `CIL` method or call-graph into `forge-ir`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LoweringOutcome<T> {
    /// Lowering succeeded; the method/module is eligible for Phase 7A native JIT compilation.
    Lowered(T),
    /// Method or transitive callee uses constructs outside Phase 7A; fall back cleanly to
    /// `forge-interpreter`.
    Unsupported(JitEligibility),
}

impl<T> LoweringOutcome<T> {
    /// Returns the [`JitEligibility`] classification of this lowering attempt.
    pub fn eligibility(&self) -> JitEligibility {
        match self {
            Self::Lowered(_) => JitEligibility::Eligible,
            Self::Unsupported(e) => e.clone(),
        }
    }

    /// Returns `Some(&T)` when lowering succeeded, or `None` when unsupported.
    pub const fn as_lowered(&self) -> Option<&T> {
        match self {
            Self::Lowered(v) => Some(v),
            Self::Unsupported(_) => None,
        }
    }
}

/// Callee descriptor supplied during single-method lowering when resolving intra-module
/// `call` instructions.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CalleeDescriptor {
    /// Target function index in [`IrModule::functions`].
    pub callee_index: usize,
    /// Callee parameter types.
    pub params: Vec<IrType>,
    /// Optional callee return type (`None` for `void`).
    pub return_type: Option<IrType>,
}

/// Static field descriptor supplied during lowering when resolving `ldsfld`/`stsfld`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StaticFieldDescriptor {
    /// Dense zero-based static field slot index in [`IrModule::static_fields`].
    pub field_slot: u32,
    /// Lowered IR storage type (`IrType::I32` or `IrType::I64`).
    pub ty: IrType,
}

/// Constructor descriptor supplied during lowering when resolving `newobj`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CtorDescriptor {
    /// Runtime `TypeId` raw numeric identifier assigned by `forge-cts`.
    pub type_id: u32,
    /// Number of instance field slots on the constructed class.
    pub field_count: u32,
    /// Optional intra-module constructor callee index (`None` for trivial `System.Object::.ctor`).
    pub callee_index: Option<usize>,
    /// Explicit constructor parameter types (excluding the implicit `this` receiver).
    pub params: Vec<IrType>,
}

/// Instance field descriptor supplied during lowering when resolving `ldfld`/`stfld`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InstanceFieldDescriptor {
    /// Zero-based instance field slot index matching `forge-cts::FieldLayout`.
    pub field_slot: u32,
    /// Lowered IR field type (`IrType::I32` or `IrType::GC_REF`).
    pub ty: IrType,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MathIntrinsicKind {
    SqrtF64,
    SqrtF32,
    AbsF64,
    AbsF32,
    MinF64,
    MaxF64,
    MinF32,
    MaxF32,
    FloorF64,
    CeilingF64,
    TruncateF64,
    FloorF32,
    CeilingF32,
    TruncateF32,
    ClampI32,
    ClampI64,
    ClampF32,
    ClampF64,
    SignI32,
    SignI64,
    DivRemOutI32,
    DivRemOutI64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BitIntrinsicKind {
    PopCount32,
    PopCount64,
    LeadingZeroCount32,
    LeadingZeroCount64,
    TrailingZeroCount32,
    TrailingZeroCount64,
    RotateLeft32,
    RotateLeft64,
    RotateRight32,
    RotateRight64,
    IsPow2I32,
    IsPow2U32,
    IsPow2I64,
    IsPow2U64,
    Log2U32,
    Log2U64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum JitArrayElemKind {
    U8,
    U16,
    I32,
    I64,
    F32,
    F64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StringIntrinsicKind {
    GetLength,
    GetChars,
}

struct LoweringTables<'a> {
    callees: &'a HashMap<MetadataToken, CalleeDescriptor>,
    static_fields: &'a HashMap<MetadataToken, StaticFieldDescriptor>,
    ctors: &'a HashMap<MetadataToken, CtorDescriptor>,
    instance_fields: &'a HashMap<MetadataToken, InstanceFieldDescriptor>,
    noop_object_ctors: &'a HashSet<MetadataToken>,
    array_elem_tokens: &'a HashMap<MetadataToken, JitArrayElemKind>,
    math_intrinsics: &'a HashMap<MetadataToken, MathIntrinsicKind>,
    bit_intrinsics: &'a HashMap<MetadataToken, BitIntrinsicKind>,
    string_intrinsics: &'a HashMap<MetadataToken, StringIntrinsicKind>,
}

/// Lowers a single decoded `CIL` method into a validated [`IrFunction`].
///
/// Any unsupported signature type, local type, exception handling section, or `CIL`
/// instruction cleanly returns `Ok(LoweringOutcome::Unsupported(...))` so callers can fall
/// back to `forge-interpreter`. Malformed bytecode (e.g., invalid branch targets or stack
/// underflow/type mismatch) returns `Err(ForgeError)`.
///
/// # Errors
///
/// Returns a [`ForgeError`] if metadata signatures are malformed or the `CIL` stream
/// violates stack/CFG discipline.
pub fn lower_cil_method(
    metadata: &Metadata<'_>,
    method_def: &MethodDefRow<'_>,
    body: &MethodBody<'_>,
    instructions: &[DecodedInstruction],
) -> Result<LoweringOutcome<IrFunction>> {
    let empty_callees = HashMap::new();
    let empty_statics = HashMap::new();
    let empty_ctors = HashMap::new();
    let empty_fields = HashMap::new();
    let empty_noops = HashSet::new();
    let empty_arr_toks = HashMap::new();
    let empty_math = HashMap::new();
    let empty_bit = HashMap::new();
    let empty_str = HashMap::new();
    let tables = LoweringTables {
        callees: &empty_callees,
        static_fields: &empty_statics,
        ctors: &empty_ctors,
        instance_fields: &empty_fields,
        noop_object_ctors: &empty_noops,
        array_elem_tokens: &empty_arr_toks,
        math_intrinsics: &empty_math,
        bit_intrinsics: &empty_bit,
        string_intrinsics: &empty_str,
    };
    lower_cil_method_with_tables(
        metadata,
        method_def,
        body,
        instructions,
        &tables,
        None,
        false,
    )
}

/// Lowers a root static `MethodDef` and all transitively called intra-assembly static
/// `MethodDef`s (plus JIT-eligible instance `.ctor` constructors) into a validated
/// [`IrModule`].
///
/// If the root method or any transitive callee uses features outside the active JIT subset
/// (e.g., non-`.ctor` instance methods, generics, static constructors, strings, EH clauses,
/// or external `MemberRef` calls like `System.Console`), returns
/// `Ok(LoweringOutcome::Unsupported(...))` so callers can seamlessly fall back to
/// `forge-interpreter`.
///
/// # Errors
///
/// Returns a [`ForgeError`] if `PE`/metadata parsing, `CIL` decoding, or IR validation
/// encounters corrupted input.
#[allow(clippy::too_many_lines)]
pub fn lower_assembly_method_group(
    pe: &PeImage<'_>,
    metadata: &Metadata<'_>,
    root_token: MetadataToken,
) -> Result<LoweringOutcome<IrModule>> {
    if root_token.table() != Some(TableId::MethodDef) {
        return Ok(unsupported(format!(
            "root token {root_token} is not a MethodDef"
        )));
    }

    let layout = AssemblyLayoutMap::from_metadata(metadata)?;

    let mut token_to_index: HashMap<MetadataToken, usize> = HashMap::new();
    let mut ordered_tokens: Vec<MetadataToken> = Vec::new();
    let mut allowed_ctors: HashSet<MetadataToken> = HashSet::new();
    let mut static_field_map: HashMap<MetadataToken, StaticFieldDescriptor> = HashMap::new();
    let mut static_fields: Vec<StaticFieldRef> = Vec::new();
    let mut ctor_map: HashMap<MetadataToken, CtorDescriptor> = HashMap::new();
    let mut instance_field_map: HashMap<MetadataToken, InstanceFieldDescriptor> = HashMap::new();
    let mut noop_object_ctors: HashSet<MetadataToken> = HashSet::new();
    let mut array_elem_tokens: HashMap<MetadataToken, JitArrayElemKind> = HashMap::new();
    let mut math_intrinsics: HashMap<MetadataToken, MathIntrinsicKind> = HashMap::new();
    let mut bit_intrinsics: HashMap<MetadataToken, BitIntrinsicKind> = HashMap::new();
    let mut string_intrinsics: HashMap<MetadataToken, StringIntrinsicKind> = HashMap::new();
    let mut queue: VecDeque<MetadataToken> = VecDeque::new();
    let mut decoded_cache: HashMap<
        MetadataToken,
        (
            MethodDefRow<'_>,
            MethodBody<'_>,
            Vec<DecodedInstruction>,
            CalleeDescriptor,
            bool,
        ),
    > = HashMap::new();

    token_to_index.insert(root_token, 0);
    ordered_tokens.push(root_token);
    queue.push_back(root_token);

    while let Some(token) = queue.pop_front() {
        let row_idx = token.row_index();
        let method_def = metadata.method_def(row_idx)?;
        let callee_index = token_to_index[&token];
        let is_ctor = allowed_ctors.contains(&token);

        if method_def.name == ".cctor" {
            return Ok(unsupported(
                "type initializer (.cctor) executes on Tier 0 interpreter",
            ));
        }

        if method_def.rva == 0 {
            return Ok(unsupported(format!(
                "method `{}` has no managed CIL body (RVA=0)",
                method_def.name
            )));
        }

        let sig = MethodSig::parse(method_def.signature)?;
        let (params, return_type) = match check_method_signature(&method_def, &sig, is_ctor) {
            Ok(pair) => pair,
            Err(reason) => return Ok(unsupported(reason)),
        };

        let body = metadata.method_body(pe, method_def.rva)?;
        if !body.exception_clauses.is_empty() {
            return Ok(unsupported(format!(
                "method `{}` contains {} exception-handling clauses (deferred to managed EH JIT)",
                method_def.name,
                body.exception_clauses.len()
            )));
        }

        let instructions = CilDecoder::decode_all(body.code)?;

        // Scan for intra-assembly calls, static/instance fields, arrays, and constructors.
        for inst in &instructions {
            match inst.instruction {
                Instruction::Call(callee_tok) => {
                    if is_system_object_ctor(metadata, callee_tok)? {
                        noop_object_ctors.insert(callee_tok);
                        continue;
                    }
                    if let Some(intrinsic) = resolve_math_intrinsic(metadata, callee_tok)? {
                        math_intrinsics.insert(callee_tok, intrinsic);
                        continue;
                    }
                    if let Some(intrinsic) = resolve_bit_intrinsic(metadata, callee_tok)? {
                        bit_intrinsics.insert(callee_tok, intrinsic);
                        continue;
                    }
                    if let Some(intrinsic) = resolve_string_intrinsic(metadata, callee_tok)? {
                        string_intrinsics.insert(callee_tok, intrinsic);
                        continue;
                    }
                    if callee_tok.table() != Some(TableId::MethodDef) {
                        return Ok(unsupported(format!(
                            "method `{}` calls external or generic target {callee_tok}",
                            method_def.name
                        )));
                    }
                    let callee_row = metadata.method_def(callee_tok.row_index())?;
                    if callee_row.name == ".ctor" {
                        allowed_ctors.insert(callee_tok);
                    }
                    if let Entry::Vacant(vacant) = token_to_index.entry(callee_tok) {
                        let next_idx = ordered_tokens.len();
                        vacant.insert(next_idx);
                        ordered_tokens.push(callee_tok);
                        queue.push_back(callee_tok);
                    }
                }
                Instruction::CallVirt(callee_tok) => {
                    if let Some(intrinsic) = resolve_string_intrinsic(metadata, callee_tok)? {
                        string_intrinsics.insert(callee_tok, intrinsic);
                        continue;
                    }
                    return Ok(unsupported(format!(
                        "method `{}` uses unsupported virtual call target {callee_tok}",
                        method_def.name
                    )));
                }
                Instruction::NewArr(elem_tok) => {
                    let Some(arr_kind) = resolve_jit_array_elem_token(metadata, elem_tok)? else {
                        return Ok(unsupported(format!(
                            "method `{}` allocates unsupported array element {elem_tok}",
                            method_def.name
                        )));
                    };
                    array_elem_tokens.insert(elem_tok, arr_kind);
                }
                Instruction::NewObj(ctor_tok) => {
                    if let Entry::Vacant(vacant) = ctor_map.entry(ctor_tok) {
                        if is_system_object_ctor(metadata, ctor_tok)? {
                            vacant.insert(CtorDescriptor {
                                type_id: TYPE_ID_OBJECT,
                                field_count: 0,
                                callee_index: None,
                                params: Vec::new(),
                            });
                            continue;
                        }
                        if ctor_tok.table() != Some(TableId::MethodDef) {
                            return Ok(unsupported(format!(
                                "method `{}` constructs external or generic type via {ctor_tok}",
                                method_def.name
                            )));
                        }
                        let ctor_row = metadata.method_def(ctor_tok.row_index())?;
                        if ctor_row.name != ".ctor" || ctor_row.rva == 0 {
                            return Ok(unsupported(format!(
                                "method `{}` newobj targets non-managed constructor `{}`",
                                method_def.name, ctor_row.name
                            )));
                        }
                        let Some(class_layout) = layout.class_for_method(ctor_tok.row_index())
                        else {
                            return Ok(unsupported(format!(
                                "method `{}` constructs ineligible class via {ctor_tok}",
                                method_def.name
                            )));
                        };
                        let ctor_sig = MethodSig::parse(ctor_row.signature)?;
                        if !ctor_sig.has_this
                            || ctor_sig.generic_param_count > 0
                            || ctor_sig.return_type != ElementType::Void
                        {
                            return Ok(unsupported(format!(
                                "method `{}` constructor {ctor_tok} has unsupported signature",
                                method_def.name
                            )));
                        }
                        let mut ctor_params = Vec::with_capacity(ctor_sig.params.len());
                        for p in &ctor_sig.params {
                            let Some(ty) = IrType::from_element_type(p) else {
                                return Ok(unsupported(format!(
                                    "method `{}` constructor {ctor_tok} has unsupported param type {p:?}",
                                    method_def.name
                                )));
                            };
                            ctor_params.push(ty);
                        }
                        allowed_ctors.insert(ctor_tok);
                        let ctor_idx = match token_to_index.entry(ctor_tok) {
                            Entry::Occupied(occ) => *occ.get(),
                            Entry::Vacant(v) => {
                                let next_idx = ordered_tokens.len();
                                v.insert(next_idx);
                                ordered_tokens.push(ctor_tok);
                                queue.push_back(ctor_tok);
                                next_idx
                            }
                        };
                        vacant.insert(CtorDescriptor {
                            type_id: class_layout.type_id,
                            field_count: class_layout.field_count,
                            callee_index: Some(ctor_idx),
                            params: ctor_params,
                        });
                    }
                }
                Instruction::LdFld(field_tok) | Instruction::StFld(field_tok) => {
                    if let Entry::Vacant(vacant) = instance_field_map.entry(field_tok) {
                        let Some(&desc) = layout.instance_fields.get(&field_tok) else {
                            return Ok(unsupported(format!(
                                "method `{}` accesses unsupported instance field {field_tok}",
                                method_def.name
                            )));
                        };
                        vacant.insert(desc);
                    }
                }
                Instruction::LdSFld(field_tok) | Instruction::StSFld(field_tok) => {
                    if field_tok.table() != Some(TableId::Field) {
                        return Ok(unsupported(format!(
                            "method `{}` accesses external or generic static field {field_tok}",
                            method_def.name
                        )));
                    }
                    if let Entry::Vacant(vacant) = static_field_map.entry(field_tok) {
                        let field_row = metadata.field(field_tok.row_index())?;
                        if (field_row.flags & FIELD_ATTR_STATIC) == 0
                            || (field_row.flags & FIELD_ATTR_LITERAL) != 0
                        {
                            return Ok(unsupported(format!(
                                "method `{}` references non-storage static field `{}`",
                                method_def.name, field_row.name
                            )));
                        }
                        let field_sig = FieldSig::parse(field_row.signature)?;
                        let Some(ty @ (IrType::I32 | IrType::I64 | IrType::F32 | IrType::F64)) =
                            IrType::from_element_type(&field_sig.field_type)
                        else {
                            return Ok(unsupported(format!(
                                "method `{}` accesses static field `{}` with unsupported type {:?}",
                                method_def.name, field_row.name, field_sig.field_type
                            )));
                        };
                        let field_slot = u32::try_from(static_fields.len()).map_err(|_| {
                            ForgeError::runtime(716, "IR static field slot count exceeds u32::MAX")
                        })?;
                        static_fields.push(StaticFieldRef {
                            token: field_tok,
                            ty,
                        });
                        vacant.insert(StaticFieldDescriptor { field_slot, ty });
                    }
                }
                _ => {}
            }
        }

        decoded_cache.insert(
            token,
            (
                method_def,
                body,
                instructions,
                CalleeDescriptor {
                    callee_index,
                    params,
                    return_type,
                },
                is_ctor,
            ),
        );
    }

    let callee_map: HashMap<MetadataToken, CalleeDescriptor> = decoded_cache
        .iter()
        .map(|(&tok, (_, _, _, desc, _))| (tok, desc.clone()))
        .collect();

    let tables = LoweringTables {
        callees: &callee_map,
        static_fields: &static_field_map,
        ctors: &ctor_map,
        instance_fields: &instance_field_map,
        noop_object_ctors: &noop_object_ctors,
        array_elem_tokens: &array_elem_tokens,
        math_intrinsics: &math_intrinsics,
        bit_intrinsics: &bit_intrinsics,
        string_intrinsics: &string_intrinsics,
    };

    let mut functions = Vec::with_capacity(ordered_tokens.len());
    for &token in &ordered_tokens {
        let Some((method_def, body, instructions, _, is_ctor)) = decoded_cache.get(&token) else {
            return Err(ForgeError::runtime(
                715,
                format!("internal lowering error: missing decoded cache for {token}"),
            ));
        };
        let qualified_name = layout
            .method_owners
            .get(&method_def.row_index)
            .map(|type_name| format!("{type_name}::{}", method_def.name));
        match lower_cil_method_with_tables(
            metadata,
            method_def,
            body,
            instructions,
            &tables,
            qualified_name.as_deref(),
            *is_ctor,
        )? {
            LoweringOutcome::Lowered(ir_fn) => functions.push(ir_fn),
            LoweringOutcome::Unsupported(elig) => return Ok(LoweringOutcome::Unsupported(elig)),
        }
    }

    let module = IrModule {
        functions,
        entry_index: 0,
        method_tokens: ordered_tokens,
        static_fields,
    };
    module.validate()?;
    Ok(LoweringOutcome::Lowered(module))
}

#[derive(Debug, Clone, Copy)]
struct ClassLayoutInfo {
    type_id: u32,
    field_count: u32,
}

struct AssemblyLayoutMap {
    method_owners: HashMap<u32, String>,
    method_class_layout: HashMap<u32, ClassLayoutInfo>,
    instance_fields: HashMap<MetadataToken, InstanceFieldDescriptor>,
}

impl AssemblyLayoutMap {
    #[allow(clippy::too_many_lines)]
    fn from_metadata(metadata: &Metadata<'_>) -> Result<Self> {
        let mut method_owners = HashMap::new();
        let mut method_owner_td: HashMap<u32, MetadataToken> = HashMap::new();
        let mut by_token: HashMap<MetadataToken, usize> = HashMap::new();
        let mut ordered_defs = Vec::new();
        let mut next_type_id = FIRST_USER_TYPE_ID;

        for td in metadata.type_defs()? {
            let full_name = if td.type_namespace.is_empty() {
                td.type_name.to_owned()
            } else {
                format!("{}.{}", td.type_namespace, td.type_name)
            };
            let td_tok = MetadataToken::for_table(TableId::TypeDef, td.row_index)?;
            for m_idx in td.methods.clone() {
                method_owners.insert(m_idx, full_name.clone());
                method_owner_td.insert(m_idx, td_tok);
            }
            if td.row_index == 1 && td.type_name == "<Module>" {
                continue;
            }
            let type_id = next_type_id;
            next_type_id = next_type_id.checked_add(1).ok_or_else(|| {
                ForgeError::runtime(717, "assembly TypeDef count exceeds u32::MAX")
            })?;
            let idx = ordered_defs.len();
            by_token.insert(td_tok, idx);
            ordered_defs.push((type_id, td_tok, td));
        }

        // Topological sort (base before derived) matching `forge-cts::TypeTable::from_metadata`.
        let mut state = vec![0u8; ordered_defs.len()];
        let mut topo_order = Vec::with_capacity(ordered_defs.len());
        for start in 0..ordered_defs.len() {
            if state[start] != 0 {
                continue;
            }
            let mut stack = vec![(start, false)];
            while let Some((idx, post)) = stack.pop() {
                if post {
                    state[idx] = 2;
                    topo_order.push(idx);
                    continue;
                }
                if state[idx] == 2 {
                    continue;
                }
                if state[idx] == 1 {
                    return Err(ForgeError::metadata(
                        290,
                        format!(
                            "circular inheritance detected for TypeDef `{}`",
                            ordered_defs[idx].2.type_name
                        ),
                    ));
                }
                state[idx] = 1;
                stack.push((idx, true));
                let extends = ordered_defs[idx].2.extends;
                if extends.table() == Some(TableId::TypeDef)
                    && !extends.is_null()
                    && let Some(&base_idx) = by_token.get(&extends)
                    && state[base_idx] == 0
                {
                    stack.push((base_idx, false));
                }
            }
        }

        let mut eligible_classes: HashMap<MetadataToken, ClassLayoutInfo> = HashMap::new();
        let mut instance_fields: HashMap<MetadataToken, InstanceFieldDescriptor> = HashMap::new();

        for &idx in &topo_order {
            let (type_id, td_tok, ref td) = ordered_defs[idx];
            if (td.flags & TYPE_ATTR_INTERFACE) != 0 || td.type_name.contains('`') {
                continue;
            }
            let base_field_count = if td.extends.is_null() {
                continue;
            } else if td.extends.table() == Some(TableId::TypeRef) {
                let tr = metadata.type_ref(td.extends.row_index())?;
                if tr.type_namespace == "System" && tr.type_name == "Object" {
                    0u32
                } else {
                    continue;
                }
            } else if td.extends.table() == Some(TableId::TypeDef) {
                let Some(base_info) = eligible_classes.get(&td.extends) else {
                    continue;
                };
                base_info.field_count
            } else {
                continue;
            };

            let mut slot = base_field_count;
            let mut class_fields = Vec::new();
            for field_row_idx in td.fields.clone() {
                let field_row = metadata.field(field_row_idx)?;
                if (field_row.flags & FIELD_ATTR_LITERAL) != 0
                    || (field_row.flags & FIELD_ATTR_STATIC) != 0
                {
                    continue;
                }
                let field_tok = MetadataToken::for_table(TableId::Field, field_row_idx)?;
                let field_sig = FieldSig::parse(field_row.signature)?;
                let ir_ty = match &field_sig.field_type {
                    ElementType::Char
                    | ElementType::I1
                    | ElementType::U1
                    | ElementType::I2
                    | ElementType::U2
                    | ElementType::I4
                    | ElementType::U4 => Some(IrType::I32),
                    ElementType::R4 => Some(IrType::F32),
                    ElementType::R8 => Some(IrType::F64),
                    ElementType::Object | ElementType::Class(_) => Some(IrType::GC_REF),
                    ElementType::SzArray(inner)
                        if matches!(
                            **inner,
                            ElementType::U1
                                | ElementType::Char
                                | ElementType::U2
                                | ElementType::I4
                                | ElementType::I8
                                | ElementType::U8
                                | ElementType::R4
                                | ElementType::R8
                        ) =>
                    {
                        Some(IrType::GC_REF)
                    }
                    _ => None,
                };
                if let Some(ty) = ir_ty {
                    class_fields.push((
                        field_tok,
                        InstanceFieldDescriptor {
                            field_slot: slot,
                            ty,
                        },
                    ));
                }
                slot = slot.checked_add(1).ok_or_else(|| {
                    ForgeError::runtime(718, "instance field count exceeds u32::MAX")
                })?;
            }

            eligible_classes.insert(
                td_tok,
                ClassLayoutInfo {
                    type_id,
                    field_count: slot,
                },
            );
            for (ftok, fdesc) in class_fields {
                instance_fields.insert(ftok, fdesc);
            }
        }

        let mut method_class_layout = HashMap::new();
        for (m_idx, td_tok) in method_owner_td {
            if let Some(&info) = eligible_classes.get(&td_tok) {
                method_class_layout.insert(m_idx, info);
            }
        }

        Ok(Self {
            method_owners,
            method_class_layout,
            instance_fields,
        })
    }

    fn class_for_method(&self, method_row_index: u32) -> Option<ClassLayoutInfo> {
        self.method_class_layout.get(&method_row_index).copied()
    }
}

fn resolve_jit_array_elem_token(
    metadata: &Metadata<'_>,
    token: MetadataToken,
) -> Result<Option<JitArrayElemKind>> {
    let (ns, name) = match token.table() {
        Some(TableId::TypeRef) => {
            let tr = metadata.type_ref(token.row_index())?;
            (tr.type_namespace, tr.type_name)
        }
        Some(TableId::TypeDef) => {
            let td = metadata.type_def(token.row_index())?;
            (td.type_namespace, td.type_name)
        }
        _ => return Ok(None),
    };
    Ok(match (ns, name) {
        ("System", "Byte") => Some(JitArrayElemKind::U8),
        ("System", "Char" | "UInt16") => Some(JitArrayElemKind::U16),
        ("System", "Int32") => Some(JitArrayElemKind::I32),
        ("System", "Int64" | "UInt64") => Some(JitArrayElemKind::I64),
        ("System", "Single") => Some(JitArrayElemKind::F32),
        ("System", "Double") => Some(JitArrayElemKind::F64),
        _ => None,
    })
}

#[allow(clippy::too_many_lines)]
fn resolve_math_intrinsic(
    metadata: &Metadata<'_>,
    token: MetadataToken,
) -> Result<Option<MathIntrinsicKind>> {
    if token.table() != Some(TableId::MemberRef) {
        return Ok(None);
    }
    let mr = metadata.member_ref(token.row_index())?;
    let (ns, type_name) = match mr.class.table() {
        Some(TableId::TypeRef) => {
            let tr = metadata.type_ref(mr.class.row_index())?;
            (tr.type_namespace, tr.type_name)
        }
        Some(TableId::TypeDef) => {
            let td = metadata.type_def(mr.class.row_index())?;
            (td.type_namespace, td.type_name)
        }
        _ => return Ok(None),
    };
    if ns != "System" || (type_name != "Math" && type_name != "MathF") {
        return Ok(None);
    }
    let sig = MethodSig::parse(mr.signature)?;
    if sig.has_this || sig.generic_param_count > 0 {
        return Ok(None);
    }
    Ok(
        match (type_name, mr.name, sig.params.as_slice(), &sig.return_type) {
            ("Math", "Sqrt", [ElementType::R8], ElementType::R8) => {
                Some(MathIntrinsicKind::SqrtF64)
            }
            ("MathF", "Sqrt", [ElementType::R4], ElementType::R4) => {
                Some(MathIntrinsicKind::SqrtF32)
            }
            ("Math", "Abs", [ElementType::R8], ElementType::R8) => Some(MathIntrinsicKind::AbsF64),
            ("Math" | "MathF", "Abs", [ElementType::R4], ElementType::R4) => {
                Some(MathIntrinsicKind::AbsF32)
            }
            ("Math", "Min", [ElementType::R8, ElementType::R8], ElementType::R8) => {
                Some(MathIntrinsicKind::MinF64)
            }
            ("Math", "Max", [ElementType::R8, ElementType::R8], ElementType::R8) => {
                Some(MathIntrinsicKind::MaxF64)
            }
            ("Math" | "MathF", "Min", [ElementType::R4, ElementType::R4], ElementType::R4) => {
                Some(MathIntrinsicKind::MinF32)
            }
            ("Math" | "MathF", "Max", [ElementType::R4, ElementType::R4], ElementType::R4) => {
                Some(MathIntrinsicKind::MaxF32)
            }
            ("Math", "Floor", [ElementType::R8], ElementType::R8) => {
                Some(MathIntrinsicKind::FloorF64)
            }
            ("Math", "Ceiling", [ElementType::R8], ElementType::R8) => {
                Some(MathIntrinsicKind::CeilingF64)
            }
            ("Math", "Truncate", [ElementType::R8], ElementType::R8) => {
                Some(MathIntrinsicKind::TruncateF64)
            }
            ("MathF", "Floor", [ElementType::R4], ElementType::R4) => {
                Some(MathIntrinsicKind::FloorF32)
            }
            ("MathF", "Ceiling", [ElementType::R4], ElementType::R4) => {
                Some(MathIntrinsicKind::CeilingF32)
            }
            ("MathF", "Truncate", [ElementType::R4], ElementType::R4) => {
                Some(MathIntrinsicKind::TruncateF32)
            }
            (
                "Math",
                "Clamp",
                [ElementType::I4, ElementType::I4, ElementType::I4],
                ElementType::I4,
            ) => Some(MathIntrinsicKind::ClampI32),
            (
                "Math",
                "Clamp",
                [ElementType::I8, ElementType::I8, ElementType::I8],
                ElementType::I8,
            ) => Some(MathIntrinsicKind::ClampI64),
            (
                "Math",
                "Clamp",
                [ElementType::R4, ElementType::R4, ElementType::R4],
                ElementType::R4,
            ) => Some(MathIntrinsicKind::ClampF32),
            (
                "Math",
                "Clamp",
                [ElementType::R8, ElementType::R8, ElementType::R8],
                ElementType::R8,
            ) => Some(MathIntrinsicKind::ClampF64),
            ("Math", "Sign", [ElementType::I4], ElementType::I4) => {
                Some(MathIntrinsicKind::SignI32)
            }
            ("Math", "Sign", [ElementType::I8], ElementType::I4) => {
                Some(MathIntrinsicKind::SignI64)
            }
            (
                "Math",
                "DivRem",
                [ElementType::I4, ElementType::I4, ElementType::ByRef(inner)],
                ElementType::I4,
            ) if **inner == ElementType::I4 => Some(MathIntrinsicKind::DivRemOutI32),
            (
                "Math",
                "DivRem",
                [ElementType::I8, ElementType::I8, ElementType::ByRef(inner)],
                ElementType::I8,
            ) if **inner == ElementType::I8 => Some(MathIntrinsicKind::DivRemOutI64),
            _ => None,
        },
    )
}

fn resolve_bit_intrinsic(
    metadata: &Metadata<'_>,
    token: MetadataToken,
) -> Result<Option<BitIntrinsicKind>> {
    if token.table() != Some(TableId::MemberRef) {
        return Ok(None);
    }
    let mr = metadata.member_ref(token.row_index())?;
    let (ns, type_name) = match mr.class.table() {
        Some(TableId::TypeRef) => {
            let tr = metadata.type_ref(mr.class.row_index())?;
            (tr.type_namespace, tr.type_name)
        }
        Some(TableId::TypeDef) => {
            let td = metadata.type_def(mr.class.row_index())?;
            (td.type_namespace, td.type_name)
        }
        _ => return Ok(None),
    };
    if ns != "System.Numerics" || type_name != "BitOperations" {
        return Ok(None);
    }
    let sig = MethodSig::parse(mr.signature)?;
    if sig.has_this || sig.generic_param_count > 0 {
        return Ok(None);
    }
    Ok(match (mr.name, sig.params.as_slice(), &sig.return_type) {
        ("PopCount", [ElementType::U4], ElementType::I4) => Some(BitIntrinsicKind::PopCount32),
        ("PopCount", [ElementType::U8], ElementType::I4) => Some(BitIntrinsicKind::PopCount64),
        ("LeadingZeroCount", [ElementType::U4], ElementType::I4) => {
            Some(BitIntrinsicKind::LeadingZeroCount32)
        }
        ("LeadingZeroCount", [ElementType::U8], ElementType::I4) => {
            Some(BitIntrinsicKind::LeadingZeroCount64)
        }
        ("TrailingZeroCount", [ElementType::U4 | ElementType::I4], ElementType::I4) => {
            Some(BitIntrinsicKind::TrailingZeroCount32)
        }
        ("TrailingZeroCount", [ElementType::U8 | ElementType::I8], ElementType::I4) => {
            Some(BitIntrinsicKind::TrailingZeroCount64)
        }
        ("RotateLeft", [ElementType::U4, ElementType::I4], ElementType::U4) => {
            Some(BitIntrinsicKind::RotateLeft32)
        }
        ("RotateLeft", [ElementType::U8, ElementType::I4], ElementType::U8) => {
            Some(BitIntrinsicKind::RotateLeft64)
        }
        ("RotateRight", [ElementType::U4, ElementType::I4], ElementType::U4) => {
            Some(BitIntrinsicKind::RotateRight32)
        }
        ("RotateRight", [ElementType::U8, ElementType::I4], ElementType::U8) => {
            Some(BitIntrinsicKind::RotateRight64)
        }
        ("IsPow2", [ElementType::I4], ElementType::Boolean) => Some(BitIntrinsicKind::IsPow2I32),
        ("IsPow2", [ElementType::U4], ElementType::Boolean) => Some(BitIntrinsicKind::IsPow2U32),
        ("IsPow2", [ElementType::I8], ElementType::Boolean) => Some(BitIntrinsicKind::IsPow2I64),
        ("IsPow2", [ElementType::U8], ElementType::Boolean) => Some(BitIntrinsicKind::IsPow2U64),
        ("Log2", [ElementType::U4], ElementType::I4) => Some(BitIntrinsicKind::Log2U32),
        ("Log2", [ElementType::U8], ElementType::I4) => Some(BitIntrinsicKind::Log2U64),
        _ => None,
    })
}

fn resolve_string_intrinsic(
    metadata: &Metadata<'_>,
    token: MetadataToken,
) -> Result<Option<StringIntrinsicKind>> {
    if token.table() != Some(TableId::MemberRef) {
        return Ok(None);
    }
    let mr = metadata.member_ref(token.row_index())?;
    let (ns, type_name) = match mr.class.table() {
        Some(TableId::TypeRef) => {
            let tr = metadata.type_ref(mr.class.row_index())?;
            (tr.type_namespace, tr.type_name)
        }
        Some(TableId::TypeDef) => {
            let td = metadata.type_def(mr.class.row_index())?;
            (td.type_namespace, td.type_name)
        }
        _ => return Ok(None),
    };
    if ns != "System" || type_name != "String" {
        return Ok(None);
    }
    let sig = MethodSig::parse(mr.signature)?;
    if !sig.has_this || sig.generic_param_count > 0 {
        return Ok(None);
    }
    Ok(match (mr.name, sig.params.as_slice(), &sig.return_type) {
        ("get_Length", [], ElementType::I4) => Some(StringIntrinsicKind::GetLength),
        ("get_Chars", [ElementType::I4], ElementType::Char) => Some(StringIntrinsicKind::GetChars),
        _ => None,
    })
}

fn is_system_object_ctor(metadata: &Metadata<'_>, token: MetadataToken) -> Result<bool> {
    if token.table() != Some(TableId::MemberRef) {
        return Ok(false);
    }
    let mr = metadata.member_ref(token.row_index())?;
    if mr.name != ".ctor" {
        return Ok(false);
    }
    let is_object = match mr.class.table() {
        Some(TableId::TypeRef) => {
            let tr = metadata.type_ref(mr.class.row_index())?;
            tr.type_namespace == "System" && tr.type_name == "Object"
        }
        Some(TableId::TypeDef) => {
            let td = metadata.type_def(mr.class.row_index())?;
            td.type_namespace == "System" && td.type_name == "Object"
        }
        _ => false,
    };
    if !is_object {
        return Ok(false);
    }
    let sig = MethodSig::parse(mr.signature)?;
    Ok(sig.has_this && sig.params.is_empty() && sig.return_type == ElementType::Void)
}

fn unsupported<T>(reason: impl Into<String>) -> LoweringOutcome<T> {
    LoweringOutcome::Unsupported(JitEligibility::Unsupported {
        reason: reason.into(),
    })
}

fn check_method_signature(
    method_def: &MethodDefRow<'_>,
    sig: &MethodSig,
    allow_ctor: bool,
) -> core::result::Result<(Vec<IrType>, Option<IrType>), String> {
    if sig.has_this && !(allow_ctor && method_def.name == ".ctor") {
        return Err(format!(
            "instance method `{}` requires virtual/instance dispatch on Tier 0",
            method_def.name
        ));
    }
    if sig.generic_param_count > 0 {
        return Err(format!(
            "generic method `{}` is outside JIT subset",
            method_def.name
        ));
    }

    let return_type = match &sig.return_type {
        ElementType::Void => None,
        other => match IrType::from_element_type(other) {
            Some(ty) => Some(ty),
            None => {
                return Err(format!(
                    "method `{}` has unsupported return type {other:?}",
                    method_def.name
                ));
            }
        },
    };

    let mut params = Vec::with_capacity(sig.params.len() + usize::from(sig.has_this));
    if sig.has_this {
        params.push(IrType::GC_REF);
    }
    for (idx, param_elem) in sig.params.iter().enumerate() {
        match IrType::from_element_type(param_elem) {
            Some(ty) => params.push(ty),
            None => {
                return Err(format!(
                    "method `{}` parameter #{idx} has unsupported type {param_elem:?}",
                    method_def.name
                ));
            }
        }
    }

    Ok((params, return_type))
}

fn decode_locals(
    metadata: &Metadata<'_>,
    method_name: &str,
    body: &MethodBody<'_>,
) -> Result<core::result::Result<Vec<IrType>, String>> {
    if body.local_var_sig_token.is_null() {
        return Ok(Ok(Vec::new()));
    }
    if body.local_var_sig_token.table() != Some(TableId::StandAloneSig) {
        return Err(ForgeError::cil(
            720,
            format!(
                "method `{method_name}` local_var_sig_token {} is not a StandAloneSig",
                body.local_var_sig_token
            ),
        ));
    }
    let row = metadata.stand_alone_sig(body.local_var_sig_token.row_index())?;
    let local_sig = LocalVarSig::parse(row.signature)?;
    let mut locals = Vec::with_capacity(local_sig.locals.len());
    for (idx, elem) in local_sig.locals.iter().enumerate() {
        match IrType::from_element_type(elem) {
            Some(ty) => locals.push(ty),
            None => {
                return Ok(Err(format!(
                    "method `{method_name}` local #{idx} has unsupported type {elem:?}"
                )));
            }
        }
    }
    Ok(Ok(locals))
}

/// Lowers pre-decoded `CIL` instructions with an explicit typed signature and local list
/// into a validated [`IrFunction`].
///
/// Used both internally by [`lower_cil_method`] and directly in compiler unit tests.
///
/// # Errors
///
/// Returns a [`ForgeError`] if the `CIL` instruction stream violates CFG or stack
/// discipline (invalid branch targets, stack underflow, or inconsistent merge stacks).
pub fn lower_cil_instructions<S: BuildHasher>(
    fn_name: &str,
    params: Vec<IrType>,
    return_type: Option<IrType>,
    declared_locals: Vec<IrType>,
    instructions: &[DecodedInstruction],
    callees: &HashMap<MetadataToken, CalleeDescriptor, S>,
) -> Result<LoweringOutcome<IrFunction>> {
    if instructions.is_empty() {
        return Err(ForgeError::cil(
            721,
            format!("method `{fn_name}` has an empty CIL instruction stream"),
        ));
    }
    let callees_owned: HashMap<MetadataToken, CalleeDescriptor> =
        callees.iter().map(|(&k, v)| (k, v.clone())).collect();
    let empty_statics = HashMap::new();
    let empty_ctors = HashMap::new();
    let empty_fields = HashMap::new();
    let empty_noops = HashSet::new();
    let empty_arr_toks = HashMap::new();
    let empty_math = HashMap::new();
    let empty_bit = HashMap::new();
    let empty_str = HashMap::new();
    let tables = LoweringTables {
        callees: &callees_owned,
        static_fields: &empty_statics,
        ctors: &empty_ctors,
        instance_fields: &empty_fields,
        noop_object_ctors: &empty_noops,
        array_elem_tokens: &empty_arr_toks,
        math_intrinsics: &empty_math,
        bit_intrinsics: &empty_bit,
        string_intrinsics: &empty_str,
    };
    lower_verified_body(
        fn_name.to_owned(),
        params,
        return_type,
        declared_locals,
        instructions,
        &tables,
    )
}

#[allow(clippy::too_many_lines)]
fn lower_cil_method_with_tables(
    metadata: &Metadata<'_>,
    method_def: &MethodDefRow<'_>,
    body: &MethodBody<'_>,
    instructions: &[DecodedInstruction],
    tables: &LoweringTables<'_>,
    qualified_name: Option<&str>,
    allow_ctor: bool,
) -> Result<LoweringOutcome<IrFunction>> {
    let fn_name = qualified_name.unwrap_or(method_def.name).to_owned();

    if !body.exception_clauses.is_empty() {
        return Ok(unsupported(format!(
            "method `{fn_name}` contains exception-handling clauses"
        )));
    }
    if instructions.is_empty() {
        return Err(ForgeError::cil(
            721,
            format!("method `{fn_name}` has an empty CIL instruction stream"),
        ));
    }

    let sig = MethodSig::parse(method_def.signature)?;
    let (params, return_type) = match check_method_signature(method_def, &sig, allow_ctor) {
        Ok(pair) => pair,
        Err(reason) => return Ok(unsupported(reason)),
    };

    let declared_locals = match decode_locals(metadata, &fn_name, body)? {
        Ok(locals) => locals,
        Err(reason) => return Ok(unsupported(reason)),
    };

    lower_verified_body(
        fn_name,
        params,
        return_type,
        declared_locals,
        instructions,
        tables,
    )
}

#[allow(clippy::too_many_lines)]
fn lower_verified_body(
    fn_name: String,
    params: Vec<IrType>,
    return_type: Option<IrType>,
    declared_locals: Vec<IrType>,
    instructions: &[DecodedInstruction],
    tables: &LoweringTables<'_>,
) -> Result<LoweringOutcome<IrFunction>> {
    // Pass 0: quick opcode eligibility scan so unsupported opcodes cleanly fall back
    // before CFG/stack construction.
    for (idx, decoded) in instructions.iter().enumerate() {
        if let Instruction::LdLocA(local_idx) = decoded.instruction {
            let next_divrem = instructions.get(idx + 1).and_then(|next| {
                if let Instruction::Call(tok) = next.instruction {
                    tables.math_intrinsics.get(&tok).copied()
                } else {
                    None
                }
            });
            let ok = match next_divrem {
                Some(MathIntrinsicKind::DivRemOutI32) => {
                    declared_locals.get(usize::from(local_idx)) == Some(&IrType::I32)
                }
                Some(MathIntrinsicKind::DivRemOutI64) => {
                    declared_locals.get(usize::from(local_idx)) == Some(&IrType::I64)
                }
                _ => false,
            };
            if ok {
                continue;
            }
        }
        if let Instruction::Call(tok) = decoded.instruction
            && matches!(
                tables.math_intrinsics.get(&tok),
                Some(MathIntrinsicKind::DivRemOutI32 | MathIntrinsicKind::DivRemOutI64)
            )
        {
            let prev_ok =
                idx > 0 && matches!(instructions[idx - 1].instruction, Instruction::LdLocA(_));
            if !prev_ok {
                return Ok(unsupported(format!(
                    "method `{fn_name}` at IL_{:04X}: Math.DivRem out parameter must target a local variable",
                    decoded.offset
                )));
            }
        }
        if let Some(reason) = check_instruction_supported(decoded.instruction, tables) {
            return Ok(unsupported(format!(
                "method `{fn_name}` at IL_{:04X}: {reason}",
                decoded.offset
            )));
        }
    }

    // Pass 1: build offset -> instruction index map and discover CFG basic-block leaders.
    let mut offset_to_idx: HashMap<usize, usize> = HashMap::with_capacity(instructions.len());
    for (idx, inst) in instructions.iter().enumerate() {
        offset_to_idx.insert(inst.offset, idx);
    }

    let mut leaders: BTreeSet<usize> = BTreeSet::new();
    leaders.insert(0);

    for (idx, decoded) in instructions.iter().enumerate() {
        if let Some(target_offset) = decoded.branch_target()? {
            let Some(&target_idx) = offset_to_idx.get(&target_offset) else {
                return Err(ForgeError::cil(
                    722,
                    format!(
                        "method `{fn_name}` branch at IL_{:04X} targets non-instruction offset IL_{target_offset:04X}",
                        decoded.offset
                    ),
                ));
            };
            leaders.insert(target_idx);
            if idx + 1 < instructions.len() {
                leaders.insert(idx + 1);
            }
        } else if matches!(decoded.instruction, Instruction::Ret) && idx + 1 < instructions.len() {
            leaders.insert(idx + 1);
        }
    }

    // Ensure `ldloca` + `call Math.DivRem` pairs are never split across basic-block boundaries.
    for (idx, decoded) in instructions.iter().enumerate() {
        if matches!(decoded.instruction, Instruction::LdLocA(_)) && leaders.contains(&(idx + 1)) {
            return Ok(unsupported(format!(
                "method `{fn_name}` at IL_{:04X}: ldloca/DivRem pair split by branch target",
                decoded.offset
            )));
        }
    }

    let leader_list: Vec<usize> = leaders.into_iter().collect();
    let mut raw_block_ranges: Vec<(usize, usize)> = Vec::with_capacity(leader_list.len());
    let mut inst_idx_to_raw_block: HashMap<usize, usize> = HashMap::new();
    for (b_idx, &start) in leader_list.iter().enumerate() {
        let end = leader_list
            .get(b_idx + 1)
            .copied()
            .unwrap_or(instructions.len());
        raw_block_ranges.push((start, end));
        inst_idx_to_raw_block.insert(start, b_idx);
    }

    // Pass 2: abstract type/stack-height verification via forward worklist to find all
    // reachable basic blocks and their exact entry evaluation stack types.
    let mut entry_stacks: Vec<Option<Vec<IrType>>> = vec![None; raw_block_ranges.len()];
    let mut worklist: VecDeque<usize> = VecDeque::new();
    entry_stacks[0] = Some(Vec::new());
    worklist.push_back(0);

    while let Some(raw_b) = worklist.pop_front() {
        let Some(mut stack) = entry_stacks[raw_b].clone() else {
            continue;
        };
        let (start, end) = raw_block_ranges[raw_b];
        let mut terminated = false;

        for idx in start..end {
            let decoded = instructions[idx];
            match simulate_type_step(
                &fn_name,
                decoded,
                &mut stack,
                &params,
                &declared_locals,
                return_type,
                tables,
            )? {
                TypeStepFlow::Continue => {}
                TypeStepFlow::Branch(target_offset) => {
                    let target_raw = raw_block_for_offset(
                        &fn_name,
                        target_offset,
                        &offset_to_idx,
                        &inst_idx_to_raw_block,
                    )?;
                    merge_entry_stack(
                        &fn_name,
                        target_raw,
                        &stack,
                        &mut entry_stacks,
                        &mut worklist,
                    )?;
                    terminated = true;
                    break;
                }
                TypeStepFlow::CondBranch(target_offset) => {
                    let target_raw = raw_block_for_offset(
                        &fn_name,
                        target_offset,
                        &offset_to_idx,
                        &inst_idx_to_raw_block,
                    )?;
                    merge_entry_stack(
                        &fn_name,
                        target_raw,
                        &stack,
                        &mut entry_stacks,
                        &mut worklist,
                    )?;
                    if end >= instructions.len() {
                        return Err(ForgeError::cil(
                            723,
                            format!(
                                "method `{fn_name}` conditional branch at IL_{:04X} falls off end of method",
                                decoded.offset
                            ),
                        ));
                    }
                    let fallthrough_raw = inst_idx_to_raw_block[&end];
                    merge_entry_stack(
                        &fn_name,
                        fallthrough_raw,
                        &stack,
                        &mut entry_stacks,
                        &mut worklist,
                    )?;
                    terminated = true;
                    break;
                }
                TypeStepFlow::Return => {
                    terminated = true;
                    break;
                }
            }
        }

        if !terminated {
            if end >= instructions.len() {
                return Err(ForgeError::cil(
                    724,
                    format!("method `{fn_name}` falls off end of CIL stream without ret"),
                ));
            }
            let fallthrough_raw = inst_idx_to_raw_block[&end];
            merge_entry_stack(
                &fn_name,
                fallthrough_raw,
                &stack,
                &mut entry_stacks,
                &mut worklist,
            )?;
        }
    }

    // Assign dense BlockIds (0..reachable_count) to reachable raw blocks, preserving order.
    let mut raw_to_block_id: Vec<Option<BlockId>> = vec![None; raw_block_ranges.len()];
    let mut reachable_raw_blocks: Vec<usize> = Vec::new();
    for (raw_b, maybe_stack) in entry_stacks.iter().enumerate() {
        if maybe_stack.is_some() {
            let dense_id =
                BlockId(u32::try_from(reachable_raw_blocks.len()).map_err(|_| {
                    ForgeError::runtime(725, "IR basic block count exceeds u32::MAX")
                })?);
            raw_to_block_id[raw_b] = Some(dense_id);
            reachable_raw_blocks.push(raw_b);
        }
    }

    // Allocate synthetic local slots for any basic block that receives non-empty evaluation
    // stack items across CFG edges (e.g., Release-mode ternary expressions / short-circuit ops).
    let mut all_locals = declared_locals;
    let mut block_spill_slots: Vec<Vec<(u16, IrType)>> =
        vec![Vec::new(); reachable_raw_blocks.len()];
    for (dense_idx, &raw_b) in reachable_raw_blocks.iter().enumerate() {
        if let Some(entry_types) = &entry_stacks[raw_b]
            && !entry_types.is_empty()
        {
            let mut slots = Vec::with_capacity(entry_types.len());
            for &ty in entry_types {
                let slot_idx = u16::try_from(all_locals.len()).map_err(|_| {
                    ForgeError::runtime(726, "IR local slot count exceeds u16::MAX")
                })?;
                all_locals.push(ty);
                slots.push((slot_idx, ty));
            }
            block_spill_slots[dense_idx] = slots;
        }
    }

    // Precompute GC-tracked local slots (for safepoint stack maps; empty in Phase 7A integer
    // subset, populated automatically when `IrType::Ptr { is_gc_ref: true }` slots exist).
    let gc_local_slots: Vec<u16> = all_locals
        .iter()
        .enumerate()
        .filter_map(|(idx, ty)| ty.is_gc_ref().then(|| u16::try_from(idx).ok()).flatten())
        .collect();

    // Pass 3: emit typed SSA IR instructions & terminators for every reachable basic block.
    let mut value_types: Vec<IrType> = Vec::new();
    let mut safepoints: Vec<SafepointMetadata> = Vec::new();
    let mut blocks: Vec<BasicBlock> = Vec::with_capacity(reachable_raw_blocks.len());

    let resolve_dense_block = |target_offset: usize| -> Result<BlockId> {
        let raw_b = raw_block_for_offset(
            &fn_name,
            target_offset,
            &offset_to_idx,
            &inst_idx_to_raw_block,
        )?;
        raw_to_block_id[raw_b].ok_or_else(|| {
            ForgeError::runtime(
                727,
                format!("internal lowering error: target block {raw_b} not marked reachable"),
            )
        })
    };

    for (dense_idx, &raw_b) in reachable_raw_blocks.iter().enumerate() {
        let block_id = BlockId(
            u32::try_from(dense_idx)
                .map_err(|_| ForgeError::runtime(725, "IR basic block count exceeds u32::MAX"))?,
        );
        let (start, end) = raw_block_ranges[raw_b];
        let il_start_offset = instructions[start].offset;

        let mut ir_insts: Vec<IrInst> = Vec::new();
        let mut sym_stack: Vec<(ValueId, IrType)> = Vec::new();

        // Reload any incoming CFG stack-spill values.
        for &(slot_idx, ty) in &block_spill_slots[dense_idx] {
            let dst = alloc_value(&mut value_types, ty)?;
            ir_insts.push(IrInst::LoadLocal {
                dst,
                index: slot_idx,
                ty,
            });
            sym_stack.push((dst, ty));
        }

        let mut terminator: Option<Terminator> = None;

        for idx in start..end {
            let decoded = instructions[idx];
            match decoded.instruction {
                Instruction::Nop => {}
                Instruction::Dup => {
                    let top = *sym_stack
                        .last()
                        .ok_or_else(|| stack_underflow_err(&fn_name, decoded.offset, "dup"))?;
                    sym_stack.push(top);
                }
                Instruction::Pop => {
                    let _ = sym_stack
                        .pop()
                        .ok_or_else(|| stack_underflow_err(&fn_name, decoded.offset, "pop"))?;
                }
                Instruction::LdcI4(v) => {
                    let dst = alloc_value(&mut value_types, IrType::I32)?;
                    ir_insts.push(IrInst::ConstI32 { dst, value: v });
                    sym_stack.push((dst, IrType::I32));
                }
                Instruction::LdcI8(v) => {
                    let dst = alloc_value(&mut value_types, IrType::I64)?;
                    ir_insts.push(IrInst::ConstI64 { dst, value: v });
                    sym_stack.push((dst, IrType::I64));
                }
                Instruction::LdcR4(bits) => {
                    let dst = alloc_value(&mut value_types, IrType::F32)?;
                    ir_insts.push(IrInst::ConstF32 { dst, bits });
                    sym_stack.push((dst, IrType::F32));
                }
                Instruction::LdcR8(bits) => {
                    let dst = alloc_value(&mut value_types, IrType::F64)?;
                    ir_insts.push(IrInst::ConstF64 { dst, bits });
                    sym_stack.push((dst, IrType::F64));
                }
                Instruction::LdNull => {
                    let dst = alloc_value(&mut value_types, IrType::GC_REF)?;
                    ir_insts.push(IrInst::ConstNull { dst });
                    sym_stack.push((dst, IrType::GC_REF));
                }
                Instruction::LdArg(arg_idx) => {
                    let ty = *params.get(usize::from(arg_idx)).ok_or_else(|| {
                        ForgeError::cil(728, format!("ldarg {arg_idx} out of bounds"))
                    })?;
                    let dst = alloc_value(&mut value_types, ty)?;
                    ir_insts.push(IrInst::LoadArg {
                        dst,
                        index: arg_idx,
                        ty,
                    });
                    sym_stack.push((dst, ty));
                }
                Instruction::StArg(arg_idx) => {
                    let ty = *params.get(usize::from(arg_idx)).ok_or_else(|| {
                        ForgeError::cil(728, format!("starg {arg_idx} out of bounds"))
                    })?;
                    let (val, _) = sym_stack
                        .pop()
                        .ok_or_else(|| stack_underflow_err(&fn_name, decoded.offset, "starg"))?;
                    ir_insts.push(IrInst::StoreArg {
                        index: arg_idx,
                        value: val,
                        ty,
                    });
                }
                Instruction::LdLoc(loc_idx) => {
                    let ty = *all_locals.get(usize::from(loc_idx)).ok_or_else(|| {
                        ForgeError::cil(729, format!("ldloc {loc_idx} out of bounds"))
                    })?;
                    let dst = alloc_value(&mut value_types, ty)?;
                    ir_insts.push(IrInst::LoadLocal {
                        dst,
                        index: loc_idx,
                        ty,
                    });
                    sym_stack.push((dst, ty));
                }
                Instruction::LdLocA(loc_idx) => {
                    // Validated by Pass 0 & Pass 1 to feed directly into an immediately following
                    // `Call(Math.DivRem(..., out local))` in the same basic block.
                    let dst = alloc_value(&mut value_types, IrType::I32)?;
                    ir_insts.push(IrInst::ConstI32 {
                        dst,
                        value: i32::from(loc_idx),
                    });
                    sym_stack.push((dst, IrType::RAW_PTR));
                }
                Instruction::StLoc(loc_idx) => {
                    let ty = *all_locals.get(usize::from(loc_idx)).ok_or_else(|| {
                        ForgeError::cil(729, format!("stloc {loc_idx} out of bounds"))
                    })?;
                    let (val, _) = sym_stack
                        .pop()
                        .ok_or_else(|| stack_underflow_err(&fn_name, decoded.offset, "stloc"))?;
                    ir_insts.push(IrInst::StoreLocal {
                        index: loc_idx,
                        value: val,
                        ty,
                    });
                }
                Instruction::Add
                | Instruction::Sub
                | Instruction::Mul
                | Instruction::AddOvf
                | Instruction::AddOvfUn
                | Instruction::SubOvf
                | Instruction::SubOvfUn
                | Instruction::MulOvf
                | Instruction::MulOvfUn
                | Instruction::Div
                | Instruction::DivUn
                | Instruction::Rem
                | Instruction::RemUn
                | Instruction::And
                | Instruction::Or
                | Instruction::Xor => {
                    let (rhs, _) = pop_val(&fn_name, decoded.offset, &mut sym_stack)?;
                    let (lhs, ty) = pop_val(&fn_name, decoded.offset, &mut sym_stack)?;
                    let dst = alloc_value(&mut value_types, ty)?;
                    let ir = match decoded.instruction {
                        Instruction::Add => IrInst::Add { dst, lhs, rhs, ty },
                        Instruction::Sub => IrInst::Sub { dst, lhs, rhs, ty },
                        Instruction::Mul => IrInst::Mul { dst, lhs, rhs, ty },
                        Instruction::AddOvf => IrInst::CheckedBinOp {
                            dst,
                            lhs,
                            rhs,
                            ty,
                            op: CheckedBinOpKind::AddSigned,
                        },
                        Instruction::AddOvfUn => IrInst::CheckedBinOp {
                            dst,
                            lhs,
                            rhs,
                            ty,
                            op: CheckedBinOpKind::AddUnsigned,
                        },
                        Instruction::SubOvf => IrInst::CheckedBinOp {
                            dst,
                            lhs,
                            rhs,
                            ty,
                            op: CheckedBinOpKind::SubSigned,
                        },
                        Instruction::SubOvfUn => IrInst::CheckedBinOp {
                            dst,
                            lhs,
                            rhs,
                            ty,
                            op: CheckedBinOpKind::SubUnsigned,
                        },
                        Instruction::MulOvf => IrInst::CheckedBinOp {
                            dst,
                            lhs,
                            rhs,
                            ty,
                            op: CheckedBinOpKind::MulSigned,
                        },
                        Instruction::MulOvfUn => IrInst::CheckedBinOp {
                            dst,
                            lhs,
                            rhs,
                            ty,
                            op: CheckedBinOpKind::MulUnsigned,
                        },
                        Instruction::Div => IrInst::Div { dst, lhs, rhs, ty },
                        Instruction::DivUn => IrInst::DivUn { dst, lhs, rhs, ty },
                        Instruction::Rem => IrInst::Rem { dst, lhs, rhs, ty },
                        Instruction::RemUn => IrInst::RemUn { dst, lhs, rhs, ty },
                        Instruction::And => IrInst::And { dst, lhs, rhs, ty },
                        Instruction::Or => IrInst::Or { dst, lhs, rhs, ty },
                        Instruction::Xor => IrInst::Xor { dst, lhs, rhs, ty },
                        _ => unreachable!(),
                    };
                    ir_insts.push(ir);
                    sym_stack.push((dst, ty));
                }
                Instruction::Shl | Instruction::Shr | Instruction::ShrUn => {
                    let (rhs, _) = pop_val(&fn_name, decoded.offset, &mut sym_stack)?;
                    let (lhs, ty) = pop_val(&fn_name, decoded.offset, &mut sym_stack)?;
                    let dst = alloc_value(&mut value_types, ty)?;
                    let ir = match decoded.instruction {
                        Instruction::Shl => IrInst::Shl { dst, lhs, rhs, ty },
                        Instruction::Shr => IrInst::Shr { dst, lhs, rhs, ty },
                        Instruction::ShrUn => IrInst::ShrUn { dst, lhs, rhs, ty },
                        _ => unreachable!(),
                    };
                    ir_insts.push(ir);
                    sym_stack.push((dst, ty));
                }
                Instruction::Neg | Instruction::Not => {
                    let (src, ty) = pop_val(&fn_name, decoded.offset, &mut sym_stack)?;
                    let dst = alloc_value(&mut value_types, ty)?;
                    let ir = match decoded.instruction {
                        Instruction::Neg => IrInst::Neg { dst, src, ty },
                        Instruction::Not => IrInst::Not { dst, src, ty },
                        _ => unreachable!(),
                    };
                    ir_insts.push(ir);
                    sym_stack.push((dst, ty));
                }
                Instruction::Ceq
                | Instruction::Cgt
                | Instruction::CgtUn
                | Instruction::Clt
                | Instruction::CltUn => {
                    let (rhs, _) = pop_val(&fn_name, decoded.offset, &mut sym_stack)?;
                    let (lhs, operand_ty) = pop_val(&fn_name, decoded.offset, &mut sym_stack)?;
                    let dst = alloc_value(&mut value_types, IrType::I32)?;
                    let ir = match decoded.instruction {
                        Instruction::Ceq => IrInst::Ceq {
                            dst,
                            lhs,
                            rhs,
                            operand_ty,
                        },
                        Instruction::Cgt => IrInst::Cgt {
                            dst,
                            lhs,
                            rhs,
                            operand_ty,
                        },
                        Instruction::CgtUn => IrInst::CgtUn {
                            dst,
                            lhs,
                            rhs,
                            operand_ty,
                        },
                        Instruction::Clt => IrInst::Clt {
                            dst,
                            lhs,
                            rhs,
                            operand_ty,
                        },
                        Instruction::CltUn => IrInst::CltUn {
                            dst,
                            lhs,
                            rhs,
                            operand_ty,
                        },
                        _ => unreachable!(),
                    };
                    ir_insts.push(ir);
                    sym_stack.push((dst, IrType::I32));
                }
                Instruction::ConvI1
                | Instruction::ConvI2
                | Instruction::ConvI4
                | Instruction::ConvU1
                | Instruction::ConvU2
                | Instruction::ConvU4 => {
                    let (src, src_ty) = pop_val(&fn_name, decoded.offset, &mut sym_stack)?;
                    let dst = alloc_value(&mut value_types, IrType::I32)?;
                    let ir = match decoded.instruction {
                        Instruction::ConvI1 => IrInst::ConvI1 { dst, src, src_ty },
                        Instruction::ConvI2 => IrInst::ConvI2 { dst, src, src_ty },
                        Instruction::ConvI4 => IrInst::ConvI4 { dst, src, src_ty },
                        Instruction::ConvU1 => IrInst::ConvU1 { dst, src, src_ty },
                        Instruction::ConvU2 => IrInst::ConvU2 { dst, src, src_ty },
                        Instruction::ConvU4 => IrInst::ConvU4 { dst, src, src_ty },
                        _ => unreachable!(),
                    };
                    ir_insts.push(ir);
                    sym_stack.push((dst, IrType::I32));
                }
                Instruction::ConvI8
                | Instruction::ConvI
                | Instruction::ConvU8
                | Instruction::ConvU => {
                    let (src, src_ty) = pop_val(&fn_name, decoded.offset, &mut sym_stack)?;
                    let dst = alloc_value(&mut value_types, IrType::I64)?;
                    let ir = match decoded.instruction {
                        Instruction::ConvI8 | Instruction::ConvI => {
                            IrInst::ConvI8 { dst, src, src_ty }
                        }
                        Instruction::ConvU8 | Instruction::ConvU => {
                            IrInst::ConvU8 { dst, src, src_ty }
                        }
                        _ => unreachable!(),
                    };
                    ir_insts.push(ir);
                    sym_stack.push((dst, IrType::I64));
                }
                Instruction::ConvR4 => {
                    let (src, src_ty) = pop_val(&fn_name, decoded.offset, &mut sym_stack)?;
                    let dst = alloc_value(&mut value_types, IrType::F32)?;
                    ir_insts.push(IrInst::ConvR4 { dst, src, src_ty });
                    sym_stack.push((dst, IrType::F32));
                }
                Instruction::ConvR8 => {
                    let (src, src_ty) = pop_val(&fn_name, decoded.offset, &mut sym_stack)?;
                    let dst = alloc_value(&mut value_types, IrType::F64)?;
                    ir_insts.push(IrInst::ConvR8 { dst, src, src_ty });
                    sym_stack.push((dst, IrType::F64));
                }
                Instruction::ConvRUn => {
                    let (src, src_ty) = pop_val(&fn_name, decoded.offset, &mut sym_stack)?;
                    let dst = alloc_value(&mut value_types, IrType::F64)?;
                    ir_insts.push(IrInst::ConvRUn { dst, src, src_ty });
                    sym_stack.push((dst, IrType::F64));
                }
                Instruction::LdSFld(field_tok) => {
                    let desc = tables.static_fields.get(&field_tok).ok_or_else(|| {
                        ForgeError::runtime(
                            730,
                            format!("missing static field descriptor for token {field_tok}"),
                        )
                    })?;
                    let dst = alloc_value(&mut value_types, desc.ty)?;
                    match desc.ty {
                        IrType::I32 => ir_insts.push(IrInst::LoadStaticI32 {
                            dst,
                            field_slot: desc.field_slot,
                        }),
                        IrType::I64 => ir_insts.push(IrInst::LoadStaticI64 {
                            dst,
                            field_slot: desc.field_slot,
                        }),
                        IrType::F32 => ir_insts.push(IrInst::LoadStaticF32 {
                            dst,
                            field_slot: desc.field_slot,
                        }),
                        IrType::F64 => ir_insts.push(IrInst::LoadStaticF64 {
                            dst,
                            field_slot: desc.field_slot,
                        }),
                        IrType::Ptr { .. } => {
                            return Ok(unsupported(format!(
                                "static field {field_tok} pointer load is outside JIT subset"
                            )));
                        }
                    }
                    sym_stack.push((dst, desc.ty));
                }
                Instruction::StSFld(field_tok) => {
                    let desc = tables.static_fields.get(&field_tok).ok_or_else(|| {
                        ForgeError::runtime(
                            730,
                            format!("missing static field descriptor for token {field_tok}"),
                        )
                    })?;
                    let (val, _) = pop_val(&fn_name, decoded.offset, &mut sym_stack)?;
                    match desc.ty {
                        IrType::I32 => ir_insts.push(IrInst::StoreStaticI32 {
                            field_slot: desc.field_slot,
                            value: val,
                        }),
                        IrType::I64 => ir_insts.push(IrInst::StoreStaticI64 {
                            field_slot: desc.field_slot,
                            value: val,
                        }),
                        IrType::F32 => ir_insts.push(IrInst::StoreStaticF32 {
                            field_slot: desc.field_slot,
                            value: val,
                        }),
                        IrType::F64 => ir_insts.push(IrInst::StoreStaticF64 {
                            field_slot: desc.field_slot,
                            value: val,
                        }),
                        IrType::Ptr { .. } => {
                            return Ok(unsupported(format!(
                                "static field {field_tok} pointer store is outside JIT subset"
                            )));
                        }
                    }
                }
                Instruction::NewArr(elem_tok) => {
                    let elem_kind = tables
                        .array_elem_tokens
                        .get(&elem_tok)
                        .copied()
                        .ok_or_else(|| {
                            ForgeError::runtime(
                                730,
                                format!("missing array element kind for token {elem_tok}"),
                            )
                        })?;
                    let (mut len_val, len_ty) = pop_val(&fn_name, decoded.offset, &mut sym_stack)?;
                    if len_ty != IrType::I32 {
                        let conv_dst = alloc_value(&mut value_types, IrType::I32)?;
                        ir_insts.push(IrInst::ConvI4 {
                            dst: conv_dst,
                            src: len_val,
                            src_ty: len_ty,
                        });
                        len_val = conv_dst;
                    }
                    emit_safepoint(
                        &mut ir_insts,
                        &mut safepoints,
                        block_id,
                        decoded.offset,
                        &gc_local_slots,
                    )?;
                    let dst = alloc_value(&mut value_types, IrType::GC_REF)?;
                    match elem_kind {
                        JitArrayElemKind::U8 => ir_insts.push(IrInst::AllocArrayU8 {
                            dst,
                            length: len_val,
                        }),
                        JitArrayElemKind::U16 => ir_insts.push(IrInst::AllocArrayU16 {
                            dst,
                            length: len_val,
                        }),
                        JitArrayElemKind::I32 => ir_insts.push(IrInst::AllocArrayI32 {
                            dst,
                            length: len_val,
                        }),
                        JitArrayElemKind::I64 => ir_insts.push(IrInst::AllocArrayI64 {
                            dst,
                            length: len_val,
                        }),
                        JitArrayElemKind::F32 => ir_insts.push(IrInst::AllocArrayF32 {
                            dst,
                            length: len_val,
                        }),
                        JitArrayElemKind::F64 => ir_insts.push(IrInst::AllocArrayF64 {
                            dst,
                            length: len_val,
                        }),
                    }
                    sym_stack.push((dst, IrType::GC_REF));
                }
                Instruction::LdLen => {
                    let (arr_val, _) = pop_val(&fn_name, decoded.offset, &mut sym_stack)?;
                    let dst = alloc_value(&mut value_types, IrType::I32)?;
                    ir_insts.push(IrInst::LoadArrayLen {
                        dst,
                        array: arr_val,
                    });
                    sym_stack.push((dst, IrType::I32));
                }
                Instruction::LdElemU1
                | Instruction::LdElemU2
                | Instruction::LdElemI4
                | Instruction::LdElemI8
                | Instruction::LdElemR4
                | Instruction::LdElemR8 => {
                    let (mut idx_val, idx_ty) = pop_val(&fn_name, decoded.offset, &mut sym_stack)?;
                    let (arr_val, _) = pop_val(&fn_name, decoded.offset, &mut sym_stack)?;
                    if idx_ty != IrType::I32 {
                        let conv_dst = alloc_value(&mut value_types, IrType::I32)?;
                        ir_insts.push(IrInst::ConvI4 {
                            dst: conv_dst,
                            src: idx_val,
                            src_ty: idx_ty,
                        });
                        idx_val = conv_dst;
                    }
                    let elem_ty = match decoded.instruction {
                        Instruction::LdElemU1 | Instruction::LdElemU2 | Instruction::LdElemI4 => {
                            IrType::I32
                        }
                        Instruction::LdElemI8 => IrType::I64,
                        Instruction::LdElemR4 => IrType::F32,
                        Instruction::LdElemR8 => IrType::F64,
                        _ => unreachable!(),
                    };
                    let dst = alloc_value(&mut value_types, elem_ty)?;
                    match decoded.instruction {
                        Instruction::LdElemU1 => ir_insts.push(IrInst::LoadArrayElemU8 {
                            dst,
                            array: arr_val,
                            index: idx_val,
                        }),
                        Instruction::LdElemU2 => ir_insts.push(IrInst::LoadArrayElemU16 {
                            dst,
                            array: arr_val,
                            index: idx_val,
                        }),
                        Instruction::LdElemI4 => ir_insts.push(IrInst::LoadArrayElemI32 {
                            dst,
                            array: arr_val,
                            index: idx_val,
                        }),
                        Instruction::LdElemI8 => ir_insts.push(IrInst::LoadArrayElemI64 {
                            dst,
                            array: arr_val,
                            index: idx_val,
                        }),
                        Instruction::LdElemR4 => ir_insts.push(IrInst::LoadArrayElemF32 {
                            dst,
                            array: arr_val,
                            index: idx_val,
                        }),
                        Instruction::LdElemR8 => ir_insts.push(IrInst::LoadArrayElemF64 {
                            dst,
                            array: arr_val,
                            index: idx_val,
                        }),
                        _ => unreachable!(),
                    }
                    sym_stack.push((dst, elem_ty));
                }
                Instruction::StElemI1
                | Instruction::StElemI2
                | Instruction::StElemI4
                | Instruction::StElemI8
                | Instruction::StElemR4
                | Instruction::StElemR8 => {
                    let (val, _) = pop_val(&fn_name, decoded.offset, &mut sym_stack)?;
                    let (mut idx_val, idx_ty) = pop_val(&fn_name, decoded.offset, &mut sym_stack)?;
                    let (arr_val, _) = pop_val(&fn_name, decoded.offset, &mut sym_stack)?;
                    if idx_ty != IrType::I32 {
                        let conv_dst = alloc_value(&mut value_types, IrType::I32)?;
                        ir_insts.push(IrInst::ConvI4 {
                            dst: conv_dst,
                            src: idx_val,
                            src_ty: idx_ty,
                        });
                        idx_val = conv_dst;
                    }
                    match decoded.instruction {
                        Instruction::StElemI1 => ir_insts.push(IrInst::StoreArrayElemU8 {
                            array: arr_val,
                            index: idx_val,
                            value: val,
                        }),
                        Instruction::StElemI2 => ir_insts.push(IrInst::StoreArrayElemU16 {
                            array: arr_val,
                            index: idx_val,
                            value: val,
                        }),
                        Instruction::StElemI4 => ir_insts.push(IrInst::StoreArrayElemI32 {
                            array: arr_val,
                            index: idx_val,
                            value: val,
                        }),
                        Instruction::StElemI8 => ir_insts.push(IrInst::StoreArrayElemI64 {
                            array: arr_val,
                            index: idx_val,
                            value: val,
                        }),
                        Instruction::StElemR4 => ir_insts.push(IrInst::StoreArrayElemF32 {
                            array: arr_val,
                            index: idx_val,
                            value: val,
                        }),
                        Instruction::StElemR8 => ir_insts.push(IrInst::StoreArrayElemF64 {
                            array: arr_val,
                            index: idx_val,
                            value: val,
                        }),
                        _ => unreachable!(),
                    }
                }
                Instruction::NewObj(ctor_tok) => {
                    let desc = tables.ctors.get(&ctor_tok).ok_or_else(|| {
                        ForgeError::runtime(
                            730,
                            format!("missing constructor descriptor for token {ctor_tok}"),
                        )
                    })?;
                    let mut ctor_args = Vec::with_capacity(desc.params.len() + 1);
                    for _ in 0..desc.params.len() {
                        let (v, _) = pop_val(&fn_name, decoded.offset, &mut sym_stack)?;
                        ctor_args.push(v);
                    }
                    ctor_args.reverse();

                    emit_safepoint(
                        &mut ir_insts,
                        &mut safepoints,
                        block_id,
                        decoded.offset,
                        &gc_local_slots,
                    )?;
                    let obj_val = alloc_value(&mut value_types, IrType::GC_REF)?;
                    ir_insts.push(IrInst::AllocInstance {
                        dst: obj_val,
                        type_id: desc.type_id,
                        field_count: desc.field_count,
                    });

                    if let Some(callee_index) = desc.callee_index {
                        let mut full_args = Vec::with_capacity(ctor_args.len() + 1);
                        full_args.push(obj_val);
                        full_args.extend(ctor_args);
                        emit_safepoint(
                            &mut ir_insts,
                            &mut safepoints,
                            block_id,
                            decoded.offset,
                            &gc_local_slots,
                        )?;
                        ir_insts.push(IrInst::Call {
                            dst: None,
                            callee_index,
                            args: full_args,
                            return_type: None,
                        });
                    }
                    sym_stack.push((obj_val, IrType::GC_REF));
                }
                Instruction::LdFld(field_tok) => {
                    let desc = tables.instance_fields.get(&field_tok).ok_or_else(|| {
                        ForgeError::runtime(
                            730,
                            format!("missing instance field descriptor for token {field_tok}"),
                        )
                    })?;
                    let (obj_val, _) = pop_val(&fn_name, decoded.offset, &mut sym_stack)?;
                    let dst = alloc_value(&mut value_types, desc.ty)?;
                    match desc.ty {
                        IrType::I32 => ir_insts.push(IrInst::LoadFieldI32 {
                            dst,
                            object: obj_val,
                            field_slot: desc.field_slot,
                        }),
                        IrType::F32 => ir_insts.push(IrInst::LoadFieldF32 {
                            dst,
                            object: obj_val,
                            field_slot: desc.field_slot,
                        }),
                        IrType::F64 => ir_insts.push(IrInst::LoadFieldF64 {
                            dst,
                            object: obj_val,
                            field_slot: desc.field_slot,
                        }),
                        IrType::Ptr { is_gc_ref: true } => ir_insts.push(IrInst::LoadFieldRef {
                            dst,
                            object: obj_val,
                            field_slot: desc.field_slot,
                        }),
                        other => {
                            return Ok(unsupported(format!(
                                "instance field {field_tok} load of type {other} is outside JIT subset"
                            )));
                        }
                    }
                    sym_stack.push((dst, desc.ty));
                }
                Instruction::StFld(field_tok) => {
                    let desc = tables.instance_fields.get(&field_tok).ok_or_else(|| {
                        ForgeError::runtime(
                            730,
                            format!("missing instance field descriptor for token {field_tok}"),
                        )
                    })?;
                    let (val, _) = pop_val(&fn_name, decoded.offset, &mut sym_stack)?;
                    let (obj_val, _) = pop_val(&fn_name, decoded.offset, &mut sym_stack)?;
                    match desc.ty {
                        IrType::I32 => ir_insts.push(IrInst::StoreFieldI32 {
                            object: obj_val,
                            field_slot: desc.field_slot,
                            value: val,
                        }),
                        IrType::F32 => ir_insts.push(IrInst::StoreFieldF32 {
                            object: obj_val,
                            field_slot: desc.field_slot,
                            value: val,
                        }),
                        IrType::F64 => ir_insts.push(IrInst::StoreFieldF64 {
                            object: obj_val,
                            field_slot: desc.field_slot,
                            value: val,
                        }),
                        IrType::Ptr { is_gc_ref: true } => ir_insts.push(IrInst::StoreFieldRef {
                            object: obj_val,
                            field_slot: desc.field_slot,
                            value: val,
                        }),
                        other => {
                            return Ok(unsupported(format!(
                                "instance field {field_tok} store of type {other} is outside JIT subset"
                            )));
                        }
                    }
                }
                Instruction::CallVirt(callee_tok) => {
                    let Some(&intrinsic) = tables.string_intrinsics.get(&callee_tok) else {
                        return Err(ForgeError::runtime(
                            730,
                            format!("missing string intrinsic descriptor for {callee_tok}"),
                        ));
                    };
                    match intrinsic {
                        StringIntrinsicKind::GetLength => {
                            let (string, _) = pop_val(&fn_name, decoded.offset, &mut sym_stack)?;
                            let dst = alloc_value(&mut value_types, IrType::I32)?;
                            ir_insts.push(IrInst::LoadStringLen { dst, string });
                            sym_stack.push((dst, IrType::I32));
                        }
                        StringIntrinsicKind::GetChars => {
                            let (index, _) = pop_val(&fn_name, decoded.offset, &mut sym_stack)?;
                            let (string, _) = pop_val(&fn_name, decoded.offset, &mut sym_stack)?;
                            let dst = alloc_value(&mut value_types, IrType::I32)?;
                            ir_insts.push(IrInst::LoadStringChar { dst, string, index });
                            sym_stack.push((dst, IrType::I32));
                        }
                    }
                }
                Instruction::Call(callee_tok) => {
                    if let Some(&intrinsic) = tables.string_intrinsics.get(&callee_tok) {
                        match intrinsic {
                            StringIntrinsicKind::GetLength => {
                                let (string, _) =
                                    pop_val(&fn_name, decoded.offset, &mut sym_stack)?;
                                let dst = alloc_value(&mut value_types, IrType::I32)?;
                                ir_insts.push(IrInst::LoadStringLen { dst, string });
                                sym_stack.push((dst, IrType::I32));
                            }
                            StringIntrinsicKind::GetChars => {
                                let (index, _) = pop_val(&fn_name, decoded.offset, &mut sym_stack)?;
                                let (string, _) =
                                    pop_val(&fn_name, decoded.offset, &mut sym_stack)?;
                                let dst = alloc_value(&mut value_types, IrType::I32)?;
                                ir_insts.push(IrInst::LoadStringChar { dst, string, index });
                                sym_stack.push((dst, IrType::I32));
                            }
                        }
                        continue;
                    }
                    if tables.noop_object_ctors.contains(&callee_tok) {
                        // `System.Object::.ctor()` is an empty no-op taking `this`.
                        let _ = pop_val(&fn_name, decoded.offset, &mut sym_stack)?;
                        continue;
                    }
                    if let Some(&intrinsic) = tables.math_intrinsics.get(&callee_tok) {
                        match intrinsic {
                            MathIntrinsicKind::SqrtF64 | MathIntrinsicKind::SqrtF32 => {
                                let ty = if intrinsic == MathIntrinsicKind::SqrtF64 {
                                    IrType::F64
                                } else {
                                    IrType::F32
                                };
                                let (src, _) = pop_val(&fn_name, decoded.offset, &mut sym_stack)?;
                                let dst = alloc_value(&mut value_types, ty)?;
                                ir_insts.push(IrInst::Sqrt { dst, src, ty });
                                sym_stack.push((dst, ty));
                            }
                            MathIntrinsicKind::AbsF64 | MathIntrinsicKind::AbsF32 => {
                                let ty = if intrinsic == MathIntrinsicKind::AbsF64 {
                                    IrType::F64
                                } else {
                                    IrType::F32
                                };
                                let (src, _) = pop_val(&fn_name, decoded.offset, &mut sym_stack)?;
                                let dst = alloc_value(&mut value_types, ty)?;
                                ir_insts.push(IrInst::FAbs { dst, src, ty });
                                sym_stack.push((dst, ty));
                            }
                            MathIntrinsicKind::MinF64 | MathIntrinsicKind::MinF32 => {
                                let ty = if intrinsic == MathIntrinsicKind::MinF64 {
                                    IrType::F64
                                } else {
                                    IrType::F32
                                };
                                let (rhs, _) = pop_val(&fn_name, decoded.offset, &mut sym_stack)?;
                                let (lhs, _) = pop_val(&fn_name, decoded.offset, &mut sym_stack)?;
                                let dst = alloc_value(&mut value_types, ty)?;
                                ir_insts.push(IrInst::FMin { dst, lhs, rhs, ty });
                                sym_stack.push((dst, ty));
                            }
                            MathIntrinsicKind::MaxF64 | MathIntrinsicKind::MaxF32 => {
                                let ty = if intrinsic == MathIntrinsicKind::MaxF64 {
                                    IrType::F64
                                } else {
                                    IrType::F32
                                };
                                let (rhs, _) = pop_val(&fn_name, decoded.offset, &mut sym_stack)?;
                                let (lhs, _) = pop_val(&fn_name, decoded.offset, &mut sym_stack)?;
                                let dst = alloc_value(&mut value_types, ty)?;
                                ir_insts.push(IrInst::FMax { dst, lhs, rhs, ty });
                                sym_stack.push((dst, ty));
                            }
                            MathIntrinsicKind::FloorF64
                            | MathIntrinsicKind::CeilingF64
                            | MathIntrinsicKind::TruncateF64
                            | MathIntrinsicKind::FloorF32
                            | MathIntrinsicKind::CeilingF32
                            | MathIntrinsicKind::TruncateF32 => {
                                let (ty, mode) = match intrinsic {
                                    MathIntrinsicKind::FloorF64 => {
                                        (IrType::F64, FloatRoundMode::Floor)
                                    }
                                    MathIntrinsicKind::CeilingF64 => {
                                        (IrType::F64, FloatRoundMode::Ceiling)
                                    }
                                    MathIntrinsicKind::TruncateF64 => {
                                        (IrType::F64, FloatRoundMode::Truncate)
                                    }
                                    MathIntrinsicKind::FloorF32 => {
                                        (IrType::F32, FloatRoundMode::Floor)
                                    }
                                    MathIntrinsicKind::CeilingF32 => {
                                        (IrType::F32, FloatRoundMode::Ceiling)
                                    }
                                    _ => (IrType::F32, FloatRoundMode::Truncate),
                                };
                                let (src, _) = pop_val(&fn_name, decoded.offset, &mut sym_stack)?;
                                let dst = alloc_value(&mut value_types, ty)?;
                                ir_insts.push(IrInst::FRound { dst, src, ty, mode });
                                sym_stack.push((dst, ty));
                            }
                            MathIntrinsicKind::ClampI32
                            | MathIntrinsicKind::ClampI64
                            | MathIntrinsicKind::ClampF32
                            | MathIntrinsicKind::ClampF64 => {
                                let ty = match intrinsic {
                                    MathIntrinsicKind::ClampI32 => IrType::I32,
                                    MathIntrinsicKind::ClampI64 => IrType::I64,
                                    MathIntrinsicKind::ClampF32 => IrType::F32,
                                    _ => IrType::F64,
                                };
                                let (max, _) = pop_val(&fn_name, decoded.offset, &mut sym_stack)?;
                                let (min, _) = pop_val(&fn_name, decoded.offset, &mut sym_stack)?;
                                let (value, _) = pop_val(&fn_name, decoded.offset, &mut sym_stack)?;
                                let dst = alloc_value(&mut value_types, ty)?;
                                ir_insts.push(IrInst::Clamp {
                                    dst,
                                    value,
                                    min,
                                    max,
                                    ty,
                                });
                                sym_stack.push((dst, ty));
                            }
                            MathIntrinsicKind::SignI32 | MathIntrinsicKind::SignI64 => {
                                let src_ty = if intrinsic == MathIntrinsicKind::SignI64 {
                                    IrType::I64
                                } else {
                                    IrType::I32
                                };
                                let (src, _) = pop_val(&fn_name, decoded.offset, &mut sym_stack)?;
                                let dst = alloc_value(&mut value_types, IrType::I32)?;
                                ir_insts.push(IrInst::Sign { dst, src, src_ty });
                                sym_stack.push((dst, IrType::I32));
                            }
                            MathIntrinsicKind::DivRemOutI32 | MathIntrinsicKind::DivRemOutI64 => {
                                let ty = if intrinsic == MathIntrinsicKind::DivRemOutI64 {
                                    IrType::I64
                                } else {
                                    IrType::I32
                                };
                                // Pop the placeholder pushed by the preceding `LdLocA(local_idx)` and
                                // recover `local_idx` directly from the preceding instruction.
                                let _ = pop_val(&fn_name, decoded.offset, &mut sym_stack)?;
                                let out_local = match ir_insts.pop() {
                                    Some(IrInst::ConstI32 { value, .. }) => u16::try_from(value)
                                        .map_err(|_| {
                                            ForgeError::cil(729, "invalid DivRem out local index")
                                        })?,
                                    _ => {
                                        return Err(ForgeError::cil(
                                            729,
                                            "DivRem missing preceding ldloca out local",
                                        ));
                                    }
                                };
                                let (rhs, _) = pop_val(&fn_name, decoded.offset, &mut sym_stack)?;
                                let (lhs, _) = pop_val(&fn_name, decoded.offset, &mut sym_stack)?;
                                let q = alloc_value(&mut value_types, ty)?;
                                let r = alloc_value(&mut value_types, ty)?;
                                ir_insts.push(IrInst::Div {
                                    dst: q,
                                    lhs,
                                    rhs,
                                    ty,
                                });
                                ir_insts.push(IrInst::Rem {
                                    dst: r,
                                    lhs,
                                    rhs,
                                    ty,
                                });
                                ir_insts.push(IrInst::StoreLocal {
                                    index: out_local,
                                    value: r,
                                    ty,
                                });
                                sym_stack.push((q, ty));
                            }
                        }
                        continue;
                    }
                    if let Some(&intrinsic) = tables.bit_intrinsics.get(&callee_tok) {
                        match intrinsic {
                            BitIntrinsicKind::RotateLeft32 | BitIntrinsicKind::RotateLeft64 => {
                                let ty = if intrinsic == BitIntrinsicKind::RotateLeft64 {
                                    IrType::I64
                                } else {
                                    IrType::I32
                                };
                                let (rhs, _) = pop_val(&fn_name, decoded.offset, &mut sym_stack)?;
                                let (lhs, _) = pop_val(&fn_name, decoded.offset, &mut sym_stack)?;
                                let dst = alloc_value(&mut value_types, ty)?;
                                ir_insts.push(IrInst::Rol { dst, lhs, rhs, ty });
                                sym_stack.push((dst, ty));
                            }
                            BitIntrinsicKind::RotateRight32 | BitIntrinsicKind::RotateRight64 => {
                                let ty = if intrinsic == BitIntrinsicKind::RotateRight64 {
                                    IrType::I64
                                } else {
                                    IrType::I32
                                };
                                let (rhs, _) = pop_val(&fn_name, decoded.offset, &mut sym_stack)?;
                                let (lhs, _) = pop_val(&fn_name, decoded.offset, &mut sym_stack)?;
                                let dst = alloc_value(&mut value_types, ty)?;
                                ir_insts.push(IrInst::Ror { dst, lhs, rhs, ty });
                                sym_stack.push((dst, ty));
                            }
                            BitIntrinsicKind::PopCount32 | BitIntrinsicKind::PopCount64 => {
                                let src_ty = if intrinsic == BitIntrinsicKind::PopCount64 {
                                    IrType::I64
                                } else {
                                    IrType::I32
                                };
                                let (src, _) = pop_val(&fn_name, decoded.offset, &mut sym_stack)?;
                                let dst = alloc_value(&mut value_types, IrType::I32)?;
                                ir_insts.push(IrInst::PopCount { dst, src, src_ty });
                                sym_stack.push((dst, IrType::I32));
                            }
                            BitIntrinsicKind::LeadingZeroCount32
                            | BitIntrinsicKind::LeadingZeroCount64 => {
                                let src_ty = if intrinsic == BitIntrinsicKind::LeadingZeroCount64 {
                                    IrType::I64
                                } else {
                                    IrType::I32
                                };
                                let (src, _) = pop_val(&fn_name, decoded.offset, &mut sym_stack)?;
                                let dst = alloc_value(&mut value_types, IrType::I32)?;
                                ir_insts.push(IrInst::LeadingZeroCount { dst, src, src_ty });
                                sym_stack.push((dst, IrType::I32));
                            }
                            BitIntrinsicKind::TrailingZeroCount32
                            | BitIntrinsicKind::TrailingZeroCount64 => {
                                let src_ty = if intrinsic == BitIntrinsicKind::TrailingZeroCount64 {
                                    IrType::I64
                                } else {
                                    IrType::I32
                                };
                                let (src, _) = pop_val(&fn_name, decoded.offset, &mut sym_stack)?;
                                let dst = alloc_value(&mut value_types, IrType::I32)?;
                                ir_insts.push(IrInst::TrailingZeroCount { dst, src, src_ty });
                                sym_stack.push((dst, IrType::I32));
                            }
                            BitIntrinsicKind::Log2U32 | BitIntrinsicKind::Log2U64 => {
                                let src_ty = if intrinsic == BitIntrinsicKind::Log2U64 {
                                    IrType::I64
                                } else {
                                    IrType::I32
                                };
                                let (src, _) = pop_val(&fn_name, decoded.offset, &mut sym_stack)?;
                                let dst = alloc_value(&mut value_types, IrType::I32)?;
                                ir_insts.push(IrInst::BitLog2 { dst, src, src_ty });
                                sym_stack.push((dst, IrType::I32));
                            }
                            BitIntrinsicKind::IsPow2I32
                            | BitIntrinsicKind::IsPow2U32
                            | BitIntrinsicKind::IsPow2I64
                            | BitIntrinsicKind::IsPow2U64 => {
                                let (val_ty, signed) = match intrinsic {
                                    BitIntrinsicKind::IsPow2I32 => (IrType::I32, true),
                                    BitIntrinsicKind::IsPow2U32 => (IrType::I32, false),
                                    BitIntrinsicKind::IsPow2I64 => (IrType::I64, true),
                                    BitIntrinsicKind::IsPow2U64 => (IrType::I64, false),
                                    _ => unreachable!(),
                                };
                                let (src, _) = pop_val(&fn_name, decoded.offset, &mut sym_stack)?;
                                let c0 = alloc_value(&mut value_types, val_ty)?;
                                let c1 = alloc_value(&mut value_types, val_ty)?;
                                if val_ty == IrType::I64 {
                                    ir_insts.push(IrInst::ConstI64 { dst: c0, value: 0 });
                                    ir_insts.push(IrInst::ConstI64 { dst: c1, value: 1 });
                                } else {
                                    ir_insts.push(IrInst::ConstI32 { dst: c0, value: 0 });
                                    ir_insts.push(IrInst::ConstI32 { dst: c1, value: 1 });
                                }
                                let pos = alloc_value(&mut value_types, IrType::I32)?;
                                if signed {
                                    ir_insts.push(IrInst::Cgt {
                                        dst: pos,
                                        lhs: src,
                                        rhs: c0,
                                        operand_ty: val_ty,
                                    });
                                } else {
                                    ir_insts.push(IrInst::CgtUn {
                                        dst: pos,
                                        lhs: src,
                                        rhs: c0,
                                        operand_ty: val_ty,
                                    });
                                }
                                let sub1 = alloc_value(&mut value_types, val_ty)?;
                                ir_insts.push(IrInst::Sub {
                                    dst: sub1,
                                    lhs: src,
                                    rhs: c1,
                                    ty: val_ty,
                                });
                                let masked = alloc_value(&mut value_types, val_ty)?;
                                ir_insts.push(IrInst::And {
                                    dst: masked,
                                    lhs: src,
                                    rhs: sub1,
                                    ty: val_ty,
                                });
                                let eq0 = alloc_value(&mut value_types, IrType::I32)?;
                                ir_insts.push(IrInst::Ceq {
                                    dst: eq0,
                                    lhs: masked,
                                    rhs: c0,
                                    operand_ty: val_ty,
                                });
                                let dst = alloc_value(&mut value_types, IrType::I32)?;
                                ir_insts.push(IrInst::And {
                                    dst,
                                    lhs: pos,
                                    rhs: eq0,
                                    ty: IrType::I32,
                                });
                                sym_stack.push((dst, IrType::I32));
                            }
                        }
                        continue;
                    }
                    let desc = tables.callees.get(&callee_tok).ok_or_else(|| {
                        ForgeError::runtime(
                            730,
                            format!("missing callee descriptor for token {callee_tok}"),
                        )
                    })?;
                    let mut args = Vec::with_capacity(desc.params.len());
                    for _ in 0..desc.params.len() {
                        let (v, _) = pop_val(&fn_name, decoded.offset, &mut sym_stack)?;
                        args.push(v);
                    }
                    args.reverse();

                    // Emit a GC safepoint immediately before every call site.
                    emit_safepoint(
                        &mut ir_insts,
                        &mut safepoints,
                        block_id,
                        decoded.offset,
                        &gc_local_slots,
                    )?;

                    let dst = match desc.return_type {
                        Some(ret_ty) => {
                            let id = alloc_value(&mut value_types, ret_ty)?;
                            sym_stack.push((id, ret_ty));
                            Some(id)
                        }
                        None => None,
                    };
                    ir_insts.push(IrInst::Call {
                        dst,
                        callee_index: desc.callee_index,
                        args,
                        return_type: desc.return_type,
                    });
                }
                Instruction::Br(_) => {
                    let target_offset = decoded
                        .branch_target()?
                        .ok_or_else(|| ForgeError::cil(731, "missing branch target for br"))?;
                    if target_offset <= decoded.offset {
                        emit_safepoint_poll(
                            &mut ir_insts,
                            &mut safepoints,
                            block_id,
                            decoded.offset,
                            &gc_local_slots,
                        )?;
                    }
                    let target = resolve_dense_block(target_offset)?;
                    emit_stack_spills(
                        &mut ir_insts,
                        &sym_stack,
                        &block_spill_slots[target.0 as usize],
                    );
                    terminator = Some(Terminator::Br { target });
                    break;
                }
                Instruction::BrFalse(_) | Instruction::BrTrue(_) => {
                    let (cond, cond_ty) = pop_val(&fn_name, decoded.offset, &mut sym_stack)?;
                    let target_offset = decoded.branch_target()?.ok_or_else(|| {
                        ForgeError::cil(731, "missing branch target for brfalse/brtrue")
                    })?;
                    if target_offset <= decoded.offset {
                        emit_safepoint_poll(
                            &mut ir_insts,
                            &mut safepoints,
                            block_id,
                            decoded.offset,
                            &gc_local_slots,
                        )?;
                    }
                    let target = resolve_dense_block(target_offset)?;
                    let fallthrough = resolve_dense_block(instructions[end].offset)?;
                    // Both successors receive identical stack values; spill into each successor's
                    // dedicated spill slots when non-empty.
                    emit_stack_spills(
                        &mut ir_insts,
                        &sym_stack,
                        &block_spill_slots[target.0 as usize],
                    );
                    if fallthrough != target {
                        emit_stack_spills(
                            &mut ir_insts,
                            &sym_stack,
                            &block_spill_slots[fallthrough.0 as usize],
                        );
                    }
                    terminator = Some(if matches!(decoded.instruction, Instruction::BrFalse(_)) {
                        Terminator::BrFalse {
                            cond,
                            cond_ty,
                            target,
                            fallthrough,
                        }
                    } else {
                        Terminator::BrTrue {
                            cond,
                            cond_ty,
                            target,
                            fallthrough,
                        }
                    });
                    break;
                }
                Instruction::Beq(_)
                | Instruction::Bge(_)
                | Instruction::BgeUn(_)
                | Instruction::Bgt(_)
                | Instruction::BgtUn(_)
                | Instruction::Ble(_)
                | Instruction::BleUn(_)
                | Instruction::Blt(_)
                | Instruction::BltUn(_)
                | Instruction::BneUn(_) => {
                    let (rhs, _) = pop_val(&fn_name, decoded.offset, &mut sym_stack)?;
                    let (lhs, operand_ty) = pop_val(&fn_name, decoded.offset, &mut sym_stack)?;
                    let target_offset = decoded.branch_target()?.ok_or_else(|| {
                        ForgeError::cil(731, "missing branch target for conditional branch")
                    })?;
                    if target_offset <= decoded.offset {
                        emit_safepoint_poll(
                            &mut ir_insts,
                            &mut safepoints,
                            block_id,
                            decoded.offset,
                            &gc_local_slots,
                        )?;
                    }
                    let target = resolve_dense_block(target_offset)?;
                    let fallthrough = resolve_dense_block(instructions[end].offset)?;
                    emit_stack_spills(
                        &mut ir_insts,
                        &sym_stack,
                        &block_spill_slots[target.0 as usize],
                    );
                    if fallthrough != target {
                        emit_stack_spills(
                            &mut ir_insts,
                            &sym_stack,
                            &block_spill_slots[fallthrough.0 as usize],
                        );
                    }
                    let kind = match decoded.instruction {
                        Instruction::Beq(_) => CondBranchKind::Beq,
                        Instruction::Bge(_) => CondBranchKind::Bge,
                        Instruction::BgeUn(_) => CondBranchKind::BgeUn,
                        Instruction::Bgt(_) => CondBranchKind::Bgt,
                        Instruction::BgtUn(_) => CondBranchKind::BgtUn,
                        Instruction::Ble(_) => CondBranchKind::Ble,
                        Instruction::BleUn(_) => CondBranchKind::BleUn,
                        Instruction::Blt(_) => CondBranchKind::Blt,
                        Instruction::BltUn(_) => CondBranchKind::BltUn,
                        Instruction::BneUn(_) => CondBranchKind::BneUn,
                        _ => unreachable!(),
                    };
                    terminator = Some(Terminator::CondBr {
                        kind,
                        lhs,
                        rhs,
                        operand_ty,
                        target,
                        fallthrough,
                    });
                    break;
                }
                Instruction::Ret => {
                    let ret = match return_type {
                        Some(expected) => {
                            let (val, ty) = pop_val(&fn_name, decoded.offset, &mut sym_stack)?;
                            if ty != expected {
                                return Err(ForgeError::cil(
                                    732,
                                    format!(
                                        "method `{fn_name}` ret value type {ty} does not match signature {expected}"
                                    ),
                                ));
                            }
                            Some((val, ty))
                        }
                        None => None,
                    };
                    terminator = Some(Terminator::Ret(ret));
                    break;
                }
                other => {
                    return Ok(unsupported(format!(
                        "unsupported CIL opcode `{other}` at IL_{:04X}",
                        decoded.offset
                    )));
                }
            }
        }

        let final_terminator = if let Some(term) = terminator {
            term
        } else {
            let fallthrough = resolve_dense_block(instructions[end].offset)?;
            emit_stack_spills(
                &mut ir_insts,
                &sym_stack,
                &block_spill_slots[fallthrough.0 as usize],
            );
            Terminator::Br {
                target: fallthrough,
            }
        };

        blocks.push(BasicBlock {
            id: block_id,
            il_start_offset,
            instructions: ir_insts,
            terminator: final_terminator,
        });
    }

    let ir_fn = IrFunction {
        name: fn_name,
        params,
        return_type,
        locals: all_locals,
        value_types,
        blocks,
        safepoints,
    };
    ir_fn.validate()?;
    Ok(LoweringOutcome::Lowered(ir_fn))
}

#[allow(clippy::too_many_lines)]
fn check_instruction_supported(inst: Instruction, tables: &LoweringTables<'_>) -> Option<String> {
    match inst {
        Instruction::Nop
        | Instruction::Dup
        | Instruction::Pop
        | Instruction::LdcI4(_)
        | Instruction::LdcI8(_)
        | Instruction::LdcR4(_)
        | Instruction::LdcR8(_)
        | Instruction::LdNull
        | Instruction::LdArg(_)
        | Instruction::StArg(_)
        | Instruction::LdLoc(_)
        | Instruction::StLoc(_)
        | Instruction::LdLen
        | Instruction::LdElemU1
        | Instruction::LdElemU2
        | Instruction::LdElemI4
        | Instruction::LdElemI8
        | Instruction::LdElemR4
        | Instruction::LdElemR8
        | Instruction::StElemI1
        | Instruction::StElemI2
        | Instruction::StElemI4
        | Instruction::StElemI8
        | Instruction::StElemR4
        | Instruction::StElemR8
        | Instruction::Add
        | Instruction::Sub
        | Instruction::Mul
        | Instruction::AddOvf
        | Instruction::AddOvfUn
        | Instruction::SubOvf
        | Instruction::SubOvfUn
        | Instruction::MulOvf
        | Instruction::MulOvfUn
        | Instruction::Div
        | Instruction::DivUn
        | Instruction::Rem
        | Instruction::RemUn
        | Instruction::Neg
        | Instruction::And
        | Instruction::Or
        | Instruction::Xor
        | Instruction::Not
        | Instruction::Shl
        | Instruction::Shr
        | Instruction::ShrUn
        | Instruction::Ceq
        | Instruction::Cgt
        | Instruction::CgtUn
        | Instruction::Clt
        | Instruction::CltUn
        | Instruction::ConvI1
        | Instruction::ConvI2
        | Instruction::ConvI4
        | Instruction::ConvI8
        | Instruction::ConvR4
        | Instruction::ConvR8
        | Instruction::ConvRUn
        | Instruction::ConvU1
        | Instruction::ConvU2
        | Instruction::ConvU4
        | Instruction::ConvU8
        | Instruction::ConvI
        | Instruction::ConvU
        | Instruction::Br(_)
        | Instruction::BrFalse(_)
        | Instruction::BrTrue(_)
        | Instruction::Beq(_)
        | Instruction::Bge(_)
        | Instruction::BgeUn(_)
        | Instruction::Bgt(_)
        | Instruction::BgtUn(_)
        | Instruction::Ble(_)
        | Instruction::BleUn(_)
        | Instruction::Blt(_)
        | Instruction::BltUn(_)
        | Instruction::BneUn(_)
        | Instruction::Ret => None,
        Instruction::Call(tok) => {
            if tables.callees.contains_key(&tok)
                || tables.noop_object_ctors.contains(&tok)
                || tables.math_intrinsics.contains_key(&tok)
                || tables.bit_intrinsics.contains_key(&tok)
                || tables.string_intrinsics.contains_key(&tok)
            {
                None
            } else {
                Some(format!("unsupported call target {tok}"))
            }
        }
        Instruction::CallVirt(tok) => {
            if tables.string_intrinsics.contains_key(&tok) {
                None
            } else {
                Some(format!("unsupported callvirt target {tok}"))
            }
        }
        Instruction::NewArr(tok) => {
            if tables.array_elem_tokens.contains_key(&tok) {
                None
            } else {
                Some(format!("unsupported newarr target {tok}"))
            }
        }
        Instruction::NewObj(tok) => {
            if tables.ctors.contains_key(&tok) {
                None
            } else {
                Some(format!("unsupported newobj target {tok}"))
            }
        }
        Instruction::LdFld(tok) | Instruction::StFld(tok) => {
            if tables.instance_fields.contains_key(&tok) {
                None
            } else {
                Some(format!("unsupported instance field target {tok}"))
            }
        }
        Instruction::LdSFld(tok) | Instruction::StSFld(tok) => {
            if tables.static_fields.contains_key(&tok) {
                None
            } else {
                Some(format!("unsupported static field target {tok}"))
            }
        }
        other => Some(format!("unsupported CIL instruction `{other}`")),
    }
}

enum TypeStepFlow {
    Continue,
    Branch(usize),
    CondBranch(usize),
    Return,
}

#[allow(clippy::too_many_lines)]
fn simulate_type_step(
    fn_name: &str,
    decoded: DecodedInstruction,
    stack: &mut Vec<IrType>,
    params: &[IrType],
    locals: &[IrType],
    return_type: Option<IrType>,
    tables: &LoweringTables<'_>,
) -> Result<TypeStepFlow> {
    let off = decoded.offset;
    match decoded.instruction {
        Instruction::Nop => Ok(TypeStepFlow::Continue),
        Instruction::Dup => {
            let top = *stack
                .last()
                .ok_or_else(|| stack_underflow_err(fn_name, off, "dup"))?;
            stack.push(top);
            Ok(TypeStepFlow::Continue)
        }
        Instruction::Pop => {
            let _ = stack
                .pop()
                .ok_or_else(|| stack_underflow_err(fn_name, off, "pop"))?;
            Ok(TypeStepFlow::Continue)
        }
        Instruction::LdcI4(_) => {
            stack.push(IrType::I32);
            Ok(TypeStepFlow::Continue)
        }
        Instruction::LdcI8(_) => {
            stack.push(IrType::I64);
            Ok(TypeStepFlow::Continue)
        }
        Instruction::LdcR4(_) => {
            stack.push(IrType::F32);
            Ok(TypeStepFlow::Continue)
        }
        Instruction::LdcR8(_) => {
            stack.push(IrType::F64);
            Ok(TypeStepFlow::Continue)
        }
        Instruction::LdNull => {
            stack.push(IrType::GC_REF);
            Ok(TypeStepFlow::Continue)
        }
        Instruction::LdArg(idx) => {
            let ty = *params.get(usize::from(idx)).ok_or_else(|| {
                ForgeError::cil(728, format!("method `{fn_name}` ldarg {idx} out of bounds"))
            })?;
            stack.push(ty);
            Ok(TypeStepFlow::Continue)
        }
        Instruction::StArg(idx) => {
            let expected = *params.get(usize::from(idx)).ok_or_else(|| {
                ForgeError::cil(728, format!("method `{fn_name}` starg {idx} out of bounds"))
            })?;
            let actual = pop_ty(fn_name, off, stack, "starg")?;
            check_ty_eq(fn_name, off, expected, actual, "starg")?;
            Ok(TypeStepFlow::Continue)
        }
        Instruction::LdLoc(idx) => {
            let ty = *locals.get(usize::from(idx)).ok_or_else(|| {
                ForgeError::cil(729, format!("method `{fn_name}` ldloc {idx} out of bounds"))
            })?;
            stack.push(ty);
            Ok(TypeStepFlow::Continue)
        }
        Instruction::LdLocA(idx) => {
            let _ = locals.get(usize::from(idx)).ok_or_else(|| {
                ForgeError::cil(
                    729,
                    format!("method `{fn_name}` ldloca {idx} out of bounds"),
                )
            })?;
            stack.push(IrType::RAW_PTR);
            Ok(TypeStepFlow::Continue)
        }
        Instruction::StLoc(idx) => {
            let expected = *locals.get(usize::from(idx)).ok_or_else(|| {
                ForgeError::cil(729, format!("method `{fn_name}` stloc {idx} out of bounds"))
            })?;
            let actual = pop_ty(fn_name, off, stack, "stloc")?;
            check_ty_eq(fn_name, off, expected, actual, "stloc")?;
            Ok(TypeStepFlow::Continue)
        }
        Instruction::Add
        | Instruction::Sub
        | Instruction::Mul
        | Instruction::Div
        | Instruction::Rem => {
            let rhs = pop_ty(fn_name, off, stack, "binary")?;
            let lhs = pop_ty(fn_name, off, stack, "binary")?;
            check_ty_eq(fn_name, off, lhs, rhs, "binary")?;
            check_numeric_ty(fn_name, off, lhs, "binary")?;
            stack.push(lhs);
            Ok(TypeStepFlow::Continue)
        }
        Instruction::DivUn
        | Instruction::RemUn
        | Instruction::AddOvf
        | Instruction::AddOvfUn
        | Instruction::SubOvf
        | Instruction::SubOvfUn
        | Instruction::MulOvf
        | Instruction::MulOvfUn
        | Instruction::And
        | Instruction::Or
        | Instruction::Xor => {
            let rhs = pop_ty(fn_name, off, stack, "binary")?;
            let lhs = pop_ty(fn_name, off, stack, "binary")?;
            check_ty_eq(fn_name, off, lhs, rhs, "binary")?;
            check_integer_ty(fn_name, off, lhs, "binary")?;
            stack.push(lhs);
            Ok(TypeStepFlow::Continue)
        }
        Instruction::Shl | Instruction::Shr | Instruction::ShrUn => {
            let shift_amt = pop_ty(fn_name, off, stack, "shift amount")?;
            check_integer_ty(fn_name, off, shift_amt, "shift amount")?;
            let lhs = pop_ty(fn_name, off, stack, "shift")?;
            check_integer_ty(fn_name, off, lhs, "shift")?;
            stack.push(lhs);
            Ok(TypeStepFlow::Continue)
        }
        Instruction::Neg => {
            let src = pop_ty(fn_name, off, stack, "neg")?;
            check_numeric_ty(fn_name, off, src, "neg")?;
            stack.push(src);
            Ok(TypeStepFlow::Continue)
        }
        Instruction::Not => {
            let src = pop_ty(fn_name, off, stack, "not")?;
            check_integer_ty(fn_name, off, src, "not")?;
            stack.push(src);
            Ok(TypeStepFlow::Continue)
        }
        Instruction::Ceq
        | Instruction::Cgt
        | Instruction::CgtUn
        | Instruction::Clt
        | Instruction::CltUn => {
            let rhs = pop_ty(fn_name, off, stack, "cmp")?;
            let lhs = pop_ty(fn_name, off, stack, "cmp")?;
            check_ty_eq(fn_name, off, lhs, rhs, "cmp")?;
            if lhs.is_gc_ref()
                && !matches!(decoded.instruction, Instruction::Ceq | Instruction::CgtUn)
            {
                return Err(ForgeError::cil(
                    739,
                    format!(
                        "method `{fn_name}` ordered comparison `{}` on GC reference at IL_{off:04X} is unverifiable",
                        decoded.instruction
                    ),
                ));
            }
            stack.push(IrType::I32);
            Ok(TypeStepFlow::Continue)
        }
        Instruction::ConvI1
        | Instruction::ConvI2
        | Instruction::ConvI4
        | Instruction::ConvU1
        | Instruction::ConvU2
        | Instruction::ConvU4 => {
            let src = pop_ty(fn_name, off, stack, "conv32")?;
            check_numeric_ty(fn_name, off, src, "conv32")?;
            stack.push(IrType::I32);
            Ok(TypeStepFlow::Continue)
        }
        Instruction::ConvI8 | Instruction::ConvI | Instruction::ConvU8 | Instruction::ConvU => {
            let src = pop_ty(fn_name, off, stack, "conv64")?;
            check_numeric_ty(fn_name, off, src, "conv64")?;
            stack.push(IrType::I64);
            Ok(TypeStepFlow::Continue)
        }
        Instruction::ConvR4 => {
            let src = pop_ty(fn_name, off, stack, "conv.r4")?;
            check_numeric_ty(fn_name, off, src, "conv.r4")?;
            stack.push(IrType::F32);
            Ok(TypeStepFlow::Continue)
        }
        Instruction::ConvR8 => {
            let src = pop_ty(fn_name, off, stack, "conv.r8")?;
            check_numeric_ty(fn_name, off, src, "conv.r8")?;
            stack.push(IrType::F64);
            Ok(TypeStepFlow::Continue)
        }
        Instruction::ConvRUn => {
            let src = pop_ty(fn_name, off, stack, "conv.r.un")?;
            check_integer_ty(fn_name, off, src, "conv.r.un")?;
            stack.push(IrType::F64);
            Ok(TypeStepFlow::Continue)
        }
        Instruction::LdSFld(tok) => {
            let desc = tables.static_fields.get(&tok).ok_or_else(|| {
                ForgeError::runtime(730, format!("missing static field descriptor for {tok}"))
            })?;
            stack.push(desc.ty);
            Ok(TypeStepFlow::Continue)
        }
        Instruction::StSFld(tok) => {
            let desc = tables.static_fields.get(&tok).ok_or_else(|| {
                ForgeError::runtime(730, format!("missing static field descriptor for {tok}"))
            })?;
            let actual = pop_ty(fn_name, off, stack, "stsfld")?;
            check_ty_eq(fn_name, off, desc.ty, actual, "stsfld")?;
            Ok(TypeStepFlow::Continue)
        }
        Instruction::NewArr(_) => {
            let len_ty = pop_ty(fn_name, off, stack, "newarr")?;
            if !matches!(len_ty, IrType::I32 | IrType::I64) {
                return Err(ForgeError::cil(
                    739,
                    format!(
                        "method `{fn_name}` newarr length at IL_{off:04X} expected i32/i64, got {len_ty}"
                    ),
                ));
            }
            stack.push(IrType::GC_REF);
            Ok(TypeStepFlow::Continue)
        }
        Instruction::LdLen => {
            let arr_ty = pop_ty(fn_name, off, stack, "ldlen")?;
            check_ty_eq(fn_name, off, IrType::GC_REF, arr_ty, "ldlen")?;
            stack.push(IrType::I32);
            Ok(TypeStepFlow::Continue)
        }
        Instruction::LdElemU1
        | Instruction::LdElemU2
        | Instruction::LdElemI4
        | Instruction::LdElemI8
        | Instruction::LdElemR4
        | Instruction::LdElemR8 => {
            let idx_ty = pop_ty(fn_name, off, stack, "ldelem index")?;
            if !matches!(idx_ty, IrType::I32 | IrType::I64) {
                return Err(ForgeError::cil(
                    739,
                    format!(
                        "method `{fn_name}` ldelem index at IL_{off:04X} expected i32/i64, got {idx_ty}"
                    ),
                ));
            }
            let arr_ty = pop_ty(fn_name, off, stack, "ldelem array")?;
            check_ty_eq(fn_name, off, IrType::GC_REF, arr_ty, "ldelem array")?;
            let elem_ty = match decoded.instruction {
                Instruction::LdElemU1 | Instruction::LdElemU2 | Instruction::LdElemI4 => {
                    IrType::I32
                }
                Instruction::LdElemI8 => IrType::I64,
                Instruction::LdElemR4 => IrType::F32,
                Instruction::LdElemR8 => IrType::F64,
                _ => unreachable!(),
            };
            stack.push(elem_ty);
            Ok(TypeStepFlow::Continue)
        }
        Instruction::StElemI1
        | Instruction::StElemI2
        | Instruction::StElemI4
        | Instruction::StElemI8
        | Instruction::StElemR4
        | Instruction::StElemR8 => {
            let expected_val = match decoded.instruction {
                Instruction::StElemI1 | Instruction::StElemI2 | Instruction::StElemI4 => {
                    IrType::I32
                }
                Instruction::StElemI8 => IrType::I64,
                Instruction::StElemR4 => IrType::F32,
                Instruction::StElemR8 => IrType::F64,
                _ => unreachable!(),
            };
            let val_ty = pop_ty(fn_name, off, stack, "stelem value")?;
            check_ty_eq(fn_name, off, expected_val, val_ty, "stelem value")?;
            let idx_ty = pop_ty(fn_name, off, stack, "stelem index")?;
            if !matches!(idx_ty, IrType::I32 | IrType::I64) {
                return Err(ForgeError::cil(
                    739,
                    format!(
                        "method `{fn_name}` stelem index at IL_{off:04X} expected i32/i64, got {idx_ty}"
                    ),
                ));
            }
            let arr_ty = pop_ty(fn_name, off, stack, "stelem array")?;
            check_ty_eq(fn_name, off, IrType::GC_REF, arr_ty, "stelem array")?;
            Ok(TypeStepFlow::Continue)
        }
        Instruction::NewObj(tok) => {
            let desc = tables.ctors.get(&tok).ok_or_else(|| {
                ForgeError::runtime(730, format!("missing ctor descriptor for {tok}"))
            })?;
            for &expected in desc.params.iter().rev() {
                let actual = pop_ty(fn_name, off, stack, "newobj")?;
                check_ty_eq(fn_name, off, expected, actual, "newobj")?;
            }
            stack.push(IrType::GC_REF);
            Ok(TypeStepFlow::Continue)
        }
        Instruction::LdFld(tok) => {
            let desc = tables.instance_fields.get(&tok).ok_or_else(|| {
                ForgeError::runtime(730, format!("missing instance field descriptor for {tok}"))
            })?;
            let obj_ty = pop_ty(fn_name, off, stack, "ldfld")?;
            check_ty_eq(fn_name, off, IrType::GC_REF, obj_ty, "ldfld")?;
            stack.push(desc.ty);
            Ok(TypeStepFlow::Continue)
        }
        Instruction::StFld(tok) => {
            let desc = tables.instance_fields.get(&tok).ok_or_else(|| {
                ForgeError::runtime(730, format!("missing instance field descriptor for {tok}"))
            })?;
            let val_ty = pop_ty(fn_name, off, stack, "stfld value")?;
            check_ty_eq(fn_name, off, desc.ty, val_ty, "stfld value")?;
            let obj_ty = pop_ty(fn_name, off, stack, "stfld object")?;
            check_ty_eq(fn_name, off, IrType::GC_REF, obj_ty, "stfld object")?;
            Ok(TypeStepFlow::Continue)
        }
        Instruction::CallVirt(tok) => {
            let Some(&intrinsic) = tables.string_intrinsics.get(&tok) else {
                return Err(ForgeError::runtime(
                    730,
                    format!("missing string intrinsic descriptor for {tok}"),
                ));
            };
            match intrinsic {
                StringIntrinsicKind::GetLength => {
                    let s_ty = pop_ty(fn_name, off, stack, "String.get_Length")?;
                    check_ty_eq(fn_name, off, IrType::GC_REF, s_ty, "String.get_Length")?;
                    stack.push(IrType::I32);
                }
                StringIntrinsicKind::GetChars => {
                    let idx_ty = pop_ty(fn_name, off, stack, "String.get_Chars index")?;
                    check_ty_eq(fn_name, off, IrType::I32, idx_ty, "String.get_Chars index")?;
                    let s_ty = pop_ty(fn_name, off, stack, "String.get_Chars receiver")?;
                    check_ty_eq(
                        fn_name,
                        off,
                        IrType::GC_REF,
                        s_ty,
                        "String.get_Chars receiver",
                    )?;
                    stack.push(IrType::I32);
                }
            }
            Ok(TypeStepFlow::Continue)
        }
        Instruction::Call(tok) => {
            if let Some(&intrinsic) = tables.string_intrinsics.get(&tok) {
                match intrinsic {
                    StringIntrinsicKind::GetLength => {
                        let s_ty = pop_ty(fn_name, off, stack, "String.get_Length")?;
                        check_ty_eq(fn_name, off, IrType::GC_REF, s_ty, "String.get_Length")?;
                        stack.push(IrType::I32);
                    }
                    StringIntrinsicKind::GetChars => {
                        let idx_ty = pop_ty(fn_name, off, stack, "String.get_Chars index")?;
                        check_ty_eq(fn_name, off, IrType::I32, idx_ty, "String.get_Chars index")?;
                        let s_ty = pop_ty(fn_name, off, stack, "String.get_Chars receiver")?;
                        check_ty_eq(
                            fn_name,
                            off,
                            IrType::GC_REF,
                            s_ty,
                            "String.get_Chars receiver",
                        )?;
                        stack.push(IrType::I32);
                    }
                }
                return Ok(TypeStepFlow::Continue);
            }
            if tables.noop_object_ctors.contains(&tok) {
                let this_ty = pop_ty(fn_name, off, stack, "object .ctor")?;
                check_ty_eq(fn_name, off, IrType::GC_REF, this_ty, "object .ctor")?;
                return Ok(TypeStepFlow::Continue);
            }
            if let Some(&intrinsic) = tables.math_intrinsics.get(&tok) {
                match intrinsic {
                    MathIntrinsicKind::DivRemOutI32 | MathIntrinsicKind::DivRemOutI64 => {
                        let ty = if intrinsic == MathIntrinsicKind::DivRemOutI64 {
                            IrType::I64
                        } else {
                            IrType::I32
                        };
                        let ptr_ty = pop_ty(fn_name, off, stack, "Math.DivRem out ptr")?;
                        check_ty_eq(fn_name, off, IrType::RAW_PTR, ptr_ty, "Math.DivRem out ptr")?;
                        let rhs_ty = pop_ty(fn_name, off, stack, "Math.DivRem rhs")?;
                        check_ty_eq(fn_name, off, ty, rhs_ty, "Math.DivRem rhs")?;
                        let lhs_ty = pop_ty(fn_name, off, stack, "Math.DivRem lhs")?;
                        check_ty_eq(fn_name, off, ty, lhs_ty, "Math.DivRem lhs")?;
                        stack.push(ty);
                        return Ok(TypeStepFlow::Continue);
                    }
                    MathIntrinsicKind::SignI32 | MathIntrinsicKind::SignI64 => {
                        let src_ty = if intrinsic == MathIntrinsicKind::SignI64 {
                            IrType::I64
                        } else {
                            IrType::I32
                        };
                        let actual = pop_ty(fn_name, off, stack, "Math.Sign")?;
                        check_ty_eq(fn_name, off, src_ty, actual, "Math.Sign")?;
                        stack.push(IrType::I32);
                        return Ok(TypeStepFlow::Continue);
                    }
                    _ => {}
                }
                let (expected, arity) = match intrinsic {
                    MathIntrinsicKind::SqrtF64
                    | MathIntrinsicKind::AbsF64
                    | MathIntrinsicKind::FloorF64
                    | MathIntrinsicKind::CeilingF64
                    | MathIntrinsicKind::TruncateF64 => (IrType::F64, 1),
                    MathIntrinsicKind::SqrtF32
                    | MathIntrinsicKind::AbsF32
                    | MathIntrinsicKind::FloorF32
                    | MathIntrinsicKind::CeilingF32
                    | MathIntrinsicKind::TruncateF32 => (IrType::F32, 1),
                    MathIntrinsicKind::MinF64 | MathIntrinsicKind::MaxF64 => (IrType::F64, 2),
                    MathIntrinsicKind::MinF32 | MathIntrinsicKind::MaxF32 => (IrType::F32, 2),
                    MathIntrinsicKind::ClampI32 => (IrType::I32, 3),
                    MathIntrinsicKind::ClampI64 => (IrType::I64, 3),
                    MathIntrinsicKind::ClampF32 => (IrType::F32, 3),
                    MathIntrinsicKind::ClampF64 => (IrType::F64, 3),
                    MathIntrinsicKind::SignI32
                    | MathIntrinsicKind::SignI64
                    | MathIntrinsicKind::DivRemOutI32
                    | MathIntrinsicKind::DivRemOutI64 => unreachable!(),
                };
                for _ in 0..arity {
                    let actual = pop_ty(fn_name, off, stack, "math intrinsic")?;
                    check_ty_eq(fn_name, off, expected, actual, "math intrinsic")?;
                }
                stack.push(expected);
                return Ok(TypeStepFlow::Continue);
            }
            if let Some(&intrinsic) = tables.bit_intrinsics.get(&tok) {
                match intrinsic {
                    BitIntrinsicKind::RotateLeft32 | BitIntrinsicKind::RotateRight32 => {
                        let amt_ty = pop_ty(fn_name, off, stack, "bit rotate offset")?;
                        check_ty_eq(fn_name, off, IrType::I32, amt_ty, "bit rotate offset")?;
                        let val_ty = pop_ty(fn_name, off, stack, "bit rotate value")?;
                        check_ty_eq(fn_name, off, IrType::I32, val_ty, "bit rotate value")?;
                        stack.push(IrType::I32);
                    }
                    BitIntrinsicKind::RotateLeft64 | BitIntrinsicKind::RotateRight64 => {
                        let amt_ty = pop_ty(fn_name, off, stack, "bit rotate offset")?;
                        check_ty_eq(fn_name, off, IrType::I32, amt_ty, "bit rotate offset")?;
                        let val_ty = pop_ty(fn_name, off, stack, "bit rotate value")?;
                        check_ty_eq(fn_name, off, IrType::I64, val_ty, "bit rotate value")?;
                        stack.push(IrType::I64);
                    }
                    BitIntrinsicKind::PopCount32
                    | BitIntrinsicKind::LeadingZeroCount32
                    | BitIntrinsicKind::TrailingZeroCount32
                    | BitIntrinsicKind::IsPow2I32
                    | BitIntrinsicKind::IsPow2U32
                    | BitIntrinsicKind::Log2U32 => {
                        let val_ty = pop_ty(fn_name, off, stack, "bit intrinsic")?;
                        check_ty_eq(fn_name, off, IrType::I32, val_ty, "bit intrinsic")?;
                        stack.push(IrType::I32);
                    }
                    BitIntrinsicKind::PopCount64
                    | BitIntrinsicKind::LeadingZeroCount64
                    | BitIntrinsicKind::TrailingZeroCount64
                    | BitIntrinsicKind::IsPow2I64
                    | BitIntrinsicKind::IsPow2U64
                    | BitIntrinsicKind::Log2U64 => {
                        let val_ty = pop_ty(fn_name, off, stack, "bit intrinsic")?;
                        check_ty_eq(fn_name, off, IrType::I64, val_ty, "bit intrinsic")?;
                        stack.push(IrType::I32);
                    }
                }
                return Ok(TypeStepFlow::Continue);
            }
            let desc = tables.callees.get(&tok).ok_or_else(|| {
                ForgeError::runtime(730, format!("missing callee descriptor for {tok}"))
            })?;
            for &expected in desc.params.iter().rev() {
                let actual = pop_ty(fn_name, off, stack, "call")?;
                check_ty_eq(fn_name, off, expected, actual, "call")?;
            }
            if let Some(ret_ty) = desc.return_type {
                stack.push(ret_ty);
            }
            Ok(TypeStepFlow::Continue)
        }
        Instruction::Br(_) => {
            let target = decoded
                .branch_target()?
                .ok_or_else(|| ForgeError::cil(731, "missing branch target"))?;
            Ok(TypeStepFlow::Branch(target))
        }
        Instruction::BrFalse(_) | Instruction::BrTrue(_) => {
            let _cond = pop_ty(fn_name, off, stack, "brfalse/brtrue")?;
            let target = decoded
                .branch_target()?
                .ok_or_else(|| ForgeError::cil(731, "missing branch target"))?;
            Ok(TypeStepFlow::CondBranch(target))
        }
        Instruction::Beq(_)
        | Instruction::Bge(_)
        | Instruction::BgeUn(_)
        | Instruction::Bgt(_)
        | Instruction::BgtUn(_)
        | Instruction::Ble(_)
        | Instruction::BleUn(_)
        | Instruction::Blt(_)
        | Instruction::BltUn(_)
        | Instruction::BneUn(_) => {
            let rhs = pop_ty(fn_name, off, stack, "cond_br")?;
            let lhs = pop_ty(fn_name, off, stack, "cond_br")?;
            check_ty_eq(fn_name, off, lhs, rhs, "cond_br")?;
            if lhs.is_gc_ref()
                && !matches!(
                    decoded.instruction,
                    Instruction::Beq(_) | Instruction::BneUn(_)
                )
            {
                return Err(ForgeError::cil(
                    739,
                    format!(
                        "method `{fn_name}` ordered branch `{}` on GC reference at IL_{off:04X} is unverifiable",
                        decoded.instruction
                    ),
                ));
            }
            let target = decoded
                .branch_target()?
                .ok_or_else(|| ForgeError::cil(731, "missing branch target"))?;
            Ok(TypeStepFlow::CondBranch(target))
        }
        Instruction::Ret => {
            if let Some(expected) = return_type {
                let actual = pop_ty(fn_name, off, stack, "ret")?;
                check_ty_eq(fn_name, off, expected, actual, "ret")?;
            }
            if !stack.is_empty() {
                return Err(ForgeError::cil(
                    733,
                    format!(
                        "method `{fn_name}` ret at IL_{off:04X} leaves {} leftover values on evaluation stack",
                        stack.len()
                    ),
                ));
            }
            Ok(TypeStepFlow::Return)
        }
        other => Err(ForgeError::cil(
            734,
            format!("unexpected unsupported instruction `{other}` during type analysis"),
        )),
    }
}

fn raw_block_for_offset(
    fn_name: &str,
    target_offset: usize,
    offset_to_idx: &HashMap<usize, usize>,
    inst_idx_to_raw_block: &HashMap<usize, usize>,
) -> Result<usize> {
    let &inst_idx = offset_to_idx.get(&target_offset).ok_or_else(|| {
        ForgeError::cil(
            722,
            format!("method `{fn_name}` missing instruction at IL_{target_offset:04X}"),
        )
    })?;
    inst_idx_to_raw_block
        .get(&inst_idx)
        .copied()
        .ok_or_else(|| {
            ForgeError::cil(
                722,
                format!("method `{fn_name}` IL_{target_offset:04X} is not a basic block leader"),
            )
        })
}

fn merge_entry_stack(
    fn_name: &str,
    target_raw: usize,
    incoming: &[IrType],
    entry_stacks: &mut [Option<Vec<IrType>>],
    worklist: &mut VecDeque<usize>,
) -> Result<()> {
    match &entry_stacks[target_raw] {
        None => {
            entry_stacks[target_raw] = Some(incoming.to_vec());
            worklist.push_back(target_raw);
            Ok(())
        }
        Some(existing) if existing.as_slice() == incoming => Ok(()),
        Some(existing) => Err(ForgeError::cil(
            735,
            format!(
                "method `{fn_name}` inconsistent evaluation stack at block {target_raw}: existing={existing:?}, incoming={incoming:?}"
            ),
        )),
    }
}

fn alloc_value(value_types: &mut Vec<IrType>, ty: IrType) -> Result<ValueId> {
    let id = u32::try_from(value_types.len())
        .map_err(|_| ForgeError::runtime(736, "IR SSA value count exceeds u32::MAX"))?;
    value_types.push(ty);
    Ok(ValueId(id))
}

fn emit_safepoint(
    ir_insts: &mut Vec<IrInst>,
    safepoints: &mut Vec<SafepointMetadata>,
    block: BlockId,
    il_offset: usize,
    gc_local_slots: &[u16],
) -> Result<()> {
    let id = SafepointId(
        u32::try_from(safepoints.len())
            .map_err(|_| ForgeError::runtime(737, "IR safepoint count exceeds u32::MAX"))?,
    );
    let live_gc_slots = gc_local_slots.to_vec();
    safepoints.push(SafepointMetadata {
        id,
        block,
        il_offset,
        live_gc_slots: live_gc_slots.clone(),
    });
    ir_insts.push(IrInst::Safepoint { id, live_gc_slots });
    Ok(())
}

fn emit_safepoint_poll(
    ir_insts: &mut Vec<IrInst>,
    safepoints: &mut Vec<SafepointMetadata>,
    block: BlockId,
    il_offset: usize,
    gc_local_slots: &[u16],
) -> Result<()> {
    let id = SafepointId(
        u32::try_from(safepoints.len())
            .map_err(|_| ForgeError::runtime(737, "IR safepoint count exceeds u32::MAX"))?,
    );
    let live_gc_slots = gc_local_slots.to_vec();
    safepoints.push(SafepointMetadata {
        id,
        block,
        il_offset,
        live_gc_slots: live_gc_slots.clone(),
    });
    ir_insts.push(IrInst::SafepointPoll { id, live_gc_slots });
    Ok(())
}

fn emit_stack_spills(
    ir_insts: &mut Vec<IrInst>,
    sym_stack: &[(ValueId, IrType)],
    spill_slots: &[(u16, IrType)],
) {
    for (&(val, _), &(slot_idx, ty)) in sym_stack.iter().zip(spill_slots.iter()) {
        ir_insts.push(IrInst::StoreLocal {
            index: slot_idx,
            value: val,
            ty,
        });
    }
}

fn pop_ty(fn_name: &str, offset: usize, stack: &mut Vec<IrType>, op: &str) -> Result<IrType> {
    stack
        .pop()
        .ok_or_else(|| stack_underflow_err(fn_name, offset, op))
}

fn pop_val(
    fn_name: &str,
    offset: usize,
    stack: &mut Vec<(ValueId, IrType)>,
) -> Result<(ValueId, IrType)> {
    stack
        .pop()
        .ok_or_else(|| stack_underflow_err(fn_name, offset, "operand"))
}

fn stack_underflow_err(fn_name: &str, offset: usize, op: &str) -> ForgeError {
    ForgeError::cil(
        738,
        format!("method `{fn_name}` evaluation stack underflow at IL_{offset:04X} ({op})"),
    )
}

fn check_ty_eq(
    fn_name: &str,
    offset: usize,
    expected: IrType,
    actual: IrType,
    op: &str,
) -> Result<()> {
    if expected != actual {
        return Err(ForgeError::cil(
            739,
            format!(
                "method `{fn_name}` type mismatch at IL_{offset:04X} ({op}): expected {expected}, got {actual}"
            ),
        ));
    }
    Ok(())
}

fn check_integer_ty(fn_name: &str, offset: usize, actual: IrType, op: &str) -> Result<()> {
    if !matches!(actual, IrType::I32 | IrType::I64) {
        return Err(ForgeError::cil(
            739,
            format!(
                "method `{fn_name}` type violation at IL_{offset:04X} ({op}): expected integer (i32/i64), got {actual}"
            ),
        ));
    }
    Ok(())
}

fn check_numeric_ty(fn_name: &str, offset: usize, actual: IrType, op: &str) -> Result<()> {
    if !matches!(
        actual,
        IrType::I32 | IrType::I64 | IrType::F32 | IrType::F64
    ) {
        return Err(ForgeError::cil(
            739,
            format!(
                "method `{fn_name}` type violation at IL_{offset:04X} ({op}): expected numeric (i32/i64/f32/f64), got {actual}"
            ),
        ));
    }
    Ok(())
}
