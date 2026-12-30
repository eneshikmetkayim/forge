//! Assembly `TypeDef` loader, topological inheritance resolution, field layout, and
//! virtual method table construction.

use std::collections::{HashMap, HashSet};

use forge_foundation::{ForgeError, Result};
use forge_gc::{ManagedValue, TypeId};
use forge_metadata::{
    ElementType, FieldSig, Metadata, MetadataToken, MethodSig, TableId, TypeSpecSig, scope_token,
    unscope_token,
};

use crate::layout::{
    EXCEPTION_MESSAGE_FIELD_SLOT, FIELD_ATTR_LITERAL, FIELD_ATTR_STATIC, FieldDescriptor,
    FieldLayout, METHOD_ATTR_NEW_SLOT, METHOD_ATTR_STATIC, METHOD_ATTR_VIRTUAL, MethodDescriptor,
    default_value_for_element_type, substitute_element_type,
};
use crate::vtable::{NormalizedMethodSig, ObjectIntrinsic, VTable, VTableTarget};

/// `ECMA-335` II.23.1.15 `TypeAttributes::Interface` (`ClassSemanticsMask`).
const TYPE_ATTR_INTERFACE: u32 = 0x0000_0020;

/// Explicit external interface method implementation recorded from the `MethodImpl` (`0x19`)
/// metadata table (for example Roslyn `yield return` iterator methods implementing
/// `System.IDisposable.Dispose`, `System.Collections.Generic.IEnumerator<T>.get_Current`, or
/// `System.Collections.Generic.IEnumerable<T>.GetEnumerator`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExternalMethodImpl {
    /// Open or non-generic built-in interface [`TypeId`] declared by `MethodDeclaration`.
    pub interface_id: TypeId,
    /// Declared interface method name (for example `"Dispose"`, `"MoveNext"`, `"get_Current"`).
    pub method_name: String,
    /// Formal parameter count excluding `this`.
    pub param_count: usize,
    /// Implementing intra-assembly `MethodDef` metadata token.
    pub body_token: MetadataToken,
}

/// Structured failure kind returned by [`TypeTable::parse_enum_value`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EnumParseError {
    /// Input string was empty or whitespace-only.
    Empty,
    /// Input string did not match any defined member or valid integer value.
    InvalidValue,
    /// Numeric value overflowed the enum's underlying integer type.
    Overflow,
}

/// Complete resolved metadata and runtime layout descriptor for a managed reference type.
#[derive(Debug, Clone)]
pub struct TypeDescriptor {
    /// Assigned runtime [`TypeId`].
    pub id: TypeId,
    /// Scoped `TypeDef` metadata token (`None` for built-in types like `System.Object`).
    pub token: Option<MetadataToken>,
    /// 0-based loaded assembly index (`0` for built-ins and the entry assembly, `1..` for
    /// referenced sibling user assemblies).
    pub assembly_index: usize,
    /// Simple name of the assembly defining this type.
    pub assembly_name: String,
    /// Type namespace (may be empty).
    pub namespace: String,
    /// Simple type name.
    pub name: String,
    /// Fully qualified type name (`Namespace.Name` or `Name`).
    pub full_name: String,
    /// Raw `TypeAttributes` bitmask.
    pub flags: u32,
    /// Resolved base [`TypeId`] (`None` for `System.Object` and base-less interfaces).
    pub base_type: Option<TypeId>,
    /// External base type name when `extends` targets a non-built-in `TypeRef` (for example
    /// `System.Attribute` or `System.ValueType`).
    pub external_base: Option<String>,
    /// Deterministic instance field layout (inherited base fields followed by derived fields).
    pub instance_fields: FieldLayout,
    /// Static fields declared directly on this type.
    pub static_fields: Vec<FieldDescriptor>,
    /// Methods declared directly on this type.
    pub methods: Vec<MethodDescriptor>,
    /// Single-inheritance virtual method table (`VTable`).
    pub vtable: VTable,
    /// Resolved interfaces implemented by this type (directly, inherited from base classes,
    /// or transitively via super-interfaces).
    pub interfaces: Vec<TypeId>,
    /// Interface method dispatch table mapping an interface `MethodDef` token to the
    /// concrete [`VTableTarget`] implementation on this runtime class.
    pub interface_dispatch: HashMap<MetadataToken, VTableTarget>,
    /// Static constructor (`MethodDef` token for `.cctor`), if declared on this type.
    pub cctor: Option<MetadataToken>,
    /// Open generic type definition [`TypeId`] if this descriptor is a closed generic instantiation.
    pub generic_def: Option<TypeId>,
    /// Concrete generic type arguments if this descriptor is a closed generic instantiation.
    pub generic_type_args: Vec<ElementType>,
    /// Underlying integer [`ElementType`] if this type is an `enum` (`System.Enum` subtype).
    pub enum_underlying_type: Option<ElementType>,
    /// Symbolic enum literal members (`(name, value)`) captured from `Field` (`Literal | Static`)
    /// + `Constant` (`0x0B`) table rows in declaration order.
    pub enum_members: Vec<(String, i64)>,
    /// `true` if `[System.FlagsAttribute]` is applied to this enum type.
    pub is_flags_enum: bool,
}

impl TypeDescriptor {
    /// Returns `true` if `TypeAttributes::Interface` (`0x0000_0020`) is set on this type.
    pub const fn is_interface(&self) -> bool {
        (self.flags & TYPE_ATTR_INTERFACE) != 0
    }

    /// Returns `true` if this type is a managed `enum` (derives from `System.Enum`).
    pub const fn is_enum(&self) -> bool {
        self.enum_underlying_type.is_some()
    }
}

/// Complete Common Type System table for one or more loaded `ECMA-335` assemblies.
#[derive(Debug, Clone)]
pub struct TypeTable {
    types: Vec<TypeDescriptor>,
    by_id: HashMap<TypeId, usize>,
    by_token: HashMap<MetadataToken, TypeId>,
    by_full_name: HashMap<String, TypeId>,
    by_assembly_and_full_name: HashMap<(String, String), TypeId>,
    assembly_count: usize,
    assembly_names: Vec<String>,
    fields_by_token: HashMap<MetadataToken, FieldDescriptor>,
    methods_by_token: HashMap<MetadataToken, MethodDescriptor>,
    external_method_impls: HashMap<TypeId, Vec<ExternalMethodImpl>>,
    next_type_id: u32,
    generic_instantiations: HashMap<(TypeId, Vec<ElementType>), TypeId>,
}

impl TypeTable {
    /// Constructs a minimal [`TypeTable`] containing only the built-in core types
    /// (`System.Object`, `System.String`, `System.Array`, core exception hierarchy,
    /// delegates, and primitive value types).
    pub fn builtin_only() -> Self {
        let mut table = Self {
            types: Vec::new(),
            by_id: HashMap::new(),
            by_token: HashMap::new(),
            by_full_name: HashMap::new(),
            by_assembly_and_full_name: HashMap::new(),
            assembly_count: 1,
            assembly_names: vec![String::from("System.Runtime")],
            fields_by_token: HashMap::new(),
            methods_by_token: HashMap::new(),
            external_method_impls: HashMap::new(),
            next_type_id: TypeId::FIRST_USER_TYPE_ID,
            generic_instantiations: HashMap::new(),
        };
        table.register_builtins();
        table
    }

    /// Returns the number of loaded user assemblies indexed by this [`TypeTable`] (at least `1`).
    pub const fn assembly_count(&self) -> usize {
        self.assembly_count
    }

    /// Returns the simple assembly name for `assembly_index`, if loaded.
    pub fn assembly_name(&self, assembly_index: usize) -> Option<&str> {
        self.assembly_names.get(assembly_index).map(String::as_str)
    }

    /// Loads and resolves every `TypeDef` in `metadata` (skipping `<Module>`), constructing
    /// inheritance chains, instance/static field layouts, `.cctor` references, enum symbols,
    /// and `VTable`s.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if metadata rows or signatures are malformed or if a circular
    /// inheritance cycle is detected in `TypeDef.Extends`.
    pub fn from_metadata(metadata: &Metadata<'_>) -> Result<Self> {
        Self::from_assemblies(&[metadata])
    }

    /// Loads and resolves every `TypeDef` across `assemblies` (`assemblies[0]` is the entry
    /// assembly; `assemblies[1..]` are referenced sibling user assemblies), supporting
    /// cross-assembly inheritance, virtual overrides, interface implementations, enum literal
    /// constants, and canonicalized cross-assembly type references.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if metadata rows or signatures are malformed or if a circular
    /// inheritance cycle is detected across `TypeDef.Extends`.
    #[allow(clippy::too_many_lines)]
    pub fn from_assemblies(assemblies: &[&Metadata<'_>]) -> Result<Self> {
        let mut table = Self::builtin_only();
        table.assembly_count = assemblies.len().max(1);
        table.assembly_names = assemblies
            .iter()
            .enumerate()
            .map(|(idx, md)| {
                md.assembly()
                    .ok()
                    .flatten()
                    .map_or_else(|| format!("Assembly{idx}"), |row| row.name.to_owned())
            })
            .collect();
        if table.assembly_names.is_empty() {
            table.assembly_names.push(String::from("System.Runtime"));
        }

        // Precompute nested-class full names, Constant table values, and [Flags] markers per assembly.
        let mut nested_enclosing_per_asm: Vec<HashMap<MetadataToken, MetadataToken>> =
            Vec::with_capacity(assemblies.len());
        let mut constants_per_asm: Vec<HashMap<MetadataToken, (u8, Vec<u8>)>> =
            Vec::with_capacity(assemblies.len());
        let mut flags_enums_per_asm: Vec<HashSet<MetadataToken>> =
            Vec::with_capacity(assemblies.len());

        for md in assemblies {
            let mut nested_map = HashMap::new();
            for nc in md.nested_classes()? {
                nested_map.insert(nc.nested_class, nc.enclosing_class);
            }
            nested_enclosing_per_asm.push(nested_map);

            let mut const_map = HashMap::new();
            for row in md.constants()? {
                if row.parent.table() == Some(TableId::Field) {
                    const_map.insert(row.parent, (row.element_type, row.value.to_vec()));
                }
            }
            constants_per_asm.push(const_map);

            let mut flags_set = HashSet::new();
            for ca in md.custom_attributes()? {
                if ca.parent.table() == Some(TableId::TypeDef)
                    && is_flags_attribute_ctor(ca.attribute_type, md)
                {
                    flags_set.insert(ca.parent);
                }
            }
            flags_enums_per_asm.push(flags_set);
        }

        // Pass 1: Assign deterministic TypeIds to all non-<Module> TypeDef rows across all assemblies
        // and index them early so cross-assembly base types & TypeRefs resolve cleanly.
        let mut ordered_defs: Vec<(
            usize,
            TypeId,
            MetadataToken,
            String,
            String,
            String,
            forge_metadata::TypeDefRow<'_>,
        )> = Vec::new();
        for (asm_idx, md) in assemblies.iter().enumerate() {
            let asm_name_lower = table
                .assembly_names
                .get(asm_idx)
                .map_or_else(String::new, |s| s.to_ascii_lowercase());
            let type_defs = md.type_defs()?;
            let mut raw_td_names: HashMap<MetadataToken, (&str, &str)> = HashMap::new();
            for td in &type_defs {
                if let Ok(tok) = MetadataToken::for_table(TableId::TypeDef, td.row_index) {
                    raw_td_names.insert(tok, (td.type_namespace, td.type_name));
                }
            }
            let nested_map = &nested_enclosing_per_asm[asm_idx];

            for td in type_defs {
                if td.row_index == 1 && td.type_name == "<Module>" {
                    continue;
                }
                let raw_tok = MetadataToken::for_table(TableId::TypeDef, td.row_index)?;
                let scoped_tok = scope_token(asm_idx, raw_tok)?;
                let type_id = table.alloc_type_id()?;
                let (ns, qualified_name) =
                    resolve_nested_typedef_name(raw_tok, nested_map, &raw_td_names);
                let full_name = format_full_name(&ns, &qualified_name);

                table.by_token.insert(scoped_tok, type_id);
                table
                    .by_assembly_and_full_name
                    .insert((asm_name_lower.clone(), full_name.clone()), type_id);
                table
                    .by_full_name
                    .entry(full_name.clone())
                    .or_insert(type_id);

                ordered_defs.push((
                    asm_idx,
                    type_id,
                    scoped_tok,
                    ns,
                    qualified_name,
                    full_name,
                    td,
                ));
            }
        }

        // Pass 2: Topological sort across ALL loaded assemblies so every base class (intra- or
        // cross-assembly) is resolved before its derived classes, with explicit cycle detection.
        let mut def_index_by_id: HashMap<TypeId, usize> = HashMap::new();
        for (idx, (_, type_id, _, _, _, _, _)) in ordered_defs.iter().enumerate() {
            def_index_by_id.insert(*type_id, idx);
        }

        // visit state: 0 = unvisited, 1 = visiting (in stack), 2 = visited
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
                    let (_, _, tok, _, _, _, ref td) = ordered_defs[idx];
                    return Err(ForgeError::metadata(
                        290,
                        format!(
                            "circular inheritance detected for TypeDef `{}`",
                            td.type_name
                        ),
                    )
                    .with_context(format!("token={tok}")));
                }
                state[idx] = 1;
                stack.push((idx, true));

                let (asm_idx, _, tok, _, _, _, ref td) = ordered_defs[idx];
                let extends = td.extends;
                let base_id_opt = match extends.table() {
                    Some(TableId::TypeDef) if !extends.is_null() => {
                        let scoped_base = scope_token(asm_idx, extends)?;
                        let base_id = *table.by_token.get(&scoped_base).ok_or_else(|| {
                            ForgeError::metadata(
                                291,
                                format!("TypeDef extends unknown intra-assembly token {extends}"),
                            )
                        })?;
                        Some(base_id)
                    }
                    Some(TableId::TypeRef) if !extends.is_null() => {
                        table.try_resolve_typeref_user_type(asm_idx, extends, assemblies)?
                    }
                    _ => None,
                };
                if let Some(base_id) = base_id_opt
                    && let Some(&base_idx) = def_index_by_id.get(&base_id)
                {
                    if state[base_idx] == 1 {
                        return Err(ForgeError::metadata(
                            290,
                            format!(
                                "circular inheritance detected for TypeDef `{}`",
                                td.type_name
                            ),
                        )
                        .with_context(format!("token={tok}, extends={extends}")));
                    }
                    if state[base_idx] == 0 {
                        stack.push((base_idx, false));
                    }
                }
            }
        }

        // Pass 3: Construct each TypeDescriptor in base-before-derived topological order.
        for &idx in &topo_order {
            let (asm_idx, type_id, scoped_token, ref ns, ref simple_name, ref full_name, ref td) =
                ordered_defs[idx];
            let metadata = assemblies[asm_idx];
            let asm_name = table
                .assembly_names
                .get(asm_idx)
                .cloned()
                .unwrap_or_default();
            let raw_td_token = MetadataToken::for_table(TableId::TypeDef, td.row_index)?;

            let (base_type, external_base) =
                table.resolve_base_type_multi(asm_idx, td.extends, assemblies)?;
            let is_enum = base_type == Some(TypeId::ENUM);
            let is_flags_enum = is_enum && flags_enums_per_asm[asm_idx].contains(&raw_td_token);

            let mut instance_fields = match base_type {
                Some(base_id) => table.get(base_id)?.instance_fields.clone(),
                None => FieldLayout::new(),
            };
            let mut vtable = match base_type {
                Some(base_id) => table.get(base_id)?.vtable.clone(),
                None => VTable::system_object(),
            };

            let mut static_fields = Vec::new();
            let mut enum_underlying_type = if is_enum { Some(ElementType::I4) } else { None };
            let mut enum_members = Vec::new();
            let asm_constants = &constants_per_asm[asm_idx];

            for field_row_idx in td.fields.clone() {
                let field_row = metadata.field(field_row_idx)?;
                let raw_field_token = MetadataToken::for_table(TableId::Field, field_row_idx)?;
                if (field_row.flags & FIELD_ATTR_LITERAL) != 0 {
                    if is_enum
                        && let Some((elem_tag, blob)) = asm_constants.get(&raw_field_token)
                        && let Some(val) = decode_constant_i64(*elem_tag, blob)
                    {
                        enum_members.push((field_row.name.to_owned(), val));
                    }
                    continue;
                }
                let field_token = scope_token(asm_idx, raw_field_token)?;
                let field_sig = FieldSig::parse(field_row.signature)?;
                let field_type =
                    table.canonicalize_element_type(asm_idx, &field_sig.field_type, assemblies)?;
                if is_enum && field_row.name == "value__" {
                    enum_underlying_type = Some(field_type.clone());
                }
                let default_value = default_value_for_element_type(&field_type);
                let is_static = (field_row.flags & FIELD_ATTR_STATIC) != 0;

                if is_static {
                    let slot_index = static_fields.len();
                    let desc = FieldDescriptor {
                        token: field_token,
                        owner_type_id: type_id,
                        name: field_row.name.to_owned(),
                        flags: field_row.flags,
                        is_static: true,
                        slot_index,
                        field_type,
                        default_value,
                    };
                    table.fields_by_token.insert(field_token, desc.clone());
                    static_fields.push(desc);
                } else {
                    let slot_index = instance_fields.len();
                    let desc = FieldDescriptor {
                        token: field_token,
                        owner_type_id: type_id,
                        name: field_row.name.to_owned(),
                        flags: field_row.flags,
                        is_static: false,
                        slot_index,
                        field_type,
                        default_value,
                    };
                    table.fields_by_token.insert(field_token, desc.clone());
                    instance_fields.push(desc);
                }
            }

            let mut methods = Vec::new();
            let mut cctor = None;
            for method_row_idx in td.methods.clone() {
                let md_row = metadata.method_def(method_row_idx)?;
                let raw_method_token = md_row.token()?;
                let method_token = scope_token(asm_idx, raw_method_token)?;
                let parsed_sig = MethodSig::parse(md_row.signature)?;
                let sig = table.canonicalize_method_sig(asm_idx, &parsed_sig, assemblies)?;
                let is_static = (md_row.flags & METHOD_ATTR_STATIC) != 0;
                let is_virtual = (md_row.flags & METHOD_ATTR_VIRTUAL) != 0;
                let is_new_slot = (md_row.flags & METHOD_ATTR_NEW_SLOT) != 0;

                if is_static
                    && md_row.name == ".cctor"
                    && sig.params.is_empty()
                    && sig.return_type == ElementType::Void
                {
                    cctor = Some(method_token);
                }

                let vtable_slot = if is_virtual && !is_static {
                    let norm_sig =
                        NormalizedMethodSig::from_method_sig(&sig, Some(metadata), &|tok| {
                            table.resolve_scoped_type_token_opt(tok, assemblies)
                        });
                    let target = VTableTarget::MethodDef(method_token);
                    if is_new_slot {
                        Some(vtable.add_slot(md_row.name.to_owned(), norm_sig, target, type_id))
                    } else if let Some(existing_slot) =
                        vtable.find_override_slot(md_row.name, &norm_sig)
                    {
                        vtable.override_slot(existing_slot, target);
                        Some(existing_slot)
                    } else {
                        Some(vtable.add_slot(md_row.name.to_owned(), norm_sig, target, type_id))
                    }
                } else {
                    None
                };

                let m_desc = MethodDescriptor {
                    token: method_token,
                    owner_type_id: type_id,
                    name: md_row.name.to_owned(),
                    flags: md_row.flags,
                    signature: sig,
                    vtable_slot,
                };
                table.methods_by_token.insert(method_token, m_desc.clone());
                methods.push(m_desc);
            }

            let descriptor = TypeDescriptor {
                id: type_id,
                token: Some(scoped_token),
                assembly_index: asm_idx,
                assembly_name: asm_name,
                namespace: ns.clone(),
                name: simple_name.clone(),
                full_name: full_name.clone(),
                flags: td.flags,
                base_type,
                external_base,
                instance_fields,
                static_fields,
                methods,
                vtable,
                interfaces: Vec::new(),
                interface_dispatch: HashMap::new(),
                cctor,
                generic_def: None,
                generic_type_args: Vec::new(),
                enum_underlying_type,
                enum_members,
                is_flags_enum,
            };

            let vec_idx = table.types.len();
            table.types.push(descriptor);
            table.by_id.insert(type_id, vec_idx);
        }

        // Pass 4: Resolve `InterfaceImpl` rows, transitive interface closures (including cross-
        // assembly base classes and super-interfaces), per-class interface method dispatch maps,
        // and `MethodImpl` explicit interface mappings across all assemblies.
        table.resolve_interfaces_multi(assemblies, &ordered_defs, &topo_order)?;
        table.resolve_external_method_impls_multi(assemblies)?;

        Ok(table)
    }

    fn resolve_external_method_impls_multi(&mut self, assemblies: &[&Metadata<'_>]) -> Result<()> {
        for (asm_idx, metadata) in assemblies.iter().enumerate() {
            for row in metadata.method_impls()? {
                let scoped_class = scope_token(asm_idx, row.class)?;
                let Some(&class_id) = self.by_token.get(&scoped_class) else {
                    continue;
                };
                if row.method_body.table() != Some(TableId::MethodDef) {
                    continue;
                }
                let scoped_body = scope_token(asm_idx, row.method_body)?;
                if row.method_declaration.table() != Some(TableId::MemberRef) {
                    continue;
                }
                let mr = metadata.member_ref(row.method_declaration.row_index())?;
                let Ok(sig) = MethodSig::parse(mr.signature) else {
                    continue;
                };
                let iface_id = match mr.class.table() {
                    Some(TableId::TypeRef) => {
                        let (ns, name) = resolve_type_ref_qualified_name(metadata, mr.class)?;
                        builtin_type_id_by_name(&ns, &name).or_else(|| {
                            self.try_resolve_typeref_user_type(asm_idx, mr.class, assemblies)
                                .ok()
                                .flatten()
                        })
                    }
                    Some(TableId::TypeSpec) => {
                        let ts = metadata.type_spec(mr.class.row_index())?;
                        if let Ok(parsed) = TypeSpecSig::parse(ts.signature)
                            && let ElementType::GenericInst { generic_type, .. } =
                                parsed.element_type
                            && generic_type.table() == Some(TableId::TypeRef)
                        {
                            let (ns, name) =
                                resolve_type_ref_qualified_name(metadata, generic_type)?;
                            builtin_type_id_by_name(&ns, &name).or_else(|| {
                                self.try_resolve_typeref_user_type(
                                    asm_idx,
                                    generic_type,
                                    assemblies,
                                )
                                .ok()
                                .flatten()
                            })
                        } else {
                            None
                        }
                    }
                    _ => None,
                };
                if let Some(interface_id) = iface_id {
                    self.external_method_impls
                        .entry(class_id)
                        .or_default()
                        .push(ExternalMethodImpl {
                            interface_id,
                            method_name: mr.name.to_owned(),
                            param_count: sig.params.len(),
                            body_token: scoped_body,
                        });
                }
            }
        }
        Ok(())
    }

    /// Resolves an external BCL interface method (such as `System.IDisposable::Dispose`,
    /// `System.Collections.IEnumerator::MoveNext`,
    /// `System.Collections.Generic.IEnumerator<T>::get_Current`, or
    /// `System.Collections.Generic.IEnumerable<T>::GetEnumerator`) on a concrete user
    /// class or Roslyn iterator state machine (`runtime_type`).
    pub fn resolve_external_interface_method(
        &self,
        runtime_type: TypeId,
        interface_id: TypeId,
        method_name: &str,
        param_count: usize,
    ) -> Option<MetadataToken> {
        let iface_def_id = self
            .get(interface_id)
            .ok()
            .and_then(|d| d.generic_def)
            .unwrap_or(interface_id);

        // Pass 1: Exact `MethodImpl` (`0x19`) table lookup walking up inheritance chain
        // (checking both closed type and its open generic definition).
        let mut cursor = Some(runtime_type);
        let mut steps = 0usize;
        while let Some(cur) = cursor {
            if steps > self.types.len() {
                break;
            }
            steps += 1;
            let desc = self.get(cur).ok()?;
            let lookup_id = desc.generic_def.unwrap_or(cur);
            if let Some(impls) = self
                .external_method_impls
                .get(&cur)
                .or_else(|| self.external_method_impls.get(&lookup_id))
                && let Some(found) = impls.iter().find(|e| {
                    e.interface_id == iface_def_id
                        && e.method_name == method_name
                        && e.param_count == param_count
                })
            {
                return Some(found.body_token);
            }
            cursor = desc.base_type;
        }

        // Pass 2: Explicit interface implementation naming convention (e.g.
        // `System.IDisposable.Dispose`, `System.Collections.Generic.IEnumerator<...>.get_Current`).
        let iface_prefix = self.get(iface_def_id).ok().map(|d| {
            let base = d.full_name.split('`').next().unwrap_or(&d.full_name);
            base.to_owned()
        });
        let mut cursor = Some(runtime_type);
        let mut steps = 0usize;
        while let Some(cur) = cursor {
            if steps > self.types.len() {
                break;
            }
            steps += 1;
            let desc = self.get(cur).ok()?;
            if let Some(ref prefix) = iface_prefix
                && let Some(m) = desc.methods.iter().find(|m| {
                    !m.is_static()
                        && !m.is_abstract()
                        && m.signature.params.len() == param_count
                        && m.name.starts_with(prefix.as_str())
                        && m.name.ends_with(&format!(".{method_name}"))
                })
            {
                return Some(m.token);
            }
            cursor = desc.base_type;
        }

        // Pass 3: Implicit public instance method match walking inheritance chain.
        let mut cursor = Some(runtime_type);
        let mut steps = 0usize;
        while let Some(cur) = cursor {
            if steps > self.types.len() {
                break;
            }
            steps += 1;
            let desc = self.get(cur).ok()?;
            if let Some(m) = desc.methods.iter().find(|m| {
                !m.is_static()
                    && !m.is_abstract()
                    && m.name == method_name
                    && m.signature.params.len() == param_count
            }) {
                if let Some(slot_idx) = m.vtable_slot
                    && let Ok(rt_desc) = self.get(runtime_type)
                    && let Some(slot) = rt_desc.vtable.get(slot_idx)
                    && let VTableTarget::MethodDef(tok) = slot.target
                {
                    return Some(tok);
                }
                return Some(m.token);
            }
            cursor = desc.base_type;
        }

        None
    }

    #[allow(clippy::too_many_lines, clippy::type_complexity)]
    fn resolve_interfaces_multi(
        &mut self,
        assemblies: &[&Metadata<'_>],
        ordered_defs: &[(
            usize,
            TypeId,
            MetadataToken,
            String,
            String,
            String,
            forge_metadata::TypeDefRow<'_>,
        )],
        topo_order: &[usize],
    ) -> Result<()> {
        let mut direct_ifaces: HashMap<TypeId, Vec<TypeId>> = HashMap::new();
        for (asm_idx, metadata) in assemblies.iter().enumerate() {
            for row in metadata.interface_impls()? {
                let scoped_class = scope_token(asm_idx, row.class)?;
                let Some(&class_id) = self.by_token.get(&scoped_class) else {
                    continue;
                };
                let resolved_iface = match row.interface.table() {
                    Some(TableId::TypeDef) => {
                        let scoped = scope_token(asm_idx, row.interface)?;
                        self.by_token.get(&scoped).copied()
                    }
                    Some(TableId::TypeRef) => {
                        let (ns, name) = resolve_type_ref_qualified_name(metadata, row.interface)?;
                        builtin_type_id_by_name(&ns, &name).or_else(|| {
                            self.try_resolve_typeref_user_type(asm_idx, row.interface, assemblies)
                                .ok()
                                .flatten()
                        })
                    }
                    Some(TableId::TypeSpec) => {
                        let ts = metadata.type_spec(row.interface.row_index())?;
                        if let Ok(parsed) = TypeSpecSig::parse(ts.signature)
                            && let ElementType::GenericInst { generic_type, .. } =
                                parsed.element_type
                        {
                            match generic_type.table() {
                                Some(TableId::TypeDef) => {
                                    let scoped = scope_token(asm_idx, generic_type)?;
                                    self.by_token.get(&scoped).copied()
                                }
                                Some(TableId::TypeRef) => {
                                    let (ns, name) =
                                        resolve_type_ref_qualified_name(metadata, generic_type)?;
                                    builtin_type_id_by_name(&ns, &name).or_else(|| {
                                        self.try_resolve_typeref_user_type(
                                            asm_idx,
                                            generic_type,
                                            assemblies,
                                        )
                                        .ok()
                                        .flatten()
                                    })
                                }
                                _ => None,
                            }
                        } else {
                            None
                        }
                    }
                    _ => None,
                };
                if let Some(iface_id) = resolved_iface {
                    direct_ifaces.entry(class_id).or_default().push(iface_id);
                }
            }
        }

        // Compute transitive interface closure in base-before-derived topological order.
        for &def_idx in topo_order {
            let type_id = ordered_defs[def_idx].1;
            let base_ifaces = self
                .get(type_id)?
                .base_type
                .and_then(|b| self.get(b).ok())
                .map_or_default(|d| d.interfaces.clone());

            let mut resolved = Vec::new();
            let mut seen = HashSet::new();
            let mut worklist = Vec::new();
            for iface_id in base_ifaces {
                worklist.push(iface_id);
            }
            if let Some(direct) = direct_ifaces.get(&type_id) {
                for &iface_id in direct {
                    worklist.push(iface_id);
                }
            }

            while let Some(iface_id) = worklist.pop() {
                if iface_id == type_id || !seen.insert(iface_id) {
                    continue;
                }
                resolved.push(iface_id);
                if let Some(super_ifaces) = direct_ifaces.get(&iface_id) {
                    for &sup in super_ifaces {
                        if !seen.contains(&sup) {
                            worklist.push(sup);
                        }
                    }
                }
            }

            if let Some(&vec_idx) = self.by_id.get(&type_id) {
                self.types[vec_idx].interfaces = resolved;
            }
        }

        // Build per-class interface method dispatch maps for all concrete (non-interface) types.
        for &def_idx in topo_order {
            let class_id = ordered_defs[def_idx].1;
            let (is_iface, class_ifaces) = {
                let desc = self.get(class_id)?;
                (desc.is_interface(), desc.interfaces.clone())
            };
            if is_iface || class_ifaces.is_empty() {
                continue;
            }

            let mut dispatch = HashMap::new();
            for iface_id in class_ifaces {
                let (iface_name, iface_full_name, iface_methods) = {
                    let iface_desc = self.get(iface_id)?;
                    (
                        iface_desc.name.clone(),
                        iface_desc.full_name.clone(),
                        iface_desc.methods.clone(),
                    )
                };
                for im in &iface_methods {
                    if im.is_static() {
                        continue;
                    }
                    let im_norm = NormalizedMethodSig::from_method_sig(&im.signature, None, &|t| {
                        self.resolve_scoped_type_token_opt(t, assemblies)
                    });
                    if let Some(target) = self.find_interface_method_impl(
                        class_id,
                        &iface_name,
                        &iface_full_name,
                        im,
                        &im_norm,
                        assemblies,
                    ) {
                        dispatch.insert(im.token, target);
                    }
                }
            }

            if let Some(&vec_idx) = self.by_id.get(&class_id) {
                self.types[vec_idx].interface_dispatch = dispatch;
            }
        }

        Ok(())
    }

    fn find_interface_method_impl(
        &self,
        class_id: TypeId,
        iface_name: &str,
        iface_full_name: &str,
        iface_method: &MethodDescriptor,
        iface_norm_sig: &NormalizedMethodSig,
        assemblies: &[&Metadata<'_>],
    ) -> Option<VTableTarget> {
        let class_desc = self.get(class_id).ok()?;
        let explicit_full = format!("{iface_full_name}.{}", iface_method.name);
        let explicit_short = format!("{iface_name}.{}", iface_method.name);

        let resolve_target = |m: &MethodDescriptor| -> VTableTarget {
            if let Some(slot_idx) = m.vtable_slot
                && let Some(slot) = class_desc.vtable.get(slot_idx)
            {
                return slot.target;
            }
            VTableTarget::MethodDef(m.token)
        };

        // Pass A: Exact normalized signature match walking from `class_id` up base classes
        // (checking explicit interface implementations first, then implicit public methods).
        let mut cursor = Some(class_id);
        let mut steps = 0usize;
        while let Some(cur) = cursor {
            if steps > self.types.len() {
                break;
            }
            steps += 1;
            let desc = self.get(cur).ok()?;

            if let Some(m) = desc.methods.iter().find(|m| {
                !m.is_static()
                    && !m.is_abstract()
                    && (m.name == explicit_full || m.name == explicit_short)
                    && NormalizedMethodSig::from_method_sig(&m.signature, None, &|t| {
                        self.resolve_scoped_type_token_opt(t, assemblies)
                    }) == *iface_norm_sig
            }) {
                return Some(resolve_target(m));
            }

            if let Some(m) = desc.methods.iter().find(|m| {
                !m.is_static()
                    && !m.is_abstract()
                    && m.name == iface_method.name
                    && NormalizedMethodSig::from_method_sig(&m.signature, None, &|t| {
                        self.resolve_scoped_type_token_opt(t, assemblies)
                    }) == *iface_norm_sig
            }) {
                return Some(resolve_target(m));
            }

            cursor = desc.base_type;
        }

        // Pass B: Fallback matching name, generic arity, and parameter count.
        let mut cursor = Some(class_id);
        let mut steps = 0usize;
        while let Some(cur) = cursor {
            if steps > self.types.len() {
                break;
            }
            steps += 1;
            let desc = self.get(cur).ok()?;

            if let Some(m) = desc.methods.iter().find(|m| {
                !m.is_static()
                    && !m.is_abstract()
                    && (m.name == iface_method.name
                        || m.name == explicit_full
                        || m.name == explicit_short)
                    && m.signature.generic_param_count == iface_method.signature.generic_param_count
                    && m.signature.params.len() == iface_method.signature.params.len()
            }) {
                return Some(resolve_target(m));
            }

            cursor = desc.base_type;
        }

        None
    }

    fn try_resolve_typeref_user_type(
        &self,
        asm_idx: usize,
        raw_typeref: MetadataToken,
        assemblies: &[&Metadata<'_>],
    ) -> Result<Option<TypeId>> {
        let Some(metadata) = assemblies.get(asm_idx) else {
            return Ok(None);
        };
        let (ns, name) = resolve_type_ref_qualified_name(metadata, raw_typeref)?;
        if builtin_type_id_by_name(&ns, &name).is_some() {
            return Ok(None);
        }
        let full = format_full_name(&ns, &name);
        if let Some(target_asm_name) = resolve_type_ref_assembly_name(metadata, raw_typeref)? {
            let key = (target_asm_name.to_ascii_lowercase(), full.clone());
            if let Some(&id) = self.by_assembly_and_full_name.get(&key) {
                return Ok(Some(id));
            }
        }
        Ok(self.by_full_name.get(&full).copied())
    }

    fn resolve_base_type_multi(
        &self,
        asm_idx: usize,
        extends: MetadataToken,
        assemblies: &[&Metadata<'_>],
    ) -> Result<(Option<TypeId>, Option<String>)> {
        if extends.is_null() {
            return Ok((None, None));
        }
        match extends.table() {
            Some(TableId::TypeDef) => {
                let scoped = scope_token(asm_idx, extends)?;
                let &base_id = self.by_token.get(&scoped).ok_or_else(|| {
                    ForgeError::metadata(
                        291,
                        format!("TypeDef extends unknown intra-assembly TypeDef {extends}"),
                    )
                })?;
                Ok((Some(base_id), None))
            }
            Some(TableId::TypeRef) => {
                let metadata = assemblies[asm_idx];
                let (ns, name) = resolve_type_ref_qualified_name(metadata, extends)?;
                if let Some(builtin) = builtin_type_id_by_name(&ns, &name) {
                    return Ok((Some(builtin), None));
                }
                if let Some(user_id) =
                    self.try_resolve_typeref_user_type(asm_idx, extends, assemblies)?
                {
                    return Ok((Some(user_id), None));
                }
                Ok((Some(TypeId::OBJECT), Some(format_full_name(&ns, &name))))
            }
            _ => Ok((Some(TypeId::OBJECT), None)),
        }
    }

    /// Canonicalizes an [`ElementType`] parsed from `assemblies[asm_idx]` so every embedded
    /// metadata token is globally scoped (and any `TypeRef` pointing to a loaded user assembly
    /// `TypeDef` is rewritten to that `TypeDef`'s canonical scoped token).
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if token scoping or `TypeRef` resolution fails.
    pub fn canonicalize_element_type(
        &self,
        asm_idx: usize,
        ty: &ElementType,
        assemblies: &[&Metadata<'_>],
    ) -> Result<ElementType> {
        match ty {
            ElementType::Class(tok) => {
                let scoped = self.canonicalize_type_token(asm_idx, *tok, assemblies)?;
                Ok(ElementType::Class(scoped))
            }
            ElementType::ValueType(tok) => {
                let scoped = self.canonicalize_type_token(asm_idx, *tok, assemblies)?;
                Ok(ElementType::ValueType(scoped))
            }
            ElementType::SzArray(inner) => Ok(ElementType::SzArray(Box::new(
                self.canonicalize_element_type(asm_idx, inner, assemblies)?,
            ))),
            ElementType::ByRef(inner) => Ok(ElementType::ByRef(Box::new(
                self.canonicalize_element_type(asm_idx, inner, assemblies)?,
            ))),
            ElementType::Ptr(inner) => Ok(ElementType::Ptr(Box::new(
                self.canonicalize_element_type(asm_idx, inner, assemblies)?,
            ))),
            ElementType::GenericInst {
                is_value_type,
                generic_type,
                type_args,
            } => {
                let scoped_generic =
                    self.canonicalize_type_token(asm_idx, *generic_type, assemblies)?;
                let mut canonical_args = Vec::with_capacity(type_args.len());
                for arg in type_args {
                    canonical_args.push(self.canonicalize_element_type(asm_idx, arg, assemblies)?);
                }
                Ok(ElementType::GenericInst {
                    is_value_type: *is_value_type,
                    generic_type: scoped_generic,
                    type_args: canonical_args,
                })
            }
            other => Ok(other.clone()),
        }
    }

    fn canonicalize_type_token(
        &self,
        asm_idx: usize,
        raw_tok: MetadataToken,
        assemblies: &[&Metadata<'_>],
    ) -> Result<MetadataToken> {
        match raw_tok.table() {
            Some(TableId::TypeDef | TableId::TypeSpec) => scope_token(asm_idx, raw_tok),
            Some(TableId::TypeRef) => {
                if let Some(user_id) =
                    self.try_resolve_typeref_user_type(asm_idx, raw_tok, assemblies)?
                    && let Some(&canonical_tok) = self
                        .by_token
                        .iter()
                        .find_map(|(tok, &id)| (id == user_id).then_some(tok))
                {
                    return Ok(canonical_tok);
                }
                scope_token(asm_idx, raw_tok)
            }
            _ => Ok(raw_tok),
        }
    }

    fn canonicalize_method_sig(
        &self,
        asm_idx: usize,
        sig: &MethodSig,
        assemblies: &[&Metadata<'_>],
    ) -> Result<MethodSig> {
        let return_type = self.canonicalize_element_type(asm_idx, &sig.return_type, assemblies)?;
        let mut params = Vec::with_capacity(sig.params.len());
        for p in &sig.params {
            params.push(self.canonicalize_element_type(asm_idx, p, assemblies)?);
        }
        Ok(MethodSig {
            calling_convention: sig.calling_convention,
            has_this: sig.has_this,
            explicit_this: sig.explicit_this,
            generic_param_count: sig.generic_param_count,
            return_type,
            params,
        })
    }

    fn resolve_scoped_type_token_opt(
        &self,
        scoped_tok: MetadataToken,
        assemblies: &[&Metadata<'_>],
    ) -> Option<TypeId> {
        match scoped_tok.table() {
            Some(TableId::TypeDef) => self.by_token.get(&scoped_tok).copied(),
            Some(TableId::TypeRef) => {
                let (asm_idx, local_tok) = unscope_token(scoped_tok, self.assembly_count);
                let md = assemblies.get(asm_idx)?;
                let (ns, name) = resolve_type_ref_qualified_name(md, local_tok).ok()?;
                builtin_type_id_by_name(&ns, &name).or_else(|| {
                    self.try_resolve_typeref_user_type(asm_idx, local_tok, assemblies)
                        .ok()
                        .flatten()
                })
            }
            _ => None,
        }
    }

    /// Returns all registered [`TypeDescriptor`]s (built-ins followed by assembly types).
    pub fn types(&self) -> &[TypeDescriptor] {
        &self.types
    }

    /// Returns the [`TypeDescriptor`] for `id`.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] in [`forge_foundation::ErrorDomain::Runtime`] if `id` is
    /// not registered in this table.
    pub fn get(&self, id: TypeId) -> Result<&TypeDescriptor> {
        let &idx = self
            .by_id
            .get(&id)
            .ok_or_else(|| ForgeError::runtime(546, format!("unknown runtime TypeId {id}")))?;
        self.types
            .get(idx)
            .ok_or_else(|| ForgeError::runtime(546, format!("corrupt TypeTable index for {id}")))
    }

    /// Resolves an intra-assembly `TypeDef` token (`0x02xxxxxx`) to its [`TypeDescriptor`].
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if `token` does not identify a loaded `TypeDef`.
    pub fn resolve_type_def(&self, token: MetadataToken) -> Result<&TypeDescriptor> {
        let &id = self
            .by_token
            .get(&token)
            .ok_or_else(|| ForgeError::runtime(546, format!("unresolved TypeDef token {token}")))?;
        self.get(id)
    }

    /// Resolves a `TypeDef` or known `TypeRef` token (`System.Object`, `System.String`,
    /// `System.Array`, core exception types, delegates, primitive value types, or
    /// intra-assembly full name) to its runtime [`TypeId`].
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if `token` cannot be resolved to a known type.
    pub fn resolve_type_token(
        &self,
        token: MetadataToken,
        metadata: &Metadata<'_>,
    ) -> Result<TypeId> {
        self.resolve_type_token_in_assemblies(0, token, &[metadata])
    }

    /// Resolves a local `TypeDef` or `TypeRef` token from `assemblies[asm_idx]` to its
    /// runtime [`TypeId`] across all loaded user assemblies and built-ins.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if `token` cannot be resolved to a known type.
    pub fn resolve_type_token_in_assemblies(
        &self,
        asm_idx: usize,
        token: MetadataToken,
        assemblies: &[&Metadata<'_>],
    ) -> Result<TypeId> {
        let scoped = scope_token(asm_idx, token)?;
        self.resolve_scoped_type_token(scoped, assemblies)
    }

    /// Resolves an already-scoped `TypeDef` or `TypeRef` token to its runtime [`TypeId`].
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if `scoped_token` cannot be resolved to a known type.
    pub fn resolve_scoped_type_token(
        &self,
        scoped_token: MetadataToken,
        assemblies: &[&Metadata<'_>],
    ) -> Result<TypeId> {
        match scoped_token.table() {
            Some(TableId::TypeDef) => self.by_token.get(&scoped_token).copied().ok_or_else(|| {
                ForgeError::runtime(546, format!("unresolved TypeDef token {scoped_token}"))
            }),
            Some(TableId::TypeRef) => {
                let (asm_idx, local_tok) = unscope_token(scoped_token, self.assembly_count);
                let metadata = assemblies.get(asm_idx).ok_or_else(|| {
                    ForgeError::runtime(
                        546,
                        format!(
                            "assembly index {asm_idx} out of bounds for TypeRef {scoped_token}"
                        ),
                    )
                })?;
                let (ns, name) = resolve_type_ref_qualified_name(metadata, local_tok)?;
                if let Some(builtin) = builtin_type_id_by_name(&ns, &name) {
                    return Ok(builtin);
                }
                if let Some(user_id) =
                    self.try_resolve_typeref_user_type(asm_idx, local_tok, assemblies)?
                {
                    return Ok(user_id);
                }
                let full = format_full_name(&ns, &name);
                Err(ForgeError::runtime(
                    546,
                    format!("unsupported or unresolved external TypeRef `{full}`"),
                )
                .with_context(format!("token={scoped_token}")))
            }
            _ => Err(ForgeError::runtime(
                546,
                format!("unsupported type metadata token {scoped_token}"),
            )),
        }
    }

    /// Resolves a `TypeDef`, `TypeRef`, or `TypeSpec` token into a substituted [`ElementType`]
    /// using the active generic `type_args` and `method_args`.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if the metadata token or `TypeSpec` signature is malformed.
    pub fn resolve_type_token_to_element_type(
        &self,
        token: MetadataToken,
        metadata: &Metadata<'_>,
        type_args: &[ElementType],
        method_args: &[ElementType],
    ) -> Result<ElementType> {
        self.resolve_type_token_to_element_type_in_assemblies(
            0,
            token,
            &[metadata],
            type_args,
            method_args,
        )
    }

    /// Resolves a local `TypeDef`, `TypeRef`, or `TypeSpec` token from `assemblies[asm_idx]`
    /// into a canonicalized, substituted [`ElementType`].
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if the metadata token or `TypeSpec` signature is malformed.
    pub fn resolve_type_token_to_element_type_in_assemblies(
        &self,
        asm_idx: usize,
        token: MetadataToken,
        assemblies: &[&Metadata<'_>],
        type_args: &[ElementType],
        method_args: &[ElementType],
    ) -> Result<ElementType> {
        let metadata = assemblies.get(asm_idx).ok_or_else(|| {
            ForgeError::runtime(546, format!("assembly index {asm_idx} out of bounds"))
        })?;
        match token.table() {
            Some(TableId::TypeDef) => {
                let scoped = scope_token(asm_idx, token)?;
                if let Some(&id) = self.by_token.get(&scoped)
                    && self.get(id).is_ok_and(|d| {
                        d.base_type == Some(TypeId::VALUE_TYPE) || d.base_type == Some(TypeId::ENUM)
                    })
                {
                    Ok(ElementType::ValueType(scoped))
                } else {
                    Ok(ElementType::Class(scoped))
                }
            }
            Some(TableId::TypeRef) => {
                let (ns, name) = resolve_type_ref_qualified_name(metadata, token)?;
                Ok(match (ns.as_str(), name.as_str()) {
                    ("System", "Void") => ElementType::Void,
                    ("System", "Boolean") => ElementType::Boolean,
                    ("System", "Char") => ElementType::Char,
                    ("System", "SByte") => ElementType::I1,
                    ("System", "Byte") => ElementType::U1,
                    ("System", "Int16") => ElementType::I2,
                    ("System", "UInt16") => ElementType::U2,
                    ("System", "Int32") => ElementType::I4,
                    ("System", "UInt32") => ElementType::U4,
                    ("System", "Int64") => ElementType::I8,
                    ("System", "UInt64") => ElementType::U8,
                    ("System", "Single") => ElementType::R4,
                    ("System", "Double") => ElementType::R8,
                    ("System", "IntPtr") => ElementType::IntPtr,
                    ("System", "UIntPtr") => ElementType::UIntPtr,
                    ("System", "String") => ElementType::String,
                    ("System", "Object") => ElementType::Object,
                    (ns_s, name_s) => {
                        if let Some(id) = builtin_type_id_by_name(ns_s, name_s) {
                            let scoped = scope_token(asm_idx, token)?;
                            if self.get(id).is_ok_and(|d| {
                                d.base_type == Some(TypeId::VALUE_TYPE)
                                    || d.base_type == Some(TypeId::ENUM)
                            }) {
                                ElementType::ValueType(scoped)
                            } else {
                                ElementType::Class(scoped)
                            }
                        } else if let Some(user_id) =
                            self.try_resolve_typeref_user_type(asm_idx, token, assemblies)?
                        {
                            let canonical_tok = self
                                .get(user_id)
                                .ok()
                                .and_then(|d| d.token)
                                .unwrap_or(scope_token(asm_idx, token)?);
                            if self.get(user_id).is_ok_and(|d| {
                                d.base_type == Some(TypeId::VALUE_TYPE)
                                    || d.base_type == Some(TypeId::ENUM)
                            }) {
                                ElementType::ValueType(canonical_tok)
                            } else {
                                ElementType::Class(canonical_tok)
                            }
                        } else {
                            ElementType::Class(scope_token(asm_idx, token)?)
                        }
                    }
                })
            }
            Some(TableId::TypeSpec) => {
                let row = metadata.type_spec(token.row_index())?;
                let parsed = TypeSpecSig::parse(row.signature)?;
                let canonical =
                    self.canonicalize_element_type(asm_idx, &parsed.element_type, assemblies)?;
                substitute_element_type(&canonical, type_args, method_args)
            }
            _ => Err(ForgeError::runtime(
                546,
                format!("unsupported type metadata token {token}"),
            )),
        }
    }

    /// Resolves a `TypeDef`, `TypeRef`, or `TypeSpec` token to a concrete runtime [`TypeId`],
    /// instantiating closed generic types on demand when encountering `GenericInst`.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if the token or generic arguments cannot be resolved.
    pub fn resolve_type_token_in_context(
        &mut self,
        token: MetadataToken,
        metadata: &Metadata<'_>,
        type_args: &[ElementType],
        method_args: &[ElementType],
    ) -> Result<TypeId> {
        self.resolve_type_token_in_context_in_assemblies(
            0,
            token,
            &[metadata],
            type_args,
            method_args,
        )
    }

    /// Resolves a local `TypeDef`, `TypeRef`, or `TypeSpec` token from `assemblies[asm_idx]`
    /// to a concrete runtime [`TypeId`], instantiating closed generic types on demand.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if the token or generic arguments cannot be resolved.
    pub fn resolve_type_token_in_context_in_assemblies(
        &mut self,
        asm_idx: usize,
        token: MetadataToken,
        assemblies: &[&Metadata<'_>],
        type_args: &[ElementType],
        method_args: &[ElementType],
    ) -> Result<TypeId> {
        match token.table() {
            Some(TableId::TypeDef | TableId::TypeRef) => {
                self.resolve_type_token_in_assemblies(asm_idx, token, assemblies)
            }
            Some(TableId::TypeSpec) => {
                let elem = self.resolve_type_token_to_element_type_in_assemblies(
                    asm_idx,
                    token,
                    assemblies,
                    type_args,
                    method_args,
                )?;
                self.resolve_element_type_to_type_id_in_assemblies(&elem, assemblies)
            }
            _ => Err(ForgeError::runtime(
                546,
                format!("unsupported type metadata token {token}"),
            )),
        }
    }

    /// Resolves a concrete (already substituted) [`ElementType`] to its runtime [`TypeId`],
    /// instantiating closed generic types on demand.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if `ty` contains an unresolved open generic parameter or
    /// unknown external type.
    pub fn resolve_element_type_to_type_id(
        &mut self,
        ty: &ElementType,
        metadata: &Metadata<'_>,
    ) -> Result<TypeId> {
        self.resolve_element_type_to_type_id_in_assemblies(ty, &[metadata])
    }

    /// Resolves a concrete canonicalized [`ElementType`] to its runtime [`TypeId`] across
    /// all loaded `assemblies`.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if `ty` contains an unresolved open generic parameter or
    /// unknown external type.
    pub fn resolve_element_type_to_type_id_in_assemblies(
        &mut self,
        ty: &ElementType,
        assemblies: &[&Metadata<'_>],
    ) -> Result<TypeId> {
        match ty {
            ElementType::Boolean => Ok(TypeId::BOOLEAN),
            ElementType::Char => Ok(TypeId::CHAR),
            ElementType::I1 => Ok(TypeId::SBYTE),
            ElementType::U1 => Ok(TypeId::BYTE),
            ElementType::I2 => Ok(TypeId::INT16),
            ElementType::U2 => Ok(TypeId::UINT16),
            ElementType::I4 => Ok(TypeId::INT32),
            ElementType::U4 => Ok(TypeId::UINT32),
            ElementType::I8 => Ok(TypeId::INT64),
            ElementType::U8 => Ok(TypeId::UINT64),
            ElementType::R4 => Ok(TypeId::SINGLE),
            ElementType::R8 => Ok(TypeId::DOUBLE),
            ElementType::IntPtr => Ok(TypeId::INT_PTR),
            ElementType::UIntPtr => Ok(TypeId::UINT_PTR),
            ElementType::String => Ok(TypeId::STRING),
            ElementType::Object => Ok(TypeId::OBJECT),
            ElementType::SzArray(_) => Ok(TypeId::ARRAY),
            ElementType::Class(tok) | ElementType::ValueType(tok) => {
                self.resolve_scoped_type_token(*tok, assemblies)
            }
            ElementType::GenericInst {
                generic_type,
                type_args,
                ..
            } => self.instantiate_generic_type_in_assemblies(
                *generic_type,
                type_args.clone(),
                assemblies,
            ),
            other => Err(ForgeError::runtime(
                546,
                format!("cannot resolve ElementType {other:?} to a concrete runtime TypeId"),
            )),
        }
    }

    /// Returns (or instantiates and caches) the concrete closed generic [`TypeId`] for
    /// `generic_def_token` specialized with `type_args`.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if `generic_def_token` is not a known generic type definition
    /// or field type substitution fails.
    pub fn instantiate_generic_type(
        &mut self,
        generic_def_token: MetadataToken,
        type_args: Vec<ElementType>,
        metadata: &Metadata<'_>,
    ) -> Result<TypeId> {
        self.instantiate_generic_type_in_assemblies(generic_def_token, type_args, &[metadata])
    }

    /// Multi-assembly variant of [`Self::instantiate_generic_type`] taking an already-scoped
    /// `generic_def_token` and canonicalized `type_args`.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if `generic_def_token` is not a known generic type definition
    /// or field type substitution fails.
    #[allow(clippy::too_many_lines)]
    pub fn instantiate_generic_type_in_assemblies(
        &mut self,
        generic_def_token: MetadataToken,
        type_args: Vec<ElementType>,
        assemblies: &[&Metadata<'_>],
    ) -> Result<TypeId> {
        // Support built-in external generic delegates (`System.Action*` / `System.Func*`) as well.
        if generic_def_token.table() == Some(TableId::TypeRef) {
            let (asm_idx, local_tok) = unscope_token(generic_def_token, self.assembly_count);
            if let Some(metadata) = assemblies.get(asm_idx) {
                let tr = metadata.type_ref(local_tok.row_index())?;
                if tr.type_namespace == "System"
                    && (tr.type_name.starts_with("Action`") || tr.type_name.starts_with("Func`"))
                {
                    let key = (TypeId::MULTICAST_DELEGATE, type_args.clone());
                    if let Some(&existing) = self.generic_instantiations.get(&key) {
                        return Ok(existing);
                    }
                    let id = self.alloc_type_id()?;
                    let formatted_args = format_type_arg_list_multi(&type_args, self, assemblies);
                    let full_name = format!("System.{}[{formatted_args}]", tr.type_name);
                    let desc = TypeDescriptor {
                        id,
                        token: None,
                        assembly_index: 0,
                        assembly_name: String::from("System.Runtime"),
                        namespace: String::from("System"),
                        name: tr.type_name.to_owned(),
                        full_name: full_name.clone(),
                        flags: 0x0000_0101,
                        base_type: Some(TypeId::MULTICAST_DELEGATE),
                        external_base: None,
                        instance_fields: FieldLayout::new(),
                        static_fields: Vec::new(),
                        methods: Vec::new(),
                        vtable: VTable::system_object(),
                        interfaces: Vec::new(),
                        interface_dispatch: HashMap::new(),
                        cctor: None,
                        generic_def: Some(TypeId::MULTICAST_DELEGATE),
                        generic_type_args: type_args,
                        enum_underlying_type: None,
                        enum_members: Vec::new(),
                        is_flags_enum: false,
                    };
                    let idx = self.types.len();
                    self.types.push(desc);
                    self.by_id.insert(id, idx);
                    self.by_full_name.entry(full_name).or_insert(id);
                    self.generic_instantiations.insert(key, id);
                    return Ok(id);
                }
            }
        }

        let def_id = self.resolve_scoped_type_token(generic_def_token, assemblies)?;
        self.instantiate_generic_type_by_id_in_assemblies(def_id, type_args, assemblies)
    }

    /// Returns (or instantiates and caches) the concrete closed generic [`TypeId`] for an
    /// already-resolved open generic [`TypeId`] (for example [`TypeId::TASK_OF_T`])
    /// specialized with `type_args`.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if `def_id` is unknown or field type substitution fails.
    pub fn instantiate_generic_type_by_id(
        &mut self,
        def_id: TypeId,
        type_args: Vec<ElementType>,
        metadata: &Metadata<'_>,
    ) -> Result<TypeId> {
        self.instantiate_generic_type_by_id_in_assemblies(def_id, type_args, &[metadata])
    }

    /// Multi-assembly variant of [`Self::instantiate_generic_type_by_id`].
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if `def_id` is unknown or field type substitution fails.
    pub fn instantiate_generic_type_by_id_in_assemblies(
        &mut self,
        def_id: TypeId,
        type_args: Vec<ElementType>,
        assemblies: &[&Metadata<'_>],
    ) -> Result<TypeId> {
        let key = (def_id, type_args.clone());
        if let Some(&existing) = self.generic_instantiations.get(&key) {
            return Ok(existing);
        }

        let template = self.get(def_id)?.clone();
        let new_id = self.alloc_type_id()?;

        let mut substituted_instance_fields = FieldLayout::new();
        for field in template.instance_fields.fields() {
            let field_type = substitute_element_type(&field.field_type, &type_args, &[])?;
            let default_value = default_value_for_element_type(&field_type);
            substituted_instance_fields.push(FieldDescriptor {
                token: field.token,
                owner_type_id: new_id,
                name: field.name.clone(),
                flags: field.flags,
                is_static: false,
                slot_index: field.slot_index,
                field_type,
                default_value,
            });
        }

        let mut substituted_static_fields = Vec::with_capacity(template.static_fields.len());
        for field in &template.static_fields {
            let field_type = substitute_element_type(&field.field_type, &type_args, &[])?;
            let default_value = default_value_for_element_type(&field_type);
            substituted_static_fields.push(FieldDescriptor {
                token: field.token,
                owner_type_id: new_id,
                name: field.name.clone(),
                flags: field.flags,
                is_static: true,
                slot_index: field.slot_index,
                field_type,
                default_value,
            });
        }

        let formatted_args = format_type_arg_list_multi(&type_args, self, assemblies);
        let full_name = format!("{}[{formatted_args}]", template.full_name);

        let desc = TypeDescriptor {
            id: new_id,
            token: template.token,
            assembly_index: template.assembly_index,
            assembly_name: template.assembly_name,
            namespace: template.namespace,
            name: template.name,
            full_name: full_name.clone(),
            flags: template.flags,
            base_type: template.base_type,
            external_base: template.external_base,
            instance_fields: substituted_instance_fields,
            static_fields: substituted_static_fields,
            methods: template.methods,
            vtable: template.vtable,
            interfaces: template.interfaces,
            interface_dispatch: template.interface_dispatch,
            cctor: template.cctor,
            generic_def: Some(def_id),
            generic_type_args: type_args,
            enum_underlying_type: template.enum_underlying_type,
            enum_members: template.enum_members,
            is_flags_enum: template.is_flags_enum,
        };

        let idx = self.types.len();
        self.types.push(desc);
        self.by_id.insert(new_id, idx);
        self.by_full_name.entry(full_name).or_insert(new_id);
        self.generic_instantiations.insert(key, new_id);
        Ok(new_id)
    }

    /// Finds a declared `MethodDef` token on `type_id` (walking its inheritance chain if
    /// needed) matching `name` and signature `sig`.
    pub fn find_method_on_type(
        &self,
        type_id: TypeId,
        name: &str,
        sig: &MethodSig,
    ) -> Option<MetadataToken> {
        let mut cursor = Some(type_id);
        let mut steps = 0usize;
        while let Some(cur) = cursor {
            if steps > self.types.len() {
                break;
            }
            steps += 1;
            let desc = self.get(cur).ok()?;
            // Prefer exact signature match first.
            if let Some(m) = desc.methods.iter().find(|m| {
                m.name == name
                    && m.signature.has_this == sig.has_this
                    && m.signature.generic_param_count == sig.generic_param_count
                    && m.signature.params == sig.params
                    && m.signature.return_type == sig.return_type
            }) {
                return Some(m.token);
            }
            // Fallback: match by name, calling convention, generic arity, and parameter count.
            if let Some(m) = desc.methods.iter().find(|m| {
                m.name == name
                    && m.signature.has_this == sig.has_this
                    && m.signature.generic_param_count == sig.generic_param_count
                    && m.signature.params.len() == sig.params.len()
            }) {
                return Some(m.token);
            }
            cursor = desc.base_type;
        }
        None
    }

    fn alloc_type_id(&mut self) -> Result<TypeId> {
        let raw = self.next_type_id;
        self.next_type_id = raw.checked_add(1).ok_or_else(|| {
            ForgeError::runtime(546, "TypeId space exhausted while registering types")
        })?;
        Ok(TypeId::from_raw(raw))
    }

    /// Finds a type descriptor by its fully qualified name (`"Namespace.Type"`).
    pub fn find_by_full_name(&self, full_name: &str) -> Option<&TypeDescriptor> {
        let &id = self.by_full_name.get(full_name)?;
        self.get(id).ok()
    }

    /// Resolves a `Field` metadata token (`0x04xxxxxx`) to its [`FieldDescriptor`].
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] in [`forge_foundation::ErrorDomain::Runtime`] if `token` is
    /// not a known runtime field in this assembly.
    pub fn field_by_token(&self, token: MetadataToken) -> Result<&FieldDescriptor> {
        self.fields_by_token.get(&token).ok_or_else(|| {
            ForgeError::runtime(547, format!("unresolved Field metadata token {token}"))
        })
    }

    /// Returns the [`MethodDescriptor`] for an intra-assembly `MethodDef` token.
    pub fn method_descriptor(&self, token: MetadataToken) -> Option<&MethodDescriptor> {
        self.methods_by_token.get(&token)
    }

    /// Returns the owning [`TypeId`] for an intra-assembly `MethodDef` token.
    pub fn method_owner(&self, token: MetadataToken) -> Option<TypeId> {
        self.methods_by_token.get(&token).map(|m| m.owner_type_id)
    }

    /// Returns the assigned [`VTable`] slot index if `method_token` is a virtual method.
    pub fn vtable_slot_for_method(&self, method_token: MetadataToken) -> Option<usize> {
        self.methods_by_token
            .get(&method_token)
            .and_then(|m| m.vtable_slot)
    }

    /// Dispatches a `callvirt` targeting `declared_method` on a receiver whose dynamic runtime
    /// type is `runtime_type`.
    ///
    /// Supports both single-inheritance `VTable` dispatch and polymorphic interface dispatch
    /// (when `declared_method` is declared on an interface type). If `declared_method` is
    /// non-virtual (for example Roslyn emitting `callvirt` for a non-virtual instance method
    /// to enforce a null check), returns `VTableTarget::MethodDef(declared_method)`.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if `runtime_type` is unknown, does not implement the target
    /// interface method, or the virtual slot is missing.
    pub fn resolve_virtual_call(
        &self,
        runtime_type: TypeId,
        declared_method: MetadataToken,
    ) -> Result<VTableTarget> {
        if let Some(owner_id) = self.method_owner(declared_method)
            && let Ok(owner_desc) = self.get(owner_id)
            && owner_desc.is_interface()
        {
            let desc = self.get(runtime_type)?;
            return desc
                .interface_dispatch
                .get(&declared_method)
                .copied()
                .ok_or_else(|| {
                    ForgeError::runtime(
                        548,
                        format!(
                            "runtime type `{}` does not implement interface method `{}` ({declared_method})",
                            desc.full_name, owner_desc.full_name
                        ),
                    )
                    .with_context(format!("declared_method={declared_method}"))
                });
        }

        let Some(slot_index) = self.vtable_slot_for_method(declared_method) else {
            return Ok(VTableTarget::MethodDef(declared_method));
        };
        let desc = self.get(runtime_type)?;
        let slot = desc.vtable.get(slot_index).ok_or_else(|| {
            ForgeError::runtime(
                548,
                format!(
                    "VTable slot {slot_index} out of bounds for runtime type `{}`",
                    desc.full_name
                ),
            )
            .with_context(format!("declared_method={declared_method}"))
        })?;
        Ok(slot.target)
    }

    /// Dispatches a virtual `System.Object` method (`ToString`, `Equals`, `GetHashCode`) on
    /// a receiver with dynamic runtime type `runtime_type`.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if `runtime_type` is unknown or its `VTable` lacks the slot.
    pub fn resolve_object_virtual(
        &self,
        runtime_type: TypeId,
        intrinsic: ObjectIntrinsic,
    ) -> Result<VTableTarget> {
        let desc = self.get(runtime_type)?;
        let slot_index = intrinsic.vtable_slot();
        let slot = desc.vtable.get(slot_index).ok_or_else(|| {
            ForgeError::runtime(
                548,
                format!(
                    "System.Object VTable slot {slot_index} missing on runtime type `{}`",
                    desc.full_name
                ),
            )
        })?;
        Ok(slot.target)
    }

    /// Returns `true` if `runtime_type` is identical to or inherits from `target_type`.
    pub fn is_subtype_of(&self, runtime_type: TypeId, target_type: TypeId) -> bool {
        if runtime_type == target_type || target_type == TypeId::OBJECT {
            return true;
        }
        let mut cursor = Some(runtime_type);
        let mut steps = 0usize;
        while let Some(cur) = cursor {
            if cur == target_type {
                return true;
            }
            if steps > self.types.len() {
                break;
            }
            steps += 1;
            cursor = self.get(cur).ok().and_then(|d| d.base_type);
        }
        false
    }

    /// Returns `true` if a value of runtime type `source` is assignable to `target`,
    /// covering exact identity, class single-inheritance, and implemented/inherited
    /// interfaces (`isinst` / `castclass` / array covariance / exception catch matching).
    #[allow(clippy::too_many_lines)]
    pub fn is_assignable_to(&self, source: TypeId, target: TypeId) -> bool {
        if self.is_subtype_of(source, target) {
            return true;
        }
        let target_def = self
            .get(target)
            .ok()
            .and_then(|d| d.generic_def)
            .unwrap_or(target);
        let source_def = self
            .get(source)
            .ok()
            .and_then(|d| d.generic_def)
            .unwrap_or(source);

        // Built-in collection / enumerator / sequence interface assignability.
        let builtin_match = match source_def {
            TypeId::ARRAY
            | TypeId::LIST
            | TypeId::IMMUTABLE_ARRAY_OF_T
            | TypeId::IMMUTABLE_ARRAY_BUILDER
            | TypeId::IMMUTABLE_LIST_OF_T
            | TypeId::IMMUTABLE_LIST_BUILDER
            | TypeId::ARRAY_SEGMENT_OF_T
            | TypeId::REGEX_MATCH_COLLECTION
            | TypeId::REGEX_GROUP_COLLECTION => matches!(
                target_def,
                TypeId::IENUMERABLE
                    | TypeId::IENUMERABLE_OF_T
                    | TypeId::ICOLLECTION_OF_T
                    | TypeId::ILIST_OF_T
                    | TypeId::IREADONLY_COLLECTION_OF_T
                    | TypeId::IREADONLY_LIST_OF_T
            ),
            TypeId::STRING => matches!(target_def, TypeId::IENUMERABLE | TypeId::IENUMERABLE_OF_T),
            TypeId::DICTIONARY
            | TypeId::CONCURRENT_DICTIONARY
            | TypeId::IMMUTABLE_DICTIONARY_OF_KV
            | TypeId::IMMUTABLE_DICTIONARY_BUILDER
            | TypeId::HASH_SET
            | TypeId::DICTIONARY_KEY_COLLECTION
            | TypeId::DICTIONARY_VALUE_COLLECTION
            | TypeId::SORTED_DICTIONARY
            | TypeId::SORTED_DICTIONARY_KEY_COLLECTION
            | TypeId::SORTED_DICTIONARY_VALUE_COLLECTION
            | TypeId::SORTED_SET
            | TypeId::LINKED_LIST
            | TypeId::ORDERED_DICTIONARY
            | TypeId::ORDERED_DICTIONARY_KEY_COLLECTION
            | TypeId::ORDERED_DICTIONARY_VALUE_COLLECTION
            | TypeId::FROZEN_DICTIONARY
            | TypeId::FROZEN_SET => matches!(
                target_def,
                TypeId::IENUMERABLE
                    | TypeId::IENUMERABLE_OF_T
                    | TypeId::ICOLLECTION_OF_T
                    | TypeId::IREADONLY_COLLECTION_OF_T
            ),
            TypeId::QUEUE | TypeId::STACK | TypeId::CONCURRENT_QUEUE | TypeId::CONCURRENT_BAG => {
                matches!(
                    target_def,
                    TypeId::IENUMERABLE
                        | TypeId::IENUMERABLE_OF_T
                        | TypeId::IREADONLY_COLLECTION_OF_T
                )
            }
            TypeId::BLOCKING_COLLECTION => matches!(
                target_def,
                TypeId::IENUMERABLE
                    | TypeId::IENUMERABLE_OF_T
                    | TypeId::IREADONLY_COLLECTION_OF_T
                    | TypeId::IDISPOSABLE
            ),
            TypeId::BLOCKING_COLLECTION_CONSUMING_ENUMERABLE => {
                matches!(target_def, TypeId::IENUMERABLE | TypeId::IENUMERABLE_OF_T)
            }
            TypeId::LINQ_SEQUENCE | TypeId::IORDERED_ENUMERABLE_OF_T => matches!(
                target_def,
                TypeId::IENUMERABLE | TypeId::IENUMERABLE_OF_T | TypeId::IORDERED_ENUMERABLE_OF_T
            ),
            TypeId::LIST_ENUMERATOR
            | TypeId::IMMUTABLE_ARRAY_ENUMERATOR
            | TypeId::IMMUTABLE_LIST_ENUMERATOR
            | TypeId::IMMUTABLE_DICTIONARY_ENUMERATOR
            | TypeId::HASH_SET_ENUMERATOR
            | TypeId::QUEUE_ENUMERATOR
            | TypeId::STACK_ENUMERATOR
            | TypeId::DICTIONARY_ENUMERATOR
            | TypeId::DICTIONARY_KEY_COLLECTION_ENUMERATOR
            | TypeId::DICTIONARY_VALUE_COLLECTION_ENUMERATOR
            | TypeId::SORTED_DICTIONARY_ENUMERATOR
            | TypeId::SORTED_DICTIONARY_KEY_COLLECTION_ENUMERATOR
            | TypeId::SORTED_DICTIONARY_VALUE_COLLECTION_ENUMERATOR
            | TypeId::SORTED_SET_ENUMERATOR
            | TypeId::LINKED_LIST_ENUMERATOR
            | TypeId::ORDERED_DICTIONARY_ENUMERATOR
            | TypeId::ORDERED_DICTIONARY_KEY_COLLECTION_ENUMERATOR
            | TypeId::ORDERED_DICTIONARY_VALUE_COLLECTION_ENUMERATOR
            | TypeId::FROZEN_DICTIONARY_ENUMERATOR
            | TypeId::FROZEN_SET_ENUMERATOR
            | TypeId::CHAR_ENUMERATOR
            | TypeId::BLOCKING_COLLECTION_CONSUMING_ENUMERATOR
            | TypeId::LINQ_ENUMERATOR => matches!(
                target_def,
                TypeId::IENUMERATOR | TypeId::IENUMERATOR_OF_T | TypeId::IDISPOSABLE
            ),
            TypeId::HTTP_CLIENT
            | TypeId::HTTP_RESPONSE_MESSAGE
            | TypeId::HTTP_CONTENT
            | TypeId::JSON_CONTENT
            | TypeId::STRING_CONTENT
            | TypeId::STREAM
            | TypeId::MEMORY_STREAM
            | TypeId::FILE_STREAM
            | TypeId::NETWORK_STREAM
            | TypeId::GZIP_STREAM
            | TypeId::DEFLATE_STREAM
            | TypeId::ZIP_ARCHIVE
            | TypeId::ZIP_ENTRY_STREAM
            | TypeId::TEXT_READER
            | TypeId::STREAM_READER
            | TypeId::TEXT_WRITER
            | TypeId::STREAM_WRITER
            | TypeId::BINARY_READER
            | TypeId::BINARY_WRITER
            | TypeId::TCP_LISTENER
            | TypeId::TCP_CLIENT
            | TypeId::JSON_DOCUMENT
            | TypeId::UTF8_JSON_WRITER
            | TypeId::HASH_ALGORITHM
            | TypeId::KEYED_HASH_ALGORITHM
            | TypeId::HMAC
            | TypeId::SHA256
            | TypeId::SHA384
            | TypeId::SHA512
            | TypeId::HMAC_SHA256
            | TypeId::HMAC_SHA384
            | TypeId::HMAC_SHA512
            | TypeId::AES_GCM
            | TypeId::CHACHA20_POLY1305
            | TypeId::READER_WRITER_LOCK_SLIM
            | TypeId::COUNTDOWN_EVENT
            | TypeId::RANDOM_NUMBER_GENERATOR
            | TypeId::PERIODIC_TIMER
            | TypeId::ACTIVITY_SOURCE
            | TypeId::ACTIVITY
            | TypeId::ACTIVITY_LISTENER
            | TypeId::METER
            | TypeId::METER_LISTENER
            | TypeId::WEB_SOCKET
            | TypeId::CLIENT_WEB_SOCKET => target_def == TypeId::IDISPOSABLE,
            TypeId::JSON_ARRAY_ENUMERATOR
            | TypeId::JSON_OBJECT_ENUMERATOR
            | TypeId::STRING_RUNE_ENUMERATOR => matches!(
                target_def,
                TypeId::IENUMERABLE
                    | TypeId::IENUMERABLE_OF_T
                    | TypeId::IENUMERATOR
                    | TypeId::IENUMERATOR_OF_T
                    | TypeId::IDISPOSABLE
            ),
            TypeId::JSON_OBJECT => matches!(
                target_def,
                TypeId::IENUMERABLE | TypeId::IENUMERABLE_OF_T | TypeId::ICOLLECTION_OF_T
            ),
            TypeId::JSON_ARRAY => matches!(
                target_def,
                TypeId::IENUMERABLE
                    | TypeId::IENUMERABLE_OF_T
                    | TypeId::ICOLLECTION_OF_T
                    | TypeId::ILIST_OF_T
                    | TypeId::IREADONLY_COLLECTION_OF_T
                    | TypeId::IREADONLY_LIST_OF_T
            ),
            TypeId::PIPE_WRITER => target_def == TypeId::IBUFFER_WRITER_OF_T,
            TypeId::STRING_COMPARER => matches!(
                target_def,
                TypeId::IEQUALITY_COMPARER_OF_T | TypeId::ICOMPARER_OF_T
            ),
            TypeId::COMPARER_OF_T => target_def == TypeId::ICOMPARER_OF_T,
            _ => false,
        };
        if builtin_match {
            return true;
        }

        if let Ok(desc) = self.get(source)
            && (desc.interfaces.contains(&target) || desc.interfaces.contains(&target_def))
        {
            return true;
        }
        false
    }

    /// Returns the symbolic members `(name, raw_value)` of an enum type sorted in `.NET`
    /// `Enum.GetNames` / `Enum.GetValues` order (ascending unsigned bit-width value, preserving
    /// declaration order for ties).
    pub fn enum_sorted_members(&self, type_id: TypeId) -> Vec<(&str, i64)> {
        let Ok(desc) = self.get(type_id) else {
            return Vec::new();
        };
        let underlying = desc
            .enum_underlying_type
            .as_ref()
            .unwrap_or(&ElementType::I4);
        let mut indexed: Vec<(u64, usize, &str, i64)> = desc
            .enum_members
            .iter()
            .enumerate()
            .map(|(i, (name, val))| {
                (
                    enum_to_unsigned_bits(*val, underlying),
                    i,
                    name.as_str(),
                    *val,
                )
            })
            .collect();
        indexed.sort_by_key(|&(uval, i, _, _)| (uval, i));
        indexed
            .into_iter()
            .map(|(_, _, name, val)| (name, val))
            .collect()
    }

    /// Returns the exact symbolic member name for `raw_value` on enum `type_id`, or `None` if
    /// no declared enum member has that exact value.
    pub fn enum_member_name(&self, type_id: TypeId, raw_value: i64) -> Option<&str> {
        let desc = self.get(type_id).ok()?;
        let underlying = desc
            .enum_underlying_type
            .as_ref()
            .unwrap_or(&ElementType::I4);
        let needle = enum_to_unsigned_bits(raw_value, underlying);
        desc.enum_members
            .iter()
            .find(|(_, v)| enum_to_unsigned_bits(*v, underlying) == needle)
            .map(|(name, _)| name.as_str())
    }

    /// Returns `true` if `raw_value` matches a declared enum member on `type_id`.
    pub fn is_enum_value_defined(&self, type_id: TypeId, raw_value: i64) -> bool {
        self.enum_member_name(type_id, raw_value).is_some()
    }

    /// Formats `raw_value` for enum `type_id` using `.NET 10` `Enum.ToString()` semantics
    /// (symbolic name, `[Flags]` comma-separated combinations, or decimal integer fallback).
    pub fn format_enum_value(&self, type_id: TypeId, raw_value: i64) -> String {
        self.format_enum_value_with_spec(type_id, raw_value, None)
    }

    /// Formats `raw_value` for enum `type_id` honoring optional `.NET` enum format specifiers
    /// (`"G"`/`"g"`, `"F"`/`"f"`, `"D"`/`"d"`, `"X"`/`"x"`).
    pub fn format_enum_value_with_spec(
        &self,
        type_id: TypeId,
        raw_value: i64,
        format: Option<&str>,
    ) -> String {
        let Ok(desc) = self.get(type_id) else {
            return raw_value.to_string();
        };
        let underlying = desc
            .enum_underlying_type
            .as_ref()
            .unwrap_or(&ElementType::I4);
        let spec = format.map_or("", str::trim);
        if spec.eq_ignore_ascii_case("D") {
            return format_enum_decimal(raw_value, underlying);
        }
        if spec.eq_ignore_ascii_case("X") {
            let bits = enum_to_unsigned_bits(raw_value, underlying);
            let width = enum_hex_width(underlying);
            return if spec == "x" {
                format!("{bits:0width$x}")
            } else {
                format!("{bits:0width$X}")
            };
        }
        let treat_as_flags = desc.is_flags_enum || spec.eq_ignore_ascii_case("F");
        if !treat_as_flags {
            if let Some(name) = self.enum_member_name(type_id, raw_value) {
                return name.to_owned();
            }
            return format_enum_decimal(raw_value, underlying);
        }

        let target = enum_to_unsigned_bits(raw_value, underlying);
        if target == 0 {
            if let Some(name) = self.enum_member_name(type_id, 0) {
                return name.to_owned();
            }
            return String::from("0");
        }

        let sorted = self.enum_sorted_members(type_id);
        let mut remaining = target;
        let mut matched: Vec<&str> = Vec::new();
        for &(name, val) in sorted.iter().rev() {
            let bits = enum_to_unsigned_bits(val, underlying);
            if bits == 0 {
                break;
            }
            if (remaining & bits) == bits {
                matched.push(name);
                remaining &= !bits;
                if remaining == 0 {
                    break;
                }
            }
        }
        if remaining == 0 && !matched.is_empty() {
            matched.reverse();
            return matched.join(", ");
        }
        format_enum_decimal(raw_value, underlying)
    }

    /// Parses a symbolic name, comma-separated `[Flags]` expression, or numeric string into
    /// the underlying integer value of enum `type_id`, matching `.NET 10` `Enum.Parse` rules.
    ///
    /// # Errors
    ///
    /// Returns [`EnumParseError`] if the input is empty, invalid, or overflows the underlying type.
    pub fn parse_enum_value(
        &self,
        type_id: TypeId,
        text: &str,
        ignore_case: bool,
    ) -> core::result::Result<i64, EnumParseError> {
        let trimmed = text.trim();
        if trimmed.is_empty() {
            return Err(EnumParseError::Empty);
        }
        let Ok(desc) = self.get(type_id) else {
            return Err(EnumParseError::InvalidValue);
        };
        let underlying = desc
            .enum_underlying_type
            .as_ref()
            .unwrap_or(&ElementType::I4);

        let mut acc: u64 = 0;
        let mut any_part = false;
        for raw_part in trimmed.split(',') {
            let part = raw_part.trim();
            if part.is_empty() {
                return Err(EnumParseError::InvalidValue);
            }
            any_part = true;
            if let Some((_, val)) = desc.enum_members.iter().find(|(name, _)| {
                if ignore_case {
                    name.eq_ignore_ascii_case(part) || name.to_lowercase() == part.to_lowercase()
                } else {
                    name == part
                }
            }) {
                acc |= enum_to_unsigned_bits(*val, underlying);
                continue;
            }
            let numeric = parse_enum_numeric_literal(part, underlying)?;
            acc |= enum_to_unsigned_bits(numeric, underlying);
        }
        if !any_part {
            return Err(EnumParseError::Empty);
        }
        Ok(enum_from_unsigned_bits(acc, underlying))
    }

    /// Returns the default-initialized instance field vector for allocating a new instance
    /// of `type_id`.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if `type_id` is unknown.
    pub fn default_instance_fields(&self, type_id: TypeId) -> Result<Vec<ManagedValue>> {
        Ok(self.get(type_id)?.instance_fields.default_values())
    }

    #[allow(clippy::too_many_lines)]
    fn register_builtins(&mut self) {
        let exception_fields = FieldLayout::from_fields(vec![FieldDescriptor {
            token: MetadataToken::NULL,
            owner_type_id: TypeId::EXCEPTION,
            name: String::from("_message"),
            flags: 0,
            is_static: false,
            slot_index: EXCEPTION_MESSAGE_FIELD_SLOT,
            field_type: ElementType::String,
            default_value: ManagedValue::Null,
        }]);

        let make_builtin =
            |id: TypeId,
             namespace: &str,
             name: &str,
             flags: u32,
             base_type: Option<TypeId>,
             instance_fields: FieldLayout| TypeDescriptor {
                id,
                token: None,
                assembly_index: 0,
                assembly_name: String::from("System.Runtime"),
                namespace: String::from(namespace),
                name: String::from(name),
                full_name: format_full_name(namespace, name),
                flags,
                base_type,
                external_base: None,
                instance_fields,
                static_fields: Vec::new(),
                methods: Vec::new(),
                vtable: VTable::system_object(),
                interfaces: Vec::new(),
                interface_dispatch: HashMap::new(),
                cctor: None,
                generic_def: None,
                generic_type_args: Vec::new(),
                enum_underlying_type: None,
                enum_members: Vec::new(),
                is_flags_enum: false,
            };

        let builtins = vec![
            make_builtin(
                TypeId::OBJECT,
                "System",
                "Object",
                0x0000_0001,
                None,
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::STRING,
                "System",
                "String",
                0x0000_0101,
                Some(TypeId::OBJECT),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::ARRAY,
                "System",
                "Array",
                0x0000_0081,
                Some(TypeId::OBJECT),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::EXCEPTION,
                "System",
                "Exception",
                0x0000_0001,
                Some(TypeId::OBJECT),
                exception_fields.clone(),
            ),
            make_builtin(
                TypeId::SYSTEM_EXCEPTION,
                "System",
                "SystemException",
                0x0000_0001,
                Some(TypeId::EXCEPTION),
                exception_fields.clone(),
            ),
            make_builtin(
                TypeId::NULL_REFERENCE_EXCEPTION,
                "System",
                "NullReferenceException",
                0x0000_0001,
                Some(TypeId::SYSTEM_EXCEPTION),
                exception_fields.clone(),
            ),
            make_builtin(
                TypeId::DIVIDE_BY_ZERO_EXCEPTION,
                "System",
                "DivideByZeroException",
                0x0000_0001,
                Some(TypeId::SYSTEM_EXCEPTION),
                exception_fields.clone(),
            ),
            make_builtin(
                TypeId::INDEX_OUT_OF_RANGE_EXCEPTION,
                "System",
                "IndexOutOfRangeException",
                0x0000_0101,
                Some(TypeId::SYSTEM_EXCEPTION),
                exception_fields.clone(),
            ),
            make_builtin(
                TypeId::INVALID_CAST_EXCEPTION,
                "System",
                "InvalidCastException",
                0x0000_0001,
                Some(TypeId::SYSTEM_EXCEPTION),
                exception_fields.clone(),
            ),
            make_builtin(
                TypeId::OVERFLOW_EXCEPTION,
                "System",
                "OverflowException",
                0x0000_0001,
                Some(TypeId::SYSTEM_EXCEPTION),
                exception_fields.clone(),
            ),
            make_builtin(
                TypeId::ARGUMENT_EXCEPTION,
                "System",
                "ArgumentException",
                0x0000_0001,
                Some(TypeId::SYSTEM_EXCEPTION),
                exception_fields.clone(),
            ),
            make_builtin(
                TypeId::ARGUMENT_NULL_EXCEPTION,
                "System",
                "ArgumentNullException",
                0x0000_0001,
                Some(TypeId::ARGUMENT_EXCEPTION),
                exception_fields.clone(),
            ),
            make_builtin(
                TypeId::ARGUMENT_OUT_OF_RANGE_EXCEPTION,
                "System",
                "ArgumentOutOfRangeException",
                0x0000_0001,
                Some(TypeId::ARGUMENT_EXCEPTION),
                exception_fields.clone(),
            ),
            make_builtin(
                TypeId::SYNCHRONIZATION_LOCK_EXCEPTION,
                "System.Threading",
                "SynchronizationLockException",
                0x0000_0001,
                Some(TypeId::SYSTEM_EXCEPTION),
                exception_fields.clone(),
            ),
            make_builtin(
                TypeId::KEY_NOT_FOUND_EXCEPTION,
                "System.Collections.Generic",
                "KeyNotFoundException",
                0x0000_0001,
                Some(TypeId::SYSTEM_EXCEPTION),
                exception_fields.clone(),
            ),
            make_builtin(
                TypeId::IO_EXCEPTION,
                "System.IO",
                "IOException",
                0x0000_0001,
                Some(TypeId::SYSTEM_EXCEPTION),
                exception_fields.clone(),
            ),
            make_builtin(
                TypeId::FILE_NOT_FOUND_EXCEPTION,
                "System.IO",
                "FileNotFoundException",
                0x0000_0001,
                Some(TypeId::IO_EXCEPTION),
                exception_fields.clone(),
            ),
            make_builtin(
                TypeId::DIRECTORY_NOT_FOUND_EXCEPTION,
                "System.IO",
                "DirectoryNotFoundException",
                0x0000_0001,
                Some(TypeId::IO_EXCEPTION),
                exception_fields.clone(),
            ),
            make_builtin(
                TypeId::DLL_NOT_FOUND_EXCEPTION,
                "System",
                "DllNotFoundException",
                0x0000_0001,
                Some(TypeId::SYSTEM_EXCEPTION),
                exception_fields.clone(),
            ),
            make_builtin(
                TypeId::ENTRY_POINT_NOT_FOUND_EXCEPTION,
                "System",
                "EntryPointNotFoundException",
                0x0000_0001,
                Some(TypeId::SYSTEM_EXCEPTION),
                exception_fields.clone(),
            ),
            make_builtin(
                TypeId::INVALID_OPERATION_EXCEPTION,
                "System",
                "InvalidOperationException",
                0x0000_0001,
                Some(TypeId::SYSTEM_EXCEPTION),
                exception_fields.clone(),
            ),
            make_builtin(
                TypeId::AGGREGATE_EXCEPTION,
                "System",
                "AggregateException",
                0x0000_0001,
                Some(TypeId::EXCEPTION),
                FieldLayout::from_fields(vec![
                    FieldDescriptor {
                        token: MetadataToken::NULL,
                        owner_type_id: TypeId::EXCEPTION,
                        name: String::from("_message"),
                        flags: 0,
                        is_static: false,
                        slot_index: EXCEPTION_MESSAGE_FIELD_SLOT,
                        field_type: ElementType::String,
                        default_value: ManagedValue::Null,
                    },
                    FieldDescriptor {
                        token: MetadataToken::NULL,
                        owner_type_id: TypeId::EXCEPTION,
                        name: String::from("_innerException"),
                        flags: 0,
                        is_static: false,
                        slot_index: 1,
                        field_type: ElementType::Object,
                        default_value: ManagedValue::Null,
                    },
                    FieldDescriptor {
                        token: MetadataToken::NULL,
                        owner_type_id: TypeId::AGGREGATE_EXCEPTION,
                        name: String::from("_innerExceptions"),
                        flags: 0,
                        is_static: false,
                        slot_index: 2,
                        field_type: ElementType::Object,
                        default_value: ManagedValue::Null,
                    },
                ]),
            ),
            make_builtin(
                TypeId::JSON_EXCEPTION,
                "System.Text.Json",
                "JsonException",
                0x0000_0001,
                Some(TypeId::EXCEPTION),
                exception_fields.clone(),
            ),
            make_builtin(
                TypeId::HTTP_REQUEST_EXCEPTION,
                "System.Net.Http",
                "HttpRequestException",
                0x0000_0001,
                Some(TypeId::EXCEPTION),
                exception_fields.clone(),
            ),
            make_builtin(
                TypeId::TARGET_INVOCATION_EXCEPTION,
                "System.Reflection",
                "TargetInvocationException",
                0x0000_0001,
                Some(TypeId::EXCEPTION),
                exception_fields.clone(),
            ),
            make_builtin(
                TypeId::NOT_SUPPORTED_EXCEPTION,
                "System",
                "NotSupportedException",
                0x0000_0001,
                Some(TypeId::SYSTEM_EXCEPTION),
                exception_fields.clone(),
            ),
            make_builtin(
                TypeId::FORMAT_EXCEPTION,
                "System",
                "FormatException",
                0x0000_0001,
                Some(TypeId::SYSTEM_EXCEPTION),
                exception_fields.clone(),
            ),
            make_builtin(
                TypeId::REGEX_PARSE_EXCEPTION,
                "System.Text.RegularExpressions",
                "RegexParseException",
                0x0000_0001,
                Some(TypeId::ARGUMENT_EXCEPTION),
                exception_fields.clone(),
            ),
            make_builtin(
                TypeId::OBJECT_DISPOSED_EXCEPTION,
                "System",
                "ObjectDisposedException",
                0x0000_0001,
                Some(TypeId::INVALID_OPERATION_EXCEPTION),
                exception_fields.clone(),
            ),
            make_builtin(
                TypeId::OPERATION_CANCELED_EXCEPTION,
                "System",
                "OperationCanceledException",
                0x0000_0001,
                Some(TypeId::SYSTEM_EXCEPTION),
                exception_fields.clone(),
            ),
            make_builtin(
                TypeId::TASK_CANCELED_EXCEPTION,
                "System.Threading.Tasks",
                "TaskCanceledException",
                0x0000_0001,
                Some(TypeId::OPERATION_CANCELED_EXCEPTION),
                exception_fields.clone(),
            ),
            make_builtin(
                TypeId::SEMAPHORE_FULL_EXCEPTION,
                "System.Threading",
                "SemaphoreFullException",
                0x0000_0001,
                Some(TypeId::SYSTEM_EXCEPTION),
                exception_fields.clone(),
            ),
            make_builtin(
                TypeId::CHANNEL_CLOSED_EXCEPTION,
                "System.Threading.Channels",
                "ChannelClosedException",
                0x0000_0001,
                Some(TypeId::INVALID_OPERATION_EXCEPTION),
                exception_fields.clone(),
            ),
            make_builtin(
                TypeId::IDISPOSABLE,
                "System",
                "IDisposable",
                TYPE_ATTR_INTERFACE | 0x0000_0081,
                None,
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::IENUMERABLE,
                "System.Collections",
                "IEnumerable",
                TYPE_ATTR_INTERFACE | 0x0000_0081,
                None,
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::IENUMERATOR,
                "System.Collections",
                "IEnumerator",
                TYPE_ATTR_INTERFACE | 0x0000_0081,
                None,
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::IENUMERABLE_OF_T,
                "System.Collections.Generic",
                "IEnumerable`1",
                TYPE_ATTR_INTERFACE | 0x0000_0081,
                None,
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::IENUMERATOR_OF_T,
                "System.Collections.Generic",
                "IEnumerator`1",
                TYPE_ATTR_INTERFACE | 0x0000_0081,
                None,
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::IORDERED_ENUMERABLE_OF_T,
                "System.Linq",
                "IOrderedEnumerable`1",
                TYPE_ATTR_INTERFACE | 0x0000_0081,
                None,
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::ICOLLECTION_OF_T,
                "System.Collections.Generic",
                "ICollection`1",
                TYPE_ATTR_INTERFACE | 0x0000_0081,
                None,
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::ILIST_OF_T,
                "System.Collections.Generic",
                "IList`1",
                TYPE_ATTR_INTERFACE | 0x0000_0081,
                None,
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::IREADONLY_COLLECTION_OF_T,
                "System.Collections.Generic",
                "IReadOnlyCollection`1",
                TYPE_ATTR_INTERFACE | 0x0000_0081,
                None,
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::IREADONLY_LIST_OF_T,
                "System.Collections.Generic",
                "IReadOnlyList`1",
                TYPE_ATTR_INTERFACE | 0x0000_0081,
                None,
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::KEY_VALUE_PAIR,
                "System.Collections.Generic",
                "KeyValuePair`2",
                0x0000_0101,
                Some(TypeId::VALUE_TYPE),
                FieldLayout::from_fields(vec![
                    FieldDescriptor {
                        token: MetadataToken::NULL,
                        owner_type_id: TypeId::KEY_VALUE_PAIR,
                        name: String::from("key"),
                        flags: 0,
                        is_static: false,
                        slot_index: 0,
                        field_type: ElementType::Var(0),
                        default_value: ManagedValue::Null,
                    },
                    FieldDescriptor {
                        token: MetadataToken::NULL,
                        owner_type_id: TypeId::KEY_VALUE_PAIR,
                        name: String::from("value"),
                        flags: 0,
                        is_static: false,
                        slot_index: 1,
                        field_type: ElementType::Var(1),
                        default_value: ManagedValue::Null,
                    },
                ]),
            ),
            make_builtin(
                TypeId::LIST_ENUMERATOR,
                "System.Collections.Generic",
                "List`1+Enumerator",
                0x0000_0101,
                Some(TypeId::VALUE_TYPE),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::DICTIONARY_ENUMERATOR,
                "System.Collections.Generic",
                "Dictionary`2+Enumerator",
                0x0000_0101,
                Some(TypeId::VALUE_TYPE),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::DICTIONARY_KEY_COLLECTION,
                "System.Collections.Generic",
                "Dictionary`2+KeyCollection",
                0x0000_0101,
                Some(TypeId::OBJECT),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::DICTIONARY_KEY_COLLECTION_ENUMERATOR,
                "System.Collections.Generic",
                "Dictionary`2+KeyCollection+Enumerator",
                0x0000_0101,
                Some(TypeId::VALUE_TYPE),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::DICTIONARY_VALUE_COLLECTION,
                "System.Collections.Generic",
                "Dictionary`2+ValueCollection",
                0x0000_0101,
                Some(TypeId::OBJECT),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::DICTIONARY_VALUE_COLLECTION_ENUMERATOR,
                "System.Collections.Generic",
                "Dictionary`2+ValueCollection+Enumerator",
                0x0000_0101,
                Some(TypeId::VALUE_TYPE),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::CHAR_ENUMERATOR,
                "System",
                "CharEnumerator",
                0x0000_0101,
                Some(TypeId::OBJECT),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::SPAN_OF_T,
                "System",
                "Span`1",
                0x0000_0101,
                Some(TypeId::VALUE_TYPE),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::READONLY_SPAN_OF_T,
                "System",
                "ReadOnlySpan`1",
                0x0000_0101,
                Some(TypeId::VALUE_TYPE),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::SPAN_ENUMERATOR,
                "System",
                "Span`1+Enumerator",
                0x0000_0101,
                Some(TypeId::VALUE_TYPE),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::READONLY_SPAN_ENUMERATOR,
                "System",
                "ReadOnlySpan`1+Enumerator",
                0x0000_0101,
                Some(TypeId::VALUE_TYPE),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::LINQ_SEQUENCE,
                "System.Linq",
                "Enumerable+Iterator`1",
                0x0000_0101,
                Some(TypeId::OBJECT),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::LINQ_ENUMERATOR,
                "System.Linq",
                "Enumerable+Enumerator`1",
                0x0000_0101,
                Some(TypeId::OBJECT),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::MEMBER_INFO,
                "System.Reflection",
                "MemberInfo",
                0x0000_0081,
                Some(TypeId::OBJECT),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::TYPE,
                "System",
                "Type",
                0x0000_0081,
                Some(TypeId::MEMBER_INFO),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::RUNTIME_TYPE_HANDLE,
                "System",
                "RuntimeTypeHandle",
                0x0000_0101,
                Some(TypeId::VALUE_TYPE),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::METHOD_BASE,
                "System.Reflection",
                "MethodBase",
                0x0000_0081,
                Some(TypeId::MEMBER_INFO),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::METHOD_INFO,
                "System.Reflection",
                "MethodInfo",
                0x0000_0081,
                Some(TypeId::METHOD_BASE),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::FIELD_INFO,
                "System.Reflection",
                "FieldInfo",
                0x0000_0081,
                Some(TypeId::MEMBER_INFO),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::PROPERTY_INFO,
                "System.Reflection",
                "PropertyInfo",
                0x0000_0081,
                Some(TypeId::MEMBER_INFO),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::HTTP_CLIENT,
                "System.Net.Http",
                "HttpClient",
                0x0000_0001,
                Some(TypeId::OBJECT),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::HTTP_RESPONSE_MESSAGE,
                "System.Net.Http",
                "HttpResponseMessage",
                0x0000_0001,
                Some(TypeId::OBJECT),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::HTTP_CONTENT,
                "System.Net.Http",
                "HttpContent",
                0x0000_0081,
                Some(TypeId::OBJECT),
                FieldLayout::from_fields(vec![FieldDescriptor {
                    token: MetadataToken::NULL,
                    owner_type_id: TypeId::HTTP_CONTENT,
                    name: String::from("_body"),
                    flags: 0,
                    is_static: false,
                    slot_index: 0,
                    field_type: ElementType::String,
                    default_value: ManagedValue::Null,
                }]),
            ),
            make_builtin(
                TypeId::TASK,
                "System.Threading.Tasks",
                "Task",
                0x0000_0001,
                Some(TypeId::OBJECT),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::TASK_OF_T,
                "System.Threading.Tasks",
                "Task`1",
                0x0000_0001,
                Some(TypeId::TASK),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::TASK_AWAITER,
                "System.Runtime.CompilerServices",
                "TaskAwaiter",
                0x0000_0101,
                Some(TypeId::VALUE_TYPE),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::TASK_AWAITER_OF_T,
                "System.Runtime.CompilerServices",
                "TaskAwaiter`1",
                0x0000_0101,
                Some(TypeId::VALUE_TYPE),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::ASYNC_TASK_METHOD_BUILDER,
                "System.Runtime.CompilerServices",
                "AsyncTaskMethodBuilder",
                0x0000_0101,
                Some(TypeId::VALUE_TYPE),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::ASYNC_TASK_METHOD_BUILDER_OF_T,
                "System.Runtime.CompilerServices",
                "AsyncTaskMethodBuilder`1",
                0x0000_0101,
                Some(TypeId::VALUE_TYPE),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::IASYNC_STATE_MACHINE,
                "System.Runtime.CompilerServices",
                "IAsyncStateMachine",
                TYPE_ATTR_INTERFACE | 0x0000_0081,
                None,
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::STRING_BUILDER,
                "System.Text",
                "StringBuilder",
                0x0000_0101,
                Some(TypeId::OBJECT),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::LIST,
                "System.Collections.Generic",
                "List`1",
                0x0000_0001,
                Some(TypeId::OBJECT),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::DICTIONARY,
                "System.Collections.Generic",
                "Dictionary`2",
                0x0000_0001,
                Some(TypeId::OBJECT),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::DELEGATE,
                "System",
                "Delegate",
                0x0000_0081,
                Some(TypeId::OBJECT),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::MULTICAST_DELEGATE,
                "System",
                "MulticastDelegate",
                0x0000_0081,
                Some(TypeId::DELEGATE),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::ACTION,
                "System",
                "Action",
                0x0000_0101,
                Some(TypeId::MULTICAST_DELEGATE),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::FUNC_1,
                "System",
                "Func`1",
                0x0000_0101,
                Some(TypeId::MULTICAST_DELEGATE),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::THREAD,
                "System.Threading",
                "Thread",
                0x0000_0101,
                Some(TypeId::OBJECT),
                FieldLayout::from_fields(vec![
                    FieldDescriptor {
                        token: MetadataToken::NULL,
                        owner_type_id: TypeId::THREAD,
                        name: String::from("_managedThreadId"),
                        flags: 0,
                        is_static: false,
                        slot_index: 0,
                        field_type: ElementType::I4,
                        default_value: ManagedValue::I32(0),
                    },
                    FieldDescriptor {
                        token: MetadataToken::NULL,
                        owner_type_id: TypeId::THREAD,
                        name: String::from("_startDelegate"),
                        flags: 0,
                        is_static: false,
                        slot_index: 1,
                        field_type: ElementType::Object,
                        default_value: ManagedValue::Null,
                    },
                ]),
            ),
            make_builtin(
                TypeId::VALUE_TYPE,
                "System",
                "ValueType",
                0x0000_0081,
                Some(TypeId::OBJECT),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::BOOLEAN,
                "System",
                "Boolean",
                0x0000_0101,
                Some(TypeId::VALUE_TYPE),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::CHAR,
                "System",
                "Char",
                0x0000_0101,
                Some(TypeId::VALUE_TYPE),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::SBYTE,
                "System",
                "SByte",
                0x0000_0101,
                Some(TypeId::VALUE_TYPE),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::BYTE,
                "System",
                "Byte",
                0x0000_0101,
                Some(TypeId::VALUE_TYPE),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::INT16,
                "System",
                "Int16",
                0x0000_0101,
                Some(TypeId::VALUE_TYPE),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::UINT16,
                "System",
                "UInt16",
                0x0000_0101,
                Some(TypeId::VALUE_TYPE),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::INT32,
                "System",
                "Int32",
                0x0000_0101,
                Some(TypeId::VALUE_TYPE),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::UINT32,
                "System",
                "UInt32",
                0x0000_0101,
                Some(TypeId::VALUE_TYPE),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::INT64,
                "System",
                "Int64",
                0x0000_0101,
                Some(TypeId::VALUE_TYPE),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::UINT64,
                "System",
                "UInt64",
                0x0000_0101,
                Some(TypeId::VALUE_TYPE),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::INT_PTR,
                "System",
                "IntPtr",
                0x0000_0101,
                Some(TypeId::VALUE_TYPE),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::UINT_PTR,
                "System",
                "UIntPtr",
                0x0000_0101,
                Some(TypeId::VALUE_TYPE),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::SINGLE,
                "System",
                "Single",
                0x0000_0101,
                Some(TypeId::VALUE_TYPE),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::DOUBLE,
                "System",
                "Double",
                0x0000_0101,
                Some(TypeId::VALUE_TYPE),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::NULLABLE_OF_T,
                "System",
                "Nullable`1",
                0x0000_0101,
                Some(TypeId::VALUE_TYPE),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::DECIMAL,
                "System",
                "Decimal",
                0x0000_0101,
                Some(TypeId::VALUE_TYPE),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::DATE_TIME,
                "System",
                "DateTime",
                0x0000_0101,
                Some(TypeId::VALUE_TYPE),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::TIME_SPAN,
                "System",
                "TimeSpan",
                0x0000_0101,
                Some(TypeId::VALUE_TYPE),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::GUID,
                "System",
                "Guid",
                0x0000_0101,
                Some(TypeId::VALUE_TYPE),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::DEFAULT_INTERPOLATED_STRING_HANDLER,
                "System.Runtime.CompilerServices",
                "DefaultInterpolatedStringHandler",
                0x0000_0101,
                Some(TypeId::VALUE_TYPE),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::EQUALITY_COMPARER_OF_T,
                "System.Collections.Generic",
                "EqualityComparer`1",
                0x0000_0081,
                Some(TypeId::OBJECT),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::DAY_OF_WEEK,
                "System",
                "DayOfWeek",
                0x0000_0101,
                Some(TypeId::VALUE_TYPE),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::DATE_TIME_KIND,
                "System",
                "DateTimeKind",
                0x0000_0101,
                Some(TypeId::VALUE_TYPE),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::STRING_COMPARISON,
                "System",
                "StringComparison",
                0x0000_0101,
                Some(TypeId::VALUE_TYPE),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::STRING_SPLIT_OPTIONS,
                "System",
                "StringSplitOptions",
                0x0000_0101,
                Some(TypeId::VALUE_TYPE),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::MIDPOINT_ROUNDING,
                "System",
                "MidpointRounding",
                0x0000_0101,
                Some(TypeId::VALUE_TYPE),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::HASH_SET,
                "System.Collections.Generic",
                "HashSet`1",
                0x0000_0001,
                Some(TypeId::OBJECT),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::HASH_SET_ENUMERATOR,
                "System.Collections.Generic",
                "HashSet`1+Enumerator",
                0x0000_0101,
                Some(TypeId::VALUE_TYPE),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::QUEUE,
                "System.Collections.Generic",
                "Queue`1",
                0x0000_0001,
                Some(TypeId::OBJECT),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::QUEUE_ENUMERATOR,
                "System.Collections.Generic",
                "Queue`1+Enumerator",
                0x0000_0101,
                Some(TypeId::VALUE_TYPE),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::STACK,
                "System.Collections.Generic",
                "Stack`1",
                0x0000_0001,
                Some(TypeId::OBJECT),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::STACK_ENUMERATOR,
                "System.Collections.Generic",
                "Stack`1+Enumerator",
                0x0000_0101,
                Some(TypeId::VALUE_TYPE),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::CONCURRENT_DICTIONARY,
                "System.Collections.Concurrent",
                "ConcurrentDictionary`2",
                0x0000_0001,
                Some(TypeId::OBJECT),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::ENCODING,
                "System.Text",
                "Encoding",
                0x0000_0081,
                Some(TypeId::OBJECT),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::STREAM,
                "System.IO",
                "Stream",
                0x0000_0081,
                Some(TypeId::OBJECT),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::MEMORY_STREAM,
                "System.IO",
                "MemoryStream",
                0x0000_0001,
                Some(TypeId::STREAM),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::TEXT_READER,
                "System.IO",
                "TextReader",
                0x0000_0081,
                Some(TypeId::OBJECT),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::STREAM_READER,
                "System.IO",
                "StreamReader",
                0x0000_0001,
                Some(TypeId::TEXT_READER),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::TEXT_WRITER,
                "System.IO",
                "TextWriter",
                0x0000_0081,
                Some(TypeId::OBJECT),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::STREAM_WRITER,
                "System.IO",
                "StreamWriter",
                0x0000_0001,
                Some(TypeId::TEXT_WRITER),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::SEEK_ORIGIN,
                "System.IO",
                "SeekOrigin",
                0x0000_0101,
                Some(TypeId::VALUE_TYPE),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::STOPWATCH,
                "System.Diagnostics",
                "Stopwatch",
                0x0000_0001,
                Some(TypeId::OBJECT),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::REGEX,
                "System.Text.RegularExpressions",
                "Regex",
                0x0000_0001,
                Some(TypeId::OBJECT),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::REGEX_OPTIONS,
                "System.Text.RegularExpressions",
                "RegexOptions",
                0x0000_0101,
                Some(TypeId::VALUE_TYPE),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::REGEX_CAPTURE,
                "System.Text.RegularExpressions",
                "Capture",
                0x0000_0001,
                Some(TypeId::OBJECT),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::REGEX_GROUP,
                "System.Text.RegularExpressions",
                "Group",
                0x0000_0001,
                Some(TypeId::REGEX_CAPTURE),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::REGEX_MATCH,
                "System.Text.RegularExpressions",
                "Match",
                0x0000_0001,
                Some(TypeId::REGEX_GROUP),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::REGEX_GROUP_COLLECTION,
                "System.Text.RegularExpressions",
                "GroupCollection",
                0x0000_0001,
                Some(TypeId::OBJECT),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::REGEX_MATCH_COLLECTION,
                "System.Text.RegularExpressions",
                "MatchCollection",
                0x0000_0001,
                Some(TypeId::OBJECT),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::CANCELLATION_TOKEN_SOURCE,
                "System.Threading",
                "CancellationTokenSource",
                0x0000_0001,
                Some(TypeId::OBJECT),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::CANCELLATION_TOKEN,
                "System.Threading",
                "CancellationToken",
                0x0000_0101,
                Some(TypeId::VALUE_TYPE),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::CANCELLATION_TOKEN_REGISTRATION,
                "System.Threading",
                "CancellationTokenRegistration",
                0x0000_0101,
                Some(TypeId::VALUE_TYPE),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::TASK_COMPLETION_SOURCE,
                "System.Threading.Tasks",
                "TaskCompletionSource",
                0x0000_0001,
                Some(TypeId::OBJECT),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::TASK_COMPLETION_SOURCE_OF_T,
                "System.Threading.Tasks",
                "TaskCompletionSource`1",
                0x0000_0001,
                Some(TypeId::OBJECT),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::SEMAPHORE_SLIM,
                "System.Threading",
                "SemaphoreSlim",
                0x0000_0001,
                Some(TypeId::OBJECT),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::CHANNEL,
                "System.Threading.Channels",
                "Channel",
                0x0000_0181,
                Some(TypeId::OBJECT),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::CHANNEL_OF_TW_TR,
                "System.Threading.Channels",
                "Channel`2",
                0x0000_0081,
                Some(TypeId::OBJECT),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::CHANNEL_OF_T,
                "System.Threading.Channels",
                "Channel`1",
                0x0000_0081,
                Some(TypeId::CHANNEL_OF_TW_TR),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::CHANNEL_READER_OF_T,
                "System.Threading.Channels",
                "ChannelReader`1",
                0x0000_0081,
                Some(TypeId::OBJECT),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::CHANNEL_WRITER_OF_T,
                "System.Threading.Channels",
                "ChannelWriter`1",
                0x0000_0081,
                Some(TypeId::OBJECT),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::VALUE_TASK,
                "System.Threading.Tasks",
                "ValueTask",
                0x0000_0101,
                Some(TypeId::VALUE_TYPE),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::VALUE_TASK_OF_T,
                "System.Threading.Tasks",
                "ValueTask`1",
                0x0000_0101,
                Some(TypeId::VALUE_TYPE),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::VALUE_TASK_AWAITER,
                "System.Runtime.CompilerServices",
                "ValueTaskAwaiter",
                0x0000_0101,
                Some(TypeId::VALUE_TYPE),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::VALUE_TASK_AWAITER_OF_T,
                "System.Runtime.CompilerServices",
                "ValueTaskAwaiter`1",
                0x0000_0101,
                Some(TypeId::VALUE_TYPE),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::ASYNC_VALUE_TASK_METHOD_BUILDER,
                "System.Runtime.CompilerServices",
                "AsyncValueTaskMethodBuilder",
                0x0000_0101,
                Some(TypeId::VALUE_TYPE),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::ASYNC_VALUE_TASK_METHOD_BUILDER_OF_T,
                "System.Runtime.CompilerServices",
                "AsyncValueTaskMethodBuilder`1",
                0x0000_0101,
                Some(TypeId::VALUE_TYPE),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::BOUNDED_CHANNEL_OPTIONS,
                "System.Threading.Channels",
                "BoundedChannelOptions",
                0x0000_0101,
                Some(TypeId::OBJECT),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::UNBOUNDED_CHANNEL_OPTIONS,
                "System.Threading.Channels",
                "UnboundedChannelOptions",
                0x0000_0101,
                Some(TypeId::OBJECT),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::BOUNDED_CHANNEL_FULL_MODE,
                "System.Threading.Channels",
                "BoundedChannelFullMode",
                0x0000_0101,
                Some(TypeId::VALUE_TYPE),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::TASK_CREATION_OPTIONS,
                "System.Threading.Tasks",
                "TaskCreationOptions",
                0x0000_0101,
                Some(TypeId::VALUE_TYPE),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::INVALID_DATA_EXCEPTION,
                "System.IO",
                "InvalidDataException",
                0x0000_0001,
                Some(TypeId::SYSTEM_EXCEPTION),
                exception_fields.clone(),
            ),
            make_builtin(
                TypeId::BIG_INTEGER,
                "System.Numerics",
                "BigInteger",
                0x0000_0101,
                Some(TypeId::VALUE_TYPE),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::JSON_DOCUMENT,
                "System.Text.Json",
                "JsonDocument",
                0x0000_0101,
                Some(TypeId::OBJECT),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::JSON_ELEMENT,
                "System.Text.Json",
                "JsonElement",
                0x0000_0101,
                Some(TypeId::VALUE_TYPE),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::JSON_PROPERTY,
                "System.Text.Json",
                "JsonProperty",
                0x0000_0101,
                Some(TypeId::VALUE_TYPE),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::JSON_VALUE_KIND,
                "System.Text.Json",
                "JsonValueKind",
                0x0000_0101,
                Some(TypeId::VALUE_TYPE),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::JSON_ARRAY_ENUMERATOR,
                "System.Text.Json",
                "JsonElement+ArrayEnumerator",
                0x0000_0101,
                Some(TypeId::VALUE_TYPE),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::JSON_OBJECT_ENUMERATOR,
                "System.Text.Json",
                "JsonElement+ObjectEnumerator",
                0x0000_0101,
                Some(TypeId::VALUE_TYPE),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::JSON_DOCUMENT_OPTIONS,
                "System.Text.Json",
                "JsonDocumentOptions",
                0x0000_0101,
                Some(TypeId::VALUE_TYPE),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::HASH_ALGORITHM,
                "System.Security.Cryptography",
                "HashAlgorithm",
                0x0000_0081,
                Some(TypeId::OBJECT),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::KEYED_HASH_ALGORITHM,
                "System.Security.Cryptography",
                "KeyedHashAlgorithm",
                0x0000_0081,
                Some(TypeId::HASH_ALGORITHM),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::HMAC,
                "System.Security.Cryptography",
                "HMAC",
                0x0000_0081,
                Some(TypeId::KEYED_HASH_ALGORITHM),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::SHA256,
                "System.Security.Cryptography",
                "SHA256",
                0x0000_0081,
                Some(TypeId::HASH_ALGORITHM),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::HMAC_SHA256,
                "System.Security.Cryptography",
                "HMACSHA256",
                0x0000_0001,
                Some(TypeId::HMAC),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::CRYPTOGRAPHIC_OPERATIONS,
                "System.Security.Cryptography",
                "CryptographicOperations",
                0x0000_0181,
                Some(TypeId::OBJECT),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::RANDOM_NUMBER_GENERATOR,
                "System.Security.Cryptography",
                "RandomNumberGenerator",
                0x0000_0081,
                Some(TypeId::OBJECT),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::RANDOM,
                "System",
                "Random",
                0x0000_0001,
                Some(TypeId::OBJECT),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::COMPRESSION_MODE,
                "System.IO.Compression",
                "CompressionMode",
                0x0000_0101,
                Some(TypeId::VALUE_TYPE),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::COMPRESSION_LEVEL,
                "System.IO.Compression",
                "CompressionLevel",
                0x0000_0101,
                Some(TypeId::VALUE_TYPE),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::GZIP_STREAM,
                "System.IO.Compression",
                "GZipStream",
                0x0000_0001,
                Some(TypeId::STREAM),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::DEFLATE_STREAM,
                "System.IO.Compression",
                "DeflateStream",
                0x0000_0001,
                Some(TypeId::STREAM),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::URI_FORMAT_EXCEPTION,
                "System",
                "UriFormatException",
                0x0000_0001,
                Some(TypeId::FORMAT_EXCEPTION),
                exception_fields.clone(),
            ),
            make_builtin(
                TypeId::END_OF_STREAM_EXCEPTION,
                "System.IO",
                "EndOfStreamException",
                0x0000_0001,
                Some(TypeId::IO_EXCEPTION),
                exception_fields.clone(),
            ),
            make_builtin(
                TypeId::SOCKET_EXCEPTION,
                "System.Net.Sockets",
                "SocketException",
                0x0000_0001,
                Some(TypeId::SYSTEM_EXCEPTION),
                exception_fields.clone(),
            ),
            make_builtin(
                TypeId::MISSING_METHOD_EXCEPTION,
                "System",
                "MissingMethodException",
                0x0000_0001,
                Some(TypeId::SYSTEM_EXCEPTION),
                exception_fields.clone(),
            ),
            make_builtin(
                TypeId::URI,
                "System",
                "Uri",
                0x0000_0001,
                Some(TypeId::OBJECT),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::URI_BUILDER,
                "System",
                "UriBuilder",
                0x0000_0001,
                Some(TypeId::OBJECT),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::URI_KIND,
                "System",
                "UriKind",
                0x0000_0101,
                Some(TypeId::VALUE_TYPE),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::FILE_STREAM,
                "System.IO",
                "FileStream",
                0x0000_0001,
                Some(TypeId::STREAM),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::FILE_MODE,
                "System.IO",
                "FileMode",
                0x0000_0101,
                Some(TypeId::VALUE_TYPE),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::FILE_ACCESS,
                "System.IO",
                "FileAccess",
                0x0000_0101,
                Some(TypeId::VALUE_TYPE),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::FILE_SHARE,
                "System.IO",
                "FileShare",
                0x0000_0101,
                Some(TypeId::VALUE_TYPE),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::BINARY_READER,
                "System.IO",
                "BinaryReader",
                0x0000_0001,
                Some(TypeId::OBJECT),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::BINARY_WRITER,
                "System.IO",
                "BinaryWriter",
                0x0000_0001,
                Some(TypeId::OBJECT),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::IP_ADDRESS,
                "System.Net",
                "IPAddress",
                0x0000_0001,
                Some(TypeId::OBJECT),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::END_POINT,
                "System.Net",
                "EndPoint",
                0x0000_0081,
                Some(TypeId::OBJECT),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::IP_END_POINT,
                "System.Net",
                "IPEndPoint",
                0x0000_0001,
                Some(TypeId::END_POINT),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::TCP_LISTENER,
                "System.Net.Sockets",
                "TcpListener",
                0x0000_0001,
                Some(TypeId::OBJECT),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::TCP_CLIENT,
                "System.Net.Sockets",
                "TcpClient",
                0x0000_0001,
                Some(TypeId::OBJECT),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::NETWORK_STREAM,
                "System.Net.Sockets",
                "NetworkStream",
                0x0000_0001,
                Some(TypeId::STREAM),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::ATTRIBUTE,
                "System",
                "Attribute",
                0x0000_0081,
                Some(TypeId::OBJECT),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::CONSTRUCTOR_INFO,
                "System.Reflection",
                "ConstructorInfo",
                0x0000_0081,
                Some(TypeId::METHOD_BASE),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::ACTIVATOR,
                "System",
                "Activator",
                0x0000_0181,
                Some(TypeId::OBJECT),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::BINDING_FLAGS,
                "System.Reflection",
                "BindingFlags",
                0x0000_0101,
                Some(TypeId::ENUM),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::ENUM,
                "System",
                "Enum",
                0x0000_0081,
                Some(TypeId::VALUE_TYPE),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::ASSEMBLY,
                "System.Reflection",
                "Assembly",
                0x0000_0081,
                Some(TypeId::OBJECT),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::ASSEMBLY_NAME,
                "System.Reflection",
                "AssemblyName",
                0x0000_0101,
                Some(TypeId::OBJECT),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::STRING_COMPARER,
                "System",
                "StringComparer",
                0x0000_0081,
                Some(TypeId::OBJECT),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::IEQUALITY_COMPARER_OF_T,
                "System.Collections.Generic",
                "IEqualityComparer`1",
                TYPE_ATTR_INTERFACE | 0x0000_0081,
                None,
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::XML_EXCEPTION,
                "System.Xml",
                "XmlException",
                0x0000_0001,
                Some(TypeId::SYSTEM_EXCEPTION),
                exception_fields.clone(),
            ),
            make_builtin(
                TypeId::XOBJECT,
                "System.Xml.Linq",
                "XObject",
                0x0000_0081,
                Some(TypeId::OBJECT),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::XNODE,
                "System.Xml.Linq",
                "XNode",
                0x0000_0081,
                Some(TypeId::XOBJECT),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::XCONTAINER,
                "System.Xml.Linq",
                "XContainer",
                0x0000_0081,
                Some(TypeId::XNODE),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::XELEMENT,
                "System.Xml.Linq",
                "XElement",
                0x0000_0001,
                Some(TypeId::XCONTAINER),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::XDOCUMENT,
                "System.Xml.Linq",
                "XDocument",
                0x0000_0001,
                Some(TypeId::XCONTAINER),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::XATTRIBUTE,
                "System.Xml.Linq",
                "XAttribute",
                0x0000_0001,
                Some(TypeId::XOBJECT),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::XNAME,
                "System.Xml.Linq",
                "XName",
                0x0000_0101,
                Some(TypeId::OBJECT),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::XDECLARATION,
                "System.Xml.Linq",
                "XDeclaration",
                0x0000_0001,
                Some(TypeId::OBJECT),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::JSON_SERIALIZER_OPTIONS,
                "System.Text.Json",
                "JsonSerializerOptions",
                0x0000_0101,
                Some(TypeId::OBJECT),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::JSON_NAMING_POLICY,
                "System.Text.Json",
                "JsonNamingPolicy",
                0x0000_0081,
                Some(TypeId::OBJECT),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::JSON_WRITER_OPTIONS,
                "System.Text.Json",
                "JsonWriterOptions",
                0x0000_0101,
                Some(TypeId::VALUE_TYPE),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::UTF8_JSON_WRITER,
                "System.Text.Json",
                "Utf8JsonWriter",
                0x0000_0101,
                Some(TypeId::OBJECT),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::JSON_PROPERTY_NAME_ATTRIBUTE,
                "System.Text.Json.Serialization",
                "JsonPropertyNameAttribute",
                0x0000_0101,
                Some(TypeId::ATTRIBUTE),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::JSON_IGNORE_ATTRIBUTE,
                "System.Text.Json.Serialization",
                "JsonIgnoreAttribute",
                0x0000_0101,
                Some(TypeId::ATTRIBUTE),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::PRIORITY_QUEUE,
                "System.Collections.Generic",
                "PriorityQueue`2",
                0x0000_0001,
                Some(TypeId::OBJECT),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::INDEX,
                "System",
                "Index",
                0x0000_0101,
                Some(TypeId::VALUE_TYPE),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::RANGE,
                "System",
                "Range",
                0x0000_0101,
                Some(TypeId::VALUE_TYPE),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::VALUE_TUPLE_2,
                "System",
                "ValueTuple`2",
                0x0000_0101,
                Some(TypeId::VALUE_TYPE),
                FieldLayout::from_fields(vec![
                    FieldDescriptor {
                        token: MetadataToken::NULL,
                        owner_type_id: TypeId::VALUE_TUPLE_2,
                        name: String::from("Item1"),
                        flags: 0,
                        is_static: false,
                        slot_index: 0,
                        field_type: ElementType::Var(0),
                        default_value: ManagedValue::Null,
                    },
                    FieldDescriptor {
                        token: MetadataToken::NULL,
                        owner_type_id: TypeId::VALUE_TUPLE_2,
                        name: String::from("Item2"),
                        flags: 0,
                        is_static: false,
                        slot_index: 1,
                        field_type: ElementType::Var(1),
                        default_value: ManagedValue::Null,
                    },
                ]),
            ),
            make_builtin(
                TypeId::MEMORY_OF_T,
                "System",
                "Memory`1",
                0x0000_0101,
                Some(TypeId::VALUE_TYPE),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::READONLY_MEMORY_OF_T,
                "System",
                "ReadOnlyMemory`1",
                0x0000_0101,
                Some(TypeId::VALUE_TYPE),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::ARRAY_SEGMENT_OF_T,
                "System",
                "ArraySegment`1",
                0x0000_0101,
                Some(TypeId::VALUE_TYPE),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::ARRAY_POOL_OF_T,
                "System.Buffers",
                "ArrayPool`1",
                0x0000_0001,
                Some(TypeId::OBJECT),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::IMMUTABLE_ARRAY_OF_T,
                "System.Collections.Immutable",
                "ImmutableArray`1",
                0x0000_0101,
                Some(TypeId::VALUE_TYPE),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::IMMUTABLE_ARRAY_BUILDER,
                "System.Collections.Immutable",
                "ImmutableArray`1+Builder",
                0x0000_0001,
                Some(TypeId::OBJECT),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::IMMUTABLE_ARRAY_ENUMERATOR,
                "System.Collections.Immutable",
                "ImmutableArray`1+Enumerator",
                0x0000_0101,
                Some(TypeId::VALUE_TYPE),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::IMMUTABLE_LIST_OF_T,
                "System.Collections.Immutable",
                "ImmutableList`1",
                0x0000_0001,
                Some(TypeId::OBJECT),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::IMMUTABLE_LIST_BUILDER,
                "System.Collections.Immutable",
                "ImmutableList`1+Builder",
                0x0000_0001,
                Some(TypeId::OBJECT),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::IMMUTABLE_LIST_ENUMERATOR,
                "System.Collections.Immutable",
                "ImmutableList`1+Enumerator",
                0x0000_0101,
                Some(TypeId::VALUE_TYPE),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::IMMUTABLE_DICTIONARY_OF_KV,
                "System.Collections.Immutable",
                "ImmutableDictionary`2",
                0x0000_0001,
                Some(TypeId::OBJECT),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::IMMUTABLE_DICTIONARY_BUILDER,
                "System.Collections.Immutable",
                "ImmutableDictionary`2+Builder",
                0x0000_0001,
                Some(TypeId::OBJECT),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::IMMUTABLE_DICTIONARY_ENUMERATOR,
                "System.Collections.Immutable",
                "ImmutableDictionary`2+Enumerator",
                0x0000_0101,
                Some(TypeId::VALUE_TYPE),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::IMMUTABLE_ARRAY_STATIC,
                "System.Collections.Immutable",
                "ImmutableArray",
                0x0000_0001,
                Some(TypeId::OBJECT),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::IMMUTABLE_LIST_STATIC,
                "System.Collections.Immutable",
                "ImmutableList",
                0x0000_0001,
                Some(TypeId::OBJECT),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::IMMUTABLE_DICTIONARY_STATIC,
                "System.Collections.Immutable",
                "ImmutableDictionary",
                0x0000_0001,
                Some(TypeId::OBJECT),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::DATE_ONLY,
                "System",
                "DateOnly",
                0x0000_0101,
                Some(TypeId::VALUE_TYPE),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::TIME_ONLY,
                "System",
                "TimeOnly",
                0x0000_0101,
                Some(TypeId::VALUE_TYPE),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::DATE_TIME_OFFSET,
                "System",
                "DateTimeOffset",
                0x0000_0101,
                Some(TypeId::VALUE_TYPE),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::PARALLEL,
                "System.Threading.Tasks",
                "Parallel",
                0x0000_0001,
                Some(TypeId::OBJECT),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::PARALLEL_OPTIONS,
                "System.Threading.Tasks",
                "ParallelOptions",
                0x0000_0001,
                Some(TypeId::OBJECT),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::PARALLEL_LOOP_RESULT,
                "System.Threading.Tasks",
                "ParallelLoopResult",
                0x0000_0101,
                Some(TypeId::VALUE_TYPE),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::ZIP_ARCHIVE,
                "System.IO.Compression",
                "ZipArchive",
                0x0000_0001,
                Some(TypeId::OBJECT),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::ZIP_ARCHIVE_ENTRY,
                "System.IO.Compression",
                "ZipArchiveEntry",
                0x0000_0001,
                Some(TypeId::OBJECT),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::ZIP_ARCHIVE_MODE,
                "System.IO.Compression",
                "ZipArchiveMode",
                0x0000_0101,
                Some(TypeId::ENUM),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::ZIP_FILE,
                "System.IO.Compression",
                "ZipFile",
                0x0000_0001,
                Some(TypeId::OBJECT),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::ZIP_ENTRY_STREAM,
                "System.IO.Compression",
                "ZipEntryStream",
                0x0000_0001,
                Some(TypeId::STREAM),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::ICOMPARER_OF_T,
                "System.Collections.Generic",
                "IComparer`1",
                TYPE_ATTR_INTERFACE,
                None,
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::COMPARER_OF_T,
                "System.Collections.Generic",
                "Comparer`1",
                0x0000_0001,
                Some(TypeId::OBJECT),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::SORTED_DICTIONARY,
                "System.Collections.Generic",
                "SortedDictionary`2",
                0x0000_0001,
                Some(TypeId::OBJECT),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::SORTED_DICTIONARY_ENUMERATOR,
                "System.Collections.Generic",
                "SortedDictionary`2+Enumerator",
                0x0000_0101,
                Some(TypeId::VALUE_TYPE),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::SORTED_DICTIONARY_KEY_COLLECTION,
                "System.Collections.Generic",
                "SortedDictionary`2+KeyCollection",
                0x0000_0001,
                Some(TypeId::OBJECT),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::SORTED_DICTIONARY_KEY_COLLECTION_ENUMERATOR,
                "System.Collections.Generic",
                "SortedDictionary`2+KeyCollection+Enumerator",
                0x0000_0101,
                Some(TypeId::VALUE_TYPE),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::SORTED_DICTIONARY_VALUE_COLLECTION,
                "System.Collections.Generic",
                "SortedDictionary`2+ValueCollection",
                0x0000_0001,
                Some(TypeId::OBJECT),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::SORTED_DICTIONARY_VALUE_COLLECTION_ENUMERATOR,
                "System.Collections.Generic",
                "SortedDictionary`2+ValueCollection+Enumerator",
                0x0000_0101,
                Some(TypeId::VALUE_TYPE),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::SORTED_SET,
                "System.Collections.Generic",
                "SortedSet`1",
                0x0000_0001,
                Some(TypeId::OBJECT),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::SORTED_SET_ENUMERATOR,
                "System.Collections.Generic",
                "SortedSet`1+Enumerator",
                0x0000_0101,
                Some(TypeId::VALUE_TYPE),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::LINKED_LIST,
                "System.Collections.Generic",
                "LinkedList`1",
                0x0000_0001,
                Some(TypeId::OBJECT),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::LINKED_LIST_NODE,
                "System.Collections.Generic",
                "LinkedListNode`1",
                0x0000_0001,
                Some(TypeId::OBJECT),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::LINKED_LIST_ENUMERATOR,
                "System.Collections.Generic",
                "LinkedList`1+Enumerator",
                0x0000_0101,
                Some(TypeId::VALUE_TYPE),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::LAZY_OF_T,
                "System",
                "Lazy`1",
                0x0000_0001,
                Some(TypeId::OBJECT),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::LAZY_THREAD_SAFETY_MODE,
                "System.Threading",
                "LazyThreadSafetyMode",
                0x0000_0101,
                Some(TypeId::ENUM),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::ARITHMETIC_EXCEPTION,
                "System",
                "ArithmeticException",
                0x0000_0001,
                Some(TypeId::SYSTEM_EXCEPTION),
                exception_fields.clone(),
            ),
            make_builtin(
                TypeId::COMPLEX,
                "System.Numerics",
                "Complex",
                0x0000_0101,
                Some(TypeId::VALUE_TYPE),
                FieldLayout::from_fields(vec![
                    FieldDescriptor {
                        token: MetadataToken::NULL,
                        owner_type_id: TypeId::COMPLEX,
                        name: String::from("m_real"),
                        flags: 0,
                        is_static: false,
                        slot_index: 0,
                        field_type: ElementType::R8,
                        default_value: ManagedValue::F64(0),
                    },
                    FieldDescriptor {
                        token: MetadataToken::NULL,
                        owner_type_id: TypeId::COMPLEX,
                        name: String::from("m_imaginary"),
                        flags: 0,
                        is_static: false,
                        slot_index: 1,
                        field_type: ElementType::R8,
                        default_value: ManagedValue::F64(0),
                    },
                ]),
            ),
            make_builtin(
                TypeId::VECTOR2,
                "System.Numerics",
                "Vector2",
                0x0000_0101,
                Some(TypeId::VALUE_TYPE),
                FieldLayout::from_fields(
                    ["X", "Y"]
                        .iter()
                        .enumerate()
                        .map(|(slot_index, name)| FieldDescriptor {
                            token: MetadataToken::NULL,
                            owner_type_id: TypeId::VECTOR2,
                            name: (*name).to_owned(),
                            flags: 0,
                            is_static: false,
                            slot_index,
                            field_type: ElementType::R4,
                            default_value: ManagedValue::F32(0),
                        })
                        .collect(),
                ),
            ),
            make_builtin(
                TypeId::VECTOR3,
                "System.Numerics",
                "Vector3",
                0x0000_0101,
                Some(TypeId::VALUE_TYPE),
                FieldLayout::from_fields(
                    ["X", "Y", "Z"]
                        .iter()
                        .enumerate()
                        .map(|(slot_index, name)| FieldDescriptor {
                            token: MetadataToken::NULL,
                            owner_type_id: TypeId::VECTOR3,
                            name: (*name).to_owned(),
                            flags: 0,
                            is_static: false,
                            slot_index,
                            field_type: ElementType::R4,
                            default_value: ManagedValue::F32(0),
                        })
                        .collect(),
                ),
            ),
            make_builtin(
                TypeId::VECTOR4,
                "System.Numerics",
                "Vector4",
                0x0000_0101,
                Some(TypeId::VALUE_TYPE),
                FieldLayout::from_fields(
                    ["X", "Y", "Z", "W"]
                        .iter()
                        .enumerate()
                        .map(|(slot_index, name)| FieldDescriptor {
                            token: MetadataToken::NULL,
                            owner_type_id: TypeId::VECTOR4,
                            name: (*name).to_owned(),
                            flags: 0,
                            is_static: false,
                            slot_index,
                            field_type: ElementType::R4,
                            default_value: ManagedValue::F32(0),
                        })
                        .collect(),
                ),
            ),
            make_builtin(
                TypeId::MATRIX4X4,
                "System.Numerics",
                "Matrix4x4",
                0x0000_0101,
                Some(TypeId::VALUE_TYPE),
                FieldLayout::from_fields(
                    [
                        "M11", "M12", "M13", "M14", "M21", "M22", "M23", "M24", "M31", "M32",
                        "M33", "M34", "M41", "M42", "M43", "M44",
                    ]
                    .iter()
                    .enumerate()
                    .map(|(slot_index, name)| FieldDescriptor {
                        token: MetadataToken::NULL,
                        owner_type_id: TypeId::MATRIX4X4,
                        name: (*name).to_owned(),
                        flags: 0,
                        is_static: false,
                        slot_index,
                        field_type: ElementType::R4,
                        default_value: ManagedValue::F32(0),
                    })
                    .collect(),
                ),
            ),
            make_builtin(
                TypeId::QUATERNION,
                "System.Numerics",
                "Quaternion",
                0x0000_0101,
                Some(TypeId::VALUE_TYPE),
                FieldLayout::from_fields(
                    ["X", "Y", "Z", "W"]
                        .iter()
                        .enumerate()
                        .map(|(slot_index, name)| FieldDescriptor {
                            token: MetadataToken::NULL,
                            owner_type_id: TypeId::QUATERNION,
                            name: (*name).to_owned(),
                            flags: 0,
                            is_static: false,
                            slot_index,
                            field_type: ElementType::R4,
                            default_value: ManagedValue::F32(0),
                        })
                        .collect(),
                ),
            ),
            make_builtin(
                TypeId::SHA384,
                "System.Security.Cryptography",
                "SHA384",
                0x0000_0081,
                Some(TypeId::HASH_ALGORITHM),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::SHA512,
                "System.Security.Cryptography",
                "SHA512",
                0x0000_0081,
                Some(TypeId::HASH_ALGORITHM),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::HMAC_SHA384,
                "System.Security.Cryptography",
                "HMACSHA384",
                0x0000_0001,
                Some(TypeId::HMAC),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::HMAC_SHA512,
                "System.Security.Cryptography",
                "HMACSHA512",
                0x0000_0001,
                Some(TypeId::HMAC),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::HASH_ALGORITHM_NAME,
                "System.Security.Cryptography",
                "HashAlgorithmName",
                0x0000_0101,
                Some(TypeId::VALUE_TYPE),
                FieldLayout::from_fields(vec![FieldDescriptor {
                    token: MetadataToken::NULL,
                    owner_type_id: TypeId::HASH_ALGORITHM_NAME,
                    name: String::from("_name"),
                    flags: 0,
                    is_static: false,
                    slot_index: 0,
                    field_type: ElementType::String,
                    default_value: ManagedValue::Null,
                }]),
            ),
            make_builtin(
                TypeId::RFC2898_DERIVE_BYTES,
                "System.Security.Cryptography",
                "Rfc2898DeriveBytes",
                0x0000_0001,
                Some(TypeId::OBJECT),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::HKDF,
                "System.Security.Cryptography",
                "HKDF",
                0x0000_0181,
                Some(TypeId::OBJECT),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::ORDERED_DICTIONARY,
                "System.Collections.Generic",
                "OrderedDictionary`2",
                0x0000_0001,
                Some(TypeId::OBJECT),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::ORDERED_DICTIONARY_ENUMERATOR,
                "System.Collections.Generic",
                "OrderedDictionary`2+Enumerator",
                0x0000_0101,
                Some(TypeId::VALUE_TYPE),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::ORDERED_DICTIONARY_KEY_COLLECTION,
                "System.Collections.Generic",
                "OrderedDictionary`2+KeyCollection",
                0x0000_0001,
                Some(TypeId::OBJECT),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::ORDERED_DICTIONARY_KEY_COLLECTION_ENUMERATOR,
                "System.Collections.Generic",
                "OrderedDictionary`2+KeyCollection+Enumerator",
                0x0000_0101,
                Some(TypeId::VALUE_TYPE),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::ORDERED_DICTIONARY_VALUE_COLLECTION,
                "System.Collections.Generic",
                "OrderedDictionary`2+ValueCollection",
                0x0000_0001,
                Some(TypeId::OBJECT),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::ORDERED_DICTIONARY_VALUE_COLLECTION_ENUMERATOR,
                "System.Collections.Generic",
                "OrderedDictionary`2+ValueCollection+Enumerator",
                0x0000_0101,
                Some(TypeId::VALUE_TYPE),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::FROZEN_DICTIONARY_STATIC,
                "System.Collections.Frozen",
                "FrozenDictionary",
                0x0000_0181,
                Some(TypeId::OBJECT),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::FROZEN_DICTIONARY,
                "System.Collections.Frozen",
                "FrozenDictionary`2",
                0x0000_0081,
                Some(TypeId::OBJECT),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::FROZEN_DICTIONARY_ENUMERATOR,
                "System.Collections.Frozen",
                "FrozenDictionary`2+Enumerator",
                0x0000_0101,
                Some(TypeId::VALUE_TYPE),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::FROZEN_SET_STATIC,
                "System.Collections.Frozen",
                "FrozenSet",
                0x0000_0181,
                Some(TypeId::OBJECT),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::FROZEN_SET,
                "System.Collections.Frozen",
                "FrozenSet`1",
                0x0000_0081,
                Some(TypeId::OBJECT),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::FROZEN_SET_ENUMERATOR,
                "System.Collections.Frozen",
                "FrozenSet`1+Enumerator",
                0x0000_0101,
                Some(TypeId::VALUE_TYPE),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::SEARCH_VALUES_STATIC,
                "System.Buffers",
                "SearchValues",
                0x0000_0181,
                Some(TypeId::OBJECT),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::SEARCH_VALUES_OF_T,
                "System.Buffers",
                "SearchValues`1",
                0x0000_0001,
                Some(TypeId::OBJECT),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::PERIODIC_TIMER,
                "System.Threading",
                "PeriodicTimer",
                0x0000_0101,
                Some(TypeId::OBJECT),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::ACTIVITY_SOURCE,
                "System.Diagnostics",
                "ActivitySource",
                0x0000_0101,
                Some(TypeId::OBJECT),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::ACTIVITY,
                "System.Diagnostics",
                "Activity",
                0x0000_0001,
                Some(TypeId::OBJECT),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::ACTIVITY_LISTENER,
                "System.Diagnostics",
                "ActivityListener",
                0x0000_0101,
                Some(TypeId::OBJECT),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::ACTIVITY_EVENT,
                "System.Diagnostics",
                "ActivityEvent",
                0x0000_0101,
                Some(TypeId::VALUE_TYPE),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::ACTIVITY_TRACE_ID,
                "System.Diagnostics",
                "ActivityTraceId",
                0x0000_0101,
                Some(TypeId::VALUE_TYPE),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::ACTIVITY_SPAN_ID,
                "System.Diagnostics",
                "ActivitySpanId",
                0x0000_0101,
                Some(TypeId::VALUE_TYPE),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::ACTIVITY_CONTEXT,
                "System.Diagnostics",
                "ActivityContext",
                0x0000_0101,
                Some(TypeId::VALUE_TYPE),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::ACTIVITY_CREATION_OPTIONS,
                "System.Diagnostics",
                "ActivityCreationOptions`1",
                0x0000_0101,
                Some(TypeId::VALUE_TYPE),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::ACTIVITY_KIND,
                "System.Diagnostics",
                "ActivityKind",
                0x0000_0101,
                Some(TypeId::ENUM),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::ACTIVITY_STATUS_CODE,
                "System.Diagnostics",
                "ActivityStatusCode",
                0x0000_0101,
                Some(TypeId::ENUM),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::ACTIVITY_SAMPLING_RESULT,
                "System.Diagnostics",
                "ActivitySamplingResult",
                0x0000_0101,
                Some(TypeId::ENUM),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::ACTIVITY_TRACE_FLAGS,
                "System.Diagnostics",
                "ActivityTraceFlags",
                0x0000_0101,
                Some(TypeId::ENUM),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::SAMPLE_ACTIVITY,
                "System.Diagnostics",
                "SampleActivity`1",
                0x0000_0101,
                Some(TypeId::MULTICAST_DELEGATE),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::WEB_SOCKET,
                "System.Net.WebSockets",
                "WebSocket",
                0x0000_0081,
                Some(TypeId::OBJECT),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::CLIENT_WEB_SOCKET,
                "System.Net.WebSockets",
                "ClientWebSocket",
                0x0000_0101,
                Some(TypeId::WEB_SOCKET),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::WEB_SOCKET_RECEIVE_RESULT,
                "System.Net.WebSockets",
                "WebSocketReceiveResult",
                0x0000_0001,
                Some(TypeId::OBJECT),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::WEB_SOCKET_STATE,
                "System.Net.WebSockets",
                "WebSocketState",
                0x0000_0101,
                Some(TypeId::ENUM),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::WEB_SOCKET_MESSAGE_TYPE,
                "System.Net.WebSockets",
                "WebSocketMessageType",
                0x0000_0101,
                Some(TypeId::ENUM),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::WEB_SOCKET_CLOSE_STATUS,
                "System.Net.WebSockets",
                "WebSocketCloseStatus",
                0x0000_0101,
                Some(TypeId::ENUM),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::WEB_SOCKET_EXCEPTION,
                "System.Net.WebSockets",
                "WebSocketException",
                0x0000_0001,
                Some(TypeId::EXCEPTION),
                exception_fields.clone(),
            ),
            make_builtin(
                TypeId::OUT_OF_MEMORY_EXCEPTION,
                "System",
                "OutOfMemoryException",
                0x0000_0001,
                Some(TypeId::SYSTEM_EXCEPTION),
                exception_fields.clone(),
            ),
            make_builtin(
                TypeId::CONCURRENT_QUEUE,
                "System.Collections.Concurrent",
                "ConcurrentQueue`1",
                0x0000_0001,
                Some(TypeId::OBJECT),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::CONCURRENT_BAG,
                "System.Collections.Concurrent",
                "ConcurrentBag`1",
                0x0000_0001,
                Some(TypeId::OBJECT),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::BLOCKING_COLLECTION,
                "System.Collections.Concurrent",
                "BlockingCollection`1",
                0x0000_0001,
                Some(TypeId::OBJECT),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::BLOCKING_COLLECTION_CONSUMING_ENUMERABLE,
                "System.Collections.Concurrent",
                "BlockingCollection`1+ConsumingEnumerable",
                0x0000_0101,
                Some(TypeId::OBJECT),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::BLOCKING_COLLECTION_CONSUMING_ENUMERATOR,
                "System.Collections.Concurrent",
                "BlockingCollection`1+ConsumingEnumerator",
                0x0000_0101,
                Some(TypeId::OBJECT),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::COMPOSITE_FORMAT,
                "System.Text",
                "CompositeFormat",
                0x0000_0101,
                Some(TypeId::OBJECT),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::METER,
                "System.Diagnostics.Metrics",
                "Meter",
                0x0000_0001,
                Some(TypeId::OBJECT),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::INSTRUMENT,
                "System.Diagnostics.Metrics",
                "Instrument",
                0x0000_0081,
                Some(TypeId::OBJECT),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::INSTRUMENT_OF_T,
                "System.Diagnostics.Metrics",
                "Instrument`1",
                0x0000_0081,
                Some(TypeId::INSTRUMENT),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::COUNTER_OF_T,
                "System.Diagnostics.Metrics",
                "Counter`1",
                0x0000_0101,
                Some(TypeId::INSTRUMENT_OF_T),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::UP_DOWN_COUNTER_OF_T,
                "System.Diagnostics.Metrics",
                "UpDownCounter`1",
                0x0000_0101,
                Some(TypeId::INSTRUMENT_OF_T),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::HISTOGRAM_OF_T,
                "System.Diagnostics.Metrics",
                "Histogram`1",
                0x0000_0101,
                Some(TypeId::INSTRUMENT_OF_T),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::METER_LISTENER,
                "System.Diagnostics.Metrics",
                "MeterListener",
                0x0000_0101,
                Some(TypeId::OBJECT),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::MEASUREMENT_CALLBACK,
                "System.Diagnostics.Metrics",
                "MeasurementCallback`1",
                0x0000_0101,
                Some(TypeId::MULTICAST_DELEGATE),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::TIME_PROVIDER,
                "System",
                "TimeProvider",
                0x0000_0081,
                Some(TypeId::OBJECT),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::HTTP_CLIENT_JSON_EXTENSIONS,
                "System.Net.Http.Json",
                "HttpClientJsonExtensions",
                0x0000_0181,
                Some(TypeId::OBJECT),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::HTTP_CONTENT_JSON_EXTENSIONS,
                "System.Net.Http.Json",
                "HttpContentJsonExtensions",
                0x0000_0181,
                Some(TypeId::OBJECT),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::JSON_CONTENT,
                "System.Net.Http.Json",
                "JsonContent",
                0x0000_0101,
                Some(TypeId::HTTP_CONTENT),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::HTTP_CONTENT_HEADERS,
                "System.Net.Http.Headers",
                "HttpContentHeaders",
                0x0000_0101,
                Some(TypeId::OBJECT),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::MEDIA_TYPE_HEADER_VALUE,
                "System.Net.Http.Headers",
                "MediaTypeHeaderValue",
                0x0000_0001,
                Some(TypeId::OBJECT),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::STRING_CONTENT,
                "System.Net.Http",
                "StringContent",
                0x0000_0001,
                Some(TypeId::HTTP_CONTENT),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::CRYPTOGRAPHIC_EXCEPTION,
                "System.Security.Cryptography",
                "CryptographicException",
                0x0000_0001,
                Some(TypeId::SYSTEM_EXCEPTION),
                exception_fields.clone(),
            ),
            make_builtin(
                TypeId::AUTHENTICATION_TAG_MISMATCH_EXCEPTION,
                "System.Security.Cryptography",
                "AuthenticationTagMismatchException",
                0x0000_0101,
                Some(TypeId::CRYPTOGRAPHIC_EXCEPTION),
                exception_fields.clone(),
            ),
            make_builtin(
                TypeId::AES_GCM,
                "System.Security.Cryptography",
                "AesGcm",
                0x0000_0101,
                Some(TypeId::OBJECT),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::KEY_SIZES,
                "System.Security.Cryptography",
                "KeySizes",
                0x0000_0101,
                Some(TypeId::OBJECT),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::THREADING_LOCK,
                "System.Threading",
                "Lock",
                0x0000_0101,
                Some(TypeId::OBJECT),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::THREADING_LOCK_SCOPE,
                "System.Threading",
                "Lock+Scope",
                0x0000_0101,
                Some(TypeId::VALUE_TYPE),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::READER_WRITER_LOCK_SLIM,
                "System.Threading",
                "ReaderWriterLockSlim",
                0x0000_0001,
                Some(TypeId::OBJECT),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::LOCK_RECURSION_POLICY,
                "System.Threading",
                "LockRecursionPolicy",
                0x0000_0101,
                Some(TypeId::ENUM),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::LOCK_RECURSION_EXCEPTION,
                "System.Threading",
                "LockRecursionException",
                0x0000_0001,
                Some(TypeId::EXCEPTION),
                exception_fields,
            ),
            make_builtin(
                TypeId::COUNTDOWN_EVENT,
                "System.Threading",
                "CountdownEvent",
                0x0000_0001,
                Some(TypeId::OBJECT),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::CHACHA20_POLY1305,
                "System.Security.Cryptography",
                "ChaCha20Poly1305",
                0x0000_0101,
                Some(TypeId::OBJECT),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::BASE64_URL,
                "System.Buffers.Text",
                "Base64Url",
                0x0000_0181,
                Some(TypeId::OBJECT),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::RUNE,
                "System.Text",
                "Rune",
                0x0000_0101,
                Some(TypeId::VALUE_TYPE),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::STRING_RUNE_ENUMERATOR,
                "System.Text",
                "StringRuneEnumerator",
                0x0000_0101,
                Some(TypeId::VALUE_TYPE),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::OPERATION_STATUS,
                "System.Buffers",
                "OperationStatus",
                0x0000_0101,
                Some(TypeId::ENUM),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::JSON_NODE,
                "System.Text.Json.Nodes",
                "JsonNode",
                0x0000_0081,
                Some(TypeId::OBJECT),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::JSON_OBJECT,
                "System.Text.Json.Nodes",
                "JsonObject",
                0x0000_0101,
                Some(TypeId::JSON_NODE),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::JSON_ARRAY,
                "System.Text.Json.Nodes",
                "JsonArray",
                0x0000_0101,
                Some(TypeId::JSON_NODE),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::JSON_VALUE,
                "System.Text.Json.Nodes",
                "JsonValue",
                0x0000_0081,
                Some(TypeId::JSON_NODE),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::JSON_NODE_OPTIONS,
                "System.Text.Json.Nodes",
                "JsonNodeOptions",
                0x0000_0101,
                Some(TypeId::VALUE_TYPE),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::SEQUENCE_POSITION,
                "System",
                "SequencePosition",
                0x0000_0101,
                Some(TypeId::VALUE_TYPE),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::READONLY_SEQUENCE_OF_T,
                "System.Buffers",
                "ReadOnlySequence`1",
                0x0000_0101,
                Some(TypeId::VALUE_TYPE),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::BUFFERS_EXTENSIONS,
                "System.Buffers",
                "BuffersExtensions",
                0x0000_0181,
                Some(TypeId::OBJECT),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::IBUFFER_WRITER_OF_T,
                "System.Buffers",
                "IBufferWriter`1",
                0x0000_00A1,
                None,
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::PIPE_OPTIONS,
                "System.IO.Pipelines",
                "PipeOptions",
                0x0000_0001,
                Some(TypeId::OBJECT),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::PIPE,
                "System.IO.Pipelines",
                "Pipe",
                0x0000_0101,
                Some(TypeId::OBJECT),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::PIPE_WRITER,
                "System.IO.Pipelines",
                "PipeWriter",
                0x0000_0081,
                Some(TypeId::OBJECT),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::PIPE_READER,
                "System.IO.Pipelines",
                "PipeReader",
                0x0000_0081,
                Some(TypeId::OBJECT),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::PIPE_READ_RESULT,
                "System.IO.Pipelines",
                "ReadResult",
                0x0000_0101,
                Some(TypeId::VALUE_TYPE),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::PIPE_FLUSH_RESULT,
                "System.IO.Pipelines",
                "FlushResult",
                0x0000_0101,
                Some(TypeId::VALUE_TYPE),
                FieldLayout::new(),
            ),
            make_builtin(
                TypeId::PIPE_SCHEDULER,
                "System.IO.Pipelines",
                "PipeScheduler",
                0x0000_0081,
                Some(TypeId::OBJECT),
                FieldLayout::new(),
            ),
        ];

        for mut desc in builtins {
            populate_builtin_enum_metadata(&mut desc);
            let idx = self.types.len();
            self.by_id.insert(desc.id, idx);
            self.by_full_name.insert(desc.full_name.clone(), desc.id);
            self.types.push(desc);
        }
    }
}

#[allow(clippy::too_many_lines)]
fn builtin_type_id_by_name(namespace: &str, name: &str) -> Option<TypeId> {
    match (namespace, name) {
        ("System", "Object") => Some(TypeId::OBJECT),
        ("System", "String") => Some(TypeId::STRING),
        ("System", "Array") => Some(TypeId::ARRAY),
        ("System", "Exception") => Some(TypeId::EXCEPTION),
        ("System", "SystemException") => Some(TypeId::SYSTEM_EXCEPTION),
        ("System", "NullReferenceException") => Some(TypeId::NULL_REFERENCE_EXCEPTION),
        ("System", "DivideByZeroException") => Some(TypeId::DIVIDE_BY_ZERO_EXCEPTION),
        ("System", "IndexOutOfRangeException") => Some(TypeId::INDEX_OUT_OF_RANGE_EXCEPTION),
        ("System", "InvalidCastException") => Some(TypeId::INVALID_CAST_EXCEPTION),
        ("System", "OverflowException") => Some(TypeId::OVERFLOW_EXCEPTION),
        ("System", "ArgumentException") => Some(TypeId::ARGUMENT_EXCEPTION),
        ("System", "ArgumentNullException") => Some(TypeId::ARGUMENT_NULL_EXCEPTION),
        ("System", "ArgumentOutOfRangeException") => Some(TypeId::ARGUMENT_OUT_OF_RANGE_EXCEPTION),
        ("System.Threading", "SynchronizationLockException") => {
            Some(TypeId::SYNCHRONIZATION_LOCK_EXCEPTION)
        }
        ("System.Collections.Generic", "KeyNotFoundException") => {
            Some(TypeId::KEY_NOT_FOUND_EXCEPTION)
        }
        ("System.IO", "IOException") => Some(TypeId::IO_EXCEPTION),
        ("System.IO", "FileNotFoundException") => Some(TypeId::FILE_NOT_FOUND_EXCEPTION),
        ("System.IO", "DirectoryNotFoundException") => Some(TypeId::DIRECTORY_NOT_FOUND_EXCEPTION),
        ("System", "DllNotFoundException") => Some(TypeId::DLL_NOT_FOUND_EXCEPTION),
        ("System", "EntryPointNotFoundException") => Some(TypeId::ENTRY_POINT_NOT_FOUND_EXCEPTION),
        ("System", "InvalidOperationException") => Some(TypeId::INVALID_OPERATION_EXCEPTION),
        ("System", "AggregateException") => Some(TypeId::AGGREGATE_EXCEPTION),
        ("System.Text.Json", "JsonException") => Some(TypeId::JSON_EXCEPTION),
        ("System.Net.Http", "HttpRequestException") => Some(TypeId::HTTP_REQUEST_EXCEPTION),
        ("System.Reflection", "TargetInvocationException") => {
            Some(TypeId::TARGET_INVOCATION_EXCEPTION)
        }
        ("System", "NotSupportedException") => Some(TypeId::NOT_SUPPORTED_EXCEPTION),
        ("System", "FormatException") => Some(TypeId::FORMAT_EXCEPTION),
        ("System", "IDisposable") => Some(TypeId::IDISPOSABLE),
        ("System.Collections", "IEnumerable") => Some(TypeId::IENUMERABLE),
        ("System.Collections", "IEnumerator") => Some(TypeId::IENUMERATOR),
        ("System.Collections.Generic", "IEnumerable`1") => Some(TypeId::IENUMERABLE_OF_T),
        ("System.Collections.Generic", "IEnumerator`1") => Some(TypeId::IENUMERATOR_OF_T),
        ("System.Linq", "IOrderedEnumerable`1") => Some(TypeId::IORDERED_ENUMERABLE_OF_T),
        ("System.Collections.Generic", "ICollection`1") => Some(TypeId::ICOLLECTION_OF_T),
        ("System.Collections.Generic", "IList`1") => Some(TypeId::ILIST_OF_T),
        ("System.Collections.Generic", "IReadOnlyCollection`1") => {
            Some(TypeId::IREADONLY_COLLECTION_OF_T)
        }
        ("System.Collections.Generic", "IReadOnlyList`1") => Some(TypeId::IREADONLY_LIST_OF_T),
        ("System.Collections.Generic", "KeyValuePair`2") => Some(TypeId::KEY_VALUE_PAIR),
        ("System.Collections.Generic", "List`1+Enumerator") => Some(TypeId::LIST_ENUMERATOR),
        ("System.Collections.Generic", "Dictionary`2+Enumerator") => {
            Some(TypeId::DICTIONARY_ENUMERATOR)
        }
        ("System.Collections.Generic", "Dictionary`2+KeyCollection") => {
            Some(TypeId::DICTIONARY_KEY_COLLECTION)
        }
        ("System.Collections.Generic", "Dictionary`2+KeyCollection+Enumerator") => {
            Some(TypeId::DICTIONARY_KEY_COLLECTION_ENUMERATOR)
        }
        ("System.Collections.Generic", "Dictionary`2+ValueCollection") => {
            Some(TypeId::DICTIONARY_VALUE_COLLECTION)
        }
        ("System.Collections.Generic", "Dictionary`2+ValueCollection+Enumerator") => {
            Some(TypeId::DICTIONARY_VALUE_COLLECTION_ENUMERATOR)
        }
        ("System", "CharEnumerator") => Some(TypeId::CHAR_ENUMERATOR),
        ("System", "Span`1") => Some(TypeId::SPAN_OF_T),
        ("System", "ReadOnlySpan`1") => Some(TypeId::READONLY_SPAN_OF_T),
        ("System", "Span`1+Enumerator") => Some(TypeId::SPAN_ENUMERATOR),
        ("System", "ReadOnlySpan`1+Enumerator") => Some(TypeId::READONLY_SPAN_ENUMERATOR),
        ("System", "Type") => Some(TypeId::TYPE),
        ("System", "RuntimeTypeHandle") => Some(TypeId::RUNTIME_TYPE_HANDLE),
        ("System.Reflection", "MemberInfo") => Some(TypeId::MEMBER_INFO),
        ("System.Reflection", "MethodBase") => Some(TypeId::METHOD_BASE),
        ("System.Reflection", "MethodInfo") => Some(TypeId::METHOD_INFO),
        ("System.Reflection", "FieldInfo") => Some(TypeId::FIELD_INFO),
        ("System.Reflection", "PropertyInfo") => Some(TypeId::PROPERTY_INFO),
        ("System.Net.Http", "HttpClient") => Some(TypeId::HTTP_CLIENT),
        ("System.Net.Http", "HttpResponseMessage") => Some(TypeId::HTTP_RESPONSE_MESSAGE),
        ("System.Net.Http", "HttpContent") => Some(TypeId::HTTP_CONTENT),
        ("System.Threading.Tasks", "Task") => Some(TypeId::TASK),
        ("System.Threading.Tasks", "Task`1") => Some(TypeId::TASK_OF_T),
        ("System.Runtime.CompilerServices", "TaskAwaiter") => Some(TypeId::TASK_AWAITER),
        ("System.Runtime.CompilerServices", "TaskAwaiter`1") => Some(TypeId::TASK_AWAITER_OF_T),
        ("System.Runtime.CompilerServices", "AsyncTaskMethodBuilder") => {
            Some(TypeId::ASYNC_TASK_METHOD_BUILDER)
        }
        ("System.Runtime.CompilerServices", "AsyncTaskMethodBuilder`1") => {
            Some(TypeId::ASYNC_TASK_METHOD_BUILDER_OF_T)
        }
        ("System.Runtime.CompilerServices", "IAsyncStateMachine") => {
            Some(TypeId::IASYNC_STATE_MACHINE)
        }
        ("System.Text", "StringBuilder") => Some(TypeId::STRING_BUILDER),
        ("System.Collections.Generic", "List`1")
        | ("System.Collections.ObjectModel", "ReadOnlyCollection`1") => Some(TypeId::LIST),
        ("System.Collections.Generic", "Dictionary`2") => Some(TypeId::DICTIONARY),
        ("System", "Delegate") => Some(TypeId::DELEGATE),
        ("System", "MulticastDelegate") => Some(TypeId::MULTICAST_DELEGATE),
        ("System", "Action") | ("System.Threading", "ThreadStart") => Some(TypeId::ACTION),
        ("System", "Func`1") => Some(TypeId::FUNC_1),
        ("System.Threading", "Thread") => Some(TypeId::THREAD),
        ("System", "ValueType") => Some(TypeId::VALUE_TYPE),
        ("System", "Boolean") => Some(TypeId::BOOLEAN),
        ("System", "Char") => Some(TypeId::CHAR),
        ("System", "SByte") => Some(TypeId::SBYTE),
        ("System", "Byte") => Some(TypeId::BYTE),
        ("System", "Int16") => Some(TypeId::INT16),
        ("System", "UInt16") => Some(TypeId::UINT16),
        ("System", "Int32") => Some(TypeId::INT32),
        ("System", "UInt32") => Some(TypeId::UINT32),
        ("System", "Int64") => Some(TypeId::INT64),
        ("System", "UInt64") => Some(TypeId::UINT64),
        ("System", "IntPtr") => Some(TypeId::INT_PTR),
        ("System", "UIntPtr") => Some(TypeId::UINT_PTR),
        ("System", "Single") => Some(TypeId::SINGLE),
        ("System", "Double") => Some(TypeId::DOUBLE),
        ("System", "Nullable`1") => Some(TypeId::NULLABLE_OF_T),
        ("System", "Decimal") => Some(TypeId::DECIMAL),
        ("System", "DateTime") => Some(TypeId::DATE_TIME),
        ("System", "TimeSpan") => Some(TypeId::TIME_SPAN),
        ("System", "Guid") => Some(TypeId::GUID),
        ("System.Runtime.CompilerServices", "DefaultInterpolatedStringHandler") => {
            Some(TypeId::DEFAULT_INTERPOLATED_STRING_HANDLER)
        }
        ("System.Collections.Generic", "EqualityComparer`1") => {
            Some(TypeId::EQUALITY_COMPARER_OF_T)
        }
        ("System", "DayOfWeek") => Some(TypeId::DAY_OF_WEEK),
        ("System", "DateTimeKind") => Some(TypeId::DATE_TIME_KIND),
        ("System", "StringComparison") => Some(TypeId::STRING_COMPARISON),
        ("System", "StringSplitOptions") => Some(TypeId::STRING_SPLIT_OPTIONS),
        ("System", "MidpointRounding") => Some(TypeId::MIDPOINT_ROUNDING),
        ("System.Collections.Generic", "HashSet`1") => Some(TypeId::HASH_SET),
        ("System.Collections.Generic", "HashSet`1+Enumerator") => Some(TypeId::HASH_SET_ENUMERATOR),
        ("System.Collections.Generic", "Queue`1") => Some(TypeId::QUEUE),
        ("System.Collections.Generic", "Queue`1+Enumerator") => Some(TypeId::QUEUE_ENUMERATOR),
        ("System.Collections.Generic", "Stack`1") => Some(TypeId::STACK),
        ("System.Collections.Generic", "Stack`1+Enumerator") => Some(TypeId::STACK_ENUMERATOR),
        ("System.Collections.Concurrent", "ConcurrentDictionary`2") => {
            Some(TypeId::CONCURRENT_DICTIONARY)
        }
        ("System.Text", "Encoding" | "UTF8Encoding" | "ASCIIEncoding") => Some(TypeId::ENCODING),
        ("System.IO", "Stream") => Some(TypeId::STREAM),
        ("System.IO", "MemoryStream") => Some(TypeId::MEMORY_STREAM),
        ("System.IO", "TextReader") => Some(TypeId::TEXT_READER),
        ("System.IO", "StreamReader") => Some(TypeId::STREAM_READER),
        ("System.IO", "TextWriter") => Some(TypeId::TEXT_WRITER),
        ("System.IO", "StreamWriter") => Some(TypeId::STREAM_WRITER),
        ("System.IO", "SeekOrigin") => Some(TypeId::SEEK_ORIGIN),
        ("System.Diagnostics", "Stopwatch") => Some(TypeId::STOPWATCH),
        ("System.Text.RegularExpressions", "Regex") => Some(TypeId::REGEX),
        ("System.Text.RegularExpressions", "RegexOptions") => Some(TypeId::REGEX_OPTIONS),
        ("System.Text.RegularExpressions", "Capture") => Some(TypeId::REGEX_CAPTURE),
        ("System.Text.RegularExpressions", "Group") => Some(TypeId::REGEX_GROUP),
        ("System.Text.RegularExpressions", "Match") => Some(TypeId::REGEX_MATCH),
        ("System.Text.RegularExpressions", "GroupCollection") => {
            Some(TypeId::REGEX_GROUP_COLLECTION)
        }
        ("System.Text.RegularExpressions", "MatchCollection") => {
            Some(TypeId::REGEX_MATCH_COLLECTION)
        }
        ("System.Text.RegularExpressions", "RegexParseException") => {
            Some(TypeId::REGEX_PARSE_EXCEPTION)
        }
        ("System", "ObjectDisposedException") => Some(TypeId::OBJECT_DISPOSED_EXCEPTION),
        ("System", "OperationCanceledException") => Some(TypeId::OPERATION_CANCELED_EXCEPTION),
        ("System.Threading.Tasks", "TaskCanceledException") => {
            Some(TypeId::TASK_CANCELED_EXCEPTION)
        }
        ("System.Threading", "SemaphoreFullException") => Some(TypeId::SEMAPHORE_FULL_EXCEPTION),
        ("System.Threading.Channels", "ChannelClosedException") => {
            Some(TypeId::CHANNEL_CLOSED_EXCEPTION)
        }
        ("System.Threading", "CancellationTokenSource") => Some(TypeId::CANCELLATION_TOKEN_SOURCE),
        ("System.Threading", "CancellationToken") => Some(TypeId::CANCELLATION_TOKEN),
        ("System.Threading", "CancellationTokenRegistration") => {
            Some(TypeId::CANCELLATION_TOKEN_REGISTRATION)
        }
        ("System.Threading.Tasks", "TaskCompletionSource") => Some(TypeId::TASK_COMPLETION_SOURCE),
        ("System.Threading.Tasks", "TaskCompletionSource`1") => {
            Some(TypeId::TASK_COMPLETION_SOURCE_OF_T)
        }
        ("System.Threading", "SemaphoreSlim") => Some(TypeId::SEMAPHORE_SLIM),
        ("System.Threading.Channels", "Channel") => Some(TypeId::CHANNEL),
        ("System.Threading.Channels", "Channel`1") => Some(TypeId::CHANNEL_OF_T),
        ("System.Threading.Channels", "Channel`2") => Some(TypeId::CHANNEL_OF_TW_TR),
        ("System.Threading.Channels", "ChannelReader`1") => Some(TypeId::CHANNEL_READER_OF_T),
        ("System.Threading.Channels", "ChannelWriter`1") => Some(TypeId::CHANNEL_WRITER_OF_T),
        ("System.Threading.Tasks", "ValueTask") => Some(TypeId::VALUE_TASK),
        ("System.Threading.Tasks", "ValueTask`1") => Some(TypeId::VALUE_TASK_OF_T),
        ("System.Runtime.CompilerServices", "ValueTaskAwaiter") => Some(TypeId::VALUE_TASK_AWAITER),
        ("System.Runtime.CompilerServices", "ValueTaskAwaiter`1") => {
            Some(TypeId::VALUE_TASK_AWAITER_OF_T)
        }
        ("System.Runtime.CompilerServices", "AsyncValueTaskMethodBuilder") => {
            Some(TypeId::ASYNC_VALUE_TASK_METHOD_BUILDER)
        }
        ("System.Runtime.CompilerServices", "AsyncValueTaskMethodBuilder`1") => {
            Some(TypeId::ASYNC_VALUE_TASK_METHOD_BUILDER_OF_T)
        }
        ("System.Threading.Channels", "BoundedChannelOptions") => {
            Some(TypeId::BOUNDED_CHANNEL_OPTIONS)
        }
        ("System.Threading.Channels", "UnboundedChannelOptions") => {
            Some(TypeId::UNBOUNDED_CHANNEL_OPTIONS)
        }
        ("System.Threading.Channels", "BoundedChannelFullMode") => {
            Some(TypeId::BOUNDED_CHANNEL_FULL_MODE)
        }
        ("System.Threading.Tasks", "TaskCreationOptions") => Some(TypeId::TASK_CREATION_OPTIONS),
        ("System.IO", "InvalidDataException") => Some(TypeId::INVALID_DATA_EXCEPTION),
        ("System.Numerics", "BigInteger") => Some(TypeId::BIG_INTEGER),
        ("System.Text.Json", "JsonDocument") => Some(TypeId::JSON_DOCUMENT),
        ("System.Text.Json", "JsonElement") => Some(TypeId::JSON_ELEMENT),
        ("System.Text.Json", "JsonProperty") => Some(TypeId::JSON_PROPERTY),
        ("System.Text.Json", "JsonValueKind") => Some(TypeId::JSON_VALUE_KIND),
        ("System.Text.Json", "JsonElement+ArrayEnumerator") => Some(TypeId::JSON_ARRAY_ENUMERATOR),
        ("System.Text.Json", "JsonElement+ObjectEnumerator") => {
            Some(TypeId::JSON_OBJECT_ENUMERATOR)
        }
        ("System.Text.Json", "JsonDocumentOptions") => Some(TypeId::JSON_DOCUMENT_OPTIONS),
        ("System.Security.Cryptography", "HashAlgorithm") => Some(TypeId::HASH_ALGORITHM),
        ("System.Security.Cryptography", "KeyedHashAlgorithm") => {
            Some(TypeId::KEYED_HASH_ALGORITHM)
        }
        ("System.Security.Cryptography", "HMAC") => Some(TypeId::HMAC),
        ("System.Security.Cryptography", "SHA256") => Some(TypeId::SHA256),
        ("System.Security.Cryptography", "HMACSHA256") => Some(TypeId::HMAC_SHA256),
        ("System.Security.Cryptography", "CryptographicOperations") => {
            Some(TypeId::CRYPTOGRAPHIC_OPERATIONS)
        }
        ("System.Security.Cryptography", "RandomNumberGenerator") => {
            Some(TypeId::RANDOM_NUMBER_GENERATOR)
        }
        ("System", "Random") => Some(TypeId::RANDOM),
        ("System.IO.Compression", "CompressionMode") => Some(TypeId::COMPRESSION_MODE),
        ("System.IO.Compression", "CompressionLevel") => Some(TypeId::COMPRESSION_LEVEL),
        ("System.IO.Compression", "GZipStream") => Some(TypeId::GZIP_STREAM),
        ("System.IO.Compression", "DeflateStream") => Some(TypeId::DEFLATE_STREAM),
        ("System", "UriFormatException") => Some(TypeId::URI_FORMAT_EXCEPTION),
        ("System.IO", "EndOfStreamException") => Some(TypeId::END_OF_STREAM_EXCEPTION),
        ("System.Net.Sockets", "SocketException") => Some(TypeId::SOCKET_EXCEPTION),
        ("System", "MissingMethodException") => Some(TypeId::MISSING_METHOD_EXCEPTION),
        ("System", "Uri") => Some(TypeId::URI),
        ("System", "UriBuilder") => Some(TypeId::URI_BUILDER),
        ("System", "UriKind") => Some(TypeId::URI_KIND),
        ("System.IO", "FileStream") => Some(TypeId::FILE_STREAM),
        ("System.IO", "FileMode") => Some(TypeId::FILE_MODE),
        ("System.IO", "FileAccess") => Some(TypeId::FILE_ACCESS),
        ("System.IO", "FileShare") => Some(TypeId::FILE_SHARE),
        ("System.IO", "BinaryReader") => Some(TypeId::BINARY_READER),
        ("System.IO", "BinaryWriter") => Some(TypeId::BINARY_WRITER),
        ("System.Net", "IPAddress") => Some(TypeId::IP_ADDRESS),
        ("System.Net", "EndPoint") => Some(TypeId::END_POINT),
        ("System.Net", "IPEndPoint") => Some(TypeId::IP_END_POINT),
        ("System.Net.Sockets", "TcpListener") => Some(TypeId::TCP_LISTENER),
        ("System.Net.Sockets", "TcpClient") => Some(TypeId::TCP_CLIENT),
        ("System.Net.Sockets", "NetworkStream") => Some(TypeId::NETWORK_STREAM),
        ("System", "Attribute") => Some(TypeId::ATTRIBUTE),
        ("System.Reflection", "ConstructorInfo") => Some(TypeId::CONSTRUCTOR_INFO),
        ("System", "Activator") => Some(TypeId::ACTIVATOR),
        ("System.Reflection", "BindingFlags") => Some(TypeId::BINDING_FLAGS),
        ("System", "Enum") => Some(TypeId::ENUM),
        ("System.Reflection", "Assembly") => Some(TypeId::ASSEMBLY),
        ("System.Reflection", "AssemblyName") => Some(TypeId::ASSEMBLY_NAME),
        ("System", "StringComparer") => Some(TypeId::STRING_COMPARER),
        ("System.Collections.Generic", "IEqualityComparer`1") => {
            Some(TypeId::IEQUALITY_COMPARER_OF_T)
        }
        ("System.Xml", "XmlException") => Some(TypeId::XML_EXCEPTION),
        ("System.Xml.Linq", "XObject") => Some(TypeId::XOBJECT),
        ("System.Xml.Linq", "XNode") => Some(TypeId::XNODE),
        ("System.Xml.Linq", "XContainer") => Some(TypeId::XCONTAINER),
        ("System.Xml.Linq", "XElement") => Some(TypeId::XELEMENT),
        ("System.Xml.Linq", "XDocument") => Some(TypeId::XDOCUMENT),
        ("System.Xml.Linq", "XAttribute") => Some(TypeId::XATTRIBUTE),
        ("System.Xml.Linq", "XName") => Some(TypeId::XNAME),
        ("System.Xml.Linq", "XDeclaration") => Some(TypeId::XDECLARATION),
        ("System.Text.Json", "JsonSerializerOptions") => Some(TypeId::JSON_SERIALIZER_OPTIONS),
        ("System.Text.Json", "JsonNamingPolicy") => Some(TypeId::JSON_NAMING_POLICY),
        ("System.Text.Json", "JsonWriterOptions") => Some(TypeId::JSON_WRITER_OPTIONS),
        ("System.Text.Json", "Utf8JsonWriter") => Some(TypeId::UTF8_JSON_WRITER),
        ("System.Text.Json.Serialization", "JsonPropertyNameAttribute") => {
            Some(TypeId::JSON_PROPERTY_NAME_ATTRIBUTE)
        }
        ("System.Text.Json.Serialization", "JsonIgnoreAttribute") => {
            Some(TypeId::JSON_IGNORE_ATTRIBUTE)
        }
        ("System.Collections.Generic", "PriorityQueue`2") => Some(TypeId::PRIORITY_QUEUE),
        ("System", "Index") => Some(TypeId::INDEX),
        ("System", "Range") => Some(TypeId::RANGE),
        ("System", "ValueTuple`2") => Some(TypeId::VALUE_TUPLE_2),
        ("System", "Memory`1") => Some(TypeId::MEMORY_OF_T),
        ("System", "ReadOnlyMemory`1") => Some(TypeId::READONLY_MEMORY_OF_T),
        ("System", "ArraySegment`1") => Some(TypeId::ARRAY_SEGMENT_OF_T),
        ("System.Buffers", "ArrayPool`1") => Some(TypeId::ARRAY_POOL_OF_T),
        ("System.Collections.Immutable", "ImmutableArray`1") => Some(TypeId::IMMUTABLE_ARRAY_OF_T),
        ("System.Collections.Immutable", "ImmutableArray`1+Builder") => {
            Some(TypeId::IMMUTABLE_ARRAY_BUILDER)
        }
        ("System.Collections.Immutable", "ImmutableArray`1+Enumerator") => {
            Some(TypeId::IMMUTABLE_ARRAY_ENUMERATOR)
        }
        ("System.Collections.Immutable", "ImmutableList`1") => Some(TypeId::IMMUTABLE_LIST_OF_T),
        ("System.Collections.Immutable", "ImmutableList`1+Builder") => {
            Some(TypeId::IMMUTABLE_LIST_BUILDER)
        }
        ("System.Collections.Immutable", "ImmutableList`1+Enumerator") => {
            Some(TypeId::IMMUTABLE_LIST_ENUMERATOR)
        }
        ("System.Collections.Immutable", "ImmutableDictionary`2") => {
            Some(TypeId::IMMUTABLE_DICTIONARY_OF_KV)
        }
        ("System.Collections.Immutable", "ImmutableDictionary`2+Builder") => {
            Some(TypeId::IMMUTABLE_DICTIONARY_BUILDER)
        }
        ("System.Collections.Immutable", "ImmutableDictionary`2+Enumerator") => {
            Some(TypeId::IMMUTABLE_DICTIONARY_ENUMERATOR)
        }
        ("System.Collections.Immutable", "ImmutableArray") => Some(TypeId::IMMUTABLE_ARRAY_STATIC),
        ("System.Collections.Immutable", "ImmutableList") => Some(TypeId::IMMUTABLE_LIST_STATIC),
        ("System.Collections.Immutable", "ImmutableDictionary") => {
            Some(TypeId::IMMUTABLE_DICTIONARY_STATIC)
        }
        ("System", "DateOnly") => Some(TypeId::DATE_ONLY),
        ("System", "TimeOnly") => Some(TypeId::TIME_ONLY),
        ("System", "DateTimeOffset") => Some(TypeId::DATE_TIME_OFFSET),
        ("System.Threading.Tasks", "Parallel") => Some(TypeId::PARALLEL),
        ("System.Threading.Tasks", "ParallelOptions") => Some(TypeId::PARALLEL_OPTIONS),
        ("System.Threading.Tasks", "ParallelLoopResult") => Some(TypeId::PARALLEL_LOOP_RESULT),
        ("System.IO.Compression", "ZipArchive") => Some(TypeId::ZIP_ARCHIVE),
        ("System.IO.Compression", "ZipArchiveEntry") => Some(TypeId::ZIP_ARCHIVE_ENTRY),
        ("System.IO.Compression", "ZipArchiveMode") => Some(TypeId::ZIP_ARCHIVE_MODE),
        ("System.IO.Compression", "ZipFile") => Some(TypeId::ZIP_FILE),
        ("System.Collections.Generic", "IComparer`1") => Some(TypeId::ICOMPARER_OF_T),
        ("System.Collections.Generic", "Comparer`1") => Some(TypeId::COMPARER_OF_T),
        ("System.Collections.Generic", "SortedDictionary`2") => Some(TypeId::SORTED_DICTIONARY),
        ("System.Collections.Generic", "SortedDictionary`2+Enumerator") => {
            Some(TypeId::SORTED_DICTIONARY_ENUMERATOR)
        }
        ("System.Collections.Generic", "SortedDictionary`2+KeyCollection") => {
            Some(TypeId::SORTED_DICTIONARY_KEY_COLLECTION)
        }
        ("System.Collections.Generic", "SortedDictionary`2+KeyCollection+Enumerator") => {
            Some(TypeId::SORTED_DICTIONARY_KEY_COLLECTION_ENUMERATOR)
        }
        ("System.Collections.Generic", "SortedDictionary`2+ValueCollection") => {
            Some(TypeId::SORTED_DICTIONARY_VALUE_COLLECTION)
        }
        ("System.Collections.Generic", "SortedDictionary`2+ValueCollection+Enumerator") => {
            Some(TypeId::SORTED_DICTIONARY_VALUE_COLLECTION_ENUMERATOR)
        }
        ("System.Collections.Generic", "SortedSet`1") => Some(TypeId::SORTED_SET),
        ("System.Collections.Generic", "SortedSet`1+Enumerator") => {
            Some(TypeId::SORTED_SET_ENUMERATOR)
        }
        ("System.Collections.Generic", "LinkedList`1") => Some(TypeId::LINKED_LIST),
        ("System.Collections.Generic", "LinkedListNode`1") => Some(TypeId::LINKED_LIST_NODE),
        ("System.Collections.Generic", "LinkedList`1+Enumerator") => {
            Some(TypeId::LINKED_LIST_ENUMERATOR)
        }
        ("System", "Lazy`1") => Some(TypeId::LAZY_OF_T),
        ("System.Threading", "LazyThreadSafetyMode") => Some(TypeId::LAZY_THREAD_SAFETY_MODE),
        ("System", "ArithmeticException") => Some(TypeId::ARITHMETIC_EXCEPTION),
        ("System.Numerics", "Complex") => Some(TypeId::COMPLEX),
        ("System.Numerics", "Vector2") => Some(TypeId::VECTOR2),
        ("System.Numerics", "Vector3") => Some(TypeId::VECTOR3),
        ("System.Numerics", "Vector4") => Some(TypeId::VECTOR4),
        ("System.Numerics", "Matrix4x4") => Some(TypeId::MATRIX4X4),
        ("System.Numerics", "Quaternion") => Some(TypeId::QUATERNION),
        ("System.Security.Cryptography", "SHA384") => Some(TypeId::SHA384),
        ("System.Security.Cryptography", "SHA512") => Some(TypeId::SHA512),
        ("System.Security.Cryptography", "HMACSHA384") => Some(TypeId::HMAC_SHA384),
        ("System.Security.Cryptography", "HMACSHA512") => Some(TypeId::HMAC_SHA512),
        ("System.Security.Cryptography", "HashAlgorithmName") => Some(TypeId::HASH_ALGORITHM_NAME),
        ("System.Security.Cryptography", "Rfc2898DeriveBytes") => {
            Some(TypeId::RFC2898_DERIVE_BYTES)
        }
        ("System.Security.Cryptography", "HKDF") => Some(TypeId::HKDF),
        ("System.Collections.Generic", "OrderedDictionary`2") => Some(TypeId::ORDERED_DICTIONARY),
        ("System.Collections.Generic", "OrderedDictionary`2+Enumerator") => {
            Some(TypeId::ORDERED_DICTIONARY_ENUMERATOR)
        }
        ("System.Collections.Generic", "OrderedDictionary`2+KeyCollection") => {
            Some(TypeId::ORDERED_DICTIONARY_KEY_COLLECTION)
        }
        ("System.Collections.Generic", "OrderedDictionary`2+KeyCollection+Enumerator") => {
            Some(TypeId::ORDERED_DICTIONARY_KEY_COLLECTION_ENUMERATOR)
        }
        ("System.Collections.Generic", "OrderedDictionary`2+ValueCollection") => {
            Some(TypeId::ORDERED_DICTIONARY_VALUE_COLLECTION)
        }
        ("System.Collections.Generic", "OrderedDictionary`2+ValueCollection+Enumerator") => {
            Some(TypeId::ORDERED_DICTIONARY_VALUE_COLLECTION_ENUMERATOR)
        }
        ("System.Collections.Frozen", "FrozenDictionary") => Some(TypeId::FROZEN_DICTIONARY_STATIC),
        ("System.Collections.Frozen", "FrozenDictionary`2") => Some(TypeId::FROZEN_DICTIONARY),
        ("System.Collections.Frozen", "FrozenDictionary`2+Enumerator") => {
            Some(TypeId::FROZEN_DICTIONARY_ENUMERATOR)
        }
        ("System.Collections.Frozen", "FrozenSet") => Some(TypeId::FROZEN_SET_STATIC),
        ("System.Collections.Frozen", "FrozenSet`1") => Some(TypeId::FROZEN_SET),
        ("System.Collections.Frozen", "FrozenSet`1+Enumerator") => {
            Some(TypeId::FROZEN_SET_ENUMERATOR)
        }
        ("System.Buffers", "SearchValues") => Some(TypeId::SEARCH_VALUES_STATIC),
        ("System.Buffers", "SearchValues`1") => Some(TypeId::SEARCH_VALUES_OF_T),
        ("System.Threading", "PeriodicTimer") => Some(TypeId::PERIODIC_TIMER),
        ("System.Diagnostics", "ActivitySource") => Some(TypeId::ACTIVITY_SOURCE),
        ("System.Diagnostics", "Activity") => Some(TypeId::ACTIVITY),
        ("System.Diagnostics", "ActivityListener") => Some(TypeId::ACTIVITY_LISTENER),
        ("System.Diagnostics", "ActivityEvent") => Some(TypeId::ACTIVITY_EVENT),
        ("System.Diagnostics", "ActivityTraceId") => Some(TypeId::ACTIVITY_TRACE_ID),
        ("System.Diagnostics", "ActivitySpanId") => Some(TypeId::ACTIVITY_SPAN_ID),
        ("System.Diagnostics", "ActivityContext") => Some(TypeId::ACTIVITY_CONTEXT),
        ("System.Diagnostics", "ActivityCreationOptions`1") => {
            Some(TypeId::ACTIVITY_CREATION_OPTIONS)
        }
        ("System.Diagnostics", "ActivityKind") => Some(TypeId::ACTIVITY_KIND),
        ("System.Diagnostics", "ActivityStatusCode") => Some(TypeId::ACTIVITY_STATUS_CODE),
        ("System.Diagnostics", "ActivitySamplingResult") => Some(TypeId::ACTIVITY_SAMPLING_RESULT),
        ("System.Diagnostics", "ActivityTraceFlags") => Some(TypeId::ACTIVITY_TRACE_FLAGS),
        ("System.Diagnostics", "SampleActivity`1") => Some(TypeId::SAMPLE_ACTIVITY),
        ("System.Net.WebSockets", "WebSocket") => Some(TypeId::WEB_SOCKET),
        ("System.Net.WebSockets", "ClientWebSocket") => Some(TypeId::CLIENT_WEB_SOCKET),
        ("System.Net.WebSockets", "WebSocketReceiveResult") => {
            Some(TypeId::WEB_SOCKET_RECEIVE_RESULT)
        }
        ("System.Net.WebSockets", "WebSocketState") => Some(TypeId::WEB_SOCKET_STATE),
        ("System.Net.WebSockets", "WebSocketMessageType") => Some(TypeId::WEB_SOCKET_MESSAGE_TYPE),
        ("System.Net.WebSockets", "WebSocketCloseStatus") => Some(TypeId::WEB_SOCKET_CLOSE_STATUS),
        ("System.Net.WebSockets", "WebSocketException") => Some(TypeId::WEB_SOCKET_EXCEPTION),
        ("System", "OutOfMemoryException") => Some(TypeId::OUT_OF_MEMORY_EXCEPTION),
        ("System.Collections.Concurrent", "ConcurrentQueue`1") => Some(TypeId::CONCURRENT_QUEUE),
        ("System.Collections.Concurrent", "ConcurrentBag`1") => Some(TypeId::CONCURRENT_BAG),
        ("System.Collections.Concurrent", "BlockingCollection`1") => {
            Some(TypeId::BLOCKING_COLLECTION)
        }
        ("System.Text", "CompositeFormat") => Some(TypeId::COMPOSITE_FORMAT),
        ("System.Diagnostics.Metrics", "Meter") => Some(TypeId::METER),
        ("System.Diagnostics.Metrics", "Instrument") => Some(TypeId::INSTRUMENT),
        ("System.Diagnostics.Metrics", "Instrument`1") => Some(TypeId::INSTRUMENT_OF_T),
        ("System.Diagnostics.Metrics", "Counter`1") => Some(TypeId::COUNTER_OF_T),
        ("System.Diagnostics.Metrics", "UpDownCounter`1") => Some(TypeId::UP_DOWN_COUNTER_OF_T),
        ("System.Diagnostics.Metrics", "Histogram`1") => Some(TypeId::HISTOGRAM_OF_T),
        ("System.Diagnostics.Metrics", "MeterListener") => Some(TypeId::METER_LISTENER),
        ("System.Diagnostics.Metrics", "MeasurementCallback`1") => {
            Some(TypeId::MEASUREMENT_CALLBACK)
        }
        ("System", "TimeProvider") => Some(TypeId::TIME_PROVIDER),
        ("System.Net.Http.Json", "HttpClientJsonExtensions") => {
            Some(TypeId::HTTP_CLIENT_JSON_EXTENSIONS)
        }
        ("System.Net.Http.Json", "HttpContentJsonExtensions") => {
            Some(TypeId::HTTP_CONTENT_JSON_EXTENSIONS)
        }
        ("System.Net.Http.Json", "JsonContent") => Some(TypeId::JSON_CONTENT),
        ("System.Net.Http.Headers", "HttpContentHeaders") => Some(TypeId::HTTP_CONTENT_HEADERS),
        ("System.Net.Http.Headers", "MediaTypeHeaderValue") => {
            Some(TypeId::MEDIA_TYPE_HEADER_VALUE)
        }
        ("System.Net.Http", "StringContent") => Some(TypeId::STRING_CONTENT),
        ("System.Security.Cryptography", "CryptographicException") => {
            Some(TypeId::CRYPTOGRAPHIC_EXCEPTION)
        }
        ("System.Security.Cryptography", "AuthenticationTagMismatchException") => {
            Some(TypeId::AUTHENTICATION_TAG_MISMATCH_EXCEPTION)
        }
        ("System.Security.Cryptography", "AesGcm") => Some(TypeId::AES_GCM),
        ("System.Security.Cryptography", "KeySizes") => Some(TypeId::KEY_SIZES),
        ("System.Threading", "Lock") => Some(TypeId::THREADING_LOCK),
        ("System.Threading", "Lock+Scope") => Some(TypeId::THREADING_LOCK_SCOPE),
        ("System.Threading", "ReaderWriterLockSlim") => Some(TypeId::READER_WRITER_LOCK_SLIM),
        ("System.Threading", "LockRecursionPolicy") => Some(TypeId::LOCK_RECURSION_POLICY),
        ("System.Threading", "LockRecursionException") => Some(TypeId::LOCK_RECURSION_EXCEPTION),
        ("System.Threading", "CountdownEvent") => Some(TypeId::COUNTDOWN_EVENT),
        ("System.Security.Cryptography", "ChaCha20Poly1305") => Some(TypeId::CHACHA20_POLY1305),
        ("System.Buffers.Text", "Base64Url") => Some(TypeId::BASE64_URL),
        ("System.Text", "Rune") => Some(TypeId::RUNE),
        ("System.Text", "StringRuneEnumerator") => Some(TypeId::STRING_RUNE_ENUMERATOR),
        ("System.Buffers", "OperationStatus") => Some(TypeId::OPERATION_STATUS),
        ("System.Text.Json.Nodes", "JsonNode") => Some(TypeId::JSON_NODE),
        ("System.Text.Json.Nodes", "JsonObject") => Some(TypeId::JSON_OBJECT),
        ("System.Text.Json.Nodes", "JsonArray") => Some(TypeId::JSON_ARRAY),
        ("System.Text.Json.Nodes", "JsonValue") => Some(TypeId::JSON_VALUE),
        ("System.Text.Json.Nodes", "JsonNodeOptions") => Some(TypeId::JSON_NODE_OPTIONS),
        ("System", "SequencePosition") => Some(TypeId::SEQUENCE_POSITION),
        ("System.Buffers", "ReadOnlySequence`1") => Some(TypeId::READONLY_SEQUENCE_OF_T),
        ("System.Buffers", "BuffersExtensions") => Some(TypeId::BUFFERS_EXTENSIONS),
        ("System.Buffers", "IBufferWriter`1") => Some(TypeId::IBUFFER_WRITER_OF_T),
        ("System.IO.Pipelines", "PipeOptions") => Some(TypeId::PIPE_OPTIONS),
        ("System.IO.Pipelines", "Pipe") => Some(TypeId::PIPE),
        ("System.IO.Pipelines", "PipeWriter") => Some(TypeId::PIPE_WRITER),
        ("System.IO.Pipelines", "PipeReader") => Some(TypeId::PIPE_READER),
        ("System.IO.Pipelines", "ReadResult") => Some(TypeId::PIPE_READ_RESULT),
        ("System.IO.Pipelines", "FlushResult") => Some(TypeId::PIPE_FLUSH_RESULT),
        ("System.IO.Pipelines", "PipeScheduler") => Some(TypeId::PIPE_SCHEDULER),
        _ => None,
    }
}

#[allow(clippy::too_many_lines)]
fn populate_builtin_enum_metadata(desc: &mut TypeDescriptor) {
    let members: Option<(&[(&str, i64)], bool)> = match desc.id {
        TypeId::DAY_OF_WEEK => Some((
            &[
                ("Sunday", 0),
                ("Monday", 1),
                ("Tuesday", 2),
                ("Wednesday", 3),
                ("Thursday", 4),
                ("Friday", 5),
                ("Saturday", 6),
            ],
            false,
        )),
        TypeId::DATE_TIME_KIND => Some((&[("Unspecified", 0), ("Utc", 1), ("Local", 2)], false)),
        TypeId::JSON_VALUE_KIND => Some((
            &[
                ("Undefined", 0),
                ("Object", 1),
                ("Array", 2),
                ("String", 3),
                ("Number", 4),
                ("True", 5),
                ("False", 6),
                ("Null", 7),
            ],
            false,
        )),
        TypeId::COMPRESSION_MODE => Some((&[("Decompress", 0), ("Compress", 1)], false)),
        TypeId::COMPRESSION_LEVEL => Some((
            &[
                ("Optimal", 0),
                ("Fastest", 1),
                ("NoCompression", 2),
                ("SmallestSize", 3),
            ],
            false,
        )),
        TypeId::ZIP_ARCHIVE_MODE => Some((&[("Read", 0), ("Create", 1), ("Update", 2)], false)),
        TypeId::LAZY_THREAD_SAFETY_MODE => Some((
            &[
                ("None", 0),
                ("PublicationOnly", 1),
                ("ExecutionAndPublication", 2),
            ],
            false,
        )),
        TypeId::LOCK_RECURSION_POLICY => {
            Some((&[("NoRecursion", 0), ("SupportsRecursion", 1)], false))
        }
        TypeId::OPERATION_STATUS => Some((
            &[
                ("Done", 0),
                ("DestinationTooSmall", 1),
                ("NeedMoreData", 2),
                ("InvalidData", 3),
            ],
            false,
        )),
        TypeId::ACTIVITY_KIND => Some((
            &[
                ("Internal", 0),
                ("Server", 1),
                ("Client", 2),
                ("Producer", 3),
                ("Consumer", 4),
            ],
            false,
        )),
        TypeId::ACTIVITY_STATUS_CODE => Some((&[("Unset", 0), ("Ok", 1), ("Error", 2)], false)),
        TypeId::ACTIVITY_SAMPLING_RESULT => Some((
            &[
                ("None", 0),
                ("PropagationData", 1),
                ("AllData", 2),
                ("AllDataAndRecorded", 3),
            ],
            false,
        )),
        TypeId::ACTIVITY_TRACE_FLAGS => Some((&[("None", 0), ("Recorded", 1)], true)),
        TypeId::WEB_SOCKET_STATE => Some((
            &[
                ("None", 0),
                ("Connecting", 1),
                ("Open", 2),
                ("CloseSent", 3),
                ("CloseReceived", 4),
                ("Closed", 5),
                ("Aborted", 6),
            ],
            false,
        )),
        TypeId::WEB_SOCKET_MESSAGE_TYPE => {
            Some((&[("Text", 0), ("Binary", 1), ("Close", 2)], false))
        }
        TypeId::WEB_SOCKET_CLOSE_STATUS => Some((
            &[
                ("NormalClosure", 1000),
                ("EndpointUnavailable", 1001),
                ("ProtocolError", 1002),
                ("InvalidMessageType", 1003),
                ("Empty", 1005),
                ("InvalidPayloadData", 1007),
                ("PolicyViolation", 1008),
                ("MessageTooBig", 1009),
                ("MandatoryExtension", 1010),
                ("InternalServerError", 1011),
            ],
            false,
        )),
        TypeId::STRING_COMPARISON => Some((
            &[
                ("CurrentCulture", 0),
                ("CurrentCultureIgnoreCase", 1),
                ("InvariantCulture", 2),
                ("InvariantCultureIgnoreCase", 3),
                ("Ordinal", 4),
                ("OrdinalIgnoreCase", 5),
            ],
            false,
        )),
        TypeId::STRING_SPLIT_OPTIONS => Some((
            &[("None", 0), ("RemoveEmptyEntries", 1), ("TrimEntries", 2)],
            true,
        )),
        TypeId::MIDPOINT_ROUNDING => Some((
            &[
                ("ToEven", 0),
                ("AwayFromZero", 1),
                ("ToZero", 2),
                ("ToNegativeInfinity", 3),
                ("ToPositiveInfinity", 4),
            ],
            false,
        )),
        TypeId::SEEK_ORIGIN => Some((&[("Begin", 0), ("Current", 1), ("End", 2)], false)),
        TypeId::URI_KIND => Some((
            &[("RelativeOrAbsolute", 0), ("Absolute", 1), ("Relative", 2)],
            false,
        )),
        TypeId::FILE_MODE => Some((
            &[
                ("CreateNew", 1),
                ("Create", 2),
                ("Open", 3),
                ("OpenOrCreate", 4),
                ("Truncate", 5),
                ("Append", 6),
            ],
            false,
        )),
        TypeId::FILE_ACCESS => Some((&[("Read", 1), ("Write", 2), ("ReadWrite", 3)], true)),
        TypeId::FILE_SHARE => Some((
            &[
                ("None", 0),
                ("Read", 1),
                ("Write", 2),
                ("ReadWrite", 3),
                ("Delete", 4),
                ("Inheritable", 16),
            ],
            true,
        )),
        TypeId::REGEX_OPTIONS => Some((
            &[
                ("None", 0),
                ("IgnoreCase", 1),
                ("Multiline", 2),
                ("ExplicitCapture", 4),
                ("Compiled", 8),
                ("Singleline", 16),
                ("IgnorePatternWhitespace", 32),
                ("RightToLeft", 64),
                ("ECMAScript", 256),
                ("CultureInvariant", 512),
                ("NonBacktracking", 1024),
            ],
            true,
        )),
        TypeId::BINDING_FLAGS => Some((
            &[
                ("Default", 0),
                ("IgnoreCase", 1),
                ("DeclaredOnly", 2),
                ("Instance", 4),
                ("Static", 8),
                ("Public", 16),
                ("NonPublic", 32),
                ("FlattenHierarchy", 64),
            ],
            true,
        )),
        _ => None,
    };
    if let Some((entries, is_flags)) = members {
        desc.base_type = Some(TypeId::ENUM);
        desc.enum_underlying_type = Some(ElementType::I4);
        desc.enum_members = entries
            .iter()
            .map(|&(name, val)| (String::from(name), val))
            .collect();
        desc.is_flags_enum = is_flags;
    }
}

fn format_type_arg_list_multi(
    args: &[ElementType],
    table: &TypeTable,
    assemblies: &[&Metadata<'_>],
) -> String {
    args.iter()
        .map(|arg| format_element_type_name_multi(arg, table, assemblies))
        .collect::<Vec<_>>()
        .join(",")
}

fn format_element_type_name_multi(
    ty: &ElementType,
    table: &TypeTable,
    assemblies: &[&Metadata<'_>],
) -> String {
    match ty {
        ElementType::Boolean => String::from("System.Boolean"),
        ElementType::Char => String::from("System.Char"),
        ElementType::I1 => String::from("System.SByte"),
        ElementType::U1 => String::from("System.Byte"),
        ElementType::I2 => String::from("System.Int16"),
        ElementType::U2 => String::from("System.UInt16"),
        ElementType::I4 => String::from("System.Int32"),
        ElementType::U4 => String::from("System.UInt32"),
        ElementType::I8 => String::from("System.Int64"),
        ElementType::U8 => String::from("System.UInt64"),
        ElementType::R4 => String::from("System.Single"),
        ElementType::R8 => String::from("System.Double"),
        ElementType::IntPtr => String::from("System.IntPtr"),
        ElementType::UIntPtr => String::from("System.UIntPtr"),
        ElementType::String => String::from("System.String"),
        ElementType::Object => String::from("System.Object"),
        ElementType::SzArray(inner) => {
            format!(
                "{}[]",
                format_element_type_name_multi(inner, table, assemblies)
            )
        }
        ElementType::Class(tok) | ElementType::ValueType(tok) => table
            .resolve_scoped_type_token(*tok, assemblies)
            .ok()
            .and_then(|id| table.get(id).ok())
            .map_or_else(|| tok.to_string(), |d| d.full_name.clone()),
        ElementType::GenericInst {
            generic_type,
            type_args,
            ..
        } => {
            let base = table
                .resolve_scoped_type_token(*generic_type, assemblies)
                .ok()
                .and_then(|id| table.get(id).ok())
                .map_or_else(|| generic_type.to_string(), |d| d.full_name.clone());
            let inner = format_type_arg_list_multi(type_args, table, assemblies);
            format!("{base}[{inner}]")
        }
        other => format!("{other:?}"),
    }
}

fn resolve_type_ref_assembly_name(
    metadata: &Metadata<'_>,
    token: MetadataToken,
) -> Result<Option<String>> {
    let mut current = token;
    let mut depth = 0usize;
    while current.table() == Some(TableId::TypeRef) {
        if depth > 16 {
            return Ok(None);
        }
        depth += 1;
        let tr = metadata.type_ref(current.row_index())?;
        match tr.resolution_scope.table() {
            Some(TableId::TypeRef) => current = tr.resolution_scope,
            Some(TableId::AssemblyRef) => {
                let ar = metadata.assembly_ref(tr.resolution_scope.row_index())?;
                return Ok(Some(ar.name.to_owned()));
            }
            _ => return Ok(None),
        }
    }
    Ok(None)
}

fn resolve_nested_typedef_name(
    raw_tok: MetadataToken,
    nested_map: &HashMap<MetadataToken, MetadataToken>,
    raw_td_names: &HashMap<MetadataToken, (&str, &str)>,
) -> (String, String) {
    let mut parts = Vec::new();
    let mut cur = raw_tok;
    let mut depth = 0usize;
    let mut ns = String::new();

    while depth <= 16 {
        depth += 1;
        if let Some(&(td_ns, td_name)) = raw_td_names.get(&cur) {
            parts.push(td_name.to_owned());
            if let Some(&enclosing) = nested_map.get(&cur)
                && enclosing != cur
            {
                cur = enclosing;
                continue;
            }
            td_ns.clone_into(&mut ns);
        }
        break;
    }

    parts.reverse();
    (ns, parts.join("+"))
}

fn is_flags_attribute_ctor(attr_ctor: MetadataToken, metadata: &Metadata<'_>) -> bool {
    match attr_ctor.table() {
        Some(TableId::MemberRef) => {
            let Ok(mr) = metadata.member_ref(attr_ctor.row_index()) else {
                return false;
            };
            if mr.class.table() == Some(TableId::TypeRef)
                && let Ok((ns, name)) = resolve_type_ref_qualified_name(metadata, mr.class)
            {
                return ns == "System" && name == "FlagsAttribute";
            }
            false
        }
        _ => false,
    }
}

fn decode_constant_i64(element_type: u8, blob: &[u8]) -> Option<i64> {
    match element_type {
        0x04 if !blob.is_empty() => Some(i64::from(i8::from_le_bytes([blob[0]]))),
        0x05 if !blob.is_empty() => Some(i64::from(blob[0])),
        0x06 if blob.len() >= 2 => Some(i64::from(i16::from_le_bytes([blob[0], blob[1]]))),
        0x07 if blob.len() >= 2 => Some(i64::from(u16::from_le_bytes([blob[0], blob[1]]))),
        0x08 if blob.len() >= 4 => Some(i64::from(i32::from_le_bytes([
            blob[0], blob[1], blob[2], blob[3],
        ]))),
        0x09 if blob.len() >= 4 => Some(i64::from(u32::from_le_bytes([
            blob[0], blob[1], blob[2], blob[3],
        ]))),
        0x0A | 0x0B if blob.len() >= 8 => Some(i64::from_le_bytes([
            blob[0], blob[1], blob[2], blob[3], blob[4], blob[5], blob[6], blob[7],
        ])),
        _ => None,
    }
}

const fn enum_to_unsigned_bits(val: i64, underlying: &ElementType) -> u64 {
    let raw = val.cast_unsigned();
    match underlying {
        ElementType::I1 | ElementType::U1 => raw & 0xFF,
        ElementType::I2 | ElementType::U2 => raw & 0xFFFF,
        ElementType::I4 | ElementType::U4 => raw & 0xFFFF_FFFF,
        _ => raw,
    }
}

#[allow(clippy::cast_possible_truncation)]
const fn enum_from_unsigned_bits(bits: u64, underlying: &ElementType) -> i64 {
    match underlying {
        ElementType::I1 => (bits as u8).cast_signed() as i64,
        ElementType::U1 => (bits & 0xFF).cast_signed(),
        ElementType::I2 => (bits as u16).cast_signed() as i64,
        ElementType::U2 => (bits & 0xFFFF).cast_signed(),
        ElementType::I4 => (bits as u32).cast_signed() as i64,
        ElementType::U4 => (bits & 0xFFFF_FFFF).cast_signed(),
        _ => bits.cast_signed(),
    }
}

const fn enum_hex_width(underlying: &ElementType) -> usize {
    match underlying {
        ElementType::I1 | ElementType::U1 => 2,
        ElementType::I2 | ElementType::U2 => 4,
        ElementType::I8 | ElementType::U8 => 16,
        _ => 8,
    }
}

#[allow(clippy::cast_possible_truncation)]
fn format_enum_decimal(raw_value: i64, underlying: &ElementType) -> String {
    let raw_u64 = raw_value.cast_unsigned();
    match underlying {
        ElementType::I1 => ((raw_u64 as u8).cast_signed()).to_string(),
        ElementType::U1 => (raw_u64 as u8).to_string(),
        ElementType::I2 => ((raw_u64 as u16).cast_signed()).to_string(),
        ElementType::U2 => (raw_u64 as u16).to_string(),
        ElementType::U4 => (raw_u64 as u32).to_string(),
        ElementType::U8 => raw_u64.to_string(),
        ElementType::I8 => raw_value.to_string(),
        _ => (raw_value as i32).to_string(),
    }
}

fn parse_enum_numeric_literal(
    part: &str,
    underlying: &ElementType,
) -> core::result::Result<i64, EnumParseError> {
    let first = part.as_bytes().first().copied().unwrap_or(0);
    if !(first.is_ascii_digit() || first == b'+' || first == b'-') {
        return Err(EnumParseError::InvalidValue);
    }
    let map_err = |e: core::num::ParseIntError| match e.kind() {
        core::num::IntErrorKind::PosOverflow | core::num::IntErrorKind::NegOverflow => {
            EnumParseError::Overflow
        }
        _ => EnumParseError::InvalidValue,
    };
    match underlying {
        ElementType::I1 => part.parse::<i8>().map(i64::from).map_err(map_err),
        ElementType::U1 => part.parse::<u8>().map(i64::from).map_err(map_err),
        ElementType::I2 => part.parse::<i16>().map(i64::from).map_err(map_err),
        ElementType::U2 => part.parse::<u16>().map(i64::from).map_err(map_err),
        ElementType::U4 => part.parse::<u32>().map(i64::from).map_err(map_err),
        ElementType::I8 => part.parse::<i64>().map_err(map_err),
        ElementType::U8 => part.parse::<u64>().map(u64::cast_signed).map_err(map_err),
        _ => part.parse::<i32>().map(i64::from).map_err(map_err),
    }
}

/// Resolves a `TypeRef` token (including nested `TypeRef` chains whose `ResolutionScope`
/// points to an enclosing `TypeRef`) into `(outer_namespace, qualified_name)` where nested
/// names are joined with `'+'` (for example `System.Collections.Generic` and
/// `List` + `Enumerator` joined by `+`).
///
/// # Errors
///
/// Returns a [`ForgeError`] if any `TypeRef` row is invalid or a cycle is detected.
pub fn resolve_type_ref_qualified_name(
    metadata: &Metadata<'_>,
    token: MetadataToken,
) -> Result<(String, String)> {
    let mut parts = Vec::new();
    let mut current = token;
    let mut depth = 0usize;
    let mut namespace = String::new();

    while current.table() == Some(TableId::TypeRef) {
        if depth > 16 {
            return Err(ForgeError::metadata(
                292,
                "nested TypeRef resolution_scope exceeded maximum depth",
            ));
        }
        depth += 1;
        let tr = metadata.type_ref(current.row_index())?;
        parts.push(tr.type_name.to_owned());
        if tr.resolution_scope.table() == Some(TableId::TypeRef) {
            current = tr.resolution_scope;
        } else {
            tr.type_namespace.clone_into(&mut namespace);
            break;
        }
    }

    parts.reverse();
    Ok((namespace, parts.join("+")))
}

fn format_full_name(namespace: &str, name: &str) -> String {
    if namespace.is_empty() {
        name.to_owned()
    } else {
        format!("{namespace}.{name}")
    }
}
