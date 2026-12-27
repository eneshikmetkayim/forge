//! Assembly `TypeDef` loader, topological inheritance resolution, field layout, and
//! virtual method table construction.

use std::collections::{HashMap, HashSet};

use forge_foundation::{ForgeError, Result};
use forge_gc::{ManagedValue, TypeId};
use forge_metadata::{
    ElementType, FieldSig, Metadata, MetadataToken, MethodSig, TableId, TypeSpecSig,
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

/// Complete resolved metadata and runtime layout descriptor for a managed reference type.
#[derive(Debug, Clone)]
pub struct TypeDescriptor {
    /// Assigned runtime [`TypeId`].
    pub id: TypeId,
    /// `TypeDef` metadata token (`None` for built-in types like `System.Object`).
    pub token: Option<MetadataToken>,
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
}

impl TypeDescriptor {
    /// Returns `true` if `TypeAttributes::Interface` (`0x0000_0020`) is set on this type.
    pub const fn is_interface(&self) -> bool {
        (self.flags & TYPE_ATTR_INTERFACE) != 0
    }
}

/// Complete Common Type System table for a loaded `ECMA-335` assembly.
#[derive(Debug, Clone)]
pub struct TypeTable {
    types: Vec<TypeDescriptor>,
    by_id: HashMap<TypeId, usize>,
    by_token: HashMap<MetadataToken, TypeId>,
    by_full_name: HashMap<String, TypeId>,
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
            fields_by_token: HashMap::new(),
            methods_by_token: HashMap::new(),
            external_method_impls: HashMap::new(),
            next_type_id: TypeId::FIRST_USER_TYPE_ID,
            generic_instantiations: HashMap::new(),
        };
        table.register_builtins();
        table
    }

    /// Loads and resolves every `TypeDef` in `metadata` (skipping `<Module>`), constructing
    /// inheritance chains, instance/static field layouts, `.cctor` references, and `VTable`s.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if metadata rows or signatures are malformed or if a circular
    /// inheritance cycle is detected in `TypeDef.Extends`.
    #[allow(clippy::too_many_lines)]
    pub fn from_metadata(metadata: &Metadata<'_>) -> Result<Self> {
        let mut table = Self::builtin_only();
        let type_defs = metadata.type_defs()?;

        // Pass 1: Assign deterministic TypeIds to all non-<Module> TypeDef rows.
        let mut ordered_defs = Vec::new();
        for td in type_defs {
            if td.row_index == 1 && td.type_name == "<Module>" {
                continue;
            }
            let token = MetadataToken::for_table(TableId::TypeDef, td.row_index)?;
            let type_id = table.alloc_type_id()?;
            table.by_token.insert(token, type_id);
            ordered_defs.push((type_id, token, td));
        }

        // Pass 2: Topological sort so every intra-assembly base class is resolved before its
        // derived classes, with explicit cycle detection.
        let mut def_index_by_id: HashMap<TypeId, usize> = HashMap::new();
        for (idx, (type_id, _, _)) in ordered_defs.iter().enumerate() {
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
                    let (_, tok, ref td) = ordered_defs[idx];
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

                let extends = ordered_defs[idx].2.extends;
                if extends.table() == Some(TableId::TypeDef) && !extends.is_null() {
                    let base_id = *table.by_token.get(&extends).ok_or_else(|| {
                        ForgeError::metadata(
                            291,
                            format!("TypeDef extends unknown intra-assembly token {extends}"),
                        )
                    })?;
                    if let Some(&base_idx) = def_index_by_id.get(&base_id) {
                        if state[base_idx] == 1 {
                            let (_, tok, ref td) = ordered_defs[idx];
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
        }

        // Pass 3: Construct each TypeDescriptor in base-before-derived topological order.
        for &idx in &topo_order {
            let (type_id, token, ref td) = ordered_defs[idx];
            let (base_type, external_base) =
                resolve_base_type(td.extends, metadata, &table.by_token)?;

            let mut instance_fields = match base_type {
                Some(base_id) => table.get(base_id)?.instance_fields.clone(),
                None => FieldLayout::new(),
            };
            let mut vtable = match base_type {
                Some(base_id) => table.get(base_id)?.vtable.clone(),
                None => VTable::system_object(),
            };

            let mut static_fields = Vec::new();
            for field_row_idx in td.fields.clone() {
                let field_row = metadata.field(field_row_idx)?;
                if (field_row.flags & FIELD_ATTR_LITERAL) != 0 {
                    continue;
                }
                let field_token = MetadataToken::for_table(TableId::Field, field_row_idx)?;
                let field_sig = FieldSig::parse(field_row.signature)?;
                let default_value = default_value_for_element_type(&field_sig.field_type);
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
                        field_type: field_sig.field_type,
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
                        field_type: field_sig.field_type,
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
                let method_token = md_row.token()?;
                let sig = MethodSig::parse(md_row.signature)?;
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
                            table.by_token.get(&tok).copied()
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

            let full_name = format_full_name(td.type_namespace, td.type_name);
            let descriptor = TypeDescriptor {
                id: type_id,
                token: Some(token),
                namespace: td.type_namespace.to_owned(),
                name: td.type_name.to_owned(),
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
            };

            let vec_idx = table.types.len();
            table.types.push(descriptor);
            table.by_id.insert(type_id, vec_idx);
            table.by_full_name.entry(full_name).or_insert(type_id);
        }

        // Pass 4: Resolve `InterfaceImpl` rows, transitive interface closures (including base
        // classes and super-interfaces), per-class interface method dispatch maps, and
        // `MethodImpl` explicit interface mappings.
        table.resolve_interfaces(metadata, &ordered_defs, &topo_order)?;
        table.resolve_external_method_impls(metadata)?;

        Ok(table)
    }

    fn resolve_external_method_impls(&mut self, metadata: &Metadata<'_>) -> Result<()> {
        for row in metadata.method_impls()? {
            let Some(&class_id) = self.by_token.get(&row.class) else {
                continue;
            };
            if row.method_body.table() != Some(TableId::MethodDef) {
                continue;
            }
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
                    builtin_type_id_by_name(&ns, &name)
                }
                Some(TableId::TypeSpec) => {
                    let ts = metadata.type_spec(mr.class.row_index())?;
                    if let Ok(parsed) = TypeSpecSig::parse(ts.signature)
                        && let ElementType::GenericInst { generic_type, .. } = parsed.element_type
                        && generic_type.table() == Some(TableId::TypeRef)
                    {
                        let (ns, name) = resolve_type_ref_qualified_name(metadata, generic_type)?;
                        builtin_type_id_by_name(&ns, &name)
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
                        body_token: row.method_body,
                    });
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

    #[allow(clippy::too_many_lines)]
    fn resolve_interfaces(
        &mut self,
        metadata: &Metadata<'_>,
        ordered_defs: &[(TypeId, MetadataToken, forge_metadata::TypeDefRow<'_>)],
        topo_order: &[usize],
    ) -> Result<()> {
        let mut direct_ifaces: HashMap<TypeId, Vec<TypeId>> = HashMap::new();
        for row in metadata.interface_impls()? {
            let Some(&class_id) = self.by_token.get(&row.class) else {
                continue;
            };
            let resolved_iface = match row.interface.table() {
                Some(TableId::TypeDef) => self.by_token.get(&row.interface).copied(),
                Some(TableId::TypeRef) => {
                    let (ns, name) = resolve_type_ref_qualified_name(metadata, row.interface)?;
                    builtin_type_id_by_name(&ns, &name).or_else(|| {
                        let full = format_full_name(&ns, &name);
                        self.by_full_name.get(&full).copied()
                    })
                }
                Some(TableId::TypeSpec) => {
                    let ts = metadata.type_spec(row.interface.row_index())?;
                    if let Ok(parsed) = TypeSpecSig::parse(ts.signature)
                        && let ElementType::GenericInst { generic_type, .. } = parsed.element_type
                    {
                        match generic_type.table() {
                            Some(TableId::TypeDef) => self.by_token.get(&generic_type).copied(),
                            Some(TableId::TypeRef) => {
                                let (ns, name) =
                                    resolve_type_ref_qualified_name(metadata, generic_type)?;
                                builtin_type_id_by_name(&ns, &name)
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

        // Compute transitive interface closure in base-before-derived topological order.
        for &def_idx in topo_order {
            let type_id = ordered_defs[def_idx].0;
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
            let class_id = ordered_defs[def_idx].0;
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
                    let im_norm =
                        NormalizedMethodSig::from_method_sig(&im.signature, Some(metadata), &|t| {
                            self.by_token.get(&t).copied()
                        });
                    if let Some(target) = self.find_interface_method_impl(
                        class_id,
                        &iface_name,
                        &iface_full_name,
                        im,
                        &im_norm,
                        metadata,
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
        metadata: &Metadata<'_>,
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
                    && NormalizedMethodSig::from_method_sig(&m.signature, Some(metadata), &|t| {
                        self.by_token.get(&t).copied()
                    }) == *iface_norm_sig
            }) {
                return Some(resolve_target(m));
            }

            if let Some(m) = desc.methods.iter().find(|m| {
                !m.is_static()
                    && !m.is_abstract()
                    && m.name == iface_method.name
                    && NormalizedMethodSig::from_method_sig(&m.signature, Some(metadata), &|t| {
                        self.by_token.get(&t).copied()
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
        match token.table() {
            Some(TableId::TypeDef) => self.by_token.get(&token).copied().ok_or_else(|| {
                ForgeError::runtime(546, format!("unresolved TypeDef token {token}"))
            }),
            Some(TableId::TypeRef) => {
                let (ns, name) = resolve_type_ref_qualified_name(metadata, token)?;
                if let Some(builtin) = builtin_type_id_by_name(&ns, &name) {
                    return Ok(builtin);
                }
                let full = format_full_name(&ns, &name);
                self.by_full_name.get(&full).copied().ok_or_else(|| {
                    ForgeError::runtime(
                        546,
                        format!("unsupported or unresolved external TypeRef `{full}`"),
                    )
                    .with_context(format!("token={token}"))
                })
            }
            _ => Err(ForgeError::runtime(
                546,
                format!("unsupported type metadata token {token}"),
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
        match token.table() {
            Some(TableId::TypeDef) => {
                if let Some(&id) = self.by_token.get(&token)
                    && self
                        .get(id)
                        .is_ok_and(|d| d.base_type == Some(TypeId::VALUE_TYPE))
                {
                    Ok(ElementType::ValueType(token))
                } else {
                    Ok(ElementType::Class(token))
                }
            }
            Some(TableId::TypeRef) => {
                let tr = metadata.type_ref(token.row_index())?;
                Ok(match (tr.type_namespace, tr.type_name) {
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
                    (ns, name) => {
                        if let Some(id) = builtin_type_id_by_name(ns, name)
                            && self
                                .get(id)
                                .is_ok_and(|d| d.base_type == Some(TypeId::VALUE_TYPE))
                        {
                            ElementType::ValueType(token)
                        } else {
                            ElementType::Class(token)
                        }
                    }
                })
            }
            Some(TableId::TypeSpec) => {
                let row = metadata.type_spec(token.row_index())?;
                let parsed = TypeSpecSig::parse(row.signature)?;
                substitute_element_type(&parsed.element_type, type_args, method_args)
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
        match token.table() {
            Some(TableId::TypeDef | TableId::TypeRef) => self.resolve_type_token(token, metadata),
            Some(TableId::TypeSpec) => {
                let elem = self.resolve_type_token_to_element_type(
                    token,
                    metadata,
                    type_args,
                    method_args,
                )?;
                self.resolve_element_type_to_type_id(&elem, metadata)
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
                self.resolve_type_token(*tok, metadata)
            }
            ElementType::GenericInst {
                generic_type,
                type_args,
                ..
            } => self.instantiate_generic_type(*generic_type, type_args.clone(), metadata),
            other => Err(ForgeError::runtime(
                546,
                format!("cannot resolve ElementType {other:?} to a concrete runtime TypeId"),
            )),
        }
    }

    /// Returns (or instantiates and caches) the concrete closed generic [`TypeId`] for
    /// `generic_def_token` specialized with `type_args`.
    ///
    /// All instance and static field types are substituted with `type_args` and assigned
    /// matching type-safe default values so `GcHeap` tracing remains exact.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if `generic_def_token` is not a known generic type definition
    /// or field type substitution fails.
    #[allow(clippy::too_many_lines)]
    pub fn instantiate_generic_type(
        &mut self,
        generic_def_token: MetadataToken,
        type_args: Vec<ElementType>,
        metadata: &Metadata<'_>,
    ) -> Result<TypeId> {
        // Support built-in external generic delegates (`System.Action*` / `System.Func*`) as well.
        if generic_def_token.table() == Some(TableId::TypeRef) {
            let tr = metadata.type_ref(generic_def_token.row_index())?;
            if tr.type_namespace == "System"
                && (tr.type_name.starts_with("Action`") || tr.type_name.starts_with("Func`"))
            {
                let key = (TypeId::MULTICAST_DELEGATE, type_args.clone());
                if let Some(&existing) = self.generic_instantiations.get(&key) {
                    return Ok(existing);
                }
                let id = self.alloc_type_id()?;
                let formatted_args = format_type_arg_list(&type_args, self, metadata);
                let full_name = format!("System.{}[{formatted_args}]", tr.type_name);
                let desc = TypeDescriptor {
                    id,
                    token: None,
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
                };
                let idx = self.types.len();
                self.types.push(desc);
                self.by_id.insert(id, idx);
                self.by_full_name.entry(full_name).or_insert(id);
                self.generic_instantiations.insert(key, id);
                return Ok(id);
            }
        }

        let def_id = self.resolve_type_token(generic_def_token, metadata)?;
        self.instantiate_generic_type_by_id(def_id, type_args, metadata)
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

        let formatted_args = format_type_arg_list(&type_args, self, metadata);
        let full_name = format!("{}[{formatted_args}]", template.full_name);

        let desc = TypeDescriptor {
            id: new_id,
            token: template.token,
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
            | TypeId::HASH_SET
            | TypeId::DICTIONARY_KEY_COLLECTION
            | TypeId::DICTIONARY_VALUE_COLLECTION => matches!(
                target_def,
                TypeId::IENUMERABLE
                    | TypeId::IENUMERABLE_OF_T
                    | TypeId::ICOLLECTION_OF_T
                    | TypeId::IREADONLY_COLLECTION_OF_T
            ),
            TypeId::QUEUE | TypeId::STACK => matches!(
                target_def,
                TypeId::IENUMERABLE | TypeId::IENUMERABLE_OF_T | TypeId::IREADONLY_COLLECTION_OF_T
            ),
            TypeId::LINQ_SEQUENCE | TypeId::IORDERED_ENUMERABLE_OF_T => matches!(
                target_def,
                TypeId::IENUMERABLE | TypeId::IENUMERABLE_OF_T | TypeId::IORDERED_ENUMERABLE_OF_T
            ),
            TypeId::LIST_ENUMERATOR
            | TypeId::HASH_SET_ENUMERATOR
            | TypeId::QUEUE_ENUMERATOR
            | TypeId::STACK_ENUMERATOR
            | TypeId::DICTIONARY_ENUMERATOR
            | TypeId::DICTIONARY_KEY_COLLECTION_ENUMERATOR
            | TypeId::DICTIONARY_VALUE_COLLECTION_ENUMERATOR
            | TypeId::CHAR_ENUMERATOR
            | TypeId::LINQ_ENUMERATOR => matches!(
                target_def,
                TypeId::IENUMERATOR | TypeId::IENUMERATOR_OF_T | TypeId::IDISPOSABLE
            ),
            TypeId::HTTP_CLIENT
            | TypeId::HTTP_RESPONSE_MESSAGE
            | TypeId::HTTP_CONTENT
            | TypeId::STREAM
            | TypeId::MEMORY_STREAM
            | TypeId::FILE_STREAM
            | TypeId::NETWORK_STREAM
            | TypeId::GZIP_STREAM
            | TypeId::DEFLATE_STREAM
            | TypeId::TEXT_READER
            | TypeId::STREAM_READER
            | TypeId::TEXT_WRITER
            | TypeId::STREAM_WRITER
            | TypeId::BINARY_READER
            | TypeId::BINARY_WRITER
            | TypeId::TCP_LISTENER
            | TypeId::TCP_CLIENT
            | TypeId::JSON_DOCUMENT
            | TypeId::HASH_ALGORITHM
            | TypeId::KEYED_HASH_ALGORITHM
            | TypeId::HMAC
            | TypeId::SHA256
            | TypeId::HMAC_SHA256
            | TypeId::RANDOM_NUMBER_GENERATOR => target_def == TypeId::IDISPOSABLE,
            TypeId::JSON_ARRAY_ENUMERATOR | TypeId::JSON_OBJECT_ENUMERATOR => matches!(
                target_def,
                TypeId::IENUMERABLE
                    | TypeId::IENUMERABLE_OF_T
                    | TypeId::IENUMERATOR
                    | TypeId::IENUMERATOR_OF_T
                    | TypeId::IDISPOSABLE
            ),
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
                exception_fields.clone(),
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
                exception_fields,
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
                Some(TypeId::VALUE_TYPE),
                FieldLayout::new(),
            ),
        ];

        for desc in builtins {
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
        ("System.Collections.Generic", "List`1") => Some(TypeId::LIST),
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
        _ => None,
    }
}

fn format_type_arg_list(
    args: &[ElementType],
    table: &TypeTable,
    metadata: &Metadata<'_>,
) -> String {
    args.iter()
        .map(|arg| format_element_type_name(arg, table, metadata))
        .collect::<Vec<_>>()
        .join(",")
}

fn format_element_type_name(
    ty: &ElementType,
    table: &TypeTable,
    metadata: &Metadata<'_>,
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
            format!("{}[]", format_element_type_name(inner, table, metadata))
        }
        ElementType::Class(tok) | ElementType::ValueType(tok) => table
            .resolve_type_token(*tok, metadata)
            .ok()
            .and_then(|id| table.get(id).ok())
            .map_or_else(|| tok.to_string(), |d| d.full_name.clone()),
        ElementType::GenericInst {
            generic_type,
            type_args,
            ..
        } => {
            let base = table
                .resolve_type_token(*generic_type, metadata)
                .ok()
                .and_then(|id| table.get(id).ok())
                .map_or_else(|| generic_type.to_string(), |d| d.full_name.clone());
            let inner = format_type_arg_list(type_args, table, metadata);
            format!("{base}[{inner}]")
        }
        other => format!("{other:?}"),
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

fn resolve_base_type(
    extends: MetadataToken,
    metadata: &Metadata<'_>,
    by_token: &HashMap<MetadataToken, TypeId>,
) -> Result<(Option<TypeId>, Option<String>)> {
    if extends.is_null() {
        return Ok((None, None));
    }
    match extends.table() {
        Some(TableId::TypeDef) => {
            let &base_id = by_token.get(&extends).ok_or_else(|| {
                ForgeError::metadata(
                    291,
                    format!("TypeDef extends unknown intra-assembly TypeDef {extends}"),
                )
            })?;
            Ok((Some(base_id), None))
        }
        Some(TableId::TypeRef) => {
            let (ns, name) = resolve_type_ref_qualified_name(metadata, extends)?;
            if let Some(builtin) = builtin_type_id_by_name(&ns, &name) {
                return Ok((Some(builtin), None));
            }
            Ok((Some(TypeId::OBJECT), Some(format_full_name(&ns, &name))))
        }
        _ => Ok((Some(TypeId::OBJECT), None)),
    }
}
