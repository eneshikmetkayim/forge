//! Assembly `TypeDef` loader, topological inheritance resolution, field layout, and
//! virtual method table construction.

use std::collections::HashMap;

use forge_foundation::{ForgeError, Result};
use forge_gc::{ManagedValue, TypeId};
use forge_metadata::{ElementType, FieldSig, Metadata, MetadataToken, MethodSig, TableId};

use crate::layout::{
    FIELD_ATTR_LITERAL, FIELD_ATTR_STATIC, FieldDescriptor, FieldLayout, METHOD_ATTR_NEW_SLOT,
    METHOD_ATTR_STATIC, METHOD_ATTR_VIRTUAL, MethodDescriptor, default_value_for_element_type,
};
use crate::vtable::{NormalizedMethodSig, ObjectIntrinsic, VTable, VTableTarget};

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
    /// Static constructor (`MethodDef` token for `.cctor`), if declared on this type.
    pub cctor: Option<MetadataToken>,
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
}

impl TypeTable {
    /// Constructs a minimal [`TypeTable`] containing only the built-in core reference types
    /// (`System.Object`, `System.String`, `System.Array`).
    pub fn builtin_only() -> Self {
        let mut table = Self {
            types: Vec::new(),
            by_id: HashMap::new(),
            by_token: HashMap::new(),
            by_full_name: HashMap::new(),
            fields_by_token: HashMap::new(),
            methods_by_token: HashMap::new(),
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
        let mut next_raw_id = TypeId::FIRST_USER_TYPE_ID;
        for td in type_defs {
            if td.row_index == 1 && td.type_name == "<Module>" {
                continue;
            }
            let token = MetadataToken::for_table(TableId::TypeDef, td.row_index)?;
            let type_id = TypeId::from_raw(next_raw_id);
            next_raw_id = next_raw_id.checked_add(1).ok_or_else(|| {
                ForgeError::runtime(546, "TypeId space exhausted while loading TypeDefs")
            })?;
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
        for idx in topo_order {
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
                cctor,
            };

            let vec_idx = table.types.len();
            table.types.push(descriptor);
            table.by_id.insert(type_id, vec_idx);
            table.by_full_name.entry(full_name).or_insert(type_id);
        }

        Ok(table)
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
    /// `System.Array`, or intra-assembly full name) to its runtime [`TypeId`].
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if `token` cannot be resolved to a known reference type.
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
                let tr = metadata.type_ref(token.row_index())?;
                match (tr.type_namespace, tr.type_name) {
                    ("System", "Object") => Ok(TypeId::OBJECT),
                    ("System", "String") => Ok(TypeId::STRING),
                    ("System", "Array") => Ok(TypeId::ARRAY),
                    (ns, name) => {
                        let full = format_full_name(ns, name);
                        self.by_full_name.get(&full).copied().ok_or_else(|| {
                            ForgeError::runtime(
                                546,
                                format!("unsupported or unresolved external TypeRef `{full}`"),
                            )
                            .with_context(format!("token={token}"))
                        })
                    }
                }
            }
            _ => Err(ForgeError::runtime(
                546,
                format!("unsupported type metadata token {token}"),
            )),
        }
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
    /// If `declared_method` is non-virtual (for example Roslyn emitting `callvirt` for a
    /// non-virtual instance method to enforce a null check), returns
    /// `VTableTarget::MethodDef(declared_method)`.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if `runtime_type` is unknown or the virtual slot is missing.
    pub fn resolve_virtual_call(
        &self,
        runtime_type: TypeId,
        declared_method: MetadataToken,
    ) -> Result<VTableTarget> {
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

    /// Returns the default-initialized instance field vector for allocating a new instance
    /// of `type_id`.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if `type_id` is unknown.
    pub fn default_instance_fields(&self, type_id: TypeId) -> Result<Vec<ManagedValue>> {
        Ok(self.get(type_id)?.instance_fields.default_values())
    }

    fn register_builtins(&mut self) {
        let builtins = [
            TypeDescriptor {
                id: TypeId::OBJECT,
                token: None,
                namespace: String::from("System"),
                name: String::from("Object"),
                full_name: String::from("System.Object"),
                flags: 0x0000_0001,
                base_type: None,
                external_base: None,
                instance_fields: FieldLayout::new(),
                static_fields: Vec::new(),
                methods: Vec::new(),
                vtable: VTable::system_object(),
                cctor: None,
            },
            TypeDescriptor {
                id: TypeId::STRING,
                token: None,
                namespace: String::from("System"),
                name: String::from("String"),
                full_name: String::from("System.String"),
                flags: 0x0000_0101,
                base_type: Some(TypeId::OBJECT),
                external_base: None,
                instance_fields: FieldLayout::new(),
                static_fields: Vec::new(),
                methods: Vec::new(),
                vtable: VTable::system_object(),
                cctor: None,
            },
            TypeDescriptor {
                id: TypeId::ARRAY,
                token: None,
                namespace: String::from("System"),
                name: String::from("Array"),
                full_name: String::from("System.Array"),
                flags: 0x0000_0081,
                base_type: Some(TypeId::OBJECT),
                external_base: None,
                instance_fields: FieldLayout::new(),
                static_fields: Vec::new(),
                methods: Vec::new(),
                vtable: VTable::system_object(),
                cctor: None,
            },
        ];

        for desc in builtins {
            let idx = self.types.len();
            self.by_id.insert(desc.id, idx);
            self.by_full_name.insert(desc.full_name.clone(), desc.id);
            self.types.push(desc);
        }
    }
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
            let tr = metadata.type_ref(extends.row_index())?;
            match (tr.type_namespace, tr.type_name) {
                ("System", "Object") => Ok((Some(TypeId::OBJECT), None)),
                ("System", "String") => Ok((Some(TypeId::STRING), None)),
                ("System", "Array") => Ok((Some(TypeId::ARRAY), None)),
                (ns, name) => Ok((Some(TypeId::OBJECT), Some(format_full_name(ns, name)))),
            }
        }
        _ => Ok((Some(TypeId::OBJECT), None)),
    }
}
