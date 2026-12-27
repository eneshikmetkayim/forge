//! Runtime reflection descriptors and [`ReflectionRegistry`] built from `ECMA-335`
//! metadata tables (`TypeDef`, `MethodDef`, `Field`, `PropertyMap`, `Property`,
//! `MethodSemantics`) and [`forge_cts::TypeTable`].

use std::collections::HashMap;

use forge_cts::{TypeDescriptor, TypeTable};
use forge_foundation::Result;
use forge_gc::TypeId;
use forge_metadata::{ElementType, Metadata, MetadataToken, TableId, scope_token, unscope_token};

use crate::custom_attribute::{ReflectedCustomAttribute, decode_custom_attribute_in_assemblies};

/// `ECMA-335` II.23.1.10 `MethodAttributes::MemberAccessMask`.
const METHOD_ACCESS_MASK: u16 = 0x0007;
/// `ECMA-335` II.23.1.10 `MethodAttributes::Public`.
const METHOD_ACCESS_PUBLIC: u16 = 0x0006;

/// `ECMA-335` II.23.1.5 `FieldAttributes::FieldAccessMask`.
const FIELD_ACCESS_MASK: u16 = 0x0007;
/// `ECMA-335` II.23.1.5 `FieldAttributes::Public`.
const FIELD_ACCESS_PUBLIC: u16 = 0x0006;

/// Runtime reflection descriptor for a single managed method (`MethodDef`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReflectedMethod {
    /// `MethodDef` metadata token (`0x06xxxxxx`).
    pub token: MetadataToken,
    /// Method simple name.
    pub name: String,
    /// `true` if `MethodAttributes::Static` is set.
    pub is_static: bool,
    /// `true` if `MethodAttributes::Public` is set.
    pub is_public: bool,
    /// `true` if `MethodAttributes::Virtual` is set.
    pub is_virtual: bool,
    /// Number of formal parameters (excluding implicit `this`).
    pub param_count: usize,
    /// Resolved runtime [`TypeId`]s of formal parameters (for overload/constructor matching).
    pub param_type_ids: Vec<Option<TypeId>>,
    /// Decoded `ECMA-335` `CustomAttribute` (`0x0C`) entries attached to this method.
    pub custom_attributes: Vec<ReflectedCustomAttribute>,
}

/// Runtime reflection descriptor for a single managed field (`Field`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReflectedField {
    /// `Field` metadata token (`0x04xxxxxx`).
    pub token: MetadataToken,
    /// Declaring runtime [`TypeId`].
    pub declaring_type: TypeId,
    /// Deterministic 0-based slot index (within instance layout or static storage).
    pub slot: usize,
    /// Field simple name.
    pub name: String,
    /// `true` if this is a static field.
    pub is_static: bool,
    /// `true` if `FieldAttributes::Public` is set.
    pub is_public: bool,
    /// Resolved runtime [`TypeId`] of this field's declared type (`FieldInfo.FieldType`).
    pub field_type_id: Option<TypeId>,
    /// Decoded `ECMA-335` `CustomAttribute` (`0x0C`) entries attached to this field.
    pub custom_attributes: Vec<ReflectedCustomAttribute>,
}

/// Runtime reflection descriptor for a single managed property (`Property`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReflectedProperty {
    /// `Property` metadata token (`0x17xxxxxx`).
    pub token: MetadataToken,
    /// Declaring runtime [`TypeId`].
    pub declaring_type: TypeId,
    /// Property name.
    pub name: String,
    /// Associated getter `MethodDef` token (`get_<Name>`), if present.
    pub getter_token: Option<MetadataToken>,
    /// Associated setter `MethodDef` token (`set_<Name>`), if present.
    pub setter_token: Option<MetadataToken>,
    /// Instance field slot index of the compiler-generated auto-property backing field
    /// (`<Name>k__BackingField`), if present.
    pub backing_field_slot: Option<usize>,
    /// Resolved runtime [`TypeId`] of this property's declared type (`PropertyInfo.PropertyType`).
    pub property_type_id: Option<TypeId>,
    /// Decoded `ECMA-335` `CustomAttribute` (`0x0C`) entries attached to this property.
    pub custom_attributes: Vec<ReflectedCustomAttribute>,
}

/// Runtime reflection descriptor for a single managed type (built-in or `TypeDef`).
#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(clippy::struct_excessive_bools)]
pub struct ReflectedType {
    /// Assigned runtime [`TypeId`].
    pub type_id: TypeId,
    /// Scoped `TypeDef` metadata token (`None` for built-ins).
    pub token: Option<MetadataToken>,
    /// 0-based loaded assembly index (`0` for entry assembly / built-ins, `1..` for siblings).
    pub assembly_index: usize,
    /// Simple name of the defining assembly.
    pub assembly_name: String,
    /// Simple type name (e.g., `"Int32"`, `"MyService"`).
    pub name: String,
    /// Type namespace (e.g., `"System"`, `"MyApp"`, or `""` for global namespace).
    pub namespace: String,
    /// Fully qualified `.NET` type name (`"Namespace.Name"` or `"Name"`).
    pub full_name: String,
    /// Fully qualified name of the direct base type, if any (`None` for `System.Object` and
    /// interfaces).
    pub base_type_name: Option<String>,
    /// `true` for reference classes (including `System.Object`, `System.String`, delegates,
    /// and user classes).
    pub is_class: bool,
    /// `true` for interfaces (`TypeAttributes::Interface`).
    pub is_interface: bool,
    /// `true` for value types (structs, enums, and primitives deriving from `System.ValueType`).
    pub is_value_type: bool,
    /// `true` for managed `enum` types (deriving from `System.Enum`).
    pub is_enum: bool,
    /// Methods declared directly on this type.
    pub methods: Vec<ReflectedMethod>,
    /// Fields declared directly on this type (instance fields followed by static fields).
    pub fields: Vec<ReflectedField>,
    /// Properties declared directly on this type.
    pub properties: Vec<ReflectedProperty>,
    /// Decoded `ECMA-335` `CustomAttribute` (`0x0C`) entries attached to this type.
    pub custom_attributes: Vec<ReflectedCustomAttribute>,
}

/// Complete runtime reflection registry indexing all loaded `TypeDef`s and well-known
/// built-in core runtime types (`System.Object`, `System.String`, `System.Int32`,
/// `System.Int64`, `System.Boolean`, etc.).
#[derive(Debug, Clone, Default)]
pub struct ReflectionRegistry {
    types: Vec<ReflectedType>,
    by_type_id: HashMap<TypeId, usize>,
    by_token: HashMap<MetadataToken, TypeId>,
    by_full_name: HashMap<String, TypeId>,
}

impl ReflectionRegistry {
    /// Constructs a [`ReflectionRegistry`] containing only the built-in runtime types
    /// present in `type_table` (useful when no assembly metadata is loaded).
    pub fn builtin_only(type_table: &TypeTable) -> Self {
        let mut registry = Self::default();
        let empty_attrs = HashMap::new();
        for desc in type_table.types() {
            let reflected = build_reflected_type(desc, type_table, &[], Vec::new(), &empty_attrs);
            registry.insert(desc.token, reflected);
        }
        registry
    }

    /// Inspects every `TypeDef` in `metadata` along with all built-in core runtime types
    /// registered in `type_table`, resolving declared methods, fields, `PropertyMap` /
    /// `Property` / `MethodSemantics` entries (including auto-property backing field slots),
    /// and `ECMA-335` `CustomAttribute` (`0x0C`) rows.
    ///
    /// # Errors
    ///
    /// Returns a [`forge_foundation::ForgeError`] if metadata property or custom attribute
    /// tables are malformed.
    pub fn from_metadata(metadata: &Metadata<'_>, type_table: &TypeTable) -> Result<Self> {
        Self::from_assemblies(&[metadata], type_table)
    }

    /// Multi-assembly variant of [`Self::from_metadata`] indexing all `TypeDef`s, properties,
    /// and cross-assembly `CustomAttribute` rows across `assemblies`.
    ///
    /// # Errors
    ///
    /// Returns a [`forge_foundation::ForgeError`] if metadata property or custom attribute
    /// tables are malformed.
    pub fn from_assemblies(assemblies: &[&Metadata<'_>], type_table: &TypeTable) -> Result<Self> {
        let mut attrs_by_parent: HashMap<MetadataToken, Vec<ReflectedCustomAttribute>> =
            HashMap::new();
        for (asm_idx, metadata) in assemblies.iter().enumerate() {
            for row in metadata.custom_attributes()? {
                let scoped_parent = scope_token(asm_idx, row.parent)?;
                if let Some(decoded) =
                    decode_custom_attribute_in_assemblies(asm_idx, &row, assemblies, type_table)
                {
                    attrs_by_parent
                        .entry(scoped_parent)
                        .or_default()
                        .push(decoded);
                }
            }
        }

        let mut registry = Self::default();
        for desc in type_table.types() {
            let properties = if let Some(scoped_tok) = desc.token
                && scoped_tok.table() == Some(TableId::TypeDef)
            {
                let (asm_idx, local_tok) = unscope_token(scoped_tok, type_table.assembly_count());
                if let Some(metadata) = assemblies.get(asm_idx) {
                    let resolved_props = metadata.type_properties(local_tok.row_index())?;
                    let mut out_props = Vec::with_capacity(resolved_props.len());
                    for p in resolved_props {
                        let scoped_prop_tok = scope_token(asm_idx, p.token)?;
                        let getter_tok = match p.getter {
                            Some(g) => Some(scope_token(asm_idx, g)?),
                            None => None,
                        };
                        let setter_tok = match p.setter {
                            Some(s) => Some(scope_token(asm_idx, s)?),
                            None => None,
                        };
                        let backing_name = format!("<{}>k__BackingField", p.name);
                        let backing_field_slot = desc
                            .instance_fields
                            .fields()
                            .iter()
                            .rev()
                            .find(|f| f.name == backing_name)
                            .map(|f| f.slot_index);
                        let prop_elem_ty = getter_tok
                            .and_then(|g| type_table.method_descriptor(g))
                            .map(|m| m.signature.return_type.clone())
                            .or_else(|| {
                                setter_tok
                                    .and_then(|s| type_table.method_descriptor(s))
                                    .and_then(|m| m.signature.params.last().cloned())
                            });
                        let property_type_id = prop_elem_ty
                            .as_ref()
                            .and_then(|et| element_type_to_type_id(et, type_table, assemblies));
                        let custom_attributes = attrs_by_parent
                            .get(&scoped_prop_tok)
                            .cloned()
                            .unwrap_or_default();
                        out_props.push(ReflectedProperty {
                            token: scoped_prop_tok,
                            declaring_type: desc.id,
                            name: p.name.to_owned(),
                            getter_token: getter_tok,
                            setter_token: setter_tok,
                            backing_field_slot,
                            property_type_id,
                            custom_attributes,
                        });
                    }
                    out_props
                } else {
                    Vec::new()
                }
            } else {
                Vec::new()
            };

            let reflected =
                build_reflected_type(desc, type_table, assemblies, properties, &attrs_by_parent);
            registry.insert(desc.token, reflected);
        }
        Ok(registry)
    }

    /// Ensures `type_id` (such as a dynamically instantiated closed generic type) is
    /// indexed in this registry using `type_table`.
    pub fn ensure_type(&mut self, type_table: &TypeTable, type_id: TypeId) {
        if self.by_type_id.contains_key(&type_id) {
            return;
        }
        let Ok(desc) = type_table.get(type_id) else {
            return;
        };
        let properties = desc
            .generic_def
            .and_then(|def_id| self.get_by_type_id(def_id))
            .map_or_default(|d| d.properties.clone());
        let empty_attrs = HashMap::new();
        let reflected = build_reflected_type(desc, type_table, &[], properties, &empty_attrs);
        // Closed generic instantiations share the open generic's TypeDef token; do not
        // overwrite the open definition's `by_token` entry.
        let token = if desc.generic_def.is_some() {
            None
        } else {
            desc.token
        };
        self.insert(token, reflected);
    }

    /// Returns all user-defined types belonging to `assembly_index`.
    pub fn types_in_assembly(&self, assembly_index: usize) -> Vec<&ReflectedType> {
        self.types
            .iter()
            .filter(|rt| rt.token.is_some() && rt.assembly_index == assembly_index)
            .collect()
    }

    /// Finds a user-defined type by full name inside `assembly_index`.
    pub fn find_type_in_assembly(
        &self,
        assembly_index: usize,
        full_name: &str,
    ) -> Option<&ReflectedType> {
        self.types.iter().find(|rt| {
            rt.token.is_some() && rt.assembly_index == assembly_index && rt.full_name == full_name
        })
    }

    /// Returns all reflected types registered in this registry.
    pub fn types(&self) -> &[ReflectedType] {
        &self.types
    }

    /// Looks up a [`ReflectedType`] by its runtime [`TypeId`].
    pub fn get_by_type_id(&self, type_id: TypeId) -> Option<&ReflectedType> {
        let &idx = self.by_type_id.get(&type_id)?;
        self.types.get(idx)
    }

    /// Looks up a [`ReflectedType`] by its `TypeDef` [`MetadataToken`].
    pub fn get_by_token(&self, token: MetadataToken) -> Option<&ReflectedType> {
        let &type_id = self.by_token.get(&token)?;
        self.get_by_type_id(type_id)
    }

    /// Looks up a [`ReflectedType`] by its fully qualified `.NET` type name.
    pub fn get_by_full_name(&self, full_name: &str) -> Option<&ReflectedType> {
        let &type_id = self.by_full_name.get(full_name)?;
        self.get_by_type_id(type_id)
    }

    /// Finds a public method named `name` on `type_id`, walking base types in `type_table`.
    pub fn find_method(
        &self,
        type_id: TypeId,
        name: &str,
        type_table: &TypeTable,
    ) -> Option<&ReflectedMethod> {
        let mut cursor = Some(type_id);
        let mut steps = 0usize;
        while let Some(cur) = cursor {
            if steps > self.types.len() + 1 {
                break;
            }
            steps += 1;
            if let Some(rt) = self.get_by_type_id(cur)
                && let Some(m) = rt.methods.iter().find(|m| m.is_public && m.name == name)
            {
                return Some(m);
            }
            cursor = type_table.get(cur).ok().and_then(|d| d.base_type);
        }
        None
    }

    /// Returns all public non-constructor methods declared on `type_id` (and its assembly
    /// base classes).
    pub fn public_methods(&self, type_id: TypeId, type_table: &TypeTable) -> Vec<&ReflectedMethod> {
        let chain = self.inheritance_chain_base_first(type_id, type_table);
        let mut out = Vec::new();
        for cur in chain {
            if let Some(rt) = self.get_by_type_id(cur) {
                for m in &rt.methods {
                    if m.is_public && m.name != ".ctor" && m.name != ".cctor" {
                        out.push(m);
                    }
                }
            }
        }
        out
    }

    /// Returns all public fields declared on `type_id` (and its base classes).
    pub fn public_fields(&self, type_id: TypeId, type_table: &TypeTable) -> Vec<&ReflectedField> {
        let chain = self.inheritance_chain_base_first(type_id, type_table);
        let mut out = Vec::new();
        for cur in chain {
            if let Some(rt) = self.get_by_type_id(cur) {
                for f in &rt.fields {
                    if f.is_public {
                        out.push(f);
                    }
                }
            }
        }
        out
    }

    /// Finds a public field named `name` on `type_id` (walking base classes).
    pub fn find_field(
        &self,
        type_id: TypeId,
        name: &str,
        type_table: &TypeTable,
    ) -> Option<&ReflectedField> {
        let mut cursor = Some(type_id);
        let mut steps = 0usize;
        while let Some(cur) = cursor {
            if steps > self.types.len() + 1 {
                break;
            }
            steps += 1;
            if let Some(rt) = self.get_by_type_id(cur)
                && let Some(f) = rt.fields.iter().find(|f| f.is_public && f.name == name)
            {
                return Some(f);
            }
            cursor = type_table.get(cur).ok().and_then(|d| d.base_type);
        }
        None
    }

    /// Returns all public properties declared on `type_id` (and its base classes) in
    /// declaration order (base properties followed by derived properties).
    pub fn public_properties(
        &self,
        type_id: TypeId,
        type_table: &TypeTable,
    ) -> Vec<&ReflectedProperty> {
        let chain = self.inheritance_chain_base_first(type_id, type_table);
        let mut out = Vec::new();
        for cur in chain {
            if let Some(rt) = self.get_by_type_id(cur) {
                for prop in &rt.properties {
                    if is_property_public(prop, type_table) {
                        out.push(prop);
                    }
                }
            }
        }
        out
    }

    /// Finds a public property named `name` on `type_id` (walking base classes).
    pub fn find_property(
        &self,
        type_id: TypeId,
        name: &str,
        type_table: &TypeTable,
    ) -> Option<&ReflectedProperty> {
        let mut cursor = Some(type_id);
        let mut steps = 0usize;
        while let Some(cur) = cursor {
            if steps > self.types.len() + 1 {
                break;
            }
            steps += 1;
            if let Some(rt) = self.get_by_type_id(cur)
                && let Some(p) = rt
                    .properties
                    .iter()
                    .find(|p| p.name == name && is_property_public(p, type_table))
            {
                return Some(p);
            }
            cursor = type_table.get(cur).ok().and_then(|d| d.base_type);
        }
        None
    }

    /// Returns all public instance constructors (`.ctor`) declared directly on `type_id`.
    pub fn public_constructors(&self, type_id: TypeId) -> Vec<&ReflectedMethod> {
        let Some(rt) = self.get_by_type_id(type_id) else {
            return Vec::new();
        };
        rt.methods
            .iter()
            .filter(|m| m.is_public && !m.is_static && m.name == ".ctor")
            .collect()
    }

    /// Finds a public instance constructor on `type_id` whose formal parameter types exactly
    /// match `param_type_ids`.
    pub fn find_constructor(
        &self,
        type_id: TypeId,
        param_type_ids: &[TypeId],
    ) -> Option<&ReflectedMethod> {
        let rt = self.get_by_type_id(type_id)?;
        rt.methods.iter().find(|m| {
            m.is_public
                && !m.is_static
                && m.name == ".ctor"
                && m.param_type_ids.len() == param_type_ids.len()
                && m.param_type_ids
                    .iter()
                    .zip(param_type_ids)
                    .all(|(declared, expected)| *declared == Some(*expected))
        })
    }

    /// Collects custom attributes attached to `type_id` (and optionally its base classes
    /// when `inherit` is `true`).
    pub fn type_custom_attributes(
        &self,
        type_id: TypeId,
        inherit: bool,
        type_table: &TypeTable,
    ) -> Vec<&ReflectedCustomAttribute> {
        let mut out = Vec::new();
        let mut cursor = Some(type_id);
        let mut steps = 0usize;
        while let Some(cur) = cursor {
            if steps > self.types.len() + 1 {
                break;
            }
            steps += 1;
            if let Some(rt) = self.get_by_type_id(cur) {
                out.extend(rt.custom_attributes.iter());
            }
            if !inherit {
                break;
            }
            cursor = type_table.get(cur).ok().and_then(|d| d.base_type);
        }
        out
    }

    /// Returns the custom attributes attached to the method identified by `(declaring_type, token)`.
    pub fn method_custom_attributes(
        &self,
        declaring_type: TypeId,
        method_token: MetadataToken,
    ) -> &[ReflectedCustomAttribute] {
        self.get_by_type_id(declaring_type)
            .and_then(|rt| rt.methods.iter().find(|m| m.token == method_token))
            .map_or(&[], |m| m.custom_attributes.as_slice())
    }

    /// Returns the custom attributes attached to a field named `name` on `declaring_type`.
    pub fn field_custom_attributes(
        &self,
        declaring_type: TypeId,
        name: &str,
        type_table: &TypeTable,
    ) -> &[ReflectedCustomAttribute] {
        self.find_field(declaring_type, name, type_table)
            .map_or(&[], |f| f.custom_attributes.as_slice())
    }

    /// Returns the custom attributes attached to a property named `name` on `declaring_type`.
    pub fn property_custom_attributes(
        &self,
        declaring_type: TypeId,
        name: &str,
        type_table: &TypeTable,
    ) -> &[ReflectedCustomAttribute] {
        self.find_property(declaring_type, name, type_table)
            .map_or(&[], |p| p.custom_attributes.as_slice())
    }

    fn inheritance_chain_base_first(&self, type_id: TypeId, type_table: &TypeTable) -> Vec<TypeId> {
        let mut chain = Vec::new();
        let mut cursor = Some(type_id);
        let mut steps = 0usize;
        while let Some(cur) = cursor {
            if steps > self.types.len() + 1 {
                break;
            }
            steps += 1;
            chain.push(cur);
            cursor = type_table.get(cur).ok().and_then(|d| d.base_type);
        }
        chain.reverse();
        chain
    }

    fn insert(&mut self, token: Option<MetadataToken>, reflected: ReflectedType) {
        let type_id = reflected.type_id;
        let full_name = reflected.full_name.clone();
        let idx = self.types.len();
        self.types.push(reflected);
        self.by_type_id.insert(type_id, idx);
        if let Some(tok) = token {
            self.by_token.insert(tok, type_id);
        }
        self.by_full_name.entry(full_name).or_insert(type_id);
    }
}

fn is_method_public(flags: u16) -> bool {
    (flags & METHOD_ACCESS_MASK) == METHOD_ACCESS_PUBLIC
}

fn is_field_public(flags: u16) -> bool {
    (flags & FIELD_ACCESS_MASK) == FIELD_ACCESS_PUBLIC
}

fn is_property_public(prop: &ReflectedProperty, type_table: &TypeTable) -> bool {
    let getter_public = prop
        .getter_token
        .and_then(|tok| type_table.method_descriptor(tok))
        .is_some_and(|m| is_method_public(m.flags));
    let setter_public = prop
        .setter_token
        .and_then(|tok| type_table.method_descriptor(tok))
        .is_some_and(|m| is_method_public(m.flags));
    getter_public || setter_public
}

fn element_type_to_type_id(
    ty: &ElementType,
    type_table: &TypeTable,
    assemblies: &[&Metadata<'_>],
) -> Option<TypeId> {
    match ty {
        ElementType::Boolean => Some(TypeId::BOOLEAN),
        ElementType::Char => Some(TypeId::CHAR),
        ElementType::I1 => Some(TypeId::SBYTE),
        ElementType::U1 => Some(TypeId::BYTE),
        ElementType::I2 => Some(TypeId::INT16),
        ElementType::U2 => Some(TypeId::UINT16),
        ElementType::I4 => Some(TypeId::INT32),
        ElementType::U4 => Some(TypeId::UINT32),
        ElementType::I8 => Some(TypeId::INT64),
        ElementType::U8 => Some(TypeId::UINT64),
        ElementType::R4 => Some(TypeId::SINGLE),
        ElementType::R8 => Some(TypeId::DOUBLE),
        ElementType::IntPtr => Some(TypeId::INT_PTR),
        ElementType::UIntPtr => Some(TypeId::UINT_PTR),
        ElementType::String => Some(TypeId::STRING),
        ElementType::Object => Some(TypeId::OBJECT),
        ElementType::SzArray(_) => Some(TypeId::ARRAY),
        ElementType::Class(tok) | ElementType::ValueType(tok) => type_table
            .resolve_scoped_type_token(*tok, assemblies)
            .ok()
            .or_else(|| type_table.resolve_type_def(*tok).ok().map(|d| d.id)),
        ElementType::GenericInst { generic_type, .. } => type_table
            .resolve_scoped_type_token(*generic_type, assemblies)
            .ok(),
        _ => None,
    }
}

fn build_reflected_type(
    desc: &TypeDescriptor,
    type_table: &TypeTable,
    assemblies: &[&Metadata<'_>],
    properties: Vec<ReflectedProperty>,
    attrs_by_parent: &HashMap<MetadataToken, Vec<ReflectedCustomAttribute>>,
) -> ReflectedType {
    let is_interface = desc.is_interface();
    let is_enum = desc.is_enum();
    let is_value_type = !is_interface
        && desc.id != TypeId::VALUE_TYPE
        && desc.id != TypeId::ENUM
        && (desc.base_type == Some(TypeId::VALUE_TYPE) || desc.base_type == Some(TypeId::ENUM));
    let is_class = !is_interface && !is_value_type;

    let base_type_name = desc
        .base_type
        .and_then(|base_id| type_table.get(base_id).ok())
        .map(|base_desc| base_desc.full_name.clone())
        .or_else(|| desc.external_base.clone());

    let methods = desc
        .methods
        .iter()
        .map(|m| ReflectedMethod {
            token: m.token,
            name: m.name.clone(),
            is_static: m.is_static(),
            is_public: is_method_public(m.flags),
            is_virtual: m.is_virtual(),
            param_count: m.signature.params.len(),
            param_type_ids: m
                .signature
                .params
                .iter()
                .map(|p| element_type_to_type_id(p, type_table, assemblies))
                .collect(),
            custom_attributes: attrs_by_parent.get(&m.token).cloned().unwrap_or_default(),
        })
        .collect();

    let mut fields = Vec::new();
    for f in desc.instance_fields.fields() {
        if f.owner_type_id == desc.id {
            fields.push(ReflectedField {
                token: f.token,
                declaring_type: desc.id,
                slot: f.slot_index,
                name: f.name.clone(),
                is_static: false,
                is_public: is_field_public(f.flags),
                field_type_id: element_type_to_type_id(&f.field_type, type_table, assemblies),
                custom_attributes: attrs_by_parent.get(&f.token).cloned().unwrap_or_default(),
            });
        }
    }
    for f in &desc.static_fields {
        fields.push(ReflectedField {
            token: f.token,
            declaring_type: desc.id,
            slot: f.slot_index,
            name: f.name.clone(),
            is_static: true,
            is_public: is_field_public(f.flags),
            field_type_id: element_type_to_type_id(&f.field_type, type_table, assemblies),
            custom_attributes: attrs_by_parent.get(&f.token).cloned().unwrap_or_default(),
        });
    }

    let custom_attributes = desc
        .token
        .and_then(|tok| attrs_by_parent.get(&tok))
        .cloned()
        .unwrap_or_default();

    ReflectedType {
        type_id: desc.id,
        token: desc.token,
        assembly_index: desc.assembly_index,
        assembly_name: desc.assembly_name.clone(),
        name: desc.name.clone(),
        namespace: desc.namespace.clone(),
        full_name: desc.full_name.clone(),
        base_type_name,
        is_class,
        is_interface,
        is_value_type,
        is_enum,
        methods,
        fields,
        properties,
        custom_attributes,
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;
    use std::process::Command;
    use std::sync::atomic::{AtomicU64, Ordering};

    use forge_foundation::ForgeError;
    use forge_pe::PeImage;

    use super::*;

    #[test]
    fn builtin_registry_indexes_core_runtime_types() {
        let type_table = TypeTable::builtin_only();
        let registry = ReflectionRegistry::builtin_only(&type_table);

        for (id, expected_full, expected_class, expected_vt) in [
            (TypeId::OBJECT, "System.Object", true, false),
            (TypeId::STRING, "System.String", true, false),
            (TypeId::INT32, "System.Int32", false, true),
            (TypeId::INT64, "System.Int64", false, true),
            (TypeId::BOOLEAN, "System.Boolean", false, true),
        ] {
            let rt = registry.get_by_type_id(id);
            assert!(rt.is_some(), "missing built-in type {expected_full}");
            if let Some(rt) = rt {
                assert_eq!(rt.full_name, expected_full);
                assert_eq!(rt.namespace, "System");
                assert_eq!(rt.is_class, expected_class);
                assert_eq!(rt.is_value_type, expected_vt);
                assert!(!rt.is_interface);
            }
            assert_eq!(
                registry.get_by_full_name(expected_full).map(|t| t.type_id),
                Some(id)
            );
        }
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn inspects_real_dotnet10_typedef_methods_fields_and_properties() -> Result<()> {
        struct TempDirGuard(PathBuf);
        impl Drop for TempDirGuard {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }

        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "forge_refl_unit_{}_{}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        let _guard = TempDirGuard(dir.clone());
        std::fs::create_dir_all(&dir)
            .map_err(|e| ForgeError::tooling(1, "failed creating temp dir").with_source(e))?;

        let csproj = r"<Project Sdk='Microsoft.NET.Sdk'>
  <PropertyGroup>
    <OutputType>Library</OutputType>
    <TargetFramework>net10.0</TargetFramework>
    <Nullable>disable</Nullable>
    <ImplicitUsings>disable</ImplicitUsings>
  </PropertyGroup>
</Project>
";
        let source = r"namespace ReflectionProbe
{
    public interface IRunner
    {
        int Run();
    }

    public struct PointStruct
    {
        public int X;
        public int Y;
    }

    public class MyService
    {
        public int PublicCounter;
        public static int SharedTag;

        public string Name { get; set; }
        public int Version { get; set; }
        public bool Active { get; set; }

        public int Compute(int a, int b) => a * b;
        public static int AddStatic(int x, int y) => x + y;
    }
}
";
        std::fs::write(dir.join("ReflectionProbe.csproj"), csproj)
            .map_err(|e| ForgeError::tooling(1, "failed writing csproj").with_source(e))?;
        std::fs::write(dir.join("Probe.cs"), source)
            .map_err(|e| ForgeError::tooling(1, "failed writing C# source").with_source(e))?;

        let out_dir = dir.join("out");
        let build = Command::new("dotnet")
            .arg("build")
            .arg(dir.join("ReflectionProbe.csproj"))
            .arg("-c")
            .arg("Release")
            .arg("-o")
            .arg(&out_dir)
            .arg("--nologo")
            .output()
            .map_err(|e| ForgeError::tooling(2, "failed running dotnet build").with_source(e))?;
        assert!(
            build.status.success(),
            "dotnet build failed: {}",
            String::from_utf8_lossy(&build.stderr)
        );

        let dll = std::fs::read(out_dir.join("ReflectionProbe.dll"))
            .map_err(|e| ForgeError::tooling(3, "failed reading dll").with_source(e))?;
        let pe = PeImage::parse(&dll)?;
        let metadata = Metadata::from_pe(&pe)?;
        let type_table = TypeTable::from_metadata(&metadata)?;
        let registry = ReflectionRegistry::from_metadata(&metadata, &type_table)?;

        // Lookup by full name, TypeId, and TypeDef token.
        let svc_desc = type_table
            .find_by_full_name("ReflectionProbe.MyService")
            .ok_or_else(|| ForgeError::runtime(546, "missing MyService in TypeTable"))?;
        let svc_tok = svc_desc
            .token
            .ok_or_else(|| ForgeError::runtime(546, "missing TypeDef token for MyService"))?;

        let by_id = registry
            .get_by_type_id(svc_desc.id)
            .ok_or_else(|| ForgeError::runtime(546, "missing MyService by TypeId"))?;
        let by_tok = registry
            .get_by_token(svc_tok)
            .ok_or_else(|| ForgeError::runtime(546, "missing MyService by MetadataToken"))?;
        assert_eq!(by_id, by_tok);

        assert_eq!(by_id.name, "MyService");
        assert_eq!(by_id.namespace, "ReflectionProbe");
        assert_eq!(by_id.full_name, "ReflectionProbe.MyService");
        assert_eq!(by_id.base_type_name.as_deref(), Some("System.Object"));
        assert!(by_id.is_class);
        assert!(!by_id.is_interface);
        assert!(!by_id.is_value_type);

        // Verify properties and backing field slot resolution.
        assert_eq!(by_id.properties.len(), 3);
        let prop_names: Vec<&str> = by_id.properties.iter().map(|p| p.name.as_str()).collect();
        assert_eq!(prop_names, vec!["Name", "Version", "Active"]);
        for prop in &by_id.properties {
            assert!(
                prop.getter_token.is_some(),
                "missing getter for {}",
                prop.name
            );
            assert!(
                prop.setter_token.is_some(),
                "missing setter for {}",
                prop.name
            );
            assert!(
                prop.backing_field_slot.is_some(),
                "missing backing field slot for {}",
                prop.name
            );
        }

        // Verify methods.
        let compute = registry
            .find_method(svc_desc.id, "Compute", &type_table)
            .ok_or_else(|| ForgeError::runtime(546, "missing Compute method"))?;
        assert!(!compute.is_static);
        assert!(compute.is_public);
        assert_eq!(compute.param_count, 2);

        let add_static = registry
            .find_method(svc_desc.id, "AddStatic", &type_table)
            .ok_or_else(|| ForgeError::runtime(546, "missing AddStatic method"))?;
        assert!(add_static.is_static);
        assert!(add_static.is_public);
        assert_eq!(add_static.param_count, 2);

        // Verify public fields exclude compiler-generated private backing fields.
        let pub_fields = registry.public_fields(svc_desc.id, &type_table);
        let field_names: Vec<&str> = pub_fields.iter().map(|f| f.name.as_str()).collect();
        assert_eq!(field_names, vec!["PublicCounter", "SharedTag"]);
        assert!(!pub_fields[0].is_static);
        assert!(pub_fields[1].is_static);

        // Verify interface & value type classification.
        let iface = registry
            .get_by_full_name("ReflectionProbe.IRunner")
            .ok_or_else(|| ForgeError::runtime(546, "missing IRunner"))?;
        assert!(iface.is_interface);
        assert!(!iface.is_class);
        assert!(!iface.is_value_type);

        let point = registry
            .get_by_full_name("ReflectionProbe.PointStruct")
            .ok_or_else(|| ForgeError::runtime(546, "missing PointStruct"))?;
        assert!(point.is_value_type);
        assert!(!point.is_class);
        assert!(!point.is_interface);

        Ok(())
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn decodes_real_dotnet10_custom_attributes_and_constructors() -> Result<()> {
        use crate::CustomAttributeValue;

        struct TempDirGuard(PathBuf);
        impl Drop for TempDirGuard {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }

        static COUNTER: AtomicU64 = AtomicU64::new(100);
        let dir = std::env::temp_dir().join(format!(
            "forge_refl_attr_{}_{}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        let _guard = TempDirGuard(dir.clone());
        std::fs::create_dir_all(&dir)
            .map_err(|e| ForgeError::tooling(1, "failed creating temp dir").with_source(e))?;

        let csproj = r"<Project Sdk='Microsoft.NET.Sdk'>
  <PropertyGroup>
    <OutputType>Library</OutputType>
    <TargetFramework>net10.0</TargetFramework>
    <Nullable>disable</Nullable>
    <ImplicitUsings>disable</ImplicitUsings>
  </PropertyGroup>
</Project>
";
        let source = r#"using System;

namespace AttrProbe
{
    public enum AccessMode { Read = 1, Write = 2 }

    public sealed class TagAttribute : Attribute
    {
        public string Name { get; }
        public int Priority { get; set; }
        public AccessMode Mode;
        public Type TargetType { get; set; }

        public TagAttribute(string name) { Name = name; }
    }

    [Tag("widget", Priority = 3, Mode = AccessMode.Write, TargetType = typeof(string))]
    public class Widget
    {
        [Tag("id_field", Priority = 1)]
        public int Id;

        [Tag("label_prop", Priority = 2)]
        public string Label { get; set; }

        public Widget() {}
        public Widget(int id, string label) { Id = id; Label = label; }

        [Tag("run_method", Priority = 4)]
        public void Run() {}
    }
}
"#;
        std::fs::write(dir.join("AttrProbe.csproj"), csproj)
            .map_err(|e| ForgeError::tooling(1, "failed writing csproj").with_source(e))?;
        std::fs::write(dir.join("Probe.cs"), source)
            .map_err(|e| ForgeError::tooling(1, "failed writing C# source").with_source(e))?;

        let out_dir = dir.join("out");
        let build = Command::new("dotnet")
            .arg("build")
            .arg(dir.join("AttrProbe.csproj"))
            .arg("-c")
            .arg("Release")
            .arg("-o")
            .arg(&out_dir)
            .arg("--nologo")
            .output()
            .map_err(|e| ForgeError::tooling(2, "failed running dotnet build").with_source(e))?;
        assert!(
            build.status.success(),
            "dotnet build failed: {}",
            String::from_utf8_lossy(&build.stderr)
        );

        let dll = std::fs::read(out_dir.join("AttrProbe.dll"))
            .map_err(|e| ForgeError::tooling(3, "failed reading dll").with_source(e))?;
        let pe = PeImage::parse(&dll)?;
        let metadata = Metadata::from_pe(&pe)?;
        let type_table = TypeTable::from_metadata(&metadata)?;
        let registry = ReflectionRegistry::from_metadata(&metadata, &type_table)?;

        let widget = registry
            .get_by_full_name("AttrProbe.Widget")
            .ok_or_else(|| ForgeError::runtime(546, "missing Widget"))?;

        // Constructors
        assert_eq!(registry.public_constructors(widget.type_id).len(), 2);
        assert!(registry.find_constructor(widget.type_id, &[]).is_some());
        assert!(
            registry
                .find_constructor(widget.type_id, &[TypeId::INT32, TypeId::STRING])
                .is_some()
        );

        // Class custom attribute (fixed string + named property int + named field enum + named Type)
        let cls_tag = widget
            .custom_attributes
            .iter()
            .find(|a| a.attribute_type_name == "AttrProbe.TagAttribute")
            .ok_or_else(|| ForgeError::runtime(546, "missing TagAttribute on Widget"))?;
        assert_eq!(
            cls_tag.fixed_args,
            vec![CustomAttributeValue::String(Some(String::from("widget")))]
        );
        assert_eq!(cls_tag.named_args.len(), 3);
        assert!(cls_tag.named_args.iter().any(|n| n.is_property
            && n.name == "Priority"
            && n.value == CustomAttributeValue::I32(3)));
        assert!(cls_tag.named_args.iter().any(|n| !n.is_property
            && n.name == "Mode"
            && matches!(n.value, CustomAttributeValue::Enum { raw_value: 2, .. })));
        assert!(cls_tag.named_args.iter().any(|n| n.is_property
            && n.name == "TargetType"
            && matches!(
                &n.value,
                CustomAttributeValue::TypeName(Some(s)) if s.starts_with("System.String")
            )));

        // Field, Property, Method attributes
        let field_attrs = registry.field_custom_attributes(widget.type_id, "Id", &type_table);
        assert!(
            field_attrs.iter().any(|a| a.fixed_args
                == vec![CustomAttributeValue::String(Some(String::from("id_field")))])
        );

        let prop_attrs = registry.property_custom_attributes(widget.type_id, "Label", &type_table);
        assert!(prop_attrs.iter().any(|a| a.fixed_args
            == vec![CustomAttributeValue::String(Some(String::from(
                "label_prop"
            )))]));

        let run = registry
            .find_method(widget.type_id, "Run", &type_table)
            .ok_or_else(|| ForgeError::runtime(546, "missing Run"))?;
        assert!(run.custom_attributes.iter().any(|a| a.fixed_args
            == vec![CustomAttributeValue::String(Some(String::from(
                "run_method"
            )))]));

        Ok(())
    }
}
