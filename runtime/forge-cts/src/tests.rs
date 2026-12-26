//! Unit tests for `forge-cts`: inheritance layout, topological sorting, `VTable` slot
//! assignment & overrides, `.cctor` detection, and `StaticStorage` root scanning.

use forge_foundation::Result;
use forge_gc::{GcHeap, GcPolicy, ManagedValue, TypeId};
use forge_metadata::{Metadata, MetadataToken, TableId};
use forge_pe::{METADATA_ROOT_SIGNATURE, PeImage};

use crate::{CctorState, ObjectIntrinsic, StaticStorage, TypeTable, VTableTarget};

struct CtsTestBuilder {
    strings: Vec<u8>,
    blobs: Vec<u8>,
    type_refs: Vec<(u16, u16)>,
    type_defs: Vec<BuilderTypeDef>,
    fields: Vec<BuilderField>,
    methods: Vec<BuilderMethod>,
    interface_impls: Vec<(u16, u16)>,
}

struct BuilderTypeDef {
    flags: u32,
    name_idx: u16,
    ns_idx: u16,
    extends_coded: u16,
    field_list: u16,
    method_list: u16,
}

struct BuilderField {
    flags: u16,
    name_idx: u16,
    sig_idx: u16,
}

struct BuilderMethod {
    flags: u16,
    name_idx: u16,
    sig_idx: u16,
}

impl CtsTestBuilder {
    fn new() -> Self {
        let mut b = Self {
            strings: vec![0],
            blobs: vec![0],
            type_refs: Vec::new(),
            type_defs: Vec::new(),
            fields: Vec::new(),
            methods: Vec::new(),
            interface_impls: Vec::new(),
        };
        let mod_name = b.add_string("<Module>");
        b.type_defs.push(BuilderTypeDef {
            flags: 0,
            name_idx: mod_name,
            ns_idx: 0,
            extends_coded: 0,
            field_list: 1,
            method_list: 1,
        });
        b
    }

    fn add_string(&mut self, s: &str) -> u16 {
        let idx = u16::try_from(self.strings.len()).unwrap_or(u16::MAX);
        self.strings.extend_from_slice(s.as_bytes());
        self.strings.push(0);
        idx
    }

    fn add_blob(&mut self, data: &[u8]) -> u16 {
        let idx = u16::try_from(self.blobs.len()).unwrap_or(u16::MAX);
        let len = u8::try_from(data.len()).unwrap_or(u8::MAX);
        self.blobs.push(len);
        self.blobs.extend_from_slice(data);
        idx
    }

    fn add_type_ref(&mut self, ns: &str, name: &str) -> u16 {
        let name_idx = self.add_string(name);
        let ns_idx = self.add_string(ns);
        self.type_refs.push((name_idx, ns_idx));
        // TypeDefOrRef coded index for TypeRef: (row << 2) | 1
        let row = u16::try_from(self.type_refs.len()).unwrap_or(0);
        (row << 2) | 1
    }

    fn start_type(&mut self, ns: &str, name: &str, extends_coded: u16) -> u16 {
        self.start_type_with_flags(ns, name, 0x0000_0001, extends_coded)
    }

    fn start_interface(&mut self, ns: &str, name: &str) -> u16 {
        self.start_type_with_flags(ns, name, 0x0000_00A1, 0)
    }

    fn start_type_with_flags(
        &mut self,
        ns: &str,
        name: &str,
        flags: u32,
        extends_coded: u16,
    ) -> u16 {
        let name_idx = self.add_string(name);
        let ns_idx = if ns.is_empty() {
            0
        } else {
            self.add_string(ns)
        };
        let field_list = u16::try_from(self.fields.len() + 1).unwrap_or(1);
        let method_list = u16::try_from(self.methods.len() + 1).unwrap_or(1);
        self.type_defs.push(BuilderTypeDef {
            flags,
            name_idx,
            ns_idx,
            extends_coded,
            field_list,
            method_list,
        });
        // TypeDefOrRef coded index for TypeDef: (row << 2) | 0
        let row = u16::try_from(self.type_defs.len()).unwrap_or(0);
        row << 2
    }

    fn add_interface_impl(&mut self, class_type_def_coded: u16, iface_coded: u16) {
        self.interface_impls
            .push((class_type_def_coded >> 2, iface_coded));
    }

    fn add_field(&mut self, name: &str, flags: u16, sig: &[u8]) -> MetadataToken {
        let name_idx = self.add_string(name);
        let sig_idx = self.add_blob(sig);
        self.fields.push(BuilderField {
            flags,
            name_idx,
            sig_idx,
        });
        let row = u32::try_from(self.fields.len()).unwrap_or(0);
        MetadataToken::from_raw((u32::from(TableId::Field as u8) << 24) | row)
    }

    fn add_method(&mut self, name: &str, flags: u16, sig: &[u8]) -> MetadataToken {
        let name_idx = self.add_string(name);
        let sig_idx = self.add_blob(sig);
        self.methods.push(BuilderMethod {
            flags,
            name_idx,
            sig_idx,
        });
        let row = u32::try_from(self.methods.len()).unwrap_or(0);
        MetadataToken::from_raw((u32::from(TableId::MethodDef as u8) << 24) | row)
    }

    #[allow(clippy::too_many_lines)]
    fn build(mut self) -> Vec<u8> {
        let asm_name = self.add_string("CtsTest");
        let sys_rt = self.add_string("System.Runtime");

        let mut tables = Vec::new();
        tables.extend_from_slice(&0u32.to_le_bytes());
        tables.push(2);
        tables.push(0);
        tables.push(0);
        tables.push(1);

        let mut valid_mask: u64 = 0;
        let mut counts = Vec::new();
        if !self.type_refs.is_empty() {
            valid_mask |= 1u64 << (TableId::TypeRef as u32);
            counts.push(u32::try_from(self.type_refs.len()).unwrap_or(0));
        }
        valid_mask |= 1u64 << (TableId::TypeDef as u32);
        counts.push(u32::try_from(self.type_defs.len()).unwrap_or(0));
        if !self.fields.is_empty() {
            valid_mask |= 1u64 << (TableId::Field as u32);
            counts.push(u32::try_from(self.fields.len()).unwrap_or(0));
        }
        if !self.methods.is_empty() {
            valid_mask |= 1u64 << (TableId::MethodDef as u32);
            counts.push(u32::try_from(self.methods.len()).unwrap_or(0));
        }
        if !self.interface_impls.is_empty() {
            valid_mask |= 1u64 << (TableId::InterfaceImpl as u32);
            counts.push(u32::try_from(self.interface_impls.len()).unwrap_or(0));
        }
        valid_mask |= 1u64 << (TableId::Assembly as u32);
        counts.push(1);
        valid_mask |= 1u64 << (TableId::AssemblyRef as u32);
        counts.push(1);

        tables.extend_from_slice(&valid_mask.to_le_bytes());
        tables.extend_from_slice(&0u64.to_le_bytes());
        for c in counts {
            tables.extend_from_slice(&c.to_le_bytes());
        }

        for &(name_idx, ns_idx) in &self.type_refs {
            tables.extend_from_slice(&6u16.to_le_bytes());
            tables.extend_from_slice(&name_idx.to_le_bytes());
            tables.extend_from_slice(&ns_idx.to_le_bytes());
        }
        for td in &self.type_defs {
            tables.extend_from_slice(&td.flags.to_le_bytes());
            tables.extend_from_slice(&td.name_idx.to_le_bytes());
            tables.extend_from_slice(&td.ns_idx.to_le_bytes());
            tables.extend_from_slice(&td.extends_coded.to_le_bytes());
            tables.extend_from_slice(&td.field_list.to_le_bytes());
            tables.extend_from_slice(&td.method_list.to_le_bytes());
        }
        for f in &self.fields {
            tables.extend_from_slice(&f.flags.to_le_bytes());
            tables.extend_from_slice(&f.name_idx.to_le_bytes());
            tables.extend_from_slice(&f.sig_idx.to_le_bytes());
        }
        for m in &self.methods {
            tables.extend_from_slice(&0x2050u32.to_le_bytes());
            tables.extend_from_slice(&0u16.to_le_bytes());
            tables.extend_from_slice(&m.flags.to_le_bytes());
            tables.extend_from_slice(&m.name_idx.to_le_bytes());
            tables.extend_from_slice(&m.sig_idx.to_le_bytes());
            tables.extend_from_slice(&1u16.to_le_bytes());
        }
        for &(class_row, iface_coded) in &self.interface_impls {
            tables.extend_from_slice(&class_row.to_le_bytes());
            tables.extend_from_slice(&iface_coded.to_le_bytes());
        }
        // Assembly
        tables.extend_from_slice(&0x8004u32.to_le_bytes());
        tables.extend_from_slice(&1u16.to_le_bytes());
        tables.extend_from_slice(&0u16.to_le_bytes());
        tables.extend_from_slice(&0u16.to_le_bytes());
        tables.extend_from_slice(&0u16.to_le_bytes());
        tables.extend_from_slice(&0u32.to_le_bytes());
        tables.extend_from_slice(&0u16.to_le_bytes());
        tables.extend_from_slice(&asm_name.to_le_bytes());
        tables.extend_from_slice(&0u16.to_le_bytes());
        // AssemblyRef
        tables.extend_from_slice(&10u16.to_le_bytes());
        tables.extend_from_slice(&0u16.to_le_bytes());
        tables.extend_from_slice(&0u16.to_le_bytes());
        tables.extend_from_slice(&0u16.to_le_bytes());
        tables.extend_from_slice(&0u32.to_le_bytes());
        tables.extend_from_slice(&0u16.to_le_bytes());
        tables.extend_from_slice(&sys_rt.to_le_bytes());
        tables.extend_from_slice(&0u16.to_le_bytes());
        tables.extend_from_slice(&0u16.to_le_bytes());

        while !tables.len().is_multiple_of(4) {
            tables.push(0);
        }
        while !self.strings.len().is_multiple_of(4) {
            self.strings.push(0);
        }
        while !self.blobs.len().is_multiple_of(4) {
            self.blobs.push(0);
        }

        let mut md = Vec::new();
        md.extend_from_slice(&METADATA_ROOT_SIGNATURE.to_le_bytes());
        md.extend_from_slice(&1u16.to_le_bytes());
        md.extend_from_slice(&1u16.to_le_bytes());
        md.extend_from_slice(&0u32.to_le_bytes());
        md.extend_from_slice(&12u32.to_le_bytes());
        md.extend_from_slice(b"v4.0.30319\0\0");
        md.extend_from_slice(&0u16.to_le_bytes());
        md.extend_from_slice(&3u16.to_le_bytes());

        let streams: [(&[u8], &[u8]); 3] = [
            (b"#~\0\0", &tables),
            (b"#Strings\0\0\0\0", &self.strings),
            (b"#Blob\0\0\0", &self.blobs),
        ];
        let headers_len: usize = streams.iter().map(|(n, _)| 8 + n.len()).sum();
        let mut cursor = md.len() + headers_len;
        for (name, payload) in &streams {
            let off = u32::try_from(cursor).unwrap_or(0);
            let sz = u32::try_from(payload.len()).unwrap_or(0);
            md.extend_from_slice(&off.to_le_bytes());
            md.extend_from_slice(&sz.to_le_bytes());
            md.extend_from_slice(name);
            cursor += payload.len();
        }
        for (_, payload) in &streams {
            md.extend_from_slice(payload);
        }

        let mut text = vec![0u8; 0x50];
        let metadata_rva = 0x2050u32;
        let md_size = u32::try_from(md.len()).unwrap_or(0);
        text.extend_from_slice(&md);

        text[0..4].copy_from_slice(&72u32.to_le_bytes());
        text[4..6].copy_from_slice(&2u16.to_le_bytes());
        text[6..8].copy_from_slice(&5u16.to_le_bytes());
        text[8..12].copy_from_slice(&metadata_rva.to_le_bytes());
        text[12..16].copy_from_slice(&md_size.to_le_bytes());
        text[16..20].copy_from_slice(&1u32.to_le_bytes());

        let raw_size = u32::try_from(text.len()).unwrap_or(0);
        let mut img = vec![0u8; 0x200 + text.len()];
        img[0..2].copy_from_slice(b"MZ");
        img[0x3C..0x40].copy_from_slice(&0x80u32.to_le_bytes());
        img[0x80..0x84].copy_from_slice(b"PE\0\0");
        img[0x84..0x86].copy_from_slice(&0x8664u16.to_le_bytes());
        img[0x86..0x88].copy_from_slice(&1u16.to_le_bytes());
        img[0x94..0x96].copy_from_slice(&240u16.to_le_bytes());
        img[0x96..0x98].copy_from_slice(&0x2022u16.to_le_bytes());

        let opt = 0x98usize;
        img[opt..opt + 2].copy_from_slice(&0x020Bu16.to_le_bytes());
        img[opt + 108..opt + 112].copy_from_slice(&16u32.to_le_bytes());
        let clr_dd = opt + 112 + 14 * 8;
        img[clr_dd..clr_dd + 4].copy_from_slice(&0x2000u32.to_le_bytes());
        img[clr_dd + 4..clr_dd + 8].copy_from_slice(&72u32.to_le_bytes());

        let sec = opt + 240;
        img[sec..sec + 5].copy_from_slice(b".text");
        img[sec + 8..sec + 12].copy_from_slice(&raw_size.to_le_bytes());
        img[sec + 12..sec + 16].copy_from_slice(&0x2000u32.to_le_bytes());
        img[sec + 16..sec + 20].copy_from_slice(&raw_size.to_le_bytes());
        img[sec + 20..sec + 24].copy_from_slice(&0x200u32.to_le_bytes());
        img[0x200..0x200 + text.len()].copy_from_slice(&text);
        img
    }
}

#[test]
fn resolves_out_of_order_inheritance_field_layout_vtable_and_static_storage() -> Result<()> {
    let mut b = CtsTestBuilder::new();
    let obj_tr = b.add_type_ref("System", "Object");

    // Deliberately emit Derived (`Dog`, TypeDef row 2) BEFORE Base (`Animal`, TypeDef row 3)
    // to prove topological inheritance resolution!
    let animal_row_coded = 3u16 << 2; // TypeDef row 3
    let _dog_coded = b.start_type("Zoo", "Dog", animal_row_coded);
    let dog_breed = b.add_field("Breed", 0x0006, &[0x06, 0x0E]); // public string Breed
    let dog_speak = b.add_method("Speak", 0x0046, &[0x20, 0x00, 0x0E]); // public virtual (REUSE_SLOT) string Speak()
    let dog_tostring = b.add_method("ToString", 0x0046, &[0x20, 0x00, 0x0E]); // override Object.ToString

    let _animal_coded = b.start_type("Zoo", "Animal", obj_tr);
    let animal_age = b.add_field("Age", 0x0006, &[0x06, 0x08]); // public int Age
    let animal_active = b.add_field("Active", 0x0006, &[0x06, 0x02]); // public bool Active
    let animal_count = b.add_field("Count", 0x0016, &[0x06, 0x08]); // public static int Count
    let animal_tag = b.add_field("Tag", 0x0016, &[0x06, 0x0E]); // public static string Tag
    let animal_cctor = b.add_method(".cctor", 0x1816, &[0x00, 0x00, 0x01]); // static void .cctor()
    let animal_speak = b.add_method("Speak", 0x0146, &[0x20, 0x00, 0x0E]); // public virtual newslot string Speak()

    let bytes = b.build();
    let pe = PeImage::parse(&bytes)?;
    let metadata = Metadata::from_pe(&pe)?;
    let types = TypeTable::from_metadata(&metadata)?;

    let animal = types
        .find_by_full_name("Zoo.Animal")
        .ok_or_else(|| forge_foundation::ForgeError::runtime(599, "missing Animal"))?;
    let dog = types
        .find_by_full_name("Zoo.Dog")
        .ok_or_else(|| forge_foundation::ForgeError::runtime(599, "missing Dog"))?;

    // Inheritance hierarchy
    assert_eq!(animal.base_type, Some(TypeId::OBJECT));
    assert_eq!(dog.base_type, Some(animal.id));
    assert!(types.is_subtype_of(dog.id, animal.id));
    assert!(types.is_subtype_of(dog.id, TypeId::OBJECT));
    assert!(!types.is_subtype_of(animal.id, dog.id));

    // Deterministic instance field layout: Dog inherits Animal's slots 0..2, adds Breed at slot 2.
    assert_eq!(animal.instance_fields.len(), 2);
    assert_eq!(dog.instance_fields.len(), 3);
    assert_eq!(types.field_by_token(animal_age)?.slot_index, 0);
    assert_eq!(types.field_by_token(animal_active)?.slot_index, 1);
    assert_eq!(types.field_by_token(dog_breed)?.slot_index, 2);
    assert_eq!(
        dog.instance_fields.default_values(),
        vec![
            ManagedValue::I32(0),
            ManagedValue::Bool(false),
            ManagedValue::Null
        ]
    );

    // VTable dispatch: Speak shares exact same slot on Animal and Dog; Dog overrides both Speak and ToString.
    let animal_speak_slot = types.vtable_slot_for_method(animal_speak);
    let dog_speak_slot = types.vtable_slot_for_method(dog_speak);
    assert_eq!(animal_speak_slot, Some(3));
    assert_eq!(dog_speak_slot, Some(3));
    assert_eq!(
        types.resolve_virtual_call(animal.id, animal_speak)?,
        VTableTarget::MethodDef(animal_speak)
    );
    assert_eq!(
        types.resolve_virtual_call(dog.id, animal_speak)?,
        VTableTarget::MethodDef(dog_speak)
    );
    assert_eq!(
        types.resolve_object_virtual(animal.id, ObjectIntrinsic::ToString)?,
        VTableTarget::Intrinsic(ObjectIntrinsic::ToString)
    );
    assert_eq!(
        types.resolve_object_virtual(dog.id, ObjectIntrinsic::ToString)?,
        VTableTarget::MethodDef(dog_tostring)
    );

    // Static storage & .cctor tracking + GC root scanning
    assert_eq!(animal.cctor, Some(animal_cctor));
    assert_eq!(dog.cctor, None);

    let mut statics = StaticStorage::from_type_table(&types);
    assert_eq!(statics.cctor_state(animal.id), CctorState::Uninitialized);
    assert_eq!(statics.needs_cctor(&types, animal.id), Some(animal_cctor));
    assert_eq!(statics.needs_cctor(&types, dog.id), None);

    statics.mark_cctor_running(animal.id);
    assert_eq!(statics.needs_cctor(&types, animal.id), None);
    statics.mark_cctor_initialized(animal.id);
    assert_eq!(statics.cctor_state(animal.id), CctorState::Initialized);

    let count_field = types.field_by_token(animal_count)?;
    let tag_field = types.field_by_token(animal_tag)?;
    assert_eq!(statics.get_field(count_field)?, ManagedValue::I32(0));
    statics.set_field(count_field, ManagedValue::I32(42))?;
    assert_eq!(statics.get_field(count_field)?, ManagedValue::I32(42));

    let mut heap = GcHeap::new(GcPolicy::default());
    let tag_str = heap.alloc_string("zoo-tag")?;
    let dead_str = heap.alloc_string("garbage")?;
    statics.set_field(tag_field, ManagedValue::Object(tag_str))?;

    let mut roots = Vec::new();
    statics.collect_roots(&mut roots);
    assert_eq!(roots, vec![tag_str]);
    let report = heap.collect(&roots)?;
    assert_eq!(report.reclaimed_objects, 1);
    assert!(heap.is_live(tag_str));
    assert!(!heap.is_live(dead_str));
    Ok(())
}

#[test]
fn resolves_interface_impl_assignability_inheritance_and_dispatch() -> Result<()> {
    let mut b = CtsTestBuilder::new();
    let obj_tr = b.add_type_ref("System", "Object");

    // IGreeter { string Greet(); }
    let igreeter_coded = b.start_interface("Demo", "IGreeter");
    let igreeter_greet = b.add_method("Greet", 0x05C6, &[0x20, 0x00, 0x0E]); // public abstract virtual newslot

    // BaseGreeter : IGreeter { public virtual string Greet(); }
    let base_coded = b.start_type("Demo", "BaseGreeter", obj_tr);
    let base_greet = b.add_method("Greet", 0x0146, &[0x20, 0x00, 0x0E]); // public virtual newslot

    // DerivedGreeter : BaseGreeter { public override string Greet(); }
    let _derived_coded = b.start_type("Demo", "DerivedGreeter", base_coded);
    let derived_greet = b.add_method("Greet", 0x0046, &[0x20, 0x00, 0x0E]); // public virtual reuse

    // Unrelated : Object {}
    let _unrelated_coded = b.start_type("Demo", "Unrelated", obj_tr);

    b.add_interface_impl(base_coded, igreeter_coded);

    let bytes = b.build();
    let pe = PeImage::parse(&bytes)?;
    let metadata = Metadata::from_pe(&pe)?;
    let types = TypeTable::from_metadata(&metadata)?;

    let igreeter = types
        .find_by_full_name("Demo.IGreeter")
        .ok_or_else(|| forge_foundation::ForgeError::runtime(599, "missing IGreeter"))?;
    let base = types
        .find_by_full_name("Demo.BaseGreeter")
        .ok_or_else(|| forge_foundation::ForgeError::runtime(599, "missing BaseGreeter"))?;
    let derived = types
        .find_by_full_name("Demo.DerivedGreeter")
        .ok_or_else(|| forge_foundation::ForgeError::runtime(599, "missing DerivedGreeter"))?;
    let unrelated = types
        .find_by_full_name("Demo.Unrelated")
        .ok_or_else(|| forge_foundation::ForgeError::runtime(599, "missing Unrelated"))?;

    assert!(igreeter.is_interface());
    assert!(!base.is_interface());

    // Interface assignability (direct and inherited from base class)
    assert!(types.is_assignable_to(base.id, igreeter.id));
    assert!(types.is_assignable_to(derived.id, igreeter.id));
    assert!(!types.is_assignable_to(unrelated.id, igreeter.id));

    // Polymorphic interface dispatch (including virtual override on DerivedGreeter!)
    assert_eq!(
        types.resolve_virtual_call(base.id, igreeter_greet)?,
        VTableTarget::MethodDef(base_greet)
    );
    assert_eq!(
        types.resolve_virtual_call(derived.id, igreeter_greet)?,
        VTableTarget::MethodDef(derived_greet)
    );
    assert!(
        types
            .resolve_virtual_call(unrelated.id, igreeter_greet)
            .is_err()
    );
    Ok(())
}
