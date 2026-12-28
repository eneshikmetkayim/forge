//! Comprehensive `VS-004` unit tests for `forge-interpreter`.

use forge_foundation::{ErrorDomain, Result};
use forge_metadata::{Metadata, MetadataToken, TableId};
use forge_pe::{METADATA_ROOT_SIGNATURE, PeImage};

use crate::{BufferedHostIo, ExecutionConfig, Interpreter, PLATFORM_NEWLINE, Value};

/// Minimal valid `PE32+` / `ECMA-335` synthetic assembly builder for deterministic
/// unit testing of the full `PeImage -> Metadata -> CilDecoder -> Interpreter` pipeline.
struct TestAssemblyBuilder {
    strings: Vec<u8>,
    user_strings: Vec<u8>,
    blobs: Vec<u8>,
    type_refs: Vec<(u16, u16)>,
    member_refs: Vec<(u32, u16, u16)>,
    stand_alone_sigs: Vec<u16>,
    methods: Vec<TestMethod>,
}

struct TestMethod {
    name_idx: u16,
    sig_idx: u16,
    max_stack: u16,
    local_sig_token: MetadataToken,
    code: Vec<u8>,
}

impl TestAssemblyBuilder {
    fn new() -> Self {
        Self {
            strings: vec![0],
            user_strings: vec![0],
            blobs: vec![0],
            type_refs: Vec::new(),
            member_refs: Vec::new(),
            stand_alone_sigs: Vec::new(),
            methods: Vec::new(),
        }
    }

    fn add_string(&mut self, s: &str) -> u16 {
        let idx = u16::try_from(self.strings.len()).unwrap_or(u16::MAX);
        self.strings.extend_from_slice(s.as_bytes());
        self.strings.push(0);
        idx
    }

    fn add_user_string(&mut self, s: &str) -> MetadataToken {
        let offset = u32::try_from(self.user_strings.len()).unwrap_or(u32::MAX);
        let units: Vec<u16> = s.encode_utf16().collect();
        let byte_len = units.len() * 2 + 1;
        // All test user strings are < 128 bytes.
        let len_byte = u8::try_from(byte_len).unwrap_or(u8::MAX);
        self.user_strings.push(len_byte);
        for unit in units {
            self.user_strings.extend_from_slice(&unit.to_le_bytes());
        }
        self.user_strings.push(0);
        MetadataToken::from_raw(0x7000_0000 | offset)
    }

    fn add_blob(&mut self, data: &[u8]) -> u16 {
        let idx = u16::try_from(self.blobs.len()).unwrap_or(u16::MAX);
        let len_byte = u8::try_from(data.len()).unwrap_or(u8::MAX);
        self.blobs.push(len_byte);
        self.blobs.extend_from_slice(data);
        idx
    }

    fn add_type_ref(&mut self, namespace: &str, name: &str) -> u32 {
        let name_idx = self.add_string(name);
        let ns_idx = self.add_string(namespace);
        self.type_refs.push((name_idx, ns_idx));
        u32::try_from(self.type_refs.len()).unwrap_or(u32::MAX)
    }

    fn add_member_ref(&mut self, type_ref_row: u32, name: &str, sig: &[u8]) -> MetadataToken {
        let name_idx = self.add_string(name);
        let sig_idx = self.add_blob(sig);
        self.member_refs.push((type_ref_row, name_idx, sig_idx));
        let row = u32::try_from(self.member_refs.len()).unwrap_or(u32::MAX);
        MetadataToken::from_raw((u32::from(TableId::MemberRef as u8) << 24) | row)
    }

    fn add_local_sig(&mut self, locals: &[u8]) -> MetadataToken {
        let mut blob = Vec::with_capacity(2 + locals.len());
        blob.push(0x07); // LOCAL_SIG
        blob.push(u8::try_from(locals.len()).unwrap_or(u8::MAX));
        blob.extend_from_slice(locals);
        let sig_idx = self.add_blob(&blob);
        self.stand_alone_sigs.push(sig_idx);
        let row = u32::try_from(self.stand_alone_sigs.len()).unwrap_or(u32::MAX);
        MetadataToken::from_raw((u32::from(TableId::StandAloneSig as u8) << 24) | row)
    }

    fn add_method(
        &mut self,
        name: &str,
        sig: &[u8],
        max_stack: u16,
        local_sig_token: MetadataToken,
        code: Vec<u8>,
    ) -> MetadataToken {
        let name_idx = self.add_string(name);
        let sig_idx = self.add_blob(sig);
        self.methods.push(TestMethod {
            name_idx,
            sig_idx,
            max_stack,
            local_sig_token,
            code,
        });
        let row = u32::try_from(self.methods.len()).unwrap_or(u32::MAX);
        MetadataToken::from_raw((u32::from(TableId::MethodDef as u8) << 24) | row)
    }

    #[allow(clippy::too_many_lines)]
    fn build(mut self) -> Vec<u8> {
        let module_name = self.add_string("TestModule");
        let program_name = self.add_string("Program");
        let empty_str = 0u16;
        let asm_name = self.add_string("TestAsm");
        let sys_runtime = self.add_string("System.Runtime");

        // Layout inside `.text` (file offset 0x200 -> RVA 0x2000):
        // 0x000..0x048: CLI header (72 bytes)
        // 0x050..: method bodies (4-byte aligned fat headers)
        // after bodies: BSJB metadata root
        let mut text = vec![0u8; 0x50];
        let mut method_rvas = Vec::with_capacity(self.methods.len());

        for method in &self.methods {
            while !text.len().is_multiple_of(4) {
                text.push(0);
            }
            let rva = 0x2000u32 + u32::try_from(text.len()).unwrap_or(0);
            method_rvas.push(rva);
            // Fat method header: size = 3 dwords (0x3000) | Fat (0x0003) | InitLocals (0x0010)
            text.extend_from_slice(&0x3013u16.to_le_bytes());
            text.extend_from_slice(&method.max_stack.to_le_bytes());
            let code_len = u32::try_from(method.code.len()).unwrap_or(0);
            text.extend_from_slice(&code_len.to_le_bytes());
            text.extend_from_slice(&method.local_sig_token.raw().to_le_bytes());
            text.extend_from_slice(&method.code);
        }

        while !text.len().is_multiple_of(4) {
            text.push(0);
        }
        let metadata_start_in_text = text.len();
        let metadata_rva = 0x2000u32 + u32::try_from(metadata_start_in_text).unwrap_or(0);

        // Build `#~` tables stream.
        let mut tables = Vec::new();
        tables.extend_from_slice(&0u32.to_le_bytes()); // Reserved
        tables.push(2); // MajorVersion
        tables.push(0); // MinorVersion
        tables.push(0); // HeapSizes (all 2-byte)
        tables.push(1); // Reserved

        let mut valid_mask: u64 = 0;
        let mut row_counts: Vec<u32> = Vec::new();

        // 0x01 TypeRef
        if !self.type_refs.is_empty() {
            valid_mask |= 1u64 << (TableId::TypeRef as u32);
            row_counts.push(u32::try_from(self.type_refs.len()).unwrap_or(0));
        }
        // 0x02 TypeDef (2 rows: <Module> and Program)
        valid_mask |= 1u64 << (TableId::TypeDef as u32);
        row_counts.push(2);
        // 0x06 MethodDef
        if !self.methods.is_empty() {
            valid_mask |= 1u64 << (TableId::MethodDef as u32);
            row_counts.push(u32::try_from(self.methods.len()).unwrap_or(0));
        }
        // 0x0A MemberRef
        if !self.member_refs.is_empty() {
            valid_mask |= 1u64 << (TableId::MemberRef as u32);
            row_counts.push(u32::try_from(self.member_refs.len()).unwrap_or(0));
        }
        // 0x11 StandAloneSig
        if !self.stand_alone_sigs.is_empty() {
            valid_mask |= 1u64 << (TableId::StandAloneSig as u32);
            row_counts.push(u32::try_from(self.stand_alone_sigs.len()).unwrap_or(0));
        }
        // 0x20 Assembly
        valid_mask |= 1u64 << (TableId::Assembly as u32);
        row_counts.push(1);
        // 0x23 AssemblyRef
        valid_mask |= 1u64 << (TableId::AssemblyRef as u32);
        row_counts.push(1);

        tables.extend_from_slice(&valid_mask.to_le_bytes());
        tables.extend_from_slice(&0u64.to_le_bytes()); // Sorted
        for count in row_counts {
            tables.extend_from_slice(&count.to_le_bytes());
        }

        // TypeRef rows (ResolutionScope = AssemblyRef #1 => (1 << 2) | 2 = 6)
        for &(name_idx, ns_idx) in &self.type_refs {
            tables.extend_from_slice(&6u16.to_le_bytes());
            tables.extend_from_slice(&name_idx.to_le_bytes());
            tables.extend_from_slice(&ns_idx.to_le_bytes());
        }

        // TypeDef rows:
        // Row 1: <Module>
        tables.extend_from_slice(&0u32.to_le_bytes()); // flags
        tables.extend_from_slice(&module_name.to_le_bytes());
        tables.extend_from_slice(&empty_str.to_le_bytes());
        tables.extend_from_slice(&0u16.to_le_bytes()); // extends
        tables.extend_from_slice(&1u16.to_le_bytes()); // field_list
        tables.extend_from_slice(&1u16.to_le_bytes()); // method_list
        // Row 2: Program owning all methods
        tables.extend_from_slice(&0x0000_0001u32.to_le_bytes()); // Public
        tables.extend_from_slice(&program_name.to_le_bytes());
        tables.extend_from_slice(&empty_str.to_le_bytes());
        tables.extend_from_slice(&0u16.to_le_bytes()); // extends
        tables.extend_from_slice(&1u16.to_le_bytes()); // field_list
        tables.extend_from_slice(&1u16.to_le_bytes()); // method_list

        // MethodDef rows
        for (method, rva) in self.methods.iter().zip(method_rvas) {
            tables.extend_from_slice(&rva.to_le_bytes());
            tables.extend_from_slice(&0u16.to_le_bytes()); // impl_flags
            tables.extend_from_slice(&0x0016u16.to_le_bytes()); // Public | Static
            tables.extend_from_slice(&method.name_idx.to_le_bytes());
            tables.extend_from_slice(&method.sig_idx.to_le_bytes());
            tables.extend_from_slice(&1u16.to_le_bytes()); // param_list
        }

        // MemberRef rows (MemberRefParent = TypeRef #r => (r << 3) | 1)
        for &(type_ref_row, name_idx, sig_idx) in &self.member_refs {
            let parent = u16::try_from((type_ref_row << 3) | 1).unwrap_or(0);
            tables.extend_from_slice(&parent.to_le_bytes());
            tables.extend_from_slice(&name_idx.to_le_bytes());
            tables.extend_from_slice(&sig_idx.to_le_bytes());
        }

        // StandAloneSig rows
        for &sig_idx in &self.stand_alone_sigs {
            tables.extend_from_slice(&sig_idx.to_le_bytes());
        }

        // Assembly row (22 bytes)
        tables.extend_from_slice(&0x8004u32.to_le_bytes()); // SHA1
        tables.extend_from_slice(&1u16.to_le_bytes());
        tables.extend_from_slice(&0u16.to_le_bytes());
        tables.extend_from_slice(&0u16.to_le_bytes());
        tables.extend_from_slice(&0u16.to_le_bytes());
        tables.extend_from_slice(&0u32.to_le_bytes()); // flags
        tables.extend_from_slice(&0u16.to_le_bytes()); // public_key
        tables.extend_from_slice(&asm_name.to_le_bytes());
        tables.extend_from_slice(&empty_str.to_le_bytes());

        // AssemblyRef row (20 bytes)
        tables.extend_from_slice(&10u16.to_le_bytes());
        tables.extend_from_slice(&0u16.to_le_bytes());
        tables.extend_from_slice(&0u16.to_le_bytes());
        tables.extend_from_slice(&0u16.to_le_bytes());
        tables.extend_from_slice(&0u32.to_le_bytes()); // flags
        tables.extend_from_slice(&0u16.to_le_bytes()); // pk
        tables.extend_from_slice(&sys_runtime.to_le_bytes());
        tables.extend_from_slice(&empty_str.to_le_bytes());
        tables.extend_from_slice(&0u16.to_le_bytes()); // hash

        while !tables.len().is_multiple_of(4) {
            tables.push(0);
        }
        while !self.strings.len().is_multiple_of(4) {
            self.strings.push(0);
        }
        while !self.user_strings.len().is_multiple_of(4) {
            self.user_strings.push(0);
        }
        while !self.blobs.len().is_multiple_of(4) {
            self.blobs.push(0);
        }

        // Build BSJB metadata root
        let mut md = Vec::new();
        md.extend_from_slice(&METADATA_ROOT_SIGNATURE.to_le_bytes());
        md.extend_from_slice(&1u16.to_le_bytes());
        md.extend_from_slice(&1u16.to_le_bytes());
        md.extend_from_slice(&0u32.to_le_bytes());
        md.extend_from_slice(&12u32.to_le_bytes());
        md.extend_from_slice(b"v4.0.30319\0\0");
        md.extend_from_slice(&0u16.to_le_bytes()); // flags
        md.extend_from_slice(&4u16.to_le_bytes()); // 4 streams: #~, #Strings, #US, #Blob

        let stream_defs: [(&[u8], &[u8]); 4] = [
            (b"#~\0\0", &tables),
            (b"#Strings\0\0\0\0", &self.strings),
            (b"#US\0", &self.user_strings),
            (b"#Blob\0\0\0", &self.blobs),
        ];

        let headers_len: usize = stream_defs.iter().map(|(name, _)| 8 + name.len()).sum();
        let mut cursor = md.len() + headers_len;
        for (name, payload) in &stream_defs {
            let off = u32::try_from(cursor).unwrap_or(0);
            let sz = u32::try_from(payload.len()).unwrap_or(0);
            md.extend_from_slice(&off.to_le_bytes());
            md.extend_from_slice(&sz.to_le_bytes());
            md.extend_from_slice(name);
            cursor += payload.len();
        }
        for (_, payload) in &stream_defs {
            md.extend_from_slice(payload);
        }

        let md_size = u32::try_from(md.len()).unwrap_or(0);
        text.extend_from_slice(&md);

        // Fill CLI header at text[0..72]
        let entry_token = if self.methods.is_empty() {
            0u32
        } else {
            0x0600_0001u32
        };
        text[0..4].copy_from_slice(&72u32.to_le_bytes());
        text[4..6].copy_from_slice(&2u16.to_le_bytes());
        text[6..8].copy_from_slice(&5u16.to_le_bytes());
        text[8..12].copy_from_slice(&metadata_rva.to_le_bytes());
        text[12..16].copy_from_slice(&md_size.to_le_bytes());
        text[16..20].copy_from_slice(&0x0000_0001u32.to_le_bytes()); // ILONLY
        text[20..24].copy_from_slice(&entry_token.to_le_bytes());

        // Assemble full PE32+ image with `.text` at file offset 0x200.
        let raw_size = u32::try_from(text.len()).unwrap_or(0);
        let mut img = vec![0u8; 0x200 + text.len()];
        img[0..2].copy_from_slice(b"MZ");
        img[0x3C..0x40].copy_from_slice(&0x80u32.to_le_bytes());
        img[0x80..0x84].copy_from_slice(b"PE\0\0");
        img[0x84..0x86].copy_from_slice(&0x8664u16.to_le_bytes()); // AMD64
        img[0x86..0x88].copy_from_slice(&1u16.to_le_bytes()); // 1 section
        img[0x94..0x96].copy_from_slice(&240u16.to_le_bytes()); // PE32+ optional header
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

fn push_token(code: &mut Vec<u8>, opcode: u8, token: MetadataToken) {
    code.push(opcode);
    code.extend_from_slice(&token.raw().to_le_bytes());
}

#[test]
fn executes_arithmetic_bitwise_conversions_and_comparisons() -> Result<()> {
    let mut builder = TestAssemblyBuilder::new();

    // Method 1: static int32 Arith(int32 a, int32 b) => ((a + b) * (a - b)) / 2 + (a % b)
    let m_arith = builder.add_method(
        "Arith",
        &[0x00, 0x02, 0x08, 0x08, 0x08],
        8,
        MetadataToken::NULL,
        vec![
            0x02, 0x03, 0x58, // ldarg.0; ldarg.1; add
            0x02, 0x03, 0x59, // ldarg.0; ldarg.1; sub
            0x5A, // mul
            0x18, 0x5B, // ldc.i4.2; div
            0x02, 0x03, 0x5D, // ldarg.0; ldarg.1; rem
            0x58, 0x2A, // add; ret
        ],
    );

    // Method 2: static int32 Bitwise(int32 a, int32 b)
    // ((a & b) | (a ^ b)) ^ (~a), then shift tests
    let m_bits = builder.add_method(
        "Bitwise",
        &[0x00, 0x02, 0x08, 0x08, 0x08],
        8,
        MetadataToken::NULL,
        vec![
            0x02, 0x03, 0x5F, // a & b
            0x02, 0x03, 0x61, // a ^ b
            0x60, // |
            0x02, 0x66, // ~a
            0x61, // ^
            0x65, // neg
            0x2A, // ret
        ],
    );

    // Method 3: static int64 UnsignedAndConv(int32 neg_one)
    // conv.u8(-1) == 0x0000_0000_FFFF_FFFF, conv.i8(-1) == -1
    let m_conv = builder.add_method(
        "UnsignedAndConv",
        &[0x00, 0x01, 0x0A, 0x08],
        8,
        MetadataToken::NULL,
        vec![
            0x02, 0x6E, // ldarg.0; conv.u8  => 4294967295
            0x02, 0x6A, // ldarg.0; conv.i8  => -1
            0x59, // sub => 4294967296
            0x17, 0x64, // ldc.i4.1; shr.un  => 2147483648
            0x2A, // ret
        ],
    );

    // Method 4: static int32 UnsignedDivAndCmp()
    // (-2 as u32) / 2 == 0x7FFF_FFFF; clt.un(-1, 1) == 0; cgt.un(-1, 1) == 1
    let m_un = builder.add_method(
        "UnsignedDivAndCmp",
        &[0x00, 0x00, 0x08],
        8,
        MetadataToken::NULL,
        vec![
            0x1F, 0xFE, // ldc.i4.s -2
            0x18, // ldc.i4.2
            0x5C, // div.un => 0x7FFF_FFFF
            0x15, 0x17, 0xFE, 0x03, // ldc.i4.m1; ldc.i4.1; cgt.un => 1
            0x59, // sub => 0x7FFF_FFFE
            0x15, 0x17, 0xFE, 0x05, // ldc.i4.m1; ldc.i4.1; clt.un => 0
            0x58, // add
            0x2A, // ret
        ],
    );

    let bytes = builder.build();
    let pe = PeImage::parse(&bytes)?;
    let metadata = Metadata::from_pe(&pe)?;
    let mut interp = Interpreter::new(
        &pe,
        &metadata,
        ExecutionConfig::default(),
        BufferedHostIo::new(),
    )?;

    // ((10 + 3) * (10 - 3)) / 2 + (10 % 3) = (13 * 7) / 2 + 1 = 91 / 2 + 1 = 46
    let res1 = interp.execute_method(m_arith, vec![Value::I32(10), Value::I32(3)])?;
    assert_eq!(res1.return_value, Some(Value::I32(46)));
    assert_eq!(res1.instructions_executed, 14);

    let a = 0x1234_5678i32;
    let b = 0x0F0F_00FFi32;
    let expected_bits = (((a & b) | (a ^ b)) ^ (!a)).wrapping_neg();
    let res2 = interp.execute_method(m_bits, vec![Value::I32(a), Value::I32(b)])?;
    assert_eq!(res2.return_value, Some(Value::I32(expected_bits)));

    let res3 = interp.execute_method(m_conv, vec![Value::I32(-1)])?;
    assert_eq!(res3.return_value, Some(Value::I64(2_147_483_648)));

    let res4 = interp.execute_method(m_un, vec![])?;
    assert_eq!(res4.return_value, Some(Value::I32(0x7FFF_FFFE)));
    Ok(())
}

#[test]
fn executes_locals_loops_branches_and_recursive_static_calls() -> Result<()> {
    let mut builder = TestAssemblyBuilder::new();
    let locals_2_i4 = builder.add_local_sig(&[0x08, 0x08]);

    // Method 1: static int32 SumUpTo(int32 n)
    // local 0 = acc, local 1 = i (starts at 1)
    // loop: if i > n goto end; acc += i; i += 1; goto loop; end: return acc;
    let m_sum = builder.add_method(
        "SumUpTo",
        &[0x00, 0x01, 0x08, 0x08],
        8,
        locals_2_i4,
        vec![
            0x17, // 0: ldc.i4.1
            0x0B, // 1: stloc.1 (i = 1; acc already zero-initialized by init_locals)
            // loop (offset 2):
            0x07, // 2: ldloc.1 (i)
            0x02, // 3: ldarg.0 (n)
            0x30, 0x0A, // 4: bgt.s +10 -> offset 16 (end)
            0x06, // 6: ldloc.0 (acc)
            0x07, // 7: ldloc.1 (i)
            0x58, // 8: add
            0x0A, // 9: stloc.0
            0x07, // 10: ldloc.1 (i)
            0x17, // 11: ldc.i4.1
            0x58, // 12: add
            0x0B, // 13: stloc.1
            0x2B, 0xF2, // 14: br.s -14 -> offset 2 (loop)
            // end (offset 16):
            0x06, // 16: ldloc.0
            0x2A, // 17: ret
        ],
    );

    // Method 2: static int32 Fact(int32 n) => n <= 1 ? 1 : n * Fact(n - 1)
    let fact_token = MetadataToken::for_table(TableId::MethodDef, 2)?;
    let mut fact_code = vec![
        0x02, // 0: ldarg.0
        0x17, // 1: ldc.i4.1
        0x30, 0x02, // 2: bgt.s +2 -> offset 6
        0x17, // 4: ldc.i4.1
        0x2A, // 5: ret
        // offset 6:
        0x02, // 6: ldarg.0
        0x02, // 7: ldarg.0
        0x17, // 8: ldc.i4.1
        0x59, // 9: sub
    ];
    push_token(&mut fact_code, 0x28, fact_token); // 10..15: call Fact
    fact_code.push(0x5A); // 15: mul
    fact_code.push(0x2A); // 16: ret

    let m_fact = builder.add_method(
        "Fact",
        &[0x00, 0x01, 0x08, 0x08],
        8,
        MetadataToken::NULL,
        fact_code,
    );
    assert_eq!(m_fact, fact_token);

    let bytes = builder.build();
    let pe = PeImage::parse(&bytes)?;
    let metadata = Metadata::from_pe(&pe)?;
    let mut interp = Interpreter::new(
        &pe,
        &metadata,
        ExecutionConfig::default(),
        BufferedHostIo::new(),
    )?;

    let sum_res = interp.execute_method(m_sum, vec![Value::I32(10)])?;
    assert_eq!(sum_res.return_value, Some(Value::I32(55)));
    assert!(sum_res.instructions_executed > 50);

    let fact_res = interp.execute_method(m_fact, vec![Value::I32(6)])?;
    assert_eq!(fact_res.return_value, Some(Value::I32(720)));
    Ok(())
}

#[test]
fn executes_console_and_string_concat_intrinsics() -> Result<()> {
    let mut builder = TestAssemblyBuilder::new();
    let console_tr = builder.add_type_ref("System", "Console");
    let string_tr = builder.add_type_ref("System", "String");

    let write_line_str = builder.add_member_ref(console_tr, "WriteLine", &[0x00, 0x01, 0x01, 0x0E]);
    let write_line_i4 = builder.add_member_ref(console_tr, "WriteLine", &[0x00, 0x01, 0x01, 0x08]);
    let write_line_i8 = builder.add_member_ref(console_tr, "WriteLine", &[0x00, 0x01, 0x01, 0x0A]);
    let write_line_empty = builder.add_member_ref(console_tr, "WriteLine", &[0x00, 0x00, 0x01]);
    let write_str = builder.add_member_ref(console_tr, "Write", &[0x00, 0x01, 0x01, 0x0E]);
    let concat2 = builder.add_member_ref(string_tr, "Concat", &[0x00, 0x02, 0x0E, 0x0E, 0x0E]);

    let s_hello = builder.add_user_string("Hello, ");
    let s_forge = builder.add_user_string("FORGE!");
    let s_prefix = builder.add_user_string("N=");

    let mut code = Vec::new();
    push_token(&mut code, 0x72, s_hello);
    push_token(&mut code, 0x72, s_forge);
    push_token(&mut code, 0x28, concat2);
    push_token(&mut code, 0x28, write_line_str);
    push_token(&mut code, 0x72, s_prefix);
    push_token(&mut code, 0x28, write_str);
    code.extend_from_slice(&[0x1F, 42]);
    push_token(&mut code, 0x28, write_line_i4);
    code.push(0x21);
    code.extend_from_slice(&9_000_000_000i64.to_le_bytes());
    push_token(&mut code, 0x28, write_line_i8);
    push_token(&mut code, 0x28, write_line_empty);
    code.push(0x2A); // ret

    let m_main = builder.add_method("Main", &[0x00, 0x00, 0x01], 8, MetadataToken::NULL, code);

    let bytes = builder.build();
    let pe = PeImage::parse(&bytes)?;
    let metadata = Metadata::from_pe(&pe)?;
    let mut interp = Interpreter::new(
        &pe,
        &metadata,
        ExecutionConfig::default(),
        BufferedHostIo::new(),
    )?;

    let res = interp.execute_method(m_main, vec![])?;
    assert_eq!(res.return_value, None);
    let nl = PLATFORM_NEWLINE;
    assert_eq!(
        interp.host_io().stdout(),
        format!("Hello, FORGE!{nl}N=42{nl}9000000000{nl}{nl}")
    );
    assert_eq!(interp.heap().len(), 4); // 3 interned literals + 1 concatenated string
    Ok(())
}

#[test]
#[allow(clippy::too_many_lines)]
fn reports_structured_runtime_errors_for_all_fault_conditions() -> Result<()> {
    let mut builder = TestAssemblyBuilder::new();
    let env_tr = builder.add_type_ref("System", "Environment");
    let unsupported_exit = builder.add_member_ref(env_tr, "Exit", &[0x00, 0x01, 0x01, 0x08]);

    // 1. Divide by zero
    let m_div0 = builder.add_method(
        "DivZero",
        &[0x00, 0x00, 0x08],
        4,
        MetadataToken::NULL,
        vec![0x17, 0x16, 0x5B, 0x2A], // 1 / 0
    );

    // 2. Signed division overflow (i32::MIN / -1)
    let mut div_ovf_code = vec![0x20];
    div_ovf_code.extend_from_slice(&i32::MIN.to_le_bytes());
    div_ovf_code.extend_from_slice(&[0x15, 0x5B, 0x2A]);
    let m_div_ovf = builder.add_method(
        "DivOverflow",
        &[0x00, 0x00, 0x08],
        4,
        MetadataToken::NULL,
        div_ovf_code,
    );

    // 3. Stack underflow
    let m_underflow = builder.add_method(
        "Underflow",
        &[0x00, 0x00, 0x01],
        4,
        MetadataToken::NULL,
        vec![0x26, 0x2A], // pop on empty stack
    );

    // 4. Stack overflow (exceeds max_stack = 1)
    let m_overflow = builder.add_method(
        "StackOverflow",
        &[0x00, 0x00, 0x08],
        1,
        MetadataToken::NULL,
        vec![0x17, 0x18, 0x58, 0x2A],
    );

    // 5. Invalid branch target (jumps into middle of instruction / past end)
    let m_bad_branch = builder.add_method(
        "BadBranch",
        &[0x00, 0x00, 0x01],
        4,
        MetadataToken::NULL,
        vec![0x2B, 0x20, 0x2A], // br.s +32 (out of bounds)
    );

    // 6. Infinite loop (max_steps guardrail)
    let m_loop = builder.add_method(
        "InfiniteLoop",
        &[0x00, 0x00, 0x01],
        4,
        MetadataToken::NULL,
        vec![0x2B, 0xFE], // br.s -2 (self loop)
    );

    // 7. Infinite recursion (max_call_depth guardrail)
    let rec_token = MetadataToken::for_table(TableId::MethodDef, 7)?;
    let mut rec_code = Vec::new();
    push_token(&mut rec_code, 0x28, rec_token);
    rec_code.push(0x2A);
    let m_rec = builder.add_method(
        "InfiniteRec",
        &[0x00, 0x00, 0x01],
        4,
        MetadataToken::NULL,
        rec_code,
    );
    assert_eq!(m_rec, rec_token);

    // 8. Unsupported opcode (callvirt)
    let mut cv_code = Vec::new();
    push_token(&mut cv_code, 0x6F, unsupported_exit);
    cv_code.push(0x2A);
    let m_callvirt = builder.add_method(
        "UnsupportedOp",
        &[0x00, 0x00, 0x01],
        4,
        MetadataToken::NULL,
        cv_code,
    );

    // 9. Unsupported external MemberRef (System.Environment::Exit)
    let mut ext_code = vec![0x16]; // ldc.i4.0
    push_token(&mut ext_code, 0x28, unsupported_exit);
    ext_code.push(0x2A);
    let m_ext = builder.add_method(
        "UnsupportedRef",
        &[0x00, 0x00, 0x01],
        4,
        MetadataToken::NULL,
        ext_code,
    );

    let bytes = builder.build();
    let pe = PeImage::parse(&bytes)?;
    let metadata = Metadata::from_pe(&pe)?;

    let config = ExecutionConfig::new()
        .with_max_steps(50)
        .with_max_call_depth(8);
    let mut interp = Interpreter::new(&pe, &metadata, config, BufferedHostIo::new())?;

    let cases: &[(MetadataToken, &str)] = &[
        (m_div0, "DivideByZeroException"),
        (m_div_ovf, "OverflowException"),
        (m_underflow, "stack underflow"),
        (m_overflow, "stack overflow"),
        (m_bad_branch, "branch target"),
        (m_loop, "maximum instruction step limit"),
        (m_rec, "maximum call depth"),
        (m_callvirt, "System.Environment::Exit"),
        (m_ext, "System.Environment::Exit"),
    ];

    for &(token, expected_substring) in cases {
        let err = interp.execute_method(token, vec![]).err();
        assert!(
            err.is_some(),
            "expected error containing `{expected_substring}`"
        );
        if let Some(err) = err {
            assert_eq!(err.domain(), ErrorDomain::Runtime);
            assert!(
                err.message().contains(expected_substring),
                "expected `{expected_substring}` in error message, got: {}",
                err.message()
            );
        }
    }

    Ok(())
}

#[test]
fn executes_stack_ops_starg_shifts_and_all_branch_variants() -> Result<()> {
    let mut builder = TestAssemblyBuilder::new();

    // Method 1: static int32 BranchAndStackSuite(int32 x)
    // Exercises dup, pop, starg, ldnull, brtrue, beq, blt, bge, bne.un,
    // shl, shr, rem.un, conv.i8, conv.i4, conv.u4.
    let m_suite = builder.add_method(
        "BranchAndStackSuite",
        &[0x00, 0x01, 0x08, 0x08],
        8,
        MetadataToken::NULL,
        vec![
            0x02, // 0: ldarg.0 (x)
            0x25, // 1: dup
            0x26, // 2: pop
            0x17, // 3: ldc.i4.1
            0x58, // 4: add (x + 1)
            0x10, 0x00, // 5: starg.s 0 (x = x + 1)
            0x14, // 7: ldnull
            0x2D, 0x20, // 8: brtrue.s +32 -> offset 42 (not taken; null is falsy)
            0x02, // 10: ldarg.0 (x)
            0x18, // 11: ldc.i4.2
            0x62, // 12: shl (x << 2)
            0x17, // 13: ldc.i4.1
            0x63, // 14: shr ((x << 2) >> 1 == x * 2)
            0x1F, 20, // 15: ldc.i4.s 20
            0x33, 0x17, // 17: bne.un.s +23 -> offset 42 (taken if x*2 != 20)
            0x1F, 10, // 19: ldc.i4.s 10
            0x1F, 10, // 21: ldc.i4.s 10
            0x2E, 0x02, // 23: beq.s +2 -> offset 27 (taken)
            0x16, 0x2A, // 25: ldc.i4.0; ret
            0x17, 0x18, // 27: ldc.i4.1; ldc.i4.2
            0x32, 0x02, // 29: blt.s +2 -> offset 33 (taken)
            0x16, 0x2A, // 31: ldc.i4.0; ret
            0x18, 0x18, // 33: ldc.i4.2; ldc.i4.2
            0x2F, 0x02, // 35: bge.s +2 -> offset 39 (taken)
            0x16, 0x2A, // 37: ldc.i4.0; ret
            0x1F, 99,   // 39: ldc.i4.s 99
            0x2A, // 41: ret
            // offset 42 (fallback):
            0x1F, 11,   // 42: ldc.i4.s 11
            0x19, // 44: ldc.i4.3
            0x5E, // 45: rem.un (11 % 3 = 2)
            0x6A, // 46: conv.i8
            0x69, // 47: conv.i4
            0x6D, // 48: conv.u4
            0x2A, // 49: ret
        ],
    );

    // Method 2: falls off end without `ret`
    let m_no_ret = builder.add_method(
        "MissingRet",
        &[0x00, 0x00, 0x01],
        4,
        MetadataToken::NULL,
        vec![0x00],
    );

    let bytes = builder.build();
    let pe = PeImage::parse(&bytes)?;
    let metadata = Metadata::from_pe(&pe)?;
    let mut interp = Interpreter::new(
        &pe,
        &metadata,
        ExecutionConfig::default(),
        BufferedHostIo::new(),
    )?;

    // x = 9 => starg sets x = 10 => (10 << 2) >> 1 = 20 => passes beq/blt/bge => returns 99.
    assert_eq!(
        interp
            .execute_method(m_suite, vec![Value::I32(9)])?
            .return_value,
        Some(Value::I32(99))
    );
    // x = 4 => starg sets x = 5 => (5 << 2) >> 1 = 10 != 20 => bne.un taken => 11 % 3 = 2.
    assert_eq!(
        interp
            .execute_method(m_suite, vec![Value::I32(4)])?
            .return_value,
        Some(Value::I32(2))
    );

    let err = interp.execute_method(m_no_ret, vec![]).err();
    assert!(err.is_some());
    if let Some(err) = err {
        assert_eq!(err.domain(), ErrorDomain::Runtime);
        assert!(err.message().contains("without ret"));
    }
    Ok(())
}

#[test]
fn executes_unsigned_conditional_branches_and_unsigned_console_intrinsics() -> Result<()> {
    let mut builder = TestAssemblyBuilder::new();
    let console_tr = builder.add_type_ref("System", "Console");
    // WriteLine(uint32): DEFAULT, 1 param, VOID(0x01), U4(0x09)
    let write_line_u4 = builder.add_member_ref(console_tr, "WriteLine", &[0x00, 0x01, 0x01, 0x09]);
    // WriteLine(uint64): DEFAULT, 1 param, VOID(0x01), U8(0x0B)
    let write_line_u8 = builder.add_member_ref(console_tr, "WriteLine", &[0x00, 0x01, 0x01, 0x0B]);

    // UnsignedCmp(uint a, uint b) -> int:
    // Tests ble.un.s, bgt.un.s, blt.un.s, and bge.un.s on high-bit values (e.g. u32::MAX vs 1).
    //  0..4:  ble.un.s +6  -> offset 10 (a <= b unsigned)
    //  4..8:  bgt.un.s +14 -> offset 22 (a > b unsigned -> return 2)
    //  8..10: return -1 (unreachable)
    // 10..14: blt.un.s +6  -> offset 20 (a < b unsigned -> return 0)
    // 14..18: bge.un.s +6  -> offset 24 (a == b unsigned -> return 1)
    // 18..20: return -1 (unreachable)
    // 20..22: return 0; 22..24: return 2; 24..26: return 1
    let code = vec![
        0x02, 0x03, 0x36, 0x06, // 0..4: ble.un.s +6 -> 10
        0x02, 0x03, 0x35, 0x0E, // 4..8: bgt.un.s +14 -> 22
        0x15, 0x2A, // 8..10: return -1
        0x02, 0x03, 0x37, 0x06, // 10..14: blt.un.s +6 -> 20
        0x02, 0x03, 0x34, 0x06, // 14..18: bge.un.s +6 -> 24
        0x15, 0x2A, // 18..20: return -1
        0x16, 0x2A, // 20..22: return 0 (a < b unsigned)
        0x18, 0x2A, // 22..24: return 2 (a > b unsigned)
        0x17, 0x2A, // 24..26: return 1 (a == b unsigned)
    ];
    let m_cmp = builder.add_method(
        "UnsignedCmp",
        &[0x00, 0x02, 0x08, 0x09, 0x09],
        4,
        MetadataToken::NULL,
        code,
    );

    // UnsignedPrint(): prints 0xFFFF_FFFFu and 0xFFFF_FFFF_FFFF_FFFFUL
    let mut print_code = vec![0x15]; // ldc.i4.m1 (u32::MAX)
    push_token(&mut print_code, 0x28, write_line_u4);
    print_code.push(0x21); // ldc.i8 -1 (u64::MAX)
    print_code.extend_from_slice(&(-1i64).to_le_bytes());
    push_token(&mut print_code, 0x28, write_line_u8);
    print_code.push(0x2A);
    let m_print = builder.add_method(
        "UnsignedPrint",
        &[0x00, 0x00, 0x01],
        4,
        MetadataToken::NULL,
        print_code,
    );

    let bytes = builder.build();
    let pe = PeImage::parse(&bytes)?;
    let metadata = Metadata::from_pe(&pe)?;
    let mut interp = Interpreter::new(
        &pe,
        &metadata,
        ExecutionConfig::default(),
        BufferedHostIo::new(),
    )?;

    // -1i32 as u32 (4294967295) > 1u32 -> returns 2
    assert_eq!(
        interp
            .execute_method(m_cmp, vec![Value::I32(-1), Value::I32(1)])?
            .return_value,
        Some(Value::I32(2))
    );
    // 1u32 < -1i32 as u32 -> returns 0
    assert_eq!(
        interp
            .execute_method(m_cmp, vec![Value::I32(1), Value::I32(-1)])?
            .return_value,
        Some(Value::I32(0))
    );
    // equal -> returns 1
    assert_eq!(
        interp
            .execute_method(m_cmp, vec![Value::I32(-1), Value::I32(-1)])?
            .return_value,
        Some(Value::I32(1))
    );

    interp.execute_method(m_print, vec![])?;
    let nl = PLATFORM_NEWLINE;
    assert_eq!(
        interp.host_io().stdout(),
        format!("4294967295{nl}18446744073709551615{nl}")
    );
    Ok(())
}

#[test]
fn security_audit_f02_and_f06_pinvoke_policy_and_resource_defaults() {
    use crate::{
        DEFAULT_MAX_ARRAY_ELEMENTS, DEFAULT_MAX_CRYPTO_OUTPUT_BYTES, DEFAULT_MAX_HEAP_BYTES,
        DEFAULT_MAX_HEAP_OBJECTS, DEFAULT_MAX_TEMP_ALLOC_BYTES, PInvokePolicy,
        RuntimeResourcePolicy,
    };

    // OD-03 exact defaults
    let cfg = ExecutionConfig::new();
    assert_eq!(cfg.resources.max_live_objects, DEFAULT_MAX_HEAP_OBJECTS);
    assert_eq!(cfg.resources.max_live_objects, 65_536);
    assert_eq!(cfg.resources.max_heap_bytes, DEFAULT_MAX_HEAP_BYTES);
    assert_eq!(cfg.resources.max_heap_bytes, 64 * 1024 * 1024);
    assert_eq!(cfg.resources.max_array_elements, DEFAULT_MAX_ARRAY_ELEMENTS);
    assert_eq!(cfg.resources.max_array_elements, 4_194_304);
    assert_eq!(
        cfg.resources.max_temp_alloc_bytes,
        DEFAULT_MAX_TEMP_ALLOC_BYTES
    );
    assert_eq!(cfg.resources.max_temp_alloc_bytes, 16 * 1024 * 1024);
    assert_eq!(
        cfg.resources.max_crypto_output_bytes,
        DEFAULT_MAX_CRYPTO_OUTPUT_BYTES
    );
    assert_eq!(cfg.resources.max_crypto_output_bytes, 1024 * 1024);

    // OD-01 default vs restricted PInvokePolicy
    assert_eq!(cfg.pinvoke_policy(), PInvokePolicy::UnrestrictedTrusted);
    assert!(cfg.is_pinvoke_allowed("kernel32.dll"));

    let restricted = ExecutionConfig::restricted();
    assert_eq!(restricted.pinvoke_policy(), PInvokePolicy::Disabled);
    assert!(!restricted.is_pinvoke_allowed("kernel32.dll"));
    assert!(restricted.resources.max_heap_bytes < cfg.resources.max_heap_bytes);

    // Allowlist case-insensitive & optional .dll normalization + path-traversal rejection
    let allowed = ExecutionConfig::new()
        .with_pinvoke_policy(PInvokePolicy::allowlist(["KERNEL32.DLL", "bcrypt"]));
    assert!(allowed.is_pinvoke_allowed("kernel32"));
    assert!(allowed.is_pinvoke_allowed("kernel32.dll"));
    assert!(allowed.is_pinvoke_allowed("Kernel32.DLL"));
    assert!(allowed.is_pinvoke_allowed("bcrypt.dll"));
    assert!(!allowed.is_pinvoke_allowed("user32.dll"));
    assert!(!allowed.is_pinvoke_allowed("..\\evil\\kernel32.dll"));
    assert!(!allowed.is_pinvoke_allowed("C:\\evil\\kernel32.dll"));
    assert!(!allowed.is_pinvoke_allowed(""));

    // Copy + structural equality on interned allowlists
    let same_allowed = ExecutionConfig::new()
        .with_pinvoke_policy(PInvokePolicy::allowlist(["kernel32", "BCRYPT.dll"]));
    assert_eq!(allowed, same_allowed);

    let custom_res = RuntimeResourcePolicy::new().with_max_heap_bytes(8 * 1024 * 1024);
    let custom_cfg = ExecutionConfig::new().with_resources(custom_res);
    assert_eq!(custom_cfg.gc_policy().max_heap_bytes, 8 * 1024 * 1024);
}
