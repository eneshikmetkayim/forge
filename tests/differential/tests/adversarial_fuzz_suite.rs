//! Deterministic seeded adversarial / fuzz-hardening suite (`Phase 11A`).
//!
//! Uses a fixed-seed pure-Rust `xorshift64` PRNG (zero external crates) to stress the
//! entire `ForgeCLR` ingestion and execution pipeline across **2,400+ mutated inputs**:
//!
//! 1. [`forge_pe::PeImage::parse`], [`forge_pe::CliHeader::parse`], and
//!    [`forge_pe::MetadataRoot::parse`] (`600` cases);
//! 2. [`forge_metadata::Metadata::parse`], heaps, compressed uints, signatures,
//!    [`forge_metadata::MethodBody::parse`], and [`forge_cts::TypeTable::from_metadata`]
//!    (`600` cases);
//! 3. [`forge_cil::CilDecoder::decode_all`] & jump-table resolution (`600` cases); and
//! 4. [`forge_clr::ForgeClrRuntime::execute_entry_point`] on mutated real `.NET 10.0.405`
//!    assemblies (method bodies, EH tables, metadata, and PE headers) under tight
//!    `max_steps = 5_000`, `max_call_depth = 32`, `max_heap_objects = 2_048` guardrails
//!    (`600` cases).
//!
//! Every single adversarial input MUST terminate cleanly (`Ok` or structured
//! `Err(ForgeError)`) with **ZERO Rust panics** and **ZERO infinite loops / hangs**.

#![forbid(unsafe_code)]

use std::error::Error;
use std::fs;
use std::panic::{AssertUnwindSafe, catch_unwind};

use forge_cil::CilDecoder;
use forge_clr::{ExecutionConfig, ForgeClrRuntime, ManagedAssembly};
use forge_cts::TypeTable;
use forge_differential::{BuildConfiguration, DifferentialRunner};
use forge_metadata::{
    FieldSig, LocalVarSig, Metadata, MethodBody, MethodSig, MethodSpecSig, TypeSpecSig,
    read_compressed_uint,
};
use forge_pe::{CliHeader, MetadataRoot, PeImage};

/// Deterministic fixed-seed 64-bit xorshift PRNG (zero external crates).
#[derive(Debug, Clone, Copy)]
struct XorShift64 {
    state: u64,
}

impl XorShift64 {
    const fn new(seed: u64) -> Self {
        Self {
            state: if seed == 0 {
                0x9E37_79B9_7F4A_7C15
            } else {
                seed
            },
        }
    }

    const fn next_u64(&mut self) -> u64 {
        let mut x = self.state;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.state = x;
        x
    }

    const fn next_u32(&mut self) -> u32 {
        (self.next_u64() & 0xFFFF_FFFF) as u32
    }

    const fn next_u8(&mut self) -> u8 {
        (self.next_u64() & 0xFF) as u8
    }

    fn next_usize(&mut self, bound: usize) -> usize {
        if bound == 0 {
            return 0;
        }
        let bound_u64 = u64::try_from(bound).unwrap_or(u64::MAX);
        usize::try_from(self.next_u64() % bound_u64).unwrap_or(0)
    }

    fn fill_bytes(&mut self, buf: &mut [u8]) {
        for b in buf {
            *b = self.next_u8();
        }
    }
}

const INTERESTING_U32S: [u32; 12] = [
    0,
    1,
    2,
    4,
    0x3C,
    0x7F,
    0x80,
    0xFFFF,
    0x00FF_FFFF,
    0x7FFF_FFFF,
    0x8000_0000,
    u32::MAX,
];

const FUZZ_SEED_PROGRAM_CS: &str = r#"using System;
using System.Threading.Tasks;

namespace FuzzSeedApp
{
    public class Node
    {
        public int Value;
        public string Label;
        public Node(int v, string label) { Value = v; Label = label; }
    }

    public static class Program
    {
        public static async Task<int> ComputeAsync(int n)
        {
            int acc = await Task.FromResult(n + 3);
            await Task.CompletedTask;
            return acc * 2;
        }

        public static int Main()
        {
            int total = 0;
            try
            {
                int[] arr = new int[4];
                for (int i = 0; i < arr.Length; i++)
                {
                    arr[i] = i + 1;
                    total += arr[i];
                }
                Node node = new Node(total, "seed");
                int asyncVal = ComputeAsync(node.Value).GetAwaiter().GetResult();
                if (asyncVal > 0)
                {
                    throw new InvalidOperationException("expected-catch");
                }
            }
            catch (InvalidOperationException ex)
            {
                Console.WriteLine(ex.Message);
                total += 100;
            }
            finally
            {
                Console.WriteLine(total);
            }
            return 0;
        }
    }
}
"#;

fn compile_seed_dll_bytes(config: BuildConfiguration) -> Result<Vec<u8>, Box<dyn Error>> {
    let runner = DifferentialRunner::new().with_cli_verification(false);
    let compiled = runner.compile_csharp_source("FuzzSeedApp", FUZZ_SEED_PROGRAM_CS, config)?;
    let bytes = fs::read(compiled.dll_path())?;
    Ok(bytes)
}

fn mutate_buffer(
    rng: &mut XorShift64,
    base: &[u8],
    min_mutations: usize,
    max_mutations: usize,
) -> Vec<u8> {
    let mut buf = base.to_vec();
    if buf.is_empty() {
        return buf;
    }

    let strategy = rng.next_usize(6);
    match strategy {
        0 => {
            // Truncation at random offset.
            let cut = rng.next_usize(buf.len());
            buf.truncate(cut);
        }
        1 => {
            // Targeted extreme u32 overwrites (integer overflows, huge counts, wild offsets).
            let edits =
                min_mutations + rng.next_usize(max_mutations.saturating_sub(min_mutations) + 1);
            for _ in 0..edits {
                if buf.len() >= 4 {
                    let pos = rng.next_usize(buf.len() - 3);
                    let val = INTERESTING_U32S[rng.next_usize(INTERESTING_U32S.len())];
                    buf[pos..pos + 4].copy_from_slice(&val.to_le_bytes());
                }
            }
        }
        2 => {
            // Random bit flips.
            let edits =
                min_mutations + rng.next_usize(max_mutations.saturating_sub(min_mutations) + 1);
            for _ in 0..edits {
                let pos = rng.next_usize(buf.len());
                let bit = 1u8 << (rng.next_u8() & 7);
                buf[pos] ^= bit;
            }
        }
        3 => {
            // Random byte overwrites.
            let edits =
                min_mutations + rng.next_usize(max_mutations.saturating_sub(min_mutations) + 1);
            for _ in 0..edits {
                let pos = rng.next_usize(buf.len());
                buf[pos] = rng.next_u8();
            }
        }
        4 => {
            // Short zero/0xFF burst overwrite.
            let start = rng.next_usize(buf.len());
            let burst = (1 + rng.next_usize(24)).min(buf.len() - start);
            let fill = if (rng.next_u8() & 1) == 0 { 0x00 } else { 0xFF };
            for b in &mut buf[start..start + burst] {
                *b = fill;
            }
        }
        _ => {
            // Random splice/extend with garbage tail.
            let extra_len = 1 + rng.next_usize(64);
            let old_len = buf.len();
            buf.resize(old_len + extra_len, 0);
            rng.fill_bytes(&mut buf[old_len..]);
            let pos = rng.next_usize(old_len);
            buf[pos] ^= rng.next_u8();
        }
    }
    buf
}

fn locate_metadata_root_range(seed: &[u8]) -> Option<(usize, usize)> {
    let pe = PeImage::parse(seed).ok()?;
    let cli = pe.cli_header().ok()?;
    let off = pe.rva_to_offset(cli.metadata.virtual_address).ok()?;
    let size = usize::try_from(cli.metadata.size).ok()?;
    if off.checked_add(size)? <= seed.len() {
        Some((off, size))
    } else {
        None
    }
}

fn locate_method_body_ranges(seed: &[u8]) -> Vec<(usize, usize)> {
    let Ok(pe) = PeImage::parse(seed) else {
        return Vec::new();
    };
    let Ok(md) = Metadata::from_pe(&pe) else {
        return Vec::new();
    };
    let Ok(methods) = md.method_defs() else {
        return Vec::new();
    };
    let mut ranges = Vec::new();
    for m in methods {
        if m.rva == 0 {
            continue;
        }
        if let Ok(off) = pe.rva_to_offset(m.rva)
            && let Ok(body) = md.method_body(&pe, m.rva)
        {
            let approx_len = body
                .code
                .len()
                .saturating_add(16)
                .min(seed.len().saturating_sub(off));
            if approx_len > 0 {
                ranges.push((off, approx_len));
            }
        }
    }
    ranges
}

#[test]
fn fuzz_01_pe_cli_and_bsjb_parser_hardening_600_cases() -> Result<(), Box<dyn Error>> {
    let seed = compile_seed_dll_bytes(BuildConfiguration::Release)?;
    let mut rng = XorShift64::new(0xFA11_A001_2026_0001);
    let mut cases_run = 0usize;

    // 1a. Deterministic header truncations across first 128 bytes.
    for cut in 0..128usize.min(seed.len()) {
        let slice = &seed[..cut];
        let res = catch_unwind(AssertUnwindSafe(|| {
            if let Ok(pe) = PeImage::parse(slice) {
                let _ = pe.cli_header();
                let _ = pe.metadata_root();
                let _ = pe.rva_to_offset(0x2000);
                let _ = pe.slice_rva(0x2000, 64);
                let _ = pe.slice_from_rva(0x2000);
            }
            let _ = CliHeader::parse(slice);
            let _ = MetadataRoot::parse(slice);
        }));
        assert!(res.is_ok(), "PANIC in PE parser on truncation cut={cut}");
        cases_run += 1;
    }

    // 1b. Targeted PE/COFF/Optional/Section/CLI/BSJB structural corruptions.
    let cli_offset = PeImage::parse(&seed)
        .ok()
        .and_then(|pe| {
            let dd = pe.optional_header().clr_runtime_header_directory()?;
            pe.rva_to_offset(dd.virtual_address).ok()
        })
        .unwrap_or(0x200);
    let md_range = locate_metadata_root_range(&seed).unwrap_or((0x280, 128));

    while cases_run < 600 {
        let mut mutated = if cases_run.is_multiple_of(5) {
            // Pure random bytes of varying length.
            let len = rng.next_usize(1024);
            let mut raw = vec![0u8; len];
            rng.fill_bytes(&mut raw);
            raw
        } else {
            let mut buf = mutate_buffer(&mut rng, &seed, 1, 8);
            match cases_run % 6 {
                0 if buf.len() >= 0x40 => {
                    // Corrupt e_lfanew.
                    let val = INTERESTING_U32S[rng.next_usize(INTERESTING_U32S.len())];
                    buf[0x3C..0x40].copy_from_slice(&val.to_le_bytes());
                }
                1 if buf.len() >= cli_offset + 72 => {
                    // Corrupt IMAGE_COR20_HEADER fields (cb, metadata RVA/size, entry point).
                    let rel = rng.next_usize(68);
                    let val = INTERESTING_U32S[rng.next_usize(INTERESTING_U32S.len())];
                    buf[cli_offset + rel..cli_offset + rel + 4].copy_from_slice(&val.to_le_bytes());
                }
                2 if buf.len() >= md_range.0 + 64 => {
                    // Corrupt BSJB metadata root header & stream offsets/sizes.
                    let rel = rng.next_usize(60);
                    let val = INTERESTING_U32S[rng.next_usize(INTERESTING_U32S.len())];
                    buf[md_range.0 + rel..md_range.0 + rel + 4].copy_from_slice(&val.to_le_bytes());
                }
                3 if buf.len() >= 0x120 => {
                    // Corrupt COFF number_of_sections / optional header size / section headers.
                    let pos = 0x80 + rng.next_usize(0x90);
                    if pos + 4 <= buf.len() {
                        let val = INTERESTING_U32S[rng.next_usize(INTERESTING_U32S.len())];
                        buf[pos..pos + 4].copy_from_slice(&val.to_le_bytes());
                    }
                }
                _ => {}
            }
            buf
        };

        let probe_rva = rng.next_u32();
        let probe_size = rng.next_u32();
        let res = catch_unwind(AssertUnwindSafe(|| {
            if let Ok(pe) = PeImage::parse(&mutated) {
                let _ = pe.rva_to_offset(probe_rva);
                let _ = pe.slice_rva(probe_rva, probe_size);
                let _ = pe.slice_from_rva(probe_rva);
                let _ = pe.cli_header();
                if let Ok(root) = pe.metadata_root() {
                    let _ = root.stream_bytes("#~");
                    let _ = root.stream_bytes("#Strings");
                    let _ = root.stream_bytes("#US");
                    let _ = root.stream_bytes("#Blob");
                    let _ = root.stream_bytes("#GUID");
                    let _ = Metadata::parse(root);
                }
            }
            let _ = CliHeader::parse(&mutated);
            let _ = MetadataRoot::parse(&mutated);
        }));
        assert!(res.is_ok(), "PANIC in PE/CLI/BSJB fuzz case #{cases_run}");
        mutated.clear();
        cases_run += 1;
    }

    assert_eq!(cases_run, 600);
    Ok(())
}

#[test]
fn fuzz_02_metadata_tables_heaps_signatures_and_method_body_600_cases() -> Result<(), Box<dyn Error>>
{
    let seed = compile_seed_dll_bytes(BuildConfiguration::Debug)?;
    let (md_off, md_size) = locate_metadata_root_range(&seed)
        .ok_or("failed to locate BSJB metadata root in seed assembly")?;
    let seed_md_root = seed[md_off..md_off + md_size].to_vec();
    let method_ranges = locate_method_body_ranges(&seed);

    let mut rng = XorShift64::new(0xFA11_A002_2026_0002);
    let mut cases_run = 0usize;

    while cases_run < 600 {
        let mutated_root = mutate_buffer(&mut rng, &seed_md_root, 1, 10);
        let probe_idx = INTERESTING_U32S[rng.next_usize(INTERESTING_U32S.len())];

        // Also generate a mutated method body slice & signature blob.
        let body_buf = if !method_ranges.is_empty() && cases_run.is_multiple_of(2) {
            let (body_off, body_len) = method_ranges[rng.next_usize(method_ranges.len())];
            mutate_buffer(&mut rng, &seed[body_off..body_off + body_len], 1, 6)
        } else {
            let len = rng.next_usize(128);
            let mut raw = vec![0u8; len];
            rng.fill_bytes(&mut raw);
            if !raw.is_empty() && cases_run.is_multiple_of(3) {
                // Force Fat header with MoreSects flag to hammer EH section parser!
                raw[0] = 0x1B;
                if raw.len() > 1 {
                    raw[1] = 0x30;
                }
            }
            raw
        };

        let sig_len = rng.next_usize(96);
        let mut sig_buf = vec![0u8; sig_len];
        rng.fill_bytes(&mut sig_buf);

        let res = catch_unwind(AssertUnwindSafe(|| {
            if let Ok(root) = MetadataRoot::parse(&mutated_root)
                && let Ok(md) = Metadata::parse(root)
            {
                let _ = md.strings().get(probe_idx);
                let _ = md.user_strings().get(probe_idx);
                let _ = md.blobs().get(probe_idx);
                let _ = md.guids().get(probe_idx);
                let _ = md.modules();
                let _ = md.type_defs();
                let _ = md.type_refs();
                let _ = md.fields();
                let _ = md.method_defs();
                let _ = md.params();
                let _ = md.interface_impls();
                let _ = md.member_refs();
                let _ = md.stand_alone_sigs();
                let _ = md.type_specs();
                let _ = md.module_refs();
                let _ = md.impl_maps();
                let _ = md.generic_params();
                let _ = md.method_specs();
                let _ = md.assembly();
                let _ = md.assembly_refs();
                let _ = TypeTable::from_metadata(&md);
            }

            let _ = MethodBody::parse(&body_buf);
            let _ = read_compressed_uint(&sig_buf);
            let _ = MethodSig::parse(&sig_buf);
            let _ = LocalVarSig::parse(&sig_buf);
            let _ = FieldSig::parse(&sig_buf);
            let _ = TypeSpecSig::parse(&sig_buf);
            let _ = MethodSpecSig::parse(&sig_buf);
        }));
        assert!(res.is_ok(), "PANIC in metadata/body fuzz case #{cases_run}");
        cases_run += 1;
    }

    assert_eq!(cases_run, 600);
    Ok(())
}

#[test]
fn fuzz_03_cil_decoder_and_branch_resolution_600_cases() {
    let mut rng = XorShift64::new(0xFA11_A003_2026_0003);
    let mut cases_run = 0usize;

    // Include targeted adversarial patterns (0xFE prefixes, 0x45 switch overflows, branches).
    let targeted_opcodes: [u8; 16] = [
        0xFE, 0x45, 0x28, 0x6F, 0x71, 0x72, 0x73, 0x7B, 0x7C, 0x7D, 0x81, 0x38, 0xDD, 0x2B, 0xDE,
        0x2A,
    ];

    while cases_run < 600 {
        let len = match cases_run % 5 {
            0 => rng.next_usize(16),
            1 => 16 + rng.next_usize(128),
            2 => 64 + rng.next_usize(256),
            _ => 1 + rng.next_usize(64),
        };
        let mut buf = vec![0u8; len];
        rng.fill_bytes(&mut buf);

        if cases_run.is_multiple_of(3) && !buf.is_empty() {
            // Inject valid/tricky opcode heads (including 0xFE and 0x45 switch).
            let injections = 1 + rng.next_usize(6);
            for _ in 0..injections {
                let pos = rng.next_usize(buf.len());
                buf[pos] = targeted_opcodes[rng.next_usize(targeted_opcodes.len())];
                if buf[pos] == 0x45 && pos + 5 <= buf.len() {
                    let count = INTERESTING_U32S[rng.next_usize(INTERESTING_U32S.len())];
                    buf[pos + 1..pos + 5].copy_from_slice(&count.to_le_bytes());
                }
            }
        }

        let res = catch_unwind(AssertUnwindSafe(|| {
            if let Ok(instructions) = CilDecoder::decode_all(&buf) {
                for inst in &instructions {
                    let _ = inst.branch_target();
                    let _ = inst.switch_targets(&buf);
                    let _ = inst.to_string();
                }
            }
        }));
        assert!(res.is_ok(), "PANIC in CIL decoder fuzz case #{cases_run}");
        cases_run += 1;
    }

    assert_eq!(cases_run, 600);
}

#[test]
fn fuzz_04_runtime_execution_on_mutated_net10_assemblies_600_cases() -> Result<(), Box<dyn Error>> {
    let seed_debug = compile_seed_dll_bytes(BuildConfiguration::Debug)?;
    let seed_release = compile_seed_dll_bytes(BuildConfiguration::Release)?;

    let debug_bodies = locate_method_body_ranges(&seed_debug);
    let release_bodies = locate_method_body_ranges(&seed_release);
    let debug_md = locate_metadata_root_range(&seed_debug);
    let release_md = locate_metadata_root_range(&seed_release);

    let guardrail_config = ExecutionConfig::new()
        .with_max_steps(5_000)
        .with_max_call_depth(32)
        .with_max_heap_objects(2_048);

    let mut rng = XorShift64::new(0xFA11_A004_2026_0004);
    let mut cases_run = 0usize;
    let mut completed_ok = 0usize;
    let mut rejected_err = 0usize;

    while cases_run < 600 {
        let use_release = (cases_run & 1) == 1;
        let (base, bodies, md_range) = if use_release {
            (&seed_release, &release_bodies, release_md)
        } else {
            (&seed_debug, &debug_bodies, debug_md)
        };

        let mut mutated = base.clone();
        match cases_run % 4 {
            0 if !bodies.is_empty() => {
                // Mutate inside a real compiled method body (CIL bytecode & EH clauses!).
                let (m_off, m_len) = bodies[rng.next_usize(bodies.len())];
                let edits = 1 + rng.next_usize(4);
                for _ in 0..edits {
                    let pos = m_off + rng.next_usize(m_len);
                    mutated[pos] = if (rng.next_u8() & 1) == 0 {
                        mutated[pos] ^ (1u8 << (rng.next_u8() & 7))
                    } else {
                        rng.next_u8()
                    };
                }
            }
            1 if md_range.is_some() => {
                // Mutate inside the BSJB metadata stream (tables, TypeDef, MemberRef, #US, #Blob).
                if let Some((off, size)) = md_range {
                    let edits = 1 + rng.next_usize(4);
                    for _ in 0..edits {
                        let pos = off + rng.next_usize(size);
                        mutated[pos] ^= 1u8 << (rng.next_u8() & 7);
                    }
                }
            }
            2 => {
                // Whole-file targeted bit/u32 mutations.
                mutated = mutate_buffer(&mut rng, base, 1, 6);
            }
            _ => {
                // Multi-region mutation (both method body and metadata simultaneously).
                if let Some((off, size)) = md_range {
                    let pos = off + rng.next_usize(size);
                    mutated[pos] = rng.next_u8();
                }
                if !bodies.is_empty() {
                    let (m_off, m_len) = bodies[rng.next_usize(bodies.len())];
                    let pos = m_off + rng.next_usize(m_len);
                    mutated[pos] = rng.next_u8();
                }
            }
        }

        let res = catch_unwind(AssertUnwindSafe(|| -> Result<bool, ()> {
            match ManagedAssembly::from_bytes(&mutated) {
                Ok(asm) => {
                    let mut runtime = ForgeClrRuntime::with_config(guardrail_config);
                    match runtime.execute_entry_point(&asm) {
                        Ok(_) => Ok(true),
                        Err(_) => Ok(false),
                    }
                }
                Err(_) => Ok(false),
            }
        }));

        match res {
            Ok(Ok(true)) => completed_ok += 1,
            Ok(Ok(false)) => rejected_err += 1,
            Ok(Err(())) | Err(_) => {
                return Err(format!(
                    "PANIC in ForgeClrRuntime execution fuzz case #{cases_run} (release={use_release})"
                )
                .into());
            }
        }
        cases_run += 1;
    }

    assert_eq!(cases_run, 600);
    assert_eq!(completed_ok + rejected_err, 600);
    assert!(
        rejected_err > 0,
        "expected adversarial mutations to exercise structured Err paths"
    );
    Ok(())
}

#[test]
fn fuzz_05_targeted_guardrails_infinite_loop_recursion_and_overflow_bombs()
-> Result<(), Box<dyn Error>> {
    // 1. Infinite loop in real .NET 10 assembly MUST terminate deterministically at max_steps!
    let inf_loop_cs = r"namespace GuardrailLoop {
        public static class Program {
            public static int Main() {
                int x = 0;
                while (true) { x = unchecked(x + 1); }
            }
        }
    }";
    let runner = DifferentialRunner::new().with_cli_verification(false);
    let compiled_loop =
        runner.compile_csharp_source("GuardrailLoop", inf_loop_cs, BuildConfiguration::Release)?;
    let loop_asm = ManagedAssembly::from_file(compiled_loop.dll_path())?;
    let mut rt_loop = ForgeClrRuntime::with_config(
        ExecutionConfig::new()
            .with_max_steps(2_000)
            .with_max_call_depth(32),
    );
    let loop_err = rt_loop.execute_entry_point(&loop_asm).err();
    assert!(
        loop_err.is_some(),
        "infinite loop must be halted by max_steps"
    );
    if let Some(err) = loop_err {
        assert!(
            err.message().contains("step limit"),
            "unexpected error for infinite loop: {}",
            err.message()
        );
    }

    // 2. Unbounded recursion in real .NET 10 assembly MUST terminate deterministically at max_call_depth!
    let inf_rec_cs = r"namespace GuardrailRec {
        public static class Program {
            public static int Deep(int n) { return Deep(n + 1); }
            public static int Main() { return Deep(0); }
        }
    }";
    let compiled_rec =
        runner.compile_csharp_source("GuardrailRec", inf_rec_cs, BuildConfiguration::Release)?;
    let rec_asm = ManagedAssembly::from_file(compiled_rec.dll_path())?;
    let mut rt_rec = ForgeClrRuntime::with_config(
        ExecutionConfig::new()
            .with_max_steps(50_000)
            .with_max_call_depth(16),
    );
    let rec_err = rt_rec.execute_entry_point(&rec_asm).err();
    assert!(
        rec_err.is_some(),
        "infinite recursion must be halted by max_call_depth"
    );
    if let Some(err) = rec_err {
        assert!(
            err.message().contains("call depth"),
            "unexpected error for infinite recursion: {}",
            err.message()
        );
    }

    // 3. Crafted switch count=u32::MAX, deep signature nesting, and BSJB stream-count bomb never panic or OOM!
    let mut switch_bomb = vec![0x45u8];
    switch_bomb.extend_from_slice(&u32::MAX.to_le_bytes());
    assert!(CilDecoder::decode_all(&switch_bomb).is_err());

    let mut deep_sig = vec![0x06u8];
    deep_sig.extend(core::iter::repeat_n(0x1Du8, 256));
    deep_sig.push(0x08);
    assert!(FieldSig::parse(&deep_sig).is_err());

    let mut bsjb_bomb = Vec::new();
    bsjb_bomb.extend_from_slice(&0x424A_5342u32.to_le_bytes());
    bsjb_bomb.extend_from_slice(&1u16.to_le_bytes());
    bsjb_bomb.extend_from_slice(&1u16.to_le_bytes());
    bsjb_bomb.extend_from_slice(&0u32.to_le_bytes());
    bsjb_bomb.extend_from_slice(&4u32.to_le_bytes());
    bsjb_bomb.extend_from_slice(b"v4\0\0");
    bsjb_bomb.extend_from_slice(&0u16.to_le_bytes());
    bsjb_bomb.extend_from_slice(&u16::MAX.to_le_bytes());
    assert!(MetadataRoot::parse(&bsjb_bomb).is_err());

    Ok(())
}
