//! Integration tests for Phase 35A Pillar 1:
//! Reproducible POSIX USTAR `.tar` packing, hardened extraction, and CLI wiring.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use forge_pack::{
    CliCommand, ERR_PACK_INVALID_TAR, PackError, TAR_BLOCK_SIZE, TarExtractLimits, USTAR_MAGIC,
    USTAR_VERSION, build_ustar_header, compute_tar_checksum, execute_command, extract_tar_hardened,
    pack_reproducible_tar, parse_args,
};

static COUNTER: AtomicU64 = AtomicU64::new(0);

fn temp_dir(label: &str) -> Result<PathBuf, PackError> {
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let dir = std::env::temp_dir().join(format!("forge_pack_p35a_{label}_{pid}_{n}"));
    if dir.exists() {
        let _ = fs::remove_dir_all(&dir);
    }
    fs::create_dir_all(&dir).map_err(|err| {
        forge_foundation::ForgeError::new(forge_pack::ERR_PACK_IO, "failed to create temp dir")
            .with_source(err)
    })?;
    Ok(dir)
}

fn write_file(path: &Path, data: &[u8]) -> Result<(), PackError> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|err| {
            forge_foundation::ForgeError::new(forge_pack::ERR_PACK_IO, "mkdir failed")
                .with_source(err)
        })?;
    }
    fs::write(path, data).map_err(|err| {
        forge_foundation::ForgeError::new(forge_pack::ERR_PACK_IO, "write failed").with_source(err)
    })
}

fn craft_raw_tar_with_header(header: &[u8; TAR_BLOCK_SIZE], payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(header);
    out.extend_from_slice(payload);
    let rem = payload.len() % TAR_BLOCK_SIZE;
    if rem != 0 {
        out.resize(out.len() + (TAR_BLOCK_SIZE - rem), 0);
    }
    out.resize(out.len() + TAR_BLOCK_SIZE * 2, 0);
    out
}

fn craft_custom_header(
    raw_name: &[u8],
    size: u64,
    typeflag: u8,
    linkname: &[u8],
    valid_checksum: bool,
) -> [u8; TAR_BLOCK_SIZE] {
    let mut header = [0_u8; TAR_BLOCK_SIZE];
    let nlen = raw_name.len().min(100);
    header[..nlen].copy_from_slice(&raw_name[..nlen]);
    header[100..108].copy_from_slice(b"0000644\0");
    header[108..116].copy_from_slice(b"0000000\0");
    header[116..124].copy_from_slice(b"0000000\0");
    let size_octal = format!("{size:011o}\0");
    header[124..136].copy_from_slice(size_octal.as_bytes());
    header[136..148].copy_from_slice(b"00000000000\0");
    header[148..156].copy_from_slice(b"        ");
    header[156] = typeflag;
    let llen = linkname.len().min(100);
    header[157..157 + llen].copy_from_slice(&linkname[..llen]);
    header[257..263].copy_from_slice(USTAR_MAGIC);
    header[263..265].copy_from_slice(USTAR_VERSION);

    let sum = compute_tar_checksum(&header);
    let written = if valid_checksum {
        sum
    } else {
        sum.wrapping_add(1)
    };
    let chk = format!("{written:06o}\0 ");
    header[148..156].copy_from_slice(chk.as_bytes());
    header
}

#[test]
fn reproducible_tar_produces_bit_identical_sha256_and_round_trips() -> Result<(), PackError> {
    let root = temp_dir("repro")?;
    let src_a = root.join("src_a");
    let src_b = root.join("src_b");

    // Create identical files in opposite order across two separate directories.
    write_file(&src_a.join("z/last.txt"), b"zeta payload\n")?;
    write_file(&src_a.join("a/first.bin"), &[0_u8, 1, 2, 255, 42])?;
    write_file(&src_a.join("README.md"), b"# FORGE\n")?;

    write_file(&src_b.join("README.md"), b"# FORGE\n")?;
    write_file(&src_b.join("a/first.bin"), &[0_u8, 1, 2, 255, 42])?;
    write_file(&src_b.join("z/last.txt"), b"zeta payload\n")?;

    let tar_a = root.join("out_a.tar");
    let tar_b = root.join("out_b.tar");

    let sum_a = pack_reproducible_tar(&src_a, &tar_a)?;
    let sum_b = pack_reproducible_tar(&src_b, &tar_b)?;

    assert_eq!(sum_a.archive_sha256, sum_b.archive_sha256);
    assert_eq!(sum_a.archive_bytes, sum_b.archive_bytes);
    assert_eq!(
        sum_a.entries,
        vec![
            "README.md".to_owned(),
            "a/first.bin".to_owned(),
            "z/last.txt".to_owned()
        ]
    );
    assert_eq!(sum_a.file_count, 3);

    let bytes_a = fs::read(&tar_a).map_err(|err| {
        forge_foundation::ForgeError::new(forge_pack::ERR_PACK_IO, "read tar_a").with_source(err)
    })?;
    let bytes_b = fs::read(&tar_b).map_err(|err| {
        forge_foundation::ForgeError::new(forge_pack::ERR_PACK_IO, "read tar_b").with_source(err)
    })?;
    assert_eq!(bytes_a, bytes_b, "reproducible tar bytes must be identical");
    assert!(bytes_a.len().is_multiple_of(TAR_BLOCK_SIZE));

    // Inspect first header to confirm USTAR magic/version and normalized metadata.
    assert_eq!(&bytes_a[257..263], USTAR_MAGIC);
    assert_eq!(&bytes_a[263..265], USTAR_VERSION);
    assert_eq!(&bytes_a[100..108], b"0000644\0");
    assert_eq!(&bytes_a[108..116], b"0000000\0");
    assert_eq!(&bytes_a[116..124], b"0000000\0");
    assert_eq!(&bytes_a[136..148], b"00000000000\0");
    assert!(bytes_a[265..329].iter().all(|&b| b == 0));

    // Extract and verify full payload fidelity.
    let dest = root.join("extracted");
    let extracted = extract_tar_hardened(&tar_a, &dest, TarExtractLimits::default())?;
    assert_eq!(extracted.archive_sha256, sum_a.archive_sha256);
    assert_eq!(extracted.extracted_files, sum_a.entries);
    assert_eq!(extracted.total_bytes_extracted, sum_a.total_payload_bytes);
    assert_eq!(
        fs::read(dest.join("a/first.bin")).ok().as_deref(),
        Some(&[0_u8, 1, 2, 255, 42][..])
    );
    assert_eq!(
        fs::read(dest.join("z/last.txt")).ok().as_deref(),
        Some(&b"zeta payload\n"[..])
    );

    let _ = fs::remove_dir_all(&root);
    Ok(())
}

#[test]
fn ustar_prefix_splitting_handles_paths_longer_than_100_bytes() -> Result<(), PackError> {
    let root = temp_dir("long_path")?;
    let src = root.join("src");
    let long_rel = "very_long_directory_segment_alpha/very_long_directory_segment_beta/very_long_directory_segment_gamma/payload_file_name.txt";
    assert!(long_rel.len() > 100);
    write_file(&src.join(long_rel), b"deeply nested content")?;

    let tar_path = root.join("long.tar");
    let pack = pack_reproducible_tar(&src, &tar_path)?;
    assert_eq!(pack.entries, vec![long_rel.to_owned()]);

    let dest = root.join("dest");
    let extract = extract_tar_hardened(&tar_path, &dest, TarExtractLimits::default())?;
    assert_eq!(extract.extracted_files, vec![long_rel.to_owned()]);
    assert_eq!(
        fs::read(dest.join(long_rel)).ok().as_deref(),
        Some(&b"deeply nested content"[..])
    );

    let _ = fs::remove_dir_all(&root);
    Ok(())
}

#[test]
fn hardened_extractor_rejects_corrupted_checksum_special_types_and_unsafe_paths()
-> Result<(), PackError> {
    let root = temp_dir("hardening")?;

    let adversarial_cases: Vec<(&str, [u8; TAR_BLOCK_SIZE], &[u8])> = vec![
        (
            "bad_checksum",
            craft_custom_header(b"good.txt", 4, b'0', b"", false),
            b"data",
        ),
        (
            "symlink",
            craft_custom_header(b"link.txt", 0, b'2', b"/etc/passwd", true),
            b"",
        ),
        (
            "hardlink",
            craft_custom_header(b"hlink.txt", 0, b'1', b"target.txt", true),
            b"",
        ),
        (
            "char_device",
            craft_custom_header(b"devnull", 0, b'3', b"", true),
            b"",
        ),
        (
            "block_device",
            craft_custom_header(b"sda", 0, b'4', b"", true),
            b"",
        ),
        (
            "fifo_node",
            craft_custom_header(b"pipe", 0, b'6', b"", true),
            b"",
        ),
        (
            "traversal_parent",
            craft_custom_header(b"../escape.txt", 3, b'0', b"", true),
            b"bad",
        ),
        (
            "traversal_nested",
            craft_custom_header(b"dir/../../escape.txt", 3, b'0', b"", true),
            b"bad",
        ),
        (
            "absolute_posix",
            craft_custom_header(b"/etc/shadow", 3, b'0', b"", true),
            b"bad",
        ),
        (
            "windows_drive",
            craft_custom_header(b"C:\\Windows\\win.ini", 3, b'0', b"", true),
            b"bad",
        ),
        (
            "unc_path",
            craft_custom_header(b"\\\\evil-host\\share\\x.dll", 3, b'0', b"", true),
            b"bad",
        ),
        (
            "windows_ads",
            craft_custom_header(b"readme.txt:hidden_stream", 3, b'0', b"", true),
            b"bad",
        ),
        (
            "embedded_nul",
            craft_custom_header(b"safe.txt\0../../evil.txt", 3, b'0', b"", true),
            b"bad",
        ),
    ];

    for (label, header, payload) in adversarial_cases {
        let tar_path = root.join(format!("{label}.tar"));
        let dest = root.join(format!("dest_{label}"));
        let raw = craft_raw_tar_with_header(&header, payload);
        write_file(&tar_path, &raw)?;

        let err = extract_tar_hardened(&tar_path, &dest, TarExtractLimits::default()).err();
        assert!(
            err.is_some(),
            "adversarial tar case `{label}` must be rejected"
        );
        if let Some(e) = err {
            assert_eq!(e.code(), ERR_PACK_INVALID_TAR, "case `{label}` error code");
        }
        assert!(
            !dest.exists(),
            "failed extraction `{label}` must not leave files in destination"
        );
    }

    let _ = fs::remove_dir_all(&root);
    Ok(())
}

#[test]
fn hardened_extractor_enforces_max_files_and_max_total_bytes_tar_bomb_guards()
-> Result<(), PackError> {
    let root = temp_dir("limits")?;
    let mut archive = Vec::new();
    for idx in 0..4_u32 {
        let payload = vec![b'A'; 100];
        let header = build_ustar_header(&format!("file_{idx}.bin"), 100, 0o644, b'0')?;
        archive.extend_from_slice(&header);
        archive.extend_from_slice(&payload);
        archive.resize(archive.len() + (TAR_BLOCK_SIZE - 100), 0);
    }
    archive.resize(archive.len() + TAR_BLOCK_SIZE * 2, 0);

    let tar_path = root.join("four_files.tar");
    write_file(&tar_path, &archive)?;

    // Rejects when file count exceeds max_files (4 > 3).
    let dest_files = root.join("dest_max_files");
    let err_files =
        extract_tar_hardened(&tar_path, &dest_files, TarExtractLimits::new(3, 10_000)).err();
    assert_eq!(err_files.map(|e| e.code()), Some(ERR_PACK_INVALID_TAR));
    assert!(!dest_files.exists());

    // Rejects when total bytes exceeds max_total_bytes (400 > 350).
    let dest_bytes = root.join("dest_max_bytes");
    let err_bytes =
        extract_tar_hardened(&tar_path, &dest_bytes, TarExtractLimits::new(10, 350)).err();
    assert_eq!(err_bytes.map(|e| e.code()), Some(ERR_PACK_INVALID_TAR));
    assert!(!dest_bytes.exists());

    // Succeeds when limits match exact counts (4 files, 400 bytes).
    let dest_ok = root.join("dest_ok");
    let ok = extract_tar_hardened(&tar_path, &dest_ok, TarExtractLimits::new(4, 400))?;
    assert_eq!(ok.extracted_files.len(), 4);
    assert_eq!(ok.total_bytes_extracted, 400);

    let _ = fs::remove_dir_all(&root);
    Ok(())
}

#[test]
fn cli_tar_and_untar_subcommands_round_trip_with_json_and_limits() -> Result<(), PackError> {
    let root = temp_dir("cli")?;
    let src = root.join("input");
    let archive = root.join("release.tar");
    let dest = root.join("unpacked");
    write_file(&src.join("bin/app.txt"), b"hello-cli-tar")?;

    let tar_cmd = parse_args([
        "tar",
        "--input",
        &src.display().to_string(),
        "--output",
        &archive.display().to_string(),
        "--json",
    ])?;
    assert!(matches!(tar_cmd, CliCommand::Tar(_)));
    let tar_out = execute_command(tar_cmd)?;
    assert_eq!(tar_out.exit_code, 0);
    assert!(tar_out.stdout.contains("\"file_count\": 1"));

    let untar_cmd = parse_args([
        "untar",
        "--archive",
        &archive.display().to_string(),
        "--output",
        &dest.display().to_string(),
        "--max-files",
        "10",
        "--max-total-bytes",
        "1024",
        "--json",
    ])?;
    assert!(matches!(untar_cmd, CliCommand::Untar(_)));
    let untar_out = execute_command(untar_cmd)?;
    assert_eq!(untar_out.exit_code, 0);
    assert!(untar_out.stdout.contains("\"total_bytes_extracted\": 13"));
    assert_eq!(
        fs::read(dest.join("bin/app.txt")).ok().as_deref(),
        Some(&b"hello-cli-tar"[..])
    );

    // Enforcing tight --max-total-bytes via CLI rejects extraction cleanly.
    let tight_dest = root.join("tight");
    let tight_cmd = parse_args([
        "untar",
        "--archive",
        &archive.display().to_string(),
        "--output",
        &tight_dest.display().to_string(),
        "--max-total-bytes",
        "5",
    ])?;
    assert_eq!(
        execute_command(tight_cmd).err().map(|e| e.code()),
        Some(ERR_PACK_INVALID_TAR)
    );

    let _ = fs::remove_dir_all(&root);
    Ok(())
}
