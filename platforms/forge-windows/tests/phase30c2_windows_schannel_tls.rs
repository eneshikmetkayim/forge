//! Headless-CI-safe, 100% offline Windows 11 integration tests for Phase 30C-2 native
//! OS `SChannel` TLS 1.2 / TLS 1.3 client support (`platforms/forge-win32` &
//! `platforms/forge-windows`).
//!
//! Uses only local loopback (`127.0.0.1:0`) sockets and offline SSPI credential probes so
//! runs are completely deterministic with zero external network dependencies.

#![forbid(unsafe_code)]
#![deny(missing_docs)]

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::mpsc;
use std::thread;
use std::time::Duration;

use forge_foundation::{ErrorDomain, Result};
use forge_windows::{
    MAX_SNI_HOSTNAME_LEN, PLATFORM_CODE_TLS, WindowsTlsConfig, WindowsTlsStream, WindowsTlsVersion,
    inspect_tls_client_hello, probe_windows_tls, validate_server_name,
};

/// Spawns a one-shot local loopback TCP responder that reads the client's first TLS
/// `ClientHello` record, sends it back over `tx`, optionally writes `server_reply`, and
/// closes the socket cleanly.
fn spawn_loopback_tls_responder(
    server_reply: Option<Vec<u8>>,
) -> std::io::Result<(
    std::net::SocketAddr,
    mpsc::Receiver<Vec<u8>>,
    thread::JoinHandle<()>,
)> {
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let addr = listener.local_addr()?;
    let (tx, rx) = mpsc::channel();

    let handle = thread::spawn(move || {
        if let Ok((mut conn, _peer)) = listener.accept() {
            let _ = conn.set_read_timeout(Some(Duration::from_secs(5)));
            let _ = conn.set_write_timeout(Some(Duration::from_secs(5)));

            // Read the 5-byte TLS record header followed by the full ClientHello record body.
            let mut captured = Vec::new();
            let mut header = [0_u8; 5];
            if conn.read_exact(&mut header).is_ok() {
                captured.extend_from_slice(&header);
                let payload_len = usize::from(u16::from_be_bytes([header[3], header[4]]));
                if payload_len <= 16_384 {
                    let mut body = vec![0_u8; payload_len];
                    if conn.read_exact(&mut body).is_ok() {
                        captured.extend_from_slice(&body);
                    }
                }
            }
            let _ = tx.send(captured);

            if let Some(reply) = server_reply {
                let _ = conn.write_all(&reply);
                let _ = conn.flush();
            }
        }
    });

    Ok((addr, rx, handle))
}

#[test]
fn probe_windows_tls_initializes_and_releases_real_os_schannel_credentials() -> Result<()> {
    let status = probe_windows_tls()?;
    assert!(
        status.available,
        "native Windows 11 SChannel provider must be available"
    );
    assert!(
        status.tls12_supported,
        "native Windows 11 SChannel must acquire outbound TLS 1.2+ credentials cleanly"
    );
    assert!(
        !status.package_comment.is_empty(),
        "QuerySecurityPackageInfoW(UNISP_NAME_W) must report a non-empty SChannel package comment"
    );

    // Repeated acquisition/release cycles must succeed deterministically without handle leaks.
    for _ in 0..8 {
        let again = probe_windows_tls()?;
        assert!(again.available);
        assert_eq!(again.tls12_supported, status.tls12_supported);
        assert_eq!(again.tls13_supported, status.tls13_supported);
    }
    Ok(())
}

#[test]
fn loopback_schannel_client_hello_framing_sni_and_fail_closed_error_paths()
-> std::result::Result<(), Box<dyn std::error::Error>> {
    // 1. Fatal TLS alert (content_type=0x15 Alert, TLS 1.2 0x0303, len=2, fatal=0x02, handshake_failure=0x28).
    // 2. Malformed non-TLS garbage bytes.
    // 3. Premature EOF (server drops connection immediately after receiving ClientHello).
    let cases: [(&str, Option<Vec<u8>>); 3] = [
        (
            "fatal-alert.phase30c2.forge.local",
            Some(vec![0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x28]),
        ),
        (
            "garbage-reply.phase30c2.forge.local",
            Some(b"HTTP/1.1 400 Bad Request\r\n\r\nnot-tls".to_vec()),
        ),
        ("premature-eof.phase30c2.forge.local", None),
    ];

    for (host, reply) in cases {
        let (addr, rx, server_thread) = spawn_loopback_tls_responder(reply)?;
        let tcp = TcpStream::connect(addr)?;
        tcp.set_read_timeout(Some(Duration::from_secs(5)))?;
        tcp.set_write_timeout(Some(Duration::from_secs(5)))?;

        let result = WindowsTlsStream::connect(tcp, host, &WindowsTlsConfig::default());
        let err = result.err();
        assert!(
            err.is_some(),
            "SChannel handshake against bogus/EOF responder for `{host}` must fail closed"
        );
        if let Some(forge_err) = err {
            assert_eq!(forge_err.domain(), ErrorDomain::Platform);
            assert_eq!(forge_err.code().number(), PLATFORM_CODE_TLS);
        }

        let captured = rx.recv_timeout(Duration::from_secs(5))?;
        let _ = server_thread.join();

        assert!(
            captured.len() > 40,
            "captured OS ClientHello for `{host}` must be a complete TLS record (got {} bytes)",
            captured.len()
        );
        assert_eq!(
            captured[0], 0x16,
            "TLS record content_type must be 0x16 (Handshake)"
        );
        assert_eq!(captured[1], 0x03, "TLS record major version must be 0x03");
        assert!(
            (0x01..=0x03).contains(&captured[2]),
            "TLS record minor version must be 0x01..=0x03 (got 0x{:02X})",
            captured[2]
        );
        assert_eq!(
            captured[5], 0x01,
            "TLS handshake_type must be 0x01 (ClientHello)"
        );

        // Verify the exact SNI hostname bytes appear inside the ClientHello AND parse cleanly
        // from TLS extension 0x0000 (server_name).
        assert!(
            captured.windows(host.len()).any(|w| w == host.as_bytes()),
            "ClientHello bytes must contain the requested SNI server name `{host}`"
        );
        let parsed = inspect_tls_client_hello(&captured);
        assert!(
            parsed.is_some(),
            "ClientHello parser must decode the real Windows SChannel record"
        );
        if let Some(hello) = parsed {
            assert_eq!(hello.record_content_type, 0x16);
            assert_eq!(hello.handshake_type, 0x01);
            assert_eq!(hello.sni_hostname.as_deref(), Some(host));
        }
    }

    Ok(())
}

#[test]
fn strict_sni_validation_rejects_malformed_hostnames_before_schannel() {
    let over_max = "a".repeat(MAX_SNI_HOSTNAME_LEN + 1);
    let over_max_dotted = format!(
        "{}.{}.{}.{}.com",
        "a".repeat(63),
        "b".repeat(63),
        "c".repeat(63),
        "d".repeat(63)
    );
    assert!(over_max_dotted.len() > MAX_SNI_HOSTNAME_LEN);

    let invalid_hosts = [
        "",
        "forge.local\r\nX-Injected: 1",
        "forge.local\n",
        "forge.local\r",
        "forge local",
        " forge.local",
        "forge.local\t",
        "forge.local\0evil.local",
        over_max.as_str(),
        over_max_dotted.as_str(),
    ];

    for bad_host in invalid_hosts {
        let validation_err = validate_server_name(bad_host).err();
        assert!(
            validation_err.is_some(),
            "validate_server_name must reject `{bad_host:?}`"
        );
        if let Some(err) = validation_err {
            assert_eq!(err.domain(), ErrorDomain::Platform);
            assert_eq!(err.code().number(), PLATFORM_CODE_TLS);
        }

        // `WindowsTlsStream::connect` must reject before touching the underlying stream.
        let mut cursor = std::io::Cursor::new(Vec::<u8>::new());
        let connect_err =
            WindowsTlsStream::connect(&mut cursor, bad_host, &WindowsTlsConfig::default()).err();
        assert!(
            connect_err.is_some(),
            "WindowsTlsStream::connect must reject invalid SNI `{bad_host:?}`"
        );
        if let Some(err) = connect_err {
            assert_eq!(err.domain(), ErrorDomain::Platform);
            assert_eq!(err.code().number(), PLATFORM_CODE_TLS);
        }
        assert_eq!(
            cursor.into_inner(),
            Vec::<u8>::new(),
            "invalid SNI `{bad_host:?}` must be rejected before invoking SChannel or writing bytes"
        );

        // `WindowsTlsStream::connect_tcp` must also reject before DNS/socket creation.
        let tcp_err =
            WindowsTlsStream::connect_tcp(bad_host, 443, &WindowsTlsConfig::default()).err();
        assert!(tcp_err.is_some());
    }
}

#[test]
fn windows_tls_config_defaults_enforce_tls12_and_strict_verification() {
    let default_cfg = WindowsTlsConfig::default();
    assert_eq!(default_cfg.min_version, WindowsTlsVersion::Tls12);
    assert!(default_cfg.verify_certificates);
    assert!(default_cfg.verify_hostname);

    let new_cfg = WindowsTlsConfig::new();
    assert_eq!(new_cfg, default_cfg);

    let tls13_cfg = WindowsTlsConfig::new().with_min_version(WindowsTlsVersion::Tls13);
    assert_eq!(tls13_cfg.min_version, WindowsTlsVersion::Tls13);
    assert!(tls13_cfg.verify_certificates);
    assert!(tls13_cfg.verify_hostname);
}
