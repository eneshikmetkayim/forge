//! Phase 28A integration tests for `forge-http`:
//! - RFC 6265 / RFC 6265bis secure cookies (`cookie`)
//! - RFC 9110 content & language negotiation (`negotiation`)
//! - RFC 9112 HTTP/1.1 chunked transfer-encoding codec (`chunked`)

#![forbid(unsafe_code)]

use forge_foundation::Result;
use forge_http::{
    Cookie, ERR_HTTP_CHUNKED_INVALID, ERR_HTTP_INVALID_COOKIE, ERR_HTTP_PAYLOAD_TOO_LARGE,
    SameSite, SetCookie, decode_chunked, encode_chunked, parse_cookie_header, parse_set_cookie,
    select_language, select_media_type,
};

#[test]
fn cookie_header_parsing_handles_valid_and_rejects_malformed_inputs() -> Result<()> {
    assert_eq!(parse_cookie_header("")?, Vec::<Cookie>::new());
    assert_eq!(parse_cookie_header("   ")?, Vec::<Cookie>::new());

    let parsed = parse_cookie_header("session=abc123; theme=\"dark\"; empty=")?;
    assert_eq!(
        parsed,
        vec![
            Cookie {
                name: String::from("session"),
                value: String::from("abc123"),
            },
            Cookie {
                name: String::from("theme"),
                value: String::from("dark"),
            },
            Cookie {
                name: String::from("empty"),
                value: String::new(),
            },
        ]
    );

    for bad in [
        "session=abc\r\nX-Injected: 1",
        "session=abc\nfoo=bar",
        "bad name=abc",
        "missing_equals",
        "a=1; ",
        "a=bad value",
        "a=\"unclosed",
        "=novalue",
    ] {
        let err = parse_cookie_header(bad);
        assert!(err.is_err(), "expected error for Cookie header `{bad:?}`");
        if let Err(e) = err {
            assert_eq!(e.code(), ERR_HTTP_INVALID_COOKIE);
        }
    }
    Ok(())
}

#[test]
fn set_cookie_builder_enforces_security_prefixes_samesite_and_round_trips() -> Result<()> {
    // Valid __Host- cookie: Secure + Path=/ + NO Domain + SameSite=None
    let host_cookie = SetCookie::new("__Host-sid", "tok_9f8e")
        .secure(true)
        .http_only(true)
        .path("/")
        .max_age(3600)
        .same_site(SameSite::None);
    let header_val = host_cookie.to_header_value()?;
    assert_eq!(
        header_val,
        "__Host-sid=tok_9f8e; Max-Age=3600; Path=/; Secure; HttpOnly; SameSite=None"
    );
    let reparsed = parse_set_cookie(&header_val)?;
    assert_eq!(reparsed, host_cookie);
    assert_eq!(reparsed.name(), "__Host-sid");
    assert_eq!(reparsed.value(), "tok_9f8e");
    assert!(reparsed.is_secure());
    assert!(reparsed.is_http_only());
    assert_eq!(reparsed.get_path(), Some("/"));
    assert_eq!(reparsed.get_domain(), None);
    assert_eq!(reparsed.get_max_age(), Some(3600));
    assert_eq!(reparsed.get_same_site(), Some(SameSite::None));

    // Valid __Secure- cookie with Domain and SameSite=Lax
    let secure_cookie = SetCookie::new("__Secure-pref", "v1")
        .secure(true)
        .domain("example.org")
        .path("/app")
        .same_site(SameSite::Lax);
    let secure_header = secure_cookie.to_header_value()?;
    assert_eq!(parse_set_cookie(&secure_header)?, secure_cookie);

    // Reject SameSite=None without Secure
    let bad_samesite = SetCookie::new("sid", "123")
        .same_site(SameSite::None)
        .to_header_value();
    assert!(bad_samesite.is_err());
    if let Err(e) = bad_samesite {
        assert_eq!(e.code(), ERR_HTTP_INVALID_COOKIE);
    }

    // Reject __Secure- without Secure
    let bad_secure = SetCookie::new("__Secure-token", "xyz").to_header_value();
    assert!(bad_secure.is_err());

    // Reject __Host- missing Secure
    assert!(
        SetCookie::new("__Host-a", "1")
            .path("/")
            .to_header_value()
            .is_err()
    );
    // Reject __Host- with non-root Path
    assert!(
        SetCookie::new("__Host-a", "1")
            .secure(true)
            .path("/sub")
            .to_header_value()
            .is_err()
    );
    // Reject __Host- missing Path
    assert!(
        SetCookie::new("__Host-a", "1")
            .secure(true)
            .to_header_value()
            .is_err()
    );
    // Reject __Host- with Domain set
    assert!(
        SetCookie::new("__Host-a", "1")
            .secure(true)
            .path("/")
            .domain("example.com")
            .to_header_value()
            .is_err()
    );

    // Reject CRLF / control chars / semicolons / whitespace in names & attributes
    assert!(SetCookie::new("bad;name", "1").to_header_value().is_err());
    assert!(SetCookie::new("bad name", "1").to_header_value().is_err());
    assert!(
        SetCookie::new("a", "1\r\nEvil: 2")
            .to_header_value()
            .is_err()
    );
    assert!(
        SetCookie::new("a", "1")
            .path("/ok;Secure")
            .to_header_value()
            .is_err()
    );
    assert!(
        SetCookie::new("a", "1")
            .domain("bad domain.com")
            .to_header_value()
            .is_err()
    );

    // parse_set_cookie also enforces security invariants
    assert!(parse_set_cookie("sid=1; SameSite=None").is_err());
    assert!(parse_set_cookie("__Secure-sid=1; HttpOnly").is_err());
    assert!(parse_set_cookie("__Host-sid=1; Secure; Path=/; Domain=example.com").is_err());
    assert!(parse_set_cookie("sid=1; Path=/\r\nX-Inject: yes").is_err());
    Ok(())
}

#[test]
fn content_negotiation_respects_q_weights_specificity_exclusions_and_tie_breaking() {
    // Empty Accept selects first server preference
    assert_eq!(
        select_media_type("", &["application/json", "text/plain"]),
        Some(String::from("application/json"))
    );
    assert_eq!(select_media_type("application/json", &[]), None);

    // Quality weights select highest q
    assert_eq!(
        select_media_type(
            "text/html;q=0.5, application/json;q=0.9, text/plain;q=0.7",
            &["text/html", "text/plain", "application/json"]
        ),
        Some(String::from("application/json"))
    );

    // Specificity: type/subtype > type/* > */*
    assert_eq!(
        select_media_type(
            "*/*, text/*, text/csv",
            &["application/json", "text/plain", "text/csv"]
        ),
        Some(String::from("text/csv"))
    );
    assert_eq!(
        select_media_type("*/*, text/*", &["application/json", "text/plain"]),
        Some(String::from("text/plain"))
    );

    // q=0 explicitly excludes matching type even when */* is present
    assert_eq!(
        select_media_type(
            "text/html;q=0, */*;q=0.8",
            &["text/html", "application/json"]
        ),
        Some(String::from("application/json"))
    );
    assert_eq!(
        select_media_type("application/xml;q=0", &["application/xml"]),
        None
    );

    // Deterministic tie-breaking by server supported order
    assert_eq!(
        select_media_type(
            "application/json, text/plain",
            &["text/plain", "application/json"]
        ),
        Some(String::from("text/plain"))
    );
}

#[test]
fn language_negotiation_handles_exact_prefix_fallback_q_weights_and_exclusions() {
    // Exact match preferred over primary fallback
    assert_eq!(
        select_language("tr-TR, en-US;q=0.8", &["en", "tr", "tr-TR"]),
        Some(String::from("tr-TR"))
    );

    // Primary language prefix fallback: tr-TR -> tr, en-US -> en
    assert_eq!(
        select_language("tr-TR;q=0.9, en-US;q=0.8", &["en", "tr"]),
        Some(String::from("tr"))
    );
    assert_eq!(
        select_language("en-US, de-DE;q=0.5", &["fr", "en"]),
        Some(String::from("en"))
    );

    // q=0 exclusion overrides wildcard *
    assert_eq!(
        select_language("en-US;q=0, *;q=0.5", &["en-US", "tr-TR"]),
        Some(String::from("tr-TR"))
    );
    assert_eq!(select_language("fr;q=0", &["fr", "fr-CA"]), None);

    // Deterministic tie-breaking by server supported order
    assert_eq!(
        select_language("en;q=0.8, tr;q=0.8", &["tr", "en"]),
        Some(String::from("tr"))
    );
}

#[test]
fn chunked_codec_round_trips_handles_extensions_trailers_and_enforces_dos_limits() -> Result<()> {
    // Empty body round-trip
    let encoded_empty = encode_chunked(b"", 8);
    assert_eq!(encoded_empty, b"0\r\n\r\n");
    assert_eq!(decode_chunked(&encoded_empty, 1024, 16)?, b"");

    // Multi-chunk round-trip
    let payload = b"FORGE HTTP/1.1 RFC 9112 chunked transfer-encoding test payload!";
    let encoded = encode_chunked(payload, 7);
    assert_eq!(decode_chunked(&encoded, 1024, 32)?, payload);

    // chunk_size == 0 encodes safely as a single chunk without panicking
    let single = encode_chunked(b"hello", 0);
    assert_eq!(single, b"5\r\nhello\r\n0\r\n\r\n");
    assert_eq!(decode_chunked(&single, 1024, 4)?, b"hello");

    // Chunk extensions and trailing headers
    let with_ext_and_trailers = b"4;ext=val;flag\r\nWiki\r\n5 ;foo=\"bar\"\r\npedia\r\n0;last=1\r\nX-Checksum: sha256=abc\r\nX-Trace: 42\r\n\r\n";
    assert_eq!(
        decode_chunked(with_ext_and_trailers, 1024, 10)?,
        b"Wikipedia"
    );

    // Enforce max_body_bytes DoS limit
    let too_big = decode_chunked(&encoded, 10, 100);
    assert!(too_big.is_err());
    if let Err(err) = too_big {
        assert_eq!(err.code(), ERR_HTTP_PAYLOAD_TOO_LARGE);
    }

    // Enforce max_chunks DoS limit
    let too_many_chunks = decode_chunked(&encoded, 1024, 3);
    assert!(too_many_chunks.is_err());
    if let Err(err) = too_many_chunks {
        assert_eq!(err.code(), ERR_HTTP_CHUNKED_INVALID);
    }

    // Reject malformed chunked wire inputs
    for malformed in [
        &b"zz\r\nab\r\n0\r\n\r\n"[..],         // non-hex size
        &b"-1\r\na\r\n0\r\n\r\n"[..],          // negative size
        &b"0x5\r\nhello\r\n0\r\n\r\n"[..],     // 0x prefix
        &b"5\r\nhel"[..],                      // truncated chunk data
        &b"5\r\nhello\n0\r\n\r\n"[..],         // missing CR after chunk data
        &b"5\nhello\r\n0\r\n\r\n"[..],         // missing CR after chunk size
        &b"0\r\n"[..],                         // missing final CRLF
        &b"0\r\nMalformedTrailer\r\n\r\n"[..], // trailer without ':'
        &b"0\r\n\r\nextra"[..],                // trailing garbage bytes
        &b"\r\n0\r\n\r\n"[..],                 // empty chunk size line
    ] {
        let res = decode_chunked(malformed, 1024, 16);
        assert!(
            res.is_err(),
            "expected malformed chunked payload to fail: {:?}",
            String::from_utf8_lossy(malformed)
        );
        if let Err(err) = res {
            assert_eq!(err.code(), ERR_HTTP_CHUNKED_INVALID);
        }
    }

    Ok(())
}
