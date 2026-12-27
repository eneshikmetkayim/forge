//! Phase 26A integration tests for pure-safe RFC 4226 HOTP, RFC 6238 TOTP,
//! RFC 4648 Base32, `otpauth://` provisioning URIs, replay protection, and
//! single-use salted recovery codes.

#![forbid(unsafe_code)]

use forge_foundation::{ERR_OS_ENTROPY_FAILED, EntropySource, ForgeError, Result};
use forge_security::{
    ERR_SECURITY_INVALID_BASE32, ERR_SECURITY_INVALID_OTP_CONFIG,
    ERR_SECURITY_INVALID_PROVISIONING_URI, ERR_SECURITY_INVALID_RECOVERY_CODE_PARAMS, OtpAlgorithm,
    REDACTED_PLACEHOLDER, RecoveryCodeSet, SecretString, TotpAuthenticator, TotpConfig,
    TotpReplayGuard, decode_base32, encode_base32, encode_base32_nopad,
};

#[test]
fn rfc_4226_appendix_d_all_ten_hotp_sha1_vectors() -> Result<()> {
    // RFC 4226 Appendix D shared secret: ASCII "12345678901234567890" (20 bytes)
    let secret = b"12345678901234567890";
    let expected = [
        "755224", "287082", "359152", "969429", "338314", "254676", "287922", "162583", "399871",
        "520489",
    ];

    let auth = TotpAuthenticator::new(
        TotpConfig::new()
            .with_algorithm(OtpAlgorithm::Sha1)
            .with_digits(6),
    )?;

    for (counter, expected_code) in expected.iter().enumerate() {
        let counter_u64 = u64::try_from(counter).unwrap_or(0);
        let generated = auth.generate_hotp(secret, counter_u64)?;
        assert_eq!(
            generated, *expected_code,
            "RFC 4226 HOTP mismatch at counter {counter_u64}"
        );
    }
    Ok(())
}

#[test]
fn rfc_6238_appendix_b_all_sha1_sha256_sha512_totp_vectors() -> Result<()> {
    // Official RFC 6238 Appendix B test keys:
    let secret_sha1 = b"12345678901234567890";
    let secret_sha256 = b"12345678901234567890123456789012";
    let secret_sha512 = b"1234567890123456789012345678901234567890123456789012345678901234";

    let auth_sha1 = TotpAuthenticator::new(
        TotpConfig::new()
            .with_algorithm(OtpAlgorithm::Sha1)
            .with_digits(8)
            .with_period_secs(30)
            .with_allowed_skew_steps(0),
    )?;
    let auth_sha256 = TotpAuthenticator::new(
        TotpConfig::new()
            .with_algorithm(OtpAlgorithm::Sha256)
            .with_digits(8)
            .with_period_secs(30)
            .with_allowed_skew_steps(0),
    )?;
    let auth_sha512 = TotpAuthenticator::new(
        TotpConfig::new()
            .with_algorithm(OtpAlgorithm::Sha512)
            .with_digits(8)
            .with_period_secs(30)
            .with_allowed_skew_steps(0),
    )?;

    let vectors: [(u64, &str, &str, &str); 6] = [
        (59, "94287082", "46119246", "90693936"),
        (1_111_111_109, "07081804", "68084774", "25091201"),
        (1_111_111_111, "14050471", "67062674", "99943326"),
        (1_234_567_890, "89005924", "91819424", "93441116"),
        (2_000_000_000, "69279037", "90698825", "38618901"),
        (20_000_000_000, "65353130", "77737706", "47863826"),
    ];

    for (unix_secs, exp_sha1, exp_sha256, exp_sha512) in vectors {
        let step = unix_secs / 30;

        let got_sha1 = auth_sha1.generate_totp(secret_sha1, unix_secs)?;
        assert_eq!(got_sha1, exp_sha1, "SHA1 mismatch at t={unix_secs}");
        assert_eq!(
            auth_sha1.verify_totp(secret_sha1, exp_sha1, unix_secs)?,
            Some(step)
        );

        let got_sha256 = auth_sha256.generate_totp(secret_sha256, unix_secs)?;
        assert_eq!(got_sha256, exp_sha256, "SHA256 mismatch at t={unix_secs}");
        assert_eq!(
            auth_sha256.verify_totp(secret_sha256, exp_sha256, unix_secs)?,
            Some(step)
        );

        let got_sha512 = auth_sha512.generate_totp(secret_sha512, unix_secs)?;
        assert_eq!(got_sha512, exp_sha512, "SHA512 mismatch at t={unix_secs}");
        assert_eq!(
            auth_sha512.verify_totp(secret_sha512, exp_sha512, unix_secs)?,
            Some(step)
        );
    }

    Ok(())
}

#[test]
fn totp_skew_window_acceptance_rejection_and_replay_guard() -> Result<()> {
    let secret = b"forge-enterprise-mfa-secret-key!";
    let auth = TotpAuthenticator::new(
        TotpConfig::new()
            .with_algorithm(OtpAlgorithm::Sha256)
            .with_digits(6)
            .with_period_secs(30)
            .with_allowed_skew_steps(1),
    )?;

    // Center timestamp at step 1000 (t = 30_000s)
    let center_t = 30_000_u64;
    let code_prev2 = auth.generate_totp(secret, center_t - 60)?; // step 998
    let code_prev1 = auth.generate_totp(secret, center_t - 30)?; // step 999
    let code_curr = auth.generate_totp(secret, center_t)?; // step 1000
    let code_next1 = auth.generate_totp(secret, center_t + 30)?; // step 1001
    let code_next2 = auth.generate_totp(secret, center_t + 60)?; // step 1002

    // Within ±1 skew window accepted with exact matched step
    assert_eq!(auth.verify_totp(secret, &code_prev1, center_t)?, Some(999));
    assert_eq!(auth.verify_totp(secret, &code_curr, center_t)?, Some(1000));
    assert_eq!(auth.verify_totp(secret, &code_next1, center_t)?, Some(1001));

    // Outside ±1 skew window rejected
    assert_eq!(auth.verify_totp(secret, &code_prev2, center_t)?, None);
    assert_eq!(auth.verify_totp(secret, &code_next2, center_t)?, None);

    // Malformed codes rejected
    assert_eq!(auth.verify_totp(secret, "12345", center_t)?, None);
    assert_eq!(auth.verify_totp(secret, "1234567", center_t)?, None);
    assert_eq!(auth.verify_totp(secret, "12a456", center_t)?, None);

    // TotpReplayGuard blocks reuse of consumed step and older steps
    let guard = TotpReplayGuard::new();
    assert_eq!(
        auth.verify_totp_with_guard(&guard, "alice", secret, &code_curr, center_t)?,
        Some(1000)
    );
    assert_eq!(guard.last_consumed_step("alice"), Some(1000));

    // Exact replay at step 1000 rejected
    assert_eq!(
        auth.verify_totp_with_guard(&guard, "alice", secret, &code_curr, center_t)?,
        None
    );
    // Older skew step 999 also rejected after step 1000 was consumed
    assert_eq!(
        auth.verify_totp_with_guard(&guard, "alice", secret, &code_prev1, center_t)?,
        None
    );
    // Different subject is unaffected
    assert_eq!(
        auth.verify_totp_with_guard(&guard, "bob", secret, &code_curr, center_t)?,
        Some(1000)
    );
    // Advancing to step 1001 succeeds for alice
    assert_eq!(
        auth.verify_totp_with_guard(&guard, "alice", secret, &code_next1, center_t + 30)?,
        Some(1001)
    );
    assert_eq!(guard.last_consumed_step("alice"), Some(1001));
    Ok(())
}

#[test]
fn provisioning_uri_round_trip_and_strict_validation() -> Result<()> {
    let secret = b"12345678901234567890";
    let auth = TotpAuthenticator::new(
        TotpConfig::new()
            .with_algorithm(OtpAlgorithm::Sha256)
            .with_digits(8)
            .with_period_secs(60),
    )?;

    let uri = auth.provisioning_uri("FORGE Enterprise", "alice+ops@example.com", secret)?;
    assert!(uri.starts_with("otpauth://totp/FORGE%20Enterprise:alice%2Bops%40example.com?"));
    assert!(uri.contains(&format!("secret={}", encode_base32_nopad(secret))));
    assert!(uri.contains("algorithm=SHA256"));
    assert!(uri.contains("digits=8"));
    assert!(uri.contains("period=60"));

    let parsed = TotpAuthenticator::parse_provisioning_uri(&uri)?;
    assert_eq!(parsed.issuer.as_deref(), Some("FORGE Enterprise"));
    assert_eq!(parsed.account_name, "alice+ops@example.com");
    assert_eq!(parsed.secret.expose_secret(), secret);
    assert_eq!(parsed.config.algorithm, OtpAlgorithm::Sha256);
    assert_eq!(parsed.config.digits, 8);
    assert_eq!(parsed.config.period_secs, 60);

    // Debug output must redact the decoded secret
    let dbg = format!("{parsed:?}");
    assert!(dbg.contains(REDACTED_PLACEHOLDER));
    assert!(!dbg.contains("1234567890"));

    // Regenerated authenticator produces identical TOTP codes
    let parsed_auth = TotpAuthenticator::new(parsed.config)?;
    assert_eq!(
        auth.generate_totp(secret, 1_750_000_000)?,
        parsed_auth.generate_totp(parsed.secret.expose_secret(), 1_750_000_000)?
    );

    // Invalid URIs are strictly rejected
    let invalid_uris = [
        "https://example.com/totp",
        "otpauth://hotp/FORGE:alice?secret=GEZDGNBVGY3TQOJQ",
        "otpauth://totp/FORGE:alice",
        "otpauth://totp/FORGE:alice?issuer=FORGE",
        "otpauth://totp/FORGE:alice?secret=INVALID0189",
        "otpauth://totp/FORGE:alice?secret=GEZDGNBVGY3TQOJQ&issuer=OTHER",
        "otpauth://totp/FORGE:alice?secret=GEZDGNBVGY3TQOJQ&secret=GEZDGNBVGY3TQOJQ",
        "otpauth://totp/FORGE:alice?secret=GEZDGNBVGY3TQOJQ&digits=5",
        "otpauth://totp/FORGE:alice?secret=GEZDGNBVGY3TQOJQ&digits=9",
        "otpauth://totp/FORGE:alice?secret=GEZDGNBVGY3TQOJQ&period=0",
        "otpauth://totp/FORGE:alice?secret=GEZDGNBVGY3TQOJQ&algorithm=MD5",
        "otpauth://totp/FORGE:alice?secret=GEZDGNBVGY3TQOJQ#frag",
        "otpauth://totp/FORGE:%ZZ?secret=GEZDGNBVGY3TQOJQ",
    ];
    for bad in invalid_uris {
        let err = TotpAuthenticator::parse_provisioning_uri(bad);
        assert!(err.is_err(), "expected rejection for URI '{bad}'");
        if let Err(e) = err {
            assert_eq!(e.code(), ERR_SECURITY_INVALID_PROVISIONING_URI);
        }
    }

    // Invalid TotpConfig rejected
    for bad_cfg in [
        TotpConfig::new().with_digits(5),
        TotpConfig::new().with_digits(9),
        TotpConfig::new().with_period_secs(0),
    ] {
        let err = TotpAuthenticator::new(bad_cfg);
        assert!(err.is_err());
        if let Err(e) = err {
            assert_eq!(e.code(), ERR_SECURITY_INVALID_OTP_CONFIG);
        }
    }

    Ok(())
}

#[test]
fn base32_round_trip_and_invalid_char_rejection() -> Result<()> {
    let raw = b"FORGE-Phase-26A-MFA-Key";
    let padded = encode_base32(raw);
    let nopad = encode_base32_nopad(raw);
    assert_eq!(decode_base32(&padded)?, raw);
    assert_eq!(decode_base32(&nopad)?, raw);
    assert_eq!(decode_base32(&nopad.to_ascii_lowercase())?, raw);

    let err = decode_base32("GEZDGNBV!@#");
    assert!(err.is_err());
    if let Err(e) = err {
        assert_eq!(e.code(), ERR_SECURITY_INVALID_BASE32);
    }
    Ok(())
}

#[test]
fn recovery_code_set_one_time_burn_and_redacted_debug() -> Result<()> {
    let seed = b"deterministic-32-byte-seed-01234";
    let (mut set, codes) = RecoveryCodeSet::generate_from_seed(seed, 5)?;
    assert_eq!(codes.len(), 5);
    assert_eq!(set.total_count(), 5);
    assert_eq!(set.remaining_count(), 5);
    assert_eq!(set.used_count(), 0);
    assert!(!set.is_exhausted());

    // Debug output must never leak plaintext codes
    let dbg = format!("{set:?}");
    assert!(dbg.contains(REDACTED_PLACEHOLDER));
    for code in &codes {
        assert!(!dbg.contains(code.expose_secret()));
    }

    // Wrong code rejected
    assert!(!set.redeem("AAAA-BBBB-CCCC-DDDD"));
    assert_eq!(set.remaining_count(), 5);

    // Valid code accepted once (case-insensitive & hyphen-tolerant), then burned
    let first_lower_no_hyphen = codes[0]
        .expose_secret()
        .replace('-', "")
        .to_ascii_lowercase();
    assert!(set.redeem(&first_lower_no_hyphen));
    assert_eq!(set.remaining_count(), 4);
    assert_eq!(set.used_count(), 1);

    // Re-use of already burned code is rejected
    assert!(!set.redeem(codes[0].expose_secret()));
    assert!(!set.redeem(&first_lower_no_hyphen));
    assert_eq!(set.remaining_count(), 4);

    // Burn remaining codes
    for code in &codes[1..] {
        assert!(set.redeem(code.expose_secret()));
    }
    assert!(set.is_exhausted());
    assert_eq!(set.remaining_count(), 0);
    assert_eq!(set.used_count(), 5);

    // OS-seeded generation produces unique working codes
    let (mut live_set, live_codes) = RecoveryCodeSet::generate(3)?;
    assert_eq!(live_codes.len(), 3);
    assert!(live_set.redeem(live_codes[1].expose_secret()));
    assert!(!live_set.redeem(live_codes[1].expose_secret()));

    // Custom codes with salt + invalid param rejections
    let custom = [
        SecretString::new("REC1-2222-3333"),
        SecretString::new("REC2-4444-5555"),
    ];
    let mut custom_set = RecoveryCodeSet::from_codes(&custom, b"salt-at-least-16-bytes!")?;
    assert!(custom_set.redeem("rec122223333"));
    assert!(!custom_set.redeem("REC1-2222-3333"));

    let short_seed = RecoveryCodeSet::generate_from_seed(b"too-short", 4);
    assert!(short_seed.is_err());
    if let Err(e) = short_seed {
        assert_eq!(e.code(), ERR_SECURITY_INVALID_RECOVERY_CODE_PARAMS);
    }
    let zero_count = RecoveryCodeSet::generate_from_seed(seed, 0);
    assert!(zero_count.is_err());
    if let Err(e) = zero_count {
        assert_eq!(e.code(), ERR_SECURITY_INVALID_RECOVERY_CODE_PARAMS);
    }
    Ok(())
}

#[test]
fn recovery_code_generate_uses_os_entropy_hashes_and_burns_once() -> Result<()> {
    let (mut set_a, codes_a) = RecoveryCodeSet::generate(4)?;
    let (set_b, codes_b) = RecoveryCodeSet::generate(4)?;
    assert_eq!(codes_a.len(), 4);
    assert_eq!(codes_b.len(), 4);

    // Distinct OS CSPRNG seeds must produce distinct code sets.
    assert_ne!(codes_a[0].expose_secret(), codes_b[0].expose_secret());

    // Salted hashes only — Debug output must never leak plaintext recovery codes.
    let dbg_a = format!("{set_a:?}");
    let dbg_b = format!("{set_b:?}");
    assert!(dbg_a.contains(REDACTED_PLACEHOLDER));
    assert!(dbg_b.contains(REDACTED_PLACEHOLDER));
    for code in codes_a.iter().chain(codes_b.iter()) {
        assert!(!dbg_a.contains(code.expose_secret()));
        assert!(!dbg_b.contains(code.expose_secret()));
    }

    // One-time burn and replay rejection preserved.
    assert!(set_a.redeem(codes_a[0].expose_secret()));
    assert!(!set_a.redeem(codes_a[0].expose_secret()));
    assert_eq!(set_a.remaining_count(), 3);
    assert_eq!(set_a.used_count(), 1);
    Ok(())
}

#[test]
fn recovery_code_generate_with_failing_entropy_fails_closed() {
    struct FailingEntropySource;

    impl EntropySource for FailingEntropySource {
        fn fill_bytes(&self, dest: &mut [u8]) -> Result<()> {
            Err(ForgeError::new(
                ERR_OS_ENTROPY_FAILED,
                "injected OS CSPRNG failure for recovery code test",
            )
            .with_context(format!("requested {} byte(s)", dest.len())))
        }
    }

    let res = RecoveryCodeSet::generate_with_entropy(6, &FailingEntropySource);
    assert!(res.is_err());
    if let Err(err) = res {
        assert_eq!(err.code(), ERR_OS_ENTROPY_FAILED);
    }
}
