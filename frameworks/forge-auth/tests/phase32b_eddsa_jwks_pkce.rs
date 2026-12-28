//! Phase 32B integration tests for asymmetric Ed25519 (`EdDSA`) JWT signing,
//! zero-downtime `kid` rotation, RFC 7517 JWKS public-only export/import, and
//! RFC 7636 OAuth 2.0 PKCE in `forge-auth`.

use forge_auth::{
    AuthError, Claims, ERR_AUTH_INVALID_JWKS, ERR_AUTH_INVALID_KEY, ERR_AUTH_INVALID_PKCE,
    ERR_AUTH_PKCE_MISMATCH, ERR_AUTH_UNAUTHORIZED, EdDsaKeyRing, JWK_CRV_ED25519, JWK_KTY_OKP,
    JWK_USE_SIG, JWT_ALG_EDDSA, PKCE_VERIFIER_MAX_LEN, PKCE_VERIFIER_MIN_LEN, PkceChallenge,
    PkceMethod, TokenValidationConfig, compute_s256_challenge, decode_base64url, encode_base64url,
    verify_pkce, verify_pkce_s256,
};
use forge_security::{Ed25519SigningKey, REDACTED_PLACEHOLDER, hmac_sha256};

const NOW: u64 = 1_760_000_000;

#[test]
fn eddsa_zero_downtime_rotation_retirement_and_claims_enforcement() -> Result<(), AuthError> {
    let validation = TokenValidationConfig::new()
        .with_issuer("https://idp.forge.example")
        .with_audience("forge-gateway")
        .with_leeway_secs(10);
    let ring = EdDsaKeyRing::new().with_validation(validation.clone());

    let key_v1 = Ed25519SigningKey::generate()?;
    let key_v2 = Ed25519SigningKey::generate()?;
    let external_key = Ed25519SigningKey::generate()?;

    ring.add_signing_key("kid-v1", key_v1)?;
    ring.add_verifying_key("kid-ext", external_key.verifying_key())?;

    // Debug output must never leak signing key material.
    let dbg = format!("{ring:?}");
    assert!(dbg.contains(REDACTED_PLACEHOLDER));

    let claims = Claims::new("svc-orders", NOW + 600)
        .with_issuer("https://idp.forge.example")
        .with_audience("forge-gateway")
        .with_not_before(NOW - 5)
        .with_issued_at(NOW)
        .with_roles(["service", "writer"]);

    let token_v1 = ring.sign_jwt(&claims)?;
    let header_raw = decode_base64url(token_v1.split('.').next().unwrap_or(""))?;
    let header_json: serde_json::Value = serde_json::from_slice(&header_raw)
        .map_err(|err| AuthError::foundation(1299, "header decode failed").with_source(err))?;
    assert_eq!(header_json["alg"], JWT_ALG_EDDSA);
    assert_eq!(header_json["typ"], "JWT");
    assert_eq!(header_json["kid"], "kid-v1");

    // Rotate active signing key to kid-v2; overlap allows both kid-v1 and kid-v2.
    ring.add_signing_key("kid-v2", key_v2)?;
    assert_eq!(ring.active_kid().as_deref(), Some("kid-v2"));
    assert_eq!(ring.valid_key_ids(), vec!["kid-ext", "kid-v1", "kid-v2"]);

    let token_v2 = ring.sign_jwt(&claims)?;
    assert_eq!(ring.verify_jwt(&token_v1, NOW)?, claims);
    assert_eq!(ring.verify_jwt(&token_v2, NOW)?, claims);

    // Clock-skew bounds on exp, nbf, and future iat.
    // exp = NOW + 600, leeway = 10 -> valid at NOW + 609, expired at NOW + 610.
    assert!(ring.verify_jwt(&token_v2, NOW + 609).is_ok());
    let expired = ring.verify_jwt(&token_v2, NOW + 610);
    assert!(expired.is_err());
    if let Err(err) = expired {
        assert_eq!(err.code(), ERR_AUTH_UNAUTHORIZED);
    }

    // Future iat beyond leeway rejected.
    let future_iat_claims = Claims::new("svc-orders", NOW + 600)
        .with_issuer("https://idp.forge.example")
        .with_audience("forge-gateway")
        .with_issued_at(NOW + 25);
    let future_tok = ring.sign_jwt(&future_iat_claims)?;
    assert!(ring.verify_jwt(&future_tok, NOW).is_err());
    assert!(ring.verify_jwt(&future_tok, NOW + 15).is_ok());

    // Issuer and audience mismatch rejected.
    let wrong_aud = Claims::new("svc-orders", NOW + 600)
        .with_issuer("https://idp.forge.example")
        .with_audience("other-service");
    let wrong_aud_tok = ring.sign_jwt(&wrong_aud)?;
    assert!(ring.verify_jwt(&wrong_aud_tok, NOW).is_err());

    // Retire kid-v1: token_v1 immediately fails, token_v2 continues passing, re-add blocked.
    assert!(ring.retire_key("kid-v1")?);
    assert!(ring.is_retired("kid-v1"));
    assert!(ring.verify_jwt(&token_v1, NOW).is_err());
    assert!(ring.verify_jwt(&token_v2, NOW).is_ok());
    let readd = ring.add_verifying_key("kid-v1", external_key.verifying_key());
    assert!(readd.is_err());
    if let Err(err) = readd {
        assert_eq!(err.code(), ERR_AUTH_INVALID_KEY);
    }

    Ok(())
}

#[test]
fn eddsa_rejects_alg_none_and_hs256_algorithm_confusion() -> Result<(), AuthError> {
    let ring = EdDsaKeyRing::new();
    let sk = Ed25519SigningKey::generate()?;
    let pub_bytes = sk.verifying_key().to_bytes();
    ring.add_signing_key("k1", sk)?;

    let payload_b64 =
        encode_base64url(format!(r#"{{"sub":"attacker","exp":{}}}"#, NOW + 600).as_bytes());

    // Classic asymmetric-to-HMAC confusion: sign header+payload with HS256 using public key bytes!
    let hs256_header_b64 = encode_base64url(br#"{"alg":"HS256","typ":"JWT","kid":"k1"}"#);
    let signing_input = format!("{hs256_header_b64}.{payload_b64}");
    let hmac_tag = hmac_sha256(&pub_bytes, signing_input.as_bytes())?;
    let hs256_forged = format!("{signing_input}.{}", encode_base64url(&hmac_tag));
    assert!(ring.verify_jwt(&hs256_forged, NOW).is_err());

    // alg="none" and wrong/missing typ attacks.
    for bad_header in [
        r#"{"alg":"none","typ":"JWT","kid":"k1"}"#,
        r#"{"alg":"None","typ":"JWT","kid":"k1"}"#,
        r#"{"alg":"RS256","typ":"JWT","kid":"k1"}"#,
        r#"{"alg":"EdDSA","typ":"at+jwt","kid":"k1"}"#,
        r#"{"alg":"EdDSA","kid":"k1"}"#,
        r#"{"alg":"EdDSA","typ":"JWT"}"#,
    ] {
        let hdr_b64 = encode_base64url(bad_header.as_bytes());
        let forged = format!("{hdr_b64}.{payload_b64}.{}", encode_base64url(&[0_u8; 64]));
        assert!(
            ring.verify_jwt(&forged, NOW).is_err(),
            "expected rejection for header {bad_header}"
        );
    }

    Ok(())
}

#[test]
fn rfc_7517_jwks_public_only_export_and_verifier_only_import() -> Result<(), AuthError> {
    let issuer = EdDsaKeyRing::new();
    let k1 = Ed25519SigningKey::generate()?;
    let k2 = Ed25519SigningKey::generate()?;
    issuer.add_signing_key("alpha", k1)?;
    issuer.add_signing_key("beta", k2)?;

    let doc = issuer.to_jwks_document();
    assert_eq!(doc.keys.len(), 2);
    for jwk in &doc.keys {
        assert_eq!(jwk.kty, JWK_KTY_OKP);
        assert_eq!(jwk.crv, JWK_CRV_ED25519);
        assert_eq!(jwk.key_use, JWK_USE_SIG);
        assert_eq!(jwk.alg, JWT_ALG_EDDSA);
        assert_eq!(decode_base64url(&jwk.x)?.len(), 32);
    }

    let jwks_json = issuer.to_jwks_json()?;
    assert!(!jwks_json.contains("\"d\""));

    let verifier = EdDsaKeyRing::from_jwks_json(&jwks_json)?;
    assert_eq!(verifier.active_kid(), None);
    assert_eq!(verifier.valid_key_ids(), vec!["alpha", "beta"]);

    let claims = Claims::new("bob", NOW + 300).with_role("viewer");
    let token = issuer.sign_jwt(&claims)?;
    assert_eq!(verifier.verify_jwt(&token, NOW)?, claims);

    // Verifier-only ring imported from JWKS cannot sign tokens.
    let sign_err = verifier.sign_jwt(&claims);
    assert!(sign_err.is_err());
    if let Err(err) = sign_err {
        assert_eq!(err.code(), ERR_AUTH_INVALID_KEY);
    }

    // Reject JWKS with private key field "d", wrong curve, duplicate kid, or small-order x.
    let valid_x = &doc.keys[0].x;
    let bad_jwks_samples = [
        format!(
            r#"{{"keys":[{{"kty":"OKP","crv":"Ed25519","use":"sig","alg":"EdDSA","kid":"k1","x":"{valid_x}","d":"{valid_x}"}}]}}"#
        ),
        format!(
            r#"{{"keys":[{{"kty":"OKP","crv":"Ed448","use":"sig","alg":"EdDSA","kid":"k1","x":"{valid_x}"}}]}}"#
        ),
        format!(
            r#"{{"keys":[{{"kty":"OKP","crv":"Ed25519","use":"sig","alg":"EdDSA","kid":"dup","x":"{valid_x}"}},{{"kty":"OKP","crv":"Ed25519","use":"sig","alg":"EdDSA","kid":"dup","x":"{valid_x}"}}]}}"#
        ),
        format!(
            r#"{{"keys":[{{"kty":"OKP","crv":"Ed25519","use":"sig","alg":"EdDSA","kid":"bad","x":"{}"}}]}}"#,
            encode_base64url(&[
                1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                0, 0, 0, 0
            ])
        ),
    ];
    for sample in bad_jwks_samples {
        let res = EdDsaKeyRing::from_jwks_json(&sample);
        assert!(res.is_err(), "expected invalid JWKS rejection for {sample}");
        if let Err(err) = res {
            assert_eq!(err.code(), ERR_AUTH_INVALID_JWKS);
        }
    }

    Ok(())
}

#[test]
fn rfc_7636_pkce_appendix_b_generation_and_plain_policy() -> Result<(), AuthError> {
    // Official RFC 7636 Appendix B test vector.
    let rfc_verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    let rfc_challenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
    assert_eq!(compute_s256_challenge(rfc_verifier)?, rfc_challenge);
    verify_pkce_s256(rfc_verifier, rfc_challenge)?;

    // Generated PKCE challenges use OS CSPRNG, valid charset/length, and verify cleanly.
    let c1 = PkceChallenge::generate()?;
    let c2 = PkceChallenge::generate()?;
    assert_ne!(c1.expose_verifier(), c2.expose_verifier());
    assert_eq!(c1.method(), PkceMethod::S256);
    assert!((PKCE_VERIFIER_MIN_LEN..=PKCE_VERIFIER_MAX_LEN).contains(&c1.expose_verifier().len()));
    assert!(format!("{c1:?}").contains(REDACTED_PLACEHOLDER));
    verify_pkce_s256(c1.expose_verifier(), c1.challenge())?;

    // Wrong verifier returns ERR_AUTH_PKCE_MISMATCH.
    let mismatch = verify_pkce_s256(c2.expose_verifier(), c1.challenge());
    assert!(mismatch.is_err());
    if let Err(err) = mismatch {
        assert_eq!(err.code(), ERR_AUTH_PKCE_MISMATCH);
    }

    // Weak 'plain' rejected by default, allowed only with explicit opt-in.
    let plain_rejected = verify_pkce(rfc_verifier, rfc_verifier, PkceMethod::Plain, false);
    assert!(plain_rejected.is_err());
    if let Err(err) = plain_rejected {
        assert_eq!(err.code(), ERR_AUTH_INVALID_PKCE);
    }
    verify_pkce(rfc_verifier, rfc_verifier, PkceMethod::Plain, true)?;

    // Boundary lengths (43 and 128 valid; 42 and 129 rejected; non-unreserved chars rejected).
    let len_43 = format!("{}~._-", "A".repeat(39));
    let len_128 = "z".repeat(128);
    assert!(compute_s256_challenge(&len_43).is_ok());
    assert!(compute_s256_challenge(&len_128).is_ok());
    assert!(compute_s256_challenge(&"a".repeat(42)).is_err());
    assert!(compute_s256_challenge(&"a".repeat(129)).is_err());
    assert!(compute_s256_challenge(&format!("{} ", "a".repeat(43))).is_err());

    Ok(())
}
