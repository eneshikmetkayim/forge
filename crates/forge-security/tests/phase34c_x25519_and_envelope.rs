//! Phase 34C integration tests for RFC 7748 X25519 key agreement and
//! [`HybridEnvelope`] authenticated encryption in `forge-security`.

use forge_foundation::ForgeError;
use forge_security::{
    ERR_SECURITY_AUTHENTICATION_FAILED, ERR_SECURITY_INVALID_ENVELOPE,
    ERR_SECURITY_INVALID_X25519_KEY, ERR_SECURITY_LOW_ORDER_POINT, HYBRID_ENVELOPE_MIN_LEN,
    HYBRID_ENVELOPE_VERSION_V1, HybridEnvelope, REDACTED_PLACEHOLDER, SecurityError,
    X25519_BASEPOINT, X25519_KEY_LEN, X25519PublicKey, X25519SecretKey, decode_hex,
    encode_hex_lower, x25519,
};

fn decode_32(hex: &str) -> Result<[u8; 32], SecurityError> {
    let raw = decode_hex(hex)?;
    raw.try_into()
        .map_err(|_| ForgeError::new(ERR_SECURITY_INVALID_X25519_KEY, "expected 32-byte hex"))
}

#[test]
fn rfc_7748_section_5_2_all_test_vectors_match_byte_for_byte() -> Result<(), SecurityError> {
    // RFC 7748 §5.2 Vector 1
    let k1 = decode_32("a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4")?;
    let u1 = decode_32("e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c")?;
    assert_eq!(
        encode_hex_lower(&x25519(&k1, &u1)),
        "c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552"
    );

    // High bit (bit 255) of u-coordinate MUST be ignored per RFC 7748 §5.
    let mut u1_high_bit = u1;
    u1_high_bit[31] |= 0x80;
    assert_eq!(x25519(&k1, &u1_high_bit), x25519(&k1, &u1));

    // RFC 7748 §5.2 Vector 2
    let k2 = decode_32("4b66e9d4d1b4673c5ad22691957d6af5c11b6421e0ea01d42ca4169e7918ba0d")?;
    let u2 = decode_32("e5210f12786811d3f4b7959d0538ae2c31dbe7106fc03c3efc4cd549c715a493")?;
    assert_eq!(
        encode_hex_lower(&x25519(&k2, &u2)),
        "95cbde9476e8907d7aade45cb4b873f88b595a68799fa152e6f8f7647aac7957"
    );

    // RFC 7748 §5.2 Iterated Vector (1 and 1,000 iterations)
    let mut k = X25519_BASEPOINT;
    let mut u = X25519_BASEPOINT;
    for step in 1..=1_000_u32 {
        let next = x25519(&k, &u);
        u = k;
        k = next;
        if step == 1 {
            assert_eq!(
                encode_hex_lower(&k),
                "422c8e7a6227d7bca1350b3e2bb7279f7897b87bb6854b783c60e80311ae3079"
            );
        }
    }
    assert_eq!(
        encode_hex_lower(&k),
        "684cf59ba83309552800ef566f2f4d3c1c3887c49360e3875f2eb94d99532c51"
    );
    Ok(())
}

#[test]
fn rfc_7748_section_6_1_alice_bob_dh_and_low_order_rejection() -> Result<(), SecurityError> {
    let alice_secret = X25519SecretKey::from_bytes(decode_32(
        "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a",
    )?);
    let bob_secret = X25519SecretKey::from_bytes(decode_32(
        "5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb",
    )?);

    let alice_public = alice_secret.public_key();
    let bob_public = bob_secret.public_key();
    assert_eq!(
        encode_hex_lower(alice_public.as_bytes()),
        "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a"
    );
    assert_eq!(
        encode_hex_lower(bob_public.as_bytes()),
        "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f"
    );

    let shared_ab = alice_secret.diffie_hellman(&bob_public)?;
    let shared_ba = bob_secret.diffie_hellman(&alice_public)?;
    assert!(shared_ab.ct_eq(&shared_ba));
    assert_eq!(
        encode_hex_lower(shared_ab.as_bytes()),
        "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742"
    );

    // Redacted formatting invariants
    assert_eq!(format!("{alice_secret:?}"), REDACTED_PLACEHOLDER);
    assert_eq!(format!("{alice_secret}"), REDACTED_PLACEHOLDER);
    assert_eq!(format!("{shared_ab:?}"), REDACTED_PLACEHOLDER);
    assert_eq!(format!("{shared_ab}"), REDACTED_PLACEHOLDER);

    // Non-canonical u >= p that maps to a low-order point (p = 2^255 - 19 ≡ 0 mod p)
    let low_order_points = [
        "0000000000000000000000000000000000000000000000000000000000000000",
        "0100000000000000000000000000000000000000000000000000000000000000",
        "e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800",
        "5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157",
        "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    ];
    for hex in low_order_points {
        let low_public = X25519PublicKey::from_bytes(decode_32(hex)?);
        let err = alice_secret.diffie_hellman(&low_public);
        assert!(
            matches!(err, Err(ref e) if e.code() == ERR_SECURITY_LOW_ORDER_POINT),
            "expected ERR_SECURITY_LOW_ORDER_POINT for {hex}"
        );
    }

    // Wrong slice lengths rejected cleanly
    assert!(matches!(
        X25519SecretKey::from_slice(&[0_u8; 31]),
        Err(err) if err.code() == ERR_SECURITY_INVALID_X25519_KEY
    ));
    assert!(matches!(
        X25519PublicKey::from_slice(&[0_u8; 33]),
        Err(err) if err.code() == ERR_SECURITY_INVALID_X25519_KEY
    ));
    Ok(())
}

#[test]
fn hybrid_envelope_seals_opens_and_rejects_every_tampering_vector() -> Result<(), SecurityError> {
    let recipient_secret = X25519SecretKey::generate()?;
    let recipient_public = recipient_secret.public_key();
    let other_secret = X25519SecretKey::generate()?;

    let aad = b"service=forge-vault;tenant=acme;version=1";
    for payload_len in [0_usize, 1, 31, 32, 33, 512] {
        let plaintext: Vec<u8> = (0..payload_len)
            .map(|i| u8::try_from((i * 17 + 3) & 0xff).unwrap_or(0))
            .collect();
        let env1 = HybridEnvelope::seal_for_recipient(&recipient_public, &plaintext, aad)?;
        let env2 = HybridEnvelope::seal_for_recipient(&recipient_public, &plaintext, aad)?;

        // Ephemeral keypair and nonce are freshly generated per seal.
        assert_eq!(env1.version(), HYBRID_ENVELOPE_VERSION_V1);
        assert_ne!(env1.ephemeral_public_key(), env2.ephemeral_public_key());
        assert_ne!(env1.nonce(), env2.nonce());

        let wire = env1.to_bytes();
        let parsed = HybridEnvelope::from_bytes(&wire)?;
        assert_eq!(parsed, env1);

        let opened = HybridEnvelope::open_for_recipient(&recipient_secret, &parsed, aad)?;
        assert_eq!(opened.as_slice(), plaintext.as_slice());
    }

    let env = HybridEnvelope::seal_for_recipient(&recipient_public, b"confidential-doc", aad)?;
    let wire = env.to_bytes();

    // Wrong recipient rejected
    assert!(matches!(
        HybridEnvelope::open_for_recipient(&other_secret, &env, aad),
        Err(err) if err.code() == ERR_SECURITY_AUTHENTICATION_FAILED
    ));

    // Wrong AAD rejected
    assert!(matches!(
        HybridEnvelope::open_for_recipient(
            &recipient_secret,
            &env,
            b"service=forge-vault;tenant=other"
        ),
        Err(err) if err.code() == ERR_SECURITY_AUTHENTICATION_FAILED
    ));

    // Tampered ephemeral public key rejected
    let mut bad_ephem = wire.clone();
    bad_ephem[1] ^= 0x01;
    let bad_ephem_env = HybridEnvelope::from_bytes(&bad_ephem)?;
    assert!(matches!(
        HybridEnvelope::open_for_recipient(&recipient_secret, &bad_ephem_env, aad),
        Err(err) if err.code() == ERR_SECURITY_AUTHENTICATION_FAILED
    ));

    // Tampered nonce rejected
    let mut bad_nonce = wire.clone();
    bad_nonce[1 + X25519_KEY_LEN] ^= 0x80;
    let bad_nonce_env = HybridEnvelope::from_bytes(&bad_nonce)?;
    assert!(matches!(
        HybridEnvelope::open_for_recipient(&recipient_secret, &bad_nonce_env, aad),
        Err(err) if err.code() == ERR_SECURITY_AUTHENTICATION_FAILED
    ));

    // Tampered version byte rejected at wire decode
    let mut bad_ver = wire.clone();
    bad_ver[0] = 0x02;
    assert!(matches!(
        HybridEnvelope::from_bytes(&bad_ver),
        Err(err) if err.code() == ERR_SECURITY_INVALID_ENVELOPE
    ));

    // Truncated wire bytes rejected
    assert!(matches!(
        HybridEnvelope::from_bytes(&wire[..HYBRID_ENVELOPE_MIN_LEN - 1]),
        Err(err) if err.code() == ERR_SECURITY_INVALID_ENVELOPE
    ));

    // Low-order recipient key rejected at seal time
    let low_order = X25519PublicKey::from_bytes([0_u8; X25519_KEY_LEN]);
    assert!(matches!(
        HybridEnvelope::seal_for_recipient(&low_order, b"secret", aad),
        Err(err) if err.code() == ERR_SECURITY_LOW_ORDER_POINT
    ));
    Ok(())
}
