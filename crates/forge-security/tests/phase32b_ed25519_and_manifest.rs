//! Phase 32B integration tests for pure-safe RFC 8032 Ed25519 and detached
//! [`SignedManifest`] authentication in `forge-security`.

use forge_foundation::ForgeError;
use forge_security::{
    ED25519_PUBLIC_KEY_LEN, ED25519_SIGNATURE_LEN, ERR_SECURITY_INVALID_ED25519_KEY,
    ERR_SECURITY_INVALID_ED25519_SIGNATURE, ERR_SECURITY_INVALID_MANIFEST, Ed25519Signature,
    Ed25519SigningKey, Ed25519VerifyingKey, REDACTED_PLACEHOLDER,
    SIGNED_MANIFEST_ALGORITHM_ED25519, SIGNED_MANIFEST_DOMAIN_V1, SecurityError, SignedManifest,
    decode_hex, encode_hex_lower, sha256_hex, sign_manifest, verify_manifest,
};

fn decode_fixed<const N: usize>(hex: &str) -> Result<[u8; N], SecurityError> {
    let raw = decode_hex(hex)?;
    raw.try_into()
        .map_err(|_| ForgeError::new(ERR_SECURITY_INVALID_ED25519_KEY, "unexpected hex length"))
}

#[test]
fn rfc_8032_section_7_1_vectors_1_through_4_exact_byte_match() -> Result<(), SecurityError> {
    let cases: &[(&str, &str, &str, &str, &str)] = &[
        (
            "RFC 8032 §7.1 TEST 1",
            "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
            "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
            "",
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
        ),
        (
            "RFC 8032 §7.1 TEST 2",
            "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
            "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
            "72",
            "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
        ),
        (
            "RFC 8032 §7.1 TEST 3",
            "c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7",
            "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025",
            "af82",
            "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a",
        ),
        (
            "RFC 8032 §7.1 TEST 4 (SHA(abc))",
            "833fe62409237b9d62ec77587520911e9a759cec1d19755b7da901b96dca3d42",
            "ec172b93ad5e563bf4932c70e1245034c35467ef2efd4d64ebf819683467e2bf",
            "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f",
            "dc2a4459e7369633a52b1bf277839a00201009a3efbf3ecb69bea2186c26b58909351fc9ac90b3ecfdfbc7c66431e0303dca179c138ac17ad9bef1177331a704",
        ),
    ];

    for &(label, sk_hex, pk_hex, msg_hex, sig_hex) in cases {
        let seed = decode_fixed::<32>(sk_hex)?;
        let expected_pk = decode_fixed::<ED25519_PUBLIC_KEY_LEN>(pk_hex)?;
        let message = decode_hex(msg_hex)?;
        let expected_sig = decode_fixed::<ED25519_SIGNATURE_LEN>(sig_hex)?;

        let signing_key = Ed25519SigningKey::from_seed(seed);
        let verifying_key = signing_key.verifying_key();
        assert_eq!(verifying_key.to_bytes(), expected_pk, "{label} pk");

        let signature = signing_key.sign(&message);
        assert_eq!(signature.to_bytes(), expected_sig, "{label} sig bytes");
        assert_eq!(
            encode_hex_lower(signature.as_bytes()),
            sig_hex,
            "{label} sig hex"
        );

        let parsed_vk = Ed25519VerifyingKey::from_bytes(expected_pk)?;
        parsed_vk.verify(&message, &signature)?;

        // Signing is strictly deterministic for identical (seed, message).
        assert_eq!(signing_key.sign(&message), signature);
    }

    Ok(())
}

#[test]
fn ed25519_rejects_tampering_wrong_keys_non_canonical_s_and_small_order_points()
-> Result<(), SecurityError> {
    let sk_a = Ed25519SigningKey::generate()?;
    let sk_b = Ed25519SigningKey::generate()?;
    let vk_a = sk_a.verifying_key();
    let vk_b = sk_b.verifying_key();

    assert_ne!(vk_a, vk_b);

    // Private signing key Debug must redact seed material.
    let debug_str = format!("{sk_a:?}");
    assert!(debug_str.contains(REDACTED_PLACEHOLDER));

    let msg = b"forge-phase32b-ed25519-message";
    let sig = sk_a.sign(msg);
    vk_a.verify(msg, &sig)?;

    // 1. Tampered message rejected.
    let err = vk_a.verify(b"forge-phase32b-ed25519-messagE", &sig);
    assert!(err.is_err());
    if let Err(e) = err {
        assert_eq!(e.code(), ERR_SECURITY_INVALID_ED25519_SIGNATURE);
    }

    // 2. Wrong verifying key rejected.
    assert!(vk_b.verify(msg, &sig).is_err());

    // 3. Bit flip in R rejected.
    let mut bad_r = sig.to_bytes();
    bad_r[0] ^= 0x01;
    assert!(
        vk_a.verify(msg, &Ed25519Signature::from_bytes(bad_r))
            .is_err()
    );

    // 4. Bit flip in S rejected.
    let mut bad_s = sig.to_bytes();
    bad_s[32] ^= 0x01;
    assert!(
        vk_a.verify(msg, &Ed25519Signature::from_bytes(bad_s))
            .is_err()
    );

    // 5. Non-canonical S == L rejected.
    let mut s_eq_l = sig.to_bytes();
    let order_l_le: [u8; 32] = [
        0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde,
        0x14, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x10,
    ];
    s_eq_l[32..].copy_from_slice(&order_l_le);
    let non_canon_err = vk_a.verify(msg, &Ed25519Signature::from_bytes(s_eq_l));
    assert!(non_canon_err.is_err());
    if let Err(e) = non_canon_err {
        assert_eq!(e.code(), ERR_SECURITY_INVALID_ED25519_SIGNATURE);
    }

    // 6. Small-order R (identity point) rejected even with valid S.
    let mut small_r = sig.to_bytes();
    small_r[..32].fill(0);
    small_r[0] = 1; // Identity (0, 1)
    assert!(
        vk_a.verify(msg, &Ed25519Signature::from_bytes(small_r))
            .is_err()
    );

    // 7. Small-order public keys & non-canonical y >= p rejected on key parse.
    let bad_pks: &[[u8; 32]] = &[
        // Identity (0, 1)
        [
            1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0, 0, 0,
        ],
        // Order-2 point (0, p - 1)
        [
            0xec, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xff, 0xff, 0x7f,
        ],
        // Non-canonical negative zero (0, 1) with sign bit = 1
        [
            1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0, 0, 0x80,
        ],
        // Non-canonical y == 2^255 - 1 >= p
        [0xff; 32],
    ];
    for bad in bad_pks {
        let res = Ed25519VerifyingKey::from_bytes(*bad);
        assert!(res.is_err());
        if let Err(e) = res {
            assert_eq!(e.code(), ERR_SECURITY_INVALID_ED25519_KEY);
        }
    }

    Ok(())
}

#[test]
fn signed_manifest_domain_separation_and_integrity_verification() -> Result<(), SecurityError> {
    let sk = Ed25519SigningKey::generate()?;
    let vk = sk.verifying_key();
    let payload = b"{\"artifact\":\"forge-runtime.bin\",\"version\":\"0.1.0\"}";

    let manifest = sign_manifest(&sk, "build-signer-v1", payload)?;
    assert_eq!(manifest.key_id, "build-signer-v1");
    assert_eq!(manifest.algorithm, SIGNED_MANIFEST_ALGORITHM_ED25519);
    assert_eq!(manifest.payload_sha256_hex, sha256_hex(payload));
    assert!(
        SignedManifest::canonical_signing_message(
            &manifest.key_id,
            &manifest.algorithm,
            &manifest.payload_sha256_hex
        )
        .starts_with(SIGNED_MANIFEST_DOMAIN_V1)
    );

    verify_manifest(&vk, payload, &manifest)?;

    // Reject control characters / newline injection in key_id.
    assert!(sign_manifest(&sk, "bad\nkey", payload).is_err());
    assert!(sign_manifest(&sk, "   ", payload).is_err());

    // Reject payload tampering.
    let err = verify_manifest(&vk, b"modified-payload", &manifest);
    assert!(err.is_err());
    if let Err(e) = err {
        assert_eq!(e.code(), ERR_SECURITY_INVALID_MANIFEST);
    }

    // Reject manifest field tampering (key_id, algorithm, padded signature).
    let mut bad_kid = manifest.clone();
    bad_kid.key_id = "build-signer-v2".to_owned();
    assert!(verify_manifest(&vk, payload, &bad_kid).is_err());

    let mut bad_alg = manifest.clone();
    bad_alg.algorithm = "HS256".to_owned();
    assert!(verify_manifest(&vk, payload, &bad_alg).is_err());

    let mut padded_sig = manifest.clone();
    padded_sig.signature_base64url.push('=');
    assert!(verify_manifest(&vk, payload, &padded_sig).is_err());

    Ok(())
}
