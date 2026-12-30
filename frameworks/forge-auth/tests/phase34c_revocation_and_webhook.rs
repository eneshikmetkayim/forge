//! Phase 34C integration tests for [`TokenRevocationList`] and
//! [`WebhookSignatureVerifier`] in `forge-auth`.

use forge_auth::{
    AuthError, ERR_AUTH_INVALID_KEY, ERR_AUTH_INVALID_REVOCATION_CONFIG,
    ERR_AUTH_WEBHOOK_INVALID_HEADER, ERR_AUTH_WEBHOOK_INVALID_SIGNATURE,
    ERR_AUTH_WEBHOOK_TIMESTAMP_SKEW, TokenRevocationList, WebhookSignatureScheme,
    WebhookSignatureVerifier, sign_webhook_ed25519_v2, sign_webhook_hmac_v1,
};
use forge_security::{Ed25519SigningKey, REDACTED_PLACEHOLDER, SecretBytes};

#[test]
fn token_revocation_list_bounds_memory_evicts_earliest_expiry_and_is_thread_safe()
-> Result<(), AuthError> {
    let list = TokenRevocationList::new(3)?;
    list.revoke("jti-300", 1_300)?;
    list.revoke("jti-100", 1_100)?;
    list.revoke("jti-200", 1_200)?;
    assert_eq!(list.len(), 3);

    // Updating an existing jti extends expiry (never shortens) without evicting anything.
    list.revoke("jti-100", 1_050)?;
    assert!(list.is_revoked("jti-100", 1_099));
    assert!(!list.is_revoked("jti-100", 1_100));

    // Inserting 4th jti evicts "jti-100" (earliest expiry = 1_100).
    list.revoke("jti-400", 1_400)?;
    assert_eq!(list.len(), 3);
    assert!(!list.is_revoked("jti-100", 1_000));
    assert!(list.is_revoked("jti-200", 1_000));
    assert!(list.is_revoked("jti-300", 1_000));
    assert!(list.is_revoked("jti-400", 1_000));

    // Pruning at t = 1_250 removes jti-200 (exp 1_200) and keeps 300 & 400.
    assert_eq!(list.prune_expired(1_250), 1);
    assert_eq!(list.len(), 2);

    let stats = list.stats();
    assert_eq!(stats.max_entries, 3);
    assert_eq!(stats.stored_entries, 2);
    assert_eq!(stats.evicted_entries, 1);
    assert_eq!(stats.pruned_entries, 1);

    // Concurrent multi-threaded revocations maintain strict capacity invariant.
    let shared = TokenRevocationList::new(16)?;
    std::thread::scope(|scope| {
        for worker in 0..4_u64 {
            let handle_list = shared.clone();
            scope.spawn(move || {
                for i in 0..25_u64 {
                    let jti = format!("worker-{worker}-jti-{i}");
                    let _ = handle_list.revoke(jti, 10_000 + worker * 100 + i);
                    let _ = handle_list.is_revoked("worker-0-jti-0", 9_999);
                }
            });
        }
    });
    assert!(shared.len() <= 16);
    assert_eq!(shared.stats().total_revocations, 100);

    // Rejects invalid capacity & empty jti
    assert!(matches!(
        TokenRevocationList::new(0),
        Err(err) if err.code() == ERR_AUTH_INVALID_REVOCATION_CONFIG
    ));
    assert!(matches!(
        shared.revoke("", 20_000),
        Err(err) if err.code() == ERR_AUTH_INVALID_REVOCATION_CONFIG
    ));
    Ok(())
}

#[test]
fn webhook_verifier_supports_v1_hmac_v2_ed25519_rotation_and_replay_protection()
-> Result<(), AuthError> {
    let secret_v1 = SecretBytes::new(b"placeholder-webhook-secret-alpha".as_slice());
    let secret_v2 = SecretBytes::new(b"placeholder-webhook-secret-beta".as_slice());
    let ed_sk_1 = Ed25519SigningKey::generate()?;
    let ed_sk_2 = Ed25519SigningKey::generate()?;
    let payload = br#"{"id":"evt_34c","type":"order.completed","amount":4200}"#;
    let now = 1_700_000_500_u64;

    let mut verifier = WebhookSignatureVerifier::new_hmac(secret_v1.clone(), 120)?
        .with_ed25519_key(ed_sk_1.verifying_key());

    // 1. Active HMAC v1 verified at exact window boundaries (+/- 120s).
    let hdr_low = sign_webhook_hmac_v1(&secret_v1, now - 120, payload)?;
    let hdr_high = sign_webhook_hmac_v1(&secret_v1, now + 120, payload)?;
    let ok_low = verifier.verify(&hdr_low, payload, now)?;
    assert_eq!(ok_low.scheme, WebhookSignatureScheme::HmacSha256V1);
    assert!(!ok_low.used_previous_key);
    assert_eq!(ok_low.timestamp, now - 120);
    assert!(verifier.verify(&hdr_high, payload, now).is_ok());

    // 2. Stale replay (now - 121) and far-future (now + 121) rejected.
    let hdr_stale = sign_webhook_hmac_v1(&secret_v1, now - 121, payload)?;
    let hdr_future = sign_webhook_hmac_v1(&secret_v1, now + 121, payload)?;
    assert!(matches!(
        verifier.verify(&hdr_stale, payload, now),
        Err(err) if err.code() == ERR_AUTH_WEBHOOK_TIMESTAMP_SKEW
    ));
    assert!(matches!(
        verifier.verify(&hdr_future, payload, now),
        Err(err) if err.code() == ERR_AUTH_WEBHOOK_TIMESTAMP_SKEW
    ));

    // 3. Zero-downtime HMAC secret rotation accepts both active and previous, then drops previous.
    verifier.rotate_hmac_secret(secret_v2.clone())?;
    let hdr_old_sig = sign_webhook_hmac_v1(&secret_v1, now, payload)?;
    let hdr_new_sig = sign_webhook_hmac_v1(&secret_v2, now, payload)?;
    let res_old = verifier.verify(&hdr_old_sig, payload, now)?;
    assert!(res_old.used_previous_key);
    let res_new = verifier.verify(&hdr_new_sig, payload, now)?;
    assert!(!res_new.used_previous_key);

    verifier.clear_previous_hmac_secrets();
    assert!(matches!(
        verifier.verify(&hdr_old_sig, payload, now),
        Err(err) if err.code() == ERR_AUTH_WEBHOOK_INVALID_SIGNATURE
    ));
    assert!(verifier.verify(&hdr_new_sig, payload, now).is_ok());

    // 4. Ed25519 v2 signing & rotation.
    let ed_hdr_1 = sign_webhook_ed25519_v2(&ed_sk_1, now, payload);
    let res_ed_1 = verifier.verify(&ed_hdr_1, payload, now)?;
    assert_eq!(res_ed_1.scheme, WebhookSignatureScheme::Ed25519V2);
    assert!(!res_ed_1.used_previous_key);

    verifier.rotate_ed25519_key(ed_sk_2.verifying_key());
    let res_ed_prev = verifier.verify(&ed_hdr_1, payload, now)?;
    assert!(res_ed_prev.used_previous_key);

    let ed_hdr_2 = sign_webhook_ed25519_v2(&ed_sk_2, now, payload);
    let res_ed_active = verifier.verify(&ed_hdr_2, payload, now)?;
    assert!(!res_ed_active.used_previous_key);

    verifier.clear_previous_ed25519_keys();
    assert!(matches!(
        verifier.verify(&ed_hdr_1, payload, now),
        Err(err) if err.code() == ERR_AUTH_WEBHOOK_INVALID_SIGNATURE
    ));

    // 5. Malformed headers, tampered payload, empty secret, and redacted debug.
    for bad in [
        "",
        "v1=abcd",
        "t=1700000500",
        "t=1700000500,t=1700000500,v1=abcd",
        "t=notanumber,v1=abcd",
        "broken_segment",
    ] {
        assert!(
            matches!(
                verifier.verify(bad, payload, now),
                Err(err) if err.code() == ERR_AUTH_WEBHOOK_INVALID_HEADER
            ),
            "expected invalid header error for '{bad}'"
        );
    }

    assert!(matches!(
        verifier.verify(&hdr_new_sig, b"tampered-payload", now),
        Err(err) if err.code() == ERR_AUTH_WEBHOOK_INVALID_SIGNATURE
    ));

    assert!(matches!(
        WebhookSignatureVerifier::new_hmac(SecretBytes::new(Vec::new()), 60),
        Err(err) if err.code() == ERR_AUTH_INVALID_KEY
    ));

    let dbg = format!("{verifier:?}");
    assert!(dbg.contains(REDACTED_PLACEHOLDER));
    assert!(!dbg.contains("placeholder-webhook-secret"));
    Ok(())
}
