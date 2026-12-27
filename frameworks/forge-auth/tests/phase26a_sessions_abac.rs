//! Phase 26A integration tests for refresh-token family rotation with automatic
//! replay-breach family revocation and explicit-deny-wins ABAC authorization.

#![forbid(unsafe_code)]

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use forge_auth::{
    AbacEngine, AbacPolicy, AuthRejection, AuthzRequest, Condition, ERR_AUTH_REFRESH_TOKEN_INVALID,
    ERR_AUTH_SCOPE_ESCALATION, ERR_AUTH_TOKEN_REUSE_DETECTED, PolicyEffect, RefreshTokenStore,
    SessionConfig, decode_base64url,
};
use forge_foundation::{ERR_OS_ENTROPY_FAILED, EntropySource, ForgeError, OsEntropySource, Result};

#[test]
fn refresh_token_family_rotation_downscoping_and_escalation_rejection() -> Result<()> {
    let store = RefreshTokenStore::new(SessionConfig {
        idle_ttl_secs: 600,
        absolute_ttl_secs: 3_600,
        max_sessions_per_subject: 3,
    })?;

    let t0 = 1_750_000_000_u64;
    let issued =
        store.issue_family("alice", ["orders:read", "orders:write", "profile:read"], t0)?;
    assert_eq!(issued.subject(), "alice");
    assert_eq!(issued.generation(), 0);
    assert_eq!(issued.expires_at_secs(), t0 + 600);
    assert_eq!(issued.absolute_expires_at_secs(), t0 + 3_600);
    assert!(store.is_family_active(issued.family_id(), t0));

    // Store Debug must never leak plaintext tokens
    let store_dbg = format!("{store:?}");
    assert!(!store_dbg.contains(issued.expose_token()));

    // Attempting scope escalation is rejected without invalidating the active token
    let esc_err = store.rotate(
        issued.expose_token(),
        Some(&["orders:read".to_owned(), "admin:all".to_owned()]),
        t0 + 60,
    );
    assert!(esc_err.is_err());
    if let Err(err) = esc_err {
        assert_eq!(err.code(), ERR_AUTH_SCOPE_ESCALATION);
    }

    // Valid rotation with scope downscoping succeeds and preserves family_id
    let rot1 = store.rotate(
        issued.expose_token(),
        Some(&["orders:read".to_owned(), "profile:read".to_owned()]),
        t0 + 100,
    )?;
    assert_eq!(rot1.family_id(), issued.family_id());
    assert_eq!(rot1.generation(), 1);
    assert_ne!(rot1.expose_token(), issued.expose_token());
    assert_eq!(
        rot1.scopes(),
        &["orders:read".to_owned(), "profile:read".to_owned()]
    );

    // Cannot re-escalate back to dropped "orders:write" on next rotation
    let re_esc = store.rotate(
        rot1.expose_token(),
        Some(&["orders:read".to_owned(), "orders:write".to_owned()]),
        t0 + 200,
    );
    assert!(re_esc.is_err());
    if let Err(err) = re_esc {
        assert_eq!(err.code(), ERR_AUTH_SCOPE_ESCALATION);
    }

    // Inheriting current scopes via None succeeds
    let rot2 = store.rotate(rot1.expose_token(), None, t0 + 200)?;
    assert_eq!(rot2.family_id(), issued.family_id());
    assert_eq!(rot2.generation(), 2);
    assert_eq!(
        rot2.scopes(),
        &["orders:read".to_owned(), "profile:read".to_owned()]
    );
    Ok(())
}

#[test]
fn replay_of_rotated_token_revokes_entire_family_and_blocks_active_descendant() -> Result<()> {
    let store = RefreshTokenStore::new(SessionConfig {
        idle_ttl_secs: 300,
        absolute_ttl_secs: 1_800,
        max_sessions_per_subject: 5,
    })?;

    let t0 = 1_750_000_000_u64;
    let tok0 = store.issue_family("bob", ["api:read"], t0)?;
    let tok1 = store.rotate(tok0.expose_token(), None, t0 + 50)?;
    let tok2 = store.rotate(tok1.expose_token(), None, t0 + 100)?;
    assert!(store.is_family_active(tok0.family_id(), t0 + 100));
    assert_eq!(store.breach_events().len(), 0);

    // Attacker replays already-rotated tok0 -> BREACH!
    let breach_res = store.rotate(tok0.expose_token(), None, t0 + 150);
    assert!(breach_res.is_err());
    if let Err(err) = breach_res {
        assert_eq!(err.code(), ERR_AUTH_TOKEN_REUSE_DETECTED);
    }

    // Breach event recorded with exact metadata
    let events = store.breach_events();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].family_id, tok0.family_id());
    assert_eq!(events[0].subject, "bob");
    assert_eq!(events[0].detected_at_secs, t0 + 150);

    // Entire family is now revoked — legitimate client presenting active tok2 MUST be rejected!
    assert!(!store.is_family_active(tok0.family_id(), t0 + 151));
    let active_after_breach = store.rotate(tok2.expose_token(), None, t0 + 151);
    assert!(active_after_breach.is_err());
    if let Err(err) = active_after_breach {
        assert_eq!(err.code(), ERR_AUTH_REFRESH_TOKEN_INVALID);
    }
    Ok(())
}

#[test]
fn refresh_token_ttl_expiry_session_cap_and_subject_revocation() -> Result<()> {
    let store = RefreshTokenStore::new(SessionConfig {
        idle_ttl_secs: 100,
        absolute_ttl_secs: 250,
        max_sessions_per_subject: 2,
    })?;

    let t0 = 1_750_000_000_u64;

    // 1. Idle TTL expiry: exact boundary now >= expires_at rejected
    let idle_fam = store.issue_family("carol", ["read"], t0)?;
    let idle_err = store.rotate(idle_fam.expose_token(), None, t0 + 100);
    assert!(idle_err.is_err());
    if let Err(err) = idle_err {
        assert_eq!(err.code(), ERR_AUTH_REFRESH_TOKEN_INVALID);
    }

    // 2. Absolute TTL expiry even with continuous rotation inside idle window
    let abs_fam = store.issue_family("dave", ["read"], t0)?;
    let r1 = store.rotate(abs_fam.expose_token(), None, t0 + 90)?;
    let r2 = store.rotate(r1.expose_token(), None, t0 + 180)?;
    assert_eq!(r2.expires_at_secs(), t0 + 250); // clamped to absolute_expires_at_secs
    let r3 = store.rotate(r2.expose_token(), None, t0 + 249)?;
    let expired_abs = store.rotate(r3.expose_token(), None, t0 + 250);
    assert!(expired_abs.is_err());
    if let Err(err) = expired_abs {
        assert_eq!(err.code(), ERR_AUTH_REFRESH_TOKEN_INVALID);
    }

    // 3. max_sessions_per_subject = 2 evicts oldest active session on 3rd issuance
    let s1 = store.issue_family("erin", ["read"], t0 + 10)?;
    let s2 = store.issue_family("erin", ["read"], t0 + 20)?;
    assert_eq!(store.active_family_count("erin", t0 + 25), 2);
    let s3 = store.issue_family("erin", ["read"], t0 + 30)?;
    assert_eq!(store.active_family_count("erin", t0 + 35), 2);
    assert!(!store.is_family_active(s1.family_id(), t0 + 35));
    assert!(store.is_family_active(s2.family_id(), t0 + 35));
    assert!(store.is_family_active(s3.family_id(), t0 + 35));

    // 4. revoke_all_for_subject revokes erin without touching frank
    let frank = store.issue_family("frank", ["read"], t0 + 30)?;
    let revoked_count = store.revoke_all_for_subject("erin");
    assert_eq!(revoked_count, 2);
    assert_eq!(store.active_family_count("erin", t0 + 35), 0);
    assert!(store.rotate(s2.expose_token(), None, t0 + 40).is_err());
    assert!(store.rotate(s3.expose_token(), None, t0 + 40).is_err());
    assert!(store.rotate(frank.expose_token(), None, t0 + 40).is_ok());

    // 5. Explicit single family revocation
    let frank2 = store.issue_family("frank", ["read"], t0 + 45)?;
    assert!(store.revoke_family(frank2.family_id()));
    assert!(!store.revoke_family(frank2.family_id()));
    assert!(store.rotate(frank2.expose_token(), None, t0 + 46).is_err());
    Ok(())
}

fn build_test_abac_policies() -> (AbacPolicy, AbacPolicy, AbacPolicy) {
    let allow_tenant_owner = AbacPolicy::allow(
        "allow-owner-same-tenant",
        Condition::All(vec![
            Condition::ResourceTypeMatches("document".to_owned()),
            Condition::Any(vec![
                Condition::ActionMatches("read".to_owned()),
                Condition::ActionMatches("write".to_owned()),
            ]),
            Condition::TenantMatches,
            Condition::SubjectMatchesResourceOwner,
        ]),
    );

    let allow_tenant_auditor_read = AbacPolicy::allow(
        "allow-auditor-read-in-region",
        Condition::All(vec![
            Condition::ResourceTypeMatches("document".to_owned()),
            Condition::ActionMatches("read".to_owned()),
            Condition::HasRole("auditor".to_owned()),
            Condition::TenantMatches,
            Condition::EnvAttrIn {
                key: "region".to_owned(),
                allowed_values: vec!["eu-west".to_owned(), "us-east".to_owned()],
            },
        ]),
    );

    let deny_classified_without_mfa = AbacPolicy::deny(
        "deny-classified-no-mfa",
        Condition::All(vec![
            Condition::ResourceAttrEquals {
                key: "classification".to_owned(),
                value: "restricted".to_owned(),
            },
            Condition::Not(Box::new(Condition::EnvAttrIn {
                key: "mfa_verified".to_owned(),
                allowed_values: vec!["true".to_owned()],
            })),
        ]),
    )
    .with_description("restricted resources require MFA verification");

    (
        allow_tenant_owner,
        allow_tenant_auditor_read,
        deny_classified_without_mfa,
    )
}

#[test]
fn abac_engine_default_deny_tenant_isolation_and_owner_access() {
    let (allow_tenant_owner, allow_tenant_auditor_read, deny_classified_without_mfa) =
        build_test_abac_policies();

    let engine = AbacEngine::new()
        .with_policy(allow_tenant_owner)
        .with_policy(allow_tenant_auditor_read)
        .with_policy(deny_classified_without_mfa);

    // 1. Default-deny when no Allow matches
    let unmatched = AuthzRequest::new("guest", "delete", "document", "doc-1")
        .with_subject_attr("tenant_id", "t1")
        .with_resource_attr("tenant_id", "t1")
        .with_resource_attr("owner_id", "alice");
    let d_default = engine.evaluate(&unmatched);
    assert!(!d_default.allowed);
    assert_eq!(d_default.effect, PolicyEffect::Deny);
    assert_eq!(d_default.matched_policy_id, None);
    assert!(matches!(
        d_default.into_result(),
        Err(AuthRejection::Forbidden(_))
    ));

    // 2. Owner in same tenant allowed
    let owner_ok = AuthzRequest::new("alice", "write", "document", "doc-1")
        .with_subject_attr("tenant_id", "acme")
        .with_resource_attr("tenant_id", "acme")
        .with_resource_attr("owner_id", "alice");
    let d_owner = engine.evaluate(&owner_ok);
    assert!(d_owner.allowed);
    assert_eq!(d_owner.effect, PolicyEffect::Allow);
    assert_eq!(
        d_owner.matched_policy_id.as_deref(),
        Some("allow-owner-same-tenant")
    );
    assert!(d_owner.into_result().is_ok());

    // 3. Cross-tenant isolation blocks even if owner_id matches
    let cross_tenant = AuthzRequest::new("alice", "read", "document", "doc-2")
        .with_subject_attr("tenant_id", "acme")
        .with_resource_attr("tenant_id", "globex")
        .with_resource_attr("owner_id", "alice");
    let d_cross = engine.evaluate(&cross_tenant);
    assert!(!d_cross.allowed);
    assert_eq!(d_cross.matched_policy_id, None);

    // 4. Auditor in allowed region can read; outside region denied
    let auditor_eu = AuthzRequest::new("bob", "read", "document", "doc-1")
        .with_role("auditor")
        .with_subject_attr("tenant_id", "acme")
        .with_resource_attr("tenant_id", "acme")
        .with_env_attr("region", "eu-west");
    assert!(engine.evaluate(&auditor_eu).allowed);

    let auditor_ap = auditor_eu.with_env_attr("region", "ap-south");
    assert!(!engine.evaluate(&auditor_ap).allowed);
}

#[test]
fn abac_engine_explicit_deny_overrides_allow_regardless_of_order() {
    let (allow_tenant_owner, allow_tenant_auditor_read, deny_classified_without_mfa) =
        build_test_abac_policies();

    let engine_allow_first = AbacEngine::new()
        .with_policy(allow_tenant_owner.clone())
        .with_policy(allow_tenant_auditor_read.clone())
        .with_policy(deny_classified_without_mfa.clone());

    let engine_deny_first = AbacEngine::new()
        .with_policy(deny_classified_without_mfa)
        .with_policy(allow_tenant_owner)
        .with_policy(allow_tenant_auditor_read);

    // Explicit Deny ALWAYS overrides Allow regardless of rule order
    let restricted_no_mfa = AuthzRequest::new("alice", "read", "document", "doc-secret")
        .with_subject_attr("tenant_id", "acme")
        .with_resource_attr("tenant_id", "acme")
        .with_resource_attr("owner_id", "alice")
        .with_resource_attr("classification", "restricted")
        .with_env_attr("mfa_verified", "false");

    for engine in [&engine_allow_first, &engine_deny_first] {
        let decision = engine.evaluate(&restricted_no_mfa);
        assert!(!decision.allowed);
        assert_eq!(decision.effect, PolicyEffect::Deny);
        assert_eq!(
            decision.matched_policy_id.as_deref(),
            Some("deny-classified-no-mfa")
        );
        assert_eq!(
            decision.reason,
            "restricted resources require MFA verification"
        );
    }

    // With MFA verified, the explicit Deny no longer matches and Allow succeeds
    let restricted_with_mfa = restricted_no_mfa.with_env_attr("mfa_verified", "true");
    for engine in [&engine_allow_first, &engine_deny_first] {
        let decision = engine.evaluate(&restricted_with_mfa);
        assert!(decision.allowed);
        assert_eq!(decision.effect, PolicyEffect::Allow);
        assert_eq!(
            decision.matched_policy_id.as_deref(),
            Some("allow-owner-same-tenant")
        );
    }
}

#[test]
fn refresh_tokens_decode_to_at_least_256_bits_of_random_material() -> Result<()> {
    let store = RefreshTokenStore::new(SessionConfig {
        idle_ttl_secs: 600,
        absolute_ttl_secs: 3_600,
        max_sessions_per_subject: 5,
    })?;

    let t0 = 1_750_000_000_u64;
    let tok0 = store.issue_family("alice", ["read"], t0)?;
    let tok1 = store.rotate(tok0.expose_token(), None, t0 + 10)?;
    let tok2 = store.issue_family("alice", ["read"], t0 + 20)?;

    let mut decoded_tokens = Vec::new();
    for raw in [
        tok0.expose_token(),
        tok1.expose_token(),
        tok2.expose_token(),
    ] {
        let b64 = raw.strip_prefix("fgrt_").unwrap_or(raw);
        let decoded = decode_base64url(b64)?;
        assert!(
            decoded.len() >= 32,
            "expected >= 32 bytes (256 bits) of random material, got {}",
            decoded.len()
        );
        assert_eq!(decoded.len(), 32);
        assert_ne!(decoded.as_slice(), &[0_u8; 32]);
        decoded_tokens.push(decoded);
    }

    assert_ne!(decoded_tokens[0], decoded_tokens[1]);
    assert_ne!(decoded_tokens[0], decoded_tokens[2]);
    assert_ne!(decoded_tokens[1], decoded_tokens[2]);
    Ok(())
}

#[test]
fn refresh_token_store_fails_closed_on_entropy_error_without_corrupting_family() -> Result<()> {
    struct SwitchableEntropySource {
        should_fail: AtomicBool,
    }

    impl EntropySource for SwitchableEntropySource {
        fn fill_bytes(&self, dest: &mut [u8]) -> Result<()> {
            if self.should_fail.load(Ordering::SeqCst) {
                return Err(ForgeError::new(
                    ERR_OS_ENTROPY_FAILED,
                    "injected OS CSPRNG failure for refresh token test",
                )
                .with_context(format!("requested {} byte(s)", dest.len())));
            }
            OsEntropySource.fill_bytes(dest)
        }
    }

    let entropy = Arc::new(SwitchableEntropySource {
        should_fail: AtomicBool::new(true),
    });
    let store = RefreshTokenStore::new(SessionConfig {
        idle_ttl_secs: 600,
        absolute_ttl_secs: 3_600,
        max_sessions_per_subject: 1,
    })?
    .with_entropy_source(Arc::clone(&entropy));

    let t0 = 1_750_000_000_u64;

    // 1. issue_family fails closed when OS CSPRNG fails
    let failed_issue = store.issue_family("alice", ["read", "write"], t0);
    assert!(failed_issue.is_err());
    if let Err(err) = failed_issue {
        assert_eq!(err.code(), ERR_OS_ENTROPY_FAILED);
    }
    assert_eq!(store.active_family_count("alice", t0), 0);
    assert_eq!(store.breach_events().len(), 0);

    // 2. Enable entropy and issue a valid family
    entropy.should_fail.store(false, Ordering::SeqCst);
    let issued = store.issue_family("alice", ["read", "write"], t0)?;
    assert_eq!(store.active_family_count("alice", t0), 1);
    assert!(store.is_family_active(issued.family_id(), t0));

    // 3. Disable entropy: a second issue_family fails closed WITHOUT evicting existing family
    entropy.should_fail.store(true, Ordering::SeqCst);
    let failed_second_issue = store.issue_family("alice", ["read"], t0 + 10);
    assert!(failed_second_issue.is_err());
    if let Err(err) = failed_second_issue {
        assert_eq!(err.code(), ERR_OS_ENTROPY_FAILED);
    }
    assert_eq!(store.active_family_count("alice", t0 + 10), 1);
    assert!(store.is_family_active(issued.family_id(), t0 + 10));

    // 4. With entropy failing, rotate fails closed WITHOUT mutating or corrupting the active family
    let failed_rotate = store.rotate(issued.expose_token(), Some(&["read".to_owned()]), t0 + 20);
    assert!(failed_rotate.is_err());
    if let Err(err) = failed_rotate {
        assert_eq!(err.code(), ERR_OS_ENTROPY_FAILED);
    }
    assert!(store.is_family_active(issued.family_id(), t0 + 20));
    assert_eq!(store.breach_events().len(), 0);

    // 5. Re-enable entropy: presenting the original active token still rotates cleanly!
    entropy.should_fail.store(false, Ordering::SeqCst);
    let rotated = store.rotate(issued.expose_token(), Some(&["read".to_owned()]), t0 + 30)?;
    assert_eq!(rotated.family_id(), issued.family_id());
    assert_eq!(rotated.generation(), 1);
    assert_eq!(rotated.scopes(), &["read".to_owned()]);
    assert_eq!(store.breach_events().len(), 0);
    Ok(())
}
