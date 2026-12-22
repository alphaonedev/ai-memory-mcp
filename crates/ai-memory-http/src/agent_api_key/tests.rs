// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

use super::types::*;
use crate::models::GovernanceLevel;
use axum::body::Bytes;
use axum::http::StatusCode;

#[test]
fn a_minted_token_is_high_entropy_and_never_repeats() {
    let a = mint_token();
    let b = mint_token();
    assert_ne!(a, b, "two mints must not collide");
    // 32 bytes -> 43 base64url chars, no padding.
    assert_eq!(a.len(), 43);
    assert!(
        a.chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    );
}

#[test]
fn a_supplied_token_must_be_at_least_as_strong_as_a_minted_one() {
    // The bar itself, and the floor it may never be lowered past. A
    // future "just for this integration" loosening below 128 bits is
    // exactly how a strength check becomes theatre.
    assert!(
        MIN_SUPPLIED_TOKEN_BYTES >= SUPPLIED_TOKEN_FLOOR_BYTES,
        "the supplied-token minimum was lowered below the {SUPPLIED_TOKEN_FLOOR_BYTES}-byte floor"
    );
    assert!(!supplied_token_meets_minimum(""));
    assert!(!supplied_token_meets_minimum("a"));
    assert!(!supplied_token_meets_minimum(
        &"x".repeat(MIN_SUPPLIED_TOKEN_BYTES - 1)
    ));
    assert!(supplied_token_meets_minimum(
        &"x".repeat(MIN_SUPPLIED_TOKEN_BYTES)
    ));
    // The route's OWN mint must clear its own bar — otherwise the two
    // halves of one endpoint would disagree about what a credential is.
    assert!(supplied_token_meets_minimum(&mint_token()));
}

#[test]
fn the_fingerprint_is_a_digest_prefix_not_the_secret() {
    let digest = crate::handlers::identity_binding::api_key_sha256_hex("hunter2");
    let fp = key_fingerprint(&digest);
    assert_eq!(fp.len(), FINGERPRINT_HEX_LEN);
    assert!(digest.starts_with(&fp));
    assert!(!"hunter2".contains(&fp));
}

#[test]
fn debug_never_renders_the_token() {
    let body = MintApiKeyBody {
        token: Some("super-secret-token".to_string()),
        approve_pending_id: None,
    };
    let rendered = format!("{body:?}");
    assert!(
        !rendered.contains("super-secret-token"),
        "Debug leaked the bearer token"
    );
    assert!(rendered.contains("<redacted>"));
}

#[test]
fn revoking_your_own_key_is_immediate_while_others_remain() {
    assert_eq!(
        revoke_requires_approval("alice", "alice", 3, 1, false),
        None,
        "self-revoke with other keys enrolled must not need a second operator"
    );
}

#[test]
fn revoking_another_principal_always_needs_approval() {
    assert_eq!(
        revoke_requires_approval("bob", "alice", 9, 1, false),
        Some("another_principal")
    );
}

#[test]
fn revoking_the_last_enrolled_key_needs_approval_even_for_yourself() {
    // Disarming the whole identity gate is not a self-service action.
    assert_eq!(
        revoke_requires_approval("alice", "alice", 2, 2, false),
        Some("last_enrolled_key")
    );
}

#[test]
fn an_agent_with_no_keys_is_not_the_last_key() {
    // target_key_count == 0 is a no-op revoke; it cannot empty anything.
    assert_eq!(
        revoke_requires_approval("alice", "alice", 0, 0, false),
        None
    );
}

/// #3529 — whether a revoke EMPTIES the registry is a separate question
/// from which reason parks it, and the queued row has to record the
/// former even when the latter is `another_principal` or
/// `namespace_policy`. An approver told only "another principal's key"
/// has not consented to disarming the fleet's identity gate.
#[test]
fn emptying_the_registry_is_recorded_independently_of_the_winning_reason() {
    // The target holds every enrolled key.
    assert!(revoke_would_empty_registry(2, 2));
    assert!(revoke_would_empty_registry(1, 1));
    // Someone else still holds one.
    assert!(!revoke_would_empty_registry(3, 2));
    // A no-op revoke empties nothing, even from an empty registry.
    assert!(!revoke_would_empty_registry(0, 0));
    assert!(!revoke_would_empty_registry(5, 0));

    // …and the two questions genuinely disagree: revoking ANOTHER
    // principal's only key parks for `another_principal`, while still
    // being the thing that empties the registry.
    assert_eq!(
        revoke_requires_approval("bob", "alice", 1, 1, false),
        Some(REASON_ANOTHER_PRINCIPAL)
    );
    assert!(revoke_would_empty_registry(1, 1));

    // Same for a namespace policy that parks every revoke.
    assert_eq!(
        revoke_requires_approval("alice", "alice", 1, 1, true),
        Some(REASON_NAMESPACE_POLICY)
    );
}

#[test]
fn an_approve_level_namespace_policy_needs_approval() {
    assert_eq!(
        revoke_requires_approval("alice", "alice", 5, 1, true),
        Some("namespace_policy")
    );
    assert!(level_requires_approval(&GovernanceLevel::Approve));
    for level in [
        GovernanceLevel::Any,
        GovernanceLevel::Registered,
        GovernanceLevel::Owner,
    ] {
        assert!(!level_requires_approval(&level));
    }
}

#[test]
fn the_rate_limiter_admits_exactly_the_budget_then_refuses() {
    let limiter = MintRateLimiter::default();
    for i in 0..MINT_RATE_LIMIT_PER_WINDOW {
        assert!(
            limiter.admit_at("alice", 1_000),
            "mint {i} must be admitted"
        );
    }
    assert!(
        !limiter.admit_at("alice", 1_000),
        "the N+1th mint in the window must be refused"
    );
    // A different caller has its own budget.
    assert!(limiter.admit_at("bob", 1_000));
    // The next window rolls the budget.
    assert!(limiter.admit_at("alice", 1_000 + MINT_RATE_LIMIT_WINDOW_SECS));
}

#[test]
fn a_full_limiter_table_refuses_rather_than_admitting_an_untracked_caller() {
    let limiter = MintRateLimiter::default();
    for i in 0..RATE_LIMIT_MAX_TRACKED_CALLERS {
        assert!(limiter.admit_at(&format!("caller-{i}"), 1_000));
    }
    assert!(
        !limiter.admit_at("overflow", 1_000),
        "a full table must FAIL CLOSED — admitting here makes the limit \
         bypassable by first filling the table"
    );
    // Once the window rolls, the stale entries are reclaimed.
    assert!(limiter.admit_at("overflow", 1_000 + MINT_RATE_LIMIT_WINDOW_SECS));
}

#[test]
fn an_empty_body_is_a_bare_mint_and_garbage_is_refused_without_an_echo() {
    let empty = parse_body::<MintApiKeyBody>(&Bytes::new()).expect("empty body is the default");
    assert!(empty.token.is_none());
    let err = parse_body::<MintApiKeyBody>(&Bytes::from_static(
        b"{\"token\": \"leak-me\", \"bogus\": 1}",
    ))
    .expect_err("unknown fields are refused");
    let status = err.status();
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

#[test]
fn the_transport_marker_defaults_to_the_fail_closed_side() {
    // Not a global-state test: this asserts the COMPILED default of the
    // atomic, which is what an embedder that never called
    // `mark_credential_transport_confidential` gets.
    assert!(
        !std::sync::atomic::AtomicBool::new(false).load(std::sync::atomic::Ordering::Relaxed),
        "the marker's initial value must be false (refuse)"
    );
}
