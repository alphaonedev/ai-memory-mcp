// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Pure unit tests for capability tokens, caveat chains, and issuer resolution.

use std::collections::BTreeMap;

use ed25519_dalek::SigningKey;

use super::*;

pub(super) fn signing_key(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}

pub(super) fn cfg_with(
    issuer: &str,
    key: &SigningKey,
    secret: &[u8],
    max_op: OpLevel,
) -> CapabilityConfig {
    let mut issuers = BTreeMap::new();
    issuers.insert(
        issuer.to_string(),
        IssuerConfig {
            pubkey: key.verifying_key(),
            root_secret: secret.to_vec(),
            max_op,
            namespace_prefix: None,
        },
    );
    CapabilityConfig {
        enabled: true,
        issuers,
    }
}

pub(super) fn req(action: &str, ns: &str, agent: &str, now: i64) -> CapRequest {
    CapRequest {
        action: action.to_string(),
        namespace: ns.to_string(),
        agent_id: agent.to_string(),
        now,
    }
}

pub(super) fn mint_fixture(
    caveats: Vec<Caveat>,
) -> (CapabilityToken, CapabilityConfig, Vec<u8>, SigningKey) {
    let key = signing_key(7);
    let secret = b"root-secret-xyz".to_vec();
    let tok = mint_with_secret(&key, &secret, "ai:issuer", "root-1", caveats).unwrap();
    let cfg = cfg_with("ai:issuer", &key, &secret, OpLevel::Admin);
    (tok, cfg, secret, key)
}

#[test]
fn op_level_of_is_fail_closed_high() {
    assert_eq!(op_level_of("Store"), OpLevel::Write);
    assert_eq!(op_level_of("Promote"), OpLevel::Write);
    assert_eq!(op_level_of("Delete"), OpLevel::Write);
    assert_eq!(op_level_of("Reflect"), OpLevel::Read);
    // Unknown + ns-admin => Admin (fail-closed high).
    assert_eq!(op_level_of("SomethingBrandNew"), OpLevel::Admin);
    assert_eq!(op_level_of("namespace-admin"), OpLevel::Admin);
    assert_eq!(op_level_of(""), OpLevel::Admin);
}

#[test]
fn op_level_total_order() {
    assert!(OpLevel::None < OpLevel::Read);
    assert!(OpLevel::Read < OpLevel::Write);
    assert!(OpLevel::Write < OpLevel::Admin);
}

#[test]
fn canonical_cbor_round_trip_and_base64url_no_pad() {
    let (tok, _, _, _) = mint_fixture(vec![Caveat::ExpiresAt(9_999_999_999)]);
    let wire = tok.to_wire().unwrap();
    assert!(wire.starts_with(TOKEN_PREFIX));
    let b64 = wire.strip_prefix(TOKEN_PREFIX).unwrap();
    // no padding
    assert!(!b64.contains('='));
    let back = CapabilityToken::from_wire(&wire).unwrap();
    assert_eq!(tok, back);
}

#[test]
fn from_wire_rejects_bad_prefix_and_garbage() {
    assert_eq!(
        CapabilityToken::from_wire("nope"),
        Err(CapReject::Malformed)
    );
    assert_eq!(
        CapabilityToken::from_wire("cap1:!!!not-base64"),
        Err(CapReject::Malformed)
    );
}

#[test]
fn verify_happy_path() {
    let (tok, cfg, _, _) = mint_fixture(vec![
        Caveat::NamespacePrefix("team".to_string()),
        Caveat::OpCeiling(OpLevel::Write),
        Caveat::ExpiresAt(9_999_999_999),
    ]);
    let g = verify(&tok, &cfg, &req("Store", "team/proj", "ai:a", 100)).unwrap();
    assert_eq!(g.op_level, OpLevel::Write);
    assert_eq!(g.namespace_prefix, "team");
}

#[test]
fn attenuation_cannot_escalate_and_narrows() {
    let (tok, cfg, _, _) = mint_fixture(vec![
        Caveat::OpCeiling(OpLevel::Write),
        Caveat::ExpiresAt(9_999_999_999),
    ]);
    // Narrow to Read; a Write request must now fail.
    let narrowed = attenuate(&tok, Caveat::OpCeiling(OpLevel::Read)).unwrap();
    assert_eq!(
        verify(&narrowed, &cfg, &req("Store", "n", "a", 1)),
        Err(CapReject::Caveat("op_ceiling"))
    );
    // A Read request still works on the narrowed token.
    assert!(verify(&narrowed, &cfg, &req("Reflect", "n", "a", 1)).is_ok());
}

#[test]
fn forge_by_removing_a_caveat_breaks_the_chain() {
    let (tok, cfg, _, _) = mint_fixture(vec![Caveat::ExpiresAt(9_999_999_999)]);
    let narrowed = attenuate(&tok, Caveat::OpCeiling(OpLevel::Read)).unwrap();
    // Attacker tries to drop the narrowing caveat but keep the new tag.
    let mut forged = narrowed.clone();
    forged.ext_caveats.clear();
    assert_eq!(
        verify(&forged, &cfg, &req("Store", "n", "a", 1)),
        Err(CapReject::BadChain)
    );
}

#[test]
fn tamper_or_reorder_breaks_chain() {
    let (tok, cfg, _, _) = mint_fixture(vec![Caveat::ExpiresAt(9_999_999_999)]);
    let a = attenuate(&tok, Caveat::Action("Store".to_string())).unwrap();
    let b = attenuate(&a, Caveat::NamespacePrefix("x".to_string())).unwrap();
    // Reorder ext caveats but keep the final tag → chain mismatch.
    let mut reordered = b.clone();
    reordered.ext_caveats.reverse();
    assert_eq!(
        verify(&reordered, &cfg, &req("Store", "x", "a", 1)),
        Err(CapReject::BadChain)
    );
}

#[test]
fn forged_root_wrong_key_is_unknown_issuer_or_bad_sig() {
    let (tok, _, secret, _) = mint_fixture(vec![Caveat::ExpiresAt(9_999_999_999)]);
    // Config lists a DIFFERENT pubkey for the issuer but the same secret.
    let other = signing_key(9);
    let cfg = cfg_with("ai:issuer", &other, &secret, OpLevel::Admin);
    assert_eq!(
        verify(&tok, &cfg, &req("Store", "n", "a", 1)),
        Err(CapReject::BadRootSig)
    );
}

#[test]
fn unlisted_issuer_is_unknown_issuer() {
    let (tok, _, _, _) = mint_fixture(vec![Caveat::ExpiresAt(9_999_999_999)]);
    let empty = CapabilityConfig {
        enabled: true,
        issuers: BTreeMap::new(),
    };
    assert_eq!(
        verify(&tok, &empty, &req("Store", "n", "a", 1)),
        Err(CapReject::UnknownIssuer)
    );
}

#[test]
fn issuer_resolver_never_hits_registry_only_config() {
    // An arbitrary registered-agent-shaped key that is NOT in the config
    // must resolve to None (⇒ UnknownIssuer), proving the resolver is a
    // closed allowlist and never a registry fallthrough.
    let (_, cfg, _, _) = mint_fixture(vec![Caveat::ExpiresAt(1)]);
    assert!(resolve_capability_issuer_pubkey(&cfg, "ai:issuer").is_some());
    assert!(resolve_capability_issuer_pubkey(&cfg, "ai:some-random-registered-agent").is_none());
}

#[test]
fn wrong_secret_breaks_chain() {
    let (tok, _, _, key) = mint_fixture(vec![Caveat::ExpiresAt(9_999_999_999)]);
    let cfg = cfg_with("ai:issuer", &key, b"the-wrong-secret", OpLevel::Admin);
    assert_eq!(
        verify(&tok, &cfg, &req("Store", "n", "a", 1)),
        Err(CapReject::BadChain)
    );
}

#[test]
fn expired_and_not_yet_valid() {
    let (expired, cfg, _, _) = mint_fixture(vec![Caveat::ExpiresAt(100)]);
    assert_eq!(
        verify(&expired, &cfg, &req("Store", "n", "a", 101)),
        Err(CapReject::Expired)
    );
    let (future, cfg2, _, _) = mint_fixture(vec![Caveat::NotBefore(500), Caveat::ExpiresAt(9_999)]);
    assert_eq!(
        verify(&future, &cfg2, &req("Store", "n", "a", 100)),
        Err(CapReject::NotYetValid)
    );
}

#[test]
fn wrong_namespace_is_caveat_reject() {
    let (tok, cfg, _, _) = mint_fixture(vec![
        Caveat::NamespacePrefix("team".to_string()),
        Caveat::ExpiresAt(9_999_999_999),
    ]);
    assert_eq!(
        verify(&tok, &cfg, &req("Store", "other/x", "a", 1)),
        Err(CapReject::Caveat("namespace_prefix"))
    );
    // exact + descendant both accepted
    assert!(verify(&tok, &cfg, &req("Store", "team", "a", 1)).is_ok());
    assert!(verify(&tok, &cfg, &req("Store", "team/sub", "a", 1)).is_ok());
    // sibling-prefix (teamX) is NOT under "team"
    assert_eq!(
        verify(&tok, &cfg, &req("Store", "teamX", "a", 1)),
        Err(CapReject::Caveat("namespace_prefix"))
    );
}

#[test]
fn unsupported_version_fails_closed() {
    let (mut tok, cfg, _, _) = mint_fixture(vec![Caveat::ExpiresAt(9_999_999_999)]);
    tok.v = 2;
    assert_eq!(
        verify(&tok, &cfg, &req("Store", "n", "a", 1)),
        Err(CapReject::UnsupportedVersion)
    );
}

#[test]
fn issuer_ceiling_clamps_below_caveats() {
    // Caveat allows Admin, but the issuer max_op is Write → an Admin op
    // must be rejected (issuer ceiling), proving a token cannot exceed
    // the issuer ceiling even with a permissive caveat.
    let key = signing_key(7);
    let secret = b"s".to_vec();
    let tok = mint_with_secret(
        &key,
        &secret,
        "ai:issuer",
        "r",
        vec![Caveat::OpCeiling(OpLevel::Admin), Caveat::ExpiresAt(9_999)],
    )
    .unwrap();
    let cfg = cfg_with("ai:issuer", &key, &secret, OpLevel::Write);
    assert_eq!(
        verify(&tok, &cfg, &req("ns-admin-op", "n", "a", 1)),
        Err(CapReject::Caveat("issuer_ceiling"))
    );
    // Write op is fine under the Write ceiling.
    assert!(verify(&tok, &cfg, &req("Store", "n", "a", 1)).is_ok());
}

#[test]
fn agent_caveat_binds_principal() {
    let (tok, cfg, _, _) = mint_fixture(vec![
        Caveat::Agent("ai:alice".to_string()),
        Caveat::ExpiresAt(9_999_999_999),
    ]);
    assert!(verify(&tok, &cfg, &req("Store", "n", "ai:alice", 1)).is_ok());
    assert_eq!(
        verify(&tok, &cfg, &req("Store", "n", "ai:mallory", 1)),
        Err(CapReject::Caveat("agent"))
    );
}

#[test]
fn property_verify_accept_implies_request_subset_of_every_ancestor() {
    // A chain of ceilings None-narrowing; whenever verify accepts, the
    // request op must be <= EVERY OpCeiling in the chain.
    let (tok, cfg, _, _) = mint_fixture(vec![
        Caveat::OpCeiling(OpLevel::Admin),
        Caveat::ExpiresAt(9_999),
    ]);
    let t2 = attenuate(&tok, Caveat::OpCeiling(OpLevel::Write)).unwrap();
    let t3 = attenuate(&t2, Caveat::OpCeiling(OpLevel::Read)).unwrap();
    for action in ["Reflect", "Store", "Delete", "ns-admin"] {
        let res = verify(&t3, &cfg, &req(action, "n", "a", 1));
        if res.is_ok() {
            // accepted ⇒ op fits under the tightest ceiling (Read)
            assert!(
                op_level_of(action) <= OpLevel::Read,
                "action {action} leaked past Read"
            );
        }
    }
}

#[test]
fn parse_capabilities_toggle_matrix() {
    assert_eq!(parse_capabilities_toggle("on"), Some(true));
    assert_eq!(parse_capabilities_toggle("OFF"), Some(false));
    assert_eq!(parse_capabilities_toggle("maybe"), None);
}

#[test]
fn caveats_have_expiry_lint() {
    assert!(caveats_have_expiry(&[Caveat::ExpiresAt(1)]));
    assert!(!caveats_have_expiry(&[Caveat::Action("Store".into())]));
}

#[test]
fn token_debug_redacts_bearer_bytes() {
    let (tok, _, _, _) = mint_fixture(vec![Caveat::ExpiresAt(9_999_999_999)]);
    let rendered = format!("{tok:?}");
    // #6588 — the rendering is the thing under test: a failing check
    // must not echo it, because a regression puts bearer bytes in it.
    assert!(
        rendered.contains("<redacted>"),
        "Debug must carry the <redacted> marker"
    );
    assert!(
        !rendered.contains("root_sig: ["),
        "root_sig bytes must never render"
    );
    assert!(!rendered.contains("tag: ["), "tag bytes must never render");
}
