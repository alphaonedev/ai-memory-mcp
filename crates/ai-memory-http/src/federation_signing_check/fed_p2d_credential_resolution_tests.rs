// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

// ---------------------------------------------------------------------------
// FED-P2d — receiver-side credential-path pubkey resolution
// ---------------------------------------------------------------------------
//
// Pins the surgical key-source swap in `resolve_peer_verifying_key`:
// when the trust bundle trusts the credential's issuer AND the
// credential binds to the claimed peer-id, the resolved key is the
// credential's subject key; on any bundle-empty / cred-absent /
// cred-invalid / wrong-subject condition the resolver falls through to
// the legacy per-peer path (which, with no on-disk enrolment in these
// isolated tests, yields `None`). The four-arm enforcement matrix in
// the verify functions is unchanged — these tests only exercise the
// key *source*.
use super::{resolve_peer_verifying_key, verify_credential_pubkey};
use crate::federation::identity::credential::CREDENTIAL_HEADER;
use crate::federation::identity::issuer::{FederationIssuer, IssuerConfig};
use crate::federation::identity::trust_bundle::TrustBundle;
use axum::http::{HeaderMap, HeaderValue};
use ed25519_dalek::SigningKey;

const TEST_ISSUER_ID: &str = "ca:test-issuer";
const TEST_TRUST_DOMAIN: &str = "test.federation.local";
const TEST_PEER_ID: &str = "host:peer-a";
const TEST_NOW_UNIX: i64 = 1_700_000_000;

fn fixed_signing_key(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}

fn test_issuer() -> FederationIssuer {
    FederationIssuer::new(
        fixed_signing_key(7),
        IssuerConfig::new(TEST_ISSUER_ID, TEST_TRUST_DOMAIN),
    )
}

fn headers_with_cred(value: &str) -> HeaderMap {
    let mut headers = HeaderMap::new();
    headers.insert(
        CREDENTIAL_HEADER,
        HeaderValue::from_str(value).expect("valid header value"),
    );
    headers
}

/// #3521 — a malformed `X-Memory-Cred` value falls through to the
/// legacy per-peer path (returns `None`); it must never be treated as
/// a valid binding, and it must never panic the receive funnel.
#[test]
fn malformed_credential_header_falls_through_to_legacy() {
    let issuer = test_issuer();
    let bundle = TrustBundle::new().with_issuer(TEST_ISSUER_ID, issuer.verifying_key());
    assert!(
        verify_credential_pubkey(
            "not-a-credential",
            None,
            Some(TEST_PEER_ID),
            &bundle,
            TEST_NOW_UNIX,
        )
        .is_none(),
        "a malformed leaf credential must not bind a key"
    );
}

/// A well-formed leaf presented with a malformed CHAIN header is also
/// refused: a chain that cannot be parsed cannot be verified, and a
/// half-verified chain is worse than none.
#[test]
fn malformed_chain_header_falls_through_to_legacy() {
    let issuer = test_issuer();
    let subject_pub = fixed_signing_key(11).verifying_key();
    let signed = issuer
        .issue(TEST_PEER_ID, &subject_pub, TEST_NOW_UNIX)
        .expect("issue credential");
    let bundle = TrustBundle::new().with_issuer(TEST_ISSUER_ID, issuer.verifying_key());
    assert!(
        verify_credential_pubkey(
            &signed.to_header_value().expect("encode credential"),
            Some("not-a-chain"),
            Some(TEST_PEER_ID),
            &bundle,
            TEST_NOW_UNIX,
        )
        .is_none(),
        "an unparseable chain header must not bind a key"
    );
}

/// A structurally valid credential from an issuer the bundle does NOT
/// trust is refused. Accepting it would let any self-signed issuer
/// mint peers.
#[test]
fn credential_from_an_untrusted_issuer_is_refused() {
    let issuer = test_issuer();
    let subject_pub = fixed_signing_key(12).verifying_key();
    let signed = issuer
        .issue(TEST_PEER_ID, &subject_pub, TEST_NOW_UNIX)
        .expect("issue credential");
    // Empty bundle: the anchor issuer is not trusted.
    let bundle = TrustBundle::new();
    assert!(
        verify_credential_pubkey(
            &signed.to_header_value().expect("encode credential"),
            None,
            Some(TEST_PEER_ID),
            &bundle,
            TEST_NOW_UNIX,
        )
        .is_none(),
        "an untrusted issuer must not bind a key"
    );
}

/// IDENTITY BINDING: a valid credential for peer A must not
/// authenticate a push attributed to peer B. Without this check a
/// legitimately-issued credential becomes a universal peer forgery.
#[test]
fn credential_subject_must_match_the_claimed_peer_id() {
    let issuer = test_issuer();
    let subject_pub = fixed_signing_key(13).verifying_key();
    let signed = issuer
        .issue(TEST_PEER_ID, &subject_pub, TEST_NOW_UNIX)
        .expect("issue credential");
    let bundle = TrustBundle::new().with_issuer(TEST_ISSUER_ID, issuer.verifying_key());
    assert!(
        verify_credential_pubkey(
            &signed.to_header_value().expect("encode credential"),
            None,
            Some("host:someone-else"),
            &bundle,
            TEST_NOW_UNIX,
        )
        .is_none(),
        "a credential must not authenticate a DIFFERENT claimed peer id"
    );
}

#[test]
fn credential_path_returns_subject_key_when_issuer_trusted() {
    let issuer = test_issuer();
    let subject_signing = fixed_signing_key(42);
    let subject_pub = subject_signing.verifying_key();
    let signed = issuer
        .issue(TEST_PEER_ID, &subject_pub, TEST_NOW_UNIX)
        .expect("issue credential");
    let bundle = TrustBundle::new().with_issuer(TEST_ISSUER_ID, issuer.verifying_key());

    let resolved = verify_credential_pubkey(
        &signed.to_header_value().expect("encode credential"),
        None,
        Some(TEST_PEER_ID),
        &bundle,
        TEST_NOW_UNIX,
    );
    assert_eq!(
        resolved.map(|k| k.to_bytes()),
        Some(subject_pub.to_bytes()),
        "trusted credential must resolve to the subject's key"
    );
}

#[test]
fn resolve_uses_credential_when_bundle_trusts_issuer() {
    let issuer = test_issuer();
    let subject_signing = fixed_signing_key(99);
    let subject_pub = subject_signing.verifying_key();
    let signed = issuer
        .issue(TEST_PEER_ID, &subject_pub, TEST_NOW_UNIX)
        .expect("issue credential");
    let bundle = TrustBundle::new().with_issuer(TEST_ISSUER_ID, issuer.verifying_key());
    let headers = headers_with_cred(&signed.to_header_value().expect("encode"));

    let resolved = resolve_peer_verifying_key(&headers, Some(TEST_PEER_ID), &bundle, TEST_NOW_UNIX);
    assert_eq!(
        resolved.map(|k| k.to_bytes()),
        Some(subject_pub.to_bytes()),
        "resolver must prefer the trusted credential's subject key"
    );
}

#[test]
fn empty_bundle_falls_through_to_legacy_path() {
    // Empty bundle: even a present, well-formed credential is ignored;
    // resolution falls to the legacy per-peer path, which has no
    // on-disk enrolment in this isolated test → None.
    let issuer = test_issuer();
    let subject_pub = fixed_signing_key(13).verifying_key();
    let signed = issuer
        .issue(TEST_PEER_ID, &subject_pub, TEST_NOW_UNIX)
        .expect("issue credential");
    let headers = headers_with_cred(&signed.to_header_value().expect("encode"));

    let resolved = resolve_peer_verifying_key(
        &headers,
        Some(TEST_PEER_ID),
        &TrustBundle::new(),
        TEST_NOW_UNIX,
    );
    assert!(
        resolved.is_none(),
        "empty bundle must defer to the legacy path (no enrolment → None)"
    );
}

#[test]
fn absent_credential_falls_through_to_legacy_path() {
    let issuer = test_issuer();
    let bundle = TrustBundle::new().with_issuer(TEST_ISSUER_ID, issuer.verifying_key());
    let resolved = resolve_peer_verifying_key(
        &HeaderMap::new(),
        Some(TEST_PEER_ID),
        &bundle,
        TEST_NOW_UNIX,
    );
    assert!(
        resolved.is_none(),
        "no X-Memory-Cred header must defer to the legacy path"
    );
}

#[test]
fn wrong_subject_credential_is_refused() {
    // A credential validly minted for a DIFFERENT subject must not
    // authenticate a push attributed to TEST_PEER_ID — the identity
    // binding (subject_agent_id == peer_id) blocks it.
    let issuer = test_issuer();
    let other_subject_pub = fixed_signing_key(55).verifying_key();
    let signed = issuer
        .issue("host:peer-b", &other_subject_pub, TEST_NOW_UNIX)
        .expect("issue credential for peer-b");
    let bundle = TrustBundle::new().with_issuer(TEST_ISSUER_ID, issuer.verifying_key());

    let resolved = verify_credential_pubkey(
        &signed.to_header_value().expect("encode"),
        None,
        Some(TEST_PEER_ID),
        &bundle,
        TEST_NOW_UNIX,
    );
    assert!(
        resolved.is_none(),
        "credential whose subject != peer-id must be refused (no cross-binding)"
    );
}

#[test]
fn untrusted_issuer_credential_is_refused() {
    // Issuer not in the bundle → UnknownIssuer → None (fall through).
    let issuer = test_issuer();
    let subject_pub = fixed_signing_key(21).verifying_key();
    let signed = issuer
        .issue(TEST_PEER_ID, &subject_pub, TEST_NOW_UNIX)
        .expect("issue credential");
    // Bundle trusts a DIFFERENT issuer key.
    let bundle =
        TrustBundle::new().with_issuer("ca:other-issuer", fixed_signing_key(200).verifying_key());

    let resolved = verify_credential_pubkey(
        &signed.to_header_value().expect("encode"),
        None,
        Some(TEST_PEER_ID),
        &bundle,
        TEST_NOW_UNIX,
    );
    assert!(
        resolved.is_none(),
        "credential from an untrusted issuer must be refused"
    );
}

#[test]
fn malformed_credential_value_is_refused() {
    let issuer = test_issuer();
    let bundle = TrustBundle::new().with_issuer(TEST_ISSUER_ID, issuer.verifying_key());
    let resolved = verify_credential_pubkey(
        "v1=not-valid-base64-cbor!!!",
        None,
        Some(TEST_PEER_ID),
        &bundle,
        TEST_NOW_UNIX,
    );
    assert!(
        resolved.is_none(),
        "a malformed X-Memory-Cred value must be refused, not panic"
    );
}

// FED-P4 — hierarchical chain on the receiver verify path.
#[test]
fn hierarchical_chain_resolves_leaf_key_against_root_only_bundle() {
    use crate::federation::identity::chain::CHAIN_HEADER;

    // Root signs an intermediate region CA; the region CA signs the
    // node leaf. The receiver enrols ONLY the root key.
    let root = FederationIssuer::new(
        fixed_signing_key(70),
        IssuerConfig::new("ca:root", TEST_TRUST_DOMAIN),
    );
    let region = FederationIssuer::new(
        fixed_signing_key(71),
        IssuerConfig::new("region/nyc/ca", TEST_TRUST_DOMAIN),
    );
    // #1554 — the leaf MUST be within the region CA's delegated namespace
    // (`region/nyc`, i.e. the CA id minus the `/ca` marker). A regional
    // intermediate may only vouch for subjects in its own region; this is a
    // legitimate in-namespace delegation. (The flat P2/P3 path with generic
    // ids like `host:peer-a` is unaffected — `verify_link` runs only for
    // chained certs.)
    let leaf_id = "region/nyc/peer-a";
    let anchor = root
        .issue_intermediate(region.issuer_id(), &region.verifying_key(), TEST_NOW_UNIX)
        .expect("issue intermediate");

    let node_pub = fixed_signing_key(72).verifying_key();
    let chain = region
        .issue_chained(leaf_id, &node_pub, vec![anchor], TEST_NOW_UNIX)
        .expect("issue chained");

    let bundle = TrustBundle::new().with_issuer("ca:root", root.verifying_key());

    let mut headers = HeaderMap::new();
    headers.insert(
        CREDENTIAL_HEADER,
        HeaderValue::from_str(&chain.leaf.to_header_value().expect("encode leaf")).expect("header"),
    );
    headers.insert(
        CHAIN_HEADER,
        HeaderValue::from_str(
            &chain
                .intermediates_header_value()
                .expect("encode chain")
                .expect("two-level chain emits header"),
        )
        .expect("header"),
    );

    let resolved = resolve_peer_verifying_key(&headers, Some(leaf_id), &bundle, TEST_NOW_UNIX);
    assert_eq!(
        resolved.map(|k| k.to_bytes()),
        Some(node_pub.to_bytes()),
        "root-only bundle must resolve the leaf key through the presented chain"
    );
}

// FED-P4 — a tampered intermediate (not signed by the trusted root)
// must fail the chain and fall through to the legacy path (None here).
#[test]
fn hierarchical_chain_with_untrusted_root_is_refused() {
    use crate::federation::identity::chain::CHAIN_HEADER;

    // The intermediate is signed by a DIFFERENT (untrusted) root.
    let rogue_root = FederationIssuer::new(
        fixed_signing_key(80),
        IssuerConfig::new("ca:root", TEST_TRUST_DOMAIN),
    );
    let region = FederationIssuer::new(
        fixed_signing_key(81),
        IssuerConfig::new("region/nyc/ca", TEST_TRUST_DOMAIN),
    );
    let anchor = rogue_root
        .issue_intermediate(region.issuer_id(), &region.verifying_key(), TEST_NOW_UNIX)
        .expect("issue intermediate");
    let node_pub = fixed_signing_key(82).verifying_key();
    let chain = region
        .issue_chained(TEST_PEER_ID, &node_pub, vec![anchor], TEST_NOW_UNIX)
        .expect("issue chained");

    // Bundle trusts a genuine root whose key differs from rogue_root.
    let genuine_root = FederationIssuer::new(
        fixed_signing_key(83),
        IssuerConfig::new("ca:root", TEST_TRUST_DOMAIN),
    );
    let bundle = TrustBundle::new().with_issuer("ca:root", genuine_root.verifying_key());

    let mut headers = HeaderMap::new();
    headers.insert(
        CREDENTIAL_HEADER,
        HeaderValue::from_str(&chain.leaf.to_header_value().expect("encode leaf")).expect("header"),
    );
    headers.insert(
        CHAIN_HEADER,
        HeaderValue::from_str(
            &chain
                .intermediates_header_value()
                .expect("encode chain")
                .expect("header present"),
        )
        .expect("header"),
    );

    let resolved = resolve_peer_verifying_key(&headers, Some(TEST_PEER_ID), &bundle, TEST_NOW_UNIX);
    assert!(
        resolved.is_none(),
        "a chain anchored in an untrusted root must be refused"
    );
}

#[tokio::test]
async fn v2_suite_credential_mldsa87_and_hybrid_resolve_verify_and_refuse_downgrade() {
    use super::nonce::NonceAuthority;
    use super::resolve_peer_key_with_posture;
    use super::verify::{ResolvedPeerKey, verify_push_signature_with_key};
    use crate::federation::identity::suite_credential::{CRED_VERSION_V2, SuiteTaggedCredential};
    use crate::federation::signing as fed_signing;
    use ai_memory_security::identity::mldsa87::MlDsa87Keypair;
    use ai_memory_security::identity::suite::SuiteId;

    let issuer_pq = MlDsa87Keypair::from_seed("fed-ca-pq", &[0x55u8; 32]).expect("issuer mldsa87");
    let bundle = TrustBundle::new()
        .with_mldsa87_issuer(TEST_ISSUER_ID, issuer_pq.public_bytes().to_vec())
        .expect("enroll mldsa87 issuer");

    // 1. Pure ML-DSA-87 v2= credential -> resolves ResolvedPeerKey::MlDsa87,
    // verifies `mldsa87=` X-Memory-Sig, rejects classical-only downgrade!
    let peer_pq = MlDsa87Keypair::from_seed(TEST_PEER_ID, &[0x66u8; 32]).expect("peer pq");
    let cred_pq = SuiteTaggedCredential {
        subject_agent_id: TEST_PEER_ID.to_string(),
        subject_suite: SuiteId::MlDsa87,
        subject_pubkey: peer_pq.public_bytes().to_vec(),
        issuer_id: TEST_ISSUER_ID.to_string(),
        issuer_suite: SuiteId::MlDsa87,
        trust_domain: TEST_TRUST_DOMAIN.to_string(),
        not_before: TEST_NOW_UNIX - 60,
        not_after: TEST_NOW_UNIX + 3600,
        cred_version: CRED_VERSION_V2,
    }
    .sign_mldsa87(&issuer_pq)
    .expect("sign v2 mldsa87 cred");

    let headers_pq = headers_with_cred(&cred_pq.to_header_value().expect("encode v2 pq"));
    let resolved_pq = resolve_peer_key_with_posture(
        &headers_pq,
        Some(TEST_PEER_ID),
        &bundle,
        TEST_NOW_UNIX,
        true,
    )
    .expect("v2 mldsa87 credential must resolve");
    assert_eq!(
        resolved_pq,
        ResolvedPeerKey::MlDsa87(peer_pq.public_bytes().to_vec())
    );

    let body = br#"{"memories":[],"sender_agent_id":"host:peer-a"}"#;
    let nonce_pq = uuid::Uuid::new_v4().to_string();
    let sig_pq = fed_signing::sign_body_with_nonce_header_mldsa87(&peer_pq, body, &nonce_pq)
        .expect("sign mldsa87 push");
    assert!(sig_pq.starts_with("mldsa87="));

    let cache = crate::identity::replay::FederationNonceCache::default();
    let db = crate::test_harness::test_state();
    let auth = NonceAuthority::sqlite(&cache, &db);
    let ok = verify_push_signature_with_key(
        "/api/v1/sync/push",
        Some(&sig_pq),
        Some(&nonce_pq),
        body,
        Some(TEST_PEER_ID),
        Some(&resolved_pq),
        &auth,
    )
    .await;
    assert!(ok.is_ok(), "enrolled ML-DSA-87 push signature must verify");

    // 2. Hybrid Ed25519+ML-DSA-87 v2= credential -> resolves ResolvedPeerKey::Hybrid,
    // verifies multi-value `ed25519=..., mldsa87=...`, and REFUSES stripped classical-only!
    let peer_ed = fixed_signing_key(77);
    let mut hybrid_pub = Vec::with_capacity(32 + peer_pq.public_bytes().len());
    hybrid_pub.extend_from_slice(peer_ed.verifying_key().as_bytes());
    hybrid_pub.extend_from_slice(peer_pq.public_bytes());
    let cred_hyb = SuiteTaggedCredential {
        subject_agent_id: TEST_PEER_ID.to_string(),
        subject_suite: SuiteId::HybridEd25519MlDsa87,
        subject_pubkey: hybrid_pub,
        issuer_id: TEST_ISSUER_ID.to_string(),
        issuer_suite: SuiteId::MlDsa87,
        trust_domain: TEST_TRUST_DOMAIN.to_string(),
        not_before: TEST_NOW_UNIX - 60,
        not_after: TEST_NOW_UNIX + 3600,
        cred_version: CRED_VERSION_V2,
    }
    .sign_mldsa87(&issuer_pq)
    .expect("sign v2 hybrid cred");

    let headers_hyb = headers_with_cred(&cred_hyb.to_header_value().expect("encode v2 hyb"));
    let resolved_hyb = resolve_peer_key_with_posture(
        &headers_hyb,
        Some(TEST_PEER_ID),
        &bundle,
        TEST_NOW_UNIX,
        true,
    )
    .expect("v2 hybrid credential must resolve");
    assert!(matches!(resolved_hyb, ResolvedPeerKey::Hybrid { .. }));

    let nonce_hyb = uuid::Uuid::new_v4().to_string();
    let sig_hyb =
        fed_signing::sign_body_with_nonce_header_dual(&peer_ed, &peer_pq, body, &nonce_hyb)
            .expect("sign hybrid push");
    assert!(sig_hyb.contains("ed25519=") && sig_hyb.contains("mldsa87="));

    let ok_hyb = verify_push_signature_with_key(
        "/api/v1/sync/push",
        Some(&sig_hyb),
        Some(&nonce_hyb),
        body,
        Some(TEST_PEER_ID),
        Some(&resolved_hyb),
        &auth,
    )
    .await;
    assert!(ok_hyb.is_ok(), "enrolled Hybrid multi-sig must verify");

    // Strip `mldsa87=` (classical-only downgrade attack) -> MUST fail closed (401)!
    let nonce_down = uuid::Uuid::new_v4().to_string();
    let sig_ed_only = fed_signing::sign_body_with_nonce_header(&peer_ed, body, &nonce_down);
    let refused = verify_push_signature_with_key(
        "/api/v1/sync/push",
        Some(&sig_ed_only),
        Some(&nonce_down),
        body,
        Some(TEST_PEER_ID),
        Some(&resolved_hyb),
        &auth,
    )
    .await;
    assert!(
        refused.is_err(),
        "stripping mldsa87= for a Hybrid-enrolled peer MUST be refused fail-closed"
    );
}

/// H-6 (inbound v1-strip PQC downgrade attack): when the anchor issuer has an
/// enrolled ML-DSA-87 key in `TrustBundle` (even alongside a classical Ed25519
/// key!) OR the peer has an enrolled `.mldsa87.pub` key on disk, presenting a
/// classical v1 `X-Memory-Cred` (without `v2=` prefix) MUST fail closed to
/// `None` under BOTH `asi_hard = false` and `asi_hard = true` — never accepting
/// the v1 credential and never falling back to a legacy disk `.pub` key.
#[test]
fn inbound_v1_cred_downgrade_refused_when_issuer_or_peer_has_mldsa87_h6() {
    use super::{ResolvedPeerKey, resolve_peer_key_with_posture};
    use ai_memory_federation::identity_fed::credential::FederationCredential;
    use ai_memory_security::identity::mldsa87::{self, MlDsa87Keypair};

    let issuer_ed = fixed_signing_key(81);
    let issuer_pq = MlDsa87Keypair::generate(TEST_ISSUER_ID).expect("issuer pq");
    let peer_ed = fixed_signing_key(82);

    // Parallel-PKI TrustBundle: issuer has BOTH Ed25519 AND ML-DSA-87 enrolled.
    let bundle_dual = TrustBundle::new()
        .with_trust_domain(TEST_TRUST_DOMAIN)
        .with_issuer(TEST_ISSUER_ID, issuer_ed.verifying_key())
        .with_mldsa87_issuer(TEST_ISSUER_ID, issuer_pq.public_bytes().to_vec())
        .expect("insert pq issuer");

    // Attacker crafts a validly-signed classical v1 credential (no `v2=` prefix).
    let v1_cred = FederationCredential {
        subject_agent_id: TEST_PEER_ID.to_string(),
        subject_pubkey: peer_ed.verifying_key().to_bytes(),
        issuer_id: TEST_ISSUER_ID.to_string(),
        trust_domain: TEST_TRUST_DOMAIN.to_string(),
        not_before: TEST_NOW_UNIX - 60,
        not_after: TEST_NOW_UNIX + 3600,
        cred_version: 1,
    }
    .sign(&issuer_ed)
    .expect("sign v1 cred");
    let v1_headers = headers_with_cred(&v1_cred.to_header_value().expect("encode v1"));

    // 1. Anchor issuer has ML-DSA-87 in TrustBundle -> MUST return None for BOTH postures.
    for asi_hard in [false, true] {
        let resolved = resolve_peer_key_with_posture(
            &v1_headers,
            Some(TEST_PEER_ID),
            &bundle_dual,
            TEST_NOW_UNIX,
            asi_hard,
        );
        assert!(
            resolved.is_none(),
            "H-6: classical v1 X-Memory-Cred MUST fail closed to None when anchor issuer has ML-DSA-87 (asi_hard={asi_hard}); got {resolved:?}"
        );
    }

    // 2. Control: pure classical TrustBundle (no ML-DSA-87 for issuer, no disk PQ key)
    // still resolves the classical v1 credential cleanly.
    let bundle_ed_only = TrustBundle::new()
        .with_trust_domain(TEST_TRUST_DOMAIN)
        .with_issuer(TEST_ISSUER_ID, issuer_ed.verifying_key());
    let resolved_ed = resolve_peer_key_with_posture(
        &v1_headers,
        Some(TEST_PEER_ID),
        &bundle_ed_only,
        TEST_NOW_UNIX,
        true,
    );
    assert!(
        matches!(resolved_ed, Some(ResolvedPeerKey::Ed25519(_))),
        "pure classical issuer without ML-DSA-87 must still resolve v1 cred; got {resolved_ed:?}"
    );

    // 3. Peer has enrolled `.mldsa87.pub` on disk even under classical-only TrustBundle ->
    // MUST still fail closed to None (and never fall back to legacy disk `.pub`)!
    let scratch = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../.local-runs/h6-inbound-v1-downgrade");
    std::fs::create_dir_all(&scratch).expect("scratch");
    let dir = tempfile::tempdir_in(&scratch).expect("tempdir");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700))
            .expect("chmod 0700");
    }

    let disk_peer_id = "ai:peer-disk-pq-h6";
    let peer_pq = MlDsa87Keypair::generate(disk_peer_id).expect("peer pq");
    mldsa87::save(&peer_pq, dir.path()).expect("save peer mldsa87 keypair");
    // Also enroll a classical `.pub` on disk to prove we do NOT fall back to it either!
    std::fs::write(
        dir.path().join(format!("{disk_peer_id}.pub")),
        peer_ed.verifying_key().to_bytes(),
    )
    .expect("write legacy disk .pub");

    let v1_disk_peer = FederationCredential {
        subject_agent_id: disk_peer_id.to_string(),
        subject_pubkey: peer_ed.verifying_key().to_bytes(),
        issuer_id: TEST_ISSUER_ID.to_string(),
        trust_domain: TEST_TRUST_DOMAIN.to_string(),
        not_before: TEST_NOW_UNIX - 60,
        not_after: TEST_NOW_UNIX + 3600,
        cred_version: 1,
    }
    .sign(&issuer_ed)
    .expect("sign v1 cred for disk pq peer");
    let v1_disk_headers = headers_with_cred(&v1_disk_peer.to_header_value().expect("encode v1"));

    for asi_hard in [false, true] {
        let resolved = super::resolve_peer_key_with_posture_in_dir(
            &v1_disk_headers,
            Some(disk_peer_id),
            &bundle_ed_only,
            TEST_NOW_UNIX,
            asi_hard,
            Some(dir.path()),
        );
        assert!(
            resolved.is_none(),
            "H-6: classical v1 X-Memory-Cred MUST fail closed to None when peer has .mldsa87.pub on disk (asi_hard={asi_hard}); got {resolved:?}"
        );
    }
}
