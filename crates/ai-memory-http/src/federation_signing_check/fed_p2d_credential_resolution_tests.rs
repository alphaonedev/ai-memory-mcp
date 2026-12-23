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
