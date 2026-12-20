// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! `FederationConfig::build`, mTLS fixture, `QuorumNotMetPayload`,
//! `QuorumPolicy::majority`, and URL-encoding unit tests.

#![cfg(test)]

use std::time::{Duration, Instant};

use super::build_config;
use crate::federation::config::FederationConfig;
use crate::federation::quorum::QuorumNotMetPayload;
use crate::federation::receive::urlencoding_encode;
use crate::replication::{AckTracker, QuorumError, QuorumFailureReason, QuorumPolicy};

// --- QuorumNotMetPayload::from_err branch coverage (Wave 3) ---
//
// The non-Timeout reasons (Unreachable, IdDrift, InFlight) and the
// non-QuorumNotMet variants (InvalidPolicy, LocalWriteFailed) were
// never exercised — `from_err` had only the Timeout path covered.

#[test]
fn quorum_not_met_payload_unreachable_reason() {
    let err = QuorumError::QuorumNotMet {
        got: 1,
        needed: 2,
        reason: QuorumFailureReason::Unreachable,
    };
    let payload = QuorumNotMetPayload::from_err(&err);
    assert_eq!(payload.reason, "unreachable");
}

#[test]
fn quorum_not_met_payload_id_drift_reason() {
    let err = QuorumError::QuorumNotMet {
        got: 1,
        needed: 2,
        reason: QuorumFailureReason::IdDrift,
    };
    let payload = QuorumNotMetPayload::from_err(&err);
    assert_eq!(payload.reason, "id_drift");
}

#[test]
fn quorum_not_met_payload_in_flight_reason_maps_to_timeout() {
    // InFlight is a transient internal state; HTTP payload maps it to
    // "timeout" rather than leaking a fourth public reason string.
    let err = QuorumError::QuorumNotMet {
        got: 1,
        needed: 2,
        reason: QuorumFailureReason::InFlight,
    };
    let payload = QuorumNotMetPayload::from_err(&err);
    assert_eq!(payload.reason, "timeout");
}

#[test]
fn quorum_not_met_payload_invalid_policy_branch() {
    let err = QuorumError::InvalidPolicy {
        detail: "bad-thing".to_string(),
    };
    let payload = QuorumNotMetPayload::from_err(&err);
    assert_eq!(payload.error, "quorum_not_met");
    assert_eq!(payload.got, 0);
    assert_eq!(payload.needed, 0);
    assert!(payload.reason.starts_with("invalid_policy:"));
    assert!(payload.reason.contains("bad-thing"));
}

#[test]
fn quorum_not_met_payload_local_write_failed_branch() {
    let err = QuorumError::LocalWriteFailed {
        detail: "disk-full".to_string(),
    };
    let payload = QuorumNotMetPayload::from_err(&err);
    assert_eq!(payload.error, "quorum_not_met");
    assert!(payload.reason.starts_with("local_write_failed:"));
    assert!(payload.reason.contains("disk-full"));
}

// --- FederationConfig::build coverage (Wave 3) ---

#[test]
fn config_build_constructs_when_w_and_peers_set() {
    let cfg = FederationConfig::build(
        2,
        &[
            "https://peer-a.example/".to_string(),
            "https://peer-b.example".to_string(),
        ],
        Duration::from_millis(500),
        None,
        None,
        None,
        "ai:builder".to_string(),
        None,
    )
    .unwrap()
    .expect("config should be Some when w>0 and peers nonempty");
    assert_eq!(cfg.peer_count(), 2);
    // #2442 — ids are derived from peer IDENTITY (the normalised URL),
    // never from the flag position. Assert the SHAPE and the distinctness,
    // not a hard-coded digest: pinning the literal here would turn a
    // silent change to the derivation (which re-keys every persisted
    // federation_push_dlq row) into a one-line test edit instead of the
    // migration it actually is. The frozen-wire-format contract is pinned
    // deliberately, once, in tests/federation_stable_peer_id_2442.rs.
    for peer in &cfg.peers {
        assert!(
            peer.id.starts_with("peer-h"),
            "peer id must carry the #2442 stable-identity prefix",
        );
        assert!(
            !crate::federation::peer_id::is_legacy_positional_peer_id(&peer.id),
            "a minted peer id must never impersonate the legacy positional shape",
        );
    }
    assert_ne!(
        cfg.peers[0].id, cfg.peers[1].id,
        "distinct peers must mint distinct routing keys"
    );
    // Trailing slash is stripped during URL normalization.
    assert_eq!(
        cfg.peers[0].sync_push_url,
        "https://peer-a.example/api/v1/sync/push"
    );
    assert_eq!(
        cfg.peers[1].sync_push_url,
        "https://peer-b.example/api/v1/sync/push"
    );
    assert_eq!(cfg.sender_agent_id, "ai:builder");
}

#[test]
fn config_build_rejects_duplicate_peer_urls() {
    let result = FederationConfig::build(
        2,
        &[
            "https://peer.example".to_string(),
            "https://peer.example/".to_string(),
        ],
        Duration::from_millis(500),
        None,
        None,
        None,
        "ai:builder".to_string(),
        None,
    );
    let err = match result {
        Ok(_) => panic!("expected duplicate-URL rejection"),
        Err(e) => e,
    };
    let msg = format!("{err}");
    assert!(
        msg.contains("duplicate peer URL"),
        "expected duplicate-URL rejection, got {msg:?}"
    );
}

#[test]
fn config_build_rejects_missing_ca_cert_path() {
    // ca_cert_path supplied but file doesn't exist → read error
    let bogus = std::path::PathBuf::from("/definitely/does/not/exist/ca.pem");
    let result = FederationConfig::build(
        2,
        &["https://peer.example".to_string()],
        Duration::from_millis(500),
        None,
        None,
        Some(&bogus),
        "ai:builder".to_string(),
        None,
    );
    let err = match result {
        Ok(_) => panic!("expected ca-cert read error"),
        Err(e) => e,
    };
    let msg = format!("{err}");
    assert!(
        msg.contains("read --quorum-ca-cert"),
        "expected ca-cert read error, got {msg:?}"
    );
}

#[test]
fn config_build_rejects_invalid_ca_cert_pem() {
    // Write a non-PEM file and confirm parse-side rejection.
    let dir = tempfile::tempdir().unwrap();
    let bad = dir.path().join("not-a-cert.pem");
    std::fs::write(&bad, b"this is not a valid pem certificate").unwrap();
    let result = FederationConfig::build(
        2,
        &["https://peer.example".to_string()],
        Duration::from_millis(500),
        None,
        None,
        Some(&bad),
        "ai:builder".to_string(),
        None,
    );
    let err = match result {
        Ok(_) => panic!("expected ca-cert parse error"),
        Err(e) => e,
    };
    let msg = format!("{err}");
    assert!(
        msg.contains("parse --quorum-ca-cert") || msg.contains("--quorum-ca-cert"),
        "expected ca-cert parse error, got {msg:?}"
    );
}

#[test]
fn config_build_rejects_corrupt_der_and_non_cert_pem_10777() {
    let dir = tempfile::tempdir().unwrap();
    let cases: [(&str, &[u8]); 4] = [
        ("empty.pem", b""),
        (
            "corrupt-b64.pem",
            b"-----BEGIN CERTIFICATE-----\n!!!not-base64!!!\n-----END CERTIFICATE-----\n",
        ),
        (
            "non-der.pem",
            b"-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n",
        ),
        (
            "wrong-tag.pem",
            b"-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----\n",
        ),
    ];
    for (name, bytes) in cases {
        let path = dir.path().join(name);
        std::fs::write(&path, bytes).unwrap();
        let err = match FederationConfig::build(
            2,
            &["https://peer.example".to_string()],
            Duration::from_millis(500),
            None,
            None,
            Some(&path),
            "ai:builder".to_string(),
            None,
        ) {
            Ok(_) => panic!("{name}: expected eager ca-cert parse error"),
            Err(e) => e,
        };
        let msg = format!("{err}");
        assert!(
            msg.contains("parse --quorum-ca-cert"),
            "{name}: expected parse --quorum-ca-cert error, got {msg:?}"
        );
    }
}

#[test]
fn config_build_rejects_missing_client_cert_path() {
    let bogus_cert = std::path::PathBuf::from("/definitely/missing/cert.pem");
    let bogus_key = std::path::PathBuf::from("/definitely/missing/key.pem");
    let result = FederationConfig::build(
        2,
        &["https://peer.example".to_string()],
        Duration::from_millis(500),
        Some(&bogus_cert),
        Some(&bogus_key),
        None,
        "ai:builder".to_string(),
        None,
    );
    let err = match result {
        Ok(_) => panic!("expected client-cert read error"),
        Err(e) => e,
    };
    let msg = format!("{err}");
    assert!(
        msg.contains("read --client-cert"),
        "expected client-cert read error, got {msg:?}"
    );
}

#[test]
fn peer_count_matches_peer_list() {
    let cfg = build_config(
        vec![
            "https://a.example".to_string(),
            "https://b.example".to_string(),
            "https://c.example".to_string(),
        ],
        2,
        500,
    );
    assert_eq!(cfg.peer_count(), 3);
}

// --- urlencoding_encode coverage (Wave 3) ---

#[test]
fn urlencoding_encode_passthrough_safe_chars() {
    // ASCII alpha-numeric + RFC3986 unreserved (-_.~) pass through.
    let encoded = urlencoding_encode("abcXYZ-09_.~");
    assert_eq!(encoded, "abcXYZ-09_.~");
}

#[test]
fn urlencoding_encode_percent_encodes_reserved_and_high_bits() {
    // Space, colon, plus, slash all get percent-encoded.
    let encoded = urlencoding_encode("2026-04-26T12:00:00+00:00 / x");
    assert!(
        encoded.contains("%3A"),
        "expected colon to be percent-encoded: {encoded}"
    );
    assert!(
        encoded.contains("%2B"),
        "expected + to be percent-encoded: {encoded}"
    );
    assert!(
        encoded.contains("%2F"),
        "expected / to be percent-encoded: {encoded}"
    );
    assert!(
        encoded.contains("%20"),
        "expected space to be percent-encoded: {encoded}"
    );
    // Hyphen IS in the unreserved set → must NOT be percent-encoded.
    assert!(
        !encoded.contains("%2D"),
        "hyphen must pass through unencoded"
    );
}

#[test]
fn urlencoding_encode_empty_string() {
    assert_eq!(urlencoding_encode(""), "");
}

// ---- mTLS client-cert flow: build_config happy path ----

#[test]
fn test_build_config_mtls_with_valid_files() {
    // Use the existing rcgen-generated test fixtures (PEM cert +
    // PKCS#8 key). The build path concatenates them into one PEM
    // and feeds that to `reqwest::Identity::from_pem`. We only need
    // to assert the client builds — TLS handshake itself isn't part
    // of this path's contract.
    let cert = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/tls/valid_cert.pem");
    let key = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/tls/valid_key_pkcs8.pem");
    // Sanity: fixtures exist on disk.
    assert!(cert.exists(), "missing test fixture: valid_cert.pem");
    assert!(key.exists(), "missing test fixture: valid_key_pkcs8.pem");

    let result = FederationConfig::build(
        2,
        &["https://peer.example".to_string()],
        Duration::from_millis(500),
        Some(&cert),
        Some(&key),
        None,
        "ai:builder".to_string(),
        None,
    );
    let cfg = match result {
        Ok(Some(c)) => c,
        Ok(None) => panic!("expected Some(FederationConfig), got None"),
        Err(e) => panic!("expected Ok, got Err: {e}"),
    };
    assert_eq!(cfg.peer_count(), 1);
}

// ---- mTLS client-cert flow: missing key file errors ----

#[test]
fn test_build_config_mtls_with_missing_files_returns_error() {
    // Cert path exists, key path doesn't → the second `read` errors
    // with "read --client-key:". This exercises the second arm of
    // the `(Some(cert), Some(key))` branch that the existing
    // `config_build_rejects_missing_client_cert_path` test (which
    // makes BOTH paths missing) doesn't reach.
    let cert = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/tls/valid_cert.pem");
    let bogus_key = std::path::PathBuf::from("/definitely/missing/key.pem");
    assert!(cert.exists(), "missing test fixture: valid_cert.pem");

    let result = FederationConfig::build(
        2,
        &["https://peer.example".to_string()],
        Duration::from_millis(500),
        Some(&cert),
        Some(&bogus_key),
        None,
        "ai:builder".to_string(),
        None,
    );
    let err = match result {
        Ok(_) => panic!("expected client-key read error"),
        Err(e) => e,
    };
    let msg = format!("{err}");
    assert!(
        msg.contains("read --client-key"),
        "expected client-key read error, got {msg:?}"
    );
}

/// W12-G #6: `QuorumPolicy::majority` builds the convenience config
/// with `W = ceil((N+1)/2)`. N=3 → W=2; N=5 → W=3. The existing
/// suite uses `QuorumPolicy::new` directly everywhere — `majority`
/// goes uncovered.
#[test]
fn quorum_policy_majority_builds_with_ceil_n_plus_1_div_2() {
    let p3 = QuorumPolicy::majority(3).expect("N=3 majority builds");
    // public field for tests: re-derive via finalise round-trip if
    // the internal `w` is private. Instead use a lightweight
    // tracker-based check.
    let mut t = AckTracker::new(p3, Instant::now());
    t.record_local();
    // With W=2, local-only is NOT yet quorum.
    assert!(
        !t.is_quorum_met(Instant::now()),
        "majority-of-3 needs more than local"
    );
    t.record_peer_ack("peer-a");
    assert!(
        t.is_quorum_met(Instant::now()),
        "local + 1 peer ack = 2 = majority of 3"
    );

    let p5 = QuorumPolicy::majority(5).expect("N=5 majority builds");
    let mut t5 = AckTracker::new(p5, Instant::now());
    t5.record_local();
    t5.record_peer_ack("a");
    assert!(
        !t5.is_quorum_met(Instant::now()),
        "majority-of-5 needs 3 acks"
    );
    t5.record_peer_ack("b");
    assert!(t5.is_quorum_met(Instant::now()), "local + 2 peers = 3");
}

/// W12-G #7: `QuorumPolicy::majority(0)` rejects with InvalidPolicy.
/// Hits the `n == 0` guard via the convenience constructor (the
/// existing `quorum_not_met_payload_invalid_policy_branch` builds
/// the error directly without going through `QuorumPolicy::new`).
#[test]
fn quorum_policy_majority_rejects_zero() {
    let err = QuorumPolicy::majority(0).expect_err("n=0 must be rejected");
    match err {
        QuorumError::InvalidPolicy { detail } => {
            assert!(
                detail.contains("n must be"),
                "expected n>=1 message, got {detail}"
            );
        }
        other => panic!("expected InvalidPolicy, got {other:?}"),
    }
}

/// W12-G #8: `FederationConfig::build` rejects duplicate peers
/// where the URLs differ only in trailing-slash. Existing test
/// (`config_build_rejects_duplicate_peer_urls`) uses identical
/// strings; this exercises the normalization branch
/// (`trim_end_matches('/').to_ascii_lowercase()`).
#[test]
fn config_build_rejects_duplicate_peers_differing_only_in_trailing_slash() {
    let result = FederationConfig::build(
        2,
        &[
            "https://peer.example".to_string(),
            "https://peer.example/".to_string(),
        ],
        Duration::from_millis(500),
        None,
        None,
        None,
        "ai:dup-test".to_string(),
        None,
    );
    let err = match result {
        Ok(_) => panic!("trailing-slash dup must be rejected"),
        Err(e) => e,
    };
    let msg = format!("{err}");
    assert!(
        msg.contains("duplicate peer URL"),
        "expected duplicate-peer error, got {msg}"
    );
}

/// W12-G #9: `FederationConfig::build` rejects duplicate peers where
/// the URLs differ only in scheme/host casing. Mirrors the
/// `to_ascii_lowercase` half of the normalization.
#[test]
fn config_build_rejects_duplicate_peers_differing_only_in_case() {
    let result = FederationConfig::build(
        2,
        &[
            // #2477 — both peers are https:// so the subject under test
            // stays the CASE-INSENSITIVE duplicate check. The scheme
            // guard runs first in the same loop, so a plaintext peer
            // here would report the scheme refusal instead.
            "https://Peer.Example".to_string(),
            "https://peer.example".to_string(),
        ],
        Duration::from_millis(500),
        None,
        None,
        None,
        "ai:dup-case-test".to_string(),
        None,
    );
    let err = match result {
        Ok(_) => panic!("case-only dup must be rejected"),
        Err(e) => e,
    };
    let msg = format!("{err}");
    assert!(
        msg.contains("duplicate peer URL"),
        "expected duplicate-peer error, got {msg}"
    );
}
