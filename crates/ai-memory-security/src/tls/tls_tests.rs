// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

#![cfg(test)]

use rustls::server::danger::ClientCertVerifier;

use super::pins::normalize_host_key;
use super::*;

/// Convenience: write `body` to a temp file and return the temp file
/// (kept so the caller can `tmp.path()`).
pub(super) fn write_tmp(body: &str) -> crate::test_tmp_retain::SidecarTempFile {
    let tmp = crate::test_tmp_retain::SidecarTempFile::new().unwrap();
    std::fs::write(tmp.path(), body).unwrap();
    tmp
}

// -----------------------------------------------------------------------
// Allowlist parser
// -----------------------------------------------------------------------

#[tokio::test]
async fn test_allowlist_empty_file_errors() {
    // An empty allowlist file produces an empty set. The "refuse to
    // start" check lives in `load_mtls_rustls_config`, not the parser
    // — so the parser succeeds with zero entries.
    let tmp = write_tmp("");
    let set = load_fingerprint_allowlist(tmp.path()).await.unwrap();
    assert!(set.is_empty());
}

#[tokio::test]
async fn test_allowlist_only_comments_errors() {
    // Comment-only file should likewise produce an empty set; the
    // empty-allowlist guard is enforced one layer up.
    let tmp = write_tmp("# header\n# more\n  # indented\n");
    let set = load_fingerprint_allowlist(tmp.path()).await.unwrap();
    assert!(set.is_empty());
}

#[tokio::test]
async fn test_allowlist_single_valid_fp() {
    let fp = "a".repeat(64);
    let tmp = write_tmp(&format!("{fp}\n"));
    let set = load_fingerprint_allowlist(tmp.path()).await.unwrap();
    assert_eq!(set.len(), 1);
    assert!(set.contains(&[0xaa; 32]));
}

#[tokio::test]
async fn test_allowlist_with_colons() {
    let fp = format!("{}:{}", "b".repeat(32), "b".repeat(32));
    let tmp = write_tmp(&format!("{fp}\n"));
    let set = load_fingerprint_allowlist(tmp.path()).await.unwrap();
    assert_eq!(set.len(), 1);
    assert!(set.contains(&[0xbb; 32]));
}

#[tokio::test]
async fn test_allowlist_sha256_prefix() {
    let fp = format!("sha256:{}", "c".repeat(64));
    let tmp = write_tmp(&format!("{fp}\n"));
    let set = load_fingerprint_allowlist(tmp.path()).await.unwrap();
    assert_eq!(set.len(), 1);
    assert!(set.contains(&[0xcc; 32]));
}

/// Issue #358 — trailing inline comment after a fingerprint must parse.
#[tokio::test]
async fn test_allowlist_inline_comment() {
    let fp = "d".repeat(64);
    let body = format!("{fp}  # node-1 mTLS\n");
    let tmp = write_tmp(&body);
    let set = load_fingerprint_allowlist(tmp.path()).await.unwrap();
    assert_eq!(set.len(), 1);
    assert!(set.contains(&[0xdd; 32]));
}

#[tokio::test]
async fn test_allowlist_too_short_errors() {
    let tmp = write_tmp(&"a".repeat(63));
    let err = load_fingerprint_allowlist(tmp.path()).await.unwrap_err();
    assert!(
        err.to_string().contains("expected 64 hex chars"),
        "got: {err}"
    );
}

#[tokio::test]
async fn test_allowlist_too_long_errors() {
    let tmp = write_tmp(&"a".repeat(65));
    let err = load_fingerprint_allowlist(tmp.path()).await.unwrap_err();
    assert!(
        err.to_string().contains("expected 64 hex chars"),
        "got: {err}"
    );
}

#[tokio::test]
async fn test_allowlist_invalid_hex_errors() {
    // 64 chars, but `z` is non-hex → must hit the strict char check.
    let mut s = "a".repeat(63);
    s.push('z');
    let tmp = write_tmp(&s);
    let err = load_fingerprint_allowlist(tmp.path()).await.unwrap_err();
    assert!(
        err.to_string().contains("unexpected character"),
        "got: {err}"
    );
}

/// Issue #338 — embedded whitespace inside the hex run must error
/// with "unexpected character", not silently get stripped.
#[tokio::test]
async fn test_allowlist_embedded_whitespace_errors() {
    let body = format!("{} {}\n", "a".repeat(32), "a".repeat(32));
    let tmp = write_tmp(&body);
    let err = load_fingerprint_allowlist(tmp.path()).await.unwrap_err();
    assert!(
        err.to_string().contains("unexpected character"),
        "got: {err}"
    );
}

#[tokio::test]
async fn test_allowlist_tab_in_hex_errors() {
    let body = format!("{}\t{}\n", "a".repeat(32), "a".repeat(32));
    let tmp = write_tmp(&body);
    let err = load_fingerprint_allowlist(tmp.path()).await.unwrap_err();
    assert!(
        err.to_string().contains("unexpected character"),
        "got: {err}"
    );
}

#[tokio::test]
async fn test_allowlist_blank_lines_skipped() {
    let fp = "a".repeat(64);
    let body = format!("\n\n  \n{fp}\n\n   \n");
    let tmp = write_tmp(&body);
    let set = load_fingerprint_allowlist(tmp.path()).await.unwrap();
    assert_eq!(set.len(), 1);
}

#[tokio::test]
async fn test_allowlist_multiple_entries() {
    let fp_a = "a".repeat(64);
    let fp_b = "b".repeat(64);
    let fp_c = format!("{}:{}", "c".repeat(32), "c".repeat(32));
    let body = format!(
        "# header\n\
         {fp_a}\n\
         sha256:{fp_b}\n\
         {fp_c}\n"
    );
    let tmp = write_tmp(&body);
    let set = load_fingerprint_allowlist(tmp.path()).await.unwrap();
    assert_eq!(set.len(), 3);
    assert!(set.contains(&[0xaa; 32]));
    assert!(set.contains(&[0xbb; 32]));
    assert!(set.contains(&[0xcc; 32]));
}

#[tokio::test]
async fn test_allowlist_duplicate_entries_dedup() {
    let fp = "e".repeat(64);
    let body = format!("{fp}\n{fp}\n{fp}\n");
    let tmp = write_tmp(&body);
    let set = load_fingerprint_allowlist(tmp.path()).await.unwrap();
    // HashSet collapses dupes — exactly one fingerprint registered.
    assert_eq!(set.len(), 1);
    assert!(set.contains(&[0xee; 32]));
}

// -----------------------------------------------------------------------
// PEM parsers
// -----------------------------------------------------------------------

#[test]
fn test_pem_iter_certs_empty_errors() {
    let err = rustls_pki_pem_iter_certs(b"").unwrap_err();
    // No certs at all → either parse-error or "contained no certificates".
    // The empty input is not a parse failure, it's just zero certs.
    assert!(
        err.to_string().contains("no certificates") || err.to_string().contains("failed to parse"),
        "got: {err}"
    );
}

#[test]
fn test_pem_iter_certs_garbage_errors() {
    let err = rustls_pki_pem_iter_certs(b"not a pem file\n").unwrap_err();
    assert!(
        err.to_string().contains("no certificates") || err.to_string().contains("failed to parse"),
        "got: {err}"
    );
}

#[test]
fn test_pem_iter_certs_single_cert() {
    let pem = std::fs::read(
        crate::workspace_paths::workspace_root().join("tests/fixtures/tls/valid_cert.pem"),
    )
    .expect("regenerate fixtures via tests/fixtures/tls/regenerate.sh");
    let certs = rustls_pki_pem_iter_certs(&pem).unwrap();
    assert_eq!(
        certs.len(),
        1,
        "expected exactly one cert in valid_cert.pem"
    );
}

#[test]
fn test_pem_iter_certs_chain() {
    let pem = std::fs::read(
        crate::workspace_paths::workspace_root().join("tests/fixtures/tls/cert_chain.pem"),
    )
    .expect("regenerate fixtures via tests/fixtures/tls/regenerate.sh");
    let certs = rustls_pki_pem_iter_certs(&pem).unwrap();
    assert!(
        certs.len() >= 2,
        "expected leaf + intermediate, got {}",
        certs.len()
    );
}

#[test]
fn test_pem_parse_pkcs8_key() {
    let pem = std::fs::read(
        crate::workspace_paths::workspace_root().join("tests/fixtures/tls/valid_key_pkcs8.pem"),
    )
    .expect("regenerate fixtures via tests/fixtures/tls/regenerate.sh");
    let key = rustls_pki_pem_parse_private_key(&pem).unwrap();
    // PKCS#8 envelopes RSA / ECDSA / Ed25519. The discriminant tells us
    // rustls picked the right branch — any PrivateKeyDer variant is fine.
    let _ = key;
}

#[test]
fn test_pem_parse_rsa_key() {
    let pem = std::fs::read(
        crate::workspace_paths::workspace_root().join("tests/fixtures/tls/valid_key_rsa.pem"),
    )
    .expect("regenerate fixtures via tests/fixtures/tls/regenerate.sh");
    let key = rustls_pki_pem_parse_private_key(&pem).unwrap();
    let _ = key;
}

#[test]
fn test_pem_parse_sec1_key() {
    let pem = std::fs::read(
        crate::workspace_paths::workspace_root().join("tests/fixtures/tls/valid_key_sec1.pem"),
    )
    .expect("regenerate fixtures via tests/fixtures/tls/regenerate.sh");
    let key = rustls_pki_pem_parse_private_key(&pem).unwrap();
    let _ = key;
}

#[test]
fn test_pem_parse_garbage_errors() {
    let err = rustls_pki_pem_parse_private_key(b"not a pem file\n").unwrap_err();
    assert!(err.to_string().contains("failed to parse TLS key PEM"));
}

// -----------------------------------------------------------------------
// hex_short
// -----------------------------------------------------------------------

#[test]
fn test_hex_short_format() {
    // 6 bytes prefix → 12 hex chars + ellipsis.
    let mut fp = [0u8; 32];
    fp[0] = 0xde;
    fp[1] = 0xad;
    fp[2] = 0xbe;
    fp[3] = 0xef;
    fp[4] = 0x12;
    fp[5] = 0x34;
    // Bytes 6..32 must NOT appear in the output.
    for (i, slot) in fp.iter_mut().enumerate().skip(6) {
        *slot = (i as u8).wrapping_mul(7);
    }
    assert_eq!(hex_short(&fp), "deadbeef1234…");
}

#[test]
fn test_hex_short_truncates_to_6_bytes() {
    let fp = [0xff; 32];
    let s = hex_short(&fp);
    // Strip the trailing ellipsis (`…` is 3 bytes in UTF-8).
    let hex_only = s.trim_end_matches('…');
    assert_eq!(hex_only.len(), 12, "expected 6 bytes = 12 hex chars");
    assert_eq!(hex_only, "ffffffffffff");
}

// -----------------------------------------------------------------------
// FingerprintAllowlistVerifier
// -----------------------------------------------------------------------

fn make_x509_der_with_validity(
    subject: &str,
    not_before: time::OffsetDateTime,
    not_after: time::OffsetDateTime,
) -> Vec<u8> {
    let mut params = rcgen::CertificateParams::new(vec![subject.to_string()]).expect("params");
    params.not_before = not_before;
    params.not_after = not_after;
    let key = rcgen::KeyPair::generate().expect("keypair");
    params
        .self_signed(&key)
        .expect("self_signed")
        .der()
        .to_vec()
}

#[test]
fn test_verifier_accepts_allowlisted_fp() {
    use sha2::{Digest, Sha256};
    let now_dt = time::OffsetDateTime::now_utc();
    let valid_cert = make_x509_der_with_validity(
        "client.example",
        now_dt - time::Duration::hours(1),
        now_dt + time::Duration::hours(24),
    );
    let fp: [u8; 32] = Sha256::digest(&valid_cert).into();
    let mut allowlist = HashSet::new();
    allowlist.insert(fp);
    let verifier = FingerprintAllowlistVerifier { allowlist };
    let cert = rustls::pki_types::CertificateDer::from(valid_cert);
    let now = rustls::pki_types::UnixTime::now();
    let result = verifier.verify_client_cert(&cert, &[], now);
    assert!(result.is_ok(), "expected accept, got: {result:?}");
}

#[test]
fn test_verifier_rejects_expired_and_not_yet_valid_allowlisted_cert_std5_p2_11() {
    use sha2::{Digest, Sha256};
    let now_dt = time::OffsetDateTime::now_utc();
    let expired_cert = make_x509_der_with_validity(
        "expired.example",
        now_dt - time::Duration::days(10),
        now_dt - time::Duration::days(1),
    );
    let future_cert = make_x509_der_with_validity(
        "future.example",
        now_dt + time::Duration::days(1),
        now_dt + time::Duration::days(10),
    );
    let mut allowlist = HashSet::new();
    allowlist.insert(Sha256::digest(&expired_cert).into());
    allowlist.insert(Sha256::digest(&future_cert).into());
    let verifier = FingerprintAllowlistVerifier { allowlist };
    let now = rustls::pki_types::UnixTime::now();
    assert!(
        matches!(
            verifier.verify_client_cert(
                &rustls::pki_types::CertificateDer::from(expired_cert),
                &[],
                now
            ),
            Err(rustls::Error::InvalidCertificate(
                rustls::CertificateError::Expired
            ))
        ),
        "expired allowlisted client cert must be rejected"
    );
    assert!(
        matches!(
            verifier.verify_client_cert(
                &rustls::pki_types::CertificateDer::from(future_cert),
                &[],
                now
            ),
            Err(rustls::Error::InvalidCertificate(
                rustls::CertificateError::NotValidYet
            ))
        ),
        "not-yet-valid allowlisted client cert must be rejected"
    );
}

#[test]
fn test_verifier_rejects_unknown_fp() {
    let allowlist = HashSet::new();
    let verifier = FingerprintAllowlistVerifier { allowlist };
    let cert = rustls::pki_types::CertificateDer::from(b"unknown".to_vec());
    let now = rustls::pki_types::UnixTime::now();
    let err = verifier.verify_client_cert(&cert, &[], now).unwrap_err();
    assert!(
        err.to_string().contains("not in mTLS allowlist"),
        "got: {err}"
    );
}

#[test]
fn test_verifier_error_includes_truncated_fp() {
    let allowlist = HashSet::new();
    let verifier = FingerprintAllowlistVerifier { allowlist };
    let cert_bytes = b"some cert that won't be in the allowlist";
    let cert = rustls::pki_types::CertificateDer::from(cert_bytes.to_vec());
    let now = rustls::pki_types::UnixTime::now();
    let err = verifier.verify_client_cert(&cert, &[], now).unwrap_err();
    let msg = err.to_string();
    // Compute the expected truncated fp prefix and assert it's present.
    use sha2::{Digest, Sha256};
    let fp: [u8; 32] = Sha256::digest(cert_bytes).into();
    let short = hex_short(&fp);
    assert!(msg.contains(&short), "expected fp {short} in: {msg}");
    // And the trailing `…` must be there — the fp must be truncated,
    // not full-length.
    assert!(msg.contains('…'), "expected truncation marker in: {msg}");
}

#[test]
fn test_verifier_offer_client_auth_returns_true() {
    let verifier = FingerprintAllowlistVerifier {
        allowlist: HashSet::new(),
    };
    assert!(verifier.offer_client_auth());
}

#[test]
fn test_verifier_client_auth_mandatory_returns_true() {
    let verifier = FingerprintAllowlistVerifier {
        allowlist: HashSet::new(),
    };
    assert!(verifier.client_auth_mandatory());
    // Also exercise root_hint_subjects — it's a one-line getter that
    // would otherwise sit at zero coverage.
    assert_eq!(verifier.root_hint_subjects().len(), 0);
}

/// Build a bogus `DigitallySignedStruct` from the on-the-wire byte
/// format: 2-byte big-endian scheme + 2-byte big-endian signature
/// length + N signature bytes. `DigitallySignedStruct::new` is
/// crate-private in rustls 0.23, but the wire decoder is reachable
/// through `rustls::internal::msgs::codec::{Codec, Reader}`.
pub(super) fn bogus_dss() -> rustls::DigitallySignedStruct {
    use rustls::internal::msgs::codec::{Codec, Reader};
    // ED25519 = 0x0807. Sig length = 0x0040 (64). Then 64 zero bytes.
    let mut wire = Vec::with_capacity(4 + 64);
    wire.extend_from_slice(&[0x08, 0x07]);
    wire.extend_from_slice(&[0x00, 0x40]);
    wire.extend_from_slice(&[0u8; 64]);
    let mut reader = Reader::init(&wire);
    rustls::DigitallySignedStruct::read(&mut reader)
        .expect("hand-rolled wire bytes must round-trip the Codec")
}

/// Exercise the rustls `verify_tls{12,13}_signature` + `supported_verify_schemes`
/// trait methods on `FingerprintAllowlistVerifier`. We feed them a
/// deliberately invalid signature so the underlying ring-backed
/// verifier returns Err — that's fine, the test only asserts the
/// method runs to completion (covers the body) without panicking.
#[test]
fn test_verifier_signature_methods_run() {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let verifier = FingerprintAllowlistVerifier {
        allowlist: HashSet::new(),
    };
    // supported_verify_schemes is pure — must return non-empty.
    let schemes = verifier.supported_verify_schemes();
    assert!(
        !schemes.is_empty(),
        "ring provider must expose at least one signature scheme"
    );

    // verify_tls{12,13}_signature: feed bogus inputs and expect Err.
    let cert = rustls::pki_types::CertificateDer::from(vec![0u8; 32]);
    let dss = bogus_dss();
    let _ = verifier.verify_tls12_signature(b"bogus message", &cert, &dss);
    let _ = verifier.verify_tls13_signature(b"bogus message", &cert, &dss);
}

// -----------------------------------------------------------------------
// FingerprintPinServerVerifier (#1678) — outbound server-cert pinning.
// Mirror of the inbound FingerprintAllowlistVerifier tests above.
// -----------------------------------------------------------------------

pub(super) fn server_name(host: &str) -> rustls::pki_types::ServerName<'static> {
    rustls::pki_types::ServerName::try_from(host.to_string()).unwrap()
}

/// Build a single-host pin map: `host` → SHA-256(`cert_bytes`).
pub(super) fn pin_map(host: &str, cert_bytes: &[u8]) -> PinnedFingerprints {
    use sha2::{Digest, Sha256};
    let fp: [u8; 32] = Sha256::digest(cert_bytes).into();
    let mut set = HashSet::new();
    set.insert(fp);
    let mut map = HashMap::new();
    map.insert(normalize_host_key(host), set);
    PinnedFingerprints::try_from_map(map).expect("one host, one pin")
}

#[test]
fn pin_verifier_accepts_matching_fingerprint() {
    use rustls::client::danger::ServerCertVerifier;
    let _ = rustls::crypto::ring::default_provider().install_default();
    let now_dt = time::OffsetDateTime::now_utc();
    let cert_bytes = make_x509_der_with_validity(
        "peer.example",
        now_dt - time::Duration::hours(1),
        now_dt + time::Duration::hours(24),
    );
    let verifier = FingerprintPinServerVerifier::new(
        pin_map("peer.example", &cert_bytes),
        UnpinnedHostPolicy::Reject,
    );
    let cert = rustls::pki_types::CertificateDer::from(cert_bytes);
    let now = rustls::pki_types::UnixTime::now();
    let res = verifier.verify_server_cert(&cert, &[], &server_name("peer.example"), &[], now);
    assert!(res.is_ok(), "matching pinned fp must be accepted: {res:?}");
}

#[test]
fn pin_verifier_rejects_expired_and_not_yet_valid_cert_std5_p2_11() {
    use rustls::client::danger::ServerCertVerifier;
    let _ = rustls::crypto::ring::default_provider().install_default();
    let now_dt = time::OffsetDateTime::now_utc();
    let expired = make_x509_der_with_validity(
        "peer.example",
        now_dt - time::Duration::days(10),
        now_dt - time::Duration::days(1),
    );
    let future = make_x509_der_with_validity(
        "peer.example",
        now_dt + time::Duration::days(1),
        now_dt + time::Duration::days(10),
    );
    let now = rustls::pki_types::UnixTime::now();
    let exp_verifier = FingerprintPinServerVerifier::new(
        pin_map("peer.example", &expired),
        UnpinnedHostPolicy::Reject,
    );
    assert!(matches!(
        exp_verifier.verify_server_cert(
            &rustls::pki_types::CertificateDer::from(expired),
            &[],
            &server_name("peer.example"),
            &[],
            now,
        ),
        Err(rustls::Error::InvalidCertificate(
            rustls::CertificateError::Expired
        ))
    ));
    let fut_verifier = FingerprintPinServerVerifier::new(
        pin_map("peer.example", &future),
        UnpinnedHostPolicy::Reject,
    );
    assert!(matches!(
        fut_verifier.verify_server_cert(
            &rustls::pki_types::CertificateDer::from(future),
            &[],
            &server_name("peer.example"),
            &[],
            now,
        ),
        Err(rustls::Error::InvalidCertificate(
            rustls::CertificateError::NotValidYet
        ))
    ));
}

#[test]
fn pin_verifier_rejects_wrong_fingerprint_for_pinned_host() {
    use rustls::client::danger::ServerCertVerifier;
    let verifier = FingerprintPinServerVerifier::new(
        pin_map("peer.example", b"the pinned cert"),
        UnpinnedHostPolicy::AcceptAny,
    );
    // Different cert bytes for the SAME pinned host → must reject even
    // though the fallthrough is AcceptAny (a pinned host is fail-closed).
    let cert = rustls::pki_types::CertificateDer::from(b"an IMPOSTER cert".to_vec());
    let now = rustls::pki_types::UnixTime::now();
    let err = verifier
        .verify_server_cert(&cert, &[], &server_name("peer.example"), &[], now)
        .unwrap_err();
    assert!(
        err.to_string().contains("not pinned for host"),
        "got: {err}"
    );
}

#[test]
fn pin_verifier_reject_policy_refuses_unpinned_host() {
    use rustls::client::danger::ServerCertVerifier;
    let verifier = FingerprintPinServerVerifier::new(
        pin_map("peer.example", b"pinned cert"),
        UnpinnedHostPolicy::Reject,
    );
    let cert = rustls::pki_types::CertificateDer::from(b"whatever".to_vec());
    let now = rustls::pki_types::UnixTime::now();
    let err = verifier
        .verify_server_cert(&cert, &[], &server_name("other.example"), &[], now)
        .unwrap_err();
    assert!(err.to_string().contains("is not pinned"), "got: {err}");
}

#[test]
fn pin_verifier_acceptany_policy_passes_unpinned_host() {
    use rustls::client::danger::ServerCertVerifier;
    let verifier = FingerprintPinServerVerifier::new(
        pin_map("peer.example", b"pinned cert"),
        UnpinnedHostPolicy::AcceptAny,
    );
    let cert = rustls::pki_types::CertificateDer::from(b"unpinned-host cert".to_vec());
    let now = rustls::pki_types::UnixTime::now();
    let res = verifier.verify_server_cert(&cert, &[], &server_name("other.example"), &[], now);
    assert!(
        res.is_ok(),
        "AcceptAny fallthrough must pass unpinned host: {res:?}"
    );
}

/// CRITICAL (#1678 5-agent vote 4d3ea1c5): the pin verifier MUST do REAL
/// handshake-signature verification, never a stub. A stubbed
/// `verify_tls13_signature` returning Ok would accept a replayed pinned
/// cert the attacker never held the key for. Feed a bogus signature and
/// assert the method returns Err — proving it delegates to the real
/// ring-backed `rustls::crypto::verify_tls13_signature`.
#[test]
fn pin_verifier_signature_methods_are_not_stubbed() {
    use rustls::client::danger::ServerCertVerifier;
    let _ = rustls::crypto::ring::default_provider().install_default();
    let verifier = FingerprintPinServerVerifier::new(
        pin_map("peer.example", b"some other cert"),
        UnpinnedHostPolicy::Reject,
    );
    assert!(!verifier.supported_verify_schemes().is_empty());
    let cert = rustls::pki_types::CertificateDer::from(vec![0u8; 32]);
    let dss = bogus_dss();
    assert!(
        verifier
            .verify_tls12_signature(b"bogus", &cert, &dss)
            .is_err(),
        "verify_tls12_signature must REJECT a bogus signature (real crypto, not a stub)"
    );
    assert!(
        verifier
            .verify_tls13_signature(b"bogus", &cert, &dss)
            .is_err(),
        "verify_tls13_signature must REJECT a bogus signature (real crypto, not a stub)"
    );
}

/// The v2 TOP_RISK: URL host → rustls `ServerName` must round-trip to the
/// same canonical key that `normalize_host_key` produces at load time,
/// for both DNS names (case-folded) and IP literals.
#[test]
fn peer_pin_host_key_round_trips() {
    // DNS, mixed case → both sides lowercase.
    assert_eq!(normalize_host_key("Peer.Example.COM"), "peer.example.com");
    assert_eq!(
        server_name_host_key(&server_name("Peer.Example.COM")).as_deref(),
        Some("peer.example.com")
    );
    // IPv4 literal → identical canonical string on both sides.
    assert_eq!(normalize_host_key("192.168.1.5"), "192.168.1.5");
    assert_eq!(
        server_name_host_key(&server_name("192.168.1.5")).as_deref(),
        Some("192.168.1.5")
    );
}

#[test]
fn peer_fingerprint_map_parses_host_and_fp() {
    let fp_a = "a".repeat(64);
    let fp_b = format!("{}:{}", "b".repeat(32), "b".repeat(32));
    let body = format!(
        "# comment line\n\
         peer-one.example {fp_a}\n\
         \n\
         PEER-TWO.example sha256:{fp_b}   # inline note\n\
         peer-one.example {}\n", // second fp for host one (rotation)
        "c".repeat(64)
    );
    let tmp = write_tmp(&body);
    let map = load_peer_fingerprint_map(tmp.path()).unwrap();
    assert_eq!(map.len(), 2, "two distinct hosts");
    assert_eq!(map.pin_count(), 3, "three pins in all");
    assert_eq!(
        map.get("peer-one.example").map(HashSet::len),
        Some(2),
        "host one has two pinned fps"
    );
    assert!(
        map.get("peer-two.example").is_some(),
        "host key is lowercased"
    );
}

#[test]
fn peer_fingerprint_map_empty_file_is_fail_closed_error() {
    let tmp = write_tmp("# only comments\n\n   \n");
    let err = load_peer_fingerprint_map(tmp.path()).unwrap_err();
    assert!(
        err.to_string().contains("contained no entries"),
        "got: {err}"
    );
}

/// #9954 / #8950 / #10381 behavioural read-only proof for
/// `read_pin_file_capped`:
/// 1. A `0o400` read-only pin file inside a `0o500` read-only directory
///    loads cleanly and its bytes, length, and mtime are unchanged
///    (any `O_WRONLY`/`O_RDWR`/`O_APPEND`/`O_TRUNC` flag fails on a `0o400`
///    file for a non-root runner, and any `O_CREAT`/temp-file write fails
///    in a `0o500` directory).
/// 2. A missing path inside both a `0o500` read-only directory and a
///    writable `0o700` directory returns `Err` without creating any file
///    (proving no `O_CREAT`/`create_new` flag is set).
#[cfg(unix)]
#[test]
fn pin_file_open_is_read_only_8950_9954() {
    use std::os::unix::fs::PermissionsExt as _;

    let body = pin_file_cases::valid_pin_line();

    // 1. Read-only file (0o400) inside a read-only directory (0o500).
    let ro_dir = tempfile::tempdir().expect("ro tempdir");
    let pin_path = ro_dir.path().join("pins.txt");
    std::fs::write(&pin_path, &body).expect("write pins");
    std::fs::set_permissions(&pin_path, std::fs::Permissions::from_mode(0o400))
        .expect("chmod 0400 pin file");
    let meta_before = std::fs::metadata(&pin_path).expect("metadata before");
    std::fs::set_permissions(ro_dir.path(), std::fs::Permissions::from_mode(0o500))
        .expect("chmod 0500 dir");

    let pins = load_peer_fingerprint_map(&pin_path).expect("read-only pin file in 0500 dir loads");
    assert_eq!((pins.len(), pins.pin_count()), (1, 1));
    assert_eq!(
        std::fs::read_to_string(&pin_path).expect("re-read"),
        body,
        "the pin file bytes must be unchanged"
    );
    let meta_after = std::fs::metadata(&pin_path).expect("metadata after");
    assert_eq!(meta_before.len(), meta_after.len(), "length unchanged");
    assert_eq!(
        meta_before.modified().ok(),
        meta_after.modified().ok(),
        "mtime unchanged"
    );

    // 2a. Missing file in 0o500 directory fails without creating anything.
    let missing_ro = ro_dir.path().join("does-not-exist.txt");
    assert!(
        load_peer_fingerprint_map(&missing_ro).is_err(),
        "missing pin file in 0500 dir must fail"
    );
    assert!(
        !missing_ro.exists(),
        "read-only open must never create a missing file in 0500 dir"
    );

    // Restore writable perms so TempDir cleanup succeeds.
    std::fs::set_permissions(ro_dir.path(), std::fs::Permissions::from_mode(0o700))
        .expect("restore dir perms");
    std::fs::set_permissions(&pin_path, std::fs::Permissions::from_mode(0o600))
        .expect("restore file perms");

    // 2b. Missing file in a writable 0o700 directory also fails and is never created.
    let rw_dir = tempfile::tempdir().expect("rw tempdir");
    let missing_rw = rw_dir.path().join("must-not-be-created.txt");
    assert!(
        load_peer_fingerprint_map(&missing_rw).is_err(),
        "missing pin file in 0700 dir must fail"
    );
    assert!(
        !missing_rw.exists(),
        "read-only open must never create a missing file in 0700 dir"
    );
}
