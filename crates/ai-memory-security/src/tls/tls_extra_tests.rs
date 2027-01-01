// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

#![cfg(test)]

use super::acceptor::resolve_bound_peer_id;
use super::config::warn_if_key_perms_loose;
use super::pins::allowlist_contains_ct;
use super::tls_tests::{pin_map, write_tmp};
use super::*;

#[test]
fn peer_fingerprint_map_rejects_missing_fingerprint_field() {
    let tmp = write_tmp("peer-one.example\n");
    let err = load_peer_fingerprint_map(tmp.path()).unwrap_err();
    assert!(err.to_string().contains("expected"), "got: {err}");
}

#[test]
fn peer_fingerprint_map_rejects_extra_field() {
    let body = format!("peer.example {} extra-junk\n", "a".repeat(64));
    let tmp = write_tmp(&body);
    let err = load_peer_fingerprint_map(tmp.path()).unwrap_err();
    assert!(err.to_string().contains("exactly two fields"), "got: {err}");
}

/// #9954 — every degenerate pin-file form is refused by the runtime
/// loader with its exact reason, every valid form is accepted, and no
/// row blocks past the row deadline (a FIFO with no writer, a 100K+
/// file). The expected column is written by hand in `pin_file_cases`.
#[cfg(unix)]
#[test]
fn peer_fingerprint_loader_degenerate_table_9954() {
    use pin_file_cases::{
        CASE_ROWS, OVERSIZE_100K_BYTES, OVERSIZE_REFUSAL_CEILING, build_cases, loader_verdict,
    };
    let dir = tempfile::tempdir().expect("tempdir");
    let cases = build_cases(dir.path());
    assert_eq!(cases.len(), CASE_ROWS, "pin-file table row count");
    let mut wrong = Vec::new();
    for case in &cases {
        let started = std::time::Instant::now();
        let got = loader_verdict(&case.path);
        let elapsed = started.elapsed();
        if got != case.expect {
            wrong.push(format!(
                "{}: got {got:?}, want {:?}",
                case.name, case.expect
            ));
        }
        if case.name == "100K+ input" && elapsed > OVERSIZE_REFUSAL_CEILING {
            wrong.push(format!(
                "{}: {OVERSIZE_100K_BYTES}-byte refusal took {elapsed:?}",
                case.name
            ));
        }
    }
    assert!(wrong.is_empty(), "loader rows wrong:\n{}", wrong.join("\n"));
}

/// #9954 — `PinnedFingerprints` cannot hold an empty pin set (CBC-03):
/// both empty shapes are refused with their exact reason.
#[test]
fn pinned_fingerprints_refuses_empty_shapes_9954() {
    let empty = PinnedFingerprints::try_from_map(HashMap::new()).map(|_| ());
    assert_eq!(
        empty.map_err(|e| format!("{e:#}")),
        Err("peer fingerprint file pin set is empty".to_string())
    );
    let hollow = PinnedFingerprints::try_from_map(HashMap::from([(
        "peer.example".to_string(),
        HashSet::new(),
    )]))
    .map(|_| ());
    assert_eq!(
        hollow.map_err(|e| format!("{e:#}")),
        Err("peer fingerprint file host `peer.example` has no pinned fingerprint".to_string())
    );
}

#[test]
fn select_sync_tls_mode_precedence_1794() {
    // Pinning wins over the insecure opt-out — a pinned host is verified
    // by fingerprint, so #2448's require-flag never refuses it.
    assert_eq!(
        select_sync_tls_mode(true, true, true).unwrap(),
        SyncTlsMode::Pinning
    );
    assert_eq!(
        select_sync_tls_mode(false, true, true).unwrap(),
        SyncTlsMode::Pinning
    );
    // Explicit insecure opt-out when pinning is off — only reachable once
    // the operator ALSO clears the #2448 require-flag.
    assert_eq!(
        select_sync_tls_mode(true, false, false).unwrap(),
        SyncTlsMode::AcceptAny
    );
    // Secure default — CA validation.
    assert_eq!(
        select_sync_tls_mode(false, false, true).unwrap(),
        SyncTlsMode::CaValidated
    );
    assert_eq!(
        select_sync_tls_mode(false, false, false).unwrap(),
        SyncTlsMode::CaValidated
    );
}

/// #2448 — the accept-ANY arm is fail-closed at the mode selector, so no
/// caller can resolve it while server verification is required. The
/// refusal must name the SECURE remedies before the escape hatch.
#[test]
fn two_whitespace_fields_returns_err_on_empty_line_9630() {
    let err = two_whitespace_fields("   \t  ", "pins", "`<host> <fp>`", 7)
        .expect_err("#9630: empty/whitespace line must return typed Err, never panic");
    assert!(
        err.to_string().contains("got empty line"),
        "unexpected error: {err}"
    );
}

#[test]
fn select_sync_tls_mode_refuses_accept_any_when_verify_required_2448() {
    let err = select_sync_tls_mode(true, false, true)
        .expect_err("insecure opt-out must be refused while verification is required");
    let msg = err.to_string();
    assert!(msg.contains("--insecure-skip-server-verify"), "{msg}");
    // Secure remedies first…
    assert!(msg.contains("--ca-cert"), "{msg}");
    assert!(msg.contains(FED_PEER_FINGERPRINTS_ENV), "{msg}");
    // …escape hatch named last, so an operator reading the refusal is
    // steered to fix the posture rather than to disable the control.
    assert!(msg.contains(FED_REQUIRE_SERVER_VERIFY_ENV), "{msg}");
    assert!(
        msg.find("--ca-cert").unwrap() < msg.find(FED_REQUIRE_SERVER_VERIFY_ENV).unwrap(),
        "the secure remedy must precede the escape hatch: {msg}"
    );
}

#[test]
fn build_pinning_client_config_with_client_cert() {
    install_default_tls_crypto_provider();
    let cert = crate::workspace_paths::workspace_root().join("tests/fixtures/tls/valid_cert.pem");
    let key =
        crate::workspace_paths::workspace_root().join("tests/fixtures/tls/valid_key_pkcs8.pem");
    let cfg = build_rustls_pinning_client_config(
        pin_map("peer.example", b"x"),
        Some(cert.as_path()),
        Some(key.as_path()),
    )
    .expect("pinning client config with client cert (mTLS identity) must build");
    drop(cfg);
}

#[test]
fn build_pinning_client_config_without_client_cert() {
    install_default_tls_crypto_provider();
    let cfg = build_rustls_pinning_client_config(pin_map("peer.example", b"x"), None, None)
        .expect("pinning client config with no client auth must build");
    drop(cfg);
}

// -----------------------------------------------------------------------
// H3 — TLS version pinning. Both server configs MUST negotiate only
// TLS 1.2 or TLS 1.3; legacy versions are off the table.
// -----------------------------------------------------------------------

#[test]
fn test_supported_protocol_versions_pinned_to_tls12_and_tls13() {
    // The exported constant must list exactly TLS 1.3 (preferred) and
    // TLS 1.2 (floor) in that order. If a future rustls upgrade adds
    // a fourth `SupportedProtocolVersion` we want this test to fail
    // so the H3 review surfaces the change.
    assert_eq!(
        SUPPORTED_PROTOCOL_VERSIONS.len(),
        2,
        "expected exactly 2 pinned versions (TLS 1.3 + TLS 1.2)"
    );
    // rustls's `SupportedProtocolVersion::version` exposes the
    // wire-level `ProtocolVersion` enum. TLS 1.3 = 0x0304,
    // TLS 1.2 = 0x0303 (per RFC 8446 §4.1.2 / RFC 5246 §A.1).
    let v0 = SUPPORTED_PROTOCOL_VERSIONS[0].version;
    let v1 = SUPPORTED_PROTOCOL_VERSIONS[1].version;
    assert_eq!(v0, rustls::ProtocolVersion::TLSv1_3, "TLS 1.3 preferred");
    assert_eq!(v1, rustls::ProtocolVersion::TLSv1_2, "TLS 1.2 floor");
}

#[tokio::test]
async fn test_load_rustls_config_pins_tls13_and_tls12() {
    // End-to-end: build a real ServerConfig via the production
    // helper and assert it accepts ONLY TLS 1.2 + TLS 1.3.
    install_default_tls_crypto_provider();
    let cert = crate::workspace_paths::workspace_root().join("tests/fixtures/tls/valid_cert.pem");
    let key =
        crate::workspace_paths::workspace_root().join("tests/fixtures/tls/valid_key_pkcs8.pem");

    // `rustls::ServerConfig`'s `versions` field is private in 0.23+,
    // so we assert version pinning at the input layer (the
    // `SUPPORTED_PROTOCOL_VERSIONS` constant the production builder
    // consumes) and rely on the test above
    // (`test_supported_protocol_versions_pinned_to_tls12_and_tls13`)
    // for the strict version-list assertion. Here we just confirm
    // the production async path consumes that constant successfully.
    let _config = load_rustls_config(&cert, &key)
        .await
        .expect("load_rustls_config must succeed with valid fixtures");

    // And exercise the mTLS path's protocol pinning by building a
    // FingerprintAllowlistVerifier + ServerConfig with the same
    // version-list input the production builder uses. A successful
    // build is sufficient — rustls refuses to construct a
    // ServerConfig if the version list is empty or malformed.
    let cert_pem = std::fs::read(&cert).unwrap();
    let key_pem = std::fs::read(&key).unwrap();
    let certs = rustls_pki_pem_iter_certs(&cert_pem).unwrap();
    let signing_key = rustls_pki_pem_parse_private_key(&key_pem).unwrap();
    let _server_config =
        rustls::ServerConfig::builder_with_protocol_versions(SUPPORTED_PROTOCOL_VERSIONS)
            .with_no_client_auth()
            .with_single_cert(certs, signing_key)
            .expect("ServerConfig with pinned versions must build");
}

// -----------------------------------------------------------------------
// H4 — loose-permission warning. The check is best-effort + WARN-only
// by design; we exercise the path on Unix where it has observable
// semantics, and confirm it's a no-op when permissions are tight.
// -----------------------------------------------------------------------

/// Shared `MakeWriter` shim for the H4 WARN-capture tests. Uses an
/// `Arc<Mutex<Vec<u8>>>` so the test can inspect every byte the
/// subscriber emitted after the WARN call. Defined outside the
/// per-test fn so the `MakeWriter` impl is namespace-stable.
#[cfg(unix)]
#[derive(Clone, Default)]
struct WarnBuf(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);

#[cfg(unix)]
impl std::io::Write for WarnBuf {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(b);
        Ok(b.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[cfg(unix)]
impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for WarnBuf {
    type Writer = WarnBuf;
    fn make_writer(&'a self) -> Self::Writer {
        self.clone()
    }
}

#[cfg(unix)]
#[test]
fn test_warn_if_key_perms_loose_emits_warn_on_world_readable() {
    // #4088: the `tracing` callsite-interest cache is process-global; a
    // sibling test with no subscriber can pin a callsite to `never` and this
    // capture then reads nothing (the #3426 mechanism). Run alone in a child.
    if crate::config::run_env_isolated_child_or_spawn(
        "tls::tls_extra_tests::test_warn_if_key_perms_loose_emits_warn_on_world_readable",
    ) {
        return;
    }
    use std::os::unix::fs::PermissionsExt as _;
    use tracing::Level;

    let sink = WarnBuf::default();
    let buf = sink.0.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_max_level(Level::WARN)
        .with_writer(sink)
        .without_time()
        .finish();

    let key = crate::test_tmp_retain::SidecarTempFile::new().unwrap();
    std::fs::write(key.path(), b"dummy keymat").unwrap();
    std::fs::set_permissions(key.path(), std::fs::Permissions::from_mode(0o644)).unwrap();

    tracing::subscriber::with_default(subscriber, || {
        warn_if_key_perms_loose(key.path());
    });

    let captured = String::from_utf8(buf.lock().unwrap().clone()).unwrap();
    assert!(
        captured.contains("group- or world-accessible"),
        "expected WARN about loose perms, got: {captured:?}"
    );
    assert!(
        captured.contains("0600"),
        "expected guidance pointer to 0600 in WARN, got: {captured:?}"
    );
}

#[cfg(unix)]
#[test]
fn test_warn_if_key_perms_loose_silent_on_0600() {
    // #4088: the `tracing` callsite-interest cache is process-global; a
    // sibling test with no subscriber can pin a callsite to `never` and this
    // capture then reads nothing (the #3426 mechanism). Run alone in a child.
    if crate::config::run_env_isolated_child_or_spawn(
        "tls::tls_extra_tests::test_warn_if_key_perms_loose_silent_on_0600",
    ) {
        return;
    }
    use std::os::unix::fs::PermissionsExt as _;
    use tracing::Level;

    let sink = WarnBuf::default();
    let buf = sink.0.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_max_level(Level::WARN)
        .with_writer(sink)
        .without_time()
        .finish();

    let key = crate::test_tmp_retain::SidecarTempFile::new().unwrap();
    std::fs::write(key.path(), b"dummy keymat").unwrap();
    std::fs::set_permissions(key.path(), std::fs::Permissions::from_mode(0o600)).unwrap();

    tracing::subscriber::with_default(subscriber, || {
        warn_if_key_perms_loose(key.path());
    });

    let captured = String::from_utf8(buf.lock().unwrap().clone()).unwrap();
    assert!(
        !captured.contains("group- or world-accessible"),
        "0600 perms must NOT trigger the WARN; got: {captured:?}"
    );
}

// -----------------------------------------------------------------------
// M1 — constant-time allowlist membership. We can't assert timing
// directly in a unit test (jitter / scheduler noise), but we can
// assert the correctness of the function on a populated allowlist
// and on a near-miss (single-byte difference) to confirm the
// XOR-fold runs the full 32 bytes before reporting.
// -----------------------------------------------------------------------

#[test]
fn test_allowlist_contains_ct_matches_real_entry() {
    let mut allowlist = HashSet::new();
    allowlist.insert([0xaa; 32]);
    allowlist.insert([0xbb; 32]);
    allowlist.insert([0xcc; 32]);
    assert!(allowlist_contains_ct(&allowlist, &[0xbb; 32]));
}

#[test]
fn test_allowlist_contains_ct_rejects_one_byte_off() {
    let mut allowlist = HashSet::new();
    allowlist.insert([0xaa; 32]);
    let mut near = [0xaa; 32];
    near[31] = 0xab; // single-byte flip
    assert!(!allowlist_contains_ct(&allowlist, &near));
}

#[test]
fn test_allowlist_contains_ct_empty_allowlist_rejects() {
    let allowlist = HashSet::new();
    assert!(!allowlist_contains_ct(&allowlist, &[0u8; 32]));
}

// -----------------------------------------------------------------------
// C-5 (#699): close the `load_mtls_rustls_config` gap.
//
// The mTLS server config path was completely uncovered at lib-tier
// (38 lines / 38 misses → tls.rs sat at 92.94%). These tests drive
// the happy path against the real PEM fixtures, the empty-allowlist
// refusal, and the read-error branches for the cert + key paths.
// -----------------------------------------------------------------------

#[tokio::test]
async fn test_load_mtls_rustls_config_happy_path() {
    install_default_tls_crypto_provider();
    let cert = crate::workspace_paths::workspace_root().join("tests/fixtures/tls/valid_cert.pem");
    let key =
        crate::workspace_paths::workspace_root().join("tests/fixtures/tls/valid_key_pkcs8.pem");
    // Build a single-entry allowlist on disk; the parser converts hex
    // into a [u8; 32] which goes into the verifier. Hex content is
    // irrelevant to the builder — it just needs to be non-empty so
    // the empty-allowlist refusal does not trip.
    let allowlist = crate::test_tmp_retain::SidecarTempFile::new().unwrap();
    std::fs::write(allowlist.path(), format!("{}\n", "a".repeat(64))).unwrap();

    let config = load_mtls_rustls_config(&cert, &key, allowlist.path())
        .await
        .expect("mTLS server config build with valid cert+key+allowlist");
    // Returned RustlsConfig is opaque; success of the ?-cascade is
    // the contract.
    drop(config);
}

#[tokio::test]
async fn test_load_mtls_rustls_config_empty_allowlist_refuses() {
    // Line 148-152: the operator-friendly refusal when an allowlist
    // file parses but contains zero fingerprints. We deliberately
    // never reach the cert/key reads.
    let cert = crate::workspace_paths::workspace_root().join("tests/fixtures/tls/valid_cert.pem");
    let key =
        crate::workspace_paths::workspace_root().join("tests/fixtures/tls/valid_key_pkcs8.pem");
    let allowlist = crate::test_tmp_retain::SidecarTempFile::new().unwrap();
    // Comment-only allowlist — parses successfully, but the set is empty.
    std::fs::write(allowlist.path(), "# nothing here\n").unwrap();

    let err = load_mtls_rustls_config(&cert, &key, allowlist.path())
        .await
        .expect_err("empty allowlist must refuse to start");
    let msg = err.to_string();
    assert!(
        msg.contains("empty") && msg.contains("refuse"),
        "expected refuse-to-start error, got: {msg}"
    );
}

#[tokio::test]
async fn test_load_mtls_rustls_config_missing_cert_errors() {
    // Line 156-158: cert-read failure path inside the mTLS builder.
    let cert = std::path::PathBuf::from("/does/not/exist/mtls-cert.pem");
    let key =
        crate::workspace_paths::workspace_root().join("tests/fixtures/tls/valid_key_pkcs8.pem");
    let allowlist = crate::test_tmp_retain::SidecarTempFile::new().unwrap();
    std::fs::write(allowlist.path(), format!("{}\n", "b".repeat(64))).unwrap();

    let err = load_mtls_rustls_config(&cert, &key, allowlist.path())
        .await
        .expect_err("missing cert must error");
    assert!(
        err.to_string().contains("failed to read TLS cert"),
        "got: {err}"
    );
}

#[tokio::test]
async fn test_load_mtls_rustls_config_missing_key_errors() {
    // Line 159-161: key-read failure path inside the mTLS builder.
    let cert = crate::workspace_paths::workspace_root().join("tests/fixtures/tls/valid_cert.pem");
    let key = std::path::PathBuf::from("/does/not/exist/mtls-key.pem");
    let allowlist = crate::test_tmp_retain::SidecarTempFile::new().unwrap();
    std::fs::write(allowlist.path(), format!("{}\n", "c".repeat(64))).unwrap();

    let err = load_mtls_rustls_config(&cert, &key, allowlist.path())
        .await
        .expect_err("missing key must error");
    assert!(
        err.to_string().contains("failed to read TLS key"),
        "got: {err}"
    );
}

#[tokio::test]
async fn test_load_mtls_rustls_config_missing_allowlist_errors() {
    // The first read inside load_mtls_rustls_config — the allowlist
    // file itself — must surface a clean error envelope when the
    // file does not exist.
    let cert = crate::workspace_paths::workspace_root().join("tests/fixtures/tls/valid_cert.pem");
    let key =
        crate::workspace_paths::workspace_root().join("tests/fixtures/tls/valid_key_pkcs8.pem");
    let allowlist = std::path::PathBuf::from("/does/not/exist/allowlist.txt");

    let err = load_mtls_rustls_config(&cert, &key, &allowlist)
        .await
        .expect_err("missing allowlist must error");
    assert!(
        err.to_string().contains("failed to read mTLS allowlist"),
        "got: {err}"
    );
}

// -----------------------------------------------------------------------
// #2045 L6 — cert-peer-binding acceptor glue.
// -----------------------------------------------------------------------

#[test]
fn resolve_bound_peer_id_matches_and_degrades() {
    let leaf = rustls::pki_types::CertificateDer::from(vec![1u8, 2, 3, 4]);
    let pin256 = CertPin::sha256_of_der(leaf.as_ref());
    let pin384 = CertPin::sha384_of_der(leaf.as_ref());
    let mut map: HashMap<CertPin, String> = HashMap::new();
    map.insert(pin256, "peer-x".to_string());
    // Presenting leaf's SHA-256 pin is bound → its operator peer-id.
    assert_eq!(
        resolve_bound_peer_id(Some(std::slice::from_ref(&leaf)), &map).as_deref(),
        Some("peer-x")
    );
    // No client cert at all (non-mTLS) → None.
    assert_eq!(resolve_bound_peer_id(None, &map), None);
    assert_eq!(resolve_bound_peer_id(Some(&[]), &map), None);
    // Cert present but its fingerprint carries no binding (legacy) → None.
    let other = rustls::pki_types::CertificateDer::from(vec![9u8, 9, 9]);
    assert_eq!(
        resolve_bound_peer_id(Some(std::slice::from_ref(&other)), &map),
        None
    );
    // CNSA 2.0 SHA-384 pin resolves cleanly.
    let map384 = HashMap::from([(pin384, "peer-cnsa2".to_string())]);
    assert_eq!(
        resolve_bound_peer_id(Some(std::slice::from_ref(&leaf)), &map384).as_deref(),
        Some("peer-cnsa2")
    );
    // Dual pins agreeing on the same peer-id resolve cleanly.
    let mut map_agree = map.clone();
    map_agree.insert(pin384, "peer-x".to_string());
    assert_eq!(
        resolve_bound_peer_id(Some(std::slice::from_ref(&leaf)), &map_agree).as_deref(),
        Some("peer-x")
    );
    // Conflicting SHA-384 vs SHA-256 bindings for the same cert fail closed (None).
    let mut map_conflict = map;
    map_conflict.insert(pin384, "peer-other".to_string());
    assert_eq!(
        resolve_bound_peer_id(Some(std::slice::from_ref(&leaf)), &map_conflict),
        None
    );
}

#[tokio::test]
async fn cert_extension_service_injects_extension() {
    use tower::ServiceExt as _;
    // Inner service echoes back whatever ClientCertPeerId the wrapper
    // inserted into the request extensions.
    let inner = tower::service_fn(|req: axum::http::Request<()>| async move {
        let got = req.extensions().get::<ClientCertPeerId>().cloned();
        Ok::<_, std::convert::Infallible>(got)
    });
    let svc = CertExtensionService {
        inner,
        cert_peer_id: ClientCertPeerId(Some("peer-x".to_string())),
        insert_peer: true,
        cert_agent: None,
    };
    let echoed = svc
        .oneshot(axum::http::Request::new(()))
        .await
        .expect("inner service infallible");
    assert_eq!(
        echoed.expect("extension must be present").0.as_deref(),
        Some("peer-x"),
        "CertExtensionService::call must inject the ClientCertPeerId extension"
    );
}

#[test]
fn two_whitespace_fields_enforces_exactly_two() {
    assert_eq!(
        two_whitespace_fields("a  b", "L", "`<a> <b>`", 1).unwrap(),
        ("a", "b")
    );
    assert!(
        two_whitespace_fields("a", "L", "`<a> <b>`", 1)
            .unwrap_err()
            .to_string()
            .contains("got only")
    );
    assert!(
        two_whitespace_fields("a b c", "L", "`<a> <b>`", 1)
            .unwrap_err()
            .to_string()
            .contains("exactly two")
    );
}

/// #2677 — `host_is_loopback` exactness is load-bearing for the #2477
/// plaintext exemption. A future refactor to `starts_with("127.")` or
/// `contains("localhost")` would accept spoof hosts while every happy-
/// path test still passed (false-success class).
#[test]
fn host_is_loopback_exact_only_refuses_spoof_shapes_2677() {
    for good in ["127.0.0.1", "::1", "localhost", "0:0:0:0:0:0:0:1", "[::1]"] {
        assert!(
            host_is_loopback(good),
            "literal loopback must match: {good}"
        );
    }
    for bad in [
        "127.0.0.1.evil.com",
        "localhost.evil.com",
        "127.0.0.2",
        "127.1",
        "0.0.0.0",
        "evil-localhost",
        "localhostx",
        "2130706433",
        "0x7f000001",
        "",
        "example.com",
    ] {
        assert!(
            !host_is_loopback(bad),
            "spoof/encoded host must NOT be loopback: {bad}"
        );
    }
}
