// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! `#10521` Phase 1 — Real loopback rustls negotiated-group conformance tests,
//! fail-closed `cnsa2` downgrade rejection, SHA-384 certificate pin
//! verification, and TLS profile config/env resolution tests.

#![cfg(test)]

use std::collections::{HashMap, HashSet};
use std::io::{Read as _, Write as _};
use std::sync::Arc;

use rustls::{
    ClientConnection, NamedGroup, ProtocolVersion, ServerConnection, SupportedCipherSuite,
};

use super::*;

/// Generate a self-signed ECDSA P-384 certificate + PKCS#8 key for `localhost`
/// (valid now, compatible with both `interop`/`classical` and `cnsa2`).
fn generate_test_cert() -> (
    rustls::pki_types::CertificateDer<'static>,
    rustls::pki_types::PrivateKeyDer<'static>,
    String,
    String,
) {
    let certified = rcgen::generate_simple_self_signed(vec!["localhost".to_string()])
        .expect("generate self-signed cert");
    let cert_pem = certified.cert.pem();
    let key_pem = certified.signing_key.serialize_pem();
    let certs = rustls_pki_pem_iter_certs(cert_pem.as_bytes()).expect("parse cert pem");
    let key = rustls_pki_pem_parse_private_key(key_pem.as_bytes()).expect("parse key pem");
    (certs[0].clone(), key, cert_pem, key_pem)
}

/// Complete a real in-memory/loopback rustls TLS handshake between `client` and
/// `server`, returning the negotiated `(protocol_version, kx_group, cipher_suite)`
/// observed on BOTH sides (or the TLS error if either side rejects).
fn drive_handshake(
    mut client: ClientConnection,
    mut server: ServerConnection,
) -> std::result::Result<(ProtocolVersion, NamedGroup, SupportedCipherSuite), String> {
    let mut c_to_s = Vec::new();
    let mut s_to_c = Vec::new();
    for _ in 0..32 {
        c_to_s.clear();
        let _ = client.write_tls(&mut c_to_s);
        if !c_to_s.is_empty() {
            let mut rd = c_to_s.as_slice();
            server
                .read_tls(&mut rd)
                .map_err(|e| format!("server read_tls: {e}"))?;
            server
                .process_new_packets()
                .map_err(|e| format!("server process_new_packets: {e}"))?;
        }

        s_to_c.clear();
        let _ = server.write_tls(&mut s_to_c);
        if !s_to_c.is_empty() {
            let mut rd = s_to_c.as_slice();
            client
                .read_tls(&mut rd)
                .map_err(|e| format!("client read_tls: {e}"))?;
            client
                .process_new_packets()
                .map_err(|e| format!("client process_new_packets: {e}"))?;
        }

        if !client.is_handshaking() && !server.is_handshaking() {
            let ver = client
                .protocol_version()
                .ok_or_else(|| "missing client protocol_version".to_string())?;
            let kx = client
                .negotiated_key_exchange_group()
                .ok_or_else(|| "missing negotiated_key_exchange_group".to_string())?
                .name();
            let suite = client
                .negotiated_cipher_suite()
                .ok_or_else(|| "missing negotiated_cipher_suite".to_string())?;
            assert_eq!(server.protocol_version(), Some(ver));
            assert_eq!(
                server.negotiated_key_exchange_group().map(|g| g.name()),
                Some(kx)
            );
            assert_eq!(server.negotiated_cipher_suite(), Some(suite));
            return Ok((ver, kx, suite));
        }
    }
    Err("handshake did not complete within 32 flights".to_string())
}

fn build_server(
    profile: TlsProfile,
    cert: rustls::pki_types::CertificateDer<'static>,
    key: rustls::pki_types::PrivateKeyDer<'static>,
) -> ServerConnection {
    let provider = Arc::new(tls_crypto_provider_for_profile(profile));
    let cfg = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(profile.protocol_versions())
        .expect("server protocol versions")
        .with_no_client_auth()
        .with_single_cert(vec![cert], key)
        .expect("server config");
    ServerConnection::new(Arc::new(cfg)).expect("server conn")
}

fn build_pinned_client(profile: TlsProfile, pins: PinnedFingerprints) -> ClientConnection {
    let cfg = build_rustls_pinning_client_config_with_profile(pins, None, None, profile)
        .expect("pinning client config");
    let sni = rustls::pki_types::ServerName::try_from("localhost").expect("sni");
    ClientConnection::new(Arc::new(cfg), sni).expect("client conn")
}

#[test]
fn loopback_interop_negotiates_x25519mlkem768_and_tls13() {
    install_default_tls_crypto_provider();
    let (cert, key, _, _) = generate_test_cert();
    let pin = CertPin::sha256_of_der(cert.as_ref());
    let pins = PinnedFingerprints::try_from_pin_map(HashMap::from([(
        "localhost".to_string(),
        HashSet::from([pin]),
    )]))
    .expect("pins");

    let server = build_server(TlsProfile::Interop, cert, key);
    let client = build_pinned_client(TlsProfile::Interop, pins);
    let (ver, kx, _suite) =
        drive_handshake(client, server).expect("interop handshake must succeed");
    assert_eq!(ver, ProtocolVersion::TLSv1_3);
    assert_eq!(
        kx,
        NamedGroup::X25519MLKEM768,
        "interop profile must negotiate hybrid X25519MLKEM768"
    );
}

#[test]
fn loopback_cnsa2_negotiates_pure_mlkem1024_aes256gcm_sha384_tls13() {
    install_default_tls_crypto_provider();
    let (cert, key, _, _) = generate_test_cert();
    let pin = CertPin::sha384_of_der(cert.as_ref());
    let pins = PinnedFingerprints::try_from_pin_map(HashMap::from([(
        "localhost".to_string(),
        HashSet::from([pin]),
    )]))
    .expect("pins");

    let server = build_server(TlsProfile::Cnsa2, cert, key);
    let client = build_pinned_client(TlsProfile::Cnsa2, pins);
    let (ver, kx, suite) = drive_handshake(client, server).expect("cnsa2 handshake must succeed");
    assert_eq!(ver, ProtocolVersion::TLSv1_3, "cnsa2 requires TLS 1.3 only");
    assert_eq!(
        kx,
        NamedGroup::MLKEM1024,
        "cnsa2 must negotiate pure MLKEM1024"
    );
    assert_eq!(
        suite.suite(),
        rustls::CipherSuite::TLS13_AES_256_GCM_SHA384,
        "cnsa2 must negotiate TLS_AES_256_GCM_SHA384 only"
    );
}

#[test]
fn loopback_cnsa2_server_rejects_classical_only_client_fail_closed() {
    install_default_tls_crypto_provider();
    let (cert, key, _, _) = generate_test_cert();
    let pin = CertPin::sha384_of_der(cert.as_ref());
    let pins = PinnedFingerprints::try_from_pin_map(HashMap::from([(
        "localhost".to_string(),
        HashSet::from([pin]),
    )]))
    .expect("pins");

    let server = build_server(TlsProfile::Cnsa2, cert, key);
    let classical_client = build_pinned_client(TlsProfile::Classical, pins);
    let err = drive_handshake(classical_client, server)
        .expect_err("cnsa2 server must reject classical-only client (zero silent downgrade)");
    assert!(
        err.contains("NoKxGroupsInCommon"),
        "expected NoKxGroupsInCommon TLS refusal, got: {err}"
    );
}

#[test]
fn loopback_cnsa2_client_rejects_classical_only_server_fail_closed() {
    install_default_tls_crypto_provider();
    let (cert, key, _, _) = generate_test_cert();
    let pin = CertPin::sha384_of_der(cert.as_ref());
    let pins = PinnedFingerprints::try_from_pin_map(HashMap::from([(
        "localhost".to_string(),
        HashSet::from([pin]),
    )]))
    .expect("pins");

    let classical_server = build_server(TlsProfile::Classical, cert, key);
    let cnsa2_client = build_pinned_client(TlsProfile::Cnsa2, pins);
    let err = drive_handshake(cnsa2_client, classical_server)
        .expect_err("cnsa2 client must reject classical-only server (zero silent downgrade)");
    assert!(
        err.contains("NoKxGroupsInCommon"),
        "expected NoKxGroupsInCommon TLS refusal, got: {err}"
    );
}

#[test]
fn loopback_cnsa2_tcp_stream_verifies_real_socket_exchange() {
    install_default_tls_crypto_provider();
    let (cert, key, _, _) = generate_test_cert();
    let pin = CertPin::sha384_of_der(cert.as_ref());
    let pins = PinnedFingerprints::try_from_pin_map(HashMap::from([(
        "localhost".to_string(),
        HashSet::from([pin]),
    )]))
    .expect("pins");

    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind loopback");
    let addr = listener.local_addr().expect("addr");
    let server_conn = build_server(TlsProfile::Cnsa2, cert, key);
    let handle = std::thread::spawn(move || {
        let (tcp, _) = listener.accept().expect("accept");
        let mut tls = rustls::StreamOwned::new(server_conn, tcp);
        let mut buf = [0u8; 4];
        tls.read_exact(&mut buf).expect("read ping");
        assert_eq!(&buf, b"ping");
        tls.write_all(b"pong").expect("write pong");
        tls.flush().expect("flush");
        (
            tls.conn.protocol_version(),
            tls.conn.negotiated_key_exchange_group().map(|g| g.name()),
            tls.conn.negotiated_cipher_suite().map(|s| s.suite()),
        )
    });

    let tcp = std::net::TcpStream::connect(addr).expect("connect");
    let client_conn = build_pinned_client(TlsProfile::Cnsa2, pins);
    let mut tls = rustls::StreamOwned::new(client_conn, tcp);
    tls.write_all(b"ping").expect("write ping");
    tls.flush().expect("flush");
    let mut reply = [0u8; 4];
    tls.read_exact(&mut reply).expect("read pong");
    assert_eq!(&reply, b"pong");
    assert_eq!(tls.conn.protocol_version(), Some(ProtocolVersion::TLSv1_3));
    assert_eq!(
        tls.conn.negotiated_key_exchange_group().map(|g| g.name()),
        Some(NamedGroup::MLKEM1024)
    );
    assert_eq!(
        tls.conn.negotiated_cipher_suite().map(|s| s.suite()),
        Some(rustls::CipherSuite::TLS13_AES_256_GCM_SHA384)
    );

    let (s_ver, s_kx, s_suite) = handle.join().expect("server thread");
    assert_eq!(s_ver, Some(ProtocolVersion::TLSv1_3));
    assert_eq!(s_kx, Some(NamedGroup::MLKEM1024));
    assert_eq!(s_suite, Some(rustls::CipherSuite::TLS13_AES_256_GCM_SHA384));
}

#[test]
fn sha384_cert_pins_parse_verify_and_fail_closed_under_cnsa2() {
    use rustls::client::danger::ServerCertVerifier as _;
    use rustls::server::danger::ClientCertVerifier as _;

    let (cert, _, _, _) = generate_test_cert();
    let (other_cert, _, _, _) = generate_test_cert();
    let pin384 = CertPin::sha384_of_der(cert.as_ref());
    let pin256 = CertPin::sha256_of_der(cert.as_ref());
    let other_pin384 = CertPin::sha384_of_der(other_cert.as_ref());

    // Parser accepts sha384:<96-hex> (with or without colons) and sha256:<64-hex>.
    let CertPin::Sha384(raw384) = pin384 else {
        panic!("expected Sha384");
    };
    let hex384: String = raw384.iter().map(|b| format!("{b:02x}")).collect();
    assert_eq!(
        parse_cert_pin_token(&format!("sha384:{hex384}"), "test", 1).expect("parse sha384"),
        pin384
    );
    let colon_hex384: String = raw384
        .iter()
        .map(|b| format!("{b:02X}"))
        .collect::<Vec<_>>()
        .join(":");
    assert_eq!(
        parse_cert_pin_token(&format!("sha384:{colon_hex384}"), "test", 1)
            .expect("parse colon sha384"),
        pin384
    );

    // Malformed / wrong-length / unknown-prefix pins fail closed with exact reasons.
    let err_short = parse_cert_pin_token("sha384:abcd", "test", 1).expect_err("short sha384");
    assert!(
        err_short.to_string().contains("expected 96 hex chars"),
        "{err_short}"
    );
    let err_prefix =
        parse_cert_pin_token(&format!("sha1:{}", "a".repeat(40)), "test", 1).expect_err("sha1");
    assert!(
        err_prefix.to_string().contains("unexpected character"),
        "{err_prefix}"
    );
    let err_ws = parse_cert_pin_token(
        &format!("sha384:{} {}", "a".repeat(48), "a".repeat(48)),
        "test",
        1,
    )
    .expect_err("embedded whitespace");
    assert!(
        err_ws.to_string().contains("unexpected character"),
        "{err_ws}"
    );

    let now = rustls::pki_types::UnixTime::now();
    let sni = rustls::pki_types::ServerName::try_from("peer.example").expect("sni");

    // Outbound server-cert verifier: matching SHA-384 succeeds under cnsa2.
    let cnsa_pins = PinnedFingerprints::try_from_pin_map(HashMap::from([(
        "peer.example".to_string(),
        HashSet::from([pin384]),
    )]))
    .expect("cnsa pins");
    let verifier = FingerprintPinServerVerifier::new_for_profile(
        cnsa_pins,
        UnpinnedHostPolicy::Reject,
        TlsProfile::Cnsa2,
    );
    verifier
        .verify_server_cert(&cert, &[], &sni, &[], now)
        .expect("matching sha384 pin must verify under cnsa2");
    let mismatch_err = verifier
        .verify_server_cert(&other_cert, &[], &sni, &[], now)
        .expect_err("mismatched cert must fail closed under sha384 pin");
    assert!(
        mismatch_err.to_string().contains("sha384 fingerprint")
            && mismatch_err.to_string().contains("not pinned"),
        "{mismatch_err}"
    );

    // Under cnsa2, a SHA-256-only pin MUST fail closed even when the SHA-256 matches!
    let sha256_only_pins = PinnedFingerprints::try_from_pin_map(HashMap::from([(
        "peer.example".to_string(),
        HashSet::from([pin256]),
    )]))
    .expect("sha256 pins");
    let cnsa_v = FingerprintPinServerVerifier::new_for_profile(
        sha256_only_pins.clone(),
        UnpinnedHostPolicy::Reject,
        TlsProfile::Cnsa2,
    );
    let downgrade_err = cnsa_v
        .verify_server_cert(&cert, &[], &sni, &[], now)
        .expect_err("cnsa2 must refuse SHA-256-only pins fail-closed");
    assert!(
        downgrade_err.to_string().contains("cnsa2 requires sha384"),
        "{downgrade_err}"
    );
    // Whereas interop accepts the same SHA-256 pin.
    let interop_v = FingerprintPinServerVerifier::new_for_profile(
        sha256_only_pins,
        UnpinnedHostPolicy::Reject,
        TlsProfile::Interop,
    );
    interop_v
        .verify_server_cert(&cert, &[], &sni, &[], now)
        .expect("interop accepts sha256 pin");

    // Inbound mTLS CertPinAllowlistVerifier: SHA-384 matches, wrong fails, cnsa2 refuses SHA-256-only.
    let inbound_cnsa = CertPinAllowlistVerifier::new(HashSet::from([pin384]), true);
    inbound_cnsa
        .verify_client_cert(&cert, &[], now)
        .expect("matching client sha384 pin passes");
    assert!(
        inbound_cnsa
            .verify_client_cert(&other_cert, &[], now)
            .is_err()
    );

    let inbound_cnsa_sha256 = CertPinAllowlistVerifier::new(HashSet::from([pin256]), true);
    let err_in = inbound_cnsa_sha256
        .verify_client_cert(&cert, &[], now)
        .expect_err("cnsa2 inbound verifier must refuse sha256-only pin");
    assert!(
        err_in.to_string().contains("cnsa2 requires sha384"),
        "{err_in}"
    );

    // Mixed pin set with other_pin384 + matching pin256 still fails under cnsa2.
    let inbound_mixed = CertPinAllowlistVerifier::new(HashSet::from([other_pin384, pin256]), true);
    assert!(inbound_mixed.verify_client_cert(&cert, &[], now).is_err());
}

#[test]
fn tls_profile_parse_and_env_config_precedence_fail_closed() {
    use std::ffi::OsStr;

    // Exhaustive table over all variants.
    for profile in TlsProfile::ALL {
        assert_eq!(TlsProfile::parse(profile.as_str()).unwrap(), profile);
        assert_eq!(
            TlsProfile::parse(&format!("  {}  ", profile.as_str().to_uppercase())).unwrap(),
            profile
        );
    }
    for bad in ["", "   ", "cnsa", "cnsa2.0", "hybrid", "pqc", "tls13"] {
        let err = TlsProfile::parse(bad).expect_err("invalid profile must fail closed");
        assert!(
            err.to_string().contains("unrecognised"),
            "bad={bad:?}: {err}"
        );
    }

    // Pure precedence tests (zero process-env mutation):
    // Default -> Interop.
    assert_eq!(
        resolve_tls_profile_from(None, None).unwrap(),
        TlsProfile::Interop
    );
    // Config seed wins over default.
    assert_eq!(
        resolve_tls_profile_from(None, Some(TlsProfile::Cnsa2)).unwrap(),
        TlsProfile::Cnsa2
    );
    // Env wins over config seed.
    assert_eq!(
        resolve_tls_profile_from(Some(OsStr::new("classical")), Some(TlsProfile::Cnsa2)).unwrap(),
        TlsProfile::Classical
    );
    // Invalid env fails closed even if config seed is valid.
    let err = resolve_tls_profile_from(Some(OsStr::new("bogus-profile")), Some(TlsProfile::Cnsa2))
        .expect_err("invalid env must fail closed");
    assert!(err.to_string().contains("unrecognised"), "{err}");
    // Empty env fails closed.
    assert!(resolve_tls_profile_from(Some(OsStr::new("")), Some(TlsProfile::Cnsa2)).is_err());
    // Non-UTF-8 env fails closed on Unix.
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt as _;
        let bad_utf8 = OsStr::from_bytes(&[0xff, 0xfe]);
        let err = resolve_tls_profile_from(Some(bad_utf8), None)
            .expect_err("non-UTF-8 env must fail closed");
        assert!(err.to_string().contains("non-UTF-8"), "{err}");
    }
}

#[test]
fn cert_pin_helpers_and_cert_peer_binding_map_accept_sha384_and_fail_closed() {
    let pin256 = CertPin::from([0xabu8; 32]);
    let pin384 = CertPin::Sha384([0xcdu8; 48]);
    assert_eq!(pin256.as_bytes(), &[0xabu8; 32]);
    assert_eq!(pin384.as_bytes(), &[0xcdu8; 48]);
    assert_eq!(pin256.hex_short(), "abababababab…");
    assert_eq!(pin384.hex_short(), "sha384:cdcdcdcdcdcd…");
    assert_eq!(pin256.hex_canonical(), "ab".repeat(32));
    assert_eq!(
        pin384.hex_canonical(),
        format!("sha384:{}", "cd".repeat(48))
    );

    let dir = tempfile::tempdir().expect("tempdir");
    let map_path = dir.path().join("cert-peer-binding-sha384.map");
    let fp384 = "cd".repeat(48);
    let fp256 = "ab".repeat(32);
    std::fs::write(
        &map_path,
        format!(
            "# CNSA 2.0 + rotation peer bindings\n\
             sha384:{fp384} peer-cnsa2 # primary\n\
             {fp256} peer-cnsa2 # legacy rotation\n"
        ),
    )
    .expect("write binding map");
    let parsed = super::load_cert_peer_binding_map(&map_path).expect("parse sha384 binding map");
    assert_eq!(parsed.get(&pin384).map(String::as_str), Some("peer-cnsa2"));
    assert_eq!(parsed.get(&pin256).map(String::as_str), Some("peer-cnsa2"));

    // Conflicting peer-id on the same sha384 pin fails closed.
    let conflict_path = dir.path().join("cert-peer-binding-conflict.map");
    std::fs::write(
        &conflict_path,
        format!("sha384:{fp384} peer-a\nsha384:{fp384} peer-b\n"),
    )
    .expect("write conflict map");
    assert!(super::load_cert_peer_binding_map(&conflict_path).is_err());

    // Malformed sha384 length fails closed.
    let bad_path = dir.path().join("cert-peer-binding-bad.map");
    std::fs::write(&bad_path, format!("sha384:{} peer-a\n", "cd".repeat(32)))
        .expect("write bad map");
    assert!(super::load_cert_peer_binding_map(&bad_path).is_err());
}
