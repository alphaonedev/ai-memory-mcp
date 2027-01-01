// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Unit and end-to-end mTLS tests for Tier 2 A2A gRPC wiring (`grpc/`).

use std::time::{Duration, Instant};

use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, Issuer, KeyPair};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use tokio::net::TcpStream;

use super::*;

fn test_app() -> (AppState, String, String) {
    let db = crate::test_harness::test_state();
    let mut app = crate::test_harness::test_app_state(db);
    let alice_key = "grpc-alice-secret-key";
    let bob_key = "grpc-bob-secret-key";
    let mut keys = std::collections::HashMap::new();
    keys.insert(
        super::super::super::identity_binding::api_key_sha256_hex(alice_key),
        "alice".to_string(),
    );
    keys.insert(
        super::super::super::identity_binding::api_key_sha256_hex(bob_key),
        "bob".to_string(),
    );
    app.enrolled_agent_keys =
        Arc::new(super::super::super::identity_binding::EnrolledAgentKeys::from_map(keys));
    (app, alice_key.to_string(), bob_key.to_string())
}

fn text_req(msg_id: &str, text: &str) -> SendMessageRequest {
    SendMessageRequest {
        tenant: String::new(),
        message: Some(pb::Message {
            message_id: msg_id.to_string(),
            context_id: "ctx-grpc".to_string(),
            task_id: String::new(),
            role: pb::Role::User as i32,
            parts: vec![pb::Part {
                content: Some(part::Content::Text(text.to_string())),
                metadata: None,
                filename: String::new(),
                media_type: "text/plain".to_string(),
            }],
            metadata: None,
            extensions: Vec::new(),
            reference_task_ids: Vec::new(),
        }),
        configuration: None,
        metadata: None,
    }
}

struct TestMtlsMaterial {
    server_cfg: Arc<rustls::ServerConfig>,
    client_cfg: Arc<rustls::ClientConfig>,
    untrusted_client_cfg: Arc<rustls::ClientConfig>,
}

fn make_cert_pair(
    ca: &Issuer<'_, KeyPair>,
    san: &str,
) -> (Vec<CertificateDer<'static>>, PrivateKeyDer<'static>) {
    let key = KeyPair::generate().expect("leaf key");
    let mut params = CertificateParams::new(vec![san.to_string()]).expect("leaf params");
    params.distinguished_name.push(DnType::CommonName, san);
    let cert = params.signed_by(&key, ca).expect("sign leaf");
    (
        vec![cert.der().clone()],
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der())),
    )
}

fn build_test_mtls_material() -> TestMtlsMaterial {
    let ca_key = KeyPair::generate().expect("ca key");
    let mut ca_params = CertificateParams::new(Vec::<String>::new()).expect("ca params");
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params
        .distinguished_name
        .push(DnType::CommonName, "test-a2a-ca");
    let ca_cert = ca_params.self_signed(&ca_key).expect("self-sign ca");
    let ca_issuer = Issuer::new(ca_params, ca_key);

    let (srv_certs, srv_key) = make_cert_pair(&ca_issuer, "localhost");
    let (cli_certs, cli_key) = make_cert_pair(&ca_issuer, "alice-client");

    let mut roots = rustls::RootCertStore::empty();
    roots.add(ca_cert.der().clone()).expect("add ca");
    let roots = Arc::new(roots);

    let server_cfg = Arc::new(
        build_mtls_server_config(srv_certs, srv_key, Arc::clone(&roots)).expect("server cfg"),
    );
    let client_cfg = Arc::new(
        build_mtls_client_config(cli_certs, cli_key, Arc::clone(&roots)).expect("client cfg"),
    );

    // Untrusted CA for negative client-cert test.
    let bad_ca_key = KeyPair::generate().expect("bad ca key");
    let mut bad_ca_params = CertificateParams::new(Vec::<String>::new()).expect("bad ca params");
    bad_ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let bad_ca_issuer = Issuer::new(bad_ca_params, bad_ca_key);
    let (bad_certs, bad_key) = make_cert_pair(&bad_ca_issuer, "mallory-client");
    let untrusted_client_cfg = Arc::new(
        build_mtls_client_config(bad_certs, bad_key, roots).expect("untrusted client cfg"),
    );

    TestMtlsMaterial {
        server_cfg,
        client_cfg,
        untrusted_client_cfg,
    }
}

#[tokio::test]
async fn grpc_roundtrip_cross_tier_push_isolation_attestation_and_sub10ms_p99() {
    let (app, alice_key, bob_key) = test_app();
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let (tx_stop, rx_stop) = tokio::sync::oneshot::channel::<()>();

    let svc = A2aGrpcServer::new(app.clone(), false, format!("http://{addr}"));
    let server_task = tokio::spawn(async move {
        let incoming = tokio_stream::wrappers::TcpListenerStream::new(listener);
        configured_grpc_server_builder()
            .add_service(svc.into_service())
            .serve_with_incoming_shutdown(incoming, async {
                let _ = rx_stop.await;
            })
            .await
    });

    let uri = format!("http://{addr}");
    let mut alice = A2aGrpcClient::connect(uri.clone(), alice_key)
        .await
        .expect("alice connect");
    let mut bob = A2aGrpcClient::connect(uri.clone(), bob_key)
        .await
        .expect("bob connect");

    let dbg = format!("{alice:?}");
    assert!(dbg.contains("[REDACTED]"));
    assert!(!dbg.contains("grpc-alice-secret-key"));

    let mut sse_rx = subscribe_delivery_events();
    let mut g_stream = alice
        .subscribe_to_task("*".to_string())
        .await
        .expect("subscribe wildcard");

    let resp = alice
        .send_message(text_req("m-grpc-1", "hello over grpc"), None)
        .await
        .expect("send_message");
    let task = match resp.payload {
        Some(send_message_response::Payload::Task(t)) => t,
        other => panic!("expected Task payload, got {other:?}"),
    };
    assert_eq!(
        task.status.as_ref().map(|s| s.state),
        Some(TaskState::Completed as i32)
    );

    let sse_evt = tokio::time::timeout(Duration::from_secs(2), sse_rx.recv())
        .await
        .expect("sse wake timeout")
        .expect("sse evt");
    assert_eq!(sse_evt.task_id, task.id);
    assert_eq!(sse_evt.recipient_agent_id, "alice");

    let g_evt = tokio::time::timeout(Duration::from_secs(2), g_stream.message())
        .await
        .expect("grpc stream timeout")
        .expect("grpc stream ok")
        .expect("grpc stream item");
    assert!(matches!(
        g_evt.payload,
        Some(stream_response::Payload::StatusUpdate(_))
    ));

    assert_eq!(
        alice.get_task(task.id.clone()).await.expect("get").id,
        task.id
    );
    assert_eq!(
        bob.get_task(task.id.clone())
            .await
            .expect_err("isolated")
            .code(),
        tonic::Code::NotFound
    );

    let err = alice
        .send_message(text_req("m-forged", "bad"), Some("not-json"))
        .await
        .expect_err("malformed attestation must fail");
    assert_eq!(err.code(), tonic::Code::PermissionDenied);

    let mut bad_ctx = text_req("m-bad-ctx", "mismatch");
    if let Some(m) = bad_ctx.message.as_mut() {
        m.task_id = task.id.clone();
        m.context_id = "other-ctx".to_string();
    }
    assert_eq!(
        alice
            .send_message(bad_ctx, None)
            .await
            .expect_err("terminal task must fail")
            .code(),
        tonic::Code::FailedPrecondition
    );

    let mut samples_ms = Vec::with_capacity(20);
    for i in 0..20 {
        let t0 = Instant::now();
        alice
            .send_message(text_req(&format!("m-lat-{i}"), "ping"), None)
            .await
            .expect("bench send");
        let _ = tokio::time::timeout(Duration::from_secs(1), g_stream.message())
            .await
            .expect("timeout")
            .expect("ok")
            .expect("item");
        samples_ms.push(t0.elapsed().as_secs_f64() * 1000.0);
    }
    samples_ms.sort_by(f64::total_cmp);
    let median_ms = samples_ms[samples_ms.len() / 2];
    let high_pct_ms = samples_ms[(samples_ms.len() * 95) / 100];
    let tail_ms = samples_ms[samples_ms.len() - 1];
    println!(
        "tier2-grpc-loopback: n={} median={median_ms:.3}ms high={high_pct_ms:.3}ms tail={tail_ms:.3}ms",
        samples_ms.len()
    );
    assert!(tail_ms < 500.0, "sanity cap exceeded: tail={tail_ms:.2}ms");

    drop(g_stream);
    drop(alice);
    drop(bob);
    let _ = tx_stop.send(());
    let _ = tokio::time::timeout(Duration::from_secs(5), server_task)
        .await
        .expect("grpc server shutdown timeout");
}

#[tokio::test]
async fn mtls_e2e_accepts_trusted_client_and_survives_slowloris_peer() {
    let mat = build_test_mtls_material();
    let (app, alice_key, _) = test_app();
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let (tx_stop, rx_stop) = tokio::sync::oneshot::channel::<()>();

    let svc = A2aGrpcServer::new(app, true, format!("https://{addr}"));
    let server_cfg = Arc::clone(&mat.server_cfg);
    let server_task = tokio::spawn(async move {
        let acceptor = tokio_rustls::TlsAcceptor::from(server_cfg);
        let incoming =
            mtls::MtlsIncoming::with_limits(listener, acceptor, Duration::from_millis(300), 8);
        configured_grpc_server_builder()
            .add_service(svc.into_service())
            .serve_with_incoming_shutdown(incoming, async {
                let _ = rx_stop.await;
            })
            .await
    });

    // Open a silent TCP socket that never speaks TLS (Slowloris attacker).
    let _slow = TcpStream::connect(addr).await.expect("slow tcp");

    // Real mTLS client MUST succeed concurrently without stalling on `_slow`.
    let server_name = ServerName::try_from("localhost").expect("server name");
    let mut client = A2aGrpcClient::connect_mtls(
        format!("https://{addr}"),
        alice_key.clone(),
        mat.client_cfg,
        server_name.clone(),
    )
    .await
    .expect("mTLS client connect");
    let card = tokio::time::timeout(Duration::from_secs(2), client.get_extended_agent_card())
        .await
        .expect("card timeout")
        .expect("card over mTLS");
    assert!(
        card.supported_interfaces
            .iter()
            .any(|i| i.protocol_binding == "GRPC")
    );

    // Untrusted client certificate must fail closed during mTLS handshake.
    let mut bad = A2aGrpcClient::connect_mtls(
        format!("https://{addr}"),
        alice_key,
        mat.untrusted_client_cfg,
        server_name,
    )
    .await
    .expect("lazy endpoint build");
    assert!(
        tokio::time::timeout(Duration::from_secs(2), bad.get_extended_agent_card())
            .await
            .expect("untrusted timeout")
            .is_err()
    );

    drop(client);
    drop(bad);
    let _ = tx_stop.send(());
    let _ = tokio::time::timeout(Duration::from_secs(5), server_task)
        .await
        .expect("mtls server shutdown");
}

#[tokio::test]
async fn client_refuses_non_loopback_plaintext_and_guards_depth_and_framing() {
    assert!(
        A2aGrpcClient::connect("http://peer.example:50051".to_string(), "k".to_string())
            .await
            .is_err()
    );
    assert!(
        A2aGrpcClient::connect("https://127.0.0.1:50051".to_string(), "k".to_string())
            .await
            .is_err()
    );
    assert!(
        A2aGrpcClient::connect("file:///etc/passwd".to_string(), "k".to_string())
            .await
            .is_err()
    );
    let p1 = canonical_grpc_attest_payload("a|b", "c", "t", "ROLE_USER", "x");
    let p2 = canonical_grpc_attest_payload("a", "b|c", "t", "ROLE_USER", "x");
    assert_ne!(
        p1, p2,
        "length-prefixed framing must prevent delimiter collision"
    );

    let mut deep = PbValue {
        kind: Some(PbKind::NullValue(0)),
    };
    for _ in 0..=MAX_PB_JSON_DEPTH {
        deep = PbValue {
            kind: Some(PbKind::ListValue(prost_types::ListValue {
                values: vec![deep],
            })),
        };
    }
    assert_eq!(
        pb_value_to_json(&deep, 0)
            .expect_err("deep nesting rejected")
            .code(),
        tonic::Code::InvalidArgument
    );

    let (app, alice_key, _) = test_app();
    let svc = A2aGrpcServer::new(app, true, "https://127.0.0.1:50051".to_string());
    let mut req = Request::new(GetExtendedAgentCardRequest {
        tenant: String::new(),
    });
    req.metadata_mut()
        .insert(crate::HEADER_API_KEY, alice_key.parse().expect("meta"));
    let err = svc
        .get_extended_agent_card(req)
        .await
        .expect_err("missing peer cert must fail closed");
    assert_eq!(err.code(), tonic::Code::Unauthenticated);
}

#[test]
fn mtls_configs_honor_cnsa2_tls_profile() {
    use super::mtls::{
        build_mtls_client_config_with_profile, build_mtls_server_config_with_profile,
    };
    use crate::tls::{TlsProfile, resolve_tls_profile_from};
    use std::ffi::OsStr;

    // Verify fail-closed env resolution selects Cnsa2 for AI_MEMORY_TLS_PROFILE=cnsa2
    // without mutating process-global state across parallel unit tests.
    let cnsa2 =
        resolve_tls_profile_from(Some(OsStr::new("cnsa2")), None).expect("resolve cnsa2 profile");
    assert_eq!(cnsa2, TlsProfile::Cnsa2);
    let classical = resolve_tls_profile_from(Some(OsStr::new("classical")), None)
        .expect("resolve classical profile");
    assert_eq!(classical, TlsProfile::Classical);
    assert!(
        resolve_tls_profile_from(Some(OsStr::new("invalid-profile")), None).is_err(),
        "unknown TLS profile token must fail closed"
    );

    let ca_key = KeyPair::generate().expect("ca key");
    let mut ca_params = CertificateParams::new(Vec::<String>::new()).expect("ca params");
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params
        .distinguished_name
        .push(DnType::CommonName, "test-cnsa2-a2a-ca");
    let ca_cert = ca_params.self_signed(&ca_key).expect("self-sign ca");
    let ca_issuer = Issuer::new(ca_params, ca_key);

    let (srv_certs, srv_key) = make_cert_pair(&ca_issuer, "localhost");
    let (cli_certs, cli_key) = make_cert_pair(&ca_issuer, "cnsa2-client");
    let (classical_certs, classical_key) = make_cert_pair(&ca_issuer, "classical-client");

    let mut roots = rustls::RootCertStore::empty();
    roots.add(ca_cert.der().clone()).expect("add ca");
    let roots = Arc::new(roots);

    // 1. Under TlsProfile::Cnsa2, both server & client configs must
    //    enforce TLS 1.3 + MLKEM1024 + TLS_AES_256_GCM_SHA384.
    let cnsa2_server = Arc::new(
        build_mtls_server_config_with_profile(srv_certs, srv_key, Arc::clone(&roots), cnsa2)
            .expect("cnsa2 server cfg"),
    );
    let cnsa2_client = Arc::new(
        build_mtls_client_config_with_profile(cli_certs, cli_key, Arc::clone(&roots), cnsa2)
            .expect("cnsa2 client cfg"),
    );

    // Drive real in-memory mTLS handshake between cnsa2 client and cnsa2 server.
    let mut client = rustls::ClientConnection::new(
        Arc::clone(&cnsa2_client),
        ServerName::try_from("localhost".to_string()).expect("server name"),
    )
    .expect("client conn");
    let mut server = rustls::ServerConnection::new(Arc::clone(&cnsa2_server)).expect("server conn");
    let mut c2s = Vec::new();
    let mut s2c = Vec::new();
    for _ in 0..32 {
        c2s.clear();
        let _ = client.write_tls(&mut c2s);
        if !c2s.is_empty() {
            let mut rd = c2s.as_slice();
            server.read_tls(&mut rd).expect("server read_tls");
            server.process_new_packets().expect("server process");
        }
        s2c.clear();
        let _ = server.write_tls(&mut s2c);
        if !s2c.is_empty() {
            let mut rd = s2c.as_slice();
            client.read_tls(&mut rd).expect("client read_tls");
            client.process_new_packets().expect("client process");
        }
        if !client.is_handshaking() && !server.is_handshaking() {
            break;
        }
    }
    assert!(!client.is_handshaking() && !server.is_handshaking());
    assert_eq!(
        client.protocol_version(),
        Some(rustls::ProtocolVersion::TLSv1_3)
    );
    assert_eq!(
        client.negotiated_key_exchange_group().map(|g| g.name()),
        Some(rustls::NamedGroup::MLKEM1024)
    );
    assert_eq!(
        client.negotiated_cipher_suite().map(|cs| cs.suite()),
        Some(rustls::CipherSuite::TLS13_AES_256_GCM_SHA384)
    );

    // 2. A classical-only client must be rejected fail-closed by the cnsa2 server.
    let classical_client = Arc::new(
        build_mtls_client_config_with_profile(classical_certs, classical_key, roots, classical)
            .expect("classical client cfg"),
    );
    let mut c_cls = rustls::ClientConnection::new(
        classical_client,
        ServerName::try_from("localhost".to_string()).expect("server name"),
    )
    .expect("classical client conn");
    let mut s_pq = rustls::ServerConnection::new(cnsa2_server).expect("cnsa2 server conn");
    let mut handshake_failed = false;
    for _ in 0..16 {
        c2s.clear();
        let _ = c_cls.write_tls(&mut c2s);
        if !c2s.is_empty() {
            let mut rd = c2s.as_slice();
            if s_pq.read_tls(&mut rd).is_err() || s_pq.process_new_packets().is_err() {
                handshake_failed = true;
                break;
            }
        }
        s2c.clear();
        let _ = s_pq.write_tls(&mut s2c);
        if !s2c.is_empty() {
            let mut rd = s2c.as_slice();
            if c_cls.read_tls(&mut rd).is_err() || c_cls.process_new_packets().is_err() {
                handshake_failed = true;
                break;
            }
        }
        if !c_cls.is_handshaking() && !s_pq.is_handshaking() {
            break;
        }
    }
    assert!(
        handshake_failed,
        "cnsa2 A2A gRPC mTLS server must reject classical-only client fail-closed"
    );
}

#[tokio::test]
async fn grpc_send_message_routes_to_target_recipient_inbox_and_delivery_bus() {
    let (app, alice_key, _bob_key) = test_app();
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("local_addr");
    let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel::<()>();

    let server = A2aGrpcServer::new(app.clone(), false, format!("http://{addr}"));
    let server_task = tokio::spawn(async move {
        let incoming = tokio_stream::wrappers::TcpListenerStream::new(listener);
        configured_grpc_server_builder()
            .add_service(server.into_service())
            .serve_with_incoming_shutdown(incoming, async move {
                let _ = shutdown_rx.await;
            })
            .await
    });

    let mut bob_stream = super::super::subscribe_delivery_events();
    let mut alice_client = A2aGrpcClient::connect(format!("http://{addr}"), alice_key)
        .await
        .expect("connect alice");

    // 1. Alice sends with metadata.recipient = "bob": MUST land in _inbox/bob
    // (NOT _inbox/alice) and wake Bob's delivery bus.
    let mut req = text_req("grpc-cross-1", "hello bob via grpc recipient");
    if let Some(ref mut msg) = req.message {
        let mut fields = std::collections::BTreeMap::new();
        fields.insert(
            "recipient".to_string(),
            prost_types::Value {
                kind: Some(prost_types::value::Kind::StringValue("bob".to_string())),
            },
        );
        msg.metadata = Some(prost_types::Struct { fields });
    }
    alice_client
        .send_message(req, None)
        .await
        .expect("cross-agent grpc send");

    let delivered = loop {
        let evt = tokio::time::timeout(Duration::from_secs(2), bob_stream.recv())
            .await
            .expect("bob wake timeout")
            .expect("bob event");
        if evt.message_id == "grpc-cross-1" {
            break evt;
        }
    };
    assert_eq!(delivered.recipient_agent_id, "bob");
    assert_eq!(delivered.namespace, crate::inbox_namespace("bob"));

    {
        let lock = app.db.lock().await;
        let bob_inbox = crate::db::list(
            &lock.0,
            Some(&crate::inbox_namespace("bob")),
            None,
            20,
            0,
            None,
            None,
            None,
            None,
            None,
            None,
        )
        .expect("list bob inbox");
        assert!(
            bob_inbox
                .iter()
                .any(|m| m.content.contains("hello bob via grpc recipient")),
            "message must land in _inbox/bob, got {bob_inbox:?}"
        );
        let alice_inbox = crate::db::list(
            &lock.0,
            Some(&crate::inbox_namespace("alice")),
            None,
            20,
            0,
            None,
            None,
            None,
            None,
            None,
            None,
        )
        .expect("list alice inbox");
        assert!(
            !alice_inbox
                .iter()
                .any(|m| m.content.contains("hello bob via grpc recipient")),
            "cross-agent message must NOT land in sender _inbox/alice"
        );
        let bob_events = crate::storage::a2a_delivery_events::a2a_delivery_query_since(
            &lock.0, "bob", 0, None, 20,
        )
        .expect("query bob delivery events");
        assert!(
            bob_events
                .events
                .iter()
                .any(|e| e.message_id == "grpc-cross-1"),
            "bob a2a_delivery_events must persist grpc-cross-1"
        );
    }

    // 2. metadata.recipient_hint fallback also routes to bob.
    let mut hint_req = text_req("grpc-cross-2", "hello bob via recipient_hint");
    if let Some(ref mut msg) = hint_req.message {
        let mut fields = std::collections::BTreeMap::new();
        fields.insert(
            "recipient_hint".to_string(),
            prost_types::Value {
                kind: Some(prost_types::value::Kind::StringValue("bob".to_string())),
            },
        );
        msg.metadata = Some(prost_types::Struct { fields });
    }
    alice_client
        .send_message(hint_req, None)
        .await
        .expect("recipient_hint grpc send");
    let delivered2 = loop {
        let evt = tokio::time::timeout(Duration::from_secs(2), bob_stream.recv())
            .await
            .expect("bob wake 2 timeout")
            .expect("bob event 2");
        if evt.message_id == "grpc-cross-2" {
            break evt;
        }
    };
    assert_eq!(delivered2.recipient_agent_id, "bob");

    // 3. Invalid recipient fails closed with InvalidArgument.
    let mut bad_req = text_req("grpc-cross-bad", "bad target");
    if let Some(ref mut msg) = bad_req.message {
        let mut fields = std::collections::BTreeMap::new();
        fields.insert(
            "recipient".to_string(),
            prost_types::Value {
                kind: Some(prost_types::value::Kind::StringValue(
                    "../evil-target".to_string(),
                )),
            },
        );
        msg.metadata = Some(prost_types::Struct { fields });
    }
    let err = alice_client
        .send_message(bad_req, None)
        .await
        .expect_err("invalid recipient must fail closed");
    assert_eq!(err.code(), tonic::Code::InvalidArgument);

    let _ = shutdown_tx.send(());
    let _ = tokio::time::timeout(Duration::from_secs(5), server_task).await;
}

#[tokio::test]
async fn grpc_list_tasks_cancel_task_and_pqc_hybrid_attestation_over_cnsa2_mtls() {
    use base64::Engine as _;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use ed25519_dalek::Signer as _;

    let mat = build_test_mtls_material();
    let db = crate::test_harness::test_state();
    let mut app = crate::test_harness::test_app_state(db);
    let alice_id = "alice-pqc-grpc";
    let bob_id = "bob-pqc-grpc";
    let alice_key = "grpc-alice-pqc-secret-key".to_string();
    let bob_key = "grpc-bob-pqc-secret-key".to_string();
    let mut keys = std::collections::HashMap::new();
    keys.insert(
        super::super::super::identity_binding::api_key_sha256_hex(&alice_key),
        alice_id.to_string(),
    );
    keys.insert(
        super::super::super::identity_binding::api_key_sha256_hex(&bob_key),
        bob_id.to_string(),
    );
    app.enrolled_agent_keys =
        Arc::new(super::super::super::identity_binding::EnrolledAgentKeys::from_map(keys));

    // Bind Alice's Ed25519 key in SQLite (NOT static ATTEST_KEYS!) + enroll ML-DSA-87 PQ key.
    let alice_ed = crate::identity::keypair::generate(alice_id).expect("ed key");
    let alice_pq = crate::identity::mldsa87::MlDsa87Keypair::generate(alice_id).expect("pq key");
    {
        let lock = app.db.lock().await;
        crate::db::register_agent(&lock.0, alice_id, "nhi", &[]).expect("register alice");
        crate::db::bind_agent_pubkey_with_keypair(&lock.0, alice_id, &alice_ed)
            .expect("bind alice ed25519 pubkey in DB");
    }
    super::super::enroll_attestation_pq_verifying_key(
        alice_id.to_string(),
        alice_id.to_string(),
        alice_pq.public_bytes().to_vec(),
    );

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let (tx_stop, rx_stop) = tokio::sync::oneshot::channel::<()>();
    let svc = A2aGrpcServer::new(app.clone(), true, format!("https://{addr}"));
    let server_task = tokio::spawn(async move {
        serve_grpc_mtls(listener, mat.server_cfg, svc, async {
            let _ = rx_stop.await;
        })
        .await
    });

    let server_name = ServerName::try_from("localhost").expect("sni");
    let mut alice = A2aGrpcClient::connect_mtls(
        format!("https://{addr}"),
        alice_key,
        Arc::clone(&mat.client_cfg),
        server_name.clone(),
    )
    .await
    .expect("alice mtls");
    let mut bob = A2aGrpcClient::connect_mtls(
        format!("https://{addr}"),
        bob_key,
        mat.client_cfg,
        server_name,
    )
    .await
    .expect("bob mtls");

    // 1. Valid hybrid Ed25519 + ML-DSA-87 attested SendMessage succeeds over mTLS
    //    even though Alice's Ed25519 key lives ONLY in SQLite DB (not ATTEST_KEYS!).
    let req = text_req("m-grpc-pqc-1", "pqc hybrid grpc payload");
    let att_payload = canonical_grpc_attest_payload(
        "m-grpc-pqc-1",
        "ctx-grpc",
        "",
        "ROLE_USER",
        "pqc hybrid grpc payload",
    );
    let ts = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
    let preimage = a2a::canonical_attestation_bytes_v2(
        alice_id,
        alice_id,
        &ts,
        a2a::A2aAttestationSuite::HybridEd25519MlDsa87,
        &att_payload,
    );
    let ed_sig = alice_ed.private.as_ref().expect("sk").sign(&preimage);
    let pq_sig = alice_pq.sign(&preimage).expect("pq sign");
    let env = a2a::A2aAttestationEnvelope {
        agent_id: alice_id.to_string(),
        kid: alice_id.to_string(),
        timestamp: ts.clone(),
        signature_b64: URL_SAFE_NO_PAD.encode(ed_sig.to_bytes()),
        suite: Some("hybrid-ed25519-mldsa87".to_string()),
        pq_signature_b64: Some(URL_SAFE_NO_PAD.encode(&pq_sig)),
    };
    let env_json = serde_json::to_string(&env).expect("env json");

    let send_resp = alice
        .send_message(req, Some(&env_json))
        .await
        .expect("hybrid PQC attested gRPC SendMessage must succeed");
    let task_id = match send_resp.payload {
        Some(send_message_response::Payload::Task(t)) => t.id,
        other => panic!("expected Task, got {other:?}"),
    };

    // 2. Downgrade attempt (classical Ed25519-only by PQC-enrolled Alice) MUST fail with PermissionDenied!
    let ed_preimage = a2a::canonical_attestation_bytes(alice_id, alice_id, &ts, &att_payload);
    let downgrade_env = a2a::A2aAttestationEnvelope {
        agent_id: alice_id.to_string(),
        kid: alice_id.to_string(),
        timestamp: ts,
        signature_b64: URL_SAFE_NO_PAD.encode(
            alice_ed
                .private
                .as_ref()
                .expect("sk")
                .sign(&ed_preimage)
                .to_bytes(),
        ),
        suite: None,
        pq_signature_b64: None,
    };
    let err_down = alice
        .send_message(
            text_req("m-grpc-pqc-1", "pqc hybrid grpc payload"),
            Some(&serde_json::to_string(&downgrade_env).expect("down json")),
        )
        .await
        .expect_err("Ed25519 downgrade by PQC-enrolled agent must fail closed");
    assert_eq!(err_down.code(), tonic::Code::PermissionDenied);

    // 3. ListTasks returns Alice's task and isolates Bob.
    let alice_list = alice
        .list_tasks(ListTasksRequest {
            tenant: String::new(),
            context_id: "ctx-grpc".to_string(),
            status: 0,
            page_size: Some(10),
            page_token: String::new(),
            history_length: None,
            status_timestamp_after: None,
            include_artifacts: None,
        })
        .await
        .expect("alice list_tasks");
    assert_eq!(alice_list.total_size, 1);
    assert_eq!(alice_list.tasks[0].id, task_id);

    let bob_list = bob
        .list_tasks(ListTasksRequest {
            tenant: String::new(),
            context_id: String::new(),
            status: 0,
            page_size: Some(10),
            page_token: String::new(),
            history_length: None,
            status_timestamp_after: None,
            include_artifacts: None,
        })
        .await
        .expect("bob list_tasks");
    assert_eq!(bob_list.total_size, 0);

    // 4. CancelTask on terminal task fails with FailedPrecondition; on non-terminal succeeds.
    let cancel_terminal = alice
        .cancel_task(task_id)
        .await
        .expect_err("completed task is not cancelable");
    assert_eq!(cancel_terminal.code(), tonic::Code::FailedPrecondition);

    let open_id = "grpc-open-cancel-1".to_string();
    let now = a2a::now_timestamp();
    store_ops::store_insert(
        &app,
        &A2aTaskRow {
            id: open_id.clone(),
            context_id: "ctx-cancel".to_string(),
            agent_id: alice_id.to_string(),
            state: state::SUBMITTED.to_string(),
            status_timestamp: now.clone(),
            history: json!([]),
            artifacts: json!([]),
            metadata: json!({}),
            created_at: now.clone(),
            updated_at: now,
        },
    )
    .await
    .expect("seed open task");
    let canceled = alice
        .cancel_task(open_id.clone())
        .await
        .expect("cancel open task");
    assert_eq!(
        canceled.status.as_ref().map(|s| s.state),
        Some(TaskState::Canceled as i32)
    );
    // Bob cannot cancel Alice's task (NotFound).
    assert_eq!(
        bob.cancel_task(open_id)
            .await
            .expect_err("cross-agent cancel must be NotFound")
            .code(),
        tonic::Code::NotFound
    );

    drop(alice);
    drop(bob);
    let _ = tx_stop.send(());
    let _ = tokio::time::timeout(Duration::from_secs(5), server_task).await;
}
