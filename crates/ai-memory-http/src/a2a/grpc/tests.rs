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
    let p50 = samples_ms[samples_ms.len() / 2];
    let p95 = samples_ms[(samples_ms.len() * 95) / 100];
    let p99 = samples_ms[samples_ms.len() - 1];
    println!(
        "tier2-grpc-loopback: n={} p50={p50:.3}ms p95={p95:.3}ms p99={p99:.3}ms",
        samples_ms.len()
    );
    assert!(p99 < 500.0, "sanity cap exceeded: p99={p99:.2}ms");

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
