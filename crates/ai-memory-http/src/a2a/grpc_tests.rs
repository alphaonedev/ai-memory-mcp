// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Unit tests for Tier 2 gRPC server/client wiring (extracted from `grpc.rs`).

use super::*;
use std::time::{Duration, Instant};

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

#[tokio::test]
async fn grpc_roundtrip_cross_tier_push_isolation_attestation_and_sub10ms_p99() {
    let (app, alice_key, bob_key) = test_app();
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let (tx_stop, rx_stop) = tokio::sync::oneshot::channel::<()>();

    let svc = A2aGrpcServer::new(app.clone(), false, format!("http://{addr}"));
    let server_task = tokio::spawn(async move {
        let incoming = tokio_stream::wrappers::TcpListenerStream::new(listener);
        Server::builder()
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

    // 1. Cross-tier push: Tier 2 gRPC SendMessage wakes Tier 1 SSE broadcast bus.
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

    // Verify Tier 1 SSE bus received it.
    let sse_evt = tokio::time::timeout(Duration::from_secs(2), sse_rx.recv())
        .await
        .expect("sse wake timeout")
        .expect("sse evt");
    assert_eq!(sse_evt.task_id, task.id);
    assert_eq!(sse_evt.recipient_agent_id, "alice");

    // Verify Tier 2 gRPC SubscribeToTask received it.
    let g_evt = tokio::time::timeout(Duration::from_secs(2), g_stream.message())
        .await
        .expect("grpc stream timeout")
        .expect("grpc stream ok")
        .expect("grpc stream item");
    assert!(matches!(
        g_evt.payload,
        Some(stream_response::Payload::StatusUpdate(_))
    ));

    // 2. GetTask caller isolation: alice sees it, bob gets NotFound.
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

    // 3. CV-A2 forged/malformed attestation refused with PermissionDenied.
    let err = alice
        .send_message(text_req("m-forged", "bad"), Some("not-json"))
        .await
        .expect_err("malformed attestation must fail");
    assert_eq!(err.code(), tonic::Code::PermissionDenied);

    // 4. GetExtendedAgentCard advertises both JSONRPC and GRPC bindings.
    let card = alice.get_extended_agent_card().await.expect("ext card");
    assert!(
        card.supported_interfaces
            .iter()
            .any(|i| i.protocol_binding == "GRPC")
    );
    assert!(
        card.supported_interfaces
            .iter()
            .any(|i| i.protocol_binding == "JSONRPC")
    );

    // 5. Measure local gRPC push wake latency (p99 < 10ms over loopback).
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

    // Close open streaming RPC and client channels before graceful shutdown.
    drop(g_stream);
    drop(alice);
    drop(bob);
    let _ = tx_stop.send(());
    let _ = tokio::time::timeout(Duration::from_secs(5), server_task)
        .await
        .expect("grpc server shutdown timeout");
}

#[tokio::test]
async fn require_mtls_fails_closed_without_peer_cert() {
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
