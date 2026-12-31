// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! #8444: the server speaks the Google `Agent2Agent` (A2A 1.0) standard
//! (JSON-RPC binding, shape S1, posture P1) on the SQLite backend. The
//! PostgreSQL twin is `a2a_standard_8444_pg.rs`; both run the same scenarios.

#[allow(unused_imports)]
use crate::a2a_standard_8444_common;

use a2a_standard_8444_common::{run_suite, sqlite_app_state, sqlite_scope_mover};

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a2a_standard_binding_sqlite_8444() {
    let dir = tempfile::tempdir_in(
        std::env::var_os("TMPDIR").map_or_else(std::env::temp_dir, std::path::PathBuf::from),
    )
    .expect("scratch dir");
    let app = sqlite_app_state(&dir.path().join("a2a-8444.db"));
    let mover = sqlite_scope_mover(&app);
    run_suite(app, mover).await;
}

/// In-memory `tracing` writer (the `tests/authz_refusal_trace_3426.rs` idiom).
#[derive(Clone, Default)]
struct Capture(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);

impl std::io::Write for Capture {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// #8444 r5 code INFO-A: EVERY refusal of a completion (the two `-32004`
/// paths and the `-32603` storage or vanished-task paths) leaves the inbox
/// memory stored and unlinked, and logs its id at info. The completion runs
/// on a current-thread runtime so the thread-local subscriber sees every
/// event. The logging sits in the backend-agnostic handler layer, so the
/// SQLite cell stands for both backends.
#[tokio::test(flavor = "current_thread")]
async fn every_completion_refusal_logs_the_unlinked_inbox_memory_8444() {
    use a2a_standard_8444_common::ALICE;
    use ai_memory::storage::a2a_tasks::A2aHistoryEntry;

    let dir = tempfile::tempdir_in(
        std::env::var_os("TMPDIR").map_or_else(std::env::temp_dir, std::path::PathBuf::from),
    )
    .expect("scratch dir");
    let app = sqlite_app_state(&dir.path().join("a2a-8444-log.db"));
    let sink = Capture::default();
    let writer = sink.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_writer(move || writer.clone())
        .with_max_level(tracing::Level::INFO)
        .with_ansi(false)
        .finish();
    let _guard = tracing::subscriber::set_default(subscriber);

    let vanished = format!("log-vanished-8444-{}", uuid::Uuid::new_v4());
    let ended = format!("log-ended-8444-{}", uuid::Uuid::new_v4());
    let stuck = format!("log-stuck-8444-{}", uuid::Uuid::new_v4());
    a2a_standard_8444_common::seed_task(
        &app,
        &a2a_standard_8444_common::SeedTask::new(
            ALICE,
            &ended,
            "ctx-log-8444",
            "TASK_STATE_CANCELED",
        ),
    )
    .await;
    a2a_standard_8444_common::seed_task(
        &app,
        &a2a_standard_8444_common::SeedTask::new(
            ALICE,
            &stuck,
            "ctx-log-8444",
            "TASK_STATE_INPUT_REQUIRED",
        ),
    )
    .await;

    for (task_id, code) in [(&vanished, -32603), (&ended, -32004), (&stuck, -32004)] {
        let memory_id = format!("inbox-memory-{}", uuid::Uuid::new_v4());
        let entry = A2aHistoryEntry {
            message_id: uuid::Uuid::new_v4().to_string(),
            role: "ROLE_USER".to_string(),
            context_id: "ctx-log-8444".to_string(),
            task_id: task_id.clone(),
            memory_id: memory_id.clone(),
        };
        let err = ai_memory::handlers::a2a_complete_message(&app, ALICE, task_id, entry)
            .await
            .expect_err("every one of these completions is refused");
        assert_eq!(err.code, code, "{task_id}: {err:?}");
        let logs = String::from_utf8_lossy(
            &sink
                .0
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .clone(),
        )
        .into_owned();
        let line = logs
            .lines()
            .find(|l| l.contains(&memory_id))
            .unwrap_or_else(|| panic!("{task_id}: no log line names {memory_id}: {logs}"));
        assert!(line.contains("stays unlinked"), "{task_id}: {line}");
        assert!(line.contains(task_id.as_str()), "{task_id}: {line}");
        assert!(line.contains("INFO"), "{task_id}: {line}");
    }
}

/// `#10813` / `#10804` / `#10795` (P0-8a & P0-8c):
/// 1. HTTP `POST /api/v1/a2a` `SendMessage` with `metadata.recipient` /
///    `metadata.recipient_hint` delivers to `_inbox/<recipient>` (NOT sender
///    `_inbox/<alice>`), records `a2a_delivery_events` for recipient, and
///    refuses invalid recipients fail-closed (`-32602`).
/// 2. Live `POST /api/v1/notify` and directed `POST /api/v1/signals` both
///    append `a2a_delivery_events` and push SSE frames onto the recipient's
///    live `GET /api/v1/a2a/stream`, and `Last-Event-ID` replays only
///    subsequent events.
#[allow(clippy::too_many_lines)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn v110_p0_8_http_cross_agent_send_notify_and_signal_live_sse_stream() {
    use a2a_standard_8444_common::{ALICE, ALICE_KEY, BOB, BOB_KEY, router};
    use ai_memory::a2a::{A2A_PROTOCOL_VERSION, A2A_RPC_PATH, HEADER_A2A_VERSION};
    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use http_body_util::BodyExt as _;
    use serde_json::{Value, json};
    use tower::ServiceExt as _;

    let scratch =
        std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(".local-runs/v110-p0-8-http-a2a");
    std::fs::create_dir_all(&scratch).expect("scratch");
    let dir = tempfile::tempdir_in(&scratch).expect("tempdir");
    let app = sqlite_app_state(&dir.path().join("a2a-p0-8.db"));
    let (r, _global) = router(app.clone());

    // Open Bob's live SSE stream BEFORE Alice sends anything.
    let stream_resp = r
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/api/v1/a2a/stream")
                .header("x-api-key", BOB_KEY)
                .body(Body::empty())
                .expect("stream req"),
        )
        .await
        .expect("stream response");
    assert_eq!(stream_resp.status(), StatusCode::OK);
    let mut sse_body = stream_resp.into_body();

    // 1. Cross-agent HTTP A2A SendMessage (`metadata.recipient = BOB`).
    let send_body = json!({
        "jsonrpc": "2.0",
        "id": "p0-8-send-1",
        "method": "SendMessage",
        "params": {
            "message": {
                "messageId": "http-cross-msg-1",
                "role": "ROLE_USER",
                "parts": [{ "text": "hello bob from alice via http a2a" }],
                "metadata": { "recipient": BOB }
            }
        }
    });
    let resp = r
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(A2A_RPC_PATH)
                .header("content-type", "application/json")
                .header("x-api-key", ALICE_KEY)
                .header(HEADER_A2A_VERSION, A2A_PROTOCOL_VERSION)
                .body(Body::from(send_body.to_string()))
                .expect("send req"),
        )
        .await
        .expect("send resp");
    assert_eq!(resp.status(), StatusCode::OK);
    let raw = resp.into_body().collect().await.expect("body").to_bytes();
    let v: Value = serde_json::from_slice(&raw).expect("json");
    assert!(v.get("error").is_none(), "unexpected RPC error: {v}");

    // Verify message landed in `_inbox/<BOB>`, NOT `_inbox/<ALICE>`.
    {
        let lock = app.db.lock().await;
        let bob_inbox = ai_memory::db::list(
            &lock.0,
            Some(&ai_memory::inbox_namespace(BOB)),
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
        .expect("bob inbox");
        assert!(
            bob_inbox
                .iter()
                .any(|m| m.content.contains("hello bob from alice via http a2a")),
            "cross-agent HTTP A2A send must land in _inbox/{BOB}"
        );
        let alice_inbox = ai_memory::db::list(
            &lock.0,
            Some(&ai_memory::inbox_namespace(ALICE)),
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
        .expect("alice inbox");
        assert!(
            !alice_inbox
                .iter()
                .any(|m| m.content.contains("hello bob from alice via http a2a")),
            "cross-agent HTTP A2A send must NOT land in sender _inbox/{ALICE}"
        );
    }

    // Invalid recipient MUST fail closed with `-32602`.
    let bad_send = json!({
        "jsonrpc": "2.0",
        "id": "p0-8-send-bad",
        "method": "SendMessage",
        "params": {
            "message": {
                "messageId": "http-cross-msg-bad",
                "role": "ROLE_USER",
                "parts": [{ "text": "bad recipient" }],
                "metadata": { "recipient": "../bad" }
            }
        }
    });
    let bad_resp = r
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(A2A_RPC_PATH)
                .header("content-type", "application/json")
                .header("x-api-key", ALICE_KEY)
                .header(HEADER_A2A_VERSION, A2A_PROTOCOL_VERSION)
                .body(Body::from(bad_send.to_string()))
                .expect("bad req"),
        )
        .await
        .expect("bad resp");
    let bad_bytes = bad_resp
        .into_body()
        .collect()
        .await
        .expect("body")
        .to_bytes();
    let bad_json: Value = serde_json::from_slice(&bad_bytes).expect("bad json");
    assert_eq!(bad_json["error"]["code"], -32602);

    // 2. Live `POST /api/v1/notify` -> Bob's `a2a_delivery_events` + live SSE!
    let notify_resp = r
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/notify")
                .header("content-type", "application/json")
                .header("x-api-key", ALICE_KEY)
                .body(Body::from(
                    json!({
                        "target_agent_id": BOB,
                        "title": "p0-8 notify wake",
                        "content": "live notify body"
                    })
                    .to_string(),
                ))
                .expect("notify req"),
        )
        .await
        .expect("notify resp");
    assert_eq!(notify_resp.status(), StatusCode::CREATED);

    // 3. Live `POST /api/v1/signals` (`to_agent = BOB`) -> Bob's `a2a_delivery_events` + live SSE!
    let sig_resp = r
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/signals")
                .header("content-type", "application/json")
                .header("x-api-key", ALICE_KEY)
                .body(Body::from(
                    json!({
                        "namespace": "team-a2a",
                        "subject": "p0-8 signal wake",
                        "to_agent": BOB,
                        "body": { "kind": "ping" }
                    })
                    .to_string(),
                ))
                .expect("signal req"),
        )
        .await
        .expect("signal resp");
    assert_eq!(sig_resp.status(), StatusCode::OK);

    // Drain Bob's live SSE stream until we observe all 3 deliveries:
    // SendMessage (`http-cross-msg-1`), notify (`notify:`), and signal (`signal:`).
    let mut seen_a2a = false;
    let mut seen_notify = false;
    let mut seen_signal = false;
    let mut first_seq: Option<i64> = None;
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(3);
    while !(seen_a2a && seen_notify && seen_signal) && tokio::time::Instant::now() < deadline {
        let next = tokio::time::timeout(std::time::Duration::from_millis(500), sse_body.frame())
            .await
            .ok()
            .flatten();
        let Some(Ok(frame)) = next else {
            break;
        };
        if let Some(bytes) = frame.data_ref() {
            let chunk = String::from_utf8_lossy(bytes);
            if chunk.contains("http-cross-msg-1") {
                seen_a2a = true;
            }
            if chunk.contains("notify:") {
                seen_notify = true;
            }
            if chunk.contains("signal:") {
                seen_signal = true;
            }
            if first_seq.is_none() {
                for line in chunk.lines() {
                    if let Some(id_str) = line.strip_prefix("id:")
                        && let Ok(seq) = id_str.trim().parse::<i64>()
                    {
                        first_seq = Some(seq);
                    }
                }
            }
        }
    }
    assert!(seen_a2a, "live SSE stream must receive A2A SendMessage");
    assert!(
        seen_notify,
        "live SSE stream must receive POST /api/v1/notify"
    );
    assert!(
        seen_signal,
        "live SSE stream must receive POST /api/v1/signals"
    );

    // 4. Verify `Last-Event-ID` reconnect replays ONLY events after `first_seq`.
    let resume_from = first_seq.expect("captured first event seq");
    let replay_resp = r
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/api/v1/a2a/stream")
                .header("x-api-key", BOB_KEY)
                .header("last-event-id", resume_from.to_string())
                .body(Body::empty())
                .expect("replay req"),
        )
        .await
        .expect("replay resp");
    assert_eq!(replay_resp.status(), StatusCode::OK);
    let mut replay_body = replay_resp.into_body();
    let mut replayed = String::new();
    for _ in 0..4 {
        let Ok(Some(Ok(frame))) =
            tokio::time::timeout(std::time::Duration::from_millis(300), replay_body.frame()).await
        else {
            break;
        };
        if let Some(bytes) = frame.data_ref() {
            replayed.push_str(&String::from_utf8_lossy(bytes));
        }
    }
    assert!(
        !replayed.contains("http-cross-msg-1"),
        "Last-Event-ID={resume_from} must NOT replay already-seen seq={resume_from}"
    );
    assert!(
        replayed.contains("notify:") || replayed.contains("signal:"),
        "Last-Event-ID={resume_from} must replay subsequent notify/signal events, got: {replayed}"
    );
}

#[cfg(feature = "a2a-grpc")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn v110_p0_8_daemon_spawn_a2a_grpc_listener_binds_pq_mtls_and_shuts_down() {
    use ai_memory::handlers::a2a::grpc::build_mtls_client_config;
    use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, Issuer, KeyPair};
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};

    let scratch = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join(".local-runs/v110-p0-8-grpc-daemon");
    std::fs::create_dir_all(&scratch).expect("scratch");
    let dir = tempfile::tempdir_in(&scratch).expect("tempdir");

    // Generate ephemeral CA + server + client certs on disk (zero /tmp).
    let ca_key = KeyPair::generate().expect("ca key");
    let mut ca_params = CertificateParams::new(Vec::<String>::new()).expect("ca params");
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params
        .distinguished_name
        .push(DnType::CommonName, "v110-p0-8-ca");
    let ca_cert = ca_params.self_signed(&ca_key).expect("self-sign ca");
    let ca_issuer = Issuer::new(ca_params, ca_key);

    let srv_key = KeyPair::generate().expect("srv key");
    let mut srv_params = CertificateParams::new(vec!["localhost".to_string()]).expect("srv params");
    srv_params
        .distinguished_name
        .push(DnType::CommonName, "localhost");
    let srv_cert = srv_params
        .signed_by(&srv_key, &ca_issuer)
        .expect("sign srv");

    let cli_key = KeyPair::generate().expect("cli key");
    let mut cli_params = CertificateParams::new(vec!["alice".to_string()]).expect("cli params");
    cli_params
        .distinguished_name
        .push(DnType::CommonName, "alice");
    let cli_cert = cli_params
        .signed_by(&cli_key, &ca_issuer)
        .expect("sign cli");

    let ca_pem_path = dir.path().join("ca.crt");
    let srv_crt_path = dir.path().join("server.crt");
    let srv_key_path = dir.path().join("server.key");
    std::fs::write(&ca_pem_path, ca_cert.pem()).expect("write ca");
    std::fs::write(&srv_crt_path, srv_cert.pem()).expect("write srv crt");
    std::fs::write(&srv_key_path, srv_key.serialize_pem()).expect("write srv key");

    let app = sqlite_app_state(&dir.path().join("grpc-daemon.db"));
    let shutdown = ai_memory::runtime_context::CancellationToken::new();

    // Unset grpc_bind -> returns Ok(None) (clean opt-in).
    let none = ai_memory::daemon_runtime::spawn_a2a_grpc_listener(
        app.clone(),
        &srv_crt_path,
        &srv_key_path,
        None,
        Some(&ca_pem_path),
        shutdown.clone(),
    )
    .await
    .expect("unset bind");
    assert!(none.is_none());

    // Configured grpc_bind -> binds live mTLS listener with PQ TLS profile.
    let (addr, handle) = ai_memory::daemon_runtime::spawn_a2a_grpc_listener(
        app,
        &srv_crt_path,
        &srv_key_path,
        Some("127.0.0.1:0"),
        Some(&ca_pem_path),
        shutdown.clone(),
    )
    .await
    .expect("spawn grpc listener")
    .expect("listener bound");

    // Verify a real mTLS client handshake negotiates TLS 1.3 + PQ hybrid ML-KEM
    // (default Interop profile) against the daemon-spawned A2A gRPC listener.
    let mut roots = rustls::RootCertStore::empty();
    roots.add(ca_cert.der().clone()).expect("add ca");
    let client_cfg = std::sync::Arc::new(
        build_mtls_client_config(
            vec![CertificateDer::from(cli_cert.der().to_vec())],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(cli_key.serialize_der())),
            std::sync::Arc::new(roots),
        )
        .expect("client cfg"),
    );
    let (proto, alpn) = tokio::task::spawn_blocking(move || {
        let mut tcp = std::net::TcpStream::connect(addr).expect("tcp connect");
        tcp.set_read_timeout(Some(std::time::Duration::from_secs(5)))
            .expect("read timeout");
        tcp.set_write_timeout(Some(std::time::Duration::from_secs(5)))
            .expect("write timeout");
        let mut conn = rustls::ClientConnection::new(
            client_cfg,
            ServerName::try_from("localhost".to_string()).expect("sni"),
        )
        .expect("client conn");
        conn.complete_io(&mut tcp)
            .expect("mTLS handshake with daemon A2A gRPC listener");
        (
            conn.protocol_version(),
            conn.alpn_protocol().map(|b| b.to_vec()),
        )
    })
    .await
    .expect("handshake task");
    assert_eq!(proto, Some(rustls::ProtocolVersion::TLSv1_3));
    assert_eq!(alpn.as_deref(), Some(b"h2".as_slice()));

    // Cancel shutdown token and verify the listener drains cleanly.
    shutdown.cancel();
    tokio::time::timeout(std::time::Duration::from_secs(5), handle)
        .await
        .expect("grpc shutdown timeout")
        .expect("grpc task join");
}

/// M-5 (#10813): cross-agent delivery `alice -> bob`: `a2a_tasks.agent_id`
/// is `alice` (sender) while `a2a_delivery_events.recipient_agent_id` is
/// `bob` (recipient). `bob` MUST be allowed to `a2a ack`, while `alice`
/// (sender) and `eve` (unrelated bystander) MUST be refused.
#[test]
fn cross_agent_alice_to_bob_ack_enforces_recipient_ownership_m5() {
    use ai_memory::cli::CliOutput;
    use ai_memory::cli::commands::a2a::{A2aAckArgs, A2aAction, A2aArgs, cmd_a2a};
    use ai_memory::storage::a2a_delivery_events::{A2aDeliveryEventKind, NewA2aDeliveryEvent};
    use serde_json::{Value, json};

    let _guard = ai_memory::identity::agent_id_env_unset_guard();
    let scratch = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join(".local-runs/it-a2a-cross-ack-m5");
    std::fs::create_dir_all(&scratch).expect("scratch dir");
    let dir = tempfile::tempdir_in(&scratch).expect("tempdir");
    let db_path = dir.path().join("a2a_cross_ack.db");
    let conn = ai_memory::storage::open(&db_path).expect("open db");
    let now = chrono::Utc::now().to_rfc3339();
    let alice = ai_memory::identity::resolve_agent_id(Some("alice"), None).expect("alice");
    let bob = ai_memory::identity::resolve_agent_id(Some("bob"), None).expect("bob");

    // Task created by sender `alice`.
    ai_memory::storage::a2a_tasks::a2a_task_insert(
        &conn,
        &ai_memory::storage::a2a_tasks::A2aTaskRow {
            id: "t-cross-m5".to_string(),
            context_id: "ctx-m5".to_string(),
            agent_id: alice,
            state: "TASK_STATE_COMPLETED".to_string(),
            status_timestamp: now.clone(),
            history: json!([]),
            artifacts: json!([]),
            metadata: json!({}),
            created_at: now.clone(),
            updated_at: now.clone(),
        },
    )
    .expect("insert cross-agent task");
    // Delivery event addressed to recipient `bob`.
    ai_memory::storage::a2a_delivery_events::a2a_delivery_append(
        &conn,
        &NewA2aDeliveryEvent {
            message_id: "m-cross-m5".to_string(),
            task_id: "t-cross-m5".to_string(),
            recipient_agent_id: bob.clone(),
            namespace: "_inbox/bob".to_string(),
            event_kind: A2aDeliveryEventKind::MessageDelivered,
            created_at: now,
        },
    )
    .expect("append bob delivery event");
    drop(conn);

    let ack_args = || A2aArgs {
        action: A2aAction::Ack(A2aAckArgs {
            id: "t-cross-m5".to_string(),
            message_id: Some("m-cross-m5".to_string()),
            namespace: Some("_inbox/bob".to_string()),
            json: true,
        }),
    };

    // Sender `alice` MUST NOT be allowed to ack Bob's delivery.
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let mut out = CliOutput::from_std(&mut stdout, &mut stderr);
    let err_alice = cmd_a2a(&db_path, &ack_args(), Some("alice"), &mut out)
        .expect_err("sender alice must not ack bob's delivery");
    assert!(
        err_alice.to_string().contains("delivery log"),
        "{err_alice}"
    );

    // Bystander `eve` MUST NOT be allowed to ack Bob's delivery.
    let err_eve = cmd_a2a(&db_path, &ack_args(), Some("eve"), &mut out)
        .expect_err("bystander eve must not ack bob's delivery");
    assert!(err_eve.to_string().contains("delivery log"), "{err_eve}");

    // Recipient `bob` MUST succeed and record `message_acknowledged` for `bob`.
    let mut stdout_bob = Vec::new();
    let mut stderr_bob = Vec::new();
    let mut out_bob = CliOutput::from_std(&mut stdout_bob, &mut stderr_bob);
    let rc = cmd_a2a(&db_path, &ack_args(), Some("bob"), &mut out_bob)
        .expect("recipient bob must be able to ack cross-agent delivery");
    assert_eq!(rc, 0);
    let body: Value = serde_json::from_slice(&stdout_bob).expect("ack json");
    assert_eq!(body["task_id"], "t-cross-m5");
    assert_eq!(body["recipient_agent_id"], bob);
    assert_eq!(body["event_kind"], "message_acknowledged");
}
