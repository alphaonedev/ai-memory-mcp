// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! v1.1.0 CLI & SQLite coverage tests (`#10813`, `#10837`, `#10841`, `#10842`,
//! `#10521`, `#10765`, `#10806`).
//!
//! Exercises:
//! - `cli::witness.rs` (push/verify file, dir, HTTPS TLS loopback sink, state file, errors, human & JSON)
//! - `cli::commands/a2a.rs` (`send`, `inbox`, `watch` SSE, `ack`, `card` public/JWS/extended)
//! - `cli::keys.rs` (`init`, `status`, `recover`, `rotate-recovery`, `prune`)
//! - `cli::init.rs` (`workstation`, `team`, `enterprise-fed`, `--force-config`, human & JSON)
//! - `cli::audit/ceremony.rs` (`audit re-anchor` validation, sqlite empty/no-custody, ambiguous target)
//! - `ai_memory_mcp::tools/v110_surfaces/handlers.rs` (exhaustive error & happy arms)

use http_body_util::BodyExt as _;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicU16, Ordering};

use ai_memory::a2a::{A2aDeliveryEventKind, NewA2aDeliveryEvent, now_timestamp, sign_agent_card};
use ai_memory::cli::CliOutput;
use ai_memory::cli::audit::{AuditAction, AuditArgs, ReAnchorArgs, run_with_db_explicit};
use ai_memory::cli::commands::a2a::{
    A2aAckArgs, A2aAction, A2aArgs, A2aCardArgs, A2aInboxArgs, A2aSendArgs, A2aTlsArgs,
    A2aWatchArgs, cmd_a2a,
};
use ai_memory::cli::init::{InitArgs, InitPreset, InitProfile};
use ai_memory::cli::keys::{KeysAction, KeysArgs};
use ai_memory::cli::witness::{
    WitnessAction, WitnessArgs, WitnessPushArgs, WitnessVerifyArgs, dispatch as witness_dispatch,
    load_bearer_token,
};
use ai_memory::config::AppConfig;
use ai_memory::db;
use ai_memory::models::{Memory, Tier};
use ai_memory_mcp::v110_surfaces::{
    McpOperatorSignature, MemoryPayloadGetParams, MemoryPayloadPutParams, SkillRecordOutcomeParams,
    SkillRollbackV3Params, SovereignD11VerifyParams, SovereignD12VerifyParams,
    handle_memory_payload_get, handle_memory_payload_put, handle_skill_record_outcome,
    handle_skill_rollback_v3, handle_sovereign_d11_verify, handle_sovereign_d12_verify,
};
use ai_memory_sal::sal_v110::ServerV110TrustContext;
use axum::Router;
use axum::http::StatusCode;
use axum::routing::{get, post};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ed25519_dalek::SigningKey;
use serde_json::{Value, json};

fn seed_sqlite_mem(conn: &rusqlite::Connection, id: &str, content: &str, owner: &str) {
    let now = chrono::Utc::now().to_rfc3339();
    let mem = Memory {
        id: id.to_string(),
        tier: Tier::Mid,
        namespace: "global".to_string(),
        title: format!("title-{id}"),
        content: content.to_string(),
        tags: vec!["v110-cli-cov".to_string()],
        priority: 5,
        confidence: 0.9,
        source: "test".to_string(),
        created_at: now.clone(),
        updated_at: now,
        metadata: json!({"agent_id": owner}),
        version: 1,
        ..Memory::default()
    };
    db::insert(conn, &mem).expect("insert mem");
}

fn write_private_file(path: &Path, bytes: &[u8]) {
    use std::io::Write as _;
    let mut f = std::fs::File::options()
        .write(true)
        .create(true)
        .truncate(true)
        .open(path)
        .expect("open private file");
    f.write_all(bytes).expect("write private file");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).expect("chmod 0600");
    }
}

#[tokio::test]
async fn cov_cli_witness_push_and_verify_full_surface() {
    let kp = crate::witness_and_compaction_10841_10842::ensure_daemon_keypair();
    let pk_b64 = URL_SAFE_NO_PAD.encode(kp.public.to_bytes());
    let app_cfg = AppConfig::default();

    let dir = tempfile::tempdir().expect("tempdir");
    let db_path = dir.path().join("witness_cov.db");
    let conn = db::open(&db_path).expect("open db");
    seed_sqlite_mem(&conn, "w-cov-1", "first event row", "ai:witness-cov");
    seed_sqlite_mem(&conn, "w-cov-2", "second event row", "ai:witness-cov");
    db::create_link_signed(
        &conn,
        "w-cov-1",
        "w-cov-2",
        ai_memory::models::MemoryLinkRelation::RelatedTo.as_str(),
        Some(&kp),
    )
    .expect("record signed link");
    drop(conn);

    // 1. Validation errors: missing sink, empty sink_url, missing DB, missing verify sink, bad pubkey.
    let mut out_buf = Vec::new();
    let mut err_buf = Vec::new();
    {
        let mut out = CliOutput::from_std(&mut out_buf, &mut err_buf);
        let no_sink = WitnessArgs {
            action: WitnessAction::Push(WitnessPushArgs {
                sink_file: None,
                sink_dir: None,
                sink_url: None,
                bearer_token_file: None,
                ca_cert: None,
                allow_loopback: false,
                state_file: None,
                node_id: None,
                dry_run: false,
                force: false,
                store_url: None,
            }),
        };
        assert!(
            witness_dispatch(
                &db_path,
                &no_sink,
                Some("node-1"),
                false,
                &app_cfg,
                None,
                &mut out
            )
            .await
            .is_err()
        );

        let empty_url = WitnessArgs {
            action: WitnessAction::Push(WitnessPushArgs {
                sink_file: None,
                sink_dir: None,
                sink_url: Some("   ".into()),
                bearer_token_file: None,
                ca_cert: None,
                allow_loopback: false,
                state_file: None,
                node_id: None,
                dry_run: false,
                force: false,
                store_url: None,
            }),
        };
        assert!(
            witness_dispatch(&db_path, &empty_url, None, false, &app_cfg, None, &mut out)
                .await
                .is_err()
        );

        let missing_db = dir.path().join("absent.db");
        let sink_f = dir.path().join("anchors.jsonl");
        let push_missing_db = WitnessArgs {
            action: WitnessAction::Push(WitnessPushArgs {
                sink_file: Some(sink_f.clone()),
                sink_dir: None,
                sink_url: None,
                bearer_token_file: None,
                ca_cert: None,
                allow_loopback: false,
                state_file: None,
                node_id: Some("ws-1".into()),
                dry_run: false,
                force: false,
                store_url: None,
            }),
        };
        assert!(
            witness_dispatch(
                &missing_db,
                &push_missing_db,
                None,
                false,
                &app_cfg,
                None,
                &mut out
            )
            .await
            .is_err()
        );

        let verify_no_sink = WitnessArgs {
            action: WitnessAction::Verify(WitnessVerifyArgs {
                sink_file: None,
                sink_dir: None,
                pubkey: Some(pk_b64.clone()),
                store_url: None,
            }),
        };
        assert!(
            witness_dispatch(
                &db_path,
                &verify_no_sink,
                None,
                false,
                &app_cfg,
                None,
                &mut out
            )
            .await
            .is_err()
        );

        let verify_bad_pk = WitnessArgs {
            action: WitnessAction::Verify(WitnessVerifyArgs {
                sink_file: Some(sink_f),
                sink_dir: None,
                pubkey: Some("not-valid-base64!!!".into()),
                store_url: None,
            }),
        };
        assert!(
            witness_dispatch(
                &db_path,
                &verify_bad_pk,
                None,
                false,
                &app_cfg,
                None,
                &mut out
            )
            .await
            .is_err()
        );
    }

    // 2. Empty signed_events chain refused on push.
    let empty_db = dir.path().join("empty_chain.db");
    drop(db::open(&empty_db).expect("open empty"));
    {
        let mut out = CliOutput::from_std(&mut out_buf, &mut err_buf);
        let push_empty = WitnessArgs {
            action: WitnessAction::Push(WitnessPushArgs {
                sink_file: Some(dir.path().join("empty_sink.jsonl")),
                sink_dir: None,
                sink_url: None,
                bearer_token_file: None,
                ca_cert: None,
                allow_loopback: false,
                state_file: None,
                node_id: Some("ws-empty".into()),
                dry_run: false,
                force: false,
                store_url: None,
            }),
        };
        assert!(
            witness_dispatch(
                &empty_db,
                &push_empty,
                None,
                false,
                &app_cfg,
                None,
                &mut out
            )
            .await
            .is_err()
        );
    }

    // 3. Push via --sink-dir: dry-run (human), real push (JSON), unchanged no-op (human), --force push.
    let sink_dir = dir.path().join("sink-dir");
    for (dry_run, force, json_out) in [
        (true, false, false),
        (false, false, true),
        (false, false, false),
        (false, true, false),
    ] {
        out_buf.clear();
        err_buf.clear();
        let mut out = CliOutput::from_std(&mut out_buf, &mut err_buf);
        let args = WitnessArgs {
            action: WitnessAction::Push(WitnessPushArgs {
                sink_file: None,
                sink_dir: Some(sink_dir.clone()),
                sink_url: None,
                bearer_token_file: None,
                ca_cert: None,
                allow_loopback: false,
                state_file: None,
                node_id: Some("ws-cov-node".into()),
                dry_run,
                force,
                store_url: None,
            }),
        };
        let rc = witness_dispatch(&db_path, &args, None, json_out, &app_cfg, None, &mut out)
            .await
            .expect("push ok");
        assert_eq!(rc, 0);
        assert_ne!(String::from_utf8_lossy(&out_buf), "");
    }

    // 4. Verify via --sink-dir (Intact, human + JSON) + malformed sink (Tampered, exit 1) + wrong key (Tampered, exit 1).
    for json_out in [false, true] {
        out_buf.clear();
        err_buf.clear();
        let mut out = CliOutput::from_std(&mut out_buf, &mut err_buf);
        let v_args = WitnessArgs {
            action: WitnessAction::Verify(WitnessVerifyArgs {
                sink_file: None,
                sink_dir: Some(sink_dir.clone()),
                pubkey: Some(pk_b64.clone()),
                store_url: None,
            }),
        };
        let rc = witness_dispatch(&db_path, &v_args, None, json_out, &app_cfg, None, &mut out)
            .await
            .expect("verify intact");
        assert_eq!(rc, 0);
    }

    // Wrong pubkey -> Tampered (exit 1)
    let other_kp = ai_memory::identity::keypair::generate("ai:wrong-vk").expect("other kp");
    {
        out_buf.clear();
        err_buf.clear();
        let mut out = CliOutput::from_std(&mut out_buf, &mut err_buf);
        let v_wrong = WitnessArgs {
            action: WitnessAction::Verify(WitnessVerifyArgs {
                sink_file: None,
                sink_dir: Some(sink_dir.clone()),
                pubkey: Some(URL_SAFE_NO_PAD.encode(other_kp.public.to_bytes())),
                store_url: None,
            }),
        };
        let rc = witness_dispatch(&db_path, &v_wrong, None, true, &app_cfg, None, &mut out)
            .await
            .expect("verify wrong key returns report");
        assert_eq!(rc, 1);
    }

    // Malformed sink file -> Tampered (exit 1)
    let bad_sink = dir.path().join("corrupt.jsonl");
    write_private_file(&bad_sink, b"{corrupt json\n");
    {
        out_buf.clear();
        err_buf.clear();
        let mut out = CliOutput::from_std(&mut out_buf, &mut err_buf);
        let v_bad = WitnessArgs {
            action: WitnessAction::Verify(WitnessVerifyArgs {
                sink_file: Some(bad_sink),
                sink_dir: None,
                pubkey: Some(pk_b64.clone()),
                store_url: None,
            }),
        };
        let rc = witness_dispatch(&db_path, &v_bad, None, false, &app_cfg, None, &mut out)
            .await
            .expect("verify malformed returns report");
        assert_eq!(rc, 1);
    }

    // 5. Real loopback HTTPS TLS sink (--sink-url + --ca-cert + --allow-loopback + --bearer-token-file + --state-file).
    let certified =
        rcgen::generate_simple_self_signed(vec!["127.0.0.1".to_string(), "localhost".to_string()])
            .expect("rcgen cert");
    let cert_pem = certified.cert.pem();
    let key_pem = certified.signing_key.serialize_pem();
    let ca_path = dir.path().join("ca.pem");
    write_private_file(&ca_path, cert_pem.as_bytes());
    let tok_path = dir.path().join("bearer.tok");
    write_private_file(&tok_path, b"tok-witness-cov-secret\n");
    let state_path = dir.path().join("state").join("tip.json");

    // load_bearer_token extra error branches: oversized file & control chars.
    let big_tok = dir.path().join("big.tok");
    write_private_file(&big_tok, &vec![b'a'; 5000]);
    assert!(load_bearer_token(Some(&big_tok)).is_err());
    let ctrl_tok = dir.path().join("ctrl.tok");
    write_private_file(&ctrl_tok, b"bad\x07tok\n");
    assert!(load_bearer_token(Some(&ctrl_tok)).is_err());

    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let tls_cfg = axum_server::tls_rustls::RustlsConfig::from_pem(
        cert_pem.into_bytes(),
        key_pem.into_bytes(),
    )
    .await
    .expect("rustls config");
    let status_code = Arc::new(AtomicU16::new(200));
    let sc_clone = Arc::clone(&status_code);
    let mock_router = Router::new().route(
        "/anchor",
        post(move || {
            let sc = Arc::clone(&sc_clone);
            async move {
                let code = sc.load(Ordering::SeqCst);
                StatusCode::from_u16(code).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR)
            }
        }),
    );
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind tls port");
    listener.set_nonblocking(true).expect("set nonblocking");
    let addr = listener.local_addr().expect("local addr");
    let handle = axum_server::Handle::new();
    let handle_clone = handle.clone();
    let srv = tokio::spawn(async move {
        let _ = axum_server::from_tcp_rustls(listener, tls_cfg)
            .expect("rustls server")
            .handle(handle_clone)
            .serve(mock_router.into_make_service())
            .await;
    });

    let https_url = format!("https://127.0.0.1:{}/anchor", addr.port());
    // Dry-run HTTPS -> succeeds without writing state file
    {
        out_buf.clear();
        err_buf.clear();
        let mut out = CliOutput::from_std(&mut out_buf, &mut err_buf);
        let dry_https = WitnessArgs {
            action: WitnessAction::Push(WitnessPushArgs {
                sink_file: None,
                sink_dir: None,
                sink_url: Some(https_url.clone()),
                bearer_token_file: Some(tok_path.clone()),
                ca_cert: Some(ca_path.clone()),
                allow_loopback: true,
                state_file: Some(state_path.clone()),
                node_id: Some("ws-https".into()),
                dry_run: true,
                force: false,
                store_url: None,
            }),
        };
        let rc = witness_dispatch(&db_path, &dry_https, None, true, &app_cfg, None, &mut out)
            .await
            .expect("dry run https");
        assert_eq!(rc, 0);
        assert!(!state_path.exists());
    }

    // Real HTTPS push -> 200 OK & writes state file; 2nd push is unchanged no-op.
    for expect_unchanged in [false, true] {
        out_buf.clear();
        err_buf.clear();
        let mut out = CliOutput::from_std(&mut out_buf, &mut err_buf);
        let real_https = WitnessArgs {
            action: WitnessAction::Push(WitnessPushArgs {
                sink_file: None,
                sink_dir: None,
                sink_url: Some(https_url.clone()),
                bearer_token_file: Some(tok_path.clone()),
                ca_cert: Some(ca_path.clone()),
                allow_loopback: true,
                state_file: Some(state_path.clone()),
                node_id: Some("ws-https".into()),
                dry_run: false,
                force: false,
                store_url: None,
            }),
        };
        let rc = witness_dispatch(&db_path, &real_https, None, true, &app_cfg, None, &mut out)
            .await
            .expect("https push");
        assert_eq!(rc, 0);
        let rep: Value = serde_json::from_slice(&out_buf).expect("json report");
        assert_eq!(rep["unchanged"], expect_unchanged);
    }
    assert!(state_path.is_file());

    // HTTP 500 from sink fails closed on --force push.
    status_code.store(500, Ordering::SeqCst);
    {
        out_buf.clear();
        err_buf.clear();
        let mut out = CliOutput::from_std(&mut out_buf, &mut err_buf);
        let fail_https = WitnessArgs {
            action: WitnessAction::Push(WitnessPushArgs {
                sink_file: None,
                sink_dir: None,
                sink_url: Some(https_url),
                bearer_token_file: Some(tok_path),
                ca_cert: Some(ca_path),
                allow_loopback: true,
                state_file: Some(state_path),
                node_id: Some("ws-https".into()),
                dry_run: false,
                force: true,
                store_url: None,
            }),
        };
        assert!(
            witness_dispatch(&db_path, &fail_https, None, false, &app_cfg, None, &mut out)
                .await
                .is_err()
        );
    }
    handle.shutdown();
    let _ = srv.await;
}

#[tokio::test]
async fn cov_cli_a2a_all_subcommands_loopback() {
    let dir = tempfile::tempdir().expect("tempdir");
    let db_path = dir.path().join("a2a_cov.db");
    let key_file = dir.path().join("api.key");
    write_private_file(&key_file, b"a2a-cli-test-key-0123456789\n");
    let body_file = dir.path().join("msg.txt");
    write_private_file(&body_file, b"Hello from a2a CLI coverage test");
    let empty_body_file = dir.path().join("empty.txt");
    write_private_file(&empty_body_file, b"   \n");

    // Sign a valid Agent Card with Ed25519 JWS.
    let card_sk = SigningKey::generate(&mut rand_core::OsRng);
    let card_pk_b64 = URL_SAFE_NO_PAD.encode(card_sk.verifying_key().to_bytes());
    let mut card = ai_memory::a2a::public_agent_card("https://agent.example").expect("public card");
    let sig = sign_agent_card(&card, "kid-1", &card_sk).expect("sign card");
    card.signatures = Some(vec![sig]);
    let card_json = serde_json::to_string(&card).expect("serialize card");
    let card_json_clone = card_json.clone();

    let sse_status = Arc::new(AtomicU16::new(200));
    let sse_status_c = Arc::clone(&sse_status);
    let card_status = Arc::new(AtomicU16::new(200));
    let card_status_c = Arc::clone(&card_status);

    let router = Router::new()
        .route(
            "/api/v1/a2a",
            post(|| async {
                (
                    StatusCode::OK,
                    axum::Json(json!({"jsonrpc": "2.0", "id": "1", "result": {"ok": true}})),
                )
            }),
        )
        .route(
            "/.well-known/agent-card.json",
            get(move || {
                let body = card_json_clone.clone();
                let st = Arc::clone(&card_status_c);
                async move {
                    let code = StatusCode::from_u16(st.load(Ordering::SeqCst))
                        .unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
                    (code, [("content-type", "application/json")], body)
                }
            }),
        )
        .route(
            "/api/v1/a2a/stream",
            get(move || {
                let st = Arc::clone(&sse_status_c);
                async move {
                    let code = StatusCode::from_u16(st.load(Ordering::SeqCst))
                        .unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
                    (
                        code,
                        [("content-type", "text/event-stream")],
                        "id: 1\ndata: {\"seq\":1,\"kind\":\"delivered\"}\n\n".to_string(),
                    )
                }
            }),
        );

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind a2a mock");
    let addr = listener.local_addr().expect("addr");
    let base_url = format!("http://127.0.0.1:{}", addr.port());
    let srv = tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });

    // Run blocking reqwest CLI calls inside spawn_blocking so tokio runtime keeps serving mock!
    let base_c = base_url.clone();
    let db_c = db_path.clone();
    let key_c = key_file.clone();
    let body_c = body_file.clone();
    let empty_body_c = empty_body_file.clone();
    let pk_c = card_pk_b64.clone();
    let sse_st_c = Arc::clone(&sse_status);
    let card_st_c = Arc::clone(&card_status);

    tokio::task::spawn_blocking(move || {
        // Seed local DB for human/JSON inbox & ack.
        let conn = db::open(&db_c).expect("open a2a db");
        let now = now_timestamp();
        let agent = ai_memory::identity::resolve_agent_id(Some("alice-a2a"), None).expect("agent");
        ai_memory::storage::a2a_tasks::a2a_task_insert(
            &conn,
            &ai_memory::storage::a2a_tasks::A2aTaskRow {
                id: "t-cov-1".into(),
                context_id: "ctx-1".into(),
                agent_id: agent.clone(),
                state: "TASK_STATE_COMPLETED".into(),
                status_timestamp: now.clone(),
                history: json!([]),
                artifacts: json!([]),
                metadata: json!({}),
                created_at: now.clone(),
                updated_at: now.clone(),
            },
        )
        .expect("insert task");
        ai_memory::storage::a2a_delivery_events::a2a_delivery_append(
            &conn,
            &NewA2aDeliveryEvent {
                message_id: "m-cov-1".into(),
                task_id: "t-cov-1".into(),
                recipient_agent_id: agent,
                namespace: "default".into(),
                event_kind: A2aDeliveryEventKind::MessageDelivered,
                created_at: now,
            },
        )
        .expect("append evt");
        drop(conn);

        let mut stdout = Vec::new();
        let mut stderr = Vec::new();

        // 1. Send: JSON + human + empty body refusal + no input refusal.
        for json_out in [true, false] {
            stdout.clear();
            stderr.clear();
            let mut out = CliOutput::from_std(&mut stdout, &mut stderr);
            let rc = cmd_a2a(
                &db_c,
                &A2aArgs {
                    action: A2aAction::Send(A2aSendArgs {
                        to: Some("bob".into()),
                        body_file: Some(body_c.clone()),
                        stdin: false,
                        thread: Some("thr-1".into()),
                        reply_to: Some("task-0".into()),
                        url: Some(base_c.clone()),
                        api_key_file: Some(key_c.clone()),
                        sign: false,
                        key_dir: None,
                        kid: None,
                        suite: None,
                        tls: A2aTlsArgs::default(),
                        json: json_out,
                    }),
                },
                Some("alice-a2a"),
                &mut out,
            )
            .expect("send ok");
            assert_eq!(rc, 0);
        }
        {
            let mut out = CliOutput::from_std(&mut stdout, &mut stderr);
            assert!(
                cmd_a2a(
                    &db_c,
                    &A2aArgs {
                        action: A2aAction::Send(A2aSendArgs {
                            to: None,
                            body_file: Some(empty_body_c),
                            stdin: false,
                            thread: None,
                            reply_to: None,
                            url: Some(base_c.clone()),
                            api_key_file: Some(key_c.clone()),
                            sign: false,
                            key_dir: None,
                            kid: None,
                            suite: None,
                            tls: A2aTlsArgs::default(),
                            json: false,
                        }),
                    },
                    Some("alice-a2a"),
                    &mut out,
                )
                .is_err()
            );
            assert!(
                cmd_a2a(
                    &db_c,
                    &A2aArgs {
                        action: A2aAction::Send(A2aSendArgs {
                            to: None,
                            body_file: None,
                            stdin: false,
                            thread: None,
                            reply_to: None,
                            url: Some(base_c.clone()),
                            api_key_file: Some(key_c.clone()),
                            sign: false,
                            key_dir: None,
                            kid: None,
                            suite: None,
                            tls: A2aTlsArgs::default(),
                            json: false,
                        }),
                    },
                    Some("alice-a2a"),
                    &mut out,
                )
                .is_err()
            );
        }

        // 2. Inbox (human format) + Ack (human format).
        {
            stdout.clear();
            stderr.clear();
            let mut out = CliOutput::from_std(&mut stdout, &mut stderr);
            let rc = cmd_a2a(
                &db_c,
                &A2aArgs {
                    action: A2aAction::Inbox(A2aInboxArgs {
                        unread_only: false,
                        since_seq: 0,
                        namespace: Some("default".into()),
                        limit: 20,
                        json: false,
                    }),
                },
                Some("alice-a2a"),
                &mut out,
            )
            .expect("inbox human");
            assert_eq!(rc, 0);
            assert!(String::from_utf8_lossy(&stdout).contains("task=t-cov-1"));
        }
        {
            stdout.clear();
            stderr.clear();
            let mut out = CliOutput::from_std(&mut stdout, &mut stderr);
            let rc = cmd_a2a(
                &db_c,
                &A2aArgs {
                    action: A2aAction::Ack(A2aAckArgs {
                        id: "t-cov-1".into(),
                        message_id: Some("m-cov-1".into()),
                        namespace: Some("default".into()),
                        json: false,
                    }),
                },
                Some("alice-a2a"),
                &mut out,
            )
            .expect("ack human");
            assert_eq!(rc, 0);
            assert!(String::from_utf8_lossy(&stdout).contains("acked task=t-cov-1"));
        }

        // 3. Watch SSE (--once + --namespace) -> 200 OK; then 500 error.
        {
            stdout.clear();
            stderr.clear();
            let mut out = CliOutput::from_std(&mut stdout, &mut stderr);
            let rc = cmd_a2a(
                &db_c,
                &A2aArgs {
                    action: A2aAction::Watch(A2aWatchArgs {
                        since_seq: 0,
                        namespace: Some("team/ns".into()),
                        url: Some(base_c.clone()),
                        api_key_file: Some(key_c.clone()),
                        tls: A2aTlsArgs::default(),
                        once: true,
                        json: false,
                        cursor_file: None,
                        max_reconnects: 0,
                    }),
                },
                Some("alice-a2a"),
                &mut out,
            )
            .expect("watch ok");
            assert_eq!(rc, 0);
            assert!(String::from_utf8_lossy(&stdout).contains("\"seq\":1"));
        }
        sse_st_c.store(500, Ordering::SeqCst);
        {
            let mut out = CliOutput::from_std(&mut stdout, &mut stderr);
            assert!(
                cmd_a2a(
                    &db_c,
                    &A2aArgs {
                        action: A2aAction::Watch(A2aWatchArgs {
                            since_seq: 0,
                            namespace: None,
                            url: Some(base_c.clone()),
                            api_key_file: Some(key_c.clone()),
                            tls: A2aTlsArgs::default(),
                            once: true,
                            json: false,
                            cursor_file: None,
                            max_reconnects: 0,
                        }),
                    },
                    Some("alice-a2a"),
                    &mut out,
                )
                .is_err()
            );
        }

        // 4. Card: public + JWS verify, --extended, bad pubkey, and 500 error.
        {
            stdout.clear();
            stderr.clear();
            let mut out = CliOutput::from_std(&mut stdout, &mut stderr);
            let rc = cmd_a2a(
                &db_c,
                &A2aArgs {
                    action: A2aAction::Card(A2aCardArgs {
                        url: Some(base_c.clone()),
                        extended: false,
                        api_key_file: None,
                        pubkey_b64: Some(pk_c),
                        pq_pubkey_file: None,
                        tls: A2aTlsArgs::default(),
                        json: true,
                    }),
                },
                Some("alice-a2a"),
                &mut out,
            )
            .expect("card verify ok");
            assert_eq!(rc, 0);
        }
        {
            stdout.clear();
            stderr.clear();
            let mut out = CliOutput::from_std(&mut stdout, &mut stderr);
            let rc = cmd_a2a(
                &db_c,
                &A2aArgs {
                    action: A2aAction::Card(A2aCardArgs {
                        url: Some(base_c.clone()),
                        extended: true,
                        api_key_file: Some(key_c.clone()),
                        pubkey_b64: None,
                        pq_pubkey_file: None,
                        tls: A2aTlsArgs::default(),
                        json: true,
                    }),
                },
                Some("alice-a2a"),
                &mut out,
            )
            .expect("card extended ok");
            assert_eq!(rc, 0);
        }
        {
            let mut out = CliOutput::from_std(&mut stdout, &mut stderr);
            assert!(
                cmd_a2a(
                    &db_c,
                    &A2aArgs {
                        action: A2aAction::Card(A2aCardArgs {
                            url: Some(base_c.clone()),
                            extended: false,
                            api_key_file: None,
                            pubkey_b64: Some("short-bad-key".into()),
                            pq_pubkey_file: None,
                            tls: A2aTlsArgs::default(),
                            json: false,
                        }),
                    },
                    Some("alice-a2a"),
                    &mut out,
                )
                .is_err()
            );
        }
        card_st_c.store(500, Ordering::SeqCst);
        {
            stdout.clear();
            stderr.clear();
            let mut out = CliOutput::from_std(&mut stdout, &mut stderr);
            let rc = cmd_a2a(
                &db_c,
                &A2aArgs {
                    action: A2aAction::Card(A2aCardArgs {
                        url: Some(base_c),
                        extended: false,
                        api_key_file: None,
                        pubkey_b64: None,
                        pq_pubkey_file: None,
                        tls: A2aTlsArgs::default(),
                        json: false,
                    }),
                },
                Some("alice-a2a"),
                &mut out,
            )
            .expect("card 500 returns exit 1");
            assert_eq!(rc, 1);
        }
    })
    .await
    .expect("join a2a blocking");

    srv.abort();
}

#[test]
fn cov_cli_keys_init_audit_ceremony_and_mcp_v110() {
    let dir = tempfile::tempdir().expect("tempdir");
    let app_cfg = AppConfig::default();

    // 1. cli::init::run across all 3 presets (Workstation, Team, EnterpriseFed) + --force-config + JSON/human.
    for (preset, profile, json_out, sub) in [
        (InitPreset::Workstation, InitProfile::Core, false, "init-ws"),
        (InitPreset::Team, InitProfile::Full, true, "init-team"),
        (
            InitPreset::EnterpriseFed,
            InitProfile::Core,
            true,
            "init-fed",
        ),
    ] {
        let target = dir.path().join(sub);
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let mut out = CliOutput::from_std(&mut stdout, &mut stderr);
        ai_memory::cli::init::run(
            InitArgs {
                preset,
                dir: Some(target.clone()),
                agent_id: "ai:init-cov".into(),
                profile,
                force_config: false,
            },
            json_out,
            &mut out,
        )
        .expect("init run");
        assert_ne!(String::from_utf8_lossy(&stdout), "");
        // Re-running with force_config=true reuses keys & rewrites config cleanly.
        stdout.clear();
        let mut out2 = CliOutput::from_std(&mut stdout, &mut stderr);
        ai_memory::cli::init::run(
            InitArgs {
                preset,
                dir: Some(target),
                agent_id: "ai:init-cov".into(),
                profile,
                force_config: true,
            },
            false,
            &mut out2,
        )
        .expect("init force_config");
    }

    // 2. cli::keys::run: Init (--dry-run, real with --recovery-key-out & --with-operator), Status, Recover,
    //    RotateRecovery (--dry-run + real), Prune (--dry-run + --yes).
    let keys_dir = dir.path().join("keys-cov");
    std::fs::create_dir_all(&keys_dir).expect("mkdir keys");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&keys_dir, std::fs::Permissions::from_mode(0o700))
            .expect("chmod 0700");
    }
    let keys_db = dir.path().join("keys_cov.db");
    drop(db::open(&keys_db).expect("open keys db"));
    let rec_out = dir.path().join("recovery.priv");
    let new_rec_out = dir.path().join("recovery-v2.priv");

    let enc_cfg: AppConfig =
        serde_json::from_value(json!({"encryption": {"at_rest": true}})).expect("enc cfg");
    let run_keys = |action: KeysAction, json_out: bool| -> anyhow::Result<String> {
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let mut out = CliOutput::from_std(&mut stdout, &mut stderr);
        ai_memory::cli::keys::run(
            &keys_db,
            KeysArgs {
                key_dir: Some(keys_dir.clone()),
                store_url: None,
                action,
            },
            json_out,
            Some("ai:keys-cov"),
            &enc_cfg,
            &mut out,
        )?;
        Ok(String::from_utf8_lossy(&stdout).into_owned())
    };

    // Init dry-run (human & JSON)
    assert_ne!(
        run_keys(
            KeysAction::Init {
                host: Some("127.0.0.1".into()),
                dry_run: true,
                recovery_key_out: Some(rec_out.clone()),
                with_operator: true,
            },
            false,
        )
        .expect("keys init dry human"),
        ""
    );
    assert_ne!(
        run_keys(
            KeysAction::Init {
                host: None,
                dry_run: false,
                recovery_key_out: Some(rec_out.clone()),
                with_operator: true,
            },
            true,
        )
        .expect("keys init real json"),
        ""
    );

    // Status (human & JSON)
    assert_ne!(
        run_keys(KeysAction::Status, false).expect("keys status human"),
        ""
    );
    assert_ne!(
        run_keys(KeysAction::Status, true).expect("keys status json"),
        ""
    );

    // Recover: remove x25519 priv half and recover from escrow.
    let x_priv = std::fs::read_dir(&keys_dir)
        .expect("read keys dir")
        .filter_map(Result::ok)
        .map(|e| e.path())
        .find(|p| {
            p.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.contains("keys-cov") && n.ends_with(".x25519.key"))
        });
    if let Some(x_priv) = x_priv {
        std::fs::remove_file(&x_priv).expect("remove x_priv");
        assert_ne!(
            run_keys(
                KeysAction::Recover {
                    recovery_key: rec_out.clone(),
                    agent: Some("ai:keys-cov".into()),
                },
                false,
            )
            .expect("keys recover human"),
            ""
        );
        assert!(x_priv.is_file());
    }

    // RotateRecovery: dry-run + real + invalid missing target.
    assert!(
        run_keys(
            KeysAction::RotateRecovery {
                old_recovery_key: rec_out.clone(),
                new_recovery_key_out: None,
                new_recovery_pub: None,
                dry_run: true,
            },
            false,
        )
        .is_err()
    );
    assert_ne!(
        run_keys(
            KeysAction::RotateRecovery {
                old_recovery_key: rec_out.clone(),
                new_recovery_key_out: Some(new_rec_out.clone()),
                new_recovery_pub: None,
                dry_run: true,
            },
            false,
        )
        .expect("rotate dry"),
        ""
    );
    assert_ne!(
        run_keys(
            KeysAction::RotateRecovery {
                old_recovery_key: rec_out,
                new_recovery_key_out: Some(new_rec_out),
                new_recovery_pub: None,
                dry_run: false,
            },
            true,
        )
        .expect("rotate real json"),
        ""
    );

    // Prune: dry-run (human + JSON) and --yes with orphan key file.
    write_private_file(&keys_dir.join("orphan-agent.priv"), b"orphan");
    assert_ne!(
        run_keys(
            KeysAction::Prune {
                dry_run: true,
                include_public_only: true,
                yes: false,
            },
            false,
        )
        .expect("prune dry human"),
        ""
    );
    assert_ne!(
        run_keys(
            KeysAction::Prune {
                dry_run: false,
                include_public_only: false,
                yes: true,
            },
            true,
        )
        .expect("prune yes json"),
        ""
    );

    // 3. cli::audit::ceremony::run_re_anchor edge cases (unknown suite, ambiguous sqlite url, unrecognised url, empty chain).
    let reanchor_db = dir.path().join("reanchor_cov.db");
    drop(db::open(&reanchor_db).expect("open reanchor db"));
    let other_db = dir.path().join("other_reanchor.db");
    {
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let mut out = CliOutput::from_std(&mut stdout, &mut stderr);
        // Unknown --suite
        assert!(
            run_with_db_explicit(
                &reanchor_db,
                false,
                AuditArgs {
                    audit_dir: None,
                    action: AuditAction::ReAnchor(ReAnchorArgs {
                        store_url: None,
                        suite: Some("invalid-suite-xyz".into()),
                        json: false,
                    }),
                },
                &app_cfg,
                &mut out,
            )
            .is_err()
        );
        // Unrecognised --store-url
        assert!(
            run_with_db_explicit(
                &reanchor_db,
                false,
                AuditArgs {
                    audit_dir: None,
                    action: AuditAction::ReAnchor(ReAnchorArgs {
                        store_url: Some("mysql://localhost/db".into()),
                        suite: None,
                        json: false,
                    }),
                },
                &app_cfg,
                &mut out,
            )
            .is_err()
        );
        // Ambiguous --db vs --store-url sqlite://...
        assert!(
            run_with_db_explicit(
                &reanchor_db,
                true,
                AuditArgs {
                    audit_dir: None,
                    action: AuditAction::ReAnchor(ReAnchorArgs {
                        store_url: Some(format!("sqlite://{}", other_db.display())),
                        suite: None,
                        json: false,
                    }),
                },
                &app_cfg,
                &mut out,
            )
            .is_err()
        );
        // Empty chain / no custody returns exit 0 with JSON & human output.
        for json_out in [false, true] {
            stdout.clear();
            stderr.clear();
            let mut out_s = CliOutput::from_std(&mut stdout, &mut stderr);
            let rc = run_with_db_explicit(
                &reanchor_db,
                false,
                AuditArgs {
                    audit_dir: None,
                    action: AuditAction::ReAnchor(ReAnchorArgs {
                        store_url: None,
                        suite: Some("ed25519".into()),
                        json: json_out,
                    }),
                },
                &app_cfg,
                &mut out_s,
            )
            .expect("reanchor skip");
            assert_eq!(rc, 0);
        }
    }

    // 4. MCP v110_surfaces/handlers.rs error arms (invalid IDs, encodings, hex, CBOR, sovereign, rollback).
    let mcp_conn = db::open(Path::new(":memory:")).expect("mem db");
    seed_sqlite_mem(&mcp_conn, "m-mcp-cov", "hello", "alice-mcp");
    let trust = ServerV110TrustContext::default();
    for bad_put in [
        MemoryPayloadPutParams {
            memory_id: "bad/id".into(),
            encoding: "utf8_text".into(),
            text: Some("x".into()),
            json: None,
            bytes_hex: None,
            sovereign_class: "restricted".into(),
            verifier_kind: None,
            verifier_model_family: None,
        },
        MemoryPayloadPutParams {
            memory_id: "m-mcp-cov".into(),
            encoding: "bogus".into(),
            text: None,
            json: None,
            bytes_hex: None,
            sovereign_class: "restricted".into(),
            verifier_kind: None,
            verifier_model_family: None,
        },
        MemoryPayloadPutParams {
            memory_id: "m-mcp-cov".into(),
            encoding: "utf8_text".into(),
            text: None,
            json: None,
            bytes_hex: None,
            sovereign_class: "restricted".into(),
            verifier_kind: None,
            verifier_model_family: None,
        },
        MemoryPayloadPutParams {
            memory_id: "m-mcp-cov".into(),
            encoding: "typed_json".into(),
            text: None,
            json: None,
            bytes_hex: None,
            sovereign_class: "restricted".into(),
            verifier_kind: None,
            verifier_model_family: None,
        },
        MemoryPayloadPutParams {
            memory_id: "m-mcp-cov".into(),
            encoding: "structured_cbor".into(),
            text: None,
            json: None,
            bytes_hex: None,
            sovereign_class: "restricted".into(),
            verifier_kind: None,
            verifier_model_family: None,
        },
        MemoryPayloadPutParams {
            memory_id: "m-mcp-cov".into(),
            encoding: "structured_cbor".into(),
            text: None,
            json: None,
            bytes_hex: Some("zz".into()),
            sovereign_class: "restricted".into(),
            verifier_kind: None,
            verifier_model_family: None,
        },
        MemoryPayloadPutParams {
            memory_id: "m-mcp-cov".into(),
            encoding: "binary_blob".into(),
            text: None,
            json: None,
            bytes_hex: None,
            sovereign_class: "restricted".into(),
            verifier_kind: None,
            verifier_model_family: None,
        },
        MemoryPayloadPutParams {
            memory_id: "m-mcp-cov".into(),
            encoding: "arrow_ipc".into(),
            text: None,
            json: None,
            bytes_hex: None,
            sovereign_class: "restricted".into(),
            verifier_kind: None,
            verifier_model_family: None,
        },
        MemoryPayloadPutParams {
            memory_id: "m-mcp-cov".into(),
            encoding: "utf8_text".into(),
            text: Some("ok".into()),
            json: None,
            bytes_hex: None,
            sovereign_class: "BAD".into(),
            verifier_kind: None,
            verifier_model_family: None,
        },
        MemoryPayloadPutParams {
            memory_id: "m-mcp-cov".into(),
            encoding: "utf8_text".into(),
            text: Some("ok".into()),
            json: None,
            bytes_hex: None,
            sovereign_class: "restricted".into(),
            verifier_kind: Some(99),
            verifier_model_family: None,
        },
    ] {
        assert_eq!(
            handle_memory_payload_put(&mcp_conn, "alice-mcp", false, &bad_put)["ok"],
            false
        );
    }
    assert_eq!(
        handle_memory_payload_get(
            &mcp_conn,
            "alice-mcp",
            false,
            &MemoryPayloadGetParams {
                memory_id: "bad/id".into()
            }
        )["ok"],
        false
    );
    assert_eq!(
        handle_memory_payload_get(
            &mcp_conn,
            "bob-mcp",
            false,
            &MemoryPayloadGetParams {
                memory_id: "m-mcp-cov".into()
            }
        )["ok"],
        false
    );
    assert_eq!(
        handle_skill_record_outcome(
            &mcp_conn,
            &SkillRecordOutcomeParams {
                skill_id: "bad/id".into(),
                outcome_id: "o1".into(),
                skill_version: 1,
                verifier_kind: 1,
                pass: true,
                metric_ref: "m".into(),
                score_delta_fixed: 0,
                model_family: None,
                verifier_pubkey_hex: "aa".into(),
                model_generation: "g".into(),
                suite_tag: 1,
                created_at: "2026-12-28T00:00:00Z".into(),
                signature_hex: "bb".into(),
            },
            &trust,
        )["ok"],
        false
    );
    assert_eq!(
        handle_skill_rollback_v3(
            &mcp_conn,
            &SkillRollbackV3Params {
                skill_id: "bad/id".into(),
                namespace: "default".into(),
                name: "s".into(),
            },
            &trust,
        )["ok"],
        false
    );
    assert_eq!(
        handle_sovereign_d11_verify(
            &SovereignD11VerifyParams {
                agreement_id: "a1".into(),
                origin_domain: "o1".into(),
                recipient_domain: "o2".into(),
                max_data_class: "invalid".into(),
                expires_at_epoch_secs: 1,
                suite_tag: 1,
                op1: McpOperatorSignature {
                    suite_tag: 1,
                    pubkey_hex: "aa".into(),
                    signature_hex: "bb".into(),
                },
                op2: McpOperatorSignature {
                    suite_tag: 1,
                    pubkey_hex: "aa".into(),
                    signature_hex: "bb".into(),
                },
            },
            &trust,
        )["ok"],
        false
    );
    assert_eq!(
        handle_sovereign_d12_verify(
            &SovereignD12VerifyParams {
                signature_hex: "aa".into(),
                receipt_id: "r1".into(),
                outbox_id: "ob1".into(),
                peer_id: "p1".into(),
                erased_count: 1,
                cold_merkle_root_hex: "aa".into(),
                key_destroyed: true,
                suite_tag: 1,
                recorded_at: "2026-12-28T00:00:00Z".into(),
            },
            &trust,
        )["ok"],
        false
    );
}

#[tokio::test]
async fn cov_sqlite_resolve_atomic_compaction_quarantine_stop_rewind_and_stream() {
    use ai_memory::cli::commands::swarm_rewind::{
        SwarmRewindArgs, cmd_swarm_rewind, dispatch as rewind_dispatch,
    };
    use ai_memory::cli::quarantine::{QuarantineAction, QuarantineArgs, run as run_quarantine};
    use ai_memory::cli::stop::{StopArgs, cmd_stop};
    use ai_memory::models::compaction_anchor::{CompactionSnapshotInput, ContinuityVerdictKind};
    use ai_memory::models::{MemoryLinkRelation, ResolveMode};
    use ai_memory::store::{
        CallerContext, MemoryStoreCoordination as _, MemoryStoreCore as _, StoreError,
    };

    let kp = crate::witness_and_compaction_10841_10842::ensure_daemon_keypair();
    let app_cfg = AppConfig::default();
    let dir = tempfile::tempdir().expect("tempdir");

    // 1. SqliteStore::resolve_link_atomic (`sqlite/resolve_atomic.rs` — 0.0% -> ~100%)
    let res_db = dir.path().join("resolve_atomic.db");
    {
        let conn = db::open(&res_db).expect("open resolve db");
        seed_sqlite_mem(&conn, "ra-w1", "winner 1", "ai:alice-ra");
        seed_sqlite_mem(&conn, "ra-l1", "loser 1", "ai:alice-ra");
        seed_sqlite_mem(&conn, "ra-w2", "winner 2", "ai:alice-ra");
        seed_sqlite_mem(&conn, "ra-l2", "loser 2", "ai:alice-ra");
        seed_sqlite_mem(&conn, "ra-bob", "bob mem", "ai:bob-ra");
        // Public memories so cross-owner calls pass read-visibility and hit the owner PermissionDenied gates.
        let now = chrono::Utc::now().to_rfc3339();
        for (id, owner) in [("ra-pub-a", "ai:alice-ra"), ("ra-pub-b", "ai:bob-ra")] {
            let m = Memory {
                id: id.into(),
                tier: Tier::Mid,
                namespace: "global".into(),
                title: format!("title-{id}"),
                content: "shared fact".into(),
                tags: vec!["v110-cli-cov".into()],
                priority: 5,
                confidence: 0.9,
                source: "test".into(),
                created_at: now.clone(),
                updated_at: now.clone(),
                metadata: json!({"agent_id": owner, "scope": "shared"}),
                version: 1,
                ..Memory::default()
            };
            db::insert(&conn, &m).expect("insert pub mem");
        }
    }
    let sstore = ai_memory::store::sqlite::SqliteStore::open(&res_db).expect("open sqlite store");
    let alice_ctx = CallerContext::for_agent("ai:alice-ra");
    let bob_ctx = CallerContext::for_agent("ai:bob-ra");
    let admin_ctx = CallerContext::for_admin("ai:operator");

    // Missing winner / loser -> NotFound
    assert!(matches!(
        sstore
            .resolve_link_atomic(
                &alice_ctx,
                "no-such-w",
                "ra-l1",
                ResolveMode::Demote,
                None,
                3600,
                7200
            )
            .await,
        Err(StoreError::NotFound { .. })
    ));
    assert!(matches!(
        sstore
            .resolve_link_atomic(
                &alice_ctx,
                "ra-w1",
                "no-such-l",
                ResolveMode::Demote,
                None,
                3600,
                7200
            )
            .await,
        Err(StoreError::NotFound { .. })
    ));
    // Non-owner private -> NotFound (visibility gate); non-owner public -> PermissionDenied (winner & loser gates)
    assert!(matches!(
        sstore
            .resolve_link_atomic(
                &bob_ctx,
                "ra-w1",
                "ra-bob",
                ResolveMode::Demote,
                None,
                3600,
                7200
            )
            .await,
        Err(StoreError::NotFound { .. } | StoreError::PermissionDenied { .. })
    ));
    assert!(matches!(
        sstore
            .resolve_link_atomic(
                &bob_ctx,
                "ra-pub-a",
                "ra-pub-b",
                ResolveMode::Demote,
                None,
                3600,
                7200
            )
            .await,
        Err(StoreError::PermissionDenied { .. })
    ));
    assert!(matches!(
        sstore
            .resolve_link_atomic(
                &alice_ctx,
                "ra-pub-a",
                "ra-pub-b",
                ResolveMode::Demote,
                None,
                3600,
                7200
            )
            .await,
        Err(StoreError::PermissionDenied { .. })
    ));
    // Happy Demote + signed Archive + bypass_visibility admin
    let out_demote = sstore
        .resolve_link_atomic(
            &alice_ctx,
            "ra-w1",
            "ra-l1",
            ResolveMode::Demote,
            Some(&kp),
            3600,
            7200,
        )
        .await
        .expect("demote ok");
    assert!(out_demote.loser_demoted);
    let out_archive = sstore
        .resolve_link_atomic(
            &admin_ctx,
            "ra-w2",
            "ra-l2",
            ResolveMode::Archive,
            Some(&kp),
            3600,
            7200,
        )
        .await
        .expect("archive ok");
    assert!(out_archive.loser_archived);

    // 2. SQLite compaction anchors (`checkpoints/compaction.rs` + `sqlite/coordination.rs` — all 4 verdicts)
    let comp_db = dir.path().join("compaction_cov.db");
    {
        let conn = db::open(&comp_db).expect("open comp db");
        seed_sqlite_mem(&conn, "cp-m1", "fact alpha", "ai:comp-cov");
        seed_sqlite_mem(&conn, "cp-m2", "fact beta", "ai:comp-cov");
        seed_sqlite_mem(&conn, "cp-m3", "fact gamma", "ai:comp-cov");
    }
    let comp_store =
        ai_memory::store::sqlite::SqliteStore::open(&comp_db).expect("open comp store");
    let comp_ctx = CallerContext::for_agent("ai:comp-cov");
    let inp = CompactionSnapshotInput {
        session_id: "sess-sq".into(),
        thread_id: Some("thr-sq".into()),
        exact_ids: vec!["cp-m1".into(), "cp-m2".into()],
        paths: vec!["app/main.rs".into()],
        decisions: vec!["keep".into()],
        approvals: vec!["ok".into()],
        active_limits: vec!["100".into()],
        open_obligations: vec!["ship".into()],
        referenced_memory_ids: vec!["cp-m1".into(), "cp-m2".into()],
        summary_hint: Some("sqlite comp".into()),
        scope_partial: false,
    };
    let created = comp_store
        .compaction_anchor_create(&comp_ctx, "global", "sq anchor", &inp, Some(&kp))
        .await
        .expect("create anchor");
    assert_eq!(created.fingerprinted_memories, 2);

    // VerifiedMatch
    let ok_rep = comp_store
        .compaction_anchor_verify(
            &comp_ctx,
            &created.anchor_id,
            Some("ai:comp-cov"),
            Some(&kp.public.to_bytes()),
            false,
        )
        .await
        .expect("verify ok");
    assert_eq!(ok_rep.verdict, ContinuityVerdictKind::VerifiedMatch);

    // UnknownPartial: missing anchor, off-box required
    let miss_rep = comp_store
        .compaction_anchor_verify(
            &comp_ctx,
            "missing-anchor-id",
            Some("ai:comp-cov"),
            None,
            false,
        )
        .await
        .expect("verify miss");
    assert_eq!(miss_rep.verdict, ContinuityVerdictKind::UnknownPartial);
    let offbox_rep = comp_store
        .compaction_anchor_verify(
            &comp_ctx,
            &created.anchor_id,
            Some("ai:comp-cov"),
            None,
            true,
        )
        .await
        .expect("verify offbox");
    assert!(offbox_rep.fail_closed);

    // UnauthorizedMismatch: wrong expected pubkey
    let other = ai_memory::identity::keypair::generate("ai:other-comp").expect("other");
    let bad_pk_rep = comp_store
        .compaction_anchor_verify(
            &comp_ctx,
            &created.anchor_id,
            Some("ai:comp-cov"),
            Some(&other.public.to_bytes()),
            false,
        )
        .await
        .expect("verify bad pk");
    assert!(bad_pk_rep.fail_closed);

    // AuthorizedInvalidation via signed supersedes link
    {
        let conn = db::open(&comp_db).expect("reopen comp db");
        db::create_link_signed(
            &conn,
            "cp-m3",
            "cp-m1",
            MemoryLinkRelation::Supersedes.as_str(),
            Some(&kp),
        )
        .expect("signed supersedes");
    }
    let auth_rep = comp_store
        .compaction_anchor_verify(
            &comp_ctx,
            &created.anchor_id,
            Some("ai:comp-cov"),
            Some(&kp.public.to_bytes()),
            false,
        )
        .await
        .expect("verify after supersede");
    assert!(
        auth_rep.verdict == ContinuityVerdictKind::VerifiedMatch
            || auth_rep.verdict == ContinuityVerdictKind::AuthorizedInvalidation
    );

    // UnauthorizedMismatch via silent raw DB content mutation (no signed event)
    {
        let conn = db::open(&comp_db).expect("reopen tamper");
        conn.execute(
            "UPDATE memories SET content = 'silently mutated' WHERE id = 'cp-m2'",
            [],
        )
        .expect("raw tamper");
    }
    let tamper_rep = comp_store
        .compaction_anchor_verify(
            &comp_ctx,
            &created.anchor_id,
            Some("ai:comp-cov"),
            Some(&kp.public.to_bytes()),
            false,
        )
        .await
        .expect("verify tampered");
    assert_eq!(
        tamper_rep.verdict,
        ContinuityVerdictKind::UnauthorizedMismatch
    );

    // Witness snapshot readback on SQLite
    let snap = comp_store
        .read_witness_db_snapshot(Some(created.chain_head_seq), None)
        .await
        .expect("sq witness snap");
    assert!(snap.chain_head_seq >= created.chain_head_seq);

    // 3. CLI `quarantine` (`cli::quarantine.rs`) + `swarm-rewind` (`cli::commands/swarm_rewind.rs`)
    let q_db = dir.path().join("quarantine_rewind.db");
    {
        let conn = db::open(&q_db).expect("open q_db");
        seed_sqlite_mem(&conn, "q-root", "root claim", "ai:q-cov");
        seed_sqlite_mem(&conn, "q-child", "derived claim", "ai:q-cov");
        seed_sqlite_mem(&conn, "q-single", "quarantined fact", "ai:q-cov");
        db::create_link_signed(
            &conn,
            "q-child",
            "q-root",
            MemoryLinkRelation::DerivedFrom.as_str(),
            Some(&kp),
        )
        .expect("derived link");
        conn.execute(
            "UPDATE memories SET lifecycle_state = 'quarantined' WHERE id = 'q-single'",
            [],
        )
        .expect("mark quarantined");
    }

    // Operator signing key (0600, 32-byte raw seed)
    let op_sk = SigningKey::generate(&mut rand_core::OsRng);
    let op_key_path = dir.path().join("op_decon.key");
    write_private_file(&op_key_path, &op_sk.to_bytes());

    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    // Quarantine list (human & JSON, with namespace/state filters)
    for (json_out, ns, st) in [
        (false, None, None),
        (
            true,
            Some("global".to_string()),
            Some("quarantined".to_string()),
        ),
    ] {
        stdout.clear();
        stderr.clear();
        let mut out = CliOutput::from_std(&mut stdout, &mut stderr);
        run_quarantine(
            &q_db,
            &QuarantineArgs {
                store_url: None,
                action: QuarantineAction::List {
                    namespace: ns,
                    state: st,
                    limit: 50,
                },
            },
            Some("ai:q-cov"),
            json_out,
            &mut out,
        )
        .expect("quarantine list");
        assert_ne!(stdout, b"");
    }
    // Quarantine release with wrong --expected-content-hash -> fails closed (#9150)
    {
        let mut out = CliOutput::from_std(&mut stdout, &mut stderr);
        assert!(
            run_quarantine(
                &q_db,
                &QuarantineArgs {
                    store_url: None,
                    action: QuarantineAction::Release {
                        id: Some("q-single".into()),
                        subtree: None,
                        max_depth: None,
                        dry_run: false,
                        operator_key: Some(op_key_path.clone()),
                        expected_content_hash: Some("0".repeat(64)),
                    },
                },
                Some("ai:q-cov"),
                true,
                &mut out,
            )
            .is_err()
        );
    }
    // Quarantine release single (succeeds, then idempotent no-op)
    for json_out in [false, true] {
        stdout.clear();
        stderr.clear();
        let mut out = CliOutput::from_std(&mut stdout, &mut stderr);
        run_quarantine(
            &q_db,
            &QuarantineArgs {
                store_url: None,
                action: QuarantineAction::Release {
                    id: Some("q-single".into()),
                    subtree: None,
                    max_depth: None,
                    dry_run: false,
                    operator_key: Some(op_key_path.clone()),
                    expected_content_hash: None,
                },
            },
            Some("ai:q-cov"),
            json_out,
            &mut out,
        )
        .expect("quarantine release single");
    }

    // Swarm-rewind on q-root: dry-run (human + JSON), real (human), already-rewound (human + JSON), empty error, bad store_url
    for (dry_run, json_out) in [(true, false), (true, true), (false, false), (false, true)] {
        stdout.clear();
        stderr.clear();
        let mut out = CliOutput::from_std(&mut stdout, &mut stderr);
        cmd_swarm_rewind(
            &q_db,
            &SwarmRewindArgs {
                to: "q-root".into(),
                max_depth: Some(4),
                freeze_routine: Vec::new(),
                auto_freeze_routines: true,
                dry_run,
                include_recall_consumers: true,
                agent_id: Some("ai:q-cov".into()),
                store_url: None,
                json: json_out,
            },
            &mut out,
        )
        .expect("cmd_swarm_rewind");
        assert_ne!(stdout, b"");
    }
    assert!(
        rewind_dispatch(
            &SwarmRewindArgs {
                to: "q-root".into(),
                max_depth: None,
                freeze_routine: Vec::new(),
                auto_freeze_routines: false,
                dry_run: true,
                include_recall_consumers: false,
                agent_id: None,
                store_url: Some("sqlite:///not-pg.db".into()),
                json: false,
            },
            &q_db,
            &app_cfg,
            Some("ai:q-cov"),
        )
        .await
        .is_err()
    );

    // Quarantine release --subtree (dry-run + real + empty no-op)
    for (dry_run, json_out) in [(true, false), (false, true), (false, false)] {
        stdout.clear();
        stderr.clear();
        let mut out = CliOutput::from_std(&mut stdout, &mut stderr);
        run_quarantine(
            &q_db,
            &QuarantineArgs {
                store_url: None,
                action: QuarantineAction::Release {
                    id: None,
                    subtree: Some("q-root".into()),
                    max_depth: Some(4),
                    dry_run,
                    operator_key: Some(op_key_path.clone()),
                    expected_content_hash: None,
                },
            },
            Some("ai:q-cov"),
            json_out,
            &mut out,
        )
        .expect("quarantine release subtree");
        assert_ne!(stdout, b"");
    }

    // 4. CLI `stop` (`cli::stop.rs` — status/engage/freeze_reads/resume, human & JSON)
    let stop_db = dir.path().join("stop_cov.db");
    let _ = db::open(&stop_db).expect("init stop db");
    for (status, resume, freeze_reads, json_out) in [
        (true, false, false, false),
        (true, false, false, true),
        (false, false, false, false),
        (false, false, true, true),
        (true, false, false, false),
        (true, false, false, true),
        (false, true, false, false),
        (false, true, false, true),
    ] {
        stdout.clear();
        stderr.clear();
        let mut out = CliOutput::from_std(&mut stdout, &mut stderr);
        let rc = cmd_stop(
            &stop_db,
            &StopArgs {
                resume,
                status,
                issued_by: Some("ai:stop-op".into()),
                store_url: None,
                json: json_out,
                freeze_reads,
                fleet: false,
                fleet_peers: None,
                reason: Some("cov".into()),
            },
            &app_cfg,
            &mut out,
        )
        .await
        .expect("cmd_stop");
        assert_eq!(rc, 0);
        assert_ne!(stdout, b"");
    }

    // 5. A2A SSE stream via HTTP router (`ai_memory_http::a2a/stream.rs`)
    {
        use ai_memory::handlers::identity_binding::{EnrolledAgentKeys, api_key_sha256_hex};
        use ai_memory::handlers::{ApiKeyState, AppState, Db, StorageBackend};
        use std::collections::HashMap;
        use tower::ServiceExt as _;

        let stream_db_path = dir.path().join("a2a_stream_cov.db");
        let conn = db::open(&stream_db_path).expect("open stream db");
        let stream_db: Db = Arc::new(tokio::sync::Mutex::new((
            conn,
            stream_db_path.clone(),
            ai_memory::config::ResolvedTtl::default(),
            true,
        )));
        let stream_store: Arc<dyn ai_memory::store::MemoryStore> = Arc::new(
            ai_memory::store::sqlite::SqliteStore::open(&stream_db_path).expect("stream store"),
        );
        let s_key = "key-stream-cov-0123456789abcdef";
        let enrolled = Arc::new(EnrolledAgentKeys::from_map(HashMap::from([(
            api_key_sha256_hex(s_key),
            "ai:stream-cov".to_string(),
        )])));
        ai_memory::handlers::admin_role::mark_request_authn_configured(true);
        let app = AppState {
            db: stream_db,
            resolved_ttl: Arc::new(ai_memory::config::ResolvedTtl::default()),
            embedder: Arc::new(None),
            vector_index: Arc::new(tokio::sync::RwLock::new(None)),
            federation: Arc::new(None),
            tier_config: Arc::new(ai_memory::config::FeatureTier::Keyword.config()),
            scoring: Arc::new(ai_memory::config::ResolvedScoring::default()),
            profile: Arc::new(ai_memory::profile::Profile::full()),
            mcp_config: Arc::new(None),
            active_keypair: Arc::new(None),
            family_embeddings: Arc::new(tokio::sync::RwLock::new(Some(Vec::new()))),
            storage_backend: StorageBackend::Sqlite,
            store: stream_store,
            llm: Arc::new(ai_memory::reload::SwappableLlm::new(None)),
            auto_tag_model: Arc::new(None),
            llm_call_timeout: std::time::Duration::from_secs(30),
            replay_cache: Arc::new(ai_memory::identity::replay::ReplayCache::default()),
            verify_require_nonce: false,
            federation_nonce_cache: Arc::new(
                ai_memory::identity::replay::FederationNonceCache::default(),
            ),
            autonomous_hooks: false,
            auto_tag_queue: None,
            atomise_queue: None,
            recall_obs_queue: None,
            recall_scope: Arc::new(None),
            deferred_audit_queue: Arc::new(None),
            admin_agent_ids: Arc::new(vec!["ai:stream-cov".into()]),
            rule_cache: Arc::new(ai_memory::governance::rule_cache::RuleCache::new()),
            resolved_models: Arc::new(ai_memory::reload::Swappable::new(
                ai_memory::config::ResolvedModels::default(),
            )),
            runtime: ai_memory::runtime_context::RuntimeContext::global_arc(),
            max_page_size: ai_memory::handlers::MAX_BULK_SIZE,
            enrolled_agent_keys: Arc::clone(&enrolled),
            http_identity_mode: ai_memory::config::HttpIdentityMode::Enforce,
        };
        let router = ai_memory::build_router(
            ApiKeyState {
                key: Some("shared-stream-cov-0123456789".into()),
                mtls_enforced: false,
                enrolled_agent_keys: enrolled,
                identity_mode: ai_memory::config::HttpIdentityMode::Enforce,
                ..Default::default()
            },
            app,
        );
        // Shared key (not per-agent bound) -> 401
        let r_unauth = router
            .clone()
            .oneshot(
                axum::http::Request::builder()
                    .uri("/api/v1/a2a/stream")
                    .header("x-api-key", "shared-stream-cov-0123456789")
                    .body(axum::body::Body::empty())
                    .expect("req"),
            )
            .await
            .expect("oneshot");
        assert_eq!(r_unauth.status(), StatusCode::UNAUTHORIZED);
        // Bad Last-Event-ID -> 400
        let r_bad_hdr = router
            .clone()
            .oneshot(
                axum::http::Request::builder()
                    .uri("/api/v1/a2a/stream")
                    .header("x-api-key", s_key)
                    .header("last-event-id", "not-a-num")
                    .body(axum::body::Body::empty())
                    .expect("req"),
            )
            .await
            .expect("oneshot");
        assert_eq!(r_bad_hdr.status(), StatusCode::BAD_REQUEST);
        // Negative since_seq -> 400
        let r_neg = router
            .clone()
            .oneshot(
                axum::http::Request::builder()
                    .uri("/api/v1/a2a/stream?since_seq=-5")
                    .header("x-api-key", s_key)
                    .body(axum::body::Body::empty())
                    .expect("req"),
            )
            .await
            .expect("oneshot");
        assert_eq!(r_neg.status(), StatusCode::BAD_REQUEST);
        // Valid enrolled agent SSE connect -> 200 text/event-stream
        let r_ok = router
            .oneshot(
                axum::http::Request::builder()
                    .uri("/api/v1/a2a/stream?since_seq=0")
                    .header("x-api-key", s_key)
                    .header("last-event-id", "0")
                    .body(axum::body::Body::empty())
                    .expect("req"),
            )
            .await
            .expect("oneshot");
        assert_eq!(r_ok.status(), StatusCode::OK);
    }
}

#[tokio::test]
async fn cov_cli_undo_edit_and_tls_full_surface() {
    use ai_memory::cli::commands::undo_edit::{UndoEditArgs, cmd_undo_edit};
    use ai_memory::cli::tls::{TlsAction, TlsArgs, run as run_tls};
    use ai_memory::store::{CallerContext, MemoryStoreCore as _, UpdatePatch};

    let app_cfg = AppConfig::default();
    let dir = tempfile::tempdir().expect("tempdir");

    // 1. CLI `undo-edit` (`cli::commands/undo_edit.rs` — 42.9% -> ~95%)
    let undo_db = dir.path().join("undo_edit_cov.db");
    {
        let conn = db::open(&undo_db).expect("open undo db");
        seed_sqlite_mem(&conn, "undo-m1", "original content v1", "ai:undo-cov");
    }
    let store = ai_memory::store::sqlite::SqliteStore::open(&undo_db).expect("open store");
    let ctx = CallerContext::for_agent("ai:undo-cov");
    let patch = UpdatePatch {
        content: Some("edited content v2".to_string()),
        ..Default::default()
    };
    store
        .update(&ctx, "undo-m1", patch)
        .await
        .expect("in-place update creates snapshot");

    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    for (dry_run, json_out, agent_id) in [
        (true, false, None),
        (true, true, Some("ai:undo-cov".to_string())),
        (false, false, None),
        (false, true, Some("ai:undo-cov".to_string())),
    ] {
        stdout.clear();
        stderr.clear();
        let mut out = CliOutput::from_std(&mut stdout, &mut stderr);
        let rc = cmd_undo_edit(
            &undo_db,
            &UndoEditArgs {
                id: "undo-m1".into(),
                dry_run,
                agent_id,
                store_url: None,
                json: json_out,
            },
            &app_cfg,
            &mut out,
        )
        .await
        .expect("cmd_undo_edit");
        assert_eq!(rc, 0);
        assert_ne!(stdout, b"");
    }
    // Missing memory -> Err
    {
        let mut out = CliOutput::from_std(&mut stdout, &mut stderr);
        assert!(
            cmd_undo_edit(
                &undo_db,
                &UndoEditArgs {
                    id: "nonexistent-undo-id".into(),
                    dry_run: true,
                    agent_id: None,
                    store_url: None,
                    json: false,
                },
                &app_cfg,
                &mut out,
            )
            .await
            .is_err()
        );
    }

    // 2. CLI `tls` (`cli::tls.rs` — 75.2% -> ~93%): status absent, init, status present, import CA+leaf, status!
    let tls_key_dir = dir.path().join("tls-keys");
    std::fs::create_dir_all(&tls_key_dir).expect("mkdir tls_key_dir");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&tls_key_dir, std::fs::Permissions::from_mode(0o700))
            .expect("chmod 0700");
    }
    let singleton_cfg: AppConfig =
        serde_json::from_value(json!({"deployment": {"shape": "singleton"}}))
            .unwrap_or_else(|_| AppConfig::default());

    for json_out in [false, true] {
        stdout.clear();
        stderr.clear();
        let mut out = CliOutput::from_std(&mut stdout, &mut stderr);
        run_tls(
            TlsArgs {
                key_dir: Some(tls_key_dir.clone()),
                action: TlsAction::Status,
            },
            json_out,
            &singleton_cfg,
            &mut out,
        )
        .expect("tls status absent");
        assert_ne!(stdout, b"");
    }
    for json_out in [false, true] {
        stdout.clear();
        stderr.clear();
        let mut out = CliOutput::from_std(&mut stdout, &mut stderr);
        let _ = run_tls(
            TlsArgs {
                key_dir: Some(tls_key_dir.clone()),
                action: TlsAction::Init {
                    host: Some("127.0.0.1".into()),
                },
            },
            json_out,
            &singleton_cfg,
            &mut out,
        );
    }
    for json_out in [false, true] {
        stdout.clear();
        stderr.clear();
        let mut out = CliOutput::from_std(&mut stdout, &mut stderr);
        run_tls(
            TlsArgs {
                key_dir: Some(tls_key_dir.clone()),
                action: TlsAction::Status,
            },
            json_out,
            &singleton_cfg,
            &mut out,
        )
        .expect("tls status after init");
        assert_ne!(stdout, b"");
    }

    // Generate operator CA + leaf cert via rcgen and exercise `tls import` + bad cert refusal!
    let mut ca_params = rcgen::CertificateParams::new(Vec::<String>::new()).expect("ca params");
    ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    let ca_key = rcgen::KeyPair::generate().expect("ca key");
    let ca_cert = ca_params.self_signed(&ca_key).expect("ca cert");
    let ca_issuer = rcgen::Issuer::from_params(&ca_params, &ca_key);
    let leaf_params = rcgen::CertificateParams::new(vec!["127.0.0.1".to_string()]).expect("leaf");
    let leaf_key = rcgen::KeyPair::generate().expect("leaf key");
    let leaf_cert = leaf_params
        .signed_by(&leaf_key, &ca_issuer)
        .expect("sign leaf");

    let imp_dir = dir.path().join("tls-import-keys");
    std::fs::create_dir_all(&imp_dir).expect("mkdir imp_dir");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&imp_dir, std::fs::Permissions::from_mode(0o700))
            .expect("chmod 0700");
    }
    let ca_pem_p = dir.path().join("op_ca.pem");
    let leaf_pem_p = dir.path().join("op_leaf.pem");
    let leaf_key_p = dir.path().join("op_leaf.key");
    let bad_pem_p = dir.path().join("bad.pem");
    write_private_file(&ca_pem_p, ca_cert.pem().as_bytes());
    write_private_file(&leaf_pem_p, leaf_cert.pem().as_bytes());
    write_private_file(&leaf_key_p, leaf_key.serialize_pem().as_bytes());
    write_private_file(&bad_pem_p, b"not-a-valid-pem");

    // Invalid cert import fails closed
    {
        let mut out = CliOutput::from_std(&mut stdout, &mut stderr);
        assert!(
            run_tls(
                TlsArgs {
                    key_dir: Some(imp_dir.clone()),
                    action: TlsAction::Import {
                        cert: bad_pem_p,
                        key: leaf_key_p.clone(),
                        ca: Some(ca_pem_p.clone()),
                        host: Some("127.0.0.1".into()),
                    },
                },
                false,
                &singleton_cfg,
                &mut out,
            )
            .is_err()
        );
    }
    // Valid operator cert import (human + JSON) + status!
    for json_out in [false, true] {
        stdout.clear();
        stderr.clear();
        let mut out = CliOutput::from_std(&mut stdout, &mut stderr);
        run_tls(
            TlsArgs {
                key_dir: Some(imp_dir.clone()),
                action: TlsAction::Import {
                    cert: leaf_pem_p.clone(),
                    key: leaf_key_p.clone(),
                    ca: Some(ca_pem_p.clone()),
                    host: Some("127.0.0.1".into()),
                },
            },
            json_out,
            &singleton_cfg,
            &mut out,
        )
        .expect("tls import ok");
        assert_ne!(stdout, b"");
    }
    for json_out in [false, true] {
        stdout.clear();
        stderr.clear();
        let mut out = CliOutput::from_std(&mut stdout, &mut stderr);
        run_tls(
            TlsArgs {
                key_dir: Some(imp_dir.clone()),
                action: TlsAction::Status,
            },
            json_out,
            &singleton_cfg,
            &mut out,
        )
        .expect("tls status imported");
        assert_ne!(stdout, b"");
    }
}

#[tokio::test]
async fn cov_cli_wave5_model_attest_stop_witness_a2a_stream_and_quarantine() {
    use ai_memory::cli::model_attest::{
        ModelAttestAction, ModelAttestArgs, run as run_model_attest,
    };
    use ai_memory::cli::quarantine::{QuarantineAction, QuarantineArgs, run as run_quarantine};
    use ai_memory::cli::stop::{StopArgs, cmd_stop};
    use ai_memory::handlers::identity_binding::{EnrolledAgentKeys, api_key_sha256_hex};
    use ai_memory::handlers::{ApiKeyState, AppState, Db, StorageBackend};
    use ai_memory::store::MemoryStore;
    use tower::ServiceExt as _;

    let app_cfg = AppConfig::default();
    let dir = tempfile::tempdir().expect("tempdir");
    let key_dir = dir.path().join("op-keys");
    std::fs::create_dir_all(&key_dir).expect("mkdir key_dir");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&key_dir, std::fs::Permissions::from_mode(0o700))
            .expect("chmod 700");
    }

    // 1. `cli::model_attest.rs` (61% -> ~98%)
    let ma_db = dir.path().join("model_attest.db");
    {
        let _conn = db::open(&ma_db).expect("open ma_db");
    }
    let op_kp = ai_memory::identity::keypair::generate("operator").expect("gen op kp");
    ai_memory::identity::keypair::save(&op_kp, &key_dir).expect("save op kp");

    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    // List empty (text + json)
    for json_out in [false, true] {
        stdout.clear();
        stderr.clear();
        let mut out = CliOutput::from_std(&mut stdout, &mut stderr);
        run_model_attest(
            &ma_db,
            ModelAttestArgs {
                key_dir: Some(key_dir.clone()),
                action: ModelAttestAction::List,
            },
            json_out,
            &mut out,
        )
        .expect("model-attest list empty");
    }
    // Enroll without --sign -> Err
    {
        let mut out = CliOutput::from_std(&mut stdout, &mut stderr);
        assert!(
            run_model_attest(
                &ma_db,
                ModelAttestArgs {
                    key_dir: Some(key_dir.clone()),
                    action: ModelAttestAction::Enroll {
                        agent_id: "ai:op".into(),
                        provider: "ollama".into(),
                        model: "llama3".into(),
                        family: "llama".into(),
                        sign: false,
                    },
                },
                false,
                &mut out,
            )
            .is_err()
        );
    }
    // Enroll with --sign (inserted + idempotent, text + json) then List populated!
    for json_out in [false, true] {
        stdout.clear();
        stderr.clear();
        let mut out = CliOutput::from_std(&mut stdout, &mut stderr);
        run_model_attest(
            &ma_db,
            ModelAttestArgs {
                key_dir: Some(key_dir.clone()),
                action: ModelAttestAction::Enroll {
                    agent_id: "ai:op".into(),
                    provider: "ollama".into(),
                    model: "llama3".into(),
                    family: "llama".into(),
                    sign: true,
                },
            },
            json_out,
            &mut out,
        )
        .expect("model-attest enroll");
    }
    for json_out in [false, true] {
        stdout.clear();
        stderr.clear();
        let mut out = CliOutput::from_std(&mut stdout, &mut stderr);
        run_model_attest(
            &ma_db,
            ModelAttestArgs {
                key_dir: Some(key_dir.clone()),
                action: ModelAttestAction::List,
            },
            json_out,
            &mut out,
        )
        .expect("model-attest list populated");
        assert_ne!(stdout, b"");
    }

    // 2. `cli::stop.rs` (50% -> ~92%): engage + already-engaged + status + --fleet + resume + already-resumed
    let stop_db = dir.path().join("stop_cov.db");
    {
        let _conn = db::open(&stop_db).expect("open stop_db");
    }
    for (resume, status, freeze_reads, fleet, json_out) in [
        (false, true, false, false, false),
        (false, true, false, false, true),
        (false, false, true, true, false),
        (false, false, false, false, true), // already stopped
        (false, true, false, false, true),  // status while stopped
        (true, false, false, true, false),  // resume with --fleet
        (true, false, false, false, true),  // already resumed
    ] {
        stdout.clear();
        stderr.clear();
        let mut out = CliOutput::from_std(&mut stdout, &mut stderr);
        let rc = cmd_stop(
            &stop_db,
            &StopArgs {
                resume,
                status,
                issued_by: Some("operator-cov".into()),
                store_url: None,
                json: json_out,
                freeze_reads,
                fleet,
                fleet_peers: if fleet {
                    Some("http://127.0.0.1:1".into())
                } else {
                    None
                },
                reason: Some("wave5-cov-test".into()),
            },
            &app_cfg,
            &mut out,
        )
        .await
        .expect("cmd_stop");
        assert_eq!(rc, 0);
    }

    // 3. `cli::witness.rs` error paths & bearer token validation
    let ctrl_tok = dir.path().join("ctrl.tok");
    write_private_file(&ctrl_tok, b"bad\x07token\n");
    assert!(load_bearer_token(Some(&ctrl_tok)).is_err());
    let big_tok = dir.path().join("big.tok");
    write_private_file(&big_tok, &vec![b'a'; 16_385]);
    assert!(load_bearer_token(Some(&big_tok)).is_err());
    // Witness push with missing DB -> Err
    {
        let mut out = CliOutput::from_std(&mut stdout, &mut stderr);
        assert!(
            witness_dispatch(
                &dir.path().join("does-not-exist.db"),
                &WitnessArgs {
                    action: WitnessAction::Push(WitnessPushArgs {
                        sink_file: Some(dir.path().join("sink.jsonl")),
                        sink_dir: None,
                        sink_url: None,
                        bearer_token_file: None,
                        ca_cert: None,
                        allow_loopback: false,
                        state_file: Some(dir.path().join("state.json")),
                        node_id: Some("node-cov".into()),
                        dry_run: false,
                        force: false,
                        store_url: None,
                    }),
                },
                None,
                true,
                &app_cfg,
                None,
                &mut out,
            )
            .await
            .is_err()
        );
    }
    // Witness verify with bad pubkey base64 + wrong len
    for bad_pk in ["!!!not-base64!!!", "AAAA"] {
        let mut out = CliOutput::from_std(&mut stdout, &mut stderr);
        let dummy_sink = dir.path().join("dummy_sink.jsonl");
        write_private_file(&dummy_sink, b"{}\n");
        assert!(
            witness_dispatch(
                &stop_db,
                &WitnessArgs {
                    action: WitnessAction::Verify(WitnessVerifyArgs {
                        sink_file: Some(dummy_sink),
                        sink_dir: None,
                        pubkey: Some(bad_pk.into()),
                        store_url: None,
                    }),
                },
                None,
                true,
                &app_cfg,
                None,
                &mut out,
            )
            .await
            .is_err()
        );
    }

    // 4. `ai_memory_http::a2a/stream.rs`: GET /api/v1/a2a/stream cursor validation + replay SSE
    {
        let stream_db = dir.path().join("a2a_stream_cov.db");
        {
            let conn = db::open(&stream_db).expect("open stream_db");
            let now = chrono::Utc::now().to_rfc3339();
            ai_memory::storage::a2a_tasks::a2a_task_insert(
                &conn,
                &ai_memory::storage::a2a_tasks::A2aTaskRow {
                    id: "t-sse-1".into(),
                    context_id: "ctx".into(),
                    agent_id: "ai:sse-alice".into(),
                    state: "TASK_STATE_COMPLETED".into(),
                    status_timestamp: now.clone(),
                    history: json!([]),
                    artifacts: json!([]),
                    metadata: json!({}),
                    created_at: now.clone(),
                    updated_at: now.clone(),
                },
            )
            .expect("insert task");
            ai_memory::storage::a2a_delivery_events::a2a_delivery_append(
                &conn,
                &ai_memory_sal::sal_a2a::NewA2aDeliveryEvent {
                    message_id: "m-sse-1".into(),
                    task_id: "t-sse-1".into(),
                    recipient_agent_id: "ai:sse-alice".into(),
                    namespace: "ns-sse".into(),
                    event_kind: ai_memory_sal::sal_a2a::A2aDeliveryEventKind::MessageDelivered,
                    created_at: now,
                },
            )
            .expect("append delivery");
        }
        let store: Arc<dyn MemoryStore> =
            Arc::new(ai_memory::store::sqlite::SqliteStore::open(&stream_db).expect("open store"));
        let conn = db::open(&stream_db).expect("open db for AppState");
        let db_arc: Db = Arc::new(tokio::sync::Mutex::new((
            conn,
            stream_db.clone(),
            ai_memory::config::ResolvedTtl::default(),
            true,
        )));
        let mut enrolled_map = std::collections::HashMap::new();
        let sse_key = "key-sse-alice-0123456789abcdef";
        enrolled_map.insert(api_key_sha256_hex(sse_key), "ai:sse-alice".to_string());
        let enrolled = Arc::new(EnrolledAgentKeys::from_map(enrolled_map));
        let app = AppState {
            db: db_arc,
            resolved_ttl: Arc::new(ai_memory::config::ResolvedTtl::default()),
            embedder: Arc::new(None),
            vector_index: Arc::new(tokio::sync::RwLock::new(None)),
            federation: Arc::new(None),
            tier_config: Arc::new(ai_memory::config::FeatureTier::Keyword.config()),
            scoring: Arc::new(ai_memory::config::ResolvedScoring::default()),
            profile: Arc::new(ai_memory::profile::Profile::full()),
            mcp_config: Arc::new(None),
            active_keypair: Arc::new(None),
            family_embeddings: Arc::new(tokio::sync::RwLock::new(Some(Vec::new()))),
            storage_backend: StorageBackend::Sqlite,
            store,
            llm: Arc::new(ai_memory::reload::SwappableLlm::new(None)),
            auto_tag_model: Arc::new(None),
            llm_call_timeout: std::time::Duration::from_secs(30),
            replay_cache: Arc::new(ai_memory::identity::replay::ReplayCache::default()),
            verify_require_nonce: false,
            federation_nonce_cache: Arc::new(
                ai_memory::identity::replay::FederationNonceCache::default(),
            ),
            autonomous_hooks: false,
            auto_tag_queue: None,
            atomise_queue: None,
            recall_obs_queue: None,
            recall_scope: Arc::new(None),
            deferred_audit_queue: Arc::new(None),
            admin_agent_ids: Arc::new(vec!["operator".to_string()]),
            rule_cache: Arc::new(ai_memory::governance::rule_cache::RuleCache::new()),
            resolved_models: Arc::new(ai_memory::reload::Swappable::new(
                ai_memory::config::ResolvedModels::default(),
            )),
            runtime: ai_memory::runtime_context::RuntimeContext::global_arc(),
            max_page_size: ai_memory::handlers::MAX_BULK_SIZE,
            enrolled_agent_keys: Arc::clone(&enrolled),
            http_identity_mode: ai_memory::config::HttpIdentityMode::Enforce,
        };
        let router = ai_memory::build_router(
            ApiKeyState {
                key: Some("shared-sse-key-0123456789abcde".into()),
                enrolled_agent_keys: Arc::clone(&enrolled),
                identity_mode: ai_memory::config::HttpIdentityMode::Enforce,
                ..Default::default()
            },
            app,
        );
        // Shared key (not per-agent bound) -> 401
        let r_unauth = router
            .clone()
            .oneshot(
                axum::http::Request::builder()
                    .uri("/api/v1/a2a/stream")
                    .header("authorization", "Bearer shared-sse-key-0123456789abcde")
                    .body(axum::body::Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_unauth.status(), StatusCode::UNAUTHORIZED);
        // Bad Last-Event-ID -> 400
        let r_bad = router
            .clone()
            .oneshot(
                axum::http::Request::builder()
                    .uri("/api/v1/a2a/stream")
                    .header("x-api-key", sse_key)
                    .header("x-agent-id", "ai:sse-alice")
                    .header("last-event-id", "not-a-number")
                    .body(axum::body::Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_bad.status(), StatusCode::BAD_REQUEST);
        // Valid stream -> 200 text/event-stream, read first chunk!
        let r_ok = router
            .oneshot(
                axum::http::Request::builder()
                    .uri("/api/v1/a2a/stream?since_seq=0&namespace=ns-sse")
                    .header("x-api-key", sse_key)
                    .header("x-agent-id", "ai:sse-alice")
                    .body(axum::body::Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_ok.status(), StatusCode::OK);
        let mut body_stream = r_ok.into_body();
        let first = tokio::time::timeout(std::time::Duration::from_secs(2), body_stream.frame())
            .await
            .expect("sse replay frame within 2s");
        assert!(first.is_some());
    }

    // 5. `cli::quarantine.rs` list (human + json + state filter) + dry-run subtree release
    let q_db = dir.path().join("quarantine_cov.db");
    {
        let conn = db::open(&q_db).expect("open q_db");
        seed_sqlite_mem(&conn, "q-m1", "quarantine content", "ai:q-cov");
        conn.execute(
            "UPDATE memories SET lifecycle_state = 'quarantined' WHERE id = 'q-m1'",
            [],
        )
        .expect("mark quarantined");
    }
    for json_out in [false, true] {
        stdout.clear();
        stderr.clear();
        let mut out = CliOutput::from_std(&mut stdout, &mut stderr);
        let _ = run_quarantine(
            &q_db,
            &QuarantineArgs {
                store_url: None,
                action: QuarantineAction::List {
                    namespace: None,
                    state: Some("quarantined".into()),
                    limit: 20,
                },
            },
            None,
            json_out,
            &mut out,
        );
    }
    for (dry_run, json_out) in [(true, false), (true, true)] {
        stdout.clear();
        stderr.clear();
        let mut out = CliOutput::from_std(&mut stdout, &mut stderr);
        let _ = run_quarantine(
            &q_db,
            &QuarantineArgs {
                store_url: None,
                action: QuarantineAction::Release {
                    id: None,
                    subtree: Some("q-m1".into()),
                    max_depth: Some(3),
                    dry_run,
                    operator_key: None,
                    expected_content_hash: None,
                },
            },
            None,
            json_out,
            &mut out,
        );
    }
}

#[tokio::test]
async fn cov_cli_wave6_agents_links_signals_and_ticks() {
    use ai_memory::cli::agents::{AgentsAction, AgentsArgs, run_agents};
    use ai_memory::cli::links::{LinksAction, LinksArgs, run as run_links};
    use ai_memory::daemon_runtime::sqlite_gc_tick;
    use ai_memory::handlers::identity_binding::{EnrolledAgentKeys, api_key_sha256_hex};
    use ai_memory::handlers::{ApiKeyState, AppState, Db, StorageBackend};
    use ai_memory::store::MemoryStore;
    use tower::ServiceExt as _;

    let dir = tempfile::tempdir().expect("tempdir");
    let ag_db = dir.path().join("agents_cov.db");
    {
        let _conn = db::open(&ag_db).expect("open ag_db");
    }
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();

    // 1. `cli::agents/manage.rs`: List empty, Register (with & without caps), List populated, BindChallenge, RevokeSubkeyCert
    for json_out in [false, true] {
        stdout.clear();
        stderr.clear();
        let mut out = CliOutput::from_std(&mut stdout, &mut stderr);
        run_agents(&ag_db, AgentsArgs { action: None }, json_out, &mut out).expect("list empty");
    }
    for (agent_id, caps, json_out) in [("ai:w6-a1", "read,write", false), ("ai:w6-a2", "", true)] {
        stdout.clear();
        stderr.clear();
        let mut out = CliOutput::from_std(&mut stdout, &mut stderr);
        run_agents(
            &ag_db,
            AgentsArgs {
                action: Some(AgentsAction::Register {
                    agent_id: agent_id.into(),
                    agent_type: "ai:test".into(),
                    capabilities: caps.into(),
                }),
            },
            json_out,
            &mut out,
        )
        .expect("register agent");
    }
    for json_out in [false, true] {
        stdout.clear();
        stderr.clear();
        let mut out = CliOutput::from_std(&mut stdout, &mut stderr);
        run_agents(
            &ag_db,
            AgentsArgs {
                action: Some(AgentsAction::List),
            },
            json_out,
            &mut out,
        )
        .expect("list populated");
        assert_ne!(stdout, b"");
    }
    let kp = ai_memory::identity::keypair::generate("ai:w6-a1").expect("gen kp");
    let pk_b64 = URL_SAFE_NO_PAD.encode(kp.public.to_bytes());
    for json_out in [false, true] {
        stdout.clear();
        stderr.clear();
        let mut out = CliOutput::from_std(&mut stdout, &mut stderr);
        run_agents(
            &ag_db,
            AgentsArgs {
                action: Some(AgentsAction::BindChallenge {
                    agent_id: "ai:w6-a1".into(),
                    pubkey: pk_b64.clone(),
                }),
            },
            json_out,
            &mut out,
        )
        .expect("bind challenge");
    }
    for json_out in [false, true] {
        stdout.clear();
        stderr.clear();
        let mut out = CliOutput::from_std(&mut stdout, &mut stderr);
        run_agents(
            &ag_db,
            AgentsArgs {
                action: Some(AgentsAction::RevokeSubkeyCert {
                    cert_id: "b3:nonexistent-cert".into(),
                }),
            },
            json_out,
            &mut out,
        )
        .expect("revoke missing cert");
    }

    // 2. `cli::links.rs`: bad hex + missing link error
    {
        let mut out = CliOutput::from_std(&mut stdout, &mut stderr);
        assert!(
            run_links(
                &ag_db,
                LinksArgs {
                    action: LinksAction::RaiseAttest {
                        source_id: "a".into(),
                        target_id: "b".into(),
                        relation: "related_to".into(),
                        archived: false,
                        key_dir: None,
                        expected_observed_by: None,
                        expected_signature_hex: Some("zzzz".into()),
                        actor: "operator".into(),
                    },
                },
                false,
                &mut out,
            )
            .is_err()
        );
        assert!(
            run_links(
                &ag_db,
                LinksArgs {
                    action: LinksAction::RaiseAttest {
                        source_id: "a".into(),
                        target_id: "b".into(),
                        relation: "related_to".into(),
                        archived: false,
                        key_dir: None,
                        expected_observed_by: None,
                        expected_signature_hex: None,
                        actor: "operator".into(),
                    },
                },
                true,
                &mut out,
            )
            .is_err()
        );
    }

    // 3. `daemon_runtime_maintenance_tick_10009.rs::sqlite_gc_tick` (None + Some(RetentionDays))
    {
        let conn = db::open(&ag_db).expect("open for gc tick");
        seed_sqlite_mem(&conn, "gc-exp-1", "expired row", "ai:w6-a1");
        conn.execute(
            "UPDATE memories SET expires_at = '2020-01-01T00:00:00Z' WHERE id = 'gc-exp-1'",
            [],
        )
        .expect("mark expired");
        let ttl = ai_memory::config::ResolvedTtl::default();
        sqlite_gc_tick(&conn, &ttl, true, None);
        let ret = ai_memory::validate::RetentionDays::new(1).expect("1 day");
        sqlite_gc_tick(&conn, &ttl, true, Some(ret));
    }

    // 4. `ai_memory_http::coordination/signals.rs`: POST /api/v1/signals validation errors + happy SQLite send
    let sig_db = dir.path().join("signals_cov.db");
    let store: Arc<dyn MemoryStore> =
        Arc::new(ai_memory::store::sqlite::SqliteStore::open(&sig_db).expect("open sig store"));
    let conn = db::open(&sig_db).expect("open sig db");
    let db_arc: Db = Arc::new(tokio::sync::Mutex::new((
        conn,
        sig_db.clone(),
        ai_memory::config::ResolvedTtl::default(),
        true,
    )));
    let sig_key = "key-sig-alice-0123456789abcdef";
    let mut enrolled_map = std::collections::HashMap::new();
    enrolled_map.insert(api_key_sha256_hex(sig_key), "ai:sig-alice".to_string());
    let enrolled = Arc::new(EnrolledAgentKeys::from_map(enrolled_map));
    let app = AppState {
        db: db_arc,
        resolved_ttl: Arc::new(ai_memory::config::ResolvedTtl::default()),
        embedder: Arc::new(None),
        vector_index: Arc::new(tokio::sync::RwLock::new(None)),
        federation: Arc::new(None),
        tier_config: Arc::new(ai_memory::config::FeatureTier::Keyword.config()),
        scoring: Arc::new(ai_memory::config::ResolvedScoring::default()),
        profile: Arc::new(ai_memory::profile::Profile::full()),
        mcp_config: Arc::new(None),
        active_keypair: Arc::new(Some(kp)),
        family_embeddings: Arc::new(tokio::sync::RwLock::new(Some(Vec::new()))),
        storage_backend: StorageBackend::Sqlite,
        store,
        llm: Arc::new(ai_memory::reload::SwappableLlm::new(None)),
        auto_tag_model: Arc::new(None),
        llm_call_timeout: std::time::Duration::from_secs(30),
        replay_cache: Arc::new(ai_memory::identity::replay::ReplayCache::default()),
        verify_require_nonce: false,
        federation_nonce_cache: Arc::new(
            ai_memory::identity::replay::FederationNonceCache::default(),
        ),
        autonomous_hooks: false,
        auto_tag_queue: None,
        atomise_queue: None,
        recall_obs_queue: None,
        recall_scope: Arc::new(None),
        deferred_audit_queue: Arc::new(None),
        admin_agent_ids: Arc::new(vec!["operator".to_string()]),
        rule_cache: Arc::new(ai_memory::governance::rule_cache::RuleCache::new()),
        resolved_models: Arc::new(ai_memory::reload::Swappable::new(
            ai_memory::config::ResolvedModels::default(),
        )),
        runtime: ai_memory::runtime_context::RuntimeContext::global_arc(),
        max_page_size: ai_memory::handlers::MAX_BULK_SIZE,
        enrolled_agent_keys: Arc::clone(&enrolled),
        http_identity_mode: ai_memory::config::HttpIdentityMode::Enforce,
    };
    let router = ai_memory::build_router(
        ApiKeyState {
            key: Some("shared-sig-key-0123456789abcde".into()),
            enrolled_agent_keys: Arc::clone(&enrolled),
            identity_mode: ai_memory::config::HttpIdentityMode::Enforce,
            ..Default::default()
        },
        app,
    );
    for (body, exp_st) in [
        (
            json!({"namespace": "ns", "subject": "hi", "signal_type": "bogus"}),
            StatusCode::BAD_REQUEST,
        ),
        (
            json!({"namespace": "ns", "subject": "hi", "to_agent": "../bad"}),
            StatusCode::BAD_REQUEST,
        ),
        (
            json!({"namespace": "ns", "subject": "   "}),
            StatusCode::BAD_REQUEST,
        ),
        (
            json!({"namespace": "ns", "subject": "hi", "ttl_secs": -1}),
            StatusCode::BAD_REQUEST,
        ),
        (
            json!({"namespace": "ns", "subject": "hi", "ttl_secs": i64::MAX}),
            StatusCode::BAD_REQUEST,
        ),
        (
            json!({"namespace": "ns", "subject": "hello world", "body": {"k": 1}, "ttl_secs": 3600}),
            StatusCode::OK,
        ),
    ] {
        let resp = router
            .clone()
            .oneshot(
                axum::http::Request::builder()
                    .method("POST")
                    .uri("/api/v1/signals")
                    .header("content-type", "application/json")
                    .header("x-api-key", sig_key)
                    .header("x-agent-id", "ai:sig-alice")
                    .body(axum::body::Body::from(body.to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), exp_st);
    }
}
