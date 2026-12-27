// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Targeted coverage for `ai_memory_federation::receive::sal`
//! (`catchup_once_with_store` SAL + SQLite fallback paths):
//! pulled fleet control-plane lanes (`Lift` stops, `rewind_intents`, `Engage`
//! stops), inbound ancestor taint check & post-apply stamp (happy + error),
//! `#9147` merge-barrier drops, apply failures, namespace-probe errors,
//! unreachable peers, and sync-state/contact persistence errors.

use std::sync::Arc;
use std::time::Duration;

use ai_memory::federation::outbound_scope::PeerOutboundScope;
use ai_memory::federation::peer_attestation::PEER_ATTESTATION_ENV;
use ai_memory::federation::receive::{catchup_pass_for_tests, catchup_pass_with_store_for_tests};
use ai_memory::federation::receive_auth::REQUIRE_PUSH_NAMESPACE_SCOPE_ENV;
use ai_memory::federation::rewind_intent::{
    FleetRecordStopAction, SignedFleetRecordStop, SignedRewindIntent,
};
use ai_memory::federation::{FederationConfig, PeerEndpoint};
use ai_memory::models::{LifecycleState, Memory, Tier};
use ai_memory::replication::QuorumPolicy;
use ai_memory::store::sqlite::SqliteStore;
use base64::Engine as _;
use ed25519_dalek::SigningKey;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

const SCOPE_JSON: &str = r#"{"peer-sal-cov":{"allowed_namespaces":["cov"]}}"#;

fn with_sink_tracing<T>(f: impl FnOnce() -> T) -> T {
    let subscriber = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::INFO)
        .with_writer(std::io::sink)
        .finish();
    tracing::subscriber::with_default(subscriber, f)
}

fn test_client() -> reqwest::Client {
    reqwest::Client::builder()
        .timeout(Duration::from_secs(5))
        .connect_timeout(Duration::from_secs(3))
        .build()
        .expect("client")
}

async fn spawn_raw_peer(status: &'static str, body: String) -> std::net::SocketAddr {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = listener.local_addr().expect("local_addr");
    tokio::spawn(async move {
        if let Ok((mut sock, _)) = listener.accept().await {
            let mut buf = [0u8; 4096];
            let _ = sock.read(&mut buf).await;
            let resp = format!(
                "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = sock.write_all(resp.as_bytes()).await;
            let _ = sock.flush().await;
        }
    });
    addr
}

fn build_db(dir: &tempfile::TempDir, name: &str) -> ai_memory::handlers::Db {
    let path = dir.path().join(name);
    let conn = ai_memory::db::open(&path).expect("open db");
    Arc::new(tokio::sync::Mutex::new((
        conn,
        path,
        ai_memory::config::ResolvedTtl::default(),
        false,
    )))
}

fn build_cfg_url(push_url: String) -> FederationConfig {
    FederationConfig {
        policy: QuorumPolicy::new(2, 1, Duration::from_secs(5), Duration::from_secs(30))
            .expect("quorum policy"),
        peers: vec![PeerEndpoint {
            id: "peer-sal-cov".to_string(),
            sync_push_url: push_url,
            outbound_scope: PeerOutboundScope::all_explicit(),
        }],
        client: test_client(),
        sender_agent_id: "ai:local-sal-cov".to_string(),
        api_key: None,
        signing_key: None,
        dlq_sink: None,
    }
}

fn build_cfg(addr: std::net::SocketAddr) -> FederationConfig {
    build_cfg_url(format!("http://{addr}/api/v1/sync/push"))
}

fn valid_mem(id: &str, ts: &str, version: i64) -> Memory {
    Memory {
        id: id.to_string(),
        tier: Tier::Mid,
        namespace: "cov".to_string(),
        title: format!("title-{id}"),
        content: "sal catchup coverage content".to_string(),
        source: "system".to_string(),
        created_at: ts.to_string(),
        updated_at: ts.to_string(),
        version,
        metadata: serde_json::json!({
            "agent_id": "ai:peer-sal-cov",
            (ai_memory::META_KEY_SCOPE): "collective",
        }),
        ..Memory::default()
    }
}

fn run_in_child(full_name: &str, env_vars: &[(&str, &str)]) -> bool {
    let args: Vec<String> = std::env::args().collect();
    let isolated = args.iter().any(|arg| arg == "--exact")
        && args.iter().any(|arg| arg == full_name)
        && args.iter().any(|arg| arg == "--test-threads=1")
        && std::env::var("AI_MEMORY_SAL_COV_CHILD").as_deref() == Ok(full_name);
    if isolated {
        return false;
    }
    let sandbox = crate::sandboxed_child::TestSandbox::new();
    let mut vars: Vec<(&str, &str)> = env_vars.to_vec();
    vars.push(("AI_MEMORY_SAL_COV_CHILD", full_name));
    let output = crate::sandboxed_child::spawn_test_child(&sandbox, full_name, &vars);
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success()
            && stdout.contains("test result: ok. 1 passed; 0 failed; 0 ignored;"),
        "{full_name}: child failed\n{stdout}\n{stderr}",
    );
    true
}

#[test]
fn catchup_sal_and_sqlite_fleet_control_taint_and_barrier() {
    let op_key = SigningKey::from_bytes(&[43_u8; 32]);
    let op_pub_b64 =
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(op_key.verifying_key().to_bytes());
    let full_name = "receive_sal_cov_10832::catchup_sal_and_sqlite_fleet_control_taint_and_barrier";
    if run_in_child(
        full_name,
        &[
            ("AI_MEMORY_OPERATOR_PUBKEY", op_pub_b64.as_str()),
            (PEER_ATTESTATION_ENV, SCOPE_JSON),
            (REQUIRE_PUSH_NAMESPACE_SCOPE_ENV, "1"),
        ],
    ) {
        return;
    }

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime");

    with_sink_tracing(|| {
        rt.block_on(async {
            let dir = tempfile::tempdir().expect("tempdir");
            let db_sal = build_db(&dir, "sal-ctrl-db.db");
            let store_path = dir.path().join("sal-ctrl-store.db");
            let store: Arc<dyn ai_memory::store::MemoryStore> =
                Arc::new(SqliteStore::open(&store_path).expect("open store"));
            let db_sq = build_db(&dir, "sq-ctrl-db.db");

            let now = chrono::Utc::now().to_rfc3339();
            let ctx = ai_memory::store::CallerContext::for_admin("seed-sal-cov");

            // Seed a contaminated root and a quarantined merge-barrier row in both SAL & SQLite.
            let mut taint_root = valid_mem("local-taint-root", &now, 1);
            taint_root.lifecycle_state = LifecycleState::Contaminated;
            let mut held_row = valid_mem("barrier-held-1", &now, 2);
            held_row.lifecycle_state = LifecycleState::Quarantined;

            let _ = store
                .apply_remote_memory_outcome(&ctx, &taint_root)
                .await
                .expect("seed taint root sal");
            let _ = store
                .apply_remote_memory_outcome(&ctx, &held_row)
                .await
                .expect("seed held row sal");
            {
                let lock = db_sq.lock().await;
                ai_memory::db::insert(&lock.0, &taint_root).expect("seed taint root sq");
                ai_memory::db::insert(&lock.0, &held_row).expect("seed held row sq");
            }

            // Build inbound rows:
            // 1. far-future row -> catchup_admit_row returns None -> continue
            // 2. poisoned root -> lands first, then quarantined by pulled rewind_intent
            // 3. tainted child referencing local-taint-root -> auto-marked contaminated
            // 4. inbound update to barrier-held-1 -> InboundMergeOutcome::Dropped
            let poisoned_root = valid_mem("pulled-poison-root", &now, 1);
            let mut tainted_child = valid_mem("tainted-child-1", &now, 1);
            tainted_child.metadata["derived_from"] = serde_json::json!(["local-taint-root"]);
            let barrier_inbound = valid_mem("barrier-held-1", &now, 3);

            let lift_stop = SignedFleetRecordStop::sign(
                &op_key,
                "peer-sal-cov".to_string(),
                FleetRecordStopAction::Lift,
                false,
                "lift before apply".to_string(),
                "operator".to_string(),
            );
            let engage_stop = SignedFleetRecordStop::sign(
                &op_key,
                "peer-sal-cov".to_string(),
                FleetRecordStopAction::Engage,
                true,
                "engage after rewind".to_string(),
                "operator".to_string(),
            );
            let rewind_intent = SignedRewindIntent::sign(
                &op_key,
                "peer-sal-cov".to_string(),
                "pulled-poison-root".to_string(),
                4,
                false,
                "quarantine poisoned root".to_string(),
                "operator".to_string(),
            );

            let body = serde_json::json!({
                "memories": [
                    {"id": "future-1", "updated_at": "2999-01-01T00:00:00Z"},
                    poisoned_root,
                    tainted_child,
                    barrier_inbound,
                ],
                "next_since": now,
                "fleet_record_stops": [lift_stop, engage_stop],
                "rewind_intents": [rewind_intent],
            })
            .to_string();

            // SAL path
            let addr_sal = spawn_raw_peer("200 OK", body.clone()).await;
            let sal_out =
                catchup_pass_with_store_for_tests(&build_cfg(addr_sal), &db_sal, &store).await;
            assert_eq!(sal_out.len(), 1);
            assert_eq!(sal_out[0].1.returned, 4);
            assert_eq!(sal_out[0].1.applied, 2);
            assert_eq!(sal_out[0].1.future_skew, 1);
            let sal_child = {
                let store_conn = ai_memory::db::open(&store_path).expect("open store conn");
                ai_memory::db::get_any(&store_conn, "tainted-child-1")
                    .expect("get sal child")
                    .expect("sal child exists")
            };
            assert_eq!(sal_child.lifecycle_state, LifecycleState::Contaminated);

            // SQLite path
            let addr_sq = spawn_raw_peer("200 OK", body).await;
            let sq_out = catchup_pass_for_tests(&build_cfg(addr_sq), &db_sq).await;
            assert_eq!(sq_out.len(), 1);
            assert_eq!(sq_out[0].1.returned, 4);
            assert_eq!(sq_out[0].1.applied, 2);
            assert_eq!(sq_out[0].1.future_skew, 1);
            let sq_child = {
                let lock = db_sq.lock().await;
                ai_memory::db::get_any(&lock.0, "tainted-child-1")
                    .expect("get sq child")
                    .expect("sq child exists")
            };
            assert_eq!(sq_child.lifecycle_state, LifecycleState::Contaminated);
        });
    });
}

#[test]
fn catchup_sal_and_sqlite_error_branches_and_unreachable_peer() {
    let full_name =
        "receive_sal_cov_10832::catchup_sal_and_sqlite_error_branches_and_unreachable_peer";
    if run_in_child(
        full_name,
        &[
            (PEER_ATTESTATION_ENV, SCOPE_JSON),
            (REQUIRE_PUSH_NAMESPACE_SCOPE_ENV, "1"),
        ],
    ) {
        return;
    }

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime");

    with_sink_tracing(|| {
        rt.block_on(async {
            let dir = tempfile::tempdir().expect("tempdir");
            let now = chrono::Utc::now().to_rfc3339();
            let older = (chrono::Utc::now() - chrono::Duration::seconds(30)).to_rfc3339();
            let ctx = ai_memory::store::CallerContext::for_admin("seed-err-cov");

            // 1. Unreachable peer -> fetch_catchup_envelope returns None -> continue.
            let db_unreach = build_db(&dir, "unreach.db");
            let unreach_out = catchup_pass_for_tests(
                &build_cfg_url("http://127.0.0.1:1/api/v1/sync/push".to_string()),
                &db_unreach,
            )
            .await;
            assert_eq!(unreach_out.len(), 0);

            // 2. Apply error + post-apply taint stamp error on both SAL and SQLite.
            let db_err_sal = build_db(&dir, "err-sal-db.db");
            let store_err_path = dir.path().join("err-sal-store.db");
            let store_err: Arc<dyn ai_memory::store::MemoryStore> =
                Arc::new(SqliteStore::open(&store_err_path).expect("open err store"));
            let db_err_sq = build_db(&dir, "err-sq-db.db");

            let mut taint_root = valid_mem("taint-root-err", &now, 1);
            taint_root.lifecycle_state = LifecycleState::Contaminated;
            let existing_open = valid_mem("stamp-fail-child", &now, 5);

            let _ = store_err
                .apply_remote_memory_outcome(&ctx, &taint_root)
                .await
                .expect("seed root");
            let _ = store_err
                .apply_remote_memory_outcome(&ctx, &existing_open)
                .await
                .expect("seed existing open");
            {
                let store_conn = ai_memory::db::open(&store_err_path).expect("open store conn");
                store_conn
                    .execute_batch(
                        "CREATE TRIGGER fail_apply_sal_10832 \
                         BEFORE INSERT ON memories \
                         WHEN NEW.id = 'apply-fail-1' \
                         BEGIN SELECT RAISE(ABORT, 'injected sal apply error'); END; \
                         CREATE TRIGGER fail_stamp_sal_10832 \
                         BEFORE UPDATE ON memories \
                         WHEN NEW.id = 'stamp-fail-child' AND NEW.lifecycle_state = 'contaminated' \
                         BEGIN SELECT RAISE(ABORT, 'injected sal stamp error'); END;",
                    )
                    .expect("install sal triggers");
            }
            {
                let lock = db_err_sq.lock().await;
                ai_memory::db::insert(&lock.0, &taint_root).expect("seed sq root");
                ai_memory::db::insert(&lock.0, &existing_open).expect("seed sq open");
                lock.0
                    .execute_batch(
                        "CREATE TRIGGER fail_apply_sq_10832 \
                         BEFORE INSERT ON memories \
                         WHEN NEW.id = 'apply-fail-1' \
                         BEGIN SELECT RAISE(ABORT, 'injected sq apply error'); END; \
                         CREATE TRIGGER fail_stamp_sq_10832 \
                         BEFORE UPDATE ON memories \
                         WHEN NEW.id = 'stamp-fail-child' AND NEW.lifecycle_state = 'contaminated' \
                         BEGIN SELECT RAISE(ABORT, 'injected sq stamp error'); END;",
                    )
                    .expect("install sq triggers");
            }

            let mut stamp_fail_inbound = valid_mem("stamp-fail-child", &older, 1);
            stamp_fail_inbound.metadata["derived_from"] = serde_json::json!(["taint-root-err"]);
            let apply_fail_inbound = valid_mem("apply-fail-1", &now, 1);
            let err_body = serde_json::json!({
                "memories": [stamp_fail_inbound, apply_fail_inbound],
            })
            .to_string();

            let addr_sal = spawn_raw_peer("200 OK", err_body.clone()).await;
            let sal_err_out =
                catchup_pass_with_store_for_tests(&build_cfg(addr_sal), &db_err_sal, &store_err)
                    .await;
            assert_eq!(sal_err_out.len(), 1);
            assert_eq!(sal_err_out[0].1.applied, 1);
            assert_eq!(sal_err_out[0].1.deferred, 1);

            let addr_sq = spawn_raw_peer("200 OK", err_body).await;
            let sq_err_out = catchup_pass_for_tests(&build_cfg(addr_sq), &db_err_sq).await;
            assert_eq!(sq_err_out.len(), 1);
            assert_eq!(sq_err_out[0].1.applied, 1);
            assert_eq!(sq_err_out[0].1.deferred, 1);

            // 3. Ancestor taint check error (`memory_links` dropped) on both SAL and SQLite.
            let db_taint_sal = build_db(&dir, "taint-err-sal-db.db");
            let store_taint_path = dir.path().join("taint-err-sal-store.db");
            let store_taint: Arc<dyn ai_memory::store::MemoryStore> =
                Arc::new(SqliteStore::open(&store_taint_path).expect("open taint store"));
            {
                let sc = ai_memory::db::open(&store_taint_path).expect("open store conn");
                sc.execute_batch("DROP TABLE memory_links;")
                    .expect("drop memory_links sal");
            }
            let db_taint_sq = build_db(&dir, "taint-err-sq-db.db");
            {
                let lock = db_taint_sq.lock().await;
                lock.0
                    .execute_batch("DROP TABLE memory_links;")
                    .expect("drop memory_links sq");
            }
            let plain_body = serde_json::json!({
                "memories": [valid_mem("taint-check-err-1", &now, 1)],
            })
            .to_string();
            let taint_sal_addr = spawn_raw_peer("200 OK", plain_body.clone()).await;
            let tsal_out = catchup_pass_with_store_for_tests(
                &build_cfg(taint_sal_addr),
                &db_taint_sal,
                &store_taint,
            )
            .await;
            assert_eq!(tsal_out.len(), 1);
            assert_eq!(tsal_out[0].1.applied, 1);

            let taint_sq_addr = spawn_raw_peer("200 OK", plain_body).await;
            let tsq_out = catchup_pass_for_tests(&build_cfg(taint_sq_addr), &db_taint_sq).await;
            assert_eq!(tsq_out.len(), 1);
            assert_eq!(tsq_out[0].1.applied, 1);

            // 4. Broken `memories` + `sync_state` + `sync_peer_contact` tables hit
            // sync_state_load Err, sync_peer_record_contact Err, ns_probe None, and persist_cursor Err.
            let db_broken_sal = build_db(&dir, "broken-sal-db.db");
            {
                let lock = db_broken_sal.lock().await;
                lock.0
                    .execute_batch("DROP TABLE sync_state; DROP TABLE sync_peer_contact;")
                    .expect("drop sync tables sal");
            }
            let store_broken_path = dir.path().join("broken-sal-store.db");
            let store_broken: Arc<dyn ai_memory::store::MemoryStore> =
                Arc::new(SqliteStore::open(&store_broken_path).expect("open broken store"));
            {
                let sc = ai_memory::db::open(&store_broken_path).expect("open broken store conn");
                sc.execute_batch("DROP TABLE memories;")
                    .expect("drop memories sal");
            }
            let db_broken_sq = build_db(&dir, "broken-sq-db.db");
            {
                let lock = db_broken_sq.lock().await;
                lock.0
                    .execute_batch(
                        "DROP TABLE memories; DROP TABLE sync_state; DROP TABLE sync_peer_contact;",
                    )
                    .expect("drop tables sq");
            }

            let probe_body = serde_json::json!({
                "memories": [valid_mem("probe-err-1", &now, 1)],
            })
            .to_string();
            let broken_sal_addr = spawn_raw_peer("200 OK", probe_body.clone()).await;
            let bsal_out = catchup_pass_with_store_for_tests(
                &build_cfg(broken_sal_addr),
                &db_broken_sal,
                &store_broken,
            )
            .await;
            assert_eq!(bsal_out.len(), 1);
            assert_eq!(bsal_out[0].1.deferred, 1);

            let broken_sq_addr = spawn_raw_peer("200 OK", probe_body).await;
            let bsq_out = catchup_pass_for_tests(&build_cfg(broken_sq_addr), &db_broken_sq).await;
            assert_eq!(bsq_out.len(), 1);
            assert_eq!(bsq_out[0].1.deferred, 1);
        });
    });
}

async fn spawn_multi_page_peer(bodies: Vec<String>) -> std::net::SocketAddr {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = listener.local_addr().expect("local_addr");
    tokio::spawn(async move {
        for body in bodies {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            let mut buf = [0u8; 4096];
            let _ = sock.read(&mut buf).await;
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = sock.write_all(resp.as_bytes()).await;
            let _ = sock.flush().await;
        }
    });
    addr
}

#[test]
fn catchup_fanout_empty_multipeer_and_multipage_drain() {
    let full_name = "receive_sal_cov_10832::catchup_fanout_empty_multipeer_and_multipage_drain";
    let scope_multi = r#"{"peer-fanout-a":{"allowed_namespaces":["cov"]},"peer-fanout-b":{"allowed_namespaces":["cov"]}}"#;
    if run_in_child(
        full_name,
        &[
            (PEER_ATTESTATION_ENV, scope_multi),
            (REQUIRE_PUSH_NAMESPACE_SCOPE_ENV, "1"),
        ],
    ) {
        return;
    }

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime");

    with_sink_tracing(|| {
        rt.block_on(async {
            let scratch_base = std::env::var_os("TMPDIR")
                .map(std::path::PathBuf::from)
                .filter(|p| p.is_dir())
                .unwrap_or_else(std::env::temp_dir);
            let dir = tempfile::tempdir_in(scratch_base).expect("tempdir");
            let db = build_db(&dir, "fanout-db.db");

            // 1. Empty peers list short-circuits immediately.
            let empty_cfg = FederationConfig {
                policy: QuorumPolicy::new(2, 1, Duration::from_secs(5), Duration::from_secs(30))
                    .expect("quorum policy"),
                peers: Vec::new(),
                client: test_client(),
                sender_agent_id: "ai:local-fanout".to_string(),
                api_key: None,
                signing_key: None,
                dlq_sink: None,
            };
            let empty_outcomes = catchup_pass_for_tests(&empty_cfg, &db).await;
            assert_eq!(empty_outcomes, Vec::new());

            // 2. Concurrent multi-peer fanout + multi-page drain:
            //    - peer A uses the sequence walk (2 full advancing pages then an empty page),
            //      covering multi-page merge + `advanced_seq`.
            //    - peer B uses the timestamp walk (2-row full page with distinct timestamps so
            //      the tie-safe cursor advances, then a short page), covering `advanced_to`.
            let ts_early = (chrono::Utc::now() - chrono::Duration::seconds(30)).to_rfc3339();
            let ts_mid = (chrono::Utc::now() - chrono::Duration::seconds(20)).to_rfc3339();
            let ts_late = (chrono::Utc::now() - chrono::Duration::seconds(5)).to_rfc3339();
            let seq_first = serde_json::json!({
                "limit": 1,
                "after_seq": 0,
                "next_seq": 1,
                "seq_epoch": "fanoutEpoch1",
                "memories": [valid_mem("fanout-a-first", &ts_early, 1)],
                "next_since": ts_early,
            })
            .to_string();
            let seq_second = serde_json::json!({
                "limit": 1,
                "after_seq": 1,
                "next_seq": 2,
                "seq_epoch": "fanoutEpoch1",
                "memories": [valid_mem("fanout-a-second", &ts_mid, 1)],
                "next_since": ts_mid,
            })
            .to_string();
            let seq_done = serde_json::json!({
                "limit": 1,
                "after_seq": 2,
                "next_seq": 2,
                "seq_epoch": "fanoutEpoch1",
                "memories": [],
                "next_since": ts_mid,
            })
            .to_string();
            let ts_initial = serde_json::json!({
                "limit": 2,
                "memories": [
                    valid_mem("fanout-b-first", &ts_early, 1),
                    valid_mem("fanout-b-second", &ts_mid, 1),
                ],
                "next_since": ts_mid,
            })
            .to_string();
            let ts_tail = serde_json::json!({
                "limit": 2,
                "memories": [valid_mem("fanout-b-third", &ts_late, 1)],
                "next_since": ts_late,
            })
            .to_string();

            let alpha_addr = spawn_multi_page_peer(vec![seq_first, seq_second, seq_done]).await;
            let beta_addr = spawn_multi_page_peer(vec![ts_initial, ts_tail]).await;

            let multi_cfg = FederationConfig {
                policy: QuorumPolicy::new(2, 1, Duration::from_secs(5), Duration::from_secs(30))
                    .expect("quorum policy"),
                peers: vec![
                    PeerEndpoint {
                        id: "peer-fanout-a".to_string(),
                        sync_push_url: format!("http://{alpha_addr}/api/v1/sync/push"),
                        outbound_scope: PeerOutboundScope::all_explicit(),
                    },
                    PeerEndpoint {
                        id: "peer-fanout-b".to_string(),
                        sync_push_url: format!("http://{beta_addr}/api/v1/sync/push"),
                        outbound_scope: PeerOutboundScope::all_explicit(),
                    },
                ],
                client: test_client(),
                sender_agent_id: "ai:local-fanout".to_string(),
                api_key: None,
                signing_key: None,
                dlq_sink: None,
            };

            let outcomes = catchup_pass_for_tests(&multi_cfg, &db).await;
            let alpha_outcome = outcomes
                .iter()
                .find(|(id, _)| id == "peer-fanout-a")
                .map(|(_, o)| o)
                .expect("peer-fanout-a outcome");
            let beta_outcome = outcomes
                .iter()
                .find(|(id, _)| id == "peer-fanout-b")
                .map(|(_, o)| o)
                .expect("peer-fanout-b outcome");
            assert_eq!(alpha_outcome.applied, 2);
            assert_eq!(alpha_outcome.advanced_seq, Some(2));
            assert_eq!(beta_outcome.applied, 3);
            assert!(beta_outcome.advanced_to.is_some());
        });
    });
}
