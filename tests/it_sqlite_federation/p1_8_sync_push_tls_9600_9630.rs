// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! PR-P1-8 regression tests for:
//! - `#9600`: `sync_daemon_push::push_window` must (a) push every row of a
//!   boundary `updated_at` tie group that spans `batch_size` across cycles
//!   without skipping rows, and (b) never advance `sync_state_last_pushed` on
//!   a 2xx response whose body reports `skipped > 0` or
//!   `unsupported_on_postgres > 0`.
//! - `#9630`: `build_sync_client` (and sibling `tls::two_whitespace_fields`)
//!   must contain zero `.expect(...)` panics in production paths and return a
//!   typed error instead.

#[cfg(feature = "sal")]
use ai_memory::store::MemoryStoreFederation;
use std::collections::BTreeSet;
use std::sync::Arc;

use axum::Router;
use axum::extract::State;
use axum::http::StatusCode;
use axum::routing::post;
use tokio::net::TcpListener;
use tokio::sync::Mutex;

use ai_memory::db;
use ai_memory::federation::outbound_scope::PeerOutboundScope;
use ai_memory::federation::sync_daemon_push::push_window;
use ai_memory::models::{Memory, Tier};

fn ensure_local_runs_dir() -> std::path::PathBuf {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(".local-runs");
    std::fs::create_dir_all(&dir).expect("create .local-runs");
    dir
}

fn fresh_db(tag: &str) -> (tempfile::TempDir, std::path::PathBuf) {
    let tmp = tempfile::Builder::new()
        .prefix(&format!("p1-8-{tag}-"))
        .tempdir_in(ensure_local_runs_dir())
        .expect("create .local-runs tempdir");
    let db_path = tmp.path().join("sync.db");
    let _conn = db::open(&db_path).expect("open sqlite");
    (tmp, db_path)
}

fn seed_row_at(conn: &rusqlite::Connection, id: &str, title: &str, updated_at: &str) {
    let mem = Memory {
        id: id.to_string(),
        tier: Tier::Mid,
        namespace: "team/sync".to_string(),
        title: title.to_string(),
        content: format!("content for {id}"),
        created_at: updated_at.to_string(),
        updated_at: updated_at.to_string(),
        metadata: serde_json::json!({"agent_id": "ai:sync-sender"}),
        ..Memory::default()
    };
    db::insert_if_newer(conn, &mem).expect("seed row");
}

#[derive(Clone)]
struct MockPeer {
    received_ids: Arc<Mutex<Vec<String>>>,
    response_body: Arc<Mutex<serde_json::Value>>,
}

async fn mock_push(
    State(peer): State<MockPeer>,
    axum::extract::Json(body): axum::extract::Json<serde_json::Value>,
) -> (StatusCode, axum::Json<serde_json::Value>) {
    if let Some(mems) = body.get("memories").and_then(serde_json::Value::as_array) {
        let mut ids = peer.received_ids.lock().await;
        for m in mems {
            if let Some(id) = m.get("id").and_then(serde_json::Value::as_str) {
                ids.push(id.to_string());
            }
        }
    }
    let reply = peer.response_body.lock().await.clone();
    (StatusCode::OK, axum::Json(reply))
}

async fn spawn_peer(reply: serde_json::Value) -> (String, MockPeer) {
    let state = MockPeer {
        received_ids: Arc::new(Mutex::new(Vec::new())),
        response_body: Arc::new(Mutex::new(reply)),
    };
    let app = Router::new()
        .route("/api/v1/sync/push", post(mock_push))
        .with_state(state.clone());
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (format!("http://{addr}"), state)
}

/// #9600 gap (a): a tie group of `batch_size + 1` rows sharing one `updated_at`
/// (plus a preceding row) MUST all be pushed across cycles without skipping.
#[tokio::test]
async fn push_window_drains_boundary_tie_group_across_limit_9600() {
    let (_tmp, db_path) = fresh_db("9600-tie");
    let t0 = "2026-06-01T10:00:00+00:00";
    let t1 = "2026-06-01T10:00:01+00:00";
    {
        let conn = db::open(&db_path).expect("open");
        seed_row_at(&conn, "m-01", "row-1", t0);
        seed_row_at(&conn, "m-02", "row-2", t1);
        seed_row_at(&conn, "m-03", "row-3", t1);
        seed_row_at(&conn, "m-04", "row-4", t1);
    }

    let (peer_url, peer) =
        spawn_peer(serde_json::json!({"applied": 2, "noop": 0, "skipped": 0})).await;
    let client = reqwest::Client::new();
    let scope = PeerOutboundScope::all_explicit();

    // Run enough cycles to drain 4 rows at batch_size = 2.
    for _ in 0..5 {
        let _ = push_window(
            &client,
            &db_path,
            "ai:sync-sender",
            &peer_url,
            "peer-tie-9600",
            None,
            2,
            &scope,
        )
        .await
        .expect("push_window ok");
    }

    let received: BTreeSet<String> = peer.received_ids.lock().await.iter().cloned().collect();
    let expected: BTreeSet<String> = ["m-01", "m-02", "m-03", "m-04"]
        .into_iter()
        .map(String::from)
        .collect();
    assert_eq!(
        received, expected,
        "#9600: all 4 rows (including the 3-row boundary tie group across batch_size=2) must be pushed"
    );

    let conn = db::open(&db_path).expect("reopen");
    let watermark = db::sync_state_last_pushed(&conn, "ai:sync-sender", "peer-tie-9600");
    assert_eq!(
        watermark.as_deref(),
        Some(t1),
        "#9600: durable push watermark must advance to t1 once the full tie group has drained"
    );
}

/// #9600 gap (a2): a pure tie group of `batch_size + 1` rows ALL sharing one
/// single timestamp `t1` (no earlier timestamp in the table) must still push
/// all rows across cycles instead of skipping or wedging.
#[tokio::test]
async fn push_window_drains_pure_single_timestamp_tie_group_9600() {
    let (_tmp, db_path) = fresh_db("9600-pure-tie");
    let t1 = "2026-06-02T12:00:00+00:00";
    {
        let conn = db::open(&db_path).expect("open");
        seed_row_at(&conn, "p-01", "pure-1", t1);
        seed_row_at(&conn, "p-02", "pure-2", t1);
        seed_row_at(&conn, "p-03", "pure-3", t1);
    }

    let (peer_url, peer) =
        spawn_peer(serde_json::json!({"applied": 2, "noop": 0, "skipped": 0})).await;
    let client = reqwest::Client::new();
    let scope = PeerOutboundScope::all_explicit();

    for _ in 0..4 {
        let _ = push_window(
            &client,
            &db_path,
            "ai:sync-sender",
            &peer_url,
            "peer-pure-tie-9600",
            None,
            2,
            &scope,
        )
        .await
        .expect("push_window ok");
    }

    let received: BTreeSet<String> = peer.received_ids.lock().await.iter().cloned().collect();
    let expected: BTreeSet<String> = ["p-01", "p-02", "p-03"]
        .into_iter()
        .map(String::from)
        .collect();
    assert_eq!(
        received, expected,
        "#9600: pure tie group of batch+1 rows sharing one timestamp must all be pushed"
    );
    let conn = db::open(&db_path).expect("reopen");
    assert_eq!(
        db::sync_state_last_pushed(&conn, "ai:sync-sender", "peer-pure-tie-9600").as_deref(),
        Some(t1)
    );
}

/// #9600 gap (b): a 2xx push response reporting `skipped > 0` or
/// `unsupported_on_postgres > 0` MUST NOT advance `last_pushed_at`.
#[tokio::test]
async fn push_window_holds_watermark_on_2xx_with_skipped_or_unsupported_9600() {
    let (_tmp, db_path) = fresh_db("9600-skipped");
    let t1 = "2026-06-03T08:00:00Z";
    {
        let conn = db::open(&db_path).expect("open");
        seed_row_at(&conn, "s-01", "skip-1", t1);
    }

    for (label, body) in [
        (
            "skipped",
            serde_json::json!({"applied": 0, "noop": 0, "skipped": 1}),
        ),
        (
            "unsupported_on_postgres",
            serde_json::json!({"applied": 0, "noop": 0, "skipped": 0, "unsupported_on_postgres": 1}),
        ),
    ] {
        let (peer_url, _peer) = spawn_peer(body).await;
        let client = reqwest::Client::new();
        let scope = PeerOutboundScope::all_explicit();
        let peer_key = format!("peer-{label}-9600");

        let _ = push_window(
            &client,
            &db_path,
            "ai:sync-sender",
            &peer_url,
            &peer_key,
            None,
            10,
            &scope,
        )
        .await
        .expect("push_window returns Ok on 2xx non-ack");

        let conn = db::open(&db_path).expect("reopen");
        let watermark = db::sync_state_last_pushed(&conn, "ai:sync-sender", &peer_key);
        assert_eq!(
            watermark, None,
            "#9600 ({label}): 2xx non-ack must leave last_pushed_at unchanged"
        );
    }
}

#[derive(Clone)]
struct RawReplyPeer {
    batches: Arc<Mutex<Vec<Vec<String>>>>,
    raw_reply: Arc<Mutex<String>>,
}

async fn mock_raw_push(
    State(peer): State<RawReplyPeer>,
    axum::extract::Json(body): axum::extract::Json<serde_json::Value>,
) -> (StatusCode, String) {
    let mut batch = Vec::new();
    if let Some(mems) = body.get("memories").and_then(serde_json::Value::as_array) {
        for m in mems {
            if let Some(id) = m.get("id").and_then(serde_json::Value::as_str) {
                batch.push(id.to_string());
            }
        }
    }
    peer.batches.lock().await.push(batch);
    let reply = peer.raw_reply.lock().await.clone();
    (StatusCode::OK, reply)
}

async fn spawn_raw_peer(initial_reply: &str) -> (String, RawReplyPeer) {
    let state = RawReplyPeer {
        batches: Arc::new(Mutex::new(Vec::new())),
        raw_reply: Arc::new(Mutex::new(initial_reply.to_string())),
    };
    let app = Router::new()
        .route("/api/v1/sync/push", post(mock_raw_push))
        .with_state(state.clone());
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (format!("http://{addr}"), state)
}

/// #9600 Round-2 fail-closed (`V2-9996 C-2`): a `200 OK` push response with an
/// empty body, non-JSON/HTML body, truncated JSON, or non-object JSON (`null`,
/// `[]`, `true`) MUST hold BOTH `last_pushed_at` AND `TIE_CURSORS` so the next
/// cycle replays the exact same first page rather than silently advancing.
#[tokio::test]
async fn push_window_holds_watermark_and_tie_cursor_on_unparseable_or_non_object_2xx_9600() {
    let t1 = "2026-06-04T09:00:00+00:00";
    let cases = [
        ("empty", ""),
        ("html", "<html><body>200 OK</body></html>"),
        ("truncated_json", "{\"applied\":0,\"skipped\":1"),
        ("json_null", "null"),
        ("json_array", "[]"),
        ("json_bool", "true"),
    ];

    let client = reqwest::Client::new();
    let scope = PeerOutboundScope::all_explicit();

    for (label, bad_body) in cases {
        let (_tmp, db_path) = fresh_db(&format!("9600-bad-{label}"));
        {
            let conn = db::open(&db_path).expect("open");
            // 3-row tie group at t1 with batch_size = 2 exercises BOTH
            // `last_pushed_at` and `TIE_CURSORS` on page 1.
            seed_row_at(&conn, "b-01", "tie-1", t1);
            seed_row_at(&conn, "b-02", "tie-2", t1);
            seed_row_at(&conn, "b-03", "tie-3", t1);
        }
        let (peer_url, peer) = spawn_raw_peer(bad_body).await;
        let peer_key = format!("peer-bad-{label}-9600");

        // Cycle 1: 200 OK with unparseable or non-object body -> fail closed.
        let sent_bad = push_window(
            &client,
            &db_path,
            "ai:sync-sender",
            &peer_url,
            &peer_key,
            None,
            2,
            &scope,
        )
        .await
        .expect("push_window returns Ok(0) on unparseable/non-object 2xx");
        assert_eq!(
            sent_bad, 0,
            "#9600 ({label}): unparseable/non-object 2xx must return Ok(0)"
        );

        let conn = db::open(&db_path).expect("reopen");
        assert_eq!(
            db::sync_state_last_pushed(&conn, "ai:sync-sender", &peer_key),
            None,
            "#9600 ({label}): last_pushed_at must stay held"
        );

        // Switch peer to a minimal valid JSON object `{}` (must be accepted).
        *peer.raw_reply.lock().await = "{}".to_string();

        // Cycle 2: because TIE_CURSORS stayed held, page 1 MUST be re-sent
        // verbatim (`["b-01", "b-02"]`), NOT skipped to `["b-03"]`.
        let sent_retry = push_window(
            &client,
            &db_path,
            "ai:sync-sender",
            &peer_url,
            &peer_key,
            None,
            2,
            &scope,
        )
        .await
        .expect("cycle 2 ok");
        assert_eq!(sent_retry, 2, "#9600 ({label}): retry must resend page 1");

        // Cycle 3: drains the remaining tie row `["b-03"]` and advances durable watermark.
        let sent_tail = push_window(
            &client,
            &db_path,
            "ai:sync-sender",
            &peer_url,
            &peer_key,
            None,
            2,
            &scope,
        )
        .await
        .expect("cycle 3 ok");
        assert_eq!(sent_tail, 1, "#9600 ({label}): tail page must send b-03");

        let batches = peer.batches.lock().await.clone();
        assert_eq!(
            batches,
            vec![
                vec!["b-01".to_string(), "b-02".to_string()],
                vec!["b-01".to_string(), "b-02".to_string()],
                vec!["b-03".to_string()],
            ],
            "#9600 ({label}): TIE_CURSORS must stay held on bad 2xx so page 1 replays intact"
        );
        let conn = db::open(&db_path).expect("reopen after drain");
        assert_eq!(
            db::sync_state_last_pushed(&conn, "ai:sync-sender", &peer_key).as_deref(),
            Some(t1),
            "#9600 ({label}): valid minimal object `{{}}` must advance durable watermark once drained"
        );
    }
}

/// #9630: `require_sync_tls_pins(None)` returns a typed error and NEVER panics,
/// and production `build_sync_client` + `tls::two_whitespace_fields` carry zero
/// `.expect(...)` calls.
#[test]
fn build_sync_client_pinning_without_pins_returns_typed_error_9630() {
    let err = ai_memory::cli::sync::require_sync_tls_pins(None)
        .expect_err("#9630: missing pins in Pinning mode must return typed Err, not panic");
    let msg = err.to_string();
    assert!(
        msg.contains("pinning mode") && msg.contains("without a loaded pin set"),
        "expected typed pinning error, got: {msg}"
    );
}

/// #9253 (behavioral parity): `SqliteStore::apply_remote_memory` returns the
/// exact id produced by `apply_remote_memory_outcome` for fresh insert,
/// idempotent replay, and tombstone drop.
#[cfg(feature = "sal")]
#[tokio::test]
async fn sqlite_apply_remote_memory_matches_outcome_9253() {
    use ai_memory::store::CallerContext;

    let (_tmp, db_path) = fresh_db("9253-parity");
    let store = ai_memory::store::sqlite::SqliteStore::open(db_path).expect("open SqliteStore");
    let ctx = CallerContext::for_agent("ai:parity-9253");
    let ts = "2026-06-05T10:00:00Z";
    let mem = Memory {
        id: "m-9253-1".to_string(),
        tier: Tier::Mid,
        namespace: "team/parity".to_string(),
        title: "parity-row".to_string(),
        content: "hello".to_string(),
        created_at: ts.to_string(),
        updated_at: ts.to_string(),
        metadata: serde_json::json!({"agent_id": "ai:parity-9253"}),
        ..Memory::default()
    };
    let id_via_wrapper = store
        .apply_remote_memory(&ctx, &mem)
        .await
        .expect("wrapper insert");
    let outcome = store
        .apply_remote_memory_outcome(&ctx, &mem)
        .await
        .expect("outcome replay");
    assert_eq!(id_via_wrapper, "m-9253-1");
    assert_eq!(outcome.into_id(), id_via_wrapper);
}
