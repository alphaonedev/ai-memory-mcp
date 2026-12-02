// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! #9996 — the sender admits each namespace per peer, deny by default
//! (vote V2-9996, 3-agent vote (71472661)).
//!
//! Every outbound path is driven against real loopback peers that record
//! each request, and every queue assertion reads the real DLQ sink
//! (SQLite here, PostgreSQL in the `sal-postgres` cells):
//!
//! - I1 / C-1: a peer outside the scope of a write gets zero requests and
//!   zero queue rows, on every sibling path (one case each below); an id
//!   whose namespace is unknown sends nothing to a narrowed peer.
//! - I2 / C-2: a permanent (scope) refusal queues nothing; a transient
//!   failure (including a 2xx with an unreadable body) is retried and
//!   bounded by `MAX_REPLAY_ATTEMPTS`, the row is kept.
//! - C-3: a pre-seeded row outside the current scope is never sent and
//!   never deleted: it is quarantined with a typed reason and re-driven
//!   once the scope widens.
//! - C-4: a quorum whose admitted set is below `W` fails with
//!   `QuorumFailureReason::OutboundScope`.
//! - C-8: the config reuses the inbound `allowed_namespaces` shape.

#![cfg(feature = "sal")]

use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use axum::Router;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::routing::post;

use ai_memory::federation::outbound_scope::{
    self, ItemNamespaces, PeerOutboundScope, REASON_NO_OUTBOUND_SCOPE, REASON_NOTHING_IN_SCOPE,
};
use ai_memory::federation::push_dlq::{
    FederationDlqSink, MAX_PENDING_DLQ_ROWS_PER_PEER, MAX_REPLAY_ATTEMPTS, REASON_DLQ_PEER_CAP,
    SqliteDlqSink, out_of_scope_like_prefix, redrive_out_of_scope_once, replay_once,
};
use ai_memory::federation::push_dlq_cap;
use ai_memory::federation::{FederationConfig, PeerEndpoint, sync};
use ai_memory::models::{Memory, MemoryLinkRelation};
use ai_memory::replication::{QuorumError, QuorumFailureReason, QuorumPolicy};

// Note: the pull-path (`GET /sync/since`) env-mutating suite lives in its own
// standalone integration binary `tests/federation_outbound_scope_serve_9996.rs`
// so its process-env mutations never race sibling `#[tokio::test]` functions in
// this binary (#10026 M2).

// ---------------------------------------------------------------------------
// Recording loopback peer
// ---------------------------------------------------------------------------

/// Response plan: `(status, body)` for the 0-based hit index.
type Plan = dyn Fn(usize) -> (u16, String) + Send + Sync;

#[derive(Clone)]
struct PeerState {
    hits: Arc<AtomicUsize>,
    bodies: Arc<std::sync::Mutex<Vec<serde_json::Value>>>,
    plan: Arc<Plan>,
}

impl PeerState {
    fn hits(&self) -> usize {
        self.hits.load(Ordering::SeqCst)
    }

    fn bodies(&self) -> Vec<serde_json::Value> {
        self.bodies
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }
}

async fn peer_handler(State(st): State<PeerState>, body: String) -> impl IntoResponse {
    let n = st.hits.fetch_add(1, Ordering::SeqCst);
    st.bodies
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .push(serde_json::from_str(&body).unwrap_or(serde_json::Value::Null));
    let (status, body) = (st.plan)(n);
    (
        StatusCode::from_u16(status).expect("valid mock status"),
        body,
    )
}

async fn spawn_peer<F>(plan: F) -> (String, PeerState)
where
    F: Fn(usize) -> (u16, String) + Send + Sync + 'static,
{
    let st = PeerState {
        hits: Arc::new(AtomicUsize::new(0)),
        bodies: Arc::new(std::sync::Mutex::new(Vec::new())),
        plan: Arc::new(plan),
    };
    let app = Router::new()
        .route("/api/v1/sync/push", post(peer_handler))
        .with_state(st.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind loopback peer");
    let addr = listener.local_addr().expect("local addr");
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (format!("http://{addr}/api/v1/sync/push"), st)
}

fn ok_plan() -> impl Fn(usize) -> (u16, String) + Send + Sync + 'static {
    |_| (200, "{}".to_string())
}

fn err_plan() -> impl Fn(usize) -> (u16, String) + Send + Sync + 'static {
    |_| (500, "{\"error\":\"down\"}".to_string())
}

/// A 2xx whose body is not JSON: no proof of apply (C-2), so transient.
fn unparseable_plan() -> impl Fn(usize) -> (u16, String) + Send + Sync + 'static {
    |_| (200, "not json".to_string())
}

// ---------------------------------------------------------------------------
// Config + fixtures
// ---------------------------------------------------------------------------

const SENDER: &str = "ai:outbound-scope-9996";
/// The namespace every in-scope fixture lives in.
const NS_IN: &str = "team/a/notes";
/// A namespace no narrowed peer below admits.
const NS_OUT: &str = "team/b/private";
/// The narrowed scope of the in-scope peer.
const SCOPE_IN: &[&str] = &["team/a/**", "_epoch"];
/// A scope that admits none of the fixtures.
const SCOPE_OTHER: &[&str] = &["elsewhere/**"];
/// Writes driven by the volume case.
const OUT_OF_SCOPE_WRITES: usize = 1000;
/// Ack deadline for one fan-out.
const ACK_MS: u64 = 2000;

fn scope(patterns: &[&str]) -> PeerOutboundScope {
    PeerOutboundScope::Namespaces(patterns.iter().map(|p| (*p).to_string()).collect())
}

fn peer(id: &str, url: &str, scope: PeerOutboundScope) -> PeerEndpoint {
    PeerEndpoint {
        id: id.to_string(),
        sync_push_url: url.to_string(),
        outbound_scope: scope,
    }
}

fn config(
    peers: Vec<PeerEndpoint>,
    n: usize,
    w: usize,
    sink: Option<Arc<dyn FederationDlqSink>>,
) -> FederationConfig {
    let _ =
        ai_memory::governance::wire_check::GOVERNANCE_PRE_ACTION.set(Box::new(|_action| Ok(())));
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(5))
        .build()
        .expect("reqwest client");
    FederationConfig {
        policy: QuorumPolicy::new(n, w, Duration::from_millis(ACK_MS), Duration::from_secs(30))
            .expect("valid quorum policy"),
        peers,
        client,
        sender_agent_id: SENDER.to_string(),
        api_key: None,
        signing_key: None,
        dlq_sink: sink,
    }
}

fn memory(id: &str, namespace: &str) -> Memory {
    let now = chrono::Utc::now().to_rfc3339();
    Memory {
        id: id.to_string(),
        namespace: namespace.to_string(),
        title: format!("outbound scope fixture {id}"),
        content: "outbound scope fixture body".to_string(),
        source: "test".to_string(),
        priority: 5,
        confidence: 1.0,
        created_at: now.clone(),
        updated_at: now,
        metadata: serde_json::json!({}),
        version: 1,
        ..Memory::default()
    }
}

fn push_body(mem: &Memory) -> serde_json::Value {
    serde_json::json!({
        "sender_agent_id": SENDER,
        "memories": [mem],
        "dry_run": false,
    })
}

/// A fresh SQLite `Db` with every migration applied, under `.local-runs`.
fn fresh_db() -> (tempfile::TempDir, ai_memory::handlers::Db, PathBuf) {
    let tmp = tempfile::Builder::new()
        .prefix("fed-outbound-9996-")
        .tempdir_in(concat!(env!("CARGO_MANIFEST_DIR"), "/.local-runs"))
        .expect("create local-runs tempdir");
    let db_path = tmp.path().join("dlq.db");
    let conn = ai_memory::storage::open(&db_path).expect("open sqlite");
    let ttl = ai_memory::config::ResolvedTtl::default();
    let handle = Arc::new(tokio::sync::Mutex::new((conn, db_path.clone(), ttl, true)));
    (tmp, handle, db_path)
}

async fn sqlite_sink() -> (tempfile::TempDir, Arc<dyn FederationDlqSink>, PathBuf) {
    let (tmp, db, path) = fresh_db();
    let sink = SqliteDlqSink::new(db).await.expect("sqlite dlq sink");
    (tmp, Arc::new(sink), path)
}

/// One DLQ row as the table holds it (every row, quarantined or not).
#[derive(Debug)]
struct RawRow {
    memory_id: String,
    peer_id: String,
    attempt_count: i64,
    last_error: String,
    replayed: bool,
}

fn raw_rows(path: &PathBuf) -> Vec<RawRow> {
    // Read-only and without migrations: the sink holds its own connection.
    let conn =
        rusqlite::Connection::open_with_flags(path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
            .expect("open sqlite read-only for inspection");
    let mut stmt = conn
        .prepare(
            "SELECT memory_id, peer_id, attempt_count, last_error, replayed_at IS NOT NULL \
             FROM federation_push_dlq ORDER BY id",
        )
        .expect("prepare");
    stmt.query_map([], |r| {
        Ok(RawRow {
            memory_id: r.get(0)?,
            peer_id: r.get(1)?,
            attempt_count: r.get(2)?,
            last_error: r.get(3)?,
            replayed: r.get(4)?,
        })
    })
    .expect("query")
    .map(|r| r.expect("row"))
    .collect()
}

fn quorum_reason(res: Result<usize, QuorumError>) -> QuorumFailureReason {
    match res {
        Err(QuorumError::QuorumNotMet { reason, .. }) => reason,
        other => panic!("expected QuorumNotMet, got {other:?}"),
    }
}

/// The exact `last_error` of a row the sender quarantined for scope.
fn quarantined_reason(refusal_reason: &str) -> String {
    let prefix = out_of_scope_like_prefix();
    format!(
        "{}{refusal_reason}",
        unescape_like(prefix.trim_end_matches('%'))
    )
}

/// The literal text a `LIKE ... ESCAPE '\'` pattern matches: each `\x`
/// pair is the literal `x` (one char scan, so `\\_` is `\` then `_`).
fn unescape_like(pattern: &str) -> String {
    let mut out = String::with_capacity(pattern.len());
    let mut chars = pattern.chars();
    while let Some(c) = chars.next() {
        if c == '\\'
            && let Some(next) = chars.next()
        {
            out.push(next);
            continue;
        }
        out.push(c);
    }
    out
}

// ---------------------------------------------------------------------------
// I1 / C-1 / C-4: deny by default, zero bytes, typed quorum shortfall
// ---------------------------------------------------------------------------

#[tokio::test]
async fn unscoped_peer_gets_zero_requests_and_zero_rows_9996() {
    let (_tmp, sink, path) = sqlite_sink().await;
    let (url, st) = spawn_peer(ok_plan()).await;
    let cfg = config(
        vec![peer("peer-deny", &url, PeerOutboundScope::Deny)],
        2,
        2,
        Some(sink),
    );
    let tracker = sync::broadcast_store_quorum(&cfg, &memory("m-deny", NS_IN))
        .await
        .expect("dispatch");
    assert_eq!(
        quorum_reason(tracker.finalise(Instant::now())),
        QuorumFailureReason::OutboundScope
    );
    assert_eq!(st.hits(), 0, "an unscoped peer must receive zero requests");
    assert!(raw_rows(&path).is_empty(), "a scope refusal queues nothing");
}

#[tokio::test]
async fn narrowed_peer_receives_only_its_namespaces_9996() {
    let (url, st) = spawn_peer(ok_plan()).await;
    let cfg = config(vec![peer("peer-in", &url, scope(SCOPE_IN))], 2, 2, None);
    let tracker = sync::broadcast_store_quorum(&cfg, &memory("m-in", NS_IN))
        .await
        .expect("dispatch");
    assert_eq!(tracker.finalise(Instant::now()).expect("quorum met"), 2);
    assert_eq!(st.hits(), 1);
    let body = &st.bodies()[0];
    assert_eq!(body["memories"][0]["id"], "m-in");
    assert!(
        body.get(outbound_scope::OUTBOUND_NAMESPACES_KEY).is_none(),
        "the sender-local annotation never goes on the wire"
    );
}

#[tokio::test]
async fn thousand_out_of_scope_writes_leave_zero_rows_9996() {
    let (_tmp, sink, path) = sqlite_sink().await;
    let (url, st) = spawn_peer(ok_plan()).await;
    // W=1: the local commit meets quorum, so the writes succeed locally
    // while the narrowed peer is never contacted.
    let cfg = config(
        vec![peer("peer-narrow", &url, scope(SCOPE_IN))],
        2,
        1,
        Some(sink),
    );
    for i in 0..OUT_OF_SCOPE_WRITES {
        let tracker = sync::broadcast_store_quorum(&cfg, &memory(&format!("m-out-{i}"), NS_OUT))
            .await
            .expect("dispatch");
        tracker.finalise(Instant::now()).expect("local quorum");
    }
    assert_eq!(st.hits(), 0);
    assert!(raw_rows(&path).is_empty());
    let series = outbound_scope::filtered_series();
    let filtered: u64 = series
        .iter()
        .filter(|s| s.peer_id == "peer-narrow" && s.namespace == NS_OUT)
        .map(|s| s.count)
        .sum();
    assert_eq!(
        filtered,
        u64::try_from(OUT_OF_SCOPE_WRITES).expect("fits"),
        "C-6: every left-out item is counted per peer and namespace"
    );
}

#[tokio::test]
async fn admitted_set_below_w_is_an_outbound_scope_shortfall_9996() {
    let (url_in, st_in) = spawn_peer(ok_plan()).await;
    let (url_out, st_out) = spawn_peer(ok_plan()).await;
    // N=3, W=3: local + one admitted peer is 2 < 3.
    let cfg = config(
        vec![
            peer("peer-in", &url_in, scope(SCOPE_IN)),
            peer("peer-out", &url_out, scope(SCOPE_OTHER)),
        ],
        3,
        3,
        None,
    );
    let tracker = sync::broadcast_store_quorum(&cfg, &memory("m-short", NS_IN))
        .await
        .expect("dispatch");
    match tracker.finalise(Instant::now()) {
        Err(QuorumError::QuorumNotMet {
            got,
            needed,
            reason,
        }) => {
            assert_eq!(needed, 3);
            assert!(got <= 2, "got {got}");
            assert_eq!(reason, QuorumFailureReason::OutboundScope);
        }
        other => panic!("expected an OutboundScope shortfall, got {other:?}"),
    }
    assert_eq!(st_out.hits(), 0);
    assert!(st_in.hits() <= 1);
}

// ---------------------------------------------------------------------------
// I2 / C-2: permanent refusal queues nothing; transient is bounded
// ---------------------------------------------------------------------------

#[tokio::test]
async fn permanent_refusal_queues_nothing_transient_failure_queues_once_9996() {
    let (_tmp, sink, path) = sqlite_sink().await;
    let (url_deny, st_deny) = spawn_peer(err_plan()).await;
    let (url_in, st_in) = spawn_peer(err_plan()).await;
    let cfg = config(
        vec![
            peer("peer-deny", &url_deny, PeerOutboundScope::Deny),
            peer("peer-in", &url_in, scope(SCOPE_IN)),
        ],
        3,
        2,
        Some(sink),
    );
    let tracker = sync::broadcast_store_quorum(&cfg, &memory("m-mixed", NS_IN))
        .await
        .expect("dispatch");
    // #10026 L1: assert the exact `QuorumError::QuorumNotMet` variant and
    // failure reason. `peer-in` IS in scope (so `scope_replicas == 2 == W`,
    // never `OutboundScope`), but its 500 response leaves `got == 1 < 2`,
    // yielding `Unreachable` once past the ack deadline.
    match tracker.finalise(Instant::now() + Duration::from_secs(60)) {
        Err(QuorumError::QuorumNotMet {
            got,
            needed,
            reason,
        }) => {
            assert_eq!(got, 1, "only local node acked");
            assert_eq!(needed, 2, "write quorum W=2");
            assert_eq!(
                reason,
                QuorumFailureReason::Unreachable,
                "in-scope peer failed transiently, not OutboundScope"
            );
        }
        other => panic!("expected QuorumNotMet(1/2, Unreachable), got {other:?}"),
    }
    assert_eq!(st_deny.hits(), 0);
    assert!(st_in.hits() >= 1);
    let rows = raw_rows(&path);
    assert_eq!(rows.len(), 1, "{rows:?}");
    assert_eq!(rows[0].memory_id, "m-mixed");
    assert_eq!(rows[0].peer_id, "peer-in");
    assert!(!rows[0].replayed);
}

/// Seed one pending row for `peer_id` carrying `mem`.
async fn seed(sink: &dyn FederationDlqSink, mem: &Memory, peer_id: &str) {
    sink.enqueue_push_failure(
        &mem.id,
        peer_id,
        &push_body(mem),
        "seeded transient failure",
    )
    .await
    .expect("seed DLQ row");
}

async fn transient_ceiling_cell(sink: Arc<dyn FederationDlqSink>, path: Option<&PathBuf>) {
    let id = format!("m-ceiling-{}", uuid::Uuid::new_v4());
    let peer_id = format!("peer-ceiling-{}", uuid::Uuid::new_v4());
    let (url, st) = spawn_peer(unparseable_plan()).await;
    let cfg = config(
        vec![peer(&peer_id, &url, scope(SCOPE_IN))],
        2,
        2,
        Some(sink.clone()),
    );
    seed(&*sink, &memory(&id, NS_IN), &peer_id).await;
    let before = sink.pending_dlq_count().await.expect("count");
    let max = usize::try_from(MAX_REPLAY_ATTEMPTS).expect("fits");
    for _ in 0..max {
        replay_once(&cfg, &*sink).await;
    }
    // The seed counts as attempt 1, so the row reached the ceiling one
    // replay early; every further tick sends nothing.
    let sent = st.hits();
    assert!(sent >= max - 1 && sent <= max, "sent {sent}");
    replay_once(&cfg, &*sink).await;
    assert_eq!(st.hits(), sent, "a row at the ceiling is never re-sent");
    let pending = sink.take_pending_dlq_rows(10_000).await.expect("take");
    assert!(
        pending.iter().all(|r| r.memory_id != id),
        "the row left the replay window"
    );
    assert_eq!(
        sink.pending_dlq_count().await.expect("count"),
        before,
        "the row is kept, never deleted, never counted as delivered"
    );
    if let Some(path) = path {
        let rows = raw_rows(path);
        let row = rows.iter().find(|r| r.memory_id == id).expect("row kept");
        assert!(row.attempt_count >= i64::from(MAX_REPLAY_ATTEMPTS));
        assert!(!row.replayed);
        assert!(
            row.last_error
                .contains(ai_memory::federation::sync::UNPARSEABLE_SUCCESS_BODY_REASON),
            "{}",
            row.last_error
        );
    }
}

#[tokio::test]
async fn unparseable_2xx_is_transient_and_bounded_by_the_ceiling_sqlite_9996() {
    let (_tmp, sink, path) = sqlite_sink().await;
    transient_ceiling_cell(sink, Some(&path)).await;
}

// ---------------------------------------------------------------------------
// C-3: pre-seeded out-of-scope row is quarantined, kept and re-drivable
// ---------------------------------------------------------------------------

async fn pre_seeded_out_of_scope_cell(sink: Arc<dyn FederationDlqSink>, path: Option<&PathBuf>) {
    let id = format!("m-preseed-{}", uuid::Uuid::new_v4());
    let peer_id = format!("peer-preseed-{}", uuid::Uuid::new_v4());
    let (url, st) = spawn_peer(ok_plan()).await;
    // A row queued before the scope narrowed (or by an older binary).
    seed(&*sink, &memory(&id, NS_OUT), &peer_id).await;
    let before = sink.pending_dlq_count().await.expect("count");

    let narrowed = config(
        vec![peer(&peer_id, &url, scope(SCOPE_IN))],
        2,
        2,
        Some(sink.clone()),
    );
    replay_once(&narrowed, &*sink).await;
    replay_once(&narrowed, &*sink).await;
    assert_eq!(st.hits(), 0, "an out-of-scope row is never sent");
    assert!(
        sink.take_pending_dlq_rows(10_000)
            .await
            .expect("take")
            .iter()
            .all(|r| r.memory_id != id),
        "the row is in the terminal state, out of the replay window"
    );
    assert_eq!(sink.pending_dlq_count().await.expect("count"), before);
    if let Some(path) = path {
        let rows = raw_rows(path);
        let row = rows.iter().find(|r| r.memory_id == id).expect("row kept");
        assert_eq!(row.last_error, quarantined_reason(REASON_NOTHING_IN_SCOPE));
        assert!(row.attempt_count >= i64::from(MAX_REPLAY_ATTEMPTS));
        assert!(!row.replayed);
    }

    // A restart with the scope still narrowed re-drives and re-quarantines.
    redrive_out_of_scope_once(&*sink).await;
    let redriven = sink.take_pending_dlq_rows(10_000).await.expect("take");
    let row = redriven
        .iter()
        .find(|r| r.memory_id == id)
        .expect("redrive returns the row to the window");
    assert_eq!(row.attempt_count, 0);
    assert_eq!(row.last_error, quarantined_reason(REASON_NOTHING_IN_SCOPE));
    replay_once(&narrowed, &*sink).await;
    assert_eq!(st.hits(), 0);

    // Widen the scope (a restart with the new env), redrive, replay: the
    // write made under deny is delivered (C-7 at the queue layer).
    let widened = config(
        vec![peer(&peer_id, &url, PeerOutboundScope::all_explicit())],
        2,
        2,
        Some(sink.clone()),
    );
    redrive_out_of_scope_once(&*sink).await;
    replay_once(&widened, &*sink).await;
    assert_eq!(st.hits(), 1, "the widened scope delivers the queued write");
    assert_eq!(st.bodies()[0]["memories"][0]["id"], id.as_str());
    assert_eq!(
        sink.pending_dlq_count().await.expect("count"),
        before - 1,
        "delivered rows leave the queue by replay, never by delete"
    );
    if let Some(path) = path {
        let rows = raw_rows(path);
        let row = rows.iter().find(|r| r.memory_id == id).expect("row kept");
        assert!(row.replayed);
    }
}

#[tokio::test]
async fn pre_seeded_out_of_scope_row_is_quarantined_kept_and_redriven_sqlite_9996() {
    let (_tmp, sink, path) = sqlite_sink().await;
    pre_seeded_out_of_scope_cell(sink, Some(&path)).await;
}

#[tokio::test]
async fn pre_seeded_row_for_unscoped_peer_names_the_no_scope_reason_9996() {
    let (_tmp, sink, path) = sqlite_sink().await;
    let (url, st) = spawn_peer(ok_plan()).await;
    seed(&*sink, &memory("m-noscope", NS_IN), "peer-noscope").await;
    let cfg = config(
        vec![peer("peer-noscope", &url, PeerOutboundScope::Deny)],
        2,
        2,
        Some(sink.clone()),
    );
    replay_once(&cfg, &*sink).await;
    assert_eq!(st.hits(), 0);
    let rows = raw_rows(&path);
    assert_eq!(rows.len(), 1);
    assert_eq!(
        rows[0].last_error,
        quarantined_reason(REASON_NO_OUTBOUND_SCOPE)
    );
    assert!(!rows[0].replayed);
}

/// I3 — a queued erasure expands only to the peers whose scope admits the
/// erased memory's namespace: the out-of-scope peer gets no queue row and
/// no request, the in-scope peer gets exactly one delete.
#[tokio::test]
async fn erasure_expands_only_to_peers_in_scope_9996() {
    use ai_memory::federation::erasure_outbox;
    let (_tmp, sink, path) = sqlite_sink().await;
    {
        let conn = ai_memory::storage::open(&path).expect("open sqlite");
        erasure_outbox::mark_federation_drainable(&conn, 2).expect("stamp drainable");
        assert!(erasure_outbox::enqueue_erasure(
            &conn,
            "m-erase",
            NS_IN,
            erasure_outbox::surfaces::CLI_DELETE,
        ));
    }
    let (url_in, st_in) = spawn_peer(ok_plan()).await;
    let (url_out, st_out) = spawn_peer(ok_plan()).await;
    let cfg = config(
        vec![
            peer("peer-in", &url_in, scope(SCOPE_IN)),
            peer("peer-out", &url_out, scope(SCOPE_OTHER)),
        ],
        3,
        2,
        Some(sink.clone()),
    );
    replay_once(&cfg, &*sink).await;
    let pending: Vec<String> = raw_rows(&path)
        .into_iter()
        .filter(|r| r.memory_id == "m-erase" && !r.replayed)
        .map(|r| r.peer_id)
        .collect();
    assert_eq!(pending, vec!["peer-in".to_string()]);
    replay_once(&cfg, &*sink).await;
    assert_eq!(st_in.hits(), 1, "the in-scope peer receives the delete");
    assert_eq!(st_out.hits(), 0, "the out-of-scope peer receives nothing");
    assert_eq!(
        st_in.bodies()[0]["deletions"],
        serde_json::json!(["m-erase"])
    );
}

#[test]
fn out_of_scope_like_prefix_is_the_permanent_tagged_cause_9996() {
    let prefix = out_of_scope_like_prefix();
    // Review #10026 L3: the stamp's `_` is escaped, so it matches only
    // itself; the one wildcard is the trailing unescaped `%`.
    assert!(prefix.ends_with("outbound\\_scope: %"), "{prefix}");
    let body = prefix.strip_suffix('%').expect("trailing wildcard");
    let mut chars = body.chars();
    while let Some(c) = chars.next() {
        match c {
            '\\' => assert!(
                matches!(chars.next(), Some('\\' | '%' | '_')),
                "a lone escape in {prefix}"
            ),
            '%' | '_' => panic!("an unescaped wildcard {c:?} in {prefix}"),
            _ => {}
        }
    }
    assert!(
        prefix.starts_with('['),
        "the class tag opens the column: {prefix}"
    );
}

// ---------------------------------------------------------------------------
// C-8: the inbound allowed_namespaces shape round-trips
// ---------------------------------------------------------------------------

#[test]
fn config_reuses_the_inbound_allowed_namespaces_shape_9996() {
    let inbound = ai_memory::federation::peer_attestation::PeerScope {
        allowed_sender_agent_ids: Vec::new(),
        allowed_namespaces: vec!["team/a/**".to_string(), "shared".to_string()],
    };
    let inbound_json = serde_json::to_value(&inbound).expect("serialise inbound");
    let entry = serde_json::json!({
        "allowed_namespaces": inbound_json["allowed_namespaces"].clone(),
    });
    let url = "https://peer-a.example:9077";
    let raw = serde_json::json!({ url: entry }).to_string();
    let map = outbound_scope::parse(&raw).expect("outbound parse");
    assert_eq!(map.len(), 1, "one entry per configured peer");
    let parsed = map.values().next().expect("the one entry");
    assert_eq!(parsed, &scope(&["team/a/**", "shared"]));
    // Same matcher on both sides, for every probe.
    for ns in [
        "team/a/x",
        "team/a/x/y",
        "shared",
        "team/b",
        "sharedx",
        "team",
    ] {
        let inbound_allows = inbound
            .allowed_namespaces
            .iter()
            .any(|p| ai_memory::federation::peer_attestation::namespace_allowed_test_glob(p, ns));
        assert_eq!(parsed.allows(ns), inbound_allows, "namespace {ns}");
    }
    // The inbound-only key is refused, not silently accepted.
    let with_sender = serde_json::json!({
        url: {"allowed_namespaces": ["x"], "allowed_sender_agent_ids": []}
    })
    .to_string();
    assert!(matches!(
        outbound_scope::parse(&with_sender),
        Err(outbound_scope::OutboundScopeConfigError::Malformed(_))
    ));
}

/// #10385 (review #10026 F1), through the public `parse_entries` the pull
/// index and boot share: each `peer_ids` refusal with its exact typed error,
/// and the values at the bound kept. Limits written out from the contract.
#[test]
fn peer_ids_bound_and_duplicate_refusals_are_exact_10385() {
    use outbound_scope::OutboundScopeConfigError::{BadPeerId, DuplicatePeerId};
    const AT_COUNT: usize = 16;
    const AT_BYTES: usize = 256;
    let url_a = "https://peer-a.example:9077";
    let url_b = "https://peer-b.example:9077";
    let shown = ai_memory::url_display::url_origin_and_path;
    let raw = |entries: &[(&str, Vec<String>)]| -> String {
        let map: serde_json::Map<String, serde_json::Value> = entries
            .iter()
            .map(|(u, ids)| {
                (
                    (*u).to_string(),
                    serde_json::json!({"allowed_namespaces": [NS_IN], "peer_ids": ids}),
                )
            })
            .collect();
        serde_json::Value::Object(map).to_string()
    };
    let n_ids = |n: usize| -> Vec<String> { (0..n).map(|i| format!("pull-{i}")).collect() };
    let one = |s: String| vec![s];

    let kept = [
        n_ids(AT_COUNT),
        one("p".repeat(AT_BYTES)),
        one("\u{e9}".repeat(AT_BYTES / 2)),
    ];
    for ids in kept {
        let map = outbound_scope::parse_entries(&raw(&[(url_a, ids.clone())])).expect("at bound");
        assert_eq!(map.values().next().expect("one entry").peer_ids, ids);
    }
    let refused = [
        (vec![(url_a, n_ids(AT_COUNT + 1))], BadPeerId(shown(url_a))),
        (vec![(url_a, one(String::new()))], BadPeerId(shown(url_a))),
        (
            vec![(url_a, one("p".repeat(AT_BYTES + 1)))],
            BadPeerId(shown(url_a)),
        ),
        (
            vec![(url_a, one("p".repeat(100_000)))],
            BadPeerId(shown(url_a)),
        ),
        (
            vec![(url_a, one("pull\u{0}x".to_string()))],
            BadPeerId(shown(url_a)),
        ),
        (
            vec![(url_a, one("pull\u{85}".to_string()))],
            BadPeerId(shown(url_a)),
        ),
        (
            vec![(url_a, vec!["x".into(), "x".into()])],
            DuplicatePeerId(shown(url_a)),
        ),
        (
            vec![(url_a, vec!["x".into(), "y".into(), "x".into()])],
            DuplicatePeerId(shown(url_a)),
        ),
        (
            vec![
                (url_a, one("x".into())),
                (url_b, vec!["y".into(), "x".into()]),
            ],
            DuplicatePeerId(shown(url_b)),
        ),
    ];
    for (entries, expected) in refused {
        let raw = raw(&entries);
        assert_eq!(
            outbound_scope::parse_entries(&raw).unwrap_err(),
            expected,
            "{}",
            raw.chars().take(120).collect::<String>()
        );
    }
}

// ---------------------------------------------------------------------------
// I3: one case per sibling outbound path
// ---------------------------------------------------------------------------

/// The in-scope peer acks, the out-of-scope peer must see zero requests.
async fn two_peers() -> (FederationConfig, PeerState, PeerState) {
    let (url_in, st_in) = spawn_peer(ok_plan()).await;
    let (url_out, st_out) = spawn_peer(ok_plan()).await;
    let cfg = config(
        vec![
            peer("peer-in", &url_in, scope(SCOPE_IN)),
            peer("peer-out", &url_out, scope(SCOPE_OTHER)),
        ],
        3,
        2,
        None,
    );
    (cfg, st_in, st_out)
}

/// One sibling case: the in-scope peer meets quorum, the other gets nothing.
macro_rules! sibling_case {
    ($name:ident, $cfg:ident => $call:expr) => {
        #[tokio::test]
        async fn $name() {
            let ($cfg, st_in, st_out) = two_peers().await;
            let tracker = $call.await.expect("dispatch");
            tracker
                .finalise(Instant::now())
                .expect("the in-scope peer meets quorum");
            assert_eq!(st_in.hits(), 1, "the in-scope peer gets the push");
            assert_eq!(st_out.hits(), 0, "the out-of-scope peer gets nothing");
        }
    };
}

/// One unresolved case: an id with no recorded namespace sends nothing.
macro_rules! unresolved_case {
    ($name:ident, $cfg:ident => $call:expr) => {
        #[tokio::test]
        async fn $name() {
            let ($cfg, st_in, st_out) = two_peers().await;
            let tracker = $call.await.expect("dispatch");
            assert_eq!(
                quorum_reason(tracker.finalise(Instant::now())),
                QuorumFailureReason::OutboundScope
            );
            assert_eq!(st_in.hits(), 0, "an unresolved id is not sent");
            assert_eq!(st_out.hits(), 0);
        }
    };
}

fn ns_of(id: &str) -> ItemNamespaces {
    ItemNamespaces::of(id, NS_IN)
}

fn link() -> ai_memory::models::MemoryLink {
    ai_memory::models::MemoryLink {
        source_id: "link-src".to_string(),
        target_id: "link-dst".to_string(),
        relation: MemoryLinkRelation::RelatedTo,
        created_at: "2026-11-23T00:00:00+00:00".to_string(),
        valid_from: None,
        valid_until: None,
        observed_by: None,
        signature: None,
        attest_level: None,
        source_cid: None,
        target_cid: None,
    }
}

fn link_namespaces() -> ItemNamespaces {
    let mut m = ItemNamespaces::new();
    m.insert("link-src", NS_IN);
    m.insert("link-dst", NS_IN);
    m
}

fn pending() -> ai_memory::models::PendingAction {
    ai_memory::models::PendingAction {
        id: "pending-1".to_string(),
        action_type: "store".to_string(),
        memory_id: None,
        namespace: NS_IN.to_string(),
        payload: serde_json::json!({}),
        requested_by: SENDER.to_string(),
        requested_at: "2026-11-23T00:00:00+00:00".to_string(),
        status: "pending".to_string(),
        decided_by: None,
        decided_at: None,
        approvals: Vec::new(),
    }
}

fn decision() -> ai_memory::models::PendingDecision {
    ai_memory::models::PendingDecision {
        id: "pending-1".to_string(),
        approved: true,
        decider: SENDER.to_string(),
    }
}

fn transition() -> sync::ActionTransitionOp {
    sync::ActionTransitionOp {
        action_id: "action-1".to_string(),
        from_state: ai_memory::models::action::ActionState::Pending,
        to_state: ai_memory::models::action::ActionState::Claimed,
        claimed_by: Some(SENDER.to_string()),
        vector_clock: serde_json::json!({}),
        updated_at: 1_700_000_000,
        signature: Vec::new(),
        signer_pubkey: Vec::new(),
        nonce: Vec::new(),
    }
}

fn checkpoint() -> ai_memory::models::Checkpoint {
    ai_memory::models::Checkpoint {
        id: "checkpoint-1".to_string(),
        namespace: "_epoch".to_string(),
        title: "epoch advance 7".to_string(),
        condition_type: ai_memory::models::ConditionType::EpochAdvance,
        condition: serde_json::Value::Null,
        state: ai_memory::models::CheckpointState::Resolved,
        created_by: SENDER.to_string(),
        resolved_by: Some(SENDER.to_string()),
        resolution: Some("deadbeef".to_string()),
        resolution_note: None,
        signature: Vec::new(),
        resolver_pubkey: Vec::new(),
        created_at: 1_700_000_000,
        deadline_at: None,
        resolved_at: Some(1_700_000_900),
        metadata: serde_json::Value::Null,
    }
}

fn signal() -> ai_memory::models::signal::Signal {
    ai_memory::models::signal::Signal {
        id: "signal-1".to_string(),
        namespace: NS_IN.to_string(),
        from_agent: SENDER.to_string(),
        to_agent: None,
        subject: "scope".to_string(),
        body: serde_json::json!({}),
        signal_type: ai_memory::models::signal::SignalType::Notify,
        in_reply_to: None,
        correlation_id: None,
        reference_ids: serde_json::json!([]),
        created_at: 1_700_000_000,
        expires_at: None,
        delivered_at: None,
        read_at: None,
        acknowledged_at: None,
        signature: Vec::new(),
        sender_pubkey: Vec::new(),
    }
}

fn meta() -> ai_memory::models::NamespaceMetaEntry {
    ai_memory::models::NamespaceMetaEntry {
        namespace: NS_IN.to_string(),
        standard_id: "std-1".to_string(),
        parent_namespace: None,
        updated_at: "2026-11-23T00:00:00+00:00".to_string(),
    }
}

sibling_case!(sibling_store_9996, cfg => sync::broadcast_store_quorum(&cfg, &memory("s-store", NS_IN)));
sibling_case!(sibling_store_with_embedding_9996, cfg =>
    sync::broadcast_store_quorum_with_embedding(&cfg, &memory("s-emb", NS_IN), None));
sibling_case!(sibling_delete_9996, cfg =>
    sync::broadcast_delete_quorum(&cfg, "s-del", &ns_of("s-del")));
sibling_case!(sibling_delete_batch_9996, cfg =>
sync::broadcast_delete_batch_quorum(&cfg, &["s-b1".to_string(), "s-b2".to_string()], &{
    let mut m = ns_of("s-b1");
    m.insert("s-b2", NS_IN);
    m
}));
sibling_case!(sibling_archive_9996, cfg =>
    sync::broadcast_archive_quorum(&cfg, "s-arc", &ns_of("s-arc")));
sibling_case!(sibling_restore_9996, cfg =>
    sync::broadcast_restore_quorum(&cfg, "s-res", &ns_of("s-res")));
sibling_case!(sibling_link_9996, cfg =>
    sync::broadcast_link_quorum(&cfg, &link(), &link_namespaces()));
sibling_case!(sibling_consolidate_9996, cfg =>
sync::broadcast_consolidate_quorum(
    &cfg,
    &memory("s-cons-new", NS_IN),
    &["s-cons-a".to_string()],
    &[memory("s-cons-a", NS_IN)],
    &[],
));
sibling_case!(sibling_pending_9996, cfg => sync::broadcast_pending_quorum(&cfg, &pending()));
sibling_case!(sibling_pending_decision_9996, cfg =>
    sync::broadcast_pending_decision_quorum(&cfg, &decision(), &ns_of("pending-1")));
sibling_case!(sibling_action_transition_9996, cfg =>
    sync::broadcast_action_transition_quorum(&cfg, &transition(), &ns_of("action-1")));
sibling_case!(sibling_checkpoint_resolution_9996, cfg =>
    sync::broadcast_checkpoint_resolution_quorum(&cfg, &checkpoint()));
sibling_case!(sibling_signal_create_9996, cfg =>
    sync::broadcast_signal_create_quorum(&cfg, &signal()));
sibling_case!(sibling_namespace_meta_9996, cfg =>
    sync::broadcast_namespace_meta_quorum(&cfg, &meta()));
sibling_case!(sibling_namespace_meta_clear_9996, cfg =>
    sync::broadcast_namespace_meta_clear_quorum(&cfg, &[NS_IN.to_string()]));

unresolved_case!(unresolved_delete_9996, cfg =>
    sync::broadcast_delete_quorum(&cfg, "u-del", &ItemNamespaces::new()));
unresolved_case!(unresolved_delete_batch_9996, cfg =>
    sync::broadcast_delete_batch_quorum(&cfg, &["u-b1".to_string()], &ItemNamespaces::new()));
unresolved_case!(unresolved_archive_9996, cfg =>
    sync::broadcast_archive_quorum(&cfg, "u-arc", &ItemNamespaces::new()));
unresolved_case!(unresolved_restore_9996, cfg =>
    sync::broadcast_restore_quorum(&cfg, "u-res", &ItemNamespaces::new()));
unresolved_case!(unresolved_link_9996, cfg =>
    sync::broadcast_link_quorum(&cfg, &link(), &ns_of("link-src")));
unresolved_case!(unresolved_pending_decision_9996, cfg =>
    sync::broadcast_pending_decision_quorum(&cfg, &decision(), &ItemNamespaces::new()));
unresolved_case!(unresolved_action_transition_9996, cfg =>
    sync::broadcast_action_transition_quorum(&cfg, &transition(), &ItemNamespaces::new()));
unresolved_case!(out_of_scope_store_9996, cfg =>
    sync::broadcast_store_quorum(&cfg, &memory("u-store", NS_OUT)));
unresolved_case!(out_of_scope_namespace_meta_clear_9996, cfg =>
    sync::broadcast_namespace_meta_clear_quorum(&cfg, &[NS_OUT.to_string()]));

#[tokio::test]
async fn consolidate_cuts_out_of_scope_sources_for_a_narrowed_peer_9996() {
    let (cfg, st_in, st_out) = two_peers().await;
    let tracker = sync::broadcast_consolidate_quorum(
        &cfg,
        &memory("c-new", NS_IN),
        &["c-in".to_string(), "c-out".to_string()],
        &[memory("c-in", NS_IN), memory("c-out", NS_OUT)],
        &[],
    )
    .await
    .expect("dispatch");
    tracker.finalise(Instant::now()).expect("quorum");
    assert_eq!(st_out.hits(), 0);
    let bodies = st_in.bodies();
    assert_eq!(bodies.len(), 1);
    let text = bodies[0].to_string();
    assert!(text.contains("c-in"), "{text}");
    assert!(
        !text.contains("c-out"),
        "an out-of-scope source leaks: {text}"
    );
}

#[tokio::test]
async fn bulk_catchup_push_sends_only_in_scope_rows_9996() {
    let (cfg, st_in, st_out) = two_peers().await;
    let errors =
        sync::bulk_catchup_push(&cfg, &[memory("k-in", NS_IN), memory("k-out", NS_OUT)]).await;
    assert!(errors.is_empty(), "{errors:?}");
    assert_eq!(st_out.hits(), 0);
    let bodies = st_in.bodies();
    assert_eq!(bodies.len(), 1);
    let ids: Vec<&str> = bodies[0]["memories"]
        .as_array()
        .expect("memories")
        .iter()
        .filter_map(|m| m["id"].as_str())
        .collect();
    assert_eq!(ids, vec!["k-in"]);
}

// ---------------------------------------------------------------------------
// Review #10026 C-F2: an erasure no configured peer admits is quarantined
// ---------------------------------------------------------------------------

/// One sentinel past the default replay batch, so a sentinel left pending
/// starves every row queued after it (`take` is `ORDER BY failed_at ASC`).
const SENTINEL_BACKLOG: usize = ai_memory::federation::push_dlq::DEFAULT_REPLAY_MAX_BATCH + 1;

/// Replay ticks the cell runs: the backlog drains in two at the fix.
const SENTINEL_TICKS: usize = 3;

/// `sentinel_ids` are queued erasures of `NS_OUT` memories, all older than
/// any row this cell seeds. Every configured peer refuses `NS_OUT`, so each
/// sentinel is quarantined (kept, re-drivable), never left pending to
/// starve the in-scope row behind it.
async fn erasure_sentinel_cell(
    sink: Arc<dyn FederationDlqSink>,
    path: Option<&PathBuf>,
    sentinel_ids: &[String],
) {
    let sentinel = ai_memory::federation::erasure_outbox::ALL_PEERS_SENTINEL_PEER_ID;
    let id_in = format!("m-starved-{}", uuid::Uuid::new_v4());
    let peer_deny = format!("peer-deny-{}", uuid::Uuid::new_v4());
    let peer_in = format!("peer-in-{}", uuid::Uuid::new_v4());
    let (url_deny, st_deny) = spawn_peer(ok_plan()).await;
    let (url_in, st_in) = spawn_peer(ok_plan()).await;
    let cfg = config(
        vec![
            peer(&peer_deny, &url_deny, PeerOutboundScope::Deny),
            peer(&peer_in, &url_in, scope(SCOPE_IN)),
        ],
        3,
        2,
        Some(sink.clone()),
    );
    seed(&*sink, &memory(&id_in, NS_IN), &peer_in).await;
    let before = sink.pending_dlq_count().await.expect("count");
    for _ in 0..SENTINEL_TICKS {
        replay_once(&cfg, &*sink).await;
    }
    assert_eq!(
        st_in.hits(),
        1,
        "the in-scope row behind the backlog is sent"
    );
    assert_eq!(st_in.bodies()[0]["memories"][0]["id"], id_in.as_str());
    assert_eq!(st_deny.hits(), 0, "the deny peer receives nothing");
    let window = sink.take_pending_dlq_rows(100_000).await.expect("take");
    assert!(
        window
            .iter()
            .all(|r| !(r.peer_id == sentinel && sentinel_ids.contains(&r.memory_id))),
        "every refused erasure left the replay window"
    );
    assert_eq!(
        sink.pending_dlq_count().await.expect("count"),
        before - 1,
        "quarantined erasures are kept; only the delivered row left the queue"
    );
    if let Some(path) = path {
        let rows = raw_rows(path);
        let sentinels: Vec<&RawRow> = rows.iter().filter(|r| r.peer_id == sentinel).collect();
        assert_eq!(sentinels.len(), sentinel_ids.len(), "every erasure is kept");
        for row in sentinels {
            assert!(
                row.attempt_count >= i64::from(MAX_REPLAY_ATTEMPTS),
                "{row:?}"
            );
            assert_eq!(row.last_error, quarantined_reason(REASON_NOTHING_IN_SCOPE));
            assert!(!row.replayed, "{row:?}");
        }
        assert!(
            rows.iter()
                .all(|r| (r.peer_id != peer_deny && r.peer_id != peer_in) || r.memory_id == id_in),
            "no erasure expanded to a peer that refuses it"
        );
    }
}

#[tokio::test]
async fn erasure_sentinels_with_no_peer_in_scope_are_quarantined_sqlite_9996() {
    use ai_memory::federation::erasure_outbox::{self, ErasedMemory};
    let (_tmp, sink, path) = sqlite_sink().await;
    let ids: Vec<String> = (0..SENTINEL_BACKLOG)
        .map(|i| format!("m-erase-out-{i}"))
        .collect();
    {
        let conn = ai_memory::storage::open(&path).expect("open sqlite");
        erasure_outbox::mark_federation_drainable(&conn, 2).expect("stamp drainable");
        let erased: Vec<ErasedMemory> = ids
            .iter()
            .map(|id| ErasedMemory {
                id: id.clone(),
                namespace: NS_OUT.to_string(),
            })
            .collect();
        assert_eq!(
            erasure_outbox::enqueue_erasures(&conn, &erased, erasure_outbox::surfaces::CLI_DELETE),
            SENTINEL_BACKLOG
        );
    }
    erasure_sentinel_cell(sink, Some(&path), &ids).await;
}

// ---------------------------------------------------------------------------
// Review #10026 C-F3: the per-peer cap exempts deletions, counts refusals
// ---------------------------------------------------------------------------

#[tokio::test]
async fn per_peer_cap_exempts_deletions_and_counts_refusals_9996() {
    let (_tmp, sink, path) = sqlite_sink().await;
    let peer_id = format!("peer-capped-{}", uuid::Uuid::new_v4());
    {
        let mut conn = rusqlite::Connection::open(&path).expect("open sqlite for seeding");
        let tx = conn.transaction().expect("begin");
        {
            let mut stmt = tx
                .prepare(
                    "INSERT INTO federation_push_dlq \
                     (memory_id, peer_id, payload_json, attempt_count, last_error, failed_at) \
                     VALUES (?1, ?2, '{}', 1, 'seeded', '2026-01-01T00:00:00+00:00')",
                )
                .expect("prepare");
            for i in 0..MAX_PENDING_DLQ_ROWS_PER_PEER {
                stmt.execute(rusqlite::params![format!("m-cap-{i}"), peer_id])
                    .expect("seed row");
            }
        }
        tx.commit().expect("commit");
    }
    let outcomes = per_peer_cap_cell(&*sink, &peer_id).await;

    let conn =
        rusqlite::Connection::open_with_flags(&path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
            .expect("open sqlite read-only");
    for (memory_id, exempt) in outcomes {
        let n: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM federation_push_dlq \
                 WHERE memory_id = ?1 AND peer_id = ?2 AND replayed_at IS NULL",
                rusqlite::params![memory_id, peer_id],
                |r| r.get(0),
            )
            .expect("count");
        assert_eq!(n, i64::from(exempt), "{memory_id}: queued iff exempt");
    }
}

/// #10385 (review #10026 F2): the payloads enqueued for a peer already at
/// the cap, and whether each is exempt (queued) or refused. Written out from
/// the contract (a deletion is a non-empty `deletions` array), not computed
/// by the predicate under test.
fn cap_payload_rows(run: &str) -> Vec<(String, serde_json::Value, bool)> {
    let del = format!("m-cap-del-{run}");
    let del_two = format!("m-cap-del2-{run}");
    let empty = format!("m-cap-empty-del-{run}");
    let not_array = format!("m-cap-str-del-{run}");
    let write = memory(&format!("m-cap-write-{run}"), NS_IN);
    vec![
        (
            del.clone(),
            serde_json::json!({"memories": [], "deletions": [del], "dry_run": false}),
            true,
        ),
        (
            del_two.clone(),
            serde_json::json!({"memories": [], "deletions": [del_two, "m-other"], "dry_run": false}),
            true,
        ),
        (
            empty,
            serde_json::json!({"memories": [], "deletions": [], "dry_run": false}),
            false,
        ),
        (
            not_array.clone(),
            serde_json::json!({"memories": [], "deletions": not_array, "dry_run": false}),
            false,
        ),
        (write.id.clone(), push_body(&write), false),
        // A write for a pair already pending coalesces onto its row (the
        // `OR EXISTS` arm): never refused, never counted. Both backends seed
        // `CAP_SEEDED_PAIR`.
        (
            CAP_SEEDED_PAIR.to_owned(),
            push_body(&memory(CAP_SEEDED_PAIR, NS_IN)),
            true,
        ),
    ]
}

/// A memory id both backends' cap seeds hold (SQLite seeds `m-cap-0..`,
/// PostgreSQL `m-cap-1..`).
const CAP_SEEDED_PAIR: &str = "m-cap-1";

/// Enqueue every [`cap_payload_rows`] payload for `peer_id` (already holding
/// `MAX_PENDING_DLQ_ROWS_PER_PEER` pending rows): each refusal carries the
/// exact cap reason and moves the peer's refusal counter by exactly one, an
/// exempt deletion never moves it. Returns each memory id and whether it
/// must be queued, for the backend's row count.
async fn per_peer_cap_cell(sink: &dyn FederationDlqSink, peer_id: &str) -> Vec<(String, bool)> {
    let run = uuid::Uuid::new_v4().to_string();
    let before = push_dlq_cap::cap_refusals_for(peer_id);
    let mut refused = 0u64;
    let mut out = Vec::new();
    for (memory_id, body, exempt) in cap_payload_rows(&run) {
        let got = sink
            .enqueue_push_failure(&memory_id, peer_id, &body, "seeded transient failure")
            .await;
        if exempt {
            got.unwrap_or_else(|e| panic!("{memory_id}: this payload is exempt from the cap: {e}"));
        } else {
            assert_eq!(
                got.expect_err("a non-delete past the cap is refused"),
                format!("{REASON_DLQ_PEER_CAP} ({MAX_PENDING_DLQ_ROWS_PER_PEER})"),
                "{memory_id}"
            );
            refused += 1;
        }
        assert_eq!(
            push_dlq_cap::cap_refusals_for(peer_id),
            before + refused,
            "{memory_id}: each refusal, and only a refusal, is counted for its peer"
        );
        out.push((memory_id, exempt));
    }
    assert_eq!(refused, 3, "three of the six payloads are refused");
    out
}

// ---------------------------------------------------------------------------
// Review #10026 L1: a 2xx that skipped the item is no ack
// ---------------------------------------------------------------------------

#[tokio::test]
async fn skipped_2xx_and_400_ack_once_row_pending_9996() {
    let (_tmp, sink, path) = sqlite_sink().await;
    let (url_skip, st_skip) = spawn_peer(|_| (200, "{\"skipped\":1}".to_string())).await;
    let (url_bad, st_bad) = spawn_peer(|_| (400, "{\"error\":\"bad\"}".to_string())).await;
    let cfg = config(
        vec![
            peer("peer-skip", &url_skip, scope(SCOPE_IN)),
            peer("peer-bad", &url_bad, scope(SCOPE_IN)),
        ],
        3,
        3,
        Some(sink),
    );
    let tracker = sync::broadcast_store_quorum(&cfg, &memory("m-skip", NS_IN))
        .await
        .expect("dispatch");
    assert!(
        tracker.acked_peer_ids().is_empty(),
        "neither a skipped 2xx nor a 400 acks: {:?}",
        tracker.acked_peer_ids()
    );
    match tracker.finalise(Instant::now()) {
        Err(QuorumError::QuorumNotMet { got, needed, .. }) => {
            assert_eq!((got, needed), (1, 3), "only the local commit counts");
        }
        other => panic!("expected QuorumNotMet, got {other:?}"),
    }
    assert!(st_skip.hits() >= 1);
    assert!(st_bad.hits() >= 1);
    let rows = raw_rows(&path);
    let skipped = rows
        .iter()
        .find(|r| r.memory_id == "m-skip" && r.peer_id == "peer-skip")
        .expect("the skipped peer's row is queued");
    assert!(!skipped.replayed, "{skipped:?}");
    assert!(
        skipped.attempt_count < i64::from(MAX_REPLAY_ATTEMPTS),
        "the row is in the replay window: {skipped:?}"
    );
}

// ---------------------------------------------------------------------------
// Review #10026 L3: the redrive LIKE matches the stamp literally
// ---------------------------------------------------------------------------

#[tokio::test]
async fn underscore_stamp_is_not_redriven_9996() {
    let (_tmp, sink, _path) = sqlite_sink().await;
    underscore_stamp_cell(sink).await;
}

/// A quarantine stamp that differs from the scope cause only where the
/// cause has `_` must not match the redrive pattern (`_` is literal).
async fn underscore_stamp_cell(sink: Arc<dyn FederationDlqSink>) {
    let id = format!("m-underscore-{}", uuid::Uuid::new_v4());
    let peer_id = format!("peer-underscore-{}", uuid::Uuid::new_v4());
    seed(&*sink, &memory(&id, NS_IN), &peer_id).await;
    let row = sink
        .take_pending_dlq_rows(100_000)
        .await
        .expect("take")
        .into_iter()
        .find(|r| r.memory_id == id)
        .expect("seeded row");
    let real = quarantined_reason(REASON_NOTHING_IN_SCOPE);
    let stamp = real.replace("outbound_scope", "outboundXscope");
    assert_ne!(stamp, real, "the stamp differs only at the `_`");
    sink.quarantine_dlq_row(row.id, &stamp)
        .await
        .expect("quarantine");
    redrive_out_of_scope_once(&*sink).await;
    assert!(
        sink.take_pending_dlq_rows(100_000)
            .await
            .expect("take")
            .iter()
            .all(|r| r.memory_id != id),
        "a stamp that is not the scope cause stays quarantined"
    );
}

// ---------------------------------------------------------------------------
// PostgreSQL cells (same assertions through the trait)
// ---------------------------------------------------------------------------

#[cfg(feature = "sal-postgres")]
#[tokio::test]
async fn erasure_sentinels_with_no_peer_in_scope_are_quarantined_postgres_9996() {
    let Some((_scratch, sink)) = pg_sink().await else {
        return;
    };
    let sentinel = ai_memory::federation::erasure_outbox::ALL_PEERS_SENTINEL_PEER_ID;
    let run = uuid::Uuid::new_v4();
    let ids: Vec<String> = (0..SENTINEL_BACKLOG)
        .map(|i| format!("m-erase-out-{run}-{i}"))
        .collect();
    for id in &ids {
        let mut body = serde_json::json!({"memories": [], "deletions": [id], "dry_run": false});
        ItemNamespaces::of(id, NS_OUT).annotate(&mut body);
        sink.enqueue_push_failure(id, sentinel, &body, "queued erasure")
            .await
            .expect("queue erasure sentinel");
    }
    erasure_sentinel_cell(sink, None, &ids).await;
}

#[cfg(feature = "sal-postgres")]
#[tokio::test]
async fn underscore_stamp_is_not_redriven_postgres_9996() {
    let Some((_scratch, sink)) = pg_sink().await else {
        return;
    };
    underscore_stamp_cell(sink).await;
}

#[cfg(feature = "sal-postgres")]
#[path = "common/pg_barrier.rs"]
mod pg_barrier;

/// Prefix of the per-cell scratch databases (swept by `ScratchDb::create`).
#[cfg(feature = "sal-postgres")]
const PG_SCRATCH_PREFIX: &str = "ai_memory_9996dlq";

/// A DLQ sink on a FRESH scratch database, one per cell. The replay take is
/// `ORDER BY failed_at ASC LIMIT batch` and the redrive is table-wide, so a
/// cell sharing a database with an earlier cell (the 2049-row erasure
/// backlog) or an earlier run would see that backlog fill its window. The
/// guard drops the database when the cell ends, including on a panic.
#[cfg(feature = "sal-postgres")]
async fn pg_sink() -> Option<(pg_barrier::ScratchDb, Arc<dyn FederationDlqSink>)> {
    use ai_memory::federation::push_dlq::PostgresDlqSink;
    use ai_memory::store::postgres::PostgresStore;
    let Ok(url) = std::env::var("AI_MEMORY_TEST_POSTGRES_URL") else {
        eprintln!("test skipped: AI_MEMORY_TEST_POSTGRES_URL not set");
        return None;
    };
    let scratch = pg_barrier::ScratchDb::create(&url, PG_SCRATCH_PREFIX)
        .await
        .expect("AI_MEMORY_TEST_POSTGRES_URL is set, so the scratch database must be created");
    let store = PostgresStore::connect(&scratch.url())
        .await
        .expect("the scratch database must connect");
    Some((scratch, Arc::new(PostgresDlqSink::new(Arc::new(store)))))
}

/// #10385 (review #10026 F2): the PostgreSQL arm of the per-peer cap, the
/// delete exemption (`OR $6`) and the refusal counter, with the SQLite
/// cell's exact assertions.
#[cfg(feature = "sal-postgres")]
#[tokio::test]
async fn per_peer_cap_exempts_deletions_and_counts_refusals_postgres_9996() {
    use ai_memory::federation::push_dlq::PostgresDlqSink;
    use ai_memory::store::postgres::PostgresStore;
    let Ok(url) = std::env::var("AI_MEMORY_TEST_POSTGRES_URL") else {
        eprintln!("test skipped: AI_MEMORY_TEST_POSTGRES_URL not set");
        return;
    };
    let scratch = pg_barrier::ScratchDb::create(&url, PG_SCRATCH_PREFIX)
        .await
        .expect("AI_MEMORY_TEST_POSTGRES_URL is set, so the scratch database must be created");
    let store = Arc::new(
        PostgresStore::connect(&scratch.url())
            .await
            .expect("the scratch database must connect"),
    );
    let sink = PostgresDlqSink::new(Arc::clone(&store));
    let peer_id = format!("peer-capped-{}", uuid::Uuid::new_v4());
    let seeded = sqlx::query(
        "INSERT INTO federation_push_dlq \
         (memory_id, peer_id, payload_json, attempt_count, last_error) \
         SELECT 'm-cap-' || g, $1, '{}'::jsonb, 1, 'seeded' \
         FROM generate_series(1, $2) AS g",
    )
    .bind(&peer_id)
    .bind(MAX_PENDING_DLQ_ROWS_PER_PEER)
    .execute(store.pool())
    .await
    .expect("seed the peer to the cap");
    assert_eq!(
        i64::try_from(seeded.rows_affected()).expect("row count fits i64"),
        MAX_PENDING_DLQ_ROWS_PER_PEER
    );

    let outcomes = per_peer_cap_cell(&sink, &peer_id).await;

    for (memory_id, exempt) in outcomes {
        let n: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM federation_push_dlq \
             WHERE memory_id = $1 AND peer_id = $2 AND replayed_at IS NULL",
        )
        .bind(&memory_id)
        .bind(&peer_id)
        .fetch_one(store.pool())
        .await
        .expect("count");
        assert_eq!(n, i64::from(exempt), "{memory_id}: queued iff exempt");
    }
}

#[cfg(feature = "sal-postgres")]
#[tokio::test]
async fn pre_seeded_out_of_scope_row_is_quarantined_kept_and_redriven_postgres_9996() {
    let Some((_scratch, sink)) = pg_sink().await else {
        return;
    };
    pre_seeded_out_of_scope_cell(sink, None).await;
}

#[cfg(feature = "sal-postgres")]
#[tokio::test]
async fn unparseable_2xx_is_transient_and_bounded_by_the_ceiling_postgres_9996() {
    let Some((_scratch, sink)) = pg_sink().await else {
        return;
    };
    transient_ceiling_cell(sink, None).await;
}
