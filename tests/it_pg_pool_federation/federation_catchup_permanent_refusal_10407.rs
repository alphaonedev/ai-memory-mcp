// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! #10407 — federation catch-up must advance past permanent apply refusals
//! (such as `StoreError::IntegrityFailed` from an out-of-range write clock)
//! while continuing to hold the cursor for transient apply errors (such as
//! `StoreError::Stopped` / `BackendUnavailable`).

#[allow(unused_imports)]
use crate::common;
//
#[allow(unused_imports)]
use crate::key_dir_sandbox;

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use ai_memory::federation::{FederationConfig, PeerEndpoint, PullOutcome, RefusalReason};
use ai_memory::replication::QuorumPolicy;
use axum::Router;
use axum::extract::{Query, State};
use axum::routing::{get, post};
use chrono::{SecondsFormat, Utc};
use tokio::net::TcpListener;
use tokio::sync::Mutex;

const LOCAL_ID: &str = "ai:receiver-10407";
const PEER_ID: &str = "peer-10407";
const TEST_NS_10407: &str = "fed-10407";
const PEER_SCOPE_JSON: &str = r#"{"peer-10407":{"allowed_namespaces":["fed-10407"]}}"#;
/// Page size smaller than the number of rows so catch-up MUST advance across
/// multiple pages to reach the later good rows.
const SMALL_PAGE: usize = 2;
/// Valid RFC 3339 whose UTC instant is `-0001-12-31T22:00:00Z` (outside
/// `0000..=9999`), admitted by `PullCursorTracker` and permanently refused
/// by `WriteClock::from_caller` (`StoreError::IntegrityFailed`).
const OUT_OF_RANGE_PAST_TS: &str = "0000-01-01T00:00:00+02:00";
/// Valid RFC 3339 whose UTC instant is `10000-01-01T01:59:59Z` (outside
/// `0000..=9999`); placed in `created_at` with a normal `updated_at` so it
/// passes `PullCursorTracker::admit` and `validate_memory`, then fails
/// `WriteClock::from_caller` permanently in `apply_remote_memory_outcome`.
const OUT_OF_RANGE_FUTURE_TS: &str = "9999-12-31T23:59:59-02:00";

#[derive(Clone, Debug)]
struct PeerRow {
    id: String,
    created_at: String,
    updated_at: String,
}

#[derive(Default)]
struct PeerData {
    rows: Vec<PeerRow>,
    page: usize,
}

type PeerState = Arc<Mutex<PeerData>>;

#[derive(serde::Deserialize)]
struct SinceQuery {
    since: Option<String>,
    limit: Option<usize>,
}

async fn handle_sync_since(
    State(state): State<PeerState>,
    Query(q): Query<SinceQuery>,
) -> axum::Json<serde_json::Value> {
    let data = state.lock().await;
    let limit = q.limit.unwrap_or(data.page).min(data.page).max(1);
    let mut eligible: Vec<PeerRow> = data
        .rows
        .iter()
        .filter(|r| q.since.as_deref().is_none_or(|s| r.updated_at.as_str() > s))
        .cloned()
        .collect();
    eligible.sort_by(|a, b| a.updated_at.cmp(&b.updated_at).then(a.id.cmp(&b.id)));
    let page: Vec<PeerRow> = eligible.into_iter().take(limit).collect();
    let next_since = page.last().map(|r| r.updated_at.clone());
    let memories: Vec<serde_json::Value> = page
        .iter()
        .map(|r| {
            serde_json::json!({
                "id": r.id,
                "tier": "long",
                "namespace": TEST_NS_10407,
                "title": format!("title-{}", r.id),
                "content": format!("body for {}", r.id),
                "tags": [],
                "priority": 5,
                "confidence": 1.0,
                "source": "api",
                "metadata": {},
                "access_count": 0,
                "created_at": r.created_at,
                "updated_at": r.updated_at,
            })
        })
        .collect();
    axum::Json(serde_json::json!({
        "count": memories.len(),
        "limit": limit,
        "next_since": next_since,
        "memories": memories,
    }))
}

async fn handle_sync_push() -> axum::Json<serde_json::Value> {
    axum::Json(serde_json::json!({ "accepted": 0 }))
}

async fn spawn_peer(state: PeerState) -> String {
    let app = Router::new()
        .route("/api/v1/sync/since", get(handle_sync_since))
        .route("/api/v1/sync/push", post(handle_sync_push))
        .with_state(state);
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind peer");
    let addr = listener.local_addr().expect("peer addr");
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    format!("http://{addr}")
}

fn scratch_root() -> PathBuf {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join(".local-runs/test-10407");
    std::fs::create_dir_all(&root).expect("create scratch root");
    root
}

#[derive(Clone, Copy, Debug)]
enum Loop {
    CatchupSqlite,
    #[cfg(feature = "sal")]
    CatchupStoreSqlite,
    #[cfg(feature = "sal-postgres")]
    CatchupStorePostgres,
    SyncCycle,
}

struct Receiver {
    db: ai_memory::handlers::Db,
    db_path: PathBuf,
    #[cfg(feature = "sal")]
    store: Option<Arc<dyn ai_memory::store::MemoryStore>>,
    _dir: tempfile::TempDir,
    #[cfg(feature = "sal-postgres")]
    _scratch: Option<common::pg_barrier::ScratchDb>,
}

fn open_db(path: &Path) -> ai_memory::handlers::Db {
    let conn = ai_memory::db::open(path).expect("open receiver db");
    Arc::new(Mutex::new((
        conn,
        path.to_path_buf(),
        ai_memory::config::ResolvedTtl::default(),
        true,
    )))
}

#[cfg_attr(not(feature = "sal-postgres"), allow(clippy::unused_async))]
async fn receiver(lp: Loop) -> Option<Receiver> {
    let dir = tempfile::tempdir_in(scratch_root()).expect("tempdir");
    let db_path = dir.path().join("rx-10407.db");
    let db = open_db(&db_path);
    #[cfg(feature = "sal-postgres")]
    let mut scratch = None;
    #[cfg(feature = "sal")]
    let store: Option<Arc<dyn ai_memory::store::MemoryStore>> = match lp {
        Loop::CatchupSqlite | Loop::SyncCycle => None,
        Loop::CatchupStoreSqlite => {
            let s = ai_memory::store::sqlite::SqliteStore::open(dir.path().join("store-10407.db"))
                .expect("open SqliteStore");
            Some(Arc::new(s))
        }
        #[cfg(feature = "sal-postgres")]
        Loop::CatchupStorePostgres => {
            let Some(url) = common::postgres_url() else {
                let fail_closed = std::env::var("CI").is_ok_and(|v| !v.is_empty())
                    || std::env::var("AI_MEMORY_TEST_PG_ISOLATE").is_ok_and(|v| !v.is_empty())
                    || std::env::var("AI_MEMORY_TEST_POSTGRES_REQUIRE")
                        .is_ok_and(|v| !v.is_empty());
                assert!(
                    !fail_closed,
                    "federation_catchup_permanent_refusal_10407: AI_MEMORY_TEST_POSTGRES_URL must be set in CI/strict mode"
                );
                eprintln!("skip: AI_MEMORY_TEST_POSTGRES_URL unset (postgres cell)");
                return None;
            };
            let db = common::pg_barrier::ScratchDb::create(&url, "hc10407_perm")
                .await
                .expect("create scratch database");
            let pg = ai_memory::store::postgres::PostgresStore::connect(&db.url())
                .await
                .expect("connect scratch database");
            scratch = Some(db);
            Some(Arc::new(pg))
        }
    };
    #[cfg(not(feature = "sal"))]
    let _ = lp;
    Some(Receiver {
        db,
        db_path,
        #[cfg(feature = "sal")]
        store,
        _dir: dir,
        #[cfg(feature = "sal-postgres")]
        _scratch: scratch,
    })
}

fn fed_config(peer_url: &str) -> FederationConfig {
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(5))
        .build()
        .expect("client");
    FederationConfig {
        policy: QuorumPolicy::new(2, 1, Duration::from_secs(2), Duration::from_secs(30))
            .expect("policy"),
        peers: vec![PeerEndpoint {
            id: PEER_ID.to_string(),
            sync_push_url: format!("{peer_url}/api/v1/sync/push"),
            outbound_scope: ai_memory::federation::outbound_scope::PeerOutboundScope::all_explicit(
            ),
        }],
        client,
        sender_agent_id: LOCAL_ID.to_string(),
        api_key: None,
        signing_key: None,
        dlq_sink: None,
    }
}

fn single(mut outcomes: Vec<(String, PullOutcome)>) -> PullOutcome {
    assert_eq!(outcomes.len(), 1, "one configured peer, one outcome");
    outcomes.remove(0).1
}

async fn one_pass(lp: Loop, rx: &Receiver, peer_url: &str) -> PullOutcome {
    match lp {
        Loop::CatchupSqlite => single(
            ai_memory::federation::catchup_pass_for_tests(&fed_config(peer_url), &rx.db).await,
        ),
        #[cfg(feature = "sal")]
        Loop::CatchupStoreSqlite => single(
            ai_memory::federation::catchup_pass_with_store_for_tests(
                &fed_config(peer_url),
                &rx.db,
                rx.store.as_ref().expect("store"),
            )
            .await,
        ),
        #[cfg(feature = "sal-postgres")]
        Loop::CatchupStorePostgres => single(
            ai_memory::federation::catchup_pass_with_store_for_tests(
                &fed_config(peer_url),
                &rx.db,
                rx.store.as_ref().expect("store"),
            )
            .await,
        ),
        Loop::SyncCycle => {
            let client = reqwest::Client::builder()
                .timeout(Duration::from_secs(5))
                .build()
                .expect("client");
            ai_memory::daemon_runtime::sync_cycle_once_reporting(
                &client,
                &rx.db_path,
                LOCAL_ID,
                peer_url,
                None,
                SMALL_PAGE,
                &ai_memory::federation::outbound_scope::PeerOutboundScope::all_explicit(),
            )
            .await
            .expect("sync cycle")
        }
    }
}

async fn stored_ids(rx: &Receiver) -> BTreeSet<String> {
    #[cfg(feature = "sal")]
    if let Some(store) = rx.store.as_ref() {
        let mut ctx = ai_memory::store::CallerContext::for_agent(LOCAL_ID);
        ctx.bypass_visibility = true;
        let mut filter = ai_memory::store::Filter::default();
        filter.namespace = Some(TEST_NS_10407.to_string());
        filter.limit = 100;
        return store
            .list(&ctx, &filter)
            .await
            .expect("list store")
            .into_iter()
            .map(|m| m.id)
            .collect();
    }
    let lock = rx.db.lock().await;
    let mut stmt = lock
        .0
        .prepare("SELECT id FROM memories WHERE namespace = ?1")
        .expect("prepare");
    stmt.query_map([TEST_NS_10407], |r| r.get::<_, String>(0))
        .expect("query")
        .map(|r| r.expect("row"))
        .collect()
}

fn cursor(rx: &Receiver) -> Option<String> {
    let conn = ai_memory::db::open(&rx.db_path).expect("open db for cursor");
    let clock = ai_memory::db::sync_state_load(&conn, LOCAL_ID).expect("sync_state_load");
    clock.entries.into_values().next()
}

fn ts_ago(secs: i64) -> String {
    (Utc::now() - chrono::Duration::seconds(secs)).to_rfc3339_opts(SecondsFormat::Secs, true)
}

async fn run_permanent_refusal_multipage(lp: Loop) {
    let _sandbox = key_dir_sandbox::pin();
    // #10651 (G-04): opt out of write-sig enforcement alongside peer-scope in a
    // single batch guard so synthetic unsigned peer fixtures isolate permanent-apply
    // vs transient deferral without self-deadlocking `ENV_LOCK`.
    let _env = common::MultiEnvVarGuard::apply(&[
        (
            ai_memory::federation::peer_attestation::PEER_ATTESTATION_ENV,
            Some(PEER_SCOPE_JSON),
        ),
        ("AI_MEMORY_FED_REQUIRE_WRITE_SIG", Some("0")),
    ]);
    let Some(rx) = receiver(lp).await else {
        return;
    };

    // 2 permanently refused rows (one with out-of-range updated_at, one with
    // out-of-range created_at) followed by 5 good rows across >1 page
    // (SMALL_PAGE = 2 -> 4 pages total).
    let good_ts: Vec<String> = (0..5).map(|i| ts_ago(100 - i * 10)).collect();
    let bad_created_ts = ts_ago(110);
    let rows = vec![
        PeerRow {
            id: "bad-updated-clock-10407".into(),
            created_at: ts_ago(120),
            updated_at: OUT_OF_RANGE_PAST_TS.into(),
        },
        PeerRow {
            id: "bad-created-clock-10407".into(),
            created_at: OUT_OF_RANGE_FUTURE_TS.into(),
            updated_at: bad_created_ts,
        },
        PeerRow {
            id: "good-1-10407".into(),
            created_at: good_ts[0].clone(),
            updated_at: good_ts[0].clone(),
        },
        PeerRow {
            id: "good-2-10407".into(),
            created_at: good_ts[1].clone(),
            updated_at: good_ts[1].clone(),
        },
        PeerRow {
            id: "good-3-10407".into(),
            created_at: good_ts[2].clone(),
            updated_at: good_ts[2].clone(),
        },
        PeerRow {
            id: "good-4-10407".into(),
            created_at: good_ts[3].clone(),
            updated_at: good_ts[3].clone(),
        },
        PeerRow {
            id: "good-5-10407".into(),
            created_at: good_ts[4].clone(),
            updated_at: good_ts[4].clone(),
        },
    ];
    let state: PeerState = Arc::new(Mutex::new(PeerData {
        rows,
        page: SMALL_PAGE,
    }));
    let peer_url = spawn_peer(state).await;

    let mut all_refused: Vec<(String, RefusalReason)> = Vec::new();
    let mut last = PullOutcome::default();
    for _ in 0..8 {
        last = one_pass(lp, &rx, &peer_url).await;
        assert_eq!(
            last.deferred, 0,
            "{lp:?}: permanent apply refusal must not defer ({last:?})"
        );
        all_refused.extend(last.refused.iter().map(|r| (r.memory_id.clone(), r.reason)));
    }

    let got = stored_ids(&rx).await;
    let want: BTreeSet<String> = [
        "good-1-10407",
        "good-2-10407",
        "good-3-10407",
        "good-4-10407",
        "good-5-10407",
    ]
    .into_iter()
    .map(String::from)
    .collect();
    assert_eq!(
        got, want,
        "{lp:?}: every good row across all pages must be applied and refused rows never stored"
    );

    let got_refused: BTreeSet<(String, RefusalReason)> = all_refused.iter().cloned().collect();
    let want_refused: BTreeSet<(String, RefusalReason)> = [
        (
            "bad-updated-clock-10407".into(),
            RefusalReason::PermanentApply,
        ),
        (
            "bad-created-clock-10407".into(),
            RefusalReason::PermanentApply,
        ),
    ]
    .into_iter()
    .collect();
    assert_eq!(
        got_refused, want_refused,
        "{lp:?}: both permanently refused rows must be recorded with RefusalReason::PermanentApply"
    );

    let persisted = cursor(&rx).expect("cursor must advance");
    assert_eq!(
        persisted, good_ts[4],
        "{lp:?}: watermark must advance all the way to the newest good row"
    );
    assert!(
        last.refused.is_empty() && last.is_complete(),
        "{lp:?}: follow-up pass after drain must be complete with zero refusals ({last:?})"
    );
}

#[cfg(feature = "sal")]
async fn run_transient_error_still_holds_cursor(lp: Loop) {
    let _sandbox = key_dir_sandbox::pin();
    // #10651 (G-04): opt out of write-sig enforcement alongside peer-scope in a
    // single batch guard so synthetic unsigned peer fixtures isolate permanent-apply
    // vs transient deferral without self-deadlocking `ENV_LOCK`.
    let _env = common::MultiEnvVarGuard::apply(&[
        (
            ai_memory::federation::peer_attestation::PEER_ATTESTATION_ENV,
            Some(PEER_SCOPE_JSON),
        ),
        ("AI_MEMORY_FED_REQUIRE_WRITE_SIG", Some("0")),
    ]);
    let Some(rx) = receiver(lp).await else {
        return;
    };
    let store = rx.store.as_ref().expect("SAL store").clone();
    let admin = ai_memory::store::CallerContext::for_agent(LOCAL_ID);
    store
        .record_stop(&admin, true, LOCAL_ID, "all")
        .await
        .expect("engage record_stop");

    let row_ts = ts_ago(30);
    let state: PeerState = Arc::new(Mutex::new(PeerData {
        rows: vec![PeerRow {
            id: "transient-row-10407".into(),
            created_at: row_ts.clone(),
            updated_at: row_ts.clone(),
        }],
        page: SMALL_PAGE,
    }));
    let peer_url = spawn_peer(state).await;

    let blocked = one_pass(lp, &rx, &peer_url).await;
    assert_eq!(
        blocked.deferred, 1,
        "{lp:?}: transient RecordStopped must defer the row ({blocked:?})"
    );
    assert!(
        blocked.refused.is_empty(),
        "{lp:?}: transient RecordStopped must NOT record a permanent refusal ({blocked:?})"
    );
    assert!(
        cursor(&rx).is_none(),
        "{lp:?}: cursor must NOT advance past a transiently deferred row"
    );

    store
        .record_stop(&admin, false, LOCAL_ID, "all")
        .await
        .expect("resume record_stop");

    let resumed = one_pass(lp, &rx, &peer_url).await;
    assert_eq!(resumed.applied, 1, "{lp:?}: row must apply after resume");
    assert_eq!(resumed.deferred, 0);
    assert_eq!(
        cursor(&rx).as_deref(),
        Some(row_ts.as_str()),
        "{lp:?}: cursor must advance once transient fault clears"
    );
}

#[tokio::test(flavor = "current_thread")]
async fn catchup_sqlite_permanent_apply_refusal_advances_past_page_10407() {
    run_permanent_refusal_multipage(Loop::CatchupSqlite).await;
}

#[cfg(feature = "sal")]
#[tokio::test(flavor = "current_thread")]
async fn catchup_store_sqlite_permanent_apply_refusal_advances_past_page_10407() {
    run_permanent_refusal_multipage(Loop::CatchupStoreSqlite).await;
}

#[cfg(feature = "sal-postgres")]
#[tokio::test(flavor = "current_thread")]
async fn catchup_store_postgres_permanent_apply_refusal_advances_past_page_10407() {
    run_permanent_refusal_multipage(Loop::CatchupStorePostgres).await;
}

#[tokio::test(flavor = "current_thread")]
async fn sync_cycle_permanent_apply_refusal_advances_past_page_10407() {
    run_permanent_refusal_multipage(Loop::SyncCycle).await;
}

#[cfg(feature = "sal")]
#[tokio::test(flavor = "current_thread")]
async fn catchup_store_sqlite_transient_apply_error_still_holds_cursor_10407() {
    run_transient_error_still_holds_cursor(Loop::CatchupStoreSqlite).await;
}

#[cfg(feature = "sal-postgres")]
#[tokio::test(flavor = "current_thread")]
async fn catchup_store_postgres_transient_apply_error_still_holds_cursor_10407() {
    run_transient_error_still_holds_cursor(Loop::CatchupStorePostgres).await;
}

/// #10764 pure-`tests/` coverage backfill for `federation/receive.rs`
/// (`L728-736`, `L935-943`, `L167-169`, `L157-160`): unparseable memory JSON
/// row (`RefusalReason::UnparseableBody`) and validation-failed memory row
/// driven through both legacy SQLite and SAL catch-up under an active INFO
/// tracing subscriber.
async fn run_unparseable_and_invalid_body_cov1100(lp: Loop) {
    use tracing::instrument::WithSubscriber as _;

    let _sandbox = key_dir_sandbox::pin();
    let _env = common::MultiEnvVarGuard::apply(&[(
        ai_memory::federation::peer_attestation::PEER_ATTESTATION_ENV,
        Some(PEER_SCOPE_JSON),
    )]);
    let Some(rx) = receiver(lp).await else {
        eprintln!("SKIP run_unparseable_and_invalid_body_cov1100({lp:?}): postgres URL unset");
        return;
    };
    let row_ts = Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true);
    let body = serde_json::json!({
        "count": 2,
        "limit": SMALL_PAGE,
        "next_since": row_ts,
        "memories": [
            {
                "id": "unparseable-1100",
                "tier": "not-a-valid-tier",
                "updated_at": row_ts,
            },
            {
                "id": "invalid-empty-title-1100",
                "tier": "long",
                "namespace": TEST_NS_10407,
                "title": "",
                "content": "body",
                "tags": [],
                "priority": 5,
                "confidence": 1.0,
                "source": "api",
                "metadata": {},
                "access_count": 0,
                "created_at": row_ts,
                "updated_at": row_ts,
            }
        ],
    });
    let app = Router::new().route(
        "/api/v1/sync/since",
        get({
            let body = body.clone();
            move || {
                let body = body.clone();
                async move { axum::Json(body) }
            }
        }),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    let peer_url = format!("http://{addr}");
    let sub = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::INFO)
        .with_writer(std::io::sink)
        .finish();
    let outcome = one_pass(lp, &rx, &peer_url).with_subscriber(sub).await;
    assert_eq!(outcome.applied, 0, "{lp:?}: malformed rows must not apply");
    assert!(
        outcome
            .refused
            .iter()
            .any(|r| r.reason == RefusalReason::UnparseableBody),
        "{lp:?}: expected UnparseableBody refusal, got {outcome:?}"
    );
}

#[tokio::test(flavor = "current_thread")]
async fn catchup_sqlite_unparseable_and_invalid_body_cov1100() {
    run_unparseable_and_invalid_body_cov1100(Loop::CatchupSqlite).await;
}

#[cfg(feature = "sal")]
#[tokio::test(flavor = "current_thread")]
async fn catchup_store_sqlite_unparseable_and_invalid_body_cov1100() {
    run_unparseable_and_invalid_body_cov1100(Loop::CatchupStoreSqlite).await;
}
