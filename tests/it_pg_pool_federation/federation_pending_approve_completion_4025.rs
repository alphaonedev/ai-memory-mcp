// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! #4025 — a federated pending-action APPROVAL must be completable.
//!
//! Pre-fix both receive funnels committed `status = 'approved'` BEFORE running
//! the pending action's effect, as a separate step. When the effect failed (or
//! the process stopped in between) the row stayed `approved` with its effect
//! missing, and every redelivery of the same decision was refused as "already
//! decided" — the effect could never be completed. A lost-response redelivery
//! after a SUCCESSFUL execution was likewise counted `skipped`, so the sender
//! never acknowledged.
//!
//! Cells, identical on both backends:
//!   1. FAIL-ONCE: the effect fails (an injected insert fault on the payload's
//!      title); the decision must not become durable — the row stays `pending`
//!      and nothing landed.
//!   2. RETRY: the fault is cleared and the SAME decision is redelivered in a
//!      fresh envelope; exactly one effect lands and the row is `approved`.
//!   3. LOST RESPONSE: the decision is redelivered again; it acknowledges as a
//!      clean no-op (`skipped == 0`) and still exactly one effect exists.
//!
//! The fault is a database trigger scoped to one uuid title, so no other row
//! (or concurrent suite) is affected. Postgres cells are gated on
//! `feature = "sal-postgres"` + `AI_MEMORY_TEST_POSTGRES_URL`.

// consolidated: promoted inner attribute to parent module
// consolidated: promoted inner attribute to parent module
// consolidated: promoted inner attribute to parent module

use std::sync::Arc;
use std::time::Duration;

use axum::body::Body;
use axum::http::Request;
use serde_json::{Value, json};
use tokio::sync::{Mutex, RwLock};
use tower::ServiceExt as _;

use ai_memory::config::{FeatureTier, ResolvedScoring, ResolvedTtl};
use ai_memory::handlers::{ApiKeyState, AppState, Db, StorageBackend};
use ai_memory::store::MemoryStore;

#[allow(unused_imports)]
use crate::common;

//
#[allow(unused_imports)]
use crate::key_dir_sandbox;

const PEER_ID: &str = "ai:peer-4025";
const REQUIRE_ATTEST_ENV: &str = "AI_MEMORY_REQUIRE_AGENT_ATTESTATION";
const REQUIRE_ENROLLMENT_ENV: &str = "AI_MEMORY_FED_REQUIRE_PEER_ENROLLMENT";
const CHILD_POSTURE_ENV: &str = "AI_MEMORY_TEST_4025_CHILD";
const CHILD_ROOT_ENV: &str = "AI_MEMORY_TEST_4025_ROOT";
const CHILD_APPROVER_ENV: &str = "AI_MEMORY_TEST_4025_APPROVER";
const INJECTED_FAULT: &str = "injected fault 4025";

fn uniq(prefix: &str) -> String {
    format!("{prefix}-{}", &uuid::Uuid::new_v4().to_string()[..8])
}

fn app_state(db: Db, backend: StorageBackend, store: Arc<dyn MemoryStore>) -> AppState {
    AppState {
        db,
        resolved_ttl: std::sync::Arc::new(ai_memory::config::ResolvedTtl::default()),
        embedder: Arc::new(None),
        vector_index: Arc::new(tokio::sync::RwLock::new(None)),
        federation: Arc::new(None),
        tier_config: Arc::new(FeatureTier::Keyword.config()),
        scoring: Arc::new(ResolvedScoring::default()),
        profile: Arc::new(ai_memory::profile::Profile::core()),
        mcp_config: Arc::new(None),
        active_keypair: Arc::new(None),
        family_embeddings: Arc::new(RwLock::new(Some(Vec::new()))),
        storage_backend: backend,
        store,
        llm: Arc::new(ai_memory::reload::SwappableLlm::new(None)),
        auto_tag_model: Arc::new(None),
        llm_call_timeout: Duration::from_secs(30),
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
        admin_agent_ids: Arc::new(Vec::new()),
        rule_cache: Arc::new(ai_memory::governance::rule_cache::RuleCache::new()),
        resolved_models: Arc::new(ai_memory::reload::Swappable::new(
            ai_memory::config::ResolvedModels::default(),
        )),
        runtime: ai_memory::runtime_context::RuntimeContext::global_arc(),
        max_page_size: ai_memory::handlers::MAX_BULK_SIZE,
        enrolled_agent_keys: Arc::new(
            ai_memory::handlers::identity_binding::EnrolledAgentKeys::empty(),
        ),
        http_identity_mode: ai_memory::config::HttpIdentityMode::default(),
    }
}

fn router_for(state: AppState) -> axum::Router {
    let api_key_state = ApiKeyState {
        key: None,
        mtls_enforced: false,
        enrolled_agent_keys: Arc::new(
            ai_memory::handlers::identity_binding::EnrolledAgentKeys::empty(),
        ),
        identity_mode: ai_memory::config::HttpIdentityMode::default(),
        ..Default::default()
    };
    ai_memory::build_router(api_key_state, state)
}

/// Re-exec the current test binary with the federation posture env vars
/// injected via `Command::env` / `Command::env_remove` (zero `unsafe`, zero
/// in-process env mutation). Returns `true` inside the child process (run the
/// test body), or `false` after the parent has spawned and verified the child.
#[expect(
    clippy::disallowed_methods,
    reason = "re-runs this test binary as a child process (child env isolation: #10183)"
)]
fn run_in_posture_child(test_name: &str) -> bool {
    if std::env::var_os(CHILD_POSTURE_ENV).is_some() {
        return true;
    }
    let root = uniq("public-4025");
    let approver = uniq("ai:approver-4025");
    let exe = std::env::current_exe().expect("current_exe");
    let mut cmd = std::process::Command::new(exe);
    let exact_name = format!("federation_pending_approve_completion_4025::{test_name}");
    cmd.args(["--exact", exact_name.as_str(), "--nocapture"])
        .env(CHILD_POSTURE_ENV, "1")
        .env(CHILD_ROOT_ENV, &root)
        .env(CHILD_APPROVER_ENV, &approver)
        .env(REQUIRE_ATTEST_ENV, "0")
        .env(REQUIRE_ENROLLMENT_ENV, "0")
        .env(
            ai_memory::federation::peer_attestation::PEER_ATTESTATION_ENV,
            format!(
                r#"{{"{PEER_ID}":{{"allowed_namespaces":["{root}/*"],"allowed_sender_agent_ids":["{PEER_ID}","{approver}"]}}}}"#
            ),
        )
        .env_remove(ai_memory::federation::receive_auth::REQUIRE_PUSH_NAMESPACE_SCOPE_ENV);
    let output = cmd.output().expect("spawn posture child");
    assert!(
        output.status.success(),
        "posture child `{test_name}` failed (status={:?}):\nstdout:\n{}\nstderr:\n{}",
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    false
}

fn child_posture() -> (String, String) {
    let root = std::env::var(CHILD_ROOT_ENV).expect("must run inside posture child");
    let approver = std::env::var(CHILD_APPROVER_ENV).expect("must run inside posture child");
    (root, approver)
}

fn admin_ctx() -> ai_memory::store::CallerContext {
    let mut ctx = ai_memory::store::CallerContext::for_agent("ai:test-4025");
    ctx.bypass_visibility = true;
    ctx
}

async fn register_approver(store: &Arc<dyn MemoryStore>, agent_id: &str) {
    let now = chrono::Utc::now().to_rfc3339();
    store
        .register_agent(
            &admin_ctx(),
            &ai_memory::models::AgentRegistration {
                agent_id: agent_id.to_string(),
                agent_type: "nhi".to_string(),
                capabilities: Vec::new(),
                registered_at: now.clone(),
                last_seen_at: now,
            },
        )
        .await
        .expect("register approver");
}

fn pending_entry(pid: &str, namespace: &str, title: &str) -> Value {
    let now = chrono::Utc::now().to_rfc3339();
    json!({
        "id": pid,
        "action_type": "store",
        "memory_id": null,
        "namespace": namespace,
        "payload": {
            "id": uuid::Uuid::new_v4().to_string(),
            "tier": "long",
            "namespace": namespace,
            "title": title,
            "content": "federated governed write (#4025)",
            "tags": [],
            "priority": 5,
            "confidence": 1.0,
            "source": "api",
            "access_count": 0,
            "created_at": now,
            "updated_at": now,
            "metadata": {"agent_id": PEER_ID},
            "reflection_depth": 0,
            "memory_kind": "observation",
        },
        "requested_by": PEER_ID,
        "requested_at": now,
        "status": "pending",
        "decided_by": null,
        "decided_at": null,
        "approvals": []
    })
}

async fn push(router: &axum::Router, pendings: Vec<Value>, decisions: Vec<Value>) -> Value {
    let body = json!({
        "sender_agent_id": PEER_ID,
        "sender_clock": {"entries": {}},
        "memories": [],
        "pendings": pendings,
        "pending_decisions": decisions,
        "dry_run": false,
    });
    let req = Request::builder()
        .method("POST")
        .uri("/api/v1/sync/push")
        .header("content-type", "application/json")
        .header(
            ai_memory::federation::peer_attestation::PEER_ID_HEADER,
            PEER_ID,
        )
        .body(Body::from(body.to_string()))
        .expect("request");
    let resp = router.clone().oneshot(req).await.expect("oneshot");
    let status = resp.status();
    let bytes = axum::body::to_bytes(resp.into_body(), 64 * 1024)
        .await
        .expect("body");
    let report: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    assert!(status.is_success(), "push status {status}: {report}");
    report
}

fn counter(report: &Value, key: &str) -> i64 {
    report.get(key).and_then(Value::as_i64).unwrap_or(-1)
}

async fn pending_status(store: &Arc<dyn MemoryStore>, pid: &str) -> String {
    store
        .get_pending(&admin_ctx(), pid)
        .await
        .expect("get_pending")
        .expect("pending row exists")
        .status
}

/// The backend-specific probes the shared cell body needs.
#[allow(async_fn_in_trait)]
trait Fixture {
    async fn arm_fault(&self, title: &str);
    async fn clear_fault(&self);
    async fn count_title(&self, namespace: &str, title: &str) -> i64;
    /// #4345 — does the row's payload carry the execution marker?
    async fn has_marker(&self, pid: &str) -> bool;
    /// #4345 — stamp the marker directly: the durable state a stop between the
    /// effect and the approval leaves behind.
    async fn stamp_marker(&self, pid: &str);
    /// #4345 — force `status = 'approved'` without executing (the legacy /
    /// local-surface shape: approve committed, execution never ran).
    async fn force_approved(&self, pid: &str);
    /// #4345 — number of `approved` rows with no execution marker.
    async fn count_unmarked_approved(&self) -> i64;
    /// #4416 — overwrite the row's stored payload with raw JSON text (the
    /// shapes the presence predicate must classify).
    async fn set_payload_raw(&self, pid: &str, json: &str);
}

async fn run_cell(
    backend: &str,
    router: &axum::Router,
    store: &Arc<dyn MemoryStore>,
    fixture: &impl Fixture,
) {
    let (root, approver) = child_posture();
    let ns = format!("{root}/ok");
    register_approver(store, &approver).await;

    let pid = uuid::Uuid::new_v4().to_string();
    let title = uniq("governed-4025");
    let decision = json!({"id": pid, "approved": true, "decider": approver});

    // 1. FAIL-ONCE — the effect fails after a valid approval.
    fixture.arm_fault(&title).await;
    let report = push(
        router,
        vec![pending_entry(&pid, &ns, &title)],
        vec![decision.clone()],
    )
    .await;
    assert_eq!(
        counter(&report, "pendings_applied"),
        1,
        "{backend}: {report}"
    );
    assert_eq!(
        fixture.count_title(&ns, &title).await,
        0,
        "{backend}: the faulted effect must not land"
    );
    assert_eq!(
        pending_status(store, &pid).await,
        "pending",
        "#4025 ({backend}): a failed execution must leave the decision NON-durable \
         (pre-fix it committed `approved` with no effect)"
    );

    // 2. RETRY — fault cleared, same decision, fresh envelope.
    fixture.clear_fault().await;
    let report = push(router, vec![], vec![decision.clone()]).await;
    assert_eq!(
        fixture.count_title(&ns, &title).await,
        1,
        "#4025 ({backend}): the redelivered approval must complete the effect exactly once: {report}"
    );
    assert_eq!(pending_status(store, &pid).await, "approved", "{backend}");
    assert_eq!(
        counter(&report, "pending_decisions_applied"),
        1,
        "{backend}: {report}"
    );
    assert_eq!(counter(&report, "skipped"), 0, "{backend}: {report}");

    // 3. LOST RESPONSE — redelivered after success: clean converged no-op.
    let report = push(router, vec![], vec![decision]).await;
    assert_eq!(
        counter(&report, "skipped"),
        0,
        "#4025 ({backend}): a completed decision must acknowledge as a no-op, not be \
         refused as 'already decided': {report}"
    );
    assert_eq!(counter(&report, "noop"), 1, "{backend}: {report}");
    assert_eq!(
        fixture.count_title(&ns, &title).await,
        1,
        "#4025 ({backend}): the replay must not re-run the effect"
    );
}

// ---------------------------------------------------------------------
// sqlite
// ---------------------------------------------------------------------

struct SqliteFixture {
    path: std::path::PathBuf,
}

// The sqlite probes are synchronous; the trait is async for the postgres twin.
#[allow(clippy::unused_async_trait_impl)]
impl Fixture for SqliteFixture {
    async fn arm_fault(&self, title: &str) {
        let conn = rusqlite::Connection::open(&self.path).expect("fixture connection");
        conn.execute_batch(&format!(
            "CREATE TRIGGER fault_4025 BEFORE INSERT ON memories \
             WHEN NEW.title = '{title}' BEGIN SELECT RAISE(ABORT, '{INJECTED_FAULT}'); END;"
        ))
        .expect("arm fault");
    }
    async fn clear_fault(&self) {
        let conn = rusqlite::Connection::open(&self.path).expect("fixture connection");
        conn.execute_batch("DROP TRIGGER fault_4025")
            .expect("clear fault");
    }
    async fn count_title(&self, namespace: &str, title: &str) -> i64 {
        let conn = rusqlite::Connection::open(&self.path).expect("fixture connection");
        conn.query_row(
            "SELECT COUNT(*) FROM memories WHERE namespace = ?1 AND title = ?2",
            rusqlite::params![namespace, title],
            |r| r.get(0),
        )
        .expect("count")
    }
    async fn has_marker(&self, pid: &str) -> bool {
        let conn = rusqlite::Connection::open(&self.path).expect("fixture connection");
        conn.query_row(
            "SELECT json_extract(payload, '$.__effect_applied_at') IS NOT NULL \
             FROM pending_actions WHERE id = ?1",
            rusqlite::params![pid],
            |r| r.get(0),
        )
        .expect("marker probe")
    }
    async fn stamp_marker(&self, pid: &str) {
        let conn = rusqlite::Connection::open(&self.path).expect("fixture connection");
        conn.execute(
            "UPDATE pending_actions SET payload = \
             json_set(payload, '$.__effect_applied_at', '2026-01-01T00:00:00Z') WHERE id = ?1",
            rusqlite::params![pid],
        )
        .expect("stamp marker");
    }
    async fn force_approved(&self, pid: &str) {
        let conn = rusqlite::Connection::open(&self.path).expect("fixture connection");
        conn.execute(
            "UPDATE pending_actions SET status = 'approved', decided_by = 'legacy', \
             decided_at = '2026-01-01T00:00:00Z' WHERE id = ?1",
            rusqlite::params![pid],
        )
        .expect("force approved");
    }
    async fn set_payload_raw(&self, pid: &str, json: &str) {
        let conn = rusqlite::Connection::open(&self.path).expect("fixture connection");
        conn.execute(
            "UPDATE pending_actions SET payload = ?1 WHERE id = ?2",
            rusqlite::params![json, pid],
        )
        .expect("set payload");
    }
    async fn count_unmarked_approved(&self) -> i64 {
        let conn = rusqlite::Connection::open(&self.path).expect("fixture connection");
        conn.query_row(
            "SELECT COUNT(*) FROM pending_actions WHERE status = 'approved' \
             AND json_extract(payload, '$.__effect_applied_at') IS NULL",
            [],
            |r| r.get(0),
        )
        .expect("count unmarked")
    }
}

#[tokio::test]
async fn federated_approval_completes_after_failed_execution_sqlite_4025() {
    if !run_in_posture_child("federated_approval_completes_after_failed_execution_sqlite_4025") {
        return;
    }
    key_dir_sandbox::pin();
    let dir = tempfile::Builder::new()
        .prefix("pa4025-")
        .tempdir()
        .expect("scratch dir");
    let db_tmp = tempfile::NamedTempFile::new_in(dir.path()).expect("db tempfile");
    let db_path = db_tmp.path().to_path_buf();
    let conn = ai_memory::db::open(&db_path).expect("db::open");
    let db: Db = Arc::new(Mutex::new((
        conn,
        db_path.clone(),
        ResolvedTtl::default(),
        true,
    )));
    let store: Arc<dyn MemoryStore> =
        Arc::new(ai_memory::store::sqlite::SqliteStore::open(&db_path).expect("open SqliteStore"));
    let router = router_for(app_state(db, StorageBackend::Sqlite, store.clone()));
    run_cell("sqlite", &router, &store, &SqliteFixture { path: db_path }).await;
}

// ---------------------------------------------------------------------
// postgres
// ---------------------------------------------------------------------

#[cfg(feature = "sal-postgres")]
struct PgFixture {
    pool: sqlx::PgPool,
    suffix: String,
    _scratch: Option<common::pg_barrier::ScratchDb>,
}

#[cfg(feature = "sal-postgres")]
impl Fixture for PgFixture {
    async fn arm_fault(&self, title: &str) {
        let s = &self.suffix;
        sqlx::query(&format!(
            "CREATE OR REPLACE FUNCTION fault_4025_{s}() RETURNS trigger AS $f$ \
             BEGIN IF NEW.title = '{title}' THEN RAISE EXCEPTION '{INJECTED_FAULT}'; END IF; \
             RETURN NEW; END $f$ LANGUAGE plpgsql"
        ))
        .execute(&self.pool)
        .await
        .expect("fault fn");
        sqlx::query(&format!(
            "CREATE TRIGGER fault_4025_{s} BEFORE INSERT OR UPDATE ON memories \
             FOR EACH ROW EXECUTE FUNCTION fault_4025_{s}()"
        ))
        .execute(&self.pool)
        .await
        .expect("arm fault");
    }
    async fn clear_fault(&self) {
        let s = &self.suffix;
        sqlx::query(&format!(
            "DROP TRIGGER IF EXISTS fault_4025_{s} ON memories"
        ))
        .execute(&self.pool)
        .await
        .expect("clear fault");
        sqlx::query(&format!("DROP FUNCTION IF EXISTS fault_4025_{s}()"))
            .execute(&self.pool)
            .await
            .expect("drop fault fn");
    }
    async fn count_title(&self, namespace: &str, title: &str) -> i64 {
        sqlx::query_scalar("SELECT COUNT(*) FROM memories WHERE namespace = $1 AND title = $2")
            .bind(namespace)
            .bind(title)
            .fetch_one(&self.pool)
            .await
            .expect("count")
    }
    async fn has_marker(&self, pid: &str) -> bool {
        sqlx::query_scalar(
            "SELECT payload ? '__effect_applied_at' FROM pending_actions WHERE id = $1",
        )
        .bind(pid)
        .fetch_one(&self.pool)
        .await
        .expect("marker probe")
    }
    async fn stamp_marker(&self, pid: &str) {
        sqlx::query(
            "UPDATE pending_actions SET payload = \
             jsonb_set(payload, '{__effect_applied_at}', to_jsonb('2026-01-01T00:00:00Z'::text)) \
             WHERE id = $1",
        )
        .bind(pid)
        .execute(&self.pool)
        .await
        .expect("stamp marker");
    }
    async fn force_approved(&self, pid: &str) {
        sqlx::query(
            "UPDATE pending_actions SET status = 'approved', decided_by = 'legacy', \
             decided_at = NOW() WHERE id = $1",
        )
        .bind(pid)
        .execute(&self.pool)
        .await
        .expect("force approved");
    }
    async fn set_payload_raw(&self, pid: &str, json: &str) {
        sqlx::query("UPDATE pending_actions SET payload = $1::jsonb WHERE id = $2")
            .bind(json)
            .bind(pid)
            .execute(&self.pool)
            .await
            .expect("set payload");
    }
    async fn count_unmarked_approved(&self) -> i64 {
        sqlx::query_scalar(
            "SELECT COUNT(*) FROM pending_actions WHERE status = 'approved' \
             AND NOT (payload ? '__effect_applied_at')",
        )
        .fetch_one(&self.pool)
        .await
        .expect("count unmarked")
    }
}

#[cfg(feature = "sal-postgres")]
#[tokio::test]
async fn federated_approval_completes_after_failed_execution_pg_4025() {
    use ai_memory::store::postgres::PostgresStore;

    key_dir_sandbox::pin();
    let Some(admin_url) =
        pg_url_or_skip("federated_approval_completes_after_failed_execution_pg_4025")
    else {
        return;
    };
    if !run_in_posture_child("federated_approval_completes_after_failed_execution_pg_4025") {
        return;
    }
    let scratch = common::pg_barrier::ScratchDb::create(&admin_url, "pa4025")
        .await
        .expect("create scratch db");
    let conn = ai_memory::db::open(std::path::Path::new(":memory:")).expect("scratch sqlite");
    let db: Db = Arc::new(Mutex::new((
        conn,
        std::path::PathBuf::from(":memory:"),
        ResolvedTtl::default(),
        true,
    )));
    let store: Arc<dyn MemoryStore> = Arc::new(
        PostgresStore::connect(&scratch.url())
            .await
            .expect("connect postgres"),
    );
    let router = router_for(app_state(db, StorageBackend::Postgres, store.clone()));
    let pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(1)
        .connect(&scratch.url())
        .await
        .expect("fixture pool");
    let fixture = PgFixture {
        pool,
        suffix: uuid::Uuid::new_v4().simple().to_string()[..8].to_string(),
        _scratch: None,
    };
    run_cell("postgres", &router, &store, &fixture).await;
    fixture.clear_fault().await;
    drop(store);
    drop(fixture);
    drop(scratch);
}

// ---------------------------------------------------------------------
// #4345 — the EXECUTION MARKER cells (GOD ruling on #4025), both backends.
//
//   marker      : an approval completed by the federated unit leaves the
//                 durable marker on its row.
//   reject/sweep: a `pending` row that carries the marker (the state a stop
//                 between the effect and the approval leaves) must NOT be
//                 refused/expired over its applied effect, and a redelivered
//                 approval completes it WITHOUT re-running the effect.
//   unmarked    : a row approved WITHOUT executing (legacy / local surface)
//                 carries no marker and is counted; a LOCAL approve-then-execute
//                 stamps the marker; a federated redelivery acknowledges.
// ---------------------------------------------------------------------

/// Common setup: a governed root and an enrolled approver (ONE posture per
/// cell, so every row queued under it can be decided by the same approver).
async fn governed(store: &Arc<dyn MemoryStore>, _tag: &str) -> (String, String) {
    let (root, approver) = child_posture();
    register_approver(store, &approver).await;
    (root, approver)
}

/// Queue a pending row over the wire; returns `(pid, namespace, title)`.
async fn queue_pending(router: &axum::Router, root: &str) -> (String, String, String) {
    let ns = format!("{root}/ok");
    let pid = uuid::Uuid::new_v4().to_string();
    let title = uniq("governed-4345");
    let report = push(router, vec![pending_entry(&pid, &ns, &title)], vec![]).await;
    assert_eq!(counter(&report, "skipped"), 0, "queue pending: {report}");
    (pid, ns, title)
}

async fn marker_cell_completion(
    backend: &str,
    router: &axum::Router,
    store: &Arc<dyn MemoryStore>,
    fixture: &impl Fixture,
) {
    let (root, approver) = governed(store, "m").await;
    let (pid, ns, title) = queue_pending(router, &root).await;
    let decision = json!({"id": pid, "approved": true, "decider": approver});
    push(router, vec![], vec![decision]).await;
    assert_eq!(pending_status(store, &pid).await, "approved", "{backend}");
    assert_eq!(fixture.count_title(&ns, &title).await, 1, "{backend}");
    assert!(
        fixture.has_marker(&pid).await,
        "#4345 ({backend}): an approval completed by the federated unit must leave the \
         execution marker on its row"
    );
}

async fn marker_cell_refuse_over_marker(
    backend: &str,
    router: &axum::Router,
    store: &Arc<dyn MemoryStore>,
    fixture: &impl Fixture,
) {
    let (root, approver) = governed(store, "r").await;
    let (pid, ns, title) = queue_pending(router, &root).await;
    let (ctl_pid, ..) = queue_pending(router, &root).await;
    let (swept_pid, ..) = queue_pending(router, &root).await;
    // The crash state: effect applied (marker durable), decision still pending.
    fixture.stamp_marker(&pid).await;
    fixture.stamp_marker(&swept_pid).await;

    // (b) reject refuses over the marker; the unmarked control is rejectable.
    let rejected = store
        .pending_decide(&admin_ctx(), &pid, false, "ai:rejecter-4345")
        .await
        .expect("pending_decide marked");
    assert!(
        !rejected,
        "#4345 ({backend}): a reject must not be recorded over an applied effect"
    );
    assert_eq!(pending_status(store, &pid).await, "pending", "{backend}");
    assert!(
        store
            .pending_decide(&admin_ctx(), &ctl_pid, false, "ai:rejecter-4345")
            .await
            .expect("pending_decide control"),
        "{backend}: control — an unmarked pending row is still rejectable"
    );

    // (b) the timeout sweep leaves the marked row pending.
    tokio::time::sleep(Duration::from_millis(2100)).await;
    let swept = store.sweep_pending_action_timeouts(1).await.expect("sweep");
    assert!(
        !swept.iter().any(|(id, _)| id == &swept_pid),
        "#4345 ({backend}): the sweep must not expire a row whose effect is applied"
    );
    assert_eq!(
        pending_status(store, &swept_pid).await,
        "pending",
        "{backend}"
    );

    // A redelivered approval completes WITHOUT re-running the effect.
    let decision = json!({"id": pid, "approved": true, "decider": approver});
    let report = push(router, vec![], vec![decision]).await;
    assert_eq!(
        pending_status(store, &pid).await,
        "approved",
        "{backend}: {report}"
    );
    assert_eq!(
        fixture.count_title(&ns, &title).await,
        0,
        "#4345 ({backend}): a marked row's approval must not re-run the applied effect"
    );
}

async fn marker_cell_unmarked(
    backend: &str,
    router: &axum::Router,
    store: &Arc<dyn MemoryStore>,
    fixture: &impl Fixture,
) {
    let (root, approver) = governed(store, "u").await;
    let (legacy_pid, ..) = queue_pending(router, &root).await;
    let (local_pid, local_ns, local_title) = queue_pending(router, &root).await;
    let before = fixture.count_unmarked_approved().await;

    // Legacy shape: approved, execution never ran, no marker.
    fixture.force_approved(&legacy_pid).await;
    assert_eq!(
        fixture.count_unmarked_approved().await,
        before + 1,
        "{backend}: the approved-without-marker row is counted"
    );
    let decision = json!({"id": legacy_pid, "approved": true, "decider": approver});
    let report = push(router, vec![], vec![decision]).await;
    assert_eq!(counter(&report, "skipped"), 0, "{backend}: {report}");
    assert_eq!(counter(&report, "noop"), 1, "{backend}: {report}");

    // LOCAL approve-then-execute: the executor stamps the marker once the
    // effect landed, so a local approval whose execution succeeded is not
    // counted as a legacy gap.
    store
        .approve_with_approver_type(&admin_ctx(), &local_pid, &approver)
        .await
        .expect("local approve");
    store
        .execute_pending_action(&admin_ctx(), &local_pid)
        .await
        .expect("local execute");
    assert_eq!(
        fixture.count_title(&local_ns, &local_title).await,
        1,
        "{backend}"
    );
    assert!(
        fixture.has_marker(&local_pid).await,
        "#4345 ({backend}): a local execute that landed its effect must stamp the marker"
    );
}

fn sqlite_env() -> (axum::Router, Arc<dyn MemoryStore>, SqliteFixture) {
    key_dir_sandbox::pin();
    let dir = tempfile::Builder::new()
        .prefix("pa4025-")
        .tempdir()
        .expect("scratch dir");
    let db_tmp = tempfile::NamedTempFile::new_in(dir.path()).expect("db tempfile");
    let db_path = db_tmp.path().to_path_buf();
    std::mem::forget(dir);
    std::mem::forget(db_tmp);
    let conn = ai_memory::db::open(&db_path).expect("db::open");
    let db: Db = Arc::new(Mutex::new((
        conn,
        db_path.clone(),
        ResolvedTtl::default(),
        true,
    )));
    let store: Arc<dyn MemoryStore> =
        Arc::new(ai_memory::store::sqlite::SqliteStore::open(&db_path).expect("open SqliteStore"));
    let router = router_for(app_state(db, StorageBackend::Sqlite, store.clone()));
    (router, store, SqliteFixture { path: db_path })
}

#[tokio::test]
async fn marker_stamped_on_completion_sqlite_4345() {
    if !run_in_posture_child("marker_stamped_on_completion_sqlite_4345") {
        return;
    }
    let (router, store, fx) = sqlite_env();
    marker_cell_completion("sqlite", &router, &store, &fx).await;
}

#[tokio::test]
async fn reject_and_sweep_refuse_over_marker_sqlite_4345() {
    if !run_in_posture_child("reject_and_sweep_refuse_over_marker_sqlite_4345") {
        return;
    }
    let (router, store, fx) = sqlite_env();
    marker_cell_refuse_over_marker("sqlite", &router, &store, &fx).await;
}

#[tokio::test]
async fn unmarked_approved_counted_and_local_execute_stamps_sqlite_4345() {
    if !run_in_posture_child("unmarked_approved_counted_and_local_execute_stamps_sqlite_4345") {
        return;
    }
    let (router, store, fx) = sqlite_env();
    marker_cell_unmarked("sqlite", &router, &store, &fx).await;
}

#[cfg(feature = "sal-postgres")]
async fn pg_env(admin_url: &str) -> (axum::Router, Arc<dyn MemoryStore>, PgFixture) {
    use ai_memory::store::postgres::PostgresStore;
    key_dir_sandbox::pin();
    let scratch = common::pg_barrier::ScratchDb::create(admin_url, "pa4345")
        .await
        .expect("create scratch db");
    let url = scratch.url();
    let conn = ai_memory::db::open(std::path::Path::new(":memory:")).expect("scratch sqlite");
    let db: Db = Arc::new(Mutex::new((
        conn,
        std::path::PathBuf::from(":memory:"),
        ResolvedTtl::default(),
        true,
    )));
    let store: Arc<dyn MemoryStore> = Arc::new(
        PostgresStore::connect(&url)
            .await
            .expect("connect postgres"),
    );
    let router = router_for(app_state(db, StorageBackend::Postgres, store.clone()));
    let pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(2)
        .connect(&url)
        .await
        .expect("fixture pool");
    let fx = PgFixture {
        pool,
        suffix: uuid::Uuid::new_v4().simple().to_string()[..8].to_string(),
        _scratch: Some(scratch),
    };
    (router, store, fx)
}

#[cfg(feature = "sal-postgres")]
fn pg_url_or_skip(name: &str) -> Option<String> {
    let url = std::env::var("AI_MEMORY_TEST_POSTGRES_URL")
        .ok()
        .filter(|s| !s.is_empty());
    if url.is_none() {
        assert!(
            std::env::var("CI").is_err()
                && std::env::var("AI_MEMORY_TEST_PG_ISOLATE").ok().as_deref() != Some("1"),
            "{name}: AI_MEMORY_TEST_POSTGRES_URL must be set under CI/isolation"
        );
        eprintln!("SKIP {name}: no AI_MEMORY_TEST_POSTGRES_URL");
    }
    url
}

#[cfg(feature = "sal-postgres")]
#[tokio::test]
async fn marker_stamped_on_completion_pg_4345() {
    let Some(url) = pg_url_or_skip("marker_stamped_on_completion_pg_4345") else {
        return;
    };
    if !run_in_posture_child("marker_stamped_on_completion_pg_4345") {
        return;
    }
    let (router, store, fx) = pg_env(&url).await;
    marker_cell_completion("postgres", &router, &store, &fx).await;
}

#[cfg(feature = "sal-postgres")]
#[tokio::test]
async fn reject_and_sweep_refuse_over_marker_pg_4345() {
    let Some(url) = pg_url_or_skip("reject_and_sweep_refuse_over_marker_pg_4345") else {
        return;
    };
    if !run_in_posture_child("reject_and_sweep_refuse_over_marker_pg_4345") {
        return;
    }
    let (router, store, fx) = pg_env(&url).await;
    marker_cell_refuse_over_marker("postgres", &router, &store, &fx).await;
}

#[cfg(feature = "sal-postgres")]
#[tokio::test]
async fn unmarked_approved_counted_and_local_execute_stamps_pg_4345() {
    let Some(url) = pg_url_or_skip("unmarked_approved_counted_and_local_execute_stamps_pg_4345")
    else {
        return;
    };
    if !run_in_posture_child("unmarked_approved_counted_and_local_execute_stamps_pg_4345") {
        return;
    }
    let (router, store, fx) = pg_env(&url).await;
    marker_cell_unmarked("postgres", &router, &store, &fx).await;
}

// ---------------------------------------------------------------------
// #4416 F4 — ONE presence predicate: a marker is a JSON OBJECT key holding a
// STRING. A null, a number, or a string element of an array is NOT a marker, so
// reject must still land on such a row (on both backends alike).
// ---------------------------------------------------------------------

async fn predicate_edge_cases_cell(
    backend: &str,
    router: &axum::Router,
    store: &Arc<dyn MemoryStore>,
    fixture: &impl Fixture,
) {
    let (root, _approver) = governed(store, "p").await;
    for (label, raw) in [
        ("null value", r#"{"__effect_applied_at": null}"#),
        ("number value", r#"{"__effect_applied_at": 5}"#),
        ("array string element", r#"["__effect_applied_at"]"#),
        (
            "nested object value",
            r#"{"__effect_applied_at": {"a": 1}}"#,
        ),
    ] {
        let (pid, ..) = queue_pending(router, &root).await;
        fixture.set_payload_raw(&pid, raw).await;
        let rejected = store
            .pending_decide(&admin_ctx(), &pid, false, "ai:rejecter-4416")
            .await
            .expect("pending_decide");
        assert!(
            rejected,
            "#4416 ({backend}): `{label}` is NOT an execution marker, so reject must land"
        );
    }
}

#[tokio::test]
async fn presence_predicate_edge_cases_sqlite_4416() {
    if !run_in_posture_child("presence_predicate_edge_cases_sqlite_4416") {
        return;
    }
    let (router, store, fx) = sqlite_env();
    predicate_edge_cases_cell("sqlite", &router, &store, &fx).await;
}

#[cfg(feature = "sal-postgres")]
#[tokio::test]
async fn presence_predicate_edge_cases_pg_4416() {
    let Some(url) = pg_url_or_skip("presence_predicate_edge_cases_pg_4416") else {
        return;
    };
    if !run_in_posture_child("presence_predicate_edge_cases_pg_4416") {
        return;
    }
    let (router, store, fx) = pg_env(&url).await;
    predicate_edge_cases_cell("postgres", &router, &store, &fx).await;
}

// =====================================================================
// s4025b adversarial cells (#4416 forged marker, #4417 re-push, #4346 F3 local
// execute, concurrency), adopted as red-first cells
// =====================================================================

/// A wire `pendings[]` entry whose payload ALREADY carries the reserved
/// execution-marker key (peer-supplied; no effect ever ran on this node).
fn forged_entry(pid: &str, namespace: &str, title: &str) -> Value {
    let mut e = pending_entry(pid, namespace, title);
    e["payload"]["__effect_applied_at"] = json!("2026-01-01T00:00:00Z");
    e
}

/// SECURE EXPECTATION: a marker that arrived over the wire must not be
/// honoured: (1) a legitimate local reject must succeed; (2) on a second row
/// a valid approval must RUN the effect.
async fn forged_marker_stripped_4416(
    backend: &str,
    router: &axum::Router,
    store: &Arc<dyn MemoryStore>,
    fixture: &impl Fixture,
) {
    let (root, approver) = governed(store, "f").await;
    let ns = format!("{root}/ok");
    let rej_pid = uuid::Uuid::new_v4().to_string();
    let app_pid = uuid::Uuid::new_v4().to_string();
    let rej_title = uniq("forged-rej");
    let app_title = uniq("forged-app");
    let report = push(
        router,
        vec![
            forged_entry(&rej_pid, &ns, &rej_title),
            forged_entry(&app_pid, &ns, &app_title),
        ],
        vec![],
    )
    .await;
    eprintln!("{backend} ingest report: {report}");
    let rej_marked = fixture.has_marker(&rej_pid).await;
    eprintln!("{backend} wire marker persisted on ingest: {rej_marked}");

    let rejected = store
        .pending_decide(&admin_ctx(), &rej_pid, false, "ai:rejecter-adv")
        .await
        .expect("pending_decide");
    let rej_status = pending_status(store, &rej_pid).await;
    eprintln!("{backend} reject over forged marker -> {rejected}, status={rej_status}");

    let decision = json!({"id": app_pid, "approved": true, "decider": approver});
    let report = push(router, vec![], vec![decision]).await;
    let app_status = pending_status(store, &app_pid).await;
    let effects = fixture.count_title(&ns, &app_title).await;
    eprintln!(
        "{backend} approve over forged marker -> status={app_status} effects={effects} report={report}"
    );
    assert!(
        rejected && rej_status == "rejected",
        "CELL ({backend}): a peer-forged marker made a legitimate reject refuse (status={rej_status})"
    );
    assert_eq!(
        effects, 1,
        "CELL ({backend}): a peer-forged marker made an approval skip its effect (status={app_status})"
    );
}

/// The originator's re-push of its own (still pending) row overwrites the
/// payload and erases a LEGITIMATE marker -> reject is then allowed over an
/// applied effect.
async fn repush_keeps_marker_4417(
    backend: &str,
    router: &axum::Router,
    store: &Arc<dyn MemoryStore>,
    fixture: &impl Fixture,
) {
    let (root, _approver) = governed(store, "s").await;
    let ns = format!("{root}/ok");
    let pid = uuid::Uuid::new_v4().to_string();
    let title = uniq("strip");
    let entry = pending_entry(&pid, &ns, &title);
    push(router, vec![entry.clone()], vec![]).await;
    fixture.stamp_marker(&pid).await; // effect applied, crash before approval
    assert!(fixture.has_marker(&pid).await);
    push(router, vec![entry], vec![]).await; // originator re-push (same requested_by)
    let still = fixture.has_marker(&pid).await;
    let rejected = store
        .pending_decide(&admin_ctx(), &pid, false, "ai:rejecter-adv")
        .await
        .expect("pending_decide");
    eprintln!("{backend} after re-push marker={still}, reject -> {rejected}");
    assert!(
        still && !rejected,
        "CELL ({backend}): a wire re-push erased the execution marker; reject landed over an applied effect"
    );
}

/// N concurrent approvals of one row: exactly one effect, row approved.
async fn concurrent_approvals_one_effect_4025(
    backend: &str,
    router: &axum::Router,
    store: &Arc<dyn MemoryStore>,
    fixture: &impl Fixture,
    marked_first: bool,
) {
    let (root, approver) = governed(store, "c").await;
    let (pid, ns, title) = queue_pending(router, &root).await;
    if marked_first {
        fixture.stamp_marker(&pid).await;
    }
    let mut hs = Vec::new();
    for _ in 0..6 {
        let s = store.clone();
        let p = pid.clone();
        let a = approver.clone();
        hs.push(tokio::spawn(async move {
            s.approve_execute_pending_action(&admin_ctx(), &p, &a).await
        }));
    }
    let mut outs = Vec::new();
    for h in hs {
        outs.push(format!("{:?}", h.await.expect("join")));
    }
    let status = pending_status(store, &pid).await;
    let effects = fixture.count_title(&ns, &title).await;
    let marked = fixture.has_marker(&pid).await;
    eprintln!(
        "{backend} concurrent(marked_first={marked_first}) status={status} effects={effects} marker={marked} outs={outs:?}"
    );
    assert_eq!(status, "approved", "{backend}");
    assert_eq!(effects, i64::from(!marked_first), "{backend}: {outs:?}");
    assert!(marked, "{backend}");
}

#[tokio::test]
async fn forged_marker_stripped_4416_sqlite() {
    if !run_in_posture_child("forged_marker_stripped_4416_sqlite") {
        return;
    }
    let (router, store, fx) = sqlite_env();
    forged_marker_stripped_4416("sqlite", &router, &store, &fx).await;
}

#[tokio::test]
async fn repush_keeps_marker_4417_sqlite() {
    if !run_in_posture_child("repush_keeps_marker_4417_sqlite") {
        return;
    }
    let (router, store, fx) = sqlite_env();
    repush_keeps_marker_4417("sqlite", &router, &store, &fx).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_approvals_one_effect_4025_sqlite() {
    if !run_in_posture_child("concurrent_approvals_one_effect_4025_sqlite") {
        return;
    }
    let (router, store, fx) = sqlite_env();
    concurrent_approvals_one_effect_4025("sqlite", &router, &store, &fx, false).await;
}

#[cfg(feature = "sal-postgres")]
#[tokio::test]
async fn forged_marker_stripped_4416_pg() {
    let Some(url) = pg_url_or_skip("forged_marker_stripped_4416_pg") else {
        return;
    };
    if !run_in_posture_child("forged_marker_stripped_4416_pg") {
        return;
    }
    let (router, store, fx) = pg_env(&url).await;
    forged_marker_stripped_4416("postgres", &router, &store, &fx).await;
}

#[cfg(feature = "sal-postgres")]
#[tokio::test]
async fn repush_keeps_marker_4417_pg() {
    let Some(url) = pg_url_or_skip("repush_keeps_marker_4417_pg") else {
        return;
    };
    if !run_in_posture_child("repush_keeps_marker_4417_pg") {
        return;
    }
    let (router, store, fx) = pg_env(&url).await;
    repush_keeps_marker_4417("postgres", &router, &store, &fx).await;
}

#[cfg(feature = "sal-postgres")]
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn concurrent_approvals_one_effect_4025_pg() {
    let Some(url) = pg_url_or_skip("concurrent_approvals_one_effect_4025_pg") else {
        return;
    };
    if !run_in_posture_child("concurrent_approvals_one_effect_4025_pg") {
        return;
    }
    let (router, store, fx) = pg_env(&url).await;
    concurrent_approvals_one_effect_4025("postgres", &router, &store, &fx, false).await;
}

#[cfg(feature = "sal-postgres")]
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn concurrent_approvals_one_effect_4025_marked_pg() {
    let Some(url) = pg_url_or_skip("concurrent_approvals_one_effect_4025_marked_pg") else {
        return;
    };
    if !run_in_posture_child("concurrent_approvals_one_effect_4025_marked_pg") {
        return;
    }
    let (router, store, fx) = pg_env(&url).await;
    concurrent_approvals_one_effect_4025("postgres", &router, &store, &fx, true).await;
}

/// A pending row WITH the marker (effect applied; approval not yet committed)
/// approved through the LOCAL surface: does the local execute re-run the effect?
async fn local_execute_honours_marker_4346(
    backend: &str,
    router: &axum::Router,
    store: &Arc<dyn MemoryStore>,
    fixture: &impl Fixture,
) {
    let (root, approver) = governed(store, "l").await;
    let (pid, ns, title) = queue_pending(router, &root).await;
    fixture.stamp_marker(&pid).await;
    store
        .approve_with_approver_type(&admin_ctx(), &pid, &approver)
        .await
        .expect("local approve");
    let r = store.execute_pending_action(&admin_ctx(), &pid).await;
    let effects = fixture.count_title(&ns, &title).await;
    eprintln!("{backend} local approve+execute over marker -> exec={r:?} effects={effects}");
    assert_eq!(
        effects, 0,
        "CELL ({backend}): local execute re-ran an effect the marker says already landed"
    );
}

#[tokio::test]
async fn local_execute_honours_marker_4346_sqlite() {
    if !run_in_posture_child("local_execute_honours_marker_4346_sqlite") {
        return;
    }
    let (router, store, fx) = sqlite_env();
    local_execute_honours_marker_4346("sqlite", &router, &store, &fx).await;
}

#[cfg(feature = "sal-postgres")]
#[tokio::test]
async fn local_execute_honours_marker_4346_pg() {
    let Some(url) = pg_url_or_skip("local_execute_honours_marker_4346_pg") else {
        return;
    };
    if !run_in_posture_child("local_execute_honours_marker_4346_pg") {
        return;
    }
    let (router, store, fx) = pg_env(&url).await;
    local_execute_honours_marker_4346("postgres", &router, &store, &fx).await;
}
