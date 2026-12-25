// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! #2478 (CWE-284) — POSTGRES twin of
//! `tests/federation_pending_ns_scope_2478.rs`.
//!
//! ## What changed at #3075
//!
//! This file used to record that the federated governance lanes were
//! STRUCTURALLY UNREACHABLE on postgres — `sync_push_via_store` bucketed
//! `pendings[]` / `pending_decisions[]` into `unsupported_on_postgres` and
//! never called `approve_with_approver_type` or `execute_pending_action`, so
//! there was "no pg hole to confine". That was TRUE and is now the description
//! of a CLOSED coverage gap: #3075 lane L-PGP trait-covers both lanes, so a
//! postgres receiver APPLIES federated governance rows and EXECUTES approved
//! ones.
//!
//! The two EXPLOIT cells below are therefore no longer "controls green by
//! construction" — they are the live proof that the #2478 effect-namespace gate
//! runs on postgres. Their security assertions are UNCHANGED (no row lands in
//! the victim namespace; the out-of-scope victim row survives a
//! pending-executed delete); only the disposition counters moved, from
//! `unsupported_on_postgres` to a per-lane refusal.
//!
//! Three cells are ADDED so each direction is pinned:
//!
//! * the APPLIED half — an in-scope pending is upserted and its approval
//!   EXECUTES, landing the payload row (without it, the exploit cells would
//!   also pass on the pre-#3075 funnel that applied nothing at all);
//! * the #2529 refusal — a wire row claiming a TERMINAL status is refused, so a
//!   peer cannot inject a pre-approved row and skip the decision path;
//! * the #2529 clobber refusal — a replay cannot overwrite a locally-DECIDED
//!   row.
//!
//! The claim stays narrow in the other direction: this is about the FEDERATED
//! subcollections. Pending execution is ALSO reachable through the LOCAL
//! approve surfaces (`handlers::approvals`, `handlers::governance`), which are
//! governed by local authz rather than peer scope and are out of scope here.
//!
//! ## Why the file exists (the #2488 lesson)
//!
//! #2488/#2491 were the same two lines on the two funnels breaking in OPPOSITE
//! directions, undetected, because only one backend was covered. The verdict is
//! now SHARED by construction —
//! `federation_receive::pending_namespaces_authorized_resolved` is called by
//! both funnels, which differ only in HOW a stored namespace is read — and
//! these cells keep that honest end-to-end.
//!
//! Gated on `feature = "sal-postgres"` + a runtime `AI_MEMORY_TEST_POSTGRES_URL`
//! soft-skip. Deliberately NOT `#[ignore]`: the PR postgres job does not pass
//! `--include-ignored`, so an ignored test silently never runs.

// consolidated: promoted inner attribute to parent module
// consolidated: promoted inner attribute to parent module
// consolidated: promoted inner attribute to parent module

use std::sync::Arc;
use std::time::Duration;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use serde_json::{Value, json};
use tokio::sync::{Mutex, RwLock};
use tower::ServiceExt as _;

use ai_memory::config::{FeatureTier, ResolvedScoring, ResolvedTtl};
use ai_memory::handlers::{ApiKeyState, AppState, Db, StorageBackend};
use ai_memory::store::MemoryStore;
use ai_memory::store::postgres::PostgresStore;

/// Serialises every test in this binary — they all mutate process-global
/// federation env vars.
static FED_ENV_LOCK: Mutex<()> = Mutex::const_new(());

const REQUIRE_ATTEST_ENV: &str = "AI_MEMORY_REQUIRE_AGENT_ATTESTATION";
const REQUIRE_ENROLLMENT_ENV: &str = "AI_MEMORY_FED_REQUIRE_PEER_ENROLLMENT";
const SYNC_TRUST_PEER_ENV: &str = "AI_MEMORY_FED_SYNC_TRUST_PEER";
const TRUST_BODY_AGENT_ID_ENV: &str = "AI_MEMORY_FED_TRUST_BODY_AGENT_ID";
const PEER_ID: &str = "ai:evil-2478-pg";

/// RAII posture guard — an assertion panic must not leak an enrolled allowlist
/// into the next test in this binary.
struct PostureGuard;

impl Drop for PostureGuard {
    fn drop(&mut self) {
        clear_posture();
    }
}

fn pg_url() -> Option<String> {
    std::env::var("AI_MEMORY_TEST_POSTGRES_URL")
        .ok()
        .filter(|s| !s.is_empty())
}

fn uniq(prefix: &str) -> String {
    format!("{prefix}-{}", &uuid::Uuid::new_v4().to_string()[..8])
}

async fn pg_router(url: &str) -> (axum::Router, Arc<dyn MemoryStore>) {
    let conn = ai_memory::db::open(std::path::Path::new(":memory:")).expect("scratch sqlite");
    let db: Db = Arc::new(Mutex::new((
        conn,
        std::path::PathBuf::from(":memory:"),
        ResolvedTtl::default(),
        true,
    )));
    let store: Arc<dyn MemoryStore> =
        Arc::new(PostgresStore::connect(url).await.expect("connect postgres"));
    let app_state = AppState {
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
        storage_backend: StorageBackend::Postgres,
        store: store.clone(),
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
    };
    let api_key_state = ApiKeyState {
        key: None,
        mtls_enforced: false,
        enrolled_agent_keys: Arc::new(
            ai_memory::handlers::identity_binding::EnrolledAgentKeys::empty(),
        ),
        identity_mode: ai_memory::config::HttpIdentityMode::default(),
        ..Default::default()
    };
    (ai_memory::build_router(api_key_state, app_state), store)
}

/// Enrol `PEER_ID` scoped to `<root>/*` ONLY — arms Layer 1, and is the exact
/// posture under which the sqlite twin's exploit cells land.
/// `AI_MEMORY_FED_SYNC_TRUST_PEER` is actively removed: setting it is what makes
/// federation coverage vacuous.
fn set_scoped_posture(root: &str) {
    set_scoped_posture_deciding_as(root, &[]);
}

/// The same scoped enrolment, with the peer additionally authorised to author
/// / DECIDE as each of `also_as`. #3628 — the APPROVE arm rebinds an
/// unauthorised wire `decider` to the attested peer exactly as the REJECT arm
/// has since #2720, and an unregistered peer then fails the registered-approver
/// gate; a cell whose approval is meant to LAND as a registered `approver` must
/// therefore declare that delegation here, the way an operator would, rather
/// than rely on the third-party claim being taken on faith (the forgery #3628
/// closes).
fn set_scoped_posture_deciding_as(root: &str, also_as: &[&str]) {
    let senders: Vec<String> = std::iter::once(PEER_ID.to_string())
        .chain(also_as.iter().map(|s| (*s).to_string()))
        .collect();
    let senders = serde_json::to_string(&senders).expect("sender list");
    unsafe {
        std::env::set_var(REQUIRE_ATTEST_ENV, "0");
        std::env::set_var(REQUIRE_ENROLLMENT_ENV, "0");
        std::env::remove_var(SYNC_TRUST_PEER_ENV);
        std::env::remove_var(TRUST_BODY_AGENT_ID_ENV);
        std::env::set_var(
            ai_memory::federation::peer_attestation::PEER_ATTESTATION_ENV,
            format!(
                r#"{{"{PEER_ID}":{{"allowed_namespaces":["{root}/*"],"allowed_sender_agent_ids":{senders}}}}}"#
            ),
        );
        std::env::remove_var(ai_memory::federation::receive_auth::REQUIRE_PUSH_NAMESPACE_SCOPE_ENV);
    }
}

fn clear_posture() {
    unsafe {
        std::env::remove_var(ai_memory::federation::peer_attestation::PEER_ATTESTATION_ENV);
        std::env::remove_var(REQUIRE_ENROLLMENT_ENV);
        std::env::remove_var(REQUIRE_ATTEST_ENV);
        std::env::remove_var(ai_memory::federation::receive_auth::REQUIRE_PUSH_NAMESPACE_SCOPE_ENV);
        std::env::remove_var(SYNC_TRUST_PEER_ENV);
        std::env::remove_var(TRUST_BODY_AGENT_ID_ENV);
    }
}

fn admin_ctx() -> ai_memory::store::CallerContext {
    let mut ctx = ai_memory::store::CallerContext::for_agent("ai:test-2478-pg");
    ctx.bypass_visibility = true;
    ctx
}

async fn raw_pool(url: &str) -> sqlx::PgPool {
    sqlx::postgres::PgPoolOptions::new()
        .max_connections(1)
        .connect(url)
        .await
        .expect("raw pool for row-state assertions")
}

/// PRIMARY assertion surface. Raw SQL on purpose: `MemoryStore::get` folds a
/// #910 visibility denial into `NotFound`, so it cannot answer "does this row
/// still exist" honestly.
async fn row_exists(pool: &sqlx::PgPool, id: &str) -> bool {
    let (n,): (i64,) = sqlx::query_as("SELECT COUNT(*) FROM memories WHERE id = $1")
        .bind(id)
        .fetch_one(pool)
        .await
        .expect("count row");
    n == 1
}

async fn count_ns(pool: &sqlx::PgPool, namespace: &str) -> i64 {
    let (n,): (i64,) = sqlx::query_as("SELECT COUNT(*) FROM memories WHERE namespace = $1")
        .bind(namespace)
        .fetch_one(pool)
        .await
        .expect("count namespace");
    n
}

async fn seed_row(store: &Arc<dyn MemoryStore>, id: &str, namespace: &str, title: &str) {
    let victim = ai_memory::models::Memory {
        id: id.to_string(),
        namespace: namespace.to_string(),
        title: title.to_string(),
        content: "row the federated governance lane would target".to_string(),
        created_at: "2026-01-01T00:00:00+00:00".to_string(),
        updated_at: "2026-01-02T00:00:00+00:00".to_string(),
        metadata: json!({"agent_id": "ai:victim-2478"}),
        ..Default::default()
    };
    store
        .store(&admin_ctx(), &victim)
        .await
        .expect("seed victim row");
}

async fn push_governance(
    router: &axum::Router,
    pendings: Vec<Value>,
    decisions: Vec<Value>,
) -> (StatusCode, Value) {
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
        .unwrap();
    let resp = router.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let bytes = axum::body::to_bytes(resp.into_body(), 64 * 1024)
        .await
        .unwrap();
    let report: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, report)
}

fn counter(report: &Value, key: &str) -> i64 {
    report.get(key).and_then(Value::as_i64).unwrap_or(-1)
}

// ---------------------------------------------------------------------
// EXPLOIT — the EXACT sqlite exploit shape, replayed at a postgres-backed
// receiver: an in-scope declared namespace carrying an out-of-scope payload
// namespace, plus its approval, in one push. Since #3075 this is a LIVE
// exploit cell against a lane that really applies, not a control against a
// lane that applied nothing.
// ---------------------------------------------------------------------

#[tokio::test]
async fn federated_pending_store_refused_out_of_scope_on_postgres_2478() {
    let Some(url) = pg_url() else {
        eprintln!("skipping: AI_MEMORY_TEST_POSTGRES_URL not set");
        return;
    };
    let _g = FED_ENV_LOCK.lock().await;
    let _posture = PostureGuard;
    let public_root = uniq("public-2478");
    let victim_ns = uniq("secure-2478");
    set_scoped_posture(&public_root);
    let (router, _store) = pg_router(&url).await;
    let pool = raw_pool(&url).await;

    let pid = uuid::Uuid::new_v4().to_string();
    let now = chrono::Utc::now().to_rfc3339();
    let entry = json!({
        "id": pid,
        "action_type": "store",
        "memory_id": null,
        "namespace": format!("{public_root}/ok"),
        "payload": {
            "id": uuid::Uuid::new_v4().to_string(),
            "tier": "long",
            "namespace": victim_ns,
            "title": "governed write via federated pending",
            "content": "must never land on a postgres receiver either",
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
    });
    let decision = json!({ "id": pid, "approved": true, "decider": "ai:approver" });

    let (status, report) = push_governance(&router, vec![entry], vec![decision]).await;
    assert!(
        status.is_success(),
        "sync_push must not hard-error; got {status} {report}"
    );

    assert_eq!(
        count_ns(&pool, &victim_ns).await,
        0,
        "#2478 pg: the federated governance lanes must not land a row in a \
         namespace outside the peer's scope. Report: {report}"
    );
    assert_eq!(
        counter(&report, "pendings_applied"),
        0,
        "#2478 pg: the out-of-scope injection must be REFUSED, not upserted. \
         Report: {report}"
    );
    assert_eq!(
        counter(&report, "pending_decisions_applied"),
        0,
        "#2478 pg: and its approval must not execute. The counter now EXISTS \
         (#3075 trait-covered the lane) — the assertion is that it stays zero \
         for an out-of-scope effect namespace. Report: {report}"
    );
    assert!(
        counter(&report, "skipped") >= 1,
        "#2478 pg: the refusal must be sender-visible, never a silent drop — \
         the #2491 class. Report: {report}"
    );
    assert_eq!(
        counter(&report, "unsupported_on_postgres"),
        0,
        "#3075: the governance lanes no longer bucket as unsupported; a \
         refusal is now reported per-lane. Report: {report}"
    );
}

// ---------------------------------------------------------------------
// CONTROL — the destructive arm. A `delete`-typed pending naming an
// out-of-scope row by id must not erase it on a postgres receiver.
// ---------------------------------------------------------------------

#[tokio::test]
async fn federated_pending_delete_cannot_erase_out_of_scope_row_on_postgres_2478() {
    let Some(url) = pg_url() else {
        eprintln!("skipping: AI_MEMORY_TEST_POSTGRES_URL not set");
        return;
    };
    let _g = FED_ENV_LOCK.lock().await;
    let _posture = PostureGuard;
    let public_root = uniq("public-2478d");
    let victim_ns = uniq("secure-2478d");
    set_scoped_posture(&public_root);
    let (router, store) = pg_router(&url).await;
    let pool = raw_pool(&url).await;

    let victim_id = uuid::Uuid::new_v4().to_string();
    seed_row(&store, &victim_id, &victim_ns, &uniq("pg-pending-delete")).await;
    assert!(row_exists(&pool, &victim_id).await, "seed row must exist");

    let pid = uuid::Uuid::new_v4().to_string();
    let now = chrono::Utc::now().to_rfc3339();
    let entry = json!({
        "id": pid,
        "action_type": "delete",
        "memory_id": victim_id,
        "namespace": format!("{public_root}/ok"),
        "payload": {},
        "requested_by": PEER_ID,
        "requested_at": now,
        "status": "pending",
        "decided_by": null,
        "decided_at": null,
        "approvals": []
    });
    let decision = json!({ "id": pid, "approved": true, "decider": "ai:approver" });

    let (status, report) = push_governance(&router, vec![entry], vec![decision]).await;
    assert!(status.is_success(), "{report}");

    assert!(
        row_exists(&pool, &victim_id).await,
        "#2478 pg: an out-of-scope row must survive a federated pending-executed \
         deletion on a postgres receiver. Report: {report}"
    );
    assert_eq!(
        counter(&report, "deleted"),
        0,
        "#2478 pg: nothing was destroyed, so the envelope must not claim \
         otherwise. Report: {report}"
    );
}

// ---------------------------------------------------------------------
// #3075 — the APPLIED half. Without it every cell above would also pass
// on the pre-#3075 funnel, which applied nothing at all.
// ---------------------------------------------------------------------

/// Register `agent_id` so the pg Human approve arm's registered-approver check
/// (#1793/#3448) admits it. The gate is deliberately unconditional on the
/// postgres approval surface, so an unregistered decider is refused there even
/// when everything else is in order — which is why this cell registers one
/// rather than reaching for a bypass.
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

/// An IN-SCOPE federated pending is upserted, and its approval EXECUTES on a
/// postgres receiver: the payload row lands. Every gate in the chain runs — the
/// #1920 authorship gate, the #2529 status checks, the #2478 effect-namespace
/// verdict, the hardened `approve_with_approver_type` (self-approval refusal +
/// registered approver) — and the row is the proof they all passed.
#[tokio::test]
async fn federated_pending_applies_and_executes_in_scope_on_postgres_3075() {
    let Some(url) = pg_url() else {
        eprintln!("skipping: AI_MEMORY_TEST_POSTGRES_URL not set");
        return;
    };
    let _g = FED_ENV_LOCK.lock().await;
    let _posture = PostureGuard;
    let public_root = uniq("public-3075");
    let in_scope_ns = format!("{public_root}/ok");
    set_scoped_posture_deciding_as(&public_root, &[]);
    let (router, store) = pg_router(&url).await;
    let pool = raw_pool(&url).await;

    let approver = uniq("ai:approver-3075");
    register_approver(&store, &approver).await;
    set_scoped_posture_deciding_as(&public_root, &[approver.as_str()]);

    let pid = uuid::Uuid::new_v4().to_string();
    let now = chrono::Utc::now().to_rfc3339();
    let entry = json!({
        "id": pid,
        "action_type": "store",
        "memory_id": null,
        "namespace": in_scope_ns,
        "payload": {
            "id": uuid::Uuid::new_v4().to_string(),
            "tier": "long",
            "namespace": in_scope_ns,
            "title": uniq("governed write via federated pending"),
            "content": "must LAND on a postgres receiver (#3075)",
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
    });
    let decision = json!({ "id": pid, "approved": true, "decider": approver });

    let (status, report) = push_governance(&router, vec![entry], vec![decision]).await;
    assert!(status.is_success(), "{report}");
    assert_eq!(
        counter(&report, "pendings_applied"),
        1,
        "#3075: the in-scope pending must be upserted on pg: {report}"
    );
    assert_eq!(
        counter(&report, "pending_decisions_applied"),
        1,
        "#3075: and its approval must apply: {report}"
    );
    assert_eq!(
        count_ns(&pool, &in_scope_ns).await,
        1,
        "#3075: the approved pending must EXECUTE and land its payload row on a \
         postgres receiver: {report}"
    );
    assert_eq!(counter(&report, "unsupported_on_postgres"), 0, "{report}");
}

/// #2529 — a wire row claiming a TERMINAL status is refused, so a peer cannot
/// inject a pre-approved governance row and skip the decision path entirely.
/// Asserted on the pg funnel because the refusal is the funnel's, not the
/// store's — though the upsert SQL hard-codes `status = 'pending'` as a second,
/// independent layer.
#[tokio::test]
async fn federated_pending_with_terminal_status_refused_on_postgres_2529() {
    let Some(url) = pg_url() else {
        eprintln!("skipping: AI_MEMORY_TEST_POSTGRES_URL not set");
        return;
    };
    let _g = FED_ENV_LOCK.lock().await;
    let _posture = PostureGuard;
    let public_root = uniq("public-2529");
    let in_scope_ns = format!("{public_root}/ok");
    set_scoped_posture(&public_root);
    let (router, _store) = pg_router(&url).await;
    let pool = raw_pool(&url).await;

    let pid = uuid::Uuid::new_v4().to_string();
    let now = chrono::Utc::now().to_rfc3339();
    let entry = json!({
        "id": pid,
        "action_type": "store",
        "memory_id": null,
        "namespace": in_scope_ns,
        "payload": {},
        "requested_by": PEER_ID,
        "requested_at": now,
        // The whole point: a peer claiming the row is ALREADY approved.
        "status": "approved",
        "decided_by": PEER_ID,
        "decided_at": now,
        "approvals": []
    });

    let (status, report) = push_governance(&router, vec![entry], vec![]).await;
    assert!(status.is_success(), "the batch survives: {report}");
    assert_eq!(
        counter(&report, "pendings_applied"),
        0,
        "#2529: a pre-decided injection must be refused on pg: {report}"
    );
    let (n,): (i64,) = sqlx::query_as("SELECT COUNT(*) FROM pending_actions WHERE id = $1")
        .bind(&pid)
        .fetch_one(&pool)
        .await
        .expect("count pending row");
    assert_eq!(
        n, 0,
        "#2529: and no governance row may exist for it: {report}"
    );
}

/// #2529 — the CLOBBER half: a replay must not overwrite a row this node has
/// already DECIDED. The funnel refuses on the locally-probed status, and the
/// upsert's `ON CONFLICT ... WHERE status = 'pending'` clause refuses again
/// underneath it, so neither layer is load-bearing alone.
#[tokio::test]
async fn federated_pending_cannot_clobber_decided_row_on_postgres_2529() {
    let Some(url) = pg_url() else {
        eprintln!("skipping: AI_MEMORY_TEST_POSTGRES_URL not set");
        return;
    };
    let _g = FED_ENV_LOCK.lock().await;
    let _posture = PostureGuard;
    let public_root = uniq("public-2529c");
    let in_scope_ns = format!("{public_root}/ok");
    set_scoped_posture(&public_root);
    let (router, store) = pg_router(&url).await;
    let pool = raw_pool(&url).await;

    let pid = uuid::Uuid::new_v4().to_string();
    let now = chrono::Utc::now().to_rfc3339();
    let entry = json!({
        "id": pid,
        "action_type": "store",
        "memory_id": null,
        "namespace": in_scope_ns,
        "payload": {},
        "requested_by": PEER_ID,
        "requested_at": now,
        "status": "pending",
        "decided_by": null,
        "decided_at": null,
        "approvals": []
    });
    let (status, report) = push_governance(&router, vec![entry.clone()], vec![]).await;
    assert!(status.is_success(), "{report}");
    assert_eq!(counter(&report, "pendings_applied"), 1, "{report}");

    // Decide it LOCALLY (the surface a pg deployment really uses).
    store
        .pending_decide(&admin_ctx(), &pid, false, "ai:local-operator")
        .await
        .expect("local decide");

    // A replay of the same wire row must not resurrect it.
    let (status, report) = push_governance(&router, vec![entry], vec![]).await;
    assert!(status.is_success(), "the batch survives: {report}");
    assert_eq!(
        counter(&report, "pendings_applied"),
        0,
        "#2529: a replay must not clobber a locally-decided row: {report}"
    );
    let (st,): (String,) = sqlx::query_as("SELECT status FROM pending_actions WHERE id = $1")
        .bind(&pid)
        .fetch_one(&pool)
        .await
        .expect("read status");
    assert_eq!(
        st, "rejected",
        "the local decision must survive the replay: {report}"
    );
}

/// #3582: the same four postures as the SQLite twin, under this binary's async
/// env lock. The trust-peer bypass remains absent in every case.
fn set_required_scope_posture(
    root: &str,
    scoped: bool,
    require: Option<&str>,
    deciding_as: &[&str],
) {
    set_scoped_posture_deciding_as(root, deciding_as);
    // SAFETY: all callers hold FED_ENV_LOCK; this binary serializes env users.
    unsafe {
        if !scoped {
            std::env::remove_var(ai_memory::federation::peer_attestation::PEER_ATTESTATION_ENV);
        }
        match require {
            Some(value) => std::env::set_var(
                ai_memory::federation::receive_auth::REQUIRE_PUSH_NAMESPACE_SCOPE_ENV,
                value,
            ),
            None => std::env::remove_var(
                ai_memory::federation::receive_auth::REQUIRE_PUSH_NAMESPACE_SCOPE_ENV,
            ),
        }
    }
}

fn pending_store_entry_3582(id: &str, namespace: &str) -> Value {
    let now = chrono::Utc::now().to_rfc3339();
    json!({
        "id": id,
        "action_type": "store",
        "memory_id": null,
        "namespace": namespace,
        "payload": {
            "id": uuid::Uuid::new_v4().to_string(),
            "tier": "long",
            "namespace": namespace,
            "title": uniq("3582-pending-store"),
            "content": "namespace authorization persistence control",
            "tags": [], "priority": 5, "confidence": 1.0, "source": "api",
            "access_count": 0, "created_at": now, "updated_at": now,
            "metadata": {"agent_id": PEER_ID},
            "reflection_depth": 0, "memory_kind": "observation"
        },
        "requested_by": PEER_ID, "requested_at": now, "status": "pending",
        "decided_by": null, "decided_at": null, "approvals": []
    })
}

/// Full persisted row snapshot, including votes and decision attribution.
async fn pending_snapshot_3582(pool: &sqlx::PgPool, id: &str) -> Option<Value> {
    sqlx::query_scalar("SELECT to_jsonb(p) FROM pending_actions p WHERE id = $1")
        .bind(id)
        .fetch_optional(pool)
        .await
        .expect("read full pending row")
}

#[tokio::test]
async fn required_scope_pending_pair_postures_on_postgres_3582() {
    let Some(url) = pg_url() else {
        eprintln!("skip: AI_MEMORY_TEST_POSTGRES_URL not set");
        return;
    };
    let _g = FED_ENV_LOCK.lock().await;
    let _posture = PostureGuard;
    let (router, store) = pg_router(&url).await;
    let pool = raw_pool(&url).await;
    let approver = uniq("ai:approver-3582-pair");
    register_approver(&store, &approver).await;
    for (scoped, require, allowed) in [
        (false, None, false),
        (false, Some("1"), false),
        (false, Some("0"), true),
        (true, Some("1"), true),
    ] {
        let root = uniq("pending-3582-pair");
        let namespace = format!("{root}/ok");
        set_required_scope_posture(&root, scoped, require, &[approver.as_str()]);
        let pid = uuid::Uuid::new_v4().to_string();
        let entry = pending_store_entry_3582(&pid, &namespace);
        let decision = json!({"id": pid, "approved": true, "decider": approver});
        let (status, report) = push_governance(&router, vec![entry], vec![decision]).await;
        assert_eq!(status, StatusCode::OK, "{report}");
        assert_eq!(
            count_ns(&pool, &namespace).await,
            i64::from(allowed),
            "{report}"
        );
        let pending = pending_snapshot_3582(&pool, &pid).await;
        assert_eq!(pending.is_some(), allowed, "pending persistence: {report}");
        if let Some(pending) = pending {
            assert_eq!(pending["namespace"], namespace);
            assert_eq!(pending["status"], "approved", "{report}");
            assert_eq!(pending["decided_by"], approver);
        }
        assert_eq!(
            counter(&report, "pendings_applied"),
            i64::from(allowed),
            "{report}"
        );
        assert_eq!(
            counter(&report, "pending_decisions_applied"),
            i64::from(allowed),
            "{report}"
        );
        assert_eq!(counter(&report, "skipped"), i64::from(!allowed), "{report}");
        assert_eq!(counter(&report, "unsupported_on_postgres"), 0, "{report}");
    }
    pool.close().await;
}

/// Seed locally through the store, then send decisions without any pendings[].
/// A missing insertion alone cannot satisfy these refusal assertions.
#[tokio::test]
async fn required_scope_local_pending_decision_postures_on_postgres_3582() {
    let Some(url) = pg_url() else {
        eprintln!("skip: AI_MEMORY_TEST_POSTGRES_URL not set");
        return;
    };
    let _g = FED_ENV_LOCK.lock().await;
    let _posture = PostureGuard;
    let (router, store) = pg_router(&url).await;
    let pool = raw_pool(&url).await;
    let approver = uniq("ai:approver-3582-decision");
    register_approver(&store, &approver).await;
    for (scoped, require, allowed) in [
        (false, None, false),
        (false, Some("1"), false),
        (false, Some("0"), true),
        (true, Some("1"), true),
    ] {
        for approved in [true, false] {
            let root = uniq("pending-3582-decision");
            let namespace = format!("{root}/ok");
            set_required_scope_posture(&root, scoped, require, &[approver.as_str()]);
            let victim_id = uuid::Uuid::new_v4().to_string();
            seed_row(&store, &victim_id, &namespace, &uniq("3582-delete-target")).await;
            let pid = uuid::Uuid::new_v4().to_string();
            let pending = ai_memory::models::PendingAction {
                id: pid.clone(),
                action_type: "delete".to_string(),
                memory_id: Some(victim_id.clone()),
                namespace,
                payload: json!({}),
                requested_by: PEER_ID.to_string(),
                requested_at: chrono::Utc::now().to_rfc3339(),
                status: "pending".to_string(),
                decided_by: None,
                decided_at: None,
                approvals: vec![],
                decision_attestation: None,
            };
            store
                .apply_remote_pending_action(&admin_ctx(), &pending)
                .await
                .expect("seed local pending");
            let before = pending_snapshot_3582(&pool, &pid)
                .await
                .expect("seeded pending exists");
            let decider = if approved { approver.as_str() } else { PEER_ID };
            let decision = json!({"id": pid, "approved": approved, "decider": decider});
            let (status, report) = push_governance(&router, vec![], vec![decision]).await;
            assert_eq!(status, StatusCode::OK, "{report}");
            assert_eq!(
                row_exists(&pool, &victim_id).await,
                !(allowed && approved),
                "{report}"
            );
            let after = pending_snapshot_3582(&pool, &pid)
                .await
                .expect("local pending survives");
            if allowed {
                assert_eq!(
                    after["status"],
                    if approved { "approved" } else { "rejected" },
                    "{report}"
                );
                assert_eq!(after["decided_by"], decider);
                assert!(!after["decided_at"].is_null());
            } else {
                assert_eq!(after, before, "no vote/status/payload mutation: {report}");
            }
            assert_eq!(
                counter(&report, "pending_decisions_applied"),
                i64::from(allowed),
                "{report}"
            );
            assert_eq!(
                counter(&report, "deleted"),
                i64::from(allowed && approved),
                "{report}"
            );
            assert_eq!(counter(&report, "skipped"), i64::from(!allowed), "{report}");
            assert_eq!(counter(&report, "unsupported_on_postgres"), 0, "{report}");
        }
    }
    pool.close().await;
}

// ---------------------------------------------------------------------
// #3628 (CWE-346) — the postgres APPROVE arm rebinds the decider like REJECT.
// ---------------------------------------------------------------------

/// #3628 — the pg funnel's `pending_decisions[]` APPROVE arm passed the wire
/// `dec.decider` verbatim into `approve_with_approver_type` while its REJECT
/// arm rebound through `resolve_inbound_decider` (#2720), so an enrolled peer
/// could record an approval as ANY registered local agent other than the
/// requester. ONE binding now serves both arms. Pinned on the SINK
/// (`pending_actions.decided_by`) with all three legs in ONE push, the twin of
/// `fed_pending_identity_quorum_2710_2720::federated_approve_rebinds_forged_decider_3628`:
/// ABSENT — a forged approve lands as the attested peer, never the wire value;
/// CONTROL — the reject on the same push keeps its rebound actor; PRESENT — the
/// peer's own well-formed approve still records.
#[tokio::test]
async fn federated_approve_rebinds_forged_decider_on_postgres_3628() {
    let Some(url) = pg_url() else {
        eprintln!("skipping: AI_MEMORY_TEST_POSTGRES_URL not set");
        return;
    };
    let _g = FED_ENV_LOCK.lock().await;
    let _posture = PostureGuard;
    let (router, store) = pg_router(&url).await;
    let pool = raw_pool(&url).await;
    let public_root = uniq("public-3628");
    let namespace = format!("{public_root}/ok");
    // The peer decides as ITSELF only; the victim is a registered local agent
    // the peer is NOT authorised to speak for; the requester is a third party
    // so neither approve is a self-approval.
    set_scoped_posture(&public_root);
    let victim = uniq("ai:bob-3628");
    let requester = uniq("ai:requester-3628");
    register_approver(&store, PEER_ID).await;
    register_approver(&store, &victim).await;

    let mut ids = Vec::new();
    for tag in ["forged", "rej", "self"] {
        let pid = uuid::Uuid::new_v4().to_string();
        let pending = ai_memory::models::PendingAction {
            id: pid.clone(),
            action_type: "store".to_string(),
            memory_id: None,
            namespace: namespace.clone(),
            // #4025 — a WELL-FORMED store payload: the approval now becomes
            // durable only once its effect lands, so a fixture whose payload
            // cannot execute would (correctly) stay pending.
            payload: json!({
                "id": uuid::Uuid::new_v4().to_string(),
                "tier": "long",
                "namespace": namespace,
                "title": uniq(&format!("3628-{tag}")),
                "content": format!("3628 {tag} content"),
                "tags": [],
                "priority": 5,
                "confidence": 1.0,
                "source": "api",
                "access_count": 0,
                "created_at": chrono::Utc::now().to_rfc3339(),
                "updated_at": chrono::Utc::now().to_rfc3339(),
                "metadata": {"agent_id": requester},
                "reflection_depth": 0,
                "memory_kind": "observation",
            }),
            requested_by: requester.clone(),
            requested_at: chrono::Utc::now().to_rfc3339(),
            status: "pending".to_string(),
            decided_by: None,
            decided_at: None,
            approvals: vec![],
            decision_attestation: None,
        };
        store
            .apply_remote_pending_action(&admin_ctx(), &pending)
            .await
            .expect("seed local pending");
        ids.push(pid);
    }
    let decisions = vec![
        json!({"id": ids[0], "approved": true, "decider": victim}),
        json!({"id": ids[1], "approved": false, "decider": victim}),
        json!({"id": ids[2], "approved": true, "decider": PEER_ID}),
    ];
    let (status, report) = push_governance(&router, vec![], decisions).await;
    assert_eq!(status, StatusCode::OK, "{report}");

    // ABSENT — the forged approve is recorded as the attested peer.
    let forged = pending_snapshot_3582(&pool, &ids[0]).await.expect("row");
    assert_eq!(forged["status"], "approved", "{report}");
    assert_eq!(
        forged["decided_by"], PEER_ID,
        "#3628: the pg APPROVE arm must rebind the wire decider to the attested peer: {report}"
    );
    assert_ne!(
        forged["decided_by"], victim,
        "#3628: the wire-forged approver id must never be recorded"
    );
    // CONTROL — the REJECT arm on the same push keeps its #2720 rebinding.
    let rej = pending_snapshot_3582(&pool, &ids[1]).await.expect("row");
    assert_eq!(rej["status"], "rejected", "{report}");
    assert_eq!(rej["decided_by"], PEER_ID);
    // PRESENT — the peer's own well-formed approve still records as the peer.
    let own = pending_snapshot_3582(&pool, &ids[2]).await.expect("row");
    assert_eq!(own["status"], "approved", "{report}");
    assert_eq!(own["decided_by"], PEER_ID);
}

// ---------------------------------------------------------------------
// #3629 (CWE-284, write-confinement) — the `store` arm's #3202 vertical-promote
// overload `{id, to_namespace, mode: "vertical"}`, at a postgres receiver.
// The gate (`pending_action_effect`) is ONE shared function, so these cells
// prove the pg funnel refuses at the LANE gate — the row is never filed —
// exactly as the sqlite twin does. What they deliberately do NOT assert is the
// clone itself: the pg executor's `store` arm deserialises the payload as a
// `Memory` and refuses a vertical payload with `invalid store payload`, so on
// pg the breach stops at execute anyway; the lane gate must still refuse it
// BEFORE a governance row carrying an out-of-scope subject is persisted.
// ---------------------------------------------------------------------

/// The enrolment for the peer as a whole `{root}/**` TREE (bare `{root}` and
/// everything below it), so a vertical clone from `{root}/leaf` up into
/// `{root}` is in scope at both ends — the present half needs it because a
/// `{root}/*` scope can never contain both a namespace and its ancestor.
fn set_tree_posture_deciding_as(root: &str, also_as: &[&str]) {
    set_scoped_posture_deciding_as(root, also_as);
    let senders: Vec<String> = std::iter::once(PEER_ID.to_string())
        .chain(also_as.iter().map(|s| (*s).to_string()))
        .collect();
    let senders = serde_json::to_string(&senders).expect("sender list");
    // SAFETY: all callers hold FED_ENV_LOCK; this binary serializes env users.
    unsafe {
        std::env::set_var(
            ai_memory::federation::peer_attestation::PEER_ATTESTATION_ENV,
            format!(
                r#"{{"{PEER_ID}":{{"allowed_namespaces":["{root}/**"],"allowed_sender_agent_ids":{senders}}}}}"#
            ),
        );
    }
}

/// The #3202 vertical payload as `src/mcp/tools/promote.rs` queues it.
fn vertical_store_entry_3629(
    pid: &str,
    declared_namespace: &str,
    memory_id: Option<&str>,
    source_id: &str,
    to_namespace: &str,
) -> Value {
    json!({
        "id": pid,
        "action_type": "store",
        "memory_id": memory_id,
        "namespace": declared_namespace,
        "payload": {
            "id": source_id,
            (ai_memory::models::field_names::TO_NAMESPACE): to_namespace,
            (ai_memory::models::field_names::MODE): ai_memory::models::field_names::MODE_VERTICAL,
        },
        "requested_by": PEER_ID,
        "requested_at": chrono::Utc::now().to_rfc3339(),
        "status": "pending",
        "decided_by": null,
        "decided_at": null,
        "approvals": []
    })
}

/// ABSENT — the destination `to_namespace` (the bare root, an ancestor of the
/// in-scope `{root}/leaf` source) is outside a `{root}/*` scope: refused at the
/// lane gate, nothing filed.
#[tokio::test]
async fn federated_vertical_store_destination_out_of_scope_refused_on_postgres_3629() {
    let Some(url) = pg_url() else {
        eprintln!("skipping: AI_MEMORY_TEST_POSTGRES_URL not set");
        return;
    };
    let _g = FED_ENV_LOCK.lock().await;
    let _posture = PostureGuard;
    let (router, store) = pg_router(&url).await;
    let pool = raw_pool(&url).await;
    let root = uniq("public-3629a");
    let leaf_ns = format!("{root}/leaf");
    set_scoped_posture(&root);

    let source_id = uuid::Uuid::new_v4().to_string();
    seed_row(&store, &source_id, &leaf_ns, &uniq("pg-vertical-source")).await;

    let pid = uuid::Uuid::new_v4().to_string();
    let entry = vertical_store_entry_3629(&pid, &leaf_ns, Some(&source_id), &source_id, &root);
    let (status, report) = push_governance(&router, vec![entry], vec![]).await;
    assert!(status.is_success(), "{report}");

    assert_eq!(
        counter(&report, "pendings_applied"),
        0,
        "#3629 pg: a `store` pending with `mode: vertical` CLONES into \
         `payload.to_namespace`; that destination is outside the peer's scope, \
         so the lane gate must refuse it before anything is filed: {report}"
    );
    assert!(
        pending_snapshot_3582(&pool, &pid).await.is_none(),
        "#3629 pg: the out-of-scope governance row must not be persisted"
    );
    assert_eq!(count_ns(&pool, &root).await, 0, "{report}");
}

/// ABSENT — the SOURCE row, reached only through `payload.id` (no `memory_id`,
/// the executor's fallback), lives in `{root}/mid/leaf`, outside a `{root}/*`
/// scope, while the destination `{root}/mid` is in scope: only the by-id half
/// can refuse this one.
#[tokio::test]
async fn federated_vertical_store_source_by_payload_id_out_of_scope_refused_on_postgres_3629() {
    let Some(url) = pg_url() else {
        eprintln!("skipping: AI_MEMORY_TEST_POSTGRES_URL not set");
        return;
    };
    let _g = FED_ENV_LOCK.lock().await;
    let _posture = PostureGuard;
    let (router, store) = pg_router(&url).await;
    let pool = raw_pool(&url).await;
    let root = uniq("public-3629b");
    let dest_ns = format!("{root}/mid");
    let source_ns = format!("{root}/mid/leaf");
    set_scoped_posture(&root);

    let source_id = uuid::Uuid::new_v4().to_string();
    seed_row(
        &store,
        &source_id,
        &source_ns,
        &uniq("pg-vertical-deep-source"),
    )
    .await;

    let pid = uuid::Uuid::new_v4().to_string();
    let entry = vertical_store_entry_3629(&pid, &dest_ns, None, &source_id, &dest_ns);
    let (status, report) = push_governance(&router, vec![entry], vec![]).await;
    assert!(status.is_success(), "{report}");

    assert_eq!(
        counter(&report, "pendings_applied"),
        0,
        "#3629 pg: the source row's STORED namespace `{source_ns}` is outside the \
         peer's scope; the by-id probe on `payload.id` must refuse it: {report}"
    );
    assert!(
        pending_snapshot_3582(&pool, &pid).await.is_none(),
        "#3629 pg: the out-of-scope governance row must not be persisted"
    );
}

/// PRESENT — both ends inside a `{root}/**` tree scope: the row is filed and
/// its approval applies, so the gate confines the overload rather than
/// refusing every vertical payload.
#[tokio::test]
async fn federated_vertical_store_in_scope_is_filed_and_approved_on_postgres_3629() {
    let Some(url) = pg_url() else {
        eprintln!("skipping: AI_MEMORY_TEST_POSTGRES_URL not set");
        return;
    };
    let _g = FED_ENV_LOCK.lock().await;
    let _posture = PostureGuard;
    let (router, store) = pg_router(&url).await;
    let pool = raw_pool(&url).await;
    let root = uniq("public-3629c");
    let leaf_ns = format!("{root}/leaf");
    let approver = uniq("ai:approver-3629");
    register_approver(&store, &approver).await;
    set_tree_posture_deciding_as(&root, &[approver.as_str()]);

    let source_id = uuid::Uuid::new_v4().to_string();
    seed_row(&store, &source_id, &leaf_ns, &uniq("pg-vertical-source-ok")).await;

    let pid = uuid::Uuid::new_v4().to_string();
    let entry = vertical_store_entry_3629(&pid, &leaf_ns, Some(&source_id), &source_id, &root);
    let decision = json!({ "id": pid, "approved": true, "decider": approver });
    let (status, report) = push_governance(&router, vec![entry], vec![decision]).await;
    assert!(status.is_success(), "{report}");

    assert_eq!(counter(&report, "pendings_applied"), 1, "{report}");
    assert_eq!(counter(&report, "pending_decisions_applied"), 1, "{report}");
    let row = pending_snapshot_3582(&pool, &pid).await.expect("filed row");
    assert_eq!(row["status"], "approved", "{report}");
    // #3755 — the approved vertical store must LAND: the pg executor's `store`
    // arm dispatches the vertical payload onto the clone path (the sqlite
    // #3202 arm's shape). Pre-#3755 it refused the payload as `invalid store
    // payload`, the decision counted APPLIED and the execute `skipped` — an
    // approval that landed nothing behind an HTTP 200.
    assert_eq!(
        counter(&report, "skipped"),
        0,
        "#3755: the approved vertical store must execute, not be skipped: {report}"
    );
    assert_eq!(
        count_ns(&pool, &root).await,
        1,
        "#3755: the approved vertical store lands the clone in to_namespace on pg: {report}"
    );
}
