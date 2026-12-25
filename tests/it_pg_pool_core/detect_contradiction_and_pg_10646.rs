// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! #10646 (G-07 / #3927) — Integration tests for:
//! 1. `store::postgres::contradiction_10646` (`conserve_contradiction_pg`,
//!    `reverse_conserve_contradiction_pg`, `run_contradiction_pass_pg`)
//! 2. `POST /api/v1/memories/detect-contradiction` on `StorageBackend::Postgres`
//!
//! Uses `pg_test_pool::live_pg()` (skips cleanly when `AI_MEMORY_TEST_POSTGRES_URL`
//! is unset) and the zero-network `HeuristicDecisionProvider` so every test is
//! deterministic and runs fully offline.

#[cfg(feature = "sal")]
use ai_memory::store::MemoryStoreCore;
use std::sync::Arc;

use ai_memory::config::{
    FeatureTier, HttpIdentityMode, ResolvedModels, ResolvedScoring, ResolvedTtl,
};
use ai_memory::decision::{
    DecisionOutcome, DecisionProvider, DecisionTask, HeuristicDecisionProvider,
};
use ai_memory::handlers::identity_binding::EnrolledAgentKeys;
use ai_memory::handlers::{ApiKeyState, AppState, Db, StorageBackend, routes};
use ai_memory::models::{Memory, MemoryLinkRelation, Tier, field_names};
use ai_memory::store::postgres::PostgresStore;
use ai_memory::store::{CallerContext, MemoryStore};
use axum::body::Body;
use axum::http::{Request, StatusCode};
use http_body_util::BodyExt as _;
use serde_json::{Value, json};
use tokio::sync::{Mutex, RwLock};
use tower::ServiceExt as _;

use crate::pg_test_pool::live_pg;
use crate::tmp_retain::SidecarTempFile;

fn make_memory(
    id: &str,
    ns: &str,
    agent: &str,
    title: &str,
    content: &str,
    scope: Option<&str>,
) -> Memory {
    let now = chrono::Utc::now().to_rfc3339();
    let mut metadata = json!({ "agent_id": agent });
    if let Some(s) = scope {
        metadata["scope"] = json!(s);
    }
    Memory {
        id: id.to_string(),
        tier: Tier::Mid,
        namespace: ns.to_string(),
        title: title.to_string(),
        content: content.to_string(),
        tags: vec!["cov-10646".to_string()],
        priority: 5,
        confidence: 0.9,
        source: "nhi".to_string(),
        access_count: 0,
        created_at: now.clone(),
        updated_at: now,
        last_accessed_at: None,
        expires_at: None,
        metadata,
        ..Memory::default()
    }
}

fn build_pg_router(db_path: &std::path::Path, pg_store: Arc<dyn MemoryStore>) -> axum::Router {
    let conn = ai_memory::db::open(db_path).expect("open sidecar sqlite");
    let db: Db = Arc::new(Mutex::new((
        conn,
        db_path.to_path_buf(),
        ResolvedTtl::default(),
        true,
    )));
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
        store: pg_store,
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
        admin_agent_ids: Arc::new(Vec::new()),
        rule_cache: Arc::new(ai_memory::governance::rule_cache::RuleCache::new()),
        resolved_models: Arc::new(ai_memory::reload::Swappable::new(ResolvedModels::default())),
        runtime: ai_memory::runtime_context::RuntimeContext::global_arc(),
        max_page_size: ai_memory::handlers::MAX_BULK_SIZE,
        enrolled_agent_keys: Arc::new(EnrolledAgentKeys::empty()),
        http_identity_mode: HttpIdentityMode::default(),
    };
    let api_key_state = ApiKeyState {
        key: None,
        mtls_enforced: false,
        enrolled_agent_keys: Arc::new(EnrolledAgentKeys::empty()),
        identity_mode: HttpIdentityMode::default(),
        ..Default::default()
    };
    ai_memory::build_router(api_key_state, app_state)
}

async fn send_detect(
    router: &axum::Router,
    agent: Option<&str>,
    payload: &Value,
) -> (StatusCode, Value) {
    let mut builder = Request::builder()
        .method("POST")
        .uri(routes::DETECT_CONTRADICTION)
        .header("content-type", "application/json");
    if let Some(a) = agent {
        builder = builder.header("x-agent-id", a);
    }
    let req = builder
        .body(Body::from(payload.to_string()))
        .expect("build request");
    let resp = router.clone().oneshot(req).await.expect("oneshot");
    let status = resp.status();
    let bytes = resp.into_body().collect().await.expect("body").to_bytes();
    let json: Value = serde_json::from_slice(&bytes)
        .unwrap_or_else(|_| json!({ "raw": String::from_utf8_lossy(&bytes) }));
    (status, json)
}

struct StubDecisionProvider {
    mode: StubMode,
}

enum StubMode {
    AlwaysAbstain,
    AlwaysError,
    AlwaysContradict,
}

impl DecisionProvider for StubDecisionProvider {
    fn name(&self) -> &'static str {
        "stub-decision"
    }

    fn decide(
        &self,
        _task: &DecisionTask,
        _abstain_threshold: f64,
    ) -> anyhow::Result<DecisionOutcome> {
        match self.mode {
            StubMode::AlwaysAbstain => Ok(DecisionOutcome::abstain(
                0.2,
                "low confidence",
                "stub-decision",
            )),
            StubMode::AlwaysError => anyhow::bail!("simulated provider failure"),
            StubMode::AlwaysContradict => Ok(DecisionOutcome {
                verdict: ai_memory::decision::VERDICT_CONTRADICTS.to_string(),
                confidence: 0.95,
                abstained: false,
                provider: "stub-decision".to_string(),
                rationale: "direct conflict".to_string(),
            }),
        }
    }
}

#[tokio::test]
async fn pg_conserve_and_reverse_contradiction_roundtrip_10646() {
    let Some(slot) = live_pg().await else {
        eprintln!("skip pg_conserve_and_reverse_contradiction_roundtrip_10646: PG unset");
        return;
    };
    let store = PostgresStore::connect(slot.url())
        .await
        .expect("connect pg");
    let ctx = CallerContext::for_agent("agent-a".to_string());

    // Missing loser returns Ok(false) without inserting any link.
    let missing = store
        .conserve_contradiction_pg("missing-loser", "missing-winner", Some(0.8))
        .await
        .expect("missing loser ok(false)");
    assert!(!missing);

    let m1 = make_memory(
        "c10646-a",
        "ns-c10646",
        "agent-a",
        "tls policy enabled",
        "production server always enables automatic tls verification",
        Some("collective"),
    );
    let m2 = make_memory(
        "c10646-z",
        "ns-c10646",
        "agent-a",
        "tls policy disabled",
        "production server never enables automatic tls verification",
        Some("collective"),
    );
    store.store(&ctx, &m1).await.expect("store m1");
    store.store(&ctx, &m2).await.expect("store m2");

    let before_updated: String =
        sqlx::query_scalar("SELECT updated_at::text FROM memories WHERE id = $1")
            .bind("c10646-z")
            .fetch_one(slot.pool())
            .await
            .expect("updated_at before");
    let before_ver: i64 = sqlx::query_scalar("SELECT version FROM memories WHERE id = $1")
        .bind("c10646-z")
        .fetch_one(slot.pool())
        .await
        .expect("version before");

    // loser_id > winner_id exercises reversed canonical (min, max) branch + >1.0 clamp.
    assert!(
        store
            .conserve_contradiction_pg("c10646-z", "c10646-a", Some(1.75))
            .await
            .expect("conserve 1")
    );
    // Idempotent second call with NaN score omits overwriting score with non-finite JSON.
    assert!(
        store
            .conserve_contradiction_pg("c10646-z", "c10646-a", Some(f64::NAN))
            .await
            .expect("conserve 2")
    );

    let link_count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM memory_links WHERE source_id = $1 AND target_id = $2 AND relation = $3",
    )
    .bind("c10646-a")
    .bind("c10646-z")
    .bind(MemoryLinkRelation::Contradicts.as_str())
    .fetch_one(slot.pool())
    .await
    .expect("link count");
    assert_eq!(link_count, 1);

    let (after_updated, after_ver, meta): (String, i64, Value) =
        sqlx::query_as("SELECT updated_at::text, version, metadata FROM memories WHERE id = $1")
            .bind("c10646-z")
            .fetch_one(slot.pool())
            .await
            .expect("after row");
    assert_eq!(
        after_updated, before_updated,
        "updated_at must be preserved"
    );
    assert_eq!(after_ver, before_ver + 2);
    assert_eq!(meta[field_names::CONTRADICTION_CONSERVED], json!(true));
    assert_eq!(meta[field_names::CONTRADICTION_SOFT_LOSER], json!(true));
    assert_eq!(
        meta[field_names::CONTRADICTION_WINNER_ID],
        json!("c10646-a")
    );
    assert_eq!(
        meta[ai_memory::decision::CONTRADICTION_SCORE_KEY],
        json!(1.0)
    );

    // Reverse removes link + clears all 4 markers while preserving updated_at.
    store
        .reverse_conserve_contradiction_pg("c10646-z", "c10646-a")
        .await
        .expect("reverse 1");
    let link_after: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM memory_links WHERE source_id = $1 AND target_id = $2 AND relation = $3",
    )
    .bind("c10646-a")
    .bind("c10646-z")
    .bind(MemoryLinkRelation::Contradicts.as_str())
    .fetch_one(slot.pool())
    .await
    .expect("link count after");
    assert_eq!(link_after, 0);
    let (rev_updated, rev_meta): (String, Value) =
        sqlx::query_as("SELECT updated_at::text, metadata FROM memories WHERE id = $1")
            .bind("c10646-z")
            .fetch_one(slot.pool())
            .await
            .expect("after reverse row");
    assert_eq!(rev_updated, before_updated);
    assert!(rev_meta.get(field_names::CONTRADICTION_CONSERVED).is_none());
    assert!(
        rev_meta
            .get(field_names::CONTRADICTION_SOFT_LOSER)
            .is_none()
    );
    assert!(rev_meta.get(field_names::CONTRADICTION_WINNER_ID).is_none());
    assert!(
        rev_meta
            .get(ai_memory::decision::CONTRADICTION_SCORE_KEY)
            .is_none()
    );

    // Exercise loser_id < winner_id canonical branch for both conserve and reverse.
    assert!(
        store
            .conserve_contradiction_pg("c10646-a", "c10646-z", Some(-0.5))
            .await
            .expect("conserve reversed ids")
    );
    let clamped: Value = sqlx::query_scalar("SELECT metadata FROM memories WHERE id = $1")
        .bind("c10646-a")
        .fetch_one(slot.pool())
        .await
        .expect("clamped meta");
    assert_eq!(
        clamped[ai_memory::decision::CONTRADICTION_SCORE_KEY],
        json!(0.0)
    );
    store
        .reverse_conserve_contradiction_pg("c10646-a", "c10646-z")
        .await
        .expect("reverse reversed ids");
}

#[tokio::test]
async fn pg_run_contradiction_pass_covers_abstain_contradict_and_error_10646() {
    let Some(slot) = live_pg().await else {
        eprintln!(
            "skip pg_run_contradiction_pass_covers_abstain_contradict_and_error_10646: PG unset"
        );
        return;
    };
    let store = PostgresStore::connect(slot.url())
        .await
        .expect("connect pg");
    let ctx = CallerContext::for_agent("agent-pass".to_string());

    // Empty namespace yields zero report.
    let empty = store
        .run_contradiction_pass_pg(
            &ctx,
            "ns-empty-10646",
            10,
            Arc::new(HeuristicDecisionProvider),
            0.65,
        )
        .await
        .expect("empty pass");
    assert_eq!(empty.pairs_evaluated, 0);
    assert_eq!(empty.conserved, 0);

    let m1 = make_memory(
        "pass-10646-1",
        "ns-pass-10646",
        "agent-pass",
        "backup flag on",
        "service always enables automatic encrypted backup snapshots",
        Some("collective"),
    );
    let m2 = make_memory(
        "pass-10646-2",
        "ns-pass-10646",
        "agent-pass",
        "backup flag off",
        "service never enables automatic encrypted backup snapshots",
        Some("collective"),
    );
    store.store(&ctx, &m1).await.expect("store m1");
    store.store(&ctx, &m2).await.expect("store m2");

    // Abstained provider path.
    let abst = store
        .run_contradiction_pass_pg(
            &ctx,
            "ns-pass-10646",
            10,
            Arc::new(StubDecisionProvider {
                mode: StubMode::AlwaysAbstain,
            }),
            0.65,
        )
        .await
        .expect("abstain pass");
    assert_eq!(abst.pairs_evaluated, 1);
    assert_eq!(abst.abstained, 1);
    assert_eq!(abst.contradictions_found, 0);
    assert_eq!(abst.conserved, 0);

    // Contradicting provider path conserves the pair.
    let found = store
        .run_contradiction_pass_pg(
            &ctx,
            "ns-pass-10646",
            10,
            Arc::new(StubDecisionProvider {
                mode: StubMode::AlwaysContradict,
            }),
            0.65,
        )
        .await
        .expect("contradict pass");
    assert_eq!(found.pairs_evaluated, 1);
    assert_eq!(found.contradictions_found, 1);
    assert_eq!(found.conserved, 1);

    // Provider error surfaces as StoreError::BackendUnavailable.
    let err = store
        .run_contradiction_pass_pg(
            &ctx,
            "ns-pass-10646",
            10,
            Arc::new(StubDecisionProvider {
                mode: StubMode::AlwaysError,
            }),
            0.65,
        )
        .await
        .expect_err("provider error must fail closed");
    assert!(matches!(
        err,
        ai_memory::store::StoreError::BackendUnavailable { .. }
    ));
}

#[tokio::test]
async fn http_detect_contradiction_pg_covers_validation_authz_and_conserve_10646() {
    let Some(slot) = live_pg().await else {
        eprintln!(
            "skip http_detect_contradiction_pg_covers_validation_authz_and_conserve_10646: PG unset"
        );
        return;
    };
    let tmp = SidecarTempFile::new().expect("sidecar");
    let store = Arc::new(
        PostgresStore::connect(slot.url())
            .await
            .expect("connect pg"),
    );
    let router = build_pg_router(tmp.path(), store.clone());

    // Invalid id_a and id_b return 400.
    let (st_a, _) = send_detect(
        &router,
        Some("agent-owner"),
        &json!({"id_a": "bad id!", "id_b": "ok-id"}),
    )
    .await;
    assert_eq!(st_a, StatusCode::BAD_REQUEST);
    let (st_b, _) = send_detect(
        &router,
        Some("agent-owner"),
        &json!({"id_a": "ok-id", "id_b": "bad id!"}),
    )
    .await;
    assert_eq!(st_b, StatusCode::BAD_REQUEST);

    // Missing A returns 404.
    let (st_ma, body_ma) = send_detect(
        &router,
        Some("agent-owner"),
        &json!({"id_a": "no-such-a", "id_b": "no-such-b"}),
    )
    .await;
    assert_eq!(st_ma, StatusCode::NOT_FOUND);
    assert_eq!(body_ma["error"], json!("memory A not found"));

    let ctx = CallerContext::for_agent("agent-owner".to_string());
    let mem_a = make_memory(
        "http-pg-a",
        "ns-http-pg",
        "agent-owner",
        "tls enforce on",
        "production gateway always enables automatic tls certificate verification",
        Some("collective"),
    );
    let mem_b = make_memory(
        "http-pg-b",
        "ns-http-pg",
        "agent-owner",
        "tls enforce off",
        "production gateway never enables automatic tls certificate verification",
        Some("collective"),
    );
    store.store(&ctx, &mem_a).await.expect("store mem_a");

    // Missing B returns 404.
    let (st_mb, body_mb) = send_detect(
        &router,
        Some("agent-owner"),
        &json!({"id_a": "http-pg-a", "id_b": "no-such-b"}),
    )
    .await;
    assert_eq!(st_mb, StatusCode::NOT_FOUND);
    assert_eq!(body_mb["error"], json!("memory B not found"));

    store.store(&ctx, &mem_b).await.expect("store mem_b");

    // Detect without conserve.
    let (st_ok, body_ok) = send_detect(
        &router,
        Some("agent-owner"),
        &json!({"id_a": "http-pg-a", "id_b": "http-pg-b", "conserve": false}),
    )
    .await;
    assert_eq!(st_ok, StatusCode::OK);
    assert_eq!(body_ok["conserved"], json!(false));
    assert_eq!(body_ok["memory_a"]["id"], json!("http-pg-a"));
    assert_eq!(body_ok["memory_b"]["id"], json!("http-pg-b"));

    // Non-owner trying to conserve collective rows is refused 403 when contradiction detected.
    let (st_other, body_other) = send_detect(
        &router,
        Some("agent-other"),
        &json!({"id_a": "http-pg-a", "id_b": "http-pg-b", "conserve": true}),
    )
    .await;
    if body_ok["contradicts"] == json!(true) {
        assert_eq!(st_other, StatusCode::FORBIDDEN, "body={body_other}");
        // Owner can conserve.
        let (st_cons, body_cons) = send_detect(
            &router,
            Some("agent-owner"),
            &json!({"id_a": "http-pg-a", "id_b": "http-pg-b", "conserve": true}),
        )
        .await;
        assert_eq!(st_cons, StatusCode::OK, "body={body_cons}");
        assert_eq!(body_cons["conserved"], json!(true));
        assert!(body_cons["winner_id"].is_string());
        assert!(body_cons["loser_id"].is_string());
    } else {
        assert_eq!(st_other, StatusCode::OK, "body={body_other}");
    }
}
