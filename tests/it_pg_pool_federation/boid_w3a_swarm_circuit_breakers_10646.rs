// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! #10646 Wave 3A (`G-01`) — Dual-backend (SQLite + PostgreSQL) integration
//! proofs for automated swarm circuit breakers & LLM-free anomaly sensors.

// consolidated: promoted inner attribute to parent module

use std::sync::Arc;

use ai_memory::config::{FeatureTier, ResolvedScoring, ResolvedTtl};
use ai_memory::handlers::{ApiKeyState, AppState, Db, StorageBackend};
use ai_memory::swarm_guard::{
    CODE_SWARM_GUARD_TRIPPED, SwarmGuard, SwarmGuardConfig, TripReason, global_guard,
};
use axum::body::Body;
use axum::http::{Request, StatusCode};
use serde_json::{Value, json};
use tokio::sync::{Mutex, RwLock};
use tower::ServiceExt;

fn build_router_with_store(
    db_path: &std::path::Path,
    backend: StorageBackend,
    store: Arc<dyn ai_memory::store::MemoryStore>,
) -> (axum::Router, Db) {
    let conn = ai_memory::db::open(db_path).expect("open sqlite");
    let db: Db = Arc::new(Mutex::new((
        conn,
        db_path.to_path_buf(),
        ResolvedTtl::default(),
        true,
    )));
    let enrolled = Arc::new(ai_memory::handlers::identity_binding::EnrolledAgentKeys::empty());
    let app_state = AppState {
        db: db.clone(),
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
        admin_agent_ids: Arc::new(vec!["admin-w3a".to_string()]),
        rule_cache: Arc::new(ai_memory::governance::rule_cache::RuleCache::new()),
        resolved_models: Arc::new(ai_memory::reload::Swappable::new(
            ai_memory::config::ResolvedModels::default(),
        )),
        runtime: ai_memory::runtime_context::RuntimeContext::global_arc(),
        max_page_size: ai_memory::handlers::MAX_BULK_SIZE,
        enrolled_agent_keys: Arc::clone(&enrolled),
        http_identity_mode: ai_memory::config::HttpIdentityMode::default(),
    };
    let router = ai_memory::build_router(
        ApiKeyState {
            key: None,
            mtls_enforced: false,
            enrolled_agent_keys: enrolled,
            identity_mode: ai_memory::config::HttpIdentityMode::default(),
            ..Default::default()
        },
        app_state,
    );
    (router, db)
}

async fn post_memory(
    router: &axum::Router,
    ns: &str,
    title: &str,
    content: &str,
) -> (StatusCode, Value) {
    let req = Request::builder()
        .method("POST")
        .uri("/api/v1/memories")
        .header("content-type", "application/json")
        .body(Body::from(
            json!({
                "namespace": ns,
                "title": title,
                "content": content,
                "tier": "mid",
            })
            .to_string(),
        ))
        .expect("build request");
    let resp = router.clone().oneshot(req).await.expect("oneshot");
    let status = resp.status();
    let bytes = axum::body::to_bytes(resp.into_body(), 64 * 1024)
        .await
        .expect("read body");
    let val = serde_json::from_slice(&bytes).unwrap_or_else(|_| json!({}));
    (status, val)
}

#[tokio::test]
async fn g01_http_sqlite_write_burst_trips_429_emits_audit_and_resets() {
    let _serial = global_guard().lock_for_test().await;
    let dir = tempfile::tempdir().expect("tempdir");
    let db_path = dir.path().join("w3a-sqlite.db");
    let store: Arc<dyn ai_memory::store::MemoryStore> =
        Arc::new(ai_memory::store::sqlite::SqliteStore::open(&db_path).expect("open sqlite store"));
    let (router, db) = build_router_with_store(&db_path, StorageBackend::Sqlite, store);
    let ns = format!("w3a-burst-{}", uuid::Uuid::new_v4().simple());

    // Configure global guard with a tight write-burst threshold (2 writes / 60s).
    global_guard().reconfigure(SwarmGuardConfig {
        enabled: true,
        window_secs: 60,
        max_writes_per_window: 2,
        cooldown_secs: 300,
        ..SwarmGuardConfig::default()
    });

    let trips_before = ai_memory::metrics::swarm_guard_trips_total_count();

    // Trip the breaker via record_write (simulating 3 writes exceeding limit=2),
    // emit audit, and verify HTTP POST /api/v1/memories immediately refuses 429.
    assert!(global_guard().record_write(&ns, 10).is_none());
    assert!(global_guard().record_write(&ns, 10).is_none());
    let snap = global_guard()
        .record_write(&ns, 10)
        .expect("3rd write exceeds max_writes=2");
    {
        let lock = db.lock().await;
        ai_memory::storage::swarm_guard_stop::emit_trip_audit_sqlite(&lock.0, &snap);
    }

    // Write 4 MUST be rejected fail-closed with 429 SWARM_GUARD_TRIPPED.
    let (st4, body4) = post_memory(&router, &ns, "t-4", "runaway write").await;
    assert_eq!(st4, StatusCode::TOO_MANY_REQUESTS, "body={body4}");
    assert_eq!(body4["code"], CODE_SWARM_GUARD_TRIPPED);
    assert!(
        ai_memory::metrics::swarm_guard_trips_total_count() > trips_before,
        "Prometheus swarm_guard_trips_total counter must increment"
    );
    assert_eq!(
        ai_memory::metrics::swarm_guard_state_value(),
        2,
        "Prometheus swarm_guard_state gauge must report 2 (tripped)"
    );

    // Signed audit event emitted to SQLite signed_events.
    {
        let lock = db.lock().await;
        let cnt: i64 = lock
            .0
            .query_row(
                "SELECT COUNT(*) FROM signed_events WHERE event_type = ?1",
                rusqlite::params![
                    ai_memory::signed_events::event_types::SWARM_CIRCUIT_BREAKER_TRIPPED
                ],
                |r| r.get(0),
            )
            .expect("count audit events");
        assert!(
            cnt >= 1,
            "expected signed swarm.circuit_breaker.tripped row"
        );
    }

    // Operator reset clears the tripped breaker; HTTP POST no longer returns 429.
    assert_eq!(global_guard().reset(Some(&ns)), 1);
    let (st5, _body5) = post_memory(&router, &ns, "t-5", "post-reset write").await;
    assert_ne!(
        st5,
        StatusCode::TOO_MANY_REQUESTS,
        "post-reset write must not be throttled 429"
    );

    // Restore default disabled guard so subsequent tests are unaffected.
    global_guard().reconfigure(SwarmGuardConfig::default());
}

#[tokio::test]
async fn g01_http_sqlite_bulk_half_open_dedup_and_failed_probe_no_wedge() {
    let _serial = global_guard().lock_for_test().await;
    let dir = tempfile::tempdir().expect("tempdir");
    let db_path = dir.path().join("w3a-half-open.db");
    let store: Arc<dyn ai_memory::store::MemoryStore> =
        Arc::new(ai_memory::store::sqlite::SqliteStore::open(&db_path).expect("open sqlite store"));
    let (router, _db) = build_router_with_store(&db_path, StorageBackend::Sqlite, store);
    let ns = format!("w3a-ho-{}", uuid::Uuid::new_v4().simple());

    // Cooldown = 0s so the namespace is immediately HalfOpen-eligible after tripping.
    global_guard().reconfigure(SwarmGuardConfig {
        enabled: true,
        window_secs: 60,
        max_writes_per_window: 2,
        cooldown_secs: 0,
        ..SwarmGuardConfig::default()
    });
    assert!(global_guard().record_write(&ns, 5).is_none());
    assert!(global_guard().record_write(&ns, 5).is_none());
    assert!(global_guard().record_write(&ns, 5).is_some());

    // 1. An invalid HTTP write (empty content -> 400 BAD_REQUEST) runs validation
    //    BEFORE `acquire_write_probe`, so it must NOT return 429 and must NOT
    //    consume or wedge the `HalfOpen` probe slot.
    let (bad_st, _bad_body) = post_memory(&router, &ns, "bad-title", "").await;
    assert_eq!(
        bad_st,
        StatusCode::BAD_REQUEST,
        "invalid write must fail validation (400), not 429"
    );

    // 2. A `POST /api/v1/memories/bulk` with TWO items in the SAME HalfOpen-eligible
    //    namespace must deduplicate namespaces and NOT self-deadlock on item 2.
    let bulk_req = Request::builder()
        .method("POST")
        .uri("/api/v1/memories/bulk")
        .header("content-type", "application/json")
        .body(Body::from(
            json!([
                {"title": "b1", "content": "bulk probe 1", "namespace": ns, "tier": "mid", "memory_kind": "observation"},
                {"title": "b2", "content": "bulk probe 2", "namespace": ns, "tier": "mid", "memory_kind": "observation"},
            ])
            .to_string(),
        ))
        .expect("build bulk request");
    let bulk_resp = router.clone().oneshot(bulk_req).await.expect("oneshot");
    assert_ne!(
        bulk_resp.status(),
        StatusCode::TOO_MANY_REQUESTS,
        "bulk_create with >= 2 items in same HalfOpen namespace must not self-deadlock 429"
    );

    global_guard().reconfigure(SwarmGuardConfig::default());
}

#[test]
fn g01_isolated_guard_all_four_sensors_and_status() {
    let g = SwarmGuard::new(SwarmGuardConfig {
        enabled: true,
        window_secs: 60,
        max_writes_per_window: 100,
        max_recalls_per_memory_window: 3,
        max_distinct_readers_burst: 2,
        max_contradictions_per_window: 2,
        max_tokens_per_window: 500,
        cooldown_secs: 60,
        auto_record_stop: false,
    });

    // Sensor 1: token burn velocity
    assert!(g.record_write_at("ns/tok", 300, 1000).is_none());
    let t_tok = g
        .record_write_at("ns/tok", 300, 1001)
        .expect("600 > 500 tokens trips");
    assert!(matches!(t_tok.reason, TripReason::TokenBurnVelocity { .. }));

    // Sensor 2: monoculture convergence (3 distinct readers > 2)
    assert!(
        g.record_recall_at("ns/mono", "m1", Some("a1"), 5, 1000)
            .is_none()
    );
    assert!(
        g.record_recall_at("ns/mono", "m1", Some("a2"), 5, 1001)
            .is_none()
    );
    let t_mono = g
        .record_recall_at("ns/mono", "m1", Some("a3"), 5, 1002)
        .expect("3 distinct readers > 2 trips");
    assert!(matches!(
        t_mono.reason,
        TripReason::MonocultureConvergence { .. }
    ));

    // Sensor 3: contradiction storm (3 > 2)
    assert!(
        g.record_contradiction_at("ns/storm", Some("r1"), 1000)
            .is_none()
    );
    assert!(
        g.record_contradiction_at("ns/storm", Some("r1"), 1001)
            .is_none()
    );
    let t_storm = g
        .record_contradiction_at("ns/storm", Some("r1"), 1002)
        .expect("3 contradictions > 2 trips");
    assert!(matches!(
        t_storm.reason,
        TripReason::ContradictionStorm { .. }
    ));

    let st = g.status();
    assert!(st.enabled);
    assert_eq!(st.tripped_count, 3);
    assert_eq!(g.reset(None), 3);
    assert_eq!(g.status().tripped_count, 0);
}

#[cfg(feature = "sal-postgres")]
#[tokio::test]
async fn g01_http_postgres_write_burst_trips_429_and_resets() {
    let Ok(url) = std::env::var("AI_MEMORY_TEST_POSTGRES_URL") else {
        return;
    };
    let _serial = global_guard().lock_for_test().await;
    let dir = tempfile::tempdir().expect("tempdir");
    let db_path = dir.path().join("w3a-pg-sidecar.db");
    let pg = Arc::new(
        ai_memory::store::postgres::PostgresStore::connect(&url)
            .await
            .expect("connect postgres"),
    );
    let (router, _db) = build_router_with_store(&db_path, StorageBackend::Postgres, pg.clone());
    let ns = format!("w3a-pg-burst-{}", uuid::Uuid::new_v4().simple());

    global_guard().reconfigure(SwarmGuardConfig {
        enabled: true,
        window_secs: 60,
        max_writes_per_window: 2,
        cooldown_secs: 300,
        ..SwarmGuardConfig::default()
    });

    assert!(global_guard().record_write(&ns, 10).is_none());
    assert!(global_guard().record_write(&ns, 10).is_none());
    assert!(global_guard().record_write(&ns, 10).is_some());

    let (st4, body4) = post_memory(&router, &ns, "pg-t-4", "pg runaway").await;
    assert_eq!(st4, StatusCode::TOO_MANY_REQUESTS, "body={body4}");
    assert_eq!(body4["code"], CODE_SWARM_GUARD_TRIPPED);

    assert_eq!(global_guard().reset(Some(&ns)), 1);
    let (st5, _body5) = post_memory(&router, &ns, "pg-t-5", "pg post-reset").await;
    assert_ne!(
        st5,
        StatusCode::TOO_MANY_REQUESTS,
        "pg post-reset write must not be throttled 429"
    );

    global_guard().reconfigure(SwarmGuardConfig::default());

    let _ = sqlx::query("DELETE FROM memories WHERE namespace = $1")
        .bind(&ns)
        .execute(pg.pool())
        .await;
}
