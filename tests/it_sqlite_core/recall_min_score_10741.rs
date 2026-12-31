// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! #10741 — Optional `min_score` relevance cutoff on `memory_recall`
//! across MCP (keyword, hybrid, hybrid+rerank), HTTP (GET + POST),
//! CLI (`clap` + `cli::recall::run`), session-ring non-leak, observation
//! ledger parity, and visibility/budget non-bypass invariants.

use ai_memory::cli::{CliOutput, recall as cli_recall};
use ai_memory::config::{AppConfig, FeatureTier, HttpIdentityMode, ResolvedScoring, ResolvedTtl};
use ai_memory::db;
use ai_memory::embeddings::Embed;
use ai_memory::handlers::identity_binding::EnrolledAgentKeys;
use ai_memory::handlers::{ApiKeyState, AppState, Db, StorageBackend};
use ai_memory::mcp::handle_recall;
use ai_memory::models::{
    LifecycleState, Memory, MemoryKind, RecallBody, RecallQuery, RecallRequest, Tier,
};
use ai_memory::profile::Profile;
use ai_memory::reranker::{
    BatchedReranker, CrossEncoder, SessionRecallTracker, apply_session_recency_boost_with_min_score,
};
use ai_memory::validate::validate_min_score;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use clap::Parser;
use http_body_util::BodyExt;
use serde_json::{Value, json};
use std::path::Path;
use std::sync::Arc;
use tower::ServiceExt;

const SHARED_KEY: &str = "test-10741-key";

#[derive(Parser)]
struct TestRecallCli {
    #[command(flatten)]
    recall: cli_recall::RecallArgs,
}

struct StubEmbedder;

impl Embed for StubEmbedder {
    fn embed(&self, text: &str) -> anyhow::Result<Vec<f32>> {
        if text.to_ascii_lowercase().contains("pgvector") {
            Ok(vec![1.0, 0.0, 0.0, 0.0])
        } else {
            Ok(vec![0.0, 1.0, 0.0, 0.0])
        }
    }

    fn space_fingerprint(&self) -> String {
        "stub:4".to_string()
    }

    fn embedding_dim(&self) -> Option<usize> {
        Some(4)
    }
}

fn test_scratch_dir(label: &str) -> std::path::PathBuf {
    let base = std::env::var("TMPDIR").map_or_else(
        |_| {
            std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .join(".local-runs")
                .join("tmp")
        },
        std::path::PathBuf::from,
    );
    let dir = base.join(format!("recall-min-score-{label}-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&dir).expect("create disk-backed scratch dir");
    dir
}

fn make_mem(id: &str, title: &str, content: &str, ns: &str, tier: Tier, priority: i32) -> Memory {
    let now = chrono::Utc::now().to_rfc3339();
    Memory {
        id: id.to_string(),
        tier,
        namespace: ns.to_string(),
        title: title.to_string(),
        content: content.to_string(),
        tags: vec!["bench".to_string()],
        priority,
        created_at: now.clone(),
        updated_at: now,
        metadata: json!({"scope": "collective", "agent_id": "ai:admin"}),
        memory_kind: MemoryKind::Observation,
        lifecycle_state: LifecycleState::Open,
        ..Memory::default()
    }
}

fn build_sqlite_router(db_path: &Path) -> axum::Router {
    let conn = db::open(db_path).expect("open sqlite");
    let db_arc: Db = Arc::new(tokio::sync::Mutex::new((
        conn,
        db_path.to_path_buf(),
        ResolvedTtl::default(),
        false,
    )));
    #[cfg(feature = "sal")]
    let store: Arc<dyn ai_memory::store::MemoryStore> =
        Arc::new(ai_memory::store::sqlite::SqliteStore::open(db_path).expect("open sqlite store"));

    let app_state = AppState {
        db: Arc::clone(&db_arc),
        resolved_ttl: std::sync::Arc::new(ai_memory::config::ResolvedTtl::default()),
        embedder: Arc::new(None),
        vector_index: Arc::new(tokio::sync::RwLock::new(None)),
        federation: Arc::new(None),
        tier_config: Arc::new(FeatureTier::Keyword.config()),
        scoring: Arc::new(ResolvedScoring::default()),
        profile: Arc::new(Profile::full()),
        mcp_config: Arc::new(None),
        active_keypair: Arc::new(None),
        family_embeddings: Arc::new(tokio::sync::RwLock::new(Some(Vec::new()))),
        storage_backend: StorageBackend::Sqlite,
        #[cfg(feature = "sal")]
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
        admin_agent_ids: Arc::new(vec!["ai:admin".to_string()]),
        rule_cache: Arc::new(ai_memory::governance::rule_cache::RuleCache::new()),
        resolved_models: Arc::new(ai_memory::reload::Swappable::new(
            ai_memory::config::ResolvedModels::default(),
        )),
        runtime: ai_memory::runtime_context::RuntimeContext::global_arc(),
        max_page_size: ai_memory::handlers::MAX_BULK_SIZE,
        enrolled_agent_keys: Arc::new(EnrolledAgentKeys::empty()),
        http_identity_mode: HttpIdentityMode::default(),
    };
    ai_memory::handlers::admin_role::mark_request_authn_configured(true);
    let api_key_state = ApiKeyState {
        key: Some(SHARED_KEY.to_string()),
        mtls_enforced: false,
        enrolled_agent_keys: Arc::clone(&app_state.enrolled_agent_keys),
        identity_mode: app_state.http_identity_mode,
        auth_backoff: ai_memory::handlers::auth_backoff::AuthFailurePolicy::default(),
    };
    ai_memory::build_router(api_key_state, app_state)
}

#[test]
fn validate_min_score_table_driven_bounds() {
    const VALID: &[f64] = &[0.0, 0.001, 0.25, 0.5, 1.0, 1.05, 10.0, 1e308];
    const INVALID: &[f64] = &[
        -0.0,
        -0.0001,
        -0.5,
        -1.0,
        f64::NAN,
        f64::INFINITY,
        f64::NEG_INFINITY,
    ];
    for &v in VALID {
        assert!(
            validate_min_score(v).is_ok(),
            "expected finite non-negative {v} to be accepted"
        );
    }

    for &v in INVALID {
        let err = validate_min_score(v)
            .expect_err(&format!("expected invalid min_score {v:?} to be rejected"));
        assert!(
            err.to_string().contains("finite number >= 0.0"),
            "unexpected error for {v:?}: {err}"
        );
    }
}

#[test]
fn apply_min_score_filter_inclusive_boundary_and_fail_closed() {
    let rows = vec![
        (
            make_mem("m1", "exact", "exact hit", "default", Tier::Mid, 5),
            0.85,
        ),
        (
            make_mem("m2", "boundary", "boundary hit", "default", Tier::Mid, 5),
            0.50,
        ),
        (
            make_mem("m3", "filler", "low score filler", "default", Tier::Mid, 5),
            0.499,
        ),
        (
            make_mem("m4", "nan", "nan score", "default", Tier::Mid, 5),
            f64::NAN,
        ),
        (
            make_mem("m5", "posinf", "inf score", "default", Tier::Mid, 5),
            f64::INFINITY,
        ),
        (
            make_mem("m6", "neginf", "neginf score", "default", Tier::Mid, 5),
            f64::NEG_INFINITY,
        ),
    ];

    // None -> untouched (100% backwards-compatible)
    let kept_none = cli_recall::apply_min_score_filter(rows.clone(), None);
    assert_eq!(kept_none.len(), 6);

    // Some(0.50) -> inclusive boundary keeps m1 & m2; drops m3 (< 0.50) and all non-finite scores (NaN, +Inf, -Inf)
    let kept_half = cli_recall::apply_min_score_filter(rows.clone(), Some(0.50));
    let ids: Vec<&str> = kept_half.iter().map(|(m, _)| m.id.as_str()).collect();
    assert_eq!(ids, vec!["m1", "m2"]);

    // Some(0.0) -> still drops NaN and +/-Inf scores
    let kept_zero = cli_recall::apply_min_score_filter(rows.clone(), Some(0.0));
    let ids_zero: Vec<&str> = kept_zero.iter().map(|(m, _)| m.id.as_str()).collect();
    assert_eq!(ids_zero, vec!["m1", "m2", "m3"]);

    // High threshold -> empty result (never panics)
    let kept_high = cli_recall::apply_min_score_filter(rows.clone(), Some(2.0));
    assert!(kept_high.is_empty());

    // Non-finite or negative (including -0.0) threshold bypassing validation -> fail closed (empty)
    assert!(cli_recall::apply_min_score_filter(rows.clone(), Some(f64::NAN)).is_empty());
    assert!(cli_recall::apply_min_score_filter(rows.clone(), Some(f64::INFINITY)).is_empty());
    assert!(cli_recall::apply_min_score_filter(rows.clone(), Some(-0.0)).is_empty());
    assert!(cli_recall::apply_min_score_filter(rows, Some(-0.1)).is_empty());
}

#[test]
fn session_ring_does_not_record_min_score_dropped_rows() {
    let tracker = SessionRecallTracker::new();
    let sid = "sess-min-score-10741";
    let candidates = vec![
        (
            make_mem("gold", "gold", "gold", "default", Tier::Long, 10),
            0.80,
        ),
        (
            make_mem("filler", "filler", "filler", "default", Tier::Short, 1),
            0.48,
        ),
    ];

    // Turn 1: min_score = 0.50 drops filler (0.48) so it MUST NOT enter session ring.
    let turn1 = apply_session_recency_boost_with_min_score(
        candidates.clone(),
        Some(sid),
        &tracker,
        Some(0.50),
    );
    let ids1: Vec<&str> = turn1.iter().map(|(m, _)| m.id.as_str()).collect();
    assert_eq!(ids1, vec!["gold"]);

    // Turn 2: if filler had leaked into the ring, 0.48 + 0.05 = 0.53 would pass 0.50!
    // It must remain unboosted (0.48) and stay dropped.
    let turn2 =
        apply_session_recency_boost_with_min_score(candidates, Some(sid), &tracker, Some(0.50));
    let ids2: Vec<&str> = turn2.iter().map(|(m, _)| m.id.as_str()).collect();
    assert_eq!(ids2, vec!["gold"]);
    assert!(
        turn2[0].1 > 0.80,
        "surviving gold row must receive +0.05 session recency boost on turn 2"
    );
}

#[test]
fn clap_and_dto_round_trip_min_score_across_mcp_http_cli() {
    let parsed_pos = TestRecallCli::try_parse_from(["recall", "postgres", "--min-score", "0.5"])
        .expect("clap parses positive --min-score");
    assert_eq!(parsed_pos.recall.min_score, Some(0.5));

    let parsed_neg = TestRecallCli::try_parse_from(["recall", "postgres", "--min-score", "-0.2"])
        .expect("clap passes negative --min-score to validate_min_score");
    assert_eq!(parsed_neg.recall.min_score, Some(-0.2));
    assert!(validate_min_score(parsed_neg.recall.min_score.unwrap()).is_err());

    let mcp_req = RecallRequest::from_mcp_params(&json!({
        "context": "quantum cryptography",
        "min_score": 0.42
    }))
    .expect("from_mcp_params");
    assert_eq!(mcp_req.min_score, Some(0.42));

    assert!(
        RecallRequest::from_mcp_params(&json!({
            "context": "quantum cryptography",
            "min_score": "not-a-number"
        }))
        .is_err(),
        "MCP must reject non-numeric min_score"
    );

    let body: RecallBody = serde_json::from_value(json!({
        "context": "quantum cryptography",
        "min_score": 0.65
    }))
    .expect("deserialize RecallBody");
    assert_eq!(RecallRequest::from_http_body(&body).min_score, Some(0.65));

    let query: RecallQuery = serde_json::from_value(json!({
        "context": "quantum cryptography",
        "min_score": 0.33
    }))
    .expect("deserialize RecallQuery");
    assert_eq!(RecallRequest::from_http_query(&query).min_score, Some(0.33));
}

fn seed_scored_corpus(conn: &rusqlite::Connection) {
    let gold = make_mem(
        "gold-10741",
        "postgres pgvector hnsw recall tuning",
        "postgres pgvector hnsw recall tuning eliminates gin pending list stalls",
        "bench",
        Tier::Long,
        10,
    );
    db::insert(conn, &gold).expect("store gold");

    let filler = make_mem(
        "filler-10741",
        "misc cafeteria menu",
        "weekly lunch notes mentioning recall of lettuce crates",
        "bench",
        Tier::Short,
        1,
    );
    db::insert(conn, &filler).expect("store filler");
}

#[test]
fn mcp_recall_min_score_keyword_hybrid_and_rerank_branches() {
    let dir = test_scratch_dir("mcp");
    let db_path = dir.join("test.db");
    let conn = db::open(&db_path).expect("open db");
    seed_scored_corpus(&conn);

    // Seed embeddings for hybrid + hybrid+rerank branches
    let emb = StubEmbedder;
    db::set_embedding(
        &conn,
        "gold-10741",
        &emb.embed("pgvector").unwrap(),
        &emb.space_fingerprint(),
    )
    .expect("set gold embedding");
    db::set_embedding(
        &conn,
        "filler-10741",
        &emb.embed("cafeteria").unwrap(),
        &emb.space_fingerprint(),
    )
    .expect("set filler embedding");

    let cfg = AppConfig::default();
    let ttl = cfg.effective_ttl();
    let scoring = cfg.effective_scoring();
    let reranker = BatchedReranker::new(CrossEncoder::new());

    // 1. Keyword branch
    let base_params = json!({
        "context": "postgres pgvector hnsw recall tuning",
        "namespace": "bench",
        "limit": 5
    });
    let base_resp = handle_recall(
        &conn,
        &base_params,
        None,
        None,
        None,
        false,
        &ttl,
        &scoring,
        None,
    )
    .expect("baseline keyword recall");
    let base_mems = base_resp["memories"].as_array().expect("memories array");
    assert_eq!(base_mems.len(), 2, "expected gold + filler in baseline");
    let cutoff = f64::midpoint(
        base_mems[0]["score"].as_f64().unwrap(),
        base_mems[1]["score"].as_f64().unwrap(),
    );

    let filtered_params = json!({
        "context": "postgres pgvector hnsw recall tuning",
        "namespace": "bench",
        "limit": 5,
        "min_score": cutoff
    });
    let filtered_resp = handle_recall(
        &conn,
        &filtered_params,
        None,
        None,
        None,
        false,
        &ttl,
        &scoring,
        None,
    )
    .expect("filtered keyword recall");
    assert_eq!(filtered_resp["count"].as_u64(), Some(1));

    // 2. Hybrid branch (embedder present, no reranker)
    let hyb_base = handle_recall(
        &conn,
        &base_params,
        Some(&emb),
        None,
        None,
        false,
        &ttl,
        &scoring,
        None,
    )
    .expect("baseline hybrid recall");
    assert_eq!(hyb_base["mode"].as_str(), Some("hybrid"));
    let hyb_mems = hyb_base["memories"].as_array().unwrap();
    assert_eq!(hyb_mems.len(), 2);
    let hyb_cutoff = f64::midpoint(
        hyb_mems[0]["score"].as_f64().unwrap(),
        hyb_mems[1]["score"].as_f64().unwrap(),
    );
    let hyb_filtered = handle_recall(
        &conn,
        &json!({
            "context": "postgres pgvector hnsw recall tuning",
            "namespace": "bench",
            "limit": 5,
            "min_score": hyb_cutoff
        }),
        Some(&emb),
        None,
        None,
        false,
        &ttl,
        &scoring,
        None,
    )
    .expect("filtered hybrid recall");
    assert_eq!(hyb_filtered["mode"].as_str(), Some("hybrid"));
    assert_eq!(hyb_filtered["count"].as_u64(), Some(1));

    // 3. Hybrid + rerank branch
    let rr_base = handle_recall(
        &conn,
        &base_params,
        Some(&emb),
        None,
        Some(&reranker),
        false,
        &ttl,
        &scoring,
        None,
    )
    .expect("baseline hybrid+rerank recall");
    assert_eq!(rr_base["mode"].as_str(), Some("hybrid+rerank"));
    let rr_mems = rr_base["memories"].as_array().unwrap();
    assert_eq!(rr_mems.len(), 2);
    let rr_cutoff = f64::midpoint(
        rr_mems[0]["score"].as_f64().unwrap(),
        rr_mems[1]["score"].as_f64().unwrap(),
    );
    let rr_filtered = handle_recall(
        &conn,
        &json!({
            "context": "postgres pgvector hnsw recall tuning",
            "namespace": "bench",
            "limit": 5,
            "min_score": rr_cutoff
        }),
        Some(&emb),
        None,
        Some(&reranker),
        false,
        &ttl,
        &scoring,
        None,
    )
    .expect("filtered hybrid+rerank recall");
    assert_eq!(rr_filtered["mode"].as_str(), Some("hybrid+rerank"));
    assert_eq!(rr_filtered["count"].as_u64(), Some(1));

    // 4. budget_tokens=0 non-bypass even with min_score=0.0
    let zero_budget = handle_recall(
        &conn,
        &json!({
            "context": "postgres pgvector hnsw recall tuning",
            "namespace": "bench",
            "budget_tokens": 0,
            "min_score": 0.0
        }),
        None,
        None,
        None,
        false,
        &ttl,
        &scoring,
        None,
    )
    .expect("budget_tokens=0 with min_score=0.0");
    assert_eq!(zero_budget["count"].as_u64(), Some(0));

    // 5. Negative min_score refused cleanly
    let err = handle_recall(
        &conn,
        &json!({ "context": "postgres pgvector", "min_score": -0.25 }),
        None,
        None,
        None,
        false,
        &ttl,
        &scoring,
        None,
    )
    .expect_err("negative min_score must error");
    assert!(
        err.contains("finite number >= 0.0"),
        "unexpected MCP error: {err}"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn http_get_post_ledger_parity_visibility_and_400_refusals() {
    let dir = test_scratch_dir("http");
    let db_path = dir.join("test.db");
    {
        let conn = db::open(&db_path).expect("open db");
        seed_scored_corpus(&conn);
        // Add a cross-agent private row to prove min_score=0.0 never bypasses visibility.
        let mut private_other = make_mem(
            "private-other-10741",
            "postgres pgvector secret",
            "postgres pgvector hnsw recall tuning private secret",
            "bench",
            Tier::Long,
            10,
        );
        private_other.metadata = json!({"scope": "private", "agent_id": "ai:other-agent"});
        db::insert(&conn, &private_other).expect("store private other");
    }

    let app = build_sqlite_router(&db_path);

    // 1. Baseline POST returns both collective rows (never private-other-10741)
    let req = Request::builder()
        .method("POST")
        .uri("/api/v1/recall")
        .header("content-type", "application/json")
        .header("x-api-key", SHARED_KEY)
        .header("x-agent-id", "ai:admin")
        .body(Body::from(
            json!({
                "context": "postgres pgvector hnsw recall tuning",
                "namespace": "bench",
                "limit": 5,
                "min_score": 0.0
            })
            .to_string(),
        ))
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    let base: Value = serde_json::from_slice(&bytes).unwrap();
    let base_mems = base["memories"].as_array().unwrap();
    assert_eq!(
        base_mems.len(),
        2,
        "private row from another agent must stay hidden even with min_score=0.0"
    );
    let cutoff = f64::midpoint(
        base_mems[0]["score"].as_f64().unwrap(),
        base_mems[1]["score"].as_f64().unwrap(),
    );

    // 2. POST with min_score drops filler AND does NOT write dropped filler into recall_observations
    let req = Request::builder()
        .method("POST")
        .uri("/api/v1/recall")
        .header("content-type", "application/json")
        .header("x-api-key", SHARED_KEY)
        .header("x-agent-id", "ai:admin")
        .body(Body::from(
            json!({
                "context": "postgres pgvector hnsw recall tuning",
                "namespace": "bench",
                "limit": 5,
                "min_score": cutoff
            })
            .to_string(),
        ))
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    let filtered: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(filtered["count"].as_u64(), Some(1));
    let filtered_recall_id = filtered["recall_id"].as_str().expect("recall_id");
    {
        let conn = db::open(&db_path).expect("reopen db");
        let mut stmt = conn
            .prepare("SELECT memory_id FROM recall_observations WHERE recall_id = ?1")
            .expect("prepare obs query");
        let recorded_ids: Vec<String> = stmt
            .query_map([filtered_recall_id], |r| r.get(0))
            .expect("query obs")
            .filter_map(Result::ok)
            .collect();
        assert_eq!(
            recorded_ids,
            vec!["gold-10741".to_string()],
            "SQLite HTTP Phase 2 must record ONLY post-min_score surviving rows"
        );
    }

    // 3. GET with valid min_score drops filler
    let req = Request::builder()
        .method("GET")
        .uri(format!(
            "/api/v1/recall?context=postgres+pgvector+hnsw+recall+tuning&namespace=bench&limit=5&min_score={cutoff:.6}"
        ))
        .header("x-api-key", SHARED_KEY)
        .header("x-agent-id", "ai:admin")
        .body(Body::empty())
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    let filtered_get: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(filtered_get["count"].as_u64(), Some(1));

    // 4. POST with huge finite 1e308 -> 200 OK empty
    let req = Request::builder()
        .method("POST")
        .uri("/api/v1/recall")
        .header("content-type", "application/json")
        .header("x-api-key", SHARED_KEY)
        .header("x-agent-id", "ai:admin")
        .body(Body::from(
            json!({
                "context": "postgres pgvector",
                "namespace": "bench",
                "min_score": 1e308
            })
            .to_string(),
        ))
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    let huge: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(huge["count"].as_u64(), Some(0));

    // 5. POST negative & non-numeric -> 4xx refusal
    let req = Request::builder()
        .method("POST")
        .uri("/api/v1/recall")
        .header("content-type", "application/json")
        .header("x-api-key", SHARED_KEY)
        .header("x-agent-id", "ai:admin")
        .body(Body::from(
            json!({ "context": "postgres pgvector", "min_score": -0.1 }).to_string(),
        ))
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    let body: Value = serde_json::from_slice(&bytes).unwrap();
    assert!(
        body["error"]
            .as_str()
            .unwrap_or("")
            .contains("finite number >= 0.0"),
        "unexpected 400 body: {body}"
    );

    let req = Request::builder()
        .method("POST")
        .uri("/api/v1/recall")
        .header("content-type", "application/json")
        .header("x-api-key", SHARED_KEY)
        .header("x-agent-id", "ai:admin")
        .body(Body::from(r#"{"context":"postgres","min_score":"high"}"#))
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    assert!(
        resp.status().is_client_error(),
        "non-numeric POST min_score must fail with 4xx, got {}",
        resp.status()
    );

    // 6. GET degenerate inputs -> 400 BAD_REQUEST
    for raw in ["-0.5", "NaN", "inf", "-inf", "abc", "1e309"] {
        let req = Request::builder()
            .method("GET")
            .uri(format!("/api/v1/recall?context=postgres&min_score={raw}"))
            .header("x-api-key", SHARED_KEY)
            .header("x-agent-id", "ai:admin")
            .body(Body::empty())
            .unwrap();
        let resp = app.clone().oneshot(req).await.unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::BAD_REQUEST,
            "GET min_score={raw} must return 400 BAD_REQUEST"
        );
        if raw == "-0.5" || raw == "NaN" || raw == "inf" || raw == "-inf" {
            let bytes = resp.into_body().collect().await.unwrap().to_bytes();
            let text = String::from_utf8_lossy(&bytes);
            assert!(
                text.contains("finite number >= 0.0") || text.contains("min_score"),
                "GET min_score={raw} error body missing reason: {text}"
            );
        }
    }

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn cli_recall_min_score_drops_filler_and_rejects_negative() {
    let dir = test_scratch_dir("cli");
    let db_path = dir.join("test.db");
    {
        let conn = db::open(&db_path).expect("open db");
        seed_scored_corpus(&conn);
    }

    let cfg = AppConfig::default();
    let mut base_args = cli_recall::RecallArgs {
        context: "postgres pgvector hnsw recall tuning".to_string(),
        namespace: Some("bench".to_string()),
        limit: 5,
        tags: None,
        since: None,
        until: None,
        valid_at: None,
        tier: Some("keyword".to_string()),
        as_agent: None,
        budget_tokens: None,
        context_tokens: None,
        session_default: false,
        include_archived: false,
        has_citations: false,
        source_uri_prefix: None,
        kind: None,
        confidence_tier: None,
        verbose_provenance: false,
        format: "json".to_string(),
        session_id: None,
        min_score: None,
        retracted_only: false,
    };

    let mut out_buf = Vec::new();
    let mut err_buf = Vec::new();
    {
        let mut out = CliOutput::from_std(&mut out_buf, &mut err_buf);
        cli_recall::run(&db_path, &base_args, true, &cfg, &mut out).expect("cli baseline");
    }
    let base: Value = serde_json::from_slice(&out_buf).expect("parse cli json");
    let base_mems = base["memories"].as_array().expect("cli memories");
    assert_eq!(base_mems.len(), 2);
    let cutoff = f64::midpoint(
        base_mems[0]["score"].as_f64().unwrap(),
        base_mems[1]["score"].as_f64().unwrap(),
    );

    base_args.min_score = Some(cutoff);
    out_buf.clear();
    err_buf.clear();
    {
        let mut out = CliOutput::from_std(&mut out_buf, &mut err_buf);
        cli_recall::run(&db_path, &base_args, true, &cfg, &mut out).expect("cli filtered");
    }
    let filtered: Value = serde_json::from_slice(&out_buf).expect("parse filtered cli json");
    assert_eq!(filtered["memories"].as_array().unwrap().len(), 1);

    base_args.min_score = Some(-0.2);
    out_buf.clear();
    err_buf.clear();
    {
        let mut out = CliOutput::from_std(&mut out_buf, &mut err_buf);
        let err = cli_recall::run(&db_path, &base_args, true, &cfg, &mut out)
            .expect_err("negative --min-score must fail");
        assert!(
            err.to_string().contains("finite number >= 0.0"),
            "unexpected CLI error: {err}"
        );
    }

    let _ = std::fs::remove_dir_all(&dir);
}
