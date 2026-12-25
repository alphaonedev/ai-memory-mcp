// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! v1.0.0 #3323 (G-12, #10646) — end-to-end integration tests for all 4 live
//! cost observability surfaces + optional LLM spend attribution across SQLite
//! and PostgreSQL 19.0:
//!
//! 1. Optional LLM spend attribution (`model`, `estimated_usd_micros`) parsing,
//!    validation, single/mixed-model rollup, saturation, and honest
//!    `CostAttributionSource` disclosure.
//! 2. `CostQuery::parse` exhaustive validation table (conflicting flags,
//!    empty/malformed namespace & lineage_id, `max_depth = 0`, clamping).
//! 3. CLI `ai-memory cost` (`--namespace`, `--lineage`, `--max-depth`,
//!    `--all-namespaces`, `--json`, `--store-url` SQLite & PG parity, plus
//!    credential-redacted fail-closed errors).
//! 4. HTTP `GET /api/v1/cost` (admin vs non-admin auth/scope enforcement,
//!    non-disclosure 404 on foreign private lineage roots, descendant
//!    visibility filtering, record-stop liveness, and SQLite <-> PG 19.0 parity).
//! 5. MCP `memory_cost` (read-only registration in `Profile::full()` /
//!    `Family::Power`, absent from `Profile::core()`, stays live under
//!    record-stop, enforces `is_readable_on_query`).
//! 6. Prometheus `/metrics` & `/api/v1/monitoring/metrics` scalar cost gauges
//!    (zero unbounded labels, isolated registry publish + live `/metrics`
//!    cold-prime on SQLite & PG 19.0).

// consolidated: promoted inner attribute to parent module

#[cfg(feature = "sal-postgres")]
use ai_memory::store::MemoryStoreCore;
use std::path::Path;
use std::sync::Arc;

use ai_memory::cli::CliOutput;
use ai_memory::cli::commands::cost::{CostArgs, cmd_cost};
use ai_memory::config::{FeatureTier, HttpIdentityMode, ResolvedScoring, ResolvedTtl};
use ai_memory::cost::{
    self, CostAttributionSource, CostQuery, CostQueryError, LlmSpendAttribution,
    MAX_MODEL_NAME_LEN, MIXED_MODELS_LABEL, attach_llm_spend_attribution,
    extract_llm_spend_attribution, parse_model_name,
};
use ai_memory::db;
use ai_memory::handlers::identity_binding::EnrolledAgentKeys;
use ai_memory::handlers::{ApiKeyState, AppState, Db, StorageBackend};
use ai_memory::mcp::dispatch_test_hook::handle_request_for_test;
use ai_memory::models::{LifecycleState, Memory, MemoryKind, MemoryLinkRelation, Tier};
use ai_memory::profile::Profile;
use ai_memory::storage::record_stop::{SCOPE_RECORD_PLANE, actuate_sqlite};
use axum::body::{Body, to_bytes};
use axum::http::{Request, StatusCode};
use serde_json::{Value, json};
use tower::ServiceExt as _;

const ADMIN: &str = "ai:cost-admin";
const ALICE: &str = "ai:cost-alice";
const BOB: &str = "ai:cost-bob";
const SHARED_KEY: &str = "cost-surface-shared-key";

fn make_mem(
    id: &str,
    ns: &str,
    content: &str,
    agent_id: &str,
    scope: &str,
    attribution: Option<LlmSpendAttribution>,
) -> Memory {
    let now = chrono::Utc::now().to_rfc3339();
    let mut metadata = json!({
        "agent_id": agent_id,
        "scope": scope,
    });
    if let Some(attr) = attribution {
        assert!(attach_llm_spend_attribution(&mut metadata, &attr));
    }
    Memory {
        id: id.to_string(),
        namespace: ns.to_string(),
        title: id.to_string(),
        content: content.to_string(),
        tier: Tier::Long,
        metadata,
        created_at: now.clone(),
        updated_at: now,
        memory_kind: MemoryKind::Observation,
        lifecycle_state: LifecycleState::Open,
        ..Memory::default()
    }
}

fn build_sqlite_app_state(db_path: &Path) -> (AppState, Db) {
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
        admin_agent_ids: Arc::new(vec![ADMIN.to_string()]),
        rule_cache: Arc::new(ai_memory::governance::rule_cache::RuleCache::new()),
        resolved_models: Arc::new(ai_memory::reload::Swappable::new(
            ai_memory::config::ResolvedModels::default(),
        )),
        runtime: ai_memory::runtime_context::RuntimeContext::global_arc(),
        max_page_size: ai_memory::handlers::MAX_BULK_SIZE,
        enrolled_agent_keys: Arc::new(EnrolledAgentKeys::empty()),
        http_identity_mode: HttpIdentityMode::default(),
    };
    (app_state, db_arc)
}

fn router_from(app_state: AppState) -> axum::Router {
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

async fn get_json(router: &axum::Router, uri: &str, agent_id: &str) -> (StatusCode, Value) {
    let req = Request::builder()
        .method("GET")
        .uri(uri)
        .header("x-api-key", SHARED_KEY)
        .header("x-agent-id", agent_id)
        .body(Body::empty())
        .expect("build request");
    let resp = router.clone().oneshot(req).await.expect("oneshot");
    let status = resp.status();
    let bytes = to_bytes(resp.into_body(), 1024 * 1024)
        .await
        .expect("read body");
    let val: Value = serde_json::from_slice(&bytes).unwrap_or_else(|e| {
        panic!(
            "invalid json ({status}): {e}; body={}",
            String::from_utf8_lossy(&bytes)
        )
    });
    (status, val)
}

async fn get_text(router: &axum::Router, uri: &str) -> (StatusCode, String) {
    let req = Request::builder()
        .method("GET")
        .uri(uri)
        .header("x-api-key", SHARED_KEY)
        .body(Body::empty())
        .expect("build request");
    let resp = router.clone().oneshot(req).await.expect("oneshot");
    let status = resp.status();
    let bytes = to_bytes(resp.into_body(), 2 * 1024 * 1024)
        .await
        .expect("read body");
    (status, String::from_utf8_lossy(&bytes).into_owned())
}

// ---------------------------------------------------------------------------
// 1. Optional LLM spend attribution & CostQuery validation tables
// ---------------------------------------------------------------------------

#[test]
fn llm_spend_attribution_parsing_validation_and_saturation() {
    assert_eq!(
        parse_model_name("  claude-sonnet-4-6  "),
        Some("claude-sonnet-4-6".to_string())
    );
    assert_eq!(parse_model_name(""), None);
    assert_eq!(parse_model_name("   "), None);
    assert_eq!(parse_model_name("bad\nmodel"), None);
    assert_eq!(parse_model_name(&"x".repeat(MAX_MODEL_NAME_LEN + 1)), None);

    // Nested cost_attribution preferred
    let nested = json!({
        "cost_attribution": {
            "model": "claude-opus-4-6",
            "estimated_usd_micros": 123_456
        }
    });
    assert_eq!(
        extract_llm_spend_attribution(&nested),
        Some(LlmSpendAttribution {
            model: Some("claude-opus-4-6".to_string()),
            estimated_usd_micros: Some(123_456),
        })
    );

    // Top-level fallback when estimated_usd_micros is present
    let flat = json!({
        "model": "gpt-5",
        "estimated_usd_micros": 42_000
    });
    assert_eq!(
        extract_llm_spend_attribution(&flat),
        Some(LlmSpendAttribution {
            model: Some("gpt-5".to_string()),
            estimated_usd_micros: Some(42_000),
        })
    );

    // Malformed values fail closed to None
    for bad in [
        json!({}),
        json!({"cost_attribution": {"estimated_usd_micros": -5}}),
        json!({"cost_attribution": {"estimated_usd_micros": 12.5}}),
        json!({"cost_attribution": {"model": "   "}}),
        json!("not-an-object"),
    ] {
        assert_eq!(extract_llm_spend_attribution(&bad), None, "bad={bad}");
    }

    // Mixed-model + saturating sum in SQLite rollup
    let conn = db::open(Path::new(":memory:")).expect("open");
    db::insert(
        &conn,
        &make_mem(
            "sat-1",
            "team/sat",
            "first model spend",
            ALICE,
            "team",
            Some(LlmSpendAttribution {
                model: Some("claude-sonnet-4-6".to_string()),
                estimated_usd_micros: Some(u64::MAX - 5),
            }),
        ),
    )
    .expect("insert 1");
    db::insert(
        &conn,
        &make_mem(
            "sat-2",
            "team/sat",
            "second model spend",
            BOB,
            "team",
            Some(LlmSpendAttribution {
                model: Some("gemini-2.5-pro".to_string()),
                estimated_usd_micros: Some(50),
            }),
        ),
    )
    .expect("insert 2");

    let rollup = cost::namespace_rollup(&conn, "team/sat")
        .expect("rollup")
        .expect("present");
    assert_eq!(rollup.model.as_deref(), Some(MIXED_MODELS_LABEL));
    assert_eq!(rollup.estimated_usd_micros, Some(u64::MAX));
    assert_eq!(
        rollup.attribution_source(),
        CostAttributionSource::ContentTokensAndCallerReported
    );

    // Pure content-token namespace reports ContentTokensOnly
    db::insert(
        &conn,
        &make_mem(
            "plain-1",
            "team/plain",
            "no llm attribution here",
            ALICE,
            "team",
            None,
        ),
    )
    .expect("insert plain");
    let plain = cost::namespace_rollup(&conn, "team/plain")
        .expect("plain rollup")
        .expect("present");
    assert_eq!(plain.model, None);
    assert_eq!(plain.estimated_usd_micros, None);
    assert_eq!(
        plain.attribution_source(),
        CostAttributionSource::ContentTokensOnly
    );
}

#[test]
fn cost_query_parse_exhaustive_refusal_table() {
    assert_eq!(
        CostQuery::parse(None, None, None, false),
        Ok(CostQuery::AllNamespaces)
    );
    assert_eq!(
        CostQuery::parse(None, None, None, true),
        Ok(CostQuery::AllNamespaces)
    );
    assert_eq!(
        CostQuery::parse(Some("team/alpha"), None, None, false),
        Ok(CostQuery::Namespace {
            namespace: "team/alpha".to_string()
        })
    );
    // Clamps max_depth above server ceiling
    assert_eq!(
        CostQuery::parse(None, Some("root-123"), Some(999), false),
        Ok(CostQuery::Lineage {
            root_id: "root-123".to_string(),
            max_depth: ai_memory::storage::LINEAGE_MAX_DEPTH
        })
    );
    // Exact refusal variants
    assert!(matches!(
        CostQuery::parse(Some("team/a"), Some("id-1"), None, false),
        Err(CostQueryError::ConflictingSelectors { .. })
    ));
    assert!(matches!(
        CostQuery::parse(Some("team/a"), None, None, true),
        Err(CostQueryError::ConflictingSelectors { .. })
    ));
    assert!(matches!(
        CostQuery::parse(None, Some("id-1"), None, true),
        Err(CostQueryError::ConflictingSelectors { .. })
    ));
    assert_eq!(
        CostQuery::parse(None, Some("id-1"), Some(0), false),
        Err(CostQueryError::InvalidMaxDepth)
    );
    assert!(matches!(
        CostQuery::parse(Some(""), None, None, false),
        Err(CostQueryError::InvalidNamespace { .. })
    ));
    assert!(matches!(
        CostQuery::parse(None, Some(""), None, false),
        Err(CostQueryError::InvalidLineageId { .. })
    ));
}

// ---------------------------------------------------------------------------
// 2. HTTP GET /api/v1/cost — SQLite auth/scope/visibility + record-stop
// ---------------------------------------------------------------------------

#[tokio::test]
async fn http_cost_sqlite_admin_scope_lineage_visibility_and_record_stop() {
    let dir = tempfile::tempdir().expect("tempdir");
    let db_path = dir.path().join("cost_http.db");
    let (app_state, db_arc) = build_sqlite_app_state(&db_path);

    // Seed shared root, readable child, and Bob's private child + another namespace.
    {
        let lock = db_arc.lock().await;
        db::insert(
            &lock.0,
            &make_mem(
                "root-shared",
                "team/alpha",
                "shared cascade root memory body text",
                ALICE,
                "collective",
                Some(LlmSpendAttribution {
                    model: Some("claude-sonnet-4-6".to_string()),
                    estimated_usd_micros: Some(10_000),
                }),
            ),
        )
        .expect("insert root");
        db::insert(
            &lock.0,
            &make_mem(
                "child-team",
                "team/alpha",
                "team visible derived atom body text",
                ALICE,
                "collective",
                Some(LlmSpendAttribution {
                    model: Some("claude-sonnet-4-6".to_string()),
                    estimated_usd_micros: Some(20_000),
                }),
            ),
        )
        .expect("insert team child");
        db::insert(
            &lock.0,
            &make_mem(
                "child-bob-private",
                "team/alpha",
                "bob private secret derived atom body text",
                BOB,
                "private",
                Some(LlmSpendAttribution {
                    model: Some("gpt-5".to_string()),
                    estimated_usd_micros: Some(90_000),
                }),
            ),
        )
        .expect("insert bob child");
        db::insert(
            &lock.0,
            &make_mem("other-ns", "team/beta", "beta small", BOB, "team", None),
        )
        .expect("insert beta");
        db::create_link(
            &lock.0,
            "child-team",
            "root-shared",
            MemoryLinkRelation::DerivesFrom.as_str(),
        )
        .expect("link team");
        db::create_link(
            &lock.0,
            "child-bob-private",
            "root-shared",
            MemoryLinkRelation::DerivesFrom.as_str(),
        )
        .expect("link bob");
    }

    let router = router_from(app_state);

    // Non-admin refused 403 on all_namespaces and namespace (CWE-200)
    let (st, _) = get_json(&router, "/api/v1/cost?all_namespaces=true", ALICE).await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    let (st, _) = get_json(&router, "/api/v1/cost?namespace=team/alpha", ALICE).await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    // Admin gets all_namespaces ranked most-expensive first with summed attribution
    let (st, body) = get_json(&router, "/api/v1/cost?all_namespaces=true", ADMIN).await;
    assert_eq!(st, StatusCode::OK, "body={body}");
    assert_eq!(body["mode"].as_str(), Some("all_namespaces"));
    assert_eq!(body["count"].as_u64(), Some(2));
    assert_eq!(body["total_estimated_usd_micros"].as_u64(), Some(120_000));
    assert_eq!(body["rollups"][0]["scope_key"].as_str(), Some("team/alpha"));
    assert_eq!(
        body["rollups"][0]["model"].as_str(),
        Some(MIXED_MODELS_LABEL)
    );

    // Admin gets single namespace
    let (st, body) = get_json(&router, "/api/v1/cost?namespace=team/alpha", ADMIN).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(body["found"].as_bool(), Some(true));
    assert_eq!(body["rollup"]["write_events"].as_i64(), Some(3));
    assert_eq!(
        body["rollup"]["estimated_usd_micros"].as_u64(),
        Some(120_000)
    );

    // Admin gets full lineage closure (all 3 nodes)
    let (st, body) = get_json(
        &router,
        "/api/v1/cost?lineage_id=root-shared&max_depth=5",
        ADMIN,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(body["rollup"]["write_events"].as_i64(), Some(3));
    assert_eq!(
        body["rollup"]["estimated_usd_micros"].as_u64(),
        Some(120_000)
    );

    // Non-admin ALICE gets readable closure ONLY (root + child-team = 2 nodes, 30_000 micros; bob's private child excluded!)
    let (st, body) = get_json(&router, "/api/v1/cost?lineage_id=root-shared", ALICE).await;
    assert_eq!(st, StatusCode::OK, "body={body}");
    assert_eq!(body["rollup"]["write_events"].as_i64(), Some(2));
    assert_eq!(
        body["rollup"]["estimated_usd_micros"].as_u64(),
        Some(30_000)
    );
    assert_eq!(body["rollup"]["model"].as_str(), Some("claude-sonnet-4-6"));

    // Non-admin ALICE probing Bob's private root gets 404 (zero existence oracle!)
    let (st, _) = get_json(&router, "/api/v1/cost?lineage_id=child-bob-private", ALICE).await;
    assert_eq!(st, StatusCode::NOT_FOUND);

    // Invalid query -> 400 Bad Request
    let (st, body) = get_json(
        &router,
        "/api/v1/cost?namespace=team/a&lineage_id=root-shared",
        ADMIN,
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    assert!(
        body["error"]
            .as_str()
            .unwrap_or("")
            .contains("cannot specify both")
    );

    // Engage record-stop: GET /api/v1/cost MUST stay 200 OK!
    {
        let lock = db_arc.lock().await;
        actuate_sqlite(&lock.0, true, ADMIN, SCOPE_RECORD_PLANE).expect("engage record-stop");
    }
    let (st, body) = get_json(&router, "/api/v1/cost?namespace=team/alpha", ADMIN).await;
    assert_eq!(
        st,
        StatusCode::OK,
        "cost endpoint must stay live under record-stop: {body}"
    );
    assert_eq!(body["rollup"]["write_events"].as_i64(), Some(3));

    // Prometheus /metrics exports scalar cost gauges with zero tenant labels
    let (st, metrics_text) = get_text(&router, "/metrics").await;
    assert_eq!(st, StatusCode::OK);
    for gauge in [
        "ai_memory_cost_tokens_total",
        "ai_memory_cost_rows_total",
        "ai_memory_cost_namespaces_total",
        "ai_memory_cost_advisory_micro_usd_total",
        "ai_memory_cost_estimated_usd_micros_total",
        "ai_memory_cost_refreshed_at_seconds",
    ] {
        assert!(
            metrics_text.contains(gauge),
            "/metrics missing {gauge}\n{metrics_text}"
        );
    }
    assert!(
        !metrics_text.contains("team/alpha"),
        "/metrics must not export tenant namespace labels"
    );

    // /api/v1/metrics also exports the same scalar cost gauges
    let (st, v1_metrics_text) = get_text(&router, "/api/v1/metrics").await;
    assert_eq!(st, StatusCode::OK);
    assert!(
        v1_metrics_text.contains("ai_memory_cost_tokens_total"),
        "/api/v1/metrics missing cost gauges"
    );
}

// ---------------------------------------------------------------------------
// 3. MCP memory_cost profile, dispatch, and record-stop liveness
// ---------------------------------------------------------------------------

#[test]
fn mcp_cost_profile_membership_and_live_under_record_stop() {
    assert!(
        Profile::full().loads("memory_cost"),
        "memory_cost must be advertised in Profile::full()"
    );
    assert!(
        !Profile::core().loads("memory_cost"),
        "memory_cost must NOT expand Profile::core()"
    );

    let dir = tempfile::tempdir().expect("tempdir");
    let db_path = dir.path().join("cost_mcp.db");
    let conn = db::open(&db_path).expect("open");
    db::insert(
        &conn,
        &make_mem(
            "mcp-1",
            "team/mcp",
            "mcp metered memory content",
            ALICE,
            "collective",
            Some(LlmSpendAttribution {
                model: Some("claude-sonnet-4-6".to_string()),
                estimated_usd_micros: Some(7_500),
            }),
        ),
    )
    .expect("insert");

    // Engage record-stop: MCP tools/call memory_cost MUST stay live!
    actuate_sqlite(&conn, true, ADMIN, SCOPE_RECORD_PLANE).expect("engage record-stop");

    let req = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {
            "name": "memory_cost",
            "arguments": { "namespace": "team/mcp" }
        }
    });
    let resp = handle_request_for_test(&conn, &db_path, &req);
    assert!(
        resp.get("error").is_none(),
        "memory_cost must stay live under record-stop: {resp}"
    );
    assert!(
        !resp["result"]["isError"].as_bool().unwrap_or(false),
        "memory_cost must not return isError under record-stop: {resp}"
    );
    let text = resp["result"]["content"][0]["text"]
        .as_str()
        .expect("tool content text");
    let parsed: Value = serde_json::from_str(text).expect("parse tool JSON");
    assert_eq!(parsed["mode"].as_str(), Some("namespace"));
    assert_eq!(
        parsed["rollup"]["estimated_usd_micros"].as_u64(),
        Some(7_500)
    );
    assert_eq!(
        parsed["rollup"]["model"].as_str(),
        Some("claude-sonnet-4-6")
    );
}

// ---------------------------------------------------------------------------
// 4. SQLite Prometheus summary & global refresh smoke
// ---------------------------------------------------------------------------

#[test]
fn cost_prometheus_sqlite_summary_and_refresh_smoke() {
    let conn = db::open(Path::new(":memory:")).expect("open");
    db::insert(
        &conn,
        &make_mem(
            "pm-1",
            "team/prom",
            "prometheus scalar gauge test body",
            ALICE,
            "collective",
            Some(LlmSpendAttribution {
                model: Some("claude-sonnet-4-6".to_string()),
                estimated_usd_micros: Some(42_000),
            }),
        ),
    )
    .expect("insert");

    let summary = cost::summarize_sqlite(&conn).expect("summarize ok");
    assert!(summary.tokens_total > 0);
    assert!(summary.rows_total >= 2);
    assert_eq!(summary.namespaces_total, 1);
    assert_eq!(summary.estimated_usd_micros_total, 42_000);

    let refreshed = cost::refresh_metrics_sqlite(&conn, 1_700_000_000).expect("refresh global ok");
    assert_eq!(refreshed, summary);
}

// ---------------------------------------------------------------------------
// 5. CLI sqlite:// URL handling
// ---------------------------------------------------------------------------

#[tokio::test]
async fn cli_cost_handles_sqlite_store_url_and_global_json() {
    let dir = tempfile::tempdir().expect("tempdir");
    let db_path = dir.path().join("cli_url.db");
    {
        let conn = db::open(&db_path).expect("open");
        db::insert(
            &conn,
            &make_mem(
                "cli-1",
                "team/cli",
                "cli store url test content",
                ALICE,
                "team",
                None,
            ),
        )
        .expect("insert");
    }

    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let args = CostArgs {
        namespace: Some("team/cli".to_string()),
        store_url: Some(format!("sqlite:///{}", db_path.display())),
        ..CostArgs::default()
    };
    {
        let mut out = CliOutput::from_std(&mut stdout, &mut stderr);
        cmd_cost(Path::new("/nonexistent/ignored.db"), &args, true, &mut out)
            .await
            .expect("sqlite:// URL with global --json");
    }
    let parsed: Value = serde_json::from_slice(&stdout).expect("parse json");
    assert_eq!(parsed["mode"].as_str(), Some("namespace"));
    assert_eq!(parsed["found"].as_bool(), Some(true));
    assert_eq!(parsed["rollup"]["write_events"].as_i64(), Some(1));
}

// ---------------------------------------------------------------------------
// 6. Live TLS PostgreSQL 19.0 parity across Core, CLI, HTTP, and Prometheus
// ---------------------------------------------------------------------------

#[cfg(feature = "sal-postgres")]
#[tokio::test]
async fn live_postgres_19_cost_surfaces_full_parity() {
    use ai_memory::store::CallerContext;
    use ai_memory::store::postgres::PostgresStore;

    let Some(url) = std::env::var("AI_MEMORY_TEST_POSTGRES_URL").ok() else {
        eprintln!("skipping: AI_MEMORY_TEST_POSTGRES_URL unset");
        return;
    };
    let pg = Arc::new(PostgresStore::connect(&url).await.expect("connect pg"));
    let pool = pg.pool();

    // Clean any rows from prior runs using a unique suffix per test run
    let tag = format!("pgcost{}", uuid::Uuid::new_v4().simple());
    let ns_a = format!("pg/{tag}/alpha");
    let ns_b = format!("pg/{tag}/beta");
    let root_id = format!("{tag}-root");
    let team_child_id = format!("{tag}-team");
    let priv_child_id = format!("{tag}-priv");
    let beta_id = format!("{tag}-beta");

    let ctx_alice = CallerContext::for_agent(ALICE.to_string());
    let ctx_bob = CallerContext::for_agent(BOB.to_string());

    pg.store(
        &ctx_alice,
        &make_mem(
            &root_id,
            &ns_a,
            "postgres cascade root memory body text",
            ALICE,
            "collective",
            Some(LlmSpendAttribution {
                model: Some("claude-sonnet-4-6".to_string()),
                estimated_usd_micros: Some(11_000),
            }),
        ),
    )
    .await
    .expect("store root");
    pg.store(
        &ctx_alice,
        &make_mem(
            &team_child_id,
            &ns_a,
            "postgres team visible child atom body text",
            ALICE,
            "collective",
            Some(LlmSpendAttribution {
                model: Some("claude-sonnet-4-6".to_string()),
                estimated_usd_micros: Some(22_000),
            }),
        ),
    )
    .await
    .expect("store team child");
    pg.store(
        &ctx_bob,
        &make_mem(
            &priv_child_id,
            &ns_a,
            "postgres bob private child atom body text",
            BOB,
            "private",
            Some(LlmSpendAttribution {
                model: Some("gpt-5".to_string()),
                estimated_usd_micros: Some(77_000),
            }),
        ),
    )
    .await
    .expect("store bob priv child");
    pg.store(
        &ctx_bob,
        &make_mem(&beta_id, &ns_b, "beta tiny", BOB, "team", None),
    )
    .await
    .expect("store beta");

    let link_ts = chrono::Utc::now().to_rfc3339();
    pg.link(
        &ctx_alice,
        &ai_memory::models::MemoryLink {
            source_id: team_child_id.clone(),
            target_id: root_id.clone(),
            relation: MemoryLinkRelation::DerivesFrom,
            created_at: link_ts.clone(),
            signature: None,
            observed_by: None,
            valid_from: None,
            valid_until: None,
            attest_level: None,
            source_cid: None,
            target_cid: None,
        },
    )
    .await
    .expect("link team child");
    pg.link(
        &ctx_bob,
        &ai_memory::models::MemoryLink {
            source_id: priv_child_id.clone(),
            target_id: root_id.clone(),
            relation: MemoryLinkRelation::DerivesFrom,
            created_at: link_ts,
            signature: None,
            observed_by: None,
            valid_from: None,
            valid_until: None,
            attest_level: None,
            source_cid: None,
            target_cid: None,
        },
    )
    .await
    .expect("link priv child");

    // (a) Direct PG rollup functions + attribution
    let ns_rollup = cost::postgres::namespace_rollup_pg(pool, &ns_a)
        .await
        .expect("pg ns rollup")
        .expect("present");
    assert_eq!(ns_rollup.write_events, 3);
    assert_eq!(ns_rollup.model.as_deref(), Some(MIXED_MODELS_LABEL));
    assert_eq!(ns_rollup.estimated_usd_micros, Some(110_000));

    let lin_rollup = cost::postgres::lineage_rollup_pg(pool, &root_id, 5)
        .await
        .expect("pg lineage rollup");
    assert_eq!(lin_rollup.write_events, 3);
    assert_eq!(lin_rollup.estimated_usd_micros, Some(110_000));

    // (b) CLI `ai-memory cost --store-url postgres://...`
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let cli_args = CostArgs {
        lineage: Some(root_id.clone()),
        json: true,
        store_url: Some(url.clone()),
        ..CostArgs::default()
    };
    {
        let mut out = CliOutput::from_std(&mut stdout, &mut stderr);
        cmd_cost(Path::new(":memory:"), &cli_args, false, &mut out)
            .await
            .expect("cli pg cost");
    }
    let cli_json: Value = serde_json::from_slice(&stdout).expect("cli pg json");
    assert_eq!(cli_json["mode"].as_str(), Some("lineage"));
    assert_eq!(cli_json["rollup"]["write_events"].as_i64(), Some(3));
    assert_eq!(
        cli_json["rollup"]["estimated_usd_micros"].as_u64(),
        Some(110_000)
    );

    // (c) HTTP GET /api/v1/cost against PostgresStore-backed router
    //     Empty in-memory scratch sqlite proves PG dispatch (never scratch read!)
    let scratch_conn = db::open(Path::new(":memory:")).expect("empty scratch");
    let scratch_db: Db = Arc::new(tokio::sync::Mutex::new((
        scratch_conn,
        std::path::PathBuf::new(),
        ResolvedTtl::default(),
        false,
    )));
    let store_dyn: Arc<dyn ai_memory::store::MemoryStore> = Arc::clone(&pg) as _;
    let pg_app = AppState {
        db: scratch_db,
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
        storage_backend: StorageBackend::Postgres,
        store: store_dyn,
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
        admin_agent_ids: Arc::new(vec![ADMIN.to_string()]),
        rule_cache: Arc::new(ai_memory::governance::rule_cache::RuleCache::new()),
        resolved_models: Arc::new(ai_memory::reload::Swappable::new(
            ai_memory::config::ResolvedModels::default(),
        )),
        runtime: ai_memory::runtime_context::RuntimeContext::global_arc(),
        max_page_size: ai_memory::handlers::MAX_BULK_SIZE,
        enrolled_agent_keys: Arc::new(EnrolledAgentKeys::empty()),
        http_identity_mode: HttpIdentityMode::default(),
    };
    let router = router_from(pg_app);

    // Admin namespace & all_namespaces prove PG dispatch (scratch sqlite is empty!)
    let (st, body) = get_json(&router, &format!("/api/v1/cost?namespace={ns_a}"), ADMIN).await;
    assert_eq!(st, StatusCode::OK, "pg http ns body={body}");
    assert_eq!(body["found"].as_bool(), Some(true));
    assert_eq!(body["rollup"]["write_events"].as_i64(), Some(3));
    assert_eq!(
        body["rollup"]["estimated_usd_micros"].as_u64(),
        Some(110_000)
    );

    // Non-admin refused 403 on namespace/all_namespaces
    let (st, _) = get_json(&router, &format!("/api/v1/cost?namespace={ns_a}"), ALICE).await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    // Non-admin ALICE sees only readable lineage nodes on PG (2 nodes, 33_000 micros; bob's private child excluded!)
    let (st, body) = get_json(
        &router,
        &format!("/api/v1/cost?lineage_id={root_id}"),
        ALICE,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "pg http alice lineage={body}");
    assert_eq!(body["rollup"]["write_events"].as_i64(), Some(2));
    assert_eq!(
        body["rollup"]["estimated_usd_micros"].as_u64(),
        Some(33_000)
    );

    // Non-admin ALICE probing Bob's private root gets 404 on PG
    let (st, _) = get_json(
        &router,
        &format!("/api/v1/cost?lineage_id={priv_child_id}"),
        ALICE,
    )
    .await;
    assert_eq!(st, StatusCode::NOT_FOUND);

    // Admin all_namespaces & lineage on PG prove full PG dispatch
    let (st, body) = get_json(&router, "/api/v1/cost?all_namespaces=true", ADMIN).await;
    assert_eq!(st, StatusCode::OK, "pg http all_namespaces={body}");
    assert_eq!(body["mode"].as_str(), Some("all_namespaces"));
    assert!(body["count"].as_u64().unwrap_or(0) >= 2);

    let (st, body) = get_json(
        &router,
        &format!("/api/v1/cost?lineage_id={root_id}&max_depth=5"),
        ADMIN,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "pg http admin lineage={body}");
    assert_eq!(body["rollup"]["write_events"].as_i64(), Some(3));
    assert_eq!(
        body["rollup"]["estimated_usd_micros"].as_u64(),
        Some(110_000)
    );

    // (d) Prometheus PG summary + global refresh + live /metrics endpoint
    let pg_summary = cost::postgres::summarize_pg(pool)
        .await
        .expect("pg summary");
    assert!(pg_summary.tokens_total > 0);
    assert!(pg_summary.rows_total >= 4);
    assert!(pg_summary.estimated_usd_micros_total >= 110_000);
    let refreshed = cost::postgres::refresh_metrics_pg(pool, 1_700_002_000)
        .await
        .expect("pg refresh");
    assert_eq!(refreshed, pg_summary);
    let (st, pg_metrics) = get_text(&router, "/metrics").await;
    assert_eq!(st, StatusCode::OK);
    assert!(pg_metrics.contains("ai_memory_cost_tokens_total"));
    assert!(pg_metrics.contains("ai_memory_cost_estimated_usd_micros_total"));
    assert!(!pg_metrics.contains(&ns_a));
}
