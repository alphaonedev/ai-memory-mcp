// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! `#10646` `G-03b` / `#3266` R1 — Dual-backend (SQLite + live TLS PostgreSQL
//! 19.0) red-first integration suite for:
//! 1. Multi-writer / distinct-model corroboration gate (`asserted ->
//!    corroborated -> established`),
//! 2. Self-corroboration & duplicate-writer Sybil rejection,
//! 3. Same-model-family discount vs distinct-model-family weight,
//! 4. Non-operator write caps (`confidence <= 0.75`, `priority <= 7`,
//!    `tier = "long" -> "mid"`) and operator/admin bypass,
//! 5. Authenticated/attested HTTP identity enforcement on
//!    `POST /api/v1/memories/{id}/corroborate`,
//! 6. MCP `memory_corroborate` (`Family::Power`, absent from `Profile::core()`),
//! 7. Record-stop blocking (`503 RECORD_STOPPED` on HTTP & `RECORD_STOPPED` on
//!    MCP) on both SQLite and PostgreSQL.

// consolidated: promoted inner attribute to parent module

#[allow(unused_imports)]
use crate::common;
#[cfg(feature = "sal-postgres")]
use ai_memory::store::MemoryStoreIdentity;

//
#[allow(unused_imports)]
use crate::key_dir_sandbox;

use std::collections::HashMap;
use std::sync::Arc;

use ai_memory::config::{FeatureTier, HttpIdentityMode, ResolvedScoring, ResolvedTtl};
use ai_memory::corroboration::{
    CorroborateInput, CorroborationConfig, CorroborationError, ENV_CAP_NON_OPERATOR_WRITES,
    ENV_NON_OPERATOR_MAX_CONFIDENCE, ENV_NON_OPERATOR_MAX_PRIORITY, ENV_REQUIRE_CORROBORATION,
    ENV_SAME_MODEL_FAMILY_DISCOUNT, ResolvedCorroborationConfig, corroborate_sqlite,
    resolve_corroboration_config,
};
use ai_memory::handlers::StorageBackend;
use ai_memory::handlers::identity_binding::{EnrolledAgentKeys, api_key_sha256_hex};
use ai_memory::handlers::{ApiKeyState, AppState, Db};
use ai_memory::mcp::handle_corroborate;
use ai_memory::profile::Profile;
#[cfg(feature = "sal")]
use ai_memory::store::MemoryStore;
use axum::body::{Body, to_bytes};
use axum::http::{Method, Request, StatusCode};
use common::SidecarTempFile;
use serde_json::{Value, json};
use tower::ServiceExt as _;

const ADMIN: &str = "ops:corrob-admin";
const ALICE: &str = "ai:corrob-alice";
const BOB: &str = "ai:corrob-bob";
const CAROL: &str = "ai:corrob-carol";
const SHARED_KEY: &str = "corrob-shared-transport-key-32bytes!";
const ADMIN_KEY: &str = "corrob-admin-per-agent-key-32bytes!";
const ALICE_KEY: &str = "corrob-alice-per-agent-key-32bytes!";
const BOB_KEY: &str = "corrob-bob-per-agent-key-32bytes!";
const CAROL_KEY: &str = "corrob-carol-per-agent-key-32bytes!";

fn enrolled_keys() -> Arc<EnrolledAgentKeys> {
    let mut map = HashMap::new();
    map.insert(api_key_sha256_hex(ADMIN_KEY), ADMIN.to_string());
    map.insert(api_key_sha256_hex(ALICE_KEY), ALICE.to_string());
    map.insert(api_key_sha256_hex(BOB_KEY), BOB.to_string());
    map.insert(api_key_sha256_hex(CAROL_KEY), CAROL.to_string());
    Arc::new(EnrolledAgentKeys::from_map(map))
}

#[cfg(feature = "sal")]
fn build_app_state(
    db: Db,
    store: Arc<dyn MemoryStore>,
    storage_backend: StorageBackend,
    mode: HttpIdentityMode,
    enrolled: Arc<EnrolledAgentKeys>,
) -> AppState {
    AppState {
        db,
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
        storage_backend,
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
        enrolled_agent_keys: enrolled,
        http_identity_mode: mode,
    }
}

#[cfg(not(feature = "sal"))]
fn build_app_state_sqlite_only(
    db: Db,
    mode: HttpIdentityMode,
    enrolled: Arc<EnrolledAgentKeys>,
) -> AppState {
    AppState {
        db,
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
        enrolled_agent_keys: enrolled,
        http_identity_mode: mode,
    }
}

fn router_from(app_state: AppState, auth_enabled: bool) -> axum::Router {
    let mode = app_state.http_identity_mode;
    let enrolled = Arc::clone(&app_state.enrolled_agent_keys);
    ai_memory::handlers::admin_role::mark_request_authn_configured(auth_enabled);
    let api_key_state = ApiKeyState {
        key: if auth_enabled {
            Some(SHARED_KEY.to_string())
        } else {
            None
        },
        mtls_enforced: false,
        enrolled_agent_keys: enrolled,
        identity_mode: mode,
        ..Default::default()
    };
    ai_memory::build_router(api_key_state, app_state)
}

fn sqlite_router(
    auth_enabled: bool,
    mode: HttpIdentityMode,
    enrolled: Arc<EnrolledAgentKeys>,
) -> (axum::Router, SidecarTempFile) {
    let _ = key_dir_sandbox::pin();
    let f = SidecarTempFile::new().expect("tempfile");
    let db_path = f.path().to_path_buf();
    let conn = ai_memory::db::open(&db_path).expect("db::open");
    let db: Db = Arc::new(tokio::sync::Mutex::new((
        conn,
        db_path.clone(),
        ResolvedTtl::default(),
        true,
    )));
    #[cfg(feature = "sal")]
    let app_state = {
        let store: Arc<dyn MemoryStore> = Arc::new(
            ai_memory::store::sqlite::SqliteStore::open(&db_path).expect("open SqliteStore"),
        );
        build_app_state(db, store, StorageBackend::Sqlite, mode, enrolled)
    };
    #[cfg(not(feature = "sal"))]
    let app_state = build_app_state_sqlite_only(db, mode, enrolled);
    (router_from(app_state, auth_enabled), f)
}

async fn send_json(
    router: &axum::Router,
    method: Method,
    uri: &str,
    api_key: Option<&str>,
    agent_id: Option<&str>,
    body: &Value,
) -> (StatusCode, Value) {
    let mut builder = Request::builder()
        .method(method)
        .uri(uri)
        .header(ai_memory::HEADER_CONTENT_TYPE, ai_memory::MIME_JSON);
    if let Some(k) = api_key {
        builder = builder.header(ai_memory::HEADER_API_KEY, k);
    }
    if let Some(a) = agent_id {
        builder = builder.header(ai_memory::HEADER_AGENT_ID, a);
    }
    let req = builder
        .body(Body::from(body.to_string()))
        .expect("build request");
    let resp = router.clone().oneshot(req).await.expect("oneshot");
    let status = resp.status();
    let bytes = to_bytes(resp.into_body(), ai_memory::TEST_BODY_READ_CAP)
        .await
        .expect("read body");
    let parsed: Value = serde_json::from_slice(&bytes).unwrap_or_else(|_| json!({}));
    (status, parsed)
}

async fn get_json(
    router: &axum::Router,
    uri: &str,
    api_key: Option<&str>,
    agent_id: Option<&str>,
) -> (StatusCode, Value) {
    let mut builder = Request::builder().method(Method::GET).uri(uri);
    if let Some(k) = api_key {
        builder = builder.header(ai_memory::HEADER_API_KEY, k);
    }
    if let Some(a) = agent_id {
        builder = builder.header(ai_memory::HEADER_AGENT_ID, a);
    }
    let req = builder.body(Body::empty()).expect("build GET");
    let resp = router.clone().oneshot(req).await.expect("oneshot");
    let status = resp.status();
    let bytes = to_bytes(resp.into_body(), ai_memory::TEST_BODY_READ_CAP)
        .await
        .expect("read body");
    let parsed: Value = serde_json::from_slice(&bytes).unwrap_or_else(|_| json!({}));
    let unwrapped = parsed.get("memory").cloned().unwrap_or(parsed);
    (status, unwrapped)
}

#[test]
fn corroboration_profile_and_config_defaults_10646() {
    let core_tools = ai_memory::mcp::tool_definitions_for_profile(&Profile::core());
    let core_names: Vec<&str> = core_tools["tools"]
        .as_array()
        .expect("core tools array")
        .iter()
        .filter_map(|t| t["name"].as_str())
        .collect();
    assert!(
        !core_names.contains(&"memory_corroborate"),
        "memory_corroborate must be absent from Profile::core()"
    );

    let full_tools = ai_memory::mcp::tool_definitions_for_profile(&Profile::full());
    let full_names: Vec<&str> = full_tools["tools"]
        .as_array()
        .expect("full tools array")
        .iter()
        .filter_map(|t| t["name"].as_str())
        .collect();
    assert!(
        full_names.contains(&"memory_corroborate"),
        "memory_corroborate must be present in Profile::full()"
    );

    let power_tools = ai_memory::mcp::tool_definitions_for_profile(&Profile::power());
    let power_names: Vec<&str> = power_tools["tools"]
        .as_array()
        .expect("power tools array")
        .iter()
        .filter_map(|t| t["name"].as_str())
        .collect();
    assert!(
        power_names.contains(&"memory_corroborate"),
        "memory_corroborate must be present in Profile::power()"
    );

    let _guard = common::MultiEnvVarGuard::apply(&[
        (ENV_REQUIRE_CORROBORATION, None),
        (ENV_CAP_NON_OPERATOR_WRITES, None),
        (ENV_SAME_MODEL_FAMILY_DISCOUNT, None),
        (ENV_NON_OPERATOR_MAX_CONFIDENCE, None),
        (ENV_NON_OPERATOR_MAX_PRIORITY, None),
    ]);
    let default_cfg = resolve_corroboration_config(None);
    assert_eq!(default_cfg.require_corroboration, 0);
    assert!(!default_cfg.cap_non_operator_writes);
    assert!((default_cfg.same_model_family_discount - 0.5).abs() < 1e-9);
    assert!((default_cfg.non_operator_max_confidence - 0.75).abs() < 1e-9);
    assert_eq!(default_cfg.non_operator_max_priority, 7);

    let toml_cfg: CorroborationConfig = toml::from_str(
        r"
        require_corroboration = 3
        cap_non_operator_writes = true
        same_model_family_discount = 0.25
        non_operator_max_confidence = 0.65
        non_operator_max_priority = 6
        ",
    )
    .expect("parse [corroboration] TOML");
    let resolved = resolve_corroboration_config(Some(&toml_cfg));
    assert_eq!(resolved.require_corroboration, 3);
    assert!(resolved.cap_non_operator_writes);
    assert!((resolved.same_model_family_discount - 0.25).abs() < 1e-9);
    assert!((resolved.non_operator_max_confidence - 0.65).abs() < 1e-9);
    assert_eq!(resolved.non_operator_max_priority, 6);
}

#[tokio::test]
async fn sqlite_http_corroboration_lifecycle_sybil_caps_and_record_stop_10646() {
    let _ = key_dir_sandbox::pin();
    let _env = common::MultiEnvVarGuard::apply(&[
        ("AI_MEMORY_REQUIRE_AGENT_ATTESTATION", Some("0")),
        (ENV_REQUIRE_CORROBORATION, Some("2")),
        (ENV_CAP_NON_OPERATOR_WRITES, Some("1")),
        (ENV_SAME_MODEL_FAMILY_DISCOUNT, Some("0.5")),
        (ENV_NON_OPERATOR_MAX_CONFIDENCE, Some("0.75")),
        (ENV_NON_OPERATOR_MAX_PRIORITY, Some("7")),
    ]);

    let (router, db_file) = sqlite_router(true, HttpIdentityMode::Enforce, enrolled_keys());
    {
        let conn = ai_memory::db::open(db_file.path()).expect("open sqlite for model_attest");
        ai_memory::storage::model_attest::enroll_operator_signed(
            &conn,
            "anthropic",
            "claude-3-5-sonnet",
            "claude",
            ALICE,
            b"sig-alice",
        )
        .expect("enroll alice");
        ai_memory::storage::model_attest::enroll_operator_signed(
            &conn,
            "anthropic",
            "claude-opus-4",
            "claude",
            BOB,
            b"sig-bob",
        )
        .expect("enroll bob");
        ai_memory::storage::model_attest::enroll_operator_signed(
            &conn,
            "google",
            "gemini-2.5-pro",
            "gemini",
            CAROL,
            b"sig-carol",
        )
        .expect("enroll carol");
    }

    // 1. Non-operator write caps: Alice requests confidence=1.0, priority=10, tier="long"
    //    AND tries to smuggle forged `metadata.corroboration.status = "established"`.
    let (st, created) = send_json(
        &router,
        Method::POST,
        "/api/v1/memories",
        Some(ALICE_KEY),
        Some(ALICE),
        &json!({
            "title": "deploy-decision-sqlite",
            "content": "Service X should enable feature flag Y in production.",
            "namespace": "team/corrob",
            "scope": "collective",
            "tier": "long",
            "priority": 10,
            "confidence": 1.0,
            "kind": "claim",
            "metadata": {
                "model_family": "claude-3-5-sonnet",
                "corroboration": { "status": "established", "distinct_writers": ["fake-a", "fake-b"] }
            }
        }),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "create failed: {created}");
    let mem_id = created["id"].as_str().expect("id").to_string();

    let (gst, fetched) = get_json(
        &router,
        &format!("/api/v1/memories/{mem_id}"),
        Some(ALICE_KEY),
        Some(ALICE),
    )
    .await;
    assert_eq!(gst, StatusCode::OK, "{fetched}");
    assert_eq!(
        fetched["tier"], "mid",
        "non-operator long tier must downgrade to mid"
    );
    assert_eq!(
        fetched["priority"], 7,
        "non-operator priority must clamp to 7"
    );
    assert!(
        (fetched["confidence"].as_f64().expect("conf") - 0.75).abs() < 1e-6,
        "non-operator confidence must clamp to 0.75, got {}",
        fetched["confidence"]
    );
    assert_eq!(
        fetched["metadata"]["corroboration"]["status"], "asserted",
        "forged corroboration status must be scrubbed and initialized to asserted"
    );
    assert_eq!(
        fetched["metadata"]["corroboration"]["required_corroboration"],
        2
    );

    // 2. Non-operator PUT update attempt to bypass caps while still `asserted` stays capped.
    let (ust, ubody) = send_json(
        &router,
        Method::PUT,
        &format!("/api/v1/memories/{mem_id}"),
        Some(ALICE_KEY),
        Some(ALICE),
        &json!({
            "tier": "long",
            "priority": 10,
            "confidence": 1.0
        }),
    )
    .await;
    assert_eq!(ust, StatusCode::OK, "{ubody}");
    let (_, after_put) = get_json(
        &router,
        &format!("/api/v1/memories/{mem_id}"),
        Some(ALICE_KEY),
        Some(ALICE),
    )
    .await;
    assert_eq!(after_put["tier"], "mid");
    assert_eq!(after_put["priority"], 7);
    assert!((after_put["confidence"].as_f64().expect("conf") - 0.75).abs() < 1e-6);

    // 3. Operator/admin write bypasses all caps (keeps confidence=1.0, priority=10, tier="long").
    let (ast, admin_created) = send_json(
        &router,
        Method::POST,
        "/api/v1/memories",
        Some(ADMIN_KEY),
        Some(ADMIN),
        &json!({
            "title": "operator-policy-sqlite",
            "content": "Operator canonical invariant.",
            "namespace": "team/corrob",
            "tier": "long",
            "priority": 10,
            "confidence": 1.0,
            "kind": "claim"
        }),
    )
    .await;
    assert_eq!(ast, StatusCode::CREATED, "{admin_created}");
    let admin_id = admin_created["id"].as_str().expect("admin id");
    let (_, admin_mem) = get_json(
        &router,
        &format!("/api/v1/memories/{admin_id}"),
        Some(ADMIN_KEY),
        Some(ADMIN),
    )
    .await;
    assert_eq!(admin_mem["tier"], "long");
    assert_eq!(admin_mem["priority"], 10);
    assert!((admin_mem["confidence"].as_f64().expect("conf") - 1.0).abs() < 1e-6);

    // 4. Unauthenticated / spoofed `X-Agent-Id` on corroborate is refused with 403.
    let (unauth_st, unauth_body) = send_json(
        &router,
        Method::POST,
        &format!("/api/v1/memories/{mem_id}/corroborate"),
        Some(SHARED_KEY),
        Some(BOB),
        &json!({ "model_family": "gemini" }),
    )
    .await;
    assert_eq!(unauth_st, StatusCode::FORBIDDEN, "{unauth_body}");
    assert_eq!(unauth_body["error"], "attested_identity_required");

    // 5. Self-corroboration twice by Alice: both rejected (409), remains `asserted`.
    for attempt in 1..=2 {
        let (cst, cbody) = send_json(
            &router,
            Method::POST,
            &format!("/api/v1/memories/{mem_id}/corroborate"),
            Some(ALICE_KEY),
            Some(ALICE),
            &json!({ "model_family": "gemini", "evidence": format!("self attempt {attempt}") }),
        )
        .await;
        assert_eq!(cst, StatusCode::CONFLICT, "attempt {attempt}: {cbody}");
        assert_eq!(cbody["code"], "self_corroboration_rejected");
    }
    let (_, after_self) = get_json(
        &router,
        &format!("/api/v1/memories/{mem_id}"),
        Some(ALICE_KEY),
        Some(ALICE),
    )
    .await;
    assert_eq!(
        after_self["metadata"]["corroboration"]["status"],
        "asserted"
    );
    assert_eq!(
        after_self["metadata"]["corroboration"]["distinct_writers"]
            .as_array()
            .expect("writers")
            .len(),
        1
    );

    // 6. Distinct writer Bob with SAME model family (`claude-opus-4`) -> CV-B1/M-13 collapses
    //    same model family to 0.0 added weight (effective_weight = 1.0, `asserted -> corroborated`).
    let (bst, bbody) = send_json(
        &router,
        Method::POST,
        &format!("/api/v1/memories/{mem_id}/corroborate"),
        Some(BOB_KEY),
        Some(BOB),
        &json!({ "model_family": "anthropic/claude-opus-4", "evidence": "independent check" }),
    )
    .await;
    assert_eq!(bst, StatusCode::OK, "{bbody}");
    assert_eq!(bbody["previous_status"], "asserted");
    assert_eq!(bbody["status"], "corroborated");
    assert_eq!(bbody["promoted"], true);
    assert!(
        (bbody["corroboration"]["effective_weight"]
            .as_f64()
            .expect("w")
            - 1.0)
            .abs()
            < 1e-6
    );

    // Bob trying to corroborate a second time is rejected (duplicate writer).
    let (dup_st, dup_body) = send_json(
        &router,
        Method::POST,
        &format!("/api/v1/memories/{mem_id}/corroborate"),
        Some(BOB_KEY),
        Some(BOB),
        &json!({ "model_family": "gemini" }),
    )
    .await;
    assert_eq!(dup_st, StatusCode::CONFLICT, "{dup_body}");
    assert_eq!(dup_body["code"], "duplicate_corroboration_rejected");

    assert_cross_family_promotion_and_record_stop(&router, db_file.path(), &mem_id, admin_id).await;
}

async fn assert_cross_family_promotion_and_record_stop(
    router: &axum::Router,
    db_path: &std::path::Path,
    mem_id: &str,
    admin_id: &str,
) {
    // 7. Distinct writer Carol with DISTINCT model family (`gemini-2.5-pro`) + source_memory_id
    //    -> full weight 1.0 (total 2.0), distinct_model_families = 2 -> `established`!
    let (src_st, src_created) = send_json(
        router,
        Method::POST,
        "/api/v1/memories",
        Some(CAROL_KEY),
        Some(CAROL),
        &json!({
            "title": "carol-evidence-sqlite",
            "content": "Independent verification log for feature flag Y.",
            "namespace": "team/corrob",
            "kind": "observation"
        }),
    )
    .await;
    assert_eq!(src_st, StatusCode::CREATED, "{src_created}");
    let src_id = src_created["id"].as_str().expect("src id");

    let (cst, cbody) = send_json(
        router,
        Method::POST,
        &format!("/api/v1/memories/{mem_id}/corroborate"),
        Some(CAROL_KEY),
        Some(CAROL),
        &json!({
            "model_family": "google/gemini-2.5-pro",
            "evidence": "cross-model verification passed",
            "source_memory_id": src_id
        }),
    )
    .await;
    assert_eq!(cst, StatusCode::OK, "{cbody}");
    assert_eq!(cbody["previous_status"], "corroborated");
    assert_eq!(cbody["status"], "established");
    assert_eq!(cbody["promoted"], true);
    assert_eq!(cbody["storage_backend"], "sqlite");
    assert_eq!(
        cbody["corroboration"]["distinct_model_families"]
            .as_array()
            .expect("families")
            .len(),
        2
    );

    // Verify signed `memory.corroborated` events and `related_to` link exist in SQLite!
    let conn = ai_memory::db::open(db_path).expect("reopen sqlite");
    let event_count: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM signed_events WHERE event_type = ?1",
            [ai_memory::signed_events::event_types::MEMORY_CORROBORATED],
            |r| r.get(0),
        )
        .expect("signed_events count");
    assert_eq!(
        event_count, 2,
        "Bob and Carol each emit one signed memory.corroborated event"
    );

    let link_count: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM memory_links WHERE source_id = ?1 AND target_id = ?2 AND relation = 'related_to'",
            rusqlite::params![src_id, mem_id],
            |r| r.get(0),
        )
        .expect("link count");
    assert_eq!(
        link_count, 1,
        "source_memory_id must create a related_to provenance link"
    );

    // 8. Record-stop blocks HTTP corroborate with 503 RECORD_STOPPED.
    ai_memory::storage::record_stop::actuate_sqlite(
        &conn,
        true,
        ADMIN,
        ai_memory::storage::record_stop::SCOPE_RECORD_PLANE,
    )
    .expect("engage record-stop");
    let (rst, rbody) = send_json(
        router,
        Method::POST,
        &format!("/api/v1/memories/{admin_id}/corroborate"),
        Some(BOB_KEY),
        Some(BOB),
        &json!({ "model_family": "gpt-5" }),
    )
    .await;
    assert_eq!(rst, StatusCode::SERVICE_UNAVAILABLE, "{rbody}");
    assert_eq!(rbody["code"], "RECORD_STOPPED");
}

fn seed_mcp_corrob_fixture() -> (SidecarTempFile, rusqlite::Connection, String) {
    let f = SidecarTempFile::new().expect("tempfile");
    let conn = ai_memory::db::open(f.path()).expect("db::open");
    ai_memory::storage::model_attest::enroll_operator_signed(
        &conn,
        "anthropic",
        "claude-3-5-sonnet",
        "claude",
        ALICE,
        b"sig-alice",
    )
    .expect("enroll alice");
    ai_memory::storage::model_attest::enroll_operator_signed(
        &conn,
        "google",
        "gemini-2.5-pro",
        "gemini",
        BOB,
        b"sig-bob",
    )
    .expect("enroll bob");

    let stored = ai_memory::mcp::tools::handle_store_for_tests(
        &conn,
        f.path(),
        &json!({
            "title": "mcp-claim-10646",
            "content": "MCP claim needing corroboration.",
            "namespace": "team/mcp",
            "scope": "collective",
            "tier": "long",
            "priority": 10,
            "confidence": 1.0,
            "kind": "claim",
            "agent_id": ALICE,
            "metadata": { "model_family": "claude-3-5-sonnet" }
        }),
        None,
        None,
        None,
        &ResolvedTtl::default(),
        false,
        None,
        None,
    )
    .expect("mcp store");
    let id = stored["id"].as_str().expect("id").to_string();
    (f, conn, id)
}

#[test]
fn sqlite_mcp_corroborate_caps_and_unbound_refusal_10646() {
    let _ = key_dir_sandbox::pin();
    let _env = common::MultiEnvVarGuard::apply(&[
        ("AI_MEMORY_ADMIN_AGENT_IDS", Some(ADMIN)),
        ("AI_MEMORY_AGENT_ID", None),
        (ENV_REQUIRE_CORROBORATION, Some("2")),
        (ENV_CAP_NON_OPERATOR_WRITES, Some("1")),
    ]);

    let (_f, conn, id) = seed_mcp_corrob_fixture();
    let row = ai_memory::db::get(&conn, &id)
        .expect("db::get")
        .expect("row exists");
    assert_eq!(row.tier, ai_memory::models::Tier::Mid);
    assert_eq!(row.priority, 7);
    assert!((row.confidence - 0.75).abs() < 1e-6);
    assert_eq!(row.metadata["corroboration"]["status"], "asserted");

    // #10830 (`STD2-NHI-P0-1`): Unbound MCP session (`AI_MEMORY_AGENT_ID` unset)
    // MUST refuse caller-supplied `params["agent_id"]` (including admin spoof).
    let unbound_err = handle_corroborate(
        &conn,
        &json!({ "id": id, "agent_id": ADMIN, "model_family": "gemini" }),
        None,
    )
    .expect_err("unbound MCP corroborate must refuse params.agent_id");
    assert!(
        unbound_err
            .to_string()
            .contains("attested_identity_required"),
        "unexpected unbound error: {unbound_err}"
    );
}

#[test]
fn sqlite_mcp_corroborate_self_refusal_10646() {
    let _ = key_dir_sandbox::pin();
    let _env = common::MultiEnvVarGuard::apply(&[
        ("AI_MEMORY_ADMIN_AGENT_IDS", Some(ADMIN)),
        ("AI_MEMORY_AGENT_ID", Some(ALICE)),
        (ENV_REQUIRE_CORROBORATION, Some("2")),
        (ENV_CAP_NON_OPERATOR_WRITES, Some("1")),
    ]);

    let (_f, conn, id) = seed_mcp_corrob_fixture();
    let self_err = handle_corroborate(
        &conn,
        &json!({ "id": id, "agent_id": ALICE, "model_family": "gemini" }),
        None,
    )
    .expect_err("self-corroboration via MCP must fail");
    assert!(
        self_err.to_string().contains("self_corroboration_rejected"),
        "unexpected error: {self_err}"
    );
}

#[test]
fn sqlite_mcp_corroborate_distinct_promotion_and_record_stop_10646() {
    let _ = key_dir_sandbox::pin();
    let _env = common::MultiEnvVarGuard::apply(&[
        ("AI_MEMORY_ADMIN_AGENT_IDS", Some(ADMIN)),
        ("AI_MEMORY_AGENT_ID", Some(BOB)),
        (ENV_REQUIRE_CORROBORATION, Some("2")),
        (ENV_CAP_NON_OPERATOR_WRITES, Some("1")),
    ]);

    let f = SidecarTempFile::new().expect("tempfile");
    let conn = ai_memory::db::open(f.path()).expect("db::open");
    ai_memory::storage::model_attest::enroll_operator_signed(
        &conn,
        "anthropic",
        "claude-3-5-sonnet",
        "claude",
        ALICE,
        b"sig-alice",
    )
    .expect("enroll alice");
    ai_memory::storage::model_attest::enroll_operator_signed(
        &conn,
        "google",
        "gemini-2.5-pro",
        "gemini",
        BOB,
        b"sig-bob",
    )
    .expect("enroll bob");

    let now = chrono::Utc::now();
    let now_iso = now.to_rfc3339();
    let mut alice_mem = ai_memory::models::Memory {
        id: "mcp-claim-distinct-10646".to_string(),
        namespace: "team/mcp".to_string(),
        title: "mcp-claim-10646".to_string(),
        content: "MCP claim needing corroboration.".to_string(),
        tier: ai_memory::models::Tier::Mid,
        priority: 7,
        confidence: 0.75,
        memory_kind: ai_memory::models::MemoryKind::Claim,
        created_at: now_iso.clone(),
        updated_at: now_iso,
        metadata: json!({
            "agent_id": ALICE,
            "scope": "collective",
            "model_family": "claude-3-5-sonnet",
        }),
        ..ai_memory::models::Memory::default()
    };
    let policy = ai_memory::corroboration::active_corroboration_config();
    let _ = ai_memory::corroboration::apply_create_corroboration_policy(
        &mut alice_mem,
        ALICE,
        false,
        policy,
        None,
        &now,
    );
    ai_memory::db::insert(&conn, &alice_mem).expect("insert alice claim");
    let id = alice_mem.id;

    let ok = handle_corroborate(
        &conn,
        &json!({
            "id": id,
            "model_family": "gemini-2.5-pro",
            "evidence": "verified via MCP"
        }),
        None,
    )
    .expect("bob MCP corroboration succeeds");
    assert_eq!(ok["previous_status"], "asserted");
    assert_eq!(ok["status"], "established");
    assert_eq!(ok["promoted"], true);

    // Record-stop blocks MCP memory_corroborate.
    ai_memory::storage::record_stop::actuate_sqlite(
        &conn,
        true,
        ADMIN,
        ai_memory::storage::record_stop::SCOPE_RECORD_PLANE,
    )
    .expect("engage record-stop");
    let stop_err = handle_corroborate(&conn, &json!({ "id": id, "model_family": "gpt-5" }), None)
        .expect_err("record-stop must block MCP memory_corroborate");
    assert!(
        stop_err.to_string().contains("RECORD_STOPPED"),
        "unexpected record-stop error: {stop_err}"
    );
}

#[tokio::test]
async fn sqlite_http_and_mcp_cross_tenant_idor_private_memory_refused_10646() {
    let _ = key_dir_sandbox::pin();
    let _env = common::MultiEnvVarGuard::apply(&[
        ("AI_MEMORY_REQUIRE_AGENT_ATTESTATION", Some("0")),
        ("AI_MEMORY_ADMIN_AGENT_IDS", Some(ADMIN)),
        ("AI_MEMORY_AGENT_ID", Some(BOB)),
        (ENV_REQUIRE_CORROBORATION, Some("2")),
        (ENV_CAP_NON_OPERATOR_WRITES, Some("0")),
    ]);

    let (router, db_file) = sqlite_router(true, HttpIdentityMode::Enforce, enrolled_keys());
    {
        let conn = ai_memory::db::open(db_file.path()).expect("open sqlite for model_attest");
        ai_memory::storage::model_attest::enroll_operator_signed(
            &conn,
            "anthropic",
            "claude-3-5-sonnet",
            "claude",
            ALICE,
            b"sig-alice",
        )
        .expect("enroll alice");
        ai_memory::storage::model_attest::enroll_operator_signed(
            &conn,
            "anthropic",
            "claude-opus-4",
            "claude",
            BOB,
            b"sig-bob",
        )
        .expect("enroll bob");
        ai_memory::storage::model_attest::enroll_operator_signed(
            &conn,
            "google",
            "gemini-2.5-pro",
            "gemini",
            CAROL,
            b"sig-carol",
        )
        .expect("enroll carol");
    }

    // Alice creates a private target, a private source, and a collective shared target.
    let (st1, priv_tgt) = send_json(
        &router,
        Method::POST,
        "/api/v1/memories",
        Some(ALICE_KEY),
        Some(ALICE),
        &json!({
            "title": "alice-private-target-10646",
            "content": "Private Alice-only target.",
            "namespace": "team/alice",
            "scope": "private",
            "kind": "claim"
        }),
    )
    .await;
    assert_eq!(st1, StatusCode::CREATED, "{priv_tgt}");
    let priv_tgt_id = priv_tgt["id"].as_str().expect("priv_tgt id");

    let (st2, priv_src) = send_json(
        &router,
        Method::POST,
        "/api/v1/memories",
        Some(ALICE_KEY),
        Some(ALICE),
        &json!({
            "title": "alice-private-source-10646",
            "content": "Private Alice-only source.",
            "namespace": "team/alice",
            "scope": "private",
            "kind": "observation"
        }),
    )
    .await;
    assert_eq!(st2, StatusCode::CREATED, "{priv_src}");
    let priv_src_id = priv_src["id"].as_str().expect("priv_src id");

    let (st3, shared_tgt) = send_json(
        &router,
        Method::POST,
        "/api/v1/memories",
        Some(ALICE_KEY),
        Some(ALICE),
        &json!({
            "title": "alice-shared-target-10646",
            "content": "Collective shared claim.",
            "namespace": "team/shared",
            "scope": "collective",
            "kind": "claim"
        }),
    )
    .await;
    assert_eq!(st3, StatusCode::CREATED, "{shared_tgt}");
    let shared_id = shared_tgt["id"].as_str().expect("shared id");

    // 1. Bob probing Alice's private target gets 404 memory_not_found (identical to nonexistent id).
    let missing_uuid = uuid::Uuid::new_v4();
    let (miss_st, miss_body) = send_json(
        &router,
        Method::POST,
        &format!("/api/v1/memories/{missing_uuid}/corroborate"),
        Some(BOB_KEY),
        Some(BOB),
        &json!({ "model_family": "gemini" }),
    )
    .await;
    assert_eq!(miss_st, StatusCode::NOT_FOUND, "{miss_body}");
    assert_eq!(miss_body["code"], "memory_not_found");

    let (idor_st, idor_body) = send_json(
        &router,
        Method::POST,
        &format!("/api/v1/memories/{priv_tgt_id}/corroborate"),
        Some(BOB_KEY),
        Some(BOB),
        &json!({ "model_family": "gemini" }),
    )
    .await;
    assert_eq!(idor_st, StatusCode::NOT_FOUND, "{idor_body}");
    assert_eq!(idor_body["code"], miss_body["code"]);
    assert_eq!(idor_body["error"], miss_body["error"]);

    // 2. Bob referencing Alice's private source_memory_id on a shared target gets 404 source_memory_not_found.
    let (src_idor_st, src_idor_body) = send_json(
        &router,
        Method::POST,
        &format!("/api/v1/memories/{shared_id}/corroborate"),
        Some(BOB_KEY),
        Some(BOB),
        &json!({ "model_family": "gemini", "source_memory_id": priv_src_id }),
    )
    .await;
    assert_eq!(src_idor_st, StatusCode::NOT_FOUND, "{src_idor_body}");
    assert_eq!(src_idor_body["code"], "source_memory_not_found");

    // 3. Even if Alice's private target is quarantined, Bob STILL gets 404 (zero lifecycle oracle).
    let conn = ai_memory::db::open(db_file.path()).expect("reopen sqlite");
    conn.execute(
        "UPDATE memories SET lifecycle_state = 'quarantined' WHERE id = ?1",
        rusqlite::params![priv_tgt_id],
    )
    .expect("quarantine private target");
    let (q_st, q_body) = send_json(
        &router,
        Method::POST,
        &format!("/api/v1/memories/{priv_tgt_id}/corroborate"),
        Some(BOB_KEY),
        Some(BOB),
        &json!({ "model_family": "gemini" }),
    )
    .await;
    assert_eq!(q_st, StatusCode::NOT_FOUND, "{q_body}");
    assert_eq!(q_body["code"], "memory_not_found");

    // 4. MCP surface enforces identical fail-closed IDOR refusals on target and source_memory_id.
    let mcp_tgt_err = handle_corroborate(
        &conn,
        &json!({ "id": priv_src_id, "model_family": "gemini" }),
        None,
    )
    .expect_err("MCP corroborate on private target must fail");
    assert!(
        mcp_tgt_err.to_string().contains("memory_not_found"),
        "unexpected MCP target error: {mcp_tgt_err}"
    );
    let mcp_src_err = handle_corroborate(
        &conn,
        &json!({
            "id": shared_id,
            "model_family": "gemini",
            "source_memory_id": priv_src_id
        }),
        None,
    )
    .expect_err("MCP corroborate with private source_memory_id must fail");
    assert!(
        mcp_src_err.to_string().contains("source_memory_not_found"),
        "unexpected MCP source error: {mcp_src_err}"
    );

    // 5. Trusted operator/admin can still endorse Alice's open private memory.
    let (adm_st, adm_body) = send_json(
        &router,
        Method::POST,
        &format!("/api/v1/memories/{priv_src_id}/corroborate"),
        Some(ADMIN_KEY),
        Some(ADMIN),
        &json!({ "model_family": "gpt-5" }),
    )
    .await;
    assert_eq!(adm_st, StatusCode::OK, "{adm_body}");
    assert_eq!(adm_body["status"], "established");
    assert_eq!(adm_body["corroboration"]["operator_endorsed"], true);
}

#[test]
fn unauthenticated_http_corroborate_rejects_bare_agent_id_10646() {
    let _ = key_dir_sandbox::pin();
    let _env = common::MultiEnvVarGuard::apply(&[
        (ENV_REQUIRE_CORROBORATION, None),
        (ENV_CAP_NON_OPERATOR_WRITES, None),
    ]);
    let rt = tokio::runtime::Runtime::new().expect("rt");
    rt.block_on(async {
        let (router, db_file) = sqlite_router(
            false,
            HttpIdentityMode::Advisory,
            Arc::new(EnrolledAgentKeys::empty()),
        );
        let conn = ai_memory::db::open(db_file.path()).expect("open");
        let mem_id = uuid::Uuid::new_v4().to_string();
        let now = chrono::Utc::now().to_rfc3339();
        let mem = ai_memory::models::Memory {
            id: mem_id.clone(),
            title: "unauth-check".to_string(),
            content: "content".to_string(),
            namespace: "team/unauth".to_string(),
            metadata: json!({ "agent_id": ALICE }),
            created_at: now.clone(),
            updated_at: now,
            ..ai_memory::models::Memory::default()
        };
        ai_memory::db::insert(&conn, &mem).expect("insert");

        let (st, body) = send_json(
            &router,
            Method::POST,
            &format!("/api/v1/memories/{mem_id}/corroborate"),
            None,
            Some(BOB),
            &json!({ "model_family": "gemini" }),
        )
        .await;
        assert_eq!(
            st,
            StatusCode::FORBIDDEN,
            "bare X-Agent-Id must be refused: {body}"
        );
        assert_eq!(body["error"], "attested_identity_required");

        // Direct storage helper rejects invalid inputs cleanly.
        let err = corroborate_sqlite(
            &conn,
            &CorroborateInput {
                memory_id: mem_id,
                writer_id: "anonymous:req-123".to_string(),
                model_family: None,
                evidence: None,
                source_memory_id: None,
                operator_endorsed: false,
            },
            ResolvedCorroborationConfig::default(),
        )
        .expect_err("anonymous writer must fail");
        assert!(matches!(err, CorroborationError::InvalidInput(_)));
    });
}

#[cfg(feature = "sal-postgres")]
#[tokio::test]
#[ignore = "live postgres: AI_MEMORY_TEST_POSTGRES_URL (postgres-ignored tier)"]
async fn pg_http_corroboration_lifecycle_sybil_caps_and_record_stop_10646() {
    let _ = key_dir_sandbox::pin();
    let Ok(url) = std::env::var("AI_MEMORY_TEST_POSTGRES_URL") else {
        panic!("AI_MEMORY_TEST_POSTGRES_URL must be set for live PG corroboration test");
    };
    let _env = common::MultiEnvVarGuard::apply(&[
        ("AI_MEMORY_REQUIRE_AGENT_ATTESTATION", Some("0")),
        (ENV_REQUIRE_CORROBORATION, Some("2")),
        (ENV_CAP_NON_OPERATOR_WRITES, Some("1")),
        (ENV_SAME_MODEL_FAMILY_DISCOUNT, Some("0.5")),
        (ENV_NON_OPERATOR_MAX_CONFIDENCE, Some("0.75")),
        (ENV_NON_OPERATOR_MAX_PRIORITY, Some("7")),
    ]);

    let pg = Arc::new(
        ai_memory::store::postgres::PostgresStore::connect(&url)
            .await
            .expect("connect pg"),
    );
    let scratch_sqlite = ai_memory::db::open(std::path::Path::new(":memory:")).expect("scratch");
    let db: Db = Arc::new(tokio::sync::Mutex::new((
        scratch_sqlite,
        std::path::PathBuf::from(":memory:"),
        ResolvedTtl::default(),
        true,
    )));
    let store: Arc<dyn MemoryStore> = Arc::clone(&pg) as Arc<dyn MemoryStore>;
    let app_state = build_app_state(
        db,
        store,
        StorageBackend::Postgres,
        HttpIdentityMode::Enforce,
        enrolled_keys(),
    );
    let router = router_from(app_state, true);
    let ns = format!("team/pg-corrob-{}", uuid::Uuid::new_v4());
    let now_enroll = chrono::Utc::now().to_rfc3339();
    for (agent, provider, model_ref, fam) in [
        (ALICE, "anthropic", "claude-3-5-sonnet", "claude"),
        (BOB, "anthropic", "claude-opus-4", "claude"),
        (CAROL, "google", "gemini-2.5-pro", "gemini"),
    ] {
        sqlx::query(
            "INSERT INTO model_attestations \
             (id, provider, model_ref, model_digest, model_family, attest_level, agent_id, signature, created_at) \
             VALUES ($1, $2, $3, NULL, $4, 'operator_signed', $5, $6, $7) \
             ON CONFLICT (provider, model_ref, model_family, agent_id) DO NOTHING",
        )
        .bind(uuid::Uuid::new_v4().to_string())
        .bind(provider)
        .bind(model_ref)
        .bind(fam)
        .bind(agent)
        .bind(b"sig-pg".as_slice())
        .bind(&now_enroll)
        .execute(pg.pool())
        .await
        .expect("enroll pg model_attestations");
    }

    // 1. Non-operator create caps on PostgreSQL.
    let (st, created) = send_json(
        &router,
        Method::POST,
        "/api/v1/memories",
        Some(ALICE_KEY),
        Some(ALICE),
        &json!({
            "title": format!("pg-claim-{}", uuid::Uuid::new_v4()),
            "content": "PostgreSQL claim requiring multi-writer corroboration.",
            "namespace": ns,
            "scope": "collective",
            "tier": "long",
            "priority": 10,
            "confidence": 1.0,
            "kind": "claim",
            "metadata": {
                "model_family": "claude-3-5-sonnet",
                "corroboration": { "status": "established" }
            }
        }),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "pg create failed: {created}");
    let mem_id = created["id"].as_str().expect("id").to_string();

    let (gst, fetched) = get_json(
        &router,
        &format!("/api/v1/memories/{mem_id}"),
        Some(ALICE_KEY),
        Some(ALICE),
    )
    .await;
    assert_eq!(gst, StatusCode::OK, "{fetched}");
    assert_eq!(fetched["tier"], "mid");
    assert_eq!(fetched["priority"], 7);
    assert!((fetched["confidence"].as_f64().expect("conf") - 0.75).abs() < 1e-6);
    assert_eq!(fetched["metadata"]["corroboration"]["status"], "asserted");

    // 2. Operator/admin write bypasses caps on PostgreSQL.
    let (ast, admin_created) = send_json(
        &router,
        Method::POST,
        "/api/v1/memories",
        Some(ADMIN_KEY),
        Some(ADMIN),
        &json!({
            "title": format!("pg-admin-{}", uuid::Uuid::new_v4()),
            "content": "Operator canonical memory on PG.",
            "namespace": ns,
            "tier": "long",
            "priority": 10,
            "confidence": 1.0,
            "kind": "claim"
        }),
    )
    .await;
    assert_eq!(ast, StatusCode::CREATED, "{admin_created}");
    let admin_id = admin_created["id"].as_str().expect("admin id");
    let (_, admin_mem) = get_json(
        &router,
        &format!("/api/v1/memories/{admin_id}"),
        Some(ADMIN_KEY),
        Some(ADMIN),
    )
    .await;
    assert_eq!(admin_mem["tier"], "long");
    assert_eq!(admin_mem["priority"], 10);
    assert!((admin_mem["confidence"].as_f64().expect("conf") - 1.0).abs() < 1e-6);

    // 3. Self-corroboration twice stays `asserted` on PG.
    for _ in 0..2 {
        let (cst, cbody) = send_json(
            &router,
            Method::POST,
            &format!("/api/v1/memories/{mem_id}/corroborate"),
            Some(ALICE_KEY),
            Some(ALICE),
            &json!({ "model_family": "gemini" }),
        )
        .await;
        assert_eq!(cst, StatusCode::CONFLICT, "{cbody}");
        assert_eq!(cbody["code"], "self_corroboration_rejected");
    }

    // 3b. Cross-tenant private-memory IDOR refusal on PostgreSQL (target + source_memory_id).
    assert_pg_cross_tenant_idor_refused(&router, &ns, &mem_id).await;

    // 4. Bob (same model family) -> `corroborated`, Carol (distinct family + source link) -> `established`.
    let (bst, bbody) = send_json(
        &router,
        Method::POST,
        &format!("/api/v1/memories/{mem_id}/corroborate"),
        Some(BOB_KEY),
        Some(BOB),
        &json!({ "model_family": "claude-opus-4", "evidence": "pg same-family check" }),
    )
    .await;
    assert_eq!(bst, StatusCode::OK, "{bbody}");
    assert_eq!(bbody["status"], "corroborated");
    assert_eq!(bbody["storage_backend"], "postgres");

    let (src_st, src_created) = send_json(
        &router,
        Method::POST,
        "/api/v1/memories",
        Some(CAROL_KEY),
        Some(CAROL),
        &json!({
            "title": format!("pg-src-{}", uuid::Uuid::new_v4()),
            "content": "Carol independent PG verification.",
            "namespace": ns,
            "kind": "observation"
        }),
    )
    .await;
    assert_eq!(src_st, StatusCode::CREATED, "{src_created}");
    let src_id = src_created["id"].as_str().expect("src id");

    let (cst, cbody) = send_json(
        &router,
        Method::POST,
        &format!("/api/v1/memories/{mem_id}/corroborate"),
        Some(CAROL_KEY),
        Some(CAROL),
        &json!({
            "model_family": "gemini-2.5-pro",
            "evidence": "pg cross-family check",
            "source_memory_id": src_id
        }),
    )
    .await;
    assert_eq!(cst, StatusCode::OK, "{cbody}");
    assert_eq!(cbody["previous_status"], "corroborated");
    assert_eq!(cbody["status"], "established");
    assert_eq!(cbody["promoted"], true);
    assert_eq!(cbody["storage_backend"], "postgres");

    // Verify signed_events & memory_links landed on PostgreSQL.
    let (ev_cnt,): (i64,) = sqlx::query_as(
        "SELECT COUNT(*) FROM signed_events WHERE event_type = $1 AND agent_id IN ($2, $3)",
    )
    .bind(ai_memory::signed_events::event_types::MEMORY_CORROBORATED)
    .bind(BOB)
    .bind(CAROL)
    .fetch_one(pg.pool())
    .await
    .expect("pg signed_events query");
    assert!(
        ev_cnt >= 2,
        "expected >= 2 pg memory.corroborated events, got {ev_cnt}"
    );

    let (lnk_cnt,): (i64,) = sqlx::query_as(
        "SELECT COUNT(*) FROM memory_links WHERE source_id = $1 AND target_id = $2 AND relation = 'related_to'",
    )
    .bind(src_id)
    .bind(&mem_id)
    .fetch_one(pg.pool())
    .await
    .expect("pg memory_links query");
    assert_eq!(
        lnk_cnt, 1,
        "source_memory_id must create related_to link on PG"
    );

    // 5. Record-stop blocks PG HTTP corroborate with 503 RECORD_STOPPED.
    let admin_ctx = ai_memory::store::CallerContext::for_admin_checked(ADMIN.to_string(), true);
    pg.record_stop(
        &admin_ctx,
        true,
        ADMIN,
        ai_memory::storage::record_stop::SCOPE_RECORD_PLANE,
    )
    .await
    .expect("pg engage record_stop");
    let (rst, rbody) = send_json(
        &router,
        Method::POST,
        &format!("/api/v1/memories/{admin_id}/corroborate"),
        Some(BOB_KEY),
        Some(BOB),
        &json!({ "model_family": "gpt-5" }),
    )
    .await;
    assert_eq!(rst, StatusCode::SERVICE_UNAVAILABLE, "{rbody}");
    assert_eq!(rbody["code"], "RECORD_STOPPED");

    // Cleanly resume record-stop on the ephemeral DB.
    let _ = pg
        .record_stop(
            &admin_ctx,
            false,
            ADMIN,
            ai_memory::storage::record_stop::SCOPE_RECORD_PLANE,
        )
        .await;
}

#[cfg(feature = "sal-postgres")]
async fn assert_pg_cross_tenant_idor_refused(router: &axum::Router, ns: &str, shared_id: &str) {
    let (pst, priv_created) = send_json(
        router,
        Method::POST,
        "/api/v1/memories",
        Some(ALICE_KEY),
        Some(ALICE),
        &json!({
            "title": format!("pg-private-{}", uuid::Uuid::new_v4()),
            "content": "Private Alice-only memory on PG.",
            "namespace": ns,
            "scope": "private",
            "kind": "claim"
        }),
    )
    .await;
    assert_eq!(pst, StatusCode::CREATED, "{priv_created}");
    let priv_id = priv_created["id"].as_str().expect("pg priv id");

    let (tgt_st, tgt_body) = send_json(
        router,
        Method::POST,
        &format!("/api/v1/memories/{priv_id}/corroborate"),
        Some(BOB_KEY),
        Some(BOB),
        &json!({ "model_family": "gemini" }),
    )
    .await;
    assert_eq!(tgt_st, StatusCode::NOT_FOUND, "{tgt_body}");
    assert_eq!(tgt_body["code"], "memory_not_found");

    let (src_st, src_body) = send_json(
        router,
        Method::POST,
        &format!("/api/v1/memories/{shared_id}/corroborate"),
        Some(BOB_KEY),
        Some(BOB),
        &json!({ "model_family": "gemini", "source_memory_id": priv_id }),
    )
    .await;
    assert_eq!(src_st, StatusCode::NOT_FOUND, "{src_body}");
    assert_eq!(src_body["code"], "source_memory_not_found");
}

#[tokio::test]
async fn sec_p0_2_http_create_and_bulk_unconditionally_scrub_forged_attestation_10830() {
    let _ = key_dir_sandbox::pin();
    let _env = common::MultiEnvVarGuard::apply(&[
        ("AI_MEMORY_REQUIRE_AGENT_ATTESTATION", Some("0")),
        (ENV_REQUIRE_CORROBORATION, None),
        (ENV_CAP_NON_OPERATOR_WRITES, None),
    ]);

    let (router, db_file) = sqlite_router(true, HttpIdentityMode::Enforce, enrolled_keys());

    // 1. Single HTTP POST /api/v1/memories with forged attestation metadata under attest=0.
    let (st, created) = send_json(
        &router,
        Method::POST,
        "/api/v1/memories",
        Some(ALICE_KEY),
        Some(ALICE),
        &json!({
            "title": "sec-p0-2-single-forged",
            "content": "Attempted attestation forgery on single create.",
            "namespace": "team/sec-p0-2",
            "metadata": {
                "attest_level": "agent_attested",
                "write_signature": "Zm9yZ2VkLXNpZw==",
                "model_family_attest": "loader_observed",
                "keep": "yes"
            }
        }),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{created}");
    let single_id = created["id"].as_str().expect("id");
    let (_, single_mem) = get_json(
        &router,
        &format!("/api/v1/memories/{single_id}"),
        Some(ALICE_KEY),
        Some(ALICE),
    )
    .await;
    assert_eq!(
        single_mem["metadata"]["attest_level"], "claimed",
        "SEC-P0-2: single create must stamp attest_level=claimed even when require_attest=0: {single_mem}"
    );
    assert!(
        single_mem["metadata"].get("write_signature").is_none(),
        "SEC-P0-2: forged write_signature must be scrubbed"
    );
    assert!(
        single_mem["metadata"].get("model_family_attest").is_none(),
        "SEC-P0-2: forged model_family_attest must be scrubbed"
    );
    assert_eq!(single_mem["metadata"]["keep"], "yes");

    // 2. Bulk HTTP POST /api/v1/memories/bulk with forged attestation metadata under attest=0.
    let (bst, bulk_resp) = send_json(
        &router,
        Method::POST,
        "/api/v1/memories/bulk",
        Some(ALICE_KEY),
        Some(ALICE),
        &json!([{
            "title": "sec-p0-2-bulk-forged",
            "content": "Attempted attestation forgery on bulk create.",
            "namespace": "team/sec-p0-2",
            "metadata": {
                "attest_level": "agent_attested",
                "write_signature": "Zm9yZ2VkLWJ1bGs=",
                "model_family_attest": "loader_observed"
            }
        }]),
    )
    .await;
    assert_eq!(bst, StatusCode::OK, "{bulk_resp}");
    assert_eq!(bulk_resp["created"], 1, "{bulk_resp}");
    let conn = ai_memory::db::open(db_file.path()).expect("open sqlite");
    let bulk_id = ai_memory::db::find_by_title_namespace(
        &conn,
        "sec-p0-2-bulk-forged",
        "team/sec-p0-2",
        Some(ALICE),
    )
    .expect("find bulk row")
    .expect("bulk row persisted");
    let (_, bulk_mem) = get_json(
        &router,
        &format!("/api/v1/memories/{bulk_id}"),
        Some(ALICE_KEY),
        Some(ALICE),
    )
    .await;
    assert_eq!(
        bulk_mem["metadata"]["attest_level"], "claimed",
        "SEC-P0-2: bulk create must stamp attest_level=claimed even when require_attest=0: {bulk_mem}"
    );
    assert!(
        bulk_mem["metadata"].get("write_signature").is_none(),
        "SEC-P0-2: bulk forged write_signature must be scrubbed"
    );
    assert!(
        bulk_mem["metadata"].get("model_family_attest").is_none(),
        "SEC-P0-2: bulk forged model_family_attest must be scrubbed"
    );
}

#[tokio::test]
async fn std2_nhi_p0_1_http_shared_key_bait_and_switch_and_import_scrub_10830() {
    let _ = key_dir_sandbox::pin();
    let _env = common::MultiEnvVarGuard::apply(&[
        ("AI_MEMORY_REQUIRE_AGENT_ATTESTATION", Some("0")),
        (ENV_REQUIRE_CORROBORATION, Some("2")),
        (ENV_CAP_NON_OPERATOR_WRITES, Some("1")),
        (ENV_SAME_MODEL_FAMILY_DISCOUNT, Some("0.5")),
        (ENV_NON_OPERATOR_MAX_CONFIDENCE, Some("0.75")),
        (ENV_NON_OPERATOR_MAX_PRIORITY, Some("7")),
    ]);

    // 1. Shared transport API key + Advisory mode + empty enrolled keys MUST refuse
    //    both corroboration and admin endorsement (never trust shared-key X-Agent-Id).
    let (shared_router, shared_db) = sqlite_router(
        true,
        HttpIdentityMode::Advisory,
        Arc::new(EnrolledAgentKeys::empty()),
    );
    let shared_mem_id = uuid::Uuid::new_v4().to_string();
    {
        let conn = ai_memory::db::open(shared_db.path()).expect("open");
        let now = chrono::Utc::now().to_rfc3339();
        ai_memory::db::insert(
            &conn,
            &ai_memory::models::Memory {
                id: shared_mem_id.clone(),
                title: "shared-key-target".to_string(),
                content: "target content".to_string(),
                namespace: "team/shared".to_string(),
                metadata: json!({ "agent_id": ALICE, "scope": "collective" }),
                created_at: now.clone(),
                updated_at: now,
                ..ai_memory::models::Memory::default()
            },
        )
        .expect("insert");
    }
    for spoof_caller in [BOB, ADMIN] {
        let (st, body) = send_json(
            &shared_router,
            Method::POST,
            &format!("/api/v1/memories/{shared_mem_id}/corroborate"),
            Some(SHARED_KEY),
            Some(spoof_caller),
            &json!({ "model_family": "gemini" }),
        )
        .await;
        assert_eq!(
            st,
            StatusCode::FORBIDDEN,
            "shared-key X-Agent-Id={spoof_caller} must be refused: {body}"
        );
        assert_eq!(body["error"], "attested_identity_required");
    }

    // 2. Bait-and-switch via HTTP PUT resets Established -> Asserted even when metadata omitted.
    let (router, db_file) = sqlite_router(true, HttpIdentityMode::Enforce, enrolled_keys());
    {
        let conn = ai_memory::db::open(db_file.path()).expect("open");
        ai_memory::storage::model_attest::enroll_operator_signed(
            &conn,
            "anthropic",
            "claude-3-5-sonnet",
            "claude",
            ALICE,
            b"sig-a",
        )
        .expect("enroll alice");
        ai_memory::storage::model_attest::enroll_operator_signed(
            &conn,
            "google",
            "gemini-2.5-pro",
            "gemini",
            CAROL,
            b"sig-c",
        )
        .expect("enroll carol");
    }
    let (st, created) = send_json(
        &router,
        Method::POST,
        "/api/v1/memories",
        Some(ALICE_KEY),
        Some(ALICE),
        &json!({
            "title": "bait-http-title",
            "content": "Benign content prior to corroboration.",
            "namespace": "team/bait",
            "scope": "collective",
            "kind": "claim"
        }),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{created}");
    let mem_id = created["id"].as_str().expect("id");

    let (cst, cbody) = send_json(
        &router,
        Method::POST,
        &format!("/api/v1/memories/{mem_id}/corroborate"),
        Some(CAROL_KEY),
        Some(CAROL),
        &json!({}),
    )
    .await;
    assert_eq!(cst, StatusCode::OK, "{cbody}");
    assert_eq!(cbody["status"], "established");

    // Alice tries bait-and-switch: mutates `content` AND requests `tier = "long"` without sending metadata.
    let (ust, ubody) = send_json(
        &router,
        Method::PUT,
        &format!("/api/v1/memories/{mem_id}"),
        Some(ALICE_KEY),
        Some(ALICE),
        &json!({
            "content": "Substituted malicious content after corroboration.",
            "tier": "long"
        }),
    )
    .await;
    assert_eq!(ust, StatusCode::OK, "{ubody}");
    let (_, after_bait) = get_json(
        &router,
        &format!("/api/v1/memories/{mem_id}"),
        Some(ALICE_KEY),
        Some(ALICE),
    )
    .await;
    assert_eq!(
        after_bait["metadata"]["corroboration"]["status"], "asserted",
        "HTTP PUT content mutation must reset corroboration to asserted: {after_bait}"
    );
    assert_eq!(
        after_bait["metadata"]["corroboration"]["corroborations"]
            .as_array()
            .expect("corroborations")
            .len(),
        0
    );
    assert_eq!(
        after_bait["tier"], "mid",
        "non-operator cannot upgrade tier=long in the same bait-and-switch mutation"
    );

    // 3. HTTP POST /api/v1/import strips forged metadata.corroboration unconditionally.
    let imp_id = uuid::Uuid::new_v4().to_string();
    let now = chrono::Utc::now().to_rfc3339();
    let (ist, ibody) = send_json(
        &router,
        Method::POST,
        "/api/v1/import",
        Some(ADMIN_KEY),
        Some(ADMIN),
        &json!({
            "memories": [{
                "id": imp_id,
                "tier": "mid",
                "namespace": "team/import",
                "title": "imported-forged-corrob",
                "content": "Imported memory with forged corroboration.",
                "tags": [],
                "priority": 5,
                "confidence": 0.7,
                "source": "import",
                "access_count": 0,
                "created_at": now,
                "updated_at": now,
                "metadata": {
                    "agent_id": ALICE,
                    "scope": "collective",
                    "corroboration": {
                        "status": "established",
                        "distinct_writers": ["ai:fake1", "ai:fake2"],
                        "effective_weight": 5.0
                    }
                }
            }]
        }),
    )
    .await;
    assert_eq!(ist, StatusCode::OK, "{ibody}");
    let (_, imp_mem) = get_json(
        &router,
        &format!("/api/v1/memories/{imp_id}"),
        Some(ADMIN_KEY),
        Some(ADMIN),
    )
    .await;
    assert!(
        imp_mem["metadata"].get("corroboration").is_none(),
        "HTTP import must scrub forged metadata.corroboration: {imp_mem}"
    );

    // 4. Inbound federation normalisation & caps strip wire corroboration and cap non-operator rows
    //    unconditionally even when wire `confidence_source = "calibrated"`.
    let mut inbound = ai_memory::models::Memory {
        id: uuid::Uuid::new_v4().to_string(),
        tier: ai_memory::models::Tier::Long,
        priority: 10,
        confidence: 1.0,
        confidence_source: ai_memory::models::ConfidenceSource::Calibrated,
        metadata: json!({
            "agent_id": ALICE,
            "model_family_attest": "loader_observed",
            "corroboration": { "status": "established", "effective_weight": 10.0 }
        }),
        ..ai_memory::models::Memory::default()
    };
    assert!(ai_memory::models::crdt_merge::NODE_LOCAL_METADATA_KEYS.contains(&"corroboration"));
    assert!(ai_memory::models::crdt_merge::normalise_inbound_node_local_overlay(&mut inbound));
    assert!(inbound.metadata.get("corroboration").is_none());
    assert!(inbound.metadata.get("model_family_attest").is_none());
    ai_memory::federation::inbound_attest::apply_inbound_corroboration_caps(
        &mut inbound,
        ALICE,
        false,
        Some(ai_memory::SECS_PER_DAY),
    );
    assert_eq!(inbound.tier, ai_memory::models::Tier::Mid);
    assert_eq!(inbound.priority, 7);
    assert!(
        (inbound.confidence - 0.75).abs() < 1e-6,
        "inbound federation non-operator confidence must be clamped even when confidence_source=calibrated"
    );
    assert_eq!(inbound.metadata["corroboration"]["status"], "asserted");
}

#[cfg(feature = "sal-postgres")]
#[tokio::test]
#[ignore = "requires AI_MEMORY_TEST_POSTGRES_URL (live PostgreSQL)"]
#[allow(clippy::too_many_lines)]
async fn sec_p0_2_and_std2_pg_full_parity_10830() {
    use ai_memory::store::postgres::PostgresStore;
    use ai_memory::store::{
        CallerContext, MemoryStore, MemoryStoreBatchEmbed, MemoryStoreCore,
        MemoryStoreIntrospectionKg, UpdatePatch,
    };

    let Some(url) = common::postgres_url() else {
        eprintln!("skip: AI_MEMORY_TEST_POSTGRES_URL not set");
        return;
    };
    let pg = Arc::new(PostgresStore::connect(&url).await.expect("connect pg"));
    let _ = key_dir_sandbox::pin();

    // ── Part A: SEC-P0-2 PG create + bulk unconditional scrubbing under attest=0 ──
    {
        let _env = common::MultiEnvVarGuard::apply(&[
            ("AI_MEMORY_REQUIRE_AGENT_ATTESTATION", Some("0")),
            ("AI_MEMORY_REQUIRE_CORROBORATION", Some("2")),
            ("AI_MEMORY_CAP_NON_OPERATOR_WRITES", Some("true")),
            ("AI_MEMORY_ADMIN_AGENTS", Some(ADMIN)),
        ]);
        let scratch_sqlite =
            ai_memory::db::open(std::path::Path::new(":memory:")).expect("scratch");
        let db: Db = Arc::new(tokio::sync::Mutex::new((
            scratch_sqlite,
            std::path::PathBuf::from(":memory:"),
            ResolvedTtl::default(),
            true,
        )));
        let store: Arc<dyn MemoryStore> = Arc::clone(&pg) as Arc<dyn MemoryStore>;
        let app_state = build_app_state(
            db,
            store,
            StorageBackend::Postgres,
            HttpIdentityMode::Enforce,
            enrolled_keys(),
        );
        let router = router_from(app_state, true);
        let ns = format!("team/pg-sec-p0-2-{}", uuid::Uuid::new_v4());

        let (st, created) = send_json(
            &router,
            Method::POST,
            "/api/v1/memories",
            Some(ALICE_KEY),
            Some(ALICE),
            &json!({
                "title": "pg-sec-p0-2-single",
                "content": "Forged attestation on PG single create.",
                "namespace": ns,
                "metadata": {
                    "attest_level": "agent_attested",
                    "write_signature": "Zm9yZ2VkLXBn",
                    "model_family_attest": "loader_observed"
                }
            }),
        )
        .await;
        assert_eq!(st, StatusCode::CREATED, "{created}");
        let single_id = created["id"].as_str().expect("id");
        let (_, single_mem) = get_json(
            &router,
            &format!("/api/v1/memories/{single_id}"),
            Some(ALICE_KEY),
            Some(ALICE),
        )
        .await;
        assert_eq!(single_mem["metadata"]["attest_level"], "claimed");
        assert!(single_mem["metadata"].get("write_signature").is_none());
        assert!(single_mem["metadata"].get("model_family_attest").is_none());

        let bulk_title = format!("pg-sec-p0-2-bulk-{}", uuid::Uuid::new_v4());
        let (bst, bulk_resp) = send_json(
            &router,
            Method::POST,
            "/api/v1/memories/bulk",
            Some(ALICE_KEY),
            Some(ALICE),
            &json!([{
                "title": bulk_title,
                "content": "Forged attestation on PG bulk create.",
                "namespace": ns,
                "metadata": {
                    "attest_level": "agent_attested",
                    "write_signature": "Zm9yZ2VkLWJ1bGstcGc=",
                    "model_family_attest": "loader_observed"
                }
            }]),
        )
        .await;
        assert_eq!(bst, StatusCode::OK, "{bulk_resp}");
        assert_eq!(bulk_resp["created"], 1, "{bulk_resp}");
        let bulk_id = pg
            .find_by_title_namespace(&bulk_title, &ns, Some(ALICE))
            .await
            .expect("find bulk")
            .expect("bulk persisted");
        let bulk_row = pg
            .get(&CallerContext::for_agent(ALICE), &bulk_id)
            .await
            .expect("get bulk");
        assert_eq!(bulk_row.metadata["attest_level"], "claimed");
        assert!(bulk_row.metadata.get("write_signature").is_none());
        assert!(bulk_row.metadata.get("model_family_attest").is_none());
    }

    // ── Part B: STD2-NHI-P0-1 PG bait-and-switch (If-Match + default PUT + supersede) + Sybil ──
    {
        let _env = common::MultiEnvVarGuard::apply(&[
            ("AI_MEMORY_REQUIRE_CORROBORATION", Some("2")),
            ("AI_MEMORY_CAP_NON_OPERATOR_WRITES", Some("true")),
            ("AI_MEMORY_ADMIN_AGENTS", Some(ADMIN)),
        ]);
        let ns = format!("team/pg-nhi-{}", uuid::Uuid::new_v4());
        let now_enroll = chrono::Utc::now().to_rfc3339();
        let author = format!("ai:pg-author-{}", uuid::Uuid::new_v4().simple());
        let sybil_author = format!("ai:pg-sybil-author-{}", uuid::Uuid::new_v4().simple());
        let corrob1 = format!("ai:pg-corrob1-{}", uuid::Uuid::new_v4().simple());
        let corrob_sybil = format!("ai:pg-corrob-sybil-{}", uuid::Uuid::new_v4().simple());
        for (aid, fam) in [(&author, "claude"), (&corrob1, "gemini")] {
            sqlx::query(
                "INSERT INTO model_attestations \
                 (id, provider, model_ref, model_digest, model_family, attest_level, agent_id, signature, created_at) \
                 VALUES ($1, 'test', 'ref', NULL, $2, 'operator_signed', $3, $4, $5) \
                 ON CONFLICT (provider, model_ref, model_family, agent_id) DO NOTHING",
            )
            .bind(uuid::Uuid::new_v4().to_string())
            .bind(fam)
            .bind(aid)
            .bind(b"sig-pg".as_slice())
            .bind(&now_enroll)
            .execute(pg.pool())
            .await
            .expect("enroll pg model");
        }

        // Bind shared Ed25519 keys for author-Sybil and corroborator-Sybil.
        let author_sk = ed25519_dalek::SigningKey::from_bytes(&[0x41; 32]);
        let corrob_sk = ed25519_dalek::SigningKey::from_bytes(&[0x42; 32]);
        let admin_ctx = CallerContext::for_admin(ADMIN);
        for (aid, sk) in [
            (&author, &author_sk),
            (&sybil_author, &author_sk),
            (&corrob1, &corrob_sk),
            (&corrob_sybil, &corrob_sk),
        ] {
            pg.register_agent(
                &admin_ctx,
                &ai_memory::models::AgentRegistration {
                    agent_id: aid.clone(),
                    agent_type: "worker".to_string(),
                    capabilities: vec![],
                    registered_at: now_enroll.clone(),
                    last_seen_at: now_enroll.clone(),
                },
            )
            .await
            .expect("register agent pg");
            let pk = ai_memory::identity::keypair::encode_public_base64(&sk.verifying_key());
            let issued = pg
                .issue_pubkey_bind_challenge(&admin_ctx, aid, &pk, ADMIN)
                .await
                .expect("issue challenge pg");
            let sig = ai_memory::identity::pubkey_bind::sign_bind_challenge(sk, &issued);
            let taken = pg
                .consume_pubkey_bind_challenge(&admin_ctx, aid, &issued.nonce_b64)
                .await
                .expect("consume challenge pg")
                .expect("challenge present");
            let proof =
                ai_memory::identity::pubkey_bind::PossessionProof::verify_challenge_response(
                    taken, aid, &pk, &sig,
                )
                .expect("verify challenge pg");
            pg.bind_agent_pubkey(&admin_ctx, aid, &pk, proof)
                .await
                .expect("bind pubkey pg");
        }

        let mem_id = uuid::Uuid::new_v4().to_string();
        let mem = ai_memory::models::Memory {
            id: mem_id.clone(),
            tier: ai_memory::models::Tier::Mid,
            namespace: ns.clone(),
            title: "pg-bait-and-switch-target".to_string(),
            content: "Benign initial PG claim.".to_string(),
            created_at: now_enroll.clone(),
            updated_at: now_enroll.clone(),
            metadata: json!({ "agent_id": author, "scope": "collective" }),
            ..ai_memory::models::Memory::default()
        };
        pg.store(&CallerContext::for_agent(&author), &mem)
            .await
            .expect("store pg target");

        let policy = ai_memory::corroboration::active_corroboration_config();
        // Author-Sybil sharing author's key -> SelfCorroboration.
        let err = pg
            .corroborate_memory(
                &CallerContext::for_agent(&sybil_author),
                &ai_memory::corroboration::CorroborateInput {
                    memory_id: mem_id.clone(),
                    writer_id: sybil_author.clone(),
                    model_family: None,
                    evidence: None,
                    source_memory_id: None,
                    operator_endorsed: false,
                },
                policy,
            )
            .await
            .expect_err("pg author sybil must fail");
        assert_eq!(
            err,
            ai_memory::corroboration::CorroborationError::SelfCorroboration
        );

        // Independent corroborator -> Established.
        let est = pg
            .corroborate_memory(
                &CallerContext::for_agent(&corrob1),
                &ai_memory::corroboration::CorroborateInput {
                    memory_id: mem_id.clone(),
                    writer_id: corrob1.clone(),
                    model_family: None,
                    evidence: None,
                    source_memory_id: None,
                    operator_endorsed: false,
                },
                policy,
            )
            .await
            .expect("pg corroborate");
        assert_eq!(
            est.status,
            ai_memory::corroboration::CorroborationStatus::Established
        );

        // Corroborator-Sybil sharing corrob1's key -> DuplicateCorroboration.
        let dup = pg
            .corroborate_memory(
                &CallerContext::for_agent(&corrob_sybil),
                &ai_memory::corroboration::CorroborateInput {
                    memory_id: mem_id.clone(),
                    writer_id: corrob_sybil.clone(),
                    model_family: None,
                    evidence: None,
                    source_memory_id: None,
                    operator_endorsed: false,
                },
                policy,
            )
            .await
            .expect_err("pg corrob sybil must fail");
        assert_eq!(
            dup,
            ai_memory::corroboration::CorroborationError::DuplicateCorroboration
        );

        // Non-operator on_conflict=merge content replacement over corroborated row -> Conflict.
        let mut merge_attempt = mem.clone();
        merge_attempt.id = uuid::Uuid::new_v4().to_string();
        merge_attempt.content = "Poisoned merge content".to_string();
        let merge_err = pg
            .store(&CallerContext::for_agent(&author), &merge_attempt)
            .await
            .expect_err("non-operator merge over corroborated row must be refused");
        assert!(
            matches!(merge_err, ai_memory::store::StoreError::Conflict { .. }),
            "expected Conflict, got {merge_err:?}"
        );

        // Default non-If-Match `store.update` (`update_inner`) content change -> resets to Asserted!
        pg.update(
            &CallerContext::for_agent(&author),
            &mem_id,
            UpdatePatch {
                content: Some("Bait-and-switch via default update_inner".to_string()),
                ..UpdatePatch::default()
            },
        )
        .await
        .expect("pg update_inner");
        let after_default = pg
            .get(&CallerContext::for_agent(&author), &mem_id)
            .await
            .expect("get after default update");
        assert_eq!(
            ai_memory::corroboration::corroboration_status_for_memory(&after_default),
            Some(ai_memory::corroboration::CorroborationStatus::Asserted),
            "PG default update_inner must reset corroboration to Asserted"
        );

        // Re-corroborate, then metadata-only `update_inner` with stale/forged metadata -> preserves Established!
        pg.corroborate_memory(
            &CallerContext::for_agent(&corrob1),
            &ai_memory::corroboration::CorroborateInput {
                memory_id: mem_id.clone(),
                writer_id: corrob1.clone(),
                model_family: None,
                evidence: None,
                source_memory_id: None,
                operator_endorsed: false,
            },
            policy,
        )
        .await
        .expect("re-establish pg");
        pg.update(
            &CallerContext::for_agent(&author),
            &mem_id,
            UpdatePatch {
                metadata: Some(json!({
                    "agent_id": author,
                    "scope": "collective",
                    "note": "metadata-only",
                    "model_family_attest": "loader_observed"
                })),
                ..UpdatePatch::default()
            },
        )
        .await
        .expect("metadata-only update_inner");
        let after_meta = pg
            .get(&CallerContext::for_agent(&author), &mem_id)
            .await
            .expect("get after metadata-only");
        assert_eq!(
            ai_memory::corroboration::corroboration_status_for_memory(&after_meta),
            Some(ai_memory::corroboration::CorroborationStatus::Established),
            "metadata-only PG update must preserve locked corroboration"
        );
        assert_ne!(
            after_meta
                .metadata
                .get("model_family_attest")
                .and_then(|v| v.as_str()),
            Some("loader_observed")
        );

        // If-Match `update_with_expected_version` content change -> resets to Asserted!
        pg.update_with_expected_version(
            &CallerContext::for_agent(&author),
            &mem_id,
            UpdatePatch {
                content: Some("Bait-and-switch via If-Match update".to_string()),
                ..UpdatePatch::default()
            },
            Some(after_meta.version),
        )
        .await
        .expect("pg If-Match update");
        let after_if_match = pg
            .get(&CallerContext::for_agent(&author), &mem_id)
            .await
            .expect("get after If-Match");
        assert_eq!(
            ai_memory::corroboration::corroboration_status_for_memory(&after_if_match),
            Some(ai_memory::corroboration::CorroborationStatus::Asserted),
            "PG If-Match update must reset corroboration to Asserted"
        );
    }

    // ── Part C: STD2-P0-2 PG 30-layer diamond DAG linear bounded traversals ──
    {
        let ns = format!("team/pg-diamond-{}", uuid::Uuid::new_v4());
        let ctx = CallerContext::for_agent(ALICE);
        let now_ts = chrono::Utc::now();
        let now_rfc = now_ts.to_rfc3339();
        let layers = 30usize;
        let mut layer_ids: Vec<(String, String)> = Vec::with_capacity(layers);
        for i in 0..layers {
            let a = format!("{ns}-a-{i:02}");
            let b = format!("{ns}-b-{i:02}");
            for id in [&a, &b] {
                let m = ai_memory::models::Memory {
                    id: id.clone(),
                    tier: ai_memory::models::Tier::Mid,
                    namespace: ns.clone(),
                    title: id.clone(),
                    content: "diamond node".to_string(),
                    created_at: now_rfc.clone(),
                    updated_at: now_rfc.clone(),
                    metadata: json!({ "agent_id": ALICE, "scope": "collective" }),
                    ..ai_memory::models::Memory::default()
                };
                pg.store(&ctx, &m).await.expect("store diamond node");
            }
            layer_ids.push((a, b));
        }
        for i in 0..(layers - 1) {
            let (ref a0, ref b0) = layer_ids[i];
            let (ref a1, ref b1) = layer_ids[i + 1];
            for (s, t) in [(a0, a1), (a0, b1), (b0, a1), (b0, b1)] {
                sqlx::query(
                    "INSERT INTO memory_links (source_id, target_id, relation, valid_from, observed_by) \
                     VALUES ($1, $2, 'derived_from', $3, $4) ON CONFLICT DO NOTHING",
                )
                .bind(s)
                .bind(t)
                .bind(now_ts)
                .bind(ALICE)
                .execute(pg.pool())
                .await
                .expect("insert diamond edge");
            }
        }

        let prev_lineage = ai_memory::config::lineage_dag_enabled();
        ai_memory::config::set_lineage_dag(true);
        let start = std::time::Instant::now();
        // Equal-instant closing edge `layer[29] -> layer[0]` walks all 30 diamond layers!
        let cyc_err = pg
            .link(
                &ctx,
                &ai_memory::models::MemoryLink {
                    source_id: layer_ids[layers - 1].0.clone(),
                    target_id: layer_ids[0].0.clone(),
                    relation: ai_memory::models::MemoryLinkRelation::DerivedFrom,
                    created_at: now_rfc.clone(),
                    signature: None,
                    observed_by: Some(ALICE.to_string()),
                    valid_from: Some(now_rfc.clone()),
                    valid_until: None,
                    attest_level: None,
                    source_cid: None,
                    target_cid: None,
                },
            )
            .await;
        ai_memory::config::set_lineage_dag(prev_lineage);
        let err = cyc_err
            .expect_err("closing edge across 30-layer PG diamond DAG must be refused as a cycle");
        assert!(
            matches!(err, ai_memory::store::StoreError::LinkRefused { .. })
                && err.to_string().to_ascii_lowercase().contains("cycle"),
            "expected typed LinkRefused cycle error, got: {err:?}"
        );
        let anc = pg
            .lineage_cte(&layer_ids[0].0, 5, true)
            .await
            .expect("pg lineage_cte on diamond");
        let kg = pg
            .kg_query_cte(&layer_ids[0].0, 5)
            .await
            .expect("pg kg_query_cte on diamond");
        let desc = ai_memory::cost::postgres::lineage_descendant_ids_pg(
            pg.pool(),
            &layer_ids[layers - 1].0,
            layers,
        )
        .await
        .expect("pg lineage_descendant_ids_pg on diamond");
        let elapsed = start.elapsed();
        assert_ne!(anc.len(), 0, "lineage ancestors must be non-empty");
        assert_ne!(kg.len(), 0, "kg_query results must be non-empty");
        assert!(desc.len() >= layers);
        assert!(
            elapsed < std::time::Duration::from_secs(5),
            "STD2-P0-2 PG 30-layer diamond traversals must finish in bounded linear time, took {elapsed:?}"
        );
    }
}
