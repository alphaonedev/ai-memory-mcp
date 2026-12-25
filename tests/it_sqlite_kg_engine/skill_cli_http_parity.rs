// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

// clippy allows: test scaffolding only; pedantic lints with no
// behavioural impact in test code.
// consolidated: promoted inner attribute to parent module
// consolidated: promoted inner attribute to parent module
// The `drop(out)` calls below explicitly release the &mut borrows
// CliOutput holds on local `stdout` / `stderr` Vec<u8>s so the
// post-test assertions can read them back. CliOutput itself doesn't
// implement Drop — the drop is for lifetime release, not destructor
// invocation, which is exactly what clippy flags. Allow at the file
// level for clarity of intent.
// consolidated: promoted inner attribute to parent module
// The module docstring lists every MCP tool name with backticks
// would just add visual noise to the route → handler ASCII table.
// consolidated: promoted inner attribute to parent module

//! v0.7.0 Cluster E API-2 (issue #767) — CLI / HTTP parity smoke
//! suite for the seven L1-5 Agent Skills MCP tools.
//!
//! Pins the contract that the three interfaces (MCP / CLI / HTTP) all
//! exercise the same substrate handlers. The CLI tests live alongside
//! the unit tests in `src/cli/commands/skill.rs#tests`; this file
//! covers the HTTP surface end-to-end via `Router::oneshot()`, plus a
//! couple of additional CLI smoke checks for the verbs the unit-test
//! block doesn't cover (resource, promote).
//!
//! HTTP route → MCP tool name parity table (also pinned in
//! `src/handlers/http.rs` and `src/lib.rs`):
//!
//!   POST /api/v1/skill/register         → memory_skill_register
//!   GET  /api/v1/skill/list             → memory_skill_list
//!   GET  /api/v1/skill/{id}             → memory_skill_get
//!   GET  /api/v1/skill/{id}/resource    → memory_skill_resource
//!   POST /api/v1/skill/{id}/export      → memory_skill_export
//!   POST /api/v1/skill/{id}/promote     → memory_skill_promote_from_reflection
//!   POST /api/v1/skill/{id}/compose     → memory_skill_compositional_context
//!   POST /api/v1/skill/{id}/retire      → memory_skill_retire
//!   DELETE /api/v1/skill/{id}           → memory_skill_delete

use ai_memory::cli::CliOutput;
use ai_memory::cli::commands::skill::{
    ComposeArgs, DeleteArgs, ExportArgs, GetArgs, ListArgs, PromoteArgs, RegisterArgs,
    ResourceArgs, RetireArgs, SkillAction, SkillArgs,
};
use axum::body::{Body, to_bytes};
use axum::http::{Method, Request, StatusCode};
use serde_json::{Value, json};
use std::path::PathBuf;
use tempfile::TempDir;
use tower::ServiceExt as _;

// ---------------------------------------------------------------------------
// Shared helpers
// ---------------------------------------------------------------------------

fn minimal_skill_md(name: &str) -> String {
    format!(
        "---\nnamespace: testns\nname: {name}\ndescription: A demo skill for parity tests.\n---\n\nBody for {name}.\n"
    )
}

fn fresh_db() -> (TempDir, PathBuf) {
    let dir = TempDir::new().expect("tempdir");
    let path = dir.path().join("ai-memory.db");
    let _conn = ai_memory::db::open(&path).expect("db::open");
    (dir, path)
}

fn build_router_with_db_path(db_path: &std::path::Path) -> (axum::Router, ai_memory::handlers::Db) {
    // #1570 — these tests model an AUTHENTICATED deployment (api_key
    // configured at boot), the pre-#1570 implicit posture, so the admin
    // header role-claims they assert keep working. The #1570 secure
    // default (bare X-Agent-Id on an UNAUTHENTICATED deployment -> 403)
    // is pinned by tests/admin_header_trust_1570.rs in its own process.
    ai_memory::handlers::admin_role::mark_request_authn_configured(true);
    let conn = ai_memory::db::open(db_path).expect("open db");
    let path = db_path.to_path_buf();
    let db: ai_memory::handlers::Db = std::sync::Arc::new(tokio::sync::Mutex::new((
        conn,
        path,
        ai_memory::config::ResolvedTtl::default(),
        true,
    )));
    #[cfg(feature = "sal")]
    let store: std::sync::Arc<dyn ai_memory::store::MemoryStore> = {
        std::sync::Arc::new(
            ai_memory::store::sqlite::SqliteStore::open(db_path).expect("open SqliteStore"),
        )
    };
    let app_state = ai_memory::handlers::AppState {
        db: db.clone(),
        resolved_ttl: std::sync::Arc::new(ai_memory::config::ResolvedTtl::default()),
        embedder: std::sync::Arc::new(None),
        vector_index: std::sync::Arc::new(tokio::sync::RwLock::new(None)),
        federation: std::sync::Arc::new(None),
        tier_config: std::sync::Arc::new(ai_memory::config::FeatureTier::Keyword.config()),
        scoring: std::sync::Arc::new(ai_memory::config::ResolvedScoring::default()),
        profile: std::sync::Arc::new(ai_memory::profile::Profile::core()),
        mcp_config: std::sync::Arc::new(None),
        active_keypair: std::sync::Arc::new(None),
        family_embeddings: std::sync::Arc::new(tokio::sync::RwLock::new(Some(Vec::new()))),
        storage_backend: ai_memory::handlers::StorageBackend::Sqlite,
        #[cfg(feature = "sal")]
        store,
        llm: std::sync::Arc::new(ai_memory::reload::SwappableLlm::new(None)),
        auto_tag_model: std::sync::Arc::new(None),
        llm_call_timeout: std::time::Duration::from_secs(30),
        replay_cache: std::sync::Arc::new(ai_memory::identity::replay::ReplayCache::default()),
        verify_require_nonce: false,
        federation_nonce_cache: std::sync::Arc::new(
            ai_memory::identity::replay::FederationNonceCache::default(),
        ),
        autonomous_hooks: false,
        auto_tag_queue: None,
        atomise_queue: None,
        recall_obs_queue: None,
        recall_scope: std::sync::Arc::new(None),
        deferred_audit_queue: std::sync::Arc::new(None),
        // v0.7.0 #949 (Track A QC sweep, 2026-05-20) — every skill
        // HTTP route is now admin-only. Seed the test allowlist with
        // `ops:admin`; tests issue `X-Agent-Id: ops:admin` to traverse
        // the gate. Mirrors the collateral test-fixture update df7f72545
        // applied for the #957 `export_memories` admin gate.
        admin_agent_ids: std::sync::Arc::new(vec!["ops:admin".to_string()]),
        rule_cache: std::sync::Arc::new(ai_memory::governance::rule_cache::RuleCache::new()),
        resolved_models: std::sync::Arc::new(ai_memory::reload::Swappable::new(
            ai_memory::config::ResolvedModels::default(),
        )),
        runtime: ai_memory::runtime_context::RuntimeContext::global_arc(),
        max_page_size: ai_memory::handlers::MAX_BULK_SIZE,
        enrolled_agent_keys: std::sync::Arc::new(
            ai_memory::handlers::identity_binding::EnrolledAgentKeys::empty(),
        ),
        http_identity_mode: ai_memory::config::HttpIdentityMode::default(),
    };
    let api_key_state = ai_memory::handlers::ApiKeyState {
        key: None,
        mtls_enforced: false,
        enrolled_agent_keys: std::sync::Arc::new(
            ai_memory::handlers::identity_binding::EnrolledAgentKeys::empty(),
        ),
        identity_mode: ai_memory::config::HttpIdentityMode::default(),
        ..Default::default()
    };
    let router = ai_memory::build_router(api_key_state, app_state);
    (router, db)
}

async fn read_body_json(resp: axum::response::Response) -> (StatusCode, Value) {
    let status = resp.status();
    let bytes = to_bytes(resp.into_body(), 4 * 1024 * 1024).await.unwrap();
    let v: Value = serde_json::from_slice(&bytes)
        .unwrap_or_else(|_| Value::String(String::from_utf8_lossy(&bytes).into_owned()));
    (status, v)
}

/// Seed a skill directly via the MCP handler (the simplest possible
/// fixture). Returns the skill id.
fn seed_skill(db_path: &std::path::Path, name: &str) -> String {
    let conn = ai_memory::db::open(db_path).unwrap();
    let v = ai_memory::mcp::handle_skill_register(
        &conn,
        &json!({"inline_skill": minimal_skill_md(name)}),
        None,
        &ai_memory::identity::object_owner::MutationPrincipal::from_process_env(),
    )
    .expect("seed skill");
    v["id"].as_str().unwrap().to_string()
}

// ---------------------------------------------------------------------------
// HTTP route tests — one per route (6 of 7 routes here; the unit tests
// in src/cli/commands/skill.rs exercise the underlying handlers too).
// ---------------------------------------------------------------------------

#[tokio::test]
async fn http_skill_register_route_returns_200() {
    let (_dir, db_path) = fresh_db();
    let (router, _db) = build_router_with_db_path(&db_path);
    let body = json!({"inline_skill": minimal_skill_md("http-register")});
    let req = Request::builder()
        .method(Method::POST)
        .uri("/api/v1/skill/register")
        .header("content-type", "application/json")
        .header("x-agent-id", "ops:admin")
        .body(Body::from(serde_json::to_vec(&body).unwrap()))
        .unwrap();
    let resp = router.oneshot(req).await.unwrap();
    let (status, v) = read_body_json(resp).await;
    assert_eq!(status, StatusCode::OK, "got body: {v}");
    assert_eq!(v["registered"], json!(true));
    assert_eq!(v["name"], json!("http-register"));
    assert_eq!(v["namespace"], json!("testns"));
}

#[tokio::test]
async fn http_skill_list_route_returns_seeded_skill() {
    let (_dir, db_path) = fresh_db();
    let _id = seed_skill(&db_path, "http-list");
    let (router, _db) = build_router_with_db_path(&db_path);
    let req = Request::builder()
        .method(Method::GET)
        .uri("/api/v1/skill/list?namespace=testns")
        .header("x-agent-id", "ops:admin")
        .body(Body::empty())
        .unwrap();
    let resp = router.oneshot(req).await.unwrap();
    let (status, v) = read_body_json(resp).await;
    assert_eq!(status, StatusCode::OK, "got body: {v}");
    let arr = v["skills"].as_array().expect("skills array");
    assert!(
        arr.iter().any(|s| s["name"].as_str() == Some("http-list")),
        "skill 'http-list' must appear in list response: {v}"
    );
}

#[tokio::test]
async fn http_skill_get_route_returns_body() {
    let (_dir, db_path) = fresh_db();
    let id = seed_skill(&db_path, "http-get");
    let (router, _db) = build_router_with_db_path(&db_path);
    let req = Request::builder()
        .method(Method::GET)
        .uri(format!("/api/v1/skill/{id}"))
        .header("x-agent-id", "ops:admin")
        .body(Body::empty())
        .unwrap();
    let resp = router.oneshot(req).await.unwrap();
    let (status, v) = read_body_json(resp).await;
    assert_eq!(status, StatusCode::OK, "got body: {v}");
    assert_eq!(v["id"], json!(id));
    assert_eq!(v["name"], json!("http-get"));
    assert!(
        v["body"]
            .as_str()
            .unwrap_or("")
            .contains("Body for http-get")
    );
}

#[tokio::test]
async fn http_skill_get_route_returns_404_on_unknown_id() {
    let (_dir, db_path) = fresh_db();
    let (router, _db) = build_router_with_db_path(&db_path);
    let req = Request::builder()
        .method(Method::GET)
        .uri("/api/v1/skill/no-such-skill-id")
        .header("x-agent-id", "ops:admin")
        .body(Body::empty())
        .unwrap();
    let resp = router.oneshot(req).await.unwrap();
    let (status, v) = read_body_json(resp).await;
    assert_eq!(status, StatusCode::NOT_FOUND, "got body: {v}");
}

#[tokio::test]
async fn http_skill_export_route_writes_skill_md() {
    let (dir, db_path) = fresh_db();
    let id = seed_skill(&db_path, "http-export");
    // #3357 — the route resolves the export jail root from the store path it
    // holds (`AppState.db` tuple slot 1), so export INTO the shipped default
    // `<db parent>/skills-export` rather than configuring an override.
    let target = dir
        .path()
        .join(ai_memory::mcp::DEFAULT_EXPORT_DIR_NAME)
        .join("export-target");
    let (router, _db) = build_router_with_db_path(&db_path);
    let body = json!({"target_folder": target.to_string_lossy()});
    let req = Request::builder()
        .method(Method::POST)
        .uri(format!("/api/v1/skill/{id}/export"))
        .header("content-type", "application/json")
        .header("x-agent-id", "ops:admin")
        .body(Body::from(serde_json::to_vec(&body).unwrap()))
        .unwrap();
    let resp = router.oneshot(req).await.unwrap();
    let (status, v) = read_body_json(resp).await;
    assert_eq!(status, StatusCode::OK, "got body: {v}");
    assert!(target.join("SKILL.md").exists());
}

#[tokio::test]
async fn http_skill_compose_route_returns_body_only_for_non_composing_skill() {
    // A skill registered without `composes_with_reflections` returns
    // `body` only; this is the documented degrade-cleanly path. Pin
    // the 200-status path.
    let (_dir, db_path) = fresh_db();
    let id = seed_skill(&db_path, "http-compose");
    let (router, _db) = build_router_with_db_path(&db_path);
    let body = json!({"budget_tokens": 2000});
    let req = Request::builder()
        .method(Method::POST)
        .uri(format!("/api/v1/skill/{id}/compose"))
        .header("content-type", "application/json")
        .header("x-agent-id", "ops:admin")
        .body(Body::from(serde_json::to_vec(&body).unwrap()))
        .unwrap();
    let resp = router.oneshot(req).await.unwrap();
    let (status, v) = read_body_json(resp).await;
    assert_eq!(status, StatusCode::OK, "got body: {v}");
    assert!(
        v.get("body").is_some(),
        "compose response must include `body`: {v}"
    );
}

#[tokio::test]
async fn http_skill_resource_route_404_on_missing() {
    let (_dir, db_path) = fresh_db();
    let id = seed_skill(&db_path, "http-resource");
    let (router, _db) = build_router_with_db_path(&db_path);
    // No resources were registered for this skill — request must 404.
    let req = Request::builder()
        .method(Method::GET)
        .uri(format!(
            "/api/v1/skill/{id}/resource?path=scripts/nothing.sh"
        ))
        .header("x-agent-id", "ops:admin")
        .body(Body::empty())
        .unwrap();
    let resp = router.oneshot(req).await.unwrap();
    let (status, _) = read_body_json(resp).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn http_skill_promote_route_rejects_non_reflection_400() {
    // Seed a plain skill (not a reflection memory) — promote refuses
    // because the source row's memory_kind != Reflection. The HTTP
    // handler should surface the substrate error as 400 / 404.
    let (_dir, db_path) = fresh_db();
    let (router, _db) = build_router_with_db_path(&db_path);
    let body = json!({
        "name": "promoted-not",
        "description": "should fail",
    });
    let req = Request::builder()
        .method(Method::POST)
        .uri("/api/v1/skill/no-such-reflection/promote")
        .header("content-type", "application/json")
        .header("x-agent-id", "ops:admin")
        .body(Body::from(serde_json::to_vec(&body).unwrap()))
        .unwrap();
    let resp = router.oneshot(req).await.unwrap();
    let (status, v) = read_body_json(resp).await;
    assert!(
        status == StatusCode::NOT_FOUND || status == StatusCode::BAD_REQUEST,
        "promote of missing reflection must surface 404 or 400 (got {status}): {v}"
    );
}

/// POST a promote body for `id` as the enrolled admin and return `(status, body)`.
async fn post_promote(router: axum::Router, id: &str, body: &Value) -> (StatusCode, Value) {
    let req = Request::builder()
        .method(Method::POST)
        .uri(format!("/api/v1/skill/{id}/promote"))
        .header("content-type", "application/json")
        .header("x-agent-id", "ops:admin")
        .body(Body::from(serde_json::to_vec(body).unwrap()))
        .unwrap();
    let resp = router.oneshot(req).await.unwrap();
    read_body_json(resp).await
}

/// #6125 - a first-party refusal (bad skill name) keeps its typed text in the
/// 400 body, exactly as the MCP path of the same operation does.
#[tokio::test]
async fn issue_6125_http_promote_400_body_keeps_first_party_name_refusal() {
    let (_dir, db_path) = fresh_db();
    let (router, _db) = build_router_with_db_path(&db_path);
    let (status, v) = post_promote(
        router,
        "any-reflection",
        &json!({"name": "BadName", "description": "d"}),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{v}");
    let msg = v["error"].as_str().expect("error string");
    assert!(msg.contains("spec §3.1"), "typed refusal text lost: {msg}");
}

/// #6125 - the over-long description refusal is first-party text too.
#[tokio::test]
async fn issue_6125_http_promote_400_body_keeps_first_party_description_refusal() {
    let (_dir, db_path) = fresh_db();
    let (router, _db) = build_router_with_db_path(&db_path);
    let (status, v) = post_promote(
        router,
        "any-reflection",
        &json!({"name": "good-name", "description": "x".repeat(1025)}),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{v}");
    let msg = v["error"].as_str().expect("error string");
    assert!(msg.contains("1024"), "typed refusal text lost: {msg}");
}

/// #6125 - the 404 body for a missing reflection stays the typed text.
#[tokio::test]
async fn issue_6125_http_promote_404_body_is_unchanged() {
    let (_dir, db_path) = fresh_db();
    let (router, _db) = build_router_with_db_path(&db_path);
    let (status, v) = post_promote(
        router,
        "no-such-reflection",
        &json!({"name": "good-name", "description": "d"}),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{v}");
    assert_eq!(v["error"], "reflection not found: no-such-reflection");
}

/// Seed one observation and a depth-1 reflection over it in `db_path`; returns
/// the reflection id.
fn seed_reflection(db_path: &std::path::Path) -> String {
    let conn = ai_memory::db::open(db_path).unwrap();
    let now = chrono::Utc::now().to_rfc3339();
    let src = ai_memory::models::Memory {
        id: uuid::Uuid::new_v4().to_string(),
        tier: ai_memory::models::Tier::Mid,
        namespace: "ns".into(),
        title: "source".into(),
        content: "body of source".into(),
        tags: vec![],
        priority: 5,
        confidence: 1.0,
        source: "cli".into(),
        access_count: 0,
        created_at: now.clone(),
        updated_at: now,
        last_accessed_at: None,
        expires_at: None,
        metadata: json!({}),
        reflection_depth: 0,
        memory_kind: ai_memory::models::MemoryKind::Observation,
        ..Default::default()
    };
    let src_id = ai_memory::db::insert(&conn, &src).unwrap();
    ai_memory::db::reflect(
        &conn,
        &ai_memory::db::ReflectInput {
            source_ids: vec![src_id],
            title: "reflection".into(),
            content: "Synthesised insight: pattern X implies action Y.".into(),
            namespace: Some("ns".into()),
            tier: ai_memory::models::Tier::Mid,
            tags: vec![],
            priority: 5,
            confidence: 1.0,
            source: "cli".into(),
            agent_id: "ops:admin".into(),
            metadata: json!({}),
        },
    )
    .unwrap()
    .id
}

/// #6133 - the retired-lineage refusal is first-party text: after the lineage
/// is retired, a second promote answers 400 with the refusal verbatim (the
/// MCP wire text of the same chain), never `internal storage error`.
#[tokio::test]
async fn issue_6133_http_promote_400_body_keeps_retired_lineage_refusal() {
    let (_dir, db_path) = fresh_db();
    let reflection_id = seed_reflection(&db_path);
    let (router, _db) = build_router_with_db_path(&db_path);
    let body = json!({"name": "retire-me", "description": "d"});
    let (status, v) = post_promote(router.clone(), &reflection_id, &body).await;
    assert_eq!(status, StatusCode::OK, "first promote: {v}");
    ai_memory::db::open(&db_path)
        .unwrap()
        .execute(
            "UPDATE skills SET retired_at = 1 WHERE namespace = 'ns' AND name = 'retire-me'",
            [],
        )
        .unwrap();
    let (status, v) = post_promote(router, &reflection_id, &body).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{v}");
    assert_eq!(
        v["error"],
        "skill lineage 'ns/retire-me' is retired; unretire before re-registering"
    );
}

/// #6125 / S-F1 - a foreign (non-recognised) root at the route: the namespace
/// governance table is gone, so the promote chain fails with a driver error.
/// The 400 body is exactly the storage constant, with no chain text (table,
/// SQL, path).
#[tokio::test]
async fn issue_6125_http_promote_400_body_for_foreign_error_is_exactly_the_storage_constant() {
    let (_dir, db_path) = fresh_db();
    let reflection_id = seed_reflection(&db_path);
    ai_memory::db::open(&db_path)
        .unwrap()
        .execute_batch("DROP TABLE namespace_meta;")
        .unwrap();
    let (router, _db) = build_router_with_db_path(&db_path);
    let (status, v) = post_promote(
        router,
        &reflection_id,
        &json!({"name": "good-name", "description": "d"}),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{v}");
    assert_eq!(v["error"], "internal storage error", "{v}");
}

// ---------------------------------------------------------------------------
// #2024 — retire HTTP admin gate + CLI parity
// ---------------------------------------------------------------------------

#[tokio::test]
async fn http_skill_retire_by_id_200_for_admin() {
    let (_dir, db_path) = fresh_db();
    let id = seed_skill(&db_path, "http-retire-id");
    let (router, _db) = build_router_with_db_path(&db_path);
    let req = Request::builder()
        .method(Method::POST)
        .uri(format!("/api/v1/skill/{id}/retire"))
        .header("content-type", "application/json")
        .header("x-agent-id", "ops:admin")
        .body(Body::from(serde_json::to_vec(&json!({})).unwrap()))
        .unwrap();
    let resp = router.oneshot(req).await.unwrap();
    let (status, v) = read_body_json(resp).await;
    assert_eq!(status, StatusCode::OK, "got body: {v}");
    assert_eq!(v["retired"], json!(true));
    assert_eq!(v["affected"], json!(1));
}

#[tokio::test]
async fn http_skill_retire_403_for_non_admin() {
    let (_dir, db_path) = fresh_db();
    let id = seed_skill(&db_path, "http-retire-403");
    let (router, _db) = build_router_with_db_path(&db_path);
    let req = Request::builder()
        .method(Method::POST)
        .uri(format!("/api/v1/skill/{id}/retire"))
        .header("content-type", "application/json")
        .header("x-agent-id", "not-an-admin")
        .body(Body::from(serde_json::to_vec(&json!({})).unwrap()))
        .unwrap();
    let resp = router.oneshot(req).await.unwrap();
    let (status, _v) = read_body_json(resp).await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "non-admin retire must be 403"
    );
}

#[test]
fn cli_skill_retire_and_unretire_smoke() {
    let (_dir, db_path) = fresh_db();
    let _id = seed_skill(&db_path, "cli-retire");
    let run = |args: SkillArgs| -> (i32, String) {
        let mut stdout: Vec<u8> = Vec::new();
        let mut stderr: Vec<u8> = Vec::new();
        let mut out = CliOutput::from_std(&mut stdout, &mut stderr);
        let code = ai_memory::cli::commands::skill::run(&db_path, &args, None, &mut out).unwrap();
        drop(out);
        (code, String::from_utf8(stdout).unwrap())
    };

    let (code, text) = run(SkillArgs {
        action: SkillAction::Retire(RetireArgs {
            id: None,
            name: Some("cli-retire".to_string()),
            namespace: Some("testns".to_string()),
            unretire: false,
            reason: Some("obsolete".to_string()),
            json: true,
        }),
    });
    assert_eq!(code, 0);
    let v: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(v["retired"], json!(true));
    assert_eq!(v["affected"], json!(1));

    let (code, text) = run(SkillArgs {
        action: SkillAction::Retire(RetireArgs {
            id: None,
            name: Some("cli-retire".to_string()),
            namespace: Some("testns".to_string()),
            unretire: true,
            reason: None,
            json: true,
        }),
    });
    assert_eq!(code, 0);
    let v: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(v["unretired"], json!(true));
    assert_eq!(v["affected"], json!(1));
}

#[tokio::test]
async fn http_skill_delete_200_admin() {
    let (_dir, db_path) = fresh_db();
    let id = seed_skill(&db_path, "http-delete");
    // Retire first (the substrate's safety gate) via the MCP handler.
    {
        let conn = ai_memory::db::open(&db_path).unwrap();
        ai_memory::mcp::handle_skill_retire(
            &conn,
            &json!({"namespace": "testns", "name": "http-delete"}),
            None,
            &ai_memory::identity::object_owner::MutationPrincipal::from_process_env(),
        )
        .unwrap();
    }
    let (router, _db) = build_router_with_db_path(&db_path);
    let req = Request::builder()
        .method(Method::DELETE)
        .uri(format!("/api/v1/skill/{id}"))
        .header("content-type", "application/json")
        .header("x-agent-id", "ops:admin")
        .body(Body::from(serde_json::to_vec(&json!({})).unwrap()))
        .unwrap();
    let resp = router.oneshot(req).await.unwrap();
    let (status, v) = read_body_json(resp).await;
    assert_eq!(status, StatusCode::OK, "got body: {v}");
    assert_eq!(v["purged"], json!(true));
    assert_eq!(v["affected"], json!(1));
}

#[tokio::test]
async fn http_skill_delete_403_non_admin() {
    let (_dir, db_path) = fresh_db();
    let id = seed_skill(&db_path, "http-delete-403");
    let (router, _db) = build_router_with_db_path(&db_path);
    let req = Request::builder()
        .method(Method::DELETE)
        .uri(format!("/api/v1/skill/{id}"))
        .header("content-type", "application/json")
        .header("x-agent-id", "not-an-admin")
        .body(Body::from(serde_json::to_vec(&json!({})).unwrap()))
        .unwrap();
    let resp = router.oneshot(req).await.unwrap();
    let (status, _v) = read_body_json(resp).await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "non-admin delete must be 403"
    );
}

#[test]
fn cli_skill_delete_with_confirm_smoke() {
    let (_dir, db_path) = fresh_db();
    let _id = seed_skill(&db_path, "cli-delete");
    let mut stdout: Vec<u8> = Vec::new();
    let mut stderr: Vec<u8> = Vec::new();
    let mut out = CliOutput::from_std(&mut stdout, &mut stderr);
    let args = SkillArgs {
        action: SkillAction::Delete(DeleteArgs {
            id: None,
            name: Some("cli-delete".to_string()),
            namespace: Some("testns".to_string()),
            confirm: true,
            json: true,
        }),
    };
    let code = ai_memory::cli::commands::skill::run(&db_path, &args, None, &mut out).unwrap();
    assert_eq!(code, 0);
    drop(out);
    let v: Value = serde_json::from_str(&String::from_utf8(stdout).unwrap()).unwrap();
    assert_eq!(v["purged"], json!(true));
    assert_eq!(v["affected"], json!(1));
}

// ---------------------------------------------------------------------------
// CLI tests — complement the in-module unit suite by covering verbs the
// unit tests don't (resource, promote happy-path is hard without a real
// reflection chain; cover error paths and list output here).
// ---------------------------------------------------------------------------

#[test]
fn cli_skill_resource_missing_exits_nonzero() {
    let (_dir, db_path) = fresh_db();
    let id = seed_skill(&db_path, "cli-resource-missing");
    let mut stdout: Vec<u8> = Vec::new();
    let mut stderr: Vec<u8> = Vec::new();
    let mut out = CliOutput::from_std(&mut stdout, &mut stderr);
    let args = SkillArgs {
        action: SkillAction::Resource(ResourceArgs {
            id,
            path: "scripts/nothing.sh".to_string(),
            json: true,
        }),
    };
    let code = ai_memory::cli::commands::skill::run(&db_path, &args, None, &mut out).unwrap();
    assert_eq!(code, 2);
    drop(out);
    let err = String::from_utf8(stderr).unwrap();
    assert!(err.contains("resource not found"), "got stderr: {err}");
}

#[test]
fn cli_skill_promote_missing_reflection_exits_nonzero() {
    let (_dir, db_path) = fresh_db();
    let mut stdout: Vec<u8> = Vec::new();
    let mut stderr: Vec<u8> = Vec::new();
    let mut out = CliOutput::from_std(&mut stdout, &mut stderr);
    let args = SkillArgs {
        action: SkillAction::Promote(PromoteArgs {
            id: "no-such-reflection".to_string(),
            name: "promoted".to_string(),
            description: "should fail".to_string(),
            parameters_schema: None,
            json: true,
        }),
    };
    let code = ai_memory::cli::commands::skill::run(&db_path, &args, None, &mut out).unwrap();
    assert_eq!(code, 2);
}

#[test]
fn cli_skill_list_with_namespace_filter_smoke() {
    let (_dir, db_path) = fresh_db();
    let _id = seed_skill(&db_path, "cli-list-ns");
    let mut stdout: Vec<u8> = Vec::new();
    let mut stderr: Vec<u8> = Vec::new();
    let mut out = CliOutput::from_std(&mut stdout, &mut stderr);
    let args = SkillArgs {
        action: SkillAction::List(ListArgs {
            namespace: Some("testns".to_string()),
            filter: None,
            include_retired: false,
            json: true,
        }),
    };
    let code = ai_memory::cli::commands::skill::run(&db_path, &args, None, &mut out).unwrap();
    assert_eq!(code, 0);
    drop(out);
    let text = String::from_utf8(stdout).unwrap();
    assert!(text.contains("cli-list-ns"));
}

#[test]
fn cli_skill_export_writes_skill_md() {
    let (dir, db_path) = fresh_db();
    let id = seed_skill(&db_path, "cli-export-md");
    // #3357 — the CLI export resolves its jail root from the store path, so
    // export INTO the shipped default `<db parent>/skills-export` rather than
    // configuring an override. `fresh_db()` puts the store at
    // `<dir>/ai-memory.db`, so a sibling of the store is outside the root.
    let target = dir
        .path()
        .join(ai_memory::mcp::DEFAULT_EXPORT_DIR_NAME)
        .join("cli-export-out");
    let mut stdout: Vec<u8> = Vec::new();
    let mut stderr: Vec<u8> = Vec::new();
    let mut out = CliOutput::from_std(&mut stdout, &mut stderr);
    let args = SkillArgs {
        action: SkillAction::Export(ExportArgs {
            id,
            output: target.clone(),
            json: true,
        }),
    };
    let code = ai_memory::cli::commands::skill::run(&db_path, &args, None, &mut out).unwrap();
    assert_eq!(code, 0);
    assert!(target.join("SKILL.md").exists());
}

#[test]
fn cli_skill_get_human_format_renders_namespace_and_name() {
    let (_dir, db_path) = fresh_db();
    let id = seed_skill(&db_path, "cli-get-human");
    let mut stdout: Vec<u8> = Vec::new();
    let mut stderr: Vec<u8> = Vec::new();
    let mut out = CliOutput::from_std(&mut stdout, &mut stderr);
    let args = SkillArgs {
        action: SkillAction::Get(GetArgs {
            id,
            json: false, // human format
        }),
    };
    let code = ai_memory::cli::commands::skill::run(&db_path, &args, None, &mut out).unwrap();
    assert_eq!(code, 0);
    drop(out);
    let text = String::from_utf8(stdout).unwrap();
    assert!(text.contains("# testns/cli-get-human"), "got: {text}");
    assert!(text.contains("Body for cli-get-human"));
}

#[test]
fn cli_skill_compose_smoke_via_run() {
    let (_dir, db_path) = fresh_db();
    let id = seed_skill(&db_path, "cli-compose-run");
    let mut stdout: Vec<u8> = Vec::new();
    let mut stderr: Vec<u8> = Vec::new();
    let mut out = CliOutput::from_std(&mut stdout, &mut stderr);
    let args = SkillArgs {
        action: SkillAction::Compose(ComposeArgs {
            id: id.clone(),
            budget_tokens: None,
            json: true,
        }),
    };
    let code = ai_memory::cli::commands::skill::run(&db_path, &args, None, &mut out).unwrap();
    assert_eq!(code, 0);
    drop(out);
    let text = String::from_utf8(stdout).unwrap();
    assert!(
        text.contains("body") || text.contains(&id),
        "compose response must surface body or skill id: {text}"
    );
}

#[test]
fn cli_skill_register_inline_smoke_v2() {
    // Second register smoke-test (the unit test in
    // src/cli/commands/skill.rs#tests covers the same path; replicate
    // here so the dedicated parity test crate has a self-contained
    // entry under `cargo test --test skill_cli_http_parity`).
    let (_dir, db_path) = fresh_db();
    let mut stdout: Vec<u8> = Vec::new();
    let mut stderr: Vec<u8> = Vec::new();
    let mut out = CliOutput::from_std(&mut stdout, &mut stderr);
    let args = SkillArgs {
        action: SkillAction::Register(RegisterArgs {
            manifest: None,
            inline: Some(minimal_skill_md("cli-register-v2")),
            parameters_schema: None,
            json: true,
        }),
    };
    let code = ai_memory::cli::commands::skill::run(&db_path, &args, None, &mut out).unwrap();
    assert_eq!(code, 0);
    drop(out);
    let text = String::from_utf8(stdout).unwrap();
    assert!(text.contains("cli-register-v2"));
}

//
#[allow(unused_imports)]
use crate::operator_log_capture as operator_capture;

/// Both the HTTP and MCP promotion funnels share the escaped operator channel.
#[test]
fn skill_promote_logs_escape_caller_controls_6822() {
    use std::fmt::Write as _;
    let raw_id = operator_capture::hostile_detail();
    // Preserve every fixture byte; URL parsing would strip LF, CR and tab.
    let mut url_id = String::new();
    for byte in raw_id.bytes() {
        write!(url_id, "%{byte:02X}").expect("string formatting");
    }
    let (_dir, db_path) = fresh_db();
    let (router, _db) = build_router_with_db_path(&db_path);
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("test runtime");
    let ((status, body), log) = operator_capture::captured(|| {
        runtime.block_on(post_promote(
            router,
            &url_id,
            &json!({"name": "safe-name", "description": "d"}),
        ))
    });
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(body["error"], format!("reflection not found: {raw_id}"));
    assert_escaped_promote_log(&log, "skill_promote_route");

    let conn = ai_memory::db::open(&db_path).expect("open database");
    let (result, log) = operator_capture::captured(|| {
        ai_memory::mcp::handle_skill_promote_from_reflection(
            &conn,
            &json!({"reflection_id": raw_id, "skill_name": "safe-name", "skill_description": "d"}),
            None,
        )
    });
    assert_eq!(
        result.expect_err("missing reflection"),
        format!("reflection not found: {raw_id}")
    );
    assert_escaped_promote_log(&log, "skill_promote_from_reflection");
}

fn assert_escaped_promote_log(log: &str, context: &str) {
    let events: Vec<&str> = log
        .lines()
        .filter(|line| line.contains("mcp.tool.error"))
        .collect();
    assert_eq!(
        events.len(),
        1,
        "{context}: expected exactly one mcp.tool.error event; captured log: {log:?}"
    );
    let diagnostic = events[0];
    assert!(diagnostic.contains(context), "{diagnostic}");
    for &(raw, control) in operator_capture::CONTROL_PAIRS {
        assert!(
            !diagnostic.contains(raw),
            "raw U+{:04X} in operator detail",
            u32::from(raw)
        );
        assert!(
            diagnostic.contains(control),
            "missing {control}: {diagnostic}"
        );
    }
    assert!(!log.contains("caller\nforged"), "raw newline in the detail");
    assert!(!log.chars().any(|c| c.is_control() && c != '\n'));
    assert!(!diagnostic.contains(operator_capture::FIXTURE_PASSWORD));
    assert!(!diagnostic.contains(operator_capture::FIXTURE_QUERY));
    assert!(!diagnostic.contains(operator_capture::FIXTURE_FRAGMENT));
    assert!(diagnostic.contains("https://example.invalid"));
    assert!(!diagnostic.contains("/path"));
}
