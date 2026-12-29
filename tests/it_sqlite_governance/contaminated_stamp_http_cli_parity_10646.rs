// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! #10646 (G-09a) / #3324 — SQLite HTTP `POST /api/v1/links` and CLI
//! `ai-memory link` / `ai-memory resolve` parity with MCP `memory_link` and
//! PostgreSQL `link_signed` for reflection-supersedes auto-contamination
//! (`stamp_contaminated_descendants_as`), including f1-review F1 caller
//! authority boundaries.

// consolidated: promoted inner attribute to parent module

use std::path::Path;
use std::sync::Arc;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use serde_json::{Value, json};
use tower::ServiceExt as _;

use ai_memory::cli::CliOutput;
use ai_memory::cli::link::{LinkArgs, ResolveArgs, cmd_link, cmd_resolve};
use ai_memory::config::{FeatureTier, HttpIdentityMode, ResolvedScoring, ResolvedTtl};
use ai_memory::db;
use ai_memory::handlers::identity_binding::EnrolledAgentKeys;
use ai_memory::handlers::{ApiKeyState, AppState, Db, StorageBackend};
use ai_memory::models::{LifecycleState, Memory, MemoryKind, Tier};

//
#[allow(unused_imports)]
use crate::key_dir_sandbox;

const OWNER: &str = "ai:g09a-owner";
const VICTIM: &str = "ai:g09a-victim";
const TEST_NS: &str = "g09a/parity";

fn scratch_dir(tag: &str) -> tempfile::TempDir {
    let _ = key_dir_sandbox::pin();
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join(".local-runs");
    std::fs::create_dir_all(&root).expect("create .local-runs");
    tempfile::Builder::new()
        .prefix(&format!("g09a-{tag}-"))
        .tempdir_in(&root)
        .expect("create scratch dir")
}

fn seed(conn: &rusqlite::Connection, owner: &str, kind: MemoryKind, private: bool) -> String {
    let now = chrono::Utc::now().to_rfc3339();
    let mut metadata = json!({ "agent_id": owner });
    if private {
        metadata["scope"] = json!("private");
    }
    let mem = Memory {
        id: uuid::Uuid::new_v4().to_string(),
        tier: Tier::Mid,
        namespace: TEST_NS.to_string(),
        title: format!("g09a-{}", uuid::Uuid::new_v4()),
        content: "g09a reflection parity test body".to_string(),
        created_at: now.clone(),
        updated_at: now,
        metadata,
        memory_kind: kind,
        reflection_depth: i32::from(kind == MemoryKind::Reflection),
        lifecycle_state: LifecycleState::Open,
        ..Memory::default()
    };
    db::insert(conn, &mem).expect("seed memory")
}

fn lifecycle_state(conn: &rusqlite::Connection, id: &str) -> String {
    conn.query_row(
        "SELECT lifecycle_state FROM memories WHERE id = ?1",
        [id],
        |r| r.get(0),
    )
    .expect("read lifecycle_state")
}

fn build_sqlite_router(db_path: &Path) -> axum::Router {
    let conn = db::open(db_path).expect("open sqlite for router");
    let db_handle: Db = Arc::new(tokio::sync::Mutex::new((
        conn,
        db_path.to_path_buf(),
        ResolvedTtl::default(),
        true,
    )));
    #[cfg(feature = "sal")]
    let store: Arc<dyn ai_memory::store::MemoryStore> =
        Arc::new(ai_memory::store::sqlite::SqliteStore::open(db_path).expect("open SqliteStore"));
    let app_state = AppState {
        db: db_handle,
        resolved_ttl: std::sync::Arc::new(ai_memory::config::ResolvedTtl::default()),
        embedder: Arc::new(None),
        vector_index: Arc::new(tokio::sync::RwLock::new(None)),
        federation: Arc::new(None),
        tier_config: Arc::new(FeatureTier::Keyword.config()),
        scoring: Arc::new(ResolvedScoring::default()),
        profile: Arc::new(ai_memory::profile::Profile::full()),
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
        admin_agent_ids: Arc::new(Vec::new()),
        rule_cache: Arc::new(ai_memory::governance::rule_cache::RuleCache::new()),
        resolved_models: Arc::new(ai_memory::reload::Swappable::new(
            ai_memory::config::ResolvedModels::default(),
        )),
        runtime: ai_memory::runtime_context::RuntimeContext::global_arc(),
        max_page_size: ai_memory::handlers::MAX_BULK_SIZE,
        enrolled_agent_keys: Arc::new(EnrolledAgentKeys::empty()),
        http_identity_mode: HttpIdentityMode::default(),
    };
    let api_key_state = ApiKeyState {
        identity_mode: HttpIdentityMode::default(),
        enrolled_agent_keys: Arc::new(EnrolledAgentKeys::empty()),
        ..Default::default()
    };
    ai_memory::build_router(api_key_state, app_state)
}

async fn post_link(
    router: &axum::Router,
    caller: &str,
    source_id: &str,
    target_id: &str,
    relation: &str,
) -> (StatusCode, Value) {
    let body = json!({
        "source_id": source_id,
        "target_id": target_id,
        "relation": relation,
    });
    let req = Request::builder()
        .method("POST")
        .uri("/api/v1/links")
        .header("content-type", "application/json")
        .header("x-agent-id", caller)
        .body(Body::from(serde_json::to_vec(&body).expect("json")))
        .expect("request");
    let resp = router.clone().oneshot(req).await.expect("oneshot");
    let status = resp.status();
    let bytes = axum::body::to_bytes(resp.into_body(), 1024 * 1024)
        .await
        .expect("bytes");
    let v: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, v)
}

#[tokio::test]
async fn http_sqlite_reflection_supersedes_stamps_owned_descendants_and_respects_f1_authority() {
    let dir = scratch_dir("http-f1");
    let db_path = dir.path().join("http.db");
    let conn = db::open(&db_path).expect("open");

    let new_ref = seed(&conn, OWNER, MemoryKind::Reflection, false);
    let old_ref = seed(&conn, OWNER, MemoryKind::Reflection, false);
    let own_child = seed(&conn, OWNER, MemoryKind::Observation, false);
    let own_grandchild = seed(&conn, OWNER, MemoryKind::Observation, false);
    let victim_child = seed(&conn, VICTIM, MemoryKind::Observation, true);

    db::create_link(&conn, &own_child, &old_ref, "derives_from").expect("link 1");
    db::create_link(&conn, &own_grandchild, &own_child, "derived_from").expect("link 2");
    db::create_link(&conn, &victim_child, &old_ref, "reflects_on").expect("link 3");

    let router = build_sqlite_router(&db_path);
    let (status, body) = post_link(&router, OWNER, &new_ref, &old_ref, "supersedes").await;
    assert_eq!(status, StatusCode::CREATED, "body={body}");

    assert_eq!(
        lifecycle_state(&conn, &own_child),
        "contaminated",
        "owned direct descendant must be auto-stamped contaminated on HTTP SQLite"
    );
    assert_eq!(
        lifecycle_state(&conn, &own_grandchild),
        "contaminated",
        "owned transitive descendant must be auto-stamped contaminated on HTTP SQLite"
    );
    assert_eq!(
        lifecycle_state(&conn, &victim_child),
        "open",
        "f1-review F1: foreign-owned descendant must stay untouched under non-admin caller"
    );
    assert_eq!(
        lifecycle_state(&conn, &old_ref),
        "open",
        "#3324 stamps descendants only, leaving superseded target in its prior state"
    );
}

#[tokio::test]
async fn http_sqlite_non_owner_target_reflection_skips_descendant_stamping() {
    let dir = scratch_dir("http-nonowner-target");
    let db_path = dir.path().join("http.db");
    let conn = db::open(&db_path).expect("open");

    // OWNER owns the superseding reflection, but VICTIM owns the superseded
    // target reflection and its descendant.
    let superseder = seed(&conn, OWNER, MemoryKind::Reflection, false);
    let victim_target = seed(&conn, VICTIM, MemoryKind::Reflection, false);
    let owner_descendant = seed(&conn, OWNER, MemoryKind::Observation, false);
    let victim_descendant = seed(&conn, VICTIM, MemoryKind::Observation, false);

    db::create_link(&conn, &owner_descendant, &victim_target, "derived_from").expect("link 1");
    db::create_link(&conn, &victim_descendant, &victim_target, "derived_from").expect("link 2");

    let router = build_sqlite_router(&db_path);
    let (status, body) = post_link(&router, OWNER, &superseder, &victim_target, "supersedes").await;
    assert_eq!(status, StatusCode::CREATED, "body={body}");

    assert_eq!(
        lifecycle_state(&conn, &victim_descendant),
        "open",
        "non-owner of target reflection must not stamp victim's descendant"
    );
    assert_eq!(
        lifecycle_state(&conn, &owner_descendant),
        "open",
        "parity with PG stamp_on_reflection_supersedes_pg: target ownership check gates the sweep"
    );
}

#[tokio::test]
async fn http_sqlite_non_reflection_supersedes_and_related_to_do_not_contaminate() {
    let dir = scratch_dir("http-narrow");
    let db_path = dir.path().join("http.db");
    let conn = db::open(&db_path).expect("open");

    let obs_src = seed(&conn, OWNER, MemoryKind::Observation, false);
    let obs_tgt = seed(&conn, OWNER, MemoryKind::Observation, false);
    let obs_child = seed(&conn, OWNER, MemoryKind::Observation, false);
    db::create_link(&conn, &obs_child, &obs_tgt, "derived_from").expect("obs link");

    let ref_src = seed(&conn, OWNER, MemoryKind::Reflection, false);
    let ref_tgt = seed(&conn, OWNER, MemoryKind::Reflection, false);
    let ref_child = seed(&conn, OWNER, MemoryKind::Observation, false);
    db::create_link(&conn, &ref_child, &ref_tgt, "derived_from").expect("ref link");

    let router = build_sqlite_router(&db_path);
    let (s1, b1) = post_link(&router, OWNER, &obs_src, &obs_tgt, "supersedes").await;
    assert_eq!(s1, StatusCode::CREATED, "body={b1}");
    assert_eq!(
        lifecycle_state(&conn, &obs_child),
        "open",
        "observation supersedes observation stays outside narrow #3324 trigger"
    );

    let (s2, b2) = post_link(&router, OWNER, &ref_src, &ref_tgt, "related_to").await;
    assert_eq!(s2, StatusCode::CREATED, "body={b2}");
    assert_eq!(
        lifecycle_state(&conn, &ref_child),
        "open",
        "related_to between reflections must not contaminate descendants"
    );
}

#[test]
fn cli_link_reflection_supersedes_stamps_descendants_under_admin_and_caller_authority() {
    let dir = scratch_dir("cli-link");
    let db_path = dir.path().join("cli.db");
    let conn = db::open(&db_path).expect("open");

    // Case 1: explicit cli_agent_id -> Caller-scoped (stamps own, leaves victim untouched).
    let s1 = seed(&conn, OWNER, MemoryKind::Reflection, false);
    let t1 = seed(&conn, OWNER, MemoryKind::Reflection, false);
    let own1 = seed(&conn, OWNER, MemoryKind::Observation, false);
    let victim1 = seed(&conn, VICTIM, MemoryKind::Observation, true);
    db::create_link(&conn, &own1, &t1, "derived_from").expect("own1 link");
    db::create_link(&conn, &victim1, &t1, "derived_from").expect("victim1 link");

    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let mut out = CliOutput::from_std(&mut stdout, &mut stderr);
    cmd_link(
        &db_path,
        &LinkArgs {
            source_id: s1,
            target_id: t1,
            relation: "supersedes".to_string(),
        },
        true,
        Some(OWNER),
        &mut out,
    )
    .expect("cli link caller-scoped");
    assert_eq!(lifecycle_state(&conn, &own1), "contaminated");
    assert_eq!(
        lifecycle_state(&conn, &victim1),
        "open",
        "CLI caller-scoped link must respect F1 ownership boundary"
    );

    // Case 2: trust-all operator (cli_agent_id = None, no AI_MEMORY_AGENT_ID) -> Admin stamps all.
    let s2 = seed(&conn, OWNER, MemoryKind::Reflection, false);
    let t2 = seed(&conn, OWNER, MemoryKind::Reflection, false);
    let child2 = seed(&conn, VICTIM, MemoryKind::Observation, false);
    db::create_link(&conn, &child2, &t2, "reflects_on").expect("child2 link");

    let mut stdout2 = Vec::new();
    let mut stderr2 = Vec::new();
    let mut out2 = CliOutput::from_std(&mut stdout2, &mut stderr2);
    cmd_link(
        &db_path,
        &LinkArgs {
            source_id: s2,
            target_id: t2,
            relation: "supersedes".to_string(),
        },
        false,
        None,
        &mut out2,
    )
    .expect("cli link operator");
    assert_eq!(lifecycle_state(&conn, &child2), "contaminated");
}

#[test]
fn cli_resolve_reflection_supersedes_stamps_descendants_and_demotes_loser() {
    let dir = scratch_dir("cli-resolve");
    let db_path = dir.path().join("cli.db");
    let conn = db::open(&db_path).expect("open");

    let winner = seed(&conn, OWNER, MemoryKind::Reflection, false);
    let loser = seed(&conn, OWNER, MemoryKind::Reflection, false);
    let descendant = seed(&conn, OWNER, MemoryKind::Observation, false);
    db::create_link(&conn, &descendant, &loser, "derives_from").expect("descendant link");

    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let mut out = CliOutput::from_std(&mut stdout, &mut stderr);
    cmd_resolve(
        &db_path,
        &ResolveArgs {
            winner_id: winner,
            loser_id: loser.clone(),
            archive: false,
        },
        true,
        None,
        &mut out,
    )
    .expect("cli resolve");

    assert_eq!(
        lifecycle_state(&conn, &descendant),
        "contaminated",
        "CLI resolve between reflections must auto-stamp descendants contaminated"
    );
    let loser_row = db::get(&conn, &loser).expect("get loser").expect("present");
    assert_eq!(loser_row.priority, 1, "loser must still be demoted");
}

#[test]
fn cli_link_non_reflection_supersedes_does_not_contaminate() {
    let dir = scratch_dir("cli-narrow");
    let db_path = dir.path().join("cli.db");
    let conn = db::open(&db_path).expect("open");

    let src = seed(&conn, OWNER, MemoryKind::Observation, false);
    let tgt = seed(&conn, OWNER, MemoryKind::Observation, false);
    let child = seed(&conn, OWNER, MemoryKind::Observation, false);
    db::create_link(&conn, &child, &tgt, "derived_from").expect("link");

    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let mut out = CliOutput::from_std(&mut stdout, &mut stderr);
    cmd_link(
        &db_path,
        &LinkArgs {
            source_id: src,
            target_id: tgt,
            relation: "supersedes".to_string(),
        },
        false,
        None,
        &mut out,
    )
    .expect("cli link");

    assert_eq!(lifecycle_state(&conn, &child), "open");
}

#[test]
fn supersedes_warns_when_target_active_and_silent_when_demoted_10816() {
    let dir = scratch_dir("mcp-warn-10816");
    let db_path = dir.path().join("warn.db");
    let conn = db::open(&db_path).expect("open");
    let _agent_env = ai_memory::identity::agent_id_env_unset_guard();

    let src = seed(&conn, OWNER, MemoryKind::Observation, false);
    let mut active_target = Memory {
        id: "tgt-active-10816".into(),
        namespace: "default".into(),
        title: "active".into(),
        content: "active".into(),
        tier: ai_memory::models::Tier::Long,
        priority: 3,
        confidence: 0.8,
        metadata: json!({"agent_id": OWNER}),
        created_at: "2026-07-14T00:00:00+00:00".into(),
        updated_at: "2026-07-14T00:00:00+00:00".into(),
        ..Memory::default()
    };
    db::insert(&conn, &active_target).expect("insert active target");

    let mut demoted_target = active_target.clone();
    demoted_target.id = "tgt-demoted-10816".into();
    demoted_target.title = "demoted".into();
    demoted_target.content = "demoted".into();
    demoted_target.priority = 1;
    demoted_target.confidence = 0.1;
    db::insert(&conn, &demoted_target).expect("insert demoted target");

    let warned = ai_memory::mcp::dispatch_handle_link_for_test(
        &conn,
        &db_path,
        &json!({
            "source_id": src,
            "target_id": "tgt-active-10816",
            "relation": "supersedes",
        }),
        None,
    )
    .expect("supersedes active ok");
    assert_eq!(warned["linked"].as_bool(), Some(true));
    assert_eq!(
        warned["warning"].as_str(),
        Some(ai_memory::models::MemoryLinkRelation::SUPERSEDES_TARGET_ACTIVE_WARNING)
    );
    assert_eq!(warned["target_priority"].as_i64(), Some(3));
    assert_eq!(warned["target_confidence"].as_f64(), Some(0.8));

    let quiet = ai_memory::mcp::dispatch_handle_link_for_test(
        &conn,
        &db_path,
        &json!({
            "source_id": src,
            "target_id": "tgt-demoted-10816",
            "relation": "supersedes",
        }),
        None,
    )
    .expect("supersedes demoted ok");
    assert_eq!(quiet["linked"].as_bool(), Some(true));
    assert!(quiet.get("warning").is_none());
    assert!(quiet.get("target_priority").is_none());
    assert!(quiet.get("target_confidence").is_none());

    // Expired target awaiting GC must NOT emit target_still_active.
    active_target.id = "tgt-expired-10816".into();
    active_target.title = "expired".into();
    active_target.content = "expired".into();
    active_target.tier = ai_memory::models::Tier::Mid;
    active_target.priority = 5;
    active_target.confidence = 0.95;
    active_target.expires_at = Some("2020-01-01T00:00:00+00:00".into());
    db::insert(&conn, &active_target).expect("insert expired target");
    let expired_out = ai_memory::mcp::dispatch_handle_link_for_test(
        &conn,
        &db_path,
        &json!({
            "source_id": src,
            "target_id": "tgt-expired-10816",
            "relation": "supersedes",
        }),
        None,
    )
    .expect("supersedes expired ok");
    assert_eq!(expired_out["linked"].as_bool(), Some(true));
    assert!(expired_out.get("warning").is_none());
    assert!(expired_out.get("target_priority").is_none());
    assert!(expired_out.get("target_confidence").is_none());

    // Cross-owner scope=private target must never leak warning metadata.
    let mut private_target = active_target;
    private_target.id = "tgt-private-10816".into();
    private_target.expires_at = None;
    private_target.metadata = json!({"scope": "private", "agent_id": "alice"});
    assert!(!ai_memory::visibility::is_readable_on_query(
        &private_target,
        Some("bob"),
        Some(&private_target.namespace),
    ));
}
