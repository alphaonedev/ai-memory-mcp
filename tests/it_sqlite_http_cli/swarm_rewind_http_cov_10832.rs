// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Coverage tests for `ai_memory_http::swarm_rewind_http` (SQLite path):
//! argument parsing & clamping, checkpoint target resolution (valid root,
//! no root, missing root, target not found), record-stop refusal vs dry-run,
//! propagate signing-key error (500), and propagate durable ledger + fanout.

use std::sync::Arc;
use std::time::Duration;

use ai_memory::config::{FeatureTier, HttpIdentityMode, ResolvedScoring, ResolvedTtl};
use ai_memory::federation::FederationConfig;
use ai_memory::federation::rewind_intent::recent_rewind_intents_sqlite;
use ai_memory::handlers::identity_binding::EnrolledAgentKeys;
use ai_memory::handlers::{ApiKeyState, AppState, Db, StorageBackend};
use ai_memory::models::{Checkpoint, CheckpointState, ConditionType, Memory, MemoryKind, Tier};
use ai_memory::replication::QuorumPolicy;
#[cfg(feature = "sal")]
use ai_memory::store::MemoryStore;
use axum::body::{Body, to_bytes};
use axum::http::{Request, StatusCode};
use ed25519_dalek::SigningKey;
use serde_json::{Value, json};
use tower::ServiceExt as _;

const ADMIN: &str = "ai:rewind-cov-admin";
const API_KEY: &str = "rewind-cov-api-key";
const ROUTE: &str = "/api/v1/memory_swarm_rewind";

fn make_mem(id: &str, ns: &str) -> Memory {
    let now = chrono::Utc::now().to_rfc3339();
    Memory {
        id: id.to_string(),
        tier: Tier::Mid,
        namespace: ns.to_string(),
        title: format!("title-{id}"),
        content: format!("body-{id}"),
        memory_kind: MemoryKind::Observation,
        created_at: now.clone(),
        updated_at: now,
        metadata: json!({"agent_id": ADMIN}),
        ..Memory::default()
    }
}

fn build_router(
    federation: Option<FederationConfig>,
) -> (axum::Router, crate::tmp_retain::SidecarTempFile) {
    let f = crate::tmp_retain::SidecarTempFile::new().expect("tempfile");
    let db_path = f.path().to_path_buf();
    let conn = ai_memory::db::open(&db_path).expect("open sqlite");
    let db: Db = Arc::new(tokio::sync::Mutex::new((
        conn,
        db_path.clone(),
        ResolvedTtl::default(),
        true,
    )));
    #[cfg(feature = "sal")]
    let store: Arc<dyn MemoryStore> =
        Arc::new(ai_memory::store::sqlite::SqliteStore::open(&db_path).expect("open SqliteStore"));
    let app_state = AppState {
        db,
        resolved_ttl: Arc::new(ResolvedTtl::default()),
        embedder: Arc::new(None),
        vector_index: Arc::new(tokio::sync::RwLock::new(None)),
        federation: Arc::new(federation),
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
    ai_memory::handlers::admin_role::mark_request_authn_configured(true);
    let api_key_state = ApiKeyState {
        key: Some(API_KEY.to_string()),
        ..Default::default()
    };
    (ai_memory::build_router(api_key_state, app_state), f)
}

async fn post_rewind(router: &axum::Router, agent_id: &str, body: Value) -> (StatusCode, Value) {
    let req = Request::builder()
        .method("POST")
        .uri(ROUTE)
        .header(ai_memory::HEADER_API_KEY, API_KEY)
        .header("x-agent-id", agent_id)
        .header("content-type", "application/json")
        .body(Body::from(serde_json::to_vec(&body).expect("json")))
        .expect("build req");
    let resp = router.clone().oneshot(req).await.expect("oneshot");
    let status = resp.status();
    let bytes = to_bytes(resp.into_body(), 1 << 20).await.expect("body");
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

fn make_checkpoint(id: &str, metadata: Value) -> Checkpoint {
    Checkpoint {
        id: id.to_string(),
        namespace: "rewind/cov".to_string(),
        title: format!("cp-{id}"),
        condition_type: ConditionType::Approval,
        condition: json!({}),
        state: CheckpointState::Pending,
        created_by: ADMIN.to_string(),
        resolved_by: None,
        resolution: None,
        resolution_note: None,
        signature: Vec::new(),
        resolver_pubkey: Vec::new(),
        created_at: chrono::Utc::now().timestamp(),
        deadline_at: None,
        resolved_at: None,
        metadata,
    }
}

#[tokio::test]
async fn sqlite_swarm_rewind_http_checkpoints_record_stop_and_propagate() {
    let (router, f) = build_router(None);
    let root = make_mem("rw-root-1", "rewind/cov");
    let child = make_mem("rw-child-1", "rewind/cov");
    {
        let conn = ai_memory::db::open(f.path()).expect("open");
        ai_memory::db::insert(&conn, &root).expect("insert root");
        ai_memory::db::insert(&conn, &child).expect("insert child");
        ai_memory::db::create_link(&conn, &child.id, &root.id, "derives_from").expect("link");
        ai_memory::checkpoints::insert(&conn, &make_checkpoint("cp-no-root", json!({})))
            .expect("cp no root");
        ai_memory::checkpoints::insert(
            &conn,
            &make_checkpoint("cp-missing-root", json!({"memory_id": "no-such-mem"})),
        )
        .expect("cp missing root");
        ai_memory::checkpoints::insert(
            &conn,
            &make_checkpoint("cp-good-root", json!({"memory_id": root.id})),
        )
        .expect("cp good root");
    }

    // 1. Blank `to`, unknown `to`, checkpoint with no root, checkpoint with missing root -> 400.
    for (label, body) in [
        ("blank to", json!({"to": "   "})),
        ("unknown target", json!({"to": "no-such-id"})),
        ("cp no root", json!({"to": "cp-no-root"})),
        ("cp missing root", json!({"to": "cp-missing-root"})),
    ] {
        let (st, resp) = post_rewind(&router, ADMIN, body).await;
        assert_eq!(st, StatusCode::BAD_REQUEST, "{label}: {resp}");
    }

    // 2. Checkpoint with valid root + dry_run + clamped max_depth + options -> 200.
    let (st, resp) = post_rewind(
        &router,
        ADMIN,
        json!({
            "to": "cp-good-root",
            "dry_run": true,
            "max_depth": 9999,
            "include_recall_consumers": true,
            "auto_freeze_routines": true,
            "freeze_routines": ["nonexistent-routine"],
            "reason": "cov dry run"
        }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "cp dry run: {resp}");
    assert_eq!(resp["dry_run"], json!(true), "{resp}");

    // 3. Record-stop engaged refuses non-dry-run rewind, while dry_run still succeeds.
    {
        let conn = ai_memory::db::open(f.path()).expect("open");
        ai_memory::storage::record_stop::actuate_sqlite(
            &conn,
            true,
            ADMIN,
            ai_memory::storage::record_stop::SCOPE_RECORD_PLANE,
        )
        .expect("engage record stop");
    }
    let (st_stopped, resp_stopped) = post_rewind(&router, ADMIN, json!({"to": root.id})).await;
    assert_ne!(
        st_stopped,
        StatusCode::OK,
        "record-stop must refuse write rewind: {resp_stopped}"
    );
    let (st_dry_stopped, _) =
        post_rewind(&router, ADMIN, json!({"to": root.id, "dry_run": true})).await;
    assert_eq!(st_dry_stopped, StatusCode::OK);

    // 4. Lift stop, then test propagate: true with federation config containing a signing key
    //    (0 peers -> fanout succeeds cleanly and records outbound intent in SQLite ledger).
    let sk = Arc::new(SigningKey::from_bytes(&[42_u8; 32]));
    let fed_cfg = FederationConfig {
        policy: QuorumPolicy::new(1, 1, Duration::from_secs(1), Duration::from_secs(5))
            .expect("quorum"),
        peers: Vec::new(),
        client: reqwest::Client::new(),
        sender_agent_id: "ai:fed-origin-cov".to_string(),
        api_key: None,
        signing_key: Some(sk),
        dlq_sink: None,
    };
    let (router_fed, f_fed) = build_router(Some(fed_cfg));
    let fed_root = make_mem("rw-fed-root", "rewind/fed");
    {
        let conn = ai_memory::db::open(f_fed.path()).expect("open fed db");
        ai_memory::db::insert(&conn, &fed_root).expect("insert fed root");
    }
    let (st_prop, resp_prop) = post_rewind(
        &router_fed,
        ADMIN,
        json!({
            "to": fed_root.id,
            "propagate": true,
            "reason": "fleet-wide containment"
        }),
    )
    .await;
    assert_eq!(st_prop, StatusCode::OK, "propagate rewind: {resp_prop}");
    assert_eq!(resp_prop["propagated"], json!(true), "{resp_prop}");
    assert!(resp_prop["intent_id"].as_str().is_some(), "{resp_prop}");

    let conn_fed = ai_memory::db::open(f_fed.path()).expect("open fed db check");
    let logged = recent_rewind_intents_sqlite(&conn_fed, None);
    assert_eq!(logged.len(), 1);
    assert_eq!(logged[0].0.root_id, fed_root.id);
    assert_eq!(logged[0].1.as_deref(), Some("rewind/fed"));

    // 5. Federation config with signing_key = None and unreachable local key dir -> 500 if no key on disk.
    let fed_no_key = FederationConfig {
        policy: QuorumPolicy::new(1, 1, Duration::from_secs(1), Duration::from_secs(5))
            .expect("quorum"),
        peers: Vec::new(),
        client: reqwest::Client::new(),
        sender_agent_id: "ai:no-key-on-disk-10832-cov".to_string(),
        api_key: None,
        signing_key: None,
        dlq_sink: None,
    };
    let (router_nokey, f_nokey) = build_router(Some(fed_no_key));
    let nk_root = make_mem("rw-nokey-root", "rewind/nokey");
    {
        let conn = ai_memory::db::open(f_nokey.path()).expect("open nokey db");
        ai_memory::db::insert(&conn, &nk_root).expect("insert nk root");
    }
    let (st_nk, resp_nk) = post_rewind(
        &router_nokey,
        ADMIN,
        json!({"to": nk_root.id, "propagate": true}),
    )
    .await;
    assert_eq!(
        st_nk,
        StatusCode::INTERNAL_SERVER_ERROR,
        "propagate without signing key must return 500: {resp_nk}"
    );
}
