// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! #8261 — Federation visibility non-bypassability regression tests.
//!
//! Universal invariant: private-row visibility (`is_readable_on_query`) is
//! **non-bypassable** on every federation projection path (`/api/v1/sync/since`
//! both `since` and `after_seq`, plus `peer_attestation::namespace_allowed`).
//! Neither `metadata.federation_share == true` nor legacy
//! `AI_MEMORY_FED_SYNC_TRUST_PEER=1` may ever project a `scope=private`
//! (explicit or absent-scope default or unrecognised scope token) memory to a
//! non-owner / non-inbox-target peer, while legitimate `scope=shared` /
//! `scope=collective` rows and owner/inbox-targeted rows in allowed namespaces
//! still project cleanly.

// consolidated: promoted inner attribute to parent module
// consolidated: promoted inner attribute to parent module
//
//
//
//

//
#[allow(unused_imports)]
use crate::signed_pull;

//
#[allow(unused_imports)]
use crate::common::tmp_retain;

use ai_memory::federation::peer_attestation::{
    PEER_ATTESTATION_ENV, PEER_ID_HEADER, PeerAttestationConfig, PeerScope, SYNC_TRUST_PEER_ENV,
    namespace_allowed,
};
use ai_memory::models::ConfidenceSource;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use serde_json::{Value, json};
use std::collections::HashMap;
use tokio::sync::Mutex;
use tower::ServiceExt as _;

static ENV_LOCK: Mutex<()> = Mutex::const_new(());

const PEER_BOB: &str = "peer-bob";
const OWNER_ALICE: &str = "alice";
const ALLOWED_NS: &str = "shared-8261/item";
const ALLOWED_GLOB: &str = "shared-8261/*";

struct EnvRestoreGuard;

impl Drop for EnvRestoreGuard {
    fn drop(&mut self) {
        // SAFETY: callers hold `ENV_LOCK`, serializing all env mutations in this test binary.
        unsafe {
            std::env::remove_var(SYNC_TRUST_PEER_ENV);
            std::env::remove_var(PEER_ATTESTATION_ENV);
            std::env::remove_var("AI_MEMORY_FED_REQUIRE_PEER_ENROLLMENT");
            std::env::remove_var("AI_MEMORY_FED_ALLOW_UNENROLLED_PEERS");
        }
    }
}

fn prepare_env(allowlist: Option<&str>, trust_peer: bool) -> EnvRestoreGuard {
    // SAFETY: callers hold `ENV_LOCK`.
    unsafe {
        std::env::remove_var(SYNC_TRUST_PEER_ENV);
        std::env::remove_var(PEER_ATTESTATION_ENV);
        std::env::set_var("AI_MEMORY_FED_REQUIRE_PEER_ENROLLMENT", "0");
        std::env::remove_var("AI_MEMORY_FED_ALLOW_UNENROLLED_PEERS");
        if let Some(json_map) = allowlist {
            std::env::set_var(PEER_ATTESTATION_ENV, json_map);
        }
        if trust_peer {
            std::env::set_var(SYNC_TRUST_PEER_ENV, "1");
        }
    }
    EnvRestoreGuard
}

fn build_router_with_db() -> (axum::Router, ai_memory::handlers::Db) {
    let conn = ai_memory::db::open(std::path::Path::new(":memory:")).expect("open memory db");
    let path = std::path::PathBuf::from(":memory:");
    let db: ai_memory::handlers::Db = std::sync::Arc::new(tokio::sync::Mutex::new((
        conn,
        path,
        ai_memory::config::ResolvedTtl::default(),
        true,
    )));
    #[cfg(feature = "sal")]
    let store: std::sync::Arc<dyn ai_memory::store::MemoryStore> = {
        let tmp = crate::tmp_retain::SidecarTempFile::new().expect("tempfile for SqliteStore");
        let p = tmp.path().to_path_buf();
        tmp_retain::retain(tmp);
        std::sync::Arc::new(
            ai_memory::store::sqlite::SqliteStore::open(&p).expect("open SqliteStore"),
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
        admin_agent_ids: std::sync::Arc::new(Vec::new()),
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
    (ai_memory::build_router(api_key_state, app_state), db)
}

async fn seed_with_metadata(db: &ai_memory::handlers::Db, ns: &str, title: &str, metadata: Value) {
    let lock = db.lock().await;
    let now = chrono::Utc::now().to_rfc3339();
    let mem = ai_memory::models::Memory {
        id: uuid::Uuid::new_v4().to_string(),
        tier: ai_memory::models::Tier::Long,
        namespace: ns.into(),
        title: title.into(),
        content: "federation-visibility-8261".into(),
        tags: vec![],
        priority: 5,
        confidence: 1.0,
        source: "user".into(),
        access_count: 0,
        created_at: now.clone(),
        updated_at: now,
        last_accessed_at: None,
        expires_at: None,
        metadata,
        reflection_depth: 0,
        memory_kind: ai_memory::models::MemoryKind::Observation,
        entity_id: None,
        persona_version: None,
        citations: Vec::new(),
        source_uri: None,
        source_span: None,
        confidence_source: ConfidenceSource::CallerProvided,
        confidence_signals: None,
        confidence_decayed_at: None,
        version: 1,
        ..ai_memory::models::Memory::default()
    };
    ai_memory::db::insert(&lock.0, &mem).expect("seed insert");
}

async fn pull_sync_since(router: axum::Router, peer_id: &str, query: &str) -> Value {
    signed_pull::set_outbound_scope_all(&[peer_id]);
    let pullers = signed_pull::EnrolledPullers::enrol(&[peer_id]);
    let uri = if query.is_empty() {
        signed_pull::SYNC_SINCE_PATH.to_string()
    } else {
        format!("{}?{query}", signed_pull::SYNC_SINCE_PATH)
    };
    let builder = Request::builder()
        .method("GET")
        .uri(&uri)
        .header("content-type", "application/json")
        .header(PEER_ID_HEADER, peer_id);
    let req = pullers
        .sign_get(builder, peer_id, signed_pull::SYNC_SINCE_PATH, query)
        .body(Body::empty())
        .expect("build request");
    let resp = router.oneshot(req).await.expect("oneshot");
    signed_pull::clear();
    drop(pullers);
    assert_eq!(resp.status(), StatusCode::OK, "sync_since must return 200");
    let bytes = axum::body::to_bytes(resp.into_body(), ai_memory::TEST_BODY_READ_CAP)
        .await
        .expect("read body");
    serde_json::from_slice(&bytes).expect("parse json")
}

/// #8261 table: `scope=private` (and private-by-default / unknown scope typo)
/// MUST NEVER project to a non-owner peer, EVEN when `federation_share=true`
/// and/or `AI_MEMORY_FED_SYNC_TRUST_PEER=1` is set — on BOTH the `since` path
/// and the `after_seq` path.
#[tokio::test]
async fn private_rows_never_bypass_visibility_via_federation_share_or_trust_peer_8261() {
    let _env_guard = ENV_LOCK.lock().await;
    let allowlist = format!(r#"{{"{PEER_BOB}": {{"allowed_namespaces": ["{ALLOWED_GLOB}"]}}}}"#);

    let bypass_cases: &[(&str, Value)] = &[
        (
            "explicit_private_with_federation_share_true",
            json!({"scope": "private", "agent_id": OWNER_ALICE, "federation_share": true}),
        ),
        (
            "explicit_private_without_agent_id_with_federation_share_true",
            json!({"scope": "private", "federation_share": true}),
        ),
        (
            "explicit_private_plain",
            json!({"scope": "private", "agent_id": OWNER_ALICE}),
        ),
        (
            "absent_scope_owned_with_federation_share_true",
            json!({"agent_id": OWNER_ALICE, "federation_share": true}),
        ),
        (
            "absent_scope_unauthored_with_federation_share_true",
            json!({"federation_share": true}),
        ),
        (
            "unknown_scope_typo_with_federation_share_true",
            json!({"scope": "privat", "agent_id": OWNER_ALICE, "federation_share": true}),
        ),
    ];

    for (posture_name, allowlist_opt, trust_peer) in [
        ("scoped_allowlist", Some(allowlist.as_str()), false),
        ("legacy_trust_peer_no_allowlist", None, true),
    ] {
        for (query_name, query) in [("since_path", ""), ("after_seq_path", "after_seq=0")] {
            for (case_name, metadata) in bypass_cases {
                let _guard = prepare_env(allowlist_opt, trust_peer);
                let (router, db) = build_router_with_db();
                seed_with_metadata(&db, ALLOWED_NS, case_name, metadata.clone()).await;

                let body = pull_sync_since(router, PEER_BOB, query).await;
                let mems = body["memories"].as_array().expect("memories array");
                assert!(
                    mems.is_empty(),
                    "#8261 LEAK [{posture_name}/{query_name}/{case_name}]: private row projected to {PEER_BOB}: {body:?}"
                );
                assert_eq!(
                    body["excluded_for_scope_private"], 1,
                    "#8261 [{posture_name}/{query_name}/{case_name}]: must report excluded_for_scope_private=1; got {body:?}"
                );
            }
        }
    }
}

/// #8261 positive controls: legitimate `scope=shared`, `scope=collective`,
/// owner-owned `scope=private`, and inbox-targeted `scope=private` rows in
/// allowed namespaces still project cleanly under both allowlist and
/// `AI_MEMORY_FED_SYNC_TRUST_PEER=1`.
#[tokio::test]
async fn legitimate_shared_collective_owner_and_inbox_rows_still_project_8261() {
    let _env_guard = ENV_LOCK.lock().await;
    let allowlist = format!(r#"{{"{PEER_BOB}": {{"allowed_namespaces": ["{ALLOWED_GLOB}"]}}}}"#);

    let allowed_cases: &[(&str, Value)] = &[
        (
            "scope_shared",
            json!({"scope": "shared", "agent_id": OWNER_ALICE}),
        ),
        (
            "scope_collective",
            json!({"scope": "collective", "agent_id": OWNER_ALICE}),
        ),
        (
            "owner_private",
            json!({"scope": "private", "agent_id": PEER_BOB}),
        ),
        (
            "inbox_target_private",
            json!({"scope": "private", "agent_id": OWNER_ALICE, "target_agent_id": PEER_BOB}),
        ),
    ];

    for (posture_name, allowlist_opt, trust_peer, expected_scope_status) in [
        (
            "scoped_allowlist",
            Some(allowlist.as_str()),
            false,
            "scoped",
        ),
        (
            "legacy_trust_peer_no_allowlist",
            None,
            true,
            "legacy_bypass",
        ),
    ] {
        let _guard = prepare_env(allowlist_opt, trust_peer);
        let (router, db) = build_router_with_db();
        for (title, metadata) in allowed_cases {
            seed_with_metadata(&db, ALLOWED_NS, title, metadata.clone()).await;
        }
        // Also seed a private row owned by alice with federation_share=true to
        // verify mixed pages drop ONLY the private row and keep all 4 allowed rows.
        seed_with_metadata(
            &db,
            ALLOWED_NS,
            "alice_private_must_drop",
            json!({"scope": "private", "agent_id": OWNER_ALICE, "federation_share": true}),
        )
        .await;

        let body = pull_sync_since(router, PEER_BOB, "").await;
        let mems = body["memories"].as_array().expect("memories array");
        assert_eq!(
            mems.len(),
            allowed_cases.len(),
            "#8261 [{posture_name}]: expected all {} allowed rows and 0 private leaks; got {body:?}",
            allowed_cases.len()
        );
        assert_eq!(
            body["excluded_for_scope_private"], 1,
            "#8261 [{posture_name}]: exactly the 1 private row must be excluded; got {body:?}"
        );
        assert_eq!(
            body["scope_status"], expected_scope_status,
            "#8261 [{posture_name}]: unexpected scope_status; got {body:?}"
        );
    }
}

/// #8261: when `AI_MEMORY_FED_PEER_ATTESTATION` IS configured (even as `{}` or
/// enrolling other peers), `AI_MEMORY_FED_SYNC_TRUST_PEER=1` MUST NOT grant
/// `legacy_bypass` to an unenrolled stranger on `/sync/since`.
#[tokio::test]
async fn configured_allowlist_refuses_unenrolled_peer_even_with_trust_peer_8261() {
    let _env_guard = ENV_LOCK.lock().await;
    let allowlist = r#"{"enrolled-only": {"allowed_namespaces": ["shared-8261/*"]}}"#;

    for configured in [allowlist, "{}", "not-valid-json{{"] {
        let _guard = prepare_env(Some(configured), true);
        let (router, db) = build_router_with_db();
        seed_with_metadata(
            &db,
            ALLOWED_NS,
            "shared-row",
            json!({"scope": "shared", "agent_id": OWNER_ALICE}),
        )
        .await;

        let body = pull_sync_since(router, PEER_BOB, "").await;
        assert_eq!(
            body["memories"].as_array().expect("memories").len(),
            0,
            "#8261: configured allowlist ({configured}) must refuse unenrolled {PEER_BOB} even with TRUST_PEER=1; got {body:?}"
        );
        assert_eq!(
            body["scope_status"], "no_allowlist_default_deny",
            "#8261: configured allowlist ({configured}) must report no_allowlist_default_deny; got {body:?}"
        );
    }
}

/// #8261 sibling (`ai_memory::federation::peer_attestation::namespace_allowed`):
/// `namespace_allowed` MUST NEVER fall open on `AI_MEMORY_FED_SYNC_TRUST_PEER=1`
/// for missing peer headers, empty headers, unenrolled peers, empty configs, or
/// broken configs.
#[tokio::test]
async fn namespace_allowed_never_falls_open_on_sync_trust_peer_bypass_8261() {
    let _env_guard = ENV_LOCK.lock().await;
    let _guard = prepare_env(None, true);

    let empty_zero_cfg = PeerAttestationConfig::default();
    let mut enrolled_peers = HashMap::new();
    enrolled_peers.insert(
        "peer-enrolled".to_string(),
        PeerScope {
            allowed_namespaces: vec!["public/*".to_string()],
            ..PeerScope::default()
        },
    );
    let enrolled_cfg = PeerAttestationConfig::from_peers(enrolled_peers);

    // Every unauthenticated / missing-header / unenrolled case MUST return false
    // even when AI_MEMORY_FED_SYNC_TRUST_PEER=1 is set in the environment.
    assert!(
        !namespace_allowed(None, "public/foo", &empty_zero_cfg),
        "#8261: None peer header must fail closed even under SYNC_TRUST_PEER=1"
    );
    assert!(
        !namespace_allowed(Some("   "), "public/foo", &empty_zero_cfg),
        "#8261: blank peer header must fail closed even under SYNC_TRUST_PEER=1"
    );
    assert!(
        !namespace_allowed(Some("unknown-peer"), "public/foo", &empty_zero_cfg),
        "#8261: unenrolled peer on empty config must fail closed even under SYNC_TRUST_PEER=1"
    );
    assert!(
        !namespace_allowed(None, "public/foo", &enrolled_cfg),
        "#8261: None peer header on configured allowlist must fail closed even under SYNC_TRUST_PEER=1"
    );
    assert!(
        !namespace_allowed(Some("stranger"), "public/foo", &enrolled_cfg),
        "#8261: stranger on configured allowlist must fail closed even under SYNC_TRUST_PEER=1"
    );

    // Positive controls: enrolled peer matching glob still passes; non-matching fails.
    assert!(
        namespace_allowed(Some("peer-enrolled"), "public/foo", &enrolled_cfg),
        "#8261: enrolled peer in allowed namespace must still pass"
    );
    assert!(
        !namespace_allowed(Some("peer-enrolled"), "private/secret", &enrolled_cfg),
        "#8261: enrolled peer outside allowed namespace must be denied"
    );
}
