// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Coverage tests for `ai_memory_http::federation_receive::push_mutations`
//! exercising all SQLite `/api/v1/sync/push` by-id mutation and pending
//! governance branches (deletions, archives, restores, links, pendings,
//! `pending_decisions`).

use std::sync::Arc;

use ai_memory::config::{FeatureTier, HttpIdentityMode, ResolvedScoring, ResolvedTtl};
use ai_memory::handlers::identity_binding::EnrolledAgentKeys;
use ai_memory::handlers::{ApiKeyState, AppState, Db, StorageBackend};
use ai_memory::identity::keypair::generate;
use ai_memory::identity::sign::{SignableLink, sign as sign_link};
use ai_memory::models::{
    GovernedAction, Memory, MemoryKind, MemoryLink, MemoryLinkRelation, PendingAction, Tier,
};
#[cfg(feature = "sal")]
use ai_memory::store::MemoryStore;
use axum::body::{Body, to_bytes};
use axum::http::{Request, StatusCode};
use serde_json::{Value, json};
use tower::ServiceExt as _;

const PEER_ID: &str = "ai:peer-mut-cov";
const SCOPED_ALLOWLIST: &str = r#"{"ai:peer-mut-cov":{"allowed_namespaces":["mut/ok/**","mut/ok"],"allowed_sender_agent_ids":["ai:peer-mut-cov","ai:req-mut-cov"]}}"#;

fn make_mem(id: &str, ns: &str) -> Memory {
    let now = chrono::Utc::now().to_rfc3339();
    Memory {
        id: id.to_string(),
        tier: Tier::Mid,
        namespace: ns.to_string(),
        title: format!("title-{id}"),
        content: format!("content-{id}"),
        memory_kind: MemoryKind::Observation,
        created_at: now.clone(),
        updated_at: now,
        metadata: json!({"agent_id": "ai:req-mut-cov"}),
        ..Memory::default()
    }
}

fn build_router() -> (axum::Router, Db) {
    let conn = ai_memory::db::open(std::path::Path::new(":memory:")).expect("open sqlite");
    let db: Db = Arc::new(tokio::sync::Mutex::new((
        conn,
        std::path::PathBuf::from(":memory:"),
        ResolvedTtl::default(),
        true,
    )));
    #[cfg(feature = "sal")]
    let store: Arc<dyn MemoryStore> = {
        let tmp = crate::tmp_retain::SidecarTempFile::new().expect("tempfile for SqliteStore");
        let p = tmp.path().to_path_buf();
        crate::tmp_retain::retain(tmp);
        Arc::new(ai_memory::store::sqlite::SqliteStore::open(&p).expect("open SqliteStore"))
    };
    let app_state = AppState {
        db: db.clone(),
        resolved_ttl: Arc::new(ResolvedTtl::default()),
        embedder: Arc::new(None),
        vector_index: Arc::new(tokio::sync::RwLock::new(None)),
        federation: Arc::new(None),
        tier_config: Arc::new(FeatureTier::Keyword.config()),
        scoring: Arc::new(ResolvedScoring::default()),
        profile: Arc::new(ai_memory::profile::Profile::core()),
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
    let router = ai_memory::build_router(ApiKeyState::default(), app_state);
    (router, db)
}

async fn push(router: &axum::Router, body: Value) -> (StatusCode, Value) {
    let req = Request::builder()
        .method("POST")
        .uri("/api/v1/sync/push")
        .header("content-type", "application/json")
        .header("x-peer-id", PEER_ID)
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

#[tokio::test]
async fn push_mutations_deletions_archives_restores_and_links_cover_all_branches() {
    let _env = crate::common::MultiEnvVarGuard::apply(&[
        ("AI_MEMORY_REQUIRE_AGENT_ATTESTATION", Some("0")),
        ("AI_MEMORY_FED_REQUIRE_PEER_ENROLLMENT", Some("0")),
        ("AI_MEMORY_FED_REQUIRE_SIG", Some("0")),
        (
            ai_memory::federation::peer_attestation::PEER_ATTESTATION_ENV,
            Some(SCOPED_ALLOWLIST),
        ),
        (
            ai_memory::federation::receive_auth::REQUIRE_PUSH_NAMESPACE_SCOPE_ENV,
            None,
        ),
    ]);

    let (router, db) = build_router();
    let kp_enrolled = generate("ai:enrolled-link-signer").expect("gen link key");
    let kp_rogue = generate("ai:rogue-link-signer").expect("gen rogue key");
    let now = chrono::Utc::now().to_rfc3339();

    {
        let lock = db.lock().await;
        let conn = &lock.0;
        for (id, ns) in [
            ("del-ok-live", "mut/ok"),
            ("del-ok-arch", "mut/ok"),
            ("del-denied", "mut/secret"),
            ("arch-ok", "mut/ok"),
            ("arch-denied", "mut/secret"),
            ("res-ok", "mut/ok"),
            ("res-denied", "mut/secret"),
            ("res-tomb", "mut/ok"),
            ("link-src-ok", "mut/ok"),
            ("link-dst-ok", "mut/ok"),
            ("link-dst-secret", "mut/secret"),
        ] {
            ai_memory::db::insert(conn, &make_mem(id, ns)).expect("insert seed");
        }
        // Pre-archive del-ok-arch, res-ok, res-denied, and tombstone res-tomb.
        ai_memory::db::archive_memory(conn, "del-ok-arch", Some("seed")).expect("arch del");
        ai_memory::db::archive_memory(conn, "res-ok", Some("seed")).expect("arch res ok");
        ai_memory::db::archive_memory(conn, "res-denied", Some("seed")).expect("arch res denied");
        ai_memory::db::archive_memory(conn, "res-tomb", Some("seed")).expect("arch res tomb");
        conn.execute(
            "INSERT OR IGNORE INTO forget_tombstones (memory_id, namespace, forgotten_at) \
             VALUES ('res-tomb', 'mut/ok', ?1)",
            [&now],
        )
        .expect("seed tombstone");

        // Register enrolled link signer key.
        ai_memory::db::register_agent(conn, "ai:enrolled-link-signer", "ai:test", &[])
            .expect("register link signer");
        ai_memory::db::bind_agent_pubkey_with_keypair(
            conn,
            "ai:enrolled-link-signer",
            &kp_enrolled,
        )
        .expect("bind link signer pubkey");
    }

    // 1. Dry-run exercises every lane's dry_run + invalid-id branches.
    let (status, dry_body) = push(
        &router,
        json!({
            "sender_agent_id": PEER_ID,
            "dry_run": true,
            "memories": [],
            "deletions": ["", "del-ok-live"],
            "archives": ["", "arch-ok"],
            "restores": ["", "res-ok"],
            "links": [
                {
                    "source_id": "",
                    "target_id": "link-dst-ok",
                    "relation": "related_to",
                    "created_at": now
                },
                {
                    "source_id": "link-src-ok",
                    "target_id": "link-dst-ok",
                    "relation": "related_to",
                    "created_at": now
                }
            ]
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "dry_run: {dry_body}");
    assert!(dry_body["noop"].as_u64().unwrap_or(0) >= 4);
    assert!(dry_body["skipped"].as_u64().unwrap_or(0) >= 4);

    // 2. Live deletions, archives, restores, and links (unsigned, unknown-signer, valid-signed, tampered-signed, missing-endpoint, out-of-scope).
    let valid_link_sig = sign_link(
        &kp_enrolled,
        &SignableLink {
            src_id: "link-src-ok",
            dst_id: "link-dst-ok",
            relation: MemoryLinkRelation::Supersedes.as_str(),
            observed_by: Some("ai:enrolled-link-signer"),
            created_at: Some(&now),
            valid_from: None,
            valid_until: None,
        },
    )
    .expect("sign valid link");
    let bad_link_sig = sign_link(
        &kp_rogue,
        &SignableLink {
            src_id: "link-src-ok",
            dst_id: "link-dst-ok",
            relation: MemoryLinkRelation::Contradicts.as_str(),
            observed_by: Some("ai:enrolled-link-signer"),
            created_at: Some(&now),
            valid_from: None,
            valid_until: None,
        },
    )
    .expect("sign tampered link");

    let link_valid = MemoryLink {
        source_id: "link-src-ok".to_string(),
        target_id: "link-dst-ok".to_string(),
        relation: MemoryLinkRelation::Supersedes,
        created_at: now.clone(),
        observed_by: Some("ai:enrolled-link-signer".to_string()),
        signature: Some(valid_link_sig),
        attest_level: None,
        source_cid: None,
        target_cid: None,
        valid_from: None,
        valid_until: None,
    };
    let link_tampered = MemoryLink {
        source_id: "link-src-ok".to_string(),
        target_id: "link-dst-ok".to_string(),
        relation: MemoryLinkRelation::Contradicts,
        created_at: now.clone(),
        observed_by: Some("ai:enrolled-link-signer".to_string()),
        signature: Some(bad_link_sig),
        attest_level: None,
        source_cid: None,
        target_cid: None,
        valid_from: None,
        valid_until: None,
    };
    let link_unknown_key = MemoryLink {
        source_id: "link-src-ok".to_string(),
        target_id: "link-dst-ok".to_string(),
        relation: MemoryLinkRelation::RelatedTo,
        created_at: now.clone(),
        observed_by: Some("ai:never-enrolled".to_string()),
        signature: Some(vec![1_u8; 64]),
        attest_level: None,
        source_cid: None,
        target_cid: None,
        valid_from: None,
        valid_until: None,
    };
    let link_unsigned = MemoryLink {
        source_id: "link-src-ok".to_string(),
        target_id: "link-dst-ok".to_string(),
        relation: MemoryLinkRelation::DerivedFrom,
        created_at: now.clone(),
        observed_by: None,
        signature: None,
        attest_level: None,
        source_cid: None,
        target_cid: None,
        valid_from: None,
        valid_until: None,
    };
    let link_missing_endpoint = MemoryLink {
        source_id: "link-src-ok".to_string(),
        target_id: "link-missing-dst".to_string(),
        relation: MemoryLinkRelation::RelatedTo,
        created_at: now.clone(),
        observed_by: None,
        signature: None,
        attest_level: None,
        source_cid: None,
        target_cid: None,
        valid_from: None,
        valid_until: None,
    };
    let link_out_of_scope = MemoryLink {
        source_id: "link-src-ok".to_string(),
        target_id: "link-dst-secret".to_string(),
        relation: MemoryLinkRelation::RelatedTo,
        created_at: now.clone(),
        observed_by: None,
        signature: None,
        attest_level: None,
        source_cid: None,
        target_cid: None,
        valid_from: None,
        valid_until: None,
    };

    let (status, body) = push(
        &router,
        json!({
            "sender_agent_id": PEER_ID,
            "memories": [],
            "deletions": ["del-ok-live", "del-ok-arch", "del-denied", "del-absent"],
            "archives": ["arch-ok", "arch-denied", "arch-absent"],
            "restores": ["res-ok", "res-denied", "res-tomb", "res-absent"],
            "links": [
                link_valid,
                link_tampered,
                link_unknown_key,
                link_unsigned,
                link_missing_endpoint,
                link_out_of_scope,
            ]
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "live mutations: {body}");
    assert_eq!(body["deleted"], json!(2), "{body}");
    assert_eq!(body["archived"], json!(1), "{body}");
    assert_eq!(body["restored"], json!(1), "{body}");
    assert_eq!(body["links_applied"], json!(3), "{body}");
}

#[tokio::test]
async fn push_mutations_pendings_and_decisions_cover_all_branches() {
    let _env = crate::common::MultiEnvVarGuard::apply(&[
        ("AI_MEMORY_REQUIRE_AGENT_ATTESTATION", Some("0")),
        ("AI_MEMORY_FED_REQUIRE_PEER_ENROLLMENT", Some("0")),
        ("AI_MEMORY_FED_REQUIRE_SIG", Some("0")),
        (
            ai_memory::federation::peer_attestation::PEER_ATTESTATION_ENV,
            Some(SCOPED_ALLOWLIST),
        ),
        (
            ai_memory::federation::receive_auth::REQUIRE_PUSH_NAMESPACE_SCOPE_ENV,
            None,
        ),
    ]);

    let (router, db) = build_router();
    let now = chrono::Utc::now().to_rfc3339();

    let make_pending =
        |id: &str, ns: &str, status: &str, requested_by: &str, payload: Value| PendingAction {
            id: id.to_string(),
            action_type: GovernedAction::Delete.as_str().to_string(),
            memory_id: None,
            namespace: ns.to_string(),
            payload,
            requested_by: requested_by.to_string(),
            requested_at: now.clone(),
            status: status.to_string(),
            decided_at: None,
            decided_by: None,
            approvals: Vec::new(),
            decision_attestation: None,
        };

    {
        let lock = db.lock().await;
        let conn = &lock.0;
        // Register approver (PEER_ID) so ApproveSurface::Http allows it to approve
        // pending actions requested by `ai:req-mut-cov` (distinct from PEER_ID).
        for ag in [PEER_ID, "ai:req-mut-cov"] {
            ai_memory::db::register_agent(conn, ag, "ai:test", &[]).expect("register agent");
        }
        // Seed a memory to be deleted by an approved pending action.
        ai_memory::db::insert(conn, &make_mem("pending-del-target", "mut/ok"))
            .expect("insert pending target");

        // Seed a locally decided pending row (must refuse wire upsert resurrection #2529).
        let decided_pa = make_pending(
            "pa-local-decided",
            "mut/ok",
            "pending",
            "ai:req-mut-cov",
            json!({}),
        );
        ai_memory::db::upsert_pending_action(conn, &decided_pa).expect("seed decided");
        conn.execute(
            "UPDATE pending_actions SET status = 'approved', decided_by = ?1, decided_at = ?2 \
             WHERE id = 'pa-local-decided'",
            rusqlite::params![PEER_ID, &now],
        )
        .expect("mark locally approved");

        // Seed an in-scope pending DELETE action ready for approval execution.
        let mut del_pa = make_pending(
            "pa-approve-del",
            "mut/ok",
            "pending",
            "ai:req-mut-cov",
            json!({"memory_id": "pending-del-target"}),
        );
        del_pa.memory_id = Some("pending-del-target".to_string());
        ai_memory::db::upsert_pending_action(conn, &del_pa).expect("seed del pa");

        // Seed an in-scope pending requested BY PEER_ID itself (self-approval -> Refused).
        let self_pa = make_pending("pa-self-approve", "mut/ok", "pending", PEER_ID, json!({}));
        ai_memory::db::upsert_pending_action(conn, &self_pa).expect("seed self pa");

        // Seed an out-of-scope pending (both approve and reject must be refused).
        let secret_pa = make_pending(
            "pa-secret",
            "mut/secret",
            "pending",
            "ai:req-mut-cov",
            json!({}),
        );
        ai_memory::db::upsert_pending_action(conn, &secret_pa).expect("seed secret pa");

        // Seed an in-scope pending ready for rejection.
        let rej_pa = make_pending(
            "pa-reject-ok",
            "mut/ok",
            "pending",
            "ai:req-mut-cov",
            json!({}),
        );
        ai_memory::db::upsert_pending_action(conn, &rej_pa).expect("seed rej pa");
    }

    // 1. Dry run on pendings & pending_decisions.
    let (st_dry, body_dry) = push(
        &router,
        json!({
            "sender_agent_id": PEER_ID,
            "dry_run": true,
            "memories": [],
            "pendings": [
                make_pending("", "mut/ok", "pending", "ai:req-mut-cov", json!({})),
                make_pending("pa-dry", "mut/ok", "pending", "ai:req-mut-cov", json!({}))
            ],
            "pending_decisions": [
                {"id": "", "approved": true, "decider": PEER_ID},
                {"id": "pa-reject-ok", "approved": false, "decider": PEER_ID}
            ]
        }),
    )
    .await;
    assert_eq!(st_dry, StatusCode::OK, "dry pendings: {body_dry}");

    // 2. Live pendings covering: non-pending status, non-object payload, unauthorized author,
    //    locally-decided conflict, out-of-scope namespace, and valid upsert.
    let (st_p, body_p) = push(
        &router,
        json!({
            "sender_agent_id": PEER_ID,
            "memories": [],
            "pendings": [
                make_pending("pa-bad-status", "mut/ok", "approved", "ai:req-mut-cov", json!({})),
                make_pending("pa-non-obj", "mut/ok", "pending", "ai:req-mut-cov", json!([1, 2])),
                make_pending("pa-unauth-author", "mut/ok", "pending", "ai:stranger", json!({})),
                make_pending("pa-local-decided", "mut/ok", "pending", "ai:req-mut-cov", json!({})),
                make_pending("pa-out-of-scope", "mut/secret", "pending", "ai:req-mut-cov", json!({})),
                make_pending("pa-valid-new", "mut/ok", "pending", "ai:req-mut-cov", json!({"note": "ok"}))
            ]
        }),
    )
    .await;
    assert_eq!(st_p, StatusCode::OK, "live pendings: {body_p}");
    assert_eq!(body_p["pendings_applied"], json!(1), "{body_p}");
    assert_eq!(body_p["skipped"], json!(5), "{body_p}");

    // 3. Live pending_decisions covering:
    //    approve missing (noop), approve secret (skipped), approve delete executed (+1 applied, +1 deleted),
    //    approve already-approved unmarked (noop), approve self-approval (refused -> skipped),
    //    reject missing (noop), reject secret (skipped), reject valid (+1 applied), reject already-decided (noop).
    let (st_d, body_d) = push(
        &router,
        json!({
            "sender_agent_id": PEER_ID,
            "memories": [],
            "pending_decisions": [
                {"id": "pa-missing-approve", "approved": true, "decider": PEER_ID},
                {"id": "pa-secret", "approved": true, "decider": PEER_ID},
                {"id": "pa-approve-del", "approved": true, "decider": PEER_ID},
                {"id": "pa-local-decided", "approved": true, "decider": PEER_ID},
                {"id": "pa-self-approve", "approved": true, "decider": PEER_ID},
                {"id": "pa-missing-reject", "approved": false, "decider": PEER_ID},
                {"id": "pa-secret", "approved": false, "decider": PEER_ID},
                {"id": "pa-reject-ok", "approved": false, "decider": PEER_ID},
                {"id": "pa-reject-ok", "approved": false, "decider": PEER_ID}
            ]
        }),
    )
    .await;
    assert_eq!(st_d, StatusCode::OK, "live decisions: {body_d}");
    assert_eq!(body_d["pending_decisions_applied"], json!(2), "{body_d}");
    assert_eq!(body_d["deleted"], json!(1), "{body_d}");
    assert!(body_d["noop"].as_u64().unwrap_or(0) >= 3, "{body_d}");
    assert!(body_d["skipped"].as_u64().unwrap_or(0) >= 3, "{body_d}");
}
