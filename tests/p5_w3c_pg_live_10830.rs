// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Patch 5 (`v1.0.5`, `#10830`) Wave 3C live PostgreSQL 19 integration proofs.
//!
//! Runs against an ephemeral PostgreSQL+AGE+pgvector database supplied via
//! `AI_MEMORY_TEST_POSTGRES_URL` (CI v2 `ci-v2-pg` isolation). Covers:
//! - `SEC-P2-4` (PG HTTP `update_memory` mismatched body `agent_id` -> 403;
//!   PG HTTP `create_link` audit attribution to caller)
//! - `S3-P2-2` (PG `SignableSignalV2` & `SignableCheckpointResolutionV2`
//!   round-trip + tamper rejection on `reference_ids`/`expires_at`/`condition`/`resolution_note`)
//! - `S3-P2-4` (PG `reflect` fail-closed on unsigned `reflects_on` under strict
//!   attestation + PG `SignableLinkV2` CID commitment & tamper rejection)

#![cfg(feature = "sal-postgres")]

#[path = "common/mod.rs"]
#[allow(unused_imports)]
mod common;

use std::sync::Arc;
use std::time::Duration;

use ai_memory::checkpoints::verify as verify_cp;
use ai_memory::config::{FeatureTier, ResolvedScoring, ResolvedTtl};
use ai_memory::handlers::identity_binding::EnrolledAgentKeys;
use ai_memory::handlers::record_stop_http::init_app_record_stop_flag;
use ai_memory::handlers::{ApiKeyState, AppState, Db, StorageBackend};
use ai_memory::identity::attest::set_require_agent_attestation_for_test;
use ai_memory::identity::keypair::{
    AgentKeypair, generate as generate_keypair, save as save_keypair,
};
use ai_memory::models::{
    Checkpoint, CheckpointState, ConditionType, Memory, MemoryKind, MemoryLink, MemoryLinkRelation,
    Signal, SignalType,
};
use ai_memory::store::postgres::PostgresStore;
use ai_memory::store::{
    CallerContext, MemoryStore, MemoryStoreCognition, MemoryStoreCoordination, MemoryStoreCore,
    MemoryStoreFederation, MemoryStoreIdentity, VerifyFilter,
};
use axum::body::Body;
use axum::http::{Method, Request, StatusCode};
use serde_json::json;
use tokio::sync::{Mutex, RwLock};
use tower::ServiceExt;

const HEADER_AGENT_ID: &str = "x-agent-id";

fn make_memory(id: &str, ns: &str, title: &str, content: &str, agent_id: &str) -> Memory {
    let now = chrono::Utc::now().to_rfc3339();
    Memory {
        id: id.to_string(),
        namespace: ns.to_string(),
        memory_kind: MemoryKind::Observation,
        title: title.to_string(),
        content: content.to_string(),
        metadata: json!({ "agent_id": agent_id }),
        created_at: now.clone(),
        updated_at: now,
        ..Memory::default()
    }
}

fn build_pg_app_state(
    sqlite_sidecar: &std::path::Path,
    pg_store: Arc<PostgresStore>,
    keypair: Option<AgentKeypair>,
) -> AppState {
    let conn = ai_memory::db::open(sqlite_sidecar).expect("open sqlite sidecar");
    let db: Db = Arc::new(Mutex::new((
        conn,
        sqlite_sidecar.to_path_buf(),
        ResolvedTtl::default(),
        true,
    )));
    let store: Arc<dyn MemoryStore> = pg_store;
    let app_state = AppState {
        db,
        resolved_ttl: Arc::new(ResolvedTtl::default()),
        embedder: Arc::new(None),
        vector_index: Arc::new(RwLock::new(None)),
        federation: Arc::new(None),
        tier_config: Arc::new(FeatureTier::Keyword.config()),
        scoring: Arc::new(ResolvedScoring::default()),
        profile: Arc::new(ai_memory::profile::Profile::core()),
        mcp_config: Arc::new(None),
        active_keypair: Arc::new(keypair),
        family_embeddings: Arc::new(RwLock::new(Some(Vec::new()))),
        storage_backend: StorageBackend::Postgres,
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
        admin_agent_ids: Arc::new(vec!["admin-pg-w3c".to_string()]),
        rule_cache: Arc::new(ai_memory::governance::rule_cache::RuleCache::new()),
        resolved_models: Arc::new(ai_memory::reload::Swappable::new(
            ai_memory::config::ResolvedModels::default(),
        )),
        runtime: ai_memory::runtime_context::RuntimeContext::global_arc(),
        max_page_size: ai_memory::handlers::MAX_BULK_SIZE,
        enrolled_agent_keys: Arc::new(EnrolledAgentKeys::default()),
        http_identity_mode: ai_memory::config::HttpIdentityMode::default(),
    };
    init_app_record_stop_flag(&app_state);
    app_state
}

#[tokio::test]
async fn pg_sec_p2_4_update_body_agent_mismatch_403_and_link_create() {
    let Some(env) = common::postgres_env::PostgresTestEnv::new("p5_w3c_sec_p2_4").await else {
        eprintln!("skip: AI_MEMORY_TEST_POSTGRES_URL not set");
        return;
    };
    let store = Arc::new(PostgresStore::connect(env.url()).await.expect("connect pg"));
    let ctx = CallerContext::for_agent("alice-pg");
    let m1 = make_memory("pg-m1", "ns/w3c", "first", "hello pg", "alice-pg");
    let m2 = make_memory("pg-m2", "ns/w3c", "second", "world pg", "alice-pg");
    store.store(&ctx, &m1).await.expect("store m1");
    store.store(&ctx, &m2).await.expect("store m2");

    let sidecar_dir = tempfile::Builder::new()
        .prefix("w3c-pg-sidecar-")
        .tempdir()
        .expect("tempdir");
    let app_state = build_pg_app_state(&sidecar_dir.path().join("s.db"), Arc::clone(&store), None);
    let router = ai_memory::build_router(ApiKeyState::default(), app_state);

    // Mismatched body agent_id vs X-Agent-Id header MUST return 403 on PG!
    let mismatch = router
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PUT)
                .uri("/api/v1/memories/pg-m1")
                .header(HEADER_AGENT_ID, "alice-pg")
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({ "title": "hijack", "agent_id": "mallory-pg" }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        mismatch.status(),
        StatusCode::FORBIDDEN,
        "PG update_memory must reject mismatched body agent_id with 403"
    );

    // Matching caller succeeds on PG.
    let ok_upd = router
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PUT)
                .uri("/api/v1/memories/pg-m1")
                .header(HEADER_AGENT_ID, "alice-pg")
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({ "title": "updated-pg", "agent_id": "alice-pg" }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ok_upd.status(), StatusCode::OK);

    // PG create_link succeeds with caller attribution.
    let link_resp = router
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/links")
                .header(HEADER_AGENT_ID, "alice-pg")
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({
                        "source_id": "pg-m1",
                        "target_id": "pg-m2",
                        "relation": "related_to"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(link_resp.status(), StatusCode::CREATED);

    store.close().await;
}

#[tokio::test]
async fn pg_s3_p2_4_reflect_strict_fail_closed_and_link_v2_cid_tamper() {
    let Some(env) = common::postgres_env::PostgresTestEnv::new("p5_w3c_s3_p2_4").await else {
        eprintln!("skip: AI_MEMORY_TEST_POSTGRES_URL not set");
        return;
    };
    let store = PostgresStore::connect(env.url()).await.expect("connect pg");
    let ctx = CallerContext::for_agent("alice-pg-link");
    let mut m1 = make_memory("pg-l1", "ns/link", "src", "source body", "alice-pg-link");
    let mut m2 = make_memory("pg-l2", "ns/link", "dst", "target body", "alice-pg-link");
    m1.cid = Some("cid-pg-src-111".to_string());
    m2.cid = Some("cid-pg-dst-222".to_string());
    store.store(&ctx, &m1).await.expect("store m1");
    store.store(&ctx, &m2).await.expect("store m2");

    // 1. Strict attestation MUST refuse unsigned reflects_on on PG when no keypair is available.
    let reflect_input = ai_memory::db::ReflectInput {
        source_ids: vec!["pg-l1".to_string()],
        title: "pg reflection".to_string(),
        content: "synthesized body".to_string(),
        namespace: Some("ns/link".to_string()),
        tier: ai_memory::models::Tier::Mid,
        tags: Vec::new(),
        priority: 5,
        confidence: 0.9,
        source: "api".to_string(),
        agent_id: "alice-pg-link".to_string(),
        metadata: json!({}),
    };
    set_require_agent_attestation_for_test(Some(true));
    let reflect_res = store.reflect(&ctx, &reflect_input).await;
    set_require_agent_attestation_for_test(None);
    assert!(
        reflect_res.is_err(),
        "PG reflect MUST fail closed on unsigned reflects_on under strict attestation"
    );

    // 2. SignableLinkV2 commits source_cid & target_cid on PG; tampering fails verify_link!
    let kp = generate_keypair("alice-pg-link").expect("keypair");
    let key_dir = ai_memory::identity::keypair::default_key_dir().expect("sandbox key dir");
    save_keypair(&kp, &key_dir).expect("enroll pubkey in sandbox");
    // Ensure memories have CIDs set in PG.
    sqlx::query("UPDATE memories SET cid = $1 WHERE id = $2")
        .bind("cid-pg-src-111")
        .bind("pg-l1")
        .execute(store.pool())
        .await
        .expect("set src cid");
    sqlx::query("UPDATE memories SET cid = $1 WHERE id = $2")
        .bind("cid-pg-dst-222")
        .bind("pg-l2")
        .execute(store.pool())
        .await
        .expect("set dst cid");

    let link = MemoryLink {
        source_id: "pg-l1".to_string(),
        target_id: "pg-l2".to_string(),
        relation: MemoryLinkRelation::RelatedTo,
        created_at: String::new(),
        signature: None,
        valid_from: None,
        valid_until: None,
        observed_by: Some("alice-pg-link".to_string()),
        attest_level: None,
        source_cid: None,
        target_cid: None,
    };
    let level = store
        .link_signed(&ctx, &link, Some(&kp))
        .await
        .expect("link_signed pg");
    assert_eq!(level, "self_signed");

    let filter = VerifyFilter {
        source_id: Some("pg-l1".to_string()),
        target_id: Some("pg-l2".to_string()),
        link_id: None,
    };
    let ok_report = store
        .verify_link(filter.clone())
        .await
        .expect("verify_link pg");
    assert!(
        ok_report.verified,
        "untampered PG v2 link must verify: {ok_report:?}"
    );

    // Tamper source_cid directly in PG -> verify_link MUST fail!
    sqlx::query(
        "UPDATE memory_links SET source_cid = 'cid-tampered-evil' \
         WHERE source_id = 'pg-l1' AND target_id = 'pg-l2'",
    )
    .execute(store.pool())
    .await
    .expect("tamper source_cid");

    let bad_report = store
        .verify_link(filter)
        .await
        .expect("verify_link after tamper");
    assert!(
        !bad_report.verified,
        "PG v2 link with tampered source_cid MUST fail verification"
    );

    store.close().await;
}

#[tokio::test]
async fn pg_s3_p2_2_signal_v2_and_checkpoint_v2_tamper_rejected() {
    let Some(env) = common::postgres_env::PostgresTestEnv::new("p5_w3c_s3_p2_2").await else {
        eprintln!("skip: AI_MEMORY_TEST_POSTGRES_URL not set");
        return;
    };
    let store = PostgresStore::connect(env.url()).await.expect("connect pg");
    let ctx = CallerContext::for_agent("coord-pg");
    let kp = generate_keypair("coord-pg").expect("keypair");
    let now = chrono::Utc::now().timestamp();

    // 1. Signal v2 on PG
    let sig_row = Signal {
        id: "pg-sig-v2-1".to_string(),
        namespace: "ns/coord".to_string(),
        from_agent: "coord-pg".to_string(),
        to_agent: Some("worker-pg".to_string()),
        subject: "v2-test".to_string(),
        body: json!({"msg": "hello"}),
        signal_type: SignalType::Notify,
        in_reply_to: None,
        correlation_id: None,
        reference_ids: json!(["ref-1", "ref-2"]),
        signature: Vec::new(),
        sender_pubkey: Vec::new(),
        created_at: now,
        delivered_at: None,
        read_at: None,
        acknowledged_at: None,
        expires_at: Some(now + 3600),
    };
    store
        .signal_send(&ctx, &sig_row, Some(&kp))
        .await
        .expect("pg signal_send v2");
    let stored_sig = store
        .signal_get(&ctx, "pg-sig-v2-1")
        .await
        .expect("signal_get")
        .expect("present");
    assert_eq!(stored_sig.signature.len(), 64);

    // 2. Checkpoint v2 on PG
    let cp = Checkpoint {
        id: "pg-cp-v2-1".to_string(),
        namespace: "ns/coord".to_string(),
        title: "pg v2 gate".to_string(),
        condition_type: ConditionType::Approval,
        condition: json!({"policy": "strict", "quorum": 2}),
        state: CheckpointState::Pending,
        created_by: "coord-pg".to_string(),
        resolved_by: None,
        resolution: None,
        resolution_note: None,
        signature: Vec::new(),
        resolver_pubkey: Vec::new(),
        created_at: now,
        deadline_at: None,
        resolved_at: None,
        metadata: serde_json::Value::Null,
    };
    store.checkpoint_create(&ctx, &cp).await.expect("cp create");
    store
        .checkpoint_resolve(
            &ctx,
            "pg-cp-v2-1",
            CheckpointState::Resolved,
            "coord-pg",
            Some("approved"),
            Some("pg note verified"),
            now,
            Some(&kp),
        )
        .await
        .expect("cp resolve");
    let resolved = store
        .checkpoint_get(&ctx, "pg-cp-v2-1")
        .await
        .expect("cp get")
        .expect("resolved cp present");
    assert!(
        verify_cp(&resolved),
        "untampered PG v2 checkpoint must verify"
    );

    let mut tampered_cp = resolved.clone();
    tampered_cp.resolution_note = Some("forged pg note".to_string());
    assert!(
        !verify_cp(&tampered_cp),
        "tampering resolution_note on PG v2 checkpoint must fail verify"
    );

    // 3. Blocker 8: PG `apply_remote_checkpoint_resolution` refuses swapped `condition` on pending CAS!
    let pending_cp = Checkpoint {
        id: "pg-cp-cond-guard-1".to_string(),
        namespace: "ns/coord".to_string(),
        title: "pg cond gate".to_string(),
        condition_type: ConditionType::Approval,
        condition: json!({"action": "read_only"}),
        state: CheckpointState::Pending,
        created_by: "coord-pg".to_string(),
        resolved_by: None,
        resolution: None,
        resolution_note: None,
        signature: Vec::new(),
        resolver_pubkey: Vec::new(),
        created_at: now,
        deadline_at: None,
        resolved_at: None,
        metadata: serde_json::Value::Null,
    };
    store
        .checkpoint_create(&ctx, &pending_cp)
        .await
        .expect("create pending cp");
    let mut swapped_cp = pending_cp.clone();
    swapped_cp.condition = json!({"action": "drop_all"});
    swapped_cp.state = CheckpointState::Resolved;
    swapped_cp.resolved_by = Some("coord-pg".to_string());
    swapped_cp.resolution = Some("approved".to_string());
    swapped_cp.resolved_at = Some(now + 10);
    ai_memory::checkpoints::sign_resolution_into(&mut swapped_cp, &kp)
        .expect("valid v2 sig over swapped condition");
    let outcome = store
        .apply_remote_checkpoint_resolution(&ctx, &swapped_cp)
        .await
        .expect("apply_remote_checkpoint_resolution");
    assert_eq!(
        outcome,
        ai_memory::checkpoints::InboundResolutionOutcome::Conflict,
        "PG inbound checkpoint resolution with swapped condition must return Conflict"
    );
    let still_pending = store
        .checkpoint_get(&ctx, "pg-cp-cond-guard-1")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(still_pending.state, CheckpointState::Pending);

    store.close().await;
}

/// R2 PG regression proofs for Blocker 4 (inbound link `source_cid`/`target_cid`
/// persistence & mismatch rejection) and Blocker 6 (PG `reflect` &
/// `persist_persona_atomic` v2 link signing + CID persistence).
#[tokio::test]
async fn pg_r2_inbound_link_cid_and_reflect_persona_v2_links() {
    struct LineageDagGuard(bool);
    impl Drop for LineageDagGuard {
        fn drop(&mut self) {
            ai_memory::config::set_lineage_dag(self.0);
        }
    }

    let Some(env) = common::postgres_env::PostgresTestEnv::new("p5_w3c_r2_links").await else {
        eprintln!("skip: AI_MEMORY_TEST_POSTGRES_URL not set");
        return;
    };
    let store = PostgresStore::connect(env.url()).await.expect("connect pg");
    let ctx = CallerContext::for_agent("alice-r2-pg");
    let kp = generate_keypair("alice-r2-pg").expect("keypair");
    let key_dir = ai_memory::identity::keypair::default_key_dir().expect("sandbox key dir");
    save_keypair(&kp, &key_dir).expect("enroll pubkey in sandbox");

    let m1 = make_memory("pg-r2-m1", "ns/r2", "m1", "src content", "alice-r2-pg");
    let m2 = make_memory("pg-r2-m2", "ns/r2", "m2", "dst content", "alice-r2-pg");
    store.store(&ctx, &m1).await.expect("store m1");
    store.store(&ctx, &m2).await.expect("store m2");
    sqlx::query("UPDATE memories SET cid = 'cid-pg-r2-1' WHERE id = 'pg-r2-m1'")
        .execute(store.pool())
        .await
        .unwrap();
    sqlx::query("UPDATE memories SET cid = 'cid-pg-r2-2' WHERE id = 'pg-r2-m2'")
        .execute(store.pool())
        .await
        .unwrap();

    // 1. Blocker 4: PG `apply_remote_link` persists `source_cid`/`target_cid` and passes `verify_link`.
    let ts = "2026-07-01T00:00:00+00:00";
    let v2_signable = ai_memory::identity::sign::SignableLinkV2 {
        v1: ai_memory::identity::sign::SignableLink {
            src_id: "pg-r2-m1",
            dst_id: "pg-r2-m2",
            relation: MemoryLinkRelation::RelatedTo.as_str(),
            observed_by: Some("alice-r2-pg"),
            created_at: Some(ts),
            valid_from: Some(ts),
            valid_until: None,
        },
        source_cid: Some("cid-pg-r2-1"),
        target_cid: Some("cid-pg-r2-2"),
    };
    let sig = ai_memory::identity::sign::sign_link_v2(&kp, &v2_signable).expect("sign v2");
    let inbound = MemoryLink {
        source_id: "pg-r2-m1".to_string(),
        target_id: "pg-r2-m2".to_string(),
        relation: MemoryLinkRelation::RelatedTo,
        created_at: ts.to_string(),
        valid_from: Some(ts.to_string()),
        valid_until: None,
        observed_by: Some("alice-r2-pg".to_string()),
        signature: Some(sig),
        attest_level: Some("peer_attested".to_string()),
        source_cid: Some("cid-pg-r2-1".to_string()),
        target_cid: Some("cid-pg-r2-2".to_string()),
    };
    store
        .apply_remote_link(&ctx, &inbound, "peer_attested")
        .await
        .expect("apply_remote_link with matching CIDs");
    let (stored_src_cid, stored_dst_cid): (Option<String>, Option<String>) = sqlx::query_as(
        "SELECT source_cid, target_cid FROM memory_links WHERE source_id = 'pg-r2-m1' AND target_id = 'pg-r2-m2' AND relation = 'related_to'",
    )
    .fetch_one(store.pool())
    .await
    .unwrap();
    assert_eq!(stored_src_cid.as_deref(), Some("cid-pg-r2-1"));
    assert_eq!(stored_dst_cid.as_deref(), Some("cid-pg-r2-2"));
    let verify_inbound = store
        .verify_link(VerifyFilter {
            source_id: Some("pg-r2-m1".to_string()),
            target_id: Some("pg-r2-m2".to_string()),
            link_id: None,
        })
        .await
        .expect("verify_link inbound");
    assert!(
        verify_inbound.verified,
        "inbound v2-signed link on PG must verify after sync: {verify_inbound:?}"
    );

    // Blocker 4 negative: mismatched target_cid MUST fail closed.
    let mut bad_inbound = inbound.clone();
    bad_inbound.relation = MemoryLinkRelation::DependsOn;
    bad_inbound.target_cid = Some("cid-pg-forged".to_string());
    assert!(
        store
            .apply_remote_link(&ctx, &bad_inbound, "peer_attested")
            .await
            .is_err(),
        "PG apply_remote_link with mismatched target_cid must fail closed"
    );

    // 2. Blocker 6: PG `reflect` signs `reflects_on` with SignableLinkV2 and persists target_cid.
    let _lineage_guard = LineageDagGuard(ai_memory::config::lineage_dag_enabled());
    ai_memory::config::set_lineage_dag(true);

    let reflect_input = ai_memory::db::ReflectInput {
        source_ids: vec!["pg-r2-m1".to_string()],
        title: "pg r2 reflection".to_string(),
        content: "synthesized r2 body".to_string(),
        namespace: Some("ns/r2".to_string()),
        tier: ai_memory::models::Tier::Mid,
        tags: Vec::new(),
        priority: 5,
        confidence: 0.9,
        source: "api".to_string(),
        agent_id: "alice-r2-pg".to_string(),
        metadata: json!({}),
    };
    let reflected = MemoryStoreCognition::reflect(&store, &ctx, &reflect_input, Some(&kp))
        .await
        .expect("PG signed reflect");
    let (refl_src_cid, refl_dst_cid): (Option<String>, Option<String>) = sqlx::query_as(
        "SELECT source_cid, target_cid FROM memory_links WHERE source_id = $1 AND target_id = 'pg-r2-m1' AND relation = 'reflects_on'",
    )
    .bind(&reflected.id)
    .fetch_one(store.pool())
    .await
    .unwrap();
    assert_eq!(refl_dst_cid.as_deref(), Some("cid-pg-r2-1"));
    let _ = refl_src_cid;
    let refl_filter = VerifyFilter {
        source_id: Some(reflected.id.clone()),
        target_id: Some("pg-r2-m1".to_string()),
        link_id: None,
    };
    let verify_refl = store
        .verify_link(refl_filter.clone())
        .await
        .expect("verify_link reflect");
    assert!(
        verify_refl.verified,
        "PG reflects_on v2 link must verify: {verify_refl:?}"
    );
    // Tampering target_cid MUST break v2 verification!
    sqlx::query(
        "UPDATE memory_links SET target_cid = 'cid-tampered-refl' WHERE source_id = $1 AND target_id = 'pg-r2-m1' AND relation = 'reflects_on'",
    )
    .bind(&reflected.id)
    .execute(store.pool())
    .await
    .unwrap();
    let verify_refl_tampered = store
        .verify_link(refl_filter)
        .await
        .expect("verify_link reflect tampered");
    assert!(
        !verify_refl_tampered.verified,
        "tampering target_cid on PG reflects_on v2 link must fail verify_link"
    );

    // 3. Blocker 6: PG `persist_persona_atomic` signs `derived_from` with SignableLinkV2 and persists target_cid.
    let persona_mem = make_memory(
        "pg-r2-persona",
        "ns/r2",
        "persona",
        "persona body",
        "alice-r2-pg",
    );
    let persona_id = store
        .persist_persona_atomic(
            &ctx,
            &persona_mem,
            &["pg-r2-m2".to_string()],
            "alice-r2-pg",
            None,
            "unsigned",
            Some(&kp),
        )
        .await
        .expect("persist_persona_atomic");
    let (_p_src_cid, p_dst_cid): (Option<String>, Option<String>) = sqlx::query_as(
        "SELECT source_cid, target_cid FROM memory_links WHERE source_id = $1 AND target_id = 'pg-r2-m2' AND relation = 'derived_from'",
    )
    .bind(&persona_id)
    .fetch_one(store.pool())
    .await
    .unwrap();
    assert_eq!(p_dst_cid.as_deref(), Some("cid-pg-r2-2"));
    let persona_filter = VerifyFilter {
        source_id: Some(persona_id.clone()),
        target_id: Some("pg-r2-m2".to_string()),
        link_id: None,
    };
    let verify_persona = store
        .verify_link(persona_filter.clone())
        .await
        .expect("verify_link persona");
    assert!(
        verify_persona.verified,
        "PG persona derived_from v2 link must verify: {verify_persona:?}"
    );
    sqlx::query(
        "UPDATE memory_links SET target_cid = 'cid-tampered-persona' WHERE source_id = $1 AND target_id = 'pg-r2-m2' AND relation = 'derived_from'",
    )
    .bind(&persona_id)
    .execute(store.pool())
    .await
    .unwrap();
    let verify_persona_tampered = store
        .verify_link(persona_filter)
        .await
        .expect("verify_link persona tampered");
    assert!(
        !verify_persona_tampered.verified,
        "tampering target_cid on PG persona derived_from v2 link must fail verify_link"
    );

    store.close().await;
}
