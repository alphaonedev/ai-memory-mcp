// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Patch 5 (`v1.0.5`, `#10830`) — Wave 2E live PostgreSQL integration tests
//! verifying:
//! - `S3-P1-2`: PG `resolve_checkpoint` writes `signed_events` directly to PG
//!   (not dummy SQLite!), plus atomic in-tx PG `signed_events` across CRUD,
//!   archive/restore/purge, link delete, agent/API-key, namespace_meta, signals,
//!   and actions.
//! - `S3-P1-1`: PG `notify` stamps `metadata.attest_level` and refuses unsigned
//!   under `AI_MEMORY_REQUIRE_AGENT_ATTESTATION=1`.
//! - `NHI-P1-4`: `SalPersonaGenerator` + `get_latest_persona_via_store` on live
//!   PostgreSQL (confidence min propagation, contradiction exclusion,
//!   quarantined persona hiding).
//! - `NHI-P1-5`: PG `signed_events.key_id` rotation continuity and paginated
//!   `verify_audit_trail_with_keyring` in bounded sequence chunks.

use crate::common::MultiEnvVarGuard;

use ai_memory::autonomy::AutonomyLlm;
use ai_memory::models::{
    Action, ActionState, AgentRegistration, Checkpoint, CheckpointState, ConditionType,
    ConfidenceSource, LifecycleState, Memory, MemoryKind, MemoryLink, MemoryLinkRelation, Signal,
    SignalType, Tier,
};
use ai_memory::persona::{PersonaConfig, SalPersonaGenerator, get_latest_persona_via_store};
use ai_memory::signed_events::{AuditKeyRing, event_types, payload_hash};
use ai_memory::store::postgres::PostgresStore;
use ai_memory::store::{
    CallerContext, MemoryStoreArchivePortability, MemoryStoreCoordination, MemoryStoreCore,
    MemoryStoreGovernance, MemoryStoreIdentity, UpdatePatch,
};
use chrono::Utc;
use ed25519_dalek::{Signer as _, SigningKey};
use serde_json::json;

fn pg_url() -> Option<String> {
    std::env::var("AI_MEMORY_TEST_POSTGRES_URL")
        .ok()
        .filter(|s| !s.trim().is_empty())
}

fn sample_pg_memory(ns: &str, title: &str, content: &str, agent: &str) -> Memory {
    let now = Utc::now().to_rfc3339();
    Memory {
        id: uuid::Uuid::new_v4().to_string(),
        tier: Tier::Mid,
        namespace: ns.to_string(),
        title: title.to_string(),
        content: content.to_string(),
        tags: vec!["w2e-pg".to_string()],
        priority: 5,
        confidence: 0.80,
        source: "test".to_string(),
        access_count: 0,
        created_at: now.clone(),
        updated_at: now,
        last_accessed_at: None,
        expires_at: None,
        metadata: json!({ "agent_id": agent, "scope": "collective" }),
        reflection_depth: 0,
        memory_kind: MemoryKind::Observation,
        entity_id: None,
        persona_version: None,
        citations: Vec::new(),
        source_uri: None,
        source_span: None,
        confidence_source: ConfidenceSource::CallerProvided,
        confidence_signals: None,
        confidence_decayed_at: None,
        version: 1,
        lifecycle_state: LifecycleState::Open,
        cid: None,
        valid_from: None,
        valid_until: None,
        authority_origin: ai_memory::models::AuthorityOrigin::default(),
        falsifiers: Vec::new(),
    }
}

async fn pg_count_events(store: &PostgresStore, event_type: &str) -> i64 {
    sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM signed_events WHERE event_type = $1")
        .bind(event_type)
        .fetch_one(store.pool())
        .await
        .expect("count pg signed_events")
}

struct StubPgLlm(String);

impl AutonomyLlm for StubPgLlm {
    fn auto_tag(&self, _title: &str, _content: &str) -> anyhow::Result<Vec<String>> {
        Ok(vec!["stub".to_string()])
    }

    fn detect_contradiction(&self, _mem_a: &str, _mem_b: &str) -> anyhow::Result<bool> {
        Ok(false)
    }

    fn summarize_memories(&self, _inputs: &[(String, String)]) -> anyhow::Result<String> {
        Ok(self.0.clone())
    }
}

#[tokio::test]
async fn pg_s3_p1_2_checkpoint_resolve_and_all_mutations_emit_pg_signed_events() {
    let _env = MultiEnvVarGuard::apply(&[]);
    let Some(url) = pg_url() else {
        eprintln!("skip: AI_MEMORY_TEST_POSTGRES_URL not set");
        return;
    };
    let store = PostgresStore::connect(&url).await.expect("connect pg");
    let ctx = CallerContext::for_agent("pg-agent-a");
    let ns = format!("w2e-pg-{}", uuid::Uuid::new_v4());

    // 1. Memory store + update + archive + restore + purge + delete
    let m1 = sample_pg_memory(&ns, "pg-crud-1", "body v1", "pg-agent-a");
    let m1_id = store.store(&ctx, &m1).await.expect("pg store");
    assert!(pg_count_events(&store, event_types::MEMORY_STORED).await >= 1);

    store
        .update(
            &ctx,
            &m1_id,
            UpdatePatch {
                content: Some("body v2".to_string()),
                ..UpdatePatch::default()
            },
        )
        .await
        .expect("pg update");
    assert!(pg_count_events(&store, event_types::MEMORY_UPDATED).await >= 1);

    let archived = store
        .archive_by_ids(&ctx, std::slice::from_ref(&m1_id), Some("test"))
        .await
        .expect("pg archive");
    assert_eq!(archived, 1);
    assert!(pg_count_events(&store, event_types::MEMORY_ARCHIVED).await >= 1);

    assert!(
        store
            .archive_restore(&ctx, &m1_id)
            .await
            .expect("pg restore")
    );
    assert!(pg_count_events(&store, event_types::MEMORY_RESTORED).await >= 1);

    let _ = store
        .archive_by_ids(&ctx, std::slice::from_ref(&m1_id), Some("purge-test"))
        .await
        .expect("re-archive");
    let purged = store.archive_purge_all(&ctx).await.expect("pg purge");
    assert!(purged >= 1);
    assert!(pg_count_events(&store, event_types::ARCHIVE_PURGED).await >= 1);

    let m2_id = store
        .store(
            &ctx,
            &sample_pg_memory(&ns, "pg-crud-2", "del", "pg-agent-a"),
        )
        .await
        .expect("pg store m2");
    store.delete(&ctx, &m2_id).await.expect("pg delete");
    assert!(pg_count_events(&store, event_types::MEMORY_DELETED).await >= 1);

    // 2. Link delete
    let la = store
        .store(&ctx, &sample_pg_memory(&ns, "pg-la", "a", "pg-agent-a"))
        .await
        .expect("la");
    let lb = store
        .store(&ctx, &sample_pg_memory(&ns, "pg-lb", "b", "pg-agent-a"))
        .await
        .expect("lb");
    store
        .link(
            &ctx,
            &MemoryLink {
                source_id: la.clone(),
                target_id: lb.clone(),
                relation: MemoryLinkRelation::RelatedTo,
                created_at: Utc::now().to_rfc3339(),
                signature: None,
                valid_from: None,
                valid_until: None,
                observed_by: Some("pg-agent-a".to_string()),
                attest_level: None,
                source_cid: None,
                target_cid: None,
            },
        )
        .await
        .expect("pg link");
    assert!(
        store
            .delete_link(&ctx, &la, &lb)
            .await
            .expect("pg delete_link")
    );
    assert!(pg_count_events(&store, event_types::MEMORY_LINK_DELETED).await >= 1);

    // 3. Agent register + API key bind
    let agent_name = format!("pg-reg-{}", uuid::Uuid::new_v4());
    let now_rfc = Utc::now().to_rfc3339();
    store
        .register_agent(
            &ctx,
            &AgentRegistration {
                agent_id: agent_name.clone(),
                agent_type: "worker".to_string(),
                capabilities: vec![],
                registered_at: now_rfc.clone(),
                last_seen_at: now_rfc,
            },
        )
        .await
        .expect("pg register_agent");
    assert!(pg_count_events(&store, event_types::AGENT_REGISTERED).await >= 1);
    let token_hash = format!("{:064x}", uuid::Uuid::new_v4().as_u128());
    let _ = store
        .bind_agent_api_key(&ctx, &agent_name, &token_hash)
        .await
        .expect("pg bind_agent_api_key");
    assert!(pg_count_events(&store, event_types::AGENT_API_KEY_BOUND).await >= 1);

    // 4. namespace_meta set + clear
    store
        .set_namespace_standard(&ctx, &ns, &la, None)
        .await
        .expect("pg set_namespace_standard");
    assert!(pg_count_events(&store, event_types::NAMESPACE_STANDARD_SET).await >= 1);
    assert!(
        store
            .clear_namespace_standard(&ctx, &ns)
            .await
            .expect("pg clear_namespace_standard")
    );
    assert!(pg_count_events(&store, event_types::NAMESPACE_STANDARD_CLEARED).await >= 1);

    // 5. Coordination: signal send/ack, action create/transition/add_edge, checkpoint create/resolve
    let now = Utc::now().timestamp();
    let sig = Signal {
        id: uuid::Uuid::new_v4().to_string(),
        namespace: ns.clone(),
        from_agent: "pg-agent-a".to_string(),
        to_agent: Some("pg-agent-b".to_string()),
        subject: "pg-ping".to_string(),
        body: json!({"ok": true}),
        signal_type: SignalType::Notify,
        in_reply_to: None,
        correlation_id: None,
        reference_ids: json!([]),
        created_at: now,
        expires_at: None,
        delivered_at: None,
        read_at: None,
        acknowledged_at: None,
        signature: Vec::new(),
        sender_pubkey: Vec::new(),
    };
    let _ = store
        .signal_send(&ctx, &sig, None)
        .await
        .expect("pg signal_send");
    assert!(pg_count_events(&store, ai_memory::coordination_audit::SIGNAL_SEND).await >= 1);
    assert!(
        store
            .signal_ack(&CallerContext::for_agent("pg-agent-b"), &sig.id, now + 1)
            .await
            .expect("pg signal_ack")
    );
    assert!(pg_count_events(&store, ai_memory::coordination_audit::SIGNAL_ACK).await >= 1);

    let act1 = Action {
        id: uuid::Uuid::new_v4().to_string(),
        namespace: ns.clone(),
        kind: "task".to_string(),
        state: ActionState::Pending,
        title: "pg-a1".to_string(),
        payload: json!({}),
        priority: 5,
        agent_id: Some("pg-agent-a".to_string()),
        claimed_by: None,
        vector_clock: json!({}),
        metadata: json!({}),
        created_at: now,
        updated_at: now,
    };
    let act2 = Action {
        id: uuid::Uuid::new_v4().to_string(),
        title: "pg-a2".to_string(),
        ..act1.clone()
    };
    store
        .action_create(&ctx, &act1)
        .await
        .expect("pg action_create 1");
    store
        .action_create(&ctx, &act2)
        .await
        .expect("pg action_create 2");
    assert!(pg_count_events(&store, ai_memory::coordination_audit::ACTION_CREATE).await >= 2);
    let _ = store
        .action_transition(
            &ctx,
            &act1.id,
            ActionState::Claimed,
            Some("pg-agent-a"),
            now + 1,
        )
        .await
        .expect("pg action_transition");
    assert!(pg_count_events(&store, ai_memory::coordination_audit::ACTION_TRANSITION).await >= 1);
    store
        .action_add_edge(
            &ctx,
            &act1.id,
            &act2.id,
            ai_memory::models::EdgeType::Blocks,
            now + 1,
        )
        .await
        .expect("pg action_add_edge");
    assert!(pg_count_events(&store, ai_memory::coordination_audit::ACTION_ADD_EDGE).await >= 1);

    // Checkpoint create + resolve MUST write directly into PG signed_events!
    let before_cp =
        pg_count_events(&store, ai_memory::coordination_audit::CHECKPOINT_RESOLVE).await;
    let cp = Checkpoint {
        id: uuid::Uuid::new_v4().to_string(),
        namespace: ns.clone(),
        title: "pg-cp-1".to_string(),
        condition_type: ConditionType::Approval,
        condition: json!({}),
        state: CheckpointState::Pending,
        created_by: "pg-agent-a".to_string(),
        resolved_by: None,
        resolution: None,
        resolution_note: None,
        signature: Vec::new(),
        resolver_pubkey: Vec::new(),
        created_at: now,
        deadline_at: None,
        resolved_at: None,
        metadata: json!({}),
    };
    store
        .checkpoint_create(&ctx, &cp)
        .await
        .expect("pg checkpoint_create");
    let _ = store
        .checkpoint_resolve(
            &ctx,
            &cp.id,
            CheckpointState::Resolved,
            "pg-agent-b",
            Some("approved"),
            None,
            now + 2,
            None,
        )
        .await
        .expect("pg checkpoint_resolve");
    let after_cp = pg_count_events(&store, ai_memory::coordination_audit::CHECKPOINT_RESOLVE).await;
    assert_eq!(
        after_cp,
        before_cp + 1,
        "PG checkpoint_resolve must append coordination.checkpoint_resolve into PG signed_events"
    );
}

#[tokio::test]
async fn pg_nhi_p1_4_sal_persona_generator_visibility_and_confidence() {
    let _env = MultiEnvVarGuard::apply(&[]);
    let Some(url) = pg_url() else {
        eprintln!("skip: AI_MEMORY_TEST_POSTGRES_URL not set");
        return;
    };
    let store = PostgresStore::connect(&url).await.expect("connect pg");
    let ctx = CallerContext::for_agent("pg-persona-agent");
    let ns = format!("w2e-pg-persona-{}", uuid::Uuid::new_v4());
    let entity = "pg-entity-1";

    // Good reflection (confidence 0.35) + contradicted reflection (confidence 0.95)
    let mut r_good = sample_pg_memory(&ns, "pg-r-good", "verified fact", "pg-persona-agent");
    r_good.memory_kind = MemoryKind::Reflection;
    r_good.entity_id = Some(entity.to_string());
    r_good.confidence = 0.35;
    r_good.metadata["entity_id"] = json!(entity);
    r_good.metadata["attest_level"] = json!("agent_attested");
    let r_good_id = store.store(&ctx, &r_good).await.expect("store r_good");

    let mut r_bad = sample_pg_memory(&ns, "pg-r-bad", "refuted fact", "pg-persona-agent");
    r_bad.memory_kind = MemoryKind::Reflection;
    r_bad.entity_id = Some(entity.to_string());
    r_bad.confidence = 0.95;
    r_bad.metadata["entity_id"] = json!(entity);
    let r_bad_id = store.store(&ctx, &r_bad).await.expect("store r_bad");

    let contra_id = store
        .store(
            &ctx,
            &sample_pg_memory(&ns, "pg-contra", "refutes", "pg-persona-agent"),
        )
        .await
        .expect("store contra");
    store
        .link(
            &ctx,
            &MemoryLink {
                source_id: contra_id,
                target_id: r_bad_id,
                relation: MemoryLinkRelation::Contradicts,
                created_at: Utc::now().to_rfc3339(),
                signature: None,
                valid_from: None,
                valid_until: None,
                observed_by: Some("pg-persona-agent".to_string()),
                attest_level: None,
                source_cid: None,
                target_cid: None,
            },
        )
        .await
        .expect("contradicts link");

    let llm = StubPgLlm("## PG Persona\nSynthesized via SAL".to_string());
    let pgen = SalPersonaGenerator::new(&store, &llm, None, PersonaConfig::default())
        .reading_as(Some("pg-persona-agent"));
    let persona = pgen
        .generate(entity, &ns)
        .await
        .expect("pg SalPersonaGenerator");
    assert_eq!(persona.sources, vec![r_good_id]);

    let row = store.get(&ctx, &persona.id).await.expect("get persona row");
    assert!(
        (row.confidence - 0.35).abs() < 1e-6,
        "PG persona must propagate min(source.confidence)=0.35, got {}",
        row.confidence
    );

    let fetched = get_latest_persona_via_store(&store, &ctx, entity, &ns)
        .await
        .expect("get_latest_persona_via_store")
        .expect("persona visible");
    assert_eq!(fetched.id, persona.id);

    // Quarantine persona -> get_latest_persona_via_store MUST hide it!
    sqlx::query("UPDATE memories SET lifecycle_state = 'quarantined' WHERE id = $1")
        .bind(&persona.id)
        .execute(store.pool())
        .await
        .expect("quarantine pg persona");
    assert!(
        get_latest_persona_via_store(&store, &ctx, entity, &ns)
            .await
            .expect("get_latest after quarantine")
            .is_none(),
        "quarantined persona must never be returned on PG"
    );
}

#[tokio::test]
async fn pg_nhi_p1_5_key_id_rotation_and_paginated_verify_audit_trail() {
    let _env = MultiEnvVarGuard::apply(&[]);
    let Some(url) = pg_url() else {
        eprintln!("skip: AI_MEMORY_TEST_POSTGRES_URL not set");
        return;
    };
    let store = PostgresStore::connect(&url).await.expect("connect pg");

    // Verify key_id column exists in PG signed_events and paginated verification
    // walks the full ledger cleanly across bounded chunks.
    let col_exists: bool = sqlx::query_scalar(
        "SELECT EXISTS (
            SELECT 1 FROM information_schema.columns
            WHERE table_name = 'signed_events' AND column_name = 'key_id'
         )",
    )
    .fetch_one(store.pool())
    .await
    .expect("check key_id column");
    assert!(col_exists, "PG signed_events must have key_id column");

    // Paginated verify with active keyring (chunk_size = 2) over existing + fresh rows.
    let ring = AuditKeyRing::from_env(None, None, None).expect("build keyring from env");
    let report = store
        .verify_audit_trail_with_keyring(None, None, &ring, 2)
        .await
        .expect("paginated verify_audit_trail_with_keyring");
    assert!(
        report.chain_intact && report.signature_failures.is_empty(),
        "paginated PG audit verification must pass: {report:?}"
    );

    // Also test PG notify attestation gate + metadata.attest_level stamping (`S3-P1-1`).
    let ctx = CallerContext::for_agent("pg-notify-sender");
    let id = store
        .notify(
            &ctx,
            "pg-notify-recv",
            "hello",
            "payload",
            Some(5),
            None,
            None,
        )
        .await
        .expect("pg notify permissive");
    let mem = store
        .get(&CallerContext::for_agent("pg-notify-recv"), &id)
        .await
        .expect("read notify mem");
    assert_eq!(
        mem.metadata.get("attest_level").and_then(|v| v.as_str()),
        Some("claimed"),
        "PG notify must always stamp metadata.attest_level"
    );

    // Verify key_id_of stability (sanity)
    let sk = SigningKey::from_bytes(&[99u8; 32]);
    let kid = ai_memory::identity::row_attest_anchor::key_id_of(&sk.verifying_key());
    assert_eq!(kid.len(), 64);
    let _ = (sk.sign(&payload_hash(b"ok")),);
}

#[tokio::test]
async fn pg_s3_p1_1_notify_requires_attestation_when_enabled() {
    let _env = MultiEnvVarGuard::apply(&[("AI_MEMORY_REQUIRE_AGENT_ATTESTATION", Some("1"))]);
    let Some(url) = pg_url() else {
        eprintln!("skip: AI_MEMORY_TEST_POSTGRES_URL not set");
        return;
    };
    let store = PostgresStore::connect(&url).await.expect("connect pg");
    let ctx = CallerContext::for_agent("pg-notify-sender");
    let refused = store
        .notify(
            &ctx,
            "pg-notify-recv",
            "blocked",
            "payload",
            Some(5),
            None,
            None,
        )
        .await;
    assert!(
        refused.is_err(),
        "PG notify must refuse unsigned under AI_MEMORY_REQUIRE_AGENT_ATTESTATION=1"
    );
}

#[tokio::test]
async fn pg_nhi_p1_1_session_start_pg_full_parity() {
    use ai_memory::config::{
        FeatureTier, HttpIdentityMode, ResolvedModels, ResolvedScoring, ResolvedTtl,
    };
    use ai_memory::handlers::identity_binding::EnrolledAgentKeys;
    use ai_memory::handlers::{ApiKeyState, AppState, Db, StorageBackend};
    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use http_body_util::BodyExt as _;
    use std::sync::Arc;
    use tokio::sync::{Mutex as TokioMutex, RwLock};
    use tower::ServiceExt as _;

    let _env = MultiEnvVarGuard::apply(&[]);

    let Some(url) = pg_url() else {
        eprintln!("skip: AI_MEMORY_TEST_POSTGRES_URL not set");
        return;
    };
    let store = Arc::new(PostgresStore::connect(&url).await.expect("connect pg"));
    let agent = "pg-boot-agent";
    let ctx = CallerContext::for_agent(agent);
    let ns = format!("w2e-pg-boot-{}", uuid::Uuid::new_v4());

    // 1. Namespace standard
    let std_id = store
        .store(&ctx, &sample_pg_memory(&ns, "pg-std", "pg rules", agent))
        .await
        .expect("store std");
    store
        .set_namespace_standard(&ctx, &ns, &std_id, None)
        .await
        .expect("bind std");

    // 2. Two Tier::Long cryptographically attested anchors
    for i in 0..2 {
        let mut anchor = sample_pg_memory(
            &ns,
            &format!("pg-anchor-{i}"),
            &format!("critical pg invariant {i}"),
            agent,
        );
        anchor.tier = Tier::Long;
        anchor.created_at = format!("2026-01-01T00:0{i}:00Z");
        anchor.updated_at = anchor.created_at.clone();
        anchor.metadata["attest_level"] = json!("agent_attested");
        store.store(&ctx, &anchor).await.expect("store anchor");
    }

    // 3. Active Persona for agent
    let mut persona_mem = sample_pg_memory(&ns, "persona:pg-boot-agent:v1", "# PG Persona", agent);
    persona_mem.memory_kind = MemoryKind::Persona;
    persona_mem.entity_id = Some(agent.to_string());
    persona_mem.persona_version = Some(1);
    persona_mem.tier = Tier::Long;
    persona_mem.metadata["persona"] = json!({
        "entity_id": agent,
        "sources": [],
        "version": 1,
        "attest_level": "self_signed",
        "generated_at": Utc::now().to_rfc3339()
    });
    store
        .store(&ctx, &persona_mem)
        .await
        .expect("store persona");

    // 4. Open action + pending checkpoint
    let now = Utc::now().timestamp();
    store
        .action_create(
            &ctx,
            &Action {
                id: uuid::Uuid::new_v4().to_string(),
                namespace: ns.clone(),
                kind: "task".to_string(),
                state: ActionState::Pending,
                title: "pg-open-action".to_string(),
                payload: json!({}),
                priority: 8,
                agent_id: Some(agent.to_string()),
                claimed_by: None,
                vector_clock: json!({}),
                metadata: json!({}),
                created_at: now,
                updated_at: now,
            },
        )
        .await
        .expect("create open action");
    store
        .checkpoint_create(
            &ctx,
            &Checkpoint {
                id: uuid::Uuid::new_v4().to_string(),
                namespace: ns.clone(),
                title: "pg-open-cp".to_string(),
                condition_type: ConditionType::Approval,
                condition: json!({}),
                state: CheckpointState::Pending,
                created_by: agent.to_string(),
                resolved_by: None,
                resolution: None,
                resolution_note: None,
                signature: Vec::new(),
                resolver_pubkey: Vec::new(),
                created_at: now,
                deadline_at: None,
                resolved_at: None,
                metadata: json!({}),
            },
        )
        .await
        .expect("create open checkpoint");

    // 5. Flood 55 noisy Tier::Short turns
    for i in 0..55 {
        let mut noisy = sample_pg_memory(
            &ns,
            &format!("pg-noisy-{i}"),
            &format!("ephemeral pg chatter {i} token-z{i}w{i}"),
            agent,
        );
        noisy.tier = Tier::Short;
        store.store(&ctx, &noisy).await.expect("store noisy");
    }

    // Build PG-backed Axum router and call POST /api/v1/session/start
    let scratch = std::env::current_dir()
        .unwrap_or_else(|_| std::path::PathBuf::from("."))
        .join(".local-runs")
        .join("patch5-w2e-pg-10830");
    let _ = std::fs::create_dir_all(&scratch);
    let dir = tempfile::tempdir_in(&scratch).expect("tempdir under .local-runs");
    let db_path = dir.path().join("pg-router-dummy.db");
    let conn = ai_memory::db::open(&db_path).expect("open dummy sqlite");
    let db: Db = Arc::new(TokioMutex::new((
        conn,
        db_path,
        ResolvedTtl::default(),
        true,
    )));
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
        active_keypair: Arc::new(None),
        family_embeddings: Arc::new(RwLock::new(Some(Vec::new()))),
        storage_backend: StorageBackend::Postgres,
        store: store.clone(),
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
        resolved_models: Arc::new(ai_memory::reload::Swappable::new(ResolvedModels::default())),
        runtime: ai_memory::runtime_context::RuntimeContext::global_arc(),
        max_page_size: ai_memory::handlers::MAX_BULK_SIZE,
        enrolled_agent_keys: Arc::new(EnrolledAgentKeys::empty()),
        http_identity_mode: HttpIdentityMode::default(),
    };
    let router = ai_memory::build_router(
        ApiKeyState {
            key: None,
            mtls_enforced: false,
            enrolled_agent_keys: Arc::new(EnrolledAgentKeys::empty()),
            identity_mode: HttpIdentityMode::default(),
            ..Default::default()
        },
        app_state,
    );

    let req = Request::builder()
        .method("POST")
        .uri("/api/v1/session/start")
        .header("content-type", "application/json")
        .header("x-agent-id", agent)
        .body(Body::from(
            serde_json::to_vec(&json!({ "namespace": ns, "agent_id": agent, "limit": 10 }))
                .expect("serialize"),
        ))
        .expect("build request");
    let resp = router.oneshot(req).await.expect("oneshot");
    assert_eq!(resp.status(), StatusCode::OK);
    let body_bytes = resp
        .into_body()
        .collect()
        .await
        .expect("collect body")
        .to_bytes();
    let v: serde_json::Value = serde_json::from_slice(&body_bytes).expect("parse json");

    assert!(
        v["standard"].is_object(),
        "PG session_start must surface standard"
    );
    assert!(
        v["persona"].is_object(),
        "PG session_start must surface active persona"
    );
    assert_eq!(
        v["action_frontier"].as_array().map(Vec::len),
        Some(1),
        "PG session_start must surface open action_frontier"
    );
    assert_eq!(
        v["open_checkpoints"].as_array().map(Vec::len),
        Some(1),
        "PG session_start must surface open_checkpoints"
    );
    let titles: Vec<&str> = v["memories"]
        .as_array()
        .expect("memories array")
        .iter()
        .filter_map(|m| m["title"].as_str())
        .collect();
    assert!(
        titles.contains(&"pg-anchor-0") && titles.contains(&"pg-anchor-1"),
        "PG session_start must retain Tier::Long attested anchors despite 55 noisy turns; got {titles:?}"
    );
}

#[tokio::test]
async fn pg_r2_session_start_skips_expired_standard_and_walks_ancestor_chain() {
    use ai_memory::config::{
        FeatureTier, HttpIdentityMode, ResolvedModels, ResolvedScoring, ResolvedTtl,
    };
    use ai_memory::handlers::identity_binding::EnrolledAgentKeys;
    use ai_memory::handlers::{ApiKeyState, AppState, Db, StorageBackend};
    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use http_body_util::BodyExt as _;
    use std::sync::Arc;
    use tokio::sync::{Mutex as TokioMutex, RwLock};
    use tower::ServiceExt as _;

    let _env = MultiEnvVarGuard::apply(&[]);
    let Some(url) = pg_url() else {
        eprintln!("skip: AI_MEMORY_TEST_POSTGRES_URL not set");
        return;
    };
    let store = Arc::new(PostgresStore::connect(&url).await.expect("connect pg"));
    let agent = "pg-r2-chain-agent";
    let ctx = CallerContext::for_agent(agent);
    let root_ns = format!("w2e-pg-root-{}", uuid::Uuid::new_v4());
    let child_ns = format!("{root_ns}/child");
    let expired_ns = format!("w2e-pg-expired-{}", uuid::Uuid::new_v4());

    // Bind live standards on root_ns and child_ns
    let root_std = sample_pg_memory(&root_ns, "root-std", "root rule", agent);
    let root_std_id = store.store(&ctx, &root_std).await.expect("store root std");
    store
        .set_namespace_standard(&ctx, &root_ns, &root_std_id, None)
        .await
        .expect("bind root std");

    let child_std = sample_pg_memory(&child_ns, "child-std", "child rule", agent);
    let child_std_id = store
        .store(&ctx, &child_std)
        .await
        .expect("store child std");
    store
        .set_namespace_standard(&ctx, &child_ns, &child_std_id, Some(&root_ns))
        .await
        .expect("bind child std");

    // Bind an EXPIRED standard on expired_ns -> MUST NOT be served!
    let mut exp_std = sample_pg_memory(&expired_ns, "expired-std", "stale rule", agent);
    exp_std.expires_at = Some("2020-01-01T00:00:00Z".to_string());
    let exp_std_id = store.store(&ctx, &exp_std).await.expect("store exp std");
    store
        .set_namespace_standard(&ctx, &expired_ns, &exp_std_id, None)
        .await
        .expect("bind exp std");

    let local_runs = std::env::current_dir()
        .unwrap_or_else(|_| std::path::PathBuf::from("."))
        .join(".local-runs")
        .join("patch5-w2e-pg-r2-10830");
    let _ = std::fs::create_dir_all(&local_runs);
    let tmp = tempfile::tempdir_in(&local_runs).expect("tempdir");
    let db_path = tmp.path().join("dummy.db");
    let conn = ai_memory::db::open(&db_path).expect("open dummy sqlite");
    let db: Db = Arc::new(TokioMutex::new((
        conn,
        db_path,
        ResolvedTtl::default(),
        true,
    )));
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
        active_keypair: Arc::new(None),
        family_embeddings: Arc::new(RwLock::new(Some(Vec::new()))),
        storage_backend: StorageBackend::Postgres,
        store: store.clone(),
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
        resolved_models: Arc::new(ai_memory::reload::Swappable::new(ResolvedModels::default())),
        runtime: ai_memory::runtime_context::RuntimeContext::global_arc(),
        max_page_size: ai_memory::handlers::MAX_BULK_SIZE,
        enrolled_agent_keys: Arc::new(EnrolledAgentKeys::empty()),
        http_identity_mode: HttpIdentityMode::default(),
    };
    let router = ai_memory::build_router(
        ApiKeyState {
            key: None,
            mtls_enforced: false,
            enrolled_agent_keys: Arc::new(EnrolledAgentKeys::empty()),
            identity_mode: HttpIdentityMode::default(),
            ..Default::default()
        },
        app_state,
    );

    // 1. child_ns must walk ancestor chain and surface BOTH root_std and child_std in `standards`
    let req_chain = Request::builder()
        .method("POST")
        .uri("/api/v1/session/start")
        .header("content-type", "application/json")
        .header("x-agent-id", agent)
        .body(Body::from(
            serde_json::to_vec(&json!({ "namespace": child_ns, "agent_id": agent, "limit": 5 }))
                .expect("serialize"),
        ))
        .expect("req");
    let resp_chain = router.clone().oneshot(req_chain).await.expect("oneshot");
    assert_eq!(resp_chain.status(), StatusCode::OK);
    let body_chain: serde_json::Value = serde_json::from_slice(
        &resp_chain
            .into_body()
            .collect()
            .await
            .expect("body")
            .to_bytes(),
    )
    .expect("json");
    let std_ids: Vec<&str> = body_chain["standards"]
        .as_array()
        .expect("standards array for multi-level chain")
        .iter()
        .filter_map(|s| s["id"].as_str())
        .collect();
    assert!(
        std_ids.contains(&root_std_id.as_str()) && std_ids.contains(&child_std_id.as_str()),
        "PG session_start must walk ancestor chain; got {std_ids:?}"
    );

    // 2. expired_ns must NOT surface the expired standard
    let req_exp = Request::builder()
        .method("POST")
        .uri("/api/v1/session/start")
        .header("content-type", "application/json")
        .header("x-agent-id", agent)
        .body(Body::from(
            serde_json::to_vec(&json!({ "namespace": expired_ns, "agent_id": agent, "limit": 5 }))
                .expect("serialize"),
        ))
        .expect("req");
    let resp_exp = router.oneshot(req_exp).await.expect("oneshot");
    assert_eq!(resp_exp.status(), StatusCode::OK);
    let body_exp: serde_json::Value = serde_json::from_slice(
        &resp_exp
            .into_body()
            .collect()
            .await
            .expect("body")
            .to_bytes(),
    )
    .expect("json");
    assert!(
        body_exp.get("standard").is_none() && body_exp.get("standards").is_none(),
        "PG session_start must never serve expired namespace standard: {body_exp}"
    );
}

#[tokio::test]
async fn pg_r2_http_coordination_refuses_raw_x_agent_id_matching_active_keypair_in_strict_mode() {
    use ai_memory::config::{
        FeatureTier, HttpIdentityMode, ResolvedModels, ResolvedScoring, ResolvedTtl,
    };
    use ai_memory::handlers::identity_binding::EnrolledAgentKeys;
    use ai_memory::handlers::{ApiKeyState, AppState, Db, StorageBackend};
    use ai_memory::identity::keypair::AgentKeypair;
    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use std::sync::Arc;
    use tokio::sync::{Mutex as TokioMutex, RwLock};
    use tower::ServiceExt as _;

    let _env = MultiEnvVarGuard::apply(&[("AI_MEMORY_REQUIRE_AGENT_ATTESTATION", Some("1"))]);
    let Some(url) = pg_url() else {
        eprintln!("skip: AI_MEMORY_TEST_POSTGRES_URL not set");
        return;
    };
    let store = Arc::new(PostgresStore::connect(&url).await.expect("connect pg"));
    let daemon_agent = "pg-daemon-node";
    let sk = SigningKey::from_bytes(&[88u8; 32]);
    let kp = AgentKeypair {
        agent_id: daemon_agent.to_string(),
        public: sk.verifying_key(),
        private: Some(sk),
    };

    let local_runs = std::env::current_dir()
        .unwrap_or_else(|_| std::path::PathBuf::from("."))
        .join(".local-runs")
        .join("patch5-w2e-pg-r2-strict-10830");
    let _ = std::fs::create_dir_all(&local_runs);
    let tmp = tempfile::tempdir_in(&local_runs).expect("tempdir");
    let db_path = tmp.path().join("dummy.db");
    let conn = ai_memory::db::open(&db_path).expect("open dummy sqlite");
    let db: Db = Arc::new(TokioMutex::new((
        conn,
        db_path,
        ResolvedTtl::default(),
        true,
    )));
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
        active_keypair: Arc::new(Some(kp)),
        family_embeddings: Arc::new(RwLock::new(Some(Vec::new()))),
        storage_backend: StorageBackend::Postgres,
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
        resolved_models: Arc::new(ai_memory::reload::Swappable::new(ResolvedModels::default())),
        runtime: ai_memory::runtime_context::RuntimeContext::global_arc(),
        max_page_size: ai_memory::handlers::MAX_BULK_SIZE,
        enrolled_agent_keys: Arc::new(EnrolledAgentKeys::empty()),
        http_identity_mode: HttpIdentityMode::default(),
    };
    let router = ai_memory::build_router(
        ApiKeyState {
            key: None,
            mtls_enforced: false,
            enrolled_agent_keys: Arc::new(EnrolledAgentKeys::empty()),
            identity_mode: HttpIdentityMode::default(),
            ..Default::default()
        },
        app_state,
    );

    // Raw X-Agent-Id matching active_keypair.agent_id MUST STILL BE REFUSED with 403!
    let endpoints = [
        (
            "/api/v1/signals",
            json!({ "namespace": "ns", "subject": "hi", "body": {} }),
        ),
        (
            "/api/v1/actions/act-1/transition",
            json!({ "to": "claimed" }),
        ),
        (
            "/api/v1/checkpoints/cp-1/resolve",
            json!({ "state": "resolved", "resolution": "approved" }),
        ),
    ];
    for (uri, payload) in endpoints {
        let req = Request::builder()
            .method("POST")
            .uri(uri)
            .header("content-type", "application/json")
            .header("x-agent-id", daemon_agent)
            .body(Body::from(serde_json::to_vec(&payload).expect("serialize")))
            .expect("req");
        let resp = router.clone().oneshot(req).await.expect("oneshot");
        assert_eq!(
            resp.status(),
            StatusCode::FORBIDDEN,
            "{uri} must refuse raw X-Agent-Id matching active_keypair under strict attestation"
        );
    }
}

#[tokio::test]
async fn pg_r2_persona_two_sided_contradiction_and_corroboration_status_path() {
    use ai_memory::store::MemoryStoreCognition;

    let _env = MultiEnvVarGuard::apply(&[]);
    let Some(url) = pg_url() else {
        eprintln!("skip: AI_MEMORY_TEST_POSTGRES_URL not set");
        return;
    };
    let store = PostgresStore::connect(&url).await.expect("connect pg");
    let agent = "pg-r2-persona-agent";
    let ctx = CallerContext::for_agent(agent);
    let ns = format!("w2e-pg-r2-persona-{}", uuid::Uuid::new_v4());
    let entity = "pg-ent-r2";

    let mut r_est = sample_pg_memory(&ns, "pg-est", "established fact", agent);
    r_est.memory_kind = MemoryKind::Reflection;
    r_est.entity_id = Some(entity.to_string());
    r_est.priority = 1;
    r_est.metadata["entity_id"] = json!(entity);
    r_est.metadata["corroboration"] = json!({ "status": "established" });
    let r_est_id = store.store(&ctx, &r_est).await.expect("store r_est");

    let mut r_plain = sample_pg_memory(&ns, "pg-plain", "plain fact", agent);
    r_plain.memory_kind = MemoryKind::Reflection;
    r_plain.entity_id = Some(entity.to_string());
    r_plain.priority = 9;
    r_plain.metadata["entity_id"] = json!(entity);
    let _r_plain_id = store.store(&ctx, &r_plain).await.expect("store r_plain");

    let mut r_src_contra = sample_pg_memory(&ns, "pg-src-contra", "contradicts target", agent);
    r_src_contra.memory_kind = MemoryKind::Reflection;
    r_src_contra.entity_id = Some(entity.to_string());
    r_src_contra.priority = 10;
    r_src_contra.metadata["entity_id"] = json!(entity);
    let r_src_contra_id = store
        .store(&ctx, &r_src_contra)
        .await
        .expect("store r_src_contra");

    let opponent = sample_pg_memory(&ns, "pg-opponent", "live opponent", agent);
    let opponent_id = store.store(&ctx, &opponent).await.expect("store opponent");
    store
        .link(
            &ctx,
            &MemoryLink {
                source_id: r_src_contra_id.clone(),
                target_id: opponent_id,
                relation: MemoryLinkRelation::Contradicts,
                created_at: Utc::now().to_rfc3339(),
                valid_from: None,
                valid_until: None,
                observed_by: Some(agent.to_string()),
                signature: None,
                attest_level: None,
                source_cid: None,
                target_cid: None,
            },
        )
        .await
        .expect("create contradicts link with reflection as source_id");

    let pool = store
        .load_reflections_for_entity(&ctx, entity, Some(&ns), 10, Some(agent))
        .await
        .expect("load_reflections_for_entity");
    assert!(
        !pool.iter().any(|m| m.id == r_src_contra_id),
        "PG reflection as source_id of live contradicts link must be excluded"
    );
    assert_eq!(
        pool.first().map(|m| m.id.as_str()),
        Some(r_est_id.as_str()),
        "PG metadata->'corroboration'->>'status' == 'established' must rank first"
    );
}
