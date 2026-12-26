// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Live-PG coverage tests for `ai_memory_store_postgres::postgres::corroboration`:
//! - `MemoryNotFound` on missing id and private-scope visibility oracle protection
//! - `MemoryNotCorroboratable` on quarantined/tombstoned lifecycle state
//! - `SourceMemoryNotFound` on missing and private `source_memory_id`
//! - `model_attestations` lookup for author + writer, `agent_pubkey_history` & `_agents`
//!   pubkey resolution (`resolve_agent_pubkey_hashes_pg` + `extend_unique_hashes_pg`)
//! - Shared-pubkey Sybil `SelfCorroboration` rejection, duplicate corroborator rejection
//! - Unresolved `contradicts` link check
//! - Happy-path promotion + `related_to` link creation + `memory.corroborated` signed event
//! - Record-stop gate refusal

use crate::pg_barrier::ScratchDb;
use ai_memory::identity::keypair::generate;
use ai_memory::models::{
    AgentRegistration, LifecycleState, Memory, MemoryKind, MemoryLinkRelation, Tier,
};
use ai_memory::store::postgres::PostgresStore;
use ai_memory::store::sal_signals::{
    CorroborateInput, CorroborationError, ResolvedCorroborationConfig,
};
use ai_memory::store::{
    CallerContext, MemoryStoreBatchEmbed, MemoryStoreCore, MemoryStoreIdentity,
    prove_possession_via_store,
};
use serde_json::json;

const PG_URL_ENV: &str = "AI_MEMORY_TEST_POSTGRES_URL";

fn pg_url() -> Option<String> {
    match std::env::var(PG_URL_ENV) {
        Ok(u) if !u.trim().is_empty() => Some(u),
        _ => {
            eprintln!("SKIP pg_corroboration_cov_10832: {PG_URL_ENV} unset");
            None
        }
    }
}

fn make_mem(id: &str, ns: &str, author: &str, scope: Option<&str>) -> Memory {
    let now = chrono::Utc::now().to_rfc3339();
    let mut meta = json!({ "agent_id": author });
    if let Some(s) = scope {
        meta["scope"] = json!(s);
    }
    Memory {
        id: id.to_string(),
        tier: Tier::Mid,
        namespace: ns.to_string(),
        title: format!("corr-{id}"),
        content: format!("content-{id}"),
        memory_kind: MemoryKind::Observation,
        created_at: now.clone(),
        updated_at: now,
        metadata: meta,
        ..Memory::default()
    }
}

async fn register_and_bind(
    store: &PostgresStore,
    agent: &str,
    kp: &ai_memory::identity::keypair::AgentKeypair,
) {
    let ctx = CallerContext::for_agent(agent.to_string());
    let now = chrono::Utc::now().to_rfc3339();
    store
        .register_agent(
            &ctx,
            &AgentRegistration {
                agent_id: agent.to_string(),
                agent_type: "ai:corr-cov".to_string(),
                capabilities: Vec::new(),
                registered_at: now.clone(),
                last_seen_at: now,
            },
        )
        .await
        .expect("register agent");
    let proof = prove_possession_via_store(
        store,
        &ctx,
        agent,
        kp.private.as_ref().expect("private key"),
    )
    .await
    .expect("prove possession");
    store
        .bind_agent_pubkey(&ctx, agent, &kp.public_base64(), proof)
        .await
        .expect("bind pubkey");
}

#[tokio::test]
async fn pg_corroboration_covers_all_validation_security_and_happy_paths() {
    let Some(url) = pg_url() else {
        return;
    };
    let scratch = ScratchDb::create(&url, "pg_corr_10832")
        .await
        .expect("create scratch db");
    let store = PostgresStore::connect(&scratch.url())
        .await
        .expect("connect pg");
    let pool = store.pool().clone();

    let author = "ai:corr-author";
    let sybil = "ai:corr-sybil";
    let peer_a = "ai:corr-peer-a";
    let peer_b = "ai:corr-peer-b";

    let kp_author = generate(author).expect("gen author");
    let kp_peer_a = generate(peer_a).expect("gen peer_a");
    let kp_peer_b = generate(peer_b).expect("gen peer_b");

    register_and_bind(&store, author, &kp_author).await;
    // Sybil shares the exact same Ed25519 pubkey as author.
    register_and_bind(&store, sybil, &kp_author).await;
    register_and_bind(&store, peer_a, &kp_peer_a).await;
    register_and_bind(&store, peer_b, &kp_peer_b).await;

    // Seed per-agent `model_attestations` rows for author and peer_a/peer_b.
    let now_dt = chrono::Utc::now();
    let now_str = now_dt.to_rfc3339();
    for (idx, (agent, family)) in [(author, "claude"), (peer_a, "gemini"), (peer_b, "gpt")]
        .into_iter()
        .enumerate()
    {
        sqlx::query(
            "INSERT INTO model_attestations \
                (id, provider, model_ref, model_family, attest_level, agent_id, created_at) \
             VALUES ($1, 'test', $2, $3, 'loader_observed', $4, $5)",
        )
        .bind(format!("ma-corr-{idx}"))
        .bind(format!("{family}-1"))
        .bind(family)
        .bind(agent)
        .bind(&now_str)
        .execute(&pool)
        .await
        .expect("seed model_attestations");
    }

    let author_ctx = CallerContext::for_agent(author.to_string());
    let peer_a_ctx = CallerContext::for_agent(peer_a.to_string());
    let policy = ResolvedCorroborationConfig {
        require_corroboration: 2,
        ..ResolvedCorroborationConfig::default()
    };

    // 1. Missing memory -> MemoryNotFound.
    let err = store
        .corroborate_memory(
            &peer_a_ctx,
            &CorroborateInput {
                memory_id: "no-such-memory".to_string(),
                writer_id: peer_a.to_string(),
                model_family: None,
                evidence: Some("confirmed".to_string()),
                source_memory_id: None,
                operator_endorsed: false,
            },
            policy,
        )
        .await
        .expect_err("missing memory");
    assert_eq!(err, CorroborationError::MemoryNotFound);

    // 2. Private memory owned by author is invisible to peer_a -> MemoryNotFound.
    let priv_mem = make_mem("corr-private", "team/corr", author, Some("private"));
    store
        .store(&author_ctx, &priv_mem)
        .await
        .expect("store private");
    let err_priv = store
        .corroborate_memory(
            &peer_a_ctx,
            &CorroborateInput {
                memory_id: priv_mem.id.clone(),
                writer_id: peer_a.to_string(),
                model_family: None,
                evidence: None,
                source_memory_id: None,
                operator_endorsed: false,
            },
            policy,
        )
        .await
        .expect_err("private memory hidden");
    assert_eq!(err_priv, CorroborationError::MemoryNotFound);

    // 3. Quarantined memory -> MemoryNotCorroboratable.
    let mut quar_mem = make_mem("corr-quar", "team/corr", author, Some("shared"));
    quar_mem.lifecycle_state = LifecycleState::Quarantined;
    store
        .store(&author_ctx, &quar_mem)
        .await
        .expect("store quarantined");
    let err_quar = store
        .corroborate_memory(
            &peer_a_ctx,
            &CorroborateInput {
                memory_id: quar_mem.id.clone(),
                writer_id: peer_a.to_string(),
                model_family: None,
                evidence: None,
                source_memory_id: None,
                operator_endorsed: false,
            },
            policy,
        )
        .await
        .expect_err("quarantined not corroboratable");
    assert!(matches!(
        err_quar,
        CorroborationError::MemoryNotCorroboratable { .. }
    ));

    // 4. Shared target memory + missing/private source_memory_id -> SourceMemoryNotFound.
    let mut target = make_mem("corr-target", "team/corr", author, Some("shared"));
    target.metadata["consolidated_from_agents"] = json!([author]);
    store
        .store(&author_ctx, &target)
        .await
        .expect("store target");

    let err_src_missing = store
        .corroborate_memory(
            &peer_a_ctx,
            &CorroborateInput {
                memory_id: target.id.clone(),
                writer_id: peer_a.to_string(),
                model_family: None,
                evidence: None,
                source_memory_id: Some("missing-src".to_string()),
                operator_endorsed: false,
            },
            policy,
        )
        .await
        .expect_err("missing source");
    assert_eq!(err_src_missing, CorroborationError::SourceMemoryNotFound);

    let err_src_priv = store
        .corroborate_memory(
            &peer_a_ctx,
            &CorroborateInput {
                memory_id: target.id.clone(),
                writer_id: peer_a.to_string(),
                model_family: None,
                evidence: None,
                source_memory_id: Some(priv_mem.id.clone()),
                operator_endorsed: false,
            },
            policy,
        )
        .await
        .expect_err("private source hidden");
    assert_eq!(err_src_priv, CorroborationError::SourceMemoryNotFound);

    // 5. Sybil sharing author's Ed25519 pubkey -> SelfCorroboration!
    let sybil_ctx = CallerContext::for_agent(sybil.to_string());
    let err_sybil = store
        .corroborate_memory(
            &sybil_ctx,
            &CorroborateInput {
                memory_id: target.id.clone(),
                writer_id: sybil.to_string(),
                model_family: None,
                evidence: Some("sybil attempt".to_string()),
                source_memory_id: None,
                operator_endorsed: false,
            },
            policy,
        )
        .await
        .expect_err("shared pubkey sybil rejected");
    assert_eq!(err_sybil, CorroborationError::SelfCorroboration);

    // 6. Happy path: peer_a corroborates with a shared source_memory_id -> promotes & inserts related_to link!
    let src_ok = make_mem("corr-src-ok", "team/corr", peer_a, Some("shared"));
    store
        .store(&peer_a_ctx, &src_ok)
        .await
        .expect("store src_ok");

    let outcome = store
        .corroborate_memory(
            &peer_a_ctx,
            &CorroborateInput {
                memory_id: target.id.clone(),
                writer_id: peer_a.to_string(),
                model_family: Some("gemini".to_string()),
                evidence: Some("independently verified".to_string()),
                source_memory_id: Some(src_ok.id.clone()),
                operator_endorsed: false,
            },
            policy,
        )
        .await
        .expect("happy path corroborate");
    assert!(outcome.promoted, "expected promotion: {outcome:?}");

    // Verify related_to link and memory.corroborated signed event were persisted.
    let link_count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM memory_links \
         WHERE source_id = $1 AND target_id = $2 AND relation = $3",
    )
    .bind(&src_ok.id)
    .bind(&target.id)
    .bind(MemoryLinkRelation::RelatedTo.as_str())
    .fetch_one(&pool)
    .await
    .expect("count link");
    assert_eq!(link_count, 1);

    let ev_count: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM signed_events WHERE event_type = $1")
            .bind(ai_memory::signed_events::event_types::MEMORY_CORROBORATED)
            .fetch_one(&pool)
            .await
            .expect("count signed event");
    assert!(ev_count >= 1);

    // 7. Duplicate corroboration by peer_a -> DuplicateCorroboration!
    let err_dup = store
        .corroborate_memory(
            &peer_a_ctx,
            &CorroborateInput {
                memory_id: target.id.clone(),
                writer_id: peer_a.to_string(),
                model_family: None,
                evidence: Some("second try".to_string()),
                source_memory_id: None,
                operator_endorsed: false,
            },
            policy,
        )
        .await
        .expect_err("duplicate rejected");
    assert_eq!(err_dup, CorroborationError::DuplicateCorroboration);

    // 8. Second distinct writer (peer_b) exercises prior_writer_pubkeys resolution + unresolved contradicts check.
    let contra_mem = make_mem("corr-contra", "team/corr", peer_b, Some("shared"));
    let peer_b_ctx = CallerContext::for_agent(peer_b.to_string());
    store
        .store(&peer_b_ctx, &contra_mem)
        .await
        .expect("store contra");
    sqlx::query(
        "INSERT INTO memory_links (source_id, target_id, relation, created_at, observed_by, attest_level) \
         VALUES ($1, $2, 'contradicts', $3, $4, 'unsigned')",
    )
    .bind(&contra_mem.id)
    .bind(&target.id)
    .bind(now_dt)
    .bind(peer_b)
    .execute(&pool)
    .await
    .expect("seed contradicts link");

    let out_b = store
        .corroborate_memory(
            &peer_b_ctx,
            &CorroborateInput {
                memory_id: target.id.clone(),
                writer_id: peer_b.to_string(),
                model_family: None,
                evidence: Some("peer b confirms".to_string()),
                source_memory_id: None,
                operator_endorsed: false,
            },
            policy,
        )
        .await
        .expect("peer b corroborate ok");
    assert_eq!(out_b.memory_id, target.id);

    // 9. Record-stop gate refuses corroboration on PG.
    let admin_ctx = CallerContext::for_admin_checked("ai:corr-admin".to_string(), true);
    store
        .record_stop(
            &admin_ctx,
            true,
            "ai:corr-admin",
            ai_memory::storage::record_stop::SCOPE_RECORD_PLANE,
        )
        .await
        .expect("engage record stop");
    let err_stop = store
        .corroborate_memory(
            &peer_b_ctx,
            &CorroborateInput {
                memory_id: target.id.clone(),
                writer_id: peer_b.to_string(),
                model_family: None,
                evidence: None,
                source_memory_id: None,
                operator_endorsed: false,
            },
            policy,
        )
        .await
        .expect_err("record stop must refuse");
    assert!(matches!(err_stop, CorroborationError::RecordStopped { .. }));

    pool.close().await;
    drop(store);
    drop(scratch);
}
