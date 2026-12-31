// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! v1.1.0 Wave 1B-1 live PostgreSQL 19 parity tests for `#10839`, `#10840`, and `#10843`.

#![cfg(feature = "sal-postgres")]

use ai_memory::corroboration::{
    CorroborateInput, CorroborationStatus, ResolvedCorroborationConfig,
};
use ai_memory::models::{
    ConfidenceSource, LifecycleState, Memory, MemoryKind, MemoryLink, MemoryLinkRelation, Tier,
};
use ai_memory::store::postgres::PostgresStore;
use ai_memory::store::{
    CallerContext, MemoryStoreArchivePortability, MemoryStoreBatchEmbed, MemoryStoreCore,
    MemoryStoreIntrospectionKg, StoreError,
};
use serde_json::json;

fn postgres_url() -> Option<String> {
    std::env::var("AI_MEMORY_TEST_POSTGRES_URL").ok()
}

fn pg_mem(
    id: &str,
    ns: &str,
    title: &str,
    content: &str,
    created_at: &str,
    meta: serde_json::Value,
) -> Memory {
    Memory {
        id: id.to_string(),
        tier: Tier::Long,
        namespace: ns.to_string(),
        title: title.to_string(),
        content: content.to_string(),
        tags: vec!["w1b1-pg".to_string()],
        priority: 5,
        confidence: 0.9,
        source: "pg-parity".to_string(),
        access_count: 0,
        created_at: created_at.to_string(),
        updated_at: created_at.to_string(),
        last_accessed_at: None,
        expires_at: None,
        metadata: meta,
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

fn mk_link(source_id: &str, target_id: &str, relation: MemoryLinkRelation) -> MemoryLink {
    MemoryLink {
        source_id: source_id.to_string(),
        target_id: target_id.to_string(),
        relation,
        created_at: chrono::Utc::now().to_rfc3339(),
        signature: None,
        observed_by: None,
        valid_from: None,
        valid_until: None,
        attest_level: None,
        source_cid: None,
        target_cid: None,
    }
}

#[tokio::test]
async fn pg_10839_batched_corrections_auto_close_and_retracted_recall() {
    let Some(url) = postgres_url() else {
        eprintln!("skip: AI_MEMORY_TEST_POSTGRES_URL not set");
        return;
    };
    let store = PostgresStore::connect(&url).await.expect("connect pg");
    let unique = uuid::Uuid::new_v4();
    let ns = format!("w1b1-pg-10839-{unique}");
    let alice = CallerContext::for_agent("ai:alice");
    let bob = CallerContext::for_agent("ai:bob");

    let stale_id = format!("pg-stale-{unique}");
    let corr_id = format!("pg-corr-{unique}");
    let dissent_id = format!("pg-dissent-{unique}");
    let priv_id = format!("pg-priv-{unique}");

    let stale = pg_mem(
        &stale_id,
        &ns,
        "Legacy aurora gateway",
        "Primary aurora gateway port 5432 in production",
        "2026-01-01T00:00:00Z",
        json!({"agent_id": "ai:alice", "scope": "collective"}),
    );
    let corr = pg_mem(
        &corr_id,
        &ns,
        "Corrected port 5445",
        "Gateway migrated to 5445",
        "2026-01-02T00:00:00Z",
        json!({"agent_id": "ai:alice", "scope": "collective"}),
    );
    let dissent = pg_mem(
        &dissent_id,
        &ns,
        "Staging dissent 5446",
        "Staging uses 5446",
        "2026-01-03T00:00:00Z",
        json!({"agent_id": "ai:alice", "scope": "collective"}),
    );
    let priv_corr = pg_mem(
        &priv_id,
        &ns,
        "Bob private correction",
        "Bob secret note",
        "2026-01-04T00:00:00Z",
        json!({"agent_id": "ai:bob", "scope": "private"}),
    );
    store.store(&alice, &stale).await.expect("store stale");
    store.store(&alice, &corr).await.expect("store corr");
    store.store(&alice, &dissent).await.expect("store dissent");
    store
        .store(&bob, &priv_corr)
        .await
        .expect("store priv_corr");

    store
        .link(
            &alice,
            &mk_link(&corr_id, &stale_id, MemoryLinkRelation::Supersedes),
        )
        .await
        .expect("link supersedes");
    store
        .link(
            &alice,
            &mk_link(&dissent_id, &stale_id, MemoryLinkRelation::Contradicts),
        )
        .await
        .expect("link contradicts");
    let admin = CallerContext::for_admin("ai:admin");
    store
        .link(
            &admin,
            &mk_link(&priv_id, &stale_id, MemoryLinkRelation::Supersedes),
        )
        .await
        .expect("link private supersedes");

    // Single batched PG query: alice sees corr + dissent, NOT bob's private correction.
    let anns = store
        .batch_recall_correction_annotations(&alice, &[stale_id.as_str()], Some(&ns), None)
        .await
        .expect("batch annotations pg");
    let entry = anns.get(&stale_id).expect("annotations for stale");
    assert_eq!(
        entry.superseded_by.len(),
        1,
        "private bob row must not leak"
    );
    assert_eq!(entry.superseded_by[0].id, corr_id);
    assert_eq!(entry.contradicted_by.len(), 1);
    assert_eq!(entry.contradicted_by[0].id, dissent_id);

    // Unauthorized bob refused close_superseded_memory.
    let unauth = store
        .close_superseded_memory(&bob, &stale_id, "2026-01-05T00:00:00Z")
        .await;
    assert!(
        unauth.is_err(),
        "non-owner bob must be refused close_superseded_memory"
    );

    // Authorized alice closes stale claim.
    let closed = store
        .close_superseded_memory(&alice, &stale_id, "2026-01-05T00:00:00Z")
        .await
        .expect("alice close ok");
    assert!(closed);

    let retracted = store
        .recall_retracted_or_superseded(&alice, "aurora gateway 5432", Some(&ns), 10, None)
        .await
        .expect("retracted recall pg");
    assert!(
        retracted.iter().any(|(m, _)| m.id == stale_id),
        "PG retracted_only recall must return closed superseded claim"
    );
}

#[tokio::test]
async fn pg_10840_corroboration_source_uri_dedup_parity() {
    let Some(url) = postgres_url() else {
        eprintln!("skip: AI_MEMORY_TEST_POSTGRES_URL not set");
        return;
    };
    let store = PostgresStore::connect(&url).await.expect("connect pg");
    let unique = uuid::Uuid::new_v4();
    let ns = format!("w1b1-pg-10840-{unique}");
    let author = CallerContext::for_agent("ai:author");
    let policy = ResolvedCorroborationConfig::default();

    let claim_id = format!("pg-corrob-{unique}");
    let mut claim = pg_mem(
        &claim_id,
        &ns,
        "PG corroboration claim",
        "Deployment freezes Thursday",
        "2026-01-01T00:00:00Z",
        json!({"agent_id": "ai:author", "scope": "collective"}),
    );
    claim.source_uri = Some("https://docs.example.com/pg-freeze/".to_string());
    store.store(&author, &claim).await.expect("store claim");
    // CV-B1 / M-13: enroll operator-signed model attestations so distinct
    // model-family corroborators earn non-zero weight under anti-echo rules.
    let now_enroll = chrono::Utc::now().to_rfc3339();
    for (agent, provider, model_ref, family) in [
        ("ai:author", "anthropic", "claude-sonnet-4", "claude"),
        ("ai:pg-bot-1", "anthropic", "claude-sonnet-4", "claude"),
        ("ai:pg-bot-2", "anthropic", "claude-sonnet-4", "claude"),
        ("ai:pg-bot-3", "anthropic", "claude-sonnet-4", "claude"),
        ("ai:pg-bot-4", "openai", "gpt-5", "gpt"),
        ("ai:pg-bot-5", "google", "gemini-2.5-pro", "gemini"),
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
        .bind(family)
        .bind(agent)
        .bind(format!("sig-{agent}").into_bytes())
        .bind(&now_enroll)
        .execute(store.pool())
        .await
        .expect("enroll pg model attestation");
    }

    for (bot, uri) in [
        (
            "ai:pg-bot-1",
            "https://docs.example.com/pg-freeze?utm_source=ci#top",
        ),
        ("ai:pg-bot-2", "https://DOCS.EXAMPLE.COM/pg-freeze/"),
        ("ai:pg-bot-3", "https://docs.example.com/pg-freeze#sec1"),
    ] {
        let ctx = CallerContext::for_agent(bot);
        let input = CorroborateInput {
            memory_id: claim_id.clone(),
            writer_id: bot.to_string(),
            model_family: Some("claude".to_string()),
            evidence: Some(format!("source_uri: {uri}")),
            source_memory_id: None,
            operator_endorsed: false,
        };
        let out = store
            .corroborate_memory(&ctx, &input, policy)
            .await
            .expect("pg dup corrob");
        let last = out.record.corroborations.last().expect("entry");
        assert!(
            last.duplicate_source,
            "PG bot {bot} must be duplicate_source"
        );
        assert!(last.weight.abs() < f64::EPSILON);
        assert_eq!(out.status, CorroborationStatus::Asserted);
    }

    let ctx4 = CallerContext::for_agent("ai:pg-bot-4");
    let input4 = CorroborateInput {
        memory_id: claim_id.clone(),
        writer_id: "ai:pg-bot-4".to_string(),
        model_family: Some("gpt".to_string()),
        evidence: Some("source_uri: https://independent.example.org/pg-report-1".to_string()),
        source_memory_id: None,
        operator_endorsed: false,
    };
    let out4 = store
        .corroborate_memory(&ctx4, &input4, policy)
        .await
        .expect("pg ind1");
    let last4 = out4.record.corroborations.last().expect("entry4");
    assert!(!last4.duplicate_source);
    assert!(last4.weight > 0.0);

    let ctx5 = CallerContext::for_agent("ai:pg-bot-5");
    let input5 = CorroborateInput {
        memory_id: claim_id.clone(),
        writer_id: "ai:pg-bot-5".to_string(),
        model_family: Some("gemini".to_string()),
        evidence: Some("source_uri: https://audit.example.net/pg-report-2".to_string()),
        source_memory_id: None,
        operator_endorsed: false,
    };
    let out5 = store
        .corroborate_memory(&ctx5, &input5, policy)
        .await
        .expect("pg ind2");
    let last5 = out5.record.corroborations.last().expect("entry5");
    assert!(!last5.duplicate_source);
    assert!(last5.weight > 0.0);
    assert_eq!(out5.record.distinct_source_digests.len(), 3);
    assert!(out5.status.is_corroborated_or_higher());
}

#[tokio::test]
async fn pg_10843_forward_timestamp_refusal_parity() {
    let Some(url) = postgres_url() else {
        eprintln!("skip: AI_MEMORY_TEST_POSTGRES_URL not set");
        return;
    };
    let store = PostgresStore::connect(&url).await.expect("connect pg");
    let unique = uuid::Uuid::new_v4();
    let ns = format!("w1b1-pg-10843-{unique}");
    let ctx = CallerContext::for_agent("ai:alice");

    let old_id = format!("pg-old-{unique}");
    let new_id = format!("pg-new-{unique}");
    store
        .store(
            &ctx,
            &pg_mem(
                &old_id,
                &ns,
                "Old node",
                "Older memory",
                "2026-01-01T00:00:00Z",
                json!({"agent_id": "ai:alice", "scope": "collective"}),
            ),
        )
        .await
        .expect("store old");
    store
        .store(
            &ctx,
            &pg_mem(
                &new_id,
                &ns,
                "New node",
                "Newer memory",
                "2026-05-01T00:00:00Z",
                json!({"agent_id": "ai:alice", "scope": "collective"}),
            ),
        )
        .await
        .expect("store new");

    let prev = ai_memory::config::lineage_dag_enabled();
    ai_memory::config::set_lineage_dag(true);
    let err = store
        .link(
            &ctx,
            &mk_link(&old_id, &new_id, MemoryLinkRelation::DerivedFrom),
        )
        .await
        .expect_err("PG Pass-0 older->newer derived_from must be refused");
    ai_memory::config::set_lineage_dag(prev);

    assert!(
        matches!(err, StoreError::LinkRefused { .. }),
        "expected LinkRefused, got: {err:?}"
    );
    let msg = err.to_string();
    assert!(
        msg.contains(ai_memory::storage::LINK_FORWARD_TIMESTAMP_ERR_PREFIX),
        "expected LINK_FORWARD_TIMESTAMP_ERR_PREFIX, got: {msg}"
    );
    assert!(
        msg.contains("--derived_from-->"),
        "expected actual relation --derived_from-->, got: {msg}"
    );

    // #10843 Item #2 PG parity — under append-only mode, `store.delete` archives
    // the row into `archived_memories` rather than hard-deleting it.
    let del_id = format!("pg-append-del-{unique}");
    store
        .store(
            &ctx,
            &pg_mem(
                &del_id,
                &ns,
                "Append-only PG delete target",
                "Should archive under AI_MEMORY_APPEND_ONLY",
                "2026-01-01T00:00:00Z",
                json!({"agent_id": "ai:alice", "scope": "collective"}),
            ),
        )
        .await
        .expect("store del_id");
    let prev_ao = ai_memory::config::append_only_enabled();
    ai_memory::config::set_append_only(true);
    let del_res = store.delete(&ctx, &del_id).await;
    ai_memory::config::set_append_only(prev_ao);
    del_res.expect("PG append-only delete ok");
    assert!(
        store.get(&ctx, &del_id).await.is_err(),
        "deleted row must be removed from live table"
    );
    let archived = store
        .list_archived(Some(&ns), 50, 0)
        .await
        .expect("list_archived pg");
    assert!(
        archived
            .iter()
            .any(|a| a.get("id").and_then(|v| v.as_str()) == Some(del_id.as_str())),
        "PG append-only delete must preserve row in archived_memories"
    );
}
