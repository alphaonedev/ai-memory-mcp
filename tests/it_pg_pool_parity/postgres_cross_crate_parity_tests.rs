// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Relocated `ai-memory-store-postgres` cross-crate parity tests (#10749 Phase 3C).
//!
//! Exercises `PostgresStore` together with `storage::migrations`, `storage`,
//! `mcp::error_text`, `confidence`, and `embeddings`.

#![cfg(feature = "sal-postgres")]

use ai_memory::models::{AgentRegistration, ConfidenceSource, Memory, Tier};
use ai_memory::store::postgres::{PostgresStore, current_schema_version_for_test};
use ai_memory::store::{
    CallerContext, MemoryStoreBatchEmbed, MemoryStoreCore, MemoryStoreIdentity,
    MemoryStoreIntrospectionKg, StoreError,
};

fn postgres_url() -> Option<String> {
    std::env::var("AI_MEMORY_TEST_POSTGRES_URL").ok()
}

fn sample_memory(id: &str, ns: &str, title: &str, content: &str) -> Memory {
    let now = chrono::Utc::now().to_rfc3339();
    Memory {
        id: id.to_string(),
        tier: Tier::Mid,
        namespace: ns.to_string(),
        title: title.to_string(),
        content: content.to_string(),
        tags: vec!["test".to_string()],
        priority: 5,
        confidence: 1.0,
        source: "sal-integration".to_string(),
        access_count: 0,
        created_at: now.clone(),
        updated_at: now,
        last_accessed_at: None,
        expires_at: None,
        metadata: serde_json::json!({"agent_id":"ai:sal-test"}),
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
        lifecycle_state: ai_memory::models::LifecycleState::Open,
        cid: None,
        valid_from: None,
        valid_until: None,
        authority_origin: ai_memory::models::AuthorityOrigin::default(),
        falsifiers: Vec::new(),
    }
}

#[test]
fn current_schema_version_matches_sqlite_ladder() {
    // Pin the parity invariant: Postgres tracks the SQLite
    // CURRENT_SCHEMA_VERSION except for the postgres-only ladder
    // steps below. v29 is Postgres-only (in-place `vector(N)`
    // conversion helper); v30 is Postgres-only too (M15 —
    // `memories_metadata_is_object` CHECK; SQLite doesn't carry an
    // analogue because the SQLite metadata column has no JSON
    // type-checking primitive equivalent to `jsonb_typeof`). v31
    // mirrors SQLite v29 (`memories.reflection_depth`, v0.7.0
    // Task 1/8 — recursive learning). v32 mirrors SQLite v33 — the
    // v0.7.1-fold (#687/#688) SQL-side CHECK constraint on
    // `memory_links.relation`. v33 mirrors SQLite v34 — V-4
    // closeout (#698) signed_events cross-row hash chain.
    //
    // v42-v46 land via #894 (PG+AGE parity for provenance Gaps 1-7):
    //   v42 = memories.version BIGINT (Gap 1 #884)
    //   v43 = memories.source_uri upgrade-path + partial index (Gap 2 #885)
    //   v44 = recall_observations table (Gap 3 #886)
    //   v45 = edit_source archive metadata + lookup indexes (Gap 5 #888)
    //   v46 = memory_links temporal columns (Gap 7 / #860)
    //   v47 = memory_links persona-signing atomicity CHECK (#902)
    //   v48 = federation_push_dlq table (Track D #933)
    //   v49 = archived_memories full v0.7.0 column carry (#1025) —
    //         adds 14 columns (reflection_depth, atomised_into, atom_of,
    //         memory_kind, entity_id, persona_version, citations,
    //         source_uri, source_span, confidence_source,
    //         confidence_signals, confidence_decayed_at,
    //         mentioned_entity_id, version) so archive → restore is
    //         lossless for the full v0.7.0 Memory shape.
    //   v50 = per-namespace K8 quota dimension (#1156) — extends
    //         `agent_quotas` PRIMARY KEY from `(agent_id)` to
    //         `(agent_id, namespace)` so per-namespace allotments
    //         hold even when a single agent operates across many
    //         namespaces.
    //
    // A future bump on either side without the corresponding port
    // re-trips this assertion before the migration runner gets a
    // chance to write a partial schema to disk. No hardcoded
    // literal — the cross-adapter SSOT tripwire pins
    // `postgres::CURRENT_SCHEMA_VERSION` against the sqlite
    // `storage::migrations::current_schema_version()` accessor.
    assert_eq!(
        i64::from(current_schema_version_for_test()),
        ai_memory::storage::migrations::current_schema_version(),
        "postgres CURRENT_SCHEMA_VERSION must track the sqlite SSOT \
         (storage::migrations::CURRENT_SCHEMA_VERSION). A bump on either \
         side without the corresponding port re-trips this assertion."
    );
}

#[tokio::test]
async fn live_list_agents_roundtrip() {
    let Some(url) = postgres_url() else {
        eprintln!("skip: AI_MEMORY_TEST_POSTGRES_URL not set");
        return;
    };
    let store = PostgresStore::connect(&url).await.expect("connect");
    let ctx = CallerContext::for_agent("daemon");
    let unique = uuid::Uuid::new_v4();
    let agent_id = format!("ai:fxc2-tester-{unique}");
    let agent = AgentRegistration {
        agent_id: agent_id.clone(),
        agent_type: "test".to_string(),
        capabilities: vec!["recall".to_string()],
        registered_at: String::new(),
        last_seen_at: String::new(),
    };
    store
        .register_agent(&ctx, &agent)
        .await
        .expect("register_agent");
    let listed = store
        .list_agents()
        .await
        .expect(ai_memory::mcp::error_text::site::LIST_AGENTS);
    assert!(
        listed.iter().any(|r| r.agent_id == agent_id),
        "registered agent must surface in list_agents"
    );
}

/// #1568 (H1 residual) — the postgres SAL link path must run the
/// same pre-link gates as the sqlite `db::create_link_signed`
/// path. Pre-fix, `link_internal` performed FK pre-flight only, so
/// a `reflects_on` edge that closes a reflection cycle landed
/// ungoverned on postgres-backed daemons. Pins: cycle refusal with
/// the canonical `LINK_CYCLE_ERR_PREFIX` message (the 409-class
/// `StoreError::LinkRefused`), and that non-reflects_on relations
/// are unaffected.
#[tokio::test]
async fn live_link_reflects_on_cycle_refused_1568() {
    // Assert process-wide LINEAGE_DAG is OFF before exercising legacy
    // reflects_on cycle checks (#3577 / #10749).
    crate::common::assert_no_lineage_dag();
    let Some(url) = postgres_url() else {
        eprintln!("skip: AI_MEMORY_TEST_POSTGRES_URL not set");
        return;
    };
    let store = PostgresStore::connect(&url).await.expect("connect");
    let ctx = CallerContext::for_agent("ai:sal-test");
    let unique = uuid::Uuid::new_v4();
    let ns = format!("h1res-link-{unique}");
    // #3577 — store the pre-seed TARGET first so a --reflects_on--> b
    // is newer→older (admitted under both LINEAGE_DAG values).
    let b = sample_memory(&format!("cyc-b-{unique}"), &ns, "cyc-b", "body b");
    let a = sample_memory(&format!("cyc-a-{unique}"), &ns, "cyc-a", "body a");
    let b_id = store.store(&ctx, &b).await.expect("store b");
    let a_id = store.store(&ctx, &a).await.expect("store a");

    let mk = |src: &str, dst: &str| ai_memory::models::MemoryLink {
        source_id: src.to_string(),
        target_id: dst.to_string(),
        relation: ai_memory::models::MemoryLinkRelation::ReflectsOn,
        created_at: chrono::Utc::now().to_rfc3339(),
        signature: None,
        observed_by: None,
        valid_from: None,
        valid_until: None,
        attest_level: None,
        source_cid: None,
        target_cid: None,
    };

    // a reflects_on b lands fine (no cycle yet).
    store.link(&ctx, &mk(&a_id, &b_id)).await.expect("a->b");
    // b reflects_on a would close the cycle — must be refused.
    let err = store
        .link(&ctx, &mk(&b_id, &a_id))
        .await
        .expect_err("cycle-closing reflects_on edge must be refused");
    assert!(
        matches!(err, StoreError::LinkRefused { .. }),
        "expected LinkRefused, got: {err:?}"
    );
    assert!(
        err.to_string()
            .starts_with(ai_memory::storage::LINK_CYCLE_ERR_PREFIX),
        "wire message must carry the canonical cycle prefix, got: {err}"
    );
    // Direct self-link is refused too (walker's defensive arm).
    let err_self = store
        .link(&ctx, &mk(&a_id, &a_id))
        .await
        .expect_err("self reflects_on must be refused");
    assert!(matches!(err_self, StoreError::LinkRefused { .. }));
    // Non-reflects_on relations are unaffected (gate not over-broad).
    let mut rel = mk(&b_id, &a_id);
    rel.relation = ai_memory::models::MemoryLinkRelation::RelatedTo;
    store
        .link(&ctx, &rel)
        .await
        .expect("related_to b->a must still land");
}

#[tokio::test]
async fn live_update_embedding_persists_vector() {
    let Some(url) = postgres_url() else {
        eprintln!("skip: AI_MEMORY_TEST_POSTGRES_URL not set");
        return;
    };
    let store = PostgresStore::connect(&url).await.expect("connect");
    let ctx = CallerContext::for_agent("ai:sal-test");
    let unique = uuid::Uuid::new_v4();
    let ns = format!("fxc2b4-update-emb-{unique}");
    let mem = sample_memory(
        &format!("emb-{unique}"),
        &ns,
        "emb-test",
        "embedding update body",
    );
    let id = store.store(&ctx, &mem).await.expect("store");
    // PostgresStore declares the embedding column as `vector(N)`
    // where N matches `EMBEDDING_DIM` (the connect-time selection).
    // To stay backend-agnostic in this test we read the current
    // column dim and craft a zero vector of that length.
    let dim = store
        .current_embedding_dim()
        .await
        .expect("current_embedding_dim");
    let dim_usize = usize::try_from(dim.unwrap_or(384)).unwrap_or(384);
    let vec = vec![0.0_f32; dim_usize];
    store
        .update_embedding(
            &ctx,
            &id,
            Some(&vec),
            &ai_memory::embeddings::embedding_space_fingerprint("test-space"),
        )
        .await
        .expect("update_embedding");
    // Re-fetch to verify the vector landed (column is non-NULL).
    let written: Option<i64> = sqlx::query_scalar(
        "SELECT 1::BIGINT FROM memories WHERE id = $1 AND embedding IS NOT NULL",
    )
    .bind(&id)
    .fetch_optional(store.pool())
    .await
    .expect("verify embedding");
    assert!(written.is_some(), "embedding column must be non-NULL");
}

// ------------------------------------------------------------------
// FX-C2-batch5 — parity tests for the final 6 trait methods.
// Gated on AI_MEMORY_TEST_POSTGRES_URL; otherwise skipped cleanly.
// ------------------------------------------------------------------
