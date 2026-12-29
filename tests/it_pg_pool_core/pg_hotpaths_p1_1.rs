// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! #10749 (v1.0.2 Phase 1, PR 1.1) — `PostgresStore` hot-path regression suite:
//!
//! 1. `statement_cache_capacity` defaults to `PG_STATEMENT_CACHE_CAPACITY` (1024)
//!    while preserving an explicit `statement-cache-capacity=<N>` DSN override
//!    (e.g. `0` for `PgBouncer` transaction-mode pooling).
//! 2. `PostgresStore::store_batch` batched `UNNEST` prefetch + constant-SQL
//!    `UNNEST` upsert + zero-clone `Cow` preparation preserves empty-batch,
//!    new-insert, upsert, intra-batch duplicate `(title, namespace)` last-wins,
//!    intra-batch duplicate `id` atomicity, ingress `content_principal`
//!    stripping, and foreign-owner private-slot refusal (`#3690`/`#7099`).
//! 3. `PostgresStore::find_paths` batched `ANY($1::text[])` visibility check
//!    preserves intermediate and terminal private-node filtering and path
//!    ordering.
//! 4. `PostgresStore::recall_hybrid` concurrent FTS `||` ANN (`tokio::try_join!`)
//!    merges keyword-only, semantic-only, and hybrid hits cleanly, enforces
//!    visibility, works with `query_embedding = None`, and produces identical
//!    deterministic ordering on a minimal `max_connections = 2` pool.

// consolidated: promoted inner attribute to parent module
// consolidated: promoted inner attribute to parent module

#[allow(unused_imports)]
use crate::common;
use ai_memory::store::{MemoryStoreBatchEmbed, MemoryStoreCognition, MemoryStoreCore};

use ai_memory::models::{
    ConfidenceSource, Memory, MemoryKind, MemoryLink, MemoryLinkRelation, Tier,
};
use ai_memory::store::postgres::{
    DEFAULT_EMBEDDING_DIM, PG_STATEMENT_CACHE_CAPACITY, PostgresStore,
    apply_default_statement_cache_capacity, dsn,
};
use ai_memory::store::{CallerContext, Filter, PoolConfig, StoreError};
use serde_json::json;
use sqlx::ConnectOptions as _;

fn uid(prefix: &str) -> String {
    format!("{prefix}-{}", uuid::Uuid::new_v4())
}

fn make_memory(ns: &str, title: &str, content: &str, metadata: serde_json::Value) -> Memory {
    let now = chrono::Utc::now().to_rfc3339();
    Memory {
        id: uuid::Uuid::new_v4().to_string(),
        tier: Tier::Long,
        namespace: ns.to_string(),
        title: title.to_string(),
        content: content.to_string(),
        tags: vec!["p1-1".to_string()],
        priority: 5,
        confidence: 0.85,
        source: "p1-1-test".to_string(),
        access_count: 0,
        created_at: now.clone(),
        updated_at: now,
        last_accessed_at: None,
        expires_at: None,
        metadata,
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
        lifecycle_state: ai_memory::models::LifecycleState::Open,
        cid: None,
        valid_from: None,
        valid_until: None,
        authority_origin: ai_memory::models::AuthorityOrigin::default(),
        falsifiers: Vec::new(),
    }
}

async fn add_edge(store: &PostgresStore, ctx: &CallerContext, from: &str, to: &str) {
    let now = chrono::Utc::now().to_rfc3339();
    store
        .link(
            ctx,
            &MemoryLink {
                source_id: from.to_string(),
                target_id: to.to_string(),
                relation: MemoryLinkRelation::RelatedTo,
                created_at: now.clone(),
                valid_from: Some(now),
                valid_until: None,
                observed_by: None,
                signature: None,
                attest_level: None,
                source_cid: None,
                target_cid: None,
            },
        )
        .await
        .expect("create edge");
}

fn basis_vec(dim: usize, axis: usize) -> Vec<f32> {
    let mut v = vec![0.0_f32; dim];
    v[axis] = 1.0;
    v
}

#[test]
fn statement_cache_capacity_defaults_to_1024_and_honours_explicit_override() {
    assert_eq!(PG_STATEMENT_CACHE_CAPACITY, 1024);

    let default_dsn = "postgres://db.example:5432/mem?sslmode=verify-full";
    let base_opts = dsn::floored_connect_options(default_dsn).expect("parse default dsn");
    let effective = apply_default_statement_cache_capacity(default_dsn, base_opts);
    let rendered = effective.to_url_lossy();
    let cap: Option<String> = rendered
        .query_pairs()
        .find(|(k, _)| k == "statement-cache-capacity")
        .map(|(_, v)| v.into_owned());
    assert_eq!(
        cap.as_deref(),
        Some("1024"),
        "default statement-cache-capacity must be raised to 1024"
    );

    let pgbouncer_dsn =
        "postgres://db.example:5432/mem?sslmode=verify-full&statement-cache-capacity=0";
    let pgb_opts = dsn::floored_connect_options(pgbouncer_dsn).expect("parse pgbouncer dsn");
    let effective_pgb = apply_default_statement_cache_capacity(pgbouncer_dsn, pgb_opts);
    let rendered_pgb = effective_pgb.to_url_lossy();
    let pgb_cap: Option<String> = rendered_pgb
        .query_pairs()
        .find(|(k, _)| k == "statement-cache-capacity")
        .map(|(_, v)| v.into_owned());
    assert_eq!(
        pgb_cap.as_deref(),
        Some("0"),
        "explicit statement-cache-capacity=0 for PgBouncer must be preserved"
    );

    // Percent-encoded key decodes to `statement-cache-capacity` under Url::query_pairs.
    let pct_dsn =
        "postgres://db.example:5432/mem?sslmode=verify-full&statement%2Dcache%2Dcapacity=0";
    let pct_opts = dsn::floored_connect_options(pct_dsn).expect("parse percent-encoded dsn");
    let effective_pct = apply_default_statement_cache_capacity(pct_dsn, pct_opts);
    let pct_cap: Option<String> = effective_pct
        .to_url_lossy()
        .query_pairs()
        .find(|(k, _)| k == "statement-cache-capacity")
        .map(|(_, v)| v.into_owned());
    assert_eq!(
        pct_cap.as_deref(),
        Some("0"),
        "percent-encoded statement-cache-capacity=0 must be honoured"
    );

    // Uppercase key is NOT recognised by sqlx (case-sensitive), so default 1024 applies.
    let upper_dsn = "postgres://db.example:5432/mem?sslmode=verify-full&STATEMENT-CACHE-CAPACITY=0";
    let upper_opts = dsn::floored_connect_options(upper_dsn).expect("parse uppercase dsn");
    let effective_upper = apply_default_statement_cache_capacity(upper_dsn, upper_opts);
    let upper_cap: Option<String> = effective_upper
        .to_url_lossy()
        .query_pairs()
        .find(|(k, _)| k == "statement-cache-capacity")
        .map(|(_, v)| v.into_owned());
    assert_eq!(
        upper_cap.as_deref(),
        Some("1024"),
        "unrecognised uppercase STATEMENT-CACHE-CAPACITY must fall back to 1024"
    );

    // Duplicate query parameter: explicit override preserved (sqlx takes last value).
    let dup_dsn = "postgres://db.example:5432/mem?sslmode=verify-full&statement-cache-capacity=64&statement-cache-capacity=128";
    let dup_opts = dsn::floored_connect_options(dup_dsn).expect("parse duplicate dsn");
    let effective_dup = apply_default_statement_cache_capacity(dup_dsn, dup_opts);
    let dup_cap: Option<String> = effective_dup
        .to_url_lossy()
        .query_pairs()
        .find(|(k, _)| k == "statement-cache-capacity")
        .map(|(_, v)| v.into_owned());
    assert_eq!(
        dup_cap.as_deref(),
        Some("128"),
        "duplicate statement-cache-capacity override must preserve sqlx's resolved value"
    );

    // Explicit `100` (sqlx's built-in default spelled explicitly) must NOT be clobbered to 1024.
    let explicit_100_dsn =
        "postgres://db.example:5432/mem?sslmode=verify-full&statement-cache-capacity=100";
    let opts_100 = dsn::floored_connect_options(explicit_100_dsn).expect("parse explicit 100 dsn");
    let effective_100 = apply_default_statement_cache_capacity(explicit_100_dsn, opts_100);
    let cap_100: Option<String> = effective_100
        .to_url_lossy()
        .query_pairs()
        .find(|(k, _)| k == "statement-cache-capacity")
        .map(|(_, v)| v.into_owned());
    assert_eq!(
        cap_100.as_deref(),
        Some("100"),
        "explicit statement-cache-capacity=100 must be preserved verbatim"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn pg_store_batch_hotpath_semantics_and_foreign_owner_refusal() {
    let Some(env) = common::postgres_env::PostgresTestEnv::new("p1_1_store_batch").await else {
        eprintln!("skip: AI_MEMORY_TEST_POSTGRES_URL not set");
        return;
    };
    let store = PostgresStore::connect(env.url())
        .await
        .expect("connect postgres");

    let ns = uid("p1-1-batch");
    let alice_id = uid("ai:alice");
    let bob_id = uid("ai:bob");
    let alice = CallerContext::for_agent(alice_id.clone());
    let bob = CallerContext::for_agent(bob_id.clone());

    // 1. Empty batch succeeds with empty Vec.
    let empty_ids = store
        .store_batch(&alice, &[])
        .await
        .expect("empty store_batch");
    assert_eq!(empty_ids, Vec::<String>::new());

    // 2. Seed an existing Alice row (collective) and an existing Alice private row.
    let existing = make_memory(
        &ns,
        "shared-upsert",
        "v1 content",
        json!({ "agent_id": alice_id, "scope": "collective" }),
    );
    let existing_id = store
        .store(&alice, &existing)
        .await
        .expect("seed existing row");

    let alice_private = make_memory(
        &ns,
        "alice-secret-slot",
        "alice private secret",
        json!({ "agent_id": alice_id, "scope": "private" }),
    );
    store
        .store(&alice, &alice_private)
        .await
        .expect("seed alice private row");

    // 3. Batch mixing:
    //    - upsert over `shared-upsert`
    //    - intra-batch duplicate `(title, namespace)` ("dup-title") where last wins
    //    - fresh insert carrying a spoofed nested/case-variant `content_principal`
    //    - 32 additional fresh inserts exercising multi-row UNNEST cleanly
    let mut batch = vec![
        make_memory(
            &ns,
            "shared-upsert",
            "v2 content via batch",
            json!({ "agent_id": alice_id, "scope": "collective" }),
        ),
        make_memory(
            &ns,
            "dup-title",
            "first dup body",
            json!({ "agent_id": alice_id, "scope": "collective" }),
        ),
        make_memory(
            &ns,
            "dup-title",
            "winning dup body",
            json!({ "agent_id": alice_id, "scope": "collective" }),
        ),
        make_memory(
            &ns,
            "spoof-principal",
            "ingress strip test",
            json!({
                "agent_id": alice_id,
                "scope": "collective",
                "Content_Principal": "system",
                "nested": { "content_principal": "owner" }
            }),
        ),
    ];
    for i in 0..32_usize {
        batch.push(make_memory(
            &ns,
            &format!("bulk-item-{i:02}"),
            &format!("bulk body {i}"),
            json!({ "agent_id": alice_id, "scope": "collective" }),
        ));
    }

    let ids = store
        .store_batch(&alice, &batch)
        .await
        .expect("mixed store_batch");
    assert_eq!(ids.len(), batch.len(), "returned IDs must align 1:1");
    assert_eq!(
        ids[0], existing_id,
        "upsert over existing row must retain existing genesis ID"
    );
    assert_eq!(
        ids[1], ids[2],
        "intra-batch duplicate (title, namespace) positions must map to the winning row ID"
    );

    let upserted = store.get(&alice, &existing_id).await.expect("get upserted");
    assert_eq!(upserted.content, "v2 content via batch");
    assert_eq!(upserted.version, 2, "upsert must bump version counter");
    assert!(
        upserted.metadata.get("version_vector").is_some(),
        "batch upsert must stamp version_vector"
    );

    let dup_row = store.get(&alice, &ids[2]).await.expect("get dup");
    assert_eq!(dup_row.content, "winning dup body");

    let stripped = store.get(&alice, &ids[3]).await.expect("get stripped");
    assert!(
        stripped.metadata.get("Content_Principal").is_none(),
        "case-variant content_principal must be stripped on tenant ingress"
    );
    assert!(
        stripped
            .metadata
            .get("nested")
            .and_then(|v| v.get("content_principal"))
            .is_none(),
        "nested content_principal must be stripped on tenant ingress"
    );

    // 4. Intra-batch duplicate `id` across distinct `(title, namespace)` keys
    //    must fail atomically (no partial commit).
    let shared_pk = uuid::Uuid::new_v4().to_string();
    let mut dup_pk_a = make_memory(
        &ns,
        "dup-pk-title-a",
        "body a",
        json!({ "agent_id": alice_id, "scope": "collective" }),
    );
    dup_pk_a.id.clone_from(&shared_pk);
    let mut dup_pk_b = make_memory(
        &ns,
        "dup-pk-title-b",
        "body b",
        json!({ "agent_id": alice_id, "scope": "collective" }),
    );
    dup_pk_b.id = shared_pk;
    let innocent = make_memory(
        &ns,
        "dup-pk-innocent",
        "must roll back",
        json!({ "agent_id": alice_id, "scope": "collective" }),
    );
    let innocent_id = innocent.id.clone();
    let pk_err = store
        .store_batch(&alice, &[innocent, dup_pk_a, dup_pk_b])
        .await
        .expect_err("duplicate primary key within batch must fail");
    match pk_err {
        StoreError::BackendUnavailable {
            ref backend,
            ref sqlstate,
            ..
        } => {
            assert_eq!(backend, "postgres");
            assert_eq!(
                sqlstate.as_deref(),
                Some("23505"),
                "duplicate primary key must surface PostgreSQL SQLSTATE 23505, got {pk_err:?}"
            );
        }
        other => panic!("expected StoreError::BackendUnavailable(23505), got {other:?}"),
    }
    assert!(
        matches!(
            store.get(&alice, &innocent_id).await,
            Err(StoreError::NotFound { .. })
        ),
        "duplicate primary key failure must roll back entire batch"
    );

    // 5. Foreign-owner private-slot refusal (#3690/#7099): Bob's batch touching
    //    Alice's private title must return unnamed Conflict and commit zero rows.
    let bob_ok_1 = make_memory(
        &ns,
        "bob-atomic-1",
        "must not land",
        json!({ "agent_id": bob_id, "scope": "collective" }),
    );
    let bob_ok_1_id = bob_ok_1.id.clone();
    let bob_collide = make_memory(
        &ns,
        "alice-secret-slot",
        "bob overwrite attempt",
        json!({ "agent_id": bob_id, "scope": "collective" }),
    );
    let bob_ok_2 = make_memory(
        &ns,
        "bob-atomic-2",
        "must not land either",
        json!({ "agent_id": bob_id, "scope": "collective" }),
    );
    let bob_ok_2_id = bob_ok_2.id.clone();

    let err = store
        .store_batch(&bob, &[bob_ok_1, bob_collide, bob_ok_2])
        .await
        .expect_err("foreign private slot must refuse whole batch");
    match err {
        StoreError::Conflict { id } => {
            assert!(
                id.is_empty(),
                "foreign hidden slot refusal must stay unnamed, got {id:?}"
            );
        }
        other => panic!("expected StoreError::Conflict, got {other:?}"),
    }
    assert!(
        matches!(
            store.get(&bob, &bob_ok_1_id).await,
            Err(StoreError::NotFound { .. })
        ),
        "first row in refused batch must be rolled back"
    );
    assert!(
        matches!(
            store.get(&bob, &bob_ok_2_id).await,
            Err(StoreError::NotFound { .. })
        ),
        "last row in refused batch must be rolled back"
    );
    let alice_intact = store
        .get(&alice, &alice_private.id)
        .await
        .expect("get alice private");
    assert_eq!(alice_intact.content, "alice private secret");
}

struct AppendOnlyGuard(bool);

impl AppendOnlyGuard {
    fn arm() -> Self {
        let prev = ai_memory::config::append_only_enabled();
        ai_memory::config::set_append_only(true);
        Self(prev)
    }
}

impl Drop for AppendOnlyGuard {
    fn drop(&mut self) {
        ai_memory::config::set_append_only(self.0);
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn pg_store_batch_append_only_emits_supersede_leaf_under_sorted_locks() {
    let Some(env) = common::postgres_env::PostgresTestEnv::new("p1_1_append_only").await else {
        eprintln!("skip: AI_MEMORY_TEST_POSTGRES_URL not set");
        return;
    };
    let store = PostgresStore::connect(env.url())
        .await
        .expect("connect postgres");

    let ns = uid("p1-1-ao");
    let alice_id = uid("ai:alice");
    let alice = CallerContext::for_agent(alice_id.clone());

    let seeded = make_memory(
        &ns,
        "z-existing-slot",
        "v1 body",
        json!({ "agent_id": alice_id, "scope": "collective" }),
    );
    let existing_id = store.store(&alice, &seeded).await.expect("seed v1 row");

    let _guard = AppendOnlyGuard::arm();

    // Unsorted title order (`z-...`, `a-...`) exercises sorted batched advisory
    // lock acquisition (`pg_advisory_lock_title_namespace_batch`) plus single
    // `SUPERSEDE` leaf emission only for the overwritten row.
    let upsert_row = make_memory(
        &ns,
        "z-existing-slot",
        "v2 body via append-only batch",
        json!({ "agent_id": alice_id, "scope": "collective" }),
    );
    let fresh_row = make_memory(
        &ns,
        "a-fresh-slot",
        "fresh body",
        json!({ "agent_id": alice_id, "scope": "collective" }),
    );
    let ids = store
        .store_batch(&alice, &[upsert_row, fresh_row])
        .await
        .expect("append-only store_batch");
    assert_eq!(ids[0], existing_id);

    let supersede_rows: Vec<(String, Option<i64>)> = sqlx::query_as(
        "SELECT kind, prior_version FROM memory_revisions WHERE memory_id = $1 ORDER BY sequence",
    )
    .bind(&existing_id)
    .fetch_all(store.pool())
    .await
    .expect("query memory_revisions for upserted row");
    assert_eq!(
        supersede_rows,
        vec![(
            ai_memory::revisions::RecordKind::Supersede
                .as_str()
                .to_string(),
            Some(1),
        )],
        "armed append-only store_batch must emit one SUPERSEDE leaf with prior_version=1"
    );

    let fresh_revs: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM memory_revisions WHERE memory_id = $1")
            .bind(&ids[1])
            .fetch_one(store.pool())
            .await
            .expect("query memory_revisions for fresh row");
    assert_eq!(
        fresh_revs, 0,
        "fresh insert in armed store_batch must not emit a spurious SUPERSEDE leaf"
    );
}

#[tokio::test(flavor = "multi_thread")]
#[allow(clippy::too_many_lines)]
async fn pg_find_paths_batched_visibility_filters_hidden_intermediate_and_terminal_nodes() {
    let Some(env) = common::postgres_env::PostgresTestEnv::new("p1_1_find_paths").await else {
        eprintln!("skip: AI_MEMORY_TEST_POSTGRES_URL not set");
        return;
    };
    let store = PostgresStore::connect(env.url())
        .await
        .expect("connect postgres");

    let ns = uid("p1-1-paths");
    let alice_id = uid("ai:alice");
    let bob_id = uid("ai:bob");
    let admin = CallerContext::for_admin(&bob_id);
    let alice = CallerContext::for_agent(alice_id.clone());
    let bob = CallerContext::for_agent(bob_id.clone());

    let node_a = make_memory(
        &ns,
        "path-a",
        "start node",
        json!({ "agent_id": bob_id, "scope": "collective" }),
    );
    let node_mid_vis = make_memory(
        &ns,
        "path-mid-vis",
        "visible bridge",
        json!({ "agent_id": bob_id, "scope": "collective" }),
    );
    let node_mid_priv = make_memory(
        &ns,
        "path-mid-priv",
        "bob private bridge",
        json!({ "agent_id": bob_id, "scope": "private" }),
    );
    let node_b = make_memory(
        &ns,
        "path-b",
        "public target",
        json!({ "agent_id": bob_id, "scope": "collective" }),
    );
    let node_priv_target = make_memory(
        &ns,
        "path-priv-target",
        "bob private target",
        json!({ "agent_id": bob_id, "scope": "private" }),
    );

    store
        .store_batch(
            &admin,
            &[
                node_a.clone(),
                node_mid_vis.clone(),
                node_mid_priv.clone(),
                node_b.clone(),
                node_priv_target.clone(),
            ],
        )
        .await
        .expect("seed path graph");

    // Diamond: A -> MID_VIS -> B and A -> MID_PRIV -> B
    add_edge(&store, &admin, &node_a.id, &node_mid_vis.id).await;
    add_edge(&store, &admin, &node_mid_vis.id, &node_b.id).await;
    add_edge(&store, &admin, &node_a.id, &node_mid_priv.id).await;
    add_edge(&store, &admin, &node_mid_priv.id, &node_b.id).await;
    // Terminal private node: A -> MID_VIS -> PRIV_TARGET
    add_edge(&store, &admin, &node_mid_vis.id, &node_priv_target.id).await;

    // Alice sees ONLY the path through MID_VIS, never MID_PRIV.
    let alice_paths = ai_memory::store::MemoryStoreCognition::find_paths(
        &store,
        &alice,
        &node_a.id,
        &node_b.id,
        Some(4),
        Some(10),
    )
    .await
    .expect("alice find_paths A->B");
    assert_eq!(
        alice_paths,
        vec![vec![
            node_a.id.clone(),
            node_mid_vis.id.clone(),
            node_b.id.clone(),
        ]],
        "batched visibility must keep visible path and drop path through Bob's private intermediate node"
    );

    // Alice sees ZERO paths to Bob's private terminal node.
    let alice_priv_target = ai_memory::store::MemoryStoreCognition::find_paths(
        &store,
        &alice,
        &node_a.id,
        &node_priv_target.id,
        Some(4),
        Some(10),
    )
    .await
    .expect("alice find_paths A->PRIV_TARGET");
    assert!(
        alice_priv_target.is_empty(),
        "batched visibility must drop paths ending at an invisible terminal node"
    );

    // Bob (owner) sees BOTH diamond paths AND the path to his private target.
    let bob_paths = ai_memory::store::MemoryStoreCognition::find_paths(
        &store,
        &bob,
        &node_a.id,
        &node_b.id,
        Some(4),
        Some(10),
    )
    .await
    .expect("bob find_paths A->B");
    assert_eq!(
        bob_paths.len(),
        2,
        "owner must see both visible and own-private diamond paths"
    );
    assert!(bob_paths.contains(&vec![
        node_a.id.clone(),
        node_mid_vis.id.clone(),
        node_b.id.clone(),
    ]));
    assert!(bob_paths.contains(&vec![
        node_a.id.clone(),
        node_mid_priv.id.clone(),
        node_b.id.clone(),
    ]));

    let bob_priv_target = ai_memory::store::MemoryStoreCognition::find_paths(
        &store,
        &bob,
        &node_a.id,
        &node_priv_target.id,
        Some(3),
        Some(10),
    )
    .await
    .expect("bob find_paths A->PRIV_TARGET");
    assert_eq!(
        bob_priv_target,
        vec![vec![
            node_a.id.clone(),
            node_mid_vis.id.clone(),
            node_priv_target.id.clone(),
        ]]
    );

    // Nonexistent nodes return empty paths cleanly without error.
    let no_paths = ai_memory::store::MemoryStoreCognition::find_paths(
        &store,
        &alice,
        "missing-src",
        "missing-dst",
        Some(3),
        Some(5),
    )
    .await
    .expect("missing nodes find_paths");
    assert_eq!(no_paths, Vec::<Vec<String>>::new());

    // #3498/#2633 endpoint-anchor vs intermediate substrate-row rule:
    // Even for an admin (`bypass_visibility = true`), a path passing THROUGH a
    // substrate row (`_curator/reports`) as an intermediate node is dropped,
    // while the same substrate row as an explicit endpoint anchor is allowed.
    let sub_node = make_memory(
        "_curator/reports",
        &uid("p1-1-sub-report"),
        "substrate report node",
        json!({ "agent_id": bob_id, "scope": "collective" }),
    );
    let node_c = make_memory(
        &ns,
        "path-c",
        "beyond substrate bridge",
        json!({ "agent_id": bob_id, "scope": "collective" }),
    );
    store
        .store_batch(&admin, &[sub_node.clone(), node_c.clone()])
        .await
        .expect("seed substrate bridge");
    add_edge(&store, &admin, &node_a.id, &sub_node.id).await;
    add_edge(&store, &admin, &sub_node.id, &node_c.id).await;

    let through_sub = ai_memory::store::MemoryStoreCognition::find_paths(
        &store,
        &admin,
        &node_a.id,
        &node_c.id,
        Some(3),
        Some(10),
    )
    .await
    .expect("admin find_paths through substrate intermediate");
    assert_eq!(
        through_sub,
        Vec::<Vec<String>>::new(),
        "#3498/#2633: intermediate substrate row must be withheld even for bypass_visibility"
    );
    let to_sub_anchor = ai_memory::store::MemoryStoreCognition::find_paths(
        &store,
        &admin,
        &node_a.id,
        &sub_node.id,
        Some(2),
        Some(10),
    )
    .await
    .expect("admin find_paths to substrate endpoint anchor");
    assert_eq!(
        to_sub_anchor,
        vec![vec![node_a.id.clone(), sub_node.id.clone()]],
        "#3498/#2633: explicit substrate endpoint anchor must remain visible"
    );

    // Fail-closed dangling/missing intermediate node: remove `node_ghost` from
    // `memories` after dropping the per-test schema's FK cascades so both CTE
    // and AGE traversals still return `[A, GHOST, D]`, then verify the batched
    // visibility filter drops the path fail-closed.
    let node_ghost = make_memory(
        &ns,
        "path-ghost",
        "ephemeral bridge",
        json!({ "agent_id": bob_id, "scope": "collective" }),
    );
    let node_d = make_memory(
        &ns,
        "path-d",
        "target behind ghost",
        json!({ "agent_id": bob_id, "scope": "collective" }),
    );
    store
        .store_batch(&admin, &[node_ghost.clone(), node_d.clone()])
        .await
        .expect("seed ghost bridge");
    add_edge(&store, &admin, &node_a.id, &node_ghost.id).await;
    add_edge(&store, &admin, &node_ghost.id, &node_d.id).await;

    sqlx::query(
        "ALTER TABLE memory_links \
         DROP CONSTRAINT memory_links_source_id_fkey, \
         DROP CONSTRAINT memory_links_target_id_fkey",
    )
    .execute(store.pool())
    .await
    .expect("drop test-schema FK constraints for dangling-node fixture");
    sqlx::query("DELETE FROM memories WHERE id = $1")
        .bind(&node_ghost.id)
        .execute(store.pool())
        .await
        .expect("delete ghost row leaving dangling graph node");

    let raw_dangling = PostgresStore::find_paths(&store, &node_a.id, &node_d.id, Some(3), Some(10))
        .await
        .expect("inherent find_paths sees dangling path");
    assert!(
        raw_dangling.contains(&vec![
            node_a.id.clone(),
            node_ghost.id.clone(),
            node_d.id.clone(),
        ]),
        "fixture must produce the dangling path before visibility filtering: {raw_dangling:?}"
    );
    let filtered_dangling = ai_memory::store::MemoryStoreCognition::find_paths(
        &store,
        &admin,
        &node_a.id,
        &node_d.id,
        Some(3),
        Some(10),
    )
    .await
    .expect("SAL find_paths filters dangling path");
    assert_eq!(
        filtered_dangling,
        Vec::<Vec<String>>::new(),
        "batched visibility check must fail closed on missing/dangling intermediate node"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn pg_recall_hybrid_parallel_fts_and_ann_merges_deterministically() {
    let Some(env) = common::postgres_env::PostgresTestEnv::new("p1_1_recall_hybrid").await else {
        eprintln!("skip: AI_MEMORY_TEST_POSTGRES_URL not set");
        return;
    };
    let store = PostgresStore::connect(env.url())
        .await
        .expect("connect postgres");

    let ns = uid("p1-1-hybrid");
    let alice_id = uid("ai:alice");
    let bob_id = uid("ai:bob");
    let alice = CallerContext::for_agent(alice_id.clone());
    let bob = CallerContext::for_agent(bob_id.clone());
    let dim = usize::try_from(DEFAULT_EMBEDDING_DIM).expect("dim fits usize");
    let space = "p1-1-test-model#v1";

    let query_vec = basis_vec(dim, 0);
    let ortho_vec = basis_vec(dim, 1);

    // 1. FTS-only match (orthogonal vector -> cosine 0.0, fails >0.2 ANN gate).
    let fts_only = make_memory(
        &ns,
        "quantum-fts-only",
        "quantum entanglement lattice calibration notes",
        json!({ "agent_id": alice_id, "scope": "collective" }),
    );
    let fts_only_id = store
        .store_with_embedding(&alice, &fts_only, Some(&ortho_vec), Some(space))
        .await
        .expect("store fts_only");

    // 2. ANN-only match (unrelated words, identical vector -> cosine 1.0).
    let ann_only = make_memory(
        &ns,
        "orchard-ann-only",
        "autumn apple harvest pruning calendar",
        json!({ "agent_id": alice_id, "scope": "collective" }),
    );
    let ann_only_id = store
        .store_with_embedding(&alice, &ann_only, Some(&query_vec), Some(space))
        .await
        .expect("store ann_only");

    // 3. Hybrid match (both exact FTS keywords AND identical vector -> highest fused score).
    let hybrid_both = make_memory(
        &ns,
        "quantum-hybrid-both",
        "quantum entanglement lattice superconducting readout",
        json!({ "agent_id": alice_id, "scope": "collective" }),
    );
    let hybrid_both_id = store
        .store_with_embedding(&alice, &hybrid_both, Some(&query_vec), Some(space))
        .await
        .expect("store hybrid_both");

    // 4. Bob's private memory matching both FTS and ANN (must be hidden from Alice).
    let bob_private = make_memory(
        &ns,
        "quantum-bob-private",
        "quantum entanglement lattice private vault",
        json!({ "agent_id": bob_id, "scope": "private" }),
    );
    let bob_private_id = store
        .store_with_embedding(&bob, &bob_private, Some(&query_vec), Some(space))
        .await
        .expect("store bob_private");

    let mut filter = Filter::new();
    filter.namespace = Some(ns.clone());
    filter.limit = 10;
    filter.active_embedding_space = Some(space.to_string());

    // Hybrid (FTS || ANN via tokio::try_join!)
    let hits = store
        .recall_hybrid(&alice, "quantum entanglement", Some(&query_vec), &filter)
        .await
        .expect("recall_hybrid");
    let hit_ids: Vec<&str> = hits.iter().map(|(m, _)| m.id.as_str()).collect();
    assert_eq!(
        hit_ids.first().copied(),
        Some(hybrid_both_id.as_str()),
        "hybrid FTS+ANN match must rank first: {hit_ids:?}"
    );
    assert!(
        hit_ids.contains(&fts_only_id.as_str()),
        "FTS-only match must be included: {hit_ids:?}"
    );
    assert!(
        hit_ids.contains(&ann_only_id.as_str()),
        "ANN-only match must be included: {hit_ids:?}"
    );
    assert!(
        !hit_ids.contains(&bob_private_id.as_str()),
        "Bob's private row must never leak to Alice: {hit_ids:?}"
    );

    // Keyword-only (`query_embedding = None`) still works cleanly.
    let kw_hits = store
        .recall_hybrid(&alice, "quantum entanglement", None, &filter)
        .await
        .expect("keyword-only recall_hybrid");
    let kw_ids: Vec<&str> = kw_hits.iter().map(|(m, _)| m.id.as_str()).collect();
    assert!(kw_ids.contains(&hybrid_both_id.as_str()));
    assert!(kw_ids.contains(&fts_only_id.as_str()));
    assert!(!kw_ids.contains(&ann_only_id.as_str()));
    assert!(!kw_ids.contains(&bob_private_id.as_str()));

    // Minimal-pool proof: `tokio::try_join!(fts_fut, ann_fut)` completes
    // cleanly on a `max_connections = 2` pool (the minimum required by
    // `PostgresStore::connect` bootstrap advisory lock) and produces identical
    // deterministic ordering.
    let small_pool_store = PostgresStore::connect_with_dim_and_timeout(
        env.url(),
        DEFAULT_EMBEDDING_DIM,
        15,
        PoolConfig {
            max_connections: 2,
            min_connections: 1,
            acquire_timeout_secs: 10,
        },
    )
    .await
    .expect("connect max_connections=2 store");
    let small_pool_hits = small_pool_store
        .recall_hybrid(&alice, "quantum entanglement", Some(&query_vec), &filter)
        .await
        .expect("recall_hybrid on max_connections=2 pool");
    let small_pool_ids: Vec<&str> = small_pool_hits.iter().map(|(m, _)| m.id.as_str()).collect();
    assert_eq!(
        small_pool_ids, hit_ids,
        "small-pool concurrent recall_hybrid must produce identical deterministic order"
    );

    // `tokio::try_join!` error propagation: a dimension-mismatched query
    // embedding fails the pgvector ANN `<=>` branch while the FTS branch
    // succeeds; `recall_hybrid` must propagate the typed `BackendUnavailable`
    // error rather than swallowing it.
    let bad_dim_vec = vec![1.0_f32; dim + 1];
    let ann_err = store
        .recall_hybrid(&alice, "quantum entanglement", Some(&bad_dim_vec), &filter)
        .await
        .expect_err("mismatched embedding dimension must propagate ANN error via try_join!");
    match ann_err {
        StoreError::BackendUnavailable {
            ref backend,
            ref detail,
            ..
        } => {
            assert_eq!(backend, "postgres");
            assert!(
                detail.contains("recall_hybrid semantic pool"),
                "expected semantic pool error context, got: {detail}"
            );
        }
        other => panic!("expected StoreError::BackendUnavailable from ANN branch, got {other:?}"),
    }
}
