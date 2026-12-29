// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

// consolidated: promoted inner attribute to parent module
//
//
//
//
//! #10646 (G-08) — Wave 2C dual-backend verification for deep lineage walks
//! (up to `LINEAGE_MAX_SUPPORTED_DEPTH = 256` with exact `truncated` +
//! `max_depth_reached`, cycle safety) and opt-in indirect recall-mediated
//! consumer containment (`include_recall_consumers`).

//
#[allow(unused_imports)]
use crate::key_dir_sandbox;

use ai_memory::mcp::{handle_swarm_rewind, param_names};
use ai_memory::models::{LifecycleState, Memory, MemoryKind, Tier};
#[cfg(feature = "sal-postgres")]
use ai_memory::models::{MemoryLink, MemoryLinkRelation};
use ai_memory::observations::{Candidate, mark_consumed, record_recall_with_identity};
use ai_memory::storage::{
    self as db, CONTAMINATION_METADATA_KEY, LINEAGE_MAX_SUPPORTED_DEPTH, PROVENANCE_EXPLICIT_LINK,
    PROVENANCE_RECALL_CONSUMER, SwarmRewindOptions, lineage_descendants_deep,
    swarm_rewind_with_options,
};
use serde_json::json;

const TEST_NS: &str = "boid-w2c-deep-lineage";

fn make_mem(ns: &str, title: &str, agent_id: &str, created_at: String) -> Memory {
    Memory {
        cid: None,
        valid_from: None,
        valid_until: None,
        id: uuid::Uuid::new_v4().to_string(),
        tier: Tier::Mid,
        namespace: ns.to_string(),
        title: title.to_string(),
        content: format!("content for {title}"),
        tags: vec![],
        priority: 5,
        confidence: 1.0,
        source: "test".to_string(),
        access_count: 0,
        created_at: created_at.clone(),
        updated_at: created_at,
        last_accessed_at: None,
        expires_at: None,
        metadata: json!({"agent_id": agent_id}),
        reflection_depth: 0,
        memory_kind: MemoryKind::Observation,
        entity_id: None,
        persona_version: None,
        citations: Vec::new(),
        source_uri: None,
        source_span: None,
        confidence_source: ai_memory::models::ConfidenceSource::CallerProvided,
        confidence_signals: None,
        confidence_decayed_at: None,
        version: 1,
        lifecycle_state: LifecycleState::Open,
        authority_origin: ai_memory::models::AuthorityOrigin::default(),
        falsifiers: Vec::new(),
    }
}

#[cfg(feature = "sal-postgres")]
fn make_link(child_id: &str, parent_id: &str) -> MemoryLink {
    MemoryLink {
        source_id: child_id.to_string(),
        target_id: parent_id.to_string(),
        source_cid: None,
        target_cid: None,
        relation: MemoryLinkRelation::DerivesFrom,
        created_at: chrono::Utc::now().to_rfc3339(),
        signature: None,
        observed_by: None,
        valid_from: None,
        valid_until: None,
        attest_level: None,
    }
}

fn seed_chain_sqlite(conn: &rusqlite::Connection, prefix: &str, hops: usize) -> Vec<Memory> {
    let now = chrono::Utc::now().to_rfc3339();
    let mut chain = Vec::with_capacity(hops + 1);
    for i in 0..=hops {
        let m = make_mem(
            TEST_NS,
            &format!("{prefix}-hop-{i}"),
            "ai:chain",
            now.clone(),
        );
        db::insert(conn, &m).expect("insert chain node");
        chain.push(m);
    }
    for i in 1..=hops {
        db::create_link(conn, &chain[i].id, &chain[i - 1].id, "derives_from").expect("insert link");
    }
    chain
}

fn read_state_and_meta_sqlite(
    conn: &rusqlite::Connection,
    id: &str,
) -> (LifecycleState, serde_json::Value) {
    let (state_s, meta_s): (String, Option<String>) = conn
        .query_row(
            "SELECT lifecycle_state, metadata FROM memories WHERE id = ?1",
            rusqlite::params![id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .expect("read memory row");
    let state = LifecycleState::from_str(&state_s).expect("valid lifecycle state");
    let meta = meta_s
        .as_deref()
        .and_then(|s| serde_json::from_str(s).ok())
        .unwrap_or_else(|| json!({}));
    (state, meta)
}

#[test]
fn sqlite_deep_10_hop_and_20_hop_cascades_contaminate_all_hops() {
    let _key_guard = key_dir_sandbox::pin();
    let conn = db::open(std::path::Path::new(":memory:")).expect("open memory db");
    let chain = seed_chain_sqlite(&conn, "deep20", 20);
    let root = &chain[0];

    // 10-hop partial walk stops cleanly at depth 10 and reports truncated=true.
    let walk10 =
        lineage_descendants_deep(&conn, &root.id, 10, false, 3_600).expect("10-hop deep walk");
    assert_eq!(walk10.nodes.len(), 10);
    assert!(walk10.truncated, "20-hop chain truncated at depth 10");
    assert_eq!(walk10.max_depth_reached, 10);
    assert!(
        walk10
            .nodes
            .iter()
            .all(|n| n.provenance_kind == PROVENANCE_EXPLICIT_LINK)
    );

    // 20-hop rewind via MCP handler contaminates ALL 20 hops beyond 5.
    let env = handle_swarm_rewind(
        &conn,
        &json!({
            param_names::TO: root.id,
            param_names::MAX_DEPTH: 20,
        }),
    )
    .expect("mcp swarm_rewind 20 hops");
    assert_eq!(env["descendants_total"], 20);
    assert_eq!(env["descendants_stamped"], 20);
    assert_eq!(env["truncated"], false);
    assert_eq!(env["max_depth_reached"], 20);
    assert_eq!(env["include_recall_consumers"], false);
    assert_eq!(env["recall_consumers_found"], 0);

    for (hop, m) in chain.iter().enumerate() {
        let (state, meta) = read_state_and_meta_sqlite(&conn, &m.id);
        assert_eq!(
            state,
            LifecycleState::Contaminated,
            "hop {hop} must be contaminated"
        );
        if hop > 0 {
            assert_eq!(
                meta[CONTAMINATION_METADATA_KEY]["provenance_kind"], PROVENANCE_EXPLICIT_LINK,
                "hop {hop} provenance_kind"
            );
        }
    }
}

#[test]
fn sqlite_truncation_flag_and_cycle_safety_hold() {
    let _key_guard = key_dir_sandbox::pin();
    let conn = db::open(std::path::Path::new(":memory:")).expect("open memory db");

    // Bounds validation: 0 and > 256 are rejected.
    assert!(lineage_descendants_deep(&conn, "root", 0, false, 3_600).is_err());
    assert!(
        lineage_descendants_deep(&conn, "root", LINEAGE_MAX_SUPPORTED_DEPTH + 1, false, 3_600)
            .is_err()
    );

    // 8-hop chain: depth=5 truncates, depth=8 does not.
    let chain8 = seed_chain_sqlite(&conn, "trunc8", 8);
    let w5 = lineage_descendants_deep(&conn, &chain8[0].id, 5, false, 3_600).expect("walk 5");
    assert_eq!(w5.nodes.len(), 5);
    assert!(w5.truncated);
    assert_eq!(w5.max_depth_reached, 5);

    let w8 = lineage_descendants_deep(&conn, &chain8[0].id, 8, false, 3_600).expect("walk 8");
    assert_eq!(w8.nodes.len(), 8);
    assert!(!w8.truncated);
    assert_eq!(w8.max_depth_reached, 8);

    // 6-hop cyclic graph (h6 -> root and h4 -> h2, seeded directly in
    // memory_links to exercise the walker's cycle guard): terminates cleanly, no false truncation.
    let cyc = seed_chain_sqlite(&conn, "cyc6", 6);
    let now = chrono::Utc::now().to_rfc3339();
    conn.execute(
        "INSERT INTO memory_links (source_id, target_id, relation, created_at) VALUES (?1, ?2, 'derives_from', ?3)",
        rusqlite::params![&cyc[0].id, &cyc[6].id, &now],
    )
    .expect("back-edge to root");
    conn.execute(
        "INSERT INTO memory_links (source_id, target_id, relation, created_at) VALUES (?1, ?2, 'derives_from', ?3)",
        rusqlite::params![&cyc[2].id, &cyc[4].id, &now],
    )
    .expect("internal cycle edge");

    let wc = lineage_descendants_deep(&conn, &cyc[0].id, 20, false, 3_600).expect("cyclic walk");
    assert_eq!(wc.nodes.len(), 6);
    assert!(!wc.truncated);
    assert_eq!(wc.max_depth_reached, 6);
}

#[test]
fn sqlite_include_recall_consumers_catches_unlinked_paraphrases() {
    let _key_guard = key_dir_sandbox::pin();
    let conn = db::open(std::path::Path::new(":memory:")).expect("open memory db");

    let t0 = chrono::Utc::now();
    let pre_ts = (t0 - chrono::Duration::seconds(120)).to_rfc3339();
    let post_ts = (t0 + chrono::Duration::seconds(30)).to_rfc3339();

    let root = make_mem(TEST_NS, "poisoned-root", "ai:origin", t0.to_rfc3339());
    let unlinked_explicit = make_mem(
        TEST_NS,
        "paraphrase-explicit",
        "ai:consumer-a",
        post_ts.clone(),
    );
    let unlinked_temporal = make_mem(
        TEST_NS,
        "paraphrase-temporal",
        "ai:consumer-b",
        post_ts.clone(),
    );
    let derived_from_temporal = make_mem(
        TEST_NS,
        "derived-from-temporal",
        "ai:consumer-c",
        post_ts.clone(),
    );
    let pre_recall_write = make_mem(TEST_NS, "before-recall", "ai:consumer-b", pre_ts);
    let unrelated_agent = make_mem(TEST_NS, "unrelated", "ai:other", post_ts);

    for m in [
        &root,
        &unlinked_explicit,
        &unlinked_temporal,
        &derived_from_temporal,
        &pre_recall_write,
        &unrelated_agent,
    ] {
        db::insert(&conn, m).expect("insert memory");
    }
    // Only link derived_from_temporal -> unlinked_temporal (NO explicit link to root!).
    db::create_link(
        &conn,
        &derived_from_temporal.id,
        &unlinked_temporal.id,
        "derives_from",
    )
    .expect("link child of temporal consumer");

    // Path A: recall observation with explicit consumed_by_memory_id.
    let recall_a = uuid::Uuid::new_v4().to_string();
    record_recall_with_identity(
        &conn,
        &recall_a,
        &[Candidate {
            memory_id: &root.id,
            retriever: "hybrid",
            rank: 0,
            score: 0.95,
        }],
        Some("ai:consumer-a"),
        Some(TEST_NS),
    )
    .expect("record recall a");
    mark_consumed(&conn, &recall_a, &[root.id.as_str()], &unlinked_explicit.id)
        .expect("mark consumed");

    // Path B: recall observation with same-agent temporal post-recall write (never marked consumed).
    let recall_b = uuid::Uuid::new_v4().to_string();
    record_recall_with_identity(
        &conn,
        &recall_b,
        &[Candidate {
            memory_id: &root.id,
            retriever: "hybrid",
            rank: 0,
            score: 0.91,
        }],
        Some("ai:consumer-b"),
        Some(TEST_NS),
    )
    .expect("record recall b");

    // Default (include_recall_consumers = false): dry-run sees 0 descendants.
    let dry_off = swarm_rewind_with_options(
        &conn,
        &root.id,
        10,
        "ai:admin",
        "memory",
        &[],
        true,
        &SwarmRewindOptions::default(),
    )
    .expect("dry run default");
    assert_eq!(dry_off.descendants_total, 0);
    assert_eq!(dry_off.recall_consumers_found, 0);
    assert!(!dry_off.include_recall_consumers);

    // Enabled (include_recall_consumers = true) via MCP handler: catches both + transitive child.
    let env = handle_swarm_rewind(
        &conn,
        &json!({
            param_names::TO: root.id,
            param_names::MAX_DEPTH: 10,
            param_names::INCLUDE_RECALL_CONSUMERS: true,
        }),
    )
    .expect("mcp swarm_rewind with recall consumers");
    assert_eq!(env["include_recall_consumers"], true);
    assert_eq!(env["recall_consumers_found"], 2);
    assert_eq!(env["descendants_stamped"], 3);
    assert_eq!(env["truncated"], false);

    let (st_exp, meta_exp) = read_state_and_meta_sqlite(&conn, &unlinked_explicit.id);
    assert_eq!(st_exp, LifecycleState::Contaminated);
    assert_eq!(
        meta_exp[CONTAMINATION_METADATA_KEY]["provenance_kind"],
        PROVENANCE_RECALL_CONSUMER
    );

    let (st_tmp, meta_tmp) = read_state_and_meta_sqlite(&conn, &unlinked_temporal.id);
    assert_eq!(st_tmp, LifecycleState::Contaminated);
    assert_eq!(
        meta_tmp[CONTAMINATION_METADATA_KEY]["provenance_kind"],
        PROVENANCE_RECALL_CONSUMER
    );

    let (st_child, meta_child) = read_state_and_meta_sqlite(&conn, &derived_from_temporal.id);
    assert_eq!(st_child, LifecycleState::Contaminated);
    assert_eq!(
        meta_child[CONTAMINATION_METADATA_KEY]["provenance_kind"],
        PROVENANCE_EXPLICIT_LINK
    );

    let (st_pre, _) = read_state_and_meta_sqlite(&conn, &pre_recall_write.id);
    assert_eq!(st_pre, LifecycleState::Open);
    let (st_other, _) = read_state_and_meta_sqlite(&conn, &unrelated_agent.id);
    assert_eq!(st_other, LifecycleState::Open);
}

#[cfg(feature = "sal-postgres")]
mod pg_cells {
    use super::*;
    use ai_memory::store::CallerContext;
    use ai_memory::store::postgres::PostgresStore;
    use ai_memory::store::{MemoryStoreCognition, MemoryStoreCore, MemoryStoreSafety};

    async fn connect_pg() -> Option<PostgresStore> {
        let url = std::env::var("AI_MEMORY_TEST_POSTGRES_URL").ok()?;
        let store = PostgresStore::connect(&url)
            .await
            .expect("connect postgres");
        Some(store)
    }

    async fn seed_chain_pg(store: &PostgresStore, ns: &str, hops: usize) -> Vec<Memory> {
        let ctx = CallerContext::for_agent("ai:chain");
        let now = chrono::Utc::now().to_rfc3339();
        let mut chain = Vec::with_capacity(hops + 1);
        for i in 0..=hops {
            let m = make_mem(ns, &format!("pg-hop-{i}"), "ai:chain", now.clone());
            store.store(&ctx, &m).await.expect("pg store node");
            chain.push(m);
        }
        for i in 1..=hops {
            store
                .link(&ctx, &make_link(&chain[i].id, &chain[i - 1].id))
                .await
                .expect("pg insert link");
        }
        chain
    }

    #[tokio::test]
    #[ignore = "requires live PostgreSQL via AI_MEMORY_TEST_POSTGRES_URL"]
    async fn pg_deep_10_hop_and_20_hop_cascades_contaminate_all_hops() {
        let _key_guard = key_dir_sandbox::pin();
        let Some(store) = connect_pg().await else {
            return;
        };
        let ns = format!("{TEST_NS}-pg-{}", uuid::Uuid::new_v4().simple());
        let chain = seed_chain_pg(&store, &ns, 20).await;
        let root = &chain[0];

        let walk10 = store
            .lineage_descendants_deep_pg(&root.id, 10, false, 3_600)
            .await
            .expect("pg 10-hop deep walk");
        assert_eq!(walk10.nodes.len(), 10);
        assert!(walk10.truncated);
        assert_eq!(walk10.max_depth_reached, 10);

        let admin = CallerContext::for_admin("ai:pg-admin");
        let report = store
            .swarm_rewind_with_options(
                &admin,
                &root.id,
                20,
                "memory",
                &[],
                false,
                &SwarmRewindOptions::default(),
            )
            .await
            .expect("pg 20-hop rewind");
        assert_eq!(report.descendants_total, 20);
        assert_eq!(report.descendants_stamped, 20);
        assert!(!report.truncated);
        assert_eq!(report.max_depth_reached, 20);
        assert_eq!(report.recall_consumers_found, 0);

        for (hop, m) in chain.iter().enumerate() {
            let row = store
                .get_any(&m.id)
                .await
                .expect("pg get_any")
                .expect("row exists");
            assert_eq!(
                row.lifecycle_state,
                LifecycleState::Contaminated,
                "pg hop {hop} contaminated"
            );
            if hop > 0 {
                assert_eq!(
                    row.metadata[CONTAMINATION_METADATA_KEY]["provenance_kind"],
                    PROVENANCE_EXPLICIT_LINK
                );
            }
        }
    }

    #[tokio::test]
    #[ignore = "requires live PostgreSQL via AI_MEMORY_TEST_POSTGRES_URL"]
    async fn pg_truncation_and_cycle_safety() {
        let _key_guard = key_dir_sandbox::pin();
        let Some(store) = connect_pg().await else {
            return;
        };
        assert!(
            store
                .lineage_descendants_deep_pg("root", 0, false, 3_600)
                .await
                .is_err()
        );
        assert!(
            store
                .lineage_descendants_deep_pg("root", LINEAGE_MAX_SUPPORTED_DEPTH + 1, false, 3_600)
                .await
                .is_err()
        );

        let ns = format!("{TEST_NS}-pg-cyc-{}", uuid::Uuid::new_v4().simple());
        let cyc = seed_chain_pg(&store, &ns, 6).await;
        sqlx::query(
            "INSERT INTO memory_links (source_id, target_id, relation, created_at) \
             VALUES ($1, $2, 'derives_from', NOW())",
        )
        .bind(&cyc[0].id)
        .bind(&cyc[6].id)
        .execute(store.pool())
        .await
        .expect("pg cycle edge");

        let w4 = store
            .lineage_descendants_deep_pg(&cyc[0].id, 4, false, 3_600)
            .await
            .expect("pg walk 4");
        assert_eq!(w4.nodes.len(), 4);
        assert!(w4.truncated);
        assert_eq!(w4.max_depth_reached, 4);

        let wc = store
            .lineage_descendants_deep_pg(&cyc[0].id, 20, false, 3_600)
            .await
            .expect("pg cyclic walk");
        assert_eq!(wc.nodes.len(), 6);
        assert!(!wc.truncated);
        assert_eq!(wc.max_depth_reached, 6);
    }

    #[tokio::test]
    #[ignore = "requires live PostgreSQL via AI_MEMORY_TEST_POSTGRES_URL"]
    async fn pg_include_recall_consumers_catches_unlinked_paraphrases() {
        let _key_guard = key_dir_sandbox::pin();
        let Some(store) = connect_pg().await else {
            return;
        };
        let ns = format!("{TEST_NS}-pg-rc-{}", uuid::Uuid::new_v4().simple());
        let ctx_origin = CallerContext::for_agent("ai:origin");
        let ctx_a = CallerContext::for_agent("ai:consumer-a");
        let ctx_b = CallerContext::for_agent("ai:consumer-b");
        let ctx_c = CallerContext::for_agent("ai:consumer-c");
        let ctx_other = CallerContext::for_agent("ai:other");

        let t0 = chrono::Utc::now();
        let pre_ts = (t0 - chrono::Duration::seconds(120)).to_rfc3339();
        let post_ts = (t0 + chrono::Duration::seconds(30)).to_rfc3339();

        let root = make_mem(&ns, "pg-poisoned-root", "ai:origin", t0.to_rfc3339());
        let unlinked_explicit = make_mem(
            &ns,
            "pg-paraphrase-explicit",
            "ai:consumer-a",
            post_ts.clone(),
        );
        let unlinked_temporal = make_mem(
            &ns,
            "pg-paraphrase-temporal",
            "ai:consumer-b",
            post_ts.clone(),
        );
        let derived_from_temporal = make_mem(
            &ns,
            "pg-derived-from-temporal",
            "ai:consumer-c",
            post_ts.clone(),
        );
        let pre_recall_write = make_mem(&ns, "pg-before-recall", "ai:consumer-b", pre_ts);
        let unrelated_agent = make_mem(&ns, "pg-unrelated", "ai:other", post_ts);

        store.store(&ctx_origin, &root).await.expect("store root");
        store
            .store(&ctx_a, &unlinked_explicit)
            .await
            .expect("store explicit");
        store
            .store(&ctx_b, &unlinked_temporal)
            .await
            .expect("store temporal");
        store
            .store(&ctx_c, &derived_from_temporal)
            .await
            .expect("store derived");
        store
            .store(&ctx_b, &pre_recall_write)
            .await
            .expect("store pre");
        store
            .store(&ctx_other, &unrelated_agent)
            .await
            .expect("store unrelated");
        store
            .link(
                &ctx_c,
                &make_link(&derived_from_temporal.id, &unlinked_temporal.id),
            )
            .await
            .expect("link derived -> temporal");

        // Path A: recall observation + mark_recall_consumed.
        let recall_a = uuid::Uuid::new_v4().to_string();
        store
            .recall_observation_insert(
                &recall_a,
                &[(root.id.clone(), "hybrid".to_string(), 0, 0.95)],
                Some("ai:consumer-a"),
                Some(&ns),
            )
            .await
            .expect("pg record recall a");
        store
            .mark_recall_consumed(
                &recall_a,
                std::slice::from_ref(&root.id),
                &unlinked_explicit.id,
                Some("ai:consumer-a"),
            )
            .await
            .expect("pg mark consumed");

        // Path B: same-agent temporal recall observation.
        let recall_b = uuid::Uuid::new_v4().to_string();
        store
            .recall_observation_insert(
                &recall_b,
                &[(root.id.clone(), "hybrid".to_string(), 0, 0.91)],
                Some("ai:consumer-b"),
                Some(&ns),
            )
            .await
            .expect("pg record recall b");

        let admin = CallerContext::for_admin("ai:pg-admin");

        // Default (include_recall_consumers = false): dry-run sees 0 descendants.
        let dry_off = store
            .swarm_rewind_with_options(
                &admin,
                &root.id,
                10,
                "memory",
                &[],
                true,
                &SwarmRewindOptions::default(),
            )
            .await
            .expect("pg dry run default");
        assert_eq!(dry_off.descendants_total, 0);
        assert_eq!(dry_off.recall_consumers_found, 0);

        // Enabled (include_recall_consumers = true): catches both + transitive child.
        let opts = SwarmRewindOptions {
            include_recall_consumers: true,
            ..SwarmRewindOptions::default()
        };
        let report = store
            .swarm_rewind_with_options(&admin, &root.id, 10, "memory", &[], false, &opts)
            .await
            .expect("pg rewind with recall consumers");
        assert!(report.include_recall_consumers);
        assert_eq!(report.recall_consumers_found, 2);
        assert_eq!(report.descendants_stamped, 3);
        assert!(!report.truncated);

        let row_exp = store
            .get_any(&unlinked_explicit.id)
            .await
            .expect("get explicit")
            .expect("exists");
        assert_eq!(row_exp.lifecycle_state, LifecycleState::Contaminated);
        assert_eq!(
            row_exp.metadata[CONTAMINATION_METADATA_KEY]["provenance_kind"],
            PROVENANCE_RECALL_CONSUMER
        );

        let row_tmp = store
            .get_any(&unlinked_temporal.id)
            .await
            .expect("get temporal")
            .expect("exists");
        assert_eq!(row_tmp.lifecycle_state, LifecycleState::Contaminated);
        assert_eq!(
            row_tmp.metadata[CONTAMINATION_METADATA_KEY]["provenance_kind"],
            PROVENANCE_RECALL_CONSUMER
        );

        let row_child = store
            .get_any(&derived_from_temporal.id)
            .await
            .expect("get child")
            .expect("exists");
        assert_eq!(row_child.lifecycle_state, LifecycleState::Contaminated);
        assert_eq!(
            row_child.metadata[CONTAMINATION_METADATA_KEY]["provenance_kind"],
            PROVENANCE_EXPLICIT_LINK
        );

        let row_pre = store
            .get_any(&pre_recall_write.id)
            .await
            .expect("get pre")
            .expect("exists");
        assert_eq!(row_pre.lifecycle_state, LifecycleState::Open);

        let row_other = store
            .get_any(&unrelated_agent.id)
            .await
            .expect("get other")
            .expect("exists");
        assert_eq!(row_other.lifecycle_state, LifecycleState::Open);
    }
}
