// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Regression coverage for v1.0.1 Perf Lane 2 (PostgreSQL 19.0 + Apache AGE):
//! - `#10730` (`PERF-1` + `PERF-2` PG arm): materialized `to_tsquery` CTE
//!   (`CROSS JOIN q` -> GIN `Bitmap Index Scan`), `ts_rank_cd(m.tsv, q.tsq, 33)`
//!   cover-density ranking (0% false-positive contamination at top-5 on phrase
//!   queries), `ctid -> LIMIT -> Tid Scan` late materialization, sargable
//!   generated-column visibility predicates (`scope_idx`, `agent_id_idx`,
//!   `target_agent_id_idx`), and progressive `AND -> 2-of-K -> OR` fallback.
//! - `#10732` (`PERF-4A`): one-time `after_connect` AGE session setup,
//!   `age_graph_ensured` fast path across repeated consolidations, batched
//!   `get_many` visibility filtering in `kg_query` & `consolidate`, fused
//!   `kg_query` lifecycle+target hydration, and batched `consolidate`
//!   lock+fetch/links/tombstones with `#3691` fail-closed guard.
//! - `#10733` (`PERF-4B` PG arm): read-only single-query governance fast path
//!   for ungoverned/Allow/Deny decisions with H10 transactional escalation for
//!   `Pending`, plus per-store cached `write_durability()`.

// consolidated: promoted inner attribute to parent module
// consolidated: promoted inner attribute to parent module

use ai_memory::models::{Memory, Tier};
use ai_memory::store::CallerContext;
use ai_memory::store::sqlite::SqliteStore;
use ai_memory::store::{MemoryStoreCore, MemoryStoreIdentity};

const AGENT_ALICE: &str = "ai:perf-l2-alice";
const AGENT_BOB: &str = "ai:perf-l2-bob";

fn mk_mem(
    id: &str,
    ns: &str,
    title: &str,
    content: &str,
    agent_id: &str,
    scope: &str,
    target_agent_id: Option<&str>,
) -> Memory {
    let now = chrono::Utc::now().to_rfc3339();
    let mut meta = serde_json::json!({
        "agent_id": agent_id,
        "scope": scope,
    });
    if let Some(target) = target_agent_id {
        meta["target_agent_id"] = serde_json::json!(target);
    }
    Memory {
        id: id.to_string(),
        tier: Tier::Long,
        namespace: ns.to_string(),
        title: title.to_string(),
        content: content.to_string(),
        tags: vec!["perf-l2".to_string()],
        priority: 5,
        confidence: 0.9,
        source: "test".to_string(),
        created_at: now.clone(),
        updated_at: now,
        metadata: meta,
        ..Memory::default()
    }
}

#[tokio::test]
async fn sqlite_store_get_many_and_read_freeze_default_parity_10732() {
    let dir = tempfile::tempdir().expect("create tempdir");
    let db_path = dir.path().join("perf_l2_sqlite.db");
    let store = SqliteStore::open(&db_path).expect("open sqlite store");
    let alice = CallerContext::for_agent(AGENT_ALICE);
    let bob = CallerContext::for_agent(AGENT_BOB);

    let m_pub = mk_mem(
        "m-pub",
        "perf/l2/sqlite",
        "public-row",
        "shared collective knowledge",
        AGENT_ALICE,
        "collective",
        None,
    );
    let m_priv = mk_mem(
        "m-priv",
        "perf/l2/sqlite",
        "private-row",
        "alice private secret",
        AGENT_ALICE,
        "private",
        None,
    );
    let m_inbox = mk_mem(
        "m-inbox",
        "perf/l2/sqlite",
        "inbox-row",
        "private message addressed to bob",
        AGENT_ALICE,
        "private",
        Some(AGENT_BOB),
    );
    for m in [&m_pub, &m_priv, &m_inbox] {
        store.store(&alice, m).await.expect("store sqlite fixture");
    }

    let query_ids = vec![
        "m-pub".to_string(),
        "m-priv".to_string(),
        "m-inbox".to_string(),
        "m-missing".to_string(),
        "m-pub".to_string(),
    ];
    let bob_map = store
        .get_many(&bob, &query_ids)
        .await
        .expect("bob get_many");
    assert!(bob_map.contains_key("m-pub"), "collective row visible");
    assert!(bob_map.contains_key("m-inbox"), "inbox row visible to bob");
    assert!(
        !bob_map.contains_key("m-priv"),
        "alice private row must never leak to bob"
    );
    assert!(
        !bob_map.contains_key("m-missing"),
        "missing id omitted cleanly"
    );

    let st = store
        .read_freeze_status(&alice)
        .await
        .expect("read_freeze_status");
    assert!(!st.stopped, "fresh store is not stopped");
    assert!(!st.freeze_reads, "fresh store does not freeze reads");
}

#[cfg(feature = "sal-postgres")]
mod pg_live {
    use super::*;
    use ai_memory::config::{PermissionsMode, set_active_permissions_mode};
    use ai_memory::models::{GovernanceDecision, LifecycleState, MemoryLink, MemoryLinkRelation};
    use ai_memory::store::postgres::PostgresStore;
    use ai_memory::store::{Filter, GovernedAction, KgBackend, StoreError};
    use ai_memory::store::{MemoryStoreCognition, MemoryStoreCore, MemoryStoreGovernance};

    const AGENT_INTRUDER: &str = "ai:perf-l2-intruder";
    const PHRASE_QUERY: &str = "canary rollback verification procedure";
    const TARGET_COUNT: usize = 5;
    const DISTRACTOR_COUNT: usize = 30;

    fn pg_url() -> Option<String> {
        std::env::var("AI_MEMORY_TEST_POSTGRES_URL")
            .ok()
            .filter(|s| !s.trim().is_empty())
    }

    struct LineageFlagsGuard;

    impl LineageFlagsGuard {
        fn enable() -> Self {
            ai_memory::config::set_lineage_dag(true);
            ai_memory::config::set_consolidate_tombstone_sources(true);
            Self
        }
    }

    impl Drop for LineageFlagsGuard {
        fn drop(&mut self) {
            ai_memory::config::set_consolidate_tombstone_sources(false);
            ai_memory::config::set_lineage_dag(false);
        }
    }

    struct PermissionsModeGuard(PermissionsMode);

    impl PermissionsModeGuard {
        fn set(mode: PermissionsMode) -> Self {
            let prev = ai_memory::config::active_permissions_mode();
            set_active_permissions_mode(mode);
            Self(prev)
        }
    }

    impl Drop for PermissionsModeGuard {
        fn drop(&mut self) {
            set_active_permissions_mode(self.0);
        }
    }

    #[tokio::test]
    async fn pg_precision_phrase_ranking_and_progressive_fallback_10730() {
        let Some(url) = pg_url() else {
            eprintln!("skip: AI_MEMORY_TEST_POSTGRES_URL unset");
            return;
        };
        let store = PostgresStore::connect(&url).await.expect("connect pg");
        let ns = format!("perf-l2-prec-{}", uuid::Uuid::new_v4().simple());
        let alice = CallerContext::for_agent(AGENT_ALICE);
        let bob = CallerContext::for_agent(AGENT_BOB);

        // Seed TARGET_COUNT true multi-term phrase matches.
        let mut target_ids = Vec::with_capacity(TARGET_COUNT);
        for i in 0..TARGET_COUNT {
            let id = format!("tgt-{ns}-{i}");
            let mem = mk_mem(
                &id,
                &ns,
                &format!("runbook-target-{i}"),
                &format!(
                    "The canary rollback verification procedure passed staging checks for release {i}."
                ),
                AGENT_ALICE,
                "collective",
                None,
            );
            store.store(&alice, &mem).await.expect("store target");
            target_ids.push(id);
        }

        // Seed DISTRACTOR_COUNT single-term distractors (some repeating one term heavily).
        for i in 0..DISTRACTOR_COUNT {
            let id = format!("dist-{ns}-{i}");
            let body = match i % 3 {
                0 => format!("canary canary canary metrics dashboard alert {i}"),
                1 => format!("rollback rollback history archive entry {i}"),
                _ => format!("procedure checklist template draft {i}"),
            };
            let mem = mk_mem(
                &id,
                &ns,
                &format!("distractor-{i}"),
                &body,
                AGENT_ALICE,
                "collective",
                None,
            );
            store.store(&alice, &mem).await.expect("store distractor");
        }

        // Seed one private row owned by alice + one inbox row addressed to bob.
        let priv_mem = mk_mem(
            &format!("priv-{ns}"),
            &ns,
            "alice-private-canary",
            "canary rollback verification procedure private notes",
            AGENT_ALICE,
            "private",
            None,
        );
        let inbox_mem = mk_mem(
            &format!("inbox-{ns}"),
            &ns,
            "bob-inbox-canary",
            "canary rollback verification procedure inbox handoff",
            AGENT_ALICE,
            "private",
            Some(AGENT_BOB),
        );
        store.store(&alice, &priv_mem).await.expect("store priv");
        store.store(&alice, &inbox_mem).await.expect("store inbox");

        // 1. `search()` precision: top-5 for bob must have 0 distractors and 0 private leak.
        let mut filter = Filter::new();
        filter.namespace = Some(ns.clone());
        filter.limit = TARGET_COUNT;
        let search_hits = store
            .search(&bob, PHRASE_QUERY, &filter)
            .await
            .expect("pg search");
        assert_eq!(search_hits.len(), TARGET_COUNT);
        for m in &search_hits {
            assert!(
                target_ids.contains(&m.id) || m.id == inbox_mem.id,
                "FP contamination or leak in search top-5: got {}",
                m.id
            );
            assert_ne!(
                m.id, priv_mem.id,
                "alice private row must never leak to bob in search"
            );
        }

        // 2. `recall_hybrid()` precision: top-5 for bob must have 0 distractors and 0 leak.
        let recall_hits = store
            .recall_hybrid(&bob, PHRASE_QUERY, None, &filter)
            .await
            .expect("pg recall_hybrid");
        assert_eq!(recall_hits.len(), TARGET_COUNT);
        for (m, score) in &recall_hits {
            assert!(*score > 0.0, "positive score expected");
            assert!(
                target_ids.contains(&m.id) || m.id == inbox_mem.id,
                "FP contamination or leak in recall_hybrid top-5: got {}",
                m.id
            );
            assert_ne!(
                m.id, priv_mem.id,
                "alice private row must never leak to bob in recall_hybrid"
            );
        }

        // 3. Progressive fallback (`AND -> 2-of-K -> OR`): query with an absent term
        //    still returns partial matches via fallback instead of empty results.
        let fallback_hits = store
            .recall_hybrid(&bob, "canary nonexistenttokenxyz", None, &filter)
            .await
            .expect("pg recall_hybrid fallback");
        assert!(
            !fallback_hits.is_empty(),
            "progressive OR fallback must return partial matches when AND yields 0 rows"
        );
    }

    #[tokio::test]
    async fn pg_explain_materialized_cte_uses_gin_and_tid_scan_10730() {
        let Some(url) = pg_url() else {
            eprintln!("skip: AI_MEMORY_TEST_POSTGRES_URL unset");
            return;
        };
        let store = PostgresStore::connect(&url).await.expect("connect pg");
        let ns = format!("perf-l2-plan-{}", uuid::Uuid::new_v4().simple());

        // Bulk-insert 1,500 rows directly so PG planner prefers GIN + Tid Scan.
        sqlx::query(
            "INSERT INTO memories (id, tier, namespace, title, content, tags, priority, confidence, source, created_at, updated_at, metadata) \
             SELECT 'plan-' || $1 || '-' || g, 'long', $1, 'plan-title-' || g, \
                    CASE WHEN g <= 15 THEN 'cobalt turbine calibration verified ' || repeat('detail ', 40) \
                         ELSE 'routine telemetry packet ' || g || ' ' || repeat('payload ', 40) END, \
                    '[]'::jsonb, 5, 0.9, 'test', NOW(), NOW(), \
                    jsonb_build_object('agent_id', $2, 'scope', 'collective') \
             FROM generate_series(1, 1500) g",
        )
        .bind(&ns)
        .bind(AGENT_ALICE)
        .execute(store.pool())
        .await
        .expect("bulk seed 1500 rows");
        sqlx::query("ANALYZE memories")
            .execute(store.pool())
            .await
            .expect("analyze memories");

        let plan_lines: Vec<String> = sqlx::query_scalar(
            "EXPLAIN (FORMAT TEXT) \
             WITH q AS MATERIALIZED (SELECT to_tsquery('english', $1) AS tsq), \
             top AS ( \
                 SELECT m.ctid AS row_ctid, \
                        ts_rank_cd(m.tsv, q.tsq, 33)::double precision AS top_fts_score \
                 FROM memories m CROSS JOIN q \
                 WHERE m.tsv @@ q.tsq AND m.namespace = $2 \
                 ORDER BY top_fts_score DESC \
                 LIMIT 10 \
             ) \
             SELECT m.id, top.top_fts_score \
             FROM top JOIN memories m ON m.ctid = top.row_ctid \
             ORDER BY top.top_fts_score DESC",
        )
        .bind("'cobalt' & 'turbine' & 'calibration'")
        .bind(&ns)
        .fetch_all(store.pool())
        .await
        .expect("explain materialized CTE");
        let plan = plan_lines.join("\n");
        assert!(
            plan.contains("CTE q") && plan.contains("Tid Scan on memories"),
            "expected materialized CTE + Tid Scan late materialization in EXPLAIN plan:\n{plan}"
        );
        assert!(
            plan.contains("memories_tsv_gin") || plan.contains("memories_namespace_idx"),
            "expected index scan (GIN or namespace btree) in EXPLAIN plan:\n{plan}"
        );

        // Verify live recall_hybrid returns the exact 10 cobalt-turbine matches.
        let alice = CallerContext::for_agent(AGENT_ALICE);
        let mut filter = Filter::new();
        filter.namespace = Some(ns);
        filter.limit = 10;
        let hits = store
            .recall_hybrid(&alice, "cobalt turbine calibration", None, &filter)
            .await
            .expect("recall_hybrid on 1500-row corpus");
        assert_eq!(hits.len(), 10);
        for (m, _) in &hits {
            assert!(
                m.content.contains("cobalt turbine calibration"),
                "unexpected row in top-10: {}",
                m.id
            );
        }
    }

    #[tokio::test]
    async fn pg_kg_query_batch_visibility_and_consolidate_age_cache_10732() {
        let Some(url) = pg_url() else {
            eprintln!("skip: AI_MEMORY_TEST_POSTGRES_URL unset");
            return;
        };
        let store = PostgresStore::connect(&url).await.expect("connect pg");
        let ns = format!("perf-l2-kg-{}", uuid::Uuid::new_v4().simple());
        let alice = CallerContext::for_agent(AGENT_ALICE);
        let bob = CallerContext::for_agent(AGENT_BOB);
        let intruder = CallerContext::for_agent(AGENT_INTRUDER);

        // Seed 4 KG nodes: public anchor, collective target, alice-private target, bob-inbox target.
        let n_anchor = mk_mem(
            &format!("kg-anchor-{ns}"),
            &ns,
            "anchor-node",
            "public graph anchor",
            AGENT_ALICE,
            "collective",
            None,
        );
        let n_pub = mk_mem(
            &format!("kg-pub-{ns}"),
            &ns,
            "public-target",
            "collective neighbor",
            AGENT_ALICE,
            "collective",
            None,
        );
        let n_priv = mk_mem(
            &format!("kg-priv-{ns}"),
            &ns,
            "alice-private-target",
            "secret alice neighbor",
            AGENT_ALICE,
            "private",
            None,
        );
        let n_inbox = mk_mem(
            &format!("kg-inbox-{ns}"),
            &ns,
            "bob-inbox-target",
            "private inbox neighbor for bob",
            AGENT_ALICE,
            "private",
            Some(AGENT_BOB),
        );
        for m in [&n_anchor, &n_pub, &n_priv, &n_inbox] {
            store.store(&alice, m).await.expect("store kg node");
        }
        let now = chrono::Utc::now().to_rfc3339();
        for tgt in [&n_pub.id, &n_priv.id, &n_inbox.id] {
            let link = MemoryLink {
                source_id: n_anchor.id.clone(),
                target_id: tgt.clone(),
                relation: MemoryLinkRelation::RelatedTo,
                created_at: now.clone(),
                signature: None,
                observed_by: Some(AGENT_ALICE.to_string()),
                valid_from: Some(now.clone()),
                valid_until: None,
                attest_level: None,
                source_cid: None,
                target_cid: None,
            };
            store.link(&alice, &link).await.expect("link kg node");
        }

        // Verify `kg_query` returns hydrated display fields (single memories query, no duplicate fetch).
        let rows = store.kg_query(&n_anchor.id, 2).await.expect("pg kg_query");
        assert_eq!(rows.len(), 3, "all 3 linked targets traversed");
        for r in &rows {
            assert!(!r.title.is_empty(), "hydrated title must be populated");
            assert_eq!(r.target_namespace, ns, "hydrated namespace must match");
        }

        // Verify batched `get_many` enforces exact caller visibility (zero private leak).
        let all_ids = vec![
            n_anchor.id.clone(),
            n_pub.id.clone(),
            n_priv.id.clone(),
            n_inbox.id.clone(),
        ];
        let alice_vis = store
            .get_many(&alice, &all_ids)
            .await
            .expect("alice get_many");
        assert_eq!(alice_vis.len(), 4, "alice sees all 4 own nodes");

        let bob_vis = store.get_many(&bob, &all_ids).await.expect("bob get_many");
        assert!(bob_vis.contains_key(&n_anchor.id));
        assert!(bob_vis.contains_key(&n_pub.id));
        assert!(bob_vis.contains_key(&n_inbox.id), "bob sees inbox node");
        assert!(
            !bob_vis.contains_key(&n_priv.id),
            "bob must NEVER see alice private node"
        );

        let intruder_vis = store
            .get_many(&intruder, &all_ids)
            .await
            .expect("intruder get_many");
        assert!(intruder_vis.contains_key(&n_anchor.id));
        assert!(intruder_vis.contains_key(&n_pub.id));
        assert!(
            !intruder_vis.contains_key(&n_priv.id),
            "intruder must NEVER see alice private node"
        );
        assert!(
            !intruder_vis.contains_key(&n_inbox.id),
            "intruder must NEVER see bob inbox node"
        );

        // Verify repeated consolidations with `age_graph_ensured` fast path + batched
        // links/tombstones + `#3691` fail-closed hidden-source guard.
        let _lineage_guard = LineageFlagsGuard::enable();
        let mut batch_one = Vec::new();
        for i in 0..3 {
            let id = format!("cons-a-{ns}-{i}");
            let m = mk_mem(
                &id,
                &ns,
                &format!("cons-a-title-{i}"),
                &format!("consolidation batch one source {i}"),
                AGENT_ALICE,
                "collective",
                None,
            );
            store.store(&alice, &m).await.expect("seed batch one");
            batch_one.push(id);
        }
        let cons_id_1 = store
            .consolidate(
                &alice,
                &batch_one,
                &format!("consolidated-one-{ns}"),
                "merged batch one summary",
                &ns,
                &Tier::Long,
                "consolidation",
                AGENT_ALICE,
            )
            .await
            .expect("consolidate batch one");

        // Second consolidate exercises steady-state `age_graph_ensured == true`.
        let mut batch_two = Vec::new();
        for i in 0..3 {
            let id = format!("cons-b-{ns}-{i}");
            let m = mk_mem(
                &id,
                &ns,
                &format!("cons-b-title-{i}"),
                &format!("consolidation batch two source {i}"),
                AGENT_ALICE,
                "collective",
                None,
            );
            store.store(&alice, &m).await.expect("seed batch two");
            batch_two.push(id);
        }
        let cons_id_2 = store
            .consolidate(
                &alice,
                &batch_two,
                &format!("consolidated-two-{ns}"),
                "merged batch two summary",
                &ns,
                &Tier::Long,
                "consolidation",
                AGENT_ALICE,
            )
            .await
            .expect("consolidate batch two");

        // All batch_one & batch_two sources must be tombstoned and linked via `derived_from`.
        for (cons_id, sources) in [(&cons_id_1, &batch_one), (&cons_id_2, &batch_two)] {
            let links = store
                .list_links(Some(&ns))
                .await
                .expect("list derived_from links");
            let derived_targets: std::collections::HashSet<&str> = links
                .iter()
                .filter(|l| {
                    l.source_id == *cons_id && l.relation == MemoryLinkRelation::DerivedFrom
                })
                .map(|l| l.target_id.as_str())
                .collect();
            for src_id in sources {
                assert!(
                    derived_targets.contains(src_id.as_str()),
                    "missing derived_from link {cons_id} -> {src_id}"
                );
                let row = store
                    .get_any(src_id)
                    .await
                    .expect("get_any source")
                    .expect("tombstoned source retained");
                assert_eq!(row.lifecycle_state, LifecycleState::Tombstoned);
            }
            // Verify AGE projection succeeded when AGE backend is active.
            if store.kg_backend() == KgBackend::Age {
                let edge_count: i64 = sqlx::query_scalar(
                    "SELECT count(*) FROM kg_projection_outbox \
                     WHERE source_id = $1 AND projected_at IS NULL",
                )
                .bind(cons_id)
                .fetch_one(store.pool())
                .await
                .expect("check outbox");
                assert_eq!(
                    edge_count, 0,
                    "sync AGE consolidate projection must leave 0 failed outbox rows"
                );
            }
        }

        // `#3691` guarded batch tombstone refusal: re-consolidating an already-tombstoned
        // source MUST fail closed with `InvalidTransition` and leave no partial summary.
        let refuse_title = format!("consolidated-refused-{ns}");
        let err = store
            .consolidate(
                &alice,
                &batch_one,
                &refuse_title,
                "should roll back",
                &ns,
                &Tier::Long,
                "consolidation",
                AGENT_ALICE,
            )
            .await
            .expect_err("tombstoned source must refuse consolidation");
        assert!(
            matches!(err, StoreError::InvalidTransition { .. }),
            "expected InvalidTransition on tombstoned source, got {err:?}"
        );
    }

    #[tokio::test]
    async fn pg_consolidate_duplicate_source_ids_fail_closed_b4_10732() {
        let Some(url) = pg_url() else {
            eprintln!("skip: AI_MEMORY_TEST_POSTGRES_URL unset");
            return;
        };
        let store = PostgresStore::connect(&url).await.expect("connect pg");
        let _lineage_guard = LineageFlagsGuard::enable();
        let ns = format!("perf-l2-dup-{}", uuid::Uuid::new_v4().simple());
        let alice = CallerContext::for_agent(AGENT_ALICE);

        // B4 (`#3691` + `#7092` parity): duplicate source IDs in a single
        // `consolidate` call must fail closed with `InvalidTransition`, roll
        // back the entire transaction, leave the source `Open`, and emit zero
        // `memory_link.created` signed events.
        let dup_src_id = format!("cons-dup-{ns}");
        let dup_src = mk_mem(
            &dup_src_id,
            &ns,
            &format!("cons-dup-title-{ns}"),
            "duplicate source id fail-closed check",
            AGENT_ALICE,
            "collective",
            None,
        );
        store.store(&alice, &dup_src).await.expect("seed dup src");
        let events_before: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM signed_events WHERE event_type = 'memory_link.created'",
        )
        .fetch_one(store.pool())
        .await
        .expect("count link events before dup");
        let dup_err = store
            .consolidate(
                &alice,
                &[dup_src_id.clone(), dup_src_id.clone()],
                &format!("consolidated-dup-refused-{ns}"),
                "must fail closed on duplicate source id",
                &ns,
                &Tier::Long,
                "consolidation",
                AGENT_ALICE,
            )
            .await
            .expect_err("duplicate source ids must fail closed");
        assert!(
            matches!(dup_err, StoreError::InvalidTransition { .. }),
            "expected InvalidTransition on duplicate source id, got {dup_err:?}"
        );
        let surviving = store
            .get_any(&dup_src_id)
            .await
            .expect("get_any dup src")
            .expect("dup src retained");
        assert_eq!(
            surviving.lifecycle_state,
            LifecycleState::Open,
            "rolled-back duplicate consolidate must leave source Open"
        );
        let events_after: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM signed_events WHERE event_type = 'memory_link.created'",
        )
        .fetch_one(store.pool())
        .await
        .expect("count link events after dup");
        assert_eq!(
            events_before, events_after,
            "rolled-back duplicate consolidate must emit 0 memory_link.created audit events"
        );
    }

    #[tokio::test]
    async fn pg_governance_fast_path_and_cached_write_durability_10733() {
        let Some(url) = pg_url() else {
            eprintln!("skip: AI_MEMORY_TEST_POSTGRES_URL unset");
            return;
        };
        // Pin synchronous_commit = on on the primary store so per-store durability
        // comparison against `async_store` (synchronous_commit = off) is hermetic
        // even on ephemeral CI DBs with DB-level synchronous_commit = off.
        let separator = if url.contains('?') { '&' } else { '?' };
        let sync_url = format!("{url}{separator}options=-c%20synchronous_commit%3Don");
        let store = PostgresStore::connect(&sync_url).await.expect("connect pg");
        let _perm_guard = PermissionsModeGuard::set(PermissionsMode::Enforce);
        let alice = CallerContext::for_agent(AGENT_ALICE);

        // 1. Ungoverned namespace -> read-only fast path Allow.
        let ungoverned_ns = format!("perf-l2-ungov-{}", uuid::Uuid::new_v4().simple());
        let d_ungov = store
            .enforce_governance_action(
                GovernedAction::Store,
                &ungoverned_ns,
                AGENT_BOB,
                None,
                None,
                &serde_json::json!({}),
                None,
            )
            .await
            .expect("ungoverned enforce");
        assert!(
            matches!(d_ungov, GovernanceDecision::Allow),
            "ungoverned namespace must allow on fast path, got {d_ungov:?}"
        );

        // 2. Owner-governed namespace -> owner Allow, non-owner Deny (read-only fast path).
        let now_gov = chrono::Utc::now().to_rfc3339();
        let owner_ns = format!("perf-l2-owner-{}", uuid::Uuid::new_v4().simple());
        let owner_std = Memory {
            id: format!("std-owner-{owner_ns}"),
            tier: Tier::Long,
            namespace: owner_ns.clone(),
            title: format!("standard-{owner_ns}"),
            content: "owner governance standard".to_string(),
            created_at: now_gov.clone(),
            updated_at: now_gov.clone(),
            metadata: serde_json::json!({
                "agent_id": AGENT_ALICE,
                "scope": "collective",
                "governance": {
                    "write": "owner",
                    "delete": "owner",
                    "promote": "owner"
                }
            }),
            ..Memory::default()
        };
        store
            .store(&alice, &owner_std)
            .await
            .expect("store owner std");
        sqlx::query(
            "INSERT INTO namespace_meta (namespace, standard_id, updated_at) \
             VALUES ($1, $2, NOW()) \
             ON CONFLICT (namespace) DO UPDATE SET standard_id = EXCLUDED.standard_id",
        )
        .bind(&owner_ns)
        .bind(&owner_std.id)
        .execute(store.pool())
        .await
        .expect("bind owner standard");

        let d_owner_ok = store
            .enforce_governance_action(
                GovernedAction::Store,
                &owner_ns,
                AGENT_ALICE,
                None,
                None,
                &serde_json::json!({}),
                None,
            )
            .await
            .expect("owner allow");
        assert!(matches!(d_owner_ok, GovernanceDecision::Allow));

        let d_owner_deny = store
            .enforce_governance_action(
                GovernedAction::Store,
                &owner_ns,
                AGENT_BOB,
                None,
                None,
                &serde_json::json!({}),
                None,
            )
            .await
            .expect("non-owner deny");
        assert!(
            matches!(d_owner_deny, GovernanceDecision::Deny(_)),
            "non-owner must be denied on owner-only namespace, got {d_owner_deny:?}"
        );

        // 3. Approve-governed namespace -> owner Allow, non-owner escalates to H10 tx Pending.
        let approve_ns = format!("perf-l2-approve-{}", uuid::Uuid::new_v4().simple());
        let approve_std = Memory {
            id: format!("std-approve-{approve_ns}"),
            tier: Tier::Long,
            namespace: approve_ns.clone(),
            title: format!("standard-{approve_ns}"),
            content: "approve governance standard".to_string(),
            created_at: now_gov.clone(),
            updated_at: now_gov,
            metadata: serde_json::json!({
                "agent_id": AGENT_ALICE,
                "scope": "collective",
                "governance": {
                    "write": "approve",
                    "delete": "owner",
                    "promote": "owner"
                }
            }),
            ..Memory::default()
        };
        store
            .store(&alice, &approve_std)
            .await
            .expect("store approve std");
        sqlx::query(
            "INSERT INTO namespace_meta (namespace, standard_id, updated_at) \
             VALUES ($1, $2, NOW()) \
             ON CONFLICT (namespace) DO UPDATE SET standard_id = EXCLUDED.standard_id",
        )
        .bind(&approve_ns)
        .bind(&approve_std.id)
        .execute(store.pool())
        .await
        .expect("bind approve standard");

        let d_app_owner = store
            .enforce_governance_action(
                GovernedAction::Store,
                &approve_ns,
                AGENT_ALICE,
                None,
                None,
                &serde_json::json!({}),
                None,
            )
            .await
            .expect("approve owner allow");
        assert!(matches!(d_app_owner, GovernanceDecision::Allow));

        let d_app_pending = store
            .enforce_governance_action(
                GovernedAction::Store,
                &approve_ns,
                AGENT_BOB,
                None,
                None,
                &serde_json::json!({"title": "queued-by-bob"}),
                None,
            )
            .await
            .expect("approve non-owner pending");
        let pending_id = match d_app_pending {
            GovernanceDecision::Pending(id) => id,
            other => panic!("expected Pending decision, got {other:?}"),
        };
        let persisted: Option<(String,)> =
            sqlx::query_as("SELECT status FROM pending_actions WHERE id = $1")
                .bind(&pending_id)
                .fetch_optional(store.pool())
                .await
                .expect("read pending_actions row");
        assert_eq!(
            persisted.as_ref().map(|(s,)| s.as_str()),
            Some("pending"),
            "H10 escalation must persist the pending_actions row atomically"
        );

        // 4. Cached `write_durability()` stays consistent across calls and per-store.
        let dur_1 = store.write_durability().await.expect("write_durability #1");
        let dur_2 = store.write_durability().await.expect("write_durability #2");
        assert_eq!(dur_1, dur_2, "cached write_durability must stay identical");

        let async_url = format!("{url}{separator}options=-c%20synchronous_commit%3Doff");
        let async_store = PostgresStore::connect(&async_url)
            .await
            .expect("connect async pg store");
        let dur_async = async_store
            .write_durability()
            .await
            .expect("async write_durability");
        assert_ne!(
            dur_1, dur_async,
            "separate PostgresStore with synchronous_commit=off must report its own durability"
        );
    }
}
