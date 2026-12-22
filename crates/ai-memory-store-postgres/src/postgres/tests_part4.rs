// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

#![cfg(test)]

use super::tests_support::*;
use super::*;

#[tokio::test]
#[allow(clippy::await_holding_lock)] // intentional: serialise the global permissions-mode window across the await (#4468)
async fn live_governance_allow_owner_at_leaf() {
    // S53 phase B — owner writes to their own namespace under a
    // `write=owner` policy. Decision must be Allow.
    let Some(url) = postgres_url() else {
        eprintln!("skip: AI_MEMORY_TEST_POSTGRES_URL not set");
        return;
    };
    let _mode = enforce_mode_serialised();
    let store = PostgresStore::connect(&url).await.expect("connect");
    let pool = store.pool.clone();
    let owner = format!("ai:gov-owner-{}", uuid::Uuid::new_v4());
    let ns = format!("fa2a12-allow-{}", &uuid::Uuid::new_v4().to_string()[..8]);
    seed_governance_standard(
        &pool,
        &ns,
        &owner,
        serde_json::json!({"write": "owner", "promote": "any", "delete": "owner"}),
    )
    .await;

    let payload = serde_json::json!({"title": "owner write"});
    let decision = store
        .enforce_governance_action(
            ai_memory_sal::GovernedAction::Store,
            &ns,
            &owner,
            None,
            None,
            &payload,
            None,
        )
        .await
        .expect("enforce_governance_action");
    assert!(
        matches!(decision, ai_memory_core::models::GovernanceDecision::Allow),
        "owner write to own ns must Allow; got {decision:?}"
    );

    cleanup_governance_ns(&pool, &ns).await;
}

#[tokio::test]
#[allow(clippy::await_holding_lock)] // intentional: serialise the global permissions-mode window across the await (#4468)
async fn live_governance_deny_non_owner_inherited() {
    // S53/S60/S80 — a non-owner write to a deep child of a
    // `write=owner` parent must be Denied via the inheritance walk.
    let Some(url) = postgres_url() else {
        eprintln!("skip: AI_MEMORY_TEST_POSTGRES_URL not set");
        return;
    };
    let _mode = enforce_mode_serialised();
    let store = PostgresStore::connect(&url).await.expect("connect");
    let pool = store.pool.clone();
    let owner = format!("ai:gov-owner-{}", uuid::Uuid::new_v4());
    let intruder = format!("ai:gov-intruder-{}", uuid::Uuid::new_v4());
    let parent = format!("fa2a12-deny-{}", &uuid::Uuid::new_v4().to_string()[..8]);
    let deep_child = format!("{parent}/sub/level/deep");
    seed_governance_standard(
        &pool,
        &parent,
        &owner,
        serde_json::json!({
            "write": "owner",
            "promote": "any",
            "delete": "owner",
            "inherit": true,
        }),
    )
    .await;

    let payload = serde_json::json!({"title": "intruder"});
    let decision = store
        .enforce_governance_action(
            ai_memory_sal::GovernedAction::Store,
            &deep_child,
            &intruder,
            None,
            None,
            &payload,
            None,
        )
        .await
        .expect("enforce_governance_action");
    match decision {
        ai_memory_core::models::GovernanceDecision::Deny(refusal) => {
            assert!(
                refusal.reason.contains("owner-only namespace")
                    || refusal.reason.to_lowercase().contains("owner"),
                "deny reason should reference owner-only policy; got: {refusal:?}"
            );
            assert_eq!(
                refusal.denied_level,
                ai_memory_core::models::GovernanceLevel::Owner,
                "owner-level deny must carry GovernanceLevel::Owner; got {refusal:?}",
            );
        }
        other => panic!("intruder write to deep child must Deny; got {other:?}"),
    }

    // Owner write to the same deep child should Allow — owner walk
    // resolves leaf→root and finds the parent's standard owner.
    let owner_decision = store
        .enforce_governance_action(
            ai_memory_sal::GovernedAction::Store,
            &deep_child,
            &owner,
            None,
            None,
            &payload,
            None,
        )
        .await
        .expect("enforce_governance_action owner");
    assert!(
        matches!(
            owner_decision,
            ai_memory_core::models::GovernanceDecision::Allow
        ),
        "owner write to inherited deep child must Allow; got {owner_decision:?}"
    );

    cleanup_governance_ns(&pool, &parent).await;
}

#[tokio::test]
#[allow(clippy::await_holding_lock)] // intentional: serialise the global permissions-mode window across the await (#4468)
async fn live_governance_pending_on_approve_level() {
    // S34 — a `write=approve` policy on a namespace must route
    // non-owner writes through Pending. The decision payload must
    // land a row in `pending_actions`.
    let Some(url) = postgres_url() else {
        eprintln!("skip: AI_MEMORY_TEST_POSTGRES_URL not set");
        return;
    };
    let _mode = enforce_mode_serialised();
    let store = PostgresStore::connect(&url).await.expect("connect");
    let pool = store.pool.clone();
    let owner = format!("ai:gov-owner-{}", uuid::Uuid::new_v4());
    let requester = format!("ai:gov-requester-{}", uuid::Uuid::new_v4());
    let ns = format!("fa2a12-pending-{}", &uuid::Uuid::new_v4().to_string()[..8]);
    seed_governance_standard(
        &pool,
        &ns,
        &owner,
        serde_json::json!({"write": "approve", "promote": "any", "delete": "owner"}),
    )
    .await;

    let payload = serde_json::json!({"title": "needs approval"});
    let decision = store
        .enforce_governance_action(
            ai_memory_sal::GovernedAction::Store,
            &ns,
            &requester,
            None,
            None,
            &payload,
            None,
        )
        .await
        .expect("enforce_governance_action");
    let pending_id = match decision {
        ai_memory_core::models::GovernanceDecision::Pending(id) => id,
        other => panic!("approve-level non-owner write must Pending; got {other:?}"),
    };
    assert!(!pending_id.is_empty(), "Pending id must be non-empty");

    let row: (String, String, String) =
        sqlx::query_as("SELECT action_type, namespace, status FROM pending_actions WHERE id = $1")
            .bind(&pending_id)
            .fetch_one(&pool)
            .await
            .expect("read pending_actions row");
    assert_eq!(row.0, "store", "action_type must be 'store'");
    assert_eq!(row.1, ns, "namespace must match");
    assert_eq!(row.2, "pending", "status must be 'pending'");

    cleanup_governance_ns(&pool, &ns).await;
}

#[tokio::test]
#[allow(clippy::await_holding_lock)] // intentional: serialise the global permissions-mode window across the await (#4468)
async fn live_governance_inheritance_cap_at_five() {
    // F-A2A1.2 / #4477 — a deep leaf under a `write=owner` ancestor
    // resolves to Deny for a non-owner (since #4477 the chain is
    // complete to MAX_NAMESPACE_DEPTH, so a root-level policy governs
    // depth-8 children too; see tests/governance_chain_depth_4477.rs).
    //
    // This test pins the "most-specific kept" semantics by seating
    // the policy 2 levels above the leaf (well within the cap)
    // and verifying inheritance fires.
    let Some(url) = postgres_url() else {
        eprintln!("skip: AI_MEMORY_TEST_POSTGRES_URL not set");
        return;
    };
    let _mode = enforce_mode_serialised();
    let store = PostgresStore::connect(&url).await.expect("connect");
    let pool = store.pool.clone();
    let owner = format!("ai:cap-owner-{}", uuid::Uuid::new_v4());
    let intruder = format!("ai:cap-intruder-{}", uuid::Uuid::new_v4());
    // Anchor the policy at a 4-segment namespace; the leaf is 6
    // segments — within the cap.
    let suffix = &uuid::Uuid::new_v4().to_string()[..6];
    let policy_ns = format!("fa2a12-cap-{suffix}/a/b/c");
    let leaf_ns = format!("{policy_ns}/d/e");
    seed_governance_standard(
        &pool,
        &policy_ns,
        &owner,
        serde_json::json!({
            "write": "owner",
            "promote": "any",
            "delete": "owner",
            "inherit": true,
        }),
    )
    .await;

    let payload = serde_json::json!({"leaf": leaf_ns});
    let decision = store
        .enforce_governance_action(
            ai_memory_sal::GovernedAction::Store,
            &leaf_ns,
            &intruder,
            None,
            None,
            &payload,
            None,
        )
        .await
        .expect("enforce_governance_action");
    match decision {
        ai_memory_core::models::GovernanceDecision::Deny(_) => {}
        other => panic!(
            "policy at depth 4 must deny intruder write at depth 6 (within cap); got \
             {other:?}"
        ),
    }

    cleanup_governance_ns(&pool, &format!("fa2a12-cap-{suffix}")).await;
}

#[tokio::test]
async fn live_get_links_for_anchor_returns_inbound_and_outbound() {
    let Some(url) = postgres_url() else {
        eprintln!("skip: AI_MEMORY_TEST_POSTGRES_URL not set");
        return;
    };
    let store = PostgresStore::connect(&url).await.expect("connect");
    let ctx = CallerContext::for_agent("ai:sal-test");
    let ns = format!("fxc2-getlinks-{}", uuid::Uuid::new_v4());
    let (a_id, b_id) = fxc2_seed_two_memories(&store, &ns).await;
    // upstream memory C used as inbound-anchor probe source
    let c_id = format!("fxc2-c-{}", uuid::Uuid::new_v4());
    let c = sample_memory(&c_id, &ns, "fxc2-upstream", "upstream content");
    store.store(&ctx, &c).await.expect("store upstream");

    let now = chrono::Utc::now().to_rfc3339();
    // anchor -> target (outbound)
    store
        .link(
            &ctx,
            &MemoryLink {
                source_id: a_id.clone(),
                target_id: b_id.clone(),
                relation: ai_memory_core::models::MemoryLinkRelation::RelatedTo,
                created_at: now.clone(),
                valid_from: None,
                valid_until: None,
                observed_by: None,
                signature: None,
                attest_level: None,
                source_cid: None,
                target_cid: None,
            },
        )
        .await
        .expect("link a->b");
    // upstream -> anchor (inbound)
    store
        .link(
            &ctx,
            &MemoryLink {
                source_id: c_id.clone(),
                target_id: a_id.clone(),
                relation: ai_memory_core::models::MemoryLinkRelation::Contradicts,
                created_at: now,
                valid_from: None,
                valid_until: None,
                observed_by: None,
                signature: None,
                attest_level: None,
                source_cid: None,
                target_cid: None,
            },
        )
        .await
        .expect("link c->a");

    let edges = store
        .get_links_for_anchor(&a_id)
        .await
        .expect("get_links_for_anchor");
    assert!(
        edges
            .iter()
            .any(|l| l.source_id == a_id && l.target_id == b_id),
        "missing outbound edge in postgres parity"
    );
    assert!(
        edges
            .iter()
            .any(|l| l.source_id == c_id && l.target_id == a_id),
        "missing inbound edge in postgres parity"
    );
}

#[tokio::test]
async fn live_get_links_for_anchor_empty_for_unlinked_id() {
    let Some(url) = postgres_url() else {
        eprintln!("skip: AI_MEMORY_TEST_POSTGRES_URL not set");
        return;
    };
    let store = PostgresStore::connect(&url).await.expect("connect");
    let ctx = CallerContext::for_agent("ai:sal-test");
    let ns = format!("fxc2-empty-{}", uuid::Uuid::new_v4());
    let alone_id = format!("fxc2-alone-{}", uuid::Uuid::new_v4());
    let alone = sample_memory(&alone_id, &ns, "fxc2-alone", "no edges here");
    store.store(&ctx, &alone).await.expect("store alone");
    let edges = store
        .get_links_for_anchor(&alone_id)
        .await
        .expect("get_links_for_anchor on unlinked id");
    assert!(
        edges.is_empty(),
        "unlinked id must yield empty vec across both backends"
    );
}

#[tokio::test]
async fn live_get_links_for_anchor_projects_attest_level_and_temporal() {
    // FX-C2 wire-shape parity: the Postgres branch MUST project the
    // same `attest_level` + temporal-validity columns the SQLite
    // branch does. This test inserts a row with explicit
    // valid_from/valid_until/observed_by/attest_level via raw sqlx
    // and verifies the trait-routed read round-trips them.
    let Some(url) = postgres_url() else {
        eprintln!("skip: AI_MEMORY_TEST_POSTGRES_URL not set");
        return;
    };
    let store = PostgresStore::connect(&url).await.expect("connect");
    let ns = format!("fxc2-temporal-{}", uuid::Uuid::new_v4());
    let (a_id, b_id) = fxc2_seed_two_memories(&store, &ns).await;
    let vf = chrono::DateTime::parse_from_rfc3339("2026-01-01T00:00:00Z")
        .expect("parse vf")
        .with_timezone(&chrono::Utc);
    let vu = chrono::DateTime::parse_from_rfc3339("2026-12-31T23:59:59Z")
        .expect("parse vu")
        .with_timezone(&chrono::Utc);
    sqlx::query(
        "INSERT INTO memory_links
            (source_id, target_id, relation, created_at,
             valid_from, valid_until, observed_by, attest_level)
         VALUES ($1, $2, $3, NOW(), $4, $5, $6, $7)",
    )
    .bind(&a_id)
    .bind(&b_id)
    .bind("related_to")
    .bind(vf)
    .bind(vu)
    .bind("ai:tester@host")
    .bind("unsigned")
    .execute(&store.pool)
    .await
    .expect("raw insert for temporal probe");

    let edges = store
        .get_links_for_anchor(&a_id)
        .await
        .expect("get_links_for_anchor");
    let row = edges
        .iter()
        .find(|l| l.source_id == a_id && l.target_id == b_id)
        .expect("just-inserted edge");
    assert_eq!(row.valid_from.as_deref(), Some("2026-01-01T00:00:00+00:00"));
    // #3809: valid_until is rendered in the canonical `Z` form on read.
    assert_eq!(row.valid_until.as_deref(), Some("2026-12-31T23:59:59Z"));
    assert_eq!(row.observed_by.as_deref(), Some("ai:tester@host"));
    assert_eq!(row.attest_level.as_deref(), Some("unsigned"));

    // #3171 Fable MED (4) — NULL attest_level must surface as unsigned,
    // matching sqlite COALESCE. A missing trust field is worse than
    // unsigned. Fresh namespace: `store` keys on (title, namespace),
    // so reusing `ns` would upsert the first pair and the new ids
    // would not exist (FK 23503 on coverage's live PG).
    let ns_null = format!("fxc2-null-attest-{}", uuid::Uuid::new_v4());
    let (c_id, d_id) = fxc2_seed_two_memories(&store, &ns_null).await;
    sqlx::query(
        "INSERT INTO memory_links
            (source_id, target_id, relation, created_at, attest_level)
         VALUES ($1, $2, $3, NOW(), NULL)",
    )
    .bind(&c_id)
    .bind(&d_id)
    .bind("related_to")
    .execute(&store.pool)
    .await
    .expect("raw insert NULL attest_level");
    let null_edges = store
        .get_links_for_anchor(&c_id)
        .await
        .expect("get_links_for_anchor NULL attest");
    let null_row = null_edges
        .iter()
        .find(|l| l.source_id == c_id && l.target_id == d_id)
        .expect("NULL-attest edge");
    assert_eq!(
        null_row.attest_level.as_deref(),
        Some("unsigned"),
        "NULL attest_level must COALESCE to unsigned"
    );
}

// =====================================================    // FX-C2-batch3 — Postgres live parity for read-only trait
// additions (list_namespaces, get_taxonomy, list_agents,
// list_pending_actions, entity_get_by_alias, health_check,
// stats). Gated on AI_MEMORY_TEST_POSTGRES_URL.
// =====================================================
#[tokio::test]
async fn live_list_namespaces_groups_by_count() {
    let Some(url) = postgres_url() else {
        eprintln!("skip: AI_MEMORY_TEST_POSTGRES_URL not set");
        return;
    };
    let store = PostgresStore::connect(&url).await.expect("connect");
    let ctx = CallerContext::for_agent("ai:sal-test");
    let unique = uuid::Uuid::new_v4();
    let ns_alpha = format!("fxc2-ns-alpha-{unique}");
    let ns_beta = format!("fxc2-ns-beta-{unique}");
    for i in 0..3 {
        let id = format!("a-{i}-{unique}");
        let mem = sample_memory(&id, &ns_alpha, &format!("t-{i}"), "body content");
        store.store(&ctx, &mem).await.expect("store alpha");
    }
    let mem = sample_memory(&format!("b-{unique}"), &ns_beta, "tb", "beta body content");
    store.store(&ctx, &mem).await.expect("store beta");
    let rows = store.list_namespaces().await.expect("list_namespaces");
    let alpha = rows
        .iter()
        .find(|r| r.namespace == ns_alpha)
        .expect("alpha namespace");
    let beta = rows
        .iter()
        .find(|r| r.namespace == ns_beta)
        .expect("beta namespace");
    assert_eq!(alpha.count, 3);
    assert_eq!(beta.count, 1);
}

#[tokio::test]
async fn live_get_taxonomy_assembles_hierarchical_tree() {
    let Some(url) = postgres_url() else {
        eprintln!("skip: AI_MEMORY_TEST_POSTGRES_URL not set");
        return;
    };
    let store = PostgresStore::connect(&url).await.expect("connect");
    let ctx = CallerContext::for_agent("ai:sal-test");
    let unique = uuid::Uuid::new_v4();
    let root = format!("fxc2-tax-{unique}");
    let team = format!("{root}/team");
    let secrets = format!("{root}/team/secrets");
    let mem_root = sample_memory(&format!("root-{unique}"), &root, "rt", "root body content");
    store.store(&ctx, &mem_root).await.expect("store root");
    for i in 0..2 {
        let mem = sample_memory(
            &format!("team-{i}-{unique}"),
            &team,
            &format!("t-{i}"),
            "team body content",
        );
        store.store(&ctx, &mem).await.expect("store team");
    }
    let mem_sec = sample_memory(
        &format!("sec-{unique}"),
        &secrets,
        "ss",
        "secrets body content",
    );
    store.store(&ctx, &mem_sec).await.expect("store secrets");

    let tax = store
        .get_taxonomy(Some(&root), 8, 100)
        .await
        .expect("get_taxonomy");
    assert_eq!(tax.total_count, 4, "1 root + 2 team + 1 secrets = 4");
    assert_eq!(tax.tree.namespace, root);
    assert_eq!(tax.tree.subtree_count, 4);
    assert!(!tax.truncated);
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
        .expect(ai_memory_core::models::mcp_site_labels::LIST_AGENTS);
    assert!(
        listed.iter().any(|r| r.agent_id == agent_id),
        "registered agent must surface in list_agents"
    );
}

#[tokio::test]
async fn live_list_pending_actions_returns_seeded_row() {
    let Some(url) = postgres_url() else {
        eprintln!("skip: AI_MEMORY_TEST_POSTGRES_URL not set");
        return;
    };
    let store = PostgresStore::connect(&url).await.expect("connect");
    let unique = uuid::Uuid::new_v4();
    let ns = format!("fxc2-pa-{unique}");
    let pid = format!("pa-{unique}");
    // Seed a single pending row directly into the table.
    sqlx::query(
        "INSERT INTO pending_actions
             (id, action_type, memory_id, namespace, payload, requested_by,
              requested_at, status, approvals)
         VALUES ($1, $2, $3, $4, $5, $6, NOW(), $7, $8)",
    )
    .bind(&pid)
    .bind("Store")
    .bind(None::<String>)
    .bind(&ns)
    .bind(serde_json::json!({"title":"t","content":"c"}))
    .bind("alice")
    .bind("pending")
    .bind(serde_json::json!([]))
    .execute(&store.pool)
    .await
    .expect("seed pending_actions row");

    let list_result =
        <PostgresStore as ai_memory_sal::MemoryStoreIntrospectionKg>::list_pending_actions(
            &store,
            Some("pending"),
            100,
        )
        .await;
    // #2287 — shared-DB isolation: the sal-postgres suite shares ONE
    // `ai_memory_test` database with no per-test schema isolation, and
    // the global `pending_actions` table backs the un-scoped
    // `serve_postgres_extended::pending_list_returns_structured_empty_on_postgres`
    // contract. Delete the seeded row BEFORE the assertions so it never
    // leaks into that global list AND so cleanup runs even if an
    // assertion below fails.
    let _ = sqlx::query("DELETE FROM pending_actions WHERE id = $1")
        .bind(&pid)
        .execute(&store.pool)
        .await;
    let rows = list_result.expect(SITE_LIST_PENDING_ACTIONS);
    let row = rows
        .iter()
        .find(|r| r.id == pid)
        .expect("seeded pending row must surface");
    assert_eq!(row.namespace, ns);
    assert_eq!(row.status, "pending");
    assert_eq!(row.requested_by, "alice");
}

#[tokio::test]
async fn live_entity_get_by_alias_resolves_canonical_record() {
    let Some(url) = postgres_url() else {
        eprintln!("skip: AI_MEMORY_TEST_POSTGRES_URL not set");
        return;
    };
    let store = PostgresStore::connect(&url).await.expect("connect");
    let ctx = CallerContext::for_agent("ai:sal-test");
    let unique = uuid::Uuid::new_v4();
    let ns = format!("fxc2-ent-{unique}");
    let entity_id = format!("ent-{unique}");
    let mut mem = sample_memory(
        &entity_id,
        &ns,
        &format!("alphaone-co-{unique}"),
        "entity row body",
    );
    mem.metadata = serde_json::json!({
        "kind": "entity",
        "agent_id": "ai:sal-test",
    });
    store.store(&ctx, &mem).await.expect("store entity");
    let alias = format!("AlphaOne-{unique}");
    // Postgres `entity_aliases` is (entity_id, alias, created_at);
    // namespace is resolved via JOIN with `memories`.
    sqlx::query("INSERT INTO entity_aliases (entity_id, alias) VALUES ($1, $2)")
        .bind(&entity_id)
        .bind(&alias)
        .execute(&store.pool)
        .await
        .expect("insert alias");

    let rec = store
        .entity_get_by_alias(&alias, Some(&ns))
        .await
        .expect(SITE_ENTITY_GET_BY_ALIAS);
    let rec = rec.expect("entity must resolve");
    assert_eq!(rec.entity_id, entity_id);
    assert_eq!(rec.namespace, ns);
    assert!(rec.aliases.iter().any(|a| a == &alias));
}

#[tokio::test]
async fn live_health_check_returns_true() {
    let Some(url) = postgres_url() else {
        eprintln!("skip: AI_MEMORY_TEST_POSTGRES_URL not set");
        return;
    };
    let store = PostgresStore::connect(&url).await.expect("connect");
    let ok = store.health_check().await.expect("health_check");
    assert!(ok);
}

#[tokio::test]
async fn live_stats_projects_full_shape() {
    let Some(url) = postgres_url() else {
        eprintln!("skip: AI_MEMORY_TEST_POSTGRES_URL not set");
        return;
    };
    let store = PostgresStore::connect(&url).await.expect("connect");
    let ctx = CallerContext::for_agent("ai:sal-test");
    let unique = uuid::Uuid::new_v4();
    let ns = format!("fxc2-stats-{unique}");
    for i in 0..2 {
        let mem = sample_memory(
            &format!("stats-{i}-{unique}"),
            &ns,
            &format!("t-{i}"),
            "stats body content",
        );
        store.store(&ctx, &mem).await.expect("store");
    }
    let s = store.stats().await.expect("stats");
    let ns_row = s
        .by_namespace
        .iter()
        .find(|r| r.namespace == ns)
        .expect("ns must surface in stats");
    assert_eq!(ns_row.count, 2);
    assert!(s.total >= 2, "stats.total must include seeded rows");
    // db_size_bytes is best-effort on postgres; assert non-negative
    // shape — we already enforce non-negative via u64::try_from.
    let _ = s.db_size_bytes;
}

// ------------------------------------------------------------------
// FX-C2 batch-4 — live-Postgres parity tests for the six new trait
// methods (find_by_title_namespace, next_versioned_title,
// find_contradictions, invalidate_link, check_duplicate_with_text,
// update_embedding). Each test skips cleanly when
// AI_MEMORY_TEST_POSTGRES_URL is unset.
// ------------------------------------------------------------------

#[tokio::test]
async fn live_find_by_title_namespace_resolves_id() {
    let Some(url) = postgres_url() else {
        eprintln!("skip: AI_MEMORY_TEST_POSTGRES_URL not set");
        return;
    };
    let store = PostgresStore::connect(&url).await.expect("connect");
    let ctx = CallerContext::for_agent("ai:sal-test");
    let unique = uuid::Uuid::new_v4();
    let ns = format!("fxc2b4-find-{unique}");
    let mem = sample_memory(
        &format!("find-{unique}"),
        &ns,
        "find-target-title",
        "find_by_title body",
    );
    let id = store.store(&ctx, &mem).await.expect("store");
    let found = store
        .find_by_title_namespace("find-target-title", &ns, None)
        .await
        .expect("find_by_title_namespace");
    assert_eq!(found.as_deref(), Some(id.as_str()));
    let missing = store
        .find_by_title_namespace("nonexistent-title", &ns, None)
        .await
        .expect("find_by_title_namespace miss");
    assert!(missing.is_none());
}

#[tokio::test]
async fn live_next_versioned_title_picks_suffix_on_collision() {
    let Some(url) = postgres_url() else {
        eprintln!("skip: AI_MEMORY_TEST_POSTGRES_URL not set");
        return;
    };
    let store = PostgresStore::connect(&url).await.expect("connect");
    let ctx = CallerContext::for_agent("ai:sal-test");
    let unique = uuid::Uuid::new_v4();
    let ns = format!("fxc2b4-version-{unique}");
    // First store claims the base title.
    let mem = sample_memory(
        &format!("ver-{unique}"),
        &ns,
        "version-base",
        "v1 body content",
    );
    store.store(&ctx, &mem).await.expect("store");
    let picked = store
        .next_versioned_title("version-base", &ns)
        .await
        .expect("next_versioned_title");
    assert_eq!(picked, "version-base (2)");
    // Fresh title is returned unchanged.
    let fresh = store
        .next_versioned_title("never-used-title", &ns)
        .await
        .expect("next_versioned_title fresh");
    assert_eq!(fresh, "never-used-title");
}

#[tokio::test]
async fn live_find_contradictions_surfaces_fts_hits() {
    let Some(url) = postgres_url() else {
        eprintln!("skip: AI_MEMORY_TEST_POSTGRES_URL not set");
        return;
    };
    let store = PostgresStore::connect(&url).await.expect("connect");
    let ctx = CallerContext::for_agent("ai:sal-test");
    let unique = uuid::Uuid::new_v4();
    let ns = format!("fxc2b4-contradictions-{unique}");
    let m1 = sample_memory(
        &format!("c1-{unique}"),
        &ns,
        "rust borrow checker semantics",
        "rust language safety guarantees",
    );
    let m2 = sample_memory(
        &format!("c2-{unique}"),
        &ns,
        "completely separate cookbook",
        "fish stew recipe and instructions",
    );
    store.store(&ctx, &m1).await.expect("store m1");
    store.store(&ctx, &m2).await.expect("store m2");
    let hits = store
        .find_contradictions("rust borrow checker", &ns)
        .await
        .expect("find_contradictions");
    assert!(
        hits.iter().any(|m| m.title.contains("rust borrow")),
        "must surface rust row"
    );
    assert!(
        !hits.iter().any(|m| m.title.contains("cookbook")),
        "must not surface unrelated row"
    );
}

#[tokio::test]
async fn live_invalidate_link_marks_found() {
    let Some(url) = postgres_url() else {
        eprintln!("skip: AI_MEMORY_TEST_POSTGRES_URL not set");
        return;
    };
    let store = PostgresStore::connect(&url).await.expect("connect");
    let ctx = CallerContext::for_agent("ai:sal-test");
    let unique = uuid::Uuid::new_v4();
    let ns = format!("fxc2b4-invalidate-{unique}");
    let src = sample_memory(
        &format!("src-{unique}"),
        &ns,
        "src-title",
        "src body content",
    );
    let dst = sample_memory(
        &format!("dst-{unique}"),
        &ns,
        "dst-title",
        "dst body content",
    );
    let src_id = store.store(&ctx, &src).await.expect("store src");
    let dst_id = store.store(&ctx, &dst).await.expect("store dst");
    let link = ai_memory_core::models::MemoryLink {
        source_id: src_id.clone(),
        target_id: dst_id.clone(),
        relation: ai_memory_core::models::MemoryLinkRelation::RelatedTo,
        created_at: chrono::Utc::now().to_rfc3339(),
        signature: None,
        observed_by: None,
        valid_from: None,
        valid_until: None,
        attest_level: None,
        source_cid: None,
        target_cid: None,
    };
    store.link(&ctx, &link).await.expect("create link");
    let row = store
        .invalidate_link(
            &src_id,
            &dst_id,
            "related_to",
            Some("2030-01-01T00:00:00Z"),
            None,
        )
        .await
        .expect("invalidate_link");
    assert!(row.found, "link must be marked found");
    // valid_until is normalised on the postgres side; just assert
    // non-empty + timezone present.
    assert!(!row.valid_until.is_empty());
    // Calling again should surface the prior value.
    let row2 = store
        .invalidate_link(
            &src_id,
            &dst_id,
            "related_to",
            Some("2031-02-02T00:00:00Z"),
            None,
        )
        .await
        .expect("re-invalidate");
    assert!(row2.found);
    assert!(row2.previous_valid_until.is_some());
}
