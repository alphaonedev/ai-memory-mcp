// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

#![cfg(test)]

use super::tests_support::*;
use super::*;

#[tokio::test]
async fn fx_c2_batch5_live_entity_register_creates_then_idempotent() {
    let Some(url) = postgres_url() else {
        eprintln!("skip: AI_MEMORY_TEST_POSTGRES_URL not set");
        return;
    };
    let store = PostgresStore::connect(&url).await.expect("connect");
    let ctx = CallerContext::for_agent("ai:sal-test");
    let unique = uuid::Uuid::new_v4();
    let ns = format!("fxc2b5-ent-{unique}");
    let first = store
        .entity_register(
            &ctx,
            "AlphaOne LLC",
            &ns,
            &["AlphaOne".to_string(), "AO".to_string()],
            &serde_json::json!({"website": "https://alphaone.example"}),
            Some("ai:sal-test"),
        )
        .await
        .expect("entity_register first");
    assert!(first.created, "first registration must create the row");
    assert_eq!(first.canonical_name, "AlphaOne LLC");
    assert!(first.aliases.iter().any(|a| a == "AlphaOne"));
    // Second call merges aliases without creating a new row.
    let second = store
        .entity_register(
            &ctx,
            "AlphaOne LLC",
            &ns,
            &["AO Inc".to_string()],
            &serde_json::json!({}),
            Some("ai:sal-test"),
        )
        .await
        .expect("entity_register second");
    assert!(!second.created, "re-register must not create");
    assert!(second.aliases.iter().any(|a| a == "AlphaOne"));
    assert!(second.aliases.iter().any(|a| a == "AO"));
    assert!(second.aliases.iter().any(|a| a == "AO Inc"));
}

#[tokio::test]
async fn fx_c2_batch5_live_list_archived_trait_method_works() {
    let Some(url) = postgres_url() else {
        eprintln!("skip: AI_MEMORY_TEST_POSTGRES_URL not set");
        return;
    };
    let store = PostgresStore::connect(&url).await.expect("connect");
    // Use a unique namespace and ensure list returns an empty
    // result (no rows to archive in this scratch ns) plus that
    // the trait method dispatches to the inherent without an
    // ambiguity error.
    let unique = uuid::Uuid::new_v4();
    let ns = format!("fxc2b5-arch-{unique}");
    let listed = <PostgresStore as ai_memory_sal::MemoryStoreArchivePortability>::list_archived(
        &store,
        Some(&ns),
        100,
        0,
    )
    .await
    .expect("list_archived trait");
    assert!(
        listed.is_empty(),
        "fresh namespace must have zero archived rows"
    );
}

#[tokio::test]
async fn fx_c2_batch5_live_decide_pending_action_alias_works() {
    let Some(url) = postgres_url() else {
        eprintln!("skip: AI_MEMORY_TEST_POSTGRES_URL not set");
        return;
    };
    let store = PostgresStore::connect(&url).await.expect("connect");
    let ctx = CallerContext::for_agent("ai:sal-test");
    // Insert a pending row directly so we can drive the
    // decide_pending_action trait alias.
    let unique = uuid::Uuid::new_v4();
    let pid = format!("pending-{unique}");
    let ns = format!("fxc2b5-decide-{unique}");
    sqlx::query(
        "INSERT INTO pending_actions \
         (id, action_type, namespace, memory_id, requested_by, payload, status, requested_at, approvals) \
         VALUES ($1, 'store', $2, NULL, 'ai:sal-test', '{}'::jsonb, 'pending', NOW(), '[]'::jsonb)",
    )
    .bind(&pid)
    .bind(&ns)
    .execute(&store.pool)
    .await
    .expect("insert pending");
    let first_result = store
        .decide_pending_action(&ctx, &pid, false, "ai:sal-test")
        .await;
    let second_result = store
        .decide_pending_action(&ctx, &pid, false, "ai:sal-test")
        .await;
    // #2287 — remove the seeded row before asserting (runs even on an
    // assertion failure) so it never leaks into the global
    // `pending_actions` table the pending-list contract observes.
    let _ = sqlx::query("DELETE FROM pending_actions WHERE id = $1")
        .bind(&pid)
        .execute(&store.pool)
        .await;
    let result = first_result.expect("decide_pending_action");
    assert!(result, "first decide must return true");
    let second = second_result.expect("decide_pending_action second");
    assert!(!second, "already-decided rows must return false");
}

#[tokio::test]
async fn fx_c2_batch5_live_approve_with_approver_type_alias_works() {
    let Some(url) = postgres_url() else {
        eprintln!("skip: AI_MEMORY_TEST_POSTGRES_URL not set");
        return;
    };
    let store = PostgresStore::connect(&url).await.expect("connect");
    let ctx = CallerContext::for_agent("ai:sal-test");
    let unique = uuid::Uuid::new_v4();
    let pid = format!("pending-{unique}");
    let ns = format!("fxc2b5-approve-{unique}");
    // #1793 — the Human arm now refuses self-approval + unregistered
    // approvers, so the action's requester and its approver must differ,
    // and the approver must be a registered agent.
    sqlx::query(
        "INSERT INTO pending_actions \
         (id, action_type, namespace, memory_id, requested_by, payload, status, requested_at, approvals) \
         VALUES ($1, 'store', $2, NULL, 'ai:sal-requester', '{}'::jsonb, 'pending', NOW(), '[]'::jsonb)",
    )
    .bind(&pid)
    .bind(&ns)
    .execute(&store.pool)
    .await
    .expect("insert pending");
    let approver = format!("ai:sal-approver-{unique}");
    let register_result = store
        .register_agent(
            &ctx,
            &ai_memory_core::models::AgentRegistration {
                agent_id: approver.clone(),
                agent_type: "nhi".to_string(),
                capabilities: vec!["read".to_string()],
                registered_at: chrono::Utc::now().to_rfc3339(),
                last_seen_at: chrono::Utc::now().to_rfc3339(),
            },
        )
        .await;
    // approve_with_approver_type alias must produce the same outcome
    // as governance_approve_with_consensus for the Human approver
    // (no namespace policy ⇒ Human default).
    let outcome_result = store
        .approve_with_approver_type(&ctx, &pid, &approver)
        .await;
    // #2287 — remove the seeded row before asserting (runs even on an
    // assertion / operation failure) so it never leaks into the global
    // `pending_actions` table the pending-list contract observes.
    let _ = sqlx::query("DELETE FROM pending_actions WHERE id = $1")
        .bind(&pid)
        .execute(&store.pool)
        .await;
    register_result.expect("register approver");
    let outcome = outcome_result.expect("approve_with_approver_type");
    assert!(matches!(outcome, ai_memory_sal::ApproveOutcome::Approved));
}

/// #1771 (5-agent vote 4d3ea1c5) — postgres parity for the SQLite
/// `archive_memory_then_restore_preserves_links_1771` test. Archiving a
/// memory via `archive_by_ids` snapshots its `memory_links` into
/// `archived_memory_links` BEFORE the cascade delete reaps them, and
/// `archive_restore` re-inserts every preserved edge whose both
/// endpoints exist. Gated on `AI_MEMORY_TEST_POSTGRES_URL`; skips
/// cleanly when unset so the default offline `cargo test` flow is
/// unaffected. CI's Postgres-gate sets the env and runs this for real.
#[tokio::test]
async fn archive_restore_preserves_links_pg_1771() {
    let Some(url) = postgres_url() else {
        eprintln!("skip: AI_MEMORY_TEST_POSTGRES_URL not set");
        return;
    };
    let store = PostgresStore::connect(&url).await.expect("connect");
    let ctx = CallerContext::for_agent("ai:sal-test");
    let unique = uuid::Uuid::new_v4();
    let ns = format!("amlinks-1771-{unique}");
    let a_id = format!("aml-a-{unique}");
    let b_id = format!("aml-b-{unique}");
    let a = sample_memory(&a_id, &ns, "aml-a", "edge endpoint a");
    let b = sample_memory(&b_id, &ns, "aml-b", "edge endpoint b");
    store.store(&ctx, &a).await.expect("store a");
    store.store(&ctx, &b).await.expect("store b");

    // Create the A -> B edge.
    let link = ai_memory_core::models::MemoryLink {
        source_id: a_id.clone(),
        target_id: b_id.clone(),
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

    // Sanity: A has the edge before archiving.
    let before = store
        .get_links_for_anchor(&a_id)
        .await
        .expect("get_links_for_anchor before");
    assert!(
        before
            .iter()
            .any(|l| l.source_id == a_id && l.target_id == b_id),
        "A should have the A->B edge before archive"
    );

    // Archive A (explicit archive-by-id path) — the cascade delete
    // reaps the edge from `memory_links`, but the snapshot must have
    // preserved it into `archived_memory_links` in the same tx.
    let moved = store
        .archive_by_ids(&ctx, std::slice::from_ref(&a_id), Some("test-1771"))
        .await
        .expect("archive_by_ids");
    assert_eq!(moved, 1, "exactly one memory archived");

    // Restore A — the preserved edge must be re-inserted because both
    // endpoints (A restored, B never archived) currently exist.
    let restored = store
        .archive_restore(&ctx, &a_id)
        .await
        .expect("archive_restore");
    assert!(restored, "archive_restore must report success");

    let after = store
        .get_links_for_anchor(&a_id)
        .await
        .expect("get_links_for_anchor after");
    assert!(
        after
            .iter()
            .any(|l| l.source_id == a_id && l.target_id == b_id),
        "A->B edge must be preserved across archive_by_ids + archive_restore"
    );
}

/// v1.0.0 #3271 (SECURITY-high) — the postgres `archive_restore` SAL
/// method must refuse a NON-owner. Pre-fix it discarded `_ctx` and any
/// authenticated tenant could restore another tenant's archived row via
/// `POST /api/v1/archive/{id}/restore`, with the 200-vs-404 split an
/// enumeration oracle. A non-owner now gets `Ok(false)` — the SAME
/// disposition a missing id gives, so there is no oracle; the owner still
/// restores. Gated on `AI_MEMORY_TEST_POSTGRES_URL`; skips cleanly when
/// unset. CI's Postgres-gate runs it for real.
#[tokio::test]
async fn archive_restore_refuses_non_owner_pg_3271() {
    let Some(url) = postgres_url() else {
        eprintln!("skip: AI_MEMORY_TEST_POSTGRES_URL not set");
        return;
    };
    let store = PostgresStore::connect(&url).await.expect("connect");
    let owner = CallerContext::for_agent("ai:sal-test");
    let unique = uuid::Uuid::new_v4();
    let ns = format!("restore-authz-3271-{unique}");
    let id = format!("ra-3271-{unique}");
    // sample_memory stamps metadata.agent_id = "ai:sal-test".
    let m = sample_memory(&id, &ns, "private", "secret archived row");
    store.store(&owner, &m).await.expect("store");
    let moved = store
        .archive_by_ids(&owner, std::slice::from_ref(&id), Some("test-3271"))
        .await
        .expect("archive_by_ids");
    assert_eq!(moved, 1);

    // A different, NAMED tenant must not restore it (no oracle: Ok(false)).
    let attacker = CallerContext::for_agent(&format!("ai:sal-attacker-{unique}"));
    let restored = store
        .archive_restore(&attacker, &id)
        .await
        .expect("archive_restore attacker");
    assert!(
        !restored,
        "a non-owner must not restore another tenant's archived row"
    );

    // The owner still can — the refusal did not consume the archived row.
    let restored = store
        .archive_restore(&owner, &id)
        .await
        .expect("archive_restore owner");
    assert!(restored, "the owner must still be able to restore");
}

/// v1.0.0 #3275 — the postgres `delete_link` SAL funnel must refuse a
/// caller who owns NEITHER endpoint (pre-fix it discarded `_ctx`). A
/// non-owner gets `Ok(false)` (no edge removed, no oracle); the owner
/// severs it. Gated on `AI_MEMORY_TEST_POSTGRES_URL`.
#[tokio::test]
async fn delete_link_refuses_non_owner_pg_3275() {
    let Some(url) = postgres_url() else {
        eprintln!("skip: AI_MEMORY_TEST_POSTGRES_URL not set");
        return;
    };
    let store = PostgresStore::connect(&url).await.expect("connect");
    let owner = CallerContext::for_agent("ai:sal-test");
    let unique = uuid::Uuid::new_v4();
    let ns = format!("dl-authz-3275-{unique}");
    let a_id = format!("dl-a-{unique}");
    let b_id = format!("dl-b-{unique}");
    store
        .store(&owner, &sample_memory(&a_id, &ns, "a", "src"))
        .await
        .expect("store a");
    store
        .store(&owner, &sample_memory(&b_id, &ns, "b", "dst"))
        .await
        .expect("store b");
    let link = ai_memory_core::models::MemoryLink {
        source_id: a_id.clone(),
        target_id: b_id.clone(),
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
    store.link(&owner, &link).await.expect("create link");

    // A non-owner of both endpoints must not sever the edge.
    let attacker = CallerContext::for_agent(&format!("ai:sal-attacker-{unique}"));
    let removed = store
        .delete_link(&attacker, &a_id, &b_id)
        .await
        .expect("delete_link attacker");
    assert!(!removed, "a non-owner must not sever another tenant's edge");
    let after = store
        .get_links_for_anchor(&a_id)
        .await
        .expect("links after attacker");
    assert!(
        after
            .iter()
            .any(|l| l.source_id == a_id && l.target_id == b_id),
        "the edge must survive a non-owner delete attempt"
    );

    // The owner severs it for real.
    let removed = store
        .delete_link(&owner, &a_id, &b_id)
        .await
        .expect("delete_link owner");
    assert!(removed, "the owner must sever the edge");
}

/// v1.0.0 #3296 A2 — on the `bypass_visibility` (admin/CLI) lane a
/// nonexistent id must NOT be counted as archived. Pre-fix
/// `assert_caller_owns_for_mutation_on` returned `Ok(())` immediately under
/// bypass and `moved += 1` ran even though the owner-predicated
/// INSERT..SELECT matched 0 live rows. Gated on `AI_MEMORY_TEST_POSTGRES_URL`.
#[tokio::test]
async fn archive_by_ids_bypass_nonexistent_not_counted_pg_3296() {
    let Some(url) = postgres_url() else {
        eprintln!("skip: AI_MEMORY_TEST_POSTGRES_URL not set");
        return;
    };
    let store = PostgresStore::connect(&url).await.expect("connect");
    let admin = CallerContext::for_admin("ops:admin");
    let missing = format!("nonexistent-3296-{}", uuid::Uuid::new_v4());
    let moved = store
        .archive_by_ids(&admin, std::slice::from_ref(&missing), Some("test-3296"))
        .await
        .expect("archive_by_ids bypass missing");
    assert_eq!(
        moved, 0,
        "a nonexistent id must not be counted as archived on the bypass lane"
    );
}

/// #3161 (v1.0.0) — postgres parity for the SQLite
/// `gc_archive_then_restore_preserves_links_3161` test, and the pg-lane
/// evidence for the data-loss close. `run_gc(archive = true)` archives the
/// memory ROW and then DELETEs it; `memory_links` carries an
/// `ON DELETE CASCADE` FK on both endpoints, so pre-#3161 the TTL-evicted
/// row's whole edge graph was reaped with no snapshot and `archive_restore`
/// brought it back EMPTY — while `archive_by_ids` (asserted directly above)
/// preserved it. The two funnels must agree. Gated on
/// `AI_MEMORY_TEST_POSTGRES_URL`; skips cleanly when unset.
#[tokio::test]
async fn run_gc_archive_then_restore_preserves_links_pg_3161() {
    let Some(url) = postgres_url() else {
        eprintln!("skip: AI_MEMORY_TEST_POSTGRES_URL not set");
        return;
    };
    let store = PostgresStore::connect(&url).await.expect("connect");
    let ctx = CallerContext::for_agent("ai:sal-test");
    let unique = uuid::Uuid::new_v4();
    let ns = format!("gclinks-3161-{unique}");
    let a_id = format!("gcl-a-{unique}");
    let b_id = format!("gcl-b-{unique}");
    let a = sample_memory(&a_id, &ns, "gcl-a", "gc edge endpoint a");
    let b = sample_memory(&b_id, &ns, "gcl-b", "gc edge endpoint b");
    store.store(&ctx, &a).await.expect("store a");
    store.store(&ctx, &b).await.expect("store b");

    let link = ai_memory_core::models::MemoryLink {
        source_id: a_id.clone(),
        target_id: b_id.clone(),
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

    // Make ONLY A gc-eligible. B keeps a NULL expiry so it survives the
    // sweep and is a live endpoint at restore time.
    sqlx::query("UPDATE memories SET expires_at = now() - interval '1 day' WHERE id = $1")
        .bind(&a_id)
        .execute(&store.pool)
        .await
        .expect("expire a");

    let reaped = store.run_gc(true).await.expect("run_gc");
    assert!(reaped >= 1, "run_gc must archive+delete the expired A");
    assert!(
        matches!(
            store.get(&ctx, &a_id).await,
            Err(StoreError::NotFound { .. })
        ),
        "A is deleted from live memories"
    );

    // The edge must have been snapshotted BEFORE the cascade delete.
    let snapshotted: i64 = sqlx::query_scalar(
        "SELECT COUNT(*)::bigint FROM archived_memory_links \
         WHERE source_id = $1 AND target_id = $2",
    )
    .bind(&a_id)
    .bind(&b_id)
    .fetch_one(&store.pool)
    .await
    .expect("count archived_memory_links");
    assert_eq!(
        snapshotted, 1,
        "#3161: run_gc(archive=true) must snapshot the doomed row's \
         memory_links into archived_memory_links BEFORE the cascade DELETE"
    );

    assert!(
        store
            .archive_restore(&ctx, &a_id)
            .await
            .expect("archive_restore"),
        "A row restored"
    );
    let after = store
        .get_links_for_anchor(&a_id)
        .await
        .expect("get_links_for_anchor after");
    assert!(
        after
            .iter()
            .any(|l| l.source_id == a_id && l.target_id == b_id),
        "#3161: a run_gc-archived memory must come back with its edge graph, \
         exactly as archive_by_ids already does"
    );
}

/// #3161 (v1.0.0) — the THIRD archive funnel. The SQLite `storage::size_gc`
/// archive branch routes through `archive_memory_no_tx` (snapshotting since
/// #1771); this postgres twin open-codes its archive copy and never
/// snapshotted, so a byte-cap-evicted memory restored EMPTY. Skips cleanly
/// when `AI_MEMORY_TEST_POSTGRES_URL` is unset.
#[tokio::test]
async fn size_gc_archive_then_restore_preserves_links_pg_3161() {
    let Some(url) = postgres_url() else {
        eprintln!("skip: AI_MEMORY_TEST_POSTGRES_URL not set");
        return;
    };
    let store = PostgresStore::connect(&url).await.expect("connect");
    let ctx = CallerContext::for_agent("ai:sal-test");
    let unique = uuid::Uuid::new_v4();
    let ns = format!("szlinks-3161-{unique}");
    let a_id = format!("szl-a-{unique}");
    let b_id = format!("szl-b-{unique}");
    // A is short-tier so it is the lowest-value victim; B is long-tier and
    // survives the eviction, keeping the edge's other endpoint live.
    let mut a = sample_memory(&a_id, &ns, "szl-a", "size gc endpoint a");
    a.tier = Tier::Short;
    let mut b = sample_memory(&b_id, &ns, "szl-b", "size gc endpoint b");
    b.tier = Tier::Long;
    store.store(&ctx, &a).await.expect("store a");
    store.store(&ctx, &b).await.expect("store b");

    let link = ai_memory_core::models::MemoryLink {
        source_id: a_id.clone(),
        target_id: b_id.clone(),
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

    // Cap the namespace corpus just under its current size so exactly the
    // lowest-value victim (A) is evicted.
    let corpus: i64 = sqlx::query_scalar(
        "SELECT COALESCE(SUM(\
             length(title) + length(content) + length(metadata::text)), 0)::bigint \
         FROM memories WHERE namespace = $1",
    )
    .bind(&ns)
    .fetch_one(&store.pool)
    .await
    .expect("corpus sum");
    assert!(corpus > 0, "precondition: the namespace has a corpus");

    let evicted = store
        .size_gc(&ns, corpus - 1, true)
        .await
        .expect("size_gc archive");
    assert!(evicted >= 1, "size_gc must evict at least the short-tier A");
    assert!(
        matches!(
            store.get(&ctx, &a_id).await,
            Err(StoreError::NotFound { .. })
        ),
        "A is evicted from live memories"
    );
    assert!(
        store.get(&ctx, &b_id).await.is_ok(),
        "B survives the byte-cap eviction"
    );

    let snapshotted: i64 = sqlx::query_scalar(
        "SELECT COUNT(*)::bigint FROM archived_memory_links \
         WHERE source_id = $1 AND target_id = $2",
    )
    .bind(&a_id)
    .bind(&b_id)
    .fetch_one(&store.pool)
    .await
    .expect("count archived_memory_links");
    assert_eq!(
        snapshotted, 1,
        "#3161: size_gc(archive=true) must snapshot the victim's \
         memory_links BEFORE the cascade DELETE"
    );

    assert!(
        store
            .archive_restore(&ctx, &a_id)
            .await
            .expect("archive_restore"),
        "A row restored"
    );
    let after = store
        .get_links_for_anchor(&a_id)
        .await
        .expect("get_links_for_anchor after");
    assert!(
        after
            .iter()
            .any(|l| l.source_id == a_id && l.target_id == b_id),
        "#3161: a size_gc-archived memory must come back with its edge graph"
    );
}

/// #2310 — postgres `lease_acquire` first-acquire mutual exclusion.
/// `SELECT ... FOR UPDATE` cannot lock an ABSENT row, so two concurrent
/// first-acquires both read `None`; pre-fix the unconditional
/// `ON CONFLICT (action_id) DO UPDATE` then let the LOSER silently steal
/// the winner's just-committed live lease and BOTH callers returned `Ok`.
/// The fix makes the upsert self-guarding (same-holder or expired only)
/// and maps `rows_affected() == 0` to the typed `Conflict`. This test
/// races 8 concurrent first-acquires with distinct holders and asserts
/// exactly ONE `Ok`, and that the surviving row belongs to that winner.
/// Skips cleanly when `AI_MEMORY_TEST_POSTGRES_URL` unset.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn lease_acquire_concurrent_first_acquire_single_winner_2310() {
    let Some(url) = postgres_url() else {
        eprintln!("skip: AI_MEMORY_TEST_POSTGRES_URL not set");
        return;
    };
    let store = PostgresStore::connect(&url).await.expect("connect");
    let ctx = CallerContext::for_agent("ai:sal-test");
    let unique = uuid::Uuid::new_v4();
    let ns = format!("lease-2310-{unique}");
    let aid = format!("lease-2310-act-{unique}");
    let action = ai_memory_core::models::Action {
        id: aid.clone(),
        namespace: ns,
        kind: "test.lease-race".to_string(),
        state: ai_memory_core::models::ActionState::Pending,
        title: "lease 2310 race target".to_string(),
        payload: serde_json::json!({}),
        priority: 5,
        agent_id: Some("ai:sal-test".to_string()),
        claimed_by: None,
        vector_clock: serde_json::json!({}),
        metadata: serde_json::json!({}),
        created_at: 1_700_000_000,
        updated_at: 1_700_000_000,
    };
    store
        .action_create(&ctx, &action)
        .await
        .expect("action_create");

    let now = 1_700_100_000_i64;
    let expires = now + 60;
    let mut handles = Vec::new();
    for i in 0..8 {
        let store = store.clone();
        let ctx = ctx.clone();
        let aid = aid.clone();
        handles.push(tokio::spawn(async move {
            let holder = format!("holder-{i}");
            store
                .lease_acquire(&ctx, &aid, &holder, now, expires)
                .await
                .map(|l| l.holder)
        }));
    }
    let mut winners = Vec::new();
    for h in handles {
        match h.await.expect("join lease task") {
            Ok(holder) => winners.push(holder),
            Err(StoreError::Conflict { .. }) => {}
            Err(e) => panic!("unexpected lease_acquire error: {e}"),
        }
    }
    assert_eq!(
        winners.len(),
        1,
        "exactly one concurrent first-acquire may win the lease (got {winners:?})"
    );
    let (holder_row,): (String,) = sqlx::query_as("SELECT holder FROM leases WHERE action_id = $1")
        .bind(&aid)
        .fetch_one(&store.pool)
        .await
        .expect("lease row present");
    assert_eq!(
        holder_row, winners[0],
        "the surviving leases row must belong to the single winner"
    );
    // Cleanup — cascade removes the lease row with the action.
    let _ = sqlx::query("DELETE FROM actions WHERE id = $1")
        .bind(&aid)
        .execute(&store.pool)
        .await;
}

/// #2371 — postgres `lease_sweep_expired` must emit one
/// `coordination.lease_expire_reclaim` `signed_events` row per reclaimed
/// lease, attributed to the reclaimed holder — the backend-parity twin of
/// the sqlite `sweep_expired_leases_audited` path (K3). Acquires an expired
/// lease, sweeps, and asserts exactly one audit row. Skips cleanly without
/// `AI_MEMORY_TEST_POSTGRES_URL`.
#[tokio::test]
async fn lease_sweep_expired_emits_coordination_audit_2371() {
    let Some(url) = postgres_url() else {
        eprintln!("skip: AI_MEMORY_TEST_POSTGRES_URL not set");
        return;
    };
    let store = PostgresStore::connect(&url).await.expect("connect");
    let ctx = CallerContext::for_agent("ai:sal-test");
    let unique = uuid::Uuid::new_v4();
    let ns = format!("lease-sweep-2371-{unique}");
    let aid = format!("lease-sweep-2371-act-{unique}");
    let holder = format!("holder-2371-{unique}");
    let action = ai_memory_core::models::Action {
        id: aid.clone(),
        namespace: ns,
        kind: "test.lease-sweep".to_string(),
        state: ai_memory_core::models::ActionState::Pending,
        title: "lease 2371 sweep target".to_string(),
        payload: serde_json::json!({}),
        priority: 5,
        agent_id: Some("ai:sal-test".to_string()),
        claimed_by: None,
        vector_clock: serde_json::json!({}),
        metadata: serde_json::json!({}),
        created_at: 1_700_000_000,
        updated_at: 1_700_000_000,
    };
    store
        .action_create(&ctx, &action)
        .await
        .expect("action_create");
    // Acquire a lease whose deadline is already in the past.
    let now = 1_700_100_000_i64;
    store
        .lease_acquire(&ctx, &aid, &holder, now, now - 1)
        .await
        .expect("lease_acquire");

    assert_eq!(
        store.lease_sweep_expired(now).await.expect("sweep"),
        1,
        "exactly one expired lease reclaimed"
    );

    let (count,): (i64,) = sqlx::query_as(
        "SELECT COUNT(*) FROM signed_events WHERE event_type = $1 AND agent_id = $2",
    )
    .bind(ai_memory_security::coordination_audit::LEASE_SWEEP_RECLAIM)
    .bind(&holder)
    .fetch_one(&store.pool)
    .await
    .expect("query audit rows");
    assert_eq!(
        count, 1,
        "one lease-sweep reclaim audit row attributed to the holder"
    );

    // Cleanup — cascade removes the lease row with the action.
    let _ = sqlx::query("DELETE FROM actions WHERE id = $1")
        .bind(&aid)
        .execute(&store.pool)
        .await;
}
