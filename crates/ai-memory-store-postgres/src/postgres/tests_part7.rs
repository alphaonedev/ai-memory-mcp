// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

#![cfg(test)]

use super::tests_support::*;
use super::*;

/// #2419 (R-303 cross-backend parity) — postgres `lease_sweep_expired` must
/// requeue an action stranded in `claimed` back to `pending` so it re-appears
/// on `action_frontier`, exactly as the sqlite twin does. Pre-fix the action
/// stayed `claimed` with no lease: not leased by anyone, yet invisible to
/// `action_frontier` (which selects `state = 'pending'`) forever. Also pins
/// the CAS guard: an `in_progress` sibling in the same sweep is left alone.
/// Skips cleanly without `AI_MEMORY_TEST_POSTGRES_URL`.
#[tokio::test]
async fn lease_sweep_expired_requeues_stranded_claimed_action_2419() {
    let Some(url) = postgres_url() else {
        eprintln!("skip: AI_MEMORY_TEST_POSTGRES_URL not set");
        return;
    };
    let store = PostgresStore::connect(&url).await.expect("connect");
    let ctx = CallerContext::for_agent("ai:sal-test");
    let unique = uuid::Uuid::new_v4();
    let ns = format!("lease-requeue-2419-{unique}");
    let stranded = format!("lease-requeue-2419-stranded-{unique}");
    let live = format!("lease-requeue-2419-live-{unique}");
    let holder = format!("holder-2419-{unique}");
    let now = 1_700_100_000_i64;
    let mk = |id: &str| ai_memory_core::models::Action {
        id: id.to_string(),
        namespace: ns.clone(),
        kind: "test.lease-requeue".to_string(),
        state: ai_memory_core::models::ActionState::Pending,
        title: "stranded work".to_string(),
        payload: serde_json::json!({}),
        priority: 5,
        agent_id: None,
        claimed_by: None,
        vector_clock: serde_json::json!({}),
        metadata: serde_json::json!({}),
        created_at: 1_700_000_000,
        updated_at: 1_700_000_000,
    };
    for id in [&stranded, &live] {
        store.action_create(&ctx, &mk(id)).await.expect("create");
        store
            .action_transition(
                &ctx,
                id,
                ai_memory_core::models::ActionState::Claimed,
                Some(&holder),
                now,
            )
            .await
            .expect("claim");
        store
            .lease_acquire(&ctx, id, &holder, now, now - 1)
            .await
            .expect("lease_acquire");
    }
    // The "live" node advanced past `claimed`; the CAS guard must skip it.
    store
        .action_transition(
            &ctx,
            &live,
            ai_memory_core::models::ActionState::InProgress,
            Some(&holder),
            now,
        )
        .await
        .expect("in_progress");

    assert_eq!(
        store.lease_sweep_expired(now).await.expect("sweep"),
        2,
        "both expired leases reclaimed"
    );

    let fetched = store
        .action_get(&ctx, &stranded)
        .await
        .expect("get")
        .expect("row");
    assert_eq!(
        fetched.state,
        ai_memory_core::models::ActionState::Pending,
        "the stranded claimed action is requeued to pending"
    );
    assert_eq!(
        fetched.claimed_by, None,
        "the dead holder's claim is cleared"
    );
    let live_row = store
        .action_get(&ctx, &live)
        .await
        .expect("get")
        .expect("row");
    assert_eq!(
        live_row.state,
        ai_memory_core::models::ActionState::InProgress,
        "an in-progress action is NOT yanked back (CAS guard held)"
    );

    let frontier_ids: Vec<String> = store
        .action_frontier(&ctx, &ns, 50)
        .await
        .expect("frontier")
        .into_iter()
        .map(|a| a.id)
        .collect();
    assert_eq!(
        frontier_ids,
        vec![stranded.clone()],
        "the requeued node is visible on the frontier again"
    );

    let (requeue_rows,): (i64,) = sqlx::query_as(
        "SELECT COUNT(*) FROM signed_events WHERE event_type = $1 AND agent_id = $2",
    )
    .bind(ai_memory_security::coordination_audit::ACTION_LEASE_EXPIRE_REQUEUE)
    .bind(&holder)
    .fetch_one(&store.pool)
    .await
    .expect("query audit rows");
    assert_eq!(
        requeue_rows, 1,
        "exactly one forced-requeue audit row (only the requeued action)"
    );

    for id in [&stranded, &live] {
        let _ = sqlx::query("DELETE FROM actions WHERE id = $1")
            .bind(id)
            .execute(&store.pool)
            .await;
    }
}

/// FBL-22 — postgres `sweep_pending_action_timeouts` must flip a stale
/// `status='pending'` row (age past `COALESCE(default_timeout_seconds,
/// default_secs)`) to `status='expired'`, stamp `expired_at`, and RETURN its
/// `(id, namespace)` so the maintenance loop can fan out the
/// `pending_action_expired` event — while leaving a fresh pending row
/// untouched. Backend-parity twin of the sqlite free-fn tests in
/// `storage/mod.rs`. Skips cleanly without `AI_MEMORY_TEST_POSTGRES_URL`.
#[tokio::test]
async fn sweep_pending_action_timeouts_expires_stale_row_fbl22() {
    let Some(url) = postgres_url() else {
        eprintln!("skip: AI_MEMORY_TEST_POSTGRES_URL not set");
        return;
    };
    let store = PostgresStore::connect(&url).await.expect("connect");
    let unique = uuid::Uuid::new_v4();
    let ns = format!("pending-timeout-fbl22-{unique}");
    let stale_id = format!("pending-stale-{unique}");
    let fresh_id = format!("pending-fresh-{unique}");

    // Stale row: requested 10 minutes ago with a 60s per-row timeout → a
    // sweep candidate. Fresh row: requested NOW → must survive.
    sqlx::query(
        "INSERT INTO pending_actions
             (id, action_type, namespace, requested_by, requested_at, status,
              default_timeout_seconds)
         VALUES ($1, 'store', $2, 'ai:sal-test', NOW() - interval '10 minutes',
                 'pending', 60)",
    )
    .bind(&stale_id)
    .bind(&ns)
    .execute(&store.pool)
    .await
    .expect("insert stale pending row");
    sqlx::query(
        "INSERT INTO pending_actions
             (id, action_type, namespace, requested_by, requested_at, status,
              default_timeout_seconds)
         VALUES ($1, 'store', $2, 'ai:sal-test', NOW(), 'pending', 60)",
    )
    .bind(&fresh_id)
    .bind(&ns)
    .execute(&store.pool)
    .await
    .expect("insert fresh pending row");

    let expired = store
        .sweep_pending_action_timeouts(ai_memory_core::SECS_PER_DAY)
        .await
        .expect("sweep");
    assert!(
        expired.iter().any(|(id, n)| id == &stale_id && n == &ns),
        "the stale pending row is returned as expired (got {expired:?})"
    );
    assert!(
        !expired.iter().any(|(id, _)| id == &fresh_id),
        "the fresh pending row is NOT swept"
    );

    let (stale_status, stale_expired_at): (String, Option<DateTime<Utc>>) =
        sqlx::query_as("SELECT status, expired_at FROM pending_actions WHERE id = $1")
            .bind(&stale_id)
            .fetch_one(&store.pool)
            .await
            .expect("fetch stale row");
    assert_eq!(stale_status, "expired", "stale row transitioned to expired");
    assert!(
        stale_expired_at.is_some(),
        "expired_at stamped on the swept row"
    );
    let (fresh_status,): (String,) =
        sqlx::query_as("SELECT status FROM pending_actions WHERE id = $1")
            .bind(&fresh_id)
            .fetch_one(&store.pool)
            .await
            .expect("fetch fresh row");
    assert_eq!(fresh_status, "pending", "fresh row remains pending");

    // A non-positive default disables the sweeper (operator escape hatch).
    let none = store
        .sweep_pending_action_timeouts(0)
        .await
        .expect("sweep disabled");
    assert!(none.is_empty(), "non-positive default sweeps nothing");

    // Cleanup.
    let _ = sqlx::query("DELETE FROM pending_actions WHERE namespace = $1")
        .bind(&ns)
        .execute(&store.pool)
        .await;
}

/// #2311 — postgres tenant-quota TOCTOU. `check_memory_quota` is a
/// plain pooled read on a separate connection, so pre-fix N concurrent
/// stores at ceiling-1 all passed the check and all recorded (overshoot
/// up to N-1 past the cap — the race sqlite's BEGIN IMMEDIATE
/// `check_and_record` closes, #628 H12). The fix re-checks the
/// day-rolled ceilings atomically inside the record statement's DO
/// UPDATE guard for tenant callers. This test pins the (agent, ns) row
/// at max_memories_per_day = 1 and races 8 concurrent tenant stores:
/// exactly ONE may land; the rest get the typed QuotaExceeded; the
/// counter never overshoots. Skips without AI_MEMORY_TEST_POSTGRES_URL.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tenant_quota_record_is_atomic_under_concurrency_2311() {
    let Some(url) = postgres_url() else {
        eprintln!("skip: AI_MEMORY_TEST_POSTGRES_URL not set");
        return;
    };
    let store = PostgresStore::connect(&url).await.expect("connect");
    let ctx = CallerContext::for_agent("ai:sal-test");
    let unique = uuid::Uuid::new_v4();
    let ns = format!("quota-2311-{unique}");
    // Seed the accounting row at a ceiling of ONE remaining write.
    sqlx::query(
        "INSERT INTO agent_quotas (
             agent_id, namespace,
             max_memories_per_day, max_storage_bytes, max_links_per_day,
             current_memories_today, current_storage_bytes, current_links_today,
             day_started_at, created_at, updated_at
         ) VALUES ('ai:sal-test', $1, 1, 104857600, 5000, 0, 0, 0, now(), now(), now())",
    )
    .bind(&ns)
    .execute(&store.pool)
    .await
    .expect("seed agent_quotas row");

    let mut handles = Vec::new();
    for i in 0..8 {
        let store = store.clone();
        let ctx = ctx.clone();
        let ns = ns.clone();
        handles.push(tokio::spawn(async move {
            let mem = sample_memory(
                &format!("quota-2311-{i}-{}", uuid::Uuid::new_v4()),
                &ns,
                &format!("quota row {i}"),
                "quota race body",
            );
            store.store(&ctx, &mem).await
        }));
    }
    let mut ok = 0usize;
    for h in handles {
        match h.await.expect("join store task") {
            Ok(_) => ok += 1,
            Err(StoreError::QuotaExceeded { .. }) => {}
            Err(e) => panic!("unexpected store error under quota race: {e}"),
        }
    }
    assert_eq!(
        ok, 1,
        "exactly one concurrent tenant store may land at ceiling-1"
    );
    let (count,): (i64,) = sqlx::query_as(
        "SELECT current_memories_today FROM agent_quotas \
         WHERE agent_id = 'ai:sal-test' AND namespace = $1",
    )
    .bind(&ns)
    .fetch_one(&store.pool)
    .await
    .expect("read counter");
    assert_eq!(count, 1, "the counter must never overshoot the ceiling");

    // Cleanup.
    let _ = sqlx::query("DELETE FROM memories WHERE namespace = $1")
        .bind(&ns)
        .execute(&store.pool)
        .await;
    let _ =
        sqlx::query("DELETE FROM agent_quotas WHERE agent_id = 'ai:sal-test' AND namespace = $1")
            .bind(&ns)
            .execute(&store.pool)
            .await;
}

/// #2312 — destructive forget pattern must be TOKEN-AND (the sqlite
/// `forget_fts_query` #1601 contract the memory_forget wire promises),
/// not a contiguous ILIKE substring. Pins all three divergence legs on
/// postgres: (a) pattern "cat" must NOT reap a row whose content merely
/// CONTAINS the substring ("education"); (b) a multi-token pattern with
/// NON-ADJACENT tokens must match (token AND, not substring); (c) the
/// bare "%" pattern must delete NOTHING (the #2032 LM1 posture —
/// plainto_tsquery normalizes it to the empty query). Skips without
/// AI_MEMORY_TEST_POSTGRES_URL.
#[tokio::test]
async fn forget_pattern_is_token_and_not_substring_2312() {
    let Some(url) = postgres_url() else {
        eprintln!("skip: AI_MEMORY_TEST_POSTGRES_URL not set");
        return;
    };
    let store = PostgresStore::connect(&url).await.expect("connect");
    let ctx = CallerContext::for_agent("ai:sal-test");
    let unique = uuid::Uuid::new_v4();
    let ns = format!("forget-2312-{unique}");
    let edu = sample_memory(
        &format!("f2312-edu-{unique}"),
        &ns,
        "substring bait",
        "education policy notes",
    );
    let nonadj = sample_memory(
        &format!("f2312-nonadj-{unique}"),
        &ns,
        "non adjacent tokens",
        "alphatok filler words between betatok",
    );
    store.store(&ctx, &edu).await.expect("store edu");
    store.store(&ctx, &nonadj).await.expect("store nonadj");

    // (a) substring over-delete must NOT happen: "cat" is not a token
    // of either row ("education" merely contains it).
    let deleted = store
        .forget(&ctx, Some(&ns), Some("cat"), None, false)
        .await
        .expect("forget cat");
    assert_eq!(
        deleted, 0,
        "pattern 'cat' must not reap rows merely CONTAINING the substring"
    );

    // (c) LM1 posture: a bare wildcard deletes nothing.
    let deleted = store
        .forget(&ctx, Some(&ns), Some("%"), None, false)
        .await
        .expect("forget wildcard");
    assert_eq!(deleted, 0, "bare '%' must not match the whole scope");

    // (b) token-AND under-delete must NOT happen: non-adjacent tokens
    // still match (sqlite FTS5 implicit-AND parity).
    let deleted = store
        .forget(&ctx, Some(&ns), Some("alphatok betatok"), None, false)
        .await
        .expect("forget non-adjacent tokens");
    assert_eq!(
        deleted, 1,
        "non-adjacent token-AND pattern must reap exactly the matching row"
    );

    // Cleanup (the edu row survives all three forgets).
    let _ = sqlx::query("DELETE FROM memories WHERE namespace = $1")
        .bind(&ns)
        .execute(&store.pool)
        .await;
    let _ = sqlx::query("DELETE FROM forget_tombstones WHERE namespace = $1")
        .bind(&ns)
        .execute(&store.pool)
        .await;
}

/// #3171 — `PostgresStore::forget` refuses a pattern the sanitiser would
/// silently WIDEN, matching sqlite `forget_fts_query`. A standalone FTS5
/// boolean operator is the smallest such input.
#[tokio::test]
async fn postgres_forget_refuses_widening_operator_token_3171() {
    let Some(url) = postgres_url() else {
        eprintln!("skip: AI_MEMORY_TEST_POSTGRES_URL not set");
        return;
    };
    let store = PostgresStore::connect(&url).await.expect("connect");
    let ctx = CallerContext::for_agent("ai:sal-test");
    let err = store
        .forget(&ctx, Some("ns-3171"), Some("AND"), None, false)
        .await
        .expect_err("standalone AND must refuse, not widen");
    let msg = err.to_string();
    assert!(
        msg.contains("boolean operator") || msg.contains("InvalidInput"),
        "got: {msg}"
    );
}

/// #2313 — a HARD forget (archive = false) must NOT snapshot the
/// victims' `memory_links` into `archived_memory_links` (the sqlite
/// contract: "a hard (non-recoverable) forget keeps its documented
/// edge-loss"), while an archive = true forget MUST preserve them for
/// restore. Pre-fix postgres ran the #1771 snapshot unconditionally,
/// permanently retaining forgotten rows' edge topology as unreapable
/// orphans. Skips without AI_MEMORY_TEST_POSTGRES_URL.
#[tokio::test]
async fn hard_forget_leaves_no_archived_link_snapshot_2313() {
    let Some(url) = postgres_url() else {
        eprintln!("skip: AI_MEMORY_TEST_POSTGRES_URL not set");
        return;
    };
    let store = PostgresStore::connect(&url).await.expect("connect");
    let ctx = CallerContext::for_agent("ai:sal-test");

    // Leg 1 — hard forget: no snapshot rows may survive.
    let unique = uuid::Uuid::new_v4();
    let ns = format!("hardforget-2313-{unique}");
    let a_id = format!("hf2313-a-{unique}");
    let b_id = format!("hf2313-b-{unique}");
    let a = sample_memory(&a_id, &ns, "hf-a", "hard forget edge endpoint a");
    let b = sample_memory(&b_id, &ns, "hf-b", "hard forget edge endpoint b");
    store.store(&ctx, &a).await.expect("store a");
    store.store(&ctx, &b).await.expect("store b");
    let link = ai_memory_core::models::MemoryLink {
        source_id: a_id.clone(),
        target_id: b_id.clone(),
        relation: ai_memory_core::models::MemoryLinkRelation::RelatedTo,
        created_at: chrono::Utc::now().to_rfc3339(),
        valid_from: None,
        valid_until: None,
        observed_by: None,
        signature: None,
        attest_level: None,
        source_cid: None,
        target_cid: None,
    };
    store.link(&ctx, &link).await.expect("link a->b");
    let deleted = store
        .forget(&ctx, Some(&ns), None, None, false)
        .await
        .expect("hard forget");
    assert_eq!(deleted, 2, "hard forget reaps both rows");
    let (snap_count,): (i64,) = sqlx::query_as(
        "SELECT COUNT(*) FROM archived_memory_links \
         WHERE source_id = $1 OR target_id = $1",
    )
    .bind(&a_id)
    .fetch_one(&store.pool)
    .await
    .expect("count snapshot rows");
    assert_eq!(
        snap_count, 0,
        "a hard (archive=false) forget must not retain an archived link snapshot"
    );

    // Leg 2 — archiving forget: the snapshot MUST land (restore fuel).
    let unique2 = uuid::Uuid::new_v4();
    let ns2 = format!("softforget-2313-{unique2}");
    let c_id = format!("hf2313-c-{unique2}");
    let d_id = format!("hf2313-d-{unique2}");
    let c = sample_memory(&c_id, &ns2, "hf-c", "soft forget edge endpoint c");
    let d = sample_memory(&d_id, &ns2, "hf-d", "soft forget edge endpoint d");
    store.store(&ctx, &c).await.expect("store c");
    store.store(&ctx, &d).await.expect("store d");
    let link2 = ai_memory_core::models::MemoryLink {
        source_id: c_id.clone(),
        target_id: d_id.clone(),
        relation: ai_memory_core::models::MemoryLinkRelation::RelatedTo,
        created_at: chrono::Utc::now().to_rfc3339(),
        valid_from: None,
        valid_until: None,
        observed_by: None,
        signature: None,
        attest_level: None,
        source_cid: None,
        target_cid: None,
    };
    store.link(&ctx, &link2).await.expect("link c->d");
    let deleted2 = store
        .forget(&ctx, Some(&ns2), None, None, true)
        .await
        .expect("archiving forget");
    assert_eq!(deleted2, 2, "archiving forget reaps both rows");
    let (snap_count2,): (i64,) = sqlx::query_as(
        "SELECT COUNT(*) FROM archived_memory_links \
         WHERE source_id = $1 AND target_id = $2",
    )
    .bind(&c_id)
    .bind(&d_id)
    .fetch_one(&store.pool)
    .await
    .expect("count snapshot rows 2");
    assert_eq!(
        snap_count2, 1,
        "an archive=true forget must preserve the edge snapshot for restore"
    );

    // Cleanup.
    for victim_ns in [&ns, &ns2] {
        let _ = sqlx::query("DELETE FROM archived_memories WHERE namespace = $1")
            .bind(victim_ns)
            .execute(&store.pool)
            .await;
        let _ = sqlx::query("DELETE FROM forget_tombstones WHERE namespace = $1")
            .bind(victim_ns)
            .execute(&store.pool)
            .await;
    }
    for victim in [&a_id, &b_id, &c_id, &d_id] {
        let _ =
            sqlx::query("DELETE FROM archived_memory_links WHERE source_id = $1 OR target_id = $1")
                .bind(victim)
                .execute(&store.pool)
                .await;
    }
}

/// #2314 — G30 resurrection guard on the postgres federation-apply
/// funnel. A forgotten id (forget_tombstones row present) pushed back
/// by a stale peer must be DROPPED (tombstone-wins) on BOTH inbound
/// primitives: `apply_remote_memory` (catchup puller + merge
/// fall-through) and `merge_inbound` (the /sync/push funnel post-fix).
/// Pre-fix `apply_remote_memory` had no tombstone check, so a
/// forgotten/GDPR-erased row RESURRECTED on a postgres receiver while
/// the identical push against sqlite was dropped. Skips without
/// AI_MEMORY_TEST_POSTGRES_URL.
#[tokio::test]
async fn apply_remote_memory_respects_forget_tombstone_2314() {
    let Some(url) = postgres_url() else {
        eprintln!("skip: AI_MEMORY_TEST_POSTGRES_URL not set");
        return;
    };
    let store = PostgresStore::connect(&url).await.expect("connect");
    let ctx = CallerContext::for_agent("ai:sal-test");
    let unique = uuid::Uuid::new_v4();
    let ns = format!("tombstone-2314-{unique}");
    let vid = format!("ts2314-{unique}");
    let victim = sample_memory(&vid, &ns, "tombstoned row", "forget me and stay gone");
    store.store(&ctx, &victim).await.expect("store victim");
    // Hard forget writes the forget_tombstones row for the id.
    let deleted = store
        .forget(&ctx, Some(&ns), None, None, false)
        .await
        .expect("hard forget");
    assert_eq!(deleted, 1, "victim reaped");
    let (has_tomb,): (bool,) =
        sqlx::query_as("SELECT EXISTS(SELECT 1 FROM forget_tombstones WHERE memory_id = $1)")
            .bind(&vid)
            .fetch_one(&store.pool)
            .await
            .expect("tombstone probe");
    assert!(has_tomb, "forget must have written the tombstone");

    // A stale peer re-pushes the row through BOTH inbound primitives.
    let replay = sample_memory(&vid, &ns, "tombstoned row", "resurrection attempt");
    let id = store
        .apply_remote_memory(&ctx, &replay)
        .await
        .expect("apply_remote_memory is an idempotent no-op on a tombstoned id");
    assert_eq!(id, vid);
    let id2 = store
        .merge_inbound(&ctx, &replay, false)
        .await
        .expect("merge_inbound is an idempotent no-op on a tombstoned id");
    assert_eq!(id2, vid);
    let (alive,): (bool,) = sqlx::query_as("SELECT EXISTS(SELECT 1 FROM memories WHERE id = $1)")
        .bind(&vid)
        .fetch_one(&store.pool)
        .await
        .expect("resurrection probe");
    assert!(
        !alive,
        "a forgotten id must NOT be resurrected via the federation apply funnel"
    );

    // Cleanup.
    let _ = sqlx::query("DELETE FROM forget_tombstones WHERE memory_id = $1")
        .bind(&vid)
        .execute(&store.pool)
        .await;
}

/// #3192 — postgres `delete` writes a forget_tombstone, so a stale
/// peer re-push via `apply_remote_memory` with a fresher `updated_at`
/// is DROPPED (tombstone-wins). Pre-fix `PostgresStore::delete` was
/// a pool-direct DELETE with no tombstone.
#[tokio::test]
async fn delete_tombstone_blocks_apply_remote_memory_3192() {
    let Some(url) = postgres_url() else {
        eprintln!("skip: AI_MEMORY_TEST_POSTGRES_URL not set");
        return;
    };
    let store = PostgresStore::connect(&url).await.expect("connect");
    let ctx = CallerContext::for_agent("ai:sal-test");
    let unique = uuid::Uuid::new_v4();
    let ns = format!("tombstone-3192-del-{unique}");
    let vid = format!("ts3192-del-{unique}");
    let victim = sample_memory(&vid, &ns, "deleted row", "delete me and stay gone");
    store.store(&ctx, &victim).await.expect("store victim");
    store.delete(&ctx, &vid).await.expect("delete");
    let (has_tomb,): (bool,) =
        sqlx::query_as("SELECT EXISTS(SELECT 1 FROM forget_tombstones WHERE memory_id = $1)")
            .bind(&vid)
            .fetch_one(&store.pool)
            .await
            .expect("tombstone probe");
    assert!(has_tomb, "#3192: delete must have written the tombstone");

    let mut replay = sample_memory(&vid, &ns, "deleted row", "resurrection attempt");
    replay.updated_at = "2999-01-01T00:00:00Z".to_string();
    let id = store
        .apply_remote_memory(&ctx, &replay)
        .await
        .expect("apply_remote_memory is an idempotent no-op on a tombstoned id");
    assert_eq!(id, vid);
    let (alive,): (bool,) = sqlx::query_as("SELECT EXISTS(SELECT 1 FROM memories WHERE id = $1)")
        .bind(&vid)
        .fetch_one(&store.pool)
        .await
        .expect("resurrection probe");
    assert!(
        !alive,
        "#3192: a deleted id must NOT be resurrected via apply_remote_memory"
    );

    let _ = sqlx::query("DELETE FROM forget_tombstones WHERE memory_id = $1")
        .bind(&vid)
        .execute(&store.pool)
        .await;
}

/// #3192 — inbound `deletions[]` on postgres is `apply_remote_deletion`.
/// It must leave a forget_tombstone so a later `apply_remote_memory`
/// cannot LWW-resurrect the row.
#[tokio::test]
async fn apply_remote_deletion_writes_forget_tombstone_3192() {
    let Some(url) = postgres_url() else {
        eprintln!("skip: AI_MEMORY_TEST_POSTGRES_URL not set");
        return;
    };
    let store = PostgresStore::connect(&url).await.expect("connect");
    let ctx = CallerContext::for_agent("ai:sal-test");
    let unique = uuid::Uuid::new_v4();
    let ns = format!("tombstone-3192-ard-{unique}");
    let vid = format!("ts3192-ard-{unique}");
    let victim = sample_memory(&vid, &ns, "fed-deleted row", "inbound deletion target");
    store.store(&ctx, &victim).await.expect("store victim");
    let deleted = store
        .apply_remote_deletion(&ctx, &vid)
        .await
        .expect("apply_remote_deletion");
    assert!(deleted, "#3192: existing row is removed");
    let (has_tomb,): (bool,) =
        sqlx::query_as("SELECT EXISTS(SELECT 1 FROM forget_tombstones WHERE memory_id = $1)")
            .bind(&vid)
            .fetch_one(&store.pool)
            .await
            .expect("tombstone probe");
    assert!(
        has_tomb,
        "#3192: apply_remote_deletion must write a forget_tombstones row"
    );

    let mut replay = sample_memory(&vid, &ns, "fed-deleted row", "resurrection attempt");
    replay.updated_at = "2999-01-01T00:00:00Z".to_string();
    let id = store
        .apply_remote_memory(&ctx, &replay)
        .await
        .expect("apply_remote_memory no-op");
    assert_eq!(id, vid);
    let (alive,): (bool,) = sqlx::query_as("SELECT EXISTS(SELECT 1 FROM memories WHERE id = $1)")
        .bind(&vid)
        .fetch_one(&store.pool)
        .await
        .expect("resurrection probe");
    assert!(
        !alive,
        "#3192: inbound deletions[] must not be LWW-resurrectable"
    );

    let _ = sqlx::query("DELETE FROM forget_tombstones WHERE memory_id = $1")
        .bind(&vid)
        .execute(&store.pool)
        .await;
}
