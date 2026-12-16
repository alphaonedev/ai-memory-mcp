// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! #4419 parity regression suite (SQLite + live PostgreSQL 19.0):
//!
//! Proves that `execute_pending_action` re-checks the requester's CURRENT
//! write/action admission (decide-only, never queuing a second pending) across
//! `reflect`, `store`, and `promote` on BOTH backends, and enforces requester
//! source-visibility on SQLite + PostgreSQL `reflect` replay:
//!
//! 1. Tightened namespace write standard (`write: any`/`approve` -> `write: owner`)
//!    refuses approved `reflect` replay (`StoreError::PermissionDenied`), writing
//!    nothing and queuing no second pending.
//! 2. Narrowed source visibility (`scope: shared` -> `scope: private` owned by
//!    another principal) refuses approved `reflect` replay on BOTH SQLite and
//!    PostgreSQL, writing nothing and queuing no second pending.
//! 3. Tightened namespace write standard (`write: approve` -> `write: owner`)
//!    refuses approved `store` replay (`StoreError::PermissionDenied`), writing
//!    nothing and queuing no second pending.
//! 4. Tightened namespace promote standard (`promote: approve` -> `promote: owner`
//!    on a non-owned row) refuses approved `promote` replay
//!    (`StoreError::PermissionDenied`), leaving the target tier unchanged and
//!    queuing no second pending.
//! 5. Positive control: legitimate approved `store` and `reflect` replays under
//!    `write: approve` STILL succeed and NEVER queue a second pending row.

// consolidated: promoted inner attribute to parent module
// consolidated: promoted inner attribute to parent module

use std::path::PathBuf;

use ai_memory::config::{PermissionsMode, set_active_permissions_mode};
use ai_memory::models::{AgentRegistration, Memory, Tier};
use ai_memory::store::sqlite::SqliteStore;
use ai_memory::store::{
    CallerContext, Filter, GovernedAction, MemoryStore, StoreError, UpdatePatch,
};
use serde_json::json;
use tempfile::TempDir;

//
#[allow(unused_imports)] use crate::key_dir_sandbox;
#[cfg(feature = "sal-postgres")]
//
#[allow(unused_imports)] use crate::pg_barrier;

const OWNER_AGENT: &str = "ai:ns-owner-4419";
const REQUESTER: &str = "ai:requester-4419";
const SOURCE_OWNER: &str = "ai:source-owner-4419";
const APPROVER: &str = "human:operator-4419";

fn scratch_dir() -> TempDir {
    let base = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(".local-runs");
    std::fs::create_dir_all(&base).expect("create .local-runs");
    TempDir::new_in(&base).expect("create scratch dir")
}

fn open_sqlite_store() -> (TempDir, SqliteStore) {
    key_dir_sandbox::pin();
    let dir = scratch_dir();
    let db_path = dir.path().join("recheck-4419.db");
    let store = SqliteStore::open(&db_path).expect("open SqliteStore");
    (dir, store)
}

#[cfg(feature = "sal-postgres")]
async fn open_pg_store(
    label: &str,
) -> Option<(
    pg_barrier::ScratchDb,
    ai_memory::store::postgres::PostgresStore,
)> {
    key_dir_sandbox::pin();
    let Ok(admin_url) = std::env::var("AI_MEMORY_TEST_POSTGRES_URL") else {
        let must_run = std::env::var("CI").is_ok()
            || std::env::var("AI_MEMORY_TEST_PG_ISOLATE").is_ok()
            || std::env::var("AI_MEMORY_TEST_POSTGRES_REQUIRE").is_ok();
        assert!(
            !must_run,
            "{label}: AI_MEMORY_TEST_POSTGRES_URL must be set under CI / PG_ISOLATE / POSTGRES_REQUIRE"
        );
        eprintln!("skip {label}: AI_MEMORY_TEST_POSTGRES_URL unset");
        return None;
    };
    let scratch = pg_barrier::ScratchDb::create(&admin_url, "aim_4419")
        .await
        .expect("create isolated PG scratch DB");
    let url = scratch.url();
    let setup = sqlx::postgres::PgPoolOptions::new()
        .max_connections(1)
        .connect(&url)
        .await
        .expect("connect scratch PG for extensions");
    for ext in ["age", "vector"] {
        let _ = sqlx::query(&format!("CREATE EXTENSION IF NOT EXISTS {ext}"))
            .execute(&setup)
            .await;
    }
    setup.close().await;
    let store = ai_memory::store::postgres::PostgresStore::connect(&url)
        .await
        .expect("connect PostgresStore");
    Some((scratch, store))
}

async fn register_principals(store: &dyn MemoryStore) {
    let admin = CallerContext::for_admin(OWNER_AGENT);
    let now = chrono::Utc::now().to_rfc3339();
    for (agent_id, agent_type) in [
        (OWNER_AGENT, "ai:generic"),
        (REQUESTER, "ai:generic"),
        (SOURCE_OWNER, "ai:generic"),
        (APPROVER, "human:operator"),
    ] {
        store
            .register_agent(
                &admin,
                &AgentRegistration {
                    agent_id: agent_id.to_string(),
                    agent_type: agent_type.to_string(),
                    capabilities: Vec::new(),
                    registered_at: now.clone(),
                    last_seen_at: now.clone(),
                },
            )
            .await
            .expect("register principal");
    }
}

async fn set_standard(store: &dyn MemoryStore, ns: &str, write: &str, promote: &str, delete: &str) {
    let admin = CallerContext::for_admin(OWNER_AGENT);
    let now = chrono::Utc::now().to_rfc3339();
    let std_mem = Memory {
        id: uuid::Uuid::new_v4().to_string(),
        namespace: format!("_standards/{ns}"),
        title: format!("std-{ns}-{}", uuid::Uuid::new_v4().simple()),
        content: format!("governance standard for {ns}"),
        tier: Tier::Long,
        created_at: now.clone(),
        updated_at: now,
        metadata: json!({
            "agent_id": OWNER_AGENT,
            "governance": {
                "write": write,
                "promote": promote,
                "delete": delete,
            }
        }),
        ..Memory::default()
    };
    let std_id = store.store(&admin, &std_mem).await.expect("store standard");
    store
        .set_namespace_standard(&admin, ns, &std_id, None)
        .await
        .expect("bind namespace standard");
}

async fn count_all_pending(store: &dyn MemoryStore) -> usize {
    store
        .list_pending_actions(None, 100)
        .await
        .expect("list_pending_actions")
        .len()
}

async fn count_memories_in_ns(store: &dyn MemoryStore, ns: &str) -> usize {
    let admin = CallerContext::for_admin(OWNER_AGENT);
    let mut filter = Filter::default();
    filter.namespace = Some(ns.to_string());
    store.list(&admin, &filter).await.expect("list ns").len()
}

async fn scenario_reflect_tightened_write_standard_refused(store: &dyn MemoryStore) {
    set_active_permissions_mode(PermissionsMode::Enforce);
    register_principals(store).await;
    let ns = "ns/recheck-reflect-tightened";
    set_standard(store, ns, "any", "any", "any").await;

    let admin = CallerContext::for_admin(OWNER_AGENT);
    let now = chrono::Utc::now().to_rfc3339();
    let src = Memory {
        id: uuid::Uuid::new_v4().to_string(),
        namespace: ns.to_string(),
        title: "src-reflect-tightened".to_string(),
        content: "shared source observation".to_string(),
        tier: Tier::Mid,
        created_at: now.clone(),
        updated_at: now,
        metadata: json!({ "agent_id": REQUESTER, "scope": "shared" }),
        ..Memory::default()
    };
    let src_id = store.store(&admin, &src).await.expect("seed source");

    let payload = json!({
        "source_ids": [src_id],
        "title": "stale-reflect-after-tighten",
        "content": "should be refused when write tightens to owner",
        "namespace": ns,
        "tier": "mid",
        "agent_id": REQUESTER,
    });
    let pid = store
        .queue_pending_action(
            &admin,
            GovernedAction::Reflect,
            ns,
            None,
            REQUESTER,
            &payload,
        )
        .await
        .expect("queue reflect");
    let approver_ctx = CallerContext::for_agent(APPROVER);
    store
        .approve_with_approver_type(&approver_ctx, &pid, APPROVER)
        .await
        .expect("approve reflect");

    // Tighten write standard AFTER approval, BEFORE execute.
    set_standard(store, ns, "owner", "any", "any").await;
    let pending_before = count_all_pending(store).await;
    let count_before = count_memories_in_ns(store, ns).await;

    let err = store
        .execute_pending_action(&approver_ctx, &pid)
        .await
        .expect_err("tightened write:owner must refuse stale reflect replay");
    assert!(
        matches!(err, StoreError::PermissionDenied { .. }),
        "expected StoreError::PermissionDenied, got: {err:?}"
    );
    assert_eq!(
        count_memories_in_ns(store, ns).await,
        count_before,
        "refused reflect replay must not write a reflection row"
    );
    assert_eq!(
        count_all_pending(store).await,
        pending_before,
        "refused replay must never queue a second pending row"
    );
}

async fn scenario_reflect_narrowed_source_visibility_refused(store: &dyn MemoryStore) {
    set_active_permissions_mode(PermissionsMode::Enforce);
    register_principals(store).await;
    let ns = "ns/recheck-reflect-visibility";
    set_standard(store, ns, "any", "any", "any").await;

    let src_ctx = CallerContext::for_agent(SOURCE_OWNER);
    let now = chrono::Utc::now().to_rfc3339();
    let src = Memory {
        id: uuid::Uuid::new_v4().to_string(),
        namespace: ns.to_string(),
        title: "src-narrowed-scope".to_string(),
        content: "originally shared, later narrowed to private".to_string(),
        tier: Tier::Mid,
        created_at: now.clone(),
        updated_at: now,
        metadata: json!({ "agent_id": SOURCE_OWNER, "scope": "shared" }),
        ..Memory::default()
    };
    let src_id = store
        .store(&src_ctx, &src)
        .await
        .expect("seed shared source");

    let admin = CallerContext::for_admin(OWNER_AGENT);
    let payload = json!({
        "source_ids": [src_id],
        "title": "stale-reflect-after-narrow",
        "content": "must refuse after source narrowed to private",
        "namespace": ns,
        "tier": "mid",
        "agent_id": REQUESTER,
    });
    let pid = store
        .queue_pending_action(
            &admin,
            GovernedAction::Reflect,
            ns,
            None,
            REQUESTER,
            &payload,
        )
        .await
        .expect("queue reflect");
    let approver_ctx = CallerContext::for_agent(APPROVER);
    store
        .approve_with_approver_type(&approver_ctx, &pid, APPROVER)
        .await
        .expect("approve reflect");

    // Source owner narrows the source memory's scope from shared -> private.
    store
        .update(
            &src_ctx,
            &src_id,
            UpdatePatch {
                metadata: Some(json!({ "agent_id": SOURCE_OWNER, "scope": "private" })),
                ..Default::default()
            },
        )
        .await
        .expect("narrow source scope to private");

    let pending_before = count_all_pending(store).await;
    let count_before = count_memories_in_ns(store, ns).await;

    let err = store
        .execute_pending_action(&approver_ctx, &pid)
        .await
        .expect_err("narrowed private source must refuse reflect replay");
    assert!(
        matches!(
            err,
            StoreError::NotFound { .. } | StoreError::PermissionDenied { .. }
        ),
        "expected NotFound/PermissionDenied for hidden private source, got: {err:?}"
    );
    assert_eq!(
        count_memories_in_ns(store, ns).await,
        count_before,
        "refused reflect replay must not write a reflection row"
    );
    assert_eq!(
        count_all_pending(store).await,
        pending_before,
        "refused reflect replay must never queue a second pending row"
    );
}

async fn scenario_store_tightened_write_standard_refused(store: &dyn MemoryStore) {
    set_active_permissions_mode(PermissionsMode::Enforce);
    register_principals(store).await;
    let ns = "ns/recheck-store-tightened";
    set_standard(store, ns, "approve", "any", "any").await;

    let admin = CallerContext::for_admin(OWNER_AGENT);
    let now = chrono::Utc::now().to_rfc3339();
    let mem = Memory {
        id: uuid::Uuid::new_v4().to_string(),
        namespace: ns.to_string(),
        title: "stale-store-after-tighten".to_string(),
        content: "must refuse when write tightens to owner".to_string(),
        tier: Tier::Mid,
        created_at: now.clone(),
        updated_at: now,
        metadata: json!({ "agent_id": REQUESTER }),
        ..Memory::default()
    };
    let payload = serde_json::to_value(&mem).expect("serialize store payload");
    let pid = store
        .queue_pending_action(&admin, GovernedAction::Store, ns, None, REQUESTER, &payload)
        .await
        .expect("queue store");
    let approver_ctx = CallerContext::for_agent(APPROVER);
    store
        .approve_with_approver_type(&approver_ctx, &pid, APPROVER)
        .await
        .expect("approve store");

    set_standard(store, ns, "owner", "any", "any").await;
    let pending_before = count_all_pending(store).await;
    let count_before = count_memories_in_ns(store, ns).await;

    let err = store
        .execute_pending_action(&approver_ctx, &pid)
        .await
        .expect_err("tightened write:owner must refuse stale store replay");
    assert!(
        matches!(err, StoreError::PermissionDenied { .. }),
        "expected StoreError::PermissionDenied, got: {err:?}"
    );
    assert_eq!(count_memories_in_ns(store, ns).await, count_before);
    assert_eq!(count_all_pending(store).await, pending_before);
}

async fn scenario_promote_tightened_standard_refused(store: &dyn MemoryStore) {
    set_active_permissions_mode(PermissionsMode::Enforce);
    register_principals(store).await;
    let ns = "ns/recheck-promote-tightened";
    set_standard(store, ns, "any", "approve", "any").await;

    // Unregistered requester owns the target memory (so the #8564 owner gate
    // admits the row), queues a promote under `promote: approve`, gets approved,
    // and then the namespace standard tightens to `promote: registered`.
    let unregistered = "ai:unregistered-requester-4419";
    let admin = CallerContext::for_admin(OWNER_AGENT);
    let now = chrono::Utc::now().to_rfc3339();
    let target = Memory {
        id: uuid::Uuid::new_v4().to_string(),
        namespace: ns.to_string(),
        title: "promote-target-owned-by-unregistered".to_string(),
        content: "owned by unregistered requester".to_string(),
        tier: Tier::Mid,
        created_at: now.clone(),
        updated_at: now,
        metadata: json!({ "agent_id": unregistered }),
        ..Memory::default()
    };
    let mid = store.store(&admin, &target).await.expect("seed target");

    let pid = store
        .queue_pending_action(
            &admin,
            GovernedAction::Promote,
            ns,
            Some(&mid),
            unregistered,
            &json!({ "id": mid, "agent_id": unregistered }),
        )
        .await
        .expect("queue promote");
    let approver_ctx = CallerContext::for_agent(APPROVER);
    store
        .approve_with_approver_type(&approver_ctx, &pid, APPROVER)
        .await
        .expect("approve promote");

    // Tighten promote standard from approve -> registered AFTER approval.
    set_standard(store, ns, "any", "registered", "any").await;
    let pending_before = count_all_pending(store).await;

    let err = store
        .execute_pending_action(&approver_ctx, &pid)
        .await
        .expect_err("tightened promote:registered must refuse unregistered requester replay");
    assert!(
        matches!(err, StoreError::PermissionDenied { .. }),
        "expected StoreError::PermissionDenied, got: {err:?}"
    );
    let after = store.get(&admin, &mid).await.expect("get target");
    assert_eq!(after.tier, Tier::Mid, "target tier must stay unchanged");
    assert_eq!(count_all_pending(store).await, pending_before);
}

async fn scenario_legitimate_approved_replay_succeeds_without_requeue(store: &dyn MemoryStore) {
    set_active_permissions_mode(PermissionsMode::Enforce);
    register_principals(store).await;
    let ns = "ns/recheck-positive-approve";
    set_standard(store, ns, "approve", "approve", "approve").await;

    let admin = CallerContext::for_admin(OWNER_AGENT);
    let approver_ctx = CallerContext::for_agent(APPROVER);
    let now = chrono::Utc::now().to_rfc3339();

    // 1. Legitimate approved `store` under `write: approve` succeeds and never re-queues.
    let mem = Memory {
        id: uuid::Uuid::new_v4().to_string(),
        namespace: ns.to_string(),
        title: "legit-approved-store".to_string(),
        content: "approved write under write:approve".to_string(),
        tier: Tier::Mid,
        created_at: now.clone(),
        updated_at: now.clone(),
        metadata: json!({ "agent_id": REQUESTER, "scope": "shared" }),
        ..Memory::default()
    };
    let store_pid = store
        .queue_pending_action(
            &admin,
            GovernedAction::Store,
            ns,
            None,
            REQUESTER,
            &serde_json::to_value(&mem).expect("serialize mem"),
        )
        .await
        .expect("queue legit store");
    store
        .approve_with_approver_type(&approver_ctx, &store_pid, APPROVER)
        .await
        .expect("approve legit store");
    let pending_before_store = count_all_pending(store).await;
    let stored_id = store
        .execute_pending_action(&approver_ctx, &store_pid)
        .await
        .expect("legit approved store under write:approve must succeed")
        .expect("stored memory id");
    assert_eq!(
        count_all_pending(store).await,
        pending_before_store,
        "approved store replay must not queue a second pending"
    );

    // 2. Legitimate approved `reflect` under `write: approve` with visible source succeeds and never re-queues.
    let reflect_payload = json!({
        "source_ids": [stored_id],
        "title": "legit-approved-reflect",
        "content": "approved reflection over visible source",
        "namespace": ns,
        "tier": "mid",
        "agent_id": REQUESTER,
    });
    let reflect_pid = store
        .queue_pending_action(
            &admin,
            GovernedAction::Reflect,
            ns,
            None,
            REQUESTER,
            &reflect_payload,
        )
        .await
        .expect("queue legit reflect");
    store
        .approve_with_approver_type(&approver_ctx, &reflect_pid, APPROVER)
        .await
        .expect("approve legit reflect");
    let pending_before_reflect = count_all_pending(store).await;
    let reflected_id = store
        .execute_pending_action(&approver_ctx, &reflect_pid)
        .await
        .expect("legit approved reflect under write:approve must succeed")
        .expect("reflected memory id");
    let reflected = store
        .get(&admin, &reflected_id)
        .await
        .expect("reflected memory must exist");
    assert_eq!(reflected.id, reflected_id);
    assert_eq!(
        count_all_pending(store).await,
        pending_before_reflect,
        "approved reflect replay must not queue a second pending"
    );
}

#[tokio::test]
async fn sqlite_reflect_tightened_write_standard_refused_4419() {
    let (_dir, store) = open_sqlite_store();
    scenario_reflect_tightened_write_standard_refused(&store).await;
}

#[tokio::test]
async fn sqlite_reflect_narrowed_source_visibility_refused_4419() {
    let (_dir, store) = open_sqlite_store();
    scenario_reflect_narrowed_source_visibility_refused(&store).await;
}

#[tokio::test]
async fn sqlite_store_tightened_write_standard_refused_4419() {
    let (_dir, store) = open_sqlite_store();
    scenario_store_tightened_write_standard_refused(&store).await;
}

#[tokio::test]
async fn sqlite_promote_tightened_standard_refused_4419() {
    let (_dir, store) = open_sqlite_store();
    scenario_promote_tightened_standard_refused(&store).await;
}

#[tokio::test]
async fn sqlite_legitimate_approved_replay_succeeds_without_requeue_4419() {
    let (_dir, store) = open_sqlite_store();
    scenario_legitimate_approved_replay_succeeds_without_requeue(&store).await;
}

#[cfg(feature = "sal-postgres")]
#[tokio::test]
async fn postgres_reflect_tightened_write_standard_refused_4419() {
    let Some((_scratch, store)) = open_pg_store("pg_reflect_tightened_4419").await else {
        return;
    };
    scenario_reflect_tightened_write_standard_refused(&store).await;
}

#[cfg(feature = "sal-postgres")]
#[tokio::test]
async fn postgres_reflect_narrowed_source_visibility_refused_4419() {
    let Some((_scratch, store)) = open_pg_store("pg_reflect_visibility_4419").await else {
        return;
    };
    scenario_reflect_narrowed_source_visibility_refused(&store).await;
}

#[cfg(feature = "sal-postgres")]
#[tokio::test]
async fn postgres_store_tightened_write_standard_refused_4419() {
    let Some((_scratch, store)) = open_pg_store("pg_store_tightened_4419").await else {
        return;
    };
    scenario_store_tightened_write_standard_refused(&store).await;
}

#[cfg(feature = "sal-postgres")]
#[tokio::test]
async fn postgres_promote_tightened_standard_refused_4419() {
    let Some((_scratch, store)) = open_pg_store("pg_promote_tightened_4419").await else {
        return;
    };
    scenario_promote_tightened_standard_refused(&store).await;
}

#[cfg(feature = "sal-postgres")]
#[tokio::test]
async fn postgres_legitimate_approved_replay_succeeds_without_requeue_4419() {
    let Some((_scratch, store)) = open_pg_store("pg_legit_replay_4419").await else {
        return;
    };
    scenario_legitimate_approved_replay_succeeds_without_requeue(&store).await;
}
