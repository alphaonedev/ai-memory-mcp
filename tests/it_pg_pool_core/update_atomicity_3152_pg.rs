// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! v1.0.0 #3152 — PostgreSQL SAL `update` and If-Match `update_with_expected_version`
//! single-commit atomicity proofs (relocated from `store::update_atomicity_3152_tests`, #10749).

#![cfg(feature = "sal-postgres")]

use ai_memory::store::MemoryStoreCore;
use std::path::PathBuf;

use ai_memory::models::{LifecycleState, Memory, Tier};
use ai_memory::recover::in_tx_fault;
use ai_memory::recover::in_tx_fault::{CHILD_ID_ENV, CHILD_MARKER_ENV, child_role_is, child_var};
use ai_memory::store::{CallerContext, StoreError, UpdatePatch};

/// The owner every fixture row is stamped with (and the caller that edits it).
const OWNER: &str = "ai:atomicity-3152";
const ORIGINAL_TITLE: &str = "atomicity-3152 original title";
const ORIGINAL_CONTENT: &str = "atomicity-3152 original content body";
const PATCHED_TITLE: &str = "atomicity-3152 patched title";
const PATCHED_CONTENT: &str = "atomicity-3152 patched content body";

fn fixture(namespace: &str) -> Memory {
    let now = chrono::Utc::now().to_rfc3339();
    Memory {
        id: uuid::Uuid::new_v4().to_string(),
        tier: Tier::Long,
        namespace: namespace.to_string(),
        title: ORIGINAL_TITLE.to_string(),
        content: ORIGINAL_CONTENT.to_string(),
        source: "atomicity-3152".to_string(),
        created_at: now.clone(),
        updated_at: now,
        metadata: serde_json::json!({ "agent_id": OWNER }),
        ..Memory::default()
    }
}

/// A patch that rewrites the content AND asks for `target`.
fn content_and_lifecycle(target: LifecycleState) -> UpdatePatch {
    UpdatePatch {
        title: Some(PATCHED_TITLE.to_string()),
        content: Some(PATCHED_CONTENT.to_string()),
        lifecycle_state: Some(target),
        ..UpdatePatch::default()
    }
}

fn owner_ctx() -> CallerContext {
    CallerContext::for_agent(OWNER)
}

/// The row is exactly as `fixture` stored it.
fn assert_unchanged(mem: &Memory, why: &str) {
    assert_eq!(mem.title, ORIGINAL_TITLE, "{why}: title");
    assert_eq!(mem.content, ORIGINAL_CONTENT, "{why}: content");
    assert_eq!(
        mem.lifecycle_state,
        LifecycleState::Open,
        "{why}: lifecycle"
    );
    assert_eq!(mem.version, 1, "{why}: version");
}

const PG_PASSTHROUGH_ENV: &[&str] = &[
    "AI_MEMORY_TEST_POSTGRES_URL",
    "AI_MEMORY_TEST_AGE_URL",
    "AI_MEMORY_TEST_PG_ISOLATE",
    "AI_MEMORY_TEST_PG_LIVE_REQUIRED",
    "AI_MEMORY_TEST_PG_RUN_ID",
    "AI_MEMORY_TEST_PG_TEMPLATE",
];

#[cfg(unix)]
fn spawn_child(
    sandbox: &crate::sandboxed_child::TestSandbox,
    test: &str,
    env: &[(&str, &str)],
) -> std::process::Output {
    crate::sandboxed_child::spawn_test_child_with_passthrough(
        sandbox,
        &format!("update_atomicity_3152_pg::{test}"),
        env,
        PG_PASSTHROUGH_ENV,
    )
}

use ai_memory::store::postgres::PostgresStore;

/// The live-postgres URL the pg children connect with (the house var).
const PG_URL_ENV: &str = "AI_MEMORY_TEST_POSTGRES_URL";
const ROLE_PG_TRAIT: &str = "pg-trait";
const ROLE_PG_IF_MATCH: &str = "pg-if-match";

fn pg_url(test: &str) -> Option<String> {
    let url = std::env::var(PG_URL_ENV).ok();
    if url.is_none() {
        eprintln!("SKIP {test}: {PG_URL_ENV} unset");
    }
    url
}

/// Seed one fixture row in a namespace unique to THIS run. The live
/// database outlives a run, and `store` upserts on `(title, namespace)`:
/// a fixed namespace would land on a previous run's row (under ITS id)
/// and the patched title could collide with a row an earlier run already
/// patched. The returned id must be the seeded one.
async fn seeded(url: &str, namespace: &str) -> (PostgresStore, Memory) {
    let store = PostgresStore::connect(url).await.expect("connect");
    let run = uuid::Uuid::new_v4().simple().to_string();
    let mem = fixture(&format!("{namespace}-{run}"));
    let stored_id = store.store(&owner_ctx(), &mem).await.expect("seed");
    assert_eq!(stored_id, mem.id, "the seed must insert, not upsert");
    (store, mem)
}

async fn pg_in_place_snapshots(store: &PostgresStore, id: &str) -> i64 {
    sqlx::query_scalar("SELECT COUNT(*) FROM archived_memories WHERE id = $1")
        .bind(id)
        .fetch_one(store.pool())
        .await
        .expect("count archive snapshots")
}

#[tokio::test(flavor = "multi_thread")]
async fn pg_trait_update_illegal_edge_rolls_the_patch_back_3152() {
    let Some(url) = pg_url("pg_trait_update_illegal_edge_rolls_the_patch_back_3152") else {
        return;
    };
    let (store, mem) = seeded(&url, "atomicity-3152-pg-trait-refuse").await;
    let err = store
        .update(
            &owner_ctx(),
            &mem.id,
            content_and_lifecycle(LifecycleState::Done),
        )
        .await
        .expect_err("an illegal edge must refuse the whole update");
    assert!(
        matches!(err, StoreError::InvalidTransition { .. }),
        "expected InvalidTransition, got {err:?}"
    );
    assert_unchanged(
        &store.get(&owner_ctx(), &mem.id).await.expect("read"),
        "pg trait update: a refused transition must roll the patch back",
    );
    assert_eq!(pg_in_place_snapshots(&store, &mem.id).await, 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn pg_if_match_illegal_edge_rolls_the_patch_back_3152() {
    let Some(url) = pg_url("pg_if_match_illegal_edge_rolls_the_patch_back_3152") else {
        return;
    };
    let (store, mem) = seeded(&url, "atomicity-3152-pg-if-match-refuse").await;
    let err = store
        .update_with_expected_version(
            &owner_ctx(),
            &mem.id,
            content_and_lifecycle(LifecycleState::Done),
            Some(1),
        )
        .await
        .expect_err("an illegal edge must refuse the whole update");
    assert!(
        matches!(err, StoreError::InvalidTransition { .. }),
        "expected InvalidTransition, got {err:?}"
    );
    assert_unchanged(
        &store.get(&owner_ctx(), &mem.id).await.expect("read"),
        "pg If-Match update: a refused transition must roll the patch back",
    );
    assert_eq!(pg_in_place_snapshots(&store, &mem.id).await, 0);
}

/// The legal case commits both, and the If-Match path now reports the
/// version the row actually carries (the transition's bump included).
#[tokio::test(flavor = "multi_thread")]
async fn pg_if_match_legal_edge_commits_both_and_reports_the_stored_version_3152() {
    let Some(url) =
        pg_url("pg_if_match_legal_edge_commits_both_and_reports_the_stored_version_3152")
    else {
        return;
    };
    let (store, mem) = seeded(&url, "atomicity-3152-pg-if-match-legal").await;
    let reported = store
        .update_with_expected_version(
            &owner_ctx(),
            &mem.id,
            content_and_lifecycle(LifecycleState::Active),
            Some(1),
        )
        .await
        .expect("open -> active is legal");
    let row = store.get(&owner_ctx(), &mem.id).await.expect("read");
    assert_eq!(row.content, PATCHED_CONTENT);
    assert_eq!(row.lifecycle_state, LifecycleState::Active);
    assert_eq!(row.version, 3, "one bump for the patch, one for the edge");
    assert_eq!(
        reported, row.version,
        "the returned version is the stored one"
    );
}

/// Child half of both pg crash tests: a no-op unless re-executed.
#[test]
fn pg_crash_child_3152() {
    let if_match = child_role_is(ROLE_PG_IF_MATCH);
    if !if_match && !child_role_is(ROLE_PG_TRAIT) {
        return;
    }
    let url = child_var(PG_URL_ENV);
    let id = child_var(CHILD_ID_ENV);
    let marker = PathBuf::from(child_var(CHILD_MARKER_ENV));
    let rt = tokio::runtime::Runtime::new().expect("child runtime");
    let res = rt.block_on(async {
        let store = PostgresStore::connect(&url).await.expect("child connect");
        in_tx_fault::arm(&id, in_tx_fault::Action::Abort { marker });
        let patch = content_and_lifecycle(LifecycleState::Active);
        if if_match {
            store
                .update_with_expected_version(&owner_ctx(), &id, patch, Some(1))
                .await
                .map(|_| ())
        } else {
            store.update(&owner_ctx(), &id, patch).await
        }
    });
    panic!("the #3152 fault point was never reached; update returned {res:?}");
}

#[cfg(unix)]
fn pg_crash_between_patch_and_transition(role: &str, namespace: &str) {
    let Some(url) = pg_url(namespace) else {
        return;
    };
    let rt = tokio::runtime::Runtime::new().expect("runtime");
    let (store, mem) = rt.block_on(seeded(&url, namespace));
    let sandbox = crate::sandboxed_child::TestSandbox::new();
    let marker = sandbox.work().join("reached-3152");
    let out = spawn_child(
        &sandbox,
        "pg_crash_child_3152",
        &[
            // The child inherits PG_URL_ENV through the sandbox's
            // test-tier passthrough (#10176); it is not set here.
            (in_tx_fault::CHILD_ROLE_ENV, role),
            (CHILD_ID_ENV, &mem.id),
            (CHILD_MARKER_ENV, &marker.to_string_lossy()),
        ],
    );
    in_tx_fault::assert_aborted_at_fault_point(&out, &marker, &mem.id);
    // Direct store read after the crash: the child's transaction died
    // with its connection, so the row is fully unchanged.
    let row = rt
        .block_on(store.get(&owner_ctx(), &mem.id))
        .expect("store read");
    assert_unchanged(&row, &format!("pg {role}: a crash between the statements"));
    assert_eq!(rt.block_on(pg_in_place_snapshots(&store, &mem.id)), 0);
}

#[cfg(unix)]
#[test]
fn pg_trait_update_crash_between_patch_and_transition_leaves_row_unchanged_3152() {
    pg_crash_between_patch_and_transition(ROLE_PG_TRAIT, "atomicity-3152-pg-trait-crash");
}

#[cfg(unix)]
#[test]
fn pg_if_match_crash_between_patch_and_transition_leaves_row_unchanged_3152() {
    pg_crash_between_patch_and_transition(ROLE_PG_IF_MATCH, "atomicity-3152-pg-if-match-crash");
}
