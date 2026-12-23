// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! v1.0.0 #3152 — a SAL `update` carrying a content patch AND a lifecycle
//! transition is ONE commit on both backends.
//!
//! Before #3152 the patch committed first and the transition ran as a second,
//! separately committed statement, so a crash, an illegal edge or any error
//! between them persisted the patch, dropped the transition and returned
//! `Err`. Three kinds of proof, per backend:
//!
//! * **Refusal** — an illegal edge rolls the patch back: the row reads back
//!   with its original title, content, lifecycle state and `version`, and no
//!   `in_place_edit` snapshot is left behind. Before #3152 this failed on
//!   both backends (the patch had already committed).
//! * **Visibility** (sqlite) — at the fault point between the two
//!   statements, a second connection still reads the ORIGINAL row: the patch
//!   has executed but nothing has committed.
//! * **Crash** — the test binary is re-executed as a child that arms the
//!   fault point and `abort()`s there (the #3550 pattern). The parent then
//!   reads the row directly from the store and finds it fully unchanged.
//!
//! The fault point itself is test-only
//! ([`ai_memory::recover::in_tx_fault`]); it does not exist in a
//! shipped binary.

#![cfg(feature = "sal")]

use ai_memory::store::MemoryStoreCore;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};

use ai_memory::models::{LifecycleState, Memory, Tier};
use ai_memory::recover::in_tx_fault;
use ai_memory::recover::in_tx_fault::{
    CHILD_DB_ENV, CHILD_ID_ENV, CHILD_MARKER_ENV, child_role_is, child_var,
};
use ai_memory::store::{CallerContext, StoreError, UpdatePatch};

/// The owner every fixture row is stamped with (and the caller that edits it).
const OWNER: &str = "ai:atomicity-3152";
const ORIGINAL_TITLE: &str = "atomicity-3152 original title";
const ORIGINAL_CONTENT: &str = "atomicity-3152 original content body";
const PATCHED_TITLE: &str = "atomicity-3152 patched title";
const PATCHED_CONTENT: &str = "atomicity-3152 patched content body";

const ROLE_SQLITE_SAL: &str = "sqlite-sal";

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

/// Run THIS test binary again as a child executing exactly `test` (a name
/// in this module) with `env` set, from a clean environment in `sandbox`
/// (every path `env` names lives there, #10176).
#[cfg(unix)]
fn spawn_child(
    sandbox: &crate::sandboxed_child::TestSandbox,
    test: &str,
    env: &[(&str, &str)],
) -> std::process::Output {
    crate::sandboxed_child::spawn_test_child(
        sandbox,
        &format!("update_atomicity_3152::{test}"),
        env,
    )
}

// ------------------------------------------------------------------
// sqlite SAL
// ------------------------------------------------------------------

fn sqlite_store(dir: &Path) -> (ai_memory::store::sqlite::SqliteStore, PathBuf) {
    let path = dir.join("atomicity-3152.db");
    let store =
        ai_memory::store::sqlite::SqliteStore::open(path.clone()).expect("open sqlite store");
    (store, path)
}

/// Read the row back through a FRESH connection: what is committed.
fn sqlite_committed_row(path: &Path, id: &str) -> Memory {
    let conn = ai_memory::storage::open_read_only(path).expect("open read-only");
    ai_memory::storage::get(&conn, id)
        .expect("read row")
        .expect("row present")
}

fn sqlite_in_place_snapshots(path: &Path, id: &str) -> i64 {
    let conn = ai_memory::storage::open_read_only(path).expect("open read-only");
    conn.query_row(
        "SELECT COUNT(*) FROM archived_memories WHERE id = ?1",
        [id],
        |r| r.get(0),
    )
    .expect("count archive snapshots")
}

#[tokio::test]
async fn sqlite_sal_illegal_edge_rolls_the_patch_back_3152() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (store, path) = sqlite_store(dir.path());
    let mem = fixture("atomicity-3152-sqlite-refuse");
    store.store(&owner_ctx(), &mem).await.expect("seed");

    // open -> done skips `active`: illegal.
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
        &sqlite_committed_row(&path, &mem.id),
        "a refused transition must roll the patch back",
    );
    assert_eq!(
        sqlite_in_place_snapshots(&path, &mem.id),
        0,
        "the in_place_edit snapshot must roll back with the patch"
    );
}

#[tokio::test]
async fn sqlite_sal_legal_edge_commits_patch_and_transition_together_3152() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (store, path) = sqlite_store(dir.path());
    let mem = fixture("atomicity-3152-sqlite-legal");
    store.store(&owner_ctx(), &mem).await.expect("seed");

    store
        .update(
            &owner_ctx(),
            &mem.id,
            content_and_lifecycle(LifecycleState::Active),
        )
        .await
        .expect("open -> active is legal");
    let row = sqlite_committed_row(&path, &mem.id);
    assert_eq!(row.content, PATCHED_CONTENT);
    assert_eq!(row.lifecycle_state, LifecycleState::Active);
    // One bump for the patch, one for the transition — the pre-#3152
    // version arithmetic is unchanged; only the commit count is.
    assert_eq!(row.version, 3);
}

/// At the fault point the patch has EXECUTED on the writer's transaction
/// but a second connection still reads the original row.
#[tokio::test]
async fn sqlite_sal_patch_is_uncommitted_at_the_fault_point_3152() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (store, path) = sqlite_store(dir.path());
    let mem = fixture("atomicity-3152-sqlite-observe");
    store.store(&owner_ctx(), &mem).await.expect("seed");

    let seen: Arc<Mutex<Option<Memory>>> = Arc::new(Mutex::new(None));
    let (seen_in, path_in, id_in) = (Arc::clone(&seen), path.clone(), mem.id.clone());
    in_tx_fault::arm(
        &mem.id,
        in_tx_fault::Action::Observe(Box::new(move || {
            let row = sqlite_committed_row(&path_in, &id_in);
            *seen_in.lock().unwrap_or_else(PoisonError::into_inner) = Some(row);
        })),
    );
    let res = store
        .update(
            &owner_ctx(),
            &mem.id,
            content_and_lifecycle(LifecycleState::Active),
        )
        .await;
    in_tx_fault::disarm(&mem.id);
    res.expect("open -> active is legal");

    let observed = seen
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .take()
        .expect("the fault point must be reached between patch and transition");
    assert_unchanged(
        &observed,
        "between the patch and the transition nothing may be committed",
    );
    let row = sqlite_committed_row(&path, &mem.id);
    assert_eq!(row.content, PATCHED_CONTENT);
    assert_eq!(row.lifecycle_state, LifecycleState::Active);
}

/// Child half of the sqlite crash test: a no-op unless re-executed.
#[tokio::test]
async fn sqlite_sal_crash_child_3152() {
    if !child_role_is(ROLE_SQLITE_SAL) {
        return;
    }
    let path = PathBuf::from(child_var(CHILD_DB_ENV));
    let id = child_var(CHILD_ID_ENV);
    let store = ai_memory::store::sqlite::SqliteStore::open(path).expect("child open");
    in_tx_fault::arm(
        &id,
        in_tx_fault::Action::Abort {
            marker: PathBuf::from(child_var(CHILD_MARKER_ENV)),
        },
    );
    let res = store
        .update(
            &owner_ctx(),
            &id,
            content_and_lifecycle(LifecycleState::Active),
        )
        .await;
    panic!("the #3152 fault point was never reached; update returned {res:?}");
}

#[cfg(unix)]
#[tokio::test]
async fn sqlite_sal_crash_between_patch_and_transition_leaves_row_unchanged_3152() {
    let sandbox = std::sync::Arc::new(crate::sandboxed_child::TestSandbox::new());
    let (store, path) = sqlite_store(&sandbox.work());
    let mem = fixture("atomicity-3152-sqlite-crash");
    store.store(&owner_ctx(), &mem).await.expect("seed");
    drop(store);
    let marker = sandbox.work().join("reached-3152");

    let out = tokio::task::spawn_blocking({
        let (path, id, marker) = (path.clone(), mem.id.clone(), marker.clone());
        let sandbox = std::sync::Arc::clone(&sandbox);
        move || {
            spawn_child(
                &sandbox,
                "sqlite_sal_crash_child_3152",
                &[
                    (in_tx_fault::CHILD_ROLE_ENV, ROLE_SQLITE_SAL),
                    (CHILD_DB_ENV, &path.to_string_lossy()),
                    (CHILD_ID_ENV, &id),
                    (CHILD_MARKER_ENV, &marker.to_string_lossy()),
                ],
            )
        }
    })
    .await
    .expect("join the child spawn");
    in_tx_fault::assert_aborted_at_fault_point(&out, &marker, &mem.id);

    // Direct store read after the crash: the row is fully unchanged.
    let reopened = ai_memory::store::sqlite::SqliteStore::open(path.clone()).expect("reopen");
    assert_unchanged(
        &reopened
            .get(&owner_ctx(), &mem.id)
            .await
            .expect("store read"),
        "a crash between the patch and the transition",
    );
    assert_eq!(sqlite_in_place_snapshots(&path, &mem.id), 0);
    let conn = ai_memory::storage::open_read_only(&path).expect("open read-only");
    assert!(
        ai_memory::recover::durability::integrity_ok(&conn).expect("integrity check"),
        "the database must be sound after the crash"
    );
}
