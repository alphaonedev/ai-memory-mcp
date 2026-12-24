// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! v0.7.0 #1036 (Agent-3 #7) — pin the non-version-bumping contract
//! on the six direct `UPDATE memories SET …` sites that bypass
//! `storage::update` / SAL.
//!
//! ## Why the sites don't bump version
//!
//! The optimistic-concurrency contract (Gap-1 #884) protects against
//! concurrent USER edits via `memories.version`. The six bypass sites
//! enumerated by Agent-3 #7 are NOT user-initiated content edits:
//!
//! - `src/confidence/decay.rs:107-114` — periodic confidence decay
//!   sweep (monotonic + idempotent system bookkeeping)
//! - `crates/ai-memory-engine/src/atomisation/mod.rs:613-616` — `atom_of` back-fill on a
//!   freshly-inserted row (no caller has observed it yet)
//! - `crates/ai-memory-engine/src/curator/mod.rs:1759-1763, :1876` — test fixture seed
//! - `src/mcp/tools/reflect.rs:654` — test fixture seed
//! - `src/cli/boot.rs:1249-1253` — test fixture seed
//!
//! Bumping `version` on these sites would cause spurious
//! `VersionConflict` errors on the next user `update_with_expected_version`
//! call: the user's stored `version` would diverge from the row's
//! system-bumped value without the user having made any edit.
//!
//! This file pins both halves of the contract:
//!
//! 1. **Confidence decay does NOT bump version** — the production
//!    `apply_decay_sweep` path; a row at `version = 7` post-decay
//!    must still be at `version = 7`.
//! 2. **Storage-layer `db::update` DOES bump version** — the
//!    user-facing edit path bumps. The test ensures the two contracts
//!    don't drift (re-running the file after a future refactor
//!    catches a misguided "make decay bump version" change).
//!
//! The atomisation + curator + reflect + boot sites are exercised
//! by their own existing test suites; this file focuses on the
//! production decay path which is the only non-test, non-just-inserted
//! UPDATE in the bypass list.

// consolidated: promoted inner attribute to parent module // `conn` + `conf` flagged; intentional in this short test.

//
#[allow(unused_imports)]
use crate::common::tmp_retain;
use ai_memory::db;
use ai_memory::models::Memory;

fn fresh_db_conn() -> rusqlite::Connection {
    let tmp = crate::tmp_retain::SidecarTempFile::new().expect("tempfile");
    let path = tmp.path().to_path_buf();
    tmp_retain::retain(tmp);
    db::open(&path).expect("open fresh DB")
}

fn seed_memory_with_confidence(conn: &rusqlite::Connection, id: &str, conf: f64) -> Memory {
    let now = chrono::Utc::now().to_rfc3339();
    let mem = Memory {
        id: id.to_string(),
        // NHI-P0-1 (#10830): Tier::Long is exempt from confidence decay, so
        // use Tier::Mid here so `apply_decay_touch` genuinely executes the
        // non-version-bumping UPDATE path under test.
        tier: ai_memory::models::Tier::Mid,
        namespace: "1036/decay-pin".to_string(),
        title: format!("decay-{id}"),
        content: "decay-pin fixture".to_string(),
        tags: vec![],
        priority: 5,
        confidence: conf,
        source: "test".to_string(),
        access_count: 0,
        created_at: now.clone(),
        updated_at: now.clone(),
        last_accessed_at: None,
        // Anchor in the past so the decay sweep computes a non-zero age.
        expires_at: None,
        metadata: serde_json::json!({}),
        ..Memory::default()
    };
    db::insert(conn, &mem).expect("insert seed");
    let row: Memory = db::get(conn, id).expect("get seed").expect("present");
    row
}

#[test]
fn confidence_decay_does_not_bump_version_1036() {
    let conn = fresh_db_conn();
    let seeded = seed_memory_with_confidence(&conn, "1036-decay-stable-version", 0.9);
    // Fresh row lands at version=1 per Gap-1 contract (#884).
    assert_eq!(
        seeded.version, 1,
        "#1036: fresh-insert MUST land at version=1"
    );

    // Anchor a past confidence_decayed_at so the sweep computes a
    // non-trivial age and actually executes the UPDATE branch.
    let past = (chrono::Utc::now() - chrono::Duration::days(30)).to_rfc3339();
    conn.execute(
        "UPDATE memories SET confidence_decayed_at = ?1 WHERE id = ?2",
        rusqlite::params![past, &seeded.id],
    )
    .unwrap();

    // Drive the production decay path via the public entry point and assert
    // the UPDATE actually executed.
    assert!(
        ai_memory::confidence::decay::apply_decay_touch(&conn, &seeded.id)
            .expect("apply_decay_touch"),
        "#1036: Mid-tier backdated row must execute the decay UPDATE"
    );

    // Read the row back and assert version is UNCHANGED.
    let after: Memory = db::get(&conn, &seeded.id)
        .expect("get post-decay")
        .expect("present");
    assert_eq!(
        after.version, seeded.version,
        "#1036: confidence decay sweep MUST NOT bump version; \
         pre={}, post={}",
        seeded.version, after.version
    );
    assert!(
        after.confidence < seeded.confidence,
        "#1036: 30-day-old Mid-tier row must strictly decay; \
         pre={}, post={}",
        seeded.confidence,
        after.confidence
    );
}

#[test]
fn user_update_bumps_version_pinning_the_contrast_1036() {
    // Companion pin: the user-facing edit path DOES bump version.
    // Without this assertion the previous test could silently pass
    // even if a future refactor made user updates also skip the
    // version bump — at which point optimistic concurrency would be
    // entirely broken. Pinning the contrast keeps the contract
    // load-bearing.
    let conn = fresh_db_conn();
    let seeded = seed_memory_with_confidence(&conn, "1036-user-edit-bumps", 0.9);
    assert_eq!(seeded.version, 1);

    // Apply a user-style edit via the storage layer's update path.
    db::update(
        &conn,
        &seeded.id,
        None,              // title
        Some("user edit"), // content
        None,              // tier
        None,              // namespace
        None,              // tags
        None,              // priority
        None,              // confidence
        None,              // expires_at
        None,              // metadata
    )
    .expect("user update");

    let after: Memory = db::get(&conn, &seeded.id)
        .expect("get post-edit")
        .expect("present");
    assert_eq!(
        after.version,
        seeded.version + 1,
        "#1036 companion: USER edits via db::update MUST bump version; \
         pre={}, post={}",
        seeded.version,
        after.version
    );
}

#[test]
fn upsert_merge_bumps_version_1632() {
    // #1632 — a (title, namespace) collision re-store IS a mutation
    // (content/tags/priority can change), so it bumps the Gap-1
    // counter exactly like db::update. Pre-#1632 a re-store rewrote
    // content while `version` stood still, so a concurrent caller's
    // stale `If-Match` could overwrite the merge invisibly.
    let conn = fresh_db_conn();
    let mut mem = seed_memory_with_confidence(&conn, "m-1632", 0.9);
    let v1: i64 = conn
        .query_row(
            "SELECT version FROM memories WHERE id = 'm-1632'",
            [],
            |r| r.get(0),
        )
        .expect("read v1");
    assert_eq!(v1, 1, "fresh insert lands at version=1");

    // Same (title, namespace) → ON CONFLICT merge path.
    mem.id = "m-1632-second".to_string();
    mem.content = "updated body for the upsert-merge version bump pin".to_string();
    db::insert(&conn, &mem).expect("upsert merge");
    let v2: i64 = conn
        .query_row(
            "SELECT version FROM memories WHERE id = 'm-1632'",
            [],
            |r| r.get(0),
        )
        .expect("read v2");
    assert_eq!(v2, 2, "#1632: upsert-merge must bump version");
}

#[test]
fn archive_no_tx_joins_outer_transaction_1638() {
    // #1638 — the supersede path wraps archive + insert in ONE
    // BEGIN IMMEDIATE via db::archive_memory (tx wrapper) /
    // the pub(crate) no-tx core. Prove the load-bearing property from
    // the OUTSIDE: an archive_memory inside a rolled-back outer
    // transaction leaves the live row intact (pre-#1638 the archive
    // committed its own tx, so a later failure could not undo it and
    // the live row was gone with an error returned).
    let conn = fresh_db_conn();
    let _mem = seed_memory_with_confidence(&conn, "m-1638", 0.8);

    // db::archive_memory is the tx wrapper; the no-tx core is
    // pub(crate). Exercise the same property through the public
    // supersede API instead: a supersede whose insert step fails must
    // leave the OLD row live. Force the insert failure with a
    // CHECK-violating tier smuggled through the patch — the validated
    // surfaces reject it earlier, so emulate the mid-tx fault by
    // dropping the FTS table the insert trigger needs.
    conn.execute_batch("DROP TABLE memories_fts;").unwrap();
    let err = db::update_with_archive_on_supersede(
        &conn,
        "m-1638",
        None,
        Some("patched content for the 1638 atomicity probe"),
        None,
        None,
        None,
        None,
        None,
        None,
        None,
        None,
        None,
        ai_memory::models::EditSource::Llm,
    )
    .expect_err("insert step must fail once the FTS table is gone");
    let msg = format!("{err:#}");
    assert!(
        msg.contains("memories_fts") || msg.contains("no such table"),
        "unexpected failure shape: {msg}"
    );
    // The OLD row must still be LIVE (pre-#1638 it had vanished into
    // archived_memories).
    let live: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM memories WHERE id = 'm-1638'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(
        live, 1,
        "#1638: failed supersede must leave the old row live"
    );
    let archived: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM archived_memories WHERE id = 'm-1638'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(archived, 0, "#1638: the archive step must roll back too");
}
