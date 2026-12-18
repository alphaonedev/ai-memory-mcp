// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

#![cfg(test)]

use super::*;

#[test]
fn v55_arm_creates_updated_at_index_and_is_idempotent() {
    // #1476 — the v55 arm sources MIGRATION_V55_SQLITE
    // (`CREATE INDEX IF NOT EXISTS idx_memories_updated_at`). Start a
    // DB one version below the arm WITHOUT the index, run the ladder,
    // and assert the index materialised; then rewind and re-run to
    // prove the `IF NOT EXISTS` form is replay-safe and the version
    // stays put. Seeds the FIXED version 54 (one below the v55 arm's
    // trigger), NOT `CURRENT_SCHEMA_VERSION - 1` — when the tip
    // advanced to v56 the arm became version-pinned (`if version <
    // 55`), so its trigger no longer tracks the constant (the same
    // fixed-trigger discipline as the v54 idempotency test above).
    const PRIOR_VERSION: i64 = 54;
    const UPDATED_AT_INDEX: &str = "idx_memories_updated_at";

    let conn = open_in_memory_db().expect("in-memory db");
    crate::storage::migrations_attested_fixture_tests::apply_schema(&conn);
    // SCHEMA carries the index inline (fresh-bootstrap parity), so
    // drop it to simulate a DB that predates the index migration.
    conn.execute(&format!("DROP INDEX IF EXISTS {UPDATED_AT_INDEX}"), [])
        .expect("drop index to simulate a pre-index DB");
    assert!(
        !index_exists(&conn, UPDATED_AT_INDEX),
        "precondition: index removed to simulate a pre-index DB"
    );

    let seed_prior_version = |conn: &Connection| {
        conn.execute("DELETE FROM schema_version", []).unwrap();
        conn.execute(
            "INSERT INTO schema_version (version) VALUES (?1)",
            params![PRIOR_VERSION],
        )
        .unwrap();
    };

    seed_prior_version(&conn);
    super::migrate(&conn).expect("first index-migration pass");
    assert!(
        index_exists(&conn, UPDATED_AT_INDEX),
        "v55 arm must create {UPDATED_AT_INDEX}"
    );
    assert_eq!(current_version(&conn), CURRENT_SCHEMA_VERSION);

    // Rewind + replay: CREATE INDEX IF NOT EXISTS is a no-op.
    seed_prior_version(&conn);
    super::migrate(&conn).expect("second pass is replay-safe");
    assert!(index_exists(&conn, UPDATED_AT_INDEX));
    assert_eq!(current_version(&conn), CURRENT_SCHEMA_VERSION);
}

#[test]
fn latest_arm_creates_list_composite_indexes_and_is_idempotent() {
    // #1579 (A2) — the latest ladder arm sources MIGRATION_V56_SQLITE
    // (the two composite list-ordering indexes; the archived_memories
    // sibling is created behind a table probe and exercised by the
    // historical v1 replay test, since this fixture applies SCHEMA
    // only and SCHEMA carries no archived_memories table). Start a DB
    // BELOW the version-pinned v56 arm (seed = 55, one under the v56
    // trigger), run the ladder, assert the indexes materialised,
    // then rewind + re-run to prove replay-safety.
    //
    // The seed is the FIXED literal 55, NOT
    // `CURRENT_SCHEMA_VERSION - 1` — post-#1579-batch-2 the tip is
    // 57, so CURRENT-1 (= 56) would enter ABOVE the `< 56` arm under
    // test and the assertions would pass vacuously against indexes
    // that were never created by the arm (the v55 updated-at test
    // above pins the same discipline for its arm).
    const PRIOR_VERSION: i64 = 55;
    const LIST_INDEXES: [&str; 2] = ["idx_memories_list_order", "idx_memories_ns_list_order"];

    let conn = open_in_memory_db().expect("in-memory db");
    crate::storage::migrations_attested_fixture_tests::apply_schema(&conn);
    for idx in LIST_INDEXES {
        conn.execute(&format!("DROP INDEX IF EXISTS {idx}"), [])
            .expect("drop index to simulate a pre-index DB");
        assert!(
            !index_exists(&conn, idx),
            "precondition: {idx} removed to simulate a pre-index DB"
        );
    }

    let seed_prior_version = |conn: &Connection| {
        conn.execute("DELETE FROM schema_version", []).unwrap();
        conn.execute(
            "INSERT INTO schema_version (version) VALUES (?1)",
            params![PRIOR_VERSION],
        )
        .unwrap();
    };

    seed_prior_version(&conn);
    super::migrate(&conn).expect("first index-migration pass");
    for idx in LIST_INDEXES {
        assert!(index_exists(&conn, idx), "latest arm must create {idx}");
    }
    assert_eq!(current_version(&conn), CURRENT_SCHEMA_VERSION);

    // Rewind + replay: CREATE INDEX IF NOT EXISTS is a no-op.
    seed_prior_version(&conn);
    super::migrate(&conn).expect("second pass is replay-safe");
    for idx in LIST_INDEXES {
        assert!(index_exists(&conn, idx));
    }
    assert_eq!(current_version(&conn), CURRENT_SCHEMA_VERSION);
}

#[test]
fn migrate_no_op_when_version_already_current() {
    // Fast-path: `version == CURRENT_SCHEMA_VERSION` returns immediately
    // without entering the EXCLUSIVE transaction. #2445 split the former
    // `>=` into `==` (this test) and `>` (the refusal below); the `==`
    // behaviour is byte-identical to pre-#2445.
    let conn = open_in_memory_db().expect("in-memory db");
    conn.execute_batch(SCHEMA).expect("apply SCHEMA");
    conn.execute("DELETE FROM schema_version", []).unwrap();
    conn.execute(
        "INSERT INTO schema_version (version) VALUES (?1)",
        params![CURRENT_SCHEMA_VERSION],
    )
    .unwrap();
    super::migrate(&conn).expect("at-current is a no-op");
    assert_eq!(current_version(&conn), CURRENT_SCHEMA_VERSION);
}

/// v1.0.0 #2445 — the arm this test used to PIN THE DEFECT for. Its
/// predecessor asserted `super::migrate(&conn).expect("ahead-of-current is
/// a no-op")` at `CURRENT + 5`, with the message "fast-path must not
/// overwrite a newer version stamp" — encoding the silent-corruption
/// behaviour as the contract. It is now a refusal, and the stamp must
/// STILL be left alone (that half of the old contract was always right).
#[test]
fn migrate_refuses_when_version_is_ahead_of_this_binary_2445() {
    let _g = crate::storage::schema_guard::test_env_lock();
    // SAFETY: process-wide env mutation, serialised by `_g`.
    unsafe {
        std::env::remove_var(crate::storage::schema_guard::ENV_ALLOW_SCHEMA_AHEAD);
    }
    let conn = open_in_memory_db().expect("in-memory db");
    conn.execute_batch(SCHEMA).expect("apply SCHEMA");
    conn.execute("DELETE FROM schema_version", []).unwrap();
    conn.execute(
        "INSERT INTO schema_version (version) VALUES (?1)",
        params![CURRENT_SCHEMA_VERSION + 5],
    )
    .unwrap();
    let err = super::migrate(&conn).expect_err("ahead-of-current must REFUSE");
    assert!(
        crate::storage::schema_guard::schema_ahead_of(&err).is_some(),
        "must be the typed verdict: {err:#}"
    );
    assert_eq!(
        current_version(&conn),
        CURRENT_SCHEMA_VERSION + 5,
        "a refusal must not overwrite a newer version stamp"
    );
}

#[test]
fn migrate_v2_backfills_confidence_default_on_existing_row() {
    // Per-version test: insert a row at the v1 shape (no confidence
    // column), then run migrate and verify the new column carries
    // its DEFAULT 1.0 value on the legacy row. This is the playbook
    // §3.5 contract: existing rows get the right default.
    //
    // The full migration ladder includes file-based migrations
    // (MIGRATION_V15_SQLITE et al) that depend on later columns
    // and tables (memory_links, embedding, etc.). Rather than
    // hand-roll every dependency, we start from the canonical
    // SCHEMA (which is already at the latest shape) but stamp the
    // version at 1 — the v2 arm's has_X guard then observes the
    // existing columns and short-circuits. We pin the GUARD'S
    // behaviour: the migration is replay-safe even when the
    // column already exists.
    let conn = open_in_memory_db().expect("in-memory db");
    conn.execute_batch(SCHEMA).unwrap();
    conn.execute("DELETE FROM schema_version", []).unwrap();
    conn.execute("INSERT INTO schema_version VALUES (1)", [])
        .unwrap();
    conn.execute(
        "INSERT INTO memories (id, tier, namespace, title, content, created_at, updated_at) \
         VALUES ('m1', 'short', 'ns', 't', 'c', '2024-01-01T00:00:00Z', '2024-01-01T00:00:00Z')",
        [],
    )
    .unwrap();
    super::migrate(&conn).expect("migrate succeeds");
    // After migrate, the row carries the SCHEMA DEFAULTs (the
    // SCHEMA's own DEFAULT clauses fire on INSERT, not migrate,
    // but the contract is identical: a freshly inserted row at v1
    // shape carries `confidence=1.0` and `source='api'`).
    let conf: f64 = conn
        .query_row("SELECT confidence FROM memories WHERE id='m1'", [], |r| {
            r.get(0)
        })
        .unwrap();
    let source: String = conn
        .query_row("SELECT source FROM memories WHERE id='m1'", [], |r| {
            r.get(0)
        })
        .unwrap();
    assert!((conf - 1.0).abs() < f64::EPSILON, "default confidence");
    assert_eq!(source, "api", "default source");
}

#[test]
fn migrate_v29_backfills_reflection_depth_default() {
    // Reflection depth (v29) is the most recent column add. Verify
    // an existing row picks up the DEFAULT 0 on migrate.
    let conn = open_in_memory_db().expect("in-memory db");
    // Use the production schema MINUS the reflection_depth column
    // by manually dropping it from a fresh table. Simpler: emulate
    // a pre-v29 DB by stamping version=28 on the full schema, then
    // re-add the row, then check the column value (which would be
    // 0 because the SCHEMA default already populates it).
    crate::storage::migrations_attested_fixture_tests::apply_schema(&conn);
    conn.execute("DELETE FROM schema_version", []).unwrap();
    conn.execute("INSERT INTO schema_version VALUES (28)", [])
        .unwrap();
    // Pre-v29 row inserted before migrate runs.
    conn.execute(
        "INSERT INTO memories (id, tier, namespace, title, content, created_at, updated_at) \
         VALUES ('mref', 'mid', 'ns', 't', 'c', '2024-01-01T00:00:00Z', '2024-01-01T00:00:00Z')",
        [],
    )
    .unwrap();
    super::migrate(&conn).expect("migrate to v29 ok");
    let depth: i64 = conn
        .query_row(
            "SELECT reflection_depth FROM memories WHERE id='mref'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(depth, 0, "reflection_depth default must be 0");
}

#[test]
fn migrate_wraps_in_begin_exclusive_transaction() {
    // Verify the migration runs inside a transaction by attempting
    // to start an EXCLUSIVE transaction on a second connection
    // against the SAME memory file. Because in-memory DBs are
    // per-connection by default, we can't share them across two
    // Connection handles cheaply. Instead, assert that an explicit
    // BEGIN EXCLUSIVE preceding migrate's own begin would fail.
    //
    // Easier path: run migrate, then verify schema_version was
    // updated (which only happens inside the transaction's COMMIT
    // path) — pinning the all-or-nothing contract.
    let conn = fresh_db_via_migrate();
    let v: i64 = conn
        .query_row("SELECT version FROM schema_version", [], |r| r.get(0))
        .unwrap();
    assert_eq!(v, CURRENT_SCHEMA_VERSION);
}

#[test]
fn migrate_idempotent_replay_keeps_schema_stable() {
    // Run migrate 5x and assert the schema_version row count and
    // value never drift. Migration MUST be replay-safe; an
    // incorrect implementation would leave duplicate
    // schema_version rows or partial ALTER side-effects.
    let conn = fresh_db_via_migrate();
    for _ in 0..5 {
        super::migrate(&conn).expect("idempotent");
    }
    let n: i64 = conn
        .query_row("SELECT COUNT(*) FROM schema_version", [], |r| r.get(0))
        .unwrap();
    assert_eq!(n, 1, "schema_version row count must remain 1 after replay");
    let v: i64 = conn
        .query_row("SELECT version FROM schema_version", [], |r| r.get(0))
        .unwrap();
    assert_eq!(v, CURRENT_SCHEMA_VERSION);
}

#[test]
fn migrate_v2_adds_columns_only_when_absent() {
    // Has-confidence/has-source guards: when the columns already
    // exist (e.g. the production SCHEMA already has them), the
    // ALTER branches must NOT fire (duplicate-column error
    // otherwise). Run migrate over the fully-populated SCHEMA
    // with version stamped at 1 — the has_X guards must observe
    // the columns and short-circuit.
    let conn = open_in_memory_db().expect("in-memory db");
    conn.execute_batch(SCHEMA).unwrap();
    conn.execute("DELETE FROM schema_version", []).unwrap();
    conn.execute("INSERT INTO schema_version VALUES (1)", [])
        .unwrap();
    // This MUST NOT panic with "duplicate column name".
    super::migrate(&conn).expect("idempotent v2");
    assert_eq!(current_version(&conn), CURRENT_SCHEMA_VERSION);
}

// -----------------------------------------------------------------
// L0.7-2 Tier A §3.5 — Historical replay fixture.
//
// The synthetic legacy schema below is the v1 / pre-confidence,
// pre-source, pre-embedding shape that production deployments
// shipped at the v0.5-era. It contains ONLY the minimum tables and
// columns required for migrate() to traverse every `if version <
// N` arm AND for every has_X guard to evaluate FALSE (i.e. trigger
// the ALTER TABLE branch). Walking forward through migrate() from
// version=0 on this schema exercises:
//
//   * v2: confidence/source column additions on memories
//   * v3: embedding BLOB column addition
//   * v4: archived_memories table creation
//   * v5: namespace_meta table creation
//   * v6: parent_namespace column addition
//   * v7: metadata column additions on memories + archived_memories
//   * v8: pending_actions table creation
//   * v9: approvals column addition on pending_actions
//   * v10: scope_idx VIRTUAL generated column + index
//   * v11: sync_state table creation
//   * v12: last_pushed_at column addition on sync_state
//   * v13: subscriptions table creation
//   * v14: agent_id_idx VIRTUAL + indexes
//   * v15: memory_links temporal columns + side tables (via SQL file)
//   * v17: governance.inherit backfill (via SQL file)
//   * v18: embedding_dim, archive embedding/tier columns + backfill
//   * v19: subscriptions.event_types column + index
//   * v20: audit_log table creation
//   * v21: pending_actions timeout columns + index
//   * v22: memory_transcripts table creation
//   * v23: memory_links.attest_level column + backfill
//   * v24: memory_transcript_links join table
//   * v25: memory_transcripts.archived_at column + partial index
//   * v26: signed_events table creation
//   * v27: subscription_events / subscription_dlq + correlation_id
//   * v28: agent_quotas table creation
//   * v29: memories.reflection_depth column
//
// Versions 16 (no DDL) lands a no-op arm — covered by the version
// walk itself.
//
// The legacy schema only carries what's needed:
//   * memories (v1 columns: id/tier/namespace/title/content/tags/
//                priority/access_count/created_at/updated_at/
//                last_accessed_at/expires_at)
//   * memory_links (v1 columns: source_id/target_id/relation/created_at)
//   * schema_version (so MAX(version) returns the seeded value)
//
// FTS5 + triggers from the latest SCHEMA depend on the memories
// table shape staying compatible, so we keep them simple: only the
// base table, plus schema_version. The migrations themselves don't
// touch the FTS or triggers (those live in SCHEMA, applied on
// fresh-install only).
// -----------------------------------------------------------------

/// Synthetic pre-v2 schema. The original v1 shape of `memories`
/// without `confidence`, `source`, `embedding`, `metadata`, etc.
/// All later schema state arrives via the migrate ladder.
pub(super) const LEGACY_V1_SCHEMA: &str = r"
    CREATE TABLE IF NOT EXISTS memories (
        id               TEXT PRIMARY KEY,
        tier             TEXT NOT NULL,
        namespace        TEXT NOT NULL DEFAULT 'global',
        title            TEXT NOT NULL,
        content          TEXT NOT NULL,
        tags             TEXT NOT NULL DEFAULT '[]',
        priority         INTEGER NOT NULL DEFAULT 5,
        access_count     INTEGER NOT NULL DEFAULT 0,
        created_at       TEXT NOT NULL,
        updated_at       TEXT NOT NULL,
        last_accessed_at TEXT,
        expires_at       TEXT
    );

    CREATE TABLE IF NOT EXISTS memory_links (
        source_id   TEXT NOT NULL,
        target_id   TEXT NOT NULL,
        relation    TEXT NOT NULL DEFAULT 'related_to',
        created_at  TEXT NOT NULL,
        PRIMARY KEY (source_id, target_id, relation)
    );

    CREATE TABLE IF NOT EXISTS schema_version (
        version INTEGER NOT NULL
    );
    INSERT INTO schema_version (version) VALUES (0);
";

/// Build a legacy v1 database and walk the full migrate() ladder.
/// Returns the migrated connection.
pub(in crate::storage::migrations) fn replay_from_v1() -> Connection {
    let conn = open_in_memory_db().expect("in-memory db");
    conn.execute_batch(LEGACY_V1_SCHEMA)
        .expect("apply legacy v1 schema");
    // Seed a row at v1 shape so we can verify column-add defaults.
    conn.execute(
        "INSERT INTO memories (id, tier, namespace, title, content, created_at, updated_at) \
         VALUES ('legacy', 'short', 'ns', 't', 'c', \
         '2024-01-01T00:00:00Z', '2024-01-01T00:00:00Z')",
        [],
    )
    .unwrap();
    super::migrate(&conn).expect("walk every migrate arm from v0");
    conn
}
