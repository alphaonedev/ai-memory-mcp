// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

#![cfg(test)]

use super::*;

/// Dispatch trigger for the v54 backfill arm (#1466). v54 is a
/// *frozen historical* migration: `migrate()` runs its arm whenever
/// `version < 54`, no matter how far `CURRENT_SCHEMA_VERSION` advances
/// past it. Tests that target the v54 backfill specifically rewind to
/// one below this fixed trigger — NOT `CURRENT_SCHEMA_VERSION - 1`,
/// which tracks the moving ladder tip and would skip the v54 arm
/// entirely once v55+ are terminal.
const V54_DISPATCH_TRIGGER: i64 = 54;

/// v1.0.0 #2555 — the `schema_version` CHECK literal is a single source of
/// truth: the ceiling baked into the bootstrap `SCHEMA` and the v92 forward
/// migration MUST equal [`MAX_SCHEMA_VERSION`], or a fresh database and an
/// upgraded one would bound the stamp differently.
#[test]
fn schema_version_ceiling_ssot_2555() {
    assert_eq!(
        MAX_SCHEMA_VERSION, 100_000,
        "the SQL CHECK literals pin 100000"
    );
    let needle = format!("CHECK (version <= {MAX_SCHEMA_VERSION})");
    assert!(
        SCHEMA.contains(&needle),
        "bootstrap SCHEMA must bound schema_version with `{needle}`"
    );
    assert!(
        MIGRATION_V92_SQLITE.contains(&needle),
        "the v92 forward migration must rebuild schema_version with `{needle}`"
    );
}

/// v1.0.0 #2555 — a fresh database's `schema_version` table carries the
/// bounding CHECK (so an out-of-band write is refused), and the tip stamp
/// is comfortably inside the ceiling.
#[test]
fn fresh_schema_version_is_bounded_2555() {
    let conn = fresh_db_via_migrate();
    let ddl: String = conn
        .query_row(
            "SELECT sql FROM sqlite_master WHERE type='table' AND name='schema_version'",
            [],
            |r| r.get(0),
        )
        .expect("schema_version DDL");
    assert!(
        ddl.contains("CHECK"),
        "fresh schema_version must carry the CHECK: {ddl}"
    );
    let err = conn
        .execute(
            "INSERT INTO schema_version (version) VALUES (?1)",
            params![MAX_SCHEMA_VERSION + 1],
        )
        .expect_err("an out-of-band stamp must be rejected by the CHECK");
    assert!(
        err.to_string().to_lowercase().contains("check"),
        "expected a CHECK-constraint failure, got: {err}"
    );
}

/// Open an in-memory DB and apply the production schema + every
/// migration. Mirrors `crate::db::open(":memory:")` without going
/// through the connection pragma setter — keeps the test focused
/// on the migration ladder.
pub(crate) fn fresh_db_via_migrate() -> Connection {
    let conn = open_in_memory_db().expect("in-memory db");
    conn.execute_batch(SCHEMA).expect("apply SCHEMA");
    // Force a fresh DB to claim it's at version 0 so the migrate
    // function walks every arm. We DELETE then INSERT so the
    // schema_version row matches what a brand-new DB has.
    conn.execute("DELETE FROM schema_version", [])
        .expect("clear schema_version");
    conn.execute("INSERT INTO schema_version (version) VALUES (0)", [])
        .expect("seed v0");
    super::migrate(&conn).expect("migrate from v0 succeeds");
    conn
}

pub(crate) fn current_version(conn: &Connection) -> i64 {
    conn.query_row("SELECT MAX(version) FROM schema_version", [], |r| r.get(0))
        .unwrap_or(0)
}

#[test]
fn migrate_brings_v0_to_current() {
    let conn = fresh_db_via_migrate();
    assert_eq!(current_version(&conn), CURRENT_SCHEMA_VERSION);
}

#[test]
fn v67_target_agent_id_idx_projects_metadata_target_agent_id() {
    // #1720 A1 — the v67 VIRTUAL generated column must project
    // `metadata.target_agent_id` so the A2 owner-keyed `private`
    // visibility clause can resolve inbox/share rows via the
    // `idx_memories_target_agent_id` index. Verify on a fully
    // migrated DB: a row WITH the key projects it; a row WITHOUT the
    // key projects NULL (non-inbox / non-share rows).
    let conn = fresh_db_via_migrate();

    // Row carrying metadata.target_agent_id (an inbox / share row).
    conn.execute(
        "INSERT INTO memories (id, tier, namespace, title, content, \
         created_at, updated_at, metadata) \
         VALUES ('m_inbox', 'short', 'ns', 'inbox_title', 'c', \
         '2026-06-17T00:00:00Z', '2026-06-17T00:00:00Z', \
         '{\"target_agent_id\":\"ai:bob\"}')",
        [],
    )
    .expect("insert inbox row");

    // Row with no target_agent_id key (an ordinary memory).
    conn.execute(
        "INSERT INTO memories (id, tier, namespace, title, content, \
         created_at, updated_at, metadata) \
         VALUES ('m_plain', 'short', 'ns', 'plain_title', 'c', \
         '2026-06-17T00:00:00Z', '2026-06-17T00:00:00Z', \
         '{\"agent_id\":\"ai:alice\"}')",
        [],
    )
    .expect("insert plain row");

    // The generated column projects the key for the inbox row.
    let projected: Option<String> = conn
        .query_row(
            "SELECT target_agent_id_idx FROM memories WHERE id = 'm_inbox'",
            [],
            |r| r.get(0),
        )
        .expect("select target_agent_id_idx for inbox row");
    assert_eq!(projected.as_deref(), Some("ai:bob"));

    // The generated column is NULL for the row without the key.
    let plain: Option<String> = conn
        .query_row(
            "SELECT target_agent_id_idx FROM memories WHERE id = 'm_plain'",
            [],
            |r| r.get(0),
        )
        .expect("select target_agent_id_idx for plain row");
    assert_eq!(plain, None);
}

#[test]
fn current_schema_version_matches_module_docstring() {
    // v0.7.0 refactor PR-1 (#793) — schema-pins SSOT.
    //
    // The module docstring is updated in lockstep with the
    // CURRENT_SCHEMA_VERSION constant. Bumping one without the
    // other is a documented foot-gun. Parse the docstring directly
    // for the `current value: N` marker so the literal lives in
    // exactly ONE place (the constant declaration above) and the
    // assertion is anchored to the rendered docstring.
    let source =
        include_str!("../../../../crates/ai-memory-store-sqlite/src/storage/migrations.rs");
    let marker = "current value: ";
    let pos = source
        .find(marker)
        .expect("module docstring must contain `current value: N` marker");
    let tail = &source[pos + marker.len()..];
    let end = tail
        .find(')')
        .expect("docstring marker must close with `)`");
    let parsed: i64 = tail[..end]
        .trim()
        .parse()
        .expect("docstring `current value:` must be a parseable integer");
    assert_eq!(
        parsed, CURRENT_SCHEMA_VERSION,
        "module docstring advertises {parsed}; bump the docstring when \
         CURRENT_SCHEMA_VERSION changes (current = {})",
        CURRENT_SCHEMA_VERSION
    );
}

#[test]
fn current_schema_version_for_tests_matches_constant() {
    // v0.7.0 refactor PR-1 (#793) — pin the public test-helper to
    // the module-private constant. Any future drift between the
    // helper and the constant is caught at build time.
    assert_eq!(
        super::current_schema_version_for_tests(),
        CURRENT_SCHEMA_VERSION
    );
}

#[test]
fn v63_rebuild_preserves_links_and_accepts_typed_cognition_relations() {
    // v0.8.0 Pillar-2 (#1709) — the load-bearing risk: the v63
    // full-table-rebuild of `memory_links` must preserve every
    // pre-existing row AND begin accepting the three typed-cognition
    // relations. We build a pre-v63 (6-relation CHECK) `memory_links`
    // table directly, seed two memories + a `related_to` link, stamp
    // the DB at v62, then run the migrate ladder and assert:
    //   (a) the seeded link survives the rebuild verbatim, and
    //   (b) a fresh `decomposes_into` link inserts cleanly post-v63.
    let conn = open_in_memory_db().expect("in-memory db");
    // The full SCHEMA already ships the v63 (9-relation) memory_links
    // shape, so drop it and recreate the pre-v63 form to exercise the
    // rebuild rather than the idempotent skip path.
    crate::storage::migrations_attested_fixture_tests::apply_schema(&conn);
    conn.execute_batch(
        "DROP TABLE memory_links;
         CREATE TABLE memory_links (
             source_id    TEXT NOT NULL REFERENCES memories(id) ON DELETE CASCADE,
             target_id    TEXT NOT NULL REFERENCES memories(id) ON DELETE CASCADE,
             relation     TEXT NOT NULL DEFAULT 'related_to',
             created_at   TEXT NOT NULL,
             valid_from   TEXT,
             valid_until  TEXT,
             observed_by  TEXT,
             signature    BLOB,
             attest_level TEXT,
             PRIMARY KEY (source_id, target_id, relation),
             CHECK (relation IN ('related_to', 'supersedes', 'contradicts',
                                 'derived_from', 'reflects_on', 'derives_from'))
         );",
    )
    .expect("recreate pre-v63 memory_links");

    // Seed two memories so the FK-constrained link can reference them.
    let now = "2026-06-16T00:00:00Z";
    for (id, title) in [("src-1", "source"), ("tgt-1", "target")] {
        conn.execute(
            "INSERT INTO memories (id, tier, namespace, title, content, created_at, updated_at) \
             VALUES (?1, 'long', 'v63-test', ?2, 'body', ?3, ?3)",
            params![id, title, now],
        )
        .expect("seed memory");
    }
    conn.execute(
        "INSERT INTO memory_links (source_id, target_id, relation, created_at) \
         VALUES ('src-1', 'tgt-1', 'related_to', ?1)",
        params![now],
    )
    .expect("seed pre-v63 link");

    // Stamp the DB at v62 so the migrate ladder runs the v63 arm.
    conn.execute("DELETE FROM schema_version", [])
        .expect("clear schema_version");
    conn.execute("INSERT INTO schema_version (version) VALUES (62)", [])
        .expect("stamp v62");

    super::migrate(&conn).expect("migrate to v63 succeeds");

    // (final) version reached the tip.
    assert_eq!(current_version(&conn), CURRENT_SCHEMA_VERSION);

    // (a) the pre-existing link survived the rebuild verbatim.
    let surviving: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM memory_links \
             WHERE source_id = 'src-1' AND target_id = 'tgt-1' AND relation = 'related_to'",
            [],
            |r| r.get(0),
        )
        .expect("count surviving link");
    assert_eq!(
        surviving, 1,
        "v63 rebuild must preserve the pre-existing related_to link"
    );

    // (b) a new decomposes_into link inserts cleanly under the
    // extended CHECK.
    conn.execute(
        "INSERT INTO memory_links (source_id, target_id, relation, created_at) \
         VALUES ('src-1', 'tgt-1', ?1, ?2)",
        params![
            crate::models::MemoryLinkRelation::DecomposesInto.as_str(),
            now
        ],
    )
    .expect("decomposes_into link must insert cleanly post-v63");

    // And the rebuild re-created the relation index the rebuild drops.
    let rel_index_present: bool = conn
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM sqlite_master \
             WHERE type = 'index' AND name = 'idx_links_relation')",
            [],
            |r| r.get(0),
        )
        .expect("probe idx_links_relation");
    assert!(
        rel_index_present,
        "v63 rebuild must recreate idx_links_relation"
    );

    // #3160 — this test used to stop at ONE of the four indexes and
    // ZERO of the four triggers, so it would NOT have caught the very
    // defect it was written for (the v63 rebuild dropping the
    // memory_links signature triggers, which v65 had to restore).
    // Assert the COMPLETE tip shape from sqlite_master.
    assert_memory_links_tip_shape(&conn, "v63 rebuild arm");
}

#[test]
fn v66_rebuild_preserves_governance_rules_and_accepts_escalate_severity() {
    // §22 PE-5 (#697) — the load-bearing risk: the v66 full-table
    // rebuild of `governance_rules` must preserve every
    // pre-existing row + every column (including the OPERATOR-SIGNED
    // signature + attest_level data — a dropped signed-rule row or
    // column is a security regression), recreate BOTH indexes, AND
    // begin accepting the new `escalate` severity. We build a
    // pre-v66 (3-value severity CHECK) governance_rules table with
    // its two indexes, seed a signed rule, stamp the DB at v65, run
    // the migrate ladder, and assert:
    //   (a) the seeded row survives the rebuild verbatim (all
    //       columns, incl. signature + attest_level),
    //   (b) the pre-v66 CHECK would have REJECTED 'escalate',
    //   (c) post-v66 an 'escalate' row inserts cleanly,
    //   (d) both indexes were recreated.
    let conn = open_in_memory_db().expect("in-memory db");
    crate::storage::migrations_attested_fixture_tests::apply_schema(&conn);

    // The pre-v66 governance_rules shape (3-value severity CHECK).
    conn.execute_batch(
        "DROP TABLE IF EXISTS governance_rules;
         CREATE TABLE governance_rules (
             id            TEXT PRIMARY KEY,
             kind          TEXT NOT NULL,
             matcher       TEXT NOT NULL,
             severity      TEXT NOT NULL CHECK (severity IN ('refuse', 'warn', 'log')),
             reason        TEXT NOT NULL,
             namespace     TEXT NOT NULL DEFAULT '_global',
             created_by    TEXT NOT NULL,
             created_at    INTEGER NOT NULL,
             enabled       INTEGER NOT NULL DEFAULT 1,
             signature     BLOB,
             attest_level  TEXT NOT NULL DEFAULT 'unsigned'
         );
         CREATE INDEX idx_governance_rules_kind_enabled
             ON governance_rules (kind, enabled);
         CREATE INDEX idx_governance_rules_namespace
             ON governance_rules (namespace);",
    )
    .expect("recreate pre-v66 governance_rules");

    // (b) pre-v66 the CHECK must REJECT 'escalate'.
    let pre_escalate = conn.execute(
        "INSERT INTO governance_rules \
         (id, kind, matcher, severity, reason, created_by, created_at) \
         VALUES ('E0', 'bash', '{}', 'escalate', 'x', 'test', 0)",
        [],
    );
    assert!(
        pre_escalate.is_err(),
        "pre-v66 CHECK must reject the 'escalate' severity"
    );

    // Seed a signed operator rule (refuse severity + a 64-byte
    // signature + operator_signed attest_level) to prove the
    // rebuild preserves signed-rule security columns.
    let sig = vec![0xABu8; 64];
    conn.execute(
        "INSERT INTO governance_rules \
         (id, kind, matcher, severity, reason, namespace, created_by, created_at, \
          enabled, signature, attest_level) \
         VALUES ('R001', 'filesystem_write', '{\"glob\":\"/tmp/**\"}', 'refuse', \
                 'no /tmp', 'secure', 'operator', 42, 1, ?1, 'operator_signed')",
        params![sig],
    )
    .expect("seed signed pre-v66 rule");

    // Stamp at v65 so the migrate ladder runs the v66 arm.
    conn.execute("DELETE FROM schema_version", [])
        .expect("clear schema_version");
    conn.execute("INSERT INTO schema_version (version) VALUES (65)", [])
        .expect("stamp v65");

    super::migrate(&conn).expect("migrate to v66 succeeds");
    assert_eq!(current_version(&conn), CURRENT_SCHEMA_VERSION);

    // (a) the signed row survived verbatim — every column intact.
    let (kind, matcher, severity, reason, namespace, created_by, created_at, enabled, attest): (
        String,
        String,
        String,
        String,
        String,
        String,
        i64,
        i64,
        String,
    ) = conn
        .query_row(
            "SELECT kind, matcher, severity, reason, namespace, created_by, created_at, \
                    enabled, attest_level FROM governance_rules WHERE id = 'R001'",
            [],
            |r| {
                Ok((
                    r.get(0)?,
                    r.get(1)?,
                    r.get(2)?,
                    r.get(3)?,
                    r.get(4)?,
                    r.get(5)?,
                    r.get(6)?,
                    r.get(7)?,
                    r.get(8)?,
                ))
            },
        )
        .expect("signed rule must survive the v66 rebuild");
    assert_eq!(kind, "filesystem_write");
    assert_eq!(matcher, "{\"glob\":\"/tmp/**\"}");
    assert_eq!(severity, "refuse");
    assert_eq!(reason, "no /tmp");
    assert_eq!(namespace, "secure");
    assert_eq!(created_by, "operator");
    assert_eq!(created_at, 42);
    assert_eq!(enabled, 1);
    assert_eq!(attest, "operator_signed");

    // The signature BLOB survived byte-for-byte.
    let surviving_sig: Vec<u8> = conn
        .query_row(
            "SELECT signature FROM governance_rules WHERE id = 'R001'",
            [],
            |r| r.get(0),
        )
        .expect("signature column must survive");
    assert_eq!(
        surviving_sig, sig,
        "signed-rule signature must be preserved"
    );

    // (c) post-v66 an 'escalate' row inserts cleanly.
    conn.execute(
        "INSERT INTO governance_rules \
         (id, kind, matcher, severity, reason, created_by, created_at) \
         VALUES ('E001', 'bash', '{\"command_substring\":\"sudo\"}', 'escalate', \
                 'human review', 'operator', 7)",
        [],
    )
    .expect("'escalate' severity must insert cleanly post-v66");

    // (d) both indexes were recreated by the rebuild.
    for idx in [
        "idx_governance_rules_kind_enabled",
        "idx_governance_rules_namespace",
    ] {
        let present: bool = conn
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM sqlite_master \
                 WHERE type = 'index' AND name = ?1)",
                params![idx],
                |r| r.get(0),
            )
            .expect("probe index");
        assert!(present, "v66 rebuild must recreate {idx}");
    }
}

#[test]
fn in_memory_db_has_no_snapshot_file_path() {
    // An in-memory DB reports an empty `file` in pragma_database_list,
    // so the snapshot helpers must yield None (nothing to copy) rather
    // than attempting a VACUUM INTO an empty path.
    let conn = open_in_memory_db().expect("in-memory db");
    assert!(
        super::database_main_file_path(&conn).is_none(),
        "in-memory DB must have no resolvable on-disk file path"
    );
}

#[test]
fn snapshot_before_migration_is_noop_for_in_memory_db() {
    // The migration path calls this before mutating schema; for an
    // in-memory DB it must short-circuit to Ok(None) — no file written,
    // no error — so the rest of the ladder still runs.
    let conn = open_in_memory_db().expect("in-memory db");
    let from = CURRENT_SCHEMA_VERSION - 1;
    let made = super::snapshot_before_migration(&conn, from, CURRENT_SCHEMA_VERSION)
        .expect("snapshot helper must not error on in-memory db");
    assert!(
        made.is_none(),
        "in-memory DB upgrade must not produce a snapshot file"
    );
}

#[test]
fn pre_migration_backup_infix_accessor_is_stable_and_nonempty() {
    // The infix accessor is the single source of truth coverage tests
    // use to locate the snapshot; assert it is non-empty and matches
    // the private constant.
    let infix = super::pre_migration_backup_infix_for_tests();
    assert!(!infix.is_empty(), "snapshot infix must be non-empty");
    assert_eq!(infix, super::PRE_MIGRATION_BACKUP_INFIX);
}

#[test]
fn migrate_is_idempotent_when_run_twice() {
    let conn = fresh_db_via_migrate();
    let v_before = current_version(&conn);
    // Run again — the fast-path early return must trigger because
    // version >= CURRENT_SCHEMA_VERSION.
    super::migrate(&conn).expect("second migrate is no-op");
    let v_after = current_version(&conn);
    assert_eq!(v_before, v_after);
    assert_eq!(v_after, CURRENT_SCHEMA_VERSION);
}

#[test]
fn v97_refuses_duplicate_retired_key_history_with_clear_diagnostic_3464() {
    let conn = fresh_db_via_migrate();
    conn.execute_batch(
        "DROP INDEX idx_agent_pubkey_history_key_once;
         DELETE FROM agent_pubkey_history;",
    )
    .expect("remove canonical uniqueness guard");
    let key = crate::identity::keypair::generate("ai:corrupt")
        .expect("key")
        .public_base64();
    conn.execute(
        "INSERT INTO agent_pubkey_history
         (agent_id, version, pubkey_b64, bind_authority, bound_at, superseded_at)
         VALUES ('ai:corrupt', 1, ?1, 'legacy_unproven',
                 '2026-01-01T00:00:00+00:00', '2026-02-01T00:00:00+00:00')",
        params![&key],
    )
    .expect("seed retired key");
    conn.execute(
        "INSERT INTO agent_pubkey_history
         (agent_id, version, pubkey_b64, bind_authority, bound_at)
         VALUES ('ai:corrupt', 2, ?1, 'guardian_recovery',
                 '2026-03-01T00:00:00+00:00')",
        params![&key],
    )
    .expect("seed duplicate-key corruption");
    conn.execute_batch(
        "DELETE FROM schema_version;
         INSERT INTO schema_version(version) VALUES (96);",
    )
    .expect("restore pre-v97 stamp");
    let error = super::migrate(&conn)
        .expect_err("migration must never silently deduplicate ambiguous trust history");
    let message = error.to_string();
    assert!(
        message.contains("retired key appears in multiple versions"),
        "got: {message}"
    );
    assert_eq!(current_version(&conn), 96, "refusal must not stamp v97");
}

#[test]
fn migrate_from_current_minus_one_runs_only_terminal_arm() {
    // Stamp `version = CURRENT - 1` and run migrate; only the terminal
    // arm (`if version < CURRENT_SCHEMA_VERSION`) executes. We verify it
    // lands at CURRENT and the EXCLUSIVE transaction wraps the single
    // arm cleanly.
    let conn = open_in_memory_db().expect("in-memory db");
    crate::storage::migrations_attested_fixture_tests::apply_schema(&conn);
    conn.execute("DELETE FROM schema_version", []).unwrap();
    conn.execute(
        "INSERT INTO schema_version (version) VALUES (?1)",
        params![CURRENT_SCHEMA_VERSION - 1],
    )
    .unwrap();
    super::migrate(&conn).expect("terminal-arm migrate ok");
    assert_eq!(current_version(&conn), CURRENT_SCHEMA_VERSION);
}

#[test]
fn migrate_v54_backfills_null_expiry_on_non_long_rows() {
    // #1466 — the v54 backlog migration stamps `created_at +
    // tier-default TTL` onto legacy immortal rows (NULL expiry on
    // mid/short), leaving long NULL. Build rows at the current
    // schema, force them to the pre-fix immortal state (NULL
    // expiry), rewind the version stamp to one below the v54 trigger,
    // and re-run migrate so the v54 backfill arm executes (the
    // terminal v55 index arm also runs but does not touch expiry).
    let conn = open_in_memory_db().expect("in-memory db");
    crate::storage::migrations_attested_fixture_tests::apply_schema(&conn);
    let created = "2026-01-01T00:00:00+00:00";
    for (id, tier) in [("mid1", "mid"), ("short1", "short"), ("long1", "long")] {
        conn.execute(
            "INSERT INTO memories (id, tier, namespace, title, content, created_at, updated_at, expires_at) \
             VALUES (?1, ?2, 'ns', ?1, 'c', ?3, ?3, NULL)",
            params![id, tier, created],
        )
        .unwrap();
    }
    conn.execute("DELETE FROM schema_version", []).unwrap();
    conn.execute(
        "INSERT INTO schema_version (version) VALUES (?1)",
        params![V54_DISPATCH_TRIGGER - 1],
    )
    .unwrap();

    super::migrate(&conn).expect("v54 backfill arm runs");
    assert_eq!(current_version(&conn), CURRENT_SCHEMA_VERSION);

    let expiry = |id: &str| -> Option<String> {
        conn.query_row(
            "SELECT expires_at FROM memories WHERE id = ?1",
            params![id],
            |r| r.get(0),
        )
        .unwrap()
    };
    let gap = |id: &str| -> i64 {
        let exp = expiry(id).expect("non-long row must be backfilled");
        let base = chrono::DateTime::parse_from_rfc3339(created).unwrap();
        let got = chrono::DateTime::parse_from_rfc3339(&exp).unwrap();
        (got - base).num_seconds()
    };
    assert_eq!(gap("mid1"), crate::SECS_PER_WEEK, "mid backfill = +1w");
    assert_eq!(
        gap("short1"),
        6 * crate::SECS_PER_HOUR,
        "short backfill = +6h"
    );
    assert!(expiry("long1").is_none(), "long has no TTL — stays NULL");
}

#[test]
fn migrate_v54_is_idempotent_on_already_stamped_rows() {
    // A second pass must not move an already-stamped expiry: the arm
    // only touches `expires_at IS NULL` rows. Run the full ladder
    // (which lands the backfill), capture the value, rewind + re-run,
    // and assert the expiry is unchanged.
    let conn = open_in_memory_db().expect("in-memory db");
    crate::storage::migrations_attested_fixture_tests::apply_schema(&conn);
    let created = "2026-01-01T00:00:00+00:00";
    conn.execute(
        "INSERT INTO memories (id, tier, namespace, title, content, created_at, updated_at, expires_at) \
         VALUES ('m', 'mid', 'ns', 't', 'c', ?1, ?1, NULL)",
        params![created],
    )
    .unwrap();
    conn.execute("DELETE FROM schema_version", []).unwrap();
    conn.execute(
        "INSERT INTO schema_version (version) VALUES (?1)",
        params![V54_DISPATCH_TRIGGER - 1],
    )
    .unwrap();
    super::migrate(&conn).expect("first v54 pass");
    let first: String = conn
        .query_row("SELECT expires_at FROM memories WHERE id='m'", [], |r| {
            r.get(0)
        })
        .unwrap();

    conn.execute("DELETE FROM schema_version", []).unwrap();
    conn.execute(
        "INSERT INTO schema_version (version) VALUES (?1)",
        params![V54_DISPATCH_TRIGGER - 1],
    )
    .unwrap();
    super::migrate(&conn).expect("second v54 pass");
    let second: String = conn
        .query_row("SELECT expires_at FROM memories WHERE id='m'", [], |r| {
            r.get(0)
        })
        .unwrap();
    assert_eq!(
        first, second,
        "idempotent: already-stamped expiry must not move"
    );
}
