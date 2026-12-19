// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

#![cfg(test)]

use super::*;

#[test]
fn historical_replay_from_v1_reaches_current_schema() {
    // Headline rigor test: walk every `if version < N` arm by
    // starting from a legacy v1 schema. The migrate() function
    // executes every arm in order. We assert the final
    // schema_version row holds CURRENT_SCHEMA_VERSION and that
    // each documented column/table/index materialised.
    let conn = replay_from_v1();
    assert_eq!(current_version(&conn), CURRENT_SCHEMA_VERSION);

    // v2 columns
    assert!(column_exists(&conn, "memories", "confidence"));
    assert!(column_exists(&conn, "memories", "source"));
    // v3
    assert!(column_exists(&conn, "memories", "embedding"));
    // v4
    assert!(table_exists(&conn, "archived_memories"));
    // v5
    assert!(table_exists(&conn, "namespace_meta"));
    // v6
    assert!(column_exists(&conn, "namespace_meta", "parent_namespace"));
    // v7
    assert!(column_exists(&conn, "memories", "metadata"));
    assert!(column_exists(&conn, "archived_memories", "metadata"));
    // v8
    assert!(table_exists(&conn, "pending_actions"));
    // v9
    assert!(column_exists(&conn, "pending_actions", "approvals"));
    // v10
    assert!(column_exists(&conn, "memories", "scope_idx"));
    assert!(index_exists(&conn, "idx_memories_scope_idx"));
    // v11
    assert!(table_exists(&conn, "sync_state"));
    // v12
    assert!(column_exists(&conn, "sync_state", "last_pushed_at"));
    // v13
    assert!(table_exists(&conn, "subscriptions"));
    // v14
    assert!(column_exists(&conn, "memories", "agent_id_idx"));
    assert!(index_exists(&conn, "idx_memories_agent_id"));
    assert!(index_exists(&conn, "idx_memories_created_at"));
    // v15 — memory_links temporal columns + entity_aliases side table
    assert!(column_exists(&conn, "memory_links", "valid_from"));
    assert!(column_exists(&conn, "memory_links", "valid_until"));
    assert!(column_exists(&conn, "memory_links", "observed_by"));
    assert!(column_exists(&conn, "memory_links", "signature"));
    assert!(table_exists(&conn, "entity_aliases"));
    // v18
    assert!(column_exists(&conn, "memories", "embedding_dim"));
    assert!(column_exists(&conn, "archived_memories", "embedding"));
    assert!(column_exists(&conn, "archived_memories", "embedding_dim"));
    assert!(column_exists(&conn, "archived_memories", "original_tier"));
    assert!(column_exists(
        &conn,
        "archived_memories",
        "original_expires_at"
    ));
    // v19
    assert!(column_exists(&conn, "subscriptions", "event_types"));
    // v20
    assert!(table_exists(&conn, "audit_log"));
    // v21
    assert!(column_exists(
        &conn,
        "pending_actions",
        "default_timeout_seconds"
    ));
    assert!(column_exists(&conn, "pending_actions", "expired_at"));
    // v22
    assert!(table_exists(&conn, "memory_transcripts"));
    // v23
    assert!(column_exists(&conn, "memory_links", "attest_level"));
    // v24
    assert!(table_exists(&conn, "memory_transcript_links"));
    // v25
    assert!(column_exists(&conn, "memory_transcripts", "archived_at"));
    // v26
    assert!(table_exists(&conn, "signed_events"));
    // v27
    assert!(table_exists(&conn, "subscription_events"));
    assert!(table_exists(&conn, "subscription_dlq"));
    assert!(column_exists(
        &conn,
        "subscription_events",
        "correlation_id"
    ));
    // v28
    assert!(table_exists(&conn, "agent_quotas"));
    // v29
    assert!(column_exists(&conn, "memories", "reflection_depth"));
    // v36 (WT-1-A) — atomisation foundation columns + partial indexes.
    assert!(column_exists(&conn, "memories", "atomised_into"));
    assert!(column_exists(&conn, "memories", "atom_of"));
    assert!(index_exists(&conn, "idx_memories_atom_of"));
    assert!(index_exists(&conn, "idx_memories_atomised_into"));
    // v55 (#1476) — federation-catchup `updated_at` index. The
    // legacy v1 schema has no such index, so its presence here proves
    // the v55 migration arm (MIGRATION_V55_SQLITE) actually ran.
    assert!(index_exists(&conn, "idx_memories_updated_at"));
    // v56 (#1579 A2 + B6d) — composite list / archive ordering
    // indexes. Same proof shape: the legacy v1 schema has none of
    // them, so their presence proves the v56 arm
    // (MIGRATION_V56_SQLITE) actually ran — including the
    // archived_memories index, whose table itself is only created
    // by the v4 arm earlier in the replay.
    assert!(index_exists(&conn, "idx_memories_list_order"));
    assert!(index_exists(&conn, "idx_memories_ns_list_order"));
    assert!(index_exists(&conn, "idx_archived_ns_archived_at"));
    // v67 (#1720 A1) — target_agent_id_idx VIRTUAL generated column +
    // its index. The legacy v1 schema has neither, so their presence
    // here proves the v67 migration arm actually ran. Mirrors the v14
    // agent_id_idx proof shape above.
    assert!(column_exists(&conn, "memories", "target_agent_id_idx"));
    assert!(index_exists(&conn, "idx_memories_target_agent_id"));

    // v78 (#1870 / §25.3 S1) — model_attestations table + the
    // ladder-owned family index. Absent from the legacy v1 schema, so
    // their presence proves the v78 arm ran on the UPGRADE path.
    assert!(table_exists(&conn, "model_attestations"));
    assert!(index_exists(&conn, "idx_model_attestations_family"));

    // v79 (#1942/#1941/#1945/#1834) — crypto-core stage 2. The three
    // additive memories columns + the agent_subkey_certs table + the
    // ladder-owned lookup index are all absent from the legacy v1
    // schema, so their presence proves the v79 arm ran on the UPGRADE
    // path (the ALTERs behind the column probe + the CREATE TABLE +
    // the unconditional index re-assert).
    assert!(column_exists(&conn, "memories", "kind_provenance"));
    assert!(column_exists(&conn, "memories", "valid_from"));
    assert!(column_exists(&conn, "memories", "valid_until"));
    assert!(table_exists(&conn, "agent_subkey_certs"));
    assert!(index_exists(&conn, "idx_agent_subkey_certs_instance"));

    // v80 (#1949) — custody-class + revocation columns on
    // agent_lineage. Absent from the legacy v1 schema (the table
    // itself is only created by the v76 arm, then rebuilt by the v80
    // arm), so their presence proves the v80 rebuild ran on UPGRADE.
    assert!(column_exists(&conn, "agent_lineage", "custody_class"));
    assert!(column_exists(
        &conn,
        "agent_lineage",
        "suspected_compromise_from_seq"
    ));

    // #3160 — the UPGRADE path crosses THREE `memory_links` full-table
    // rebuilds (v33 / v36 / v63), each of which drops every trigger and
    // secondary index on the table. This headline replay asserted none
    // of them, so the v63 -> v65 trigger loss was invisible here.
    // Assert the complete tip shape: all four triggers, all four
    // rebuild-owned indexes, plus the v75 lineage-cid index that the
    // rebuilds predate.
    assert_memory_links_tip_shape(&conn, "historical replay from v1");
    assert!(index_exists(&conn, "idx_memory_links_target_cid"));

    // v96 (#3344) — embed_skip table + memories-clearing triggers.
    // The triggers are ladder-owned (not SCHEMA) because they
    // reference `NEW.embedding`, a v3 ALTER. A v1 replay must still
    // land them once embedding exists.
    assert!(table_exists(&conn, "embed_skip"));
    let mem_triggers = triggers_on(&conn, "memories");
    assert!(
        mem_triggers
            .iter()
            .any(|t| t == "memories_embed_skip_clear_on_embed"),
        "v1 replay must install memories_embed_skip_clear_on_embed once embedding exists; \
         present: {mem_triggers:?}"
    );
    assert!(
        mem_triggers
            .iter()
            .any(|t| t == "memories_embed_skip_clear_on_content"),
        "v1 replay must install memories_embed_skip_clear_on_content; present: {mem_triggers:?}"
    );
}

/// v1.0.0 crypto-core stage 2 (#1942/#1941/#1945/#1834) — the
/// FRESH-install path (bootstrap SCHEMA + migrate on an empty db) must
/// ALSO carry the three additive `memories` columns, the
/// `agent_subkey_certs` table, and its ladder-owned index — column-for
/// -column equivalent to the upgrade path. Pins the bootstrap-mirror ↔
/// migration-arm consistency (the v75/#1861 lesson).
#[test]
fn fresh_install_carries_v79_crypto_core_columns_and_certs_table() {
    let conn = open_in_memory_db().unwrap();
    conn.execute_batch(SCHEMA).expect("apply bootstrap SCHEMA");
    migrate(&conn).expect("fresh migrate to CURRENT");
    assert_eq!(current_version(&conn), CURRENT_SCHEMA_VERSION);

    assert!(column_exists(&conn, "memories", "kind_provenance"));
    assert!(column_exists(&conn, "memories", "valid_from"));
    assert!(column_exists(&conn, "memories", "valid_until"));
    assert!(table_exists(&conn, "agent_subkey_certs"));
    // The bootstrap SCHEMA carries the TABLE but NOT the index (the
    // #1861 lesson); the v79 arm's unconditional re-assert must have
    // created it on the fresh path.
    assert!(index_exists(&conn, "idx_agent_subkey_certs_instance"));

    // v80 (#1949) — the fresh bootstrap agent_lineage carries the
    // custody + revocation columns inline (skips the rebuild arm).
    assert!(column_exists(&conn, "agent_lineage", "custody_class"));
    assert!(column_exists(
        &conn,
        "agent_lineage",
        "suspected_compromise_from_seq"
    ));

    // Column-level shape: the fresh-install certs table accepts a
    // well-formed SubkeyCert row (all NOT NULL columns satisfied,
    // revoked defaulting to 0).
    conn.execute(
        "INSERT INTO agent_subkey_certs
             (id, principal, instance_key_id, model_version_ref,
              not_before, not_after, signature, cert_bytes, created_at)
         VALUES ('c1','ai:host', x'0102', x'0304',
                 '2026-07-11T00:00:00Z','2027-07-11T00:00:00Z',
                 x'05', x'06', '2026-07-11T00:00:00Z')",
        [],
    )
    .expect("fresh certs table accepts a SubkeyCert row");
    let revoked: i64 = conn
        .query_row(
            "SELECT revoked FROM agent_subkey_certs WHERE id='c1'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(revoked, 0, "revoked defaults to 0 (live)");
}

/// v0.9.0 §25.3 S1 (#1870) — the FRESH-install path (bootstrap SCHEMA
/// + migrate on an empty db) must ALSO carry the model_attestations
/// table + its ladder-owned index, column-for-column equivalent to
/// the upgrade path. This pins the bootstrap-mirror ↔ migration-arm
/// consistency (the v75/#1861 lesson).
#[test]
fn fresh_install_carries_model_attestations_table_and_index() {
    // A true fresh install applies the bootstrap SCHEMA (which ships
    // the model_attestations TABLE inline) THEN runs the ladder
    // (which adds the ladder-owned index). Mirror that ordering.
    let conn = open_in_memory_db().unwrap();
    conn.execute_batch(SCHEMA).expect("apply bootstrap SCHEMA");
    migrate(&conn).expect("fresh migrate to CURRENT");
    assert_eq!(current_version(&conn), CURRENT_SCHEMA_VERSION);
    assert!(table_exists(&conn, "model_attestations"));
    assert!(index_exists(&conn, "idx_model_attestations_family"));

    // Column-level shape: the fresh-install table must accept the
    // TOFU write-once insert AND reject a duplicate (proving the
    // UNIQUE(provider, model_ref, model_family, agent_id) constraint
    // with agent_id NOT NULL DEFAULT '' is present).
    conn.execute(
        "INSERT INTO model_attestations
             (id, provider, model_ref, model_digest, model_family,
              attest_level, agent_id, signature, created_at)
         VALUES ('a','ollama','llama3','x','llama','loader_observed','','',
                 '2026-07-04T00:00:00Z')",
        [],
    )
    .expect("fresh table accepts a loader row");
    let dup = conn.execute(
        "INSERT INTO model_attestations
             (id, provider, model_ref, model_digest, model_family,
              attest_level, agent_id, signature, created_at)
         VALUES ('b','ollama','llama3','y','llama','loader_observed','','',
                 '2026-07-04T00:00:01Z')",
        [],
    );
    assert!(
        dup.is_err(),
        "duplicate (provider, model_ref, model_family, agent_id) must violate UNIQUE"
    );
}

#[test]
fn historical_replay_backfills_v2_defaults_on_legacy_row() {
    // The legacy row inserted at v1 lacks confidence/source. After
    // migrate() walks v2's ALTER TABLE arm, the ADD COLUMN
    // statement applies the DEFAULT 1.0 / 'api' to the existing
    // row. This proves the playbook §3.5 contract: existing rows
    // pick up the right default.
    let conn = replay_from_v1();
    let conf: f64 = conn
        .query_row(
            "SELECT confidence FROM memories WHERE id='legacy'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    let source: String = conn
        .query_row("SELECT source FROM memories WHERE id='legacy'", [], |r| {
            r.get(0)
        })
        .unwrap();
    assert!((conf - 1.0).abs() < f64::EPSILON);
    assert_eq!(source, "api");
}

#[test]
fn historical_replay_backfills_v7_metadata_default_on_legacy_row() {
    // v7 ALTER TABLE adds `metadata TEXT NOT NULL DEFAULT '{}'`.
    // The legacy row must pick up the JSON-object default.
    let conn = replay_from_v1();
    let meta: String = conn
        .query_row("SELECT metadata FROM memories WHERE id='legacy'", [], |r| {
            r.get(0)
        })
        .unwrap();
    assert_eq!(meta, "{}");
}

#[test]
fn historical_replay_backfills_v29_reflection_depth_default() {
    // v29 ALTER TABLE adds `reflection_depth INTEGER NOT NULL
    // DEFAULT 0`. Legacy row must carry the default.
    let conn = replay_from_v1();
    let depth: i64 = conn
        .query_row(
            "SELECT reflection_depth FROM memories WHERE id='legacy'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(depth, 0);
}

#[test]
fn historical_replay_v15_backfills_valid_from_to_memories_created_at() {
    // The 0010_v063_hierarchy_kg.sql migration backfills
    // memory_links.valid_from <= memories.created_at on the source.
    // Seed a legacy memory_link before migrating and verify the
    // backfill ran. We need to insert a memories row whose id
    // matches source_id, plus a memory_links row at the v1 shape.
    let conn = open_in_memory_db().expect("in-memory db");
    conn.execute_batch(LEGACY_V1_SCHEMA)
        .expect("apply legacy v1 schema");
    // Two memories (source/target) and a link between them.
    conn.execute(
        "INSERT INTO memories (id, tier, namespace, title, content, created_at, updated_at) \
         VALUES ('m_src', 'short', 'ns', 't1', 'c1', \
         '2024-06-01T12:34:56Z', '2024-06-01T12:34:56Z')",
        [],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO memories (id, tier, namespace, title, content, created_at, updated_at) \
         VALUES ('m_tgt', 'short', 'ns', 't2', 'c2', \
         '2024-06-01T12:34:56Z', '2024-06-01T12:34:56Z')",
        [],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO memory_links (source_id, target_id, relation, created_at) \
         VALUES ('m_src', 'm_tgt', 'related_to', '2024-06-01T12:34:56Z')",
        [],
    )
    .unwrap();
    super::migrate(&conn).expect("migrate from v0 with link");

    // After migrate, valid_from on the link must equal the source's created_at.
    let valid_from: Option<String> = conn
        .query_row(
            "SELECT valid_from FROM memory_links \
             WHERE source_id='m_src' AND target_id='m_tgt'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(
        valid_from.as_deref(),
        Some("2024-06-01T12:34:56Z"),
        "v15 backfill must seed valid_from to source created_at"
    );
}

#[test]
fn historical_replay_v18_backfills_embedding_dim_from_blob_length() {
    // v18 SQL file backfills embedding_dim = length(embedding)/4.
    // Walk from v1 to ensure v3 (embedding column) and v17 land
    // before v18, then seed a row with embedding bytes + NULL
    // dim, then run a second migrate() that picks up only the
    // backfill UPDATE (idempotent on the already-applied DDL).
    //
    // Simpler approach: replay from v1 to v17, then INSERT a row
    // with the embedding present and dim NULL, then call migrate
    // again with version stamped at 17. The v18 arm fires, the
    // SQL file's backfill UPDATE runs, and dim should land at
    // length(embedding)/4.
    let conn = open_in_memory_db().expect("in-memory db");
    conn.execute_batch(LEGACY_V1_SCHEMA)
        .expect("apply legacy v1 schema");
    super::migrate(&conn).expect("first migrate to current");
    // Stamp back to v17 so the v18 arm re-runs (which is
    // idempotent on ALTERs because of the has_X guards).
    conn.execute("DELETE FROM schema_version", []).unwrap();
    conn.execute("INSERT INTO schema_version VALUES (17)", [])
        .unwrap();
    // Insert a row with embedding bytes + embedding_dim NULL.
    let embedding = vec![0u8; 8]; // 2 f32s @ 4 bytes
    conn.execute(
        "INSERT INTO memories \
         (id, tier, namespace, title, content, created_at, updated_at, embedding, embedding_dim) \
         VALUES ('m18', 'short', 'ns', 't', 'c', \
         '2024-01-01T00:00:00Z', '2024-01-01T00:00:00Z', ?1, NULL)",
        params![embedding],
    )
    .unwrap();
    super::migrate(&conn).expect("migrate v17->v29 (idempotent on ALTERs)");
    let dim: Option<i64> = conn
        .query_row(
            "SELECT embedding_dim FROM memories WHERE id='m18'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(dim, Some(2), "v18 backfill must set embedding_dim = len/4");
}

#[test]
fn historical_replay_v27_creates_dlq_table() {
    // v27 brings up subscription_dlq from scratch (no DLQ table in
    // any prior version). A fresh-from-v1 replay must end up with
    // the DLQ table + the supporting indexes documented in the
    // 0021 SQL file.
    let conn = replay_from_v1();
    assert!(table_exists(&conn, "subscription_dlq"));
    assert!(index_exists(&conn, "idx_subscription_dlq_subscription"));
    assert!(index_exists(&conn, "idx_subscription_dlq_correlation"));
    assert!(index_exists(&conn, "idx_subscription_events_correlation"));
}

#[test]
fn historical_replay_v27_alter_runs_before_index_on_existing_subscription_events_table() {
    // REGRESSION (bug memory dbc594f4-0d38-4f03-892e-a9fd8dacdcdc,
    // discovered 2026-05-13, fixed in fix-campaign CF-1 #690):
    // when migrating a deployment whose `subscription_events`
    // table predated the K6 correlation_id column, the v27 arm
    // used to run `execute_batch(MIGRATION_V27_SQLITE)` (which
    // includes `CREATE INDEX ... ON subscription_events(correlation_id)`)
    // BEFORE the ALTER TABLE that adds the column — surfacing as
    // "no such column: correlation_id".
    //
    // Post-fix, the ALTER must run FIRST, then the SQL file's
    // CREATE INDEX succeeds. This test pins that order: a
    // hand-rolled v26 `subscription_events` table without
    // correlation_id must migrate cleanly to CURRENT_SCHEMA_VERSION
    // with the column + index both present.
    let conn = open_in_memory_db().expect("in-memory db");
    crate::storage::migrations_attested_fixture_tests::apply_schema(&conn);
    conn.execute("DELETE FROM schema_version", []).unwrap();
    conn.execute("DROP TABLE IF EXISTS subscription_events", [])
        .unwrap();
    conn.execute_batch(
        "CREATE TABLE subscription_events (
            id              INTEGER PRIMARY KEY AUTOINCREMENT,
            subscription_id TEXT NOT NULL,
            event_type      TEXT NOT NULL,
            payload         TEXT NOT NULL,
            delivered_at    TEXT NOT NULL,
            delivery_status TEXT NOT NULL DEFAULT 'pending'
        );",
    )
    .unwrap();
    conn.execute("INSERT INTO schema_version VALUES (26)", [])
        .unwrap();

    // Post-fix behaviour: ALTER runs first, CREATE INDEX succeeds.
    super::migrate(&conn).expect("v27 migration on hand-rolled v26 table must succeed");

    // The correlation_id column is now present on the legacy table.
    assert!(
        column_exists(&conn, "subscription_events", "correlation_id"),
        "ALTER must add correlation_id before the SQL file's CREATE INDEX runs"
    );
    // And the index landed.
    assert!(index_exists(&conn, "idx_subscription_events_correlation"));
}

/// #3344 — bootstrap `SCHEMA` must NOT install the memories-clearing
/// embed_skip triggers. `open()` replays SCHEMA against mid-ladder
/// databases BEFORE the ladder; `embedding` is a v3 ALTER, not a
/// SCHEMA column, so a SCHEMA-installed `WHEN NEW.embedding IS NOT
/// NULL` trigger makes later ALTER / v50 rebuild fail with
/// `no such column: NEW.embedding`.
#[test]
fn schema_bootstrap_does_not_install_embed_skip_memories_triggers_3344() {
    assert!(
        !SCHEMA.contains("CREATE TRIGGER IF NOT EXISTS memories_embed_skip_clear_on_embed"),
        "SCHEMA must not CREATE memories_embed_skip_clear_on_embed \
         (ladder-owned by v96; embedding is a v3 ALTER)"
    );
    assert!(
        !SCHEMA.contains("CREATE TRIGGER IF NOT EXISTS memories_embed_skip_clear_on_content"),
        "SCHEMA must not CREATE memories_embed_skip_clear_on_content \
         (ladder-owned by v96; keep both triggers in one arm)"
    );
    assert!(
        SCHEMA.contains("CREATE TABLE IF NOT EXISTS embed_skip"),
        "SCHEMA still carries the embed_skip TABLE (no memories-column refs)"
    );
}

/// #3344 — a v26-stamped database whose `memories` table already has
/// `embedding` (v3 ALTER; not a SCHEMA column) must walk the rest of
/// the ladder, including v50's agent_quotas rebuild and v96's
/// trigger install, without `error in trigger
/// memories_embed_skip_clear_on_embed`. Mirrors the v27
/// subscription_events fixture: SCHEMA + stamp 26, plus the v3
/// embedding column the production v26 shape actually carries.
#[test]
fn historical_replay_v26_shaped_db_installs_v96_embed_skip_triggers_3344() {
    let conn = open_in_memory_db().expect("in-memory db");
    crate::storage::migrations_attested_fixture_tests::apply_schema(&conn);
    conn.execute("ALTER TABLE memories ADD COLUMN embedding BLOB", [])
        .expect("v3 embedding column on v26-shaped memories");
    conn.execute("DELETE FROM schema_version", [])
        .expect("clear schema_version");
    conn.execute("INSERT INTO schema_version (version) VALUES (26)", [])
        .expect("stamp v26");
    conn.execute(
        "INSERT INTO memories (id, tier, namespace, title, content, created_at, updated_at) \
         VALUES ('m-v26', 'short', 'ns', 't', 'c', \
                 '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z')",
        [],
    )
    .expect("seed v26 row");

    super::migrate(&conn).expect("v26-shaped db must migrate to tip");
    assert_eq!(current_version(&conn), CURRENT_SCHEMA_VERSION);
    assert!(
        table_exists(&conn, "embed_skip"),
        "v96 must create embed_skip on a v26-shaped upgrade"
    );
    assert!(
        column_exists(&conn, "memories", "embedding"),
        "v26-shaped memories already had embedding; tip must keep it"
    );
    let mem_triggers = triggers_on(&conn, "memories");
    assert!(
        mem_triggers
            .iter()
            .any(|t| t == "memories_embed_skip_clear_on_embed"),
        "v96 must install memories_embed_skip_clear_on_embed after embedding exists; \
         present: {mem_triggers:?}"
    );
    assert!(
        mem_triggers
            .iter()
            .any(|t| t == "memories_embed_skip_clear_on_content"),
        "v96 must install memories_embed_skip_clear_on_content; present: {mem_triggers:?}"
    );

    // Control: a successful embedding write drops the skip row.
    conn.execute(
        "INSERT INTO embed_skip (memory_id, agent_id, key_fingerprint, reason, created_at) \
         VALUES ('m-v26', '', 'fp', 'oversize', '2026-01-01T00:00:00Z')",
        [],
    )
    .expect("plant skip");
    conn.execute(
        "UPDATE memories SET embedding = x'00000000' WHERE id = 'm-v26'",
        [],
    )
    .expect("write embedding");
    let leftover: i64 = conn
        .query_row("SELECT COUNT(*) FROM embed_skip", [], |r| r.get(0))
        .expect("count skip");
    assert_eq!(
        leftover, 0,
        "memories_embed_skip_clear_on_embed must DELETE the skip on a non-NULL embedding write"
    );
}

#[test]
fn historical_replay_idempotent_re_run_holds_steady() {
    // After replaying from v1, a second migrate() call must be a
    // pure no-op. Per playbook §3.5: idempotency is part of the
    // replay-rigor contract.
    let conn = replay_from_v1();
    let before = current_version(&conn);
    super::migrate(&conn).expect("idempotent re-run");
    let after = current_version(&conn);
    assert_eq!(before, after);
    assert_eq!(after, CURRENT_SCHEMA_VERSION);
    // Row count in schema_version is exactly 1.
    let n: i64 = conn
        .query_row("SELECT COUNT(*) FROM schema_version", [], |r| r.get(0))
        .unwrap();
    assert_eq!(n, 1);
}

#[test]
fn historical_replay_v7_alters_pre_existing_archived_memories_without_metadata() {
    // The v4 CREATE TABLE archived_memories in migrate() ships
    // `metadata` inline, so a pure v1->v29 replay never triggers
    // the v7 `has_archive_metadata`-FALSE inner ALTER. To
    // exercise that branch we hand-craft an archived_memories
    // table WITHOUT the metadata column, then stamp version=3
    // (post-v3 embedding column, pre-v4) so v4's CREATE TABLE
    // IF NOT EXISTS no-ops (table exists, no inner ADD), and
    // v7's `has_archive_metadata` returns FALSE → ALTER fires.
    let conn = open_in_memory_db().expect("in-memory db");
    conn.execute_batch(LEGACY_V1_SCHEMA)
        .expect("apply legacy v1 schema");
    // Pre-create archived_memories at pre-v7 shape (no metadata).
    conn.execute_batch(
        "CREATE TABLE archived_memories (
            id               TEXT PRIMARY KEY,
            tier             TEXT NOT NULL,
            namespace        TEXT NOT NULL,
            title            TEXT NOT NULL,
            content          TEXT NOT NULL,
            tags             TEXT NOT NULL,
            priority         INTEGER NOT NULL,
            confidence       REAL NOT NULL,
            source           TEXT NOT NULL,
            access_count     INTEGER NOT NULL,
            created_at       TEXT NOT NULL,
            updated_at       TEXT NOT NULL,
            last_accessed_at TEXT,
            expires_at       TEXT,
            archived_at      TEXT NOT NULL,
            archive_reason   TEXT NOT NULL DEFAULT 'ttl_expired'
        );",
    )
    .unwrap();
    // Walk from v0 so v2 (confidence/source) and v3 (embedding)
    // both fire on `memories`. archived_memories already exists,
    // so v4's CREATE IF NOT EXISTS no-ops. v7's has_archive_metadata
    // returns FALSE → ALTER fires (inner branch coverage).
    super::migrate(&conn).expect("migrate v0->v29 with stale archived_memories shape");
    // The v7 inner ALTER must have run: metadata column now present.
    assert!(column_exists(&conn, "archived_memories", "metadata"));
    // And the final state is at CURRENT_SCHEMA_VERSION.
    assert_eq!(current_version(&conn), CURRENT_SCHEMA_VERSION);
}

#[test]
fn historical_replay_v18_alters_pre_existing_archived_memories_without_embedding() {
    // Same trick for v18: archived_memories needs original_tier /
    // embedding / embedding_dim / original_expires_at added. The
    // v4 CREATE ships none of those columns (v18 added them) so
    // a pure replay DOES hit these. But the v4 CREATE in code
    // does not include them, so this test mirrors the existing
    // historical_replay_from_v1 path and pins the per-column
    // ALTER branches.
    let conn = replay_from_v1();
    assert!(column_exists(&conn, "archived_memories", "embedding"));
    assert!(column_exists(&conn, "archived_memories", "embedding_dim"));
    assert!(column_exists(&conn, "archived_memories", "original_tier"));
    assert!(column_exists(
        &conn,
        "archived_memories",
        "original_expires_at"
    ));
}

#[test]
fn historical_replay_v9_alters_pending_actions_missing_approvals() {
    // v9 adds `approvals` to pending_actions only when absent.
    // v8 creates pending_actions WITHOUT approvals (v9 adds it).
    // A pure v1->v29 replay covers the FALSE branch (which fires
    // the ALTER). This test pins the TRUE branch: stamp at v=0,
    // pre-create pending_actions WITH approvals so v8's CREATE
    // IF NOT EXISTS no-ops, then v9's has_approvals returns
    // TRUE → ALTER does NOT fire. The end state is identical.
    let conn = open_in_memory_db().expect("in-memory db");
    conn.execute_batch(LEGACY_V1_SCHEMA)
        .expect("apply legacy v1 schema");
    // Pre-create pending_actions with approvals already present.
    conn.execute_batch(
        "CREATE TABLE pending_actions (
            id            TEXT PRIMARY KEY,
            action_type   TEXT NOT NULL,
            memory_id     TEXT,
            namespace     TEXT NOT NULL,
            payload       TEXT NOT NULL DEFAULT '{}',
            requested_by  TEXT NOT NULL,
            requested_at  TEXT NOT NULL,
            status        TEXT NOT NULL DEFAULT 'pending',
            decided_by    TEXT,
            decided_at    TEXT,
            approvals     TEXT NOT NULL DEFAULT '[]'
        );",
    )
    .unwrap();
    // Walk from v0 so all earlier migrations run normally; v8's
    // CREATE IF NOT EXISTS no-ops (table exists); v9's
    // has_approvals returns TRUE → inner ALTER skipped.
    super::migrate(&conn).expect("migrate v0->v29 with pre-existing approvals");
    assert!(column_exists(&conn, "pending_actions", "approvals"));
    assert_eq!(current_version(&conn), CURRENT_SCHEMA_VERSION);
}

#[test]
fn migrate_rollback_path_on_failed_arm_propagates_error() {
    // Force an arm to fail mid-transaction by pre-creating a
    // conflicting table that one of the file-based migrations
    // tries to redefine without IF NOT EXISTS. The v20
    // (audit_log) migration's CREATE TABLE IF NOT EXISTS won't
    // fail, but if we drop the schema_version table BEFORE
    // migrate runs the initial probe survives (returns 0 via
    // unwrap_or) but the final INSERT will fail because there is
    // no table. This pins the err-arm of `result` -> ROLLBACK.
    //
    // We instead inject failure by stamping a pre-v1 version and
    // dropping schema_version mid-stream. Cleaner approach: drop
    // schema_version table before migrate so the final INSERT
    // hits a "no such table" — the wrapped result captures it
    // and the function ROLLBACKs the transaction.
    let conn = open_in_memory_db().expect("in-memory db");
    conn.execute_batch(SCHEMA).unwrap();
    // Stamp at version=28 so the v29 arm fires.
    conn.execute("DELETE FROM schema_version", []).unwrap();
    conn.execute("INSERT INTO schema_version VALUES (28)", [])
        .unwrap();
    // Drop a table the v29 path needs (memories itself). The
    // v29 ALTER will then fail and the error path triggers
    // ROLLBACK.
    // Best alternative: drop schema_version. Then the final
    // `DELETE FROM schema_version` errors. We must keep memories
    // intact for v29's ALTER probe to run, so use the
    // schema_version drop here.
    conn.execute("DROP TABLE schema_version", []).unwrap();
    // The initial probe also queries schema_version, so this
    // produces an error before EXCLUSIVE begins. Without a
    // schema_version table, `MAX(version)` query fails and
    // unwrap_or returns 0 — migrate enters the loop, but the
    // final INSERT to schema_version fails. The wrapped result
    // is Err -> ROLLBACK runs. We pin that the function returns
    // Err.
    let res = super::migrate(&conn);
    assert!(
        res.is_err(),
        "migrate must propagate err when terminal INSERT fails"
    );
}

#[test]
fn v98_aliases_live_and_archived_legacy_messages_3401() {
    // #3517 — this test asserts an EXPLICIT-caller path, but the handler
    // resolves the caller from `AI_MEMORY_AGENT_ID` FIRST. A sibling test
    // installing a principal concurrently silently overrides the caller
    // passed here (`subscription_dlq_list_cross_tenant_refused_1118`
    // reproduced at 4/10 under `--test-threads=4`). Pin the unset posture
    // this test depends on — the #1874 fixture exists for exactly this.
    let _envg = crate::identity::agent_id_env_unset_guard();
    let conn = fresh_db_via_migrate();
    for (id, namespace) in [
        ("legacy-live", "_messages/ai:bob"),
        ("ordinary-live", "project/notes"),
        ("legacy-archive", "_messages/ai:carol"),
    ] {
        conn.execute(
            "INSERT INTO memories
             (id, tier, namespace, title, content, tags, priority, confidence,
              source, access_count, created_at, updated_at, metadata)
             VALUES (?1, 'short', ?2, ?1, 'payload', '[]', 5, 1.0,
                     'test', 0, '2026-09-02T00:00:00Z',
                     '2026-09-02T00:00:00Z', '{}')",
            params![id, namespace],
        )
        .unwrap();
    }
    crate::storage::archive_memory(&conn, "legacy-archive", Some("test")).unwrap();

    let snapshot = |table: &str| {
        let mut statement = conn
            .prepare(&format!("SELECT * FROM {table} ORDER BY id"))
            .unwrap();
        let columns = statement.column_count();
        statement
            .query_map([], |row| {
                (0..columns)
                    .map(|column| row.get::<_, rusqlite::types::Value>(column))
                    .collect::<rusqlite::Result<Vec<_>>>()
            })
            .unwrap()
            .collect::<rusqlite::Result<Vec<_>>>()
            .unwrap()
    };
    let live_before = snapshot("memories");
    let archived_before = snapshot("archived_memories");
    conn.execute("DELETE FROM schema_version", []).unwrap();
    conn.execute("INSERT INTO schema_version (version) VALUES (97)", [])
        .unwrap();
    migrate_v98(&conn).unwrap();

    migrate_v98(&conn).unwrap();
    assert_eq!(snapshot("memories"), live_before);
    assert_eq!(snapshot("archived_memories"), archived_before);
    let aliases: i64 = conn
        .query_row("SELECT COUNT(*) FROM inbox_namespace_aliases", [], |r| {
            r.get(0)
        })
        .unwrap();
    assert_eq!(aliases, 1);
    let inbox = crate::mcp::handle_inbox(
        &conn,
        &serde_json::json!({"agent_id": "ai:bob"}),
        None,
        Some("ai:bob"),
    )
    .unwrap();
    assert_eq!(inbox["messages"][0]["id"], "legacy-live");
    assert_eq!(inbox["messages"][0]["namespace"], "_inbox/ai:bob");
    let archives = crate::storage::list_archived(&conn, Some("_inbox/ai:carol"), 10, 0).unwrap();
    assert_eq!(archives[0]["id"], "legacy-archive");
    // v99 (#3655) moved the tip: this test exercises the v98 rung, whose
    // stamp is the literal 98 (the ladder continues to the tip on open).
    assert_eq!(current_version(&conn), 98);
}
