// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! SQLite migration rungs v64..v87 (including v74..v80 const-gated rungs).

use anyhow::Result;
use rusqlite::Connection;

use super::backup_and_backfill::{
    backfill_memory_cids, normalize_expiry_rows, normalize_valid_time_rows,
};
use super::sql_consts::{
    MIGRATION_V65_SQLITE, MIGRATION_V66_SQLITE, MIGRATION_V72_SQLITE, MIGRATION_V73_SQLITE,
    MIGRATION_V74_SQLITE, MIGRATION_V75_SQLITE, MIGRATION_V76_SQLITE, MIGRATION_V77_SQLITE,
    MIGRATION_V78_SQLITE, MIGRATION_V79_SQLITE, MIGRATION_V80_SQLITE, MIGRATION_V81_SQLITE,
    MIGRATION_V82_SQLITE, MIGRATION_V83_SQLITE, MIGRATION_V90_SQLITE,
};
use super::{PRAGMA_TABLE_INFO_ARCHIVED_MEMORIES, TRACE_TARGET};
use crate::models::field_names;

pub(super) fn apply_v64(conn: &Connection) -> Result<()> {
    // v0.8.0 Pillar 2 (#1709) — typed-cognition `lifecycle_state`
    // column on `memories` (and the `archived_memories` mirror so
    // archive → restore is lossless for the full v0.8.0 shape).
    // Additive `TEXT NOT NULL DEFAULT 'open'`; SQLite has no
    // `ADD COLUMN IF NOT EXISTS`, so each ALTER is gated by a
    // column-existence probe (the reflection_depth / memory_kind
    // precedent) — fully idempotent + replay-safe.
    let has_lifecycle_state = conn
        .prepare("SELECT lifecycle_state FROM memories LIMIT 0")
        .is_ok();
    if !has_lifecycle_state {
        conn.execute(
            "ALTER TABLE memories ADD COLUMN lifecycle_state TEXT NOT NULL DEFAULT 'open'",
            [],
        )?;
    }
    // archived_memories mirror — nullable so already-archived
    // legacy rows stay valid (the v49 lossless-archive precedent).
    // Defensive: skip when the table doesn't exist (test fixtures
    // that stamp a version past v4 without applying the v4 CREATE).
    let archived_cols: std::collections::HashSet<String> = conn
        .prepare(PRAGMA_TABLE_INFO_ARCHIVED_MEMORIES)?
        .query_map([], |r| r.get::<_, String>(1))?
        .collect::<rusqlite::Result<_>>()?;
    if archived_cols.is_empty() {
        tracing::debug!(
            target: TRACE_TARGET,
            "v64: archived_memories table does not exist (test fixture or \
             deployment-without-archive); skipping lifecycle_state mirror"
        );
    } else if !archived_cols.contains(field_names::LIFECYCLE_STATE) {
        conn.execute(
            "ALTER TABLE archived_memories ADD COLUMN lifecycle_state TEXT",
            [],
        )?;
    }
    Ok(())
}

pub(super) fn apply_v65(conn: &Connection) -> Result<()> {
    // v0.8.0 #1709 — restore the memory_links (attest_level,
    // signature) atomicity triggers dropped by the v63 (0053)
    // full-table-rebuild. Idempotent (DROP IF EXISTS + CREATE);
    // bodies byte-identical to migration 0037. Closes the
    // #810/#813 phantom-signed regression. Postgres unaffected —
    // its #902 signature CHECK survived the in-place relation swap,
    // so the postgres v65 arm is a version-stamp no-op.
    conn.execute_batch(MIGRATION_V65_SQLITE)?;
    Ok(())
}

pub(super) fn apply_v66(conn: &Connection) -> Result<()> {
    // v66 = v0.8.0 §22 PE-5 (#697) — extend the
    // governance_rules.severity CHECK (refuse/warn/log →
    // +escalate) for the Decision::Escalate verdict primitive.
    // Full-table rebuild (SQLite cannot ALTER a CHECK in
    // place): create governance_rules_new with the widened
    // CHECK + the same 11-column set, INSERT..SELECT every row
    // explicitly (preserving the signed-rule signature +
    // attest_level columns), DROP the old table, RENAME, then
    // recreate BOTH indexes (idx_governance_rules_kind_enabled
    // + idx_governance_rules_namespace). governance_rules has
    // no triggers. Postgres ships no governance_rules table so
    // its v66 arm is a version-stamp no-op.
    //
    // Guarded on table existence: `governance_rules` is
    // migration-only (NOT in the bootstrap SCHEMA const), so a
    // DB stamped past v30 that never actually ran the v30
    // CREATE (e.g. a test seeded from SCHEMA then version-
    // stamped, or a legacy snapshot) has no table to rebuild.
    // The v30 arm creates it for every real upgrade / fresh-DB
    // path before this arm runs; if it is genuinely absent the
    // rebuild is correctly a no-op (no rows, hence no
    // `escalate` value, to admit).
    let has_governance_rules = conn
        .prepare("SELECT 1 FROM governance_rules LIMIT 0")
        .is_ok();
    if has_governance_rules {
        conn.execute_batch(MIGRATION_V66_SQLITE)?;
    }
    Ok(())
}

pub(super) fn apply_v67(conn: &Connection) -> Result<()> {
    // v67 = #1720 A1 (v0.8.0 Workstream-A) — index
    // `metadata.target_agent_id` for the A2 owner-keyed `private`
    // visibility clause (`agent_id_idx = ?caller OR
    // target_agent_id_idx = ?caller`). Mirrors the v14
    // `agent_id_idx` arm exactly: a probe-then-add VIRTUAL
    // generated column plus a conventional B-tree index.
    //
    // The expression is guarded by `json_valid(metadata)` so rows
    // with legacy / corrupt metadata stay writable (SQLite
    // evaluates generated-column expressions on every write that
    // touches the source column, and an uncaught `json_extract`
    // failure would turn every corrupt-row write into a
    // constraint error). NULL on rows whose metadata omits
    // `target_agent_id` (non-inbox / non-share rows).
    //
    // ADD COLUMN of a VIRTUAL generated column is IN-PLACE — it
    // spends no row bytes and does NOT rebuild the table, so the
    // `memories` CHECK triggers + every existing index survive.
    // This unit ONLY adds the column + index; the
    // visibility-predicate change itself is A2 (separate).
    let has_target_agent_id_idx: bool = conn
        .prepare("SELECT target_agent_id_idx FROM memories LIMIT 0")
        .is_ok();
    if !has_target_agent_id_idx {
        conn.execute(
            "ALTER TABLE memories ADD COLUMN target_agent_id_idx TEXT \
                 GENERATED ALWAYS AS (\
                     CASE WHEN json_valid(metadata) \
                     THEN json_extract(metadata, '$.target_agent_id') \
                     ELSE NULL END\
                 ) VIRTUAL",
            [],
        )?;
    }
    conn.execute(
        "CREATE INDEX IF NOT EXISTS idx_memories_target_agent_id \
             ON memories(target_agent_id_idx)",
        [],
    )?;
    Ok(())
}

pub(super) fn apply_v68(conn: &Connection) -> Result<()> {
    // v68 = #228 / #1728 (v0.8.0 encryption wire-up, Commit A) —
    // mirror the `encrypted_envelope` column onto
    // `archived_memories` so archiving an encrypted memory
    // (in_place_edit / supersede / GC) carries the ciphertext
    // envelope into the archive and archive → restore round-trips
    // it losslessly (the v49 lossless-archive precedent). Without
    // this, an archived encrypted row would retain only the
    // `content` placeholder and the ciphertext would be
    // permanently unrecoverable. Additive + nullable; this lands
    // BEFORE encryption is wired into the write paths (Commit B),
    // so in steady state today every value is NULL. Postgres
    // mirrors via `migrate_v68`. Guarded on table existence
    // (a test fixture may stamp a version without the v4 CREATE).
    let archived_cols: std::collections::HashSet<String> = conn
        .prepare(PRAGMA_TABLE_INFO_ARCHIVED_MEMORIES)?
        .query_map([], |r| r.get::<_, String>(1))?
        .collect::<rusqlite::Result<_>>()?;
    if archived_cols.is_empty() {
        tracing::debug!(
            target: TRACE_TARGET,
            "v68: archived_memories table absent (test fixture / archive-less \
             deployment); skipping encrypted_envelope mirror"
        );
    } else if !archived_cols.contains(field_names::ENCRYPTED_ENVELOPE) {
        conn.execute(
            "ALTER TABLE archived_memories ADD COLUMN encrypted_envelope BLOB",
            [],
        )?;
    }
    Ok(())
}

pub(super) fn apply_v70(conn: &Connection) -> Result<()> {
    // v70 = #1771 (v0.8.0, 5-agent vote 4d3ea1c5) — `archived_memory_links`
    // edge-preservation snapshot table. archive-then-delete copies only
    // the memory ROW into `archived_memories`; the same-tx cascade
    // `DELETE FROM memories` reaps the row's `memory_links`
    // (FK `ON DELETE CASCADE`), so a `restore_archived` brought the row
    // back with an EMPTY edge graph. This table is the snapshot
    // destination: the explicit/recovery-expected delete paths (`forget`,
    // `forget_for_caller`, `archive_memory_no_tx`) copy the memory's
    // edges here BEFORE the DELETE, and `restore_archived` /
    // `restore_archived_for_caller` re-insert the preserved edges whose
    // both endpoints still exist.
    //
    // PURE ADDITIVE `CREATE TABLE IF NOT EXISTS` — NO full-table rebuild.
    // (A rebuild silently drops every trigger — the project's hard lesson,
    // v63→v65.) Mirrors `memory_links` columns but carries NO
    // `REFERENCES memories(id)` FK (it is an archive table, like
    // `archived_memories` itself) plus an `archived_at` stamp. Also added
    // inline to the bootstrap `SCHEMA` const so fresh DBs have it.
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS archived_memory_links (
                source_id    TEXT NOT NULL,
                target_id    TEXT NOT NULL,
                relation     TEXT NOT NULL DEFAULT 'related_to',
                created_at   TEXT NOT NULL,
                valid_from   TEXT,
                valid_until  TEXT,
                observed_by  TEXT,
                signature    BLOB,
                attest_level TEXT,
                archived_at  TEXT NOT NULL,
                source_cid   TEXT,
                target_cid   TEXT,
                PRIMARY KEY (source_id, target_id, relation)
            );
            CREATE INDEX IF NOT EXISTS idx_archived_memory_links_source
                ON archived_memory_links(source_id);
            CREATE INDEX IF NOT EXISTS idx_archived_memory_links_target
                ON archived_memory_links(target_id);",
    )?;
    Ok(())
}

pub(super) fn apply_v71(conn: &Connection) -> Result<()> {
    // v71 = #1821 / W2.3 / gap G30 (5-agent vote 4d3ea1c5) — the signed
    // FORGET-tombstone table. A `forget` emits an owner-signed tombstone
    // here; the federation RECEIVE funnel checks it BEFORE accepting an
    // inbound write so a peer that still holds a forgotten row cannot
    // resurrect it via LWW `insert_if_newer`. PURE ADDITIVE
    // `CREATE TABLE IF NOT EXISTS` — NO full-table rebuild (no
    // trigger-drop, the v63→v65 lesson). Carries NO content/payload — a
    // content fingerprint would itself re-leak the erased row, so the
    // signed surface is strictly identity + time. Also inline in the
    // bootstrap `SCHEMA` const so fresh DBs have it.
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS forget_tombstones (
                memory_id    TEXT PRIMARY KEY,
                namespace    TEXT NOT NULL,
                forgotten_at TEXT NOT NULL,
                agent_id     TEXT,
                signature    BLOB
            );
            CREATE INDEX IF NOT EXISTS idx_forget_tombstones_namespace
                ON forget_tombstones(namespace);",
    )?;
    Ok(())
}

pub(super) fn apply_v72(conn: &Connection) -> Result<()> {
    // v72 = #1823 / v0.9.0 G6 (append-only spine, step 1) — the
    // signed identity-only `memory_revisions` revision ledger. The
    // (step 2+) append-only write paths route one signed leaf here
    // per supersede / tombstone / forget / archive / expire / evict
    // / consolidate transition via `append_revision_leaf`. PURE
    // ADDITIVE `CREATE TABLE IF NOT EXISTS` — NO full-table rebuild
    // (no trigger-drop, the v63 -> v65 lesson). Carries NO content
    // (a content fingerprint would re-leak an erased row), so the
    // signed surface is strictly identity + time. `prev_hash` +
    // `sequence` mirror `signed_events` for a verifiable hash chain.
    // Also inline in the bootstrap `SCHEMA` const so fresh DBs have
    // it. Postgres mirrors via `migrate_v72`.
    conn.execute_batch(MIGRATION_V72_SQLITE)?;
    Ok(())
}

pub(super) fn apply_v73(conn: &Connection) -> Result<()> {
    // v73 = #1822 / v0.9.0 G5a (audit cause-binding) — add the
    // additive nullable `signed_events.cause_hash` column. The
    // ALTER lives in the SQL file (Rust-guarded because SQLite
    // lacks `ADD COLUMN IF NOT EXISTS`); the column-existence
    // probe keeps the step idempotent against a partially-
    // stamped DB. Gate on the `signed_events` table existing
    // (same reasoning as the v34 chain step — some fixtures
    // stamp a high schema_version without ever creating the
    // table). NO backfill: pre-v73 rows keep `cause_hash NULL`,
    // which contributes zero canonical bytes so their chain
    // links verify unchanged. Fresh installs already carry the
    // column from the CREATE TABLE, so the probe skips the ALTER.
    let signed_events_exists: bool = conn
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM sqlite_master \
                 WHERE type = 'table' AND name = 'signed_events')",
            [],
            |r| r.get(0),
        )
        .unwrap_or(false);
    if signed_events_exists {
        let has_cause_hash = conn
            .prepare("SELECT cause_hash FROM signed_events LIMIT 0")
            .is_ok();
        if !has_cause_hash {
            conn.execute_batch(MIGRATION_V73_SQLITE)?;
        }
    }
    Ok(())
}

pub(super) fn apply_const_arm_1(conn: &Connection) -> Result<()> {
    // v74 = #1825 / v0.9.0 G8 (additive BLAKE3 content-id) — add
    // the `memories.cid` (TEXT) + `memories.cid_genesis` (BLOB)
    // columns + `idx_memories_cid`. SQLite lacks `ADD COLUMN IF
    // NOT EXISTS` and adds one column per ALTER, so the DDL lives
    // in the SQL file behind a column-existence probe (the v73
    // pattern) — fresh installs already carry the columns from
    // the CREATE TABLE, so the probe skips the ALTER. Then
    // backfill `cid` for legacy genesis rows in the SAME
    // transaction (the v54 in-code-backfill precedent): the
    // unconditional version stamp below runs only AFTER the sweep,
    // so a crash mid-backfill rolls the whole step back and re-runs
    // cleanly.
    let has_cid = conn.prepare("SELECT cid FROM memories LIMIT 0").is_ok();
    if !has_cid {
        conn.execute_batch(MIGRATION_V74_SQLITE)?;
    } else {
        // #1861 — fresh install: the columns came inline from the
        // bootstrap SCHEMA, which (post-#1861) deliberately does
        // NOT carry the index (an inline index would crash a
        // LEGACY open — the bootstrap replays before this ladder,
        // when the `cid` column is still absent; the v75 arm
        // below established the pattern). Create it here;
        // idempotent by name.
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_memories_cid ON memories(cid)",
            [],
        )?;
    }
    backfill_memory_cids(conn)?;
    Ok(())
}

pub(super) fn apply_const_arm_2(conn: &Connection) -> Result<()> {
    // v75 = #1859 / v0.9.0 G13-mem (lineage-DAG) — add the
    // `memory_links.source_cid` + `.target_cid` (TEXT) columns +
    // `idx_memory_links_target_cid`. COND 3 (#1859): the columns are
    // ALSO mirrored byte-identically into the bootstrap SCHEMA const
    // (the `CREATE TABLE memory_links`), so a FRESH install already
    // carries them — running the ALTER unconditionally would crash
    // that fresh install with `duplicate column name`. Guard the
    // ALTER behind the v73/v74 column-existence probe: a fresh DB
    // (columns present from SCHEMA) skips it; a legacy upgrade DB
    // (columns absent) runs it exactly once. No backfill — legacy
    // edges keep NULL cids and the query layer LEFT JOINs
    // `memories.cid` as a fallback.
    let has_source_cid = conn
        .prepare("SELECT source_cid FROM memory_links LIMIT 0")
        .is_ok();
    if !has_source_cid {
        conn.execute_batch(MIGRATION_V75_SQLITE)?;
    } else {
        // Fresh install: the columns came inline from the bootstrap
        // SCHEMA, which deliberately does NOT carry the index (an
        // inline index would crash a LEGACY open — the bootstrap
        // replays before this ladder, when the column is still
        // absent). Create it here; idempotent by name.
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_memory_links_target_cid \
                 ON memory_links(target_cid)",
            [],
        )?;
    }
    Ok(())
}

pub(super) fn apply_const_arm_3(conn: &Connection) -> Result<()> {
    // v76 = #1828 / v0.9.0 G13 (identity lineage) — create the
    // `agent_lineage` succession-record table. Pure additive
    // CREATE TABLE IF NOT EXISTS: no probe needed (a fresh
    // install already carries it inline from the bootstrap
    // SCHEMA and the re-run is a no-op — the v72
    // memory_revisions precedent). No index arm: the composite
    // PRIMARY KEY (agent_id, epoch) is both the C5
    // anti-equivocation constraint and the covering index for
    // the epoch-ordered `read_lineage` scan.
    conn.execute_batch(MIGRATION_V76_SQLITE)?;
    Ok(())
}

pub(super) fn apply_const_arm_4(conn: &Connection) -> Result<()> {
    // v77 = #1869 / v0.9.0 P0-1 (recall purity) — `folded`
    // fold-state column + backfill + partial unfolded index on
    // `recall_observations`. Probe the column first (SQLite has
    // no ADD COLUMN IF NOT EXISTS — the v75 precedent) and the
    // table first (synthetic fixtures may stamp a version
    // without the 0038 table-create — the v58 precedent). The
    // backfill inside the migration file marks every
    // pre-existing row `folded = 1` (already sync-touched at
    // recall time; folding would double-count) and MUST only
    // run when the column was just added, which the probe
    // guarantees.
    let cols: std::collections::HashSet<String> = conn
        .prepare("PRAGMA table_info(recall_observations)")?
        .query_map([], |r| r.get::<_, String>(1))?
        .collect::<rusqlite::Result<_>>()?;
    if cols.is_empty() {
        tracing::debug!(
            target: TRACE_TARGET,
            "v77: recall_observations table absent (test fixture); \
             skipping folded column"
        );
    } else if cols.contains("folded") {
        // Column already present (idempotent re-entry) — the
        // partial index is ladder-owned; ensure it by name.
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_recall_observations_unfolded \
                 ON recall_observations(memory_id) WHERE folded = 0",
            [],
        )?;
    } else {
        conn.execute_batch(MIGRATION_V77_SQLITE)?;
    }
    Ok(())
}

pub(super) fn apply_const_arm_5(conn: &Connection) -> Result<()> {
    // v78 = #1870 / v0.9.0 §25.3 S1 (D3-012) — model attestation
    // substrate. Pure additive CREATE TABLE IF NOT EXISTS (its
    // own idempotence probe — the v76 precedent): a fresh install
    // already carries the TABLE inline from the bootstrap SCHEMA
    // and the re-run is a no-op. Then re-assert the ladder-owned
    // family index unconditionally (covers both fresh-install and
    // legacy-open paths — the v74/v77 arm shape; the #1861 lesson
    // that a bootstrap-INLINE index crashes legacy opens).
    conn.execute_batch(MIGRATION_V78_SQLITE)?;
    conn.execute(
        "CREATE INDEX IF NOT EXISTS idx_model_attestations_family \
             ON model_attestations(model_family, agent_id)",
        [],
    )?;
    Ok(())
}

pub(super) fn apply_const_arm_6(conn: &Connection) -> Result<()> {
    // v79 = #1942/#1941/#1945/#1834 (v1.0.0 crypto-core stage 2) —
    // coordinated additive migration. (a) The three additive
    // nullable `memories` columns (`kind_provenance` +
    // `valid_from` + `valid_until`) live in the SQL file behind a
    // column-existence probe (SQLite has no `ADD COLUMN IF NOT
    // EXISTS`; the v74/v75 pattern) — a fresh install already
    // carries them from the bootstrap `SCHEMA` CREATE TABLE, so
    // the probe skips the ALTERs; a legacy upgrade DB (columns
    // absent) runs them exactly once. The file also carries the
    // idempotent `agent_subkey_certs` CREATE TABLE IF NOT EXISTS.
    // (b) The lookup index is LADDER-OWNED — re-asserted here
    // unconditionally (covers both the fresh-install path, where
    // the bootstrap SCHEMA carries the TABLE but NOT the index per
    // the #1861 lesson, and the legacy-upgrade path). No
    // full-table rebuild anywhere → no trigger recreation (the
    // v63/v65 lesson does not arise).
    let has_kind_provenance = conn
        .prepare("SELECT kind_provenance FROM memories LIMIT 0")
        .is_ok();
    if !has_kind_provenance {
        conn.execute_batch(MIGRATION_V79_SQLITE)?;
    }
    conn.execute(
        "CREATE INDEX IF NOT EXISTS idx_agent_subkey_certs_instance \
             ON agent_subkey_certs(instance_key_id)",
        [],
    )?;
    Ok(())
}

pub(super) fn apply_const_arm_7(conn: &Connection) -> Result<()> {
    // v80 = #1949 (v1.0.0 R13) — custody-class + signed revocation
    // on the identity-lineage chain. Widen the `agent_lineage`
    // reason CHECK to admit 'revocation' + add the two additive
    // columns (`custody_class`, `suspected_compromise_from_seq`).
    // A CHECK change is only expressible via a table rebuild in
    // SQLite; the migration file does the guarded 4-step rebuild.
    // The v63/v65 trigger-drop hazard does NOT arise —
    // `agent_lineage` has no triggers and no secondary indexes
    // (the composite PK is recreated by the new table def). Probe
    // the `custody_class` column (SQLite has no ADD COLUMN IF NOT
    // EXISTS + we cannot re-run the DROP/RENAME) AND the table's
    // presence (synthetic fixtures may stamp a version without the
    // v76 table — the v58/v77 precedent).
    let lineage_cols: std::collections::HashSet<String> = conn
        .prepare("PRAGMA table_info(agent_lineage)")?
        .query_map([], |r| r.get::<_, String>(1))?
        .collect::<rusqlite::Result<_>>()?;
    if lineage_cols.is_empty() {
        tracing::debug!(
            target: TRACE_TARGET,
            "v80: agent_lineage table absent (test fixture); skipping \
             custody/revocation rebuild"
        );
    } else if !lineage_cols.contains("custody_class") {
        conn.execute_batch(MIGRATION_V80_SQLITE)?;
    }
    Ok(())
}

pub(super) fn apply_v81(conn: &Connection) -> Result<()> {
    // v81 (#1831 G17) — additive recovery-quorum columns on
    // `agent_lineage`. Pure ALTER ADD COLUMN (no CHECK change / no
    // rebuild). Probe `guardian_set_id` (SQLite has no ADD COLUMN IF
    // NOT EXISTS) AND the table's presence (a synthetic fixture may
    // stamp a version without the v76 table — the v58/v77/v80
    // precedent).
    let lineage_cols: std::collections::HashSet<String> = conn
        .prepare("PRAGMA table_info(agent_lineage)")?
        .query_map([], |r| r.get::<_, String>(1))?
        .collect::<rusqlite::Result<_>>()?;
    if lineage_cols.is_empty() {
        tracing::debug!(
            target: TRACE_TARGET,
            "v81: agent_lineage table absent (test fixture); skipping \
             recovery-quorum column add"
        );
    } else if !lineage_cols.contains("guardian_set_id") {
        conn.execute_batch(MIGRATION_V81_SQLITE)?;
    }
    Ok(())
}

pub(super) fn apply_v82(conn: &Connection) -> Result<()> {
    // v82 (#2024, v1.0.0) — operator-authorized skill retire/unretire
    // lifecycle. Additive nullable `skills` columns (`retired_at`,
    // `retired_by`, `retire_reason`). Probe `retired_at` (SQLite has
    // no ADD COLUMN IF NOT EXISTS) AND the table's presence (a
    // synthetic fixture may stamp a version without the v32 `skills`
    // table — the v58/v77/v80/v81 precedent). Pure ALTER ADD COLUMN,
    // no rebuild → no trigger drop (the v63/v65 lesson does not
    // arise; `skills` carries no triggers).
    let skill_cols: std::collections::HashSet<String> = conn
        .prepare("PRAGMA table_info(skills)")?
        .query_map([], |r| r.get::<_, String>(1))?
        .collect::<rusqlite::Result<_>>()?;
    if skill_cols.is_empty() {
        tracing::debug!(
            target: TRACE_TARGET,
            "v82: skills table absent (test fixture); skipping \
             retire-column add"
        );
    } else if !skill_cols.contains("retired_at") {
        conn.execute_batch(MIGRATION_V82_SQLITE)?;
    }
    Ok(())
}

pub(super) fn apply_v83(conn: &Connection) -> Result<()> {
    // v83 (#2044, v1.0.0) — per-agent api-key principal binding (H1
    // IDOR + M1 admin spoof). Additive `CREATE TABLE IF NOT EXISTS
    // agent_api_keys` + index. Replay-safe (IF NOT EXISTS) and no
    // full-table rebuild → no trigger-drop hazard (the v63/v65 lesson
    // does not arise). A fresh install already ships the table via the
    // bootstrap SCHEMA; this arm covers upgrades.
    conn.execute_batch(MIGRATION_V83_SQLITE)?;
    Ok(())
}

pub(super) fn apply_v84(conn: &Connection) -> Result<()> {
    // v84 (#2167, v1.0.0) — embedding vector-space provenance. Adds the
    // per-row `embedding_space TEXT` column (NULL = legacy/unverified)
    // to `memories` AND `archived_memories` so recall can never score a
    // vector from a different embedding space (a same-dim model swap) —
    // worst case is DEGRADED recall (excluded until `reembed`
    // regenerates from the durable text), never WRONG recall.
    //
    // Independent column-existence probes per table (the v18
    // `embedding_dim` precedent — SQLite has no `ADD COLUMN IF NOT
    // EXISTS`); `archived_memories` is guarded by a table-presence probe
    // because a partial-schema fixture may stamp a version without it
    // (the v68/v80 precedent). Pure `ALTER TABLE ADD COLUMN`, no
    // full-table rebuild → no trigger-drop hazard (v63/v65 does not
    // arise). Canonical DDL: migrations/sqlite/0068_v84_embedding_space.sql.
    let has_memories_space = conn
        .prepare("SELECT embedding_space FROM memories LIMIT 0")
        .is_ok();
    if !has_memories_space {
        conn.execute("ALTER TABLE memories ADD COLUMN embedding_space TEXT", [])?;
    }
    let has_archive_table: bool = conn
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM sqlite_master \
                 WHERE type = 'table' AND name = 'archived_memories')",
            [],
            |r| r.get(0),
        )
        .unwrap_or(false);
    if has_archive_table {
        let has_archive_space = conn
            .prepare("SELECT embedding_space FROM archived_memories LIMIT 0")
            .is_ok();
        if !has_archive_space {
            conn.execute(
                "ALTER TABLE archived_memories ADD COLUMN embedding_space TEXT",
                [],
            )?;
        }
    }
    // Ladder-owned partial index (the #1861 lesson: an inline bootstrap
    // index on a column a legacy `memories` lacks crashes the open).
    conn.execute(
        "CREATE INDEX IF NOT EXISTS idx_memories_embedding_space \
             ON memories(embedding_space) WHERE embedding_space IS NOT NULL",
        [],
    )?;
    Ok(())
}

pub(super) fn apply_v85(conn: &Connection) -> Result<()> {
    // v85 (#2035, v1.0.0) — archive→restore lossless round-trip for the
    // #1834 claim-bitemporal VALID-time. LITERALIZED from the
    // const-phrased tip form when the v86 arm landed (#2265; the
    // #2218 convention — settled arms take a literal guard and enter
    // the monotonic lane, ONLY the current tip stays symbolic).
    // Behaviour-identical: any DB below 85 still runs it; a DB at
    // >= 85 already carries the columns (probe-guarded, idempotent).
    // #1834 claim-bitemporal VALID-time. Adds `valid_from` + `valid_until`
    // (RFC3339 TEXT) to `archived_memories` so a memory archived via GC
    // eviction (archive_on_gc), explicit `forget`, or the in_place_edit
    // supersede snapshot — and later restored — no longer DROPS the
    // claim-validity interval (both columns already live on `memories`
    // since v79). Additive, NO full-table rebuild → the v63/v65
    // trigger-drop hazard does not arise. Mirrors the v49/#1025
    // archive-column-parity precedent and the v84 embedding_space probe
    // shape (SQLite has no `ADD COLUMN IF NOT EXISTS`, so probe each
    // column; `archived_memories` is guarded by a table-presence probe
    // because a partial-schema fixture may stamp a version without it —
    // the v68/v80/v84 precedent). Canonical DDL:
    // migrations/sqlite/0069_v85_archived_valid_time.sql.
    let has_archive_table: bool = conn
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM sqlite_master \
                 WHERE type = 'table' AND name = 'archived_memories')",
            [],
            |r| r.get(0),
        )
        .unwrap_or(false);
    if has_archive_table {
        let has_valid_from = conn
            .prepare("SELECT valid_from FROM archived_memories LIMIT 0")
            .is_ok();
        if !has_valid_from {
            conn.execute(
                "ALTER TABLE archived_memories ADD COLUMN valid_from TEXT",
                [],
            )?;
        }
        let has_valid_until = conn
            .prepare("SELECT valid_until FROM archived_memories LIMIT 0")
            .is_ok();
        if !has_valid_until {
            conn.execute(
                "ALTER TABLE archived_memories ADD COLUMN valid_until TEXT",
                [],
            )?;
        }
    }
    Ok(())
}

pub(super) fn apply_v86(conn: &Connection) -> Result<()> {
    // v86 (#1834 pre-ship 3x7, v1.0.0) — LITERALIZED from the
    // const-phrased tip form when the v87 arm landed (#2333; the
    // #2218 convention — settled arms take a literal guard, ONLY the
    // current tip stays symbolic). Behaviour-identical: idempotent
    // normalization, any DB below 86 still runs it. — normalize legacy
    // claim-bitemporal VALID-time renderings on `memories` +
    // `archived_memories` to the ONE canonical fixed-UTC form
    // (`validate::canonicalize_valid_time`,
    // `YYYY-MM-DDTHH:MM:SS.ffffffZ`). Every #1834 predicate compares
    // these TEXT columns lexicographically, and RFC3339 admits many
    // renderings of the SAME instant (`Z` vs `+00:00`, variable
    // fractional digits, non-UTC offsets) that order WRONGLY as
    // bytes — silently violating the start-inclusive / end-exclusive
    // contract. The write funnels canonicalize from v86 on; this
    // one-time in-code arm (the v54 backfill precedent) heals rows
    // written before the fix. Instant-preserving (the parsed
    // timestamp is unchanged — only its rendering), idempotent (a
    // canonical value re-canonicalizes to itself), and fail-safe
    // (an unparseable value keeps its exact bytes — never destroy).
    // These columns are UNSIGNED metadata (NOT in the SignableWrite
    // v2 envelope, NOT in the cid genesis pre-image), so rewriting
    // the rendering breaks no signature. Doc twin:
    // migrations/sqlite/0070_v86_valid_time_canonicalize.sql.
    normalize_valid_time_rows(
        conn,
        "SELECT rowid, valid_from, valid_until FROM memories \
             WHERE valid_from IS NOT NULL OR valid_until IS NOT NULL",
        "UPDATE memories SET valid_from = ?1, valid_until = ?2 WHERE rowid = ?3",
    )?;
    let has_archive_table: bool = conn
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM sqlite_master \
                 WHERE type = 'table' AND name = 'archived_memories')",
            [],
            |r| r.get(0),
        )
        .unwrap_or(false);
    if has_archive_table {
        normalize_valid_time_rows(
            conn,
            "SELECT rowid, valid_from, valid_until FROM archived_memories \
                 WHERE valid_from IS NOT NULL OR valid_until IS NOT NULL",
            "UPDATE archived_memories SET valid_from = ?1, valid_until = ?2 \
                 WHERE rowid = ?3",
        )?;
    }
    Ok(())
}

pub(super) fn apply_v87(conn: &Connection) -> Result<()> {
    // v87 (#2333 FBL-03 + #2332 FBL-02, v1.0.0) — two coordinated
    // heals, both additive / instant-preserving, NO table rebuild:
    //
    //  (a) `archived_memories.kind_provenance` — the third v79
    //      (#1945) column finally mirrored onto the archive (its two
    //      v79 siblings valid_from/valid_until landed at v85/#2035;
    //      kind_provenance was skipped), closing the archive→restore
    //      drop of the SQL-queryable epistemic-provenance copy. The
    //      v49/#1025 + v85/#2035 archive-column-parity precedent;
    //      probe-guarded (SQLite has no `ADD COLUMN IF NOT EXISTS`),
    //      table-presence-guarded for partial-schema fixtures.
    //      Canonical DDL: migrations/sqlite/0071_v87_archived_kind_provenance.sql.
    //
    //  (b) one-time normalization of legacy `expires_at` (and the
    //      archive's `original_expires_at`) renderings to the v86
    //      canonical fixed-UTC form — the #2332 write funnels
    //      canonicalize from v87-adjacent code on, and every expiry
    //      predicate (GC reap, recall/list visibility, the #1596
    //      touch/fold MAX() floors) compares these TEXT columns
    //      lexicographically, so a pre-fix caller-supplied non-UTC
    //      offset rendering mis-ordered as bytes (premature reap /
    //      over-retention). Same contract as the v86 valid-time
    //      heal: instant-preserving, idempotent, fail-safe on
    //      unparseable values. Postgres needs no expiry heal
    //      (`expires_at` is TIMESTAMPTZ there).
    let has_archive_table: bool = conn
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM sqlite_master \
                 WHERE type = 'table' AND name = 'archived_memories')",
            [],
            |r| r.get(0),
        )
        .unwrap_or(false);
    if has_archive_table {
        let has_kind_provenance = conn
            .prepare("SELECT kind_provenance FROM archived_memories LIMIT 0")
            .is_ok();
        if !has_kind_provenance {
            conn.execute(
                "ALTER TABLE archived_memories ADD COLUMN kind_provenance TEXT",
                [],
            )?;
        }
    }
    normalize_expiry_rows(
        conn,
        "SELECT rowid, expires_at FROM memories WHERE expires_at IS NOT NULL",
        "UPDATE memories SET expires_at = ?1 WHERE rowid = ?2",
    )?;
    if has_archive_table {
        normalize_expiry_rows(
            conn,
            "SELECT rowid, expires_at FROM archived_memories \
                 WHERE expires_at IS NOT NULL",
            "UPDATE archived_memories SET expires_at = ?1 WHERE rowid = ?2",
        )?;
        let has_original_expires = conn
            .prepare("SELECT original_expires_at FROM archived_memories LIMIT 0")
            .is_ok();
        if has_original_expires {
            normalize_expiry_rows(
                conn,
                "SELECT rowid, original_expires_at FROM archived_memories \
                     WHERE original_expires_at IS NOT NULL",
                "UPDATE archived_memories SET original_expires_at = ?1 \
                     WHERE rowid = ?2",
            )?;
        }
    }
    Ok(())
}

pub(super) fn apply_v90(conn: &Connection) -> Result<()> {
    // v90 (#2385, v1.0.0) — ARCHIVE CID PARITY: mirror the v74
    // (#1825) genesis content-id pair (`cid` TEXT / `cid_genesis`
    // BLOB) onto `archived_memories`, closing the archive→restore
    // IDENTITY re-mint.
    //
    // Pre-v90 the archive mirror had no cid columns, so every archive
    // INSERT...SELECT dropped the address and both `restore_archived*`
    // paths recomputed it from six reconstructed inputs (agent_id /
    // namespace / title / memory_kind / created_at / decrypted
    // plaintext). A re-mint reproduces the original address ONLY if all
    // six are byte-identical at restore time — a rewritten
    // `metadata.agent_id`, or a decrypt failure whose `unwrap_or` falls
    // back to the ciphertext placeholder, silently re-addressed the
    // durable row and dangled every `memory_links.source_cid` /
    // `target_cid` mirror resolving to it. No write intent, no error:
    // the v74 genesis-identity contract violated in silence.
    //
    // Purely additive and probe-guarded (SQLite has no `ADD COLUMN IF
    // NOT EXISTS`), table-presence-guarded for partial-schema fixtures,
    // and idempotent — a second pass finds both columns and does
    // nothing. NO full-table rebuild, so every `memories` /
    // `memory_links` trigger survives (the v63/v65 lesson).
    //
    // The migration deliberately BACKFILLS NOTHING: a pre-v90 archived
    // row's genesis address cannot be proven from the archive alone, so
    // its columns stay NULL and the restore path keeps the legacy
    // re-mint fallback for exactly those rows. Inventing an address we
    // cannot prove would be the corruption this arm exists to stop.
    // Canonical DDL: migrations/sqlite/0074_v90_archived_cid.sql.
    debug_assert!(
        MIGRATION_V90_SQLITE.contains(crate::storage::TABLE_ARCHIVED_MEMORIES),
        "v90 doc twin must ship the archived_memories DDL"
    );
    let has_archive_table: bool = conn
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM sqlite_master \
                 WHERE type = 'table' AND name = 'archived_memories')",
            [],
            |r| r.get(0),
        )
        .unwrap_or(false);
    if has_archive_table {
        if conn
            .prepare("SELECT cid FROM archived_memories LIMIT 0")
            .is_err()
        {
            conn.execute("ALTER TABLE archived_memories ADD COLUMN cid TEXT", [])?;
        }
        if conn
            .prepare("SELECT cid_genesis FROM archived_memories LIMIT 0")
            .is_err()
        {
            conn.execute(
                "ALTER TABLE archived_memories ADD COLUMN cid_genesis BLOB",
                [],
            )?;
        }
    }
    Ok(())
}

// v88 (#2578, v1.0.0: composite list/archive ordering indexes on POSTGRES) is a
// SQLite NO-OP. SQLite has carried all three indexes since v56 (#1579 A2 + B6d)
// — `idx_memories_list_order`, `idx_memories_ns_list_order`,
// `idx_archived_ns_archived_at` (`migrations/sqlite/0047_v56_list_composite_indexes.sql`).
// Doc twin: migrations/sqlite/0072_v88_list_composite_indexes.sql.
//
// v89 (#2392, v1.0.0: fold `tags` into the POSTGRES stored generated `tsv`
// tsvector) is a SQLite NO-OP (`memories_fts` already indexes title+content+tags).
// Doc twin: migrations/sqlite/0073_v89_tsv_tags_noop.sql.
