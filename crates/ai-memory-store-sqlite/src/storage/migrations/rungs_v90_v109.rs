// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! SQLite migration rungs v90..v109.

use anyhow::Result;
use rusqlite::{Connection, OptionalExtension as _};

use super::sql_consts::{
    MIGRATION_V91_SQLITE, MIGRATION_V92_SQLITE, MIGRATION_V94_SQLITE, MIGRATION_V95_SQLITE,
    MIGRATION_V97_SQLITE, MIGRATION_V108_SQLITE, migrate_v98, migrate_v99, migrate_v103,
    migrate_v105, migrate_v106,
};

pub(super) fn apply_v91(conn: &Connection) -> Result<()> {
    // v91 (#3250, v1.0.0) — ARCHIVE-LINK CID PARITY: mirror the v75
    // (#1859) lineage-DAG `source_cid` / `target_cid` pair onto
    // `archived_memory_links`, closing the archive→restore DROP of
    // the pins. Probe-guarded (SQLite has no `ADD COLUMN IF NOT
    // EXISTS`), table-presence-guarded for partial-schema fixtures.
    // NO full-table rebuild (v63/v65 lesson). Pre-v91 snapshots keep
    // NULL and restore binds NULL — never invent a cid we cannot
    // prove. Canonical DDL:
    // migrations/sqlite/0075_v91_archived_memory_links_cid.sql.
    debug_assert!(
        MIGRATION_V91_SQLITE.contains(crate::storage::TABLE_ARCHIVED_MEMORY_LINKS),
        "v91 doc twin must ship the archived_memory_links DDL"
    );
    let has_archive_links: bool = conn
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM sqlite_master \
                 WHERE type = 'table' AND name = 'archived_memory_links')",
            [],
            |r| r.get(0),
        )
        .unwrap_or(false);
    if has_archive_links {
        if conn
            .prepare("SELECT source_cid FROM archived_memory_links LIMIT 0")
            .is_err()
        {
            conn.execute(
                "ALTER TABLE archived_memory_links ADD COLUMN source_cid TEXT",
                [],
            )?;
        }
        if conn
            .prepare("SELECT target_cid FROM archived_memory_links LIMIT 0")
            .is_err()
        {
            conn.execute(
                "ALTER TABLE archived_memory_links ADD COLUMN target_cid TEXT",
                [],
            )?;
        }
    }
    Ok(())
}

pub(super) fn apply_v92(conn: &Connection) -> Result<()> {
    // v92 (#2555, v1.0.0) — BOUND schema_version with the
    // `version <= MAX_SCHEMA_VERSION` upper CHECK so an unconstrained
    // fleet kill-switch write (`INSERT ... VALUES (2147483647)`) is
    // refused at the boundary. SQLite cannot ADD a column CHECK to an
    // existing table, so this is a full-table rebuild — safe and
    // lossless because `schema_version` is a standalone one-column
    // table with no indexes / triggers / views / foreign keys (the
    // v63/v65 trigger-recreation lesson does not arise). Applied ONLY
    // when the live table lacks the CHECK, so it is idempotent and a
    // no-op on a fresh database whose bootstrap SCHEMA already ships it.
    // A poisoned database (a stamp already ABOVE the ceiling) never
    // reaches here: the pre-bootstrap guard refuses it before `migrate`
    // runs, so the rebuild's `INSERT ... SELECT` copy only ever sees
    // in-bounds rows. Canonical DDL:
    // migrations/sqlite/0076_v92_schema_version_bound.sql.
    debug_assert!(
        MIGRATION_V92_SQLITE.contains("CHECK (version <= 100000)"),
        "v92 doc twin must ship the schema_version CHECK DDL"
    );
    let ddl: String = conn
        .query_row(
            "SELECT sql FROM sqlite_master \
                 WHERE type = 'table' AND name = 'schema_version'",
            [],
            |r| r.get(0),
        )
        .unwrap_or_default();
    if !ddl.contains("CHECK") {
        conn.execute_batch(MIGRATION_V92_SQLITE)?;
    }
    Ok(())
}

pub(super) fn apply_v93(conn: &Connection) -> Result<()> {
    // v93 (#3323, v1.0.0) — PER-LINEAGE + PER-NAMESPACE TOKEN/COST
    // ACCOUNTING. Adds the standalone advisory `token_cost_counters`
    // relation so a runaway atomisation/reflection cascade shows a
    // DOLLAR FIGURE, not a discovery. Purely additive `CREATE TABLE IF
    // NOT EXISTS` (no probe needed, no full-table rebuild, no trigger
    // to recreate — the v63/v65 hazard does not arise), so it is
    // idempotent and a no-op on a database already carrying the table.
    // The DDL is the SSOT doc twin embedded in the `cost` module
    // (`crate::cost::MIGRATION_V93_SQLITE`), the postgres twin is
    // `PostgresStore::migrate_v93`. This table holds NO durable memory
    // truth — it is disposable, regenerable advisory data, and every
    // increment on the write/recall funnels is best-effort.
    // Canonical DDL: migrations/sqlite/0077_v93_token_cost_counters.sql.
    debug_assert!(
        crate::cost::MIGRATION_V93_SQLITE
            .contains("CREATE TABLE IF NOT EXISTS token_cost_counters"),
        "v93 doc twin must ship the token_cost_counters DDL"
    );
    conn.execute_batch(crate::cost::MIGRATION_V93_SQLITE)?;
    Ok(())
}

pub(super) fn apply_v94(conn: &Connection) -> Result<()> {
    // v94 (#3324, #3266 MVG, v1.0.0) — LIFECYCLE_STATE INDEX. Ships
    // alongside the new `contaminated` lifecycle vocabulary (the state
    // auto-propagated DOWNSTREAM over the provenance DAG when a root
    // memory is invalidated — see
    // `crate::storage::stamp_contaminated_descendants`). Slots AFTER
    // #3323's settled v93 token-cost arm (this MVG piece rebased onto
    // it; #3323 took v93 first).
    //
    // The `contaminated` value itself needs NO column/CHECK change: it
    // round-trips on the existing `lifecycle_state TEXT NOT NULL
    // DEFAULT 'open'` column, and transition legality is a SAL-layer
    // gate (`LifecycleState::can_transition_to` /
    // `validate_lifecycle_state`), never a SQL CHECK — so a new state
    // is deliberately migration-free at the column level (the #1709 /
    // #1948 precedent). What this arm DOES add is the supporting index
    // for the SYSTEM-ONLY (hidden) state listings: `list_quarantined`
    // and the operator/curator reviews of contaminated / tombstoned /
    // quarantined rows filter `WHERE lifecycle_state = ?`, a
    // high-selectivity lookup that scanned the whole `memories` table
    // pre-v94. Additive, `IF NOT EXISTS`-idempotent, reversible
    // (a plain index — revert is DROP INDEX), NoLoss, and no full-table
    // rebuild (the v63/v65 trigger-recreation lesson does not arise).
    // Doc twin: migrations/sqlite/0078_v94_lifecycle_state_index.sql.
    debug_assert!(
        MIGRATION_V94_SQLITE.contains("idx_memories_lifecycle_state"),
        "v94 doc twin must ship the lifecycle_state index DDL"
    );
    conn.execute_batch(MIGRATION_V94_SQLITE)?;
    Ok(())
}

pub(super) fn apply_v95(conn: &Connection) -> Result<()> {
    // v95 (#3419, v1.0.0) — ATTESTED-WRITE REPLAY LEDGER. The direct
    // signed-write surfaces (`POST /api/v1/memories`, `/memories/bulk`,
    // MCP `memory_store`) validated a caller-presented Ed25519
    // signature by shape and by the ±300 s freshness window and nothing
    // else, so within that window a captured signed body verified an
    // UNBOUNDED number of times — minting duplicate rows, or
    // RESURRECTING a deleted memory, each landing
    // `attest_level="agent_attested"` with a genuine signature. The
    // federated `/sync/push` surface has had an `X-Memory-Nonce` guard
    // since v0.7.0 (#922); the direct path had none.
    //
    // The ledger records ONE row per accepted envelope, keyed on the
    // SHA-256 `(agent_id, created_at, signature)` fingerprint as the
    // PRIMARY KEY — so "already accepted?" is decided by the storage
    // engine's uniqueness constraint, not by a check-then-act read, and
    // two concurrent submissions of the same body can never BOTH be
    // admitted. Retention is exactly the replay window the freshness
    // gate already enforces (`seen_at < now - 2×skew` is pruned on every
    // admission), so the table is bounded by the attested-write RATE,
    // never by history.
    //
    // Additive `CREATE TABLE IF NOT EXISTS`, idempotent, reversible
    // (revert is DROP TABLE + lowering the stamp), NoLoss, no
    // full-table rebuild. Settled arm: gates on the literal 95, not
    // CURRENT_SCHEMA_VERSION (now 96). Doc twin:
    // migrations/sqlite/0079_v95_attested_write_ledger.sql.
    debug_assert!(
        MIGRATION_V95_SQLITE.contains("attested_write_ledger"),
        "v95 doc twin must ship the attested_write_ledger DDL"
    );
    conn.execute_batch(MIGRATION_V95_SQLITE)?;
    Ok(())
}

pub(super) fn apply_v96(conn: &Connection) -> Result<()> {
    // v96 (#3344, v1.0.0) — DURABLE EMBED SKIP LIST. Additive
    // `embed_skip` table so boot/backfill remember undecryptable
    // and oversize rows (keyed by id + encryption-key fingerprint)
    // instead of re-reading and re-WARNing them every pass.
    // Restoring the key invalidates the skip (healing path).
    // `CREATE TABLE IF NOT EXISTS` + triggers; no rebuild.
    // Canonical DDL: migrations/sqlite/0080_v96_embed_skip.sql.
    debug_assert!(
        crate::storage::embed_skip::MIGRATION_V96_SQLITE
            .contains("CREATE TABLE IF NOT EXISTS embed_skip"),
        "v96 doc twin must ship the embed_skip DDL"
    );
    debug_assert!(
        crate::storage::embed_skip::MIGRATION_V96_SQLITE
            .contains(crate::storage::embed_skip::TRIGGER_CLEAR_ON_EMBED),
        "v96 doc twin must ship the embedding-clear trigger"
    );
    crate::storage::embed_skip::apply_sqlite_v96(conn)?;
    Ok(())
}

pub(super) fn apply_v97(conn: &Connection) -> Result<()> {
    // v97 (#3464, v1.0.0, security-high) — APPEND-ONLY AGENT PUBKEY
    // HISTORY. Pre-#3464 an agent's Ed25519 attestation key lived ONLY
    // in the flat `metadata.agent_pubkey` field of its `_agents` row,
    // and every rebind OVERWROTE it — silently destroying the anchor
    // for every `agent_attested` row the previous key signed, so those
    // rows could no longer be re-verified by anything (the federation
    // `AI_MEMORY_FED_REQUIRE_WRITE_SIG` lane, an attestation audit,
    // `row_is_agent_attested`). Destroying a durable provenance anchor
    // in order to record a rotation is the data-loss class the
    // substrate must never have.
    //
    // `agent_pubkey_history` is that anchor's append-only ledger: one
    // row per (agent, dense 1-based key version), composite PK
    // `(agent_id, version)` as the anti-equivocation constraint (the
    // `agent_lineage` (agent_id, epoch) precedent — a duplicate version
    // is refused by the DATABASE), `bound_at`/`superseded_at` as the
    // key's validity window, and `bind_authority` recording WHY the
    // binding was admitted. Rows are never deleted and `pubkey_b64` is
    // never rewritten; the sole mutation is stamping `superseded_at`
    // once on the open row. The backfill copies each CANONICAL live
    // registration's `metadata.agent_pubkey` in as version 1 under
    // the honest `legacy_unproven` authority, so a pre-v97 planted
    // row with a noncanonical title cannot win `(agent_id, 1)` for a
    // victim. The upgrade itself loses no legitimate anchor and an
    // operator can enumerate every binding that predates the
    // proof-of-possession gate.
    //
    // Additive, `IF NOT EXISTS` + targeted PK-conflict idempotency,
    // reversible by dropping the v97 triggers before its tables,
    // NoLoss, no full-table rebuild. The
    // postgres twin is `PostgresStore::migrate_v97`.
    // Doc twin: migrations/sqlite/0081_v97_agent_pubkey_history.sql.
    debug_assert!(
        MIGRATION_V97_SQLITE.contains("CREATE TABLE IF NOT EXISTS agent_pubkey_history"),
        "v97 doc twin must ship the agent_pubkey_history DDL"
    );
    debug_assert!(
        MIGRATION_V97_SQLITE.contains("agent_pubkey_history_authoritative_update_v97"),
        "v97 doc twin must ship the authoritative flat-projection trigger"
    );
    debug_assert!(
        MIGRATION_V97_SQLITE.contains("idx_agent_pubkey_history_key_once"),
        "v97 must structurally prevent retired key reuse"
    );
    debug_assert!(
        MIGRATION_V97_SQLITE.contains("title = 'agent:' || (json_extract(metadata, '$.agent_id'))"),
        "v97 backfill must reject noncanonical registration-shaped poison rows"
    );
    let history_exists: bool = conn.query_row(
        "SELECT EXISTS (SELECT 1 FROM sqlite_master
              WHERE type = 'table' AND name = 'agent_pubkey_history')",
        [],
        |row| row.get(0),
    )?;
    let duplicate: Option<(String, String)> = if history_exists {
        conn.query_row(
            "SELECT agent_id, pubkey_b64 FROM agent_pubkey_history
                 GROUP BY agent_id, pubkey_b64 HAVING COUNT(*) > 1 LIMIT 1",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()?
    } else {
        None
    };
    if let Some((agent_id, _)) = duplicate {
        anyhow::bail!(
            "v97 pubkey history corruption for {agent_id}: a retired key appears in \
                 multiple versions; refusing migration rather than deduplicating trust history"
        );
    }
    conn.execute_batch(MIGRATION_V97_SQLITE)?;
    Ok(())
}

pub(super) fn apply_v98(conn: &Connection) -> Result<()> {
    // v98 (#3401): alias legacy inbox rows without rewriting signed data.
    migrate_v98(conn)?;
    Ok(())
}

pub(super) fn apply_v99(conn: &Connection) -> Result<()> {
    // v99 (#3655): durable per-peer contact, apart from the data watermark.
    migrate_v99(conn)?;
    Ok(())
}

pub(super) fn apply_v100(conn: &Connection) -> Result<()> {
    // v100 (#3690): the (title, namespace) slot belongs to live rows only.
    crate::storage::title_slot_archive::migrate_v100(conn)?;
    Ok(())
}

pub(super) fn apply_v101(conn: &Connection) -> Result<()> {
    // v101 (#8444): durable a2a_tasks table for the Agent2Agent binding.
    crate::storage::a2a_tasks::migrate_v101(conn)?;
    Ok(())
}

pub(super) fn apply_v102(conn: &Connection) -> Result<()> {
    // v102 (#8341): the v97 projection triggers become abort guards.
    crate::storage::agent_projection::migrate_v102(conn)?;
    Ok(())
}

pub(super) fn apply_v103(conn: &Connection) -> Result<()> {
    // v103 (#4371): repair counters pinned above the replicated ceiling.
    migrate_v103(conn)?;
    Ok(())
}

pub(super) fn apply_v104(conn: &Connection) -> Result<()> {
    // v104 (#10040): the additive `row_attestations` side table and
    // its per-table cutover watermarks.
    crate::storage::row_attest::sqlite::migrate_v104(conn)?;
    Ok(())
}

pub(super) fn apply_v105(conn: &Connection) -> Result<()> {
    // v105 (#4024): federated transition identity, atomic with the CAS.
    migrate_v105(conn)?;
    Ok(())
}

pub(super) fn apply_v106(conn: &Connection) -> Result<()> {
    // v106 (#8487): the notify_dedup table for the sender idempotency key.
    migrate_v106(conn)?;
    Ok(())
}

pub(super) fn apply_v107(conn: &Connection) -> Result<()> {
    // v107 (#9082): the serving-assigned change sequence
    // (`memories.sync_seq`, the one-row counter, `sync_pull_seq`).
    crate::storage::sync_seq::migrate_v107(conn)?;
    Ok(())
}

pub(super) fn apply_v108(conn: &Connection) -> Result<()> {
    // v108 (#9187): store-scoped `federation_nonce_claims` table.
    conn.execute_batch(MIGRATION_V108_SQLITE)?;
    Ok(())
}

pub(super) fn apply_const_arm_8(conn: &Connection) -> Result<()> {
    // v109 (#8542): at-rest daemon signature columns on `pending_actions`.
    crate::storage::pending_decision_sig_8542::migrate_v109(conn)?;
    Ok(())
}

pub(super) fn apply_v110(conn: &Connection) -> Result<()> {
    // v110 (#10835, #10837, #10838): Day-1 Continuity Core.
    crate::storage::continuity_core_v110::migrate_v110(conn)?;
    Ok(())
}

pub(super) fn apply_v112(conn: &Connection) -> Result<()> {
    // v112 (#10765, #10806): CV-B2 payload sidecar, CV-B5 monotonic trigger, CV-B6 skill_outcomes.
    crate::storage::cv_b2_b5_b6::migrate_v112(conn)?;
    Ok(())
}

pub(super) fn apply_v113(conn: &Connection) -> Result<()> {
    // v113 (#10817, #10765): memories.review_due_at column/backfill/index + raw_f32_le validation.
    crate::storage::cv_b2_b5_b6::migrate_v113(conn)?;
    Ok(())
}
