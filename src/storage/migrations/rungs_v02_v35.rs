// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! SQLite migration rungs v2..v35.

use anyhow::Result;
use rusqlite::Connection;

use super::PRAGMA_TABLE_INFO_MEMORIES;
use super::backup_and_backfill::migrate_v34_backfill_chain;
use super::sql_consts::{
    MIGRATION_V15_SQLITE, MIGRATION_V17_SQLITE, MIGRATION_V18_SQLITE, MIGRATION_V19_SQLITE,
    MIGRATION_V20_SQLITE, MIGRATION_V21_SQLITE, MIGRATION_V22_SQLITE, MIGRATION_V23_SQLITE,
    MIGRATION_V24_SQLITE, MIGRATION_V25_SQLITE, MIGRATION_V26_SQLITE, MIGRATION_V27_SQLITE,
    MIGRATION_V28_SQLITE, MIGRATION_V30_SQLITE, MIGRATION_V31_SQLITE, MIGRATION_V32_SQLITE,
    MIGRATION_V33_SQLITE, MIGRATION_V34_SQLITE, MIGRATION_V35_SQLITE,
};
use crate::models::field_names;

pub(super) fn apply_v2(conn: &Connection) -> Result<()> {
    let mut has_confidence = false;
    let mut has_source = false;
    let mut stmt = conn.prepare(PRAGMA_TABLE_INFO_MEMORIES)?;
    let cols = stmt.query_map([], |row| row.get::<_, String>(1))?;
    for col in cols {
        match col?.as_str() {
            field_names::CONFIDENCE => has_confidence = true,
            "source" => has_source = true,
            _ => {}
        }
    }
    drop(stmt);
    if !has_confidence {
        conn.execute(
            "ALTER TABLE memories ADD COLUMN confidence REAL NOT NULL DEFAULT 1.0",
            [],
        )?;
    }
    if !has_source {
        conn.execute(
            "ALTER TABLE memories ADD COLUMN source TEXT NOT NULL DEFAULT 'api'",
            [],
        )?;
    }
    Ok(())
}

pub(super) fn apply_v3(conn: &Connection) -> Result<()> {
    // Add embedding column for semantic search (Phase 1+2)
    let mut has_embedding = false;
    let mut stmt = conn.prepare(PRAGMA_TABLE_INFO_MEMORIES)?;
    let cols = stmt.query_map([], |row| row.get::<_, String>(1))?;
    for col in cols {
        if col?.as_str() == "embedding" {
            has_embedding = true;
        }
    }
    drop(stmt);
    if !has_embedding {
        conn.execute("ALTER TABLE memories ADD COLUMN embedding BLOB", [])?;
    }
    Ok(())
}

pub(super) fn apply_v4(conn: &Connection) -> Result<()> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS archived_memories (
                id               TEXT PRIMARY KEY,
                tier             TEXT NOT NULL,
                namespace        TEXT NOT NULL DEFAULT 'global',
                title            TEXT NOT NULL,
                content          TEXT NOT NULL,
                tags             TEXT NOT NULL DEFAULT '[]',
                priority         INTEGER NOT NULL DEFAULT 5,
                confidence       REAL NOT NULL DEFAULT 1.0,
                source           TEXT NOT NULL DEFAULT 'api',
                access_count     INTEGER NOT NULL DEFAULT 0,
                created_at       TEXT NOT NULL,
                updated_at       TEXT NOT NULL,
                last_accessed_at TEXT,
                expires_at       TEXT,
                archived_at      TEXT NOT NULL,
                archive_reason   TEXT NOT NULL DEFAULT 'ttl_expired',
                metadata         TEXT NOT NULL DEFAULT '{}'
            );
            CREATE INDEX IF NOT EXISTS idx_archived_namespace ON archived_memories(namespace);
            CREATE INDEX IF NOT EXISTS idx_archived_at ON archived_memories(archived_at);",
    )?;
    Ok(())
}

pub(super) fn apply_v5(conn: &Connection) -> Result<()> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS namespace_meta (
                namespace    TEXT PRIMARY KEY,
                standard_id  TEXT,
                updated_at   TEXT NOT NULL
            );",
    )?;
    Ok(())
}

pub(super) fn apply_v6(conn: &Connection) -> Result<()> {
    // Add parent_namespace column for rule layering
    let has_parent: bool = conn
        .prepare("SELECT parent_namespace FROM namespace_meta LIMIT 0")
        .is_ok();
    if !has_parent {
        conn.execute_batch("ALTER TABLE namespace_meta ADD COLUMN parent_namespace TEXT;")?;
    }
    Ok(())
}

pub(super) fn apply_v7(conn: &Connection) -> Result<()> {
    // Add metadata JSON column to memories and archived_memories tables
    let has_metadata: bool = conn
        .prepare("SELECT metadata FROM memories LIMIT 0")
        .is_ok();
    if !has_metadata {
        conn.execute(
            "ALTER TABLE memories ADD COLUMN metadata TEXT NOT NULL DEFAULT '{}'",
            [],
        )?;
    }
    let has_archive_metadata: bool = conn
        .prepare("SELECT metadata FROM archived_memories LIMIT 0")
        .is_ok();
    if !has_archive_metadata {
        conn.execute(
            "ALTER TABLE archived_memories ADD COLUMN metadata TEXT NOT NULL DEFAULT '{}'",
            [],
        )?;
    }
    Ok(())
}

pub(super) fn apply_v8(conn: &Connection) -> Result<()> {
    // Task 1.9: pending_actions table for governance-queued operations
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS pending_actions (
                id            TEXT PRIMARY KEY,
                action_type   TEXT NOT NULL,
                memory_id     TEXT,
                namespace     TEXT NOT NULL,
                payload       TEXT NOT NULL DEFAULT '{}',
                requested_by  TEXT NOT NULL,
                requested_at  TEXT NOT NULL,
                status        TEXT NOT NULL DEFAULT 'pending',
                decided_by    TEXT,
                decided_at    TEXT
            );
            CREATE INDEX IF NOT EXISTS idx_pending_status    ON pending_actions(status);
            CREATE INDEX IF NOT EXISTS idx_pending_namespace ON pending_actions(namespace);",
    )?;
    Ok(())
}

pub(super) fn apply_v9(conn: &Connection) -> Result<()> {
    // Task 1.10: approvals JSON array for consensus approver type
    let has_approvals: bool = conn
        .prepare("SELECT approvals FROM pending_actions LIMIT 0")
        .is_ok();
    if !has_approvals {
        conn.execute(
            "ALTER TABLE pending_actions ADD COLUMN approvals TEXT NOT NULL DEFAULT '[]'",
            [],
        )?;
    }
    Ok(())
}

pub(super) fn apply_v10(conn: &Connection) -> Result<()> {
    // v0.6.0 GA: index `scope` so visibility filtering isn't a
    // JSON scan. Uses a VIRTUAL generated column (no row bytes
    // spent) plus a conventional B-tree index. The `visibility_clause`
    // SQL compares against the generated column directly — SQLite's
    // query planner picks the index because the comparison is on a
    // real column, not a repeated expression.
    //
    // The expression is guarded by `json_valid(metadata)` so rows
    // with legacy / corrupt metadata (we test this path explicitly
    // in `metadata_corrupt_column_falls_back_to_empty`) are still
    // writable — SQLite evaluates generated-column expressions on
    // every write that touches the source column, and an uncaught
    // `json_extract` failure would turn every corrupt-row write
    // into a constraint error.
    let has_scope_idx: bool = conn
        .prepare("SELECT scope_idx FROM memories LIMIT 0")
        .is_ok();
    if !has_scope_idx {
        conn.execute(
            "ALTER TABLE memories ADD COLUMN scope_idx TEXT \
                 GENERATED ALWAYS AS (\
                     CASE WHEN json_valid(metadata) \
                     THEN COALESCE(json_extract(metadata, '$.scope'), 'private') \
                     ELSE 'private' END\
                 ) VIRTUAL",
            [],
        )?;
    }
    conn.execute(
        "CREATE INDEX IF NOT EXISTS idx_memories_scope_idx ON memories(scope_idx)",
        [],
    )?;
    Ok(())
}

pub(super) fn apply_v11(conn: &Connection) -> Result<()> {
    // Phase 3 foundation (issue #224): vector-clock sync state.
    // Stores the latest `updated_at` timestamp this peer has seen
    // from each known remote peer. Used by the future CRDT-lite
    // merge to skip memories the caller has already seen and to
    // emit incremental `GET /api/v1/sync/since?...` responses.
    //
    // The table is additive — it does NOT change any existing
    // sync behaviour in v0.6.0 GA. Entries are created lazily by
    // the HTTP sync endpoints and by `sync --dry-run` telemetry.
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS sync_state (
                agent_id       TEXT NOT NULL,
                peer_id        TEXT NOT NULL,
                last_seen_at   TEXT NOT NULL,
                last_pulled_at TEXT NOT NULL,
                PRIMARY KEY (agent_id, peer_id)
            );
            CREATE INDEX IF NOT EXISTS idx_sync_state_agent ON sync_state(agent_id);",
    )?;
    Ok(())
}

pub(super) fn apply_v12(conn: &Connection) -> Result<()> {
    // Phase 3 Task 3b.1 (issue #224): track the high-watermark of
    // local memories this agent has successfully pushed to each
    // peer. The daemon uses it to stream only deltas on the next
    // push cycle. Null for rows from v11 that predate this column.
    let has_last_pushed: bool = conn
        .prepare("SELECT last_pushed_at FROM sync_state LIMIT 0")
        .is_ok();
    if !has_last_pushed {
        conn.execute("ALTER TABLE sync_state ADD COLUMN last_pushed_at TEXT", [])?;
    }
    Ok(())
}

pub(super) fn apply_v13(conn: &Connection) -> Result<()> {
    // v0.6.0.0 — webhook subscriptions. Events fire on memory_store
    // (and, in v0.6.1, delete/promote/link) and are dispatched as
    // HMAC-SHA256-signed POSTs to subscriber URLs. `events` is a
    // comma-separated whitelist; `*` = all current + future events.
    // `secret_hash` stores a SHA-256 of the operator-supplied
    // shared secret — the plaintext never lands in the DB.
    conn.execute(
        "CREATE TABLE IF NOT EXISTS subscriptions (
                id TEXT PRIMARY KEY,
                url TEXT NOT NULL,
                events TEXT NOT NULL DEFAULT '*',
                secret_hash TEXT,
                namespace_filter TEXT,
                agent_filter TEXT,
                created_by TEXT,
                created_at TEXT NOT NULL,
                last_dispatched_at TEXT,
                dispatch_count INTEGER NOT NULL DEFAULT 0,
                failure_count INTEGER NOT NULL DEFAULT 0
            )",
        [],
    )?;
    conn.execute(
        "CREATE INDEX IF NOT EXISTS idx_subscriptions_url ON subscriptions(url)",
        [],
    )?;
    Ok(())
}

pub(super) fn apply_v14(conn: &Connection) -> Result<()> {
    // Ultrareview #342: list / search / recall queries filter by
    // `json_extract(metadata, '$.agent_id') = ?`, which SQLite
    // cannot index. On large mesh peers this degenerates to a
    // full table scan per request and a DoS vector — a single
    // authenticated client hitting `/memories?agent_id=X` in a
    // loop pegs CPU and blocks other queries on the shared
    // connection. Add a VIRTUAL generated column so the
    // comparison becomes a real column lookup the query planner
    // can serve from an index.
    //
    // Ultrareview #353: also add `created_at` index so export
    // and snapshot queries stop scanning + sorting full table.
    let has_agent_id_idx: bool = conn
        .prepare("SELECT agent_id_idx FROM memories LIMIT 0")
        .is_ok();
    if !has_agent_id_idx {
        conn.execute(
            "ALTER TABLE memories ADD COLUMN agent_id_idx TEXT \
                 GENERATED ALWAYS AS (\
                     CASE WHEN json_valid(metadata) \
                     THEN json_extract(metadata, '$.agent_id') \
                     ELSE NULL END\
                 ) VIRTUAL",
            [],
        )?;
    }
    conn.execute(
        "CREATE INDEX IF NOT EXISTS idx_memories_agent_id ON memories(agent_id_idx)",
        [],
    )?;
    conn.execute(
        "CREATE INDEX IF NOT EXISTS idx_memories_created_at ON memories(created_at)",
        [],
    )?;
    Ok(())
}

pub(super) fn apply_v15(conn: &Connection) -> Result<()> {
    // v0.6.3 Stream B — Temporal-Validity KG schema additions.
    // Charter §"Critical Schema Reference" (lines 686–723):
    // four temporal columns on `memory_links`, three temporal
    // indexes for KG traversal queries, and an `entity_aliases`
    // side table for the upcoming entity registry. Pure additive
    // — no existing column or index is dropped or renamed, so
    // existing `link()` / `links_for()` paths keep working with
    // the new columns NULL on legacy rows. The `valid_from`
    // backfill matches the charter pre-flight default
    // (charter line 428): set to the source memory's
    // `created_at` to avoid null-handling complexity in v0.6.3
    // KG query code.
    //
    // Type note: charter said `TIMESTAMP` for `valid_from` and
    // `valid_until`. SQLite has no native TIMESTAMP type — it
    // stores timestamps as TEXT (ISO-8601), REAL (Julian), or
    // INTEGER (unix). The codebase uses TEXT throughout (matches
    // every other timestamp column in this schema and matches
    // chrono's `to_rfc3339()` output). The Postgres adapter at
    // `src/store/postgres_schema.sql` uses `TIMESTAMPTZ` —
    // semantically equivalent across both backends.
    //
    // The DDL itself lives in migrations/sqlite/0010_v063_hierarchy_kg.sql
    // (and migrations/postgres/0010_v063_hierarchy_kg.sql for the
    // Postgres adapter). Loaded via include_str! at compile time
    // and executed below via execute_batch. The column-existence
    // checks remain inline here because SQLite cannot do
    // ALTER TABLE ADD COLUMN IF NOT EXISTS.
    let has_valid_from = conn
        .prepare("SELECT valid_from FROM memory_links LIMIT 0")
        .is_ok();
    if !has_valid_from {
        conn.execute("ALTER TABLE memory_links ADD COLUMN valid_from TEXT", [])?;
    }
    let has_valid_until = conn
        .prepare("SELECT valid_until FROM memory_links LIMIT 0")
        .is_ok();
    if !has_valid_until {
        conn.execute("ALTER TABLE memory_links ADD COLUMN valid_until TEXT", [])?;
    }
    let has_observed_by = conn
        .prepare("SELECT observed_by FROM memory_links LIMIT 0")
        .is_ok();
    if !has_observed_by {
        conn.execute("ALTER TABLE memory_links ADD COLUMN observed_by TEXT", [])?;
    }
    let has_signature = conn
        .prepare("SELECT signature FROM memory_links LIMIT 0")
        .is_ok();
    if !has_signature {
        conn.execute("ALTER TABLE memory_links ADD COLUMN signature BLOB", [])?;
    }

    // All INDEX and TABLE statements are idempotent; batch-run the migration
    conn.execute_batch(MIGRATION_V15_SQLITE)?;
    Ok(())
}

pub(super) fn apply_v16(_conn: &Connection) -> Result<()> {
    // v0.6.4 prep: explicitly document that the existing
    // idx_memories_namespace already supports prefix LIKE under
    // SQLite's default BINARY collation. Bump version so Postgres
    // peers' text_pattern_ops index is part of the same migration
    // generation.
    // No DDL needed for SQLite — index already prefix-friendly.
    Ok(())
}

pub(super) fn apply_v17(conn: &Connection) -> Result<()> {
    // v0.6.3.1 (P4, audit G1): backfill `metadata.governance.inherit = true`
    // on existing namespace standards so the inheritance-enforcement
    // patch (resolve_governance_policy walking the chain leaf-first)
    // sees an explicit, physically-present field on legacy rows.
    // The field deserializes as `true` via #[serde(default)] either
    // way; the backfill keeps replication payloads, JSON-extract
    // dashboards, and operator inspect output consistent. Idempotent.
    conn.execute_batch(MIGRATION_V17_SQLITE)?;
    Ok(())
}

pub(super) fn apply_v18(conn: &Connection) -> Result<()> {
    // v0.6.3.1 Phase P2 — Data-integrity hardening (G4, G5, G13).
    // See REMEDIATIONv0631 §"Phase P2".
    //
    // The DDL itself lives in migrations/sqlite/0011_v0631_data_integrity.sql.
    // ALTER TABLE ADD COLUMN statements are emitted here because SQLite
    // cannot do `ADD COLUMN IF NOT EXISTS`; the SQL file holds the
    // backfill UPDATE statements and the new indexes.
    //
    // memories.embedding_dim — declared dimension of the stored embedding.
    // Backfill below infers from `length(embedding)/4` (legacy LE-f32
    // payloads have no header so length is exactly 4n; v18+ writes
    // happen after commit, so the 4n-only inference here is safe).
    let has_embedding_dim = conn
        .prepare("SELECT embedding_dim FROM memories LIMIT 0")
        .is_ok();
    if !has_embedding_dim {
        conn.execute("ALTER TABLE memories ADD COLUMN embedding_dim INTEGER", [])?;
    }

    // archived_memories — preserve embedding + original tier/expiry on
    // archive (G5). Pre-v18 archive rows have lost this metadata
    // permanently; the SQL backfill below fills `original_tier='long'`
    // so restore_archived treats them as permanent on first restore.
    let has_archive_embedding = conn
        .prepare("SELECT embedding FROM archived_memories LIMIT 0")
        .is_ok();
    if !has_archive_embedding {
        conn.execute(
            "ALTER TABLE archived_memories ADD COLUMN embedding BLOB",
            [],
        )?;
    }
    let has_archive_embedding_dim = conn
        .prepare("SELECT embedding_dim FROM archived_memories LIMIT 0")
        .is_ok();
    if !has_archive_embedding_dim {
        conn.execute(
            "ALTER TABLE archived_memories ADD COLUMN embedding_dim INTEGER",
            [],
        )?;
    }
    let has_original_tier = conn
        .prepare("SELECT original_tier FROM archived_memories LIMIT 0")
        .is_ok();
    if !has_original_tier {
        conn.execute(
            "ALTER TABLE archived_memories ADD COLUMN original_tier TEXT",
            [],
        )?;
    }
    let has_original_expires_at = conn
        .prepare("SELECT original_expires_at FROM archived_memories LIMIT 0")
        .is_ok();
    if !has_original_expires_at {
        conn.execute(
            "ALTER TABLE archived_memories ADD COLUMN original_expires_at TEXT",
            [],
        )?;
    }

    // Backfill + indexes — UPDATE/INDEX statements are idempotent.
    conn.execute_batch(MIGRATION_V18_SQLITE)?;
    Ok(())
}

pub(super) fn apply_v19(conn: &Connection) -> Result<()> {
    // v0.6.3.1 P5 / G9 — webhook event coverage. Adds an
    // `event_types` JSON-encoded array column to `subscriptions`
    // so callers can opt into a narrow, structured event filter
    // (e.g. `["memory_store", "memory_link_created"]`). The legacy
    // comma-separated `events` column stays as the canonical
    // matcher at dispatch time; new structured callers populate
    // BOTH so existing dispatch code keeps working unchanged.
    //
    // Backward compat: existing rows keep `events = '*'` and have
    // `event_types = NULL` — the matcher continues to treat them
    // as all-events subscribers.
    let has_event_types = conn
        .prepare("SELECT event_types FROM subscriptions LIMIT 0")
        .is_ok();
    if !has_event_types {
        conn.execute("ALTER TABLE subscriptions ADD COLUMN event_types TEXT", [])?;
    }
    // Idempotent index from the migration file.
    conn.execute_batch(MIGRATION_V19_SQLITE)?;
    Ok(())
}

pub(super) fn apply_v20(conn: &Connection) -> Result<()> {
    // v0.6.4-009 — fully idempotent (CREATE TABLE IF NOT EXISTS).
    conn.execute_batch(MIGRATION_V20_SQLITE)?;
    Ok(())
}

pub(super) fn apply_v21(conn: &Connection) -> Result<()> {
    // v0.7.0 K2 — pending_actions timeout sweeper.
    //
    // Two new columns back the 60-second background sweep:
    //   default_timeout_seconds  per-row TTL (NULL → cluster default)
    //   expired_at               RFC3339 stamp set when sweeper fires
    //
    // ALTER TABLE done inline (SQLite has no `ADD COLUMN IF NOT
    // EXISTS`); SQL file holds the idempotent index batch.
    //
    // v0.6.3.1 honesty patch: the v2 capabilities response had
    // dropped `approval.default_timeout_seconds` because no
    // sweeper enforced it. K2 closes that gap. The capabilities
    // wire shape is intentionally unchanged here — v0.7-K5 owns
    // re-introducing the public surface.
    let has_timeout: bool = conn
        .prepare("SELECT default_timeout_seconds FROM pending_actions LIMIT 0")
        .is_ok();
    if !has_timeout {
        conn.execute(
            "ALTER TABLE pending_actions ADD COLUMN default_timeout_seconds INTEGER",
            [],
        )?;
    }
    let has_expired_at: bool = conn
        .prepare("SELECT expired_at FROM pending_actions LIMIT 0")
        .is_ok();
    if !has_expired_at {
        conn.execute("ALTER TABLE pending_actions ADD COLUMN expired_at TEXT", [])?;
    }
    conn.execute_batch(MIGRATION_V21_SQLITE)?;
    Ok(())
}

pub(super) fn apply_v22(conn: &Connection) -> Result<()> {
    // v0.7.0 I1 — `memory_transcripts` substrate for the
    // attested-cortex epic. CREATE TABLE IF NOT EXISTS + index
    // — fully idempotent. Subsequent I-track tasks (I2 join
    // table, I3 archive→prune, I4 memory_replay, I5/R5 pre_store
    // hook) layer on top of this substrate.
    conn.execute_batch(MIGRATION_V22_SQLITE)?;
    Ok(())
}

pub(super) fn apply_v23(conn: &Connection) -> Result<()> {
    // v0.7.0 H2 — outbound link signing. Adds the `attest_level`
    // TEXT column to `memory_links` ("unsigned" | "self_signed"
    // | "peer_attested"); the companion `signature` BLOB column
    // shipped dead in v15 (Stream B) and is now live. ALTER
    // TABLE done inline (SQLite has no `ADD COLUMN IF NOT
    // EXISTS`); the SQL file holds the idempotent backfill +
    // index. H3 will populate `peer_attested` on the inbound
    // verification path; H4 layers `memory_verify` on top of
    // this column.
    let has_attest_level = conn
        .prepare("SELECT attest_level FROM memory_links LIMIT 0")
        .is_ok();
    if !has_attest_level {
        conn.execute("ALTER TABLE memory_links ADD COLUMN attest_level TEXT", [])?;
    }
    conn.execute_batch(MIGRATION_V23_SQLITE)?;
    Ok(())
}

pub(super) fn apply_v24(conn: &Connection) -> Result<()> {
    // v0.7.0 I2 — `memory_transcript_links` join table tying
    // memories to the `memory_transcripts` substrate from I1.
    // CREATE TABLE IF NOT EXISTS + indexes — fully idempotent.
    // Substrate only; I4 layers `memory_replay` on top, I5/R5
    // wires the pre_store extraction hook that populates it.
    conn.execute_batch(MIGRATION_V24_SQLITE)?;
    Ok(())
}

pub(super) fn apply_v25(conn: &Connection) -> Result<()> {
    // v0.7.0 I3 — per-namespace transcript TTL with archive→
    // prune lifecycle. Adds `memory_transcripts.archived_at`
    // (NULL = live, RFC3339 = archived). The lifecycle
    // sweeper in `transcripts.rs` consults this column; the
    // partial index from the SQL file keeps the prune-phase
    // scan bounded. Substrate for the 10-minute background
    // task wired into `daemon_runtime::bootstrap_serve`.
    let has_archived_at = conn
        .prepare("SELECT archived_at FROM memory_transcripts LIMIT 0")
        .is_ok();
    if !has_archived_at {
        conn.execute(
            "ALTER TABLE memory_transcripts ADD COLUMN archived_at TEXT",
            [],
        )?;
    }
    conn.execute_batch(MIGRATION_V25_SQLITE)?;
    Ok(())
}

pub(super) fn apply_v26(conn: &Connection) -> Result<()> {
    // v0.7.0 H5 — append-only `signed_events` audit table.
    // CREATE TABLE IF NOT EXISTS + indexes — fully idempotent;
    // see MIGRATION_V26_SQLITE for the substrate documentation.
    conn.execute_batch(MIGRATION_V26_SQLITE)?;
    Ok(())
}

pub(super) fn apply_v27(conn: &Connection) -> Result<()> {
    // v0.7.0 K6 — A2A correlation IDs + DLQ. Brings up the
    // `subscription_events` audit table (if not already
    // present) and the `subscription_dlq` table. If a prior
    // operator hand-rolled `subscription_events`, the
    // CREATE TABLE IF NOT EXISTS is a no-op but they may be
    // missing the new `correlation_id` column — we ALTER it
    // in here from Rust because SQLite has no `ADD COLUMN IF
    // NOT EXISTS`.
    //
    // v0.7.0 fix-campaign CF-1 (bug dbc594f4-…): the ALTER
    // MUST run BEFORE `execute_batch(MIGRATION_V27_SQLITE)` —
    // the SQL file's `CREATE INDEX …(correlation_id)` would
    // otherwise fail with "no such column: correlation_id" on
    // a hand-rolled v26 `subscription_events` table that
    // predates the K6 column. The probe + ALTER is a no-op
    // on the fresh-install path (table doesn't exist yet, so
    // the prepare returns an error and `has_correlation`
    // stays `false`, but the ALTER then errors with "no such
    // table" — we therefore gate the ALTER on the table
    // EXISTING, not just the column being absent).
    let table_exists: bool = conn
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM sqlite_master \
                 WHERE type = 'table' AND name = 'subscription_events')",
            [],
            |r| r.get(0),
        )
        .unwrap_or(false);
    if table_exists {
        let has_correlation = conn
            .prepare("SELECT correlation_id FROM subscription_events LIMIT 0")
            .is_ok();
        if !has_correlation {
            conn.execute(
                    "ALTER TABLE subscription_events ADD COLUMN correlation_id TEXT NOT NULL DEFAULT ''",
                    [],
                )?;
        }
    }
    conn.execute_batch(MIGRATION_V27_SQLITE)?;
    Ok(())
}

pub(super) fn apply_v28(conn: &Connection) -> Result<()> {
    // v0.7.0 K8 — per-agent quotas (memories/day, storage
    // bytes, links/day). CREATE TABLE IF NOT EXISTS + index —
    // fully idempotent; see MIGRATION_V28_SQLITE for the
    // substrate documentation.
    conn.execute_batch(MIGRATION_V28_SQLITE)?;
    Ok(())
}

pub(super) fn apply_v29(conn: &Connection) -> Result<()> {
    // v0.7.0 Task 1/8 (recursive learning) — add
    // `memories.reflection_depth INTEGER NOT NULL DEFAULT 0`.
    // ALTER TABLE done inline (SQLite has no `ADD COLUMN IF NOT
    // EXISTS`); the column-existence probe makes the step
    // idempotent against a partially-stamped database.
    let has_reflection_depth = conn
        .prepare("SELECT reflection_depth FROM memories LIMIT 0")
        .is_ok();
    if !has_reflection_depth {
        conn.execute(
            "ALTER TABLE memories ADD COLUMN reflection_depth INTEGER NOT NULL DEFAULT 0",
            [],
        )?;
    }
    Ok(())
}

pub(super) fn apply_v30(conn: &Connection) -> Result<()> {
    // v0.7.0 (issue #691) — `governance_rules` table backing the
    // substrate-level agent-action rules engine. CREATE TABLE IF
    // NOT EXISTS + INSERT OR IGNORE on the four seed rows; seed
    // rows land at `enabled=0` per design revision 2026-05-13
    // (operator activates after test-fleet audit).
    conn.execute_batch(MIGRATION_V30_SQLITE)?;
    Ok(())
}

pub(super) fn apply_v31(conn: &Connection) -> Result<()> {
    // v0.7.0 L1-1 — typed MemoryKind::Reflection enum. Adds the
    // `memories.memory_kind TEXT NOT NULL DEFAULT 'observation'`
    // column. ALTER TABLE done inline (SQLite has no `ADD COLUMN
    // IF NOT EXISTS`); the SQL file holds the idempotent backfill
    // UPDATE and the supporting index on the new column.
    let has_memory_kind = conn
        .prepare("SELECT memory_kind FROM memories LIMIT 0")
        .is_ok();
    if !has_memory_kind {
        conn.execute(
            "ALTER TABLE memories ADD COLUMN memory_kind TEXT NOT NULL DEFAULT 'observation'",
            [],
        )?;
    }
    // Backfill + index — fully idempotent.
    conn.execute_batch(MIGRATION_V31_SQLITE)?;
    Ok(())
}

pub(super) fn apply_v32(conn: &Connection) -> Result<()> {
    // v0.7.0 L1-5 — Agent Skills ingestion substrate. Both
    // tables and all indexes use CREATE TABLE/INDEX IF NOT EXISTS
    // so this step is fully idempotent on a partially-migrated DB.
    conn.execute_batch(MIGRATION_V32_SQLITE)?;
    Ok(())
}

pub(super) fn apply_v33(conn: &Connection) -> Result<()> {
    // v0.7.0 v0.7.1-fold (#687/#688) — full-table-rebuild
    // promoting the `memory_links.relation` RAISE triggers from
    // migration 0023 to a SQL-side CHECK constraint. The
    // rebuild does CREATE TABLE memory_links_new → INSERT SELECT
    // FROM memory_links → DROP old triggers/indexes/table →
    // RENAME → recreate indexes + attest_level triggers. The
    // CHECK clause replaces the v23 relation triggers byte-for-
    // byte (closed taxonomy:
    // related_to/supersedes/contradicts/derived_from/reflects_on).
    //
    // Pre-existing rows that violate the new CHECK clause will
    // fail the INSERT SELECT step. The v23 triggers have been
    // blocking bad relation writes since v0.7.0 went live, so a
    // violating row can only have been hand-edited via direct
    // SQL pre-v23 (extremely rare). If an operator hits this,
    // they clean up offending rows then re-run the migration.
    conn.execute_batch(MIGRATION_V33_SQLITE)?;
    Ok(())
}

pub(super) fn apply_v34(conn: &Connection) -> Result<()> {
    // v0.7.0 V-4 closeout (#698) — add `signed_events.prev_hash`
    // + `signed_events.sequence` columns, plus the supporting
    // UNIQUE INDEX. ALTERs are emitted from Rust (SQLite has no
    // `ADD COLUMN IF NOT EXISTS`); the column-existence probe
    // keeps the step idempotent against a partially-stamped DB
    // (fresh installs pick up the columns inline from the SQL
    // file referenced by MIGRATION_V26_SQLITE which was updated
    // in v34 to ship the columns in the CREATE TABLE).
    //
    // Gate the entire v34 step on the existence of the
    // `signed_events` table. Some test fixtures stamp
    // `schema_version` to a high value without ever creating
    // the v26 substrate (they bootstrap from the SCHEMA
    // constant which intentionally omits later-added tables
    // like signed_events); in that scenario there's nothing
    // to migrate, and we should skip rather than fail the
    // ALTER. Real-deployment DBs that ran the v26 step
    // always have the table.
    let signed_events_exists: bool = conn
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM sqlite_master \
                 WHERE type = 'table' AND name = 'signed_events')",
            [],
            |r| r.get(0),
        )
        .unwrap_or(false);
    if signed_events_exists {
        let has_prev_hash = conn
            .prepare("SELECT prev_hash FROM signed_events LIMIT 0")
            .is_ok();
        if !has_prev_hash {
            conn.execute("ALTER TABLE signed_events ADD COLUMN prev_hash BLOB", [])?;
        }
        let has_sequence = conn
            .prepare("SELECT sequence FROM signed_events LIMIT 0")
            .is_ok();
        if !has_sequence {
            conn.execute("ALTER TABLE signed_events ADD COLUMN sequence INTEGER", [])?;
        }
        // Backfill prev_hash + sequence on pre-existing rows.
        // Idempotent: skips rows whose sequence column is
        // already populated. The UNIQUE INDEX in
        // MIGRATION_V34_SQLITE is created AFTER the backfill
        // so duplicate-NULL sequences (the pre-backfill
        // state) don't trip the constraint at index creation
        // time.
        migrate_v34_backfill_chain(conn)?;
        conn.execute_batch(MIGRATION_V34_SQLITE)?;
    }
    Ok(())
}

pub(super) fn apply_v35(conn: &Connection) -> Result<()> {
    // v0.7.0 QW-3 — `offloaded_blobs` table backing the
    // context-offload substrate primitive. CREATE TABLE IF
    // NOT EXISTS + CREATE INDEX IF NOT EXISTS — fully
    // idempotent, no Rust-emitted ALTERs needed.
    conn.execute_batch(MIGRATION_V35_SQLITE)?;
    Ok(())
}
