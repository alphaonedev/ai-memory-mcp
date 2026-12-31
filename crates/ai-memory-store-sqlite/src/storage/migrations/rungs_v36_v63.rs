// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! SQLite migration rungs v36..v63.

use anyhow::Result;
use rusqlite::{Connection, params};

use super::sql_consts::{
    MIGRATION_V36_REBUILD_LINKS_SQL, MIGRATION_V36_SQLITE, MIGRATION_V37_SQLITE,
    MIGRATION_V38_SQLITE, MIGRATION_V39_SQLITE, MIGRATION_V40_SQLITE, MIGRATION_V41_SQLITE,
    MIGRATION_V42_SQLITE, MIGRATION_V43_SQLITE, MIGRATION_V45_SQLITE, MIGRATION_V46_SQLITE,
    MIGRATION_V47_SQLITE, MIGRATION_V48_SQLITE, MIGRATION_V50_SQLITE, MIGRATION_V51_SQLITE,
    MIGRATION_V52_SQLITE, MIGRATION_V53_SQLITE, MIGRATION_V55_SQLITE, MIGRATION_V56_SQLITE,
    MIGRATION_V59_SQLITE, MIGRATION_V60_SQLITE, MIGRATION_V61_SQLITE, MIGRATION_V62_SQLITE,
    MIGRATION_V63_SQLITE,
};
use super::{PRAGMA_TABLE_INFO_ARCHIVED_MEMORIES, PRAGMA_TABLE_INFO_MEMORIES, TRACE_TARGET};
use crate::models::field_names;

pub(super) fn apply_v36(conn: &Connection) -> Result<()> {
    // v0.7.0 WT-1-A — substrate-level atomisation foundation.
    //
    // Step 1: ALTER TABLE memories ADD COLUMN for the two new
    // nullable columns. SQLite has no `ADD COLUMN IF NOT
    // EXISTS`, so we probe `PRAGMA table_info(memories)`
    // first. Both columns default to NULL on legacy rows
    // (matching the SCHEMA constant for fresh installs).
    let mut has_atomised_into = false;
    let mut has_atom_of = false;
    let mut stmt = conn.prepare(PRAGMA_TABLE_INFO_MEMORIES)?;
    let cols = stmt.query_map([], |row| row.get::<_, String>(1))?;
    for col in cols {
        match col?.as_str() {
            "atomised_into" => has_atomised_into = true,
            "atom_of" => has_atom_of = true,
            _ => {}
        }
    }
    drop(stmt);
    if !has_atomised_into {
        conn.execute("ALTER TABLE memories ADD COLUMN atomised_into INTEGER", [])?;
    }
    if !has_atom_of {
        // SQLite supports `REFERENCES <table>(<col>)` on
        // ALTER TABLE ADD COLUMN only when the column is
        // nullable and has no DEFAULT (both true here). The
        // FK fires on writes after the migration completes;
        // it cannot retroactively validate existing rows
        // (all NULL until WT-1-B mints atoms, so the absence
        // of retroactive validation is harmless).
        conn.execute(
            "ALTER TABLE memories ADD COLUMN atom_of TEXT REFERENCES memories(id)",
            [],
        )?;
    }

    // Step 2: extend the CHECK constraint on
    // `memory_links.relation` to admit `derives_from`. SQLite
    // does not allow modifying a column-level CHECK clause
    // in place; full-table-rebuild same shape as the v33
    // migration in 0027. Gated by a probe that confirms the
    // pre-rebuild table exists (some test fixtures stamp a
    // high schema_version without creating memory_links —
    // skip the rebuild rather than failing the migration).
    let memory_links_exists: bool = conn
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM sqlite_master \
                 WHERE type = 'table' AND name = 'memory_links')",
            [],
            |r| r.get(0),
        )
        .unwrap_or(false);
    if memory_links_exists {
        // Probe whether the rebuild is already in place. Scan
        // `sqlite_master.sql` for the literal 'derives_from'
        // substring — fresh installs (v36 SCHEMA inlined) and
        // a previous run of this migration both leave the
        // substring present; pre-v36 deployments don't have
        // it.
        let existing_sql: String = conn
            .query_row(
                "SELECT sql FROM sqlite_master \
                     WHERE type = 'table' AND name = 'memory_links'",
                [],
                |r| r.get(0),
            )
            .unwrap_or_default();
        let needs_rebuild =
            !existing_sql.contains(crate::models::MemoryLinkRelation::DerivesFrom.as_str());
        if needs_rebuild {
            conn.execute_batch(MIGRATION_V36_REBUILD_LINKS_SQL)?;
        }
    }

    // Step 3: supporting partial indexes from the SQL file.
    // CREATE INDEX IF NOT EXISTS — idempotent.
    conn.execute_batch(MIGRATION_V36_SQLITE)?;
    Ok(())
}

pub(super) fn apply_v37(conn: &Connection) -> Result<()> {
    // v0.7.0 QW-2 — Persona-as-artifact substrate primitive.
    // Probe for the `entity_id` and `persona_version` columns
    // on `memories` and ADD them when absent. SQLite has no
    // `ADD COLUMN IF NOT EXISTS`, so the probe lives in Rust;
    // the partial index lives in the .sql file.
    let mut has_entity_id = false;
    let mut has_persona_version = false;
    let mut stmt = conn.prepare(PRAGMA_TABLE_INFO_MEMORIES)?;
    let cols = stmt.query_map([], |row| row.get::<_, String>(1))?;
    for col in cols {
        match col?.as_str() {
            "entity_id" => has_entity_id = true,
            field_names::PERSONA_VERSION => has_persona_version = true,
            _ => {}
        }
    }
    drop(stmt);
    if !has_entity_id {
        conn.execute("ALTER TABLE memories ADD COLUMN entity_id TEXT", [])?;
    }
    if !has_persona_version {
        conn.execute(
            "ALTER TABLE memories ADD COLUMN persona_version INTEGER",
            [],
        )?;
    }
    conn.execute_batch(MIGRATION_V37_SQLITE)?;
    Ok(())
}

pub(super) fn apply_v38(conn: &Connection) -> Result<()> {
    // v0.7.0 Form 4 — fact-provenance closeout (issue #757).
    // Probe for `citations`, `source_uri`, `source_span`
    // columns on `memories` and ADD them when absent. SQLite
    // has no `ADD COLUMN IF NOT EXISTS`, so the probe lives in
    // Rust; the partial index on `source_uri` lives in the
    // .sql file.
    let mut has_citations = false;
    let mut has_source_uri = false;
    let mut has_source_span = false;
    let mut stmt = conn.prepare(PRAGMA_TABLE_INFO_MEMORIES)?;
    let cols = stmt.query_map([], |row| row.get::<_, String>(1))?;
    for col in cols {
        match col?.as_str() {
            "citations" => has_citations = true,
            field_names::SOURCE_URI => has_source_uri = true,
            field_names::SOURCE_SPAN => has_source_span = true,
            _ => {}
        }
    }
    drop(stmt);
    if !has_citations {
        conn.execute(
            "ALTER TABLE memories ADD COLUMN citations TEXT NOT NULL DEFAULT '[]'",
            [],
        )?;
    }
    if !has_source_uri {
        conn.execute("ALTER TABLE memories ADD COLUMN source_uri TEXT", [])?;
    }
    if !has_source_span {
        conn.execute("ALTER TABLE memories ADD COLUMN source_span TEXT", [])?;
    }
    conn.execute_batch(MIGRATION_V38_SQLITE)?;
    Ok(())
}

pub(super) fn apply_v39(conn: &Connection) -> Result<()> {
    // v0.7.0 Form 5 — auto-confidence + shadow-mode + calibration
    // tooling closeout (issue #758). Probe for the three new
    // `confidence_*` columns on `memories` and ADD them when
    // absent. SQLite has no `ADD COLUMN IF NOT EXISTS`, so the
    // probe lives in Rust; the supporting
    // `confidence_shadow_observations` table and partial index
    // on `confidence_source` live in the .sql file.
    let mut has_source = false;
    let mut has_signals = false;
    let mut has_decayed_at = false;
    let mut stmt = conn.prepare(PRAGMA_TABLE_INFO_MEMORIES)?;
    let cols = stmt.query_map([], |row| row.get::<_, String>(1))?;
    for col in cols {
        match col?.as_str() {
            field_names::CONFIDENCE_SOURCE => has_source = true,
            field_names::CONFIDENCE_SIGNALS => has_signals = true,
            field_names::CONFIDENCE_DECAYED_AT => has_decayed_at = true,
            _ => {}
        }
    }
    drop(stmt);
    if !has_source {
        conn.execute(
            "ALTER TABLE memories ADD COLUMN confidence_source TEXT NOT NULL \
                 DEFAULT 'caller_provided'",
            [],
        )?;
    }
    if !has_signals {
        conn.execute(
            "ALTER TABLE memories ADD COLUMN confidence_signals TEXT",
            [],
        )?;
    }
    if !has_decayed_at {
        conn.execute(
            "ALTER TABLE memories ADD COLUMN confidence_decayed_at TEXT",
            [],
        )?;
    }
    conn.execute_batch(MIGRATION_V39_SQLITE)?;
    Ok(())
}

pub(super) fn apply_v40(conn: &Connection) -> Result<()> {
    // v0.7.0 Cluster-C SEC-3 closeout (issue #767) — add the
    // `signed_events_dlq` table backing the deferred-audit
    // drainer's dead-letter-queue path. CREATE TABLE IF NOT
    // EXISTS + indexes — fully idempotent on re-run.
    conn.execute_batch(MIGRATION_V40_SQLITE)?;
    Ok(())
}

pub(super) fn apply_v41(conn: &Connection) -> Result<()> {
    // v0.7.0 Cluster G — shadow-mode retention + denormalised
    // `source` column + compound `(namespace, source,
    // observed_at)` index supporting the calibration scan
    // (issue #767, PERF-4 + PERF-12). Probe for the
    // `source` column on `confidence_shadow_observations` and
    // ADD it when absent. SQLite has no
    // `ADD COLUMN IF NOT EXISTS`, so the probe lives in Rust;
    // the compound index lives in the .sql file.
    let mut has_source = false;
    let mut stmt = conn.prepare("PRAGMA table_info(confidence_shadow_observations)")?;
    let cols = stmt.query_map([], |row| row.get::<_, String>(1))?;
    for col in cols {
        if col?.as_str() == "source" {
            has_source = true;
        }
    }
    drop(stmt);
    if !has_source {
        conn.execute(
            "ALTER TABLE confidence_shadow_observations \
                 ADD COLUMN source TEXT NOT NULL DEFAULT 'unknown'",
            [],
        )?;
        // Backfill from the joined memories row. Orphan
        // observation rows (whose source memory has already
        // been CASCADE-deleted; impossible under the v39 FK
        // but defense in depth) stay at the 'unknown' default.
        conn.execute(
            "UPDATE confidence_shadow_observations \
                 SET source = COALESCE( \
                     (SELECT m.source FROM memories m \
                      WHERE m.id = confidence_shadow_observations.memory_id), \
                     'unknown')",
            [],
        )?;
    }
    conn.execute_batch(MIGRATION_V41_SQLITE)?;
    Ok(())
}

pub(super) fn apply_v42(conn: &Connection) -> Result<()> {
    // v0.7.0 polish PERF-8 (issue #781) — auto-persona indexed
    // entity-id column replacing the content `LIKE '%X%'`
    // full-table scan. Probe `PRAGMA table_info(memories)` for
    // `mentioned_entity_id` and ADD when absent. SQLite has no
    // `ADD COLUMN IF NOT EXISTS`. Backfill from
    // `metadata.entity_id` + `[entity:X]` title markers also
    // lives here so the column-existence probe gates it.
    let mut has_mentioned = false;
    let mut stmt = conn.prepare(PRAGMA_TABLE_INFO_MEMORIES)?;
    let cols = stmt.query_map([], |row| row.get::<_, String>(1))?;
    for col in cols {
        if col?.as_str() == "mentioned_entity_id" {
            has_mentioned = true;
        }
    }
    drop(stmt);
    if !has_mentioned {
        conn.execute(
            "ALTER TABLE memories ADD COLUMN mentioned_entity_id TEXT",
            [],
        )?;
        // Backfill: extract from metadata.entity_id first
        // (structured tag), then from `[entity:X]` title
        // markers (operator-supplied fallback). Restricted to
        // memory_kind = 'reflection' because the matcher only
        // scans reflections; non-reflection rows stay at NULL
        // and contribute zero index pages.
        //
        // Step 1 — metadata.entity_id.
        conn.execute(
            "UPDATE memories
                 SET mentioned_entity_id = json_extract(metadata, '$.entity_id')
                 WHERE memory_kind = 'reflection'
                   AND mentioned_entity_id IS NULL
                   AND json_valid(metadata) = 1
                   AND json_extract(metadata, '$.entity_id') IS NOT NULL
                   AND length(json_extract(metadata, '$.entity_id')) > 0",
            [],
        )?;
        // Step 2 — `[entity:X]` title marker. SQLite has no
        // regex by default; use the substr/instr pair that
        // mirrors the runtime extractor in
        // `auto_persona::resolve_entity_id`. Skip rows where
        // step 1 already populated the column.
        conn.execute(
                "UPDATE memories
                 SET mentioned_entity_id = trim(substr(
                     title,
                     instr(title, '[entity:') + length('[entity:'),
                     instr(substr(title, instr(title, '[entity:') + length('[entity:')), ']') - 1
                 ))
                 WHERE memory_kind = 'reflection'
                   AND mentioned_entity_id IS NULL
                   AND instr(title, '[entity:') > 0
                   AND instr(substr(title, instr(title, '[entity:') + length('[entity:')), ']') > 1",
                [],
            )?;
    }
    conn.execute_batch(MIGRATION_V42_SQLITE)?;
    Ok(())
}

pub(super) fn apply_v43(conn: &Connection) -> Result<()> {
    // v0.7.0 issue #810 / #813 — atomic `(attest_level,
    // signature)` invariant on `memory_links`. The migration
    // file is a single idempotent batch: a backfill UPDATE
    // flipping any legacy phantom row to `unsigned`, then a
    // BEFORE INSERT/UPDATE trigger pair refusing future
    // writes that assert `self_signed` / `peer_attested`
    // without a 64-byte signature blob. SQLite has no
    // ADD COLUMN-style trigger-existence probe, so the SQL
    // uses `DROP TRIGGER IF EXISTS` followed by `CREATE
    // TRIGGER` — fully replay-safe.
    conn.execute_batch(MIGRATION_V43_SQLITE)?;
    Ok(())
}

pub(super) fn apply_v44(conn: &Connection) -> Result<()> {
    // v0.7.0 (issue #228) — E2E memory content encryption
    // at rest. Adds the `encrypted_envelope BLOB NULL`
    // column on `memories`. When set, the column carries the
    // `src/encryption::Envelope::to_bytes()` payload (X25519
    // ephemeral pubkey + ChaCha20-Poly1305 nonce +
    // AEAD-sealed ciphertext); `content` then stores a
    // placeholder marker rather than plaintext. Pure
    // additive — non-encrypted memories leave the column at
    // NULL and read back exactly as before.
    //
    // ALTER TABLE done inline (SQLite has no
    // `ADD COLUMN IF NOT EXISTS`). The column-existence
    // probe gates the ALTER so replay on a database that
    // already ran this migration is a no-op.
    let mut has_envelope = false;
    let mut stmt = conn.prepare(PRAGMA_TABLE_INFO_MEMORIES)?;
    let cols = stmt.query_map([], |row| row.get::<_, String>(1))?;
    for col in cols {
        if col?.as_str() == field_names::ENCRYPTED_ENVELOPE {
            has_envelope = true;
        }
    }
    drop(stmt);
    if !has_envelope {
        conn.execute(
            "ALTER TABLE memories ADD COLUMN encrypted_envelope BLOB",
            [],
        )?;
    }
    Ok(())
}

pub(super) fn apply_v45(conn: &Connection) -> Result<()> {
    // v0.7.0 Provenance Gap 1 (issue #884) — optimistic-
    // concurrency `version` column on `memories`. ADD COLUMN
    // is emitted from Rust (SQLite has no `ADD COLUMN IF NOT
    // EXISTS`); the SQL file holds the supporting docstring.
    // Legacy rows default to `version = 1` via the SQL
    // DEFAULT clause; subsequent updates bump via
    // `storage::update`.
    let mut has_version_col = false;
    let mut stmt = conn.prepare(PRAGMA_TABLE_INFO_MEMORIES)?;
    let cols = stmt.query_map([], |row| row.get::<_, String>(1))?;
    for col in cols {
        if col?.as_str() == "version" {
            has_version_col = true;
        }
    }
    drop(stmt);
    if !has_version_col {
        conn.execute(
            "ALTER TABLE memories ADD COLUMN version BIGINT NOT NULL DEFAULT 1",
            [],
        )?;
    }
    conn.execute_batch(MIGRATION_V45_SQLITE)?;
    Ok(())
}

pub(super) fn apply_v46(conn: &Connection) -> Result<()> {
    // v0.7.0 Provenance Gap 2 (issue #885) — backfill the
    // first-class `source_uri` column from
    // `metadata.source_uri` and `citations[0].uri`. The
    // column itself + partial index shipped at v38
    // (`0032_v07_form4_provenance.sql`); this arm only runs
    // the backfill so the reciprocal "from this document"
    // query path (`memory_search --source-uri X`,
    // `memory_kg_query --by-source-uri X`) hits the
    // partial index instead of the legacy O(N) JSON-path
    // scan over `metadata`.
    conn.execute_batch(MIGRATION_V46_SQLITE)?;
    Ok(())
}

pub(super) fn apply_v47(conn: &Connection) -> Result<()> {
    // v0.7.0 Gap 3 (issue #886) — recall-consumption
    // observation tier. The migration file is a single
    // idempotent `CREATE TABLE IF NOT EXISTS` plus three
    // `CREATE INDEX IF NOT EXISTS` statements — fully
    // replay-safe.
    conn.execute_batch(MIGRATION_V47_SQLITE)?;
    Ok(())
}

pub(super) fn apply_v48(conn: &Connection) -> Result<()> {
    // v0.7.0 Track D #933 — federation push DLQ. Pure
    // additive CREATE TABLE IF NOT EXISTS + three index
    // CREATE INDEX IF NOT EXISTS statements — fully
    // replay-safe.
    conn.execute_batch(MIGRATION_V48_SQLITE)?;
    Ok(())
}

pub(super) fn apply_v49(conn: &Connection) -> Result<()> {
    // #1025 (CRITICAL, 2026-05-21) — archived_memories full
    // v0.7.0 column carry. Pre-#1025 archive→restore lost
    // 14 v0.7.0 fields (reflection_depth, atomised_into,
    // atom_of, memory_kind, entity_id, persona_version,
    // citations, source_uri, source_span, confidence_source,
    // confidence_signals, confidence_decayed_at,
    // mentioned_entity_id, version). SQLite doesn't support
    // `ADD COLUMN IF NOT EXISTS` so we probe each column via
    // PRAGMA table_info and only ALTER if missing — fully
    // idempotent + replay-safe. Columns are nullable so
    // already-archived legacy rows stay valid.
    //
    // Defensive: when the archived_memories table itself
    // doesn't exist (e.g., test fixtures that stamp an
    // arbitrary `schema_version` past v4 without applying
    // the v4 CREATE), `PRAGMA table_info` returns empty.
    // Skip the ALTER block — the table will be created by
    // the v4 arm on the next replay, or by the operator's
    // baseline schema if they're using SCHEMA directly.
    let existing: std::collections::HashSet<String> = conn
        .prepare(PRAGMA_TABLE_INFO_ARCHIVED_MEMORIES)?
        .query_map([], |r| r.get::<_, String>(1))?
        .collect::<rusqlite::Result<_>>()?;
    if existing.is_empty() {
        tracing::debug!(
            target: TRACE_TARGET,
            "v49: archived_memories table does not exist (test fixture or \
             deployment-without-archive); skipping column extension"
        );
    } else {
        for (col, ddl) in &[
            (field_names::REFLECTION_DEPTH, "INTEGER"),
            ("atomised_into", "INTEGER"),
            ("atom_of", "TEXT"),
            (field_names::MEMORY_KIND, "TEXT"),
            ("entity_id", "TEXT"),
            (field_names::PERSONA_VERSION, "INTEGER"),
            ("citations", "TEXT"),
            (field_names::SOURCE_URI, "TEXT"),
            (field_names::SOURCE_SPAN, "TEXT"),
            (field_names::CONFIDENCE_SOURCE, "TEXT"),
            (field_names::CONFIDENCE_SIGNALS, "TEXT"),
            (field_names::CONFIDENCE_DECAYED_AT, "TEXT"),
            ("mentioned_entity_id", "TEXT"),
            ("version", "INTEGER"),
        ] {
            if !existing.contains(*col) {
                conn.execute(
                    &format!("ALTER TABLE archived_memories ADD COLUMN {col} {ddl}"),
                    [],
                )?;
            }
        }
    }
    Ok(())
}

pub(super) fn apply_v50(conn: &Connection) -> Result<()> {
    // v0.7.0 #1156 — per-namespace K8 quota dimension extension.
    // Extends `agent_quotas` PRIMARY KEY from `(agent_id)` to
    // `(agent_id, namespace)` via the SQLite shadow-table swap
    // idiom (SQLite cannot ALTER an existing PK in place).
    // Pre-v50 rows backfill to the `_global` namespace sentinel
    // so historical accounting is preserved verbatim. Callers
    // that don't supply a namespace continue to land on
    // `_global`, so the pre-#1156 public-API behaviour is
    // byte-for-byte preserved.
    //
    // Idempotent: probe for the `namespace` column on
    // `agent_quotas` and skip the swap when it's already
    // present. The probe also gracefully handles the case
    // where `agent_quotas` doesn't exist yet (test fixtures
    // that stamp `schema_version` past v28 without applying
    // the v28 CREATE) — `PRAGMA table_info` returns an empty
    // set, no `namespace` column is reported, and the swap
    // SQL fails open against the missing table. We additionally
    // guard against the missing-table case so those fixtures
    // continue to migrate cleanly.
    //
    // NSA CSI MCP mapping: recommendation (c) — defense-in-
    // depth blast-radius controls (per-namespace allotments
    // bound a compromised agent's reach).
    let cols: std::collections::HashSet<String> = conn
        .prepare("PRAGMA table_info(agent_quotas)")?
        .query_map([], |r| r.get::<_, String>(1))?
        .collect::<rusqlite::Result<_>>()?;
    if cols.is_empty() {
        tracing::debug!(
            target: TRACE_TARGET,
            "v50: agent_quotas table does not exist (test fixture or \
             deployment-without-quotas); skipping shadow-table swap"
        );
    } else if !cols.contains("namespace") {
        // #3344 — DROP the embed_skip memories triggers before
        // the shadow-table swap. SQLite revalidates every
        // trigger body on RENAME; a leftover
        // `memories_embed_skip_clear_on_embed` (installed by a
        // previous SCHEMA replay) fails this rebuild with
        // `no such column: NEW.embedding`. Recreate is the v96
        // arm's job (this arm runs only when starting
        // version < 50, so version >= 96 is unreachable here).
        crate::storage::embed_skip::drop_sqlite_clear_triggers(conn)?;
        conn.execute_batch(MIGRATION_V50_SQLITE)?;
    }
    Ok(())
}

pub(super) fn apply_v51(conn: &Connection) -> Result<()> {
    // v0.7.0 #1255 — `federation_nonce_cache` table for
    // persisting the `FederationNonceCache` LRU across
    // daemon restarts. `CREATE TABLE IF NOT EXISTS` so the
    // migration is replay-safe even if the operator
    // hand-rolled the table earlier.
    conn.execute_batch(MIGRATION_V51_SQLITE)?;
    Ok(())
}

pub(super) fn apply_v52(conn: &Connection) -> Result<()> {
    // v0.7.0 #1389 — `transcript_line_dedup` table for
    // sha256-keyed idempotency across the four-layer
    // capture architecture (L2 recover-on-boot + L3
    // substrate watcher + L4 `memory_capture_turn` MCP
    // tool). Closes the #1388 substrate failure mode at
    // the storage layer. `CREATE TABLE IF NOT EXISTS` so
    // the migration is replay-safe.
    conn.execute_batch(MIGRATION_V52_SQLITE)?;
    Ok(())
}

pub(super) fn apply_v53(conn: &Connection) -> Result<()> {
    // v0.7.0 R5.F5.2 (#1418) — scope the `memories_au` FTS5
    // sync trigger to (title, content, tags) so non-FTS
    // column UPDATEs (`embedding`, `access_count`,
    // `last_accessed_at`, `confidence_decayed_at`,
    // `version`) no longer churn `memories_fts` with
    // unnecessary DELETE+INSERT pairs.
    //
    // Gate the trigger swap on `memories_fts` actually
    // existing. The trigger body references `memories_fts`
    // and SQLite 3.25+'s schema-rewriting `ALTER TABLE`
    // revalidates every trigger body in the schema on
    // subsequent DDL (RENAME / DROP / etc.) — so if we
    // install `memories_au` here while `memories_fts` is
    // absent, a downstream same-transaction RENAME in
    // ANOTHER migration arm can blow up because SQLite
    // revalidates this trigger's body and fails to resolve
    // `memories_fts`. Real production paths always go
    // through `db::open` → embedded `SCHEMA` (which
    // creates `memories_fts`) → `migrate`, so `memories_fts`
    // is always present at v53 in deployed code. Test
    // fixtures that stamp `schema_version` past v0 without
    // running `SCHEMA` are the only callers that hit the
    // gate. On those, the un-scoped trigger never existed
    // either (it was created by `SCHEMA`, not by any
    // migration arm), so skipping the swap is a no-op
    // structural-correctness pin rather than a functional
    // regression. The next `db::open` against the upgraded
    // file installs the column-scoped trigger via
    // `CREATE TRIGGER IF NOT EXISTS` in `SCHEMA`.
    //
    // Idempotent — `DROP TRIGGER IF EXISTS` + recreate is
    // byte-identical on every re-apply.
    let memories_fts_exists: bool = conn
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM sqlite_master \
                 WHERE type = 'table' AND name = 'memories_fts')",
            [],
            |r| r.get(0),
        )
        .unwrap_or(false);
    if memories_fts_exists {
        conn.execute_batch(MIGRATION_V53_SQLITE)?;
    }
    Ok(())
}

pub(super) fn apply_v54(conn: &Connection) -> Result<()> {
    // v0.7.0 #1466 — one-shot backfill of tier-default expiry on
    // legacy immortal rows. Before the write-path chokepoint fix,
    // every internally-minted mid/short memory built with
    // `expires_at: None` landed with a NULL expiry, which GC
    // (`expires_at IS NOT NULL AND expires_at < now`) can never
    // reap. Stamp those rows with `created_at + tier-default TTL`
    // so they age out on the next sweep.
    //
    // The interval is derived from `Tier::default_ttl_secs()` — the
    // SAME SSOT the write path uses — and bound as a parameter, so
    // the backfill can never drift from the canonical per-tier TTL
    // and carries no hardcoded interval literal. `long` rows have no
    // TTL (`default_ttl_secs() == None`) and are left NULL.
    //
    // `strftime` emits `YYYY-MM-DDTHH:MM:SS+00:00` — the same
    // RFC3339 shape `Utc::now().to_rfc3339()` produces — so the
    // lexical comparison in `gc()` stays monotonic. Idempotent:
    // only NULL-expiry rows are touched, so a re-run finds none.
    for tier in [
        crate::models::Tier::Mid,
        crate::models::Tier::Short,
        crate::models::Tier::Long,
    ] {
        if let Some(ttl_secs) = tier.default_ttl_secs() {
            conn.execute(
                "UPDATE memories \
                        SET expires_at = strftime('%Y-%m-%dT%H:%M:%S.000000Z', created_at, ?1) \
                      WHERE expires_at IS NULL AND tier = ?2",
                params![format!("+{ttl_secs} seconds"), tier.as_str()],
            )?;
        }
    }
    Ok(())
}

pub(super) fn apply_v55(conn: &Connection) -> Result<()> {
    // v0.7.0 #1476 — federation-catchup `updated_at` index.
    // `memories_updated_since` drives every W=2 peer catchup
    // with `WHERE updated_at > ?1 ORDER BY updated_at ASC LIMIT`.
    // The query is now sargable (the OR-NULL branch was split
    // out), but without an index on `updated_at` SQLite still
    // full-scans + sorts. `idx_memories_updated_at` lets the Some
    // path use the index as a range bound and the None path read
    // in index order, each with early-stop under the LIMIT.
    // `CREATE INDEX IF NOT EXISTS` so the migration is replay-safe.
    conn.execute_batch(MIGRATION_V55_SQLITE)?;
    Ok(())
}

pub(super) fn apply_v56(conn: &Connection) -> Result<()> {
    // v0.7.0 #1579 (A2 + B6d) — composite list / archive
    // ordering indexes. The P1 perf audit measured the 100k-row
    // `storage::list` page at ~141 ms because the plan used
    // `idx_memories_expires` + USE TEMP B-TREE FOR ORDER BY;
    // walking `(priority DESC, updated_at DESC)` (optionally
    // prefixed by a `namespace` equality) in index order with
    // early-stop under LIMIT drops the same page to ~0.06 ms.
    // `CREATE INDEX IF NOT EXISTS` so the migration is
    // replay-safe.
    conn.execute_batch(MIGRATION_V56_SQLITE)?;
    // B6d — the archived_memories sibling gives the
    // namespace-filtered `list_archived` page the same
    // sort-free shape. The table is created by the v4 arm (it
    // is NOT in the bootstrap SCHEMA), so probe for it first —
    // the v49/v50 defensive precedent for synthetic fixtures
    // that stamp a schema_version without replaying v4. Real
    // ladders (fresh v0 replay or any v4+ deployment) always
    // have the table.
    let has_archive_table: bool = conn
        .prepare(PRAGMA_TABLE_INFO_ARCHIVED_MEMORIES)?
        .query_map([], |r| r.get::<_, String>(1))?
        .next()
        .is_some();
    if has_archive_table {
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_archived_ns_archived_at \
                 ON archived_memories (namespace, archived_at DESC)",
            [],
        )?;
    } else {
        tracing::debug!(
            target: TRACE_TARGET,
            "v56: archived_memories table does not exist (test fixture); \
             skipping idx_archived_ns_archived_at"
        );
    }
    Ok(())
}

pub(super) fn apply_v58(conn: &Connection) -> Result<()> {
    // v0.8.0 #1705 — recall_observations identity binding:
    // additive nullable `agent_id` + `namespace` columns (+ their
    // indexes) so the ledger SAL-parity work stamps the recalling
    // agent + namespace and rejects cross-agent recall_id replay.
    // SQLite has no `ADD COLUMN IF NOT EXISTS`, so probe each
    // column for replay-safety; probe the table first because
    // synthetic fixtures may stamp a version without replaying
    // the 0038 table-create (the v56 archived_memories precedent).
    let cols: std::collections::HashSet<String> = conn
        .prepare("PRAGMA table_info(recall_observations)")?
        .query_map([], |r| r.get::<_, String>(1))?
        .collect::<rusqlite::Result<_>>()?;
    if cols.is_empty() {
        tracing::debug!(
            target: TRACE_TARGET,
            "v58: recall_observations table absent (test fixture); \
             skipping identity columns"
        );
    } else {
        if !cols.contains("agent_id") {
            conn.execute(
                "ALTER TABLE recall_observations ADD COLUMN agent_id TEXT",
                [],
            )?;
        }
        if !cols.contains("namespace") {
            conn.execute(
                "ALTER TABLE recall_observations ADD COLUMN namespace TEXT",
                [],
            )?;
        }
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_recall_observations_agent_id \
                 ON recall_observations(agent_id)",
            [],
        )?;
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_recall_observations_namespace \
                 ON recall_observations(namespace)",
            [],
        )?;
    }
    Ok(())
}

pub(super) fn apply_v59(conn: &Connection) -> Result<()> {
    // v0.8.0 Pillar 1 (#1709) — distributed coordination substrate
    // foundation: additive `actions` / `action_edges` / `leases`
    // tables (state machine + typed DAG + lease/heartbeat). Pure
    // `CREATE TABLE/INDEX IF NOT EXISTS` — replay-safe.
    conn.execute_batch(MIGRATION_V59_SQLITE)?;
    Ok(())
}

pub(super) fn apply_v60(conn: &Connection) -> Result<()> {
    // v0.8.0 Pillar 1 (#1709) — signed-signals storage foundation:
    // additive `signals` table (typed, Ed25519-signed inter-agent
    // messages). Pure `CREATE TABLE/INDEX IF NOT EXISTS` — replay-safe.
    conn.execute_batch(MIGRATION_V60_SQLITE)?;
    Ok(())
}

pub(super) fn apply_v61(conn: &Connection) -> Result<()> {
    // v0.8.0 Pillar 1 (#1709) — attested-checkpoints storage
    // foundation: additive `checkpoints` table (conditional
    // coordination gates with Ed25519-attested resolution). Pure
    // `CREATE TABLE/INDEX IF NOT EXISTS` — replay-safe.
    conn.execute_batch(MIGRATION_V61_SQLITE)?;
    Ok(())
}

pub(super) fn apply_v62(conn: &Connection) -> Result<()> {
    // v0.8.0 Pillar 1 (#1709) — routines storage foundation:
    // additive `routines` / `routine_runs` tables (parameterised
    // action+edge templates + their per-argument-binding
    // materialisations). Pure `CREATE TABLE/INDEX IF NOT EXISTS`
    // — replay-safe.
    conn.execute_batch(MIGRATION_V62_SQLITE)?;
    Ok(())
}

pub(super) fn apply_v63(conn: &Connection) -> Result<()> {
    // v0.8.0 Pillar 2 (#1709) — typed-cognition relation
    // taxonomy extension. Full-table-rebuild of `memory_links`
    // adding `decomposes_into` / `depends_on` / `advances` to
    // the closed `relation` CHECK clause (6 -> 9). SQLite has no
    // `ALTER TABLE ADD CONSTRAINT CHECK` for a column-level
    // CHECK, so we rebuild — the same dance as the v33 (0027)
    // and v36 (`MIGRATION_V36_REBUILD_LINKS_SQL`) extensions.
    //
    // Idempotency probe: the rebuild runs only when
    // `memory_links` exists AND its declared SQL does not yet
    // carry the extended taxonomy. Fresh installs (the bootstrap
    // SCHEMA already ships the 9-relation CHECK inline) and a
    // previous run of this migration both leave the
    // `decomposes_into` substring present, so the rebuild is
    // skipped — mirrors the v36 `existing_sql.contains(...)`
    // probe.
    let memory_links_exists: bool = conn
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM sqlite_master \
                 WHERE type = 'table' AND name = 'memory_links')",
            [],
            |r| r.get(0),
        )
        .unwrap_or(false);
    if memory_links_exists {
        let existing_sql: String = conn
            .query_row(
                "SELECT sql FROM sqlite_master \
                     WHERE type = 'table' AND name = 'memory_links'",
                [],
                |r| r.get(0),
            )
            .unwrap_or_default();
        let needs_rebuild =
            !existing_sql.contains(crate::models::MemoryLinkRelation::DecomposesInto.as_str());
        if needs_rebuild {
            // Full rebuild: table CHECK is still the pre-v63
            // 6-relation set. The migration SQL also drops the
            // stale v23 relation RAISE triggers (see below).
            conn.execute_batch(MIGRATION_V63_SQLITE)?;
        } else {
            // Fresh install / replay: the table already carries
            // the 9-relation CHECK inline from the bootstrap
            // SCHEMA, so no rebuild is needed — BUT the legacy
            // v23 RAISE triggers (`memory_links_ck_relation_*`,
            // migration 0023) can still be present from the v23
            // ladder arm, and they enforce the OLD six-relation
            // set with a `RAISE(ABORT, ...)`. Left in place they
            // would refuse `decomposes_into` / `depends_on` /
            // `advances` even though the column CHECK admits
            // them. Drop them so the column-level CHECK is the
            // sole relation gate post-v63 (matches the rebuild
            // path, which drops them too).
            conn.execute_batch(
                "DROP TRIGGER IF EXISTS memory_links_ck_relation_ins; \
                     DROP TRIGGER IF EXISTS memory_links_ck_relation_upd;",
            )?;
        }
    }
    Ok(())
}
