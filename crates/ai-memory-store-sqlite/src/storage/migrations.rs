// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! SQLite schema definition + migration ladder. v0.7.0 L0.5-3
//! extracted the `SCHEMA` constant, the `MIGRATION_V*_SQLITE`
//! include-bytes constants, the `CURRENT_SCHEMA_VERSION` parallel
//! constant, and the `migrate` function out of `src/db.rs` into
//! this sub-module. Pure refactor — semantics unchanged. The
//! `MAX_SUPPORTED_SCHEMA` constant in `cli::boot` must still bump
//! in lockstep with [`CURRENT_SCHEMA_VERSION`] (current value: 113).
//! Versions 45/46 are reserved for sibling provenance-write landings
//! (Gaps 1+2, #884/#885); this crate jumps 44 → 47 for Gap 3 (#886).
//! v48 (Track D #933) adds the `federation_push_dlq` table so quorum-
//! broadcast fanout failures can be replayed by the new
//! `replay_federation_push_dlq` worker.
//! v51 (#1255) adds the `federation_nonce_cache` table so the
//! `FederationNonceCache` LRU persists across daemon restarts —
//! pre-#1255 every restart opened a fresh replay window for any
//! `(body, sig, nonce)` tuple captured before the restart.
//! v52 (#1389) adds the `transcript_line_dedup` table backing the
//! sha256-keyed idempotency layer for the four-layer capture
//! architecture (L2 recover-on-boot + L3 substrate watcher + L4
//! `memory_capture_turn` MCP tool). Closes the #1388 substrate
//! failure mode at the storage layer.

use super::embed_skip::{self, TRIGGER_CLEAR_ON_CONTENT, TRIGGER_CLEAR_ON_EMBED};
use anyhow::{Context, Result};
use rusqlite::{Connection, params};

mod pqc_prep_upgrades;
mod w2e_upgrades;
pub(crate) use pqc_prep_upgrades::ensure_pqc_prep_schema_upgrades;
pub(crate) use w2e_upgrades::ensure_w2e_schema_upgrades;

/// Canonical schema-version probe — shared by both SAL adapters,
/// `ai-memory boot`, and `schema-init` (#1558 batch 6).
pub use crate::store::sal_sql_consts::SELECT_SCHEMA_VERSION_SQL;

/// Column-introspection statement shared by the additive-column
/// migration arms (one spelling; pm-v3.1 hardcoded-literal gate,
/// #1558 wave 4).
const PRAGMA_TABLE_INFO_MEMORIES: &str = "PRAGMA table_info(memories)";

/// Column-existence probe for the `archived_memories` table — one
/// spelling shared by the v49 / v63 / v64 archive-mirror migration
/// arms (pm-v3.1 hardcoded-literal gate).
const PRAGMA_TABLE_INFO_ARCHIVED_MEMORIES: &str = "PRAGMA table_info(archived_memories)";

/// Tracing target for the sqlite migration ladder (the
/// `store::postgres` `TRACE_TARGET` precedent — one named const, no
/// scattered target literals).
const TRACE_TARGET: &str = "ai_memory::storage::migrations";

pub mod backup_and_backfill;
mod rungs_v02_v35;
mod rungs_v36_v63;
mod rungs_v64_v89;
mod rungs_v90_v109;
pub mod schema;
pub mod sql_consts;

use self::backup_and_backfill::database_holds_durable_rows;
pub use self::backup_and_backfill::snapshot_before_migration;
pub use self::backup_and_backfill::{
    backfill_memory_cids, migrate_v34_backfill_chain, pre_migration_backup_infix_for_tests,
};
pub(super) use self::schema::SCHEMA;

// v17 = v0.6.3.1 (P4, audit G1) governance.inherit backfill.
// v18 = v0.6.3.1 (P2, audit G4/G5/G13) data-integrity hardening:
//       embedding_dim guard, archive lossless, magic-byte header.
// v19 = v0.6.3.1 (P5, audit G9) webhook event-types column +
//       per-subscriber filter.
// v20 = v0.6.4-009 (NHI guardrails phase 1) capability-expansion
//       audit_log table.
// v21 = v0.7.0 K2 pending_actions timeout sweeper:
//       `default_timeout_seconds` + `expired_at` columns plus a
//       composite (status, requested_at) index to bound the sweep
//       cost.
// v22 = v0.7.0 I1 (attested-cortex epic) `memory_transcripts` BLOB
//       store with zstd-3 content blobs. Substrate for I2 (join
//       table), I3 (archive→prune lifecycle), I4 (memory_replay),
//       I5/R5 (pre_store extraction hook).
// v23 = v0.7.0 H2 (attested-cortex epic, outbound link signing)
//       `memory_links.attest_level` TEXT column ("unsigned" |
//       "self_signed" | "peer_attested"). The companion `signature`
//       BLOB column shipped dead in v15 and is now live. H3+H4 will
//       layer inbound verification + the `memory_verify` MCP tool on
//       top of this column.
// v24 = v0.7.0 I2 (attested-cortex epic) `memory_transcript_links`
//       join table establishing the m:n relationship between
//       `memories` and the `memory_transcripts` substrate from I1
//       (v22). Optional (span_start, span_end) byte offsets address a
//       sub-region of the decompressed transcript. ON DELETE CASCADE
//       on both foreign keys keeps the table free of dangling rows
//       when memories are deleted or I3's archive->prune lifecycle
//       removes transcripts. Substrate for I4 (memory_replay) and
//       I5/R5 (pre_store extraction hook).
// v25 = v0.7.0 I3 (attested-cortex epic) per-namespace transcript TTL
//       with archive->prune lifecycle. Adds the `archived_at TEXT`
//       column on `memory_transcripts` (NULL = live, RFC3339 = the
//       moment the sweeper marked the row archived) plus a partial
//       index on archived rows so the prune-phase scan is bounded.
//       The lifecycle sweeper itself lives in `transcripts.rs` and
//       runs on a 10-minute cadence from `daemon_runtime`. Per-
//       namespace TTL overrides arrive via the `[transcripts]`
//       config section (`config.rs`) and are resolved against the
//       transcript's namespace at sweep time.
// v29 = v0.7.0 Task 1/8 (recursive learning) — `memories.reflection_depth`
//       INTEGER NOT NULL DEFAULT 0 column. Depth in the substrate-native
//       reflection recursion tree; 0 for caller-minted (or pre-v0.7.0)
//       rows. ALTER TABLE emitted from Rust (SQLite has no `ADD COLUMN
//       IF NOT EXISTS`); fresh-schema installs pick it up inline from
//       the `SCHEMA` constant above.
// v30 = v0.7.0 (issue #691) — `governance_rules` table backing the
//       substrate-level agent-action rules engine. Seed rules R001-R004
//       land at `enabled=0`; operator activates with `ai-memory rules
//       enable <id> --sign`. CREATE TABLE IF NOT EXISTS + INSERT OR
//       IGNORE on seed — fully idempotent.
// v31 = v0.7.0 L1-1 (typed MemoryKind::Reflection enum) —
//       `memories.memory_kind TEXT NOT NULL DEFAULT 'observation'` column.
//       First-class typed kind discriminator; `Observation` (default) for all
//       pre-v31 rows, `Reflection` for memories minted by `memory_reflect` or
//       the curator reflection pass. ALTER TABLE emitted from Rust; the SQL
//       file holds the idempotent backfill (metadata.type='reflection' →
//       memory_kind='reflection') plus the supporting index. Originally
//       authored as v30 on l1/typed-memorykind; renumbered to v31 during
//       the L1 wave merge after substrate-rules (issue #691) took v30.
// v32 = v0.7.0 L1-5 — Agent Skills ingestion substrate (Pillar 1.5).
//       `skills` table (id, namespace, name, description, license,
//       compatibility, allowed_tools, metadata, body_blob, digest,
//       signature, signing_agent, created_at, superseded_by) +
//       `skill_resources` table (skill_id, resource_path, resource_kind,
//       content_blob, digest, signature) + indexes. Fully idempotent
//       (CREATE TABLE IF NOT EXISTS + CREATE INDEX IF NOT EXISTS).
//       Reverse migration drops both tables; MCP skill tools disappear
//       from the registry automatically. Originally authored as v30 on
//       l1/agent-skills; renumbered to v32 during the L1 wave merge.
// v33 = v0.7.0 v0.7.1-fold (#687/#688) — promote
//       `memory_links.relation` validation from v23 RAISE triggers to a
//       SQL-side CHECK constraint baked into the column definition.
//       Decision memory `65ba07f6`; backlog memory `7b279df3`. Folds
//       the v0.7.1 hardening carry-forward into v0.7.0 per the
//       2026-05-13 operator directive. SQLite has no `ALTER TABLE ADD
//       CONSTRAINT CHECK` for an existing column, so the migration is
//       a full-table-rebuild: CREATE TABLE memory_links_new (with
//       CHECK clause) → INSERT SELECT → DROP indexes/triggers/old
//       table → RENAME → recreate indexes + attest_level triggers.
//       The v23 relation triggers are dropped and not recreated; the
//       column-level CHECK supersedes them.
// v34 = v0.7.0 V-4 closeout (#698) — add SQL-side cross-row hash
//       chain to `signed_events`. Adds `prev_hash BLOB` + `sequence
//       INTEGER` columns plus a UNIQUE index on sequence. Per-row
//       Ed25519 signatures (the existing `signature` column) remain
//       as defense-in-depth; the cross-row chain becomes the LOAD-
//       BEARING tamper-evidence property in the SQL substrate.
//       SQLite has no `ALTER TABLE ADD COLUMN IF NOT EXISTS`, so the
//       ALTERs are emitted from Rust via column-existence probes;
//       the SQL file (`0028_v07_signed_events_chain.sql`) holds the
//       supporting UNIQUE INDEX. Backfill runs in
//       `migrate_v34_backfill_chain` because the row-by-row
//       prev_hash computation needs the application-layer
//       canonical-bytes encoding (`signed_events::
//       canonical_chain_bytes`). Idempotent — re-running on an
//       already-backfilled DB is a no-op (probes detect the columns
//       and the existence of populated sequence rows).
// v35 = v0.7.0 QW-3 — context-offload substrate primitive. Adds
//       `offloaded_blobs` table backing the offload+deref engine
//       in `src/offload/`. v0.8.0 short-term-context-compression
//       (Mermaid canvas + auto-cadence + node_id integration) will
//       build on this plumbing. CREATE TABLE IF NOT EXISTS +
//       CREATE INDEX IF NOT EXISTS — fully idempotent.
// v36 = v0.7.0 WT-1-A — substrate-level atomisation foundation. Adds
//       `memories.atomised_into INTEGER` + `memories.atom_of TEXT
//       REFERENCES memories(id)` for the WT-1-B atomisation primitive,
//       plus a `derives_from` extension to the `memory_links.relation`
//       closed-taxonomy CHECK constraint. The ALTERs on `memories` are
//       emitted from Rust (SQLite has no `ADD COLUMN IF NOT EXISTS`).
//       The CHECK extension is a full-table-rebuild on `memory_links`
//       (column-level CHECK can't be ALTERed on an existing column on
//       SQLite — same dance as v33's 0027 migration). The SQL file
//       (`0030_v07_atomisation.sql`) holds the supporting partial
//       indexes. Pure additive on legacy data: every pre-v36 row has
//       `atomised_into IS NULL` and `atom_of IS NULL`. The first hard
//       prereq for WT-1-B (atomisation pass) through WT-1-G.
// v37 = v0.7.0 QW-2 — Persona-as-artifact substrate primitive. Adds
//       `memories.entity_id TEXT NULL` + `memories.persona_version
//       INTEGER NULL` columns plus the partial index
//       `idx_personas_by_entity` covering Persona-kind rows. The
//       ALTERs are emitted from Rust (SQLite has no `ADD COLUMN IF
//       NOT EXISTS`); the SQL file holds the supporting partial
//       index. Substrate for System Y-pattern L3 personas; non-
//       Persona rows keep NULL payloads with no backfill.
// v38 = v0.7.0 Form 4 — fact-provenance closeout (issue #757). Adds
//       `memories.citations TEXT NOT NULL DEFAULT '[]'` (JSON array of
//       Citation objects), `memories.source_uri TEXT NULL` (first-class
//       URI-form pointer to the cited source body, distinct from the
//       existing `source` role-label column), and
//       `memories.source_span TEXT NULL` (JSON-encoded `{start,end}`
//       byte-range into the parent source body, populated by the
//       WT-1-B atomisation writer for atom-grain span fact-provenance).
//       The ALTERs are emitted from Rust (SQLite has no `ADD COLUMN IF
//       NOT EXISTS`); the SQL file holds the supporting partial index
//       `idx_memories_source_uri`. Pure additive on legacy rows.
// v39 = v0.7.0 Form 5 — auto-confidence + shadow-mode + calibration
//       tooling closeout (issue #758). Adds three columns on `memories`
//       (`confidence_source TEXT NOT NULL DEFAULT 'caller_provided'`,
//       `confidence_signals TEXT NULL`, `confidence_decayed_at TEXT NULL`)
//       plus the `confidence_shadow_observations` table backing the
//       shadow-mode telemetry pipeline. The ALTERs on `memories` are
//       emitted from Rust (SQLite has no `ADD COLUMN IF NOT EXISTS`);
//       the SQL file holds the supporting table + partial index. Pure
//       additive on legacy rows; the auto-derive engine is opt-in via
//       `AI_MEMORY_AUTO_CONFIDENCE=1` so the column stays at
//       'caller_provided' until operators flip the switch.
// v40 = v0.7.0 Cluster-C SEC-3 closeout (issue #767) — adds the
//       `signed_events_dlq` table backing the deferred-audit drainer's
//       new dead-letter-queue path. Pre-Cluster-C the drainer dropped
//       failed appends silently; with v40 in place the sink retries
//       classified sequence races within the same call, then attempts
//       `signed_events_dlq` on exhaustion or non-race failure. A failed
//       DLQ INSERT still returns an error; journal-backed admission keeps
//       the spool evidence. Pure additive on legacy data — fresh installs
//       inherit the table via the bootstrap SCHEMA; pre-v40 deployments
//       pick it up here. v1.0.0 has no replay/deletion CLI.
// v41 = v0.7.0 Cluster G — shadow-mode retention + denormalised
//       `source` column + compound `(namespace, source, observed_at)`
//       index supporting the calibration scan (issue #767, PERF-4 +
//       PERF-12). The ALTER adding `source` is emitted from Rust
//       (SQLite has no `ADD COLUMN IF NOT EXISTS`); the SQL file
//       0035 holds the compound index. The backfill UPDATE
//       (copying `memories.source` into legacy observation rows)
//       runs from Rust so the column-existence probe gates it.
//       Pure additive — every pre-Cluster-G observation row keeps
//       its existing fields; the new `source` column lands with the
//       backfill or `'unknown'` (defense in depth) for orphan rows
//       whose source memory has already been CASCADE-deleted.
//       (Renumbered from v40 to v41 during rebase onto trunk: Cluster C
//       SEC-3 closeout #770 landed first and claimed v40 for the
//       `signed_events_dlq` table.)
// v42 = v0.7.0 polish PERF-8 (issue #781) — auto-persona indexed
//       entity-id column replacing the content `LIKE '%entity_X%'`
//       full-table scan. Adds `memories.mentioned_entity_id TEXT` +
//       partial index `WHERE memory_kind = 'reflection'`. The
//       ALTER lives in Rust (SQLite has no `ADD COLUMN IF NOT EXISTS`);
//       the SQL file 0036 holds the partial index. Backfill (extracting
//       the entity descriptor from `metadata.entity_id` or a
//       `[entity:X]` title marker on pre-existing reflection rows) also
//       runs from Rust so the column-existence probe gates it. Pure
//       additive — non-tagged legacy reflections stay at NULL (they
//       were never matchable by the previous LIKE path either).
//       Column-name deliberately distinct from the QW-2 `entity_id`
//       column (which is reserved for Persona-row attribution); PERF-8
//       reads the OPPOSITE direction (the entity an observation /
//       reflection MENTIONS).
// v45 = v0.7.0 Provenance Gap 1 (issue #884) — optimistic-concurrency
//       `memories.version BIGINT NOT NULL DEFAULT 1` column. ALTER
//       TABLE emitted from Rust (SQLite has no `ADD COLUMN IF NOT
//       EXISTS`). Every mutation through `storage::update` bumps
//       `version`; concurrent updates pass `expected_version` (MCP
//       `memory_update` param) or `If-Match: <version>` (HTTP) and
//       receive a typed CONFLICT envelope when stored value has
//       drifted. Pure additive on legacy rows.
// v46 = v0.7.0 Provenance Gap 2 (issue #885) — backfill of the
//       first-class `memories.source_uri` column from
//       `metadata.source_uri` and `citations[0].uri`. The column
//       itself + the partial `idx_memories_source_uri` index shipped
//       at v38 (`0032_v07_form4_provenance.sql`); this arm only
//       promotes the URI from legacy storage so reciprocal queries
//       hit the index. Pure additive on rows that already populated
//       the column.
// v47 = v0.7.0 Provenance Gap 3 (issue #886) — recall-consumption
//       observation tier (sibling-agent landing).
// v48 = v0.7.0 Track D #933 — `federation_push_dlq` table backing the
//       quorum-broadcast fanout dead-letter queue. Every per-peer
//       fanout failure inside `broadcast_store_quorum` lands a row;
//       the new `replay_federation_push_dlq` worker (spawned alongside
//       the catchup loop in `daemon_runtime::spawn_catchup_loop_with_store`)
//       polls every N seconds and re-attempts `post_once`, stamping
//       `replayed_at` on Ack. Pure additive CREATE TABLE IF NOT
//       EXISTS + indexes — fully idempotent.
//
//   * v50 — #1156, per-namespace K8 quota dimension extension. Extends
//       the `agent_quotas` table PRIMARY KEY from `(agent_id)` to
//       `(agent_id, namespace)` via the canonical SQLite shadow-table
//       swap idiom. Pre-existing rows backfill to the `_global`
//       namespace sentinel so the historical accounting is preserved
//       verbatim. The `_global` sentinel is outside the validated
//       namespace charset so no caller-supplied namespace can collide.
//       Idempotent via `PRAGMA table_info` probe for the `namespace`
//       column in the migration arm. NSA CSI mapping: recommendation
//       (c) — defense-in-depth blast-radius controls on a compromised
//       or misbehaving agent.
//
//   * v53 — R5.F5.2 (#1418), 2026-05-30 perf-audit closeout. Scope the
//       `memories_au` FTS5 sync trigger to (title, content, tags) so
//       hot-path UPDATEs that touch non-FTS columns (`embedding`,
//       `access_count`, `last_accessed_at`, `confidence_decayed_at`,
//       `version`) no longer pay 2 unnecessary FTS5 row ops per
//       UPDATE. 100k-row embed-backfill = 200k spurious FTS5 row ops
//       eliminated; `touch_many` for K=10 recalls drops 5-10x wall
//       cost. Pure DDL — DROP TRIGGER + recreate with `AFTER UPDATE
//       OF title, content, tags` column scope. Idempotent.
//
//   * v56 — #1579 (A2 + B6d), 2026-06-10 perf final-gate remediation.
//       Composite list / archive ordering indexes:
//       `idx_memories_list_order (priority DESC, updated_at DESC)`,
//       `idx_memories_ns_list_order (namespace, priority DESC,
//       updated_at DESC)`, and `idx_archived_ns_archived_at
//       (namespace, archived_at DESC)`. Paired with the sargable
//       rewrite of `storage::list` (the OR-NULL filter arms became
//       distinct prepared shapes) so the planner walks an index in
//       ORDER BY order with early-stop under LIMIT instead of
//       `idx_memories_expires` + USE TEMP B-TREE FOR ORDER BY
//       (P1-measured 141 ms -> 0.06 ms at 100k rows). Pure additive
//       CREATE INDEX IF NOT EXISTS — fully idempotent.
//
//   * v63 — #1709 (v0.8.0 Pillar-2 Typed Cognition). Extend the closed
//       `memory_links.relation` CHECK taxonomy with `decomposes_into`
//       (parent -> child structural), `depends_on` (sibling ordering /
//       prerequisite), and `advances` (child -> ancestor progress) so
//       the Goal/Plan/Step MemoryKind vocabulary can be wired into a
//       typed plan graph. 6 -> 9 relations. SQLite has no column-level
//       `ADD CONSTRAINT CHECK`, so this is a full-table-rebuild on
//       `memory_links` (the same dance as v33's 0027 + v36's
//       `MIGRATION_V36_REBUILD_LINKS_SQL`). The rebuild SQL
//       (`0053_v63_memory_links_typed_cognition_relations.sql`) is
//       gated behind an `existing_sql.contains('decomposes_into')`
//       idempotency probe so fresh installs (the bootstrap SCHEMA ships
//       the 9-relation CHECK inline) and replays skip it. Pre-existing
//       link rows are preserved verbatim — the extension only widens
//       the accepted set.
//
//   * v67 = #1720 A1 (v0.8.0 Workstream-A) — index `metadata.target_agent_id`
//       so the A2 owner-keyed `private` visibility clause can resolve
//       inbox/share rows via `agent_id_idx = ?caller OR
//       target_agent_id_idx = ?caller` as a real two-column index
//       lookup rather than a per-row json-extract scan. Mirrors the v14
//       `agent_id_idx` precedent exactly: a probe-then-add VIRTUAL
//       generated column (`json_extract(metadata, '$.target_agent_id')`
//       guarded by `json_valid(metadata)`) plus
//       `idx_memories_target_agent_id`. ADD COLUMN of a VIRTUAL
//       generated column is in-place — it spends no row bytes and does
//       NOT rebuild the table, so the `memories` CHECK triggers + every
//       existing index survive. This unit ONLY adds the column + index;
//       the visibility-predicate change itself is A2 (separate). Postgres
//       twin (`migrate_v67`) uses a STORED generated column because
//       Postgres has no VIRTUAL generated columns.
/// Current schema tip — the single source of truth for the sqlite
/// schema version. The literal lives HERE and nowhere else on the
/// sqlite side; every migration arm/gate/stamp/meta entry references
/// this constant (or the `current_schema_version()` accessor) by name,
/// for schema reporting and compatibility checks. Settled ladder arms still
/// gate on their own literal rung so adding v98 cannot make a v96 database
/// skip v97.
pub const CURRENT_SCHEMA_VERSION: i64 = 113;

/// v1.0.0 #2555 — the ABSOLUTE upper ceiling for a `schema_version` stamp,
/// the single source of truth shared by the SQL-side `CHECK` constraint (the
/// v92 forward migration + the bootstrap `SCHEMA`, and the postgres twin) and
/// the read-time poison classifier
/// ([`crate::storage::schema_guard::SchemaStamp::Poisoned`]).
///
/// # Why this exists (2026-08-30)
///
/// `schema_version` was an UNCONSTRAINED integer and therefore a fleet
/// kill-switch: `INSERT INTO schema_version VALUES (2147483647)` is permanent,
/// reads back through `COALESCE(MAX(version), 0)`, and — on a SHARED postgres
/// cluster where the ai-memory role has full DML — takes EVERY daemon down at
/// once via the #2445 schema-ahead DENY, with no in-product recovery. The
/// `CHECK (version <= MAX_SCHEMA_VERSION)` rejects such a write at the boundary
/// (fail closed), and any stamp that is nonetheless observed ABOVE this ceiling
/// (a legacy database poisoned before this migration shipped, or one on a
/// backend where the constraint could not be retrofitted) is classified as a
/// POISONED LEDGER — a different failure from a legitimate downgrade — and
/// routed to the operator-gated repair verb rather than the "run a newer
/// binary" remediation.
///
/// # Why 100_000
///
/// The ladder tip is `94` after the ENTIRE project history (single-digit
/// growth per release), so 100,000 is on the order of a thousand
/// product-lifetimes of schema evolution — permanently unreachable by a real
/// ladder, which keeps the ceiling from ever rejecting a legitimate future
/// stamp (a newer binary writing a genuinely newer schema stays FAR below it
/// and classifies as an ordinary downgrade). Yet it sits four orders of
/// magnitude below `i32::MAX` (2,147,483,647), so every fabricated / overflow
/// value in the #2555 poison class is rejected at write time and named as
/// poison at read time. It is a PERMANENT ceiling: shipping a schema beyond it
/// would be a deliberate, breaking change requiring a new migration — which,
/// four orders of magnitude away, will never arise in practice.
pub use crate::models::vocab::MAX_SCHEMA_VERSION;

/// v0.7.0 refactor PR-1 (#793) — schema-pins SSOT.
///
/// Test-facing helper exposing the SAME constant the migration ladder
/// is anchored to (`CURRENT_SCHEMA_VERSION`). Integration tests that
/// previously embedded the literal `43` should call this helper instead,
/// so the next schema bump touches ONE constant and the test fixtures
/// pick the new value up automatically. The function deliberately
/// returns `i64` to match the constant type and the value bound by
/// the migration query.
#[must_use]
pub const fn current_schema_version_for_tests() -> i64 {
    CURRENT_SCHEMA_VERSION
}

/// v0.7.x (#1154) — production-facing alias exposing the same SSOT
/// constant. Used by [`crate::mcp::server_identity`] to publish the
/// schema version in the MCP-initialize-handshake signed identity
/// block. The `_for_tests` variant above remains for backwards
/// compatibility with existing test call sites.
#[must_use]
pub const fn current_schema_version() -> i64 {
    CURRENT_SCHEMA_VERSION
}

/// v1.0.0 #2555 — the absolute upper ceiling a `schema_version` stamp may not
/// exceed, exposed for the schema-guard poison classifier and cross-surface
/// regression tests. See [`MAX_SCHEMA_VERSION`] for the rationale.
#[must_use]
pub const fn max_schema_version() -> i64 {
    MAX_SCHEMA_VERSION
}

pub(super) const SQL_CLEAR_SCHEMA_VERSION: &str = "DELETE FROM schema_version";

fn clear_trigger_count(conn: &Connection) -> rusqlite::Result<i64> {
    conn.query_row(
        "SELECT COUNT(*) FROM sqlite_master WHERE type = 'trigger' AND name IN (?1, ?2)",
        params![TRIGGER_CLEAR_ON_CONTENT, TRIGGER_CLEAR_ON_EMBED],
        |row| row.get(0),
    )
}

/// #4078 / #8679 - run the trigger-gap repair under the writer lock; it stays
/// here, the only caller module (#4324 pin). `true` when it ran, `false` when
/// a racing open repaired first: the gap is re-probed UNDER the lock because
/// the repair also clears the derived `embed_skip` cache. A lock, probe, DDL
/// or commit failure propagates and the guard rolls back (ERRORS-02).
pub fn repair_under_writer_lock(conn: &Connection) -> Result<bool> {
    let repair_txn = super::connection::WriteTxn::begin_exclusive(conn)?;
    if clear_trigger_count(conn).context("re-probe the embed_skip clear triggers")? == 2 {
        return Ok(false);
    }
    embed_skip::repair_sqlite_after_trigger_gap(conn)?;
    repair_txn.commit()?;
    Ok(true)
}

// COVERAGE: per-version ALTER/CREATE branches inside this function
// are guarded by `has_X` column-existence probes and `IF NOT EXISTS`
// markers. When the canonical SCHEMA constant already ships a target
// column or table (which it does for every column added between v2..v15
// because the live SCHEMA was rewritten in v0.6 to ship the v15 shape
// inline), those inner ALTER/CREATE statements are dead code in
// practice — they only fire on a pre-v4 deployment that was never
// migrated through v4's CREATE TABLE archived_memories statement.
// The historical replay test (`historical_replay_from_v1_reaches_
// current_schema`) walks the v1 → v29 ladder and exercises every
// `if version < N` arm, but the *inner* ALTERs that the v4 CREATE
// already produces inline are unreachable from v1 (the v4 CREATE
// ships them in one go). This is a documented structural cap per
// L0.7 playbook §3c — the function's `?` Err-arm closures on every
// `conn.execute_batch(...)?` are similarly unreachable without
// semantic SQL-fault injection.
#[allow(clippy::too_many_lines)]
pub fn migrate(conn: &Connection) -> Result<()> {
    crate::storage::record_stop::ensure_live_schema_gate_registered();
    // v1.0.0 #2445 — tri-state, never `.unwrap_or(0)`. The pre-#2445 form
    // collapsed a READ ERROR into "fresh", and the pre-migration safety
    // snapshot below is gated on `version > 0` — so an unreadable stamp
    // replayed the whole v1 -> tip ladder over a POPULATED database WITH THE
    // SNAPSHOT SUPPRESSED. An absent `schema_version` relation still reads as
    // 0 (a genuinely fresh database); a failed READ now propagates.
    // v1.0.0 #2564 — `operable_version`, never `version()`. #2445 closed the
    // "stamp too HIGH" hole; a stamp too LOW was the strictly better attack and
    // was undefended: `DELETE FROM schema_version` reads as 0 through
    // `COALESCE(MAX(version), 0)`, which replays the ENTIRE v1 -> tip ladder
    // over a POPULATED database with the pre-migration safety snapshot below
    // SUPPRESSED (it was gated on `version > 0`). A ZEROED stamp now refuses
    // here with a typed error instead of resolving to a permissive `0`.
    let version = super::connection::probe_schema_stamp(conn)?.operable_version(
        super::schema_guard::BACKEND_SQLITE,
        conn.path().unwrap_or(""),
    )?;

    // v1.0.0 #2555 — POISON guard, before the #2445 downgrade DENY: a stamp
    // ABOVE `MAX_SCHEMA_VERSION` is a fabricated/corrupted ledger, not a
    // legitimate downgrade, so it must not be handed to `evaluate` (which would
    // offer the "run a newer binary" remediation that cannot recover it).
    // Defense-in-depth behind the pre-bootstrap gate in `db::open`.
    super::schema_guard::assert_schema_not_poisoned(
        version,
        super::schema_guard::BACKEND_SQLITE,
        conn.path().unwrap_or("<in-memory>"),
    )?;

    // v1.0.0 #2445 — DOWNGRADE guard, defense-in-depth behind the pre-bootstrap
    // gate in `db::open`. `>` refuses (this binary would write a schema it does
    // not understand); `==` keeps the historical no-op fast path byte-for-byte.
    if version > CURRENT_SCHEMA_VERSION {
        super::schema_guard::evaluate(
            version,
            CURRENT_SCHEMA_VERSION,
            super::schema_guard::BACKEND_SQLITE,
            conn.path().unwrap_or("<in-memory>"),
        )?;
        // The hatch authorised this database: leave it EXACTLY as found. The
        // ladder must not run, and the bootstrap DDL must not be replayed.
        return Ok(());
    }
    if version == CURRENT_SCHEMA_VERSION {
        // #4078: older binaries stamped v100 after dropping the v96 clear
        // triggers. Repair that derived state even when no ladder runs.
        // Probe first so a healthy store does not take another writer lock.
        let clear_trigger_count = clear_trigger_count(conn)?;
        if clear_trigger_count != 2 {
            // #8677: the repair mutates the database, so the safety-snapshot
            // contract holds here too (from == to: the schema does not move).
            // Taken before the writer lock, like the ladder snapshot below.
            if let Some(snapshot) =
                snapshot_before_migration(conn, version, CURRENT_SCHEMA_VERSION)?
            {
                tracing::info!(
                    from_version = version,
                    to_version = CURRENT_SCHEMA_VERSION,
                    snapshot = %snapshot.display(),
                    "pre-repair database snapshot written"
                );
            }
            // ERRORS-02: propagate DDL/commit failures; the guard rolls back
            // both definitions together if repair cannot complete.
            repair_under_writer_lock(conn)?;
        }
        return Ok(());
    }

    // Pre-migration safety snapshot. A `version > 0` stamp means this is a
    // pre-existing, populated DB about to be schema-mutated by the ladder
    // below (a fresh DB stamps 0 and has nothing to lose, so it is
    // skipped). Many ladder arms are irreversible — restore-from-backup
    // is their only rollback path, so we take that backup HERE, before
    // any schema mutation, rather than leaving it to an external step.
    //
    // #3158 (v1.0.0) — the authoritative, ARM-DERIVED list lives in
    // `migration_meta::MIGRATION_LADDER` (`reversible: false`), which is
    // pinned one-row-per-arm by the `arch_8_*` tests. Do NOT re-inline a
    // short list here — read the matrix. Two of those arms destroy
    // caller-visible data (`DataLossRisk::Column`): v43 (rewrites
    // pre-existing `memory_links.attest_level` values) and v50 (the
    // agent_quotas PK widening).
    // v1.0.0 #2564 (a) — the gate is no longer `version > 0` ALONE. A stamp of
    // 0 on a database that holds durable rows now refuses above, but a legacy
    // pre-v2 database legitimately stamps 0 AND holds rows, and it is exactly
    // the database with the longest ladder still to replay — precisely the one
    // that most needs a snapshot. Probe for durable rows so the snapshot can
    // never again be suppressed on a populated database.
    if (version > 0 || database_holds_durable_rows(conn)?)
        && let Some(snapshot) = snapshot_before_migration(conn, version, CURRENT_SCHEMA_VERSION)?
    {
        tracing::info!(
            from_version = version,
            to_version = CURRENT_SCHEMA_VERSION,
            snapshot = %snapshot.display(),
            "pre-migration database snapshot written"
        );
    }

    let write_txn = super::connection::WriteTxn::begin_exclusive(conn)?;
    let result = (|| -> Result<()> {
        // #3344 — drop leftover bootstrap `embed_skip` memories triggers
        // BEFORE any ladder ALTER / shadow-table rebuild. SQLite 3.25+
        // revalidates every trigger body on RENAME / ALTER; a trigger
        // whose WHEN clause names `NEW.embedding` blows up on a
        // mid-ladder `memories` table that has not grown that column
        // yet (v3). Idempotent. Recreated at the migration tail for ALL
        // starting versions, and only when `embedding` exists.
        crate::storage::embed_skip::drop_sqlite_clear_triggers(conn)?;
        if version < 2 {
            rungs_v02_v35::apply_v2(conn)?;
        }
        if version < 3 {
            rungs_v02_v35::apply_v3(conn)?;
        }
        if version < 4 {
            rungs_v02_v35::apply_v4(conn)?;
        }
        if version < 5 {
            rungs_v02_v35::apply_v5(conn)?;
        }
        if version < 6 {
            rungs_v02_v35::apply_v6(conn)?;
        }
        if version < 7 {
            rungs_v02_v35::apply_v7(conn)?;
        }
        if version < 8 {
            rungs_v02_v35::apply_v8(conn)?;
        }
        if version < 9 {
            rungs_v02_v35::apply_v9(conn)?;
        }
        if version < 10 {
            rungs_v02_v35::apply_v10(conn)?;
        }
        if version < 11 {
            rungs_v02_v35::apply_v11(conn)?;
        }
        if version < 12 {
            rungs_v02_v35::apply_v12(conn)?;
        }
        if version < 13 {
            rungs_v02_v35::apply_v13(conn)?;
        }
        if version < 14 {
            rungs_v02_v35::apply_v14(conn)?;
        }
        if version < 15 {
            rungs_v02_v35::apply_v15(conn)?;
        }
        if version < 16 {
            rungs_v02_v35::apply_v16(conn)?;
        }
        if version < 17 {
            rungs_v02_v35::apply_v17(conn)?;
        }
        if version < 18 {
            rungs_v02_v35::apply_v18(conn)?;
        }
        if version < 19 {
            rungs_v02_v35::apply_v19(conn)?;
        }
        if version < 20 {
            rungs_v02_v35::apply_v20(conn)?;
        }
        if version < 21 {
            rungs_v02_v35::apply_v21(conn)?;
        }
        if version < 22 {
            rungs_v02_v35::apply_v22(conn)?;
        }
        if version < 23 {
            rungs_v02_v35::apply_v23(conn)?;
        }
        if version < 24 {
            rungs_v02_v35::apply_v24(conn)?;
        }
        if version < 25 {
            rungs_v02_v35::apply_v25(conn)?;
        }
        if version < 26 {
            rungs_v02_v35::apply_v26(conn)?;
        }
        if version < 27 {
            rungs_v02_v35::apply_v27(conn)?;
        }
        if version < 28 {
            rungs_v02_v35::apply_v28(conn)?;
        }
        if version < 29 {
            rungs_v02_v35::apply_v29(conn)?;
        }
        if version < 30 {
            rungs_v02_v35::apply_v30(conn)?;
        }
        if version < 31 {
            rungs_v02_v35::apply_v31(conn)?;
        }
        if version < 32 {
            rungs_v02_v35::apply_v32(conn)?;
        }
        if version < 33 {
            rungs_v02_v35::apply_v33(conn)?;
        }
        if version < 34 {
            rungs_v02_v35::apply_v34(conn)?;
        }
        if version < 35 {
            rungs_v02_v35::apply_v35(conn)?;
        }
        if version < 36 {
            rungs_v36_v63::apply_v36(conn)?;
        }
        if version < 37 {
            rungs_v36_v63::apply_v37(conn)?;
        }
        if version < 38 {
            rungs_v36_v63::apply_v38(conn)?;
        }
        if version < 39 {
            rungs_v36_v63::apply_v39(conn)?;
        }
        if version < 40 {
            rungs_v36_v63::apply_v40(conn)?;
        }
        if version < 41 {
            rungs_v36_v63::apply_v41(conn)?;
        }
        if version < 42 {
            rungs_v36_v63::apply_v42(conn)?;
        }
        if version < 43 {
            rungs_v36_v63::apply_v43(conn)?;
        }
        if version < 44 {
            rungs_v36_v63::apply_v44(conn)?;
        }
        if version < 45 {
            rungs_v36_v63::apply_v45(conn)?;
        }
        if version < 46 {
            rungs_v36_v63::apply_v46(conn)?;
        }
        if version < 47 {
            rungs_v36_v63::apply_v47(conn)?;
        }
        if version < 48 {
            rungs_v36_v63::apply_v48(conn)?;
        }
        if version < 49 {
            rungs_v36_v63::apply_v49(conn)?;
        }
        if version < 50 {
            rungs_v36_v63::apply_v50(conn)?;
        }
        if version < 51 {
            rungs_v36_v63::apply_v51(conn)?;
        }
        if version < 52 {
            rungs_v36_v63::apply_v52(conn)?;
        }
        if version < 53 {
            rungs_v36_v63::apply_v53(conn)?;
        }
        if version < 54 {
            rungs_v36_v63::apply_v54(conn)?;
        }
        if version < 55 {
            rungs_v36_v63::apply_v55(conn)?;
        }
        if version < 56 {
            rungs_v36_v63::apply_v56(conn)?;
        }
        if version < 58 {
            rungs_v36_v63::apply_v58(conn)?;
        }
        if version < 59 {
            rungs_v36_v63::apply_v59(conn)?;
        }
        if version < 60 {
            rungs_v36_v63::apply_v60(conn)?;
        }
        if version < 61 {
            rungs_v36_v63::apply_v61(conn)?;
        }
        if version < 62 {
            rungs_v36_v63::apply_v62(conn)?;
        }
        if version < 63 {
            rungs_v36_v63::apply_v63(conn)?;
        }
        if version < 64 {
            rungs_v64_v89::apply_v64(conn)?;
        }
        if version < 65 {
            rungs_v64_v89::apply_v65(conn)?;
        }
        if version < 66 {
            rungs_v64_v89::apply_v66(conn)?;
        }
        if version < 67 {
            rungs_v64_v89::apply_v67(conn)?;
        }
        if version < 68 {
            rungs_v64_v89::apply_v68(conn)?;
        }
        if version < 70 {
            rungs_v64_v89::apply_v70(conn)?;
        }
        if version < 71 {
            rungs_v64_v89::apply_v71(conn)?;
        }
        if version < 72 {
            rungs_v64_v89::apply_v72(conn)?;
        }
        if version < 73 {
            rungs_v64_v89::apply_v73(conn)?;
        }
        if version < 74 {
            // v74 = #1825 (additive BLAKE3 content-id)
            rungs_v64_v89::apply_const_arm_1(conn)?;
        }
        if version < 75 {
            // v75 = #1859 (lineage-DAG memory_links CIDs)
            rungs_v64_v89::apply_const_arm_2(conn)?;
        }
        if version < 76 {
            // v76 = #1828 (agent_lineage succession table)
            rungs_v64_v89::apply_const_arm_3(conn)?;
        }
        if version < 77 {
            // v77 = #1869 (recall_observations folded column)
            rungs_v64_v89::apply_const_arm_4(conn)?;
        }
        if version < 78 {
            // v78 = #1870 (model attestation substrate)
            rungs_v64_v89::apply_const_arm_5(conn)?;
        }
        if version < 79 {
            // v79 = #1942/#1941/#1945/#1834 (crypto-core stage 2)
            rungs_v64_v89::apply_const_arm_6(conn)?;
        }
        if version < 80 {
            // v80 = #1949 (custody-class + signed revocation)
            rungs_v64_v89::apply_const_arm_7(conn)?;
        }
        if version < 81 {
            rungs_v64_v89::apply_v81(conn)?;
        }
        if version < 82 {
            rungs_v64_v89::apply_v82(conn)?;
        }
        if version < 83 {
            rungs_v64_v89::apply_v83(conn)?;
        }
        if version < 84 {
            rungs_v64_v89::apply_v84(conn)?;
        }
        if version < 85 {
            rungs_v64_v89::apply_v85(conn)?;
        }
        if version < 86 {
            rungs_v64_v89::apply_v86(conn)?;
        }
        if version < 87 {
            rungs_v64_v89::apply_v87(conn)?;
        }
        if version < 90 {
            rungs_v64_v89::apply_v90(conn)?;
        }
        if version < 91 {
            rungs_v90_v109::apply_v91(conn)?;
        }
        if version < 92 {
            rungs_v90_v109::apply_v92(conn)?;
        }
        if version < 93 {
            rungs_v90_v109::apply_v93(conn)?;
        }
        if version < 94 {
            rungs_v90_v109::apply_v94(conn)?;
        }
        if version < 95 {
            rungs_v90_v109::apply_v95(conn)?;
        }
        if version < 96 {
            rungs_v90_v109::apply_v96(conn)?;
        }
        if version < 97 {
            // v97 (#3464): agent_pubkey_history + challenges.
            rungs_v90_v109::apply_v97(conn)?;
        }
        if version < 98 {
            // v98 (#3401): canonical inbox namespace.
            rungs_v90_v109::apply_v98(conn)?;
        }
        if version < 99 {
            // v99 (#3655): durable sync_peer_contact.
            rungs_v90_v109::apply_v99(conn)?;
        }
        if version < 100 {
            // v100 (#3690): title_slot_live_rows.
            rungs_v90_v109::apply_v100(conn)?;
        }
        if version < 101 {
            // v101 (#4440): a2a_tasks table.
            rungs_v90_v109::apply_v101(conn)?;
        }
        if version < 102 {
            // v102 (#8341): FTS projection guard triggers.
            rungs_v90_v109::apply_v102(conn)?;
        }
        if version < 103 {
            // v103 (#4371): clamp poisoned version counters.
            rungs_v90_v109::apply_v103(conn)?;
        }
        if version < 104 {
            // v104 (#10040): row_attestations table.
            rungs_v90_v109::apply_v104(conn)?;
        }
        if version < 105 {
            // v105 (#4024): action_transition_nonces.
            rungs_v90_v109::apply_v105(conn)?;
        }
        if version < 106 {
            // v106 (#8487): notify_dedup table.
            rungs_v90_v109::apply_v106(conn)?;
        }
        if version < 107 {
            // v107 (#9176): sync_seq table.
            rungs_v90_v109::apply_v107(conn)?;
        }
        if version < 108 {
            // v108 (#9187): federation_nonce_claims.
            rungs_v90_v109::apply_v108(conn)?;
        }
        if version < 109 {
            // v109 (#8542): at-rest daemon signature columns on pending_actions
            rungs_v90_v109::apply_const_arm_8(conn)?;
        }
        if version < 110 {
            // v110 (#10835, #10837, #10838): Day-1 Continuity Core
            // (memories/archived_memories authority_origin + falsifiers,
            // governance_rules.pinned).
            rungs_v90_v109::apply_v110(conn)?;
        }
        if version < 111 {
            // v111 (#10813, CV-A3 Option B): content-free a2a_delivery_events + retention watermark.
            crate::storage::a2a_delivery_events::migrate_v111(conn)?;
        }
        if version < 112 {
            // v112 (#10765, #10806, CV-B2/CV-B5/CV-B6): payload sidecar, sovereign_class
            // monotonic trigger + clearance grants, skills rollback + skill_outcomes.
            rungs_v90_v109::apply_v112(conn)?;
        }
        if version < CURRENT_SCHEMA_VERSION {
            // v113 (#10817, #10765): additive memories.review_due_at column + one-time
            // backfill + partial index + raw_f32_le payload_encoding trigger update.
            rungs_v90_v109::apply_v113(conn)?;
        }

        // v88 and v89 are SQLite no-ops; see rungs_v64_v89.rs for their doc-twin rationale.

        // v1.0.0 (#3113) — CORE-RELATION INTEGRITY GATE, immediately before the
        // stamp. Several arms above are gated on an existence probe (v34
        // `signed_events`, v66 `governance_rules`, v73 `signed_events.cause_hash`)
        // and SKIP when the relation is absent. Skipping is correct for a test
        // fixture that stamped a high version over a `SCHEMA`-only database, but
        // NOTHING previously distinguished that from a POPULATED database whose
        // relation was LOST (corruption / partial file-level restore / operator
        // DROP) — and the stamp below fires either way, asserting integrity
        // controls that were never applied. That is fail-OPEN.
        //
        // Reporting is unconditional (a loud WARN + a `doctor` signal); the
        // REFUSAL is opt-in via AI_MEMORY_MIGRATION_REQUIRE_CORE_TABLES. Sited
        // INSIDE the migrate transaction and BEFORE the stamp, so a refusal
        // rolls the entire ladder back: the database is left EXACTLY as found,
        // still stamped at its old version and still fully readable. The probe
        // itself reads `sqlite_master` + `COUNT(*)` and issues no DDL/DML, so
        // this gate can neither lose nor corrupt data.
        let missing_core = super::schema_integrity::report(conn, CURRENT_SCHEMA_VERSION)?;
        // Refusal requires a missing relation AND (a populated corpus OR an
        // unreadable COUNT). `Some(0)` is the documented no-brick empty
        // fixture / archive-less shape — no lost data, because no data — so
        // refusing it would brick a fresh `asi-hard` deployment (which PINS
        // enforcement on) for nothing. `None` is a failed COUNT
        // (corruption / I/O / BUSY), not "no corpus"; #3246 refuses that
        // under enforcement and propagates it otherwise so the tail cannot
        // stamp integrity as intact on the strength of a failed read.
        if super::schema_integrity::refusal_required(conn, &missing_core)? {
            return Err(anyhow::anyhow!(super::schema_integrity::refusal_message(
                &missing_core,
                CURRENT_SCHEMA_VERSION
            )));
        }

        // #4078: entry dropped these before any ALTER. The v96 arm is
        // skipped by v96-v99 stores, so restore the final definitions here
        // inside the SAME transaction, before publishing the new version. The
        // skip cache is cleared with them: rows edited while the triggers were
        // absent would otherwise keep a stale marker (L8 finding on #4078).
        crate::storage::embed_skip::repair_sqlite_after_trigger_gap(conn)?;

        conn.execute(SQL_CLEAR_SCHEMA_VERSION, [])?;
        conn.execute(
            "INSERT INTO schema_version (version) VALUES (?1)",
            params![CURRENT_SCHEMA_VERSION],
        )?;
        Ok(())
    })();

    match result {
        Ok(()) => {
            write_txn.commit()?;
            Ok(())
        }
        Err(e) => {
            write_txn.rollback();
            Err(e)
        }
    }
}

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn migrate_v98_for_test(conn: &Connection) -> Result<()> {
    sql_consts::migrate_v98(conn)
}

#[cfg(test)]
#[path = "migrations_rollback_tests.rs"]
mod rollback_tests;
