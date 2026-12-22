// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Embedded SQLite migration SQL files and direct batch-apply helpers.

use anyhow::Result;
use rusqlite::Connection;

use super::SQL_CLEAR_SCHEMA_VERSION;

pub(super) const MIGRATION_V15_SQLITE: &str = include_str!(concat!(
    env!("AI_MEMORY_WORKSPACE_ROOT"),
    "/migrations/sqlite/0010_v063_hierarchy_kg.sql"
));
// v0.6.3.1 (P4, audit G1): backfill `metadata.governance.inherit = true`
// on existing policies so downstream readers and SQL-side dashboards
// see a consistent shape after upgrade. Idempotent.
pub(super) const MIGRATION_V17_SQLITE: &str = include_str!(concat!(
    env!("AI_MEMORY_WORKSPACE_ROOT"),
    "/migrations/sqlite/0012_governance_inherit.sql"
));
// v0.6.3.1 (P2, audit G4/G5/G13): data-integrity hardening. ALTER TABLEs
// emitted from Rust because SQLite has no `ADD COLUMN IF NOT EXISTS`;
// the SQL file holds idempotent backfills + indexes.
pub(super) const MIGRATION_V18_SQLITE: &str = include_str!(concat!(
    env!("AI_MEMORY_WORKSPACE_ROOT"),
    "/migrations/sqlite/0011_v0631_data_integrity.sql"
));
// v0.6.3.1 (P5, audit G9): webhook event-types column + per-subscriber
// filter index. ADD COLUMN done inline (SQLite has no `ADD COLUMN IF NOT
// EXISTS`); SQL file holds the idempotent index batch.
pub(super) const MIGRATION_V19_SQLITE: &str = include_str!(concat!(
    env!("AI_MEMORY_WORKSPACE_ROOT"),
    "/migrations/sqlite/0013_webhook_event_types.sql"
));
// v0.6.4-009: capability-expansion audit log table. CREATE TABLE IF NOT
// EXISTS + indexes — fully idempotent.
pub(super) const MIGRATION_V20_SQLITE: &str = include_str!(concat!(
    env!("AI_MEMORY_WORKSPACE_ROOT"),
    "/migrations/sqlite/0014_v064_audit_log.sql"
));
// v0.7.0 K2: pending_actions timeout sweeper. ALTER TABLEs are emitted
// from Rust (see v21 below) because SQLite has no `ADD COLUMN IF NOT
// EXISTS`; this file just holds the idempotent index batch.
pub(super) const MIGRATION_V21_SQLITE: &str = include_str!(concat!(
    env!("AI_MEMORY_WORKSPACE_ROOT"),
    "/migrations/sqlite/0015_v07_pending_action_timeouts.sql"
));
// v0.7.0 I1 — `memory_transcripts` table backing the attested-cortex
// epic. CREATE TABLE IF NOT EXISTS + index — fully idempotent. Substrate
// for I2 (join table), I3 (archive→prune lifecycle), I4 (memory_replay),
// and I5/R5 (pre_store extraction hook).
pub(super) const MIGRATION_V22_SQLITE: &str = include_str!(concat!(
    env!("AI_MEMORY_WORKSPACE_ROOT"),
    "/migrations/sqlite/0016_v07_transcripts.sql"
));
// v0.7.0 H2 — outbound link signing. ALTER TABLE adding the
// `attest_level` column is emitted from Rust (SQLite has no
// `ADD COLUMN IF NOT EXISTS`); this file holds the idempotent
// backfill ("unsigned" for legacy rows) plus the supporting index.
pub(super) const MIGRATION_V23_SQLITE: &str = include_str!(concat!(
    env!("AI_MEMORY_WORKSPACE_ROOT"),
    "/migrations/sqlite/0017_v07_link_attest_level.sql"
));
// v0.7.0 I2 — `memory_transcript_links` join table connecting
// `memories` to the `memory_transcripts` substrate from I1 (v22).
// CREATE TABLE IF NOT EXISTS + indexes — fully idempotent. Substrate
// only; I4 (memory_replay) reads from this table and I5/R5
// (pre_store extraction hook) writes to it.
pub(super) const MIGRATION_V24_SQLITE: &str = include_str!(concat!(
    env!("AI_MEMORY_WORKSPACE_ROOT"),
    "/migrations/sqlite/0018_v07_transcript_links.sql"
));
// v0.7.0 I3 — per-namespace transcript TTL with archive->prune
// lifecycle. ALTER TABLE adding `memory_transcripts.archived_at` is
// emitted from Rust (SQLite has no `ADD COLUMN IF NOT EXISTS`); the
// SQL file holds the supporting partial index on archived rows so
// the prune-phase scan stays O(archived) rather than O(total).
pub(super) const MIGRATION_V25_SQLITE: &str = include_str!(concat!(
    env!("AI_MEMORY_WORKSPACE_ROOT"),
    "/migrations/sqlite/0019_v07_transcript_lifecycle.sql"
));
// v0.7.0 H5 — append-only `signed_events` audit table backing the
// immutable attestation chain. CREATE TABLE IF NOT EXISTS + indexes —
// fully idempotent. The H5 substrate; H6 read-side tooling layers on
// top.
pub(super) const MIGRATION_V26_SQLITE: &str = include_str!(concat!(
    env!("AI_MEMORY_WORKSPACE_ROOT"),
    "/migrations/sqlite/0020_v07_signed_events.sql"
));
// v0.7.0 K6 — A2A correlation IDs + ACK / retry / DLQ for the
// subscription dispatch path. Adds `subscription_events.correlation_id`
// (UUIDv7 string) for replay-from-cursor lookups, the
// `subscription_events` audit table itself (created here because no
// prior K-track migration introduced it), and the `subscription_dlq`
// table holding deliveries that exhausted the three-attempt retry
// ladder. The ALTER TABLE on a pre-existing `subscription_events`
// row (deployments that hand-rolled it) is emitted from Rust because
// SQLite has no `ADD COLUMN IF NOT EXISTS`; the SQL file holds the
// idempotent CREATE TABLE / CREATE INDEX statements.
pub(super) const MIGRATION_V27_SQLITE: &str = include_str!(concat!(
    env!("AI_MEMORY_WORKSPACE_ROOT"),
    "/migrations/sqlite/0021_v07_a2a_correlation.sql"
));
// v0.7.0 K8 — per-agent quotas (memories/day, storage bytes, links/day).
// CREATE TABLE IF NOT EXISTS + index — fully idempotent. Daily counters
// reset at UTC midnight via the K8 sweep loop wired into
// `daemon_runtime::bootstrap_serve`. The store_memory + memory_link
// write paths consult the row before committing; on exceeded limit the
// call returns a `QUOTA_EXCEEDED` diagnostic naming the limit hit.
pub(super) const MIGRATION_V28_SQLITE: &str = include_str!(concat!(
    env!("AI_MEMORY_WORKSPACE_ROOT"),
    "/migrations/sqlite/0022_v07_agent_quotas.sql"
));
// v0.7.0 (issue #691) — substrate-level agent-action rules engine.
// `governance_rules` table holds typed rules (kind / matcher / severity)
// evaluated by `check_agent_action`. Seed rules R001-R004 land at
// `enabled=0` (per design revision 2026-05-13) so the test fleet does
// not break on macOS `/private/tmp` realpath. Operator activates with
// `ai-memory rules enable <id> --sign` after running the test-fleet
// audit. CREATE TABLE IF NOT EXISTS + INSERT OR IGNORE — fully
// idempotent.
pub(super) const MIGRATION_V30_SQLITE: &str = include_str!(concat!(
    env!("AI_MEMORY_WORKSPACE_ROOT"),
    "/migrations/sqlite/0024_v07_governance_rules.sql"
));
// v0.7.0 L1-1 — typed MemoryKind::Reflection enum. Adds the
// `memories.memory_kind TEXT NOT NULL DEFAULT 'observation'` column.
// ALTER TABLE done inline (SQLite has no `ADD COLUMN IF NOT EXISTS`);
// the SQL file holds the idempotent backfill UPDATE (metadata.type =
// 'reflection' → memory_kind = 'reflection') and the supporting index.
// Renumbered from v30 → v31 during the L1 wave merge after
// substrate-rules took v30. File name kept stable to preserve the
// historical record of the L1-1 patch.
pub(super) const MIGRATION_V31_SQLITE: &str = include_str!(concat!(
    env!("AI_MEMORY_WORKSPACE_ROOT"),
    "/migrations/sqlite/0025_v07_memory_kind.sql"
));
// v0.7.0 L1-5 — Agent Skills ingestion substrate (Pillar 1.5).
// `skills` + `skill_resources` tables with supporting indexes.
// CREATE TABLE IF NOT EXISTS + CREATE INDEX IF NOT EXISTS — fully
// idempotent; safe to replay on a database that already ran this
// migration. Renumbered from v30 → v32 during the L1 wave merge after
// substrate-rules took v30 and L1-1 took v31; file renamed
// 0023_v07_agent_skills.sql → 0026_v07_agent_skills.sql.
pub(super) const MIGRATION_V32_SQLITE: &str = include_str!(concat!(
    env!("AI_MEMORY_WORKSPACE_ROOT"),
    "/migrations/sqlite/0026_v07_agent_skills.sql"
));
// v0.7.0 v0.7.1-fold (#687/#688) — full-table-rebuild promoting the
// `memory_links.relation` RAISE triggers from migration 0023 to a real
// SQL-side CHECK constraint. The SQL is purely declarative
// (CREATE/INSERT/DROP/RENAME); no Rust shim required beyond the
// `execute_batch` call below. Replay-safe because the new table name
// is `memory_links_new` only for the duration of the batch.
pub(super) const MIGRATION_V33_SQLITE: &str = include_str!(concat!(
    env!("AI_MEMORY_WORKSPACE_ROOT"),
    "/migrations/sqlite/0027_v07_memory_links_relation_check.sql"
));
// v0.7.0 V-4 closeout (#698) — SQL-side cross-row hash chain on
// `signed_events`. The ALTERs that add `prev_hash` + `sequence`
// columns are emitted from Rust (SQLite has no `ADD COLUMN IF NOT
// EXISTS`); this file just holds the supporting UNIQUE INDEX on
// `sequence`. Backfill of prev_hash + sequence on pre-existing rows
// runs in `migrate_v34_backfill_chain` because the per-row
// prev_hash computation needs the application-layer canonical-bytes
// encoding.
pub(super) const MIGRATION_V34_SQLITE: &str = include_str!(concat!(
    env!("AI_MEMORY_WORKSPACE_ROOT"),
    "/migrations/sqlite/0028_v07_signed_events_chain.sql"
));
// v0.7.0 QW-3 — context-offload substrate primitive (offloaded_blobs
// table + namespace and TTL indexes). CREATE TABLE IF NOT EXISTS +
// CREATE INDEX IF NOT EXISTS — fully idempotent; safe to replay on a
// database that already ran this migration. Substrate-only;
// v0.8.0 short-term-context-compression will read/write via
// `src/offload/mod.rs`.
pub(super) const MIGRATION_V35_SQLITE: &str = include_str!(concat!(
    env!("AI_MEMORY_WORKSPACE_ROOT"),
    "/migrations/sqlite/0029_v07_offloaded_blobs.sql"
));
// v0.7.0 WT-1-A — substrate-level atomisation foundation. Adds
// `memories.atomised_into INTEGER` + `memories.atom_of TEXT REFERENCES
// memories(id)` plus `derives_from` extension to the closed-taxonomy
// CHECK constraint on `memory_links.relation`. The ALTERs on
// `memories` are emitted from Rust (SQLite has no `ADD COLUMN IF NOT
// EXISTS`); the CHECK-constraint extension is a full-table-rebuild
// dance (same shape as the v33 migration in 0027). The SQL file holds
// only the supporting partial indexes; the rebuild lives in Rust so
// the probes (column existence, table existence) can run idempotently.
pub(super) const MIGRATION_V36_SQLITE: &str = include_str!(concat!(
    env!("AI_MEMORY_WORKSPACE_ROOT"),
    "/migrations/sqlite/0030_v07_atomisation.sql"
));

/// v36 (WT-1-A) — full-table-rebuild for `memory_links` that promotes
/// the v33 closed-taxonomy CHECK constraint to include the new
/// `derives_from` relation (atomisation provenance). The rebuild mirrors
/// the v33 dance from `0027_v07_memory_links_relation_check.sql`:
/// create memory_links_v36 with the extended CHECK, copy rows, drop
/// indexes/triggers/old table, rename, recreate indexes + attest_level
/// triggers. The CHECK clause is the only line that changes from v33.
///
/// This rebuild lives in Rust (not the SQL file) so the column-existence
/// probe + `sqlite_master.sql` probe in the migrate step can stay
/// idempotent: re-running on a partially-migrated DB detects the
/// extended CHECK and skips the rebuild.
pub(super) const MIGRATION_V36_REBUILD_LINKS_SQL: &str = r"
-- WT-1-A — full-table-rebuild adding 'derives_from' to the
-- memory_links.relation CHECK clause. Identical to the v33 rebuild in
-- 0027 except for the CHECK clause; replay-safe because the new table
-- is named memory_links_v36 only for the duration of the rebuild.

CREATE TABLE memory_links_v36 (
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
);

INSERT INTO memory_links_v36 (
    source_id, target_id, relation, created_at,
    valid_from, valid_until, observed_by, signature, attest_level
)
SELECT
    source_id, target_id, relation, created_at,
    valid_from, valid_until, observed_by, signature, attest_level
FROM memory_links;

DROP TRIGGER IF EXISTS memory_links_ck_attest_level_ins;
DROP TRIGGER IF EXISTS memory_links_ck_attest_level_upd;

DROP INDEX IF EXISTS idx_links_temporal_src;
DROP INDEX IF EXISTS idx_links_temporal_tgt;
DROP INDEX IF EXISTS idx_links_relation;
DROP INDEX IF EXISTS idx_memory_links_attest_level;

DROP TABLE memory_links;

ALTER TABLE memory_links_v36 RENAME TO memory_links;

CREATE INDEX IF NOT EXISTS idx_links_temporal_src
    ON memory_links (source_id, valid_from, valid_until);
CREATE INDEX IF NOT EXISTS idx_links_temporal_tgt
    ON memory_links (target_id, valid_from, valid_until);
CREATE INDEX IF NOT EXISTS idx_links_relation
    ON memory_links (relation, valid_from);
CREATE INDEX IF NOT EXISTS idx_memory_links_attest_level
    ON memory_links (attest_level, created_at);

CREATE TRIGGER IF NOT EXISTS memory_links_ck_attest_level_ins
BEFORE INSERT ON memory_links
FOR EACH ROW
WHEN NEW.attest_level IS NOT NULL
  AND NEW.attest_level NOT IN ('unsigned', 'self_signed', 'peer_attested')
BEGIN
    SELECT RAISE(ABORT, 'CHECK constraint failed: memory_links.attest_level must be one of unsigned/self_signed/peer_attested (or NULL for legacy rows)');
END;

CREATE TRIGGER IF NOT EXISTS memory_links_ck_attest_level_upd
BEFORE UPDATE OF attest_level ON memory_links
FOR EACH ROW
WHEN NEW.attest_level IS NOT NULL
  AND NEW.attest_level NOT IN ('unsigned', 'self_signed', 'peer_attested')
BEGIN
    SELECT RAISE(ABORT, 'CHECK constraint failed: memory_links.attest_level must be one of unsigned/self_signed/peer_attested (or NULL for legacy rows)');
END;
";
// v0.7.0 QW-2 — Persona-as-artifact substrate primitive. ALTER
// TABLEs adding `memories.entity_id` + `memories.persona_version`
// are emitted from Rust (SQLite has no `ADD COLUMN IF NOT EXISTS`);
// this file holds the idempotent partial index that makes the
// per-entity persona lookup cheap.
pub(super) const MIGRATION_V37_SQLITE: &str = include_str!(concat!(
    env!("AI_MEMORY_WORKSPACE_ROOT"),
    "/migrations/sqlite/0031_v07_persona.sql"
));
// v0.7.0 Form 4 — fact-provenance closeout. ALTER TABLEs adding
// `citations`, `source_uri`, `source_span` columns are emitted from
// Rust (SQLite has no `ADD COLUMN IF NOT EXISTS`); this file holds
// the supporting partial index on `source_uri` covering the recall
// `--source-uri-prefix` filter.
pub(super) const MIGRATION_V38_SQLITE: &str = include_str!(concat!(
    env!("AI_MEMORY_WORKSPACE_ROOT"),
    "/migrations/sqlite/0032_v07_form4_provenance.sql"
));
// v0.7.0 Form 5 — auto-confidence + shadow-mode + calibration tooling.
// ALTER TABLEs adding `confidence_source`, `confidence_signals`,
// `confidence_decayed_at` columns are emitted from Rust (SQLite has no
// `ADD COLUMN IF NOT EXISTS`); this file holds the
// `confidence_shadow_observations` table, its indexes, and the partial
// index on `confidence_source` covering the calibration scan.
pub(super) const MIGRATION_V39_SQLITE: &str = include_str!(concat!(
    env!("AI_MEMORY_WORKSPACE_ROOT"),
    "/migrations/sqlite/0033_v07_form5_confidence_calibration.sql"
));
// v0.7.0 Cluster-C SEC-3 closeout (issue #767) — `signed_events_dlq`
// table. CREATE TABLE IF NOT EXISTS + indexes — fully idempotent.
// Substrate for the deferred-audit drainer's new dead-letter-queue
// path (bounded same-call sequence-race retry, then a DLQ attempt).
pub(super) const MIGRATION_V40_SQLITE: &str = include_str!(concat!(
    env!("AI_MEMORY_WORKSPACE_ROOT"),
    "/migrations/sqlite/0034_v07_signed_events_dlq.sql"
));
// v0.7.0 Cluster G — shadow-mode retention + denormalised `source`
// column + compound `(namespace, source, observed_at)` index supporting
// the calibration scan (issue #767, PERF-4 + PERF-12). The ALTER
// adding `source` is emitted from Rust (SQLite has no
// `ADD COLUMN IF NOT EXISTS`); this file holds the compound index. The
// backfill UPDATE (copying `memories.source` into legacy observation
// rows) also runs from Rust so the column-existence probe gates it.
pub(super) const MIGRATION_V41_SQLITE: &str = include_str!(concat!(
    env!("AI_MEMORY_WORKSPACE_ROOT"),
    "/migrations/sqlite/0035_v07_shadow_retention.sql"
));
// v0.7.0 polish PERF-8 (issue #781) — auto-persona indexed entity-id
// column. ADD COLUMN is emitted from Rust (SQLite has no `ADD COLUMN
// IF NOT EXISTS`); the SQL file holds the partial index. Backfill of
// `mentioned_entity_id` from `metadata.entity_id` + `[entity:X]` title
// markers also runs from Rust so the column-existence probe gates it.
pub(super) const MIGRATION_V42_SQLITE: &str = include_str!(concat!(
    env!("AI_MEMORY_WORKSPACE_ROOT"),
    "/migrations/sqlite/0036_v07_auto_persona_entity_id.sql"
));
// v0.7.0 issue #810 / #813 — schema v43 sqlite. Atomic
// `(attest_level, signature)` invariant on `memory_links`: a phantom
// row that claims `self_signed` or `peer_attested` without a
// 64-byte signature blob is refused at the substrate layer by a
// pair of BEFORE INSERT/UPDATE triggers. The migration also
// backfills any pre-existing phantom row back to `unsigned`. See
// the migration file's docstring + the upstream issue for the full
// motivation.
pub(super) const MIGRATION_V43_SQLITE: &str = include_str!(concat!(
    env!("AI_MEMORY_WORKSPACE_ROOT"),
    "/migrations/sqlite/0037_v07_persona_signing_atomicity.sql"
));
// v0.7.0 Provenance Gap 1 (issue #884, schema v45 sqlite) — optimistic-
// concurrency `version` column on `memories`. The ALTER adding the
// column is emitted from Rust (SQLite has no `ADD COLUMN IF NOT
// EXISTS`); this SQL file holds the supporting documentation. The
// column defaults to `1` for legacy rows; subsequent updates bump
// monotonically via `storage::update`.
pub(super) const MIGRATION_V45_SQLITE: &str = include_str!(concat!(
    env!("AI_MEMORY_WORKSPACE_ROOT"),
    "/migrations/sqlite/0039_v07_provenance_version.sql"
));
// v0.7.0 Provenance Gap 2 (issue #885, schema v46 sqlite) — first-class
// `source_uri` column backfill. The column itself + the partial
// `idx_memories_source_uri` index shipped at v38
// (`0032_v07_form4_provenance.sql`); this arm runs the backfill that
// promotes `metadata.source_uri` and `citations[0].uri` into the
// column for pre-Form-4 rows so the reciprocal "from this document"
// query (`memory_search --source-uri X`,
// `memory_kg_query --by-source-uri X`) hits the index.
pub(super) const MIGRATION_V46_SQLITE: &str = include_str!(concat!(
    env!("AI_MEMORY_WORKSPACE_ROOT"),
    "/migrations/sqlite/0040_v07_source_uri_backfill.sql"
));
// v0.7.0 Gap 3 (issue #886) — recall-consumption observation tier.
// `recall_observations` ledger keyed by (recall_id, memory_id),
// carrying retriever / rank / score plus the consumed_at +
// consumed_by_memory_id columns set when a memory_store or
// memory_link request cites a prior recall_id. CASCADE-deletes
// alongside the referenced memory rows. The migration file is a
// single idempotent `CREATE TABLE IF NOT EXISTS` + three index
// `CREATE INDEX IF NOT EXISTS` statements — fully replay-safe.
pub(super) const MIGRATION_V47_SQLITE: &str = include_str!(concat!(
    env!("AI_MEMORY_WORKSPACE_ROOT"),
    "/migrations/sqlite/0038_v07_recall_observations.sql"
));
// v0.7.0 Track D #933 — `federation_push_dlq` table backing the
// quorum-broadcast fanout dead-letter queue. CREATE TABLE IF NOT
// EXISTS + three indexes (one supporting the pending-rows scan by
// failed_at, one per-peer alert lookup, and a partial unique index
// on `(memory_id, peer_id) WHERE replayed_at IS NULL` so a flapping
// peer doesn't stack duplicate pending rows). Fully replay-safe.
pub(super) const MIGRATION_V48_SQLITE: &str = include_str!(concat!(
    env!("AI_MEMORY_WORKSPACE_ROOT"),
    "/migrations/sqlite/0041_v07_federation_push_dlq.sql"
));
// v0.7.0 #1156 — per-namespace K8 quota dimension extension (schema
// v50). Shadow-table swap: builds `agent_quotas_v50_shadow` with the
// new compound PK `(agent_id, namespace)`, copies every existing row
// into the `_global` namespace sentinel, drops the old table, renames
// the shadow into place, and rebuilds the supporting indexes. The
// shipping arm guards this against replay via a `PRAGMA table_info`
// probe for the `namespace` column — already-migrated DBs skip the
// swap entirely. NSA CSI MCP recommendation (c) — defense-in-depth
// blast-radius controls.
pub(super) const MIGRATION_V50_SQLITE: &str = include_str!(concat!(
    env!("AI_MEMORY_WORKSPACE_ROOT"),
    "/migrations/sqlite/0042_v50_per_namespace_quota.sql"
));
// v0.7.0 #1255 — `federation_nonce_cache` persistence table backing
// the `FederationNonceCache` LRU across daemon restarts. Pre-#1255
// every restart opened a fresh replay window for any captured
// `(body, sig, nonce)` tuple — the in-memory cache started empty,
// so a previously-rejected fingerprint was treated as never-seen
// on the new process. The new table persists every `(peer_id,
// fingerprint, last_touch)` triple so the daemon can rehydrate
// the cache on boot. Pure additive — `CREATE TABLE IF NOT EXISTS`
// + two indexes — fully idempotent.
pub(super) const MIGRATION_V51_SQLITE: &str = include_str!(concat!(
    env!("AI_MEMORY_WORKSPACE_ROOT"),
    "/migrations/sqlite/0043_v51_federation_nonce_cache.sql"
));
// v1.0.0 #9187 — `federation_nonce_claims` keyed `(key_fp, nonce_fp)` (PK = atomic arbiter,
// never pruned, #9234); additive create-if-absent, no backfill; v51 table left as it is.
pub(super) const MIGRATION_V108_SQLITE: &str = include_str!(concat!(
    env!("AI_MEMORY_WORKSPACE_ROOT"),
    "/migrations/sqlite/0091_v108_federation_nonce_claims.sql"
));
// v0.7.0 #1389 — `transcript_line_dedup` table backing the
// sha256-keyed idempotency layer for the four-layer capture
// architecture (L2 recover-on-boot + L3 substrate watcher + L4
// `memory_capture_turn` MCP tool). Closes the #1388 substrate
// failure mode at the storage layer. Pure additive — one
// `CREATE TABLE IF NOT EXISTS` + two indexes — fully idempotent.
pub(super) const MIGRATION_V52_SQLITE: &str = include_str!(concat!(
    env!("AI_MEMORY_WORKSPACE_ROOT"),
    "/migrations/sqlite/0044_v52_transcript_line_dedup.sql"
));
// v0.7.0 R5.F5.2 (#1418) — scope the `memories_au` FTS5 sync trigger
// to (title, content, tags). DROP TRIGGER IF EXISTS + CREATE TRIGGER
// with the new column scope. Idempotent via `DROP ... IF EXISTS` and
// `AFTER UPDATE OF title, content, tags` resolving to byte-identical
// DDL on every re-apply.
pub(super) const MIGRATION_V53_SQLITE: &str = include_str!(concat!(
    env!("AI_MEMORY_WORKSPACE_ROOT"),
    "/migrations/sqlite/0045_v53_memories_au_trigger_columns.sql"
));
// v0.7.0 #1476 — federation-catchup `updated_at` index. Pairs with the
// sargable rewrite of `memories_updated_since` so the Some path range-
// scans the index and the None path reads in index order, each with
// early-stop under the LIMIT. Pure additive `CREATE INDEX IF NOT EXISTS`
// — fully idempotent + replay-safe.
pub(super) const MIGRATION_V55_SQLITE: &str = include_str!(concat!(
    env!("AI_MEMORY_WORKSPACE_ROOT"),
    "/migrations/sqlite/0046_v55_idx_memories_updated_at.sql"
));
// v0.7.0 #1579 (A2 + B6d) — composite list / archive ordering indexes.
// `(priority DESC, updated_at DESC)` + `(namespace, priority DESC,
// updated_at DESC)` let the sargable `storage::list` shapes walk an
// index in ORDER BY order with early-stop under LIMIT (no temp B-tree
// sort); `(namespace, archived_at DESC)` does the same for the
// namespace-filtered `list_archived` page. Pure additive
// `CREATE INDEX IF NOT EXISTS` — fully idempotent + replay-safe.
pub(super) const MIGRATION_V56_SQLITE: &str = include_str!(concat!(
    env!("AI_MEMORY_WORKSPACE_ROOT"),
    "/migrations/sqlite/0047_v56_list_composite_indexes.sql"
));
// v0.8.0 Pillar 1 (#1709) — coordination-substrate foundation tables
// (actions / action_edges / leases). Additive CREATE TABLE/INDEX IF NOT
// EXISTS — replay-safe.
pub(super) const MIGRATION_V59_SQLITE: &str = include_str!(concat!(
    env!("AI_MEMORY_WORKSPACE_ROOT"),
    "/migrations/sqlite/0049_v59_action_substrate.sql"
));
// v0.8.0 Pillar 1 (#1709) — signed-signals storage foundation table
// (`signals`). Additive CREATE TABLE/INDEX IF NOT EXISTS — replay-safe.
pub(super) const MIGRATION_V60_SQLITE: &str = include_str!(concat!(
    env!("AI_MEMORY_WORKSPACE_ROOT"),
    "/migrations/sqlite/0050_v60_signed_signals.sql"
));
// v0.8.0 Pillar 1 (#1709) — attested-checkpoints storage foundation table
// (`checkpoints`). Additive CREATE TABLE/INDEX IF NOT EXISTS — replay-safe.
pub(super) const MIGRATION_V61_SQLITE: &str = include_str!(concat!(
    env!("AI_MEMORY_WORKSPACE_ROOT"),
    "/migrations/sqlite/0051_v61_attested_checkpoints.sql"
));
// v0.8.0 Pillar 1 (#1709) — routines storage foundation tables
// (`routines` / `routine_runs`). Additive CREATE TABLE/INDEX IF NOT
// EXISTS — replay-safe.
pub(super) const MIGRATION_V62_SQLITE: &str = include_str!(concat!(
    env!("AI_MEMORY_WORKSPACE_ROOT"),
    "/migrations/sqlite/0052_v62_routines.sql"
));
// v0.8.0 Pillar 2 (#1709) — typed-cognition relation taxonomy extension.
// Full-table-rebuild of `memory_links` adding `decomposes_into` /
// `depends_on` / `advances` to the closed `relation` CHECK (6 -> 9).
// Mirrors the v33 (0027) and v36 (MIGRATION_V36_REBUILD_LINKS_SQL)
// rebuild dance exactly; the only delta is the extended CHECK clause.
//
// COND 8 (#1859, schema v75): any FUTURE full-table rebuild of
// `memory_links` in this 0027/0053 style MUST add the v75 lineage columns
// `source_cid` + `target_cid` to BOTH the `CREATE TABLE memory_links_new`
// and the explicit `INSERT INTO memory_links_new (...) SELECT ...` column
// lists, or the rebuild silently drops the lineage-DAG cids on upgrade.
pub(super) const MIGRATION_V63_SQLITE: &str = include_str!(concat!(
    env!("AI_MEMORY_WORKSPACE_ROOT"),
    "/migrations/sqlite/0053_v63_memory_links_typed_cognition_relations.sql"
));

// v0.8.0 #1709 — RESTORE the memory_links (attest_level, signature)
// atomicity triggers that the v63 (0053) memory_links full-table-rebuild
// silently dropped (a SQLite `DROP TABLE` drops all attached triggers;
// the v63 recreation block restored relation + attest_level but missed
// the 0037 signature pair). Idempotent DROP IF EXISTS + CREATE; postgres
// is unaffected (its #902 signature CHECK survived the in-place swap).
pub(super) const MIGRATION_V65_SQLITE: &str = include_str!(concat!(
    env!("AI_MEMORY_WORKSPACE_ROOT"),
    "/migrations/sqlite/0054_v65_restore_memory_links_signature_triggers.sql"
));

// v0.8.0 §22 PE-5 (#697) — extend the governance_rules.severity CHECK
// (refuse/warn/log → +escalate) for the Decision::Escalate verdict
// primitive. Full-table rebuild (SQLite cannot ALTER a CHECK in
// place); preserves all signed-rule rows + columns and recreates both
// indexes. Postgres ships no governance_rules table, so its v66 arm is
// a version-stamp no-op.
pub(super) const MIGRATION_V66_SQLITE: &str = include_str!(concat!(
    env!("AI_MEMORY_WORKSPACE_ROOT"),
    "/migrations/sqlite/0055_v66_governance_rules_escalate_severity.sql"
));

/// v72 (#1823, v0.9.0 G6) — append-only spine `memory_revisions` ledger.
pub(super) const MIGRATION_V72_SQLITE: &str = include_str!(concat!(
    env!("AI_MEMORY_WORKSPACE_ROOT"),
    "/migrations/sqlite/0056_v72_memory_revisions.sql"
));
// v73 (#1822, v0.9.0 G5a) — audit cause-binding: the additive nullable
// `signed_events.cause_hash` column. SQLite has no `ADD COLUMN IF NOT
// EXISTS`, so the v73 ladder arm runs this ALTER only behind a
// column-existence probe (fresh installs inherit the column inline from
// the CREATE TABLE in `0020_v07_signed_events.sql`). No index / backfill:
// legacy rows keep `cause_hash NULL`, which contributes zero canonical
// bytes so their chain links verify unchanged.
pub(super) const MIGRATION_V73_SQLITE: &str = include_str!(concat!(
    env!("AI_MEMORY_WORKSPACE_ROOT"),
    "/migrations/sqlite/0057_v73_signed_events_cause.sql"
));
// v74 (#1825, v0.9.0 G8) — additive content-addressed BLAKE3 content-id:
// the `memories.cid` (TEXT) + `memories.cid_genesis` (BLOB) columns +
// the `idx_memories_cid` index. SQLite has no `ADD COLUMN IF NOT EXISTS`
// and adds one column per ALTER, so the v74 ladder arm runs this only
// behind a column-existence probe (fresh installs inherit the columns
// inline from the CREATE TABLE in `SCHEMA`). The `cid` backfill for
// legacy rows runs after the ALTER in the same arm. #1861 — the index is
// LADDER-OWNED on both paths (this file for upgrades; an explicit
// `CREATE INDEX IF NOT EXISTS` in the arm's fresh-install branch): an
// inline bootstrap-SCHEMA index on `memories(cid)` crashes every legacy
// pre-v74 open, exactly as the v75 landing proved for
// `idx_memory_links_target_cid`.
pub(super) const MIGRATION_V74_SQLITE: &str = include_str!(concat!(
    env!("AI_MEMORY_WORKSPACE_ROOT"),
    "/migrations/sqlite/0058_v74_memories_cid.sql"
));
// v75 (#1859, v0.9.0 G13-mem) — additive lineage-DAG content-id mirror:
// the `memory_links.source_cid` + `memory_links.target_cid` (TEXT) columns
// + the `idx_memory_links_target_cid` index. SQLite has no `ADD COLUMN IF
// NOT EXISTS` and adds one column per ALTER, so the v75 ladder arm runs
// this only behind a column-existence probe (fresh installs inherit the
// columns inline from the CREATE TABLE in `SCHEMA`). No backfill: legacy
// edges keep NULL cids and the query layer LEFT JOINs `memories.cid`.
pub(super) const MIGRATION_V75_SQLITE: &str = include_str!(concat!(
    env!("AI_MEMORY_WORKSPACE_ROOT"),
    "/migrations/sqlite/0059_v75_memory_links_lineage_cid.sql"
));
// v76 (#1828, v0.9.0 G13) — identity-lineage succession chain: the
// dedicated `agent_lineage` table (composite PK (agent_id, epoch) = the
// C5 anti-equivocation constraint). Pure additive CREATE TABLE IF NOT
// EXISTS — idempotent with no probe needed (the v72 memory_revisions
// precedent); fresh installs also carry the table inline in the
// bootstrap `SCHEMA` const.
pub(super) const MIGRATION_V76_SQLITE: &str = include_str!(concat!(
    env!("AI_MEMORY_WORKSPACE_ROOT"),
    "/migrations/sqlite/0060_v76_agent_lineage.sql"
));
// v77 (#1869, v0.9.0 P0-1 recall purity) — `folded` fold-state column
// + backfill (`SET folded = 1`: pre-existing rows were sync-touched at
// recall time; folding them would double-count) + the partial
// unfolded index on `recall_observations`. SQLite has no `ADD COLUMN
// IF NOT EXISTS`, so the ladder arm probes the column before replaying
// this file (the v75 precedent); the table itself may be absent on
// synthetic fixtures (the v58 precedent), in which case the arm skips.
pub(super) const MIGRATION_V77_SQLITE: &str = include_str!(concat!(
    env!("AI_MEMORY_WORKSPACE_ROOT"),
    "/migrations/sqlite/0061_v77_recall_observations_folded.sql"
));
// v78 (#1870, v0.9.0 §25.3 S1 / D3-012) — model attestation substrate:
// the `model_attestations` TOFU table + ladder-owned family index. Pure
// additive CREATE TABLE IF NOT EXISTS (its own idempotence probe — the
// v76 precedent); the CREATE INDEX IF NOT EXISTS is ladder-owned and
// re-asserted unconditionally by the v78 arm (the #1861 bootstrap-inline
// -index lesson). Fresh installs carry the TABLE (not the index) inline
// in the bootstrap `SCHEMA` const.
pub(super) const MIGRATION_V78_SQLITE: &str = include_str!(concat!(
    env!("AI_MEMORY_WORKSPACE_ROOT"),
    "/migrations/sqlite/0062_v78_model_attestations.sql"
));
// v79 (#1942/#1941/#1945/#1834, v1.0.0 crypto-core stage 2) — coordinated
// additive migration: (a) the epistemic-typing `memories.kind_provenance`
// TEXT NULL column (#1945, spec §4 — unsigned metadata, closed vocab
// {declared, channel_derived, regex, llm}); (b) the #1834 claim-bitemporal
// `memories.valid_from` + `memories.valid_until` TEXT NULL columns
// (RFC3339, mirroring the memory_links temporal columns); (c) the
// `agent_subkey_certs` table backing the SubkeyCert layer (spec §2.3).
// SQLite has no `ADD COLUMN IF NOT EXISTS`, so the three ALTERs run only
// behind a column-existence probe (the v74/v75 pattern) — fresh installs
// inherit the columns inline from the bootstrap `SCHEMA` (CREATE TABLE
// memories). The `agent_subkey_certs` CREATE TABLE is idempotent (IF NOT
// EXISTS) and also inline in the bootstrap SCHEMA; its lookup index is
// LADDER-OWNED (re-asserted in the arm, NOT bootstrap-inline — the #1861
// lesson). Purely additive, no full-table rebuild → no trigger recreation
// (the v63/v65 lesson does not arise).
pub(super) const MIGRATION_V79_SQLITE: &str = include_str!(concat!(
    env!("AI_MEMORY_WORKSPACE_ROOT"),
    "/migrations/sqlite/0063_v79_crypto_core.sql"
));
// v80 (#1949, v1.0.0 R13) — custody-class + signed revocation on the v76
// identity-lineage chain. Adds `agent_lineage.custody_class` +
// `agent_lineage.suspected_compromise_from_seq` and widens the `reason`
// CHECK to admit 'revocation'. A CHECK change forces a SQLite table
// rebuild, but `agent_lineage` has NO triggers / NO secondary indexes
// (only the composite PK the new table recreates) so the v63/v65
// trigger-drop hazard does not arise. Runs behind a `custody_class`
// column-existence probe (the v77/v79 pattern) — a fresh install skips it.
pub(super) const MIGRATION_V80_SQLITE: &str = include_str!(concat!(
    env!("AI_MEMORY_WORKSPACE_ROOT"),
    "/migrations/sqlite/0064_v80_lineage_custody_revocation.sql"
));
// v81 (#1831 G17) — M-of-N threshold key recovery. Adds the two additive
// recovery-only columns `agent_lineage.guardian_set_id` (the committed
// SHA-256 over the sorted enrolled recovery-guardian pubkeys) +
// `agent_lineage.recovery_threshold` (the committed M-of-N threshold). PURE
// additive ALTER ADD COLUMN — NO CHECK change and NO full-table rebuild (the
// reason CHECK already admits 'recovery' since v80), so the v63/v65
// trigger-drop hazard does not arise. Runs behind a `guardian_set_id`
// column-existence probe (the v77/v79/v80 pattern) — a fresh install (whose
// bootstrap SCHEMA already ships the widened table) skips it.
pub(super) const MIGRATION_V81_SQLITE: &str = include_str!(concat!(
    env!("AI_MEMORY_WORKSPACE_ROOT"),
    "/migrations/sqlite/0065_v81_lineage_recovery_quorum.sql"
));
// v82 (#2024, v1.0.0) — operator-authorized skill retire/unretire
// lifecycle. Three additive nullable `skills` columns (`retired_at`,
// `retired_by`, `retire_reason`). Probe-guarded ALTER (SQLite has no
// ADD COLUMN IF NOT EXISTS — the v79 precedent). Purely additive, no
// full-table rebuild → no trigger recreation (the v63/v65 lesson does
// not arise). skills is SQLite-only; the postgres twin is a
// version-stamp no-op (`migrate_v82`).
pub(super) const MIGRATION_V82_SQLITE: &str = include_str!(concat!(
    env!("AI_MEMORY_WORKSPACE_ROOT"),
    "/migrations/sqlite/0066_v82_skill_retire.sql"
));
// v83 (#2044, v1.0.0) — per-agent api-key principal binding (H1 IDOR + M1
// admin spoof). Additive `CREATE TABLE IF NOT EXISTS agent_api_keys` +
// index — replay-safe, no full-table rebuild (no trigger-drop hazard). A
// fresh install ships the table via the bootstrap SCHEMA; this arm covers
// upgrades. The postgres twin is `migrate_v83`.
pub(super) const MIGRATION_V83_SQLITE: &str = include_str!(concat!(
    env!("AI_MEMORY_WORKSPACE_ROOT"),
    "/migrations/sqlite/0067_v83_agent_api_keys.sql"
));

// v90 (#2385, v1.0.0) — ARCHIVE CID PARITY. Two additive nullable
// `archived_memories` columns (`cid TEXT`, `cid_genesis BLOB`) mirroring the
// v74 (#1825) genesis-identity pair on `memories`, so the archive funnels
// CARRY the content address instead of dropping it and both restore paths
// stop RE-MINTING it. Probe-guarded ALTER (SQLite has no `ADD COLUMN IF NOT
// EXISTS` — the v79/v82/v87 precedent). Purely additive, no full-table
// rebuild → no trigger recreation (the v63/v65 lesson does not arise). The
// postgres twin is `PostgresStore::migrate_v90`.
pub(super) const MIGRATION_V90_SQLITE: &str = include_str!(concat!(
    env!("AI_MEMORY_WORKSPACE_ROOT"),
    "/migrations/sqlite/0074_v90_archived_cid.sql"
));

// v91 (#3250, v1.0.0) — ARCHIVE-LINK CID PARITY. Two additive nullable
// `archived_memory_links` columns (`source_cid TEXT`, `target_cid TEXT`)
// mirroring the v75 (#1859) lineage-DAG pins on `memory_links`, so archive
// snapshots CARRY the pins and restore stops re-inserting NULL. Probe-guarded
// ALTER. Purely additive, no full-table rebuild. The postgres twin is
// `PostgresStore::migrate_v91`.
pub(super) const MIGRATION_V91_SQLITE: &str = include_str!(concat!(
    env!("AI_MEMORY_WORKSPACE_ROOT"),
    "/migrations/sqlite/0075_v91_archived_memory_links_cid.sql"
));

// v92 (#2555, v1.0.0) — BOUND schema_version with the `version <= 100000`
// upper CHECK. Full-table rebuild (SQLite cannot ADD a column CHECK), applied
// by the terminal ladder arm only when the live table lacks the CHECK. The
// literal MUST equal `MAX_SCHEMA_VERSION` (asserted by
// `schema_version_ceiling_ssot_2555`).
pub(super) const MIGRATION_V92_SQLITE: &str = include_str!(concat!(
    env!("AI_MEMORY_WORKSPACE_ROOT"),
    "/migrations/sqlite/0076_v92_schema_version_bound.sql"
));

// v94 (#3324, #3266 MVG, v1.0.0) — LIFECYCLE_STATE INDEX. Additive
// `idx_memories_lifecycle_state` supporting the system-only (hidden) state
// listings that filter `WHERE lifecycle_state = ?` (`list_quarantined`, the
// operator/curator review of contaminated / tombstoned / quarantined rows).
// Ships with the new `contaminated` lifecycle vocabulary (auto-propagated
// downstream of an invalidated root); the vocabulary itself is migration-free
// (no column/CHECK change). `IF NOT EXISTS`-idempotent, additive, reversible.
// Slots after #3323's settled v93 token-cost arm. The postgres twin is
// `PostgresStore::migrate_v94`.
pub(super) const MIGRATION_V94_SQLITE: &str = include_str!(concat!(
    env!("AI_MEMORY_WORKSPACE_ROOT"),
    "/migrations/sqlite/0078_v94_lifecycle_state_index.sql"
));

// v1.0.0 #3419 (schema v95) — the ATTESTED-WRITE REPLAY LEDGER. One row per
// caller-presented Ed25519 write envelope this node has already accepted,
// keyed on the SHA-256 `(agent_id, created_at, signature)` fingerprint as the
// PRIMARY KEY, so the storage engine's own uniqueness constraint IS the
// admit-once decision. Retention is exactly the ±`ATTEST_CREATED_AT_SKEW_SECS`
// replay window the freshness gate already enforces (pruned on every
// admission), so the table is bounded by the attested-write RATE and never by
// history. Pure additive `CREATE TABLE IF NOT EXISTS`, no backfill, no
// rebuild; also inline in the bootstrap SCHEMA const above. The postgres twin
// is `PostgresStore::migrate_v95`.
pub(super) const MIGRATION_V95_SQLITE: &str = include_str!(concat!(
    env!("AI_MEMORY_WORKSPACE_ROOT"),
    "/migrations/sqlite/0079_v95_attested_write_ledger.sql"
));

// v97 (#3464, v1.0.0, security-high) — APPEND-ONLY AGENT PUBKEY HISTORY. The
// `agent_pubkey_history` ledger (composite PK `(agent_id, version)`) that
// preserves every key an agent has ever bound, so rebinding no longer orphans
// the `agent_attested` rows the previous key signed. Carries the version-1
// backfill of every live `metadata.agent_pubkey`, plus the authoritative
// trigger that prevents generic writes from diverging the flat mirror from
// history. Additive, idempotent, reversible. The postgres twin is
// `PostgresStore::migrate_v97`.
pub(super) const MIGRATION_V97_SQLITE: &str = include_str!(concat!(
    env!("AI_MEMORY_WORKSPACE_ROOT"),
    "/migrations/sqlite/0081_v97_agent_pubkey_history.sql"
));

// v98 (#3401): canonical namespace for live and archived inbox rows.
pub(super) const MIGRATION_V98_SQLITE: &str = include_str!(concat!(
    env!("AI_MEMORY_WORKSPACE_ROOT"),
    "/migrations/sqlite/0082_v98_canonical_inbox_namespace.sql"
));

pub(super) fn migrate_v98(conn: &Connection) -> Result<()> {
    conn.execute_batch(MIGRATION_V98_SQLITE)?;
    conn.execute(SQL_CLEAR_SCHEMA_VERSION, [])?;
    conn.execute("INSERT INTO schema_version (version) VALUES (98)", [])?;
    Ok(())
}

// v99 (#3655): durable per-peer CONTACT, stored apart from the data
// watermark. `sync_state.last_pulled_at` moves only when a pull advanced the
// watermark; `sync_peer_contact.last_contact_at` moves on every answered
// pull, empty window included, together with the catch-up cadence so the
// offline doctor applies the same reachability window as the live daemon.
// Additive `CREATE TABLE IF NOT EXISTS`, idempotent, reversible. The
// postgres twin is `PostgresStore::migrate_v99` (a parity mirror of the
// table; the sync daemon and its `sync_state` live on the sqlite file).
pub(super) const MIGRATION_V99_SQLITE: &str = include_str!(concat!(
    env!("AI_MEMORY_WORKSPACE_ROOT"),
    "/migrations/sqlite/0083_v99_sync_peer_contact.sql"
));

pub(super) fn migrate_v99(conn: &Connection) -> Result<()> {
    conn.execute_batch(MIGRATION_V99_SQLITE)?;
    conn.execute(SQL_CLEAR_SCHEMA_VERSION, [])?;
    conn.execute("INSERT INTO schema_version (version) VALUES (99)", [])?;
    Ok(())
}

// v103 (#4371): clamp `version` counters a peer pinned above the replicated
// ceiling before the #4218 bound. Data-only; the postgres twin is
// `PostgresStore::migrate_v103`.
pub(super) fn migrate_v103(conn: &Connection) -> Result<()> {
    crate::storage::version_repair_4371::repair_poisoned_versions(conn)?;
    conn.execute(SQL_CLEAR_SCHEMA_VERSION, [])?;
    conn.execute("INSERT INTO schema_version (version) VALUES (103)", [])?;
    Ok(())
}

// v104 (#4024, security / data-integrity): durable operation identity for
// federated action transitions — `action_transition_nonces`, written by
// `actions::transition_cas_once` in the SAME transaction as the CAS, so an
// op's identity is recorded iff the op was applied. Additive
// `CREATE TABLE IF NOT EXISTS`, idempotent, reversible (NoLoss). The postgres
// twin is `PostgresStore::migrate_v104`.
pub(super) const MIGRATION_V105_SQLITE: &str = include_str!(concat!(
    env!("AI_MEMORY_WORKSPACE_ROOT"),
    "/migrations/sqlite/0088_v105_action_transition_nonces.sql"
));

pub(super) fn migrate_v105(conn: &Connection) -> Result<()> {
    conn.execute_batch(MIGRATION_V105_SQLITE)?;
    conn.execute(SQL_CLEAR_SCHEMA_VERSION, [])?;
    conn.execute("INSERT INTO schema_version (version) VALUES (105)", [])?;
    Ok(())
}

// v106 (#8487): the `notify_dedup` table backing the optional sender
// idempotency key on `memory_notify`. Additive. The postgres twin is
// `PostgresStore::migrate_v106`.
pub(super) const MIGRATION_V106_SQLITE: &str = include_str!(concat!(
    env!("AI_MEMORY_WORKSPACE_ROOT"),
    "/migrations/sqlite/0089_v106_notify_dedup.sql"
));

pub(super) fn migrate_v106(conn: &Connection) -> Result<()> {
    conn.execute_batch(MIGRATION_V106_SQLITE)?;
    conn.execute(SQL_CLEAR_SCHEMA_VERSION, [])?;
    conn.execute("INSERT INTO schema_version (version) VALUES (106)", [])?;
    Ok(())
}
