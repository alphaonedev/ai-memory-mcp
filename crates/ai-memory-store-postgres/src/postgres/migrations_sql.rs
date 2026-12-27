// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

use super::*;

/// v1.0.0 #2614 (pm-v3.1 literal de-dup) — the ladder's version stamp.
/// Shared by [`record_schema_version`] (the pooled arms) and
/// [`PostgresStore::apply_ddl_in_tx`] (the blocking-DDL arms) so BOTH paths
/// stamp identically — `ON CONFLICT DO NOTHING` keeps a ladder replay
/// idempotent.
pub(super) const SQL_INSERT_SCHEMA_VERSION: &str =
    "INSERT INTO schema_version (version) VALUES ($1) ON CONFLICT (version) DO NOTHING";

/// Bootstrap schema run at adapter init — idempotent via IF NOT EXISTS.
pub(super) const INIT_SCHEMA: &str = include_str!("../postgres_schema.sql");

/// v1.0.0 #3055 — EXPLICIT, HARD-CODED allowlist relocation of the 37
/// ai-memory application tables (plus their 6 column-owned `BIGSERIAL`
/// sequences) out of the Apache AGE `ag_catalog` schema and back into
/// `public`. See [`relocate_app_tables_to_public`] for the full rationale.
///
/// The tables are enumerated BY NAME — never a `SELECT relname FROM pg_class
/// WHERE nspname = 'ag_catalog'` wildcard — so an AGE-owned catalog object
/// (`ag_graph`, `ag_label`, `agtype`, `_ag_label_vertex`, `_ag_label_edge`,
/// or any per-graph label table) can never be swept up and moved. Every move
/// is guarded by `to_regclass('ag_catalog.<t>') IS NOT NULL AND
/// to_regclass('public.<t>') IS NULL`, which IS the crash-resume /
/// idempotency mechanism.
pub(super) const RELOCATE_APP_TABLES_SQL: &str =
    include_str!("../postgres_relocate_ag_catalog_3055.sql");

/// v1.0.0 #3055 — count how many of the 37 allowlisted app tables currently
/// sit in `ag_catalog` (the AGE-first-search_path defect). A `0` result
/// short-circuits [`relocate_app_tables_to_public`] (fresh or already-healed
/// install). The `relname = ANY(ARRAY[...])` filter uses the SAME hard-coded
/// allowlist, so the probe can never count an AGE-owned object.
pub(super) const RELOCATE_PROBE_SQL: &str = "SELECT count(*)::bigint FROM pg_class c \
     JOIN pg_namespace n ON n.oid = c.relnamespace \
     WHERE n.nspname = 'ag_catalog' AND c.relkind = 'r' \
     AND c.relname = ANY(ARRAY[\
     'memories','memory_links','archived_memories','archived_memory_links',\
     'memory_revisions','memory_transcripts','memory_transcript_links',\
     'transcript_line_dedup','entity_aliases','forget_tombstones',\
     'namespace_meta','pending_actions','sync_state','subscriptions',\
     'subscription_events','subscription_dlq','audit_log','signed_events',\
     'signed_events_dlq','federation_push_dlq','kg_projection_outbox',\
     'agent_lineage','agent_subkey_certs','agent_api_keys','agent_quotas',\
     'model_attestations','confidence_shadow_observations','recall_observations',\
     'offloaded_blobs','actions','action_edges','leases','signals',\
     'checkpoints','routines','routine_runs','schema_version'])";

/// v1.0.0 #2445 — the recorded version widened to `bigint` so the guard
/// compares in ONE integer width on both backends. The column is `integer`, so
/// the cast cannot overflow; without it sqlx would decode `INT4` and the two
/// adapters would carry different widths through the same shared verdict.
pub(super) const SELECT_SCHEMA_VERSION_BIGINT_SQL: &str =
    "SELECT COALESCE(MAX(version), 0)::bigint FROM schema_version";

/// v0.7.0 Task 1/8 (recursive learning) — add `memories.reflection_depth`.
/// Mirrors the SQLite v29 migration in `src/db.rs`. The body is in a
/// separate SQL file so operators can inspect and replay the DDL outside
/// the daemon if needed; the migration runner pipes it through
/// `sqlx::raw_sql` inside the v31 transaction.
pub(super) const MIGRATION_V31_REFLECTION_DEPTH: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/migrations/postgres/0013_v0700_reflection_depth.sql"
));

/// v0.7.0 v0.7.1-fold (#687/#688) — SQL-side CHECK constraint on
/// `memory_links.relation`. Postgres supports `ALTER TABLE ADD
/// CONSTRAINT` for CHECK clauses directly, so the migration is a
/// one-liner gated behind a `pg_constraint` probe (idempotent).
/// Mirrors the SQLite full-table-rebuild migration that lands the
/// same constraint on the SQLite backend.
pub(super) const MIGRATION_V32_LINK_RELATION_CHECK: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/migrations/postgres/0014_v07_memory_links_relation_check.sql"
));

/// v0.7.0 V-4 closeout (#698) — SQL-side cross-row hash chain on
/// `signed_events`. Adds `prev_hash BYTEA` + `sequence BIGINT`
/// columns plus a UNIQUE INDEX on `sequence`. Mirrors SQLite schema
/// v34. Postgres supports `ADD COLUMN IF NOT EXISTS` so the DDL is a
/// pure idempotent batch.
pub(super) const MIGRATION_V33_SIGNED_EVENTS_CHAIN: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/migrations/postgres/0015_v07_signed_events_chain.sql"
));

/// v0.7.0 QW-3 — context-offload substrate primitive (`offloaded_blobs`
/// table + namespace and TTL indexes). Mirrors SQLite schema v35.
/// CREATE TABLE IF NOT EXISTS + CREATE INDEX IF NOT EXISTS — fully
/// idempotent. v0.8.0 short-term-context-compression will build on
/// this plumbing.
pub(super) const MIGRATION_V34_OFFLOADED_BLOBS: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/migrations/postgres/0016_v07_offloaded_blobs.sql"
));

/// v0.7.0 WT-1-A — schema v35 (postgres) atomisation foundation.
/// Mirrors SQLite schema v36. Adds two nullable columns on `memories`
/// (`atomised_into INTEGER` + `atom_of TEXT REFERENCES memories(id)`)
/// plus extends the `memory_links.relation` closed-taxonomy CHECK
/// constraint with `derives_from` for atomisation provenance edges.
/// Postgres supports `ADD COLUMN IF NOT EXISTS` (14+) so this is a
/// pure idempotent DDL batch.
pub(super) const MIGRATION_V35_ATOMISATION: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/migrations/postgres/0017_v07_atomisation.sql"
));

/// v0.7.0 QW-2 — Persona-as-artifact substrate primitive. Adds
/// `memories.entity_id TEXT NULL` + `memories.persona_version
/// INTEGER NULL` columns plus the partial index
/// `idx_personas_by_entity`. Mirrors SQLite schema v37. Postgres
/// supports `ADD COLUMN IF NOT EXISTS` so the DDL is a pure
/// idempotent batch.
pub(super) const MIGRATION_V36_PERSONA: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/migrations/postgres/0018_v07_persona.sql"
));

/// v0.7.0 Form 4 — fact-provenance closeout (issue #757). Adds
/// `memories.citations TEXT NOT NULL DEFAULT '[]'` (JSON array of
/// Citation objects), `memories.source_uri TEXT NULL` (first-class
/// URI-form pointer to the cited source body), and
/// `memories.source_span TEXT NULL` (JSON `{start,end}` byte-range
/// into the parent source body). Mirrors SQLite schema v38. Postgres
/// supports `ADD COLUMN IF NOT EXISTS` so the DDL is a pure
/// idempotent batch.
pub(super) const MIGRATION_V37_FORM4_PROVENANCE: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/migrations/postgres/0019_v07_form4_provenance.sql"
));

/// v0.7.0 Form 5 — auto-confidence + shadow-mode + calibration tooling
/// (issue #758). Adds `memories.confidence_source TEXT NOT NULL
/// DEFAULT 'caller_provided'`, `memories.confidence_signals TEXT NULL`,
/// `memories.confidence_decayed_at TEXT NULL` plus the
/// `confidence_shadow_observations` table backing per-recall telemetry.
/// Mirrors SQLite schema v39. Pure additive ADD COLUMN IF NOT EXISTS +
/// CREATE TABLE IF NOT EXISTS — no backfill needed (the auto-derive
/// engine is opt-in via `AI_MEMORY_AUTO_CONFIDENCE=1`).
pub(super) const MIGRATION_V38_FORM5_CONFIDENCE: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/migrations/postgres/0020_v07_form5_confidence_calibration.sql"
));

/// v0.7.0 Cluster-C SEC-3 closeout (issue #767) — `signed_events_dlq`
/// table backing the deferred-audit drainer's dead-letter-queue path.
/// Mirrors SQLite schema v40. Pure additive CREATE TABLE IF NOT EXISTS
/// + indexes — fully idempotent.
pub(super) const MIGRATION_V39_SIGNED_EVENTS_DLQ: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/migrations/postgres/0021_v07_signed_events_dlq.sql"
));

/// v72 (#1823, v0.9.0 G6) — append-only spine `memory_revisions` ledger
/// (postgres mirror of the sqlite v72 arm). Pure additive
/// `CREATE TABLE IF NOT EXISTS` + indexes — fully idempotent.
pub(super) const MIGRATION_V72_MEMORY_REVISIONS: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/migrations/postgres/0031_v07_memory_revisions.sql"
));

/// v73 (#1822, v0.9.0 G5a) — audit cause-binding: add the additive
/// nullable `signed_events.cause_hash` column (postgres mirror of the
/// sqlite v73 arm). Postgres supports `ADD COLUMN IF NOT EXISTS`, so the
/// DDL is a single idempotent batch — no backfill (legacy rows keep
/// `cause_hash NULL`, which contributes zero canonical bytes).
pub(super) const MIGRATION_V73_SIGNED_EVENTS_CAUSE: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/migrations/postgres/0032_v07_signed_events_cause.sql"
));

/// v74 (#1825, v0.9.0 G8) — additive content-addressed BLAKE3 content-id:
/// the `memories.cid` (TEXT) + `memories.cid_genesis` (BYTEA) columns +
/// `idx_memories_cid` (postgres mirror of the sqlite v74 arm). Postgres
/// supports `ADD COLUMN IF NOT EXISTS`, so the DDL is a single idempotent
/// batch; the `cid` backfill for legacy rows runs in `migrate_v74`.
pub(super) const MIGRATION_V74_MEMORIES_CID: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/migrations/postgres/0033_v74_memories_cid.sql"
));

/// v75 (#1859, v0.9.0 G13-mem) — additive lineage-DAG content-id mirror:
/// the `memory_links.source_cid` + `.target_cid` (TEXT) columns +
/// `memory_links_target_cid_idx` (postgres mirror of the sqlite v75 arm).
/// Postgres supports `ADD COLUMN IF NOT EXISTS`, so the DDL is a single
/// idempotent batch; no backfill (legacy edges keep NULL cids).
pub(super) const MIGRATION_V75_MEMORY_LINKS_LINEAGE_CID: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/migrations/postgres/0034_v75_memory_links_lineage_cid.sql"
));

/// v76 (#1828, v0.9.0 G13) — identity-lineage succession chain: the
/// dedicated `agent_lineage` table (postgres mirror of the sqlite v76
/// arm). Composite PK `(agent_id, epoch)` = the C5 anti-equivocation
/// constraint. Pure additive CREATE TABLE IF NOT EXISTS — idempotent;
/// fresh schemas also carry the table inline in `postgres_schema.sql`.
pub(super) const MIGRATION_V76_AGENT_LINEAGE: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/migrations/postgres/0035_v76_agent_lineage.sql"
));

/// v77 (#1869, v0.9.0 P0-1 recall purity) — `folded` fold-state column
/// + partial unfolded index on `recall_observations` (postgres mirror
/// of the sqlite v77 arm). The DDL file is replay-safe (ADD COLUMN IF
/// NOT EXISTS + CREATE INDEX IF NOT EXISTS); the BACKFILL
/// (`SET folded = TRUE` — pre-existing rows were sync-touched at
/// recall time) runs in the probe-guarded `migrate_v77` arm ONLY when
/// the column was just added, so a replay can never re-mark rows the
/// fold has not yet consumed. Fresh schemas carry the column + index
/// inline in `postgres_schema.sql`.
pub(super) const MIGRATION_V77_RECALL_OBSERVATIONS_FOLDED: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/migrations/postgres/0036_v77_recall_observations_folded.sql"
));

/// v78 (#1870, v0.9.0 §25.3 S1 / D3-012) — model attestation substrate
/// (postgres mirror of the sqlite v78 arm). Pure additive, replay-safe
/// DDL: CREATE TABLE IF NOT EXISTS + CREATE INDEX IF NOT EXISTS. Fresh
/// schemas carry the table + index inline in `postgres_schema.sql`;
/// existing schemas pick them up via `migrate_v78`.
pub(super) const MIGRATION_V78_MODEL_ATTESTATIONS: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/migrations/postgres/0037_v78_model_attestations.sql"
));

/// v79 (#1942/#1941/#1945/#1834, v1.0.0 crypto-core stage 2) — the
/// coordinated additive migration (postgres mirror of the sqlite v79
/// arm). Adds `memories.kind_provenance` (#1945), the #1834
/// claim-bitemporal `memories.valid_from` + `valid_until` columns, and
/// the `agent_subkey_certs` SubkeyCert table + lookup index (spec §2.3).
/// Postgres supports `ADD COLUMN IF NOT EXISTS`, so this is a single
/// idempotent, replay-safe DDL batch (the v74 precedent). Fresh schemas
/// carry the columns + table + index inline in `postgres_schema.sql`;
/// existing schemas pick them up via `migrate_v79`.
pub(super) const MIGRATION_V79_CRYPTO_CORE: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/migrations/postgres/0038_v79_crypto_core.sql"
));

/// v80 (#1949, v1.0.0 R13) — custody-class + signed revocation on the
/// identity-lineage chain (postgres twin of the sqlite v80 arm). Purely
/// additive: ADD COLUMN IF NOT EXISTS for `custody_class` +
/// `suspected_compromise_from_seq`, then DROP/ADD the `reason` CHECK to
/// admit 'revocation' (postgres widens a CHECK in place — no rewrite).
pub(super) const MIGRATION_V80_LINEAGE_CUSTODY_REVOCATION: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/migrations/postgres/0039_v80_lineage_custody_revocation.sql"
));

/// v81 (#1831 G17) — M-of-N threshold key recovery (postgres twin of the
/// sqlite v81 arm). Purely additive: ADD COLUMN IF NOT EXISTS for
/// `guardian_set_id` (BYTEA — committed SHA-256 over the sorted guardian
/// pubkeys) + `recovery_threshold` (BIGINT — committed M-of-N threshold).
/// No CHECK change (the v80 reason CHECK already admits 'recovery').
pub(super) const MIGRATION_V81_LINEAGE_RECOVERY_QUORUM: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/migrations/postgres/0040_v81_lineage_recovery_quorum.sql"
));

/// v84 (#2167, v1.0.0) — embedding vector-space provenance (postgres twin of
/// the sqlite v84 arm). Purely additive: ADD COLUMN IF NOT EXISTS for
/// `embedding_space` on `memories` + `archived_memories` (NULL =
/// legacy/unverified) + the ladder-owned partial index. No rewrite.
pub(super) const MIGRATION_V84_EMBEDDING_SPACE: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/migrations/postgres/0041_v84_embedding_space.sql"
));

/// v85 (#2035, v1.0.0) — archive→restore lossless round-trip for the #1834
/// claim-bitemporal VALID-time (postgres twin of the sqlite v85 arm). Purely
/// additive: ADD COLUMN IF NOT EXISTS for `valid_from` + `valid_until`
/// (RFC3339 TEXT) on `archived_memories` so the interval survives archival
/// (both columns already live on `memories` since v79). No rewrite. Mirrors
/// the v49/#1025 archive-column-parity precedent.
pub(super) const MIGRATION_V85_ARCHIVED_VALID_TIME: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/migrations/postgres/0042_v85_archived_valid_time.sql"
));

/// v1.0.0 #2333 (FBL-03) — schema v87: mirror the v79 (#1945)
/// denormalized `kind_provenance` column onto `archived_memories`
/// (the third v79 column; its two siblings landed at v85/#2035), so
/// archive→restore stops dropping the SQL-queryable epistemic-provenance
/// copy. Additive `ADD COLUMN IF NOT EXISTS`, no rewrite. The sqlite v87
/// arm additionally heals legacy `expires_at` renderings (#2332) —
/// postgres needs no expiry heal (`expires_at` is TIMESTAMPTZ here).
pub(super) const MIGRATION_V87_ARCHIVED_KIND_PROVENANCE: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/migrations/postgres/0044_v87_archived_kind_provenance.sql"
));

/// v1.0.0 #2578 — schema v88 canonical DDL twin. Read as a doc twin ONLY,
/// deliberately NOT executed as a batch: `CREATE INDEX CONCURRENTLY` is
/// rejected inside a transaction block and sqlx's simple-query path wraps a
/// multi-statement string in an implicit one, so each statement is issued
/// individually by [`PostgresStore::ensure_list_order_indexes`] from
/// [`LIST_ORDER_INDEXES`] on a dedicated timeout-relaxed connection. The
/// `include_str!` keeps the file wired into the ladder (gate rule (e)) and
/// keeps the shipped DDL and the executed DDL in one reviewable place.
pub(super) const MIGRATION_V88_LIST_COMPOSITE_INDEXES: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/migrations/postgres/0045_v88_list_composite_indexes.sql"
));

/// v1.0.0 #2392 — schema v89 canonical DDL, executed via `raw_sql` (the
/// v87 pattern). Redefines the stored generated `tsv` tsvector to FOLD
/// `tags` (title+content+tags) so the postgres FTS surface matches the
/// SQLite `memories_fts(title, content, tags)` scope — closing the
/// cross-backend divergence where a tag-only-hit `q`/`context` search /
/// recall / contradiction returned rows on SQLite but ZERO on postgres.
/// PG16 has no `ALTER COLUMN ... SET EXPRESSION` (PG17+), so the change is
/// a `DROP COLUMN IF EXISTS tsv` (which cascades away the dependent GIN
/// index) + `ADD COLUMN tsv ... GENERATED ... STORED` + recreate
/// `memories_tsv_gin`. See [`PostgresStore::migrate_v89`] for the arm.
pub(super) const MIGRATION_V89_TSV_INCLUDE_TAGS: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/migrations/postgres/0046_v89_tsv_include_tags.sql"
));

/// v1.0.0 #2385 — schema v90 canonical DDL, executed via `raw_sql` (the v87
/// pattern). Mirrors the v74 (#1825) genesis content-id pair (`cid` TEXT /
/// `cid_genesis` BYTEA) onto `archived_memories` so the archive funnels CARRY
/// the address instead of dropping it and [`PostgresStore::archive_restore`]
/// stops RE-MINTING it from six reconstructed inputs. Additive + `IF NOT
/// EXISTS` (idempotent), no rewrite, no reindex. The sqlite twin is the
/// probe-guarded arm in `storage::migrations` (`migrations/sqlite/
/// 0074_v90_archived_cid.sql`). See [`PostgresStore::migrate_v90`].
pub(super) const MIGRATION_V90_ARCHIVED_CID: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/migrations/postgres/0047_v90_archived_cid.sql"
));

/// v1.0.0 #3250 — schema v91 canonical DDL, executed via `raw_sql` (the v90
/// pattern). Mirrors the v75 (#1859) lineage-DAG `source_cid` / `target_cid`
/// pair onto `archived_memory_links` so archive snapshots CARRY the pins
/// and [`PostgresStore::archive_restore`] stops re-inserting NULL CIDs.
/// Additive + `IF NOT EXISTS` (idempotent). The sqlite twin is the
/// probe-guarded arm in `storage::migrations`
/// (`migrations/sqlite/0075_v91_archived_memory_links_cid.sql`).
pub(super) const MIGRATION_V91_ARCHIVED_LINKS_CID: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/migrations/postgres/0048_v91_archived_memory_links_cid.sql"
));

/// v1.0.0 #2555 — schema v92 canonical DDL: `ALTER TABLE schema_version ADD
/// CONSTRAINT schema_version_bounded CHECK (version <= MAX_SCHEMA_VERSION)`,
/// applied by [`PostgresStore::migrate_v92`] after a `pg_constraint` probe +
/// out-of-band pre-flight. The `100000` literal MUST equal
/// [`crate::storage::migrations::MAX_SCHEMA_VERSION`] (asserted by
/// `schema_version_ceiling_ssot_2555`). The sqlite twin is the probe-guarded
/// rebuild arm in `storage::migrations`
/// (`migrations/sqlite/0076_v92_schema_version_bound.sql`).
pub(super) const MIGRATION_V92_SCHEMA_BOUND: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/migrations/postgres/0049_v92_schema_version_bound.sql"
));

/// v1.0.0 #3324 (#3266 MVG) — schema v94 canonical DDL: an additive
/// `CREATE INDEX IF NOT EXISTS idx_memories_lifecycle_state ON
/// memories(lifecycle_state)` supporting the system-only (hidden)
/// lifecycle-state listings. Applied by [`PostgresStore::migrate_v94`]. Ships
/// with the new `contaminated` lifecycle vocabulary (auto-propagated
/// downstream of an invalidated root); the vocabulary itself is migration-free
/// (no CHECK enumerates the states on either backend, and the fail-closed
/// `lifecycle_visible_clause` allow-list is shared verbatim). Slots after
/// #3323's settled v93 token-cost migration. The sqlite twin is
/// `MIGRATION_V94_SQLITE`
/// (`migrations/sqlite/0078_v94_lifecycle_state_index.sql`).
pub(super) const MIGRATION_V94_LIFECYCLE_STATE_INDEX: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/migrations/postgres/0051_v94_lifecycle_state_index.sql"
));

/// v1.0.0 #3419 — schema v95 canonical DDL: the additive
/// `attested_write_ledger` table (`CREATE TABLE IF NOT EXISTS`) backing the
/// admit-once replay guard on the DIRECT attested-write surfaces. Applied by
/// [`PostgresStore::migrate_v95`]. Deliberately NOT a sqlite-only sidecar (the
/// v51 `federation_nonce_cache` shape): a postgres-backed daemon serves those
/// surfaces through the SAL trait, so a sqlite-only ledger would leave every
/// postgres deployment unguarded. The sqlite twin is `MIGRATION_V95_SQLITE`
/// (`migrations/sqlite/0079_v95_attested_write_ledger.sql`).
pub(super) const MIGRATION_V95_ATTESTED_WRITE_LEDGER: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/migrations/postgres/0052_v95_attested_write_ledger.sql"
));

/// v1.0.0 #3464 (security-high) — schema v97 canonical DDL: the append-only
/// `agent_pubkey_history` ledger plus its lookup index and the version-1
/// backfill of every live `metadata.agent_pubkey`. Applied by
/// [`PostgresStore::migrate_v97`]. Preserves the anchor that prior
/// `agent_attested` rows were signed under, which rebinding used to destroy.
/// The sqlite twin is `MIGRATION_V97_SQLITE`
/// (`migrations/sqlite/0081_v97_agent_pubkey_history.sql`).
pub(super) const MIGRATION_V97_AGENT_PUBKEY_HISTORY: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/migrations/postgres/0054_v97_agent_pubkey_history.sql"
));

/// v98 (#3401): canonical namespace for live and archived inbox rows.
pub(super) const MIGRATION_V98_CANONICAL_INBOX_NAMESPACE: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/migrations/postgres/0055_v98_canonical_inbox_namespace.sql"
));

/// v99 (#3655): durable per-peer contact mirror (parity twin of the sqlite
/// `sync_peer_contact` table; the sync daemon itself is sqlite-bound).
pub(super) const MIGRATION_V99_SYNC_PEER_CONTACT: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/migrations/postgres/0056_v99_sync_peer_contact.sql"
));

/// v100 (#3690 / #3695 / #3699): the `(title, namespace)` unique index becomes
/// PARTIAL — tombstoned rows give up their slot. The sqlite twin is
/// `MIGRATION_V100_SQLITE` (`migrations/sqlite/0084_v100_title_slot_live_rows.sql`).
pub(super) const MIGRATION_V100_TITLE_SLOT_LIVE_ROWS: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/migrations/postgres/0057_v100_title_slot_live_rows.sql"
));

/// v101 (#8444): durable `a2a_tasks` table for the Agent2Agent standard
/// binding. The sqlite twin is `MIGRATION_V101_SQLITE`
/// (`migrations/sqlite/0085_v101_a2a_tasks.sql`).
pub(super) const MIGRATION_V101_A2A_TASKS: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/migrations/postgres/0058_v101_a2a_tasks.sql"
));

/// v104 (#10040, 3-agent vote (71472661) V1-10040): the additive
/// `row_attestations` side table. The sqlite twin is
/// `crate::storage::row_attest::sqlite::MIGRATION_V103_SQLITE`
/// (`migrations/sqlite/0087_v104_row_attestations.sql`).
pub(super) const MIGRATION_V104_ROW_ATTESTATIONS: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/migrations/postgres/0060_v104_row_attestations.sql"
));

/// v105 (#4024): durable operation identity for federated action transitions,
/// recorded in the same transaction as the CAS. The sqlite twin is
/// `MIGRATION_V105_SQLITE` (`migrations/sqlite/0088_v105_action_transition_nonces.sql`).
pub(super) const MIGRATION_V105_ACTION_TRANSITION_NONCES: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/migrations/postgres/0061_v105_action_transition_nonces.sql"
));

/// v106 (#8487): the `notify_dedup` table backing the optional sender
/// idempotency key on `memory_notify`. The sqlite twin is
/// `MIGRATION_V106_SQLITE` (`migrations/sqlite/0089_v106_notify_dedup.sql`).
pub(super) const MIGRATION_V106_NOTIFY_DEDUP: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/migrations/postgres/0062_v106_notify_dedup.sql"
));

/// v107 (#9082): the serving-assigned change sequence (`memories.sync_seq`,
/// the one-row `sync_seq_counter` bumped by `UPDATE ... RETURNING` at COMMIT
/// from deferred constraint triggers, the negative in-flight placeholder, the
/// UNIQUE index and the puller-side `sync_pull_seq` mirror). Split at
/// `storage::sync_seq::MIGRATION_V102_ONCE_MARKER` into a run-once head and
/// an idempotent tail. The sqlite twin is
/// `migrations/sqlite/0090_v107_sync_seq.sql`. 5-agent vote (4d3ea1c5).
pub(super) const MIGRATION_V107_SYNC_SEQ: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/migrations/postgres/0063_v107_sync_seq.sql"
));

/// v108 (#9187): `federation_nonce_claims`, the federation nonce claim table
/// keyed `(key_fp, nonce_fp)`. The sqlite twin is `MIGRATION_V108_SQLITE`
/// (`migrations/sqlite/0091_v108_federation_nonce_claims.sql`).
pub(super) const MIGRATION_V108_FEDERATION_NONCE_CLAIMS: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/migrations/postgres/0064_v108_federation_nonce_claims.sql"
));

/// v0.7.0 Cluster G — shadow-mode retention + denormalised `source`
/// column + compound `(namespace, source, observed_at)` index
/// supporting the calibration scan (issue #767, PERF-4 + PERF-12).
/// Mirrors SQLite schema v41. Adds a denormalised `source` column on
/// `confidence_shadow_observations` (backfilled from the joined
/// `memories.source` row) plus the compound index so the calibration
/// sweep streams a single-table SQL aggregation instead of materialising
/// the full window into Rust memory. Pure additive ADD COLUMN IF NOT
/// EXISTS + UPDATE backfill + CREATE INDEX IF NOT EXISTS — idempotent.
pub(super) const MIGRATION_V40_SHADOW_RETENTION: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/migrations/postgres/0022_v07_shadow_retention.sql"
));

/// v0.7.0 polish PERF-8 (issue #781) — auto-persona indexed entity-id
/// column replacing the SQLite content-LIKE full-table scan in the
/// auto-persona matcher. Mirrors SQLite schema v42. Adds
/// `memories.mentioned_entity_id TEXT` + partial index. Backfill
/// (extracting the entity descriptor from `metadata.entity_id` or a
/// `[entity:X]` title marker on pre-existing reflection rows) is
/// folded into the SQL batch. Pure additive ADD COLUMN IF NOT EXISTS
/// + UPDATE + CREATE INDEX IF NOT EXISTS — idempotent.
///
/// The auto-persona executor itself is SQLite-only (it threads a
/// `rusqlite::Connection`); the Postgres column lands here for schema
/// parity so a future PG-native implementation can read the same
/// indexed column without a second migration.
pub(super) const MIGRATION_V41_AUTO_PERSONA_ENTITY_ID: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/migrations/postgres/0023_v07_auto_persona_entity_id.sql"
));

/// v0.7.0 Provenance Gap 1 (issue #884) — postgres v42 mirror of SQLite
/// schema v45. Adds `memories.version BIGINT NOT NULL DEFAULT 1` so
/// every memory row carries an optimistic-concurrency counter. The
/// `version` column is bumped on every mutation by
/// [`PostgresStore::update_with_expected_version`]; concurrent updates
/// pass `expected_version` and receive a typed `VersionConflict`
/// envelope when the stored version has drifted.
pub(super) const MIGRATION_V42_MEMORY_VERSION: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/migrations/postgres/0025_v07_memory_version.sql"
));

/// v0.7.0 Provenance Gap 2 (issue #885) — postgres v43 mirror of SQLite
/// schema v46. Re-asserts `memories.source_uri TEXT NULL` + partial
/// index `idx_memories_source_uri` for legacy upgrades, then backfills
/// the column from `metadata.source_uri` and `citations[0].uri` for
/// pre-Form-4 rows. The column itself + partial index originally
/// shipped at postgres v37 (`0019_v07_form4_provenance.sql`); this arm
/// covers the upgrade path for installs that pre-dated v37.
pub(super) const MIGRATION_V43_SOURCE_URI_UPGRADE: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/migrations/postgres/0026_v07_source_uri_upgrade.sql"
));

/// v0.7.0 Gap 3 (issue #886) — postgres v44 mirror of SQLite schema v47.
/// Adds the `recall_observations` ledger keyed by
/// `(recall_id, memory_id)`, carrying retriever / rank / score plus
/// the consumed_at + consumed_by_memory_id columns set when a
/// `memory_store` or `memory_link` request cites a prior `recall_id`.
/// CASCADE-deletes alongside the referenced memory rows. Pure additive
/// `CREATE TABLE IF NOT EXISTS` + three index `CREATE INDEX IF NOT
/// EXISTS` statements — fully idempotent.
pub(super) const MIGRATION_V44_RECALL_OBSERVATIONS: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/migrations/postgres/0027_v07_recall_observations.sql"
));

/// v0.7.0 Provenance Gap 5 (issue #888) — postgres v45 mirror of the
/// SQLite Gap-5 split-write surface. The `archive_reason` column has no
/// CHECK clause so `'superseded'` lands without DDL; this arm adds two
/// performance indexes the Gap-5 audit + lineage read paths rely on:
/// `idx_archived_reason` for time-bounded "what got superseded in the
/// last day" scans, and `idx_memories_metadata_superseded` for the
/// reciprocal "find the live row that superseded archived X" lookup.
pub(super) const MIGRATION_V45_EDIT_SOURCE_ARCHIVE: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/migrations/postgres/0028_v07_edit_source_archive_metadata.sql"
));

/// v0.7.0 issue #860 — postgres v46 mirror of the SQLite Gap-7 surface.
/// Defensive belt-and-braces `ADD COLUMN IF NOT EXISTS` on the four
/// temporal-validity + attestation columns
/// (`valid_from`, `valid_until`, `observed_by`, `attest_level`) on
/// `memory_links`, all of which already ship inline in
/// `postgres_schema.sql:283-291` for greenfield deploys. Re-asserts
/// the matching indexes via `CREATE INDEX IF NOT EXISTS` so a legacy
/// DB that was created before those declarations picks them up.
pub(super) const MIGRATION_V46_LINKS_TEMPORAL_COLUMNS: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/migrations/postgres/0029_v07_links_temporal_columns.sql"
));

/// v47 — Persona signing atomicity CHECK constraint on `memory_links`
/// (sqlite parity via `migrations/sqlite/0037_v07_persona_signing_atomicity.sql`).
/// Closes #902: the file existed at `0024_v07_persona_signing_atomicity.sql`
/// but was orphaned (never registered in the ladder). Without it, postgres
/// accepts `attest_level IN ('self_signed','peer_attested')` rows with NULL
/// or wrong-length signature; sqlite correctly rejects.
pub(super) const MIGRATION_V47_PERSONA_SIGNING_ATOMICITY: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/migrations/postgres/0024_v07_persona_signing_atomicity.sql"
));

/// v48 — Federation push DLQ table (Track D #933).
///
/// Adds `federation_push_dlq` so per-peer fanout failures inside
/// `broadcast_store_quorum` can be replayed by the new
/// `replay_federation_push_dlq` worker (spawned alongside the catchup
/// loop in `daemon_runtime::spawn_catchup_loop_with_store`). The table
/// also ships inline in `postgres_schema.sql` for greenfield installs;
/// this migration covers legacy-upgrade paths. Pure additive CREATE
/// TABLE IF NOT EXISTS + indexes — fully idempotent. Mirrors SQLite
/// schema v48 / `migrations/sqlite/0041_v07_federation_push_dlq.sql`.
pub(super) const MIGRATION_V48_FEDERATION_PUSH_DLQ: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/migrations/postgres/0030_v07_federation_push_dlq.sql"
));

/// PostgreSQL session-scoped advisory lock key used to serialize
/// concurrent `migrate()` invocations across processes and across
/// in-process parallel `connect()` calls. Without this lock, racing
/// `CREATE INDEX` / `ADD CONSTRAINT` / `ALTER TYPE` DDL statements
/// across the migration ladder collide and surface as `tuple
/// concurrently updated`, `duplicate key value violates unique
/// constraint "pg_class_relname_nsp_index"`, or `constraint
/// "<name>" already exists` errors.
///
/// Arbitrary i64 namespaced to ai-memory's PostgresStore — picked once
/// at v0.7.0 ship-hardening and frozen thereafter. Changing this value
/// in a future release would risk an in-flight migration on an older
/// daemon being raced by a newer daemon (different lock keys = no
/// serialization between them).
///
/// Hex breakdown: `0x4149_4D45_4D49_4701` — "AIMEMIG\x01" as ASCII.
pub(super) const MIGRATION_ADVISORY_LOCK_KEY: i64 = 0x4149_4D45_4D49_4701;

/// v1.0.0 #3519 — SQL for ONE non-blocking probe of
/// [`MIGRATION_ADVISORY_LOCK_KEY`]. Returns `true` when this session now
/// holds the lock and `false` immediately when someone else does; it NEVER
/// waits, which is the whole point (see
/// [`acquire_migration_advisory_lock`]).
pub(super) const SQL_TRY_MIGRATION_ADVISORY_LOCK: &str = "SELECT pg_try_advisory_lock($1)";

/// v1.0.0 #3519 — `site` label for the BOOTSTRAP acquisition of
/// [`MIGRATION_ADVISORY_LOCK_KEY`] (held across INIT_SCHEMA + sanity checks +
/// KG detection + the whole ladder). Names the caller in every wait log line
/// and in the refusal detail.
pub(super) const MIGRATION_LOCK_SITE_BOOTSTRAP: &str = "bootstrap advisory lock";

/// v1.0.0 #3519 — `site` label for [`PostgresStore::migrate`]'s acquisition
/// of [`MIGRATION_ADVISORY_LOCK_KEY`] (the `ai-memory migrate` CLI path,
/// which runs the ladder WITHOUT the bootstrap around it).
#[cfg(test)]
pub(super) const MIGRATION_LOCK_SITE_MIGRATE: &str = "migrate advisory lock";

/// v1.0.0 #3519 — how often (ms) a waiter re-states, at WARN, that it is
/// still queued behind the migration lock. A boot that legitimately waits out
/// a long ladder must be OBSERVABLE (an operator has to be able to tell
/// "queued behind a peer's migration" from "hung"), not a silent stall.
pub(super) const MIGRATION_LOCK_WAIT_LOG_INTERVAL_MS: u64 = 30_000;

/// v1.0.0 #3519 — how many full [`INDEX_BUILD_TIMEOUT_MS`] budgets a waiter
/// must be prepared to out-wait. [`LIST_ORDER_INDEXES`] holds the v88
/// `CREATE INDEX CONCURRENTLY` builds — the only unbounded-by-row-count work
/// under this lock — and `ensure_list_order_indexes` builds them back-to-back
/// on ONE connection carrying ONE [`INDEX_BUILD_TIMEOUT_MS`] statement bound,
/// so its length is exactly the number of consecutive index budgets a single
/// holder can legitimately burn.
///
/// Written as a literal rather than `LIST_ORDER_INDEXES.len()` so the value is
/// visible at the definition; the
/// `the_lock_wait_budget_tracks_the_index_build_budget_3519` unit test pins
/// the two in lockstep, so adding a v88 index cannot silently under-size the
/// wait.
pub(super) const MIGRATION_LOCK_WAIT_INDEX_BUDGETS: u64 = 2;

/// v1.0.0 #3519 — TOTAL bound (ms) on how long one caller waits for
/// [`MIGRATION_ADVISORY_LOCK_KEY`] before refusing.
///
/// Derived from the CIC design notes above rather than from a supervisor
/// deadline: everything a HOLDER does under this lock is itself bounded, and
/// the largest single budget is [`INDEX_BUILD_TIMEOUT_MS`] (900 s per v88
/// `CREATE INDEX CONCURRENTLY`, calibrated on the certified tier at
/// 3,000,000 rows / 1,520 MB in 5.57 s). A holder can chain
/// [`MIGRATION_LOCK_WAIT_INDEX_BUDGETS`] of those, so a waiter that gives up
/// sooner would refuse a peer that is still making legitimate progress.
///
/// Be exact about what this bound does and does not buy, in the same spirit
/// as [`DDL_STATEMENT_TIMEOUT_MS`]: it is NOT the ladder's absolute worst
/// case (a multi-minute `GENERATED ... STORED` rewrite stacked on top of both
/// index budgets can exceed it on a very large corpus). It is the
/// line past which "waiting" is far more likely to mean a LEAKED holder — a
/// node killed mid-ladder whose backend has not been reaped, a network
/// partition holding the session open — than a working one. Crossing it is a
/// CLEAR, RETRYABLE refusal naming the lock key and the elapsed wait, never a
/// silent forever-hang: the ladder is idempotent, a refusing peer has applied
/// NOTHING, and its supervisor's restart re-probes a lock the holder has by
/// then usually released. Fail closed, never corrupt.
pub(super) const MIGRATION_LOCK_WAIT_TIMEOUT_MS: u64 =
    MIGRATION_LOCK_WAIT_INDEX_BUDGETS * INDEX_BUILD_TIMEOUT_MS;

/// v1.0.0 #3519 — acquire [`MIGRATION_ADVISORY_LOCK_KEY`] on `conn` by
/// POLLING `pg_try_advisory_lock` with a bounded doubling backoff, instead of
/// parking inside a single blocking `pg_advisory_lock` call.
///
/// # Why the blocking form is a data-tier availability defect
///
/// `SELECT pg_advisory_lock($1)` blocks INSIDE an in-flight statement, and an
/// in-flight statement holds a transaction snapshot for as long as it runs.
/// The holder's migration body runs `CREATE INDEX CONCURRENTLY` on a
/// DIFFERENT pool connection, and CIC's phase 2/3 waits for every transaction
/// holding a snapshot older than its own to end. So: CIC waits for the
/// waiters, the waiters wait for the session lock, and the holder cannot
/// release until its body — including that CIC — finishes. The cycle closes
/// through the APPLICATION, so PostgreSQL's deadlock detector never fires and
/// every process in it hangs forever. Reproduced on the certified tier
/// (8 concurrent boots on one fresh database: holder idle, seven peers
/// `active` in `SELECT pg_advisory_lock($1)`, CIC on
/// `idx_archived_ns_archived_at` waiting on them; 40 minutes, no progress).
///
/// Each `pg_try_advisory_lock` probe is its own short statement that returns
/// IMMEDIATELY, so a waiter's snapshot lives for microseconds between sleeps
/// and can never pin CIC. Waiting now costs nothing that another session can
/// observe.
///
/// # Fairness and fail-closed posture
///
/// The blocking form queues waiters in the lock manager; polling does not, so
/// hand-off order is arbitrary. That is acceptable and deliberate: the ladder
/// is idempotent, every waiter re-reads `schema_version` and skips the arms
/// already applied, so which peer wins is immaterial — and starvation is
/// bounded by [`MIGRATION_LOCK_WAIT_TIMEOUT_MS`], after which the caller gets
/// a clear [`StoreError::BackendUnavailable`] rather than an unbounded stall.
/// With a SINGLE connector (the overwhelmingly common case) behaviour is
/// unchanged: the first probe succeeds and the function returns without ever
/// sleeping.
///
/// No jitter is applied to the backoff. Each probe is one uncontended
/// `pg_try_advisory_lock` — a shared-memory hash lookup, no I/O — and waiters
/// enter the loop at whatever instant their own bootstrap reached it, so the
/// probes self-disperse; there is no herd to spread.
///
/// # Errors
///
/// Returns [`StoreError::BackendUnavailable`] if a probe itself fails, or if
/// the lock was not obtained within [`MIGRATION_LOCK_WAIT_TIMEOUT_MS`].
pub(super) async fn acquire_migration_advisory_lock(
    conn: &mut sqlx::PgConnection,
    site: &str,
) -> StoreResult<()> {
    let started = std::time::Instant::now();
    let budget = std::time::Duration::from_millis(MIGRATION_LOCK_WAIT_TIMEOUT_MS);
    let mut probes: u64 = 0;
    let mut next_log = std::time::Duration::from_millis(MIGRATION_LOCK_WAIT_LOG_INTERVAL_MS);

    loop {
        let acquired: bool = sqlx::query_scalar(SQL_TRY_MIGRATION_ADVISORY_LOCK)
            .bind(MIGRATION_ADVISORY_LOCK_KEY)
            .fetch_one(&mut *conn)
            .await
            .map_err(|e| to_store_err(&format!("{site}: pg_try_advisory_lock probe"), e))?;
        probes = probes.saturating_add(1);
        if acquired {
            if probes > 1 {
                tracing::info!(
                    target: TRACE_TARGET,
                    site,
                    probes,
                    waited_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
                    "#3519: acquired the migration advisory lock after waiting for a peer"
                );
            }
            return Ok(());
        }

        let elapsed = started.elapsed();
        if elapsed >= budget {
            return Err(StoreError::BackendUnavailable {
                backend: ai_memory_sal::sal_schema::BACKEND_POSTGRES.to_string(),
                sqlstate: None,
                detail: format!(
                    "{site}: gave up after {}s waiting for migration advisory lock \
                     {MIGRATION_ADVISORY_LOCK_KEY} held by another session ({probes} probes). \
                     Another daemon is running the schema ladder, or a holder leaked the \
                     session. Nothing was applied by this process; retry the connect, and \
                     check pg_locks for a stale holder if it repeats",
                    elapsed.as_secs()
                ),
            });
        }
        if elapsed >= next_log {
            tracing::warn!(
                target: TRACE_TARGET,
                site,
                probes,
                waited_ms = u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX),
                budget_ms = MIGRATION_LOCK_WAIT_TIMEOUT_MS,
                "#3519: still queued behind another session's migration advisory lock"
            );
            next_log = elapsed.saturating_add(std::time::Duration::from_millis(
                MIGRATION_LOCK_WAIT_LOG_INTERVAL_MS,
            ));
        }

        // Never sleep past the budget: the refusal must land on time. The
        // ladder only decides WHEN inside the budget the next probe happens;
        // this clamp is what keeps the bounded fail-closed wait intact.
        let remaining = budget.saturating_sub(elapsed);
        let delay = std::time::Duration::from_millis(migration_lock_probe_delay_ms(
            u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX),
        ));
        tokio::time::sleep(delay.min(remaining)).await;
    }
}

/// v1.0.0 #3519 — relax the one-shot GUCs on a dedicated migration-lock
/// connection and then take [`MIGRATION_ADVISORY_LOCK_KEY`] on it. Shared by
/// the bootstrap and [`PostgresStore::migrate`] twins so the two can never
/// drift apart in either the relaxation or the wait shape.
///
/// The relaxations are plain `SET`s (not `SET LOCAL`): `SET LOCAL` is
/// transaction-scoped and cannot span the NON-transactional advisory-lock
/// session. That is exactly why a caller MUST route every exit — success or
/// failure — through [`release_migration_advisory_lock`], which is what
/// discharges the #3074 obligation not to hand a relaxed connection back to
/// the pool.
///
/// # Errors
///
/// Returns [`StoreError::BackendUnavailable`] if a `SET` fails, if a lock
/// probe fails, or if the lock is not obtained inside
/// [`MIGRATION_LOCK_WAIT_TIMEOUT_MS`].
pub(super) async fn prepare_migration_lock_connection(
    conn: &mut sqlx::PgConnection,
    site: &str,
) -> StoreResult<()> {
    // Multi-statement SQL would trip sqlx's prepared-statement protocol
    // ("cannot insert multiple commands into a prepared statement"); split
    // into two separate executes.
    sqlx::query(SQL_CLEAR_STATEMENT_TIMEOUT)
        .execute(&mut *conn)
        .await
        .map_err(|e| to_store_err(&format!("{site}: clear statement_timeout"), e))?;
    sqlx::query(SQL_CLEAR_LOCK_TIMEOUT)
        .execute(&mut *conn)
        .await
        .map_err(|e| to_store_err(&format!("{site}: clear lock_timeout"), e))?;
    acquire_migration_advisory_lock(conn, site).await
}

/// v1.0.0 #3519 — the ONE exit for a connection prepared by
/// [`prepare_migration_lock_connection`], on every path: success, a failed
/// ladder, a failed `SET`, and a lock wait that timed out.
///
/// Releases every advisory lock held in the session — `pg_advisory_unlock_all`
/// rather than `pg_advisory_unlock(key)`, which defends against a body that
/// accidentally acquired further locks — and then CLOSES the connection
/// instead of returning it to the pool with its GUCs still relaxed (#3074).
/// Both steps are best-effort: the physical close releases the session's locks
/// regardless.
///
/// Before #3519 the failure paths simply DROPPED this connection, which
/// re-entered it into the pool permanently outside `after_connect`'s bounded
/// envelope. That was near-unreachable when the only failure was a dead
/// connection; a BOUNDED lock wait makes "prepared, then refused" an ordinary
/// outcome, so the leak is closed here rather than left to widen.
/// Either a pooled or standalone connection holding `MIGRATION_ADVISORY_LOCK_KEY`
/// with relaxed timeouts (#3074 / #3519 / DATA-P0-3).
pub(super) enum MigrationLockConn {
    Pool(sqlx::pool::PoolConnection<sqlx::Postgres>),
    Standalone(sqlx::PgConnection),
}

impl From<sqlx::pool::PoolConnection<sqlx::Postgres>> for MigrationLockConn {
    fn from(c: sqlx::pool::PoolConnection<sqlx::Postgres>) -> Self {
        Self::Pool(c)
    }
}

impl From<sqlx::PgConnection> for MigrationLockConn {
    fn from(c: sqlx::PgConnection) -> Self {
        Self::Standalone(c)
    }
}

pub(super) async fn release_migration_advisory_lock(conn: impl Into<MigrationLockConn>) {
    match conn.into() {
        MigrationLockConn::Pool(mut c) => {
            let _ = sqlx::query(SQL_UNLOCK_ALL_ADVISORY_LOCKS)
                .execute(&mut *c)
                .await;
            close_timeout_relaxed_conn(c).await;
        }
        MigrationLockConn::Standalone(mut c) => {
            let _ = sqlx::query(SQL_UNLOCK_ALL_ADVISORY_LOCKS)
                .execute(&mut c)
                .await;
            use sqlx::Connection as _;
            let _ = c.close().await;
        }
    }
}

/// Issue an `ALTER TABLE ... ADD COLUMN` only when the column is not
/// yet present. Postgres has no `ADD COLUMN IF NOT EXISTS` clause that
/// also tolerates an existing column with a different shape — the
/// `information_schema.columns` lookup is the safest probe and runs in
/// the same transaction so a concurrent re-applied migration is
/// serializable. Caller passes the full DDL string verbatim because
/// each ADD COLUMN may carry different defaults / nullability.
pub(super) async fn add_column_if_missing(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    table: &str,
    column: &str,
    ddl: &str,
) -> StoreResult<()> {
    let exists: bool = sqlx::query_scalar(
        "SELECT EXISTS(
            SELECT 1 FROM information_schema.columns
            WHERE table_name = $1 AND column_name = $2
        )",
    )
    .bind(table)
    .bind(column)
    .fetch_one(&mut **tx)
    .await
    .map_err(|e| to_store_err(&format!("check {table}.{column} column"), e))?;

    if !exists {
        sqlx::query(ddl)
            .execute(&mut **tx)
            .await
            .map_err(|e| to_store_err(&format!("add {table}.{column} column"), e))?;
    }
    Ok(())
}

/// Stamp a successful schema migration into `schema_version`.
///
/// Each step calls this with its own version number; we use
/// `ON CONFLICT (version) DO NOTHING` so re-running the migration over
/// an already-stamped row is a clean no-op. The previous v15 path
/// `DELETE` + `INSERT`'d which would drop history of intermediate
/// versions; preserving every applied version is more useful for
/// post-mortem auditing.
pub(super) async fn record_schema_version(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    version: i32,
) -> StoreResult<()> {
    sqlx::query(SQL_INSERT_SCHEMA_VERSION)
        .bind(version)
        .execute(&mut **tx)
        .await
        .map_err(|e| to_store_err("insert schema_version", e))?;
    Ok(())
}
