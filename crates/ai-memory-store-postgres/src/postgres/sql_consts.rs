// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

use super::*;

/// Shared read-only repeatable-read snapshot isolation statement across
/// `PostgresStore` read funnels (`list_after_seq`, native backup, legacy cutoff).
pub(super) const SQL_SET_TX_REPEATABLE_READ_ONLY: &str =
    "SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY";

/// #9963 — declared dim of `memories.embedding` for the `memories` table the
/// session `search_path` resolves (the same one every unqualified statement
/// of the conversion names). One probe text for every reader.
pub(super) const SQL_MEMORIES_EMBEDDING_ATTTYPMOD: &str = "SELECT a.atttypmod FROM pg_attribute a \
     WHERE a.attrelid = to_regclass('memories') AND a.attname = 'embedding' \
     AND NOT a.attisdropped";

// ── #1558 batch 6 — file-local SQL / context-label SSOT ────────────────
// Duplicated literals in this adapter hoisted to named consts per the
// pm-v3.1 hardcoded-literal lint-gate (scripts/check-hardcoded-literals.sh).
pub(super) const SQL_DELETE_MEMORY_BY_ID: &str = "DELETE FROM memories WHERE id = $1";
/// Clears an `archived_memories` row by id. Shared by the in-place-edit
/// snapshot paths (the OPTIMISTIC `update_with_expected_version_once` and,
/// per #1799, the non-If-Match trait `update` — both DELETE any stale
/// snapshot before re-INSERTing the prior content) and by `restore_archived`
/// (removes the archive row after a successful restore).
pub(super) const SQL_DELETE_ARCHIVED_MEMORY_BY_ID: &str =
    "DELETE FROM archived_memories WHERE id = $1";
/// #2195 (data-integrity archive-parity) — LAST-WINS `ON CONFLICT` clause for
/// the eviction / manual archive-INSERT paths (`forget`, `run_gc`, `size_gc`,
/// `archive_by_ids`). SQLite archives via `INSERT OR REPLACE` (last-wins: a
/// re-archive of the same id overwrites EVERY payload column), while the
/// postgres paths previously refreshed ONLY `archived_at` / `archive_reason`
/// (first-payload-wins) — so re-archiving a memory whose content changed
/// between archivings left DIVERGENT archived payloads across backends. This
/// clause overwrites every payload column from `EXCLUDED` so postgres matches
/// the sqlite last-wins contract byte-for-byte. `id` (the conflict key) is not
/// updated. Shared const so the identical clause is not duplicated across the
/// four sites (also keeps `scripts/check-hardcoded-literals.sh` green).
/// #8907 / #8948 — the `(title, namespace)` upsert arm's "the document
/// changed" predicate (content or its at-rest envelope; the title is the
/// conflict key). NULL-safe. Sqlite twin: `storage::UPSERT_EMBEDDING_CLEAR`.
pub(super) const PG_UPSERT_DOCUMENT_CHANGED: &str = "(memories.content IS DISTINCT FROM EXCLUDED.content \
     OR memories.encrypted_envelope IS DISTINCT FROM EXCLUDED.encrypted_envelope)";
/// #8907 / #8948 — SET fragment for an upsert arm that writes no vector:
/// a changed document drops the OLD document's vector and its space stamp
/// (absent, never stale); the caller embeds the new document afterwards or
/// reports the write degraded. The predicate is [`PG_UPSERT_DOCUMENT_CHANGED`]
/// spelled out (const strings cannot be concatenated).
pub(super) const PG_UPSERT_EMBEDDING_CLEAR: &str = "embedding = CASE WHEN (memories.content IS DISTINCT FROM EXCLUDED.content \
     OR memories.encrypted_envelope IS DISTINCT FROM EXCLUDED.encrypted_envelope) THEN NULL ELSE memories.embedding END, \
     embedding_space = CASE WHEN (memories.content IS DISTINCT FROM EXCLUDED.content \
     OR memories.encrypted_envelope IS DISTINCT FROM EXCLUDED.encrypted_envelope) THEN NULL ELSE memories.embedding_space END";
/// v1.1.0 (#10838) — sticky taint lattice join for PostgreSQL `ON CONFLICT` upserts.
pub(super) const PG_UPSERT_AUTHORITY_ORIGIN_JOIN: &str = "authority_origin = CASE \
     WHEN memories.authority_origin = 'external_untrusted' OR EXCLUDED.authority_origin = 'external_untrusted' THEN 'external_untrusted' \
     WHEN memories.authority_origin = 'peer_agent' OR EXCLUDED.authority_origin = 'peer_agent' THEN 'peer_agent' \
     WHEN memories.authority_origin = 'agent_inference' OR EXCLUDED.authority_origin = 'agent_inference' THEN 'agent_inference' \
     WHEN memories.authority_origin = 'verified_evidence' OR EXCLUDED.authority_origin = 'verified_evidence' THEN 'verified_evidence' \
     ELSE EXCLUDED.authority_origin END";
pub(super) const SQL_ARCHIVE_ON_CONFLICT_LAST_WINS: &str = "ON CONFLICT (id) DO UPDATE SET \
     tier = EXCLUDED.tier, namespace = EXCLUDED.namespace, title = EXCLUDED.title, \
     content = EXCLUDED.content, tags = EXCLUDED.tags, priority = EXCLUDED.priority, \
     confidence = EXCLUDED.confidence, source = EXCLUDED.source, \
     access_count = EXCLUDED.access_count, created_at = EXCLUDED.created_at, \
     updated_at = EXCLUDED.updated_at, last_accessed_at = EXCLUDED.last_accessed_at, \
     expires_at = EXCLUDED.expires_at, archived_at = EXCLUDED.archived_at, \
     archive_reason = EXCLUDED.archive_reason, metadata = EXCLUDED.metadata, \
     embedding = EXCLUDED.embedding, embedding_dim = EXCLUDED.embedding_dim, \
     embedding_space = EXCLUDED.embedding_space, original_tier = EXCLUDED.original_tier, \
     original_expires_at = EXCLUDED.original_expires_at, \
     reflection_depth = EXCLUDED.reflection_depth, atomised_into = EXCLUDED.atomised_into, \
     atom_of = EXCLUDED.atom_of, memory_kind = EXCLUDED.memory_kind, \
     entity_id = EXCLUDED.entity_id, persona_version = EXCLUDED.persona_version, \
     citations = EXCLUDED.citations, source_uri = EXCLUDED.source_uri, \
     source_span = EXCLUDED.source_span, confidence_source = EXCLUDED.confidence_source, \
     confidence_signals = EXCLUDED.confidence_signals, \
     confidence_decayed_at = EXCLUDED.confidence_decayed_at, \
     mentioned_entity_id = EXCLUDED.mentioned_entity_id, version = EXCLUDED.version, \
     lifecycle_state = EXCLUDED.lifecycle_state, \
     encrypted_envelope = EXCLUDED.encrypted_envelope, valid_from = EXCLUDED.valid_from, \
     valid_until = EXCLUDED.valid_until, \
     cid = EXCLUDED.cid, cid_genesis = EXCLUDED.cid_genesis, \
     authority_origin = EXCLUDED.authority_origin, falsifiers = EXCLUDED.falsifiers, \
     review_due_at = EXCLUDED.review_due_at";
/// #1642 / #2503 — postgres twin of
/// `storage::SQL_SEVER_NAMESPACE_META_BY_STANDARD_ID` (`src/storage/mod.rs`).
///
/// Reaping a memory that serves as a namespace standard must not leave a
/// `namespace_meta.standard_id` pointing at a memory that is gone (#1642) —
/// but it must equally not DESTROY the binding rows of every namespace that
/// pointed at it (#2503), because `set_namespace_standard` permits
/// cross-namespace binding and those rows also carry the operator's
/// `parent_namespace` inheritance link. SEVER satisfies both: the pointer goes
/// NULL, the row and its parent link survive. Full rationale on
/// `storage::sever_namespace_standards`.
pub(super) const SQL_SEVER_NAMESPACE_META_BY_STANDARD_ID: &str =
    "UPDATE namespace_meta SET standard_id = NULL, updated_at = NOW() WHERE standard_id = $1";
/// #3290 — the namespaces whose governance binding a reap/archive is about to
/// sever, read BEFORE the UPDATE (parity with the sqlite twin
/// `storage::SQL_SELECT_NAMESPACES_BY_STANDARD_ID`) so the
/// `TRACE_TARGET_STANDARD_SEVERED` WARN and the signed
/// `SUBSTRATE_NAMESPACE_STANDARD_SEVERED` audit event can name them — afterwards
/// the `standard_id = $1` predicate matches nothing and the evidence is gone.
pub(super) const SQL_SELECT_NAMESPACES_BY_STANDARD_ID: &str =
    "SELECT namespace FROM namespace_meta WHERE standard_id = $1";
/// #2503 — HEAL a legacy DANGLING pointer into the SEVERED state, replacing
/// the gc sweeps' former `DELETE … WHERE standard_id NOT IN (SELECT id FROM
/// memories)`. The explicit `IS NOT NULL` guard is redundant on postgres (a
/// NULL left side makes `NOT IN` evaluate to NULL, which never matched) but is
/// stated anyway so the predicate reads IDENTICALLY to its sqlite twin, where
/// it is load-bearing — the two backends silently disagreed on NULL handling
/// before #2503 and that divergence is exactly the #2488 class.
pub(super) const SQL_HEAL_DANGLING_NAMESPACE_META: &str = "UPDATE namespace_meta \
     SET standard_id = NULL, updated_at = NOW() \
     WHERE standard_id IS NOT NULL \
       AND NOT EXISTS (SELECT 1 FROM memories WHERE memories.id = namespace_meta.standard_id)";
pub(super) const SQL_SELECT_MEMORY_ID_BY_ID: &str = "SELECT id FROM memories WHERE id = $1";

/// #3011 parity (v1.0.0 batch-2) — postgres twin of the sqlite retention reap
/// [`crate::signals::prune_expired`]. Deletes every signal whose
/// caller-declared `expires_at` has passed. Only caller-declared-ephemeral
/// signals are reaped (`expires_at IS NOT NULL`), so this is intended TTL
/// expiry, NEVER unintentional loss of a durable coordination record — the
/// same guarantee the sqlite SSOT makes.
/// v1.0.0 batch-2 (cross-backend parity, AGE projection fail-open) — the
/// reserved `kg_projection_outbox.relation` value that marks an
/// UNPROJECTION (detach) reconciliation item rather than a pending edge
/// projection.
///
/// SAFETY OF THE DISCRIMINATOR: `memory_links.relation` is a CLOSED typed set
/// ([`crate::models::MemoryLinkRelation`], additionally enforced by a SQL CHECK
/// constraint), so no caller — however hostile — can ever produce a link whose
/// relation equals this marker. Pinned by
/// `kg_unproject_marker_is_not_a_valid_link_relation`, which fails the build's
/// test gate if a future `MemoryLinkRelation` variant ever collides.
///
/// The row shape is `(source_id = target_id = <deleted memory id>, relation =
/// marker)`, so the existing pending/quarantine/attempt machinery, the
/// take-query and the pending-depth gauge all apply unchanged — no schema
/// change, no new drainer.
pub(super) const KG_UNPROJECT_MARKER_RELATION: &str = "__ai_memory_unproject__";

/// #10830 (`DATA-P1-4`) — single-source query for re-reading a live memory's
/// `version` after a 0-row CAS conflict.
pub(super) const SQL_SELECT_MEMORY_VERSION_BY_ID: &str =
    "SELECT version FROM memories WHERE id = $1";

/// v1.0.0 batch-2 — durable record of an AGE unprojection that could not be
/// applied at hard-delete time. Idempotent: a second failure for the same id
/// while one is still pending is a no-op rather than a duplicate row.
pub(super) const SQL_ENQUEUE_KG_UNPROJECTION: &str = "INSERT INTO kg_projection_outbox      (source_id, target_id, relation)      SELECT $1, $1, $2      WHERE NOT EXISTS (SELECT 1 FROM kg_projection_outbox                         WHERE source_id = $1 AND relation = $2 AND projected_at IS NULL)";

/// #10830 (`DATA-P1-2`) — idempotent orphan-quarantined variant of
/// [`SQL_ENQUEUE_KG_UNPROJECTION`]: parks the unprojection marker at
/// `attempt_count = MAX` with the orphan prefix so A3 self-heal recovers it
/// when the AGE graph registry row returns without a transient retry storm.
pub(super) const SQL_ENQUEUE_KG_UNPROJECTION_QUARANTINED: &str = "INSERT INTO kg_projection_outbox      (source_id, target_id, relation, attempt_count, last_error)      SELECT $1, $1, $2, $3, $4      WHERE NOT EXISTS (SELECT 1 FROM kg_projection_outbox                         WHERE source_id = $1 AND relation = $2 AND projected_at IS NULL)";

/// #10830 (`PERF-P1-5`) — bounded per-pass row limit when pruning completed or
/// stale quarantined rows from `kg_projection_outbox`.
pub(super) const KG_OUTBOX_PRUNE_BATCH: i64 = 1_000;

/// #10830 (`PERF-P1-5`) — retention window (days) for completed (`projected_at
/// IS NOT NULL`) `kg_projection_outbox` rows before bounded pruning reaps them.
pub(super) const KG_OUTBOX_PROJECTED_RETENTION_DAYS: i32 = 7;

/// #10830 (`PERF-P1-5`) — retention window (days) for stale quarantined
/// (`projected_at IS NULL AND attempt_count >= MAX`) rows in
/// `kg_projection_outbox` so multi-week runs stay bounded.
pub(super) const KG_OUTBOX_QUARANTINED_RETENTION_DAYS: i32 = 30;

/// v1.0.0 batch-2 (pm-v3.1 literal de-dup) — stamp an outbox row reconciled.
pub(super) const SQL_MARK_KG_OUTBOX_PROJECTED: &str =
    "UPDATE kg_projection_outbox SET projected_at = now() WHERE id = $1";

/// v1.0.0 batch-2 (pm-v3.1 literal de-dup) — enqueue a pending AGE edge
/// projection. Used by BOTH the deferred-mode link path and the sync-mode
/// projection-failure recovery arm.
pub(super) const SQL_ENQUEUE_KG_PROJECTION: &str =
    "INSERT INTO kg_projection_outbox      (source_id, target_id, relation) VALUES ($1, $2, $3)";

/// #3883 — enqueue an AGE edge projection ALREADY QUARANTINED (attempt_count +
/// last_error bound) — the orphan-graph path. The drainer take-query excludes
/// `attempt_count >= MAX`, so this row does not retry until the A3 self-heal
/// resets it once the registry row reappears.
pub(super) const SQL_ENQUEUE_KG_PROJECTION_QUARANTINED: &str = "INSERT INTO kg_projection_outbox (source_id, target_id, relation, attempt_count, last_error) \
     VALUES ($1, $2, $3, $4, $5)";

/// #3008 parity (v1.0.0 batch-2) — the single advisory-lock key that
/// serializes every `action_edges` write, so the cycle probe and the INSERT
/// are atomic with respect to each other. See
/// [`pg_advisory_lock_action_edges`].
pub(super) const PG_ACTION_EDGES_LOCK_KEY: &str = "ai_memory.action_edges";

pub(super) const SQL_PRUNE_EXPIRED_SIGNALS: &str =
    "DELETE FROM signals WHERE expires_at IS NOT NULL AND expires_at <= $1";
/// #3464 — reap expired durable PoP challenges, consumed or unused.
pub(super) const SQL_PRUNE_EXPIRED_PUBKEY_CHALLENGES: &str =
    "DELETE FROM agent_pubkey_challenges WHERE expires_at <= $1";

/// #2542 (pm-v3.1 literal de-dup) — a namespace's bound `standard_id` (NULLABLE:
/// a severed row holds NULL). Reused by the pool- and tx-side governance chain
/// walks, the `-`-prefix inferred-parent detector, and the governance resolver.
pub(super) const SQL_SELECT_STANDARD_ID_BY_NS: &str =
    "SELECT standard_id FROM namespace_meta WHERE namespace = $1";

/// Full-row select of a single memory by id. Shared by `get`,
/// `merge_inbound`, and the lifecycle-state reader so the projection
/// lives in exactly one place (pm-v3.1 hardcoded-literal discipline).
/// #2585 — narrowed from `SELECT *` to [`MEMORY_READ_COLUMNS`].
/// v1.0.0 #2585 — the MID-LADDER row read, which MUST stay `SELECT *`.
///
/// [`MEMORY_READ_COLUMNS`] names the columns of the schema at its TIP. A
/// migrate arm runs when the database is only PARTWAY up the ladder, so a
/// tip-shaped projection there names columns that do not exist yet and fails
/// with `42703`, aborting `connect()` and bricking the upgrade for every
/// deployment old enough to need that arm.
///
/// Concretely: `backfill_memory_cids` runs inside the **v74** arm and re-reads
/// each candidate row through `row_to_memory`. On a v67 database replaying
/// forward, `valid_from` / `valid_until` / `kind_provenance` (v79) and
/// `embedding_space` (v84) are still absent. Narrowing this read broke exactly
/// that, and `tests/postgres_ladder_replay.rs` caught it on a populated v67
/// replay before it could ship.
///
/// `SELECT *` is the CORRECT shape for a mid-ladder read: the row carries
/// whatever the database has reached, and the mapper's per-column
/// `.unwrap_or(...)` / `.ok()` tolerance exists precisely to absorb that.
/// Use [`SQL_SELECT_MEMORY_ROW_BY_ID`] for every read that runs after
/// `migrate` completes; use this one ONLY from inside a migrate arm.
pub(super) const SQL_SELECT_MEMORY_ROW_STAR_MID_LADDER: &str =
    "SELECT * FROM memories WHERE id = $1";
pub(super) const SQL_SELECT_METADATA_BY_NS_TITLE: &str =
    "SELECT metadata FROM memories WHERE namespace = $1 AND title = $2";
/// #1823 G6 — title-keyed id lookup, shared by the append-only spine's
/// COW / consolidate leaf paths (single SQL SSOT per pm-v3.1).
pub(super) const SQL_SELECT_ID_BY_NS_TITLE: &str =
    "SELECT id FROM memories WHERE namespace = $1 AND title = $2";
/// #1823 G6 — prior-version (namespace, version) read for the COW leaf,
/// shared across every append-only revision site (single SQL SSOT).
pub(super) const SQL_SELECT_NS_VERSION_BY_ID: &str =
    "SELECT namespace, version FROM memories WHERE id = $1";
/// #3192 — prior-row (namespace, version, owner) read for the single-row
/// delete / apply_remote_deletion funnels so tombstone + crypto-erase +
/// the optional G6 TOMBSTONE leaf share one probe (single SQL SSOT).
pub(super) const SQL_SELECT_NS_VERSION_AGENT_BY_ID: &str =
    "SELECT namespace, version, metadata->>'agent_id' FROM memories WHERE id = $1";
/// #3192 — erasure invariant: NULL `cid_genesis` for one victim.
pub(super) const SQL_SCRUB_CID_GENESIS_BY_ID: &str =
    "UPDATE memories SET cid_genesis = NULL WHERE id = $1 AND cid_genesis IS NOT NULL";
/// #3192 — signed FORGET tombstone insert (identity + time + owner only).
pub(super) const SQL_INSERT_FORGET_TOMBSTONE: &str = "INSERT INTO forget_tombstones \
     (memory_id, namespace, forgotten_at, agent_id, signature) \
     VALUES ($1, $2, $3, $4, $5) \
     ON CONFLICT (memory_id) DO NOTHING";
/// #9192 — the at-most-once claim of one federation nonce: the PRIMARY KEY
/// `(key_fp, nonce_fp)` of `federation_nonce_claims` (v103) decides, so two
/// daemons over one store can never both admit it. Rows are never deleted.
pub(super) const SQL_PG_CLAIM_FEDERATION_NONCE: &str = "INSERT INTO federation_nonce_claims \
     (key_fp, nonce_fp) VALUES ($1, $2) ON CONFLICT (key_fp, nonce_fp) DO NOTHING";
/// #3192 / #3286 — purge the non-cascaded DLQ cleartext leak for the victim
/// ids. `ANY($1)` binds a slice so the single-row and bulk hard-delete
/// primitives share ONE statement pair (see [`pg_purge_dlq_dedup_in_tx`]).
pub(super) const SQL_DELETE_DLQ_BY_MEMORY_IDS: &str =
    "DELETE FROM federation_push_dlq WHERE memory_id = ANY($1)";
/// #3192 / #3286 — purge the transcript-line content-hash oracle for the
/// victim ids (slice-bound twin of [`SQL_DELETE_DLQ_BY_MEMORY_IDS`]).
pub(super) const SQL_DELETE_DEDUP_BY_MEMORY_IDS: &str =
    "DELETE FROM transcript_line_dedup WHERE memory_id = ANY($1)";
/// #8487 — purge the notify idempotency row (it names the erased inbox row
/// and its content digest) for the victim ids; same remanence class.
pub(super) const SQL_DELETE_NOTIFY_DEDUP_BY_MEMORY_IDS: &str =
    "DELETE FROM notify_dedup WHERE memory_id = ANY($1)";
/// #3272 C-2 — clear the FORGET tombstone for one id on an EXPLICIT
/// operator/rollback RESTORE only (`restore_or_conflict` → the
/// `RestoreSameId` CAS). Postgres twin of the sqlite
/// `SQL_DELETE_FORGET_TOMBSTONE_BY_MEMORY_ID`. NEVER run on a normal
/// federation apply / import, so LWW resurrection of a genuinely-deleted id
/// stays refused.
pub(super) const SQL_DELETE_FORGET_TOMBSTONE_BY_MEMORY_ID: &str =
    "DELETE FROM forget_tombstones WHERE memory_id = $1";
/// #9178 E — the consolidate archive row of an id the `RestoreSameId` arm
/// revives. Postgres twin of the sqlite `SQL_DELETE_ARCHIVE_ROW_BY_ID_REASON`.
pub(super) const SQL_DELETE_ARCHIVE_ROW_BY_ID_REASON: &str =
    "DELETE FROM archived_memories WHERE id = $1 AND archive_reason = $2";

/// v0.9.0 G13-mem (#1859) — endpoint content-id read for the lineage-DAG
/// `memory_links.source_cid`/`target_cid` mirror stamp.
pub(super) const SQL_SELECT_CID_BY_ID: &str = "SELECT cid FROM memories WHERE id = $1";
pub(super) const ERR_READ_SOURCE_CID: &str = "read source cid";
pub(super) const SQL_LOAD_AGE: &str = "LOAD 'age'";
// #7101 — keep the configured app schema for relational writes after AGE.
// As in after_connect, preserve the current path; true confines it to this tx.
pub(super) const SQL_SET_AGE_SEARCH_PATH: &str =
    "SELECT set_config('search_path', 'ag_catalog, ' || current_setting('search_path'), true)";
/// AGE graph bootstrap — shared with `ai-memory schema-init`
/// (`src/cli/schema_init.rs`).
pub const SQL_CREATE_AGE_GRAPH: &str = "SELECT create_graph('memory_graph')";
/// The ONE `anyhow` context every production caller attaches when the
/// postgres adapter's connect funnel fails (daemon boot, `migrate` source and
/// destination) — one const so the literal cannot drift across the three
/// sites (hardcoded-literal ratchet, pm-v3.1).
pub const CTX_CONNECT_POSTGRES_ADAPTER: &str = "connect postgres adapter";

/// #3264 — rendered when `current_database()` itself could not be read.
/// Only ever decorates an abort that is already happening, so it degrades
/// the MESSAGE, never the refusal.
pub(super) const PG_UNKNOWN_DATABASE: &str = "<unknown>";

/// #3264 — is `database` safe to interpolate VERBATIM into an
/// operator-facing string? [`PG_UNKNOWN_DATABASE`] is our own placeholder,
/// not a server-supplied name, so it is admitted explicitly.
pub(super) fn database_name_is_plain(database: &str) -> bool {
    database == PG_UNKNOWN_DATABASE
        || (!database.is_empty()
            && database
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_'))
}

/// v1.0.0 #3755 — the pending-payload key naming the vertical-promote
/// SOURCE when `pending_actions.memory_id` is unset (the sqlite #3202 arm
/// reads the same key; the federated effect gate names it the same way).
pub(super) const PENDING_PAYLOAD_ID_KEY: &str = "id";

/// #3264 — Apache AGE extension name, for the `doctor` report row that
/// pairs "AGE installed" with "`ag_catalog` reachable by this role".
pub const AGE_EXTENSION_NAME: &str = "age";

/// #3264 — installed version of one extension in THIS database, or
/// `None` when it is not installed. Shared by `ai-memory doctor` (the
/// pgvector / AGE report rows) so the version string has one reader.
pub(super) const SQL_EXTENSION_VERSION: &str =
    "SELECT extversion FROM pg_extension WHERE extname = $1";

/// #3264 — read the installed version of `name`, or `None` when the
/// extension is not installed in this database.
///
/// # Errors
///
/// Propagates the driver error when the catalog read fails.
pub async fn probe_extension_version(
    pool: &PgPool,
    name: &str,
) -> Result<Option<String>, sqlx::Error> {
    let row: Option<(String,)> = sqlx::query_as(SQL_EXTENSION_VERSION)
        .bind(name)
        .fetch_optional(pool)
        .await?;
    Ok(row.map(|(v,)| v))
}

/// #3264 — read the preflight catalog facts.
///
/// # Errors
///
/// Propagates the driver error when a catalog probe fails. Callers treat a
/// failure as "unclassified" and fall back to the SQLSTATE mapping; the
/// `CREATE EXTENSION` abort is never softened by it.
pub async fn probe_pgvector_preflight(
    pool: &PgPool,
) -> Result<PgvectorPreflightFacts, sqlx::Error> {
    // ONE statement, not four serialized round trips: the probe runs while
    // the bootstrap advisory lock is held, so every avoidable round trip is
    // lock-hold time every other booting replica waits on. A role absent
    // from `pg_roles`, and a server with no `ag_catalog`, both COALESCE to
    // `false` server-side rather than needing an `Option` arm here.
    let (installed, available, role_is_superuser, age_catalog_usage, database): (
        bool,
        bool,
        bool,
        bool,
        String,
    ) = sqlx::query_as(SQL_PGVECTOR_PREFLIGHT_FACTS)
        .fetch_one(pool)
        .await?;
    Ok(PgvectorPreflightFacts {
        available,
        installed,
        role_is_superuser,
        age_catalog_usage,
        database,
    })
}
pub(super) const CTX_BEGIN_AGE_TX: &str = "begin AGE tx";
pub(super) const CTX_COMMIT_AGE_TX: &str = "commit AGE tx";
pub(super) const CTX_SET_SEARCH_PATH: &str = "set search_path";
pub(super) const CTX_VERIFY_LINK_SELECT: &str = "verify_link select";
/// #1823 G6 — `to_store_err` context for the supersede revision-leaf
/// append, referenced by every append-only spine site (single SSOT).
pub(super) const CTX_APPEND_SUPERSEDE_LEAF: &str = "append supersede revision leaf";
/// Shared `to_store_err` label for the agent-id lookup that precedes a
/// flag-gated supersede leaf (pm-v3.1 literal de-dup — bind / revoke /
/// lineage-append all run the same read).
pub(super) const CTX_READ_AGENT_ID_FOR_LEAF: &str = "read agent id for supersede leaf";
/// Metadata key stamped next to `agent_pubkey` on every bind/sync so
/// rotation provenance is auditable (pm-v3.1 literal de-dup).
///
/// v1.0.0 #2941 — aliased to the crate SSOT spelling rather than repeating
/// the literal, so this backend and the reserved-upsert preserve-set
/// (`crate::RESERVED_UPSERT_METADATA_KEYS`) can never disagree on the key.
pub(super) const META_PUBKEY_BOUND_AT: &str = field_names::PUBKEY_BOUND_AT;
pub(super) const COL_CONTENT_LEN: &str = "content_len";
pub(super) const TABLE_ARCHIVED_MEMORIES: &str = "archived_memories";
/// v1.0.0 #2614 — relation name the blocking-DDL migrate arms rewrite, used
/// for the pre-flight `pg_class` size probe and the refusal message.
pub(super) const TABLE_MEMORIES: &str = "memories";

/// Refusal for a pubkey bind/sync against an unregistered agent —
/// shared by `bind_agent_pubkey` and `append_lineage_record` (pm-v3.1
/// literal de-dup; mirrors the sqlite `db::bind_agent_pubkey` message).
pub(super) fn agent_not_registered_for_bind(agent_id: &str) -> StoreError {
    StoreError::InvalidInput {
        detail: ai_memory_core::errors::msg::pubkey_bind_agent_not_registered(agent_id),
    }
}

/// v1.0.0 #2445 — presence probe for the `schema_version` relation. `NULL`
/// means a genuinely FRESH database; the sqlite twin is
/// `crate::storage::connection::probe_schema_stamp`.
pub(super) const SELECT_SCHEMA_VERSION_RELATION_SQL: &str =
    "SELECT to_regclass('schema_version')::text";

/// Context label for a failed `schema_version` relation probe (#2445).
pub(super) const MSG_PROBE_SCHEMA_VERSION_RELATION: &str = "probe for the schema_version relation";

/// v1.0.0 #2564, step 1 of 2 — CATALOGUE-ONLY half of the POSTGRES twin of
/// `storage::connection::SQL_SCHEMA_STAMP_ZERO_IS_IMPOSSIBLE`.
///
/// True when `memories` exists AND carries the `confidence` column that the
/// **v2** ladder arm adds. The column half is what rules out a legacy pre-v2
/// database mid-upgrade, which legitimately stamps 0 with rows present and
/// must keep migrating.
///
/// This query touches ONLY `to_regclass` and `pg_attribute`, so it can be run
/// against a database with no application tables at all and still answer —
/// which is the whole reason the probe is split in two. **A single statement
/// cannot do this job.** PostgreSQL resolves every relation reference at
/// PARSE time, so `to_regclass('memories') IS NOT NULL AND EXISTS(SELECT 1
/// FROM memories …)` does NOT short-circuit: on a fresh database the whole
/// statement fails with `relation "memories" does not exist` before the guard
/// is ever evaluated (verified against a live server, not assumed). Since
/// `connect_*` runs this gate PRE-BOOTSTRAP, a one-statement probe would fail
/// EVERY fresh postgres install — turning an integrity guard into a total
/// availability outage. Step 2 below is only ever reached once this one has
/// proven the relation exists.
///
/// `pg_attribute` is used rather than `information_schema.columns` because the
/// latter matches on a bare `table_name` and would answer for a `memories` in
/// ANY schema the role can see; `attrelid = to_regclass('memories')` resolves
/// through `search_path` to exactly the relation the rest of this adapter
/// reads and writes. When `to_regclass` returns NULL the join matches nothing
/// and the answer is `false` — no error, no false corroboration.
pub(super) const SELECT_SCHEMA_STAMP_MEMORIES_IS_POST_V2_SQL: &str = "SELECT to_regclass('memories') IS NOT NULL \
     AND EXISTS(SELECT 1 FROM pg_attribute \
                WHERE attrelid = to_regclass('memories') \
                  AND attname = 'confidence' AND NOT attisdropped)";

/// v1.0.0 #2564, step 2 of 2 — the DURABLE-ROW half.
///
/// Run ONLY after [`SELECT_SCHEMA_STAMP_MEMORIES_IS_POST_V2_SQL`] has proven
/// the relation exists (see the parse-time note there). The row test is what
/// rules out a genuinely fresh database: the bootstrap DDL creates every table
/// BEFORE the first stamp is written, so between those two steps a brand-new
/// database legitimately has the whole schema and a stamp of 0. What it does
/// not have is data.
pub(super) const SELECT_SCHEMA_STAMP_MEMORIES_HAS_ROWS_SQL: &str =
    "SELECT EXISTS(SELECT 1 FROM memories LIMIT 1)";

/// Context label for a failed zeroed-stamp corroboration probe (#2564).
pub(super) const MSG_PROBE_SCHEMA_STAMP_CORROBORATION: &str =
    "probe whether a zero schema stamp is structurally impossible";

/// v1.0.0 #2564 — is a recorded schema stamp of ZERO structurally impossible
/// for this database?
///
/// `true` only when `memories` carries the v2 `confidence` column AND holds at
/// least one row — i.e. the database is provably neither a fresh bootstrap nor
/// a legacy pre-v2 upgrade, the only two states that legitimately stamp 0. The
/// caller uses it to WIDEN a refusal, never to grant anything, so a `false`
/// answer is always the permissive one.
///
/// Two round trips by necessity, not by preference: PostgreSQL resolves
/// relation references at PARSE time, so a single statement guarding
/// `EXISTS(SELECT 1 FROM memories …)` behind `to_regclass('memories') IS NOT
/// NULL` still fails outright on a database that has no `memories` — and this
/// probe runs PRE-BOOTSTRAP in `connect_*`, where exactly that is the normal
/// case. The catalogue-only step answers safely there and short-circuits in
/// Rust before the row test is ever prepared.
///
/// # Errors
///
/// Propagates a genuine connection / query failure. It does NOT swallow one:
/// an unreachable server is not evidence that a zero stamp is legitimate, and
/// the surrounding `connect_*` / `migrate_locked` paths cannot proceed on a
/// dead pool anyway.
pub(super) async fn schema_stamp_zero_is_impossible(pool: &PgPool) -> StoreResult<bool> {
    let post_v2: bool = sqlx::query_scalar(SELECT_SCHEMA_STAMP_MEMORIES_IS_POST_V2_SQL)
        .fetch_one(pool)
        .await
        .map_err(|e| to_store_err(MSG_PROBE_SCHEMA_STAMP_CORROBORATION, e))?;
    if !post_v2 {
        // No `memories` relation at all (a fresh database), or a pre-v2 shape
        // that has not yet acquired `confidence`. Either way a stamp of 0 is
        // legitimate and there is nothing to corroborate.
        return Ok(false);
    }
    sqlx::query_scalar(SELECT_SCHEMA_STAMP_MEMORIES_HAS_ROWS_SQL)
        .fetch_one(pool)
        .await
        .map_err(|e| to_store_err(MSG_PROBE_SCHEMA_STAMP_CORROBORATION, e))
}

/// v1.0.0 #2445 — store label used by `migrate_locked`'s defense-in-depth
/// guard, which has no DSN in scope. The `connect_*` gate that fires FIRST on
/// every real open carries the redacted URL; this arm is only reachable by a
/// direct trait-level `migrate()` call.
pub(super) const POSTGRES_STORE_LABEL: &str = "the configured postgres store";

/// #3178 — the RELATIONAL half of a link supersession, run inside a caller's
/// transaction. Shared by [`PostgresStore::kg_invalidate_cte`] (the
/// vanilla-pgvector path) and [`PostgresStore::kg_invalidate_cypher`]'s
/// relational mirror (the AGE path), so the two cannot diverge.
///
/// Implements the full sqlite `db::invalidate_link` contract, of which the pg
/// side previously implemented only the first step:
///
/// 1. read the prior row under `FOR UPDATE` (so the signed-vs-unsigned
///    classification cannot race a concurrent writer — the sqlite twin gets
///    the same guarantee from its `BEGIN IMMEDIATE` write lock);
/// 2. stamp `valid_until`, and on a PREVIOUSLY SIGNED row also NULL the
///    `signature` and reset `attest_level` to `unsigned` (v0.7.0 #628 H5) so a
///    later `memory_verify` reports an honest "unsigned" instead of a
///    misleading "signature mismatch" for an edge that is merely superseded;
/// 3. append ONE `memory_link.invalidated` leaf whose `payload_hash` commits
///    to the canonical CBOR over the POST-supersession `SignableLink` (so an
///    auditor can re-derive it from the row as it now stands) and whose
///    `signature` column carries the PREVIOUS signature (so the auditor can
///    match it byte-for-byte against the original create event). We
///    deliberately do NOT re-sign: this writer has no guarantee the original
///    keypair is loaded — federation may have applied an inbound
///    `peer_attested` row — so an honest "the signing surface was cleared"
///    event is the only response that cannot forge.
///
/// A failure to append the leaf propagates, which aborts the caller's
/// transaction: the signature clearing must never happen without its audit
/// row (P2, #628 agent-3 — the sqlite twin's posture, verbatim).
///
/// Returns `None` when the `(source, target, relation)` triple does not exist
/// (nothing is written), else `Some((prior_valid_until, new_valid_until,
/// anchor))`; the caller emits the audit `anchor` after its COMMIT (#7241).
///
/// # Errors
///
/// Any sqlx failure, or `StoreError::IntegrityFailed` when the audit
/// pre-image cannot be canonicalised.
/// `(prior_valid_until, new_valid_until, pending audit anchor)` (#7241).
pub(super) type PgLinkInvalidation = (
    Option<DateTime<Utc>>,
    Option<DateTime<Utc>>,
    ai_memory_security::governance::audit::PendingAuditAnchor,
);

// ---------------------------------------------------------------------------
// #1558 batch 5 wave 2 — shared sqlx `row.try_get` context labels.
//
// The high-traffic column-read labels passed to `to_store_err` were
// previously spelled inline at 3-9 sites each. `&'static str` consts:
// zero allocation, byte-identical error detail. Labels used at fewer
// than 3 sites stay inline (below the no-hardcoded-literals ratchet
// threshold).
// ---------------------------------------------------------------------------
pub(super) const READ_NAMESPACE: &str = "read namespace";
pub(super) const READ_CONTENT: &str = "read content";
pub(super) const READ_METADATA: &str = "read metadata";
pub(super) const READ_PRIORITY: &str = "read priority";
pub(super) const READ_CONFIDENCE: &str = "read confidence";
pub(crate) const READ_RELATION: &str = "read relation";
/// v0.9.0 G13-mem (#1859) — shared `relation` column name for the lineage
/// row decodes.
pub(super) const READ_RELATION_COL: &str = "relation";
/// #2511 — shared `relationships(p)` result-column name. Every AGE read that
/// re-derives a path's semantics Rust-side (`kg_query_cypher`,
/// `lineage_cypher`) projects the edge list under this ONE name, so the
/// `AS (…)` column list, the `age_cell_text` lookup and the
/// `age_decode_entity_list` error context cannot drift apart.
pub(super) const AGE_COL_PATH_EDGES: &str = "path_edges";
/// #2511 — shared `nodes(p)` result-column name. Twin of
/// [`AGE_COL_PATH_EDGES`].
pub(super) const AGE_COL_PATH_NODES: &str = "path_nodes";
/// #2511 — decode-context label for the [`AGE_COL_PATH_EDGES`] cell.
pub(super) const READ_PATH_EDGES: &str = "read path_edges";
pub(crate) const READ_TARGET_ID: &str = "read target_id";
pub(crate) const READ_VALID_FROM: &str = "read valid_from";
pub(crate) const READ_VALID_UNTIL: &str = "read valid_until";
pub(crate) const READ_OBSERVED_BY: &str = "read observed_by";
pub(crate) const READ_CREATED_AT: &str = "read created_at";
pub(super) const READ_TITLE: &str = "read title";
pub(crate) const READ_SOURCE_ID: &str = "read source_id";
pub(crate) const READ_ATTEST_LEVEL: &str = "read attest_level";
pub(super) const READ_RETURNED_ID: &str = "read returned id";

/// #1558 batch 5 wave 2 — JSON-column field names shared by the
/// `serialize_err` encode sites and the `row.try_get` decode sites.
pub(super) const COL_SOURCE_SPAN: &str = "source_span";
pub(super) const COL_CONFIDENCE_SIGNALS: &str = "confidence_signals";

/// Structured `tracing` target for the #2383 post-write envelope re-key.
pub(super) const ENVELOPE_OWNER_RECONCILE_TARGET: &str = "encryption.envelope_owner_reconciled";

/// WARN emitted when the #2383 backstop had to re-key a freshly written envelope
/// to the identity the surviving row retained.
pub(super) const ENVELOPE_OWNER_RECONCILED_MSG: &str = "upsert-merge landed on a row that retains a DIFFERENT agent_id than the \
     content was sealed to (concurrent first-creation race); re-sealing the \
     merged content to the retained identity so the row stays readable";

/// #3420 — sentinel stood in for `created_at` on the two postgres IN-PLACE
/// update funnels.
///
/// `created_at` is inside the signed `SignableWrite` envelope but is NOT
/// patchable on an in-place update (only `title` / `content` / `namespace`
/// are), so the before/after snapshots are equal by construction. Passing the
/// SAME sentinel on both sides states that explicitly and avoids a needless
/// `TIMESTAMPTZ`-to-TEXT column read on the update hot path. The SUPERSEDE
/// funnel, which DOES mint a fresh `created_at`, passes the real values.
pub(super) const PG_CREATED_AT_NOT_PATCHABLE: &str = "<created_at not patchable on this funnel>";

/// The postgres namespace bind placeholder fed to
/// [`crate::actions::frontier_where_tail_with`].
pub(super) const PG_FRONTIER_NS_PLACEHOLDER: &str = "$1";

/// #1473 — sargable namespace equality predicate for `list()`. Emitted
/// when the caller supplies an explicit namespace; the bare `= $1`
/// equality is recognized as an `Index Cond` on `memories_namespace_idx`
/// even under sqlx's generic prepared-statement plan.
pub(super) const NS_FILTER_SARGABLE: &str = "namespace = $1";

/// Canonical inbox reads include the signed legacy namespace without rewriting it.
pub(super) const NS_FILTER_INBOX_ALIASES: &str = "namespace IN (SELECT $1::text UNION SELECT legacy_prefix || substr($1, length(canonical_prefix) + 1) FROM inbox_namespace_aliases)";

/// #1473 — OR-NULL optional namespace predicate for `list()`. Emitted
/// only when the caller passes NO namespace, where it is a no-op (an
/// unfiltered list has no index to exploit, so the OR-NULL form costs
/// nothing the equality form would save). Never use this form when a
/// namespace IS present — under the generic plan it degrades to a Seq
/// Scan (the #1473 defect).
pub(super) const NS_FILTER_OPTIONAL: &str = "($1::text IS NULL OR namespace = $1)";

/// v1.0.0 #2578 — the `list_archived` twins of [`NS_FILTER_SARGABLE`] /
/// [`NS_FILTER_OPTIONAL`]. Separate consts because the archive query binds
/// namespace at `$1` alongside a different parameter tail, and because the
/// #1473 rationale needed re-stating for a second call site rather than
/// re-deriving. See `list_archived_pg` for the measured 772x.
pub(super) const ARCHIVED_NS_FILTER_SARGABLE: &str = "namespace = $1";
pub(super) const ARCHIVED_NS_FILTER_OPTIONAL: &str = "($1::text IS NULL OR namespace = $1)";

/// Hard ceiling on rows returned by a single store-level list scan
/// ([`PostgresStore::list_by_namespace_prefix`],
/// [`PostgresStore::list_memories_updated_since`]). Bounds the
/// per-write dispatch and federation-catchup hot paths so one call
/// cannot exhaust the connection pool with an unbounded fetch.
pub(super) const STORE_LIST_MAX_LIMIT_SAL: i64 = 10_000;

/// Default page cap for [`PostgresStore::list_by_source_uri`] when the
/// caller passes no limit. Mirrors `crate::storage::LIST_DEFAULT_CAP`.
pub(super) const DEFAULT_LIST_CAP_I64: i64 = 200;

/// Post-clamp `usize → i64` conversion fallback for list/query limits.
/// Mirrors `crate::storage::LIST_FALLBACK_LIMIT`; unreachable in
/// practice (inputs are pre-clamped to `LIST_MAX_LIMIT`, which always
/// fits `i64`).
pub(super) const LIST_FALLBACK_LIMIT_I64: i64 = 100;

/// Conversion fallback page size for [`PostgresStore::list_archived_pg`].
pub(super) const ARCHIVED_LIST_FALLBACK_I64: i64 = 50;

/// v1.0.0 #3174 — surface labels for
/// [`crate::store::postgres_parity::clamp_caller_limit`]. Named so the
/// truncation WARN says WHICH read was cut short (the whole point of the
/// warning is that the next oversized caller can find its own call site), and
/// so the strings stay out of the hardcoded-literal gate's way.
pub(super) const LIST_SURFACE: &str = "list";
/// See [`LIST_SURFACE`].
pub(super) const LIST_ARCHIVED_SURFACE: &str = "list_archived";

/// Page size used by [`PostgresStore::recall_hybrid`] when the caller
/// passes `limit == 0` (also the conversion fallback on the same path).
pub(super) const RECALL_FALLBACK_LIMIT_I64: i64 = 10;

impl PostgresStore {
    // ─────────────────────────────────────────────────────────────────
    // v0.7.0 Provenance Gap parity — postgres SAL methods (issue #894).
    //
    // The six methods below bring `PostgresStore` to parity with the
    // sqlite-side `storage::` free functions for the Gap-1/2/3/5/6/7
    // provenance closeouts. Inherent methods (not on the
    // [`MemoryStore`] trait) so call-sites that hold an
    // `Arc<PostgresStore>` can drive them today; the trait can be
    // widened in a follow-up once both adapters stabilise.
    //
    // Sqlite reference impls:
    //   * `storage::update_with_expected_version` (Gap 1, #884)
    //   * `storage::update_with_archive_on_supersede` (Gap 5, #888)
    //   * `storage::search_with_source_uri` (Gap 6, #889)
    //   * `storage::list_by_source_uri` (Gap 6, #889)
    //   * `observations::record_recall` + `observations::gc::prune`
    //     (Gap 3, #886)
    // ─────────────────────────────────────────────────────────────────

    /// #1412/#1628 — owner pre-fetch for the caller-owns mutation gate.
    /// One declaration site (pm-v3.1) for every gate consumer.
    /// `FOR UPDATE` is load-bearing ONLY on the write transaction: the row
    /// lock then spans probe → write, so a concurrent re-own cannot slip
    /// between them (#3193 item 4, #3953). On an autocommit pool handle the
    /// lock releases at statement end and guards nothing.
    pub(super) const SQL_SELECT_OWNER_AGENT_ID_BY_ID: &'static str = "SELECT jsonb_typeof(metadata->'agent_id'), metadata->>'agent_id', \
         metadata->>'target_agent_id' FROM memories WHERE id = $1 FOR UPDATE";

    // ─────────────────────────────────────────────────────────────────
    // AGE Cypher templates for Gap-5 / Gap-7 (issue #894 PG+AGE parity).
    //
    // These constants bind the canonical Cypher snippets a future AGE
    // runner will switch on when the operator network constraint lifts
    // (Track C/D: 192.168.50.100 ↔ 192.168.1.50 routing). They are
    // intentionally NOT executed by this build — the v0.7.0 PG path's
    // `kg_backend` probes for AGE at connect time and falls back to
    // the recursive-CTE path on `KgBackend::Cte` (the current default
    // on every PG instance we run against).
    //
    // When AGE is enrolled, the dispatch site:
    //   1. Pulls the template constant
    //   2. Substitutes `$param` placeholders via the AGE Cypher
    //      parameter-binding contract
    //   3. Executes via `SELECT * FROM cypher('memory_graph', $$ ... $$,
    //      $1) AS (col agtype)`
    //
    // Until then, the constants serve as the contract documentation
    // the AGE arm will commit to.
    // ─────────────────────────────────────────────────────────────────

    /// v0.7.0 Provenance Gap 5 (#888) — AGE Cypher template for the
    /// supersede edge. Bound but not executed pending AGE enrolment.
    /// Mirrors the metadata-pointer encoding the SQL path uses (#895
    /// is the follow-on for the FK-safe archive cross-ref).
    pub const AGE_CYPHER_SUPERSEDE_EDGE: &'static str = "\
        MERGE (a:Memory {id: $new_id})-[:SUPERSEDES {at: $ts, edit_source: $src}]->\
        (b:Memory {id: $archived_id})";

    /// v0.7.0 Provenance Gap 7 (#890) — AGE Cypher template for the
    /// `latest_link_attest_level` decoration: max of attest_level over
    /// every outbound link on a memory. Bound but not executed pending
    /// AGE enrolment.
    pub const AGE_CYPHER_LATEST_LINK_ATTEST_LEVEL: &'static str = "\
        MATCH (m:Memory {id: $id})-[r]->() \
        RETURN max(coalesce(r.attest_level, 'unsigned'))";

    /// #1735 (Pillar-4 4.C) — max AGE-projection drain attempts before a
    /// `kg_projection_outbox` row is quarantined (left pending with
    /// `attempt_count >= MAX`, excluded from the take-query so a poison row
    /// can't head-of-line-block the drain). Mirrors
    /// `crate::federation::push_dlq::MAX_REPLAY_ATTEMPTS`.
    pub const MAX_AGE_PROJECTION_ATTEMPTS: i32 = 100;

    /// #1735 — default cold-drain batch size per tick (mirrors
    /// `crate::federation::push_dlq::REPLAY_BATCH_SIZE`).
    pub const AGE_PROJECTION_DRAIN_BATCH: i64 = 64;
}
