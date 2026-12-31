-- Copyright 2026 AlphaOne LLC
-- SPDX-License-Identifier: Apache-2.0
--
-- Postgres + pgvector schema for the PostgresStore SAL adapter.
-- Idempotent — this script runs on every PostgresStore::connect() and
-- must tolerate being re-executed against an already-populated DB.
--
-- Schema parity with the SQLite backend (src/db.rs). Tables: memories,
-- memory_links, archived_memories, namespace_meta, pending_actions,
-- sync_state, subscriptions. All v0.6.0 features (agent_id immutability,
-- (title, namespace) upsert, tier-downgrade protection, scope_idx) are
-- expressed at the SQL layer so the two adapters have identical
-- semantics.

-- pgvector extension. Supported version range: 0.7.x–0.8.x. pgvector
-- had breaking HNSW behaviour changes between 0.5 and 0.7 — if we
-- widen the range we MUST re-test HNSW recall on the fixture corpus.
-- Pin the minimum at adapter connect time rather than here; the
-- schema is run against whatever version is available, and the
-- adapter checks `SELECT extversion FROM pg_extension WHERE
-- extname='vector'` afterwards (see PostgresStore::connect).
CREATE EXTENSION IF NOT EXISTS vector;

-- Tier precedence — matches SQLite's Tier::rank() in src/models.rs.
-- Used to enforce "tier is never downgraded" on UPSERT and UPDATE
-- (blocker #296). Marked IMMUTABLE so query planner + generated column
-- can embed it without recomputation per row.
CREATE OR REPLACE FUNCTION tier_rank(t TEXT) RETURNS INTEGER
    LANGUAGE SQL IMMUTABLE PARALLEL SAFE AS $$
    SELECT CASE t
        WHEN 'short' THEN 0
        WHEN 'mid' THEN 1
        WHEN 'long' THEN 2
        ELSE 0
    END
$$;

-- ─────────────────────────────────────────────────────────────────────
-- schema_version — migration tracking (v0.7 in-place migration support).
-- 
-- Tracks the highest schema version applied to this Postgres instance.
-- Mirrors the SQLite CURRENT_SCHEMA_VERSION constant and schema_version
-- table in src/db.rs. The migration runner (PostgresStore::migrate)
-- reads MAX(version) here to determine which steps to apply.
-- Idempotent: if the table exists, the migration runner skips schema
-- setup steps already applied.
-- ─────────────────────────────────────────────────────────────────────
-- v1.0.0 #2555 — the `version <= 100000` CHECK bounds the stamp so an
-- unconstrained fleet kill-switch write (`INSERT ... VALUES (2147483647)`) by
-- any co-tenant with DML on this SHARED cluster is rejected at the boundary.
-- The literal MUST equal `MAX_SCHEMA_VERSION`. UPPER-BOUND ONLY on purpose:
-- the low end (0 / negative / deleted) is #2564's read-time domain. Existing
-- clusters are retrofitted by `PostgresStore::migrate_v92` (ADD CONSTRAINT).
CREATE TABLE IF NOT EXISTS schema_version (
    version    INTEGER PRIMARY KEY,
    applied_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT schema_version_bounded CHECK (version <= 100000)
);

-- ─────────────────────────────────────────────────────────────────────
-- lineage_integrity_watermark — v1.0.0 (#3172) durable high-water marks
-- for the SCHEMA-masks-DATA-LOSS gate. Postgres replays this bootstrap DDL
-- (CREATE TABLE IF NOT EXISTS) on EVERY connect, which silently re-creates a
-- DROPPED append-only relation (e.g. `agent_lineage`) EMPTY. This side table
-- records the max row count ever observed for each such relation so
-- `PostgresStore::enforce_lineage_watermarks` can FAIL CLOSED on a regression
-- instead of proceeding over an empty chain. A DERIVED integrity artifact
-- (regenerable by re-observation), never the durable truth. SQLite twin:
-- src/storage/migrations.rs SCHEMA const + schema_integrity.rs.
-- ─────────────────────────────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS lineage_integrity_watermark (
    relation    TEXT   PRIMARY KEY,
    high_water  BIGINT NOT NULL,
    observed_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- ─────────────────────────────────────────────────────────────────────
-- memories — the core memory table.
-- ─────────────────────────────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS memories (
    id                TEXT PRIMARY KEY,
    tier              TEXT NOT NULL,
    namespace         TEXT NOT NULL,
    title             TEXT NOT NULL,
    content           TEXT NOT NULL,
    tags              JSONB NOT NULL DEFAULT '[]'::jsonb,
    priority          INTEGER NOT NULL DEFAULT 5,
    confidence        DOUBLE PRECISION NOT NULL DEFAULT 1.0,
    source            TEXT NOT NULL,
    access_count      BIGINT NOT NULL DEFAULT 0,
    created_at        TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at        TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_accessed_at  TIMESTAMPTZ,
    expires_at        TIMESTAMPTZ,
    metadata          JSONB NOT NULL DEFAULT '{}'::jsonb,
    -- v0.7.0 L3 — `vector({EMBEDDING_DIM})` is a templated literal
    -- substituted at adapter init time. Defaults to dim 384
    -- (MiniLM-L6-v2) when the caller doesn't specify; operators using
    -- `nomic_embed_v15` pass `--embedding-dim 768` via `ai-memory
    -- schema-init`. The substitution is a single
    -- `str::replace("{EMBEDDING_DIM}", ...)` in `PostgresStore::connect`.
    embedding         vector({EMBEDDING_DIM}),
    -- v0.6.3.1 P2 / G4 — declared embedding dimension. Lets the
    -- daemon refuse a write whose vector dimension disagrees with
    -- the column declaration without falling back to byte-length
    -- arithmetic. Mirrors SQLite migration 0011_v0631_data_integrity.
    embedding_dim     INTEGER,
    -- v0.6.0 GA: generated column indexing metadata.scope for
    -- visibility queries. Mirrors SQLite's scope_idx migration (v10).
    scope_idx         TEXT GENERATED ALWAYS AS (
        COALESCE(metadata ->> 'scope', 'private')
    ) STORED,
    -- v0.6.0 GA / Ultrareview #342 — generated column indexing
    -- metadata.agent_id so list / search / recall predicates that
    -- filter by agent_id become real index lookups rather than
    -- json-extract scans. Mirrors SQLite migration v14.
    agent_id_idx      TEXT GENERATED ALWAYS AS (
        metadata ->> 'agent_id'
    ) STORED,
    -- v0.8.0 #1720 A1 — generated column indexing metadata.target_agent_id
    -- so the A2 owner-keyed `private` visibility clause resolves inbox /
    -- share rows via `agent_id_idx = ?caller OR target_agent_id_idx =
    -- ?caller` as a real index lookup rather than a json-extract scan.
    -- Mirrors SQLite migration v67 (a VIRTUAL generated column there;
    -- STORED here because Postgres has no VIRTUAL generated columns).
    -- Fresh schemas carry this inline; existing schemas pick it up via
    -- migrate_v67().
    target_agent_id_idx TEXT GENERATED ALWAYS AS (
        metadata ->> 'target_agent_id'
    ) STORED,
    -- v0.7.0 M15 — schema v30: enforce that metadata is a JSON object.
    -- The two generated columns above silently project NULL when
    -- metadata is anything else (array / scalar / NULL), which masks
    -- governance / scope-routing misconfiguration. The CHECK rejects
    -- the malformed row at the write boundary instead. Fresh schemas
    -- carry this inline; existing schemas pick it up via migrate_v30().
    CONSTRAINT memories_metadata_is_object
        CHECK (jsonb_typeof(metadata) = 'object'),
    -- v0.7.0 Task 1/8 (schema v31, recursive learning) — depth in the
    -- substrate-native reflection recursion tree. `0` for caller-minted
    -- (or pre-v0.7.0) rows; positive for memories synthesised by the
    -- reflection pass over lower-depth peers. Fresh schemas carry this
    -- inline; existing schemas pick it up via migrate_v31().
    reflection_depth  INTEGER NOT NULL DEFAULT 0,
    -- v0.7.0 WT-1-A (schema v35 postgres / v36 sqlite) — substrate-level
    -- atomisation foundation. `atomised_into` is NULL on legacy rows;
    -- positive integer on rows that have been split by the WT-1-B
    -- atomisation pass. `atom_of` is NULL on non-atom rows; on atom
    -- rows it FK-points back to the parent memory.
    atomised_into     INTEGER,
    atom_of           TEXT REFERENCES memories(id),
    -- v0.7.0 typed kind discriminator (mirrors SQLite migration v30+).
    -- Originally added by sqlite migration as the Memory.memory_kind
    -- enum landed; the postgres base schema was missing this column
    -- (the persona idx at the end of this file references it). v0.7.0
    -- Form 6 extends the vocabulary to claim/relation/event/etc. Fresh
    -- schemas carry this inline; existing schemas pick it up via the
    -- WT-1-A-era migration ladder arm.
    memory_kind       TEXT NOT NULL DEFAULT 'observation',
    -- v0.7.0 QW-2 (schema v36 postgres / v37 sqlite) — Persona-as-artifact
    -- discriminator columns. Populated only for `memory_kind = 'persona'`
    -- rows; every observation/reflection keeps NULL. Fresh schemas carry
    -- these inline; existing schemas pick them up via migrate_v36().
    entity_id         TEXT,
    persona_version   INTEGER,
    -- v0.7.0 Form 4 (schema v37 postgres / v38 sqlite, issue #757) —
    -- fact-provenance closeout. `citations` is a JSON-encoded array
    -- (TEXT, not JSONB, to mirror SQLite's TEXT column) of Citation
    -- objects ({uri, accessed_at, hash?, span?}) — first-class
    -- per-memory provenance pointers. `source_uri` is a URI-form
    -- pointer (uri:/doc:/file:) to the cited source body, distinct
    -- from the role-label `source` column. `source_span` is a JSON
    -- {start, end} byte-range into the parent source body, populated
    -- by the WT-1-B atomisation writer for atom-grain provenance.
    -- Fresh schemas carry these inline; existing schemas pick them up
    -- via migrate_v37().
    citations         TEXT NOT NULL DEFAULT '[]',
    source_uri        TEXT,
    source_span       TEXT,
    -- v0.7.0 Form 5 (schema v38 postgres / v39 sqlite, issue #758) —
    -- auto-confidence + shadow-mode + calibration tooling closeout.
    -- `confidence_source` is a typed discriminator for the provenance
    -- of the `confidence` column value (caller_provided | auto_derived
    -- | calibrated | decayed). `confidence_signals` is a JSON snapshot
    -- of the signals that produced the derivation. `confidence_decayed_at`
    -- is an RFC3339 stamp of the last decay computation. Fresh schemas
    -- carry these inline; existing schemas pick them up via migrate_v38().
    confidence_source     TEXT NOT NULL DEFAULT 'caller_provided',
    confidence_signals    TEXT,
    confidence_decayed_at TEXT,
    -- v0.7.0 polish PERF-8 (schema v41 postgres / v42 sqlite, issue
    -- #781) — auto-persona indexed entity-id column. Carries the
    -- canonical entity descriptor a memory MENTIONS (extracted at
    -- write time from `metadata.entity_id` or a `[entity:X]` title
    -- marker) so the SQLite-side auto-persona matcher resolves with
    -- `WHERE mentioned_entity_id = ?` instead of the previous
    -- full-table `content LIKE '%X%'` scan. Schema parity column on
    -- Postgres — the auto-persona executor itself is SQLite-only.
    -- Deliberately distinct from the QW-2 `entity_id` above (which is
    -- reserved for Persona-row attribution): PERF-8 reads the OPPOSITE
    -- direction (the entity a non-persona row mentions). Fresh
    -- schemas carry this inline; existing schemas pick it up via
    -- migrate_v41().
    mentioned_entity_id   TEXT,
    -- v0.7.0 Provenance Gap 1 (schema v42 postgres / v45 sqlite, issue
    -- #884) — optimistic-concurrency counter. Bumped on every mutation
    -- by `PostgresStore::update_with_expected_version`; concurrent
    -- updates pass `expected_version` and receive a typed
    -- `VersionConflict` envelope when the stored version has drifted.
    -- Fresh schemas carry this inline; existing schemas pick it up via
    -- migrate_v42().
    version               BIGINT NOT NULL DEFAULT 1,
    -- v0.8.0 Pillar 2 (schema v64, #1709) — typed-cognition lifecycle
    -- state. `open` for every legacy row (DEFAULT) and every fresh store
    -- that omits the field; transitions are enforced at the write
    -- boundary by `models::LifecycleState::can_transition_to`, not a SQL
    -- CHECK. Fresh schemas carry it inline; existing schemas pick it up
    -- via migrate_v64().
    lifecycle_state       TEXT NOT NULL DEFAULT 'open',
    -- v0.7.0 (#228) / v0.8.0 (#1728, schema v68 pg) — at-rest content
    -- encryption envelope (X25519 + ChaCha20-Poly1305). NULL unless
    -- [encryption].at_rest is enabled; `content` carries a placeholder
    -- when this is non-NULL. The sqlite twin landed at v44; the postgres
    -- column lands at v68 — fresh schemas carry it inline here, existing
    -- schemas pick it up via migrate_v68().
    encrypted_envelope    BYTEA,
    -- v0.9.0 G8 (schema v74, #1825) — additive, content-addressed BLAKE3
    -- content-id for the GENESIS identity. `cid` is the `b3:<hex>` address
    -- (a second name ALONGSIDE the UUID `id`); `cid_genesis` is the canonical
    -- pre-image, read on demand by verify and NULLed on erasure (Forget)
    -- while `cid` is retained. Fresh schemas carry them inline here; existing
    -- schemas pick them up via migrate_v74().
    cid                   TEXT,
    cid_genesis           BYTEA,
    -- v1.0.0 (#1945, spec §4, schema v79) — epistemic-typing provenance:
    -- HOW the `memory_kind` was assigned. Closed vocab {declared,
    -- channel_derived, regex, llm}; UNSIGNED metadata (NOT part of the
    -- SignableWrite v2 envelope). Fresh schemas carry it inline here;
    -- existing schemas pick it up via migrate_v79(). Mirrors
    -- `models::KindProvenance`.
    kind_provenance       TEXT,
    -- v1.0.0 (#1834, schema v79) — claim-bitemporal validity window
    -- (RFC3339 TEXT, mirroring the memory_links temporal columns): the
    -- interval over which the recorded claim is asserted to hold,
    -- distinct from `created_at` (when the row was written). Additive
    -- nullable; NULL = unbounded. Existing schemas pick them up via
    -- migrate_v79().
    valid_from            TEXT,
    valid_until           TEXT,
    -- v1.1.0 (#10838, schema v110) — first-class AuthorityOrigin provenance.
    authority_origin      TEXT NOT NULL DEFAULT 'agent_inference',
    -- v1.1.0 (#10835, schema v110) — first-class per-record falsifiers JSON array.
    falsifiers            TEXT NOT NULL DEFAULT '[]',
    -- v1.0.0 (#2167, schema v84) — embedding vector-space provenance token
    -- (`<canonical_model_id>#<prefix_scheme>`; NULL = legacy/unverified). The
    -- recall SQL predicate `AND embedding_space = $fp` on every `<=>` site
    -- excludes a vector from a different embedding space. Existing schemas
    -- pick it up via migrate_v84(). Mirrors `models::Memory` provenance.
    embedding_space       TEXT,
    -- v0.7.0 perf #1579 B2 (schema v57) — stored generated tsvector.
    -- Computed once per WRITE so the search/recall shapes can both
    -- match (`tsv @@ tsquery`) and rank (`ts_rank(tsv, …)`) without
    -- re-parsing title||content per matched row per read (~305 of
    -- 306 ms at 8k rows pre-fix, P3 perf audit). The GIN index on this
    -- column (`memories_tsv_gin`) lives in migrate_v57() per the #797
    -- convention (see the index-block comment below); existing schemas
    -- pick the column up via the same arm's ALTER TABLE.
    -- v1.0.0 #2392 (schema v89) — folds `tags` into the tsvector so this
    -- FTS surface indexes title+content+tags, mirroring the SQLite
    -- `memories_fts(title, content, tags)` scope (a tag-only-hit search /
    -- recall / contradiction matched on SQLite but not here pre-v89). A
    -- GENERATED column bars set-returning fns, so the fold is
    -- `coalesce(tags::text, '')`: the immutable jsonb->text cast, whose
    -- JSON punctuation tokenizes away, leaving the array elements as
    -- lexemes under the same 'english' config. migrate_v89() DROP+ADDs this
    -- column on existing schemas (PG16 has no ALTER COLUMN SET EXPRESSION).
    tsv                   tsvector GENERATED ALWAYS AS (
        to_tsvector(
            'english',
            coalesce(title, '') || ' ' || coalesce(content, '') || ' ' || coalesce(tags::text, '')
        )
    ) STORED
);

-- v0.6.0 blocker #294 fix: upsert contract is `(title, namespace)`.
-- SQLite enforces this with `CREATE UNIQUE INDEX idx_memories_title_ns`
-- (crate::storage (schema bootstrap)); Postgres matches here so both adapters agree on
-- upsert semantics.
-- v100 (#3690): the SHIPPED index is PARTIAL (`WHERE lifecycle_state <>
-- 'tombstoned'`, `models::TITLE_SLOT_INDEX_PREDICATE`), rebuilt by
-- `migrate_v100` — NOT here, because `lifecycle_state` is a ladder-added
-- column (v64) and a bootstrap index referencing it would crash the open of a
-- legacy database (guardrail-D rule (f), the #2424 class; see the v94 note
-- below). This full form is what a fresh database gets until the ladder,
-- which runs on every connect, rebuilds it under the same name.
CREATE UNIQUE INDEX IF NOT EXISTS memories_title_ns_uidx
    ON memories (title, namespace);

CREATE INDEX IF NOT EXISTS memories_namespace_idx ON memories (namespace);
CREATE INDEX IF NOT EXISTS idx_memories_namespace_path
    ON memories (namespace text_pattern_ops);
CREATE INDEX IF NOT EXISTS memories_tier_idx      ON memories (tier);
CREATE INDEX IF NOT EXISTS memories_priority_idx  ON memories (priority DESC);
CREATE INDEX IF NOT EXISTS memories_updated_at_idx ON memories (updated_at DESC);
CREATE INDEX IF NOT EXISTS memories_expires_at_idx ON memories (expires_at)
    WHERE expires_at IS NOT NULL;
CREATE INDEX IF NOT EXISTS memories_tags_gin      ON memories USING gin (tags);
CREATE INDEX IF NOT EXISTS memories_metadata_gin  ON memories USING gin (metadata);
CREATE INDEX IF NOT EXISTS memories_scope_idx_idx ON memories (scope_idx);
-- v0.6.0 / Ultrareview #342 — agent_id_idx (generated column) + created_at.
CREATE INDEX IF NOT EXISTS idx_memories_agent_id ON memories (agent_id_idx);
CREATE INDEX IF NOT EXISTS idx_memories_created_at ON memories (created_at);
-- NB (#3324 v94): `idx_memories_lifecycle_state` is DELIBERATELY NOT created
-- here. `lifecycle_state` is a ladder-added column (v64), and guardrail-D
-- rule (f) forbids a bootstrap CREATE INDEX on a ladder-added column: a fresh
-- install enters the ladder at version 0 and executes every arm, so the v94
-- `PostgresStore::migrate_v94` arm (CREATE INDEX IF NOT EXISTS) is the single
-- owner of that index and bootstrap(fresh) stays equivalent to ladder(v0->tip).
-- #2424 (v1.0.0 GA blocker) — the following `memories` indexes are
-- DELIBERATELY NOT created here; each references a column the migrate LADDER
-- adds via `ALTER TABLE memories ADD COLUMN`, and this bootstrap replays over
-- LEGACY databases BEFORE the ladder runs (see the rule block below). They are
-- LADDER-OWNED, and fresh installs still get every one because a fresh DB
-- enters the ladder at version 0 and executes every arm:
--   * idx_memories_target_agent_id  (`target_agent_id_idx`, v67 #1720 A1) — migrate_v67
--   * idx_memories_embedding_dim    (`embedding_dim`, v0.6.3.1 P2/G4)     — migrate_v18
--   * idx_memories_ns_dim           (`embedding_dim`, v0.6.3.1 P2/G4)     — migrate_v18
--   * idx_memories_cid              (`cid`, v74 #1825 G8)                 — migrate_v74
--   * idx_memories_embedding_space  (`embedding_space`, v84 #2167)        — migrate_v84
-- Two live pre-v84 postgres deployments could not start v1.0.0 before this
-- removal: v67–v73 died on `cid`, v74–v83 on `embedding_space`.
-- Partial indexes that reference columns ALTER-added by the migrate
-- ladder (`atom_of` / `atomised_into` v35 postgres ↔ v36 sqlite;
-- `entity_id` v36 ↔ v37; `source_uri` v37 ↔ v38; `confidence_source`
-- v38 ↔ v39; `mentioned_entity_id` v41 ↔ v42) and the v40 compound
-- shadow index referencing `confidence_shadow_observations.source` are
-- NOT in this bootstrap (issue #797). They live exclusively in their
-- migration .sql files (`migrations/postgres/0017_v07_atomisation.sql`,
-- `0018_v07_persona.sql`, `0019_v07_form4_provenance.sql`,
-- `0020_v07_form5_confidence_calibration.sql`,
-- `0022_v07_shadow_retention.sql`,
-- `0023_v07_auto_persona_entity_id.sql`) and run from the matching
-- `migrate_vN` arms of `src/store/postgres.rs::migrate` AFTER the
-- `ALTER TABLE memories ADD COLUMN IF NOT EXISTS` that adds the
-- referenced column.
--
-- ─────────────────────────────────────────────────────────────────────
-- THE RULE (whole-file scope, mechanically enforced — do not re-derive it
-- table by table). #797 stated it for `memories`; #1861 restated it on
-- sqlite; #2424 proved it is a CLASS, not a per-table caveat, after a
-- narrower reading let three new violations land at v67 / v74 / v84 and
-- bricked two live deployments.
--
--   NO `CREATE INDEX` ANYWHERE IN THIS FILE MAY REFERENCE A COLUMN THAT
--   THE MIGRATE LADDER ADDS VIA `ALTER TABLE … ADD COLUMN`.
--
-- Why: `PostgresStore::connect` executes this ENTIRE bootstrap on EVERY
-- open — fresh AND legacy — and always BEFORE `migrate`. On a legacy DB
-- the pre-existing table makes `CREATE TABLE IF NOT EXISTS` a no-op, so
-- the ladder-added column is simply absent when the inline `CREATE INDEX`
-- runs, and `connect()` dies. `IF NOT EXISTS` on the index does NOT save
-- you: it is keyed on the INDEX NAME, so a legacy DB sitting below the arm
-- that would have created it takes the CREATE path and errors on the
-- missing column. The blast radius is total — the deployment cannot start.
--
-- Where such an index belongs: EXCLUSIVELY in the `migrate_vN` arm (or its
-- migration .sql) that adds the column, which on a legacy DB runs AFTER the
-- ALTER. Fresh installs lose nothing — `migrate_locked` reads
-- `current_version = 0` on a fresh DB and executes EVERY arm, so
-- `bootstrap(fresh)` and `ladder(v0 → tip)` converge on the same schema.
-- That equivalence is the invariant; `scripts/check-migration-ladder.sh`
-- rule (f) + `tests/migration_ladder_integrity.rs` enforce it statically on
-- both adapters, and `tests/postgres_ladder_replay.rs` proves it against a
-- live postgres by replaying populated legacy shapes up to the tip.
-- ─────────────────────────────────────────────────────────────────────

-- v0.7.0 Form 5 — per-recall shadow-mode telemetry. Populated when
-- AI_MEMORY_CONFIDENCE_SHADOW=1 and sampled at
-- AI_MEMORY_CONFIDENCE_SHADOW_SAMPLE_RATE. The calibration CLI reads
-- this table to compute per-(namespace, source) baselines.
-- v0.7.0 Cluster G — added the denormalised `source` column + compound
-- `(namespace, source, observed_at)` index so the calibration sweep
-- streams a single-table SQL aggregation instead of materialising the
-- full window into Rust memory (PERF-12).
CREATE TABLE IF NOT EXISTS confidence_shadow_observations (
    id BIGSERIAL PRIMARY KEY,
    memory_id TEXT NOT NULL REFERENCES memories(id) ON DELETE CASCADE,
    namespace TEXT NOT NULL,
    source TEXT NOT NULL DEFAULT 'unknown',
    caller_confidence DOUBLE PRECISION NOT NULL,
    derived_confidence DOUBLE PRECISION NOT NULL,
    signals TEXT NOT NULL,
    recall_outcome TEXT,
    observed_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_shadow_obs_namespace
    ON confidence_shadow_observations(namespace);
CREATE INDEX IF NOT EXISTS idx_shadow_obs_observed_at
    ON confidence_shadow_observations(observed_at);
CREATE INDEX IF NOT EXISTS idx_shadow_obs_memory
    ON confidence_shadow_observations(memory_id);
-- `idx_shadow_obs_namespace_source_observed` references the v40
-- `confidence_shadow_observations.source` column and lives in
-- `migrations/postgres/0022_v07_shadow_retention.sql` (see #797
-- comment block above).

-- Full-text search (English stemming; matches the SQLite FTS5 setup —
-- title + content + tags, the tags fold added at schema v89 / #2392):
-- served by the `memories_tsv_gin` GIN index on the stored generated
-- `tsv` column (schema v57, #1579 B2). The index CREATE lives in
-- `migrate_v57()` per the #797 convention — this bootstrap runs BEFORE
-- the migration ladder, so an index here referencing the v57 column
-- would crash on a legacy DB whose pre-existing `memories` table makes
-- the CREATE TABLE above a no-op. Fresh installs still get the index
-- because they enter the ladder at version 0 and execute every arm.
-- The pre-v57 EXPRESSION index (`memories_content_fts` ON
-- gin(to_tsvector('english', title || ' ' || content))) is no longer
-- created here and is dropped by migrate_v57(): it only ever served
-- the `@@` match (never `ts_rank`) and became pure write
-- amplification once the query shapes moved to the `tsv` column.

-- HNSW vector index for cosine-distance nearest-neighbor queries.
-- NOTE: this operator family returns cosine DISTANCE (smaller=closer),
-- while the SQLite HNSW path returns cosine SIMILARITY (larger=closer).
-- Adapter-level code must normalise via `1 - distance` before blending
-- with reranker scores. Tracked in #302.
CREATE INDEX IF NOT EXISTS memories_embedding_hnsw ON memories
    USING hnsw (embedding vector_cosine_ops);

-- ─────────────────────────────────────────────────────────────────────
-- memory_links — directional typed links between memories.
--
-- v0.6.3 Stream B: temporal columns + entity_aliases side table
-- mirror SQLite schema v15 (see crate::storage::migrations::migrate). Forward-compatible
-- with v0.7 Apache AGE acceleration: same columns get projected as
-- AGE graph edges. Existing PG installs at v0.6.2 will not gain the
-- new columns automatically — the Postgres path is currently a fresh-
-- init only target (see src/store/postgres.rs notes). An explicit ALTER
-- migration lands when the link() implementation is wired up.
-- ─────────────────────────────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS memory_links (
    source_id    TEXT NOT NULL REFERENCES memories(id) ON DELETE CASCADE,
    target_id    TEXT NOT NULL REFERENCES memories(id) ON DELETE CASCADE,
    relation     TEXT NOT NULL DEFAULT 'related_to',
    created_at   TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    valid_from   TIMESTAMPTZ,
    valid_until  TIMESTAMPTZ,
    observed_by  TEXT,
    signature    BYTEA,
    -- v0.7.0 H2 attestation tag — mirrors SQLite migration 0017
    -- (`attest_level` TEXT). Allowed values: "unsigned", "self_signed",
    -- "peer_attested". NULL is treated as "unsigned" by readers for
    -- back-compat with v0.6.3 rows written before this column existed.
    attest_level TEXT,
    -- v0.9.0 G13-mem (#1859, schema v75) — lineage-DAG content-id mirror.
    -- `source_cid` / `target_cid` carry the `b3:<hex>` content-address
    -- (schema v74 `memories.cid`) of each endpoint at link-creation time so
    -- a lineage traversal resolves stable node identity even after a source
    -- is tombstoned. NULL for legacy rows; the query layer LEFT JOINs
    -- `memories.cid`. Also added by `migrate_v75` for upgrading DBs. COND 8
    -- (#1859): any future full-table rebuild of `memory_links` MUST carry
    -- both columns forward in its explicit column lists.
    source_cid   TEXT,
    target_cid   TEXT,
    PRIMARY KEY (source_id, target_id, relation),
    -- v0.7.0 v0.7.1-fold (#687/#688, schema v32 postgres / v33 sqlite) —
    -- closed taxonomy CHECK constraint on `relation`. Mirrors
    -- `crate::validate::VALID_RELATIONS` exactly. The constraint name is
    -- pinned so the migration (`migrations/postgres/0014_v07_memory_links_relation_check.sql`)
    -- can probe pg_constraint for it via `IF NOT EXISTS` semantics.
    -- v0.7.0 WT-1-A (schema v35 postgres / v36 sqlite) extended the
    -- closed set with `derives_from` for atomisation provenance edges
    -- and re-pinned the constraint under the `_wt1a` suffix so the
    -- 0017 migration can detect the upgraded form via pg_constraint.
    -- v0.8.0 Pillar-2 (schema v63 both adapters, #1709) extended the
    -- closed set with the Goal/Plan/Step typed-cognition wiring
    -- relations `decomposes_into` / `depends_on` / `advances` (kept
    -- under the same `_wt1a` constraint name; `migrate_v63` re-adds it
    -- on upgrade).
    CONSTRAINT memory_links_relation_check_wt1a
        CHECK (relation IN ('related_to', 'supersedes', 'contradicts', 'derived_from', 'reflects_on', 'derives_from', 'decomposes_into', 'depends_on', 'advances'))
);

CREATE INDEX IF NOT EXISTS memory_links_source_idx ON memory_links (source_id);
CREATE INDEX IF NOT EXISTS memory_links_target_idx ON memory_links (target_id);
-- v0.9.0 G13-mem (#1859, schema v75) — `memory_links_target_cid_idx` is
-- DELIBERATELY NOT created here: this bootstrap runs against LEGACY
-- databases too (before the migration ladder), where `memory_links`
-- pre-exists WITHOUT the v75 cid columns — an index on the missing column
-- would crash `connect()` on every legacy upgrade. `migrate_v75` owns the
-- index on BOTH paths (fresh installs run the full ladder from 0).
-- #2424 — same rule, same reason: `valid_from` / `valid_until` /
-- `attest_level` are ladder-ALTER-added onto `memory_links`, so these four
-- indexes are LADDER-OWNED and must NOT be inlined here:
--   * idx_links_temporal_src / _tgt / idx_links_relation (v15) — migrate_v15
--     + migrations/postgres/{0010_v063_hierarchy_kg,0029_v07_links_temporal_columns}.sql
--   * idx_memory_links_attest_level (v23, #H4)           — migrate_v23
--     + migrations/postgres/0029_v07_links_temporal_columns.sql

-- ─────────────────────────────────────────────────────────────────────
-- entity_aliases — alias→entity_id resolution (v0.6.3 Stream B/C).
-- ─────────────────────────────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS entity_aliases (
    entity_id  TEXT NOT NULL,
    alias      TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (entity_id, alias)
);

CREATE INDEX IF NOT EXISTS idx_entity_aliases_alias
    ON entity_aliases (alias);

-- ─────────────────────────────────────────────────────────────────────
-- archived_memories — GC archive for restoration.
-- ─────────────────────────────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS archived_memories (
    id                  TEXT PRIMARY KEY,
    tier                TEXT NOT NULL,
    namespace           TEXT NOT NULL DEFAULT 'global',
    title               TEXT NOT NULL,
    content             TEXT NOT NULL,
    tags                JSONB NOT NULL DEFAULT '[]'::jsonb,
    priority            INTEGER NOT NULL DEFAULT 5,
    confidence          DOUBLE PRECISION NOT NULL DEFAULT 1.0,
    source              TEXT NOT NULL DEFAULT 'api',
    access_count        BIGINT NOT NULL DEFAULT 0,
    created_at          TIMESTAMPTZ NOT NULL,
    updated_at          TIMESTAMPTZ NOT NULL,
    last_accessed_at    TIMESTAMPTZ,
    expires_at          TIMESTAMPTZ,
    archived_at         TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    archive_reason      TEXT NOT NULL DEFAULT 'ttl_expired',
    metadata            JSONB NOT NULL DEFAULT '{}'::jsonb,
    -- v0.6.3.1 P2 / G5 — preserve embedding + original tier/expiry
    -- across archive→restore so a restored row is byte-identical to
    -- the live row that was archived. Mirrors SQLite migration
    -- 0011_v0631_data_integrity. Templated dim — see comment on
    -- `memories.embedding` above.
    embedding           vector({EMBEDDING_DIM}),
    embedding_dim       INTEGER,
    original_tier       TEXT,
    original_expires_at TIMESTAMPTZ,
    -- #1025 (CRITICAL, 2026-05-21) — full v0.7.0 column carry. Pre-#1025
    -- archive→restore round-trips silently erased these 14 fields. The
    -- columns are NULLABLE so legacy already-archived rows stay valid.
    -- The matching v49 migration ladder arm
    -- (PostgresStore::migrate_v49) adds them via `ALTER TABLE ADD
    -- COLUMN IF NOT EXISTS` for upgraded installs; fresh installs get
    -- them inline here.
    reflection_depth      INTEGER,
    atomised_into         INTEGER,
    atom_of               TEXT,
    memory_kind           TEXT,
    entity_id             TEXT,
    persona_version       INTEGER,
    citations             TEXT,
    source_uri            TEXT,
    source_span           TEXT,
    confidence_source     TEXT,
    confidence_signals    TEXT,
    confidence_decayed_at TEXT,
    mentioned_entity_id   TEXT,
    version               BIGINT,
    -- v0.8.0 Pillar 2 (schema v64, #1709) — lifecycle_state mirror so
    -- archive → restore is lossless. Nullable on legacy archived rows.
    lifecycle_state       TEXT,
    -- v0.8.0 (#228 / #1728, schema v68) — encrypted_envelope mirror so
    -- archiving an encrypted memory carries the ciphertext into the
    -- archive and archive → restore round-trips it losslessly. Nullable;
    -- NULL until at-rest encryption is wired into the write paths.
    encrypted_envelope    BYTEA,
    -- v1.0.0 (#2167, schema v84) — embedding-space provenance mirror so
    -- archive → restore preserves the stamp within one space and NULLs a
    -- foreign-space vector on cross-space restore (§8). Nullable.
    embedding_space       TEXT,
    -- v1.0.0 (#2035, schema v85) — #1834 claim-bitemporal VALID-time mirror
    -- (RFC3339 TEXT, matching memories.valid_from/valid_until) so archiving a
    -- memory and later restoring it no longer DROPS the claim-validity
    -- interval. Nullable on legacy archived rows (archived pre-v85).
    valid_from            TEXT,
    valid_until           TEXT,
    -- v1.0.0 (#2385, schema v90) — the v74/#1825 GENESIS content-id pair
    -- mirrored onto the archive so archive->restore CARRIES the row's BLAKE3
    -- address instead of RE-MINTING it from six reconstructed inputs (a
    -- re-mint that drifts silently re-addresses the durable row and dangles
    -- every memory_links.source_cid / target_cid mirror). Nullable on legacy
    -- rows archived pre-v90, which keep the re-mint fallback.
    cid                   TEXT,
    cid_genesis           BYTEA,
    -- v1.1.0 (#10838, schema v110) — AuthorityOrigin mirror on archive.
    authority_origin      TEXT NOT NULL DEFAULT 'agent_inference',
    -- v1.1.0 (#10835, schema v110) — per-record falsifiers mirror on archive.
    falsifiers            TEXT NOT NULL DEFAULT '[]'
);

CREATE INDEX IF NOT EXISTS archived_memories_namespace_idx  ON archived_memories (namespace);
CREATE INDEX IF NOT EXISTS archived_memories_archived_at_idx ON archived_memories (archived_at);

-- ─────────────────────────────────────────────────────────────────────
-- archived_memory_links — v70 (#1771) edge-preservation snapshot.
-- Mirrors memory_links columns but carries NO `REFERENCES memories(id)`
-- FK (it is an archive table, like archived_memories itself) plus an
-- `archived_at` stamp. The explicit/recovery-expected delete paths
-- snapshot a memory's edges here BEFORE the cascade DELETE so restore can
-- re-insert them. BOTH backends wire snapshot/restore: `PostgresStore::forget`
-- and `archive_by_ids` snapshot, `archive_restore` re-inserts, pinned by
-- `archive_restore_preserves_links_pg_1771`. (#2318 truth-fix — this comment
-- long called the postgres wiring "a tracked follow-up" after it had
-- shipped.) The table is created on both backends. Fresh installs get
-- it inline here; upgraded installs via PostgresStore::migrate_v70.
-- ─────────────────────────────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS archived_memory_links (
    source_id    TEXT NOT NULL,
    target_id    TEXT NOT NULL,
    relation     TEXT NOT NULL DEFAULT 'related_to',
    created_at   TIMESTAMPTZ NOT NULL,
    valid_from   TIMESTAMPTZ,
    valid_until  TIMESTAMPTZ,
    observed_by  TEXT,
    signature    BYTEA,
    attest_level TEXT,
    archived_at  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    -- v91 (#3250) — lineage-DAG cid pins carried through archive→restore.
    source_cid   TEXT,
    target_cid   TEXT,
    PRIMARY KEY (source_id, target_id, relation)
);
CREATE INDEX IF NOT EXISTS archived_memory_links_source_idx ON archived_memory_links (source_id);
CREATE INDEX IF NOT EXISTS archived_memory_links_target_idx ON archived_memory_links (target_id);

-- ─────────────────────────────────────────────────────────────────────
-- forget_tombstones — v71 (#1821 / W2.3 / gap G30) signed FORGET-tombstone
-- resurrection guard. Identity + time + signature ONLY (no content
-- fingerprint — that would re-leak the erased row).
-- ─────────────────────────────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS forget_tombstones (
    memory_id    TEXT PRIMARY KEY,
    namespace    TEXT NOT NULL,
    forgotten_at TEXT NOT NULL,
    agent_id     TEXT,
    signature    BYTEA
);
CREATE INDEX IF NOT EXISTS forget_tombstones_namespace_idx ON forget_tombstones (namespace);

-- ─────────────────────────────────────────────────────────────────────
-- namespace_meta — namespace standard / policy (Tasks 1.6–1.8).
-- ─────────────────────────────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS namespace_meta (
    namespace         TEXT PRIMARY KEY,
    standard_id       TEXT,
    parent_namespace  TEXT,
    updated_at        TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- ─────────────────────────────────────────────────────────────────────
-- pending_actions — governance approval queue (Task 1.9–1.10).
-- ─────────────────────────────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS pending_actions (
    id                       TEXT PRIMARY KEY,
    action_type              TEXT NOT NULL,
    memory_id                TEXT,
    namespace                TEXT NOT NULL,
    payload                  JSONB NOT NULL DEFAULT '{}'::jsonb,
    requested_by             TEXT NOT NULL,
    requested_at             TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    status                   TEXT NOT NULL DEFAULT 'pending',
    decided_by               TEXT,
    decided_at               TIMESTAMPTZ,
    approvals                JSONB NOT NULL DEFAULT '[]'::jsonb,
    -- v0.7.0 K2 — pending_actions timeout sweeper. Per-row TTL
    -- (NULL → cluster default) and the stamp set when the sweep
    -- transitions a stale row to status='expired'.
    default_timeout_seconds  BIGINT,
    expired_at               TIMESTAMPTZ,
    -- v1.0.0 #8542 (v109) — at-rest daemon signature over the stored decision
    -- (`pending_id`, `status`, `decided_by`, `decided_at`, `approvals`).
    decision_sig             BYTEA,
    decision_sig_version     INTEGER
);

CREATE INDEX IF NOT EXISTS pending_actions_status_idx    ON pending_actions (status);
CREATE INDEX IF NOT EXISTS pending_actions_namespace_idx ON pending_actions (namespace);
-- v0.7.0 K2 — composite index for the 60-second sweep query
-- (`WHERE status='pending' AND ...julianday math`).
CREATE INDEX IF NOT EXISTS pending_actions_status_requested_idx
    ON pending_actions (status, requested_at);

-- ─────────────────────────────────────────────────────────────────────
-- sync_state — per-peer vector-clock high-watermarks.
-- ─────────────────────────────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS sync_state (
    agent_id         TEXT NOT NULL,
    peer_id          TEXT NOT NULL,
    last_seen_at     TIMESTAMPTZ NOT NULL,
    last_pulled_at   TIMESTAMPTZ NOT NULL,
    last_pushed_at   TIMESTAMPTZ,
    PRIMARY KEY (agent_id, peer_id)
);

CREATE INDEX IF NOT EXISTS sync_state_agent_idx ON sync_state (agent_id);

-- ─────────────────────────────────────────────────────────────────────
-- subscriptions — webhook registrations (v0.6.0).
-- ─────────────────────────────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS subscriptions (
    id                 TEXT PRIMARY KEY,
    url                TEXT NOT NULL,
    events             TEXT NOT NULL DEFAULT '*',
    secret_hash        TEXT,
    namespace_filter   TEXT,
    agent_filter       TEXT,
    created_by         TEXT,
    created_at         TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_dispatched_at TIMESTAMPTZ,
    dispatch_count     BIGINT NOT NULL DEFAULT 0,
    failure_count      BIGINT NOT NULL DEFAULT 0,
    -- v0.6.3.1 P5 / G9 — structured event-type opt-in, JSON-encoded
    -- array stored as JSONB for direct GIN/path indexing if a future
    -- task needs it. NULL = legacy all-events ('*' on the `events`
    -- column). Mirrors SQLite migration 0013_webhook_event_types.
    event_types        JSONB
);

CREATE INDEX IF NOT EXISTS subscriptions_url_idx ON subscriptions (url);
-- #2424 — `idx_subscriptions_event_types` is LADDER-OWNED (migrate_v19): it
-- indexes the v19 ALTER-added `subscriptions.event_types` column, so inlining
-- it here would crash `connect()` on any pre-v19 database.

-- ─────────────────────────────────────────────────────────────────────
-- audit_log — capability-expansion audit (v0.6.4-009, NHI guardrails
-- phase 1, schema v20).
--
-- Mirrors `migrations/sqlite/0014_v064_audit_log.sql`. Records every
-- `memory_capabilities --include-schema family=<f>` call so operators
-- can audit which agents asked for which families and whether the
-- request was granted. Distinct from the SOC2/HIPAA hash-chained audit
-- trail in `audit/*.log` (file-based, tamper-evident); this table is
-- for runtime observability inside the database itself.
-- ─────────────────────────────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS audit_log (
    id                 TEXT PRIMARY KEY,
    agent_id           TEXT,
    event_type         TEXT NOT NULL,
    requested_family   TEXT,
    -- Postgres uses native BOOLEAN here vs SQLite's INTEGER 0/1 — both
    -- adapters present a Rust-side `bool` to callers. Migration code
    -- coerces legacy INTEGER columns where needed.
    granted            BOOLEAN NOT NULL,
    attestation_tier   TEXT,
    timestamp          TIMESTAMPTZ NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_audit_log_agent_id    ON audit_log (agent_id);
CREATE INDEX IF NOT EXISTS idx_audit_log_timestamp   ON audit_log (timestamp);
CREATE INDEX IF NOT EXISTS idx_audit_log_event_type  ON audit_log (event_type);

-- ─────────────────────────────────────────────────────────────────────
-- memory_transcripts — attested-cortex transcripts substrate
-- (v0.7.0 I1, schema v22).
--
-- Mirrors `migrations/sqlite/0016_v07_transcripts.sql`. Compressed
-- (zstd-3) storage of raw conversation transcripts so memories can
-- later be re-grounded against the verbatim source. The blob is
-- bytea on Postgres / BLOB on SQLite; both adapters store the same
-- zstd-encoded payload byte-for-byte.
--
-- Substrate only — Rust write/read paths (transcripts.rs) currently
-- bind to SQLite. Adapter-level wiring lands in a future SAL wave.
-- The schema is kept here so `schema-init` against Postgres lays
-- the same foundation a SQLite bootstrap would.
-- ─────────────────────────────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS memory_transcripts (
    id               TEXT PRIMARY KEY,
    namespace        TEXT NOT NULL,
    created_at       TIMESTAMPTZ NOT NULL,
    expires_at       TIMESTAMPTZ,
    compressed_size  BIGINT NOT NULL,
    original_size    BIGINT NOT NULL,
    zstd_level       INTEGER NOT NULL DEFAULT 3,
    content_blob     BYTEA NOT NULL,
    -- v0.7.0 I3 — archive→prune lifecycle marker. NULL = live row.
    -- RFC3339-equivalent timestamp on Postgres (TIMESTAMPTZ) when the
    -- sweeper marked the row archived.
    archived_at      TIMESTAMPTZ
);

CREATE INDEX IF NOT EXISTS idx_memory_transcripts_namespace_created
    ON memory_transcripts (namespace, created_at);
-- v0.7.0 I3 — the archived-rows partial index that keeps the prune-phase
-- scan O(archived) rather than O(total transcripts)
-- (`idx_memory_transcripts_archived_at`) is LADDER-OWNED (migrate_v25): it
-- indexes the v25 ALTER-added `memory_transcripts.archived_at` column, so
-- inlining it here would crash `connect()` on any pre-v25 database (#2424).
-- Mirrors SQLite migration 0019_v07_transcript_lifecycle.

-- ─────────────────────────────────────────────────────────────────────
-- memory_transcript_links — m:n join between memories and transcripts
-- (v0.7.0 I2, schema v24).
--
-- Mirrors `migrations/sqlite/0018_v07_transcript_links.sql`. One
-- memory can be derived from several transcript spans; one transcript
-- can be the source for many memories. Optional (span_start, span_end)
-- byte offsets address a sub-region of the decompressed transcript.
-- ON DELETE CASCADE on both foreign keys keeps the join free of
-- dangling rows when memories are deleted or I3's archive→prune
-- lifecycle removes transcripts.
-- ─────────────────────────────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS memory_transcript_links (
    memory_id     TEXT NOT NULL REFERENCES memories(id)           ON DELETE CASCADE,
    transcript_id TEXT NOT NULL REFERENCES memory_transcripts(id) ON DELETE CASCADE,
    span_start    BIGINT,
    span_end      BIGINT,
    PRIMARY KEY (memory_id, transcript_id)
);

CREATE INDEX IF NOT EXISTS idx_mtl_transcript ON memory_transcript_links (transcript_id);
CREATE INDEX IF NOT EXISTS idx_mtl_memory     ON memory_transcript_links (memory_id);

-- ─────────────────────────────────────────────────────────────────────
-- signed_events — append-only audit chain over identity-bearing
-- writes (v0.7.0 H5, schema v26).
--
-- Mirrors `migrations/sqlite/0020_v07_signed_events.sql`. Every
-- `memory_link` write (signed or unsigned) appends one row so a
-- downstream auditor can replay the exact sequence of attestation
-- events the daemon emitted. The append-only invariant is enforced
-- at the Rust API surface (`signed_events::append_signed_event` is
-- the only writer; no UPDATE/DELETE call sites exist) — no triggers
-- are added at the SQL layer because they would also fire against
-- operator-driven retention pruning, defeating the escape hatch.
-- ─────────────────────────────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS signed_events (
    id           TEXT PRIMARY KEY,
    agent_id     TEXT NOT NULL,
    event_type   TEXT NOT NULL,
    payload_hash BYTEA NOT NULL,
    signature    BYTEA,
    attest_level TEXT NOT NULL DEFAULT 'unsigned',
    timestamp    TIMESTAMPTZ NOT NULL,
    -- v33 (v0.7.0 V-4 closeout, #698) — cross-row hash chain columns
    -- mirroring SQLite schema v34. Nullable so the connect-time ALTER
    -- can land without rewriting pre-existing rows; backfill stamps
    -- them in `PostgresStore::migrate_v33`, and the application-layer
    -- `append_signed_event` populates both on every new write.
    prev_hash    BYTEA,
    sequence     BIGINT,
    -- v73 (#1822, v0.9.0 G5a) — audit cause-binding. Additive nullable
    -- 32-byte SHA-256 over a screened, identity-only pre-image of the
    -- triggering cause (mirrors SQLite schema v73). NULL for rows with
    -- no bound cause; a NULL cause contributes zero canonical bytes so
    -- legacy rows hash unchanged. Pre-v73 deployments pick it up via
    -- `PostgresStore::migrate_v73`.
    cause_hash   BYTEA,
    -- #10830 (NHI-P1-5) — optional Ed25519 verifying-key identifier
    -- (`key_id_of(&vk)`) for multi-year daemon / recorder / operator key
    -- rotation continuity. NULL for pre-v1.0.5 or unsigned rows.
    key_id       TEXT,
    -- #10521 (PQC-P1-3) — algorithm-suite tag (`0` = Ed25519-SHA256).
    suite_id     INTEGER NOT NULL DEFAULT 0
);

CREATE INDEX IF NOT EXISTS idx_signed_events_agent     ON signed_events (agent_id);
CREATE INDEX IF NOT EXISTS idx_signed_events_type      ON signed_events (event_type);
CREATE INDEX IF NOT EXISTS idx_signed_events_timestamp ON signed_events (timestamp);
-- #2424 — the V-4 chain uniqueness index `idx_signed_events_sequence` is
-- LADDER-OWNED (migrate_v33 / migrations/postgres/0015_v07_signed_events_chain.sql):
-- it indexes the v33 ALTER-added `signed_events.sequence` column, so inlining
-- it here would crash `connect()` on any pre-v33 database.

-- ─────────────────────────────────────────────────────────────────────
-- agent_lineage — identity-lineage succession chain
-- (v0.9.0 G13 #1828, schema v76; mirrors
-- migrations/postgres/0035_v76_agent_lineage.sql — see the sqlite twin
-- migrations/sqlite/0060_v76_agent_lineage.sql for the full design
-- rationale). One signed succession record per (agent_id, epoch); the
-- composite PRIMARY KEY is the DB-enforced anti-equivocation defense
-- (C5). `not_before` stays TEXT (the exact RFC3339 string inside the
-- signed bytes) so re-canonicalisation is byte-stable across backends.
-- Every INSERT co-transacts with the flat `metadata.agent_pubkey` sync
-- and a `signed_events` witness row (C4/C1).
-- ─────────────────────────────────────────────────────────────────────
-- v80 (#1949) widens the reason CHECK to include 'revocation' and adds
-- `custody_class` (NULL = legacy software-file) +
-- `suspected_compromise_from_seq` (revocation-only witness sequence).
CREATE TABLE IF NOT EXISTS agent_lineage (
    agent_id            TEXT    NOT NULL,
    epoch               BIGINT  NOT NULL,
    reason              TEXT    NOT NULL
        CHECK (reason IN ('genesis', 'rotation', 'recovery', 'revocation')),
    predecessor_pubkey  TEXT    NOT NULL,
    successor_pubkey    TEXT    NOT NULL,
    recovery_pubkey     TEXT,
    not_before          TEXT    NOT NULL,
    prev_record_hash    BYTEA   NOT NULL,
    signature           BYTEA   NOT NULL,
    record_bytes        BYTEA   NOT NULL,
    created_at          TEXT    NOT NULL,
    custody_class       TEXT,
    suspected_compromise_from_seq BIGINT,
    suite_id            INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (agent_id, epoch)
);

-- ─────────────────────────────────────────────────────────────────────
-- model_attestations — model-family attestation substrate
-- (v0.9.0 §25.3 S1 #1870 / D3-012, schema v78; mirrors
-- migrations/postgres/0037_v78_model_attestations.sql — see the sqlite
-- twin migrations/sqlite/0062_v78_model_attestations.sql for the full
-- design + honest coverage note). Append-only TOFU record of which model
-- family produced a generation. `agent_id TEXT NOT NULL DEFAULT ''` (NOT
-- nullable) keeps the UNIQUE TOFU constraint backend-identical with
-- sqlite (NULLs would be pairwise-distinct, breaking write-once).
-- ─────────────────────────────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS model_attestations (
    id            TEXT NOT NULL PRIMARY KEY,
    provider      TEXT NOT NULL,
    model_ref     TEXT NOT NULL,
    model_digest  TEXT,
    model_family  TEXT NOT NULL,
    attest_level  TEXT NOT NULL
        CHECK (attest_level IN ('loader_observed','operator_signed')),
    agent_id      TEXT NOT NULL DEFAULT '',
    signature     BYTEA,
    created_at    TEXT NOT NULL,
    UNIQUE (provider, model_ref, model_family, agent_id)
);
CREATE INDEX IF NOT EXISTS idx_model_attestations_family
    ON model_attestations(model_family, agent_id);

-- ─────────────────────────────────────────────────────────────────────
-- agent_subkey_certs — instance sub-key certificate store
-- (v1.0.0 crypto-core stage 2, #1942 / spec §2.3, schema v79; mirrors
-- migrations/postgres/0038_v79_crypto_core.sql). One row per
-- principal-root-signed `SubkeyCert` binding a per-instance sub-key
-- (`instance_key_id` = the sub-key's raw Ed25519 verifying-key bytes) to
-- its principal, model version, and validity window. `cert_bytes` keeps
-- the exact canonical signed CBOR (the audit copy — the
-- agent_lineage.record_bytes precedent); `signature` is the principal
-- root's Ed25519 over those bytes; `revoked` is the additive revocation
-- flag (FALSE = live). The principal-ROOT pubkey is deliberately NOT
-- stored (the enrolled key is the sole trust authority; stage-3 verify
-- fetches it from the agent binding).
--
-- #2424 — this block used to claim "the bootstrap schema is applied only at
-- fresh schema-init, never replayed over a legacy DB, so the #1861 sqlite
-- crash-on-legacy-open hazard does not apply". That was FALSE:
-- `PostgresStore::connect` replays this whole file on EVERY open (see THE
-- RULE above), and the belief is what armed the v67 / v74 / v84 inline
-- indexes that bricked two live deployments. The claim is deleted; do not
-- reintroduce it in any form.
--
-- `idx_agent_subkey_certs_instance` below is nonetheless legal under THE
-- RULE, for a reason that has nothing to do with that false claim:
-- `instance_key_id` is a column of the `CREATE TABLE` immediately below and
-- is NEVER `ALTER`-added by any ladder arm. A pre-v79 database has no
-- `agent_subkey_certs` relation at all, so the `CREATE TABLE IF NOT EXISTS`
-- actually creates it — columns and all — and the index then has its column.
-- The hazard is exclusively "index on a column the ladder ALTER-adds to a
-- table that may PRE-EXIST"; a wholly-new table is not that shape.
-- ─────────────────────────────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS agent_subkey_certs (
    id                 TEXT NOT NULL PRIMARY KEY,
    principal          TEXT NOT NULL,
    instance_key_id    BYTEA NOT NULL,
    model_version_ref  BYTEA NOT NULL,
    not_before         TEXT NOT NULL,
    not_after          TEXT NOT NULL,
    signature          BYTEA NOT NULL,
    cert_bytes         BYTEA NOT NULL,
    revoked            BOOLEAN NOT NULL DEFAULT FALSE,
    created_at         TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_agent_subkey_certs_instance
    ON agent_subkey_certs(instance_key_id);

-- ─────────────────────────────────────────────────────────────────────
-- agent_pubkey_history — append-only agent key ledger
-- (v1.0.0 #3464, schema v97; mirrors
-- migrations/postgres/0054_v97_agent_pubkey_history.sql).
--
-- One row per (agent, dense 1-based key version). The composite PRIMARY KEY
-- is the anti-equivocation constraint (a duplicate version is refused by the
-- DATABASE — the `agent_lineage (agent_id, epoch)` precedent).
-- `[bound_at, superseded_at)` is the key's half-open validity window; rows are
-- never deleted and `pubkey_b64` is never rewritten, so rebinding a key can no
-- longer destroy the anchor the `agent_attested` rows it already signed are
-- verified against. `bind_authority` records which authority admitted the
-- binding ('possession_proof' / 'lineage_succession' / 'guardian_recovery' /
-- 'legacy_unproven').
--
-- `idx_agent_pubkey_history_agent_bound` below is legal under THE RULE for the
-- same reason as `idx_agent_subkey_certs_instance` above: both its columns
-- belong to the `CREATE TABLE` immediately preceding and are NEVER
-- `ALTER`-added by any ladder arm, so a pre-v97 database has no such relation
-- at all and the `CREATE TABLE IF NOT EXISTS` creates it columns-and-all.
-- ─────────────────────────────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS agent_pubkey_history (
    agent_id       TEXT    NOT NULL,
    version        BIGINT  NOT NULL,
    suite_id       INTEGER NOT NULL DEFAULT 0 CHECK (suite_id >= 0),
    pubkey_b64     TEXT    NOT NULL,
    bind_authority TEXT    NOT NULL,
    proof_nonce    TEXT,
    bound_at       TEXT    NOT NULL,
    superseded_at  TEXT,
    revoked_at     TEXT,
    compromised_from TEXT,
    PRIMARY KEY (agent_id, version),
    CONSTRAINT agent_pubkey_history_pubkey_canonical CHECK (
        pubkey_b64 ~ '^[A-Za-z0-9_-]+$'
        AND (
            (suite_id = 0 AND length(pubkey_b64) = 43 AND right(pubkey_b64, 1) IN
                ('A', 'E', 'I', 'M', 'Q', 'U', 'Y', 'c', 'g', 'k', 'o', 's', 'w', '0', '4', '8'))
            OR (suite_id = 1 AND length(pubkey_b64) = 2603 AND right(pubkey_b64, 1) IN
                ('A', 'E', 'I', 'M', 'Q', 'U', 'Y', 'c', 'g', 'k', 'o', 's', 'w', '0', '4', '8'))
            OR (suite_id = 2 AND length(pubkey_b64) = 2646 AND right(pubkey_b64, 1) IN
                ('A', 'Q', 'g', 'w'))
            OR (suite_id > 2 AND length(pubkey_b64) BETWEEN 43 AND 8192)
        )
    )
);
DO $$
BEGIN
    IF EXISTS (
        SELECT 1 FROM agent_pubkey_history
         GROUP BY agent_id, pubkey_b64 HAVING COUNT(*) > 1
    ) THEN
        RAISE EXCEPTION 'v97 pubkey history corruption: a retired key appears in multiple versions; refusing bootstrap rather than deduplicating trust history';
    END IF;
END
$$;
CREATE INDEX IF NOT EXISTS idx_agent_pubkey_history_agent_bound
    ON agent_pubkey_history(agent_id, bound_at);
CREATE UNIQUE INDEX IF NOT EXISTS idx_agent_pubkey_history_one_open
    ON agent_pubkey_history(agent_id) WHERE superseded_at IS NULL;
CREATE UNIQUE INDEX IF NOT EXISTS idx_agent_pubkey_history_key_once
    ON agent_pubkey_history(agent_id, pubkey_b64);

-- IMPORTANT: the authoritative projection function/trigger is deliberately
-- NOT installed by this replayed bootstrap file. `INIT_SCHEMA` runs before the
-- migration ladder on every connect. Installing the trigger here on a pre-v97
-- database would expose an empty history table before v97 acquires its table
-- lock and backfills legacy flat keys; an old daemon's legitimate registration
-- refresh in that window would therefore have its key stripped. Migration
-- 0054 owns function/trigger installation after its SHARE ROW EXCLUSIVE lock
-- and backfill. A greenfield database also runs that ladder arm, so it still
-- receives the same authoritative projection before bootstrap completes.

-- ─────────────────────────────────────────────────────────────────────
-- agent_pubkey_challenges — durable proof-of-possession bind challenges
-- (v1.0.0 #3464, schema v97; mirrors
-- migrations/postgres/0054_v97_agent_pubkey_history.sql).
--
-- Durable rather than in-process because THIS tier supports several daemons on
-- one shared store, so challenge-on-replica-A / bind-on-replica-B is a
-- supported shape. `pubkey_b64` is issuer-pinned (it rides inside the signed
-- transcript). Single use is the `consumed_at IS NULL` predicate of the
-- consuming `UPDATE ... RETURNING`. Expired rows are reaped by `gc`.
-- ─────────────────────────────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS agent_pubkey_challenges (
    challenge_id     TEXT    NOT NULL PRIMARY KEY,
    agent_id         TEXT    NOT NULL,
    suite_id         INTEGER NOT NULL DEFAULT 0 CHECK (suite_id >= 0),
    pubkey_b64       TEXT    NOT NULL,
    nonce            TEXT    NOT NULL UNIQUE,
    issued_at        TEXT    NOT NULL,
    expires_at       TEXT    NOT NULL,
    consumed_at      TEXT,
    issuer_daemon_id TEXT    NOT NULL,
    CONSTRAINT agent_pubkey_challenges_pubkey_canonical CHECK (
        pubkey_b64 ~ '^[A-Za-z0-9_-]+$'
        AND (
            (suite_id = 0 AND length(pubkey_b64) = 43 AND right(pubkey_b64, 1) IN
                ('A', 'E', 'I', 'M', 'Q', 'U', 'Y', 'c', 'g', 'k', 'o', 's', 'w', '0', '4', '8'))
            OR (suite_id = 1 AND length(pubkey_b64) = 2603 AND right(pubkey_b64, 1) IN
                ('A', 'E', 'I', 'M', 'Q', 'U', 'Y', 'c', 'g', 'k', 'o', 's', 'w', '0', '4', '8'))
            OR (suite_id = 2 AND length(pubkey_b64) = 2646 AND right(pubkey_b64, 1) IN
                ('A', 'Q', 'g', 'w'))
            OR (suite_id > 2 AND length(pubkey_b64) BETWEEN 43 AND 8192)
        )
    )
);
CREATE INDEX IF NOT EXISTS idx_agent_pubkey_challenges_expires
    ON agent_pubkey_challenges(expires_at);

-- ─────────────────────────────────────────────────────────────────────
-- signed_events_dlq — deferred-audit drainer dead-letter queue
-- (v0.7.0 Cluster-C SEC-3, issue #767, schema v39 Postgres / v40 SQLite).
--
-- Mirrors `migrations/postgres/0021_v07_signed_events_dlq.sql`. See
-- the SQLite migration in `migrations/sqlite/0034_v07_signed_events_dlq.sql`
-- for the design rationale (bounded same-call sequence-race retry,
-- followed by a DLQ attempt; non-append-only schema carve-out).

-- v0.7.0 #1044 (Agent-3 #9) — `timestamp` and `failed_at` are
-- intentionally TEXT (not TIMESTAMPTZ) to match the SQLite-shape
-- contract this DLQ inherits from `migrations/sqlite/0034_v07_signed_events_dlq.sql`.
-- The drainer's `SqliteSignedEventsSink::append` writes
-- `chrono::Utc::now().to_rfc3339()` (a String) regardless of
-- backend; storing as TEXT keeps the insert binding identical
-- across sqlite + postgres.
--
-- The cost: operators running ad-hoc DLQ queries on the postgres
-- side cannot use TIMESTAMPTZ-only functions / intervals / ranged
-- indexes without an explicit cast (`failed_at::TIMESTAMPTZ`).
-- That's a query-side ergonomics gap, not a correctness gap; the
-- DLQ is a low-traffic operational surface (signed_events_dlq
-- entries indicate audit-chain pressure, NOT steady-state load)
-- and the per-query cast cost is dominated by the cardinality of
-- the DLQ itself.
--
-- Converting these columns to TIMESTAMPTZ would require an explicit
-- compatibility migration with `USING ... ::TIMESTAMPTZ`; v1.0.0
-- intentionally retains the cross-backend TEXT contract. The sister table
-- `federation_push_dlq` (line ~625 below) uses TIMESTAMPTZ because
-- that path was authored directly on the postgres side at v48 and
-- never carried the sqlite-shape compatibility constraint.
CREATE TABLE IF NOT EXISTS signed_events_dlq (
    dlq_id          BIGSERIAL PRIMARY KEY,
    id              TEXT NOT NULL,
    agent_id        TEXT NOT NULL,
    event_type      TEXT NOT NULL,
    payload_hash    BYTEA NOT NULL,
    signature       BYTEA,
    attest_level    TEXT NOT NULL DEFAULT 'unsigned',
    timestamp       TEXT NOT NULL,
    failure_reason  TEXT NOT NULL,
    failed_at       TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_signed_events_dlq_failed_at
    ON signed_events_dlq(failed_at);
CREATE INDEX IF NOT EXISTS idx_signed_events_dlq_agent
    ON signed_events_dlq(agent_id);

-- ─────────────────────────────────────────────────────────────────────
-- federation_push_dlq — quorum-broadcast fanout dead-letter queue
-- (v0.7.0 Track D #933, schema v48 Postgres + SQLite shared bump).
--
-- Mirrors `migrations/postgres/0030_v07_federation_push_dlq.sql`. See
-- the migration file for the full design rationale (every per-peer
-- fanout failure inside `broadcast_store_quorum` lands a row; the
-- `replay_federation_push_dlq` worker spawned alongside the catchup
-- loop polls every N seconds, re-attempts `post_once`, and stamps
-- `replayed_at` on Ack). NOT a FK to `memories(id)` so the DLQ
-- survives memory-row lifecycle (we want fanout-failure audit even
-- if the source row is later deleted).
-- ─────────────────────────────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS federation_push_dlq (
    id             BIGSERIAL PRIMARY KEY,
    memory_id      TEXT NOT NULL,
    peer_id        TEXT NOT NULL,
    payload_json   JSONB NOT NULL,
    attempt_count  INTEGER NOT NULL DEFAULT 1,
    last_error     TEXT NOT NULL,
    failed_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    replayed_at    TIMESTAMPTZ NULL
);

CREATE INDEX IF NOT EXISTS idx_federation_push_dlq_pending_failed_at
    ON federation_push_dlq(failed_at)
    WHERE replayed_at IS NULL;
CREATE INDEX IF NOT EXISTS idx_federation_push_dlq_peer_pending
    ON federation_push_dlq(peer_id)
    WHERE replayed_at IS NULL;
CREATE UNIQUE INDEX IF NOT EXISTS idx_federation_push_dlq_pending_uniq
    ON federation_push_dlq(memory_id, peer_id)
    WHERE replayed_at IS NULL;

-- ─────────────────────────────────────────────────────────────────────
-- kg_projection_outbox — staggered AGE cold-path projection queue
-- (v0.8.0 Pillar-4 4.C, schema v69, #1735; Postgres-only — AGE is
-- Postgres-only). Mirrors `PostgresStore::migrate_v69`. When
-- `AI_MEMORY_AGE_PROJECTION_MODE=deferred`, `link_internal` enqueues a
-- pending-projection row here in the SAME tx as the relational
-- `memory_links` INSERT instead of running the synchronous inline AGE
-- MERGE; the cold drainer worker projects pending rows into
-- `memory_graph` out-of-band (eventually consistent; find_paths stays
-- correct via the always-current relational recursive-CTE). Default
-- `AI_MEMORY_AGE_PROJECTION_MODE=sync` leaves this table unused.
-- `projected_at IS NULL` marks a pending row (mirrors
-- `federation_push_dlq.replayed_at`); quarantine is by `attempt_count`
-- threshold in the drainer's take-query.
-- ─────────────────────────────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS kg_projection_outbox (
    id             BIGSERIAL PRIMARY KEY,
    source_id      TEXT NOT NULL,
    target_id      TEXT NOT NULL,
    relation       TEXT NOT NULL,
    attempt_count  INTEGER NOT NULL DEFAULT 0,
    last_error     TEXT NULL,
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    projected_at   TIMESTAMPTZ NULL
);

CREATE INDEX IF NOT EXISTS idx_kg_projection_outbox_pending
    ON kg_projection_outbox(created_at)
    WHERE projected_at IS NULL;

-- ─────────────────────────────────────────────────────────────────────
-- subscription_events / subscription_dlq — A2A correlation IDs, ACK
-- semantics, retry, and dead-letter queue (v0.7.0 K6, schema v27).
--
-- Mirrors `migrations/sqlite/0021_v07_a2a_correlation.sql`. Every
-- outgoing webhook payload is committed to `subscription_events`
-- BEFORE the network send so correlation_id round-trips and
-- replay-from-cursor queries (memory_subscription_replay, K7) have a
-- stable record. `subscription_dlq` holds deliveries that exhausted
-- the three-attempt retry ladder.
--
-- The Postgres adapter uses BIGSERIAL for the autoincrement primary
-- keys (vs SQLite's `INTEGER PRIMARY KEY AUTOINCREMENT`). Both surface
-- as monotonically-increasing i64 values to Rust callers.
-- ─────────────────────────────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS subscription_events (
    id              BIGSERIAL PRIMARY KEY,
    subscription_id TEXT NOT NULL,
    correlation_id  TEXT NOT NULL DEFAULT '',
    event_type      TEXT NOT NULL,
    payload         JSONB NOT NULL,
    delivered_at    TIMESTAMPTZ NOT NULL,
    delivery_status TEXT NOT NULL DEFAULT 'pending'
);

-- #2424 — `idx_subscription_events_correlation` is LADDER-OWNED
-- (migrate_v27): it indexes the v27 ALTER-added
-- `subscription_events.correlation_id` column.
CREATE INDEX IF NOT EXISTS idx_subscription_events_subscription
    ON subscription_events (subscription_id, delivered_at);

CREATE TABLE IF NOT EXISTS subscription_dlq (
    id               BIGSERIAL PRIMARY KEY,
    subscription_id  TEXT NOT NULL,
    correlation_id   TEXT NOT NULL,
    event_type       TEXT NOT NULL,
    payload          JSONB NOT NULL,
    retry_count      INTEGER NOT NULL,
    last_error       TEXT NOT NULL,
    first_failed_at  TIMESTAMPTZ NOT NULL,
    last_failed_at   TIMESTAMPTZ NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_subscription_dlq_subscription
    ON subscription_dlq (subscription_id, last_failed_at);
CREATE INDEX IF NOT EXISTS idx_subscription_dlq_correlation
    ON subscription_dlq (correlation_id);

-- ─────────────────────────────────────────────────────────────────────
-- agent_quotas — per-agent rate limits + storage caps (v0.7.0 K8,
-- schema v28).
--
-- Mirrors `migrations/sqlite/0022_v07_agent_quotas.sql`. Every
-- registered agent has at most one quota row tracking three rolling-
-- window counters (memories/day, storage bytes lifetime, links/day)
-- against three limits. Daily counters reset at UTC midnight via the
-- K8 sweep loop. The K8 application code currently binds to SQLite;
-- the table is provisioned here so a Postgres bootstrap is one wiring
-- change away from full SAL coverage.
-- ─────────────────────────────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS agent_quotas (
    agent_id                TEXT PRIMARY KEY,
    max_memories_per_day    BIGINT  NOT NULL DEFAULT 1000,
    max_storage_bytes       BIGINT  NOT NULL DEFAULT 104857600,
    max_links_per_day       BIGINT  NOT NULL DEFAULT 5000,
    current_memories_today  BIGINT  NOT NULL DEFAULT 0,
    current_storage_bytes   BIGINT  NOT NULL DEFAULT 0,
    current_links_today     BIGINT  NOT NULL DEFAULT 0,
    day_started_at          TIMESTAMPTZ NOT NULL,
    created_at              TIMESTAMPTZ NOT NULL,
    updated_at              TIMESTAMPTZ NOT NULL
);

-- agent_id is already the PRIMARY KEY (and thus indexed); the explicit
-- index keeps the K8 status-tool query plan stable across Postgres
-- versions that may treat PK indexes differently in EXPLAIN output —
-- mirrors the SQLite rationale for the same redundant index.
CREATE INDEX IF NOT EXISTS idx_agent_quotas_agent_id
    ON agent_quotas (agent_id);

-- ─────────────────────────────────────────────────────────────────────
-- recall_observations — v0.7.0 Gap 3 (issue #886, schema v44 postgres /
-- v47 sqlite) — append-only ledger keyed by `(recall_id, memory_id)`
-- carrying retriever / rank / score plus the consumed_at +
-- consumed_by_memory_id columns that flip TRUE when a downstream
-- `memory_store` or `memory_link` request cites a prior recall_id.
-- Mirrors `migrations/sqlite/0038_v07_recall_observations.sql`. Fresh
-- schemas carry this inline; existing schemas pick it up via
-- migrate_v44().
-- ─────────────────────────────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS recall_observations (
    recall_id              TEXT        NOT NULL,
    memory_id              TEXT        NOT NULL REFERENCES memories(id) ON DELETE CASCADE,
    retriever              TEXT        NOT NULL,
    rank                   BIGINT      NOT NULL,
    score                  DOUBLE PRECISION NOT NULL,
    consumed               BOOLEAN     NOT NULL DEFAULT FALSE,
    observed_at            TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    consumed_at            TIMESTAMPTZ NULL,
    consumed_by_memory_id  TEXT        NULL REFERENCES memories(id) ON DELETE CASCADE,
    -- v0.8.0 #1705 — identity binding (recalling agent + namespace); see
    -- migrate_v58. Existing schemas pick these up via migrate_v58().
    agent_id               TEXT        NULL,
    namespace              TEXT        NULL,
    -- v0.9.0 P0-1 (#1869, schema v77) — fold-state marker. FALSE =
    -- access not yet applied to `memories` (recall is unconditionally
    -- pure as of v1.0.0 #1953; the periodic fold job applies the
    -- touch ladders and flips this TRUE). The deprecated
    -- AI_MEMORY_RECALL_TOUCH_SYNC=1 legacy flag that used to insert
    -- rows pre-marked TRUE was removed at v1.0.0. Existing schemas
    -- pick this up via migrate_v77().
    folded                 BOOLEAN     NOT NULL DEFAULT FALSE,
    PRIMARY KEY (recall_id, memory_id)
);

CREATE INDEX IF NOT EXISTS idx_recall_observations_recall_id
    ON recall_observations(recall_id);
CREATE INDEX IF NOT EXISTS idx_recall_observations_memory_id
    ON recall_observations(memory_id);
CREATE INDEX IF NOT EXISTS idx_recall_observations_observed_at
    ON recall_observations(observed_at);
-- #2424 — `idx_recall_observations_agent_id` + `_namespace` are LADDER-OWNED
-- (migrate_v58): they index the v58 (#1705) ALTER-added `agent_id` /
-- `namespace` columns, so inlining them here would crash `connect()` on any
-- pre-v58 database.
-- v77 (#1869) — the partial unfolded index
-- (`idx_recall_observations_unfolded ON recall_observations(memory_id)
-- WHERE NOT folded`) is LADDER-OWNED (migrate_v77 / the 0036 file),
-- NOT bootstrap-inline: this schema replays against LEGACY databases
-- BEFORE the ladder adds the `folded` column, and an inline index on
-- the missing column crashes every legacy open (the #1861 sqlite
-- precedent, postgres flavor). Fresh installs still land it because
-- the migration ladder runs (idempotently) after bootstrap.

-- ─────────────────────────────────────────────────────────────────────
-- F6 Gap 1 (v0.7.0) — SAL knowledge-graph SQL views.
--
-- These three views surface the shapes that the SAL trait's KG ops
-- ([`PostgresStore::kg_query`], [`kg_timeline`], [`find_paths`])
-- return, but expressed as pure recursive-CTE SQL so they work whether
-- Apache AGE is loaded or not. Operators can `SELECT * FROM
-- kg_query_view WHERE source_id = ...` from psql, BI tools, or
-- federated queries without going through the Rust SAL — handy for
-- ad-hoc auditing and for clients that haven't picked up the SAL crate.
--
-- Idempotent via `CREATE OR REPLACE` so the schema bootstrap stays
-- re-runnable. The views read directly from `memory_links` / `memories`
-- so they never lag behind a write.
-- ─────────────────────────────────────────────────────────────────────

-- kg_query_view — recursive traversal projection.
--
-- Mirrors [`PostgresStore::kg_query_cte`]: per-source row, walks edges
-- up to depth 5 (the published SAL ceiling — see
-- `KG_QUERY_MAX_SUPPORTED_DEPTH` in src/store/postgres.rs). Cycle
-- prevention via path substring containment, identical to the live
-- query body, so the view's depth/cycle semantics are byte-equivalent
-- to what the SAL returns.
--
-- Callers that want a different depth ceiling should query
-- `PostgresStore::kg_query` directly — the view is fixed at 5 so it can
-- be a plain `SELECT *` from psql without extra parameters.
-- v0.7.0 #1086 (SR-2 #4, MEDIUM) — array-based cycle detection.
-- Pre-#1086 the substring `position()` check false-positived
-- whenever one id was a substring of another at the `->` boundary
-- (e.g. ids `foo` and `foo-bar`). Switch to TEXT[] node accumulator
-- matching the `kg_find_paths` pattern. `path` is preserved on the
-- wire (`array_to_string(nodes, '->')`) for byte-stable downstream
-- consumers.
CREATE OR REPLACE VIEW kg_query_view AS
WITH RECURSIVE traversal(source_id, target_id, relation, depth, nodes) AS (
    SELECT ml.source_id, ml.target_id, ml.relation, 1,
           ARRAY[ml.source_id, ml.target_id]::TEXT[]
    FROM memory_links ml
    UNION ALL
    SELECT t.source_id, ml.target_id, ml.relation, t.depth + 1,
           t.nodes || ml.target_id
    FROM memory_links ml
    JOIN traversal t ON ml.source_id = t.target_id
    WHERE t.depth < 5
      AND NOT (ml.target_id = ANY(t.nodes))
)
SELECT source_id, target_id, relation, depth,
       array_to_string(nodes, '->') AS path
FROM traversal;

-- kg_timeline_view — temporal-validity projection.
--
-- Mirrors [`PostgresStore::kg_timeline_cte`]: rows ordered by
-- `valid_from DESC` (the SAL's authoritative ordering key for
-- timeline scans), filtering NULL `valid_from` to match the
-- contract documented on `db::kg_timeline`. The signature column
-- is surfaced as a hex string so consumers don't need to handle
-- BYTEA — `signature_hex` is `NULL` when the row is unsigned.
CREATE OR REPLACE VIEW kg_timeline_view AS
SELECT
    ml.source_id,
    ml.target_id,
    ml.relation,
    ml.valid_from,
    ml.valid_until,
    ml.observed_by,
    encode(ml.signature, 'hex') AS signature_hex
FROM memory_links ml
WHERE ml.valid_from IS NOT NULL
ORDER BY ml.valid_from DESC, ml.created_at DESC;

-- kg_find_paths(start_id text, max_depth int) — path enumeration.
--
-- Views can't accept parameters in Postgres, so this surfaces as a SQL
-- function instead. Mirrors [`PostgresStore::find_paths_cte`]: undirected
-- traversal (edges unioned with their reverse), TEXT[] visited prefix
-- for cycle prevention, ordered shortest-first.
--
-- `max_depth` is clamped to the SAL ceiling (FIND_PATHS_MAX_DEPTH_SAL =
-- 7) so a crafted call cannot fan out an unbounded scan from psql. The
-- function is `STABLE` because `memory_links` is the only data it
-- reads; PARALLEL SAFE because it has no side effects.
CREATE OR REPLACE FUNCTION kg_find_paths(start_id TEXT, max_depth INTEGER)
RETURNS TABLE (path_id INTEGER, length INTEGER, nodes TEXT[], relations TEXT[])
LANGUAGE SQL STABLE PARALLEL SAFE AS $$
    WITH RECURSIVE walk(current_id, depth, nodes, relations) AS (
        SELECT start_id, 0, ARRAY[start_id], ARRAY[]::TEXT[]
        UNION ALL
        SELECT edges.next_id,
               w.depth + 1,
               w.nodes || edges.next_id,
               w.relations || edges.relation
        FROM walk w
        JOIN (
            SELECT source_id AS from_id, target_id AS next_id, relation FROM memory_links
            UNION
            SELECT target_id AS from_id, source_id AS next_id, relation FROM memory_links
        ) edges ON edges.from_id = w.current_id
        WHERE w.depth < LEAST(max_depth, 7)
          AND NOT (edges.next_id = ANY(w.nodes))
    )
    SELECT
        ROW_NUMBER() OVER (ORDER BY depth ASC, nodes ASC)::INTEGER AS path_id,
        depth                                                      AS length,
        nodes,
        relations
    FROM walk
    WHERE depth >= 1
$$;

-- ─────────────────────────────────────────────────────────────────────
-- #1709 (v0.8.0 Pillar 1) — distributed coordination substrate foundation.
-- actions (state machine) + action_edges (typed dependency DAG) + leases
-- (lease/heartbeat). Mirrors migrations/sqlite/0049_v59_action_substrate.sql.
-- Fresh schemas carry these inline; existing schemas pick them up via
-- migrate_v59().
-- ─────────────────────────────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS actions (
    id           TEXT        NOT NULL PRIMARY KEY,
    namespace    TEXT        NOT NULL,
    kind         TEXT        NOT NULL,
    state        TEXT        NOT NULL DEFAULT 'pending',
    title        TEXT        NOT NULL DEFAULT '',
    payload      TEXT        NOT NULL DEFAULT '{}',
    priority     BIGINT      NOT NULL DEFAULT 5,
    agent_id     TEXT,
    claimed_by   TEXT,
    vector_clock TEXT        NOT NULL DEFAULT '{}',
    metadata     TEXT        NOT NULL DEFAULT '{}',
    created_at   BIGINT      NOT NULL,
    updated_at   BIGINT      NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_actions_ns_state ON actions(namespace, state);
CREATE INDEX IF NOT EXISTS idx_actions_state_priority ON actions(state, priority DESC);

CREATE TABLE IF NOT EXISTS action_edges (
    from_action TEXT   NOT NULL REFERENCES actions(id) ON DELETE CASCADE,
    to_action   TEXT   NOT NULL REFERENCES actions(id) ON DELETE CASCADE,
    edge_type   TEXT   NOT NULL,
    created_at  BIGINT NOT NULL,
    PRIMARY KEY (from_action, to_action, edge_type)
);
CREATE INDEX IF NOT EXISTS idx_action_edges_to ON action_edges(to_action);

CREATE TABLE IF NOT EXISTS leases (
    action_id    TEXT   NOT NULL PRIMARY KEY REFERENCES actions(id) ON DELETE CASCADE,
    holder       TEXT   NOT NULL,
    acquired_at  BIGINT NOT NULL,
    expires_at   BIGINT NOT NULL,
    heartbeat_at BIGINT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_leases_expires ON leases(expires_at);

-- ─────────────────────────────────────────────────────────────────────
-- #1709 (v0.8.0 Pillar 1) — signed-signals storage foundation. signals
-- (typed, Ed25519-signed inter-agent messages). Mirrors
-- migrations/sqlite/0050_v60_signed_signals.sql. Fresh schemas carry this
-- inline; existing schemas pick it up via migrate_v60(). Epoch columns are
-- BIGINT, the Ed25519 signature/sender_pubkey columns are BYTEA, and
-- `reference_ids` is renamed from the ROADMAP's `references` (SQL reserved
-- word).
-- ─────────────────────────────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS signals (
    id              TEXT NOT NULL PRIMARY KEY,
    namespace       TEXT NOT NULL,
    from_agent      TEXT NOT NULL,
    to_agent        TEXT,                          -- NULL = broadcast within namespace
    subject         TEXT NOT NULL,
    body            TEXT NOT NULL,                 -- JSON-typed payload
    signal_type     TEXT NOT NULL,                 -- authorize|notify|request|response|broadcast
    in_reply_to     TEXT REFERENCES signals(id),
    correlation_id  TEXT,
    reference_ids   TEXT   NOT NULL DEFAULT '[]',  -- JSON array; renamed from ROADMAP `references` (reserved word)
    created_at      BIGINT NOT NULL,
    expires_at      BIGINT,
    delivered_at    BIGINT,
    read_at         BIGINT,
    acknowledged_at BIGINT,
    signature       BYTEA  NOT NULL,               -- Ed25519 over canonical content
    sender_pubkey   BYTEA  NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_signals_namespace ON signals(namespace, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_signals_to_agent ON signals(to_agent, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_signals_correlation ON signals(correlation_id);

-- ─────────────────────────────────────────────────────────────────────
-- #1709 (v0.8.0 Pillar 1) — attested-checkpoints storage foundation.
-- checkpoints (conditional coordination gates whose resolution is
-- Ed25519-attested). Mirrors migrations/sqlite/0051_v61_attested_checkpoints.sql.
-- Fresh schemas carry this inline; existing schemas pick it up via
-- migrate_v61(). Epoch columns are BIGINT, the Ed25519 signature/
-- resolver_pubkey columns are BYTEA (nullable — populated only once a
-- checkpoint resolves).
-- ─────────────────────────────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS checkpoints (
    id              TEXT NOT NULL PRIMARY KEY,
    namespace       TEXT NOT NULL,
    title           TEXT NOT NULL,
    condition_type  TEXT NOT NULL,                 -- approval|external_signal|condition_predicate|deadline
    condition       TEXT   NOT NULL DEFAULT '{}',  -- JSON condition spec
    state           TEXT NOT NULL,                 -- pending|resolved|rejected|expired
    created_by      TEXT NOT NULL,
    resolved_by     TEXT,
    resolution      TEXT,
    resolution_note TEXT,
    signature       BYTEA,                          -- Ed25519 over the canonical resolution (attested)
    resolver_pubkey BYTEA,
    created_at      BIGINT NOT NULL,
    deadline_at     BIGINT,
    resolved_at     BIGINT,
    metadata        TEXT   NOT NULL DEFAULT '{}'
);
CREATE INDEX IF NOT EXISTS idx_checkpoints_ns_state ON checkpoints(namespace, state, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_checkpoints_condition_type ON checkpoints(condition_type);
CREATE INDEX IF NOT EXISTS idx_checkpoints_deadline ON checkpoints(deadline_at);

-- ─────────────────────────────────────────────────────────────────────
-- #1709 (v0.8.0 Pillar 1) — routines storage foundation. routines
-- (parameterised action+edge templates that can be frozen into an
-- immutable, regulatory-hold form) + routine_runs (one materialisation of
-- a routine under a concrete argument binding). Mirrors
-- migrations/sqlite/0052_v62_routines.sql. Fresh schemas carry these
-- inline; existing schemas pick them up via migrate_v62(). Epoch columns
-- are BIGINT, the Ed25519 freeze-attestation signature/signer_pubkey
-- columns are BYTEA (nullable — populated only once a routine is frozen).
-- ─────────────────────────────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS routines (
    id            TEXT NOT NULL PRIMARY KEY,
    namespace     TEXT NOT NULL,
    name          TEXT NOT NULL,
    template      TEXT NOT NULL,                 -- JSON: action + edge declarations w/ {{parameter}} placeholders
    parameters    TEXT   NOT NULL DEFAULT '[]',  -- JSON array of declared parameter names
    state         TEXT NOT NULL,                 -- draft | frozen (frozen = immutable, regulatory hold)
    created_by    TEXT NOT NULL,
    created_at    BIGINT NOT NULL,
    frozen_at     BIGINT,
    signature     BYTEA,                          -- future freeze-attestation (caller-provided/empty for now)
    signer_pubkey BYTEA,
    metadata      TEXT   NOT NULL DEFAULT '{}'
);
CREATE INDEX IF NOT EXISTS idx_routines_ns_state ON routines(namespace, state, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_routines_name ON routines(name);

CREATE TABLE IF NOT EXISTS routine_runs (
    id                 TEXT NOT NULL PRIMARY KEY,
    routine_id         TEXT NOT NULL REFERENCES routines(id),
    namespace          TEXT NOT NULL,
    arguments          TEXT   NOT NULL DEFAULT '{}',  -- JSON: {{parameter}} -> value bindings for this run
    state              TEXT NOT NULL,                 -- pending | running | completed | failed
    created_action_ids TEXT   NOT NULL DEFAULT '[]',  -- JSON array of action ids this run materialized
    started_at         BIGINT NOT NULL,
    finished_at        BIGINT,
    error              TEXT,
    metadata           TEXT   NOT NULL DEFAULT '{}'
);
CREATE INDEX IF NOT EXISTS idx_routine_runs_routine ON routine_runs(routine_id, started_at DESC);
CREATE INDEX IF NOT EXISTS idx_routine_runs_ns_state ON routine_runs(namespace, state);

-- v83 (#2044, v1.0.0) — per-agent api-key principal binding (H1 IDOR + M1
-- admin spoof). sha256(token) -> agent_id; the raw token is never stored.
CREATE TABLE IF NOT EXISTS agent_api_keys (
    token_sha256 TEXT PRIMARY KEY,
    agent_id     TEXT NOT NULL,
    bound_at     TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_agent_api_keys_agent ON agent_api_keys(agent_id);

-- v93 (#3323, v1.0.0) — PER-LINEAGE + PER-NAMESPACE TOKEN/COST ACCOUNTING.
-- Advisory, disposable, best-effort counter relation so a runaway
-- atomisation/reflection cascade shows a dollar figure. 'namespace' rows
-- hold per-namespace token spend; 'lineage' rows hold each memory node's own
-- tokens so a per-lineage-root rollup sums a root plus its derives_from
-- descendants at report time. Mirrors migrations/postgres/0050_v93_token_cost_counters.sql.
CREATE TABLE IF NOT EXISTS token_cost_counters (
    scope_kind      TEXT        NOT NULL,
    scope_key       TEXT        NOT NULL,
    tokens_written  BIGINT      NOT NULL DEFAULT 0,
    tokens_recalled BIGINT      NOT NULL DEFAULT 0,
    write_events    BIGINT      NOT NULL DEFAULT 0,
    recall_events   BIGINT      NOT NULL DEFAULT 0,
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (scope_kind, scope_key),
    CONSTRAINT token_cost_counters_scope_kind_ck
        CHECK (scope_kind IN ('namespace', 'lineage')),
    CONSTRAINT token_cost_counters_tokens_written_ck  CHECK (tokens_written  >= 0),
    CONSTRAINT token_cost_counters_tokens_recalled_ck CHECK (tokens_recalled >= 0),
    CONSTRAINT token_cost_counters_write_events_ck    CHECK (write_events    >= 0),
    CONSTRAINT token_cost_counters_recall_events_ck   CHECK (recall_events   >= 0)
);

-- v95 (#3419, v1.0.0) — ATTESTED-WRITE REPLAY LEDGER. One row per
-- caller-presented Ed25519 write envelope this node has already accepted, so a
-- captured `POST /api/v1/memories` body cannot be re-submitted inside the
-- ±ATTEST_CREATED_AT_SKEW_SECS freshness window to mint duplicate rows or
-- resurrect a deleted memory as `agent_attested`. `fingerprint` (SHA-256 over
-- the length-prefixed (agent_id, created_at, signature) triple) is the PRIMARY
-- KEY, so the admit-once decision IS the uniqueness constraint — two concurrent
-- submissions of the same body can never both be admitted. `seen_at` is unix
-- epoch SECONDS so the bounded-retention prune is a numeric comparison
-- identical on both backends; retention equals the replay window the freshness
-- gate already enforces, so the table is bounded by the attested-write RATE and
-- never by history. Mirrors migrations/postgres/0052_v95_attested_write_ledger.sql.
CREATE TABLE IF NOT EXISTS attested_write_ledger (
    fingerprint BYTEA  NOT NULL PRIMARY KEY,
    agent_id    TEXT   NOT NULL,
    created_at  TEXT   NOT NULL,
    seen_at     BIGINT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_attested_write_ledger_seen_at
    ON attested_write_ledger(seen_at);

-- v103 (#9187, v1.0.0) — FEDERATION NONCE CLAIMS. Shape: key_fp BYTEA (the
-- push's signing-key fingerprint), nonce_fp BYTEA (its nonce fingerprint),
-- accepted_at TIMESTAMPTZ, PRIMARY KEY (key_fp, nonce_fp). The PRIMARY KEY is
-- the atomic arbiter: the first INSERT of a pair wins at every daemon over this
-- store, any later one is a replay. It is the only index. Rows are never
-- pruned: the replay window is the signing-key lifetime, because the signed
-- nonce carries no time (see #9234). Ladder-owned by `migrate_v103`
-- (migrations/postgres/0059_v103_federation_nonce_claims.sql); this bootstrap
-- copy is the same idempotent CREATE TABLE IF NOT EXISTS.
CREATE TABLE IF NOT EXISTS federation_nonce_claims (
    key_fp      BYTEA       NOT NULL,
    nonce_fp    BYTEA       NOT NULL,
    accepted_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (key_fp, nonce_fp)
);

-- v96 (#3344, v1.0.0) — DURABLE EMBED SKIP LIST. Derived cache of rows that
-- cannot be embedded under the current key material (undecryptable envelope)
-- or that exceed the embed byte cap. Boot/backfill skip them without a
-- re-read / re-WARN; restoring the key changes the fingerprint and the
-- next scan retries (healing path). Mirrors
-- migrations/postgres/0053_v96_embed_skip.sql. A standalone table (not an
-- index on a ladder-added memories column), so bootstrap is safe.
CREATE TABLE IF NOT EXISTS embed_skip (
    memory_id        TEXT        NOT NULL PRIMARY KEY,
    agent_id         TEXT        NOT NULL DEFAULT '',
    key_fingerprint  TEXT        NOT NULL,
    reason           TEXT        NOT NULL,
    created_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT embed_skip_reason_ck CHECK (reason IN ('undecryptable', 'oversize'))
);
CREATE INDEX IF NOT EXISTS idx_embed_skip_fp
    ON embed_skip(key_fingerprint);

-- v110 (#10837, v1.1.0) — agent-action governance_rules table with `pinned`
-- column for PostgreSQL parity with SQLite. Existing databases receive this
-- via `migrations/postgres/0066_v110_continuity_core.sql`.
CREATE TABLE IF NOT EXISTS governance_rules (
    id           TEXT PRIMARY KEY,
    kind         TEXT NOT NULL,
    matcher      TEXT NOT NULL,
    severity     TEXT NOT NULL CHECK (severity IN ('refuse', 'warn', 'log', 'escalate')),
    reason       TEXT NOT NULL,
    namespace    TEXT NOT NULL DEFAULT '*',
    created_by   TEXT NOT NULL,
    created_at   BIGINT NOT NULL,
    enabled      BOOLEAN NOT NULL DEFAULT FALSE,
    signature    BYTEA,
    attest_level TEXT NOT NULL DEFAULT 'unsigned',
    pinned       BOOLEAN NOT NULL DEFAULT FALSE
);
-- Note (guardrail-D RULE (f)): `idx_governance_rules_pinned` is created ONLY in
-- `migrations/postgres/0066_v110_continuity_core.sql` (after `ALTER TABLE ...
-- ADD COLUMN IF NOT EXISTS pinned`) so legacy PG DBs with an older
-- `governance_rules` table never hit a bootstrap forward-reference error.

-- #3493 — the function + memories trigger are ladder-owned at v96. Bootstrap
-- runs before the ladder on every connect, including against pre-v96 table
-- shapes. Replaying the trigger here either takes an ACCESS EXCLUSIVE lock
-- (`DROP TRIGGER`) before the bounded blocking-DDL arm can emit its canonical
-- refusal, or names columns an older table does not have. Fresh databases still
-- install the pair through migrations/postgres/0053_v96_embed_skip.sql.
