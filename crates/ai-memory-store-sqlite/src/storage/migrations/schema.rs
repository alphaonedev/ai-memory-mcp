// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Bootstrap SQLite DDL (`SCHEMA`) replayed on fresh database open.

pub const SCHEMA: &str = r"
CREATE TABLE IF NOT EXISTS memories (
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
    metadata         TEXT NOT NULL DEFAULT '{}',
    -- v0.7.0 Task 1/8 (recursive learning, schema v29) — depth in the
    -- substrate-native reflection recursion tree. `0` for caller-minted
    -- memories (and any pre-v0.7.0 row); positive for synthesised
    -- reflections. Mirrors `models::Memory::reflection_depth`.
    reflection_depth INTEGER NOT NULL DEFAULT 0,
    -- v0.7.0 L1-1 (typed MemoryKind, schema v30) — first-class kind
    -- discriminator. `observation` for all caller-minted memories (and
    -- any pre-v30 row); `reflection` for memories minted by
    -- `memory_reflect` or the curator reflection pass.
    -- Mirrors `models::MemoryKind`.
    memory_kind TEXT NOT NULL DEFAULT 'observation',
    -- v0.7.0 WT-1-A (schema v36) — substrate-level atomisation foundation.
    -- `atomised_into` is NULL on legacy rows; positive integer on rows
    -- that have been split into atomic peers (WT-1-B atomisation pass).
    -- `atom_of` is NULL on non-atom rows; on atom rows it FK-points back
    -- to the parent memory. Pure additive — no existing semantics
    -- changes.
    atomised_into INTEGER,
    atom_of       TEXT REFERENCES memories(id),
    -- v0.7.0 QW-2 (schema v37) — Persona-as-artifact substrate primitive.
    -- `entity_id` is NULL on non-Persona rows; on Persona rows it carries
    -- the canonicalised entity descriptor the persona is about (e.g.
    -- `user:fate`). `persona_version` is NULL on non-Persona rows; on
    -- Persona rows it carries the monotonic per-(entity_id, namespace)
    -- generation counter. Pure additive — non-Persona rows keep NULL
    -- payloads with no backfill.
    entity_id       TEXT,
    persona_version INTEGER,
    -- v0.7.0 Form 4 (schema v38) — fact-provenance closeout. Citations
    -- is a JSON-encoded array of `Citation` objects ({uri, accessed_at,
    -- hash?, span?}) carrying first-class provenance pointers per
    -- memory; legacy rows default to '[]'. `source_uri` is a first-class
    -- URI-form pointer to the cited source body (distinct from the
    -- existing `source` role-label column); valid schemes are `uri:`
    -- (HTTP URL), `doc:` (substrate doc id), `file:` (filesystem path).
    -- `source_span` is a JSON-encoded `{start, end}` byte-range into
    -- the parent source body, populated by the WT-1-B atomisation
    -- writer for each atom (atom-grain span fact-provenance). All
    -- three columns are additive on legacy rows. See migration
    -- `0032_v07_form4_provenance.sql` for the supporting index.
    citations       TEXT NOT NULL DEFAULT '[]',
    source_uri      TEXT,
    source_span     TEXT,
    -- v0.7.0 Form 5 (schema v39, issue #758) — auto-confidence + shadow-mode +
    -- calibration tooling closeout. `confidence_source` is a typed
    -- discriminator naming the provenance of the `confidence` column value
    -- (caller_provided | auto_derived | calibrated | decayed); legacy rows
    -- default to 'caller_provided' via the SQL DEFAULT clause.
    -- `confidence_signals` is a JSON snapshot of the ConfidenceSignals
    -- struct emitted when the value was computed (NULL on legacy rows).
    -- `confidence_decayed_at` is an RFC3339 timestamp of the last decay
    -- computation (NULL on legacy rows and rows never touched by decay).
    confidence_source     TEXT NOT NULL DEFAULT 'caller_provided',
    confidence_signals    TEXT,
    confidence_decayed_at TEXT,
    -- v0.7.0 polish PERF-8 (schema v42, issue #781) — auto-persona
    -- indexed entity-id column. Carries the canonical entity descriptor
    -- a memory MENTIONS (extracted at write time from
    -- `metadata.entity_id` or a `[entity:X]` title marker) so the
    -- auto-persona matcher resolves with
    -- `WHERE memory_kind = 'reflection' AND mentioned_entity_id = ?
    -- AND namespace = ?` via the `idx_memories_mentioned_entity`
    -- partial index instead of the previous full-table `content LIKE
    -- '%X%'` scan. Deliberately distinct from the QW-2 `entity_id`
    -- column above (which is reserved for Persona-row attribution):
    -- PERF-8 reads the OPPOSITE direction (the entity an observation
    -- / reflection mentions). Legacy rows default to NULL; the
    -- migration ladder backfills from metadata+title at v42 apply
    -- time.
    mentioned_entity_id   TEXT,
    -- v0.7.0 (issue #228, schema v44) — E2E memory content encryption
    -- at rest. When non-NULL, this BLOB carries the
    -- `src/encryption::Envelope::to_bytes()` payload (X25519 ephemeral
    -- pubkey + ChaCha20-Poly1305 nonce + AEAD-sealed ciphertext) for
    -- the memory's plaintext `content`. The `content` column then
    -- carries a placeholder marker rather than plaintext. NULL on
    -- every legacy row and on every row written under the default
    -- (encryption disabled) configuration. Gated on
    -- `[encryption].at_rest = true` or
    -- `AI_MEMORY_ENCRYPT_AT_REST=1`.
    encrypted_envelope    BLOB,
    -- v0.7.0 Provenance Gap 1 (issue #884, schema v45) — optimistic-
    -- concurrency counter. Every mutation through `storage::update`
    -- bumps `version`. MCP `memory_update` accepts
    -- `expected_version: Option<i64>` and HTTP `PUT /memories/:id`
    -- honors `If-Match: <version>`; both surfaces return a typed
    -- CONFLICT envelope when the stored value has drifted from the
    -- caller's expected. Legacy rows land at `version = 1` via the
    -- SQL DEFAULT clause; subsequent updates bump monotonically.
    version               BIGINT NOT NULL DEFAULT 1,
    -- v0.8.0 Pillar 2 (#1709, schema v64) — typed-cognition lifecycle
    -- state. `open` for every legacy row (SQL DEFAULT) and every fresh
    -- store that omits the field. Transitions
    -- (open → active → blocked/done/abandoned) are enforced at the
    -- write boundary by `models::LifecycleState::can_transition_to`,
    -- not a SQL CHECK, so a future state needs no migration. Mirrors
    -- `models::Memory::lifecycle_state`.
    lifecycle_state       TEXT NOT NULL DEFAULT 'open',
    -- v0.9.0 G8 (#1825, schema v74) — additive content-addressed BLAKE3
    -- content-id for a memory's GENESIS identity. `cid` is the
    -- `b3:<hex>` address minted from `agent_id + namespace +
    -- screen(title) + memory_kind + created_at + SHA256(screen(content))`
    -- and sits ALONGSIDE the UUID `id` (which stays the PK / every FK /
    -- the federation LWW tiebreak). `cid_genesis` carries the canonical
    -- pre-image bytes so the verify path recomputes the address without
    -- re-reading plaintext; it is NULLed on erasure (RecordKind::Forget)
    -- while `cid` is retained. NULL on legacy rows the v74 backfill
    -- couldn't stamp. Mirrors `models::Memory::cid`.
    cid                   TEXT,
    cid_genesis           BLOB,
    -- v1.0.0 (#1945, spec §4, schema v79) — epistemic-typing provenance:
    -- HOW the `memory_kind` was assigned. Closed vocab {declared,
    -- channel_derived, regex, llm}; UNSIGNED metadata (NOT part of the
    -- SignableWrite v2 envelope). NULL on legacy rows the v79 arm couldn't
    -- stamp; also carried by migrate v79 for upgrading DBs. Mirrors
    -- `models::KindProvenance`.
    kind_provenance       TEXT,
    -- v1.0.0 (#1834, schema v79) — claim-bitemporal validity window: the
    -- interval over which the recorded claim is asserted to hold (RFC3339
    -- TEXT, mirroring the memory_links temporal columns). Distinct from
    -- `created_at` (when the row was written) — these bound when the
    -- CLAIM is valid in the world. Additive nullable; NULL = unbounded.
    valid_from            TEXT,
    valid_until           TEXT,
    -- v1.1.0 (#10838, schema v110) — first-class AuthorityOrigin provenance.
    authority_origin      TEXT NOT NULL DEFAULT 'agent_inference',
    -- v1.1.0 (#10835, schema v110) — first-class per-record falsifiers JSON array.
    falsifiers            TEXT NOT NULL DEFAULT '[]',
    -- v1.1.0 (#10817, schema v113) — denormalised parked-note review timestamp
    -- (populated directly by Rust SQLite write paths, never via AFTER triggers).
    review_due_at         TEXT
);

CREATE INDEX IF NOT EXISTS idx_memories_tier ON memories(tier);
-- #1861 (v0.9.0 pre-GA) — the v74 `idx_memories_cid` content-id lookup
-- index is DELIBERATELY NOT created inline here: `open()` replays this
-- bootstrap SCHEMA against LEGACY databases too (BEFORE the migration
-- ladder), where a pre-v74 `memories` table exists WITHOUT the `cid`
-- column — an inline index on the missing column would crash every
-- legacy open (the exact hazard class the v75
-- `idx_memory_links_target_cid` landing proved empirically; see the
-- memory_links comment below). The v74 ladder arm owns the index on
-- both the fresh-install and the upgrade path.
CREATE INDEX IF NOT EXISTS idx_memories_namespace ON memories(namespace);
CREATE INDEX IF NOT EXISTS idx_memories_priority ON memories(priority DESC);
CREATE INDEX IF NOT EXISTS idx_memories_expires ON memories(expires_at);
-- #1476 — federation-catchup range scan for `memories_updated_since`
-- (`WHERE updated_at > ?1 ORDER BY updated_at ASC LIMIT`). Also added by
-- migration v55 (file 0046) for upgrading DBs; carried inline here so a
-- fresh bootstrap that applies SCHEMA has it even before the ladder runs.
CREATE INDEX IF NOT EXISTS idx_memories_updated_at ON memories(updated_at);
-- #1579 (A2) — composite list-ordering indexes for the sargable
-- `storage::list` shapes (`ORDER BY priority DESC, updated_at DESC
-- LIMIT ? OFFSET ?`, optionally namespace-filtered). Also added by
-- migration v56 (file 0047) for upgrading DBs; carried inline here so
-- a fresh bootstrap that applies SCHEMA has them even before the
-- ladder runs. The archived_memories sibling index from the same
-- migration is NOT inline because that table is created by the v4
-- ladder arm, not this bootstrap.
CREATE INDEX IF NOT EXISTS idx_memories_list_order ON memories(priority DESC, updated_at DESC);
CREATE INDEX IF NOT EXISTS idx_memories_ns_list_order ON memories(namespace, priority DESC, updated_at DESC);
-- v100 (#3690): the SHIPPED index is PARTIAL (`WHERE lifecycle_state <>
-- 'tombstoned'`, `models::TITLE_SLOT_INDEX_PREDICATE`) so a consolidation
-- tombstone gives its slot up. It is rebuilt by the v100 LADDER arm, not here:
-- `lifecycle_state` is a ladder-added column (v64), and a bootstrap index
-- that references it would crash the open of a pre-v64 database (guardrail-D
-- rule (f), the #2424 class). This full form is what a fresh database gets
-- until the ladder — which runs on every open, fresh ones included — rebuilds
-- it under the same name before any write.
CREATE UNIQUE INDEX IF NOT EXISTS idx_memories_title_ns ON memories(title, namespace);
-- Partial indexes referencing v36+ columns (`atom_of`, `atomised_into`,
-- `source_uri`, `confidence_source`, `mentioned_entity_id`) and the v41
-- compound shadow-observations index are NOT in this bootstrap SCHEMA
-- (issue #797). They live exclusively in their migration .sql files
-- (`migrations/sqlite/0030_v07_atomisation.sql`,
-- `0032_v07_form4_provenance.sql`,
-- `0033_v07_form5_confidence_calibration.sql`,
-- `0035_v07_shadow_retention.sql`,
-- `0036_v07_auto_persona_entity_id.sql`) and run from the matching
-- `if version < N` arms of `migrate()` AFTER the ALTER TABLE that adds
-- the column.
--
-- `db::open` applies SCHEMA before `migrate`, so any `CREATE INDEX` here
-- that references a v36+ column crashes on a legacy DB whose pre-v36
-- `memories` row leaves the `CREATE TABLE IF NOT EXISTS` as a no-op
-- (the new columns never land). The maintainers caught this for the v37
-- `entity_id` index from the start; v36/v38/v39/v41/v42 were brought
-- under the same discipline in #797.
--
-- Fresh installs are unaffected: the `CREATE TABLE` above lands every
-- v42-era column, then every `if version < N` arm runs its .sql file
-- (idempotent `CREATE INDEX IF NOT EXISTS`) to attach the partial
-- indexes.
CREATE TABLE IF NOT EXISTS confidence_shadow_observations (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    memory_id TEXT NOT NULL,
    namespace TEXT NOT NULL,
    source TEXT NOT NULL DEFAULT 'unknown',
    caller_confidence REAL NOT NULL,
    derived_confidence REAL NOT NULL,
    signals TEXT NOT NULL,
    recall_outcome TEXT,
    observed_at TEXT NOT NULL,
    FOREIGN KEY(memory_id) REFERENCES memories(id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_shadow_obs_namespace
    ON confidence_shadow_observations(namespace);
CREATE INDEX IF NOT EXISTS idx_shadow_obs_observed_at
    ON confidence_shadow_observations(observed_at);
CREATE INDEX IF NOT EXISTS idx_shadow_obs_memory
    ON confidence_shadow_observations(memory_id);
-- `idx_shadow_obs_namespace_source_observed` references the v41
-- `confidence_shadow_observations.source` column and lives in
-- `migrations/sqlite/0035_v07_shadow_retention.sql` (see comment above).

CREATE TABLE IF NOT EXISTS memory_links (
    source_id    TEXT NOT NULL REFERENCES memories(id) ON DELETE CASCADE,
    target_id    TEXT NOT NULL REFERENCES memories(id) ON DELETE CASCADE,
    relation     TEXT NOT NULL DEFAULT 'related_to',
    created_at   TEXT NOT NULL,
    -- v15 temporal trio (added historically via ALTER); included in the
    -- bootstrap SCHEMA so test fixtures that stamp `version >= v15`
    -- match real-DB shape post-migration ladder.
    valid_from   TEXT,
    valid_until  TEXT,
    observed_by  TEXT,
    -- v17-era signature column (Ed25519 attestation, added historically
    -- via ALTER).
    signature    BLOB,
    -- v23 attest_level column (added historically via ALTER).
    attest_level TEXT,
    -- v0.9.0 G13-mem (#1859, schema v75) — lineage-DAG content-id mirror.
    -- `source_cid` / `target_cid` carry the `b3:<hex>` content-address
    -- (schema v74 `memories.cid`) of each endpoint AT LINK-CREATION TIME so
    -- a lineage traversal resolves stable node identity even after a source
    -- is tombstoned. NULL when the endpoint has no cid (legacy rows); the
    -- query layer LEFT JOINs `memories.cid` as a fallback. Also added by
    -- migration v75 (file 0059) for upgrading DBs; carried inline here so a
    -- fresh bootstrap that applies SCHEMA has them even before the ladder
    -- runs. COND 8 (#1859): any FUTURE full-table CHECK rebuild of
    -- `memory_links` (the 0027/0053-style
    -- `CREATE TABLE memory_links_new ... INSERT ... SELECT` dance) MUST add
    -- `source_cid` + `target_cid` to its explicit INSERT + SELECT column
    -- lists, or the rebuild silently drops the lineage cids.
    source_cid   TEXT,
    target_cid   TEXT,
    PRIMARY KEY (source_id, target_id, relation),
    -- v33 (v0.7.0 v0.7.1-fold) — SQL-side CHECK constraint promoting the
    -- v23 RAISE-trigger validation to a column-level invariant. Closed
    -- taxonomy mirrors `crate::validate::VALID_RELATIONS`. v36 (WT-1-A)
    -- extended the closed set with `derives_from` for atomisation
    -- provenance edges (atom -> parent). v63 (v0.8.0 Pillar-2 typed
    -- cognition, #1709) extended it with `decomposes_into` / `depends_on`
    -- / `advances` for the Goal/Plan/Step wiring relations.
    CHECK (relation IN ('related_to', 'supersedes', 'contradicts', 'derived_from', 'reflects_on', 'derives_from', 'decomposes_into', 'depends_on', 'advances'))
);
-- v0.9.0 G13-mem (#1859, schema v75) — `idx_memory_links_target_cid` is
-- DELIBERATELY NOT created inline here: `open()` replays this bootstrap
-- SCHEMA against LEGACY databases too (BEFORE the migration ladder), where
-- `memory_links` pre-exists WITHOUT the v75 cid columns — an inline index
-- on the missing column would crash every legacy open. The v75 ladder arm
-- owns the index on both the fresh and the upgrade path.

-- v70 (#1771) — edge-preservation snapshot table. Mirrors memory_links
-- columns but carries NO `REFERENCES memories(id)` FK (it is an archive
-- table, like archived_memories itself) plus an `archived_at` stamp. The
-- explicit/recovery-expected delete paths snapshot a memory's edges here
-- BEFORE the cascade DELETE so restore can re-insert them. Also created by
-- migration v70 for upgrading DBs; carried inline here so a fresh bootstrap
-- that applies SCHEMA has it even before the ladder runs.
CREATE TABLE IF NOT EXISTS archived_memory_links (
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
    -- v91 (#3250) — lineage-DAG cid pins carried through archive→restore.
    source_cid   TEXT,
    target_cid   TEXT,
    PRIMARY KEY (source_id, target_id, relation)
);
CREATE INDEX IF NOT EXISTS idx_archived_memory_links_source
    ON archived_memory_links(source_id);
CREATE INDEX IF NOT EXISTS idx_archived_memory_links_target
    ON archived_memory_links(target_id);

-- v71 (#1821 / W2.3 / gap G30) — signed FORGET-tombstone table. A forget
-- emits an owner-signed tombstone; the federation receive funnel checks it
-- before accepting an inbound write so a forgotten row cannot be resurrected
-- via LWW. Identity + time + signature ONLY (no content fingerprint — that
-- would re-leak the erased row). Created by migration v71 for upgrading DBs;
-- inline here so a fresh bootstrap has it.
CREATE TABLE IF NOT EXISTS forget_tombstones (
    memory_id    TEXT PRIMARY KEY,
    namespace    TEXT NOT NULL,
    forgotten_at TEXT NOT NULL,
    agent_id     TEXT,
    signature    BLOB
);
CREATE INDEX IF NOT EXISTS idx_forget_tombstones_namespace
    ON forget_tombstones(namespace);

-- v72 (#1823, v0.9.0 G6) — append-only spine: the signed identity-only
-- `memory_revisions` revision ledger. One signed leaf per supersede /
-- tombstone / forget / archive / expire / evict / consolidate
-- transition. IDENTITY-ONLY, NEVER content (a content fingerprint would
-- re-leak an erased row). `prev_hash` + `sequence` mirror `signed_events`
-- so the ledger is a verifiable hash chain. Created by migration v72 for
-- upgrading DBs; inline here so a fresh bootstrap has it.
CREATE TABLE IF NOT EXISTS memory_revisions (
    id            TEXT PRIMARY KEY,
    memory_id     TEXT NOT NULL,
    kind          TEXT NOT NULL CHECK (kind IN (
                      'SUPERSEDE', 'TOMBSTONE', 'FORGET', 'ARCHIVE',
                      'EXPIRE', 'EVICT', 'CONSOLIDATE'
                  )),
    prior_version INTEGER,
    namespace     TEXT NOT NULL,
    agent_id      TEXT,
    created_at    TEXT NOT NULL,
    signature     BLOB,
    prev_hash     BLOB NOT NULL,
    sequence      INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_memory_revisions_memory_id
    ON memory_revisions(memory_id);
CREATE UNIQUE INDEX IF NOT EXISTS idx_memory_revisions_sequence
    ON memory_revisions(sequence);

-- v1.0.0 #3419 (schema v95) — the attested-write replay ledger. One row per
-- caller-presented Ed25519 write envelope this node has already accepted;
-- `fingerprint` (SHA-256 over the length-prefixed
-- `(agent_id, created_at, signature)` triple) is the PRIMARY KEY, so the
-- admit-once decision IS the uniqueness constraint. `seen_at` is unix epoch
-- SECONDS so the bounded-retention prune is a numeric comparison that no
-- timestamp rendering can confuse. Created by migration v95 for upgrading
-- DBs; inline here so a fresh bootstrap has it. The index IS inline (the
-- `memory_revisions` precedent): the #1861 / v75 bootstrap-inline-index
-- lesson is about indexing a column the LADDER adds — this index covers a
-- column of a table the same bootstrap batch creates, so a legacy open
-- cannot race it.
CREATE TABLE IF NOT EXISTS attested_write_ledger (
    fingerprint BLOB    NOT NULL PRIMARY KEY,
    agent_id    TEXT    NOT NULL,
    created_at  TEXT    NOT NULL,
    seen_at     INTEGER NOT NULL
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS idx_attested_write_ledger_seen_at
    ON attested_write_ledger(seen_at);

-- v1.0.0 #3344 (schema v96) — durable embed skip list. Derived cache of
-- rows that cannot be embedded under the current key material
-- (undecryptable envelope) or that exceed the embed byte cap. Boot and
-- the live backfill worker skip them without a re-read / re-WARN;
-- restoring the key changes the fingerprint and the next scan retries.
-- Created by migration v96 for upgrading DBs; the TABLE + INDEX are
-- inline here so a fresh bootstrap has them (same bootstrap-batch
-- table). The memories-clearing TRIGGERS are deliberately NOT inline:
-- `memories_embed_skip_clear_on_embed` references `NEW.embedding`, and
-- `embedding` is a v3 ALTER (not a SCHEMA column). `open()` replays
-- this bootstrap against LEGACY / mid-ladder databases BEFORE the
-- ladder runs — installing that trigger here makes every later
-- ALTER TABLE / shadow-table rebuild fail with `error in trigger
-- memories_embed_skip_clear_on_embed: no such column: NEW.embedding`
-- (the #1861 / v75 bootstrap-inline-index lesson). The v96 arm owns
-- the triggers on both the fresh-install and the upgrade path.
CREATE TABLE IF NOT EXISTS embed_skip (
    memory_id        TEXT NOT NULL PRIMARY KEY,
    agent_id         TEXT NOT NULL DEFAULT '',
    key_fingerprint  TEXT NOT NULL,
    reason           TEXT NOT NULL,
    created_at       TEXT NOT NULL,
    CHECK (reason IN ('undecryptable', 'oversize'))
);
CREATE INDEX IF NOT EXISTS idx_embed_skip_fp
    ON embed_skip(key_fingerprint);

-- v0.9.0 G13 (#1828, schema v76) — identity-lineage succession chain.
-- One row per (agent_id, epoch); the composite PK is the DB-enforced
-- anti-equivocation defense (C5). Created by migration v76 for
-- upgrading DBs; inline here so a fresh bootstrap has it. No secondary
-- index (the PK covers the epoch-ordered read); indexes stay
-- ladder-owned per the v75 bootstrap-inline-index lesson.
-- v80 (#1949) widens the reason CHECK to include 'revocation' and adds
-- the two additive columns `custody_class` (NULL = legacy software-file)
-- + `suspected_compromise_from_seq` (revocation-only witness sequence).
-- v81 (#1831 G17) adds the two additive recovery-only columns
-- `guardian_set_id` (SHA-256 over the sorted enrolled recovery-guardian
-- pubkeys the quorum was minted against) + `recovery_threshold` (the
-- committed M-of-N threshold); both NULL on every non-recovery record.
CREATE TABLE IF NOT EXISTS agent_lineage (
    agent_id            TEXT    NOT NULL,
    epoch               INTEGER NOT NULL,
    reason              TEXT    NOT NULL
        CHECK (reason IN ('genesis', 'rotation', 'recovery', 'revocation')),
    predecessor_pubkey  TEXT    NOT NULL,
    successor_pubkey    TEXT    NOT NULL,
    recovery_pubkey     TEXT,
    not_before          TEXT    NOT NULL,
    prev_record_hash    BLOB    NOT NULL,
    signature           BLOB    NOT NULL,
    record_bytes        BLOB    NOT NULL,
    created_at          TEXT    NOT NULL,
    custody_class       TEXT,
    suspected_compromise_from_seq INTEGER,
    guardian_set_id     BLOB,
    recovery_threshold  INTEGER,
    suite_id            INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (agent_id, epoch)
);

-- v0.9.0 §25.3 S1 (#1870, schema v78) — model attestation substrate.
-- Append-only TOFU record of which model family produced a generation.
-- Created by migration v78 for upgrading DBs; inline here so a fresh
-- bootstrap carries it. `agent_id TEXT NOT NULL DEFAULT ''` (NOT
-- nullable) keeps the UNIQUE TOFU constraint backend-identical. The
-- `idx_model_attestations_family` index is LADDER-OWNED (the v78 arm),
-- NOT inline here — the #1861 / v75 bootstrap-inline-index lesson.
CREATE TABLE IF NOT EXISTS model_attestations (
    id            TEXT NOT NULL PRIMARY KEY,
    provider      TEXT NOT NULL,
    model_ref     TEXT NOT NULL,
    model_digest  TEXT,
    model_family  TEXT NOT NULL,
    attest_level  TEXT NOT NULL
        CHECK (attest_level IN ('loader_observed','operator_signed')),
    agent_id      TEXT NOT NULL DEFAULT '',
    signature     BLOB,
    created_at    TEXT NOT NULL,
    UNIQUE (provider, model_ref, model_family, agent_id)
);

-- v1.0.0 crypto-core stage 2 (#1942, spec §2.3, schema v79) — instance
-- sub-key certificate store. One row per principal-root-signed
-- `SubkeyCert` binding a per-instance sub-key (`instance_key_id` = the
-- sub-key's raw Ed25519 verifying-key bytes) to its principal, model
-- version, and validity window. `cert_bytes` keeps the exact canonical
-- signed CBOR (the audit copy — the `agent_lineage.record_bytes`
-- precedent); `signature` is the principal root's Ed25519 over those
-- bytes. `revoked` is the additive revocation flag (0 = live). The
-- principal-ROOT pubkey is deliberately NOT stored here: the enrolled
-- key is the sole trust authority (stage-3 verify fetches it from the
-- agent binding), so an unauthenticated column can never become a trust
-- input. Created by migration v79 for upgrading DBs; inline here so a
-- fresh bootstrap carries it. The `idx_agent_subkey_certs_instance`
-- lookup index is LADDER-OWNED (the v79 arm), NOT inline — the #1861 /
-- v75 bootstrap-inline-index lesson.
CREATE TABLE IF NOT EXISTS agent_subkey_certs (
    id                 TEXT NOT NULL PRIMARY KEY,
    principal          TEXT NOT NULL,
    instance_key_id    BLOB NOT NULL,
    model_version_ref  BLOB NOT NULL,
    not_before         TEXT NOT NULL,
    not_after          TEXT NOT NULL,
    signature          BLOB NOT NULL,
    cert_bytes         BLOB NOT NULL,
    revoked            INTEGER NOT NULL DEFAULT 0,
    created_at         TEXT NOT NULL
);

-- v97 (#3464, v1.0.0, security-high) — APPEND-ONLY AGENT PUBKEY HISTORY. One
-- row per (agent, dense 1-based key version); the composite PK is the
-- anti-equivocation constraint (a duplicate version is refused by the
-- DATABASE, the `agent_lineage` (agent_id, epoch) precedent). Rows are never
-- deleted and `pubkey_b64` is never rewritten — the sole mutation is stamping
-- `superseded_at` once on the row whose window is still open — so rebinding a
-- key no longer orphans the `agent_attested` rows the previous key signed.
-- Created by migration v97 for upgrading DBs; inline here so a fresh bootstrap
-- carries it. The `idx_agent_pubkey_history_agent_bound` lookup index is
-- LADDER-OWNED (the v97 arm), NOT inline — the #1861 / v75
-- bootstrap-inline-index lesson.
CREATE TABLE IF NOT EXISTS agent_pubkey_history (
    agent_id       TEXT    NOT NULL,
    version        INTEGER NOT NULL,
    suite_id       INTEGER NOT NULL DEFAULT 0 CHECK (suite_id >= 0),
    pubkey_b64     TEXT    NOT NULL,
    bind_authority TEXT    NOT NULL,
    proof_nonce    TEXT,
    bound_at       TEXT    NOT NULL,
    superseded_at  TEXT,
    revoked_at     TEXT,
    compromised_from TEXT,
    PRIMARY KEY (agent_id, version),
    CHECK (
        pubkey_b64 NOT GLOB '*[^A-Za-z0-9_-]*'
        AND (
            (suite_id = 0 AND length(pubkey_b64) = 43 AND substr(pubkey_b64, 43, 1) IN
                ('A', 'E', 'I', 'M', 'Q', 'U', 'Y', 'c', 'g', 'k', 'o', 's', 'w', '0', '4', '8'))
            OR (suite_id = 1 AND length(pubkey_b64) = 2603 AND substr(pubkey_b64, 2603, 1) IN
                ('A', 'E', 'I', 'M', 'Q', 'U', 'Y', 'c', 'g', 'k', 'o', 's', 'w', '0', '4', '8'))
            OR (suite_id = 2 AND length(pubkey_b64) = 2646 AND substr(pubkey_b64, 2646, 1) IN
                ('A', 'Q', 'g', 'w'))
            OR (suite_id > 2 AND length(pubkey_b64) BETWEEN 43 AND 8192)
        )
    )
);

-- v97 (#3464) — DURABLE proof-of-possession bind challenges. The challenge a
-- candidate key must sign before `bind_agent_pubkey` accepts it. Durable, not
-- in-process: the certified postgres tier supports SEVERAL DAEMONS ON ONE
-- SHARED STORE, so issue-on-A / bind-on-B is a supported shape, and the rows
-- must also survive a restart. Single use is the `consumed_at IS NULL`
-- predicate of the consuming UPDATE. Created by migration v97 for upgrading
-- DBs; inline here so a fresh bootstrap carries it. The
-- `idx_agent_pubkey_challenges_expires` reaping index is LADDER-OWNED (the v97
-- arm), NOT inline — the #1861 / v75 bootstrap-inline-index lesson.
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
    CHECK (
        pubkey_b64 NOT GLOB '*[^A-Za-z0-9_-]*'
        AND (
            (suite_id = 0 AND length(pubkey_b64) = 43 AND substr(pubkey_b64, 43, 1) IN
                ('A', 'E', 'I', 'M', 'Q', 'U', 'Y', 'c', 'g', 'k', 'o', 's', 'w', '0', '4', '8'))
            OR (suite_id = 1 AND length(pubkey_b64) = 2603 AND substr(pubkey_b64, 2603, 1) IN
                ('A', 'E', 'I', 'M', 'Q', 'U', 'Y', 'c', 'g', 'k', 'o', 's', 'w', '0', '4', '8'))
            OR (suite_id = 2 AND length(pubkey_b64) = 2646 AND substr(pubkey_b64, 2646, 1) IN
                ('A', 'Q', 'g', 'w'))
            OR (suite_id > 2 AND length(pubkey_b64) BETWEEN 43 AND 8192)
        )
    )
);

CREATE VIRTUAL TABLE IF NOT EXISTS memories_fts USING fts5(
    title,
    content,
    tags,
    content=memories,
    content_rowid=rowid
);

CREATE TRIGGER IF NOT EXISTS memories_ai AFTER INSERT ON memories BEGIN
    INSERT INTO memories_fts(rowid, title, content, tags)
    VALUES (new.rowid, new.title, new.content, new.tags);
END;

CREATE TRIGGER IF NOT EXISTS memories_ad AFTER DELETE ON memories BEGIN
    INSERT INTO memories_fts(memories_fts, rowid, title, content, tags)
    VALUES ('delete', old.rowid, old.title, old.content, old.tags);
END;

-- v0.7.0 R5.F5.2 (#1418) — column-scoped to (title, content, tags)
-- so the hot-path UPDATEs that touch `embedding` / `access_count` /
-- `last_accessed_at` / `confidence_decayed_at` / `version` skip the
-- FTS5 sync entirely. `apply_migrations` at the v53 arm performs the
-- swap (DROP + recreate) on legacy DBs that still carry the
-- un-scoped trigger from earlier `SCHEMA` boots.
CREATE TRIGGER IF NOT EXISTS memories_au
    AFTER UPDATE OF title, content, tags ON memories BEGIN
    INSERT INTO memories_fts(memories_fts, rowid, title, content, tags)
    VALUES ('delete', old.rowid, old.title, old.content, old.tags);
    INSERT INTO memories_fts(rowid, title, content, tags)
    VALUES (new.rowid, new.title, new.content, new.tags);
END;

-- v1.0.0 #2555 — the `version <= 100000` upper CHECK bounds the stamp so an
-- unconstrained fleet kill-switch write (`INSERT ... VALUES (2147483647)`) is
-- rejected at the boundary. The literal MUST equal `MAX_SCHEMA_VERSION`
-- (asserted by `schema_version_ceiling_ssot_2555`). It is UPPER-BOUND ONLY on
-- purpose: the low end (0 / negative / deleted) is #2564's read-time domain
-- (the ZEROED guard), and a `version >= 0` bound here would reject #2564's own
-- negative-stamp recovery fixtures. Existing databases are retrofitted by the
-- v92 forward migration (`MIGRATION_V92_SQLITE`), which rebuilds the table
-- when this CHECK is absent.
CREATE TABLE IF NOT EXISTS schema_version (
    version INTEGER NOT NULL CHECK (version <= 100000)
);

-- v1.0.0 (#3172) — durable high-water marks for the SCHEMA-masks-data-loss
-- gate. db::open replays this bootstrap SCHEMA on EVERY open, which silently
-- re-creates a DROPPED append-only relation (e.g. agent_lineage) EMPTY before
-- the ladder runs; the v80 rebuild then succeeds over zero rows and the whole
-- identity-lineage chain is lost with no skip logged. This side table records
-- the max row count ever observed for each such relation so
-- schema_integrity::enforce_lineage_watermarks can FAIL CLOSED on a regression
-- instead of stamping loss as success. It is a DERIVED integrity artifact
-- (regenerable purely by re-observation), never the durable truth, so
-- recording it can neither corrupt nor lose data. Shipped inline here (not a
-- ladder arm) precisely because the every-open replay is what must create it
-- on an upgrading database too. Postgres twin: src/store/postgres_schema.sql.
CREATE TABLE IF NOT EXISTS lineage_integrity_watermark (
    relation     TEXT    NOT NULL PRIMARY KEY,
    high_water   INTEGER NOT NULL,
    observed_at  TEXT    NOT NULL
);

-- v0.6.4-009 — capability-expansion audit log (NHI guardrails phase 1).
-- Mirrors migrations/sqlite/0014_v064_audit_log.sql so a fresh DB
-- bootstrap that bypasses the migration ladder still ends up with the
-- table present.
CREATE TABLE IF NOT EXISTS audit_log (
    id                 TEXT PRIMARY KEY,
    agent_id           TEXT,
    event_type         TEXT NOT NULL,
    requested_family   TEXT,
    granted            INTEGER NOT NULL,
    attestation_tier   TEXT,
    timestamp          TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_audit_log_agent_id
    ON audit_log (agent_id);
CREATE INDEX IF NOT EXISTS idx_audit_log_timestamp
    ON audit_log (timestamp);
CREATE INDEX IF NOT EXISTS idx_audit_log_event_type
    ON audit_log (event_type);

-- v40 (Cluster-C SEC-3, issue #767) — deferred-audit drainer DLQ.
-- Mirrors `migrations/sqlite/0034_v07_signed_events_dlq.sql` so a
-- fresh DB bootstrap that bypasses the migration ladder still ends
-- up with the table present. See the migration file for the design
-- rationale (bounded same-call retry followed by a DLQ attempt).
CREATE TABLE IF NOT EXISTS signed_events_dlq (
    dlq_id          INTEGER PRIMARY KEY AUTOINCREMENT,
    id              TEXT NOT NULL,
    agent_id        TEXT NOT NULL,
    event_type      TEXT NOT NULL,
    payload_hash    BLOB NOT NULL,
    signature       BLOB,
    attest_level    TEXT NOT NULL DEFAULT 'unsigned',
    timestamp       TEXT NOT NULL,
    failure_reason  TEXT NOT NULL,
    failed_at       TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_signed_events_dlq_failed_at
    ON signed_events_dlq(failed_at);
CREATE INDEX IF NOT EXISTS idx_signed_events_dlq_agent
    ON signed_events_dlq(agent_id);

-- v48 (Track D #933) — federation push DLQ. Mirrors
-- `migrations/sqlite/0041_v07_federation_push_dlq.sql` so a fresh DB
-- bootstrap that bypasses the migration ladder still ends up with the
-- table present. See the migration file for the full design
-- rationale (every per-peer fanout failure inside
-- `broadcast_store_quorum` lands a row; the replay worker re-attempts
-- `post_once` and stamps `replayed_at` on Ack).
CREATE TABLE IF NOT EXISTS federation_push_dlq (
    id             INTEGER PRIMARY KEY AUTOINCREMENT,
    memory_id      TEXT NOT NULL,
    peer_id        TEXT NOT NULL,
    payload_json   TEXT NOT NULL,
    attempt_count  INTEGER NOT NULL DEFAULT 1,
    last_error     TEXT NOT NULL,
    failed_at      TEXT NOT NULL,
    replayed_at    TEXT NULL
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
-- v83 (#2044, v1.0.0) — per-agent api-key principal binding (H1 IDOR + M1
-- admin spoof). sha256(token) → agent_id; the raw token is never stored.
CREATE TABLE IF NOT EXISTS agent_api_keys (
    token_sha256 TEXT PRIMARY KEY,
    agent_id     TEXT NOT NULL,
    bound_at     TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_agent_api_keys_agent ON agent_api_keys(agent_id);
";
