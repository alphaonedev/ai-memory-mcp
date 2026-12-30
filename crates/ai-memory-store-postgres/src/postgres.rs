// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Postgres + pgvector adapter for the Storage Abstraction Layer (v0.7).
//!
//! Gated behind the `sal-postgres` cargo feature, which layers on top of
//! the base `sal` feature. Default builds do not pull sqlx or pgvector.
//!
//! # Schema
//!
//! The adapter owns its schema (CREATE TABLE IF NOT EXISTS at init) —
//! no manual DBA step required. The embedding column is `vector(384)`
//! to match the default `MiniLmL6V2` model; adapters configured for
//! `NomicEmbedV15` need to drop the column and recreate with
//! `vector(768)` (tooling for that will land with the migration helper
//! in a follow-up).
//!
//! The full schema — parity with the SQLite backend including
//! memories, memory_links, archived_memories, namespace_meta,
//! pending_actions, sync_state, subscriptions — lives at
//! `src/store/postgres_schema.sql`.
//!
//! Key semantic choices at the SQL layer (matching SQLite):
//! - Upsert contract is `ON CONFLICT (title, namespace)`
//!   (UNIQUE INDEX `memories_title_ns_uidx`).
//! - `metadata.agent_id` is immutable across UPSERT and UPDATE via
//!   `jsonb_set` preserving the original agent_id when present.
//! - Tier never downgrades: UPSERT and UPDATE apply `tier_rank()`
//!   precedence so `Long → *` and `Mid → Short` are refused at the
//!   SQL layer.
//!
//! # Capabilities
//!
//! This adapter advertises `TRANSACTIONS | NATIVE_VECTOR | FULLTEXT |
//! DURABLE | STRONG_CONSISTENCY | ATOMIC_MULTI_WRITE`. It does **not**
//! currently advertise `TTL_NATIVE` — expiry sweeps still run
//! application-side to match `SqliteStore` semantics.
//!
//! # Testing
//!
//! Integration tests in `tests/sal_postgres.rs` run iff
//! `AI_MEMORY_TEST_POSTGRES_URL` is set (typically pointed at the
//! `docker compose -f packaging/docker-compose.postgres.yml up`
//! fixture). Unit tests in this module exercise only the SQL-builder
//! helpers that don't need a running Postgres.

mod coordination_create;
#[path = "postgres_hub.rs"]
mod hub;
// #4024 — federated transition identity recorded atomically with the CAS (own
// module: postgres.rs is at its qual_10 budget).
mod transition_identity_4024;
// #8487 notify sender idempotency key (own module: qual_10 budget)
mod api_key_bind_3535;
mod api_key_revoke_3529; // #3529 transactional api-key revoke (qual_10 budget)
mod federation_3075; // #3075 L-PGP federation sync/push subcollections (qual_10 budget)
mod notify_dedup;
mod parity_3064; // #3064 L-PGP postgres SAL parity (qual_10 budget) // #3535 transactional api-key bind (qual_10 budget)
// #8444 - durable Agent2Agent Task rows (own module: qual_10 budget).
mod a2a_tasks;
// #2804 (#2803) — native PostgreSQL HTTP skills plane (all 8 /api/v1/skill/* routes).
mod skills_http_2804;
// #10816 — atomic resolve (link + demote/archive + TTL touch in one tx).
mod resolve_atomic;
// #8907 - compare-and-set vector re-embed after content updates (qual_10 budget).
mod embed_cas;
pub mod embed_skip;
mod pubkey_history;
// #3527 — the single funnel that allocates a hash-chain `sequence` and
// appends the row claiming it, for BOTH postgres chains. Own module for the
// same qual_10 budget reason as `parity_3064` above, and because the
// read-then-insert allocation discipline is one idea that must not be
// re-derived per call site.
//
// v1.0.0 #3520 — DELIBERATELY independent of `tx_retry` below. #3527 absorbs
// its collision STRUCTURALLY (`ON CONFLICT (sequence)`) and re-derives the
// sequence from a fresh head read, which is what makes retrying a `23505`
// sound there; `tx_retry` retries only the two SQLSTATEs postgres guarantees
// it rolled the whole transaction back for, and must never grow a `23505`
// arm. The two funnels answer different questions and stay separate.
mod chain_append;
mod compaction_anchor;
mod legacy_cutoff_10074; // #10074 pg cutoff resolver + mint (qual_10 budget)
// v1.0.0 #3520 — the shared bounded-retry funnel for a transaction PostgreSQL
// aborted as a concurrency victim (40P01 / 40001). Own module for the same
// qual_10 budget reason as `parity_3064` above.
mod tx_retry;
// v1.0.0 #3520 — catalog pre-check that lets an already-migrated database
// take NO relation-level DDL lock on connect. Own module for the same
// qual_10 budget reason as `parity_3064` above.
mod bootstrap_ddl;
mod governance_chain_4477; // #4477 one chain builder, #4492 bind depth (qual_10 budget)
mod lineage_import_10402; // #10402 single-tx PG identity-lineage restore (qual_10 budget)
mod ns_standard_ancestor_4356; // #4356 bind gate (own module: qual_10 budget)
mod ns_standard_bind; // #4478 SET body, caller + federated gate (qual_10 budget)
// v1.0.0 #3614 — the lineage walk (recursive CTE + AGE Cypher + the backend
// dispatcher + the #3041 cycle check) and its two helpers. Own module for the
// same qual_10 budget reason as `parity_3064` above: a pure MOVE (rule l),
// taken when the #3614 quarantine predicate would otherwise have crossed the
// ceiling this file sat one line under.
mod import_10400;
mod lineage;
mod link_raise_attest_10410;
mod version_vector_10397;
// v1.0.0 #3756 — the pure Apache AGE `extversion` comparator (floor /
// canonical pins mirroring the SSOT) shared by `ai-memory doctor` and the
// `serve` boot WARN. Own module: pure, no sqlx, unit-tested without a cluster.
pub mod age_version;
// v1.0.0 #3674 — the ONE funnel a store DSN crosses on its way into sqlx:
// query parameters sqlx would log instead of honour are removed first.
pub mod dsn;
// v1.0.0 #4023 — the federation same-`id` merge body (`pg_merge_inbound`) with
// the in-transaction peer-scope re-check. Own module: postgres.rs is at its
// qual_10 budget. Read by the pg structural scanners through
// `tests/common/pg_sources.rs`.
mod merge_inbound_4023;
// v1.0.0 #4447 — the federation by-id lane write bodies (deletions / archives /
// restores / links) with the in-transaction peer-scope re-check. Own module:
// postgres.rs is at its qual_10 budget.
mod consolidate_archive_9018;
mod federation_by_id_4447; // #9018 archive-first consolidate source (qual_10 budget)
// #9147 — the receiver lifecycle merge barrier (own module: qual_10 budget).
mod merge_barrier_9147;
// #8542 — v109 pending_actions at-rest decision signature (own module: qual_10 budget).
mod continuity_core_v110;
pub mod cv_b2_b5_b6;
mod pending_decision_sig_8542;
// #10830 — ARCH-02/03/05 PG parity & offload helpers (own modules: qual_10 budget).
mod arch_parity;
mod offload_pg;
// #10830 (NHI-P1-4) — PostgreSQL SAL persona lookup, reflection loader & atomic persist.
mod persona_sal;
// #10040 / #10830 (S3-P0-4) — PostgreSQL row_attestations write-guard triggers,
// transactional signing funnel, and read-only completeness verifier.
#[cfg(test)]
mod native_backup_10830_tests;
pub mod row_attest_pg;
pub(crate) mod row_attest_pg_helpers;
#[cfg(test)]
mod row_attest_pg_tests;
// #10813 — v111 content-free A2A delivery event log with FORCE RLS.
mod a2a_delivery_events;
// v1.0.0 #3124 R4 — audited `reown` sweep (own module: qual_10 budget).
pub mod contradiction_10646;
mod corroboration;
mod governance_corrupt_4285;
mod lifecycle_tx_3152; // #3152 single-tx lifecycle transition (qual_10 budget)
mod lock_order_4329; // #4329/#4330 ascending-id row-lock step (qual_10 budget)
mod pending_approve_execute_4025; // #4025 commit-after-effect approval (qual_10 budget)
mod pending_replay_recheck_4419;
pub mod perf_10730_10732; // #10730/#10732/#10733 PG 19.0 recall/AGE/consolidate/governance perf
mod reown_3124;
mod swarm_rewind;
// #4199 A1 — the postgres forensic-sink outage recorder (qual_10 budget).
mod forensic_outage_4199;
// #4370 — the apply_remote_signal override + the shared signal INSERT.
mod signal_apply_4370;
// v1.0.0 #4209/#4210 — one ascending-id lock order for multi-row `memories` locks.
mod lock_order_4209;
// #7094 - a permanent statement failure maps to `StoreError::Backend` like sqlite.
mod permanent_err_7094;
// #7098 - the lease-lifecycle audit row, appended inside the lease transaction.
mod lease_audit_7098;
// #7095 - the link audit row, appended inside the link transaction.
mod link_audit_7095;
// #9945 — the archive purge funnel, typed bound (qual_10 budget).
mod archive_purge_9945;
// #10521 / H-7 — transactional PG re-seal with record-stop & row attestation.
pub mod reseal_ops;
// #9946 — full-row paged reader and idempotent writer for `archived_memories` migration.
mod archive_migrate_9946;
// #9466 — PostgreSQL `delete_link` owner-read gate helper (`qual_10` budget).
mod delete_link_owner_9466;
// v1.0.0 #10021 — PostgreSQL-native exact backup and restore (qual_10 budget).
mod native_backup;
// v1.0.0 #5035 — the lifetime schema-ahead write gate (qual_10 budget).
mod schema_live_5035;
// v1.0.0 #4029 — the admission-vs-erasure advisory-lock protocol that keeps a
// federation write from resurrecting an id a concurrent erasure tombstoned.
pub(crate) mod tombstone_serial_4029;
// v1.0.0 #4208 — the evidence-bound route-OUT dequarantine. Own module for the
// same qual_10 budget reason as `parity_3064` above.
mod dequarantine_verified_4208;
mod fold_accesses;
mod merge_version_4216;
mod version_repair_4371; // #10646 G-06 (#3930) per-distinct-reader fold + TTL cap (qual_10 budget)

#[cfg(test)]
mod age_graph_cov_tests;
#[cfg(test)]
mod delete_link_owner_9466_tests;
#[cfg(test)]
mod normalize_app_search_path_tests;

// Test module declarations live at EOF (the literal gate treats code after the
// first `#[cfg(test)]` as test code).
#[cfg(test)]
mod pgvector_preflight_tests_3264;
#[cfg(test)]
mod sal_tail_qual10_tests;

// Decomposed domain submodules (#10749 Phase 3B).
mod age_cypher;
mod age_graph;
mod archive;
mod audit_chain;
mod audit_verify;
mod batch;
mod connect;
mod connect_boot;
mod consolidate;
mod coordination_actions;
mod coordination_signals;
mod crud_mutations;
mod crud_queries;
mod crud_read;
mod embedding_dim;
mod entities_ops;
mod erasure;
mod federation_ops;
mod forget;
mod gc;
mod governance;
mod governance_ops;
mod governance_policy;
mod identity_ops;
mod kg_outbox;
mod kg_paths_invalidate;
mod kg_query;
mod kg_timeline;
mod lineage_ops;
mod links;
mod links_ops;
mod memory_store_impl;
mod migrations_dispatch;
mod migrations_sql;
mod migrations_v01_v26;
mod migrations_v100_v109;
mod migrations_v27_v42;
mod migrations_v43_v57;
mod migrations_v58_v74;
mod migrations_v75_v89;
mod migrations_v90_v99;
mod preflight;
mod quotas;
mod recall;
mod recall_corrections;
mod record_stop;
mod reflect;
mod reflect_audit;
mod row_mapping;
mod sql_consts;
mod store_write;
mod store_write_ops;
mod turns_recovery;
mod update;
mod update_archive;
mod update_ops;
mod write_locks;
mod write_seal;

#[cfg(test)]
mod tests_part1;
#[cfg(test)]
mod tests_part2;
#[cfg(test)]
mod tests_part3;
#[cfg(test)]
mod tests_part4;
#[cfg(test)]
mod tests_part5;
#[cfg(test)]
mod tests_part6;
#[cfg(test)]
mod tests_part7;
#[cfg(test)]
mod tests_support;

use ai_memory_core::models::ConfidenceSource;
use ai_memory_core::models::federation_store_dto::InboundTaintOp;
use ai_memory_core::models::memory::EFFECTIVE_CONFIDENCE_PG_SQL;
pub use governance_chain_4477::list_over_depth_chains_pg; // #4715 doctor census
pub use governance_corrupt_4285::list_corrupt_governance_standards_pg;
use version_vector_10397::{
    PgVersionVectorMode, local_derived_stamped_metadata, pg_local_stamped_for_upsert,
    preserve_source_stamped_metadata,
};

use ai_memory_core::models::field_names;
use ai_memory_core::models::write_clock::{WriteClock, WriteClockError};
use std::time::Duration;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use sqlx::{PgPool, Row};

use ai_memory_core::models::{AgentRegistration, Memory, MemoryLink, Tier};
pub use ai_memory_sal::embedding_dim_policy::EmbeddingDimIntent;
use ai_memory_sal::embedding_dim_policy::{
    AutoMigrateDecision, EmbeddingDimMismatch, ForceReembedOrder, decide_auto_migrate,
};
use ai_memory_sal::{
    ArchiveImportOutcome, CallerContext, Capabilities, CaptureTurnResult, CaptureTurnWrite, Filter,
    KgBackend, KgInvalidateRow, KgQueryRow, KgTimelineRow, MemoryStore,
    MemoryStoreArchivePortability, MemoryStoreCognition, MemoryStoreCoordination, MemoryStoreCore,
    MemoryStoreFederation, MemoryStoreGovernance, MemoryStoreIdentity, MemoryStoreIntrospectionKg,
    ReplayTranscriptEntry, StoreError, StoreResult, UpdatePatch, VerifyFilter, VerifyLinkReport,
    VerifyReport,
};

use ai_memory_security::quotas::{QuotaStatus, quota_defaults};

// v1.0.0 #3525 — the probe backoff constants and the ladder that walks them
// now live in `store::pg_migration_lock` (this module is at its QUAL-10 size
// ceiling, and the sequence needed to be pinnable as data by a unit test).
use ai_memory_sal::pg_migration_lock::migration_lock_probe_delay_ms;

/// Connection-pool sizing knobs. Defined in the `sal`-gated parent
/// module (`crate::store`) so the daemon's `build_store_handle` can
/// name the type in a `sal`-only build; re-exported here so existing
/// `crate::store::postgres::PoolConfig` references (tests, the connect
/// chain) keep resolving.
pub use ai_memory_sal::PoolConfig;

use pending_decision_sig_8542::pg_row_to_pending_action;

/// #2511 — the relation of the LAST edge on a decoded `relationships(p)`
/// payload, the Rust-side twin of the `last(r).relation` projection.
///
/// Prefers the `relation` PROPERTY (`project_link_into_age` writes it on
/// every MERGEd edge) and falls back to the edge LABEL, which the same
/// projection sets to the identical SAL relation value — so a
/// pre-#2377 edge that carries no property still reports its relation
/// rather than an empty string.
#[cfg(test)]
use kg_query::{
    KG_QUERY_DEFAULT_LIMIT_SAL, KG_QUERY_MAX_LIMIT_SAL, KG_QUERY_MAX_SUPPORTED_DEPTH,
    kg_query_row_cap, validate_depth,
};
#[cfg(test)]
use kg_timeline::{KG_TIMELINE_DEFAULT_LIMIT_SAL, KG_TIMELINE_MAX_LIMIT_SAL, clamp_timeline_limit};
#[cfg(test)]
use lineage::age_edge_is_lineage_relation;

// Internal re-exports so sibling submodules see all shared helpers via `super::`.
use age_cypher::*;
use age_graph::*;
use audit_chain::*;
use batch::*;
use consolidate::*;
use erasure::*;
use migrations_sql::*;
use preflight::*;
use quotas::*;
use recall::*;
use record_stop::*;
use row_mapping::*;
use sql_consts::*;
use update_archive::*;
use write_locks::*;
use write_seal::*;

// Public & crate-visible API surface preserved verbatim (#10749).
pub(crate) use age_cypher::age_stamp;
pub use age_graph::age_graph_registry_present_pool;
pub(crate) use age_graph::detect_kg_backend;
pub(crate) use audit_chain::PgSignedEventInsert;
pub(crate) use audit_chain::pg_append_signed_event_with_chain_in_tx;
pub(crate) use audit_chain::pg_commit_and_emit;
pub(crate) use audit_chain::to_store_err;
pub use crud_read::archive_stats_via_store;
pub use crud_read::kg_invalidate_via_store;
pub use crud_read::kg_query_via_store;
pub use crud_read::kg_timeline_via_store;
pub use crud_read::list_archived_via_store;
pub use crud_read::list_pending_actions_via_store;
pub use crud_read::taxonomy_namespaces_via_store;
pub(crate) use erasure::pg_purge_dlq_dedup_in_tx;
pub use preflight::DEFAULT_EMBEDDING_DIM;
pub use preflight::DEFAULT_LOCK_TIMEOUT_SECS;
pub use preflight::DEFAULT_STATEMENT_TIMEOUT_SECS;
pub(crate) use preflight::ListOrderIndexStatus;
pub use preflight::MSG_PGVECTOR_MAY_NEED_ADMIN_CREATE;
pub use preflight::PG_ERR_ALREADY_EXISTS;
pub use preflight::PG_STATEMENT_CACHE_CAPACITY;
pub use preflight::PGVECTOR_EXTENSION_NAME;
pub use preflight::PgvectorPreflight;
pub use preflight::PgvectorPreflightFacts;
pub use preflight::RECORD_STOP_REFRESH_TTL_MS;
pub use preflight::apply_default_statement_cache_capacity;
pub(crate) use preflight::classify_init_sql_error;
pub use preflight::probe_embedding_dim_corpus;
pub use preflight::render_database_for_operator;
pub use preflight::render_schema_sql;
pub use sql_consts::AGE_EXTENSION_NAME;
pub use sql_consts::CTX_CONNECT_POSTGRES_ADAPTER;
pub(crate) use sql_consts::READ_ATTEST_LEVEL;
pub(crate) use sql_consts::READ_CREATED_AT;
pub(crate) use sql_consts::READ_OBSERVED_BY;
pub(crate) use sql_consts::READ_RELATION;
pub(crate) use sql_consts::READ_SOURCE_ID;
pub(crate) use sql_consts::READ_TARGET_ID;
pub(crate) use sql_consts::READ_VALID_FROM;
pub(crate) use sql_consts::READ_VALID_UNTIL;
pub use sql_consts::SQL_CREATE_AGE_GRAPH;
pub use sql_consts::probe_extension_version;
pub use sql_consts::probe_pgvector_preflight;
pub(crate) use write_seal::UpsertSeal;

/// Tracing target for postgres-SAL events. Pre-#1562 these were
/// emitted as a FIELD (`target = `), which RUST_LOG target filtering
/// cannot match; now the real metadata target via `target:`.
const TRACE_TARGET: &str = "store::postgres";

/// v1.0.0 #3520 (TEST-ONLY) — serialises the bootstrap section of
/// [`PostgresStore::connect_with_dim`] across the lib-test binary.
///
/// The `store::postgres` lib tests share ONE database and run in parallel, so
/// before #3520 a test's `connect()` could replay the bundled DDL — including
/// ~70 `CREATE INDEX IF NOT EXISTS`, each taking a relation-level ShareLock —
/// while a peer test was mid-`size_gc`, and PostgreSQL resolved the resulting
/// lock cycle by aborting the DML side (`40P01`). That is what the #3519 gate
/// hit.
///
/// The structural half of the fix is the catalog pre-check
/// ([`bootstrap_ddl`]): after the FIRST connect against a given database, no
/// later connect emits any relation DDL at all, so there is nothing left to
/// interleave with. This guard closes the remaining window — the first
/// bootstrap itself — by making every other `connect()` WAIT rather than
/// return a store that could start issuing DML mid-DDL. It is `cfg(test)` so
/// production keeps its concurrent-boot behaviour verbatim (which #3519's
/// live 8-store regression test exercises, and which the advisory lock, not
/// this mutex, governs).
#[cfg(test)]
static PG_BOOTSTRAP_TEST_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// Tracing target for the postgres KG (Apache AGE) subsystem.
const TRACE_TARGET_KG: &str = "store::postgres::kg";

/// #2511 — dedicated tracing target for an AGE→CTE fallback whose cause
/// is a statement THIS ADAPTER built wrong, not an unreachable AGE
/// substrate. Separated from [`TRACE_TARGET_KG`] because the two need
/// different responses: a substrate outage pages the OPERATOR (restore
/// AGE), a rejected statement pages a DEVELOPER (the adapter has a
/// permanent bug and every AGE deployment is being served by the CTE
/// while `Capabilities.kg_backend` still reports `age`). Filter with
/// `RUST_LOG=store::postgres::kg::adapter_defect=warn`.
const TRACE_TARGET_KG_ADAPTER_DEFECT: &str = "store::postgres::kg::adapter_defect";

/// v1.0.0 #2585 — the EXACT column set [`PostgresStore::row_to_memory_with_policy`]
/// consumes, and the ONLY projection any `memories` read that maps into a
/// [`Memory`] may use. Postgres twin of the sqlite `COLS` list shipped by
/// #2384 (`crate::storage::memories_updated_since`) — same 31 names, same
/// rationale, so the two adapters project identically.
///
/// **31 columns = the 30 `Memory` struct fields plus `encrypted_envelope`**,
/// which is not a `Memory` field but IS the #2303 at-rest decrypt input the
/// mapper needs to turn a sealed row's `content` sentinel back into
/// plaintext. Dropping it would make every sealed row read as `""`.
///
/// # Why this exists (the defect it closes)
///
/// Every one of these reads was `SELECT *`, pulling all **43** columns and
/// discarding 12 of them. Two are large: `embedding` (a `vector(768)` =
/// 3,076 B/row, and the fleet has run 3072-dim models) and `tsv` (a
/// `GENERATED ALWAYS … STORED` tsvector averaging **489 B/row on the live
/// corpus — larger than `content`'s 391 B**). Measured row width on the
/// live tier: **4,479 → 953 B/row** with 768-dim embeddings present, and
/// **2,000 → 1,219 B/row** on a corpus with NO embeddings at all. The
/// `tsv` waste is why this is NOT the "latent, zero measured impact until
/// embeddings exist" defect #2585 filed: an isolated 30-row fetch measured
/// p50 4.18 → 2.85 ms embedded and 2.92 → 2.05 ms unembedded.
///
/// The recall SEMANTIC pool was the worst case and went unmentioned in the
/// issue: `SELECT *` there fetched the `embedding` column for `5 × limit`
/// rows that ALL have embeddings by construction, purely to throw them away
/// (it scores with the pgvector cosine-distance operator server-side and
/// returns only the resulting similarity).
///
/// # Scope — read ONLY, `memories` ONLY
///
/// **This is a READ-INTO-[`Memory`] projection over the `memories` table.**
/// It is NOT valid for:
///   * `archived_memories` reads — `load_archived_as_memory_pg` has its own
///     explicit list that DELIBERATELY omits `encrypted_envelope` (so a
///     rotated/absent key cannot fail-closed an otherwise-restorable row)
///     and remaps `COALESCE(original_tier, tier)`;
///   * any `INSERT … SELECT` into the archive — those carry
///     `embedding`/`embedding_dim`/`embedding_space`, and substituting this
///     list would silently destroy the vectors on every archive.
///
/// A computed alias (`fts_score`, `cosine_sim`, `content_len`, `rank`) is
/// APPENDED after this list at the call site; postgres resolves `WHERE` /
/// `ORDER BY` against any FROM-list column, so predicates on the columns
/// this list omits — the FTS match on `tsv`, the pgvector cosine distance on
/// `embedding`, the `embedding_space` provenance gate — keep working untouched.
///
/// (Those operators are named in prose rather than written literally on
/// purpose: `tests/embedding_space_provenance_2167.rs` pins the COUNT of
/// postgres cosine-query sites by splitting this file on `sqlx::query` and
/// counting blocks, so a literal cosine operator in a doc comment reads as a
/// fourth query site and trips the #2167 §3.4 gate.)
///
/// Drift is blocked mechanically by `tests/pg_projection_column_fidelity_2585.rs`.
/// #3404 — alias of the ONE canonical projection (`Memory::READ_COLUMNS`):
/// the sqlite row reads project the same 31 names, so neither backend can
/// fabricate `version` / `cid` / `confidence_source` from mapper defaults.
pub const MEMORY_READ_COLUMNS: &str = ai_memory_core::models::Memory::READ_COLUMNS;

static SQL_SELECT_MEMORY_ROW_BY_ID: std::sync::LazyLock<String> = std::sync::LazyLock::new(|| {
    format!("SELECT {MEMORY_READ_COLUMNS} FROM memories WHERE id = $1")
});
/// f1 goal4 FA (#3266) — the same-id federation merge's locked read: the row
/// lock is held to commit, so the merge is computed from the row it overwrites.
static SQL_SELECT_MEMORY_ROW_BY_ID_FOR_UPDATE: std::sync::LazyLock<String> =
    std::sync::LazyLock::new(|| format!("{} FOR UPDATE", *SQL_SELECT_MEMORY_ROW_BY_ID));
/// #9185 (L-F) — the derived-reflection write-time re-read: a SHARE lock held
/// to commit, so no UPDATE can narrow or move a source between the check and
/// the reflection INSERT (KEY SHARE alone does not block a non-key UPDATE).
static SQL_SELECT_MEMORY_ROW_BY_ID_FOR_SHARE: std::sync::LazyLock<String> =
    std::sync::LazyLock::new(|| format!("{} FOR SHARE", *SQL_SELECT_MEMORY_ROW_BY_ID));

/// The same-id federation merge's full-row UPDATE (`merge_inbound`). The
/// node-local metadata keys are overlaid from the row being updated by an
/// atomic jsonb merge (f1 goal4 FA/FB), never written back from a copy.
static SQL_MERGE_INBOUND_FULL_ROW_UPDATE: std::sync::LazyLock<String> =
    std::sync::LazyLock::new(|| {
        // APPEND-ONLY-SANCTIONED (#1823 G6) — routed at the use site in merge_inbound,
        // which emits a RecordKind::Supersede leaf in the same tx (pg_emit_revision_leaf_if_enabled).
        format!(
            "UPDATE memories SET
                tier = $2, namespace = $3, title = $4, content = $5, tags = $6,
                priority = $7, confidence = $8, source = $9, access_count = $10,
                created_at = $11, updated_at = $12, last_accessed_at = $13,
                expires_at = $14, metadata = {metadata}, reflection_depth = $16,
                memory_kind = $17, citations = $18, source_uri = $19,
                source_span = $20, confidence_source = $21, confidence_signals = $22,
                confidence_decayed_at = $23, entity_id = $24, persona_version = $25,
                version = $26, mentioned_entity_id = $27, lifecycle_state = $28,
                valid_from = $29, valid_until = $30,
                -- #2292 — the sealed envelope is written in lockstep with
                -- `content = $5` (both come from the already-resolved `merged`
                -- row); an encryption-off merge writes plaintext + NULL,
                -- clearing any stale ciphertext.
                encrypted_envelope = $31,
                -- #10830 (`STD1-P1-4`) — persist denormalized `kind_provenance`.
                kind_provenance = $32,
                -- v1.1.0 (#10838, #10835) — persist merged authority_origin + falsifiers.
                authority_origin = $33,
                falsifiers = $34,
                -- #8907 / #8948 — the merge changed the document: the old
                -- vector and its stamp go (sqlite twin
                -- `overwrite_full_row_by_id`).
                embedding = CASE WHEN title IS DISTINCT FROM $4 OR content IS DISTINCT FROM $5
                                      OR encrypted_envelope IS DISTINCT FROM $31
                                 THEN NULL ELSE embedding END,
                embedding_space = CASE WHEN title IS DISTINCT FROM $4 OR content IS DISTINCT FROM $5
                                            OR encrypted_envelope IS DISTINCT FROM $31
                                       THEN NULL ELSE embedding_space END
             WHERE id = $1",
            metadata = ai_memory_core::models::crdt_merge::pg_merge_inbound_node_local_overlay(
                "$15::jsonb",
                "$4",
                "$5",
                "$29",
                "$30",
            ),
        )
    });

/// Current schema version. Matches SQLite CURRENT_SCHEMA_VERSION (crate::storage::migrations::CURRENT_SCHEMA_VERSION).
/// Incremented on each migration step.
///
/// v15 — Temporal-validity columns on `memory_links` + `entity_aliases`.
/// v17 — `metadata.governance.inherit` backfill (mirrors SQLite v17).
/// v18 — Data-integrity hardening (`embedding_dim`, archive lossless,
///       endianness header backfill — SQLite v18 / Postgres
///       0011_v0631_data_integrity).
/// v19 — Webhook `event_types` JSON array on subscriptions + index.
/// v20 — `audit_log` table for capability-expansion observability.
/// v21 — `pending_actions.default_timeout_seconds` + `expired_at`
///       columns plus the (status, requested_at) sweep index.
/// v22 — `memory_transcripts` substrate (attested-cortex epic I1).
/// v23 — `memory_links.attest_level` for signed-link writes (H2).
/// v24 — `memory_transcript_links` join table (I2) + the F6 SAL KG
///       SQL surfaces (`kg_query_view` / `kg_timeline_view` /
///       `kg_find_paths()`).
/// v25 — `memory_transcripts.archived_at` for archive→prune lifecycle (I3).
/// v26 — `signed_events` append-only audit table (H5).
/// v27 — A2A correlation IDs + DLQ (`subscription_events`,
///       `subscription_dlq`) (K6).
/// v28 — `agent_quotas` per-agent rate + storage caps (K8).
/// v29 — In-place `vector(N)` conversion helper + parameterised
///       `embedding` column dim. Connect-time migration is a no-op
///       stamp pass; the actual `vector(384) → vector(768)` (or
///       similar) conversion only runs when the operator explicitly
///       invokes `ai-memory schema-init --embedding-dim <N>` with a
///       value that differs from the current column declaration. The
///       conversion is destructive on the embedding column (rows have
///       their `embedding` NULLed and the HNSW indexes dropped +
///       recreated) — re-embedding is required after the migration.
/// v30 — `memories_metadata_is_object` CHECK constraint (M15). The
///       `scope_idx` / `agent_id_idx` generated columns extract via
///       `->>` which silently returns NULL for non-object metadata
///       (array / scalar / NULL); the CHECK rejects malformed
///       metadata at the write boundary instead of degrading to
///       null-scope rows.
// v31 = v0.7.0 Task 1/8 (recursive learning) — `memories.reflection_depth`
//       INTEGER NOT NULL DEFAULT 0 column, mirroring SQLite schema v29.
//       `ADD COLUMN IF NOT EXISTS` keeps the migration idempotent on
//       Postgres 14+; the base schema in `postgres_schema.sql` carries
//       the column inline so fresh installs land it without the
//       migration step running.
// v32 = v0.7.0 v0.7.1-fold (#687/#688) — SQL-side CHECK constraint
//       on `memory_links.relation` (closed taxonomy:
//       related_to/supersedes/contradicts/derived_from/reflects_on).
//       Mirrors SQLite schema v33 (#687 + #688) but uses Postgres's
//       native `ALTER TABLE ADD CONSTRAINT` rather than the SQLite
//       full-table-rebuild dance. Idempotent via pg_constraint probe.
//       Fresh installs inherit the constraint inline from
//       `postgres_schema.sql`.
// v33 = v0.7.0 V-4 closeout (#698) — SQL-side cross-row hash chain
//       on `signed_events`. Adds `prev_hash BYTEA` + `sequence
//       BIGINT` columns plus a UNIQUE INDEX. Mirrors SQLite schema
//       v34. Per-row Ed25519 signatures remain as defense-in-depth;
//       the cross-row chain becomes the LOAD-BEARING tamper-evidence
//       property. Backfill runs application-side in `migrate_v33` so
//       both backends share the canonical-bytes encoding from
//       `signed_events::canonical_chain_bytes`.
// v34 = v0.7.0 QW-3 — context-offload substrate primitive. Adds the
//       `offloaded_blobs` table backing `src/offload/mod.rs`.
//       Mirrors SQLite schema v35. Pure idempotent CREATE TABLE IF
//       NOT EXISTS + CREATE INDEX IF NOT EXISTS — no application-
//       side backfill needed.
// v35 = v0.7.0 WT-1-A — substrate-level atomisation foundation.
//       Adds `memories.atomised_into INTEGER` + `memories.atom_of
//       TEXT REFERENCES memories(id)` columns plus extends the
//       `memory_links.relation` closed-taxonomy CHECK constraint
//       with `derives_from` for atomisation provenance edges
//       (atom -> parent). Mirrors SQLite schema v36. Postgres
//       supports `ADD COLUMN IF NOT EXISTS` so the migration is a
//       pure idempotent DDL batch; the constraint drop-add is gated
//       on a pg_constraint probe so re-running is a no-op. First
//       hard prereq for WT-1-B through WT-1-G.
// v36 = v0.7.0 QW-2 — Persona-as-artifact substrate primitive. Adds
//       `memories.entity_id TEXT NULL` + `memories.persona_version
//       INTEGER NULL` plus the partial index
//       `idx_personas_by_entity`. Mirrors SQLite schema v37. Pure
//       idempotent ADD COLUMN IF NOT EXISTS + CREATE INDEX IF NOT
//       EXISTS — no backfill needed (non-Persona rows keep NULL).
// v37 = v0.7.0 Form 4 — fact-provenance closeout (issue #757). Adds
//       `memories.citations TEXT NOT NULL DEFAULT '[]'`,
//       `memories.source_uri TEXT NULL`, and
//       `memories.source_span TEXT NULL` plus the
//       `idx_memories_source_uri` partial index covering the
//       `--source-uri-prefix` recall filter. Mirrors SQLite schema
//       v38. Pure additive ADD COLUMN IF NOT EXISTS + CREATE INDEX
//       IF NOT EXISTS — no backfill required (legacy rows default to
//       empty citations array and NULL URI/span).
// v38 = v0.7.0 Form 5 — auto-confidence + shadow-mode + calibration
//       tooling closeout (issue #758). Adds three columns on
//       `memories` (`confidence_source TEXT NOT NULL DEFAULT
//       'caller_provided'`, `confidence_signals TEXT NULL`,
//       `confidence_decayed_at TEXT NULL`) plus the
//       `confidence_shadow_observations` table backing the shadow-mode
//       telemetry pipeline. Mirrors SQLite schema v39. Pure additive
//       ADD COLUMN IF NOT EXISTS + CREATE TABLE IF NOT EXISTS — no
//       backfill required (every pre-Form-5 row stays at the
//       `caller_provided` baseline; the auto-derive engine is opt-in
//       via `AI_MEMORY_AUTO_CONFIDENCE=1`).
// v39 = v0.7.0 Cluster-C SEC-3 closeout (issue #767) — adds the
//       `signed_events_dlq` table backing the deferred-audit drainer's
//       dead-letter-queue path. Pure additive CREATE TABLE IF NOT
//       EXISTS + indexes — fully idempotent. Mirrors SQLite v40.
// v40 = v0.7.0 Cluster G — shadow-mode retention + denormalised
//       `source` column + compound `(namespace, source, observed_at)`
//       index supporting the calibration scan (issue #767, PERF-4 +
//       PERF-12). Mirrors SQLite schema v41. Postgres supports
//       `ADD COLUMN IF NOT EXISTS` so the ALTER + backfill UPDATE +
//       index live in one idempotent SQL batch
//       (`migrations/postgres/0022_v07_shadow_retention.sql`).
//       (Renumbered from v39 to v40 during rebase onto trunk: Cluster C
//       SEC-3 closeout #770 landed first and claimed v39 for the
//       `signed_events_dlq` table.)
// v41 = v0.7.0 polish PERF-8 (issue #781) — auto-persona indexed
//       entity-id column. Adds `memories.mentioned_entity_id TEXT` +
//       partial index `WHERE mentioned_entity_id IS NOT NULL`. Mirrors
//       SQLite schema v42. Postgres supports `ADD COLUMN IF NOT EXISTS`
//       so the ALTER + backfill + index live in one idempotent SQL
//       batch (`migrations/postgres/0023_v07_auto_persona_entity_id.sql`).
//       Schema parity only — the auto-persona executor is SQLite-only.
//       Column-name deliberately distinct from QW-2's `entity_id`
//       (Persona-row attribution); PERF-8 reads the OPPOSITE direction
//       (the entity an observation/reflection mentions).
// v42 = v0.7.0 Provenance Gap 1 (issue #884) — `memories.version
//       BIGINT NOT NULL DEFAULT 1` optimistic-concurrency counter.
//       Mirrors SQLite schema v45. Pure additive ADD COLUMN IF NOT
//       EXISTS — fully idempotent. The new
//       `PostgresStore::update_with_expected_version` bumps the
//       column atomically and refuses an update whose
//       expected_version has drifted via the typed
//       `VersionConflict` envelope.
// v43 = v0.7.0 Provenance Gap 2 (issue #885) — re-asserts
//       `memories.source_uri TEXT` + partial index
//       `idx_memories_source_uri` for upgrade paths that pre-date
//       the v37 Form-4 migration, then backfills the column from
//       `metadata.source_uri` and `citations[0].uri` for pre-Form-4
//       rows. Mirrors SQLite schema v46. Pure additive +
//       guarded UPDATE — fully idempotent.
// v44 = v0.7.0 Gap 3 (issue #886) — `recall_observations` ledger
//       table keyed by (recall_id, memory_id). Mirrors SQLite
//       schema v47. Pure additive CREATE TABLE IF NOT EXISTS +
//       three indexes — fully idempotent.
// v45 = v0.7.0 Provenance Gap 5 (issue #888) — append-and-archive
//       Gap-5 support indexes (`idx_archived_reason` +
//       `idx_memories_metadata_superseded`). No CHECK on
//       archive_reason to expand (free-form TEXT column). Pure
//       additive CREATE INDEX IF NOT EXISTS — fully idempotent.
// v46 = v0.7.0 issue #860 — defensive `ADD COLUMN IF NOT EXISTS` on
//       the four temporal-validity + attestation columns on
//       `memory_links` (valid_from, valid_until, observed_by,
//       attest_level). All four already ship inline in
//       postgres_schema.sql for greenfield; this migration covers
//       legacy upgrade paths. Pure additive — fully idempotent.
// v47 = v0.7.0 #902 — register the orphaned `memory_links` persona-
//       signing atomicity CHECK constraint via the SAL ladder.
// v48 = v0.7.0 Track D #933 — `federation_push_dlq` table backing the
//       quorum-broadcast fanout dead-letter queue (parity with SQLite
//       v48 / `migrations/sqlite/0041_v07_federation_push_dlq.sql`).
//       Pure additive CREATE TABLE IF NOT EXISTS + indexes — fully
//       idempotent.
//
// v49 = #1025 (CRITICAL, 2026-05-21) — archived_memories full v0.7.0
//       column carry. Adds 14 nullable columns to archived_memories
//       so archive→restore round-trips preserve Form-4 / Form-5 /
//       QW-2 / Gap-1 fields. Pure additive ALTER TABLE ADD COLUMN
//       IF NOT EXISTS — fully idempotent + replay-safe.
// v51 = #1255 (MED, 2026-05-25) — federation_nonce_cache persistence.
//       Postgres-backed daemons keep their nonce cache in the
//       sqlite ai-memory.db (the FederationNonceCache is a daemon-
//       process primitive distinct from the memory store). The
//       postgres ladder version-bumps to keep the SQLite/postgres
//       CURRENT_SCHEMA_VERSION pinned in lockstep — this migration
//       is a no-op DDL stub recording the version reach.
// v53 = R5.F5.2 (#1418, HIGH, 2026-05-30) — scope the `memories_au`
//       FTS5 sync trigger to (title, content, tags) on sqlite.
//       Postgres has no equivalent FTS5 trigger (the postgres
//       backend uses pgvector + tsvector primitives directly with
//       no AFTER-UPDATE sync trigger on the `memories` table), so
//       the postgres twin is a no-op DDL stub that only records
//       the schema-version reach — the SQLite/postgres
//       CURRENT_SCHEMA_VERSION stays pinned in lockstep so a
//       single logical schema number tracks both adapters.
// v55 = #1476 (perf, 2026-06-03) — sargable federation-catchup. The
//       `list_memories_updated_since` predicate is rewritten from the
//       non-sargable `($1 IS NULL OR updated_at > $1)` to a None/Some
//       split (`updated_at > $1`) so the planner gets a true Index Cond
//       range + early-stop under LIMIT. On postgres NO new index is
//       added: the bootstrap schema already ships
//       `memories_updated_at_idx ON memories (updated_at DESC)`, which a
//       bidirectional btree serves via Index Scan Backward — so the
//       postgres twin is a version-stamp only (v51 / v53 precedent). The
//       SQLite backend, which has no pre-existing updated_at index, adds
//       one at v55 (`migrations/sqlite/0046_v55_idx_memories_updated_at.sql`).
//       CURRENT_SCHEMA_VERSION stays pinned in lockstep.
// v56 = #1579 A2 + B6d (perf, 2026-06-10) — composite list / archive
//       ordering indexes on the SQLite side
//       (`migrations/sqlite/0047_v56_list_composite_indexes.sql`), paired
//       with the sargable `storage::list` rewrite so the sqlite planner
//       walks `(priority DESC, updated_at DESC)` in ORDER BY order with
//       early-stop under LIMIT instead of a full-table temp B-tree sort
//       (P1-measured 141 ms -> 0.06 ms at 100k rows). The #1579 A2
//       finding was measured against the sqlite adapter; the postgres
//       list path builds its own SQL against `memories_priority_idx` /
//       `memories_updated_at_idx` and is owned by the postgres
//       workstream — so the postgres twin is a version-stamp only
//       (v51 / v53 / v55 precedent). CURRENT_SCHEMA_VERSION stays
//       pinned in lockstep.
// v57 = #1579 B2 (perf, 2026-06-10) — stored generated tsvector column.
//       `tsv tsvector GENERATED ALWAYS AS (to_tsvector('english',
//       coalesce(title,'')||' '||coalesce(content,''))) STORED` +
//       `memories_tsv_gin` GIN index on the COLUMN; the recall /
//       search / contradiction query shapes read `tsv` for both the
//       `@@` match and `ts_rank`, eliminating the per-matched-row
//       tsvector recompute (~305 of 306 ms at 8k rows, P3 audit). The
//       legacy expression index `memories_content_fts` is dropped.
//       NOTE: the ADD COLUMN takes an ACCESS EXCLUSIVE table rewrite —
//       sub-second at fleet scale (~8k rows), plan a window for very
//       large deployments. SQLite twin is a version-stamp no-op (FTS5
//       already materialises the text in `memories_fts`); lockstep
//       pinned.
// v67 = #1720 A1 (v0.8.0 Workstream-A) — index `metadata.target_agent_id`
//       for the A2 owner-keyed `private` visibility clause
//       (`agent_id_idx = ?caller OR target_agent_id_idx = ?caller`).
//       STORED generated column `target_agent_id_idx TEXT GENERATED
//       ALWAYS AS (metadata ->> 'target_agent_id') STORED` +
//       `idx_memories_target_agent_id`, mirroring the `agent_id_idx`
//       precedent (postgres_schema.sql:93) with the key swapped. Postgres
//       has no VIRTUAL generated columns, so this is STORED where the
//       SQLite twin is VIRTUAL (the scope_idx / agent_id_idx convention);
//       both adapters carry the column + index. Pure additive ADD COLUMN
//       IF NOT EXISTS + CREATE INDEX IF NOT EXISTS — idempotent +
//       replay-safe. CURRENT_SCHEMA_VERSION stays pinned in lockstep.
// v70 = #1771 (v0.8.0, 5-agent vote 4d3ea1c5) — `archived_memory_links`
//       edge-preservation snapshot table. Mirrors `memory_links` columns
//       sans the `REFERENCES memories(id)` FK (archive table) + an
//       `archived_at` stamp. Created on both backends; the postgres
//       snapshot/restore wiring SHIPPED (#2318 doc fix — it was long
//       described here as "a tracked follow-up"): `forget` snapshots the
//       victims' links when archiving, `archive_by_ids` snapshots per id,
//       and `archive_restore` re-inserts every preserved edge whose both
//       endpoints exist (pinned by
//       `archive_restore_preserves_links_pg_1771`). Additive CREATE TABLE
//       IF NOT EXISTS (v59/v60/v69 precedent) — replay-safe.
//       CURRENT_SCHEMA_VERSION stays pinned in lockstep.
// v77 = #1869 (v0.9.0 P0-1 recall purity) — `folded` fold-state column
//       + partial unfolded index on `recall_observations`; backfill
//       `folded = TRUE` for pre-existing (sync-touched) rows, probe-
//       guarded so a replay never re-marks unconsumed rows.
//       CURRENT_SCHEMA_VERSION stays pinned in lockstep.
// v79 = #1942/#1941/#1945/#1834 (v1.0.0 crypto-core stage 2) —
//       coordinated additive migration: the epistemic-typing
//       `memories.kind_provenance` column (#1945), the #1834
//       claim-bitemporal `memories.valid_from` + `valid_until` columns,
//       and the `agent_subkey_certs` SubkeyCert table (spec §2.3).
//       Postgres supports `ADD COLUMN IF NOT EXISTS`, so the three ALTERs
//       + the CREATE TABLE / CREATE INDEX IF NOT EXISTS are a single
//       idempotent, replay-safe DDL batch (the v74 precedent). Purely
//       additive, no full-table rebuild → no trigger recreation.
//       CURRENT_SCHEMA_VERSION stays pinned in lockstep with sqlite.
// v86 = #1834 pre-ship 3x7 (v1.0.0) — one-time normalization of legacy
//       claim-bitemporal VALID-time renderings on `memories` +
//       `archived_memories` to the canonical fixed-UTC form
//       (`validate::canonicalize_valid_time`). Rust-side per-row
//       re-render (instant-preserving, idempotent, fail-safe on
//       unparseable values); the write funnels canonicalize from v86 on.
//       Doc twin: migrations/postgres/0043_v86_valid_time_canonicalize.sql.
//       CURRENT_SCHEMA_VERSION stays pinned in lockstep with sqlite.
// v87 — #2333 (FBL-03): `archived_memories.kind_provenance` — the third
//       v79 (#1945) column mirrored onto the archive (siblings landed at
//       v85/#2035) so archive→restore stops dropping the denormalized
//       epistemic-provenance copy. Additive ADD COLUMN IF NOT EXISTS.
//       Doc twin: migrations/postgres/0044_v87_archived_kind_provenance.sql.
//       CURRENT_SCHEMA_VERSION stays pinned in lockstep with sqlite.
// v88 — #2578: the v56 (#1579 A2 + B6d) composite list/archive ordering
//       indexes, finally on postgres. `migrate_v56()` was recorded as a
//       postgres version-stamp no-op, so a namespace-scoped `list` read
//       EVERY row in the namespace and sorted them for the whole v56..v87
//       range — O(namespace size) where sqlite is O(limit). Measured on
//       the live tier: ns-scoped LIMIT 10 9.688 ms -> 0.072 ms with the
//       sort node eliminated; LIMIT 1000 27.799 -> 1.220 ms; unscoped
//       LIMIT 10 0.641 -> 0.059 ms. Built CONCURRENTLY, outside the arm's
//       transaction, FAIL-OPEN (the indexes are derived/disposable and a
//       plain in-tx CREATE INDEX is a fleet-wide boot brick under the
//       pool's 5s lock_timeout — see `ensure_list_order_indexes`). SQLite
//       has carried these since v56, so its v88 is a no-op; doc twins
//       migrations/{postgres/0045,sqlite/0072}_v88_list_composite_indexes.sql.
//       CURRENT_SCHEMA_VERSION stays pinned in lockstep with sqlite.
// v106 — #8487: `notify_dedup` (additive), backing the optional sender
//       idempotency key on `memory_notify`.
// v107 — #9082: `memories.sync_seq`, `sync_seq_counter`, `sync_pull_seq`
//       (serving-assigned pull sequence).
// v108 — #9187: `federation_nonce_claims` (key_fp, nonce_fp) claim table,
//       ladder-owned so the stamp proves the table on every database.
//       Doc twin: migrations/postgres/0064_v108_federation_nonce_claims.sql.
// v109 — #8542: `pending_actions.decision_sig` + `decision_sig_version`
//       (at-rest daemon Ed25519 signature over stored approval decisions).
//       Doc twin: migrations/postgres/0065_v109_pending_decision_sig.sql.
// v110 (#10835/#10837/#10838, v1.1.0): Day-1 Continuity Core —
//       authority_origin + falsifiers on memories/archived_memories,
//       governance_rules.pinned. Doc twin:
//       migrations/postgres/0066_v110_continuity_core.sql.
// v111 — #10813 (CV-A3 Option B): `a2a_delivery_events` (FORCE RLS) +
//       `a2a_delivery_meta` (bounded-retention watermark for SSE replay).
//       Doc twin: migrations/postgres/0067_v111_a2a_delivery_events.sql.
// v112 — #10765/#10806: CV-B2 `memory_payloads` sidecar + additive metadata
//       columns, CV-B5 `sovereign_clearance_grants` + monotonic trigger,
//       CV-B6 parity `skills` rollback columns + append-only `skill_outcomes`.
//       Doc twin: migrations/postgres/0068_v112_cv_b2_b5_b6_storage.sql.
//       v113 (#10817, #10765): additive memories.review_due_at + index + sync
//       triggers + raw_f32_le payload_encoding validation.
//       Doc twin: migrations/postgres/0069_v113_review_due_at.sql.
//       CURRENT_SCHEMA_VERSION stays pinned in lockstep with sqlite.
const CURRENT_SCHEMA_VERSION: i32 = 113;

/// Test-only accessor for [`CURRENT_SCHEMA_VERSION`] used by relocated schema
/// parity integration tests (`tests/it_pg_pool_parity/postgres_cross_crate_parity_tests.rs`, #10749).
#[cfg(any(test, feature = "test-support"))]
pub const fn current_schema_version_for_test() -> i32 {
    CURRENT_SCHEMA_VERSION
}

/// #3276 — process-global monotonic baseline for the record-stop re-check
/// clock. [`std::time::Instant`] is monotonic and unaffected by wall-clock
/// adjustments, so elapsed-millis since this baseline is a stable TTL clock.
static RECORD_STOP_REFRESH_EPOCH: std::sync::LazyLock<std::time::Instant> =
    std::sync::LazyLock::new(std::time::Instant::now);

/// `PostgresStore` — sqlx + pgvector backend. Owns a connection pool.
#[derive(Clone)]
pub struct PostgresStore {
    pool: PgPool,
    /// Resolved knowledge-graph backend tag — set at [`Self::connect`]
    /// time by probing `pg_extension` for Apache AGE. Substrate for
    /// Track J: J2-J7 dispatch their KG queries on this value, falling
    /// back to the recursive-CTE path when AGE is absent. See
    /// [`Self::kg_backend`].
    kg_backend: KgBackend,
    /// #1955 [P1][R45] — in-process record-stop cache for this store.
    /// Seeded from the `signed_events` chain at connect time (so a
    /// persisted stop survives restart) and flipped by
    /// [`Self::record_stop`]. The funnel gate is a single atomic load
    /// PLUS, per #3276, a TTL-bounded durable re-check (see
    /// [`Self::record_stop_refreshed_ms`]).
    record_stop: ai_memory_sal::record_stop::RecordStopFlag,
    /// #3276 — last time (ms since [`RECORD_STOP_REFRESH_EPOCH`]) this
    /// process re-derived the durable record-stop state from the
    /// `signed_events` chain for the WRITE gate. Shared across pool
    /// clones (an `Arc`) so every clone of this store observes and
    /// advances ONE window, and used as a single-flight election token:
    /// the writer that CAS-advances it past
    /// [`RECORD_STOP_REFRESH_TTL_MS`] performs the chain read, every
    /// other write in the window rides the cache. Closes the fail-OPEN
    /// window where a stop engaged by ANOTHER daemon did not reach this
    /// pool's write gate until it reconnected.
    record_stop_refreshed_ms: std::sync::Arc<std::sync::atomic::AtomicU64>,
    /// v1.0.0 #5035 — last observed `MAX(schema_version)`, seeded at connect
    /// and re-read by the #3276 refresh winner; the write gate refuses when it
    /// is ahead of this binary. Shared across pool clones.
    schema_observed: schema_live_5035::SchemaObserved,
    /// #3344 amendment 2 — per-store amortisation of the `embed_skip`
    /// stale-marker walk. Behind `Arc` so [`Clone`] of this store shares
    /// ONE timer (not process-global; not per-clone-fresh). A key
    /// rotation is honoured within at most
    /// [`crate::storage::embed_skip::INVALIDATE_MIN_INTERVAL`].
    embed_skip_amort: std::sync::Arc<ai_memory_sal::sal_embed::EmbedSkipAmortisation>,
    /// `#10732` — `true` when every pool connection ran `after_connect` AGE
    /// session setup (`LOAD 'age'` + trailing `ag_catalog` on `search_path`).
    age_session_ready: bool,
    /// `#10732` — per-store flag tracking whether the AGE graph has been
    /// verified/created in `ag_catalog.ag_graph` (avoids 3 subtransaction
    /// rollbacks per `consolidate`; never a process-global static).
    age_graph_ensured: std::sync::Arc<std::sync::atomic::AtomicBool>,
    /// `#10830` (`DR-P2-2`) — resolved Apache AGE graph name scoped to this
    /// store's active PostgreSQL schema (`"memory_graph"` for `"public"`,
    /// `"memory_graph_<schema>"` for non-`public` schemas so multi-schema
    /// restore and tests never collide on a single cluster-global graph).
    age_graph_name: String,
    /// `#10733` — per-store cached `fsync` + `synchronous_commit` durability
    /// posture (eliminates `SHOW`/`current_setting` round-trip per write).
    write_durability_cache:
        std::sync::Arc<tokio::sync::OnceCell<ai_memory_core::write_receipt::WriteDurability>>,
    /// `#10830` (`SRE-P1-2`) — owns the strong handle for the weak `PgPoolCollector`
    /// observer registered with `RuntimeContext::global()`. Dropped automatically
    /// when the last clone of this `PostgresStore` drops (zero pool leak).
    _pg_pool_observer:
        Option<std::sync::Arc<ai_memory_security::runtime_context::PgPoolObserverFn>>,
    /// `S3-P0-4` / `#10830` — per-store in-memory signing runtime populated
    /// once PostgreSQL `row_attestations` is armed, shared across `Clone`s.
    row_attest_runtime:
        std::sync::Arc<std::sync::RwLock<Option<row_attest_pg::PgRowAttestRuntime>>>,
}

/// F-A2A1.2 / #4477 — the governance-chain depth bound. It is no longer a
/// truncation (postgres used to keep only the 5 most-specific levels, so an
/// ancestor deeper than that governed nothing): every walk is complete up to
/// [`crate::models::MAX_NAMESPACE_DEPTH`] and refuses beyond it, identically
/// on sqlite (`crate::governance::chain_depth`).
pub const GOVERNANCE_INHERITANCE_DEPTH_CAP: usize =
    ai_memory_security::governance::chain_depth::GOVERNANCE_CHAIN_MAX_DEPTH;

#[cfg(test)]
mod tests {
    pub(super) use super::tests_support::*;
    use super::*;

    include!("postgres_inbox_tests.rs");
}
