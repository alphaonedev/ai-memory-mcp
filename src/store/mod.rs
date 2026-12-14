// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! # Storage Abstraction Layer (SAL) — v0.6.0.0 preview
//!
//! Defines the `MemoryStore` trait that future backends (Postgres,
//! `LanceDB`, Qdrant, S3-backed) implement to plug into `ai-memory`.
//! The in-tree `SqliteStore` adapter wraps the existing `crate::db`
//! free functions so the production path can opt in gradually without
//! a big-bang rewrite.
//!
//! ## Design principles (from the PR #222 red-team)
//!
//! 1. **Typed `StoreError`, not `anyhow::Result`** — callers must be
//!    able to match on error kinds (`NotFound` vs `Conflict` vs
//!    `BackendUnavailable` vs `PermissionDenied`). `#[non_exhaustive]`
//!    lets new variants land without breaking consumers.
//! 2. **`CallerContext` on every mutator** — governance / NHI
//!    attribution threads through the trait boundary, not from
//!    per-method `Option<&str>` shims that the red-team found could be
//!    bypassed.
//! 3. **`Transaction` handle** — multi-step ops (store + link, approve
//!    + mutate) get an explicit unit-of-work type. Backends that lack
//!    transactions return `StoreError::UnsupportedCapability`.
//! 4. **`verify()` provenance contract** — signed-memory and agent
//!    attribution guarantees from Tasks 1.2 / 1.3 survive the SAL
//!    layer. Any adapter that silently mutates content must provide a
//!    re-sign step.
//! 5. **Feature-gated** — the whole module tree compiles only under
//!    `--features sal`, so standard builds are unaffected.
//!
//! ## Stability
//!
//! This is a **v0.6.0.0 preview**. The trait surface is expected to
//! shift during v0.7 as real adapters land. Consumers outside this
//! repo should pin against `sal = 0.1` semantics and expect
//! breaking changes on minor bumps.
//!
//! No production call site dispatches through the trait yet — the
//! existing `crate::db` free-function API remains the active path.
//! The `dead_code` lint is silenced at module granularity for that
//! reason; every public symbol is reachable from the trait's unit
//! tests and from future consumer PRs.

#![allow(dead_code)]
// The SAL trait's design-principles docblock uses numbered continuation
// lines whose visual indent clippy `doc_lazy_continuation` doesn't
// recognize. Reformatting to satisfy the lint makes the doc noticeably
// uglier; silencing it module-wide is the better tradeoff.
#![allow(clippy::doc_lazy_continuation)]

pub mod sqlite;

/// v1.0.0 #8907 — the compare-and-set vector write of a re-embed.
pub mod embed_cas;

/// v1.0.0 #10021 — the PostgreSQL-native backup artifact: signed manifest,
/// the verifier that is the only constructor of a restorable backup, and the
/// 0600 artifact file helper. Backend-agnostic so the CLI can verify before
/// it opens a store.
pub mod native_backup;

#[cfg(feature = "sal-postgres")]
pub mod postgres;

/// v1.0.0 SAL parity cluster (#3174 / #3175 / #3177 / #3180) — postgres
/// twins of sqlite-SSOT storage invariants (uncapped admin export,
/// eviction tombstone + crypto-erase, archive link snapshot, governance
/// audit emit), hosted beside `postgres` so that ~34.5k-line module stays
/// under its QUAL-10 ceiling.
#[cfg(feature = "sal-postgres")]
pub(crate) mod postgres_parity;

/// v1.0.0 #3288 — postgres half of the bounded, keyset-paged admin export,
/// hosted beside `postgres` for the same QUAL-10 reason as `postgres_parity`.
#[cfg(feature = "sal-postgres")]
pub(crate) mod postgres_export_page;

/// #10034 — postgres half of the `memory_atom_columns[]` restore sidecar,
/// hosted beside `postgres` for the same QUAL-10 reason.
#[cfg(feature = "sal-postgres")]
pub(crate) mod postgres_atom_columns;

/// v1.0.0 #3525 — the probe ladder for the migration advisory lock, hosted
/// beside `postgres` (which is at its QUAL-10 size ceiling) so the wait
/// schedule #3519 introduced is testable as data rather than as literals
/// buried in the acquire loop.
#[cfg(feature = "sal-postgres")]
pub(crate) mod pg_migration_lock;

/// #9933 — the embedding-dimension migrate decision as a pure function of
/// the live column, the requested dimension and its source
/// ([`embedding_dim_policy::EmbeddingDimIntent`]). Backend-agnostic so the
/// daemon resolves the intent in every `sal` build.
pub mod embedding_dim_policy;

/// #1955 [P1][R45] — substrate record-stop actuator + signed
/// stop-attestation. Backend-agnostic flag/attestation logic + the
/// per-DB sqlite flag registry.
pub mod record_stop;
/// #4026 — the outcome type of `MemoryStore::apply_remote_signal`.
mod remote_signal;
pub use remote_signal::RemoteSignalApply;

/// v1.0.0 #3152 — one commit per logical `update` (patch + lifecycle
/// transition), proven by refusal, visibility and crash tests on both
/// backends.
#[cfg(test)]
mod update_atomicity_3152_tests;

use bitflags::bitflags;
use serde::{Deserialize, Serialize};

use crate::models::{AgentRegistration, Memory, MemoryLink, Tier};
// L4 layered-capture DTOs live in `models` (always compiled) so the MCP
// tool, the sqlite SSOT free function, and the HTTP route handler can
// reach them in standard (non-`sal`) builds; re-export here so the SAL
// trait + both adapters keep referencing `crate::store::CaptureTurn*`.
pub use crate::models::{CaptureTurnResult, CaptureTurnWrite};
use crate::quotas::QuotaStatus;

/// Default connection pool ceiling. Tuned for a mid-range ai-memory
/// daemon — operators override via the `AI_MEMORY_PG_POOL_MAX` /
/// `AI_MEMORY_PG_POOL_MIN` / `AI_MEMORY_PG_ACQUIRE_TIMEOUT_SECS` knobs
/// (resolved by `AppConfig::resolve_pg_pool` and threaded in as a
/// [`PoolConfig`]) when wiring a larger deployment.
///
/// Lives here in `store` (the `sal`-gated module) rather than in the
/// `sal-postgres`-gated `store::postgres` so the daemon's
/// `build_store_handle` — which is `#[cfg(feature = "sal")]` and must
/// name `PoolConfig` in its signature even in a `sal`-only build with no
/// postgres adapter compiled — can reference the type. The postgres
/// adapter re-exports it (`pub use crate::store::PoolConfig;`).
const DEFAULT_MAX_CONNECTIONS: u32 = 16;

/// Default floor of always-open connections kept warm in the pool.
/// Mirrors the long-documented `min=2` posture so a daemon that has
/// gone idle still answers the next request without paying full TCP +
/// TLS + `after_connect` setup latency on a cold pool. sqlx's own
/// default is `0`; we set `2` explicitly because the prior code never
/// wired `min_connections`, leaving the documented floor un-shipped.
const DEFAULT_MIN_CONNECTIONS: u32 = 2;

/// Default `acquire()` wait before erroring, in whole seconds.
const DEFAULT_ACQUIRE_TIMEOUT_SECS: u64 = 30;

/// Resolved connection-pool sizing knobs threaded from
/// `AppConfig::resolve_pg_pool` down into the sqlx `PgPoolOptions`
/// build. Mirrors the `statement_timeout_secs` threading pattern: a
/// small `Copy` bundle so the connect chain takes one parameter
/// instead of three positional `u32`/`u64`s. Construct via
/// [`PoolConfig::default`] for the compiled defaults, or build
/// explicitly from resolved config.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PoolConfig {
    /// Hard ceiling on open connections (sqlx `max_connections`).
    pub max_connections: u32,
    /// Floor of always-open warm connections (sqlx `min_connections`).
    pub min_connections: u32,
    /// How long `acquire()` waits for a free connection before erroring
    /// (sqlx `acquire_timeout`), in whole seconds.
    pub acquire_timeout_secs: u64,
}

impl Default for PoolConfig {
    fn default() -> Self {
        Self {
            max_connections: DEFAULT_MAX_CONNECTIONS,
            min_connections: DEFAULT_MIN_CONNECTIONS,
            acquire_timeout_secs: DEFAULT_ACQUIRE_TIMEOUT_SECS,
        }
    }
}

/// Knowledge-graph backend resolved at adapter init.
///
/// v0.7 Track J substrate: Postgres adapters detect Apache AGE at
/// connect time and dispatch knowledge-graph traversals (J2 `kg_query`,
/// J3 `kg_timeline`, J4 `kg_invalidate`, J7 `find_paths`) on the
/// resolved value. SQLite-class adapters always report
/// [`KgBackend::Cte`] — they fall back to the recursive-CTE path that
/// has been the production wire-format since v0.6.3.
///
/// Wire shape: serialised as snake-case (`"age"` / `"cte"`) to match
/// the `kg_backend` field projected through `memory_capabilities` and
/// `ai-memory doctor`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KgBackend {
    /// Recursive-CTE traversal over `memory_links`. The default path
    /// for SQLite and for Postgres deployments without Apache AGE.
    Cte,
    /// Apache AGE Cypher traversal over the `memory_graph` projection.
    /// Resolved when the Postgres adapter detects the `age` extension
    /// installed at connect time.
    Age,
}

impl KgBackend {
    /// Stable string tag for logs, capabilities surface, and the
    /// `ai-memory doctor` report. Mirrors the snake-case serde rename
    /// above so the wire and log shapes never drift.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Cte => "cte",
            Self::Age => "age",
        }
    }
}

/// One row returned by a knowledge-graph traversal at the SAL layer.
///
/// v0.7 Track J substrate: the Cypher (AGE) and recursive-CTE backends
/// project their per-hop results into this shared shape so upper-layer
/// callers (`memory_kg_query`, `memory_kg_timeline`, follow-on tools)
/// don't need to branch on the resolved [`KgBackend`]. The field set is
/// the intersection of what AGE can return through the `cypher()` SRF
/// and what the existing recursive-CTE wire-format already exposes —
/// see `db::kg_query`'s `KgQueryNode` for the SQLite mirror.
///
/// `path` is the `src->mid->target` chain rendered as a single string
/// so it survives both backends without forcing a `Vec<String>` shape
/// (AGE returns it as agtype text, the CTE renders via `group_concat`).
/// `depth` is the actual hop count (1..=`max_depth`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KgQueryRow {
    /// The reachable target memory's id.
    pub target_id: String,
    /// The traversed link's relation tag (e.g. `"related_to"`).
    pub relation: String,
    /// Hop count from the source (1 = direct neighbor).
    pub depth: usize,
    /// `src->mid->target` chain as discovered by the traversal.
    pub path: String,
    // -- #3424 -------------------------------------------------------------
    // The five display fields the documented `POST /api/v1/kg/query` wire
    // shape carries and this row type did not, which is WHY the postgres
    // branch of the handler projected four fields where sqlite projected
    // nine: the data never reached the handler. They mirror
    // [`crate::models::KgQueryNode`] field-for-field so ONE projection can
    // serve both backends, and the sibling [`KgTimelineRow`] already carries
    // `title` / `target_namespace` / `valid_from` for the same reason.
    //
    // Adapters MUST populate them. On postgres both traversal paths (AGE
    // Cypher and the relational CTE) leave them empty and a single shared
    // hydration step fills them, so the two paths cannot drift.
    /// The target memory's title.
    pub title: String,
    /// The target memory's namespace.
    pub target_namespace: String,
    /// The LAST traversed edge's `valid_from` (claim-bitemporal open
    /// instant), `None` when the edge carries none.
    pub valid_from: Option<String>,
    /// The LAST traversed edge's `valid_until` (close instant), `None` while
    /// the edge is still current.
    pub valid_until: Option<String>,
    /// The LAST traversed edge's `observed_by` attribution, `None` when the
    /// edge was not attributed.
    pub observed_by: Option<String>,
}

/// One row returned by a knowledge-graph timeline scan at the SAL layer.
///
/// v0.7 Track J substrate: J3 (`memory_kg_timeline`) projects rows from
/// either the Cypher (AGE) backend or the SQL fallback into this shared
/// shape, mirroring [`crate::models::KgTimelineEvent`] (the SQLite-side
/// row used by `db::kg_timeline`). The fields are the intersection of
/// what AGE returns through `cypher()` and what the SQL path already
/// projects, keeping the upper-layer handler backend-blind.
///
/// `valid_from` is the authoritative ordering key — the timeline drops
/// rows with NULL `valid_from` at the SAL layer to match the SQLite
/// contract (a link without a valid-from anchor cannot be ordered).
/// `title` and `target_namespace` are projected for caller display
/// convenience so the upper layer doesn't need a second round-trip.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KgTimelineRow {
    /// The asserted target memory's id.
    pub target_id: String,
    /// The link's relation tag (e.g. `"related_to"`).
    pub relation: String,
    /// RFC3339 timestamp marking when the assertion became valid.
    pub valid_from: String,
    /// RFC3339 timestamp marking when the assertion was superseded,
    /// or `None` if still in force.
    pub valid_until: Option<String>,
    /// Agent id that observed/asserted the link, or `None` for legacy
    /// rows that predate observability tracking.
    pub observed_by: Option<String>,
    /// The target memory's display title.
    pub title: String,
    /// The target memory's namespace.
    pub target_namespace: String,
}

/// Outcome of [`crate::store::postgres::PostgresStore::kg_invalidate`] at
/// the SAL layer.
///
/// v0.7 J4 substrate: both the Cypher (AGE) backend and the SQL fallback
/// project their result into this shared shape, mirroring
/// [`crate::db::InvalidateResult`] (the SQLite-side row used by
/// `db::invalidate_link`). `valid_until` is the timestamp now stored on
/// the link; `previous_valid_until` is the prior value, or `None` if
/// this was the first invalidation. `found` is `false` when the
/// `(source_id, target_id, relation)` triple did not match an existing
/// link — callers should treat that as a no-op rather than an error so
/// the dispatcher contract matches the SQLite path.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KgInvalidateRow {
    /// True when an existing link was matched and updated; false when
    /// the triple did not exist.
    pub found: bool,
    /// RFC3339 timestamp now stored on the link's `valid_until` column.
    /// Empty string when `found` is false.
    pub valid_until: String,
    /// Prior value of `valid_until` before the update, or `None` if
    /// the link had no prior supersession (or `found` is false).
    pub previous_valid_until: Option<String>,
}

impl std::fmt::Display for KgBackend {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// #8487 — the result of a notify: the inbox row id and whether it was
/// answered from the sender idempotency key (`dedup_hit`) instead of a fresh
/// insert.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NotifyOutcome {
    /// The inbox row id (the original id on a dedup hit).
    pub id: String,
    /// `true` when the key matched an earlier identical delivery.
    pub dedup_hit: bool,
}

/// The single error type returned by every `MemoryStore` method.
///
/// Callers match on the variant they care about; the trailing
/// `#[non_exhaustive]` attribute reserves room for new variants
/// without breaking downstream matches.
#[non_exhaustive]
#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    #[error("memory not found: {id}")]
    NotFound { id: String },

    #[error("identifier conflict on insert: {id}")]
    Conflict { id: String },

    #[error("caller lacks permission for {action} on {target}: {reason}")]
    PermissionDenied {
        action: String,
        target: String,
        reason: String,
    },

    /// The backend refused or could not serve the operation.
    ///
    /// v1.0.0 #3520 — `sqlstate` carries the backend's OWN machine-readable
    /// error code (on postgres, the five-character `SQLSTATE` the driver
    /// reports for a database error), or `None` when the failure did not come
    /// from a database error at all (a connect/config/pool fault, or a
    /// non-postgres backend). It exists so retry and fleet-triage decisions
    /// are made on a STRUCTURAL code rather than by substring-matching the
    /// rendered `detail` — the message text is an operator-facing rendering
    /// that is free to change, and classifying control flow on it is how a
    /// transient abort gets mistaken for a permanent one (or the reverse).
    /// It is deliberately NOT part of [`std::fmt::Display`]: nothing about the
    /// operator-facing message changes when it is populated.
    ///
    /// The postgres adapter's `tx_retry` module is the one consumer that
    /// branches on it (v1.0.0 #3520).
    #[error("backend unavailable: {backend}: {detail}")]
    BackendUnavailable {
        backend: String,
        detail: String,
        /// Backend-native error code (postgres `SQLSTATE`), when the error
        /// came from a database error. Never rendered in `Display`.
        sqlstate: Option<String>,
    },

    #[error("invalid input: {detail}")]
    InvalidInput { detail: String },

    /// #1568 (H1 residual) — link write refused by a substrate
    /// pre-link gate (the `reflects_on` cycle invariant). `detail`
    /// carries the canonical
    /// [`crate::storage::LINK_CYCLE_ERR_PREFIX`]-prefixed message
    /// byte-identical to the sqlite path's
    /// `StorageError::LinkReflectionCycle` Display, so the
    /// trait-routed HTTP surface returns the same 409 CONFLICT body
    /// shape on both backends.
    #[error("{detail}")]
    LinkRefused { detail: String },

    #[error("requested capability not supported by this backend: {capability}")]
    UnsupportedCapability { capability: String },

    #[error("integrity check failed: {detail}")]
    IntegrityFailed { detail: String },

    /// #1726 (Pillar-2 typed cognition) — a `lifecycle_state` patch
    /// requested an illegal transition per
    /// [`crate::models::LifecycleState::can_transition_to`] (e.g. `open →
    /// done`, or a move out of a terminal state). `detail` carries the
    /// [`crate::storage::InvalidTransition`] Display so the trait-routed
    /// HTTP surface returns the same 409 CONFLICT body on both backends.
    #[error("{detail}")]
    InvalidTransition { detail: String },

    /// #1795 — the tenant write would exceed the per-agent daily memory
    /// quota on the postgres backend (the postgres tenant-handler
    /// enforcement seam, since `store`/`store_batch`/`consolidate` only
    /// RECORD usage). Carries the same fields as
    /// [`crate::quotas::QuotaError`] so the HTTP surface returns the
    /// byte-identical 429 `QUOTA_EXCEEDED` envelope the sqlite handler path
    /// produces via `quotas::check_and_record`.
    #[error("quota exceeded for {agent_id} in {namespace}: {limit} {current}/{max}")]
    QuotaExceeded {
        agent_id: String,
        namespace: String,
        /// The limit name hit (`crate::quotas::QuotaLimit::as_str`, e.g.
        /// `memories_per_day` / `storage_bytes`) — surfaced in the 429
        /// envelope so callers can switch on it (sqlite-path parity).
        limit: String,
        current: i64,
        max: i64,
    },

    /// #1955 [P1][R45] — the substrate's record plane is STOPPED (the
    /// record-stop actuator is engaged). Every mutating record-plane
    /// operation refuses with this typed error until `ai-memory stop
    /// --resume`; reads stay live so the record remains auditable. This
    /// stops THIS substrate's record plane ONLY — it is NOT behavioral
    /// control of any cognition (the §2.3 honest ceiling).
    #[error(
        "substrate record plane stopped by {issued_by} (scope={scope}); \
         mutating operations refused until resume"
    )]
    Stopped { issued_by: String, scope: String },

    /// v1.0.0 #2445 — this database's schema is AHEAD of what this binary's
    /// migration ladder produces, so operating it would write rows an older
    /// code path shapes wrongly (columns that moved, invariants the newer
    /// migrations established). Refused BEFORE any bootstrap DDL replays.
    ///
    /// Carries a rendered `detail` rather than the raw integers, following the
    /// [`Self::LinkRefused`] / [`Self::InvalidTransition`] convention: the
    /// sqlite funnel produces the SAME string via
    /// [`crate::storage::schema_guard::SchemaAheadOfBinary`], so cross-backend
    /// parity is provable by assertion rather than by inspection.
    #[error("{detail}")]
    SchemaAheadOfBinary { detail: String },

    /// v1.0.0 #2564 — this database's recorded `schema_version` is zero,
    /// negative or absent while the database provably holds durable rows from
    /// a post-v2 schema, so operating it would replay the ENTIRE v1 -> tip
    /// ladder over live data with the pre-migration safety snapshot suppressed.
    /// The low-end twin of [`Self::SchemaAheadOfBinary`]; a separate variant
    /// because the operator action is the opposite one.
    #[error("{detail}")]
    SchemaStampInvalid { detail: String },

    /// v1.0.0 #2555 — this database's recorded `schema_version` is ABOVE the
    /// maximum any real migration ladder can reach
    /// ([`crate::storage::migrations::MAX_SCHEMA_VERSION`]), i.e. a
    /// fabricated / corrupted stamp (an unconstrained integer let one be
    /// written), so operating it would trip the schema-ahead DENY on every
    /// daemon reading the (shared postgres) ledger with no in-product recovery.
    /// A SEPARATE variant from [`Self::SchemaAheadOfBinary`] because the
    /// operator action differs: not "run a newer binary" (none wrote this
    /// version) but the operator-gated repair verb that restamps the ledger.
    #[error("{detail}")]
    SchemaVersionPoisoned { detail: String },

    /// v1.0.0 #3196 — a `find_paths` traversal was refused because it would
    /// materialise more than [`crate::storage::FIND_PATHS_MAX_PREFIXES`]
    /// path-prefixes. Carries a rendered `detail` (following the
    /// [`Self::LinkRefused`] / [`Self::InvalidTransition`] convention): both
    /// backends produce the SAME string via
    /// [`crate::storage::find_paths_budget_exceeded_message`] — the sqlite
    /// SAL path lifts it from
    /// [`crate::storage::StorageError::TraversalBudgetExceeded`] and the
    /// postgres path constructs it inline — so cross-backend parity is
    /// provable by assertion. Fail-closed: a crafted hub graph is refused
    /// rather than allowed to stall the traversal (and, on sqlite, the write
    /// plane it would otherwise contend with).
    ///
    /// Wire shape (HTTP): `400 BAD_REQUEST` with code
    /// `TRAVERSAL_BUDGET_EXCEEDED` — the caller can narrow the request
    /// (lower `max_depth`, or pick a less-connected pair) and retry.
    #[error("{detail}")]
    TraversalBudgetExceeded { detail: String },

    /// #4400 — a mutating operation refused because this process's flat audit
    /// trail failed and `AI_MEMORY_REQUIRE_AUDIT_TRAIL` is set. Process-local and
    /// self-clearing (the gate retries the trail); DISTINCT from
    /// [`Self::Stopped`], an operator decision persisted in the chain.
    ///
    /// Wire shape (HTTP): `503` with code `AUDIT_TRAIL_UNAVAILABLE`.
    #[error("{reason}")]
    AuditTrailUnavailable { reason: String },

    /// v1.0.0 #10028 / #10033 — an export read met a row sealed at rest. No
    /// export format carries the at-rest envelope, so the export refuses
    /// before writing anything; the message names the table, the count and
    /// the first id, never content.
    ///
    /// Wire shape (HTTP): `409` with code `SEALED_EXPORT_REFUSED`.
    #[error("{0}")]
    SealedExportRefused(crate::export_sealed::SealedExportRefused),

    #[error("underlying backend error: {0}")]
    Backend(#[from] BoxBackendError),
}

/// v1.0.0 #2445 — lift the shared, backend-blind verdict into the SAL error
/// type so `?` works verbatim in the postgres funnels and both backends emit a
/// byte-identical message.
impl From<crate::storage::schema_guard::SchemaAheadOfBinary> for StoreError {
    fn from(e: crate::storage::schema_guard::SchemaAheadOfBinary) -> Self {
        Self::SchemaAheadOfBinary { detail: e.detail }
    }
}

/// v1.0.0 #2564 — the low-end twin, lifted the same way so `?` works verbatim
/// in the postgres funnels and both backends emit a byte-identical message.
impl From<crate::storage::schema_guard::SchemaStampZeroed> for StoreError {
    fn from(e: crate::storage::schema_guard::SchemaStampZeroed) -> Self {
        Self::SchemaStampInvalid { detail: e.detail }
    }
}

/// v1.0.0 #2555 — the poisoned-ledger refusal, lifted the same way so `?` works
/// verbatim in the postgres bootstrap funnel and both backends emit a
/// byte-identical message.
impl From<crate::storage::schema_guard::SchemaVersionPoisoned> for StoreError {
    fn from(e: crate::storage::schema_guard::SchemaVersionPoisoned) -> Self {
        Self::SchemaVersionPoisoned { detail: e.detail }
    }
}

impl StoreError {
    /// ARCH-9 (FX-C4-batch2, 2026-05-26) — canonical stable error
    /// slug for each variant.
    ///
    /// Mirrors [`crate::errors::MemoryError::code`] and
    /// [`crate::storage::error::StorageError::code`]. The three
    /// `code()` methods together let cross-surface (HTTP / MCP /
    /// CLI) parity tests assert byte-equal slug values from a
    /// single source of truth at [`crate::errors::error_codes`].
    /// Adding a variant requires extending the match below and the
    /// test `arch_9_store_error_slug_round_trip` in the
    /// `error_codes` test module.
    #[must_use]
    pub fn code(&self) -> &'static str {
        use crate::errors::error_codes;
        match self {
            Self::NotFound { .. } => error_codes::NOT_FOUND,
            Self::Conflict { .. } => error_codes::CONFLICT,
            Self::PermissionDenied { .. } => error_codes::GOVERNANCE_REFUSED,
            Self::BackendUnavailable { .. } => error_codes::STORE_BACKEND_UNAVAILABLE,
            Self::InvalidInput { .. } => error_codes::VALIDATION_FAILED,
            // #1568 — a refused link is a graph-state conflict (409),
            // matching the sqlite branch's LinkReflectionCycle mapping.
            Self::LinkRefused { .. } => error_codes::CONFLICT,
            Self::UnsupportedCapability { .. } => error_codes::STORE_UNSUPPORTED_CAPABILITY,
            Self::IntegrityFailed { .. } => error_codes::STORE_OPERATION_FAILED,
            // #1726 — an illegal lifecycle transition is a state-conflict
            // (409), matching the sqlite branch's `InvalidTransition` mapping.
            Self::InvalidTransition { .. } => error_codes::CONFLICT,
            // #1795 — over-quota tenant write → 429 QUOTA_EXCEEDED, byte-equal
            // slug with the sqlite handler path's quota breach.
            Self::QuotaExceeded { .. } => error_codes::QUOTA_EXCEEDED,
            Self::Stopped { .. } => error_codes::RECORD_STOPPED,
            // #2445 — a downgrade refusal is not a backend FAULT (the backend
            // is reachable and healthy) and not an unsupported CAPABILITY (the
            // adapter can do this; the BINARY is too old), so it carries its
            // own slug rather than being folded into either.
            Self::SchemaAheadOfBinary { .. } => error_codes::SCHEMA_AHEAD_OF_BINARY,
            // #2564 — the low-end refusal carries its own slug for the same
            // reason: the backend is healthy and the adapter is capable; the
            // DATABASE's version stamp is the thing that is wrong, and the
            // operator action differs from the schema-ahead one.
            Self::SchemaStampInvalid { .. } => error_codes::SCHEMA_STAMP_INVALID,
            // #2555 — a poisoned-ledger refusal carries its own slug: the
            // backend is healthy and the adapter is capable; the DATABASE's
            // version stamp is out of band, and the operator action (restamp
            // via the repair verb) differs from both schema-drift twins.
            Self::SchemaVersionPoisoned { .. } => error_codes::SCHEMA_VERSION_POISONED,
            // #3196 — a traversal-budget refusal is caller-triggerable and
            // backend-blind (the same budget on both adapters); it carries its
            // own slug rather than a generic backend fault.
            Self::TraversalBudgetExceeded { .. } => error_codes::TRAVERSAL_BUDGET_EXCEEDED,
            // #4400 — retryable and self-clearing: its own slug.
            Self::AuditTrailUnavailable { .. } => error_codes::AUDIT_TRAIL_UNAVAILABLE,
            // #10028 — a refusal by design, not a backend fault: its own slug.
            Self::SealedExportRefused(_) => error_codes::SEALED_EXPORT_REFUSED,
            Self::Backend(_) => error_codes::DATABASE_ERROR,
        }
    }
}

/// Escape hatch for adapter-specific errors that don't map cleanly to
/// a `StoreError` variant. Adapters wrap their native error types in
/// this to retain the underlying cause without leaking the concrete
/// type across the trait boundary.
#[derive(Debug, thiserror::Error)]
#[error("{0}")]
pub struct BoxBackendError(String);

impl BoxBackendError {
    #[must_use]
    pub fn new(msg: impl Into<String>) -> Self {
        Self(msg.into())
    }
}

/// Convenience alias — every trait method returns this.
pub type StoreResult<T> = Result<T, StoreError>;

pub(crate) const OP_READ_ATOM_COLUMNS: &str = "read_atom_columns";

/// #10034 — the atomisation sidecar methods are an admin surface (they read
/// and set lineage state no other write path exposes): refuse a caller
/// without `bypass_visibility` before any read or write.
pub(crate) fn require_atom_columns_admin(ctx: &CallerContext, action: &str) -> StoreResult<()> {
    if ctx.bypass_visibility {
        Ok(())
    } else {
        Err(StoreError::PermissionDenied {
            action: action.to_string(),
            target: "memories atomisation columns".to_string(),
            reason: "admin surface (export, import and migrate only)".to_string(),
        })
    }
}

/// #10034 — map a sidecar refusal (or any `SQLite` error) of
/// [`crate::portability::atom_columns::apply`] onto the store error: the
/// refusal keeps its exact reason as [`StoreError::InvalidInput`].
pub(crate) fn atom_columns_store_err(e: &anyhow::Error) -> StoreError {
    match e.downcast_ref::<crate::portability::atom_columns::AtomColumnsRefused>() {
        Some(r) => StoreError::InvalidInput {
            detail: r.reason.clone(),
        },
        None => StoreError::Backend(BoxBackendError::new(e.to_string())),
    }
}

/// v1.0.0 #3085 — SAL-side wrapper over
/// [`crate::storage::reject_unattributed_embedding_space`], surfacing the
/// refusal as a typed [`StoreError::InvalidInput`] so BOTH adapters (and the
/// trait default) refuse an EMPTY `embedding_space` stamp identically.
///
/// An empty stamp is neither a fingerprint nor SQL NULL, so a row carrying one
/// is excluded from the #2167 recall gate AND from every NULL-space heal scan
/// — permanent, silent semantic-recall loss with `errors: []`. No production
/// writer can legitimately produce it (`Embed::space_fingerprint()` is never
/// empty), so the funnel refuses rather than trusting callers.
///
/// # Errors
///
/// [`StoreError::InvalidInput`] when `space` is empty or whitespace-only.
pub fn reject_unattributed_space(op: &str, space: &str) -> StoreResult<()> {
    crate::storage::reject_unattributed_embedding_space(op, space).map_err(|e| {
        StoreError::InvalidInput {
            detail: e.to_string(),
        }
    })
}

/// #4045 — shared input guard for
/// [`MemoryStore::consolidate_with_expected_versions`], so BOTH adapters
/// refuse an empty/whitespace summary (#4046) and a version list that is not
/// aligned one-for-one with `ids` as the SAME typed
/// [`StoreError::InvalidInput`], before any lock or write.
///
/// # Errors
///
/// [`StoreError::InvalidInput`] when the summary fails
/// [`crate::validate::validate_content`] or the version count differs from
/// the id count.
pub(crate) fn validate_consolidation_input(
    ids: &[String],
    summary: &str,
    expected_versions: Option<&[i64]>,
) -> StoreResult<()> {
    crate::validate::validate_content(summary).map_err(|e| StoreError::InvalidInput {
        detail: e.to_string(),
    })?;
    if expected_versions.is_some_and(|versions| versions.len() != ids.len()) {
        return Err(StoreError::InvalidInput {
            detail: "source version count must match source ids".to_string(),
        });
    }
    Ok(())
}

/// #4045 (5-agent vote 4d3ea1c5, memory 656eb5ff, item 2) — the ONE mapping
/// of a stale consolidation source onto the SAL error, shared by both
/// adapters so a caller matching on the variant sees [`StoreError::Conflict`]
/// on sqlite AND postgres. `Conflict` carries only the id (a structured
/// field, never decorated text), so the expected/stored versions are kept
/// for the operator in a structured WARN emitted here, at the one point both
/// values are known.
pub(crate) fn consolidation_version_conflict(id: &str, expected: i64, stored: i64) -> StoreError {
    tracing::warn!(
        memory_id = %id,
        expected_version = expected,
        stored_version = stored,
        "consolidation refused: source changed after it was summarized"
    );
    StoreError::Conflict { id: id.to_string() }
}

/// #1709 Pillar 1 — capability tag returned by the default (unsupported)
/// `checkpoint_*` trait methods. One named const referenced at every default
/// arm (the sibling `"SIGNALS"` / `"ACTIONS"` / `"LEASES"` tags stay bare
/// literals because they are under the 10-char no-hardcoded-literal gate
/// threshold; `"CHECKPOINTS"` is 11 chars and must be a named const).
const CAP_CHECKPOINTS: &str = "CHECKPOINTS";

/// #1624 — shared integrity finding-checks for [`MemoryStore::verify`]
/// so both adapters report IDENTICAL findings for identical rows.
/// Union of the two pre-#1624 checkers (sqlite: title/content/agent_id;
/// postgres: content + a HARD error on unparseable `created_at`).
/// A malformed `created_at` is now a FINDING on both backends rather
/// than a postgres-only `IntegrityFailed` error — verify is a report
/// surface, not a gate.
#[must_use]
pub fn integrity_findings(mem: &Memory) -> Vec<String> {
    let mut findings: Vec<String> = Vec::new();
    if mem.title.trim().is_empty() {
        findings.push("title is empty".to_string());
    }
    if mem.content.trim().is_empty() {
        findings.push("content is empty".to_string());
    }
    if mem.metadata.get("agent_id").is_none() {
        findings.push("metadata.agent_id missing".to_string());
    }
    if chrono::DateTime::parse_from_rfc3339(&mem.created_at).is_err() {
        findings.push(format!("created_at is not RFC3339: '{}'", mem.created_at));
    }
    findings
}

/// v0.9.0 G8 (#1825) — resolve the `(cid_ok, cid_mismatch)` pair for a
/// [`VerifyReport`] from a row's stored `cid` + its on-demand `cid_genesis`
/// pre-image. Shared by BOTH adapters so the report is identical for
/// identical rows.
///
/// * `cid IS NULL` OR `cid_genesis IS NULL` → `(None, None)` — no check
///   ran (a legacy/unstamped row, or a forgotten row whose pre-image was
///   erased while the `cid` was retained, T7).
/// * present pair → `verify_cid`: `(Some(true), None)` on match,
///   `(Some(false), Some(description))` on a partial-corruption mismatch.
#[must_use]
pub fn cid_verify_fields(
    cid: Option<&str>,
    genesis: Option<&[u8]>,
) -> (Option<bool>, Option<String>) {
    match (cid, genesis) {
        (Some(cid), Some(genesis)) => match crate::identity::cid::verify_cid(cid, genesis) {
            Ok(()) => (Some(true), None),
            Err(mismatch) => (Some(false), Some(mismatch.to_string())),
        },
        _ => (None, None),
    }
}

/// Identity + visibility + governance context threaded through every
/// mutating operation. Reuses the NHI-hardened `agent_id` from the
/// existing `crate::identity` resolution chain.
#[derive(Debug, Clone)]
pub struct CallerContext {
    /// The calling agent's resolved `agent_id` (same validation as
    /// `crate::identity::resolve_agent_id`).
    pub agent_id: String,
    /// Optional `as_agent` — when set, visibility filtering runs as
    /// if this agent were the caller (Task 1.5 scope semantics).
    pub as_agent: Option<String>,
    /// Optional request correlator for audit trails. Opaque string;
    /// adapters may persist as metadata.
    pub request_id: Option<String>,
    /// #910 (SAL-level enforcement, 2026-05-19) — when true, the
    /// SAL-layer scope=private visibility filter is BYPASSED for this
    /// context. Reserved for operator-/admin-only call paths
    /// (migrate, full export, federation catchup, GC sweeps); MUST
    /// NOT be set by any tenant-facing handler. Default `false` — the
    /// safe-by-default posture per the CLAUDE.md NHI contract.
    pub bypass_visibility: bool,
    /// v0.9.0 G10.1 (#1827) — an optional macaroon capability token,
    /// parsed ONCE at the transport edge (MCP `capability` param /
    /// HTTP `X-AI-Memory-Capability` header / CLI `--capability`) and
    /// threaded to the governance gates, where a verified in-caveat
    /// token can flip a base `Deny`/`Pending` to `Allow`. Default
    /// `None` — byte-identical legacy behaviour.
    ///
    /// **Identity binding (the pinned `Agent(a)` caveat semantics):**
    /// the token's `Agent` caveat binds against the SAME principal
    /// string the coarse gate evaluates — i.e. whatever `agent_id`
    /// the gate call passes to `enforce_governance`/
    /// `enforce_governance_action`, NOT [`Self::effective_principal`]'s
    /// `as_agent` override. The joiner runs INSIDE the gates on the
    /// gate's own `agent_id` argument, so the binding cannot diverge
    /// from what the ACL authorised (closes the impersonation seam).
    pub capability: Option<crate::governance::capability::CapabilityToken>,
    /// #8443 (arXiv 2610.38209) - trusted-import flag. The SAL store strips a
    /// caller-supplied `content_principal` at ingress; when this flag is set the
    /// strip keeps the value already on the row. Set ONLY by the HTTP import
    /// handler AFTER `role_grounding::restamp_untrusted_import` has re-derived
    /// the value server-side. It carries the principal through and nothing else:
    /// it is not a bypass context and does not touch visibility or governance.
    pub keep_server_principal: bool,
}

impl CallerContext {
    /// Construct a caller context from a resolved agent id. Most
    /// callers use this directly; the richer builders are for tests.
    #[must_use]
    pub fn for_agent(agent_id: impl Into<String>) -> Self {
        Self {
            agent_id: agent_id.into(),
            as_agent: None,
            request_id: None,
            bypass_visibility: false,
            capability: None,
            keep_server_principal: false,
        }
    }

    /// Construct an operator-/admin-only context that BYPASSES the
    /// SAL-level scope=private visibility filter. Reserved for
    /// migrate, full export, federation catchup, GC sweeps —
    /// operator surfaces that must round-trip every row regardless
    /// of `metadata.scope`. Never call this from a tenant-facing
    /// handler.
    ///
    /// v0.7.0 #1062 (Agent-2 #9) — `for_admin_checked` (below) is
    /// the preferred constructor for handler-side use because it
    /// requires the caller to thread the `is_admin` bool from the
    /// handler's admin gate, surfacing the dependency in the type
    /// signature instead of relying on the CodeGraph allowlist
    /// precheck (which can't match a dynamic `caller.clone()`
    /// argument). The literal-arg form is still used by
    /// background paths (federation catchup, GC sweeps) where the
    /// admin posture is structural, not request-gated.
    #[must_use]
    pub fn for_admin(agent_id: impl Into<String>) -> Self {
        Self {
            agent_id: agent_id.into(),
            as_agent: None,
            request_id: None,
            bypass_visibility: true,
            capability: None,
            keep_server_principal: false,
        }
    }

    /// #8443 - mark this context as a trusted import whose `content_principal`
    /// was server-stamped by `restamp_untrusted_import`; the SAL ingress strip
    /// then keeps it. Only the HTTP import handler calls this.
    #[must_use]
    pub fn with_server_stamped_principal(mut self) -> Self {
        self.keep_server_principal = true;
        self
    }

    /// v0.9.0 G10.1 (#1827) — attach an edge-parsed capability token to
    /// this context (builder style). `None` is the identity (legacy).
    #[must_use]
    pub fn with_capability(
        mut self,
        capability: Option<crate::governance::capability::CapabilityToken>,
    ) -> Self {
        self.capability = capability;
        self
    }

    /// v1.0.0 #3507 — the calibration audience this context authorises.
    ///
    /// Sited on `CallerContext` (not duplicated per adapter) so the sqlite
    /// and postgres arms of [`MemoryStore::calibrate_confidence_report`]
    /// cannot disagree about who sees what — the #951 one-predicate rule
    /// applied to the gate itself.
    ///
    /// # Errors
    ///
    /// Propagates [`crate::confidence::calibrate::CalibrationAudience::for_caller`]'s
    /// fail-closed refusal when the effective principal is not a usable
    /// identity.
    pub fn calibration_audience(
        &self,
    ) -> Result<crate::confidence::calibrate::CalibrationAudience, String> {
        if self.bypass_visibility {
            return Ok(crate::confidence::calibrate::CalibrationAudience::admin());
        }
        crate::confidence::calibrate::CalibrationAudience::for_caller(self.effective_principal())
    }

    /// v0.7.0 #1062 (Agent-2 #9) — admin-context constructor that
    /// REQUIRES the caller to thread an `is_admin` bool. Returns
    /// the admin-bypass context when `is_admin` is true and a
    /// tenant-scoped agent context when false. Use this from
    /// tenant-facing handlers that may need admin-mode access for
    /// admin-tagged callers — the `is_admin` argument forces the
    /// type-level dependency so a future refactor that moves the
    /// `for_admin` call earlier in the function (or removes the
    /// gate) becomes a compile error rather than a silent
    /// privilege escalation.
    #[must_use]
    pub fn for_admin_checked(agent_id: impl Into<String>, is_admin: bool) -> Self {
        if is_admin {
            Self::for_admin(agent_id)
        } else {
            Self::for_agent(agent_id)
        }
    }

    /// The effective principal used by SAL-layer visibility filtering.
    /// Returns `as_agent` when set (Task 1.5 — operator-impersonates-
    /// agent), else `agent_id`. See `is_visible_to_caller`.
    #[must_use]
    pub fn effective_principal(&self) -> &str {
        self.as_agent.as_deref().unwrap_or(&self.agent_id)
    }
}

/// #910 (security-medium, 2026-05-19 — SAL-level enforcement) — the
/// canonical scope=private visibility predicate. Every SAL adapter
/// query method that returns [`Memory`] rows runs the result set
/// through this filter so a caller authenticated as `bob` cannot
/// enumerate `alice`'s scope=private rows by any path (list, search,
/// recall_hybrid, get, find_paths, export, etc.). Per the operator
/// directive (pm-v3, memory `cd8ede94`), the SAL layer is the
/// load-bearing enforcement surface; the handler-level filters in
/// `src/handlers/memories_query.rs` + `src/handlers/kg.rs` are
/// kept as belt-and-suspenders defense-in-depth.
///
/// Visibility rule (mirrors `storage::is_visible_to_agent` + the
/// generated `scope_idx` column's COALESCE-to-`private` default):
/// a row is visible iff
///   `metadata.scope != "private"` (rows w/o the field are private
///   by the CLAUDE.md NHI contract) OR
///   `metadata.agent_id == caller`.
///
/// The `caller` argument is typically [`CallerContext::effective_principal`]
/// so the `as_agent` override (operator-impersonates-agent) flows
/// through correctly.
/// #951 (Track A QC sweep, 2026-05-20) — single canonical
/// implementation lives at `crate::visibility::is_visible_to_caller`.
/// This re-export preserves the existing call-site shape (`crate::
/// store::is_visible_to_caller`) used by the SAL adapter ports and
/// substrate code so the move is a no-op for callers.

/// #9466 — `IntegrityFailed` detail prefix of the `delete_link` refusal for
/// a present endpoint whose owner cannot be read. The endpoint follows.
pub(crate) const DELETE_LINK_UNREADABLE_OWNER: &str =
    "delete_link refused: unreadable owner metadata on the";
/// #9466 — the endpoint names the refusal detail carries (the shared
/// predicate's names, so the HTTP log and the SAL error agree).
pub(crate) const DELETE_LINK_ENDPOINT_SOURCE: &str =
    crate::identity::owner_stamp::UNLINK_ENDPOINT_SOURCE;
/// #9466 — see [`DELETE_LINK_ENDPOINT_SOURCE`].
pub(crate) const DELETE_LINK_ENDPOINT_TARGET: &str =
    crate::identity::owner_stamp::UNLINK_ENDPOINT_TARGET;
/// #9466 — `to_store_err` / `box_err` context of the two owner reads, the
/// same words on both backends.
pub(crate) const DELETE_LINK_SOURCE_LOOKUP: &str = "delete_link source owner lookup";
/// #9466 — see [`DELETE_LINK_SOURCE_LOOKUP`].
pub(crate) const DELETE_LINK_TARGET_LOOKUP: &str = "delete_link target owner lookup";

/// v1.0.0 #3275 / #9466 — the SAL `delete_link` caller-owns gate both
/// adapters call, over the endpoint rows AS READ (each
/// [`LinkEndpoint::Absent`] or present with its owner stamps; a FAILED read
/// never reaches here — the adapter returns that error and deletes nothing).
///
/// The decision is [`crate::identity::owner_stamp::unlink_verdict`], the ONE
/// predicate the HTTP `DELETE /api/v1/links` gate also takes, so the SAL and
/// the handler refuse exactly the same set:
///
///   * the `daemon` sentinel, the stamped owner of EITHER endpoint, or the
///     addressee of a source that is not unstamped → `Ok(true)` (sever);
///   * an absent endpoint row → `Ok(false)`, the same "no edge removed" a
///     non-owner gets (#9466 E-1: no `NotFound`, no distinct text). An
///     absent row is never read as an unstamped one;
///   * both rows present and an owner stamp malformed →
///     [`StoreError::IntegrityFailed`] naming the endpoint;
///   * both rows present and unstamped with NO source addressee (or the
///     caller is the addressee of an unstamped source) →
///     [`crate::identity::owner_stamp::admit_unstamped`] (UNLINK funnel), so
///     `AI_MEMORY_UNSTAMPED_MUTATION=refuse` refuses it (#9466 E-3/E-4);
///   * anything else → `Ok(false)`.
///
/// `agent_id` is a CLAIMED identity, so this gate's strength is bounded by
/// caller attestation (#48) — it closes the cross-id gap, not impersonation.
///
/// # Errors
///
/// [`StoreError::IntegrityFailed`] as described above.
pub(crate) fn delete_link_gate(
    source: LinkEndpoint<'_>,
    target: LinkEndpoint<'_>,
    source_id: &str,
    caller: &str,
    site: crate::identity::owner_stamp::MutationSite,
) -> StoreResult<bool> {
    delete_link_gate_with_mode(
        source,
        target,
        source_id,
        caller,
        site,
        crate::identity::owner_stamp::mode(),
    )
}

/// [`delete_link_gate`] under an explicit #3124 `mode`, so a cell pins the
/// `refuse` posture without mutating the process environment.
pub(crate) fn delete_link_gate_with_mode(
    source: LinkEndpoint<'_>,
    target: LinkEndpoint<'_>,
    source_id: &str,
    caller: &str,
    site: crate::identity::owner_stamp::MutationSite,
    mode: crate::identity::owner_stamp::UnstampedMutationMode,
) -> StoreResult<bool> {
    use crate::identity::owner_stamp::{UnlinkVerdict, unlink_verdict_with_mode};
    match unlink_verdict_with_mode(source, target, source_id, caller, site, mode) {
        UnlinkVerdict::Admit => Ok(true),
        UnlinkVerdict::Refuse => Ok(false),
        UnlinkVerdict::Unreadable(endpoint) => Err(StoreError::IntegrityFailed {
            detail: format!("{DELETE_LINK_UNREADABLE_OWNER} {endpoint}"),
        }),
    }
}

pub(crate) use crate::identity::owner_stamp::LinkEndpoint;

/// #9466 — the SQL of one `delete_link` owner read. In a test build a cell
/// can arm a read fault for ONE row id (so concurrent cells never see it):
/// the read then runs against a relation that does not exist, which fails
/// on both backends through the real error path.
#[must_use]
pub(crate) fn delete_link_owner_sql(id: &str, sql: &'static str) -> &'static str {
    #[cfg(test)]
    if delete_link_owner_9466::take_read_fault(id) {
        return delete_link_owner_9466::READ_FAULT_SQL;
    }
    let _ = id;
    sql
}

#[cfg(test)]
#[path = "delete_link_owner_9466_tests.rs"]
pub(crate) mod delete_link_owner_9466;

// ---------------------------------------------------------------------------
// #3176 — backend-blind `clear_namespace_standard` authorization core
// ---------------------------------------------------------------------------

/// #3176 — the resolved state of a namespace's governance standard, as read
/// by an adapter immediately BEFORE it decides whether a
/// `clear_namespace_standard` may proceed.
///
/// The three states are what the #1777 owner gate + the #2545 fail-closed
/// unresolvable-standard arm actually discriminate on, and they are the ONLY
/// backend-specific part of that decision: postgres reads them with
/// `EXISTS(...)` + a `JOIN … metadata->>'agent_id'`, sqlite with
/// `SELECT 1 …` + a `JOIN … json_extract(metadata, '$.agent_id')`. Everything
/// downstream of the read — who may clear, and with exactly which refusal
/// text — lives once in [`authorize_clear_namespace_standard`] so the two
/// adapters cannot drift apart again (they had: pg enforced both arms, the
/// sqlite SAL adapter enforced neither).
///
/// Keeping row-presence and owner-nullness SEPARABLE is load-bearing (#2704-F2):
/// collapsing them makes an UNOWNED standard look UNRESOLVABLE and refuses a
/// clear that must be allowed.
pub(crate) use crate::visibility::{NamespaceStandardBinding, NamespaceStandardOp};

/// #2545 — wire-pinned refusal text for a clear against an UNRESOLVABLE
/// standard. ONE declaration site (pm-v3.1 no-scattered-literal rule) shared
/// by both adapters so the refusal is byte-identical whichever backend serves
/// the request. Lifted verbatim from `store::postgres` when the sqlite SAL
/// adapter gained the mirror gate (#3176).
pub(crate) const REASON_CLEAR_STANDARD_UNRESOLVABLE: &str = "cannot clear namespace standard: the bound standard memory is \
     unresolvable (severed or dangling). Re-point the standard \
     first, then clear — or use an admin/bypass surface.";

/// #1777 — wire-pinned refusal text for a clear by a caller who is not the
/// bound standard's owner. Sibling of [`REASON_CLEAR_STANDARD_UNRESOLVABLE`].
pub(crate) fn reason_clear_standard_not_owner() -> String {
    // #3407 — the recorded owner is NOT part of the reason: the reason is
    // what the refused caller reads (via `StoreError::PermissionDenied` on
    // both adapters and `postgres_gate::store_err_to_response`), and naming
    // the owner there is the identity oracle #3426 closed for memories.
    crate::errors::msg::CALLER_DOES_NOT_OWN_NAMESPACE_STANDARD.to_string()
}

/// #3176 / #3758 — the ONE authorization decision for mutating a namespace's
/// standard binding, SET and CLEAR alike, on both adapters, mapped to the SAL
/// error type. The decision itself is
/// [`crate::visibility::namespace_standard_mutation_admission`] (ungated, so
/// the MCP / HTTP sqlite funnels that hold the connection directly run the
/// same predicate on a default-features build).
///
/// # Errors
///
/// [`StoreError::PermissionDenied`] with the `action` = the op's label and
/// the reason = `errors::msg::CALLER_DOES_NOT_OWN_NAMESPACE_STANDARD` (a
/// foreign named owner) or `REASON_CLEAR_STANDARD_UNRESOLVABLE` (CLEAR on an
/// unresolvable binding).
pub(crate) fn authorize_namespace_standard_mutation_for(
    caller: &str,
    bypass: bool,
    namespace: &str,
    binding: &NamespaceStandardBinding,
    op: NamespaceStandardOp,
) -> StoreResult<()> {
    use crate::visibility::NamespaceStandardRefusal;
    crate::visibility::namespace_standard_mutation_admission(caller, bypass, namespace, binding, op)
        .map_err(|refusal| StoreError::PermissionDenied {
            action: op.label().to_string(),
            target: namespace.to_string(),
            reason: match refusal {
                NamespaceStandardRefusal::NotOwner => reason_clear_standard_not_owner(),
                NamespaceStandardRefusal::Unresolvable => {
                    REASON_CLEAR_STANDARD_UNRESOLVABLE.to_string()
                }
            },
        })
}

/// [`authorize_namespace_standard_mutation_for`] over a [`CallerContext`].
///
/// # Errors
///
/// As [`authorize_namespace_standard_mutation_for`].
pub(crate) fn authorize_namespace_standard_mutation(
    ctx: &CallerContext,
    namespace: &str,
    binding: &NamespaceStandardBinding,
    op: NamespaceStandardOp,
) -> StoreResult<()> {
    authorize_namespace_standard_mutation_for(
        ctx.effective_principal(),
        ctx.bypass_visibility,
        namespace,
        binding,
        op,
    )
}

/// #4356 — map the shared SET verdict's refusal to the SAL error type.
pub(crate) fn set_refusal_to_store_err(
    refusal: crate::ns_standard_ancestor::SetRefusal,
    namespace: &str,
) -> StoreError {
    StoreError::PermissionDenied {
        action: NamespaceStandardOp::Set.label().to_string(),
        target: namespace.to_string(),
        reason: crate::ns_standard_ancestor::refusal_reason(refusal).to_string(),
    }
}

/// #3176 — the CLEAR arm of [`authorize_namespace_standard_mutation`].
///
/// # Errors
///
/// As [`authorize_namespace_standard_mutation_for`].
pub(crate) fn authorize_clear_namespace_standard(
    ctx: &CallerContext,
    namespace: &str,
    binding: &NamespaceStandardBinding,
) -> StoreResult<()> {
    authorize_namespace_standard_mutation(ctx, namespace, binding, NamespaceStandardOp::Clear)
}

bitflags! {
    /// Capability flags advertised by each adapter. Enables feature
    /// detection at runtime so the upper layers can degrade gracefully
    /// rather than error on unsupported ops.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct Capabilities: u32 {
        /// Adapter supports `begin_transaction` for multi-op atomicity.
        const TRANSACTIONS         = 0b0000_0001;
        /// Native vector search (pgvector, HNSW index inside adapter,
        /// etc.) rather than fallback via this crate's `crate::hnsw`.
        const NATIVE_VECTOR        = 0b0000_0010;
        /// Adapter supports full-text search without an external index.
        const FULLTEXT             = 0b0000_0100;
        /// Adapter persists across process restarts (excludes
        /// `InMemoryStore` test doubles).
        const DURABLE              = 0b0000_1000;
        /// Adapter supports strong (linearizable) reads. Eventual-
        /// consistency adapters clear this bit.
        const STRONG_CONSISTENCY   = 0b0001_0000;
        /// Adapter honors native TTL expiry without application-level
        /// sweeps.
        const TTL_NATIVE           = 0b0010_0000;
        /// Adapter supports atomic multi-row writes (batch insert
        /// under one transaction).
        const ATOMIC_MULTI_WRITE   = 0b0100_0000;
    }
}

/// A unit-of-work handle. Acquired via `MemoryStore::begin_transaction`.
///
/// Closing semantics:
/// - Calling `commit()` finalizes the transaction and releases the
///   handle.
/// - Dropping without commit aborts (rollback).
/// - `Drop::drop` is best-effort; adapters that can fail at rollback
///   time MUST log but NOT panic.
#[async_trait::async_trait]
pub trait Transaction: Send {
    /// Commit the transaction. On success the handle is consumed.
    async fn commit(self: Box<Self>) -> StoreResult<()>;
    /// Explicitly roll back. Same effect as drop but surfaces any
    /// backend error to the caller.
    async fn rollback(self: Box<Self>) -> StoreResult<()>;
}

/// v1.0.0 #2580 — one exact `metadata.<key> == "<value>"` narrowing pair
/// for the [`Filter::metadata_eq`] axis.
///
/// Semantics are deliberately NARROW and identical on every adapter: the
/// row matches iff its `metadata` object carries `key` at the TOP LEVEL
/// with a JSON **string** value byte-equal to `value`. A numeric, null,
/// array, object, or absent value never matches — exactly the Rust
/// predicate `m.metadata.get(key).and_then(Value::as_str) == Some(value)`
/// that the pre-#2580 `memory_load_family` postgres branch applied
/// in-process over a 1000-row prefetch.
///
/// Adapter implementations:
/// - postgres → `metadata @> jsonb_build_object($k::text, $v::text)`,
///   served by the pre-existing `memories_metadata_gin` GIN index
///   (measured 0.29 ms vs 17.8 ms for the non-indexable
///   `metadata->>'family' = $v` shape on the 8k-row Atlas corpus).
/// - sqlite → `EXISTS (SELECT 1 FROM json_each(memories.metadata)
///   WHERE json_each.key = ? AND json_each.value = ? AND json_each.type
///   = 'text')`, mirroring the sibling `tags_any` `json_each` fragment.
///
/// Both bind the KEY as a query parameter (never string-interpolated into
/// a JSON path), so no key value can alter the shape of the predicate.
///
/// **Fail-closed contract for callers.** This axis is a performance
/// pushdown, never the sole correctness gate. A caller that relies on the
/// narrowing MUST re-apply the equivalent Rust predicate to the returned
/// rows — the same belt-and-suspenders discipline
/// [`MemoryStore::list`]'s postgres implementation uses for the
/// scope=private visibility clause. That makes the pushdown STRICTLY
/// NARROWING: a hypothetical adapter that ignored the axis could then
/// only DEGRADE (return fewer rows), never widen the result set with rows
/// the caller did not ask for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MetadataEq {
    /// Top-level `metadata` object key.
    pub key: String,
    /// Required JSON-string value at `key`.
    pub value: String,
}

impl MetadataEq {
    /// Build a narrowing pair.
    #[must_use]
    pub fn new(key: impl Into<String>, value: impl Into<String>) -> Self {
        Self {
            key: key.into(),
            value: value.into(),
        }
    }

    /// True when `mem`'s metadata satisfies this pair. The canonical
    /// in-process twin of the SQL predicate every adapter pushes down —
    /// callers use it for the mandatory fail-closed re-check.
    #[must_use]
    pub fn matches(&self, mem: &crate::models::Memory) -> bool {
        mem.metadata
            .get(&self.key)
            .and_then(serde_json::Value::as_str)
            == Some(self.value.as_str())
    }
}

/// v1.0.0 #3464 — run the full DURABLE bind handshake through a `MemoryStore`
/// for a caller that HOLDS the candidate private key.
///
/// The SAL twin of `storage::prove_possession_with_conn`: issue a challenge,
/// sign it, consume it, verify. Not a bypass — the public key is DERIVED from
/// `signing_key`, so it can only mint a proof for a key the caller holds.
///
/// # Errors
///
/// Propagates the adapter's issue/consume failures, and fails closed if the
/// freshly-issued challenge cannot be consumed.
pub async fn prove_possession_via_store(
    store: &dyn MemoryStore,
    ctx: &CallerContext,
    agent_id: &str,
    signing_key: &ed25519_dalek::SigningKey,
) -> StoreResult<crate::identity::pubkey_bind::PossessionProof> {
    use crate::identity::pubkey_bind::{PossessionProof, sign_bind_challenge};
    let pubkey_b64 = crate::identity::keypair::encode_public_base64(&signing_key.verifying_key());
    let issuer = crate::identity::sentinels::DAEMON_PRINCIPAL;
    let issued = store
        .issue_pubkey_bind_challenge(ctx, agent_id, &pubkey_b64, issuer)
        .await?;
    let signature = sign_bind_challenge(signing_key, &issued);
    let taken = store
        .consume_pubkey_bind_challenge(ctx, agent_id, &issued.nonce_b64)
        .await?
        .ok_or_else(|| StoreError::InvalidInput {
            detail: "bind challenge expired before it could be answered".to_string(),
        })?;
    PossessionProof::verify_challenge_response(taken, agent_id, &pubkey_b64, &signature).map_err(
        |e| StoreError::InvalidInput {
            detail: crate::errors::msg::pubkey_bind_refused(e),
        },
    )
}

/// Filter shape passed to `list` / `search` / `recall`. Each field
/// narrows the result set; `None` / empty means "don't narrow on this
/// axis".
///
/// #3294 / API-07 — `#[non_exhaustive]` so a later axis is a
/// non-breaking change. In-crate literals MUST use
/// `..Default::default()` (or `..Filter::default()`); a missing `..`
/// is a compile error, which is the cascade this pin prevents.
#[derive(Debug, Default, Clone)]
#[non_exhaustive]
pub struct Filter {
    pub namespace: Option<String>,
    pub tier: Option<Tier>,
    pub tags_any: Vec<String>,
    pub agent_id: Option<String>,
    pub since: Option<chrono::DateTime<chrono::Utc>>,
    pub until: Option<chrono::DateTime<chrono::Utc>>,
    /// v1.0.0 #1834 — claim-bitemporal AS-OF: RFC3339 point in VALID-time.
    /// Narrows to claims asserted to hold at this instant (`valid_from <=
    /// valid_at` AND `valid_until` unset-or-`> valid_at`, end-exclusive).
    /// DISTINCT from `since`/`until` (which bound `created_at`). `None` = no
    /// valid-time filter.
    pub valid_at: Option<String>,
    pub limit: usize,
    /// v1.0.0 #1876 — OFFSET for paged listing over a STABLE-ordered source.
    /// Both adapters order by `priority DESC, updated_at DESC, id ASC` (a
    /// UNIQUE `id` final tiebreak — `build_list_query` on sqlite, the
    /// `COLLATE "C"` clause on postgres), so a static source paged by
    /// incrementing `offset` by the prior page length walks the full result
    /// set with NO skips or duplicates. Threaded into each backend's
    /// `LIMIT ... OFFSET` bind. Defaults to `0` (`#[derive(Default)]`), so
    /// every existing `..Filter::default()` / `..Default::default()` call
    /// site is byte-identical. Set by the migrate paginator
    /// (`crate::migrate`); the recall path leaves it at 0.
    pub offset: usize,
    /// v1.0.0 #2167 §3 — the live embedder's space fingerprint for a
    /// semantic `recall_hybrid`. `Some(fp)` gates every stored vector
    /// against `fp` so recall never scores a vector from a different
    /// embedding space (sqlite via `cosine_similarity_space_checked`;
    /// postgres via the `AND embedding_space = $fp` SQL predicate).
    /// `None` = keyword-only / no active embedder (gate skipped —
    /// semantic scoring is moot without an active space). Threaded via
    /// `Filter` (not a new positional trait param) so the many existing
    /// `recall_hybrid` call sites that build a `Filter` are unchanged.
    /// Set ONLY on the recall path; ignored by `list` / `search`.
    pub active_embedding_space: Option<String>,
    /// v1.0.0 #2580 — exact top-level `metadata.<key> == "<value>"`
    /// narrowing, pushed into SQL by BOTH adapters. `None` = no narrowing
    /// (byte-identical to pre-#2580 behaviour on every existing call
    /// site, which construct `Filter` with `..Default::default()` or an
    /// explicit `metadata_eq: None`).
    ///
    /// Honoured by `list` on both backends. See [`MetadataEq`] for the
    /// exact semantics and the MANDATORY caller-side fail-closed
    /// re-check.
    pub metadata_eq: Option<MetadataEq>,
    /// v1.0.0 #3185 / #3127 — exact `memories.source_uri` narrowing on
    /// the keyword-search path (sqlite `db::search_with_source_uri`,
    /// postgres `PostgresStore::search_with_source_uri`). `None` = no
    /// narrowing (byte-identical to every pre-fix `search` call site,
    /// which construct `Filter` with `..Default::default()`).
    ///
    /// Honoured by `search` on both adapters. Ignored by `list` /
    /// `recall_hybrid` — those surfaces do not expose a source_uri
    /// filter. Empty string is treated as `None` by the HTTP parser
    /// before it reaches this field.
    pub source_uri: Option<String>,
    /// v1.0.0 — skip the `recall_hybrid` access-ledger append.
    ///
    /// Default `false` (`#[derive(Default)]`): SAL / MCP / CLI callers
    /// that invoke `recall_hybrid` directly still get one observation
    /// per returned row (#3180 postgres twin of the sqlite SAL append).
    /// Set `true` ONLY when the caller will record the POST-filter set
    /// itself — the HTTP postgres handler applies form-4 / kinds /
    /// rerank / session-recency AFTER `recall_hybrid` returns, then
    /// writes the ledger under the `recall_id` echoed in the response.
    /// Without this flag, HTTP postgres double-counted every hit
    /// (SAL append + handler append, two `recall_id`s) and the access
    /// fold amplified recall 2× — the #3266 echo-amplifier class.
    /// Honoured by `recall_hybrid` on both adapters. Ignored by `list`
    /// / `search`. Existing `..Default::default()` call sites are
    /// byte-identical.
    pub skip_access_ledger: bool,
}

impl Filter {
    /// #3294 / API-22 — out-of-crate constructor twin of [`Default`].
    /// Integration tests and downstream cannot use a struct literal on a
    /// `#[non_exhaustive]` type (E0639); they call this then assign fields.
    /// In-crate literals still use `Filter { ..Default::default() }`.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }
}

/// The core trait. Every backend implements this; ai-memory's HTTP /
/// MCP / CLI handlers depend only on `dyn MemoryStore`.
///
/// ## SAL-level scope=private visibility (issue #910, 2026-05-19)
///
/// Every query method that returns [`Memory`] rows MUST drop rows the
/// caller cannot see per the scope=private rule. The canonical
/// predicate is `is_visible_to_caller`; the resolved principal is
/// [`CallerContext::effective_principal`]. Adapter implementations
/// apply this filter post-fetch (correctness-equivalent to a SQL
/// WHERE clause for limit-bounded result sets) so a caller
/// authenticated as `bob` cannot enumerate `alice`'s scope=private
/// rows by ANY query path — list, search, recall_hybrid, get,
/// find_paths, list_memories_updated_since, export_memories, etc.
///
/// This is the load-bearing enforcement surface (per pm-v3,
/// memory `cd8ede94`); the handler-level filters in
/// `src/handlers/memories_query.rs` + `src/handlers/kg.rs` are
/// kept as belt-and-suspenders defense-in-depth.
///
/// Future trait additions: any new query method that returns
/// `Memory` (or memory ids that resolve to memories) MUST inherit
/// this filter — either by accepting a `&CallerContext` and routing
/// through `is_visible_to_caller`, or by documenting an
/// admin-/operator-only contract that bypasses the filter.
/// #10400 — Input to [`MemoryStore::import_rows`]: one atomic admin import
/// batch (memories, links, and optional `memory_atom_columns[]` sidecar).
#[derive(Debug, Clone)]
pub struct AdminImportRequest {
    /// Authenticated admin caller (`X-Agent-Id` after `require_admin`).
    pub caller: String,
    /// Raw wire memories (before restamp / attestation reconcile / validation / governance).
    pub memories: Vec<Memory>,
    /// Links to restore inside the same transaction.
    pub links: Vec<MemoryLink>,
    /// Optional `memory_atom_columns[]` sidecar entries (already bundle-checked).
    pub atom_entries: Vec<crate::portability::dto::AtomColumnsDto>,
    /// #10402 — Optional `agent_lineage` records to stage & verify atomically
    /// inside the same transaction (empty when omitted).
    pub agent_lineage: Vec<crate::portability::dto::LineageDto>,
    /// #10402 — Optional `signed_events` witness rows accompanying `agent_lineage`.
    pub signed_events: Vec<crate::portability::dto::SignedEventDto>,
    /// #10646 (`G-16`) — Quarantine imported rows lacking verified `agent_attested` provenance.
    pub quarantine_unverified: bool,
}

/// #10400 — Result of one committed [`MemoryStore::import_rows`] transaction.
#[derive(Debug)]
pub struct AdminImportOutcome {
    /// Number of memories imported.
    pub imported: usize,
    /// IDs of stored memories (for post-commit federation fan-out read-back).
    pub stored_ids: Vec<String>,
    /// Links landed (for post-commit federation fan-out).
    pub landed_links: Vec<MemoryLink>,
    /// Link restoration receipt (applied / lowered / relabeled / skipped / warnings).
    pub link_receipt: crate::portability::link_restore::LinkReceipt,
    /// Per-row non-fatal errors (validation, governance deny, forged sig, insert error).
    pub errors: Vec<String>,
    /// Rows parked pending governance approval.
    pub pending: Vec<serde_json::Value>,
    /// Count of unproven `_agents` pubkey bindings stripped (#3464).
    pub pubkey_bindings_stripped: usize,
    /// Absent `atom_of` parents summary when `atom_entries` was non-empty (#10411).
    pub atoms_absent: Option<crate::portability::atom_columns::AtomParentsAbsent>,
    /// #10402 — Number of `agent_lineage` rows staged when `agent_lineage` was provided.
    pub agent_lineage_staged: usize,
    /// #10402 — Number of `_agents` key bindings rebound from verified `agent_lineage`.
    pub lineage_rebound: usize,
    /// #10402 — Lineage rebind audit warnings (agent id + verified key fingerprint).
    pub lineage_warnings: Vec<String>,
    /// #10646 (`G-16`) — Memories landed `Quarantined` under `quarantine_unverified`.
    pub quarantined_unverified: usize,
}

/// #10402 — Input to [`MemoryStore::import_lineage`]: one atomic identity-lineage
/// restore batch (`_agents` memories carrying pre-strip claimed bindings, raw
/// `agent_lineage` records, and their `signed_events` witness rows).
#[derive(Debug, Clone)]
pub struct LineageImportRequest {
    /// Authenticated admin caller (`CallerContext::agent_id`).
    pub caller: String,
    /// `_agents` memories carrying pre-strip claimed `agent_pubkey` /
    /// `pubkey_bound_at` (stripped before insert per `#3464` and rebound ONLY
    /// from a verified `agent_lineage` chain walk).
    pub memories: Vec<Memory>,
    /// Raw `agent_lineage` DTOs to stage byte-for-byte.
    pub agent_lineage: Vec<crate::portability::dto::LineageDto>,
    /// Raw `signed_events` witness rows carrying the lineage payload hashes.
    pub signed_events: Vec<crate::portability::dto::SignedEventDto>,
}

/// #10402 — Result of one committed [`MemoryStore::import_lineage`] transaction.
#[derive(Debug, Clone, Default)]
pub struct LineageImportOutcome {
    /// Number of `agent_lineage` rows staged (including idempotent matches).
    pub agent_lineage_staged: usize,
    /// Number of `signed_events` witness rows staged (including idempotent matches).
    pub signed_events_staged: usize,
    /// Number of `_agents` key bindings rebound from verified `agent_lineage`.
    pub rebound: usize,
    /// Post-stage `LineageCheck` verdict label (`not_detected` / `revoked`).
    pub lineage_verdict: String,
    /// Rebind warnings naming each rebound agent id and verified key fingerprint.
    pub warnings: Vec<String>,
}

/// #956 / #8443 — Shared provenance restamp for `POST /api/v1/import` on both
/// SQLite and PostgreSQL backends. Stamps `metadata.agent_id = caller`,
/// preserves a differing original claim under `metadata.imported_from_agent_id`,
/// and re-derives `content_principal` via `role_grounding::restamp_untrusted_import`.
/// Returns the original `metadata.agent_id` claim before restamping.
pub(crate) fn restamp_imported_agent_id(mem: &mut Memory, caller: &str) -> Option<String> {
    if !mem.metadata.is_object() {
        mem.metadata = serde_json::json!({});
    }
    let mut original: Option<String> = None;
    if let Some(obj) = mem.metadata.as_object_mut() {
        original = obj
            .get("agent_id")
            .and_then(serde_json::Value::as_str)
            .map(ToString::to_string);
        obj.insert(
            "agent_id".to_string(),
            serde_json::Value::String(caller.to_string()),
        );
        if let Some(orig) = original.as_ref()
            && orig != caller
        {
            obj.insert(
                crate::models::field_names::IMPORTED_FROM_AGENT_ID.to_string(),
                serde_json::Value::String(orig.clone()),
            );
        }
        // #8443 (arXiv 2610.38209) - never keep a claimed content_principal.
        crate::role_grounding::restamp_untrusted_import(obj, original.as_deref(), caller);
    }
    original
}

#[async_trait::async_trait]
pub trait MemoryStore: Send + Sync {
    /// Capability bits advertised by this adapter. Stable across the
    /// process lifetime.
    fn capabilities(&self) -> Capabilities;

    /// Observe the active writer's commit durability for a receipt (#3555).
    ///
    /// # Errors
    /// Unsupported adapters fail closed; concrete adapters propagate observation errors.
    async fn write_durability(&self) -> StoreResult<crate::write_receipt::WriteDurability> {
        Err(StoreError::UnsupportedCapability {
            capability: "write_durability".to_owned(),
        })
    }

    /// v1.0.0 #10021 — dump every table of the store into `data` (binary
    /// COPY segments in a stable order, one snapshot) and return the manifest
    /// body to sign. Only the PostgreSQL adapter implements it; SQLite keeps
    /// its file-level backup.
    ///
    /// # Errors
    /// Adapters without a native dump fail closed with `UnsupportedCapability`.
    async fn native_backup(
        &self,
        data: std::fs::File,
    ) -> StoreResult<native_backup::NativeDumpBody> {
        drop(data);
        Err(StoreError::UnsupportedCapability {
            capability: "NATIVE_BACKUP".to_owned(),
        })
    }

    /// v1.0.0 #10021 — load a verified native backup into an empty, freshly
    /// migrated store in one transaction. The argument can only come from
    /// [`native_backup::verify_pg_backup`], so no unverified byte is written.
    ///
    /// # Errors
    /// Adapters without a native restore fail closed with `UnsupportedCapability`.
    async fn native_restore(
        &self,
        backup: native_backup::VerifiedPgBackup,
    ) -> StoreResult<native_backup::NativeRestoreReport> {
        drop(backup);
        Err(StoreError::UnsupportedCapability {
            capability: "NATIVE_RESTORE".to_owned(),
        })
    }

    /// v0.7.0.1 S75 — return the highest applied DB schema-migration
    /// version (the integer recorded in `schema_version.MAX(version)`)
    /// from the underlying store. Surfaced through
    /// `/api/v1/capabilities.db_schema_version` so operators can confirm
    /// at runtime whether a deployed daemon's DB is on the schema the
    /// binary expects. The target is whatever the `CURRENT_SCHEMA_VERSION`
    /// constant on each adapter declares (`crate::storage::migrations`
    /// for sqlite, `crate::store::postgres` for postgres) — the literal
    /// is deliberately NOT restated here, because a hand-copied number
    /// goes stale the moment the ladder advances (it read "28" against a
    /// live `CURRENT_SCHEMA_VERSION` of 87 until #2405).
    ///
    /// Default returns `0` so adapters that don't track a numeric
    /// migration ladder (a future in-memory test adapter, etc.) round-
    /// trip cleanly — clients that interpret `0` as "unknown / empty"
    /// can branch off the typed value without parsing magic strings.
    /// Adapters with real migration ladders (sqlite, postgres) MUST
    /// override this method with a live lookup against their own
    /// `schema_version` table.
    async fn schema_version(&self) -> StoreResult<i64> {
        Ok(0)
    }

    /// PR-C pg-parity (5-agent vote `4d3ea1c5`) — the knowledge-graph
    /// traversal backend this adapter resolves at connect time, surfaced
    /// through `/api/v1/capabilities.kg_backend` so operators can confirm
    /// whether a live daemon runs AGE Cypher or the recursive-CTE fallback
    /// without reading the boot log.
    ///
    /// Default is [`KgBackend::Cte`] — every SQLite deployment traverses
    /// `memory_links` via recursive CTE and has no AGE, so the default is
    /// the truth for the sqlite adapter (and any future non-AGE adapter).
    /// `PostgresStore` overrides this to return the value it detected at
    /// connect time (`age` when the `age` extension is installed, else
    /// `cte`). Sticky for the process lifetime — no per-call re-probe.
    fn kg_backend(&self) -> KgBackend {
        KgBackend::Cte
    }

    /// Store a memory. The `ctx` supplies the calling agent; the
    /// `Memory.metadata.agent_id` field is authoritative over any
    /// client-supplied value.
    async fn store(&self, ctx: &CallerContext, memory: &Memory) -> StoreResult<String>;

    /// Store a memory together with its pre-computed embedding vector.
    /// v0.7.0 Wave-3 Continuation 5 — semantic recall on postgres-
    /// backed daemons relies on `memories.embedding` being populated
    /// at write time, so `PostgresStore` overrides this to bind the vector
    /// into the INSERT.
    /// #2167 — `space` is the fingerprint of the embedding space the
    /// supplied `_embedding` lives in (the LIVE embedder's
    /// [`crate::embeddings::Embed::space_fingerprint`]). It travels in the
    /// SAME call as the vector so an adapter that persists the vector stamps
    /// its provenance atomically — a stored vector can never end up with a
    /// stale / absent stamp (the §2 same-statement rule; the write-side twin
    /// of the recall `AND embedding_space = $fp` gate). `space` MUST be
    /// `Some` whenever `_embedding` is `Some`; `None` clears both.
    ///
    /// # Errors
    ///
    /// v1.0.0 #2638 — the default is [`StoreError::UnsupportedCapability`],
    /// matching the convention every other optional method on this trait
    /// already follows. It used to forward to [`Self::store`], SILENTLY
    /// DISCARDING `embedding` + `space` — a drop of a DATA-BEARING argument
    /// that returned SUCCESS, i.e. the #2444 false-success class
    /// pre-installed and waiting for its first caller. `SqliteStore`
    /// deliberately does NOT implement it: the sqlite create funnel writes
    /// the vector out-of-band after the row lands (see
    /// `SqliteStore::store_with_embedding_no_overwrite`), and the sqlite
    /// bulk path is `handlers::bulk::bulk_create_sqlite`, which never routes
    /// here. A caller that reaches this on sqlite is misrouted, and a loud
    /// refusal is the only answer that cannot lose a vector.
    async fn store_with_embedding(
        &self,
        _ctx: &CallerContext,
        _memory: &Memory,
        _embedding: Option<&[f32]>,
        _space: Option<&str>,
    ) -> StoreResult<String> {
        Err(StoreError::UnsupportedCapability {
            capability: "STORE_WITH_EMBEDDING".to_string(),
        })
    }

    /// v1.0.0 #2771 — FAIL-CLOSED create twin of [`Self::store_with_embedding`]:
    /// identical write funnel EXCEPT a `(title, namespace)` collision is
    /// REFUSED atomically (`INSERT … ON CONFLICT DO NOTHING`) instead of
    /// upsert-merged, returning [`StoreError::Conflict`] carrying the existing
    /// row's id. This closes the probe-then-upsert lost-update on the default
    /// `on_conflict=error` HTTP create path: a second create racing into the
    /// same key between the up-front existence probe and the write can no
    /// longer silently overwrite the first writer's durable content. The
    /// `merge`/`version` dispositions keep using
    /// [`Self::store_with_embedding`]. Backends that do not implement this
    /// return [`StoreError::UnsupportedCapability`].
    async fn store_with_embedding_no_overwrite(
        &self,
        _ctx: &CallerContext,
        _memory: &Memory,
        _embedding: Option<&[f32]>,
        _space: Option<&str>,
    ) -> StoreResult<String> {
        Err(StoreError::UnsupportedCapability {
            capability: "STORE_WITH_EMBEDDING_NO_OVERWRITE".to_string(),
        })
    }

    /// v1.0.0 #2887 — RESTORE-SAFE atomic write for the reversible rollback
    /// paths (autonomy `reverse_rollback_entry_store` + curator
    /// `rollback_consolidation`). It re-stores `memory` at its OWN id under an
    /// atomic compare-and-set on the `(title, namespace)` UNIQUE key:
    ///
    /// * no row holds the key → INSERT (fresh restore);
    /// * the SAME id holds the key (e.g. a compaction-tombstoned row that still
    ///   occupies the slot) → the merge upsert fires and restores it — byte-
    ///   identical to what [`Self::store`] does for that case today;
    /// * a DIFFERENT id now owns the key → REFUSED with [`StoreError::Conflict`]
    ///   carrying the occupant's id; the foreign row is left byte-identical.
    ///
    /// This closes the probe-then-`store()` lost-update window those callers had
    /// (a concurrent writer taking the slot between the up-front
    /// `find_by_title_namespace` probe and the `store()` upsert was silently
    /// clobbered): the probe and the write are now ONE statement, so the foreign
    /// row can never be overwritten. It is deliberately NOT
    /// [`Self::store_with_embedding_no_overwrite`] (#2771 `DO NOTHING`, which
    /// refuses ANY collision) — that would refuse the legitimate same-id restore
    /// against a tombstoned row. Backends that do not implement this return
    /// [`StoreError::UnsupportedCapability`].
    ///
    /// # Errors
    ///
    /// * [`StoreError::Conflict`] when a DIFFERENT id owns the
    ///   `(title, namespace)` slot — the existing row is left byte-identical.
    /// * Otherwise the same error surface as [`Self::store`].
    async fn restore_or_conflict(
        &self,
        _ctx: &CallerContext,
        _memory: &Memory,
    ) -> StoreResult<String> {
        Err(StoreError::UnsupportedCapability {
            capability: "RESTORE_OR_CONFLICT".to_string(),
        })
    }

    /// Store many memories in as few round-trips as the backend allows
    /// (#1481). Returns the upserted ids in input order.
    ///
    /// Contract: callers MUST pre-validate and pre-govern each row
    /// (the bulk HTTP path filters Deny/Pending/validation failures out
    /// before calling). This method is the persistence primitive only —
    /// it is atomic (all rows commit or none do), so a single row that
    /// fails to persist rolls the whole batch back.
    ///
    /// v1.0.0 #2638 — the default is [`StoreError::UnsupportedCapability`],
    /// not a per-row [`store`](Self::store) loop: looping would silently
    /// downgrade the ALL-OR-NOTHING contract to PARTIALLY-APPLIED. An
    /// adapter that cannot honour atomicity must refuse. `PostgresStore`
    /// overrides with one multi-row `INSERT ... ON CONFLICT`. #3181:
    /// `SqliteStore` overrides with the same per-row `db::insert` loop
    /// under ONE `BEGIN IMMEDIATE` (HTTP bulk remains
    /// `handlers::bulk::bulk_create_sqlite` over the transactional
    /// `crate::storage` funnel; this override is the SAL surface).
    ///
    /// # Returned-id contract (#2551 — LOAD-BEARING, do not weaken)
    ///
    /// The returned vector is 1:1 with `memories` in input order, and the
    /// `handlers::bulk` per-row outcome ledger derives its `created` /
    /// `updated` / `deduped` accounting from it — so two properties are part
    /// of the trait contract, not adapter trivia:
    ///
    /// 1. **`id` is never rewritten by the conflict arm.** Neither adapter
    ///    lists `id` in its `ON CONFLICT DO UPDATE SET`, so the returned id is
    ///    the caller-minted one on a true INSERT and the PRE-EXISTING row's id
    ///    on an upsert. `returned == memories[i].id` is therefore an exact,
    ///    zero-round-trip insert-vs-update discriminator. An adapter that
    ///    overwrote `id` on conflict would silently make every upsert report
    ///    as a creation.
    /// 2. **In-batch `(title, namespace)` duplicates collapse LAST-WINS.** When
    ///    several input rows share a conflict key they all map to ONE returned
    ///    id, and the content that survives is the LAST such input row's. The
    ///    ledger reports the earlier positions as `deduped`, so an adapter that
    ///    collapsed FIRST-wins would make the handler name the wrong row's
    ///    content as durable — a data-integrity MISREPORT, not a cosmetic one.
    ///
    /// Both properties are pinned cross-backend by
    /// `tests/bulk_write_truthfulness_2551.rs`.
    ///
    /// # Errors
    ///
    /// v1.0.0 #2638 — the default is [`StoreError::UnsupportedCapability`].
    /// It used to loop [`Self::store`], which silently downgraded the
    /// batch-failure contract from the documented ALL-OR-NOTHING to
    /// PARTIALLY-APPLIED while leaving the caller's response shape
    /// identical — so a future routing of `POST /api/v1/memories/bulk` at a
    /// non-overriding adapter would have reported a batch outcome that did
    /// not describe what durably landed (the #2551/#2588 write-truthfulness
    /// class, one layer down). An adapter that cannot honour the atomicity
    /// contract must say so, not approximate it. Both production adapters
    /// override this (`SqliteStore` since #3181 via a `WriteTxn` around
    /// the same `db::insert` funnel per row; `PostgresStore` inline).
    /// HTTP sqlite bulk ingest (`handlers::bulk::bulk_create_sqlite`)
    /// still uses the transactional `crate::storage` funnel and does
    /// not route through this SAL method.
    async fn store_batch(
        &self,
        _ctx: &CallerContext,
        _memories: &[Memory],
    ) -> StoreResult<Vec<String>> {
        Err(StoreError::UnsupportedCapability {
            capability: "STORE_BATCH".to_string(),
        })
    }

    /// Set or clear the embedding column for an existing memory.
    /// v0.7.0 Wave-3 Continuation 5 — federation receivers re-embed
    /// peer-pushed memories via this path so `recall_hybrid` can find
    /// them.
    /// #2167 — `space` is the embedding-space fingerprint the
    /// `embedding` was minted under; it is stamped in the SAME statement as
    /// the vector (M-PARAMETER-CONSISTENCY) so a row can never hold a vector
    /// from one space and a stamp from another. A `None` embedding NULLs the
    /// stamp with the vector.
    ///
    /// v1.0.0 #3242 item 6 — the default is [`StoreError::UnsupportedCapability`],
    /// not `Ok(())`. A no-op SUCCESS dropped a DATA-BEARING argument (the same
    /// #2444 / #2638 class `store_with_embedding` already closed). Both
    /// production adapters override this (`SqliteStore` via `db::set_embedding`,
    /// `PostgresStore` inline). [`Self::set_embeddings_batch`]'s default loops
    /// this method, so an unimplemented adapter refuses on the first row
    /// instead of reporting a fully-written batch it never persisted.
    async fn update_embedding(
        &self,
        _ctx: &CallerContext,
        _id: &str,
        _embedding: Option<&[f32]>,
        _space: &str,
    ) -> StoreResult<()> {
        Err(StoreError::UnsupportedCapability {
            capability: "UPDATE_EMBEDDING".to_string(),
        })
    }

    /// #1579 A4 — bounded scan of memories whose inline `embedding`
    /// column is NULL. Returns up to `limit` `(id, title, content)`
    /// triples for the serve-boot embedding-backfill sweep
    /// ([`run_embedding_backfill_on_store`]).
    ///
    /// **Why this exists.** The legacy backfill
    /// (`crate::mcp::run_embedding_backfill*`) is implemented against
    /// a `rusqlite::Connection` and is invoked ONLY from the MCP stdio
    /// boot path — the `serve` daemon (the only postgres-capable
    /// surface) never ran any sweep, so rows whose embeddings were
    /// NULLed by the v29 embedding-dim migration stayed NULL forever
    /// on postgres fleets (P3 audit: 37/7,994 rows embedded). This
    /// trait method is the SAL-level enumerator that closes that gap.
    ///
    /// # Errors
    ///
    /// v1.0.0 #2639 — the default is [`StoreError::UnsupportedCapability`],
    /// NOT `Ok(Vec::new())`. The pre-#2639 empty-vec default asserted
    /// "nothing to embed" for every adapter that simply had not implemented
    /// the scan, and [`run_embedding_backfill_on_store`] reads an empty chunk
    /// as END OF CORPUS — so the sweep completed successfully having done
    /// nothing. Its in-code justification (sqlite is covered by the MCP boot
    /// path) does not hold for an HTTP-only sqlite daemon
    /// (`ai-memory serve --db x.db`, no MCP stdio): that process runs NO
    /// backfill at all, so rows written without a vector stayed permanently
    /// invisible to semantic + hybrid recall while still answering keyword
    /// search. "Nothing to do" and "I cannot answer" must never be the same
    /// value; an adapter that cannot enumerate now REFUSES loudly and the
    /// sweep logs the refusal instead of reporting a clean pass.
    ///
    /// Both production adapters implement it: `PostgresStore` scans the
    /// inline `embedding` column and `SqliteStore` scans its own
    /// `memories.embedding` column via `db::get_unembedded_ids_batch`.
    async fn list_unembedded(
        &self,
        _ctx: &CallerContext,
        _limit: usize,
    ) -> StoreResult<Vec<(String, String, String)>> {
        Err(StoreError::UnsupportedCapability {
            capability: "LIST_UNEMBEDDED".to_string(),
        })
    }

    /// v1.0.0 #3345 — collapse the historical `_curator/reports` backlog on
    /// this backend: fold every affected UTC day into one daily summary row,
    /// then stamp the retention the per-sweep rows should have carried.
    ///
    /// `apply == false` is a DRY RUN: nothing is written and the returned
    /// counts describe what a real run would act on. Nothing is ever DELETED
    /// on either path — a stamped row becomes an ordinary expired row that the
    /// audited GC reaps (and archives, under `archive_on_gc`), so the collapse
    /// stays reversible and an operator who lengthened retention by hand never
    /// has it silently shortened.
    ///
    /// Admin-only, like [`Self::list_unembedded`]: it rewrites substrate rows
    /// across every owner.
    ///
    /// # Errors
    ///
    /// [`StoreError::UnsupportedCapability`] on an adapter that cannot express
    /// the collapse — never `Ok` with zero counts, because "this backend
    /// cannot do it" and "there was nothing to do" must not be the same value
    /// (the #2639 rule).
    async fn prune_curator_reports(
        &self,
        _ctx: &CallerContext,
        _apply: bool,
    ) -> StoreResult<crate::curator::reports::PruneReport> {
        Err(StoreError::UnsupportedCapability {
            capability: "PRUNE_CURATOR_REPORTS".to_string(),
        })
    }

    /// #1579 A4 — write a batch of freshly-computed embeddings in as
    /// few round-trips as the backend allows. Mirrors the sqlite-side
    /// `db::set_embeddings_batch` bounded-batch shape (F5.6 semantics:
    /// one transaction per chunk, so a fault aborts at most one chunk
    /// of work). Returns the number of rows actually updated.
    ///
    /// Default implementation loops [`update_embedding`]
    /// (Self::update_embedding) so every adapter is functionally correct
    /// without an override — but it counts one write per ENTRY, not per row
    /// actually updated, so an adapter that inherits it OVER-REPORTS when an
    /// id vanished between the scan and the write (#3181). `SqliteStore`
    /// overrides it with `db::set_embeddings_batch` and `PostgresStore` with a
    /// single-transaction multi-UPDATE; both count rows actually written and
    /// commit one chunk at a time.
    async fn set_embeddings_batch(
        &self,
        ctx: &CallerContext,
        entries: &[(String, Vec<f32>)],
        space: &str,
    ) -> StoreResult<usize> {
        // #3085 — fail closed on an unattributed (empty) space stamp before
        // any row is written. See `reject_unattributed_space`.
        if entries.iter().any(|(_, v)| !v.is_empty()) {
            reject_unattributed_space("set_embeddings_batch", space)?;
        }
        let mut written = 0usize;
        for (id, vec) in entries {
            // #2167 — all vectors in a batch share ONE space (minted by the
            // live embedder in one process).
            self.update_embedding(ctx, id, Some(vec), space).await?;
            written += 1;
        }
        Ok(written)
    }

    /// v0.8.0 #1709/#1720 WS-B B2 — rewrite `metadata.agent_id` (the
    /// NHI ownership stamp) on the memories in EXACTLY `namespace` to
    /// `to_id`, so an operator can establish durable ownership over a
    /// namespace BEFORE enabling `scope=private` visibility filtering
    /// (avoiding a self-lockout from legacy / foreign-owned rows).
    ///
    /// `namespace = None` sweeps every namespace (`--all-namespaces`,
    /// #3124 R4). `select` ([`crate::storage::ReownSelect`]) names the rows
    /// in scope: `Owned` (default) rewrites rows with a present `agent_id`,
    /// `OnlyUnowned` ONLY unstamped rows (never an owned one), `All` every
    /// row. `dry_run` counts the matched rows and writes nothing. Only the
    /// single `agent_id` metadata key is rewritten — every other key is
    /// preserved and the `agent_id_idx` generated column re-projects the new
    /// owner. #3124 R4: rewritten rows get `version + 1` and a fresh
    /// `updated_at`, and ONE `memory.reowned` signed-chain row attributed to
    /// `ctx.agent_id` is appended in the same transaction; the write is
    /// refused under record-stop. `to_id` is validated; a malformed owner is
    /// rejected before any write. Operator-only: callers pass an admin
    /// context (the CLI verb is the only surface).
    ///
    /// Mirrors [`crate::storage::reown`] on the SQLite path. Default
    /// returns `UnsupportedCapability` so an in-memory/test adapter
    /// round-trips cleanly.
    ///
    /// # Errors
    ///
    /// Adapter-specific; `UnsupportedCapability` by default.
    async fn reown(
        &self,
        _ctx: &CallerContext,
        _namespace: Option<&str>,
        _to_id: &str,
        _select: crate::storage::ReownSelect,
        _dry_run: bool,
    ) -> StoreResult<crate::storage::ReownReport> {
        Err(StoreError::UnsupportedCapability {
            capability: "REOWN".to_string(),
        })
    }

    /// Boids predator plan item 3 (#3266, vote `4d3ea1c5`) — contaminate a
    /// cascade root + its bounded `derives_from` descendants, freeze the named
    /// routines, append one signed `swarm.rewind` event (one transaction).
    /// `ctx.agent_id` is the recorded issuer. `root_id` is already resolved
    /// (memory or checkpoint target) by the caller.
    ///
    /// # Errors
    ///
    /// Adapter-specific; `UnsupportedCapability` by default.
    async fn swarm_rewind(
        &self,
        _ctx: &CallerContext,
        _root_id: &str,
        _max_depth: usize,
        _target_kind: &str,
        _freeze_routine_ids: &[String],
        _dry_run: bool,
    ) -> StoreResult<crate::storage::SwarmRewindReport> {
        Err(StoreError::UnsupportedCapability {
            capability: "SWARM_REWIND".to_string(),
        })
    }

    /// Epic #10646 (`G-17`) — [`Self::swarm_rewind`] with explicit
    /// `auto_freeze_routines` control: when `auto_freeze_routines` is true (or
    /// `freeze_routine_ids` is non-empty), automatically discovers routines
    /// whose definition/parameters/trigger/metadata references any contaminated
    /// memory id in the rewind set and transitions `draft`/`active` routines to
    /// `frozen` atomically inside the rewind transaction.
    ///
    /// # Errors
    ///
    /// Adapter-specific; `UnsupportedCapability` by default.
    #[allow(clippy::too_many_arguments)]
    async fn swarm_rewind_with_auto_freeze(
        &self,
        ctx: &CallerContext,
        root_id: &str,
        max_depth: usize,
        target_kind: &str,
        freeze_routine_ids: &[String],
        auto_freeze_routines: bool,
        dry_run: bool,
    ) -> StoreResult<crate::storage::SwarmRewindReport> {
        if !auto_freeze_routines {
            return self
                .swarm_rewind(
                    ctx,
                    root_id,
                    max_depth,
                    target_kind,
                    freeze_routine_ids,
                    dry_run,
                )
                .await;
        }
        Err(StoreError::UnsupportedCapability {
            capability: "SWARM_REWIND_AUTO_FREEZE".to_string(),
        })
    }

    /// #10646 G-05 — inbound federation ancestor taint lookup and post-apply /
    /// post-link contamination propagation.
    ///
    /// # Errors
    ///
    /// Propagates substrate query or record-stop errors.
    async fn inbound_taint_op(
        &self,
        _op: crate::federation::inbound_taint::InboundTaintOp<'_>,
    ) -> StoreResult<Option<String>> {
        Ok(None)
    }

    /// G-09b (#10646) — stamp downstream descendants of `root_id` (up to
    /// `max_depth`) as `Contaminated`, respecting `ctx` caller authority.
    ///
    /// # Errors
    ///
    /// Adapter-specific; `UnsupportedCapability` by default.
    async fn stamp_contaminated_descendants(
        &self,
        _ctx: &CallerContext,
        _root_id: &str,
        _max_depth: usize,
    ) -> StoreResult<crate::storage::ContaminationStampReport> {
        Err(StoreError::UnsupportedCapability {
            capability: "STAMP_CONTAMINATED_DESCENDANTS".to_string(),
        })
    }

    /// #10646 (G-08) — [`Self::swarm_rewind`] with explicit
    /// [`crate::storage::SwarmRewindOptions`] (deep lineage up to 256 hops +
    /// optional `include_recall_consumers`).
    ///
    /// # Errors
    ///
    /// Adapter-specific; delegates to [`Self::swarm_rewind`] by default.
    #[allow(clippy::too_many_arguments)]
    async fn swarm_rewind_with_options(
        &self,
        ctx: &CallerContext,
        root_id: &str,
        max_depth: usize,
        target_kind: &str,
        freeze_routine_ids: &[String],
        dry_run: bool,
        _options: &crate::storage::SwarmRewindOptions,
    ) -> StoreResult<crate::storage::SwarmRewindReport> {
        self.swarm_rewind(
            ctx,
            root_id,
            max_depth,
            target_kind,
            freeze_routine_ids,
            dry_run,
        )
        .await
    }

    /// `#10646` `G-03b` — atomically record a multi-writer corroboration on a
    /// memory row (metadata update + optional link + signed
    /// `memory.corroborated` audit event).
    ///
    /// # Errors
    ///
    /// Returns a typed [`crate::corroboration::CorroborationError`] covering
    /// record-stop, validation, self/duplicate corroboration, containment
    /// state, missing memory, or storage errors.
    async fn corroborate_memory(
        &self,
        _ctx: &CallerContext,
        _input: &crate::corroboration::CorroborateInput,
        _policy: crate::corroboration::ResolvedCorroborationConfig,
    ) -> Result<crate::corroboration::CorroborationOutcome, crate::corroboration::CorroborationError>
    {
        Err(crate::corroboration::CorroborationError::Storage(
            "corroborate_memory unsupported by this backend".to_string(),
        ))
    }

    /// #1393 sub-unit 2 — reclassify a memory's `memory_kind` (the curator
    /// transcript-classify pass: a recovered `Observation` → an
    /// LLM-classified kind). This is a DEDICATED, audited path, NOT a field
    /// on the general [`UpdatePatch`], so kind-mutation is not exposed on the
    /// general update / HTTP-PUT / MCP-update surface (resolved by the 5-agent
    /// vote, memory `4d3ea1c5`). Adapters MUST, atomically in ONE transaction:
    /// (1) refuse to clobber `reflection` / `persona` kinds (mirroring the
    /// upsert-CASE protection in `crate::storage`), (2) `UPDATE memory_kind`
    /// + bump `version`, and (3) emit a `memory.reclassified` `signed_event`
    /// in the SAME transaction so the audit can never lag the write (the
    /// #1552 SAL-port-fanout failure mode). Returns `true` when a row was
    /// reclassified, `false` on not-found / protected-kind / no-op (already
    /// the target kind).
    ///
    /// # Errors
    ///
    /// Adapter-specific; `UnsupportedCapability` by default (in-memory / test
    /// adapters round-trip cleanly).
    async fn reclassify_memory_kind(
        &self,
        _ctx: &CallerContext,
        _id: &str,
        _new_kind: crate::models::MemoryKind,
    ) -> StoreResult<bool> {
        Err(StoreError::UnsupportedCapability {
            capability: "RECLASSIFY_MEMORY_KIND".to_string(),
        })
    }

    /// #1727 (v0.8.0) — NON-DESTRUCTIVE undo of an in-place edit.
    ///
    /// When a memory was edited in place, #1725 snapshotted the PRIOR
    /// row into `archived_memories` under `archive_reason='in_place_edit'`
    /// with the SAME id (single slot — at most one snapshot per id). This
    /// reads that snapshot and re-applies its restorable fields to the
    /// live row through the EXISTING `update_with_expected_version` path.
    /// There is DELIBERATELY NO raw `DELETE` of the live row: a delete
    /// would cascade-reap the 15 `ON DELETE CASCADE` children (links /
    /// observations / confidence rows) — the exact data-loss class the
    /// v0.8.0 epic closes. Because the apply goes through the in-place
    /// update path, the CURRENT content is auto-snapshotted as a fresh
    /// `in_place_edit`, so undo is itself reversible (a second call is a
    /// redo).
    ///
    /// **CLI-ONLY by deliberate security design.** This capability is
    /// surfaced ONLY as the `ai-memory undo-edit <id>` operator
    /// subcommand — there is intentionally NO MCP tool and NO HTTP route.
    /// A lossy mutating operation gets the smallest possible remote
    /// attack surface; the absence of a wire surface is a decision
    /// (5-agent UNANIMOUS vote, memory `ff23ddcd` / `4d3ea1c5`), not an
    /// oversight.
    ///
    /// **Dual-ownership fail-closed.** When `ctx` resolves a non-bypass
    /// caller, BOTH the live row's `metadata.agent_id` AND the snapshot's
    /// `metadata.agent_id` must strict-equal that caller, else
    /// [`StoreError::PermissionDenied`]. An admin / operator context
    /// (`bypass_visibility`) skips the gate.
    ///
    /// **No `lifecycle_state` restore.** The snapshot's `lifecycle_state`
    /// is DELIBERATELY not re-applied: the in-place update path does not
    /// set it, and lifecycle transitions are separately governed by
    /// [`crate::models::LifecycleState::can_transition_to`] (#1726) —
    /// forcing one backward could violate the state machine.
    ///
    /// `dry_run` returns the before/after diff with `applied=false` and
    /// writes NOTHING. When no `in_place_edit` snapshot exists the
    /// returned [`UndoOutcome`] has `applied=false` with before == after.
    ///
    /// # Errors
    ///
    /// Adapter-specific; [`StoreError::UnsupportedCapability`] by default
    /// (in-memory / test adapters that do not implement it).
    async fn undo_in_place_edit(
        &self,
        _ctx: &CallerContext,
        _id: &str,
        _dry_run: bool,
    ) -> StoreResult<UndoOutcome> {
        Err(StoreError::UnsupportedCapability {
            capability: "UNDO_IN_PLACE_EDIT".to_string(),
        })
    }

    /// v1.0.0 R19/A3 (#1948, decision `560c8007`) — system-only RAW
    /// dequarantine: clear a [`crate::models::LifecycleState::Quarantined`]
    /// row back to [`crate::models::LifecycleState::Open`] via a raw UPDATE
    /// that bypasses the `can_transition_to` gate (`Quarantined` is terminal +
    /// system-only). The adapter guards on `lifecycle_state = 'quarantined'`
    /// so it is idempotent and a no-op on any non-quarantined row. This is the
    /// shared route-OUT surface for both dequarantine-on-attest (federation
    /// receive-attestation upgrade) and operator dequarantine.
    ///
    /// Returns `true` when a quarantined row was cleared.
    ///
    /// # Errors
    ///
    /// Adapter-specific backend error. The default is a no-op `Ok(false)`
    /// (in-memory / test adapters that hold no quarantine state).
    async fn dequarantine(&self, _id: &str) -> StoreResult<bool> {
        Ok(false)
    }

    /// #4208 — the evidence-bound SYSTEM route-OUT used by the federation
    /// receive funnels: clear `id`'s quarantine ONLY when the row the adapter
    /// PERSISTED shows the signed content this node verified
    /// ([`crate::models::persisted_is_verified_unit`]), read and released
    /// under one row lock. A verified unit that lost the newer-wins merge
    /// leaves never-attested content on the row, so it releases nothing.
    ///
    /// # Errors
    ///
    /// Adapter-specific backend error. The default is a FAIL-CLOSED no-op
    /// `Ok(false)`: an adapter that cannot prove the stored surface never
    /// releases a quarantine.
    async fn dequarantine_verified(
        &self,
        _id: &str,
        _verified_inbound: &crate::models::Memory,
    ) -> StoreResult<bool> {
        Ok(false)
    }

    /// v1.0.0 [#2402] — the OPERATOR release: clear a quarantined row AND
    /// append a `memory.dequarantined` signed event in the SAME transaction.
    ///
    /// This is the sanctioned route OUT that #1948 advertised and never
    /// exposed. It differs from [`Self::dequarantine`] — the SYSTEM
    /// dequarantine-on-attest path, where the substrate re-decides on new
    /// cryptographic evidence — in exactly the way that matters for an audit:
    /// a human is OVERRIDING a containment decision, so WHO released WHAT
    /// must be recorded. Under `asi-hard`,
    /// `AI_MEMORY_FED_QUARANTINE_UNATTRIBUTED` is pinned on and this is the
    /// only lever that exists.
    ///
    /// Adapters MUST make the state change and the audit row ATOMIC (the
    /// #1552 SAL-port-fanout failure mode: a postgres branch that silently
    /// skips the audit half). `ctx.agent_id` is the recorded actor and MUST be
    /// the authenticated principal, never a self-asserted request field.
    ///
    /// Returns `true` when a quarantined row was cleared, `false` when the id
    /// does not exist or is not quarantined (idempotent, no audit row).
    ///
    /// [#2402]: https://github.com/alphaonedev/ai-memory-mcp/issues/2402
    ///
    /// # Errors
    ///
    /// Adapter-specific backend error; [`StoreError::UnsupportedCapability`]
    /// by default so an adapter that cannot audit cannot silently release.
    async fn operator_dequarantine(&self, _ctx: &CallerContext, _id: &str) -> StoreResult<bool> {
        Err(StoreError::UnsupportedCapability {
            capability: "OPERATOR_DEQUARANTINE".to_string(),
        })
    }

    /// Epic #10646 (`G-13c`) — [`Self::operator_dequarantine`] with an optional
    /// Ed25519 operator signing key for `swarm.decontaminate` attestation
    /// (falls back to the daemon key when `operator_key` is `None`).
    ///
    /// # Errors
    ///
    /// Adapter-specific; `UnsupportedCapability` by default.
    async fn operator_dequarantine_with_key(
        &self,
        ctx: &CallerContext,
        id: &str,
        operator_key: Option<&crate::storage::decontaminate::OperatorDecontaminateKey>,
    ) -> StoreResult<bool> {
        if operator_key.is_none() {
            return self.operator_dequarantine(ctx, id).await;
        }
        Err(StoreError::UnsupportedCapability {
            capability: "OPERATOR_DEQUARANTINE_KEY".to_string(),
        })
    }

    /// Epic #10646 (`G-13b` + `G-13c`) — atomically decontaminate a subtree
    /// rooted at `root_id` in ONE transaction (restores `prior_lifecycle_state`,
    /// strips `metadata.contamination`, leaves `quarantined`/`tombstoned` rows
    /// untouched, appends ONE signed `swarm.decontaminate` event binding all
    /// released ids; idempotent on already-open rows).
    ///
    /// # Errors
    ///
    /// Adapter-specific; `UnsupportedCapability` by default.
    async fn decontaminate_subtree(
        &self,
        _ctx: &CallerContext,
        _root_id: &str,
        _max_depth: usize,
        _dry_run: bool,
        _operator_key: Option<&crate::storage::decontaminate::OperatorDecontaminateKey>,
    ) -> StoreResult<crate::storage::decontaminate::SubtreeDecontaminateReport> {
        Err(StoreError::UnsupportedCapability {
            capability: "DECONTAMINATE_SUBTREE".to_string(),
        })
    }

    /// v1.0.0 [#2402] — the INSPECTION half of the quarantine route-OUT
    /// contract: list the rows currently held in
    /// [`crate::models::LifecycleState::Quarantined`].
    ///
    /// Quarantine hides a row from every ordinary lane, so without this an
    /// operator on an `asi-hard` node (where
    /// `AI_MEMORY_FED_QUARANTINE_UNATTRIBUTED` is PINNED on) can neither see
    /// what is held nor decide whether to release it — the #1948 route-OUT was
    /// advertised but uninvocable. Backend twin of
    /// [`crate::storage::list_quarantined`]; returns identifying metadata
    /// only, never `content` (see [`crate::models::QuarantinedMemory`]).
    ///
    /// `namespace` narrows the listing; `limit` bounds the page.
    ///
    /// [#2402]: https://github.com/alphaonedev/ai-memory-mcp/issues/2402
    ///
    /// # Errors
    ///
    /// Adapter-specific backend error. The DEFAULT refuses with
    /// [`StoreError::UnsupportedCapability`] rather than returning an empty
    /// list: an adapter that cannot answer must say so, because "no rows are
    /// quarantined" and "I did not look" are opposite operator verdicts and
    /// conflating them is the #2444 reports-success-while-doing-nothing shape.
    async fn list_quarantined(
        &self,
        _namespace: Option<&str>,
        _limit: i64,
    ) -> StoreResult<Vec<crate::models::QuarantinedMemory>> {
        Err(StoreError::UnsupportedCapability {
            capability: "LIST_QUARANTINED".to_string(),
        })
    }

    /// #3945 / #10646 G-14 — list held (`quarantined`/`contaminated`) rows with
    /// optional SQL-level `state` filter applied BEFORE `LIMIT`.
    async fn list_quarantined_by_state(
        &self,
        namespace: Option<&str>,
        state: Option<&str>,
        limit: i64,
    ) -> StoreResult<Vec<crate::models::QuarantinedMemory>> {
        let mut rows = self.list_quarantined(namespace, limit).await?;
        if let Some(st) = state.map(str::trim).filter(|s| !s.is_empty()) {
            rows.retain(|r| r.lifecycle_state.eq_ignore_ascii_case(st));
        }
        Ok(rows)
    }

    /// #9150 — read the raw `content` of a held (`quarantined`/`contaminated`)
    /// row for operator `expected_content_hash` verification prior to release.
    async fn get_content_for_quarantine_release(
        &self,
        _ctx: &CallerContext,
        _id: &str,
    ) -> StoreResult<Option<String>> {
        Ok(None)
    }

    /// #4025 — the FEDERATED approval of a pending action, as ONE
    /// approve-then-effect unit whose approval becomes durable only after the
    /// effect landed (see `crate::storage::approve_execute_pending_action`).
    ///
    /// The separate [`approve_with_approver_type`](MemoryStore::approve_with_approver_type)
    /// + [`execute_pending_action`](MemoryStore::execute_pending_action) pair
    /// commits `approved` first, so a failed or interrupted execution left an
    /// approved row with no effect that every redelivery then refused as
    /// "already decided". Here a failed effect commits nothing (a redelivery
    /// retries), and an `approved` row reports
    /// [`AlreadyApproved`](crate::storage::FederatedApproveOutcome::AlreadyApproved)
    /// so a lost-response redelivery acknowledges as a converged no-op. The
    /// approver-eligibility gate is the same one the approve surface runs.
    ///
    /// Default: `UnsupportedCapability` (fail closed — never approve without
    /// the completion guarantee).
    ///
    /// # Errors
    ///
    /// A storage failure, or the effect's own error (nothing committed).
    async fn approve_execute_pending_action(
        &self,
        _ctx: &CallerContext,
        _pending_id: &str,
        _approver_agent_id: &str,
    ) -> StoreResult<crate::storage::FederatedApproveOutcome> {
        Err(StoreError::UnsupportedCapability {
            capability: "FEDERATED_APPROVE_EXECUTE".to_string(),
        })
    }

    /// Execute an approved pending governance action — mirrors
    /// `db::execute_pending_action` on the SQLite path. The pending
    /// row's `action_type` selects the operation (`store` / `delete`
    /// / `promote`) and the `payload` carries the materialised
    /// memory data. Returns the resulting memory id when the action
    /// produced one (store + promote), or `None` for a delete.
    /// Default returns `UnsupportedCapability`.
    async fn execute_pending_action(
        &self,
        _ctx: &CallerContext,
        _pending_id: &str,
    ) -> StoreResult<Option<String>> {
        Err(StoreError::UnsupportedCapability {
            capability: "GOVERNANCE_EXECUTE_PENDING".to_string(),
        })
    }

    /// Perform the L4 layered-capture idempotent write (#1416 /
    /// RFC-0001 §"Idempotency contract").
    ///
    /// Atomic contract — given a prepared [`CaptureTurnWrite`]:
    /// 1. SELECT `memory_id` FROM `transcript_line_dedup` on the
    ///    canonical `(host_session_id, host_turn_index)` key.
    /// 2. On hit: return `{memory_id, dedup_hit: true}` with NO write.
    /// 3. On miss: INSERT the memory + the `transcript_line_dedup` row +
    ///    the `signed_events` chain row inside ONE transaction; any
    ///    failure rolls all three back so an orphaned memory can never
    ///    exist without its dedup row OR its audit row.
    ///
    /// This is the single SSOT routing the L4 transaction through the
    /// SAL so postgres-backed daemons gain a callable L4 surface — the
    /// sqlite MCP handler and the HTTP `memory_capture_turn` route both
    /// reach it via `app.store`. Default returns `UnsupportedCapability`
    /// so a future test/in-memory adapter round-trips cleanly.
    ///
    /// #2121 — covenant clause 1: adapters MUST key the substrate
    /// `metadata.why_trace` stamp on `ctx.bypass_visibility` (authenticated
    /// internal origin), never stamp unconditionally — `memory_capture_turn`
    /// is tenant-callable and stores verbatim caller content, so an
    /// unconditional stamp is an `AI_MEMORY_REQUIRE_WHY_TRACE=1` bypass. A
    /// tenant capture with no caller-supplied why_trace is REFUSED under
    /// enforce.
    async fn capture_turn_idempotent(
        &self,
        _ctx: &CallerContext,
        _write: &CaptureTurnWrite,
    ) -> StoreResult<CaptureTurnResult> {
        Err(StoreError::UnsupportedCapability {
            capability: "L4_CAPTURE_TURN".to_string(),
        })
    }

    /// #1693 — L2 transcript-recovery idempotent write (the L2 sibling of
    /// [`Self::capture_turn_idempotent`]). Given a prepared
    /// [`crate::models::RecoverTurnWrite`]: dedup-probe on the canonical
    /// `(host_session_id, host_turn_index)` AND the content sha (normalized +
    /// raw-line); on hit return `{memory_id, dedup_hit: true}` with NO write;
    /// on miss INSERT the memory + the `transcript_line_dedup` row in ONE
    /// transaction — NO `signed_events` row (L2 is an unsigned backstop). This
    /// routes the L2 recovery transaction through the SAL so postgres-backed
    /// daemons gain a callable L2 surface (#1693); the sqlite
    /// `recover_from_transcript` reaches the same logic via
    /// [`crate::storage::recover_turn_idempotent`]. Default returns
    /// `UnsupportedCapability` so a test/in-memory adapter round-trips cleanly.
    ///
    /// #2121 — covenant clause 1: adapters key the substrate why_trace stamp
    /// on `ctx.bypass_visibility` (see [`Self::capture_turn_idempotent`]);
    /// the internal L2 walker runs under a bypass context.
    async fn recover_turn_idempotent(
        &self,
        _ctx: &CallerContext,
        _write: &crate::models::RecoverTurnWrite,
    ) -> StoreResult<crate::models::RecoverTurnResult> {
        Err(StoreError::UnsupportedCapability {
            capability: "L2_RECOVER_TURN".to_string(),
        })
    }

    /// #1693 — the L2 recovery fast-path watermark: the most recent
    /// `created_at` across all memories owned by `agent_id` (the indexed
    /// `MAX(created_at) WHERE agent_id` query), or `None` when the agent has
    /// written none. Lets the recover path skip the parse + write phases when
    /// the transcript has not changed since the agent's last write. Default
    /// returns `Ok(None)` (no watermark → never short-circuit; always
    /// correct, just skips the optimisation).
    async fn agent_max_created_at(&self, _agent_id: &str) -> StoreResult<Option<String>> {
        Ok(None)
    }

    /// Fetch a memory by id. Returns `NotFound` when the memory does
    /// not exist OR when the caller lacks read permission (the trait
    /// deliberately does not leak existence; adapters must fold
    /// permission denials into `NotFound`).
    async fn get(&self, ctx: &CallerContext, id: &str) -> StoreResult<Memory>;

    /// `#10732` — batch fetch memories by id with the exact visibility and
    /// lifecycle contract of [`Self::get`]. Absent or invisible ids are
    /// omitted from the returned map; non-`NotFound` backend errors propagate.
    /// Adapters with native batching (`PostgresStore`) override with a single
    /// `WHERE id = ANY($1)` query.
    async fn get_many(
        &self,
        ctx: &CallerContext,
        ids: &[String],
    ) -> StoreResult<std::collections::HashMap<String, Memory>> {
        let mut out = std::collections::HashMap::with_capacity(ids.len());
        for id in ids {
            if out.contains_key(id.as_str()) {
                continue;
            }
            match self.get(ctx, id).await {
                Ok(mem) => {
                    out.insert(id.clone(), mem);
                }
                Err(StoreError::NotFound { .. }) => {}
                Err(e) => return Err(e),
            }
        }
        Ok(out)
    }

    /// Update fields of an existing memory. Every adapter MUST
    /// preserve `metadata.agent_id` across update per Task 1.2 —
    /// see the caller-side `identity::preserve_agent_id` helper.
    async fn update(&self, ctx: &CallerContext, id: &str, patch: UpdatePatch) -> StoreResult<()>;

    /// Hard-delete a memory. Returns `NotFound` if already gone.
    async fn delete(&self, ctx: &CallerContext, id: &str) -> StoreResult<()>;

    /// List matching memories. Ordering is adapter-specific but
    /// deterministic across calls with identical `Filter`.
    async fn list(&self, ctx: &CallerContext, filter: &Filter) -> StoreResult<Vec<Memory>>;

    /// Fetch rows whose namespace begins with `prefix`, capped at
    /// `limit`. Used by event dispatch to pull the subscription mirror
    /// (`_subscriptions/<agent>`) without enumerating the whole store.
    ///
    /// The default impl preserves the historical behavior — a full
    /// [`list`](Self::list) with an in-process prefix filter — so
    /// adapters that have no cheaper path keep working unchanged. The
    /// postgres adapter overrides this with a sargable prefix query so
    /// the lookup uses the `namespace` btree index instead of
    /// seq-scanning every row on every write (the per-write dispatch
    /// hot path).
    /// List memories whose namespace starts with `prefix`, newest-
    /// priority-first, capped at `limit` MATCHES.
    ///
    /// #1625 — the old trait default applied `limit` BEFORE the prefix
    /// filter (one `list(limit)` call, then in-process `starts_with`),
    /// so on a corpus larger than `limit` it could return 0 matches
    /// that exist. There is no offset on [`Filter`], so a correct
    /// generic fallback cannot page; the default now fails LOUDLY with
    /// `UnsupportedCapability` and each adapter implements a real
    /// prefix query (PostgresStore: sargable `LIKE`; SqliteStore:
    /// offset-paged scan over `db::list`).
    async fn list_by_namespace_prefix(
        &self,
        _ctx: &CallerContext,
        _prefix: &str,
        _limit: usize,
    ) -> StoreResult<Vec<Memory>> {
        Err(StoreError::UnsupportedCapability {
            capability: "list_by_namespace_prefix (per-adapter implementation required; #1625)"
                .to_string(),
        })
    }

    /// Keyword search (FTS-equivalent). Adapters without full-text
    /// search may return `UnsupportedCapability` and let upper
    /// layers fall back.
    async fn search(
        &self,
        ctx: &CallerContext,
        query: &str,
        filter: &Filter,
    ) -> StoreResult<Vec<Memory>>;

    /// Verify the stored memory's integrity — provenance chain,
    /// signature when present, embedding dimensionality sanity. Used
    /// during migration + sync reconciliation.
    async fn verify(&self, ctx: &CallerContext, id: &str) -> StoreResult<VerifyReport>;

    /// Begin a transaction. Adapters that lack transaction support
    /// return `UnsupportedCapability` and callers should downgrade to
    /// sequential ops.
    async fn begin_transaction(&self, _ctx: &CallerContext) -> StoreResult<Box<dyn Transaction>> {
        Err(StoreError::UnsupportedCapability {
            capability: "TRANSACTIONS".to_string(),
        })
    }

    /// Create a typed link between two memories.
    ///
    /// Always writes `attest_level = "unsigned"` — callers that want a
    /// signed write must reach for [`MemoryStore::link_signed`].
    async fn link(&self, ctx: &CallerContext, link: &MemoryLink) -> StoreResult<()>;

    /// Create a typed link signed by the supplied agent keypair.
    ///
    /// v0.7.0 F6 Gap 3 — exposes the full signed-link contract through
    /// the SAL so federation and self-signed writes do not have to dip
    /// into adapter-specific helpers (`db::create_link_signed`,
    /// `PostgresStore::link_signed`). Mirrors the H2 contract:
    /// when `keypair` is `Some(kp)` AND `kp.can_sign()`, the six
    /// signable fields are CBOR-canonicalised and signed; the resulting
    /// 64-byte signature is persisted with `attest_level = "self_signed"`
    /// and `observed_by = kp.agent_id`. Otherwise the row lands with
    /// `attest_level = "unsigned"`, `signature = NULL`, `observed_by =
    /// NULL` — the same fallback every backend already implements
    /// through [`MemoryStore::link`].
    ///
    /// Returns the resolved attestation level so callers (HTTP / MCP
    /// surfaces) can surface it in the wire response without re-querying.
    ///
    /// The default implementation forwards to [`MemoryStore::link`] and
    /// returns `"unsigned"`, preserving wire-shape parity for adapters
    /// that haven't wired the signing path yet.
    async fn link_signed(
        &self,
        ctx: &CallerContext,
        link: &MemoryLink,
        keypair: Option<&crate::identity::keypair::AgentKeypair>,
    ) -> StoreResult<&'static str> {
        let _ = keypair;
        self.link(ctx, link).await?;
        Ok(crate::models::AttestLevel::Unsigned.as_str())
    }

    /// #10388 / #10393 — restore one exported link: the ONE attestation rule
    /// ([`crate::portability::link_restore::LinkAdmission::admit`]) decides
    /// the level this destination proves, then the adapter's ONE link write
    /// lands `valid_from`, `valid_until`, `observed_by`, `signature` and the
    /// carried cids verbatim at that level, never re-signed. A forged link
    /// writes nothing and is counted in `tally`; a lowered one is counted and
    /// named in `warnings`. `gates` picks the admission gate set: an import
    /// runs the gates [`MemoryStore::link`] runs; a migration runs the gates
    /// the federation-inbound write ran before #10414 F3 (no lineage
    /// wall-clock guard: a migrate copies an acyclic graph in any order,
    /// #3435).
    ///
    /// The default refuses (fail closed): an adapter that has not wired the
    /// byte-preserving write must not fall back to a re-stamped `link`.
    async fn restore_link(
        &self,
        ctx: &CallerContext,
        link: &MemoryLink,
        gates: crate::portability::link_restore::LinkRestoreGates,
        tally: &mut crate::portability::link_restore::LinkAdmission,
        warnings: &mut Vec<String>,
    ) -> StoreResult<crate::portability::link_restore::LinkRestoreOutcome> {
        let _ = (ctx, link, gates, tally, warnings);
        Err(StoreError::UnsupportedCapability {
            capability: "RESTORE_LINK".to_string(),
        })
    }

    /// Enumerate every link in the store, optionally narrowed to a
    /// namespace.
    ///
    /// v0.7.0 F6 Gap 2 — required by the SAL-driven migrate so
    /// `memory_links` rows survive a cross-backend copy. Adapters
    /// stream through their own `memory_links` table and project into
    /// [`MemoryLink`]; the namespace filter, when set, matches links
    /// whose **source** memory lives in the given namespace (the same
    /// affinity SQLite's `migrate` uses for memories — links live with
    /// their source).
    ///
    /// Ordering is deterministic across calls — adapters sort by
    /// `(source_id, target_id, relation)` so a paginated migrate can
    /// resume mid-stream without losing rows.
    async fn list_links(&self, namespace: Option<&str>) -> StoreResult<Vec<MemoryLink>>;

    /// PR-C pg-parity (5-agent vote `4d3ea1c5`) — batch-resolve the
    /// STRONGEST incident-edge attestation level per memory id, over
    /// `memory_links` where the id appears as either `source_id` OR
    /// `target_id`. The SAL twin of the sqlite-only decorator
    /// [`crate::mcp::recall::latest_link_attest_level_many`], so
    /// the `Accept-Provenance: verbose` recall envelope can carry
    /// `latest_link_attest_level` on the postgres path too (the sqlite
    /// path decorates it via `decorate_memory_many`; before this method
    /// the postgres verbose branch silently dropped the field — a wire
    /// parity gap between backends).
    ///
    /// Returns a map from memory id → the best `attest_level` wire string
    /// (`"unsigned"` | `"self_signed"` | `"peer_attested"` | …) found on
    /// any incident edge; ids with no attested incident edge are ABSENT
    /// from the map (mirroring the sqlite free-fn contract). Best-effort:
    /// the default implementation returns an empty map, so a decoration
    /// lookup never blocks a recall — a backend with no link-attestation
    /// surface degrades to "no decoration" (fewer fields, never wrong
    /// fields). `SqliteStore` and `PostgresStore` override it with the
    /// live `memory_links` scan + best-of ranking.
    ///
    /// # Errors
    /// Propagates a genuine backend read failure from an overriding
    /// adapter; the default is infallible.
    async fn latest_link_attest_levels(
        &self,
        _ids: &[&str],
    ) -> StoreResult<std::collections::HashMap<String, String>> {
        Ok(std::collections::HashMap::new())
    }

    /// v0.7.0 ARCH-2 followup (FX-C2) — per-anchor edge probe. Returns
    /// every link where `anchor_id` is either the source or the target
    /// (the inbound + outbound union — same shape `db::get_links` has
    /// returned since v0.6 for the `memory_get_links` MCP tool).
    ///
    /// Replaces the audit's missing-trait reach at `links.rs:894` and
    /// `power.rs:280` so the per-anchor scan can ride the SAL trait
    /// instead of falling through to the legacy free-function path.
    /// [`MemoryStore::list_links`] is namespace-scoped, not
    /// anchor-scoped, so the two methods are complementary — list_links
    /// powers migrate/export; get_links_for_anchor powers the graph
    /// view at a specific node.
    ///
    /// Wire-shape contract (matches `db::get_links`):
    /// - `source_id`, `target_id`, `relation` populated from the row.
    /// - `created_at`, `valid_from`, `valid_until`, `observed_by`,
    ///   `attest_level` projected so the `memory_get_links` MCP tool's
    ///   docstring promise holds on both backends.
    /// - `signature` stays `None` (the verifier surface owns the bytes
    ///   blob; exposing it here would force every existing caller to
    ///   ignore a base64 blob in the response).
    ///
    /// Ordering: descending by `created_at` (most-recent edges first)
    /// to match the SQLite `db::get_links` natural ordering after the
    /// v0.7.0 issue #860 row-projection widening.
    ///
    /// Default returns `UnsupportedCapability` so adapters that don't
    /// yet wire the per-anchor probe fail loudly rather than silently
    /// degrade to an empty list (which would mask graph data loss).
    async fn get_links_for_anchor(&self, _anchor_id: &str) -> StoreResult<Vec<MemoryLink>> {
        Err(StoreError::UnsupportedCapability {
            capability: "GET_LINKS_FOR_ANCHOR".to_string(),
        })
    }

    /// FBL-08 (v1.0.0 pre-ship 3x7) — remove the directional link(s)
    /// `source_id → target_id` from the CONFIGURED backend.
    ///
    /// Deletes every `memory_links` row matching the `(source_id,
    /// target_id)` pair (all relations between the pair — the same
    /// contract the legacy `db::delete_link` free-function has, since the
    /// `DELETE /api/v1/links` wire shape carries no relation). Returns
    /// `true` when at least one row was removed, `false` when the pair
    /// had no edge.
    ///
    /// Pre-#FBL-08 the HTTP `delete_link` handler ran `db::delete_link`
    /// against the LOCAL sqlite `app.db` even on a postgres-backed daemon
    /// — silently mutating an unrelated scratch DB while the postgres
    /// `memory_links` row (and its AGE edge) survived, and lying to the
    /// caller with `{"deleted": false}`. Routing the destructive delete
    /// through this trait method makes it hit the configured store.
    ///
    /// Default returns `UnsupportedCapability` so an adapter that has not
    /// wired the delete fails LOUD rather than silently reporting a
    /// no-op deletion (which would mask graph-topology data drift).
    async fn delete_link(
        &self,
        _ctx: &CallerContext,
        _source_id: &str,
        _target_id: &str,
    ) -> StoreResult<bool> {
        Err(StoreError::UnsupportedCapability {
            capability: "DELETE_LINK".to_string(),
        })
    }

    /// Register an agent in the adapter's `_agents` namespace (Task
    /// 1.3).
    async fn register_agent(
        &self,
        ctx: &CallerContext,
        agent: &AgentRegistration,
    ) -> StoreResult<()>;

    /// Bind an agent's Ed25519 public key into its
    /// registration metadata (#626 Layer-3, Task 1.3 / C3).
    ///
    /// The bound key is the anchor the write-path attestation gate
    /// verifies a signed write against — upgrading the write's
    /// `agent_id` from *claimed* to *attested*. The agent must already
    /// be registered. Candidate proof bootstraps or reasserts the live key;
    /// distinct replacement requires a current-key-authorized lineage
    /// transition.
    ///
    /// v1.0.0 #3464 — `proof` is the control. A
    /// [`crate::identity::pubkey_bind::PossessionProof`] has no public
    /// constructor, carries private exact-tuple claims, and is consumed by
    /// this call. Implementors must atomically compare it to current/history
    /// state so candidate possession cannot replace an anchored identity.
    /// Pre-#3464 this took a self-asserted key, which let anyone with the admin
    /// role bind a key they controlled to another agent's id and then mint
    /// `agent_attested` writes as that agent.
    /// Implementors MUST also preserve the append-only key history the
    /// `agent_pubkey_history` ledger holds — rebinding must never destroy the
    /// anchor prior attested rows were signed under.
    ///
    /// Default returns `UnsupportedCapability` so an adapter that has
    /// not wired key provisioning fails loudly rather than silently
    /// dropping a key an operator believes is bound.
    async fn bind_agent_pubkey(
        &self,
        _ctx: &CallerContext,
        _agent_id: &str,
        _pubkey_b64: &str,
        _proof: crate::identity::pubkey_bind::PossessionProof,
    ) -> StoreResult<()> {
        Err(StoreError::UnsupportedCapability {
            capability: "BIND_AGENT_PUBKEY".to_string(),
        })
    }

    /// v1.0.0 #3464 — mint and PERSIST a proof-of-possession bind challenge.
    ///
    /// Durable, not in-process: this tier supports several daemons on one
    /// SHARED store, so issuing the challenge on one replica and answering it
    /// on another is a supported shape. The candidate key is pinned by the
    /// issuer here and re-checked at consume time.
    ///
    /// Default returns `UnsupportedCapability` (mirrors `bind_agent_pubkey`):
    /// an adapter without key provisioning must fail loudly rather than hand
    /// back a challenge no `consume` will ever honour.
    async fn issue_pubkey_bind_challenge(
        &self,
        _ctx: &CallerContext,
        _agent_id: &str,
        _pubkey_b64: &str,
        _issuer_daemon_id: &str,
    ) -> StoreResult<crate::identity::pubkey_bind::BindChallenge> {
        Err(StoreError::UnsupportedCapability {
            capability: "ISSUE_PUBKEY_BIND_CHALLENGE".to_string(),
        })
    }

    /// v1.0.0 #3464 — atomically CONSUME a bind challenge by its nonce.
    ///
    /// Single use is the `consumed_at IS NULL` predicate of one conditional
    /// `UPDATE`, so the row-level write IS the admit-once decision and two
    /// concurrent submissions of the same answer can never both be admitted.
    /// The same statement enforces expiry and binds the row to `agent_id`.
    ///
    /// `Ok(None)` means unknown / already consumed / expired / wrong agent —
    /// the caller MUST treat all four alike and refuse opaquely, so the
    /// surface is not an oracle.
    ///
    /// Default returns `UnsupportedCapability`, never `Ok(None)`: an adapter
    /// that cannot consume must not look like a legitimately refused bind.
    async fn consume_pubkey_bind_challenge(
        &self,
        _ctx: &CallerContext,
        _agent_id: &str,
        _nonce_b64: &str,
    ) -> StoreResult<Option<crate::identity::pubkey_bind::ConsumedBindChallenge>> {
        Err(StoreError::UnsupportedCapability {
            capability: "CONSUME_PUBKEY_BIND_CHALLENGE".to_string(),
        })
    }

    /// v1.0.0 #3464 — every key `agent_id` has ever been bound to, oldest
    /// first, from the append-only `agent_pubkey_history` ledger.
    ///
    /// The anchor set an `agent_attested` row is re-verified against: a write
    /// signed under a key that has since been rotated away must still verify
    /// against the key that actually signed it, not merely against whichever
    /// key is live today. Each row carries a dense 1-based `version`, which is
    /// the stable handle a delegation or capability grant cites to say WHICH
    /// key issued it.
    ///
    /// Default returns `UnsupportedCapability` (mirrors `bind_agent_pubkey`):
    /// an adapter without key provisioning must fail loudly rather than
    /// report an EMPTY history, which a caller would read as "this agent
    /// never had a key" — a wrong answer about durable provenance.
    async fn agent_pubkey_versions(
        &self,
        _agent_id: &str,
    ) -> StoreResult<Vec<crate::storage::AgentPubkeyVersion>> {
        Err(StoreError::UnsupportedCapability {
            capability: "AGENT_PUBKEY_VERSIONS".to_string(),
        })
    }

    /// v1.0.0 #3464 — resolve the key allowed to re-verify a persisted
    /// attestation at its signed envelope timestamp.
    ///
    /// Once history exists, implementations return every key whose strict
    /// half-open `[bound_at, superseded_at)` window, expanded by the live
    /// verifier's inclusive ±300-second created-at allowance, contains
    /// `at_rfc3339`. The signature must select exactly one candidate: no match
    /// or multiple matches fail closed, and a miss never falls back to the
    /// current flat key. Only a legacy identity with zero history rows may
    /// return a flat-key candidate. Missing, overlapping, noncanonical, or
    /// malformed history also fails closed.
    ///
    /// Live admission must call [`Self::agent_pubkey`] instead so a new write
    /// is authorized only by the current open key.
    async fn agent_pubkey_for_attestation_at(
        &self,
        _agent_id: &str,
        _at_rfc3339: &str,
    ) -> StoreResult<crate::storage::AttestationPubkeyAt> {
        Err(StoreError::UnsupportedCapability {
            capability: "AGENT_PUBKEY_FOR_ATTESTATION_AT".to_string(),
        })
    }

    /// Fetch the Ed25519 public key bound to `agent_id`, if any (#626
    /// Layer-3, Task 1.3 / C3).
    ///
    /// `Ok(None)` means "no key to verify against" — the agent is
    /// registered without a key OR is not registered at all. The verifier
    /// treats both alike: under required attestation (the v0.9 default,
    /// #1751) an unsigned write with no key is rejected; under the
    /// explicit `AI_MEMORY_REQUIRE_AGENT_ATTESTATION=0` opt-out it lands
    /// *claimed*.
    ///
    /// Default returns `Ok(None)`: an adapter without key provisioning
    /// behaves as "no agent has an attestable key", so the gate's
    /// require/opt-out disposition decides the write's fate.
    async fn agent_pubkey(&self, _agent_id: &str) -> StoreResult<Option<String>> {
        Ok(None)
    }

    /// #3419 (security-high) — admit ONE attested write envelope, exactly once.
    ///
    /// `fingerprint` is
    /// [`crate::identity::attest::attested_write_fingerprint`] over the
    /// `(agent_id, created_at, signature)` triple the caller presented.
    /// Returns `Ok(true)` the first time this backend sees it (the ledger row
    /// is recorded as a side effect) and `Ok(false)` on every later sighting —
    /// a REPLAY the write path must refuse.
    ///
    /// Adapters MUST make the decision the storage engine's own uniqueness
    /// constraint (`attested_write_ledger.fingerprint` is the PRIMARY KEY; the
    /// statement is one `INSERT ... ON CONFLICT DO NOTHING`), never a
    /// check-then-act read: two concurrent submissions of the same captured
    /// body must never BOTH observe "fresh". They MUST also prune rows older
    /// than [`crate::storage::ATTESTED_WRITE_LEDGER_RETAIN_SECS`] on each
    /// admission, so the ledger stays bounded by the attested-write RATE rather
    /// than by history and needs no background sweep.
    ///
    /// The default REFUSES. A backend that has not implemented the ledger
    /// cannot tell a first submission from a replay, and the write path treats
    /// this error as a refusal — degrade (no attested write) rather than
    /// corrupt (an admitted replay). It must never be softened to `Ok(true)`.
    ///
    /// # Errors
    ///
    /// [`StoreError::UnsupportedCapability`] by default; adapters propagate
    /// their backend error. Callers MUST refuse the write on any error.
    async fn admit_attested_write(
        &self,
        _fingerprint: &[u8],
        _agent_id: &str,
        _created_at: &str,
    ) -> StoreResult<bool> {
        Err(StoreError::UnsupportedCapability {
            capability: "ATTESTED_WRITE_REPLAY_LEDGER".to_string(),
        })
    }

    /// #9192 (C2 + C3) — claim one verified federation nonce in the DURABLE
    /// store every daemon over this backend shares: `Ok(Claimed)` when this
    /// call inserted the row (the nonce is fresh for every daemon),
    /// `Ok(AlreadyClaimed)` when a row already existed (a replay), and `Err`
    /// when the store could not decide (the caller answers 503; nothing is
    /// admitted).
    ///
    /// Claims live for the signing key's lifetime (Ruling R, vote 71472661):
    /// there is no prune, no cap and no delete. The decision MUST be the
    /// engine's uniqueness constraint (one `INSERT ... ON CONFLICT DO
    /// NOTHING` on `(key_fp, nonce_fp)`, committed before `Ok`), never a
    /// check-then-act read. A hit in the read-only legacy v51 table is
    /// `AlreadyClaimed` (sqlite only; the PostgreSQL v51 table never shipped).
    ///
    /// The default REFUSES: a backend without the durable claim cannot tell a
    /// sibling's replay from a fresh request. It must never be softened to
    /// `Ok(Claimed)`.
    ///
    /// # Errors
    ///
    /// [`StoreError::UnsupportedCapability`] by default; adapters propagate
    /// their backend error, including a failed commit.
    async fn federation_nonce_claim(
        &self,
        _key: &crate::identity::replay::NonceClaimKey,
    ) -> StoreResult<crate::identity::replay::NonceClaim> {
        Err(StoreError::UnsupportedCapability {
            capability: FEDERATION_NONCE_CLAIM_CAPABILITY.to_string(),
        })
    }

    /// #2044 (v1.0.0, #2032-A / H1 IDOR + M1 admin spoof) — bind a per-agent
    /// api-key to `agent_id` by its `sha256(token)` digest. The RAW token is
    /// NEVER passed here or stored (only its lowercase-hex sha256), so the DB
    /// cannot leak the bearer secret. This is the server-held secret the
    /// HTTP `X-Agent-Id` principal binds against.
    ///
    /// v1.0.0 #3535 — re-binding the SAME `(agent, digest)` pair is an
    /// idempotent success, but a digest already bound to a DIFFERENT agent is
    /// REFUSED with
    /// [`crate::storage::BindApiKeyOutcome::DigestBoundToAnotherAgent`] and
    /// NOTHING is written. The pre-#3535 upsert silently RE-POINTED such a
    /// binding, so one live bearer credential changed which principal it
    /// authenticates as with no signal and no second principal consulted —
    /// see [`crate::storage::bind_agent_api_key`] for the sqlite SSOT and the
    /// reasoning; the postgres twin serializes the same check-and-act with the
    /// registry advisory lock it shares with
    /// [`MemoryStore::revoke_agent_api_key_unless_last`].
    ///
    /// Default returns `UnsupportedCapability` (mirrors `bind_agent_pubkey`) so
    /// an adapter without key provisioning fails loudly rather than silently
    /// dropping a binding an operator believes is enrolled.
    ///
    /// # Errors
    ///
    /// Surfaces adapter/transport failures and the record-stop refusal.
    async fn bind_agent_api_key(
        &self,
        _ctx: &CallerContext,
        _agent_id: &str,
        _token_sha256: &str,
    ) -> StoreResult<crate::storage::BindApiKeyOutcome> {
        Err(StoreError::UnsupportedCapability {
            capability: "BIND_AGENT_API_KEY".to_string(),
        })
    }

    /// #2044 — resolve the `agent_id` bound to a per-agent api-key by its
    /// `sha256(token)` digest, if any. `Ok(None)` means the presented key is
    /// not an enrolled per-agent key (e.g. the shared transport `api_key`), in
    /// which case the caller's principal stays merely *claimed*.
    ///
    /// Default returns `Ok(None)`: an adapter without key provisioning behaves
    /// as "no per-agent keys enrolled" (the inert single-operator posture).
    async fn agent_id_for_api_key(&self, _token_sha256: &str) -> StoreResult<Option<String>> {
        Ok(None)
    }

    /// #2095 (v1.0.0) — revoke EVERY enrolled per-agent api-key bound to
    /// `agent_id` (invalidate a leaked key). Returns the number of bindings
    /// removed; revoking an unbound agent is `Ok(0)` (idempotent). v1.0.0 #3418
    /// — takes effect within the daemon's live-refresh window
    /// (`AI_MEMORY_AGENT_KEY_REFRESH_SECS`, default 15s), NOT at the next
    /// restart; that window is the upper bound on how long a leaked key stays
    /// live.
    ///
    /// Default returns `UnsupportedCapability` so an adapter without key
    /// provisioning fails loudly rather than silently leaving a leaked key live.
    async fn revoke_agent_api_key(
        &self,
        _ctx: &CallerContext,
        _agent_id: &str,
    ) -> StoreResult<usize> {
        Err(StoreError::UnsupportedCapability {
            capability: "REVOKE_AGENT_API_KEY".to_string(),
        })
    }

    /// v1.0.0 #3529 — revoke every key bound to `agent_id`, but ONLY if that
    /// leaves at least one key enrolled somewhere on the deployment, with the
    /// count and the delete inside ONE transaction.
    ///
    /// The two-step read-then-revoke this replaces on the admin HTTP surface
    /// let two concurrent self-revokes by the last two key-holders each
    /// observe the other's key, each decide it was not the last, and both
    /// apply — emptying the registry (and so making the identity gate inert in
    /// every mode, #1985) with no second approver. See
    /// [`crate::storage::revoke_agent_api_key_unless_last`] for the sqlite
    /// SSOT and the reasoning; the postgres twin takes a transaction-scoped
    /// advisory lock so the same check-and-act is mutually exclusive there.
    ///
    /// [`crate::storage::RevokeUnlessLastOutcome::WouldEmptyRegistry`] means
    /// NOTHING was removed and the caller must route the request through the
    /// two-person approval gate; it is not an error, and it is deliberately
    /// not reported as a zero-row success.
    ///
    /// Default returns `UnsupportedCapability` (mirrors
    /// [`MemoryStore::revoke_agent_api_key`]) so an adapter without key
    /// provisioning fails loudly rather than silently answering "revoked" for
    /// a binding that is still live.
    ///
    /// # Errors
    ///
    /// Surfaces adapter/transport failures and the record-stop refusal.
    async fn revoke_agent_api_key_unless_last(
        &self,
        _ctx: &CallerContext,
        _agent_id: &str,
    ) -> StoreResult<crate::storage::RevokeUnlessLastOutcome> {
        Err(StoreError::UnsupportedCapability {
            capability: "REVOKE_AGENT_API_KEY_UNLESS_LAST".to_string(),
        })
    }

    /// #2044 — enumerate every enrolled per-agent api-key as
    /// `(token_sha256, agent_id)`. Seeds the in-memory principal-binding map
    /// ([`crate::handlers::ApiKeyState`]) so the hot-path middleware resolves
    /// principals without a per-request DB hit (respecting the #2032 M3/L2
    /// expensive-verify-DoS layering). v1.0.0 #3418 — read at boot AND on a
    /// bounded refresh cadence, so enrollment and REVOCATION reach a running
    /// daemon; the result funnels through
    /// [`crate::handlers::identity_binding::refresh_agent_keys`], which
    /// keeps the last known snapshot when this read fails (degrade, never
    /// disarm).
    ///
    /// Default returns an empty vec (no enrolled keys — inert).
    async fn list_agent_api_keys(&self) -> StoreResult<Vec<(String, String)>> {
        Ok(Vec::new())
    }

    /// Revoke the Ed25519 public key bound to `agent_id` (#626 Layer-3,
    /// Task 1.3 / C5).
    ///
    /// Clears the bound key so the agent reverts to the permissive
    /// *claimed* posture. A closed identity can be restored only through its
    /// signed-lineage recovery path; candidate proof cannot reopen it. The agent must
    /// already be registered; revoking an agent that never bound a key
    /// is a no-op success (idempotent).
    ///
    /// Default returns `UnsupportedCapability` (mirrors
    /// `bind_agent_pubkey`) so an adapter without key provisioning fails
    /// loudly rather than silently leaving a key an operator believes
    /// is revoked.
    async fn revoke_agent_pubkey(&self, _ctx: &CallerContext, _agent_id: &str) -> StoreResult<()> {
        Err(StoreError::UnsupportedCapability {
            capability: "REVOKE_AGENT_PUBKEY".to_string(),
        })
    }

    /// v0.9.0 G13 (#1828) — append one signed identity-lineage record
    /// ATOMICALLY: `agent_lineage` body INSERT + flat
    /// `metadata.agent_pubkey` sync + append-only `signed_events`
    /// witness in ONE transaction (C4; the `(agent_id, epoch)` PK is
    /// the C5 anti-equivocation constraint). Sqlite delegates to the
    /// `db::append_lineage_record` SSOT; postgres implements the twin.
    ///
    /// Default returns `UnsupportedCapability` so an adapter without
    /// lineage wiring fails loudly rather than silently dropping a
    /// succession an operator believes is recorded.
    async fn append_lineage_record(
        &self,
        _ctx: &CallerContext,
        _agent_id: &str,
        _record: &crate::identity::lineage::LineageRecord,
        _signature: &[u8],
    ) -> StoreResult<()> {
        Err(StoreError::UnsupportedCapability {
            capability: "APPEND_LINEAGE_RECORD".to_string(),
        })
    }

    /// v0.9.0 G13 (#1828) — read an agent's lineage records (ascending
    /// epoch) with their stored signatures. `Ok(vec![])` = no lineage
    /// enrolled (the byte-identical legacy posture).
    ///
    /// Default returns `UnsupportedCapability` (mirrors
    /// `append_lineage_record`) so a lineage-unaware adapter is loud.
    async fn read_lineage(
        &self,
        _agent_id: &str,
    ) -> StoreResult<Vec<(crate::identity::lineage::LineageRecord, Vec<u8>)>> {
        Err(StoreError::UnsupportedCapability {
            capability: "READ_LINEAGE".to_string(),
        })
    }

    /// v0.9.0 G13 (#1828) — the `payload_hash` blobs of the agent's
    /// `identity.lineage.*` witness rows in the append-only
    /// `signed_events` chain (the C1/C3 anchor set).
    ///
    /// Default returns `UnsupportedCapability` (mirrors
    /// `append_lineage_record`).
    async fn lineage_witness_hashes(&self, _agent_id: &str) -> StoreResult<Vec<Vec<u8>>> {
        Err(StoreError::UnsupportedCapability {
            capability: "LINEAGE_WITNESS_HASHES".to_string(),
        })
    }

    /// v0.9.0 G13 (#1828) — the lineage-aware authoritative-key
    /// resolver (URL-safe-no-pad base64), ADVISORY/verdict-only this
    /// train (C6 — `attest_write` does not call this):
    ///
    /// - no lineage enrolled → byte-identical fall-through to
    ///   [`Self::agent_pubkey`];
    /// - lineage present → the full genesis→head walk (C1 witness
    ///   anchor + C3 truncation reconciliation + head-key cross-check);
    ///   a broken chain resolves `Ok(None)` (fail-closed), never the
    ///   flat key.
    ///
    /// Default returns `UnsupportedCapability` (mirrors
    /// `append_lineage_record`).
    async fn current_authoritative_key(&self, _agent_id: &str) -> StoreResult<Option<String>> {
        Err(StoreError::UnsupportedCapability {
            capability: "CURRENT_AUTHORITATIVE_KEY".to_string(),
        })
    }

    /// #10112 (C-F3 / Option B, R-1..R-14) — execute an armed guardian-quorum
    /// key recovery rebind (`recovery_preconditions` + single-tx DB commit +
    /// atomic anchor swap + seal advance).
    ///
    /// Default returns `UnsupportedCapability`; [`crate::store::sqlite::SqliteStore`]
    /// delegates to the `storage::recovery_rebind` SSOT and
    /// [`crate::store::postgres::PostgresStore`] refuses armed PG recovery with
    /// [`crate::storage::row_attest::sqlite::REFUSE_PG_RECOVERY_ARMED_UNSUPPORTED`].
    async fn recover_rebind(
        &self,
        _ctx: &CallerContext,
        _anchor_dir: &std::path::Path,
        _req: &crate::storage::recovery_rebind::RecoveryRequest<'_>,
        _arm: crate::storage::recovery_rebind::RecoveryArm<'_>,
    ) -> StoreResult<crate::storage::recovery_rebind::RecoveryOutcome> {
        Err(StoreError::UnsupportedCapability {
            capability: "RECOVER_REBIND".to_string(),
        })
    }

    /// #1955 [P1][R45] — engage (`engage=true`) or release
    /// (`engage=false`) the substrate record-stop. Emits ONE signed
    /// `substrate.record_stop` / `substrate.record_resume` attestation
    /// (the persisted flag) and flips the in-process cache so the next
    /// write refuses / proceeds. Returns `true` when the state changed
    /// (a no-op re-stop / re-resume returns `false` and emits nothing).
    ///
    /// # Errors
    ///
    /// [`StoreError::UnsupportedCapability`] on adapters that do not
    /// implement the actuator; else propagates the attestation-append
    /// error.
    async fn record_stop(
        &self,
        _ctx: &CallerContext,
        _engage: bool,
        _issued_by: &str,
        _scope: &str,
    ) -> StoreResult<bool> {
        Err(StoreError::UnsupportedCapability {
            capability: "RECORD_STOP".to_string(),
        })
    }

    /// #1955 [P1][R45] — current record-stop status (stopped?, who,
    /// scope), derived from the audit chain.
    ///
    /// # Errors
    ///
    /// [`StoreError::UnsupportedCapability`] on adapters that do not
    /// implement the actuator; else propagates the read error.
    async fn record_stop_status(
        &self,
        _ctx: &CallerContext,
    ) -> StoreResult<record_stop::RecordStopStatus> {
        Err(StoreError::UnsupportedCapability {
            capability: "RECORD_STOP".to_string(),
        })
    }

    /// `#10730` — read-freeze status check for hot caller read paths
    /// (`get`/`list`/`search`/`recall`). Defaults to [`Self::record_stop_status`];
    /// `PostgresStore` overrides to ride the `#3276` single-flight TTL refresh
    /// (zero stale window for in-process actuation, bounded 1 s cross-pool
    /// refresh, matching `gate_record_stop`).
    async fn read_freeze_status(
        &self,
        ctx: &CallerContext,
    ) -> StoreResult<record_stop::RecordStopStatus> {
        self.record_stop_status(ctx).await
    }

    /// v0.7.0 Wave-3 Continuation — adapter-specific downcast hatch.
    ///
    /// Returns the adapter as `&dyn Any` so that downstream callers
    /// holding an `Arc<dyn MemoryStore>` can recover the concrete
    /// adapter type when they need to call adapter-only helpers
    /// (e.g. `PostgresStore::list_archived` which projects from a
    /// table not yet covered by the trait surface).
    ///
    /// Default returns a unit reference; adapters override to return
    /// `self`.
    ///
    /// ARCH-15 (FX-C4-batch2, 2026-05-26): renamed from
    /// `as_any_for_postgres` to the generic `as_any`. The legacy name
    /// would have locked the hatch to today's two adapters; a future
    /// third adapter (in-memory test adapter, AGE-only path) can now
    /// override the same hook without a trait-surface rename. The
    /// `as_any_for_postgres` shim below is kept as a compat alias so
    /// any out-of-tree consumers that depended on the original name
    /// don't break at v0.7.0 — the alias is `#[deprecated]` and slated
    /// for removal in v0.8.0.
    fn as_any(&self) -> &dyn std::any::Any {
        &()
    }

    /// Compat alias for the pre-ARCH-15 method name.
    ///
    /// This shim simply delegates to [`MemoryStore::as_any`]. Out-of-tree
    /// callers that pin the old name should migrate to `as_any` before
    /// v0.8.0 when this alias is removed.
    #[deprecated(
        since = "0.7.0",
        note = "use `MemoryStore::as_any` directly; will be removed in v0.8.0"
    )]
    fn as_any_for_postgres(&self) -> &dyn std::any::Any {
        self.as_any()
    }

    // ==================================================================
    // v0.7.0 Wave-3 Continuation 2 — federation surface (Phase 8).
    //
    // The two methods below underpin the peer-to-peer sync transport.
    // `list_memories_updated_since` powers `GET /api/v1/sync/since`
    // (peer catchup pulls); `apply_remote_memory` powers each row of
    // `POST /api/v1/sync/push` (peer fanout pushes).
    //
    // Both adapters implement. Federation between two postgres-backed
    // daemons and heterogeneous federation (sqlite ↔ postgres) ride
    // exclusively through these trait methods so the wire shape is
    // backend-blind.
    // ==================================================================

    /// List memories whose `updated_at` is strictly greater than the
    /// supplied RFC-3339 timestamp, ordered ascending by `updated_at`.
    ///
    /// `since == None` returns the oldest `limit` memories (initial-sync
    /// posture). Implementations MUST cap their result at the supplied
    /// `limit` value AND apply a sane upper bound (10_000) to prevent
    /// a misbehaving caller from page-pulling the entire database in
    /// one shot.
    ///
    /// Default implementation: `UnsupportedCapability` so adapters that
    /// don't yet wire federation degrade gracefully rather than
    /// silently returning an empty list.
    ///
    /// # Errors
    ///
    /// Returns `InvalidInput` when `since` does not parse as RFC-3339.
    /// Returns `Backend` when the underlying store reports an error.
    async fn list_memories_updated_since(
        &self,
        _since: Option<&str>,
        _limit: usize,
    ) -> StoreResult<Vec<Memory>> {
        Err(StoreError::UnsupportedCapability {
            capability: "FEDERATION_LIST_SINCE".to_string(),
        })
    }

    /// v1.0.0 #2718 / CB-14 / F7 — the tie-group-safe sibling of
    /// [`Self::list_memories_updated_since`]. Returns the projected rows
    /// PLUS the RAW pre-drop SQL row count (rows the `LIMIT` returned
    /// before any undecryptable row was dropped during mapping).
    ///
    /// The `/sync/since` `next_since_watermark` truncation guard MUST key
    /// off this raw count, not the post-drop `Vec` length — otherwise one
    /// undecryptable row in a full page reads as a short (untruncated)
    /// page and the pull watermark advances over a straddling tie group,
    /// silently dropping the rows that share the boundary timestamp
    /// beyond the `LIMIT`.
    ///
    /// Default implementation delegates to
    /// [`Self::list_memories_updated_since`] and reports `rows.len()` as
    /// the count. Any adapter that DROPS rows during mapping (both the
    /// sqlite and postgres adapters skip undecryptable rows, #2383) MUST
    /// override this to report the true pre-drop count.
    ///
    /// # Errors
    ///
    /// Mirrors [`Self::list_memories_updated_since`].
    async fn list_memories_updated_since_counted(
        &self,
        since: Option<&str>,
        limit: usize,
    ) -> StoreResult<(Vec<Memory>, usize)> {
        let rows = self.list_memories_updated_since(since, limit).await?;
        let n = rows.len();
        Ok((rows, n))
    }

    /// v1.0.0 #9082 - one page of the serving-assigned change-sequence walk
    /// (`sync_seq > after_seq`, ascending, at most `limit` rows). The page's
    /// `next_seq` is the highest sequence EXAMINED before the visibility and
    /// decrypt filters (an empty page echoes the effective `after_seq`, never
    /// the counter head); a request above the head walks from 0. The caller
    /// applies the namespace and scope filters AFTER reading `next_seq`.
    ///
    /// Default implementation: `UnsupportedCapability`, so an adapter
    /// without the column never answers a seq request with a since page.
    ///
    /// # Errors
    ///
    /// Returns `InvalidInput` for a negative `after_seq` and `Backend` when
    /// the store reports an error.
    async fn list_memories_after_seq(
        &self,
        _after_seq: i64,
        _limit: usize,
    ) -> StoreResult<crate::storage::sync_seq::SeqPage> {
        Err(StoreError::UnsupportedCapability {
            capability: "FEDERATION_LIST_AFTER_SEQ".to_string(),
        })
    }

    /// Apply a remote-origin memory through an idempotent
    /// "insert-if-newer" path. Returns the resolved memory id (the
    /// adapter's row id, which may differ from the supplied `memory.id`
    /// when an upsert collapses onto an existing row by `(title,
    /// namespace)`).
    ///
    /// Semantics MUST mirror the sqlite `db::insert_if_newer` contract:
    /// 1. If no existing row matches, INSERT verbatim.
    /// 2. If an existing row matches by id AND its `updated_at` is
    ///    older than the incoming memory's `updated_at`, UPDATE.
    /// 3. If an existing row matches by id AND its `updated_at` is
    ///    newer-or-equal, NOOP (return the existing id).
    /// 4. Tier never downgrades — incoming `mid` does not overwrite
    ///    existing `long`.
    /// 5. `metadata.agent_id` is preserved across upsert.
    ///
    /// Default implementation: `UnsupportedCapability`.
    ///
    /// # Errors
    ///
    /// Returns `InvalidInput` when `memory` fails validation. Returns
    /// `Backend` for storage errors.
    async fn apply_remote_memory(
        &self,
        _ctx: &CallerContext,
        _memory: &Memory,
    ) -> StoreResult<String> {
        Err(StoreError::UnsupportedCapability {
            capability: "FEDERATION_APPLY_REMOTE".to_string(),
        })
    }

    /// #9147 C5 — [`apply_remote_memory`](MemoryStore::apply_remote_memory)
    /// answering the typed [`crate::storage::InboundMergeOutcome`]: `Applied`
    /// with the resolved id, or `Dropped` with the receiver merge barrier
    /// (`Tombstoned` / `Archived` / `Held`) that refused the write (nothing
    /// written). A counting caller (the federation receive tally, catch-up)
    /// must use this, never count `apply_remote_memory`'s bare id as applied.
    ///
    /// Default implementation: `UnsupportedCapability`.
    ///
    /// # Errors
    ///
    /// Everything [`apply_remote_memory`](MemoryStore::apply_remote_memory)
    /// returns.
    async fn apply_remote_memory_outcome(
        &self,
        _ctx: &CallerContext,
        _memory: &Memory,
    ) -> StoreResult<crate::storage::InboundMergeOutcome> {
        Err(StoreError::UnsupportedCapability {
            capability: "FEDERATION_APPLY_REMOTE".to_string(),
        })
    }

    /// v0.8.0 Pillar-3 (#1709 / #224) — federation conflict-path entry
    /// that field-merges a divergent same-`id` inbound row via the
    /// CRDT-lite [`crate::models::merge_memory`] reconciler instead of the
    /// coarse scalar last-write-wins clobber [`apply_remote_memory`] /
    /// `insert_if_newer` apply.
    ///
    /// Atomic read-merge-write. Returns the resolved row id.
    ///
    /// Semantics:
    /// 1. If a row already exists BY `inbound.id`, persist
    ///    `merge_memory(&existing, inbound)` — the SAME pure #224 Rust
    ///    reconciler on every adapter, so there is no per-backend merge
    ///    drift (only the read/write SQL differs).
    /// 2. Otherwise fall through to the unchanged insert-if-newer path
    ///    (fresh INSERT + `(title, namespace)` dedup-upsert LWW).
    ///
    /// The #224 invariants — `agent_id` immutable (local wins), governance
    /// owner-only (local kept), metadata deep-merge — are preserved
    /// automatically by `merge_memory`.
    ///
    /// Default implementation: `UnsupportedCapability`.
    ///
    /// # Errors
    ///
    /// Returns `InvalidInput` when `inbound` fails validation. Returns
    /// `Backend` for storage errors.
    /// #2863 — `receiver_verified` is THIS node's own attestation verdict for
    /// `inbound` (`row_is_agent_attested` of the row AFTER the receive path's
    /// `apply_inbound_write_attestation`, never a peer self-assertion). When set,
    /// the merge-over-existing path re-asserts `agent_attested` on the persisted
    /// row iff its full `SignableWrite` surface + `write_signature` is
    /// byte-identical to `inbound` — so the CRDT `sanitize` (which neutralizes an
    /// UNTRUSTED level for the LWW tiebreak) cannot demote a level this node
    /// independently verified. Non-receive callers pass `false` (legacy merge).
    ///
    /// **UNCHECKED (#4023).** This method does NOT re-authorize the pushing
    /// peer's namespace scope against the row it locks. It exists for tests
    /// and for the adapters' own delegation ONLY; every production federation
    /// caller must use [`merge_inbound_authorized`](MemoryStore::merge_inbound_authorized).
    /// Pinned by `tests/merge_inbound_unchecked_ceiling_4023.rs` (5-agent vote
    /// (4d3ea1c5), memory 179cf088).
    #[doc(hidden)]
    async fn merge_inbound(
        &self,
        _ctx: &CallerContext,
        _inbound: &Memory,
        _receiver_verified: bool,
    ) -> StoreResult<String> {
        Err(StoreError::UnsupportedCapability {
            capability: "FEDERATION_MERGE_INBOUND".to_string(),
        })
    }

    /// #4023 — [`merge_inbound`](MemoryStore::merge_inbound) with the
    /// federation peer-scope verdict re-evaluated against the STORED namespace
    /// of the colliding row, read under the SAME lock the merge writes under.
    ///
    /// The receive funnel's scope gate reads a colliding row's namespace on a
    /// pre-read; `merge_memory` LWWs `namespace`, so a row moved by a broader
    /// writer between that read and the merge would otherwise take the narrow
    /// peer's write. `authorize_stored` is called with the locked row's
    /// namespace; `false` refuses the merge with `PermissionDenied` and writes
    /// nothing. The no-row fall-through is not re-checked (its upsert targets
    /// the already-authorized claimed namespace; a concurrently inserted
    /// same-`id` row fails it on the primary key instead of being clobbered).
    ///
    /// Default: `UnsupportedCapability` — an adapter that cannot re-check
    /// FAILS CLOSED rather than silently merging unchecked.
    ///
    /// #9147 C5 — answers the typed [`crate::storage::InboundMergeOutcome`]:
    /// a receiver merge-barrier drop is `Dropped`, never counted as applied.
    ///
    /// # Errors
    ///
    /// Everything [`merge_inbound`](MemoryStore::merge_inbound) returns, plus a
    /// refusal when the locked row's namespace is not authorized
    /// (`PermissionDenied { action: FEDERATION_MERGE_INBOUND }` on BOTH
    /// backends, detail built by [`crate::storage::inbound_stored_namespace_refused`]).
    async fn merge_inbound_authorized(
        &self,
        _ctx: &CallerContext,
        _inbound: &Memory,
        _receiver_verified: bool,
        _authorize_stored: crate::storage::StoredNamespaceAuthorizer<'_>,
    ) -> StoreResult<crate::storage::InboundMergeOutcome> {
        Err(StoreError::UnsupportedCapability {
            capability: "FEDERATION_MERGE_INBOUND_AUTHORIZED".to_string(),
        })
    }

    /// Apply a remote-origin link via the same idempotent posture as
    /// [`MemoryStore::apply_remote_memory`]. The unique
    /// `(source_id, target_id, relation)` index makes duplicate
    /// federation pushes a no-op.
    ///
    /// `attest_level` is the resolved attestation level the receiver
    /// computed (see `handlers::sync_push` H3 verify path) — adapters
    /// stamp this into the row so subsequent reads carry the
    /// peer-attested / unsigned distinction.
    ///
    /// Default implementation: forward to [`MemoryStore::link`] which
    /// always lands the row as `unsigned`. Postgres + SQLite override
    /// to honor `attest_level`.
    async fn apply_remote_link(
        &self,
        ctx: &CallerContext,
        link: &MemoryLink,
        attest_level: &str,
    ) -> StoreResult<()> {
        let _ = attest_level;
        self.link(ctx, link).await
    }

    /// #2488 / #2491 — resolve a live row's `namespace` by id, and NOTHING else.
    ///
    /// The federation receive-side namespace-scope gates need exactly one TEXT
    /// column per id to reach a verdict. Routing that through
    /// [`get`](MemoryStore::get) is wrong on two counts, both of which shipped
    /// as live defects:
    ///
    /// 1. **Cost.** `PostgresStore::get` is `SELECT * FROM memories WHERE id =
    ///    $1`, which ships the `embedding vector(N)` (~12 KB at 3072-d), the
    ///    stored generated `tsv`, the full `content`, and the
    ///    `encrypted_envelope` across the wire to learn one string — once per
    ///    pushed id, up to `max_page_size` ids per request, un-pipelined. A
    ///    refused deletion leaves the row in place, so the same fattest rows
    ///    can be re-probed indefinitely.
    /// 2. **The decrypt trap (the load-bearing one).** Both adapters' full-row
    ///    mappers run under `DecryptFailurePolicy::FailClosed`, so a row whose
    ///    `encrypted_envelope` will not open on THIS node returns `Err` — and a
    ///    fail-closed authorization gate turns that into "this row can never be
    ///    federated-deleted", permanently, with no operator escape hatch
    ///    (`AI_MEMORY_STRICT_DECRYPT_READS` only hardens, never relaxes). A row
    ///    whose content this node cannot read is precisely the row an operator
    ///    most urgently wants gone. A scalar `SELECT namespace` cannot fail for
    ///    that reason at all, which is what stops an authz gate from doubling as
    ///    an erasure-denial gate. See also
    ///    `crate::storage::namespace_by_id`, which documents the same hazard for
    ///    the sqlite free-function twin.
    ///
    /// `Ok(None)` means PROVABLY no live row with that id. `Err` means
    /// UNRESOLVABLE — a caller on a security gate MUST fail closed on `Err` and
    /// must never collapse it into "no row".
    ///
    /// The probe must observe the TRUE stored state, so implementations do not
    /// apply the #910 visibility filter (which folds a denial into `NotFound`
    /// and would fail the gate OPEN on exactly the `scope=private` rows it
    /// protects); pass an admin/bypass `ctx`.
    ///
    /// Default implementation composes [`get`](MemoryStore::get) so third-party
    /// `MemoryStore` impls keep compiling; both shipped adapters override it with
    /// a single-column projection.
    ///
    /// # Errors
    ///
    /// Returns `Backend` for storage errors. Does NOT return `NotFound` — a
    /// missing row is `Ok(None)`.
    async fn namespace_by_id(&self, ctx: &CallerContext, id: &str) -> StoreResult<Option<String>> {
        match self.get(ctx, id).await {
            Ok(row) => Ok(Some(row.namespace)),
            Err(StoreError::NotFound { .. }) => Ok(None),
            Err(e) => Err(e),
        }
    }

    /// Hard-delete a memory by id, returning `true` when a row was
    /// removed and `false` when no row matched (already-deleted /
    /// never-existed). Default implementation lifts the trait `delete`
    /// surface — which returns `NotFound` on miss — into a boolean for
    /// federation's no-op-on-missing-row contract.
    ///
    /// ## Why both shipped adapters DISCARD `ctx` (#2488 — do not "fix" this)
    ///
    /// `SqliteStore` and `PostgresStore` both bind `_ctx` and apply the deletion
    /// without a per-row ownership check. That is a deliberate, load-bearing
    /// design choice for a REPLICATION lane, not an oversight:
    ///
    /// - `ctx` here carries the PUSHING NODE's `sender_agent_id`, not the
    ///   erased row's author. Enforcing `existing_owner == effective_principal`
    ///   would refuse every multi-hop relay of a third-party author's deletion
    ///   and every deletion of a row authored by another agent on the mesh —
    ///   silent permanent divergence returned as HTTP 200, i.e. #2491
    ///   re-created deliberately.
    /// - A row present with NO `agent_id` stamp (legacy / migrated) would become
    ///   permanently un-deletable by federation.
    /// - sqlite's arm has never had an owner gate, so adding one on postgres
    ///   only would manufacture a fresh cross-backend divergence.
    ///
    /// The control on the `deletions[]` funnel is NAMESPACE SCOPE, enforced
    /// reject-before-apply in both receive funnels via
    /// [`crate::federation::receive_auth::inbound_by_id_namespace_authorized`]
    /// (#1934 / #2447 / #2488), not per-row ownership. Refuted by the Fable 5
    /// 1×7 vote (`4d3ea1c5`).
    ///
    /// ## Scope of that statement — do NOT read it as "this method is confined"
    ///
    /// It describes the `deletions[]` subcollection ONLY. `apply_remote_deletion`
    /// is one of several receive-side funnels that can reach a hard `delete`, and
    /// the others are NOT namespace-gated: `pending_decisions[]` reaches
    /// `crate::storage::delete` on an attacker-chosen `memory_id` with no
    /// namespace check (`pending_author_authorized` inspects `requested_by` and
    /// the payload's `metadata.agent_id`, never `pa.namespace`, and never
    /// resolves `pa.memory_id`), and `namespace_meta[]` has no scope gate at all
    /// — which lets a peer rebind a foreign namespace's governance standard to an
    /// approver it controls and then self-approve. Both are tracked as **#2478**
    /// and **#2479**, both are sqlite-reachable under DEFAULT config, and neither
    /// increments the `deleted` counter, so such a delete is invisible in the
    /// 200 response, the refusal WARN, and the DLQ cause set.
    ///
    /// And a THIRD hole (**#2503**) runs straight THROUGH the confined funnel, so
    /// even "this funnel is confined" is too strong a reading:
    /// [`crate::storage::delete`] unconditionally executes
    /// `DELETE FROM namespace_meta WHERE standard_id = ?1` with NO namespace
    /// predicate (the #1642 dangling-pointer fix), and `set_namespace_standard`
    /// permits cross-namespace binding — so an in-scope deletion this gate
    /// CORRECTLY allows can strip the governance policy of a namespace the peer
    /// is denied, and via a global `*` standard the whole namespace tree at once,
    /// with `resolve_governance_policy` then failing OPEN while the envelope
    /// reports `deleted: 1, namespace_meta_cleared: 0`.
    ///
    /// Stated precisely: **namespace scope is the control on WHICH ROW this
    /// funnel erases; it is NOT the control on WHAT THAT ERASURE DESTROYS**, and
    /// it is not yet the control on the destructive capability as a whole. All
    /// three holes are pre-existing and none is introduced by #2488/#2497 — they
    /// are named here so this doc cannot be read as certifying more than the
    /// row-selection gate it describes.
    async fn apply_remote_deletion(&self, ctx: &CallerContext, id: &str) -> StoreResult<bool> {
        match self.delete(ctx, id).await {
            Ok(()) => Ok(true),
            Err(StoreError::NotFound { .. }) => Ok(false),
            Err(e) => Err(e),
        }
    }

    /// v1.0.0 #3075 — resolve an ARCHIVED row's namespace by id, for the
    /// federation `restores[]` namespace-scope gate (#2447).
    ///
    /// The sibling of [`namespace_by_id`](MemoryStore::namespace_by_id), reading
    /// the ARCHIVE table instead of the live one, because at the moment a
    /// `restores[]` entry is authorized the row lives in `archived_memories` —
    /// that is the whole point of the lane. Same fail-closed contract as its
    /// live twin, and it matters for the same reason: `Ok(None)` MUST mean
    /// "provably no archived row" (the caller may then treat the entry as a
    /// no-op), and `Err(_)` means UNRESOLVABLE, on which every caller MUST fail
    /// closed rather than treat the row as absent — an unresolvable probe is
    /// exactly the input a stored-vs-claimed relocate bypass needs.
    ///
    /// A SCALAR projection, never a full-row read, for the #2488 reasons the
    /// live twin documents: the full-row archive mapper is pinned to a
    /// fail-closed at-rest decrypt, so a gate built on it would make a row with
    /// an unopenable envelope permanently un-restorable by federation with no
    /// operator escape hatch.
    ///
    /// Default returns `UnsupportedCapability`.
    ///
    /// # Errors
    ///
    /// Returns `Backend` on a storage error; adapters MUST NOT fold a read
    /// fault into `Ok(None)`.
    async fn archived_namespace_by_id(
        &self,
        _ctx: &CallerContext,
        _id: &str,
    ) -> StoreResult<Option<String>> {
        Err(StoreError::UnsupportedCapability {
            capability: "ARCHIVED_NAMESPACE_BY_ID".to_string(),
        })
    }

    /// v1.0.0 #3075 — apply a remote-origin ARCHIVE (`/sync/push` `archives[]`).
    ///
    /// The federated soft-move of a live row into `archived_memories`, stamped
    /// with [`field_names::ARCHIVE_REASON_SYNC_PUSH`](crate::models::field_names::ARCHIVE_REASON_SYNC_PUSH).
    /// Returns `true` when a live row was actually moved, `false` when there
    /// was nothing to archive (the peer already archived it, or never sent the
    /// original write) — the sqlite receive loop's long-standing no-op posture,
    /// which the caller reports as `noop` rather than `skipped`.
    ///
    /// ## Why this is not [`archive_by_ids`](MemoryStore::archive_by_ids)
    ///
    /// `archive_by_ids` is the CALLER-OWNS verb (#3193): a tenant may not
    /// archive another tenant's row. The federated lane has a different
    /// authorization model entirely — the peer-scope gate
    /// (`receive_auth::inbound_by_id_namespace_authorized` on the row's STORED
    /// namespace, #2447) plus the enrolled-peer envelope — and the sqlite
    /// receive loop has always applied it through the owner-BLIND
    /// `db::archive_memory`. A separate method keeps the two contracts from
    /// being conflated at a call site, and keeps the caller-owns contract of
    /// `archive_by_ids` intact for the tenant surfaces that depend on it.
    ///
    /// Adapters MUST NOT apply an owner/tenant predicate here, and MUST NOT
    /// relax any OTHER gate the local archive funnel enforces (link snapshot,
    /// governance pre-write, record-stop).
    ///
    /// Default returns `UnsupportedCapability`.
    ///
    /// # Errors
    ///
    /// Returns `Backend` on a storage error; the caller counts an error as
    /// `skipped` (an honest per-item non-ack), never as applied.
    async fn apply_remote_archive(&self, _ctx: &CallerContext, _id: &str) -> StoreResult<bool> {
        Err(StoreError::UnsupportedCapability {
            capability: "APPLY_REMOTE_ARCHIVE".to_string(),
        })
    }

    /// v1.0.0 #3075 — apply a remote-origin RESTORE (`/sync/push` `restores[]`).
    ///
    /// The inverse of [`apply_remote_archive`](MemoryStore::apply_remote_archive):
    /// move the row from `archived_memories` back into `memories`. Returns
    /// `true` when a row was restored, `false` for the no-op cases (no archived
    /// row, or the id is FORGET-TOMBSTONED).
    ///
    /// ## The #1848 / G30 tombstone gate lives HERE, and only here
    ///
    /// `restores[]` is the AUTOMATIC, peer-triggered resurrection vector: a peer
    /// must not be able to undo a local forget by pushing a restore of a
    /// tombstoned id. So this method MUST check `forget_tombstones` before
    /// restoring and report a tombstoned id as `Ok(false)` (a no-op, matching
    /// the lane's posture for a missing row).
    ///
    /// It is deliberately NOT checked by
    /// [`archive_restore`](MemoryStore::archive_restore): that is the OPERATOR
    /// un-forget path, an authorized restore per the #1771 recoverable-delete
    /// contract, and gating it would break a documented operator capability.
    /// The postgres `archive_restore` carried a comment justifying its missing
    /// tombstone gate by the premise that "federation `/sync/push` restores[]
    /// are sqlite-only" — #3075 retires that premise, which is why the gate
    /// lands on this method rather than on that one.
    ///
    /// Adapters MUST NOT apply an owner/tenant predicate here (see
    /// `apply_remote_archive` for why), and MUST keep every other gate the
    /// local restore funnel enforces (the already-live collision refusal,
    /// governance pre-write, cid re-mint, link re-insertion, record-stop).
    ///
    /// Default returns `UnsupportedCapability`.
    ///
    /// # Errors
    ///
    /// Returns `Conflict` when the id already exists in live `memories` (the
    /// caller counts it `skipped`, matching the sqlite receive loop), or
    /// `Backend` on a storage error.
    async fn apply_remote_restore(&self, _ctx: &CallerContext, _id: &str) -> StoreResult<bool> {
        Err(StoreError::UnsupportedCapability {
            capability: "APPLY_REMOTE_RESTORE".to_string(),
        })
    }

    /// #4447 — [`apply_remote_deletion`](MemoryStore::apply_remote_deletion) with
    /// the federation peer-scope verdict re-evaluated against the STORED
    /// namespace of the row it deletes, read under the SAME lock the delete
    /// writes under (`FOR UPDATE` on postgres, the write transaction on
    /// sqlite). The sibling of [`merge_inbound_authorized`](MemoryStore::merge_inbound_authorized)
    /// for the `deletions[]` lane: the funnel's scope gate reads the namespace on
    /// an earlier probe, and a broader writer can move the row out of the peer's
    /// scope before the write. `authorize_stored(id, stored_namespace)` returning
    /// `false` refuses with `PermissionDenied { action: FEDERATION_APPLY_DELETION }`
    /// and writes nothing. A row absent under the lock is not re-checked (nothing
    /// is deleted; the funnel already reports the no-op).
    ///
    /// Default: `UnsupportedCapability` — an adapter that cannot re-check FAILS
    /// CLOSED rather than silently deleting unchecked.
    ///
    /// # Errors
    ///
    /// Everything `apply_remote_deletion` returns, plus the refusal above.
    async fn apply_remote_deletion_authorized(
        &self,
        _ctx: &CallerContext,
        _id: &str,
        _authorize_stored: crate::storage::ByIdNamespaceAuthorizer<'_>,
    ) -> StoreResult<bool> {
        Err(StoreError::UnsupportedCapability {
            capability: "APPLY_REMOTE_DELETION_AUTHORIZED".to_string(),
        })
    }

    /// #4447 — the `archives[]` twin of
    /// [`apply_remote_deletion_authorized`](MemoryStore::apply_remote_deletion_authorized):
    /// the live row's stored namespace is re-authorized inside the archive
    /// transaction. Refusal is `PermissionDenied { action: FEDERATION_APPLY_ARCHIVE }`.
    /// Default: `UnsupportedCapability` (fails closed).
    ///
    /// # Errors
    ///
    /// Everything `apply_remote_archive` returns, plus the refusal above.
    async fn apply_remote_archive_authorized(
        &self,
        _ctx: &CallerContext,
        _id: &str,
        _authorize_stored: crate::storage::ByIdNamespaceAuthorizer<'_>,
    ) -> StoreResult<bool> {
        Err(StoreError::UnsupportedCapability {
            capability: "APPLY_REMOTE_ARCHIVE_AUTHORIZED".to_string(),
        })
    }

    /// #4447 — the `restores[]` twin: the ARCHIVED row's stored namespace is
    /// re-authorized inside the restore transaction. The #1848 / G30
    /// forget-tombstone gate of [`apply_remote_restore`](MemoryStore::apply_remote_restore)
    /// still runs first. Refusal is
    /// `PermissionDenied { action: FEDERATION_APPLY_RESTORE }`. Default:
    /// `UnsupportedCapability` (fails closed).
    ///
    /// # Errors
    ///
    /// Everything `apply_remote_restore` returns, plus the refusal above.
    async fn apply_remote_restore_authorized(
        &self,
        _ctx: &CallerContext,
        _id: &str,
        _authorize_stored: crate::storage::ByIdNamespaceAuthorizer<'_>,
    ) -> StoreResult<bool> {
        Err(StoreError::UnsupportedCapability {
            capability: "APPLY_REMOTE_RESTORE_AUTHORIZED".to_string(),
        })
    }

    /// #4447 — the `links[]` twin: BOTH endpoints' stored namespaces are
    /// re-authorized (each through `authorize_stored(endpoint_id, namespace)`)
    /// under the link transaction's lock. Refusal is
    /// `PermissionDenied { action: FEDERATION_APPLY_LINK }`. Default:
    /// `UnsupportedCapability` (fails closed).
    ///
    /// # Errors
    ///
    /// Everything `apply_remote_link` returns, plus the refusal above.
    async fn apply_remote_link_authorized(
        &self,
        _ctx: &CallerContext,
        _link: &MemoryLink,
        _attest_level: &str,
        _authorize_stored: crate::storage::ByIdNamespaceAuthorizer<'_>,
    ) -> StoreResult<()> {
        Err(StoreError::UnsupportedCapability {
            capability: "APPLY_REMOTE_LINK_AUTHORIZED".to_string(),
        })
    }

    /// v1.0.0 #3075 — apply a remote-origin PENDING-action row (`/sync/push`
    /// `pendings[]`).
    ///
    /// The federated governance-queue injection lane: upsert the originator's
    /// canonical row so replays and races converge on it. `pa.status` is
    /// ALWAYS `"pending"` by the time an adapter sees it — the funnel refuses a
    /// wire row claiming a terminal status (#2529), because decisions converge
    /// through `pending_decisions[]` and a pre-decided injection would skip the
    /// decision path entirely.
    ///
    /// ## Why this is not a generic "upsert pending" verb
    ///
    /// There is deliberately no caller-facing pending-upsert on this trait: a
    /// pending row is an AUTHORITY REQUEST whose approval reaches
    /// [`execute_pending_action`](MemoryStore::execute_pending_action) — an
    /// arbitrary-namespace `insert` / `delete` / `promote` / `reflect`. The only
    /// sanctioned producers are the governance gate
    /// ([`enforce_governance_action`](MemoryStore::enforce_governance_action))
    /// and THIS federated lane, which the funnel guards with the #1920
    /// authorship gate, the #2529 status refusals and the #2478 effect-namespace
    /// scope gate before calling it.
    ///
    /// Adapters MUST upsert on the primary key (idempotent on replay) and MUST
    /// NOT apply an owner/tenant predicate — the peer-scope gate is the
    /// authorization on this lane, exactly as on the sqlite receiver, whose
    /// inline loop calls the owner-blind `db::upsert_pending_action`.
    ///
    /// Default returns `UnsupportedCapability`.
    ///
    /// # Errors
    ///
    /// Returns `Backend` on a storage error; the caller counts an error as
    /// `skipped` (an honest per-item non-ack), and the batch survives.
    async fn apply_remote_pending_action(
        &self,
        _ctx: &CallerContext,
        _pa: &crate::models::PendingAction,
    ) -> StoreResult<()> {
        Err(StoreError::UnsupportedCapability {
            capability: "APPLY_REMOTE_PENDING_ACTION".to_string(),
        })
    }

    /// v1.0.0 #3075 / FED-RQ-01 (#1936) — apply a remote-origin resolved
    /// commit-checkpoint RESOLUTION (`/sync/push` `checkpoints[]`).
    ///
    /// The receive-side CRDT apply under the substrate's
    /// **first-resolution-wins** rule. `incoming` MUST already be authorized by
    /// the caller: the funnel verifies the resolver's Ed25519 attestation
    /// against the resolver's locally-ENROLLED key via
    /// [`crate::federation::receive_auth::authorize_remote_checkpoint_resolution`]
    /// (`AI_MEMORY_FED_REQUIRE_CHECKPOINT_SIG`, #125) and runs the #2708
    /// namespace confinement BEFORE calling this method.
    ///
    /// ## Why this is not [`checkpoint_resolve`](MemoryStore::checkpoint_resolve)
    ///
    /// `checkpoint_resolve` is the LOCAL resolve verb: it stamps a resolution
    /// this node authored and, given a keypair, SIGNS it. A receiver must never
    /// re-sign a peer's resolution (the v0.8.0 local-substrate rule) — the
    /// sender's `signature` / `resolver_pubkey` are persisted VERBATIM, which is
    /// what makes the #125 separation-of-duties freeze anchor verifiable
    /// downstream. Routing the federated apply through `checkpoint_resolve`
    /// would forge the receiver's own attestation onto another node's verdict.
    ///
    /// Adapters MUST, in this order:
    /// 1. refuse a substrate-RESERVED anchor via the shared backend-blind
    ///    [`crate::federation::receive_auth::inbound_checkpoint_kind_authorized`],
    ///    checked on BOTH the CLAIMED wire kind and the STORED by-id kind, with
    ///    the stored probe resolved UNCONDITIONALLY and failing CLOSED;
    /// 2. CAS the locally-PENDING row (`AND state = 'pending'`) so a concurrent
    ///    local resolve or second inbound resolution can never clobber a
    ///    committed one;
    /// 3. on a CAS miss, INSERT verbatim when no local row exists (treating a
    ///    lost INSERT race as the same first-resolution-wins disposition), else
    ///    classify against the local row via
    ///    [`crate::checkpoints::classify_against_local`].
    ///
    /// Default returns `UnsupportedCapability`.
    ///
    /// # Errors
    ///
    /// Returns `Backend` on a storage error; the caller counts an error as
    /// `skipped` (an honest per-item non-ack), and the batch survives.
    async fn apply_remote_checkpoint_resolution(
        &self,
        _ctx: &CallerContext,
        _incoming: &crate::models::Checkpoint,
    ) -> StoreResult<crate::checkpoints::InboundResolutionOutcome> {
        Err(StoreError::UnsupportedCapability {
            capability: "APPLY_REMOTE_CHECKPOINT_RESOLUTION".to_string(),
        })
    }

    /// #1718 — apply a remote-origin signal via the accept-and-flag-unsigned
    /// posture (a signal is a *message*, not an authority grant — same as
    /// [`apply_remote_memory`](MemoryStore::apply_remote_memory) /
    /// [`apply_remote_link`](MemoryStore::apply_remote_link); the
    /// authority-granting action-transition sibling is fail-closed instead, see
    /// `crate::federation::receive_auth`). Default impl composes
    /// [`signal_get`](MemoryStore::signal_get) + [`crate::signals::verify`] +
    /// [`signal_send`](MemoryStore::signal_send) so both adapters get it with no
    /// per-backend SQL (mirrors [`apply_remote_deletion`](MemoryStore::apply_remote_deletion)).
    ///
    /// Idempotent on the signal UUID. The signal is persisted verbatim with its
    /// embedded signature / `sender_pubkey` (never re-signed).
    ///
    /// # Returns
    ///
    /// #4026 — [`RemoteSignalApply::Inserted`] (carrying `SelfSigned` when the
    /// embedded signature verifies, else `Unsigned`) when THIS call persisted
    /// the signal, or [`RemoteSignalApply::AlreadyPresent`] when the UUID was
    /// already stored and nothing was written. The federation receive funnel
    /// charges storage quota before this call and refunds on every outcome that
    /// is not `Inserted`, so the variants must describe what this call wrote.
    ///
    /// # Errors
    ///
    /// `InvalidInput` when the signal carries a present-but-invalid signature
    /// (forged), or `Backend` on a storage error — including the primary-key
    /// conflict a CONCURRENT duplicate hits when it inserts the same UUID after
    /// the existence probe.
    ///
    /// **Invariant (#4026): `Err` means this call persisted nothing**, modulo
    /// one residual. Every error arm returns before the single `signal_send`
    /// insert, or IS that insert failing atomically, so a caller may refund a
    /// pre-charge on `Err` without risking an under-count. The residual is an
    /// AMBIGUOUS COMMIT on PostgreSQL: a connection that drops after the server
    /// committed but before the acknowledgement arrives returns `Err` with the
    /// row stored, and the refund then under-charges that author by one signal's
    /// bytes (no row is lost or corrupted; a peer cannot induce it). An adapter
    /// that overrides this method must keep the invariant.
    async fn apply_remote_signal(
        &self,
        ctx: &CallerContext,
        signal: &crate::models::Signal,
    ) -> StoreResult<RemoteSignalApply> {
        if self.signal_get(ctx, &signal.id).await?.is_some() {
            return Ok(RemoteSignalApply::AlreadyPresent);
        }
        let signed_ok = !signal.signature.is_empty() && crate::signals::verify(signal);
        if !signal.signature.is_empty() && !signed_ok {
            return Err(StoreError::InvalidInput {
                detail: format!("signal {} has an invalid signature", signal.id),
            });
        }
        self.signal_send(ctx, signal, None).await?;
        Ok(RemoteSignalApply::Inserted(if signed_ok {
            crate::models::AttestLevel::SelfSigned
        } else {
            crate::models::AttestLevel::Unsigned
        }))
    }

    // ==================================================================
    // v0.7.0 Wave-3 Continuation 2 — full hybrid recall pipeline
    // (Phase 10).
    //
    // The recall pipeline blends FTS keyword scoring with semantic
    // (embedding cosine) similarity, then applies adaptive blending
    // (semantic weight varies by content length: 0.50 for short
    // content ≤500 chars, 0.15 for long content ≥5000 chars, lerp in
    // between). Each candidate gets a 6-factor blended score, then
    // recall is pure (#1953): the survivors are recorded in the
    // `recall_observations` ledger and the fold job later applies
    // access_count++ and the TTL floor-extend (no tier promotion or
    // priority ladder since v1.0.0 Boids item 1).
    //
    // Both adapters implement; sqlite delegates to db::recall_hybrid,
    // postgres synthesises the same 6-factor blend over pgvector +
    // tsvector + ts_rank.
    // ==================================================================

    /// Run a hybrid (FTS + semantic) recall against the store. Returns
    /// up to `limit` `(Memory, score)` pairs, ranked descending by
    /// blended score. The `query_embedding` is the caller-supplied
    /// embedding for `query`; adapters that lack a native vector index
    /// MAY ignore it and fall back to keyword-only.
    ///
    /// Default implementation: keyword fallback through `search`. This
    /// preserves wire-shape parity for adapters that haven't yet wired
    /// the full pipeline.
    ///
    /// # Errors
    ///
    /// Returns `Backend` for storage-level errors. `InvalidInput` when
    /// `since` / `until` fail to parse.
    async fn recall_hybrid(
        &self,
        ctx: &CallerContext,
        query: &str,
        _query_embedding: Option<&[f32]>,
        filter: &Filter,
    ) -> StoreResult<Vec<(Memory, f64)>> {
        // Default: degrade to keyword-only via the existing `search`
        // method. Synthetic descending score so wire shape parity for
        // clients that sort/limit by score.
        let mems = self.search(ctx, query, filter).await?;
        let scored = mems
            .into_iter()
            .enumerate()
            .map(|(i, m)| {
                #[allow(clippy::cast_precision_loss)]
                let synthetic = 1.0 - (i as f64) * 0.01;
                (m, synthetic)
            })
            .collect();
        Ok(scored)
    }

    /// Touch the supplied memory ids: increment `access_count`,
    /// extend TTL (1h short / 1d mid by default — adapters honor the
    /// resolved TTL config) as a floor. Since v1.0.0 Boids item 1
    /// (vote 4d3ea1c5) touch neither promotes a tier nor bumps priority.
    ///
    /// Idempotent on a per-id basis; missing ids are silently skipped.
    /// Default returns `Ok(())` — adapters that wire touch ops override.
    ///
    /// v0.9.0 P0-1 (#1869) — this is the EXPLICIT touch verb and stays
    /// ungated. v1.0.0 (#1953): the recall paths no longer call it at
    /// all — recall is unconditionally pure now that the deprecated
    /// `AI_MEMORY_RECALL_TOUCH_SYNC` legacy flag was removed. The
    /// pure-default access signal flows through the
    /// `recall_observations` ledger and [`Self::fold_recall_accesses`].
    async fn touch_after_recall(&self, _ids: &[String]) -> StoreResult<()> {
        Ok(())
    }

    /// v0.9.0 P0-1 (#1869) — FOLD maintenance verb: batch-apply the
    /// recall-access ladders from unfolded `recall_observations` ledger
    /// rows, marking them folded once applied: access_count bump capped
    /// at 1M, `last_accessed_at`, per-tier TTL floor-extend anchored on
    /// `observed_at`, and — when `AI_MEMORY_CONFIDENCE_DECAY=1` — the
    /// confidence-decay stamp. v1.0.0 Boids item 1 (5-agent vote
    /// 4d3ea1c5) removed the mid→long promotion, the promotion
    /// `updated_at` rewrite and the priority decade ladder: recall
    /// popularity no longer rewrites a row's tier, recency or priority
    /// (`memory_promote` is the sole tier-raising verb). Idempotent: a
    /// second fold over the same ledger is a no-op.
    ///
    /// Returns the number of distinct memories folded.
    ///
    /// Default is a no-op returning `Ok(0)` — third-party adapters
    /// that do not implement the fold freeze their access counts
    /// (documented deferral; the ledger pruner's age-capped safety
    /// valve keeps the table bounded either way).
    async fn fold_recall_accesses(&self) -> StoreResult<usize> {
        Ok(0)
    }

    // ==================================================================
    // v0.7.0 Wave-3 Continuation 2 — governance write paths
    // (Phase 11).
    //
    // These trait methods cover the simple, structural operations on
    // the governance surface — pending decision (approve/reject) +
    // namespace standard (set/clear/get). The full governance walk
    // (namespace inheritance chain, approver_type policy, consensus
    // tracking) remains where it lives: SQLite-backed daemons get the
    // full pipeline through `db::*` free functions; postgres-backed
    // daemons get the structural surface here. Operators who need the
    // full consensus + approver_type pipeline on postgres pin to the
    // `--store-url sqlite://` form for v0.7.0 — a follow-on track will
    // port the governance walk to the trait surface.
    // ==================================================================

    /// Decide a pending action (approve when `approve == true`, reject
    /// otherwise). Returns `true` when the row transitioned from
    /// `pending` to a decided state, `false` when no row matched or
    /// the row was already decided. Adapters MUST stamp `decided_by`
    /// and `decided_at`.
    ///
    /// Default returns `UnsupportedCapability`.
    async fn pending_decide(
        &self,
        _ctx: &CallerContext,
        _id: &str,
        _approve: bool,
        _decided_by: &str,
    ) -> StoreResult<bool> {
        Err(StoreError::UnsupportedCapability {
            capability: "GOVERNANCE_PENDING_DECIDE".to_string(),
        })
    }

    /// v1.0.0 #3448 — approver-gated REJECT (veto) of a pending action: the
    /// companion of [`MemoryStore::governance_approve_with_consensus`] and the
    /// SAL port of `db::reject_with_approver_type` (#3388).
    ///
    /// **Why this exists rather than another `pending_decide(.., false, ..)`
    /// call.** `pending_decide` is the raw structural transition — it asks no
    /// question about WHO is deciding. Every caller-originated reject surface
    /// (MCP, HTTP `POST /api/v1/pending/{id}/reject`, the K10
    /// `/approvals/decide` deny arm, the CLI) reached it directly, so any
    /// principal — including the REQUESTER, whom approve explicitly refuses —
    /// could veto any other tenant's queued action. This method applies the
    /// SAME eligibility approve applies
    /// ([`crate::approvals::approver_eligibility_step`]) before transitioning.
    /// `pending_decide` remains the correct primitive for the one path that is
    /// NOT caller-originated: federation replay of a decision a peer already
    /// gated (`handlers::federation_receive`, which carries its own #2532 peer
    /// authorization and #2720 decider binding).
    ///
    /// Adapters MUST refuse before any state change, and MUST stamp
    /// `decided_by` / `decided_at` on the allowed path exactly as
    /// [`MemoryStore::pending_decide`] does.
    ///
    /// Default returns `UnsupportedCapability`.
    async fn reject_with_approver_type(
        &self,
        _ctx: &CallerContext,
        _pending_id: &str,
        _approver_agent_id: &str,
    ) -> StoreResult<RejectOutcome> {
        Err(StoreError::UnsupportedCapability {
            capability: "GOVERNANCE_PENDING_REJECT".to_string(),
        })
    }

    /// Read a pending action by id. Returns `None` when no row matches.
    /// Default returns `UnsupportedCapability`.
    async fn get_pending(
        &self,
        _ctx: &CallerContext,
        _id: &str,
    ) -> StoreResult<Option<crate::models::PendingAction>> {
        Err(StoreError::UnsupportedCapability {
            capability: "GOVERNANCE_GET_PENDING".to_string(),
        })
    }

    /// v1.0.0 #3474 — QUEUE a `pending_actions` row directly, without going
    /// through the `enforce_governance_action` decision funnel.
    ///
    /// **Why this is a separate seam.** `enforce_governance_action` queues a
    /// row only as the `Pending` arm of a namespace-policy decision, and the
    /// row it writes is destined for `execute_pending_action`'s MEMORY
    /// dispatch (`store` / `delete` / `promote` / `reflect`). A surface whose
    /// approved action is NOT a memory mutation — the #3474 admin api-key
    /// enrolment is the first — needs to park an approval WITHOUT claiming its
    /// payload can be executed by that dispatch. Queueing its own row and
    /// applying it in its own handler keeps ONE applier per payload shape.
    ///
    /// `memory_id` is `None` for such a row, which is also what makes the
    /// generic executor's behaviour on it a benign no-op rather than a
    /// corrupting one.
    ///
    /// Default returns `UnsupportedCapability` so an adapter that has not
    /// wired the governance queue fails loudly rather than silently dropping
    /// an approval the caller believes is parked.
    async fn queue_pending_action(
        &self,
        _ctx: &CallerContext,
        _action: GovernedAction,
        _namespace: &str,
        _memory_id: Option<&str>,
        _requested_by: &str,
        _payload: &serde_json::Value,
    ) -> StoreResult<String> {
        Err(StoreError::UnsupportedCapability {
            capability: "GOVERNANCE_QUEUE_PENDING".to_string(),
        })
    }

    /// Set the namespace standard memory id, optionally with an
    /// explicit parent namespace for the inheritance chain. Adapters
    /// validate that `standard_id` references an existing memory.
    ///
    /// Default returns `UnsupportedCapability`.
    async fn set_namespace_standard(
        &self,
        _ctx: &CallerContext,
        _namespace: &str,
        _standard_id: &str,
        _parent: Option<&str>,
    ) -> StoreResult<()> {
        Err(StoreError::UnsupportedCapability {
            capability: "GOVERNANCE_SET_STANDARD".to_string(),
        })
    }

    /// #4356 — the nearest governing ancestor of `namespace` for the
    /// ancestor-owner bind gate (the HTTP funnel's pre-write probe; the
    /// adapters' own `set_namespace_standard` re-runs the gate in-transaction
    /// as the fail-closed floor). Default returns `UnsupportedCapability`
    /// (fail-closed: an adapter that cannot answer cannot admit the bind).
    async fn namespace_governing_ancestor(
        &self,
        _namespace: &str,
    ) -> StoreResult<crate::ns_standard_ancestor::GoverningAncestor> {
        Err(StoreError::UnsupportedCapability {
            capability: "GOVERNANCE_GOVERNING_ANCESTOR".to_string(),
        })
    }

    /// Clear the namespace standard. Returns `true` when a row was
    /// removed, `false` when no namespace_meta row matched. Default
    /// returns `UnsupportedCapability`.
    async fn clear_namespace_standard(
        &self,
        _ctx: &CallerContext,
        _namespace: &str,
    ) -> StoreResult<bool> {
        Err(StoreError::UnsupportedCapability {
            capability: "GOVERNANCE_CLEAR_STANDARD".to_string(),
        })
    }

    /// Read the namespace standard tuple `(standard_id, parent_namespace)`.
    /// Default returns `UnsupportedCapability`.
    async fn get_namespace_standard(
        &self,
        _ctx: &CallerContext,
        _namespace: &str,
    ) -> StoreResult<Option<(String, Option<String>)>> {
        Err(StoreError::UnsupportedCapability {
            capability: "GOVERNANCE_GET_STANDARD".to_string(),
        })
    }

    // ==================================================================
    // v0.7.0 Wave-3 Continuation 3 — lifecycle write paths
    // (Phase 13/14/16/17/18/19).
    //
    // These trait methods cover the remaining sqlite-only HTTP endpoints
    // so postgres-backed daemons can serve them without falling through
    // to the 501 envelope. Default implementations return
    // `UnsupportedCapability`; both adapters override.
    // ==================================================================

    /// Forget memories matching a (namespace, pattern, tier) filter.
    /// Returns the count deleted. When `archive` is true, matching rows
    /// are inserted into the archive table with `archive_reason='forget'`
    /// before deletion. At least one of namespace/pattern/tier must be
    /// non-None — adapters return `InvalidInput` otherwise.
    ///
    /// Default returns `UnsupportedCapability`.
    async fn forget(
        &self,
        _ctx: &CallerContext,
        _namespace: Option<&str>,
        _pattern: Option<&str>,
        _tier: Option<&Tier>,
        _archive: bool,
    ) -> StoreResult<usize> {
        Err(StoreError::UnsupportedCapability {
            capability: "FORGET".to_string(),
        })
    }

    /// #1849 (CWE-862) — DISTINCT namespaces of the FULL forget match set
    /// for `pattern`/`tier`, with NO LIMIT (the `namespace = None` admin path
    /// omits the namespace predicate). Backend-blind feed for the HTTP
    /// `forget_memories` cross-namespace governance gate: it must see EVERY
    /// touched namespace — including a governed one whose rows sort past the
    /// #1602 preview cap (the load-bearing 5-agent-vote objection, 4d3ea1c5),
    /// so the gate can never silently leak a delete-governed namespace.
    ///
    /// Default returns `UnsupportedCapability` so a stub adapter fails loudly
    /// rather than returning an empty set that would silently disable the gate.
    async fn forget_distinct_namespaces(
        &self,
        _pattern: Option<&str>,
        _tier: Option<&Tier>,
    ) -> StoreResult<Vec<String>> {
        Err(StoreError::UnsupportedCapability {
            capability: "FORGET_DISTINCT_NAMESPACES".to_string(),
        })
    }

    /// Consolidate a set of memory ids into a single new memory. Returns
    /// the new memory's id. Adapters MUST:
    /// 1. Verify all source ids exist (else `NotFound`).
    /// 2. Merge tags (de-duplicated, sorted) + metadata (skipping
    ///    `agent_id` to avoid forgery).
    /// 3. Take `max(priority)` across sources; `sum(access_count)`.
    /// 4. Stamp `consolidator_agent_id` as the new `metadata.agent_id`.
    /// 5. Preserve original authors in `metadata.consolidated_from_agents`.
    /// 6. Record source ids in `metadata.derived_from`.
    /// 7. Delete the source rows.
    ///
    /// #2121 — covenant clause 1: adapters MUST key the substrate
    /// `metadata.why_trace` stamp on `ctx.bypass_visibility` (authenticated
    /// internal origin — the curator `ConsolidationPass` runs `for_admin`),
    /// never stamp unconditionally: `memory_consolidate` is tenant-callable
    /// and the summary is verbatim caller content. A tenant consolidate
    /// whose merged metadata carries no why_trace is REFUSED under
    /// `AI_MEMORY_REQUIRE_WHY_TRACE=1`.
    ///
    /// Default returns `UnsupportedCapability`.
    async fn consolidate(
        &self,
        _ctx: &CallerContext,
        _ids: &[String],
        _title: &str,
        _summary: &str,
        _namespace: &str,
        _tier: &Tier,
        _source: &str,
        _consolidator_agent_id: &str,
    ) -> StoreResult<String> {
        Err(StoreError::UnsupportedCapability {
            capability: crate::revisions::RecordKind::Consolidate
                .as_str()
                .to_string(),
        })
    }

    /// Consolidate with source versions aligned one-for-one with `ids`.
    /// Adapters compare them inside the write transaction before any mutation;
    /// PostgreSQL locks all sources in stable id order until commit.
    /// `None` retains the ordinary consolidation contract.
    async fn consolidate_with_expected_versions(
        &self,
        ctx: &CallerContext,
        ids: &[String],
        title: &str,
        summary: &str,
        namespace: &str,
        tier: &Tier,
        source: &str,
        consolidator_agent_id: &str,
        expected_versions: Option<&[i64]>,
    ) -> StoreResult<String> {
        if expected_versions.is_some() {
            return Err(StoreError::UnsupportedCapability {
                capability: "version-checked consolidation".to_string(),
            });
        }
        self.consolidate(
            ctx,
            ids,
            title,
            summary,
            namespace,
            tier,
            source,
            consolidator_agent_id,
        )
        .await
    }

    /// #2860 (federation data-integrity, 5-agent vote `4d3ea1c5`) — replace a
    /// single row's `metadata` JSON in place. Used ONLY by the federated
    /// consolidate finalize on the postgres branch (the sqlite branch calls the
    /// `db::set_row_metadata` free function directly on its open connection) to
    /// stamp the substrate `write_signature` + `attest_level=agent_attested` +
    /// `consolidator_tenant`/`summary_source` provenance onto a freshly-minted
    /// consolidated row so the STORED origin row byte-matches the broadcast copy.
    /// Deliberately does NOT touch `updated_at`/`version` — see the sqlite
    /// twin's doc. Default returns `UnsupportedCapability`.
    /// #10410 (Option B, R-1..R-5) — explicit operator/admin verb to raise a
    /// lowered link's `attest_level` atomically with a `link.attest_raised`
    /// signed-event row. Default returns `UnsupportedCapability`.
    async fn raise_link_attestation(
        &self,
        _ctx: &CallerContext,
        _req: &crate::storage::RaiseLinkAttestRequest,
    ) -> StoreResult<crate::storage::RaiseLinkAttestOutcome> {
        Err(StoreError::UnsupportedCapability {
            capability: "LINK_RAISE_ATTEST".to_string(),
        })
    }

    async fn set_row_metadata(
        &self,
        _ctx: &CallerContext,
        _id: &str,
        _metadata_json: &str,
    ) -> StoreResult<()> {
        Err(StoreError::UnsupportedCapability {
            capability: "SET_ROW_METADATA".to_string(),
        })
    }

    /// Recursive-learning primitive (#655 Task 4/8): mint a reflection
    /// memory over `input.source_ids`, computing
    /// `reflection_depth = max(source depths) + 1`, refusing with
    /// `ReflectionDepthExceeded` when the proposed depth exceeds the
    /// namespace `effective_max_reflection_depth` (and appending the
    /// `reflection.depth_exceeded` row to the tamper-evident
    /// `signed_events` chain), then persisting the new memory plus one
    /// `reflects_on` edge per source in a single atomic transaction.
    /// When `signing_key` is `Some`, each `reflects_on` edge is signed
    /// (Ed25519) so it lands `attest_level='self_signed'` (#815).
    ///
    /// Mirrors the sqlite `storage::reflect_with_hooks` contract.
    /// Returns the rich [`crate::storage::reflect::ReflectError`] (not
    /// `StoreError`) so callers can render the stable
    /// `REFLECTION_DEPTH_EXCEEDED` / `CALLER_DEPTH_MISMATCH` /
    /// `REFLECTION_HOOK_VETO` wire slugs uniformly across backends via
    /// `crate::mcp::map_reflect_error_to_wire_string`.
    ///
    /// Default returns a backend-unsupported `ReflectError::Database`
    /// (only `SqliteStore` + `PostgresStore` override this in
    /// production).
    async fn reflect(
        &self,
        _ctx: &CallerContext,
        _input: &crate::storage::reflect::ReflectInput,
        _signing_key: Option<&crate::identity::keypair::AgentKeypair>,
    ) -> Result<crate::storage::reflect::ReflectOutcome, crate::storage::reflect::ReflectError>
    {
        Err(crate::storage::reflect::ReflectError::Database(
            "reflect is not supported on this storage backend".to_string(),
        ))
    }

    /// Recursive-learning provenance (L2-2): walk a reflection memory's
    /// origin metadata, returning the `ReflectionOrigin` record
    /// (peer-origin, signing agent, original depth, local cap at
    /// arrival, is-reflection flag) or `None` when the id is unknown.
    /// Read-only. Default returns `UnsupportedCapability`.
    async fn get_reflection_origin(
        &self,
        _id: &str,
    ) -> StoreResult<Option<crate::federation::reflection_bookkeeping::ReflectionOrigin>> {
        Err(StoreError::UnsupportedCapability {
            capability: "REFLECTION_ORIGIN".to_string(),
        })
    }

    /// Recall-consumption ledger read (Provenance Gap 3): list
    /// `recall_observations` rows filtered by recall id / consumed flag
    /// / time window, capped at `limit`. Read-only. Default returns
    /// `UnsupportedCapability`.
    async fn list_recall_observations(
        &self,
        _scope: crate::observations::ObservationScope<'_>,
        _recall_id: Option<&str>,
        _consumed: Option<bool>,
        _since: Option<&str>,
        _until: Option<&str>,
        _limit: usize,
    ) -> StoreResult<Vec<crate::observations::Observation>> {
        Err(StoreError::UnsupportedCapability {
            capability: "RECALL_OBSERVATIONS".to_string(),
        })
    }

    /// #1705 (v0.8.0) — recall-observation ledger WRITE, promoted to the
    /// SAL so postgres-backed daemons populate the ledger (pre-#1705 the
    /// write side was sqlite-only free-fns, so a postgres daemon never
    /// recorded recalls). `candidates` = `(memory_id, retriever, rank,
    /// score)`. Returns rows inserted. Default `Ok(0)` so a non-ledger /
    /// in-memory adapter round-trips cleanly.
    /// `agent_id` + `namespace` (v58) stamp the recalling identity so the
    /// consume flip can reject cross-agent `recall_id` replay.
    async fn record_recall_observation(
        &self,
        _recall_id: &str,
        _candidates: &[(String, String, i64, f64)],
        _agent_id: Option<&str>,
        _namespace: Option<&str>,
    ) -> StoreResult<usize> {
        Ok(0)
    }

    /// #1705 — flip the `consumed` flag for every cited memory under a
    /// recall id (the downstream-usage signal). Idempotent (only flips
    /// rows still `consumed = 0`). `consuming_agent` enforces the
    /// cross-agent replay guard: a row only flips when its stored
    /// `agent_id` is NULL or equals `consuming_agent`. Returns rows
    /// flipped. Default `Ok(0)`.
    async fn mark_recall_consumed(
        &self,
        _recall_id: &str,
        _cited_memory_ids: &[String],
        _consumed_by: &str,
        _consuming_agent: Option<&str>,
    ) -> StoreResult<usize> {
        Ok(0)
    }

    /// #1705 — TTL prune of the `recall_observations` ledger (postgres
    /// twin of `crate::observations::gc::prune`). Deletes rows older than
    /// `ttl_days`. Returns rows pruned. Default `Ok(0)`.
    async fn recall_observation_gc(&self, _ttl_days: i64) -> StoreResult<usize> {
        Ok(0)
    }

    /// #1709 Pillar 1 — create a coordination action (the v59 `actions`
    /// table). Returns the action id. Default `UnsupportedCapability` so a
    /// non-coordination adapter signals the gap rather than silently no-op.
    async fn action_create(
        &self,
        _ctx: &CallerContext,
        _action: &crate::models::Action,
    ) -> StoreResult<String> {
        Err(StoreError::UnsupportedCapability {
            capability: "ACTIONS".to_string(),
        })
    }

    /// #1709 Pillar 1 — fetch a coordination action by id. `Ok(None)` when
    /// the action does not exist. Default `UnsupportedCapability`.
    async fn action_get(
        &self,
        _ctx: &CallerContext,
        _id: &str,
    ) -> StoreResult<Option<crate::models::Action>> {
        Err(StoreError::UnsupportedCapability {
            capability: "ACTIONS".to_string(),
        })
    }

    /// #1709 Pillar 1 — transition an action's state, enforcing the
    /// coordination state machine ([`crate::models::ActionState::can_transition_to`]).
    /// Sets `claimed_by` to the supplied value and bumps `updated_at` to
    /// `now` (epoch seconds). Returns the updated action. `NotFound` when the
    /// action does not exist; `InvalidInput` on an illegal transition edge.
    /// Default `UnsupportedCapability`.
    async fn action_transition(
        &self,
        _ctx: &CallerContext,
        _id: &str,
        _to: crate::models::ActionState,
        _claimed_by: Option<&str>,
        _now: i64,
    ) -> StoreResult<crate::models::Action> {
        Err(StoreError::UnsupportedCapability {
            capability: "ACTIONS".to_string(),
        })
    }

    /// #1718 Pillar-1 federation — **compare-and-swap** transition: apply
    /// `from → to` only when the action is still in `from`, atomically (the
    /// state guard is in the write predicate, not a separate read). The
    /// federation receive path uses this — not [`MemoryStore::action_transition`] —
    /// because the action state machine is non-monotonic (`Claimed → Pending`
    /// release is legal), so the target state alone is not a safe idempotency
    /// key for a replayed/out-of-order remote transition; the *expected source*
    /// state is the guard (#1718 H1). A CAS miss is a non-error
    /// [`crate::actions::CasOutcome::StateMismatch`] (safe no-op), not a failure.
    /// Default `UnsupportedCapability`.
    async fn action_transition_cas(
        &self,
        _ctx: &CallerContext,
        _id: &str,
        _from: crate::models::ActionState,
        _to: crate::models::ActionState,
        _claimed_by: Option<&str>,
        _now: i64,
    ) -> StoreResult<crate::actions::CasOutcome> {
        Err(StoreError::UnsupportedCapability {
            capability: "ACTIONS".to_string(),
        })
    }

    /// #4024 — the federation receive path's CAS: apply `t` and durably
    /// record its operation identity `(action_id, nonce)` in ONE transaction,
    /// so the identity is recorded **iff** the transition applied. An identity
    /// already recorded with the SAME op digest is
    /// [`crate::actions::RemoteCasOutcome::AlreadyApplied`] (the #1805 replay
    /// refusal, durable and exact); a DIFFERENT digest under the same identity
    /// is [`crate::actions::RemoteCasOutcome::IdentityConflict`] (F1, never a
    /// noop). Callers pass this ONLY for a signature-VERIFIED op (F2); a CAS miss, illegal edge
    /// or not-found writes nothing (the op stays applicable on a retry); a
    /// substrate error rolls both back.
    ///
    /// Default `UnsupportedCapability` — FAIL CLOSED: an adapter that cannot
    /// make the identity atomic with the CAS must not apply remote transitions
    /// at all, never fall back to a non-atomic record.
    async fn action_transition_cas_once(
        &self,
        _ctx: &CallerContext,
        _t: &crate::actions::RemoteTransition<'_>,
    ) -> StoreResult<crate::actions::RemoteCasOutcome> {
        Err(StoreError::UnsupportedCapability {
            capability: "ACTIONS".to_string(),
        })
    }

    /// #1709 Pillar 1 — list actions, optionally filtered by `namespace`
    /// and/or `state`, newest-`updated_at` first, capped at `limit`. Default
    /// `UnsupportedCapability`.
    async fn action_list(
        &self,
        _ctx: &CallerContext,
        _namespace: Option<&str>,
        _state: Option<crate::models::ActionState>,
        _limit: usize,
    ) -> StoreResult<Vec<crate::models::Action>> {
        Err(StoreError::UnsupportedCapability {
            capability: "ACTIONS".to_string(),
        })
    }

    /// #1709 Pillar 1 — add a typed dependency-DAG edge between two actions.
    /// Idempotent: the `(from, to, edge_type)` primary key dedups a repeated
    /// declaration. Default `UnsupportedCapability`.
    async fn action_add_edge(
        &self,
        _ctx: &CallerContext,
        _from_action: &str,
        _to_action: &str,
        _edge_type: crate::models::EdgeType,
        _now: i64,
    ) -> StoreResult<()> {
        Err(StoreError::UnsupportedCapability {
            capability: "ACTIONS".to_string(),
        })
    }

    /// #1709 Pillar 1 — every edge touching `action_id` (inbound + outbound
    /// union), for the per-node DAG view. Default `UnsupportedCapability`.
    async fn action_edges_for(
        &self,
        _ctx: &CallerContext,
        _action_id: &str,
    ) -> StoreResult<Vec<crate::models::ActionEdge>> {
        Err(StoreError::UnsupportedCapability {
            capability: "ACTIONS".to_string(),
        })
    }

    /// #1709 §11.4 Pillar-1 FRONTIER — the ranked UNBLOCKED frontier: every
    /// pending action in `namespace` whose `requires` / `gated_by`
    /// prerequisites are all `done` and that no still-active `blocks` edge
    /// holds, ordered `priority DESC, created_at ASC` and capped at `limit`.
    /// Default `UnsupportedCapability`.
    async fn action_frontier(
        &self,
        _ctx: &CallerContext,
        _namespace: &str,
        _limit: usize,
    ) -> StoreResult<Vec<crate::models::Action>> {
        Err(StoreError::UnsupportedCapability {
            capability: "ACTIONS".to_string(),
        })
    }

    /// #1709 §11.4 Pillar-1 FRONTIER — the single highest-ranked UNBLOCKED
    /// action a caller should pick up next (the top of the frontier query).
    /// When `agent_id` is `Some`, the candidate set is narrowed to actions
    /// with no owner OR owned by the caller. `Ok(None)` when the frontier is
    /// empty. Default `UnsupportedCapability`.
    async fn action_next(
        &self,
        _ctx: &CallerContext,
        _namespace: &str,
        _agent_id: Option<&str>,
    ) -> StoreResult<Option<crate::models::Action>> {
        Err(StoreError::UnsupportedCapability {
            capability: "ACTIONS".to_string(),
        })
    }

    /// #1709 Pillar 1 — acquire a lease on an action. `Conflict` when a
    /// non-expired lease is held by a DIFFERENT holder; an expired lease (or
    /// the caller's own) is reclaimed. Sets `acquired_at` + `heartbeat_at` to
    /// `now`; `expires_at` is the caller-computed deadline. Default
    /// `UnsupportedCapability`.
    ///
    /// # Reachability at v1.0.0 (#2513) — MCP-stdio/sqlite-local, no HTTP surface
    ///
    /// This method and its siblings [`lease_renew`](Self::lease_renew) /
    /// [`lease_release`](Self::lease_release) / [`lease_get`](Self::lease_get) are
    /// a NODE-LOCAL, single-holder coordination primitive. At v1.0.0 the lease
    /// acquire/renew/release/get operations are surfaced on exactly ONE
    /// production path: the MCP stdio handlers
    /// ([`crate::mcp::tools::action::handle_lease_acquire`] et al.), which hold a
    /// bare `rusqlite::Connection` and call the `crate::actions::lease_*`
    /// free-functions directly — MCP stdio is structurally sqlite-only (#1675).
    /// There is deliberately NO HTTP lease route (unlike the FEDERATED
    /// coordination primitives — action-transition / signals / checkpoints —
    /// which got HTTP send surfaces under #1718/#2391 precisely because they
    /// fan out W-of-N; a single-holder lease does NOT federate — fanning an
    /// acquire to peers would split-brain the mutex).
    ///
    /// The consequence, and the whole of #2513: on a POSTGRES-backed daemon
    /// these four `PostgresStore` methods have **no production caller** — they
    /// are correct + live-PG-tested (#2310) forward-scaffolding, dormant until a
    /// pg-reachable lease wire surface is added. When one IS added, it MUST
    /// dispatch through THIS trait (`app.store.lease_acquire(...)`), never a
    /// direct `crate::actions::*` call, so BOTH backends are served — the exact
    /// SAL-routing discipline the L4/L2
    /// [`capture_turn_idempotent`](Self::capture_turn_idempotent) /
    /// [`recover_turn_idempotent`](Self::recover_turn_idempotent) methods
    /// already document. Contrast [`lease_sweep_expired`](Self::lease_sweep_expired),
    /// the one lease method that DOES have a pg production caller (the pg
    /// maintenance loop in `daemon_runtime`); it reclaims expired rows, so the
    /// pg `leases` table is maintained even while it is never written.
    async fn lease_acquire(
        &self,
        _ctx: &CallerContext,
        _action_id: &str,
        _holder: &str,
        _now: i64,
        _expires_at: i64,
    ) -> StoreResult<crate::models::Lease> {
        Err(StoreError::UnsupportedCapability {
            capability: "LEASES".to_string(),
        })
    }

    /// #1709 Pillar 1 — renew a lease the caller holds (extend `expires_at`,
    /// bump `heartbeat_at` to `now`). `NotFound` when no lease held by
    /// `holder` exists. Default `UnsupportedCapability`. See
    /// [`lease_acquire`](Self::lease_acquire) for the #2513 reachability note
    /// (MCP-stdio/sqlite-local; dormant on pg until an HTTP surface routes here).
    async fn lease_renew(
        &self,
        _ctx: &CallerContext,
        _action_id: &str,
        _holder: &str,
        _now: i64,
        _expires_at: i64,
    ) -> StoreResult<crate::models::Lease> {
        Err(StoreError::UnsupportedCapability {
            capability: "LEASES".to_string(),
        })
    }

    /// #1709 Pillar 1 — release a lease held by `holder`. Returns `true` when
    /// a row was removed. Default `UnsupportedCapability`. See
    /// [`lease_acquire`](Self::lease_acquire) for the #2513 reachability note
    /// (MCP-stdio/sqlite-local; dormant on pg until an HTTP surface routes here).
    async fn lease_release(
        &self,
        _ctx: &CallerContext,
        _action_id: &str,
        _holder: &str,
    ) -> StoreResult<bool> {
        Err(StoreError::UnsupportedCapability {
            capability: "LEASES".to_string(),
        })
    }

    /// #1709 Pillar 1 — the current lease on an action, if any. Default
    /// `UnsupportedCapability`. See [`lease_acquire`](Self::lease_acquire) for
    /// the #2513 reachability note (MCP-stdio/sqlite-local; dormant on pg until
    /// an HTTP surface routes here).
    async fn lease_get(
        &self,
        _ctx: &CallerContext,
        _action_id: &str,
    ) -> StoreResult<Option<crate::models::Lease>> {
        Err(StoreError::UnsupportedCapability {
            capability: "LEASES".to_string(),
        })
    }

    /// #1709 Pillar 1 — reclaim (delete) every lease whose `expires_at <= now`,
    /// releasing the action for a fresh holder. Returns the count reclaimed.
    /// Driven by the [`crate::background::lease_sweep`] background loop. Default
    /// `UnsupportedCapability`.
    async fn lease_sweep_expired(&self, now: i64) -> StoreResult<usize> {
        let _ = now;
        Err(StoreError::UnsupportedCapability {
            capability: "LEASES".to_string(),
        })
    }

    /// FBL-22 (v1.0.0) — sweep timed-out governance `pending_actions`: flip
    /// every `status='pending'` row whose age exceeds
    /// `COALESCE(default_timeout_seconds, default_secs)` to `status='expired'`
    /// (stamping `expired_at`), returning the `(id, namespace)` pairs marked so
    /// the caller can fan out a `pending_action_expired` lifecycle event per
    /// expired row. A non-positive `default_secs` disables the sweep entirely
    /// (operator escape hatch — parity with the sqlite guard) and returns an
    /// empty vec. The `status='pending'` predicate is re-checked under the
    /// transition so a concurrent `decide_pending_action` wins.
    ///
    /// This is the SAL twin of the sqlite-only rusqlite free fn
    /// [`crate::db::sweep_pending_action_timeouts`]: the postgres maintenance
    /// loop drives it against the pg corpus (the sqlite
    /// `spawn_pending_timeout_sweep_loop` binds the LOCAL sqlite `Db` mutex, so
    /// pre-FBL-22 a postgres daemon never expired its `pending_actions`). The
    /// `SqliteStore` impl delegates to that free fn; the `PostgresStore` impl is
    /// an `UPDATE ... RETURNING`. Default `UnsupportedCapability` so an
    /// in-memory / test adapter round-trips cleanly.
    async fn sweep_pending_action_timeouts(
        &self,
        _default_secs: i64,
    ) -> StoreResult<Vec<(String, String)>> {
        Err(StoreError::UnsupportedCapability {
            capability: "GOVERNANCE_PENDING_TIMEOUT".to_string(),
        })
    }

    /// #1709 Pillar 1 — send a signal, optionally Ed25519-signed (the v60
    /// `signals` table). Returns the resolved attestation level — mirrors the
    /// [`MemoryStore::link_signed`] contract: when `keypair` is `Some(kp)` AND
    /// `kp.can_sign()`, the signal's immutable content is CBOR-canonicalised
    /// and signed, the 64-byte signature + 32-byte public key are persisted,
    /// and `"self_signed"` is returned. Otherwise the signal lands verbatim
    /// (`signature` / `sender_pubkey` as supplied — empty for an unsigned
    /// send) and `"unsigned"` is returned.
    ///
    /// # Invariant (#4026)
    ///
    /// An `Err` means no row was stored, modulo the PostgreSQL ambiguous-commit
    /// residual documented on [`apply_remote_signal`](MemoryStore::apply_remote_signal)
    /// (a dropped acknowledgement can return `Err` with the row stored; the refund
    /// then under-charges by one signal). Its callers refund their quota
    /// pre-charge on `Err`. A future insert-if-absent
    /// override must report `rows_affected == 0` as
    /// [`RemoteSignalApply::AlreadyPresent`] (see that type), never as stored.
    ///
    /// Default `UnsupportedCapability`.
    async fn signal_send(
        &self,
        _ctx: &CallerContext,
        _signal: &crate::models::Signal,
        _keypair: Option<&crate::identity::keypair::AgentKeypair>,
    ) -> StoreResult<&'static str> {
        Err(StoreError::UnsupportedCapability {
            capability: "SIGNALS".to_string(),
        })
    }

    /// #1709 Pillar 1 — fetch a signal by id. `Ok(None)` when the signal does
    /// not exist. Default `UnsupportedCapability`.
    async fn signal_get(
        &self,
        _ctx: &CallerContext,
        _id: &str,
    ) -> StoreResult<Option<crate::models::Signal>> {
        Err(StoreError::UnsupportedCapability {
            capability: "SIGNALS".to_string(),
        })
    }

    /// #1709 Pillar 1 — a namespace inbox, newest-first, capped at `limit`.
    /// When `to_agent` is `Some`, returns both direct messages and broadcasts
    /// (`to_agent IS NULL`); when `None`, returns every signal in the
    /// namespace. Default `UnsupportedCapability`.
    async fn signal_inbox(
        &self,
        _ctx: &CallerContext,
        _namespace: &str,
        _to_agent: Option<&str>,
        _limit: usize,
    ) -> StoreResult<Vec<crate::models::Signal>> {
        Err(StoreError::UnsupportedCapability {
            capability: "SIGNALS".to_string(),
        })
    }

    /// #1709 Pillar 1 — every signal sharing `correlation_id`, oldest-first
    /// (thread order). Default `UnsupportedCapability`.
    async fn signal_thread(
        &self,
        _ctx: &CallerContext,
        _correlation_id: &str,
    ) -> StoreResult<Vec<crate::models::Signal>> {
        Err(StoreError::UnsupportedCapability {
            capability: "SIGNALS".to_string(),
        })
    }

    /// #1709 Pillar 1 — stamp `acknowledged_at` on a signal once. Returns
    /// `true` when this call set the timestamp, `false` when it was already
    /// acknowledged (or no row matched). Default `UnsupportedCapability`.
    async fn signal_ack(&self, _ctx: &CallerContext, _id: &str, _now: i64) -> StoreResult<bool> {
        Err(StoreError::UnsupportedCapability {
            capability: "SIGNALS".to_string(),
        })
    }

    /// #1709 Pillar 1 — create a checkpoint (the v61 `checkpoints` table,
    /// conditional coordination gates whose resolution is Ed25519-attested).
    /// The `signature` / `resolver_pubkey` byte vectors on `cp` are persisted
    /// verbatim — empty for an unattested (pre-resolution) checkpoint. Returns
    /// the checkpoint id. Default `UnsupportedCapability`.
    async fn checkpoint_create(
        &self,
        _ctx: &CallerContext,
        _cp: &crate::models::Checkpoint,
    ) -> StoreResult<String> {
        Err(StoreError::UnsupportedCapability {
            capability: CAP_CHECKPOINTS.to_string(),
        })
    }

    /// #1709 Pillar 1 — fetch a checkpoint by id. `Ok(None)` when the
    /// checkpoint does not exist. Default `UnsupportedCapability`.
    async fn checkpoint_get(
        &self,
        _ctx: &CallerContext,
        _id: &str,
    ) -> StoreResult<Option<crate::models::Checkpoint>> {
        Err(StoreError::UnsupportedCapability {
            capability: CAP_CHECKPOINTS.to_string(),
        })
    }

    /// #1709 Pillar 1 — list a namespace's checkpoints, newest-first, capped
    /// at `limit`. When `state` is `Some`, narrows to that lifecycle state;
    /// when `None`, returns every checkpoint in the namespace. Default
    /// `UnsupportedCapability`.
    async fn checkpoint_list(
        &self,
        _ctx: &CallerContext,
        _namespace: &str,
        _state: Option<crate::models::CheckpointState>,
        _limit: usize,
    ) -> StoreResult<Vec<crate::models::Checkpoint>> {
        Err(StoreError::UnsupportedCapability {
            capability: CAP_CHECKPOINTS.to_string(),
        })
    }

    /// #1709 Pillar 1 — resolve a checkpoint: set state + `resolved_by` +
    /// `resolution` + `resolution_note` + `resolved_at`.
    ///
    /// #2995 — FIRST-RESOLUTION-WINS: the write fires ONLY while the checkpoint
    /// is still `pending`, so an already-resolved separation-of-duties freeze
    /// anchor can never be silently overwritten. Returns
    /// [`crate::checkpoints::ResolveOutcome`]: `Resolved` (this call won the
    /// pending→resolved transition), `NotFound` (no such id), or `Conflict`
    /// (already resolved locally — the prior verdict + attestation is kept and
    /// this resolve refused).
    ///
    /// When `keypair` is `Some(kp)` AND `kp.can_sign()`, the resolved row's
    /// canonical RESOLUTION (the separation-of-duties attestation) is
    /// Ed25519-signed and the 64-byte signature + 32-byte resolver public key
    /// are persisted into the `signature` / `resolver_pubkey` columns in the
    /// same write — mirroring the [`MemoryStore::signal_send`] signed path. A
    /// `None` (or public-only) keypair leaves the attestation columns empty
    /// (unattested), so [`crate::checkpoints::verify`] returns `false` for that
    /// row. Default `UnsupportedCapability`.
    async fn checkpoint_resolve(
        &self,
        _ctx: &CallerContext,
        _id: &str,
        _state: crate::models::CheckpointState,
        _resolved_by: &str,
        _resolution: Option<&str>,
        _resolution_note: Option<&str>,
        _resolved_at: i64,
        _keypair: Option<&crate::identity::keypair::AgentKeypair>,
    ) -> StoreResult<crate::checkpoints::ResolveOutcome> {
        Err(StoreError::UnsupportedCapability {
            capability: CAP_CHECKPOINTS.to_string(),
        })
    }

    /// #1709 Pillar 1 — query a namespace's checkpoints narrowed by an
    /// optional `condition_type` AND an optional `state`, newest-first, capped
    /// at `limit`. Default `UnsupportedCapability`.
    async fn checkpoint_query(
        &self,
        _ctx: &CallerContext,
        _namespace: &str,
        _condition_type: Option<crate::models::ConditionType>,
        _state: Option<crate::models::CheckpointState>,
        _limit: usize,
    ) -> StoreResult<Vec<crate::models::Checkpoint>> {
        Err(StoreError::UnsupportedCapability {
            capability: CAP_CHECKPOINTS.to_string(),
        })
    }

    /// #1709 Pillar 1 — create a routine (the v62 `routines` table,
    /// parameterised action+edge templates that can be frozen into an
    /// immutable, regulatory-hold form). The `signature` / `signer_pubkey`
    /// byte vectors on `r` are persisted verbatim — empty for an unfrozen
    /// (Draft) routine. Returns the routine id. Default `UnsupportedCapability`.
    async fn routine_create(
        &self,
        _ctx: &CallerContext,
        _r: &crate::models::Routine,
    ) -> StoreResult<String> {
        Err(StoreError::UnsupportedCapability {
            capability: "ROUTINES".to_string(),
        })
    }

    /// #1709 Pillar 1 — fetch a routine by id. `Ok(None)` when the routine
    /// does not exist. Default `UnsupportedCapability`.
    async fn routine_get(
        &self,
        _ctx: &CallerContext,
        _id: &str,
    ) -> StoreResult<Option<crate::models::Routine>> {
        Err(StoreError::UnsupportedCapability {
            capability: "ROUTINES".to_string(),
        })
    }

    /// #1709 Pillar 1 — list a namespace's routines, newest-first, capped at
    /// `limit`. When `state` is `Some`, narrows to that lifecycle state; when
    /// `None`, returns every routine in the namespace. Default
    /// `UnsupportedCapability`.
    async fn routine_list(
        &self,
        _ctx: &CallerContext,
        _namespace: &str,
        _state: Option<crate::models::RoutineState>,
        _limit: usize,
    ) -> StoreResult<Vec<crate::models::Routine>> {
        Err(StoreError::UnsupportedCapability {
            capability: "ROUTINES".to_string(),
        })
    }

    /// #1709 Pillar 1 — freeze a routine (Draft → Frozen, sets `frozen_at`).
    /// Idempotent on an already-frozen routine (the `frozen_at` is left
    /// as-is). Returns the routine, or `None` when the id does not exist.
    ///
    /// When `keypair` is `Some(kp)` AND `kp.can_sign()`, the frozen routine's
    /// Ed25519 FREEZE-ATTESTATION (over the immutable frozen template) is signed
    /// and the `signature` + `signer_pubkey` columns are persisted. A `None`
    /// (or public-only) keypair leaves the attestation columns empty
    /// (unattested), so [`crate::routines::verify`] returns `false` for that
    /// row. Default `UnsupportedCapability`.
    async fn routine_freeze(
        &self,
        _ctx: &CallerContext,
        _id: &str,
        _frozen_at: i64,
        _keypair: Option<&crate::identity::keypair::AgentKeypair>,
    ) -> StoreResult<Option<crate::models::Routine>> {
        Err(StoreError::UnsupportedCapability {
            capability: "ROUTINES".to_string(),
        })
    }

    /// Atomically materialise a frozen routine into guarded, quota-charged actions
    /// and edges. Failure leaves no partial DAG or storage charge.
    async fn routine_materialize(
        &self,
        _ctx: &CallerContext,
        _routine_id: &str,
        _arguments: &serde_json::Value,
    ) -> StoreResult<Vec<String>> {
        Err(StoreError::UnsupportedCapability {
            capability: "ROUTINES".to_string(),
        })
    }

    /// #1709 Pillar 1 — create a routine run (the v62 `routine_runs` table,
    /// one materialisation of a routine under a concrete argument binding).
    /// Returns the run id. Default `UnsupportedCapability`.
    async fn routine_run_create(
        &self,
        _ctx: &CallerContext,
        _run: &crate::models::RoutineRun,
    ) -> StoreResult<String> {
        Err(StoreError::UnsupportedCapability {
            capability: "ROUTINES".to_string(),
        })
    }

    /// #1709 Pillar 1 — fetch a routine run by id. `Ok(None)` when the run
    /// does not exist. Default `UnsupportedCapability`.
    async fn routine_run_get(
        &self,
        _ctx: &CallerContext,
        _id: &str,
    ) -> StoreResult<Option<crate::models::RoutineRun>> {
        Err(StoreError::UnsupportedCapability {
            capability: "ROUTINES".to_string(),
        })
    }

    /// #1709 Pillar 1 — list a routine's runs, newest-first (by `started_at`),
    /// capped at `limit`. Default `UnsupportedCapability`.
    async fn routine_runs_for(
        &self,
        _ctx: &CallerContext,
        _routine_id: &str,
        _limit: usize,
    ) -> StoreResult<Vec<crate::models::RoutineRun>> {
        Err(StoreError::UnsupportedCapability {
            capability: "ROUTINES".to_string(),
        })
    }

    /// #1709 Pillar 1 — advance a run's lifecycle: set `state` plus, when
    /// `Some`, `finished_at` / `created_action_ids` / `error` (a `None`
    /// argument leaves that column untouched). Returns the updated run, or
    /// `None` when the id does not exist. Default `UnsupportedCapability`.
    async fn routine_run_set_state(
        &self,
        _ctx: &CallerContext,
        _run_id: &str,
        _state: crate::models::RoutineRunState,
        _finished_at: Option<i64>,
        _created_action_ids: Option<&serde_json::Value>,
        _error: Option<&str>,
    ) -> StoreResult<Option<crate::models::RoutineRun>> {
        Err(StoreError::UnsupportedCapability {
            capability: "ROUTINES".to_string(),
        })
    }

    /// Run a GC cycle: delete (or archive-then-delete) all memories
    /// whose `expires_at` is in the past. Returns the count deleted.
    ///
    /// Default returns `UnsupportedCapability`.
    async fn run_gc(&self, _archive: bool) -> StoreResult<usize> {
        Err(StoreError::UnsupportedCapability {
            capability: "GC".to_string(),
        })
    }

    /// v0.8.0 Pillar-2.5 (#1709) — corpus byte-cap eviction (size-GC).
    ///
    /// When `namespace`'s LIVE corpus byte size
    /// (`SUM(length(title)+length(content)+length(metadata))` over its
    /// non-archived rows) exceeds `max_corpus_bytes`, evict the
    /// lowest-value memories — least-durable tier first, then lowest
    /// priority / access_count / last_accessed_at — one at a time until
    /// the corpus is at/under the cap. When `archive` is true each victim
    /// is archived-before-delete (restorable); otherwise it is hard
    /// deleted. Returns the count evicted. A non-positive cap is a no-op
    /// (`Ok(0)`). Deterministic + LLM-free (pure SQL ranking).
    ///
    /// Default returns `UnsupportedCapability`.
    async fn size_gc(
        &self,
        _namespace: &str,
        _max_corpus_bytes: i64,
        _archive: bool,
    ) -> StoreResult<usize> {
        Err(StoreError::UnsupportedCapability {
            capability: "SIZE_GC".to_string(),
        })
    }

    /// Restore an archived memory back to the live `memories` table.
    /// Returns true iff a row was restored. Adapters MUST:
    /// 1. Return Ok(false) when no archive row matches.
    /// 2. Reject (Conflict) when the id already exists in active memories.
    /// 3. Restore with `original_tier` / `original_expires_at` / embedding.
    /// 4. Delete the archive row.
    ///
    /// Default returns `UnsupportedCapability`.
    async fn archive_restore(&self, _ctx: &CallerContext, _id: &str) -> StoreResult<bool> {
        Err(StoreError::UnsupportedCapability {
            capability: "ARCHIVE_RESTORE".to_string(),
        })
    }

    /// Purge archived rows archived strictly more than `older_than`
    /// days ago, within the caller's ownership scope (see below).
    /// Returns the count purged.
    ///
    /// # A bound is a type, not an `Option` (#9945, GA standard 1)
    ///
    /// This method took `Option<i64>` and ran `None` as "purge every
    /// row", so the `PostgreSQL` maintenance loop with an unset
    /// `archive_max_days` deleted the whole archive on every tick.
    /// [`RetentionDays`](crate::validate::RetentionDays) holds only a
    /// day count in `1..=36500`; purging every row is the separate,
    /// named [`MemoryStore::archive_purge_all`].
    ///
    /// # Caller-vs-row-owner gate (#936, 2026-05-20)
    ///
    /// Pre-#936 the trait method took only `older_than_days` and the
    /// handler at `src/handlers/archive.rs::purge_archive` did not
    /// gate the call — any authenticated HTTP caller could
    /// permanently destroy every owner's archived memories. The
    /// signature now requires a [`CallerContext`] and adapters MUST
    /// constrain the DELETE to rows whose `metadata.agent_id`
    /// matches `ctx.effective_principal()` (with the inbox-target
    /// carve-out preserved by `is_visible_to_caller`) UNLESS
    /// `ctx.bypass_visibility` is set — that's the operator/admin
    /// surface (`POST /api/v1/export`'s sibling) and is gated by
    /// the shared admin-role allowlist before the handler ever
    /// reaches the SAL.
    ///
    /// **Owner-blind purges are gone.** A non-admin call with no
    /// matching rows returns `Ok(0)`; the caller cannot enumerate
    /// other owners' archive corpus via this surface.
    ///
    /// Default returns `UnsupportedCapability`.
    async fn archive_purge(
        &self,
        _ctx: &CallerContext,
        _older_than: crate::validate::RetentionDays,
    ) -> StoreResult<usize> {
        Err(StoreError::UnsupportedCapability {
            capability: "ARCHIVE_PURGE".to_string(),
        })
    }

    /// The explicit operator purge-all (#9945): delete EVERY archived
    /// row in the caller's ownership scope, with the same #936 owner
    /// gate as [`MemoryStore::archive_purge`] (an admin context
    /// purges every owner's rows). Reached only from a request that
    /// names no bound (`DELETE /api/v1/archive`, `memory_archive_purge`
    /// with no `older_than_days`, `ai-memory archive purge`); never
    /// from the maintenance loop.
    ///
    /// Default returns `UnsupportedCapability`.
    async fn archive_purge_all(&self, _ctx: &CallerContext) -> StoreResult<usize> {
        Err(StoreError::UnsupportedCapability {
            capability: "ARCHIVE_PURGE".to_string(),
        })
    }

    /// Soft-archive a set of memory ids. Returns the count moved into
    /// the archive table. Adapters MUST stamp `archive_reason` (defaults
    /// to `"manual"` when None) and preserve the original tier + expiry.
    ///
    /// ## Caller-owns contract (#3193)
    ///
    /// Archiving copies a live row to cold storage and then HARD-DELETES
    /// it, so it is a caller-scoped MUTATION, not a read. Adapters MUST
    /// NOT archive an id whose `metadata.agent_id` is neither
    /// `ctx.effective_principal()` nor an inbox-target for it — the same
    /// gate the trait [`update`](MemoryStore::update) and
    /// [`delete`](MemoryStore::delete) apply — UNLESS
    /// `ctx.bypass_visibility` is set (the operator lane).
    ///
    /// The DISPOSITION of a refusal is per-adapter and matches each
    /// backend's sibling verbs: postgres raises
    /// `StoreError::PermissionDenied` and aborts the batch (nothing is
    /// archived, every row stays live); sqlite declines to move the row
    /// and simply does not count it. Both are fail-closed — the live row
    /// survives either way. The unstamped (legacy-unowned) row split
    /// between the backends is the deliberate #3124 divergence: postgres
    /// refuses, sqlite carves it out.
    ///
    /// An id with no live row is NOT an error on either adapter: it is
    /// skipped and not counted, which is what lets the HTTP handler split
    /// `archived` from `missing` by the count delta.
    ///
    /// Default returns `UnsupportedCapability`.
    async fn archive_by_ids(
        &self,
        _ctx: &CallerContext,
        _ids: &[String],
        _reason: Option<&str>,
    ) -> StoreResult<usize> {
        Err(StoreError::UnsupportedCapability {
            capability: "ARCHIVE_BY_IDS".to_string(),
        })
    }

    /// Export all live memories. Returns the full row set in stable
    /// (id ascending) order; adapters MAY cap at a sane upper bound and
    /// surface that via the response envelope.
    ///
    /// Default returns `UnsupportedCapability`.
    async fn export_memories(&self) -> StoreResult<Vec<Memory>> {
        Err(StoreError::UnsupportedCapability {
            capability: "EXPORT".to_string(),
        })
    }

    /// Export all links. Returns the full link set in deterministic
    /// `(source_id, target_id, relation)` order.
    ///
    /// Default returns `UnsupportedCapability`.
    async fn export_links(&self) -> StoreResult<Vec<MemoryLink>> {
        Err(StoreError::UnsupportedCapability {
            capability: "EXPORT_LINKS".to_string(),
        })
    }

    /// #10034 — read the four restore-only atomisation columns
    /// (`atomised_into`, `atom_of`, `mentioned_entity_id`, `kind_provenance`)
    /// of the LIVE rows `ids` names, in `ids` order. `Memory` does not carry
    /// them, so an export or a migration reads them here for the rows it
    /// carries. An absent row and a row with all four columns NULL get no
    /// entry. Admin surface: a caller without `ctx.bypass_visibility` is
    /// refused with [`StoreError::PermissionDenied`].
    ///
    /// Deliberately NO default body (vote A-4): an adapter that does not
    /// implement it must not compile, rather than report an empty read.
    async fn read_atom_columns(
        &self,
        ctx: &CallerContext,
        ids: &[String],
    ) -> StoreResult<Vec<crate::portability::dto::AtomColumnsDto>>;

    /// #10034 — write `entries` onto their live rows in ONE transaction, or
    /// none of them. Every entry's row must be present; a miss refuses the
    /// whole call with [`StoreError::InvalidInput`] carrying the exact
    /// reason, and nothing is written. #10411 F1 (3-agent vote (71472661)):
    /// an entry whose `atom_of` parent is not recall-visible is written with
    /// `atom_of` NULL and its other three columns, and is counted and named
    /// in the returned outcome's `parents_absent`. Returns the rows updated
    /// and that tally. Admin surface: a caller
    /// without `ctx.bypass_visibility` is refused with
    /// [`StoreError::PermissionDenied`].
    ///
    /// Deliberately NO default body (vote A-4): a default `Ok` would let a
    /// restore report success while the columns were dropped.
    async fn apply_atom_columns(
        &self,
        ctx: &CallerContext,
        entries: &[crate::portability::dto::AtomColumnsDto],
    ) -> StoreResult<crate::portability::atom_columns::AtomColumnsApplied>;

    /// v1.0.0 #10400 — atomic admin import (`POST /api/v1/import`): runs every
    /// per-row gate (restamp, unproven pubkey strip, destination attestation
    /// reconcile, validation, pre-governance & namespace governance), inserts
    /// each admitted memory under a per-row savepoint, restores all links, and
    /// applies any `memory_atom_columns[]` sidecar inside ONE database
    /// transaction.
    ///
    /// A sidecar refusal (merged row, needed row refused by per-row rules,
    /// missing row, or out-of-range `atomised_into`) or commit error rolls back
    /// the ENTIRE transaction so zero rows and zero links are persisted.
    ///
    /// Deliberately NO default body (#10400): every backend MUST provide one
    /// atomic transaction rather than falling back to per-row commits.
    async fn import_rows(
        &self,
        ctx: &CallerContext,
        req: AdminImportRequest,
    ) -> StoreResult<AdminImportOutcome>;

    /// #10402 — Atomic identity-lineage restore lane (GA Standard 4, L-1..L-6).
    ///
    /// Inside ONE transaction: reads the destination's prior identity state
    /// fail-closed (`SELECT ... FOR UPDATE` on PostgreSQL) before staging any
    /// row, strips unverified flat `_agents` key bindings (`#3464`), stages
    /// `signed_events` witnesses and `agent_lineage` records byte-for-byte,
    /// runs the ONE backend-agnostic `plan_verified_lineage_rebind` rule
    /// (`#10027` V-1..V-6, destination `RecoveryPolicy`), replays verified
    /// transitions through `agent_pubkey_history` and `_agents`, and enforces
    /// the post-stage `LineageCheck` verdict before commit. Any refusal rolls
    /// the entire transaction back with zero partial state.
    ///
    /// Default returns `UnsupportedCapability`.
    async fn import_lineage(
        &self,
        _ctx: &CallerContext,
        _req: LineageImportRequest,
    ) -> StoreResult<LineageImportOutcome> {
        Err(StoreError::UnsupportedCapability {
            capability: "IMPORT_LINEAGE".to_string(),
        })
    }

    /// v1.0.0 #3288 — one BOUNDED page of the admin export walk: at most
    /// `limit` memory rows strictly after `cursor` in `(created_at, id)`
    /// order, under the expiry cutoff `as_of`, plus the page's range, raw ids,
    /// excluded counts and next cursor. The contract is
    /// [`crate::export_paging`]; unlike [`Self::export_memories`] this never
    /// materialises more than one page.
    ///
    /// Default returns `UnsupportedCapability`.
    async fn export_memories_page(
        &self,
        _cursor: Option<&crate::export_paging::ExportCursor>,
        _limit: usize,
        _as_of: chrono::DateTime<chrono::Utc>,
        _namespace: Option<&str>,
    ) -> StoreResult<crate::export_paging::ExportMemoriesPage> {
        Err(StoreError::UnsupportedCapability {
            capability: "EXPORT_PAGE".to_string(),
        })
    }

    /// v1.0.0 #3288 — the graph edges one export page OWNS (see
    /// [`crate::export_paging::plan_edge`]), emitted only when both endpoints
    /// are carried by the export. `survivors` is the set of the page's rows
    /// that passed the export confidentiality screen.
    ///
    /// Default returns `UnsupportedCapability`.
    async fn export_links_page(
        &self,
        _scope: &crate::export_paging::ExportPageScope,
        _survivors: &std::collections::HashSet<String>,
    ) -> StoreResult<crate::export_paging::ExportLinksPage> {
        Err(StoreError::UnsupportedCapability {
            capability: "EXPORT_LINKS_PAGE".to_string(),
        })
    }

    /// Notify a target agent. Stamps a memory in the `_inbox` namespace
    /// with the supplied payload + `metadata.target_agent_id =
    /// target_agent`. Returns the new memory's id.
    ///
    /// #2122 — `why_trace` is the caller-supplied covenant clause-1
    /// rationale landing on `metadata.why_trace`. The payload is verbatim
    /// caller content, so adapters MUST NOT stamp the substrate rationale
    /// on a tenant notify (#2121 bypass class); under
    /// `AI_MEMORY_REQUIRE_WHY_TRACE=1` a why_trace-less notify is refused
    /// by the store gate.
    ///
    /// Default returns `UnsupportedCapability`.
    async fn notify(
        &self,
        _ctx: &CallerContext,
        _target_agent: &str,
        _title: &str,
        _payload: &str,
        _priority: Option<i32>,
        _tier: Option<&Tier>,
        _why_trace: Option<&str>,
    ) -> StoreResult<String> {
        Err(StoreError::UnsupportedCapability {
            capability: "NOTIFY".to_string(),
        })
    }

    // ------------------------------------------------------------------
    // #8444 - Agent2Agent (A2A 1.0) standard binding: durable Task rows.
    // Every method is scoped by the AUTHENTICATED caller's `agent_id`.
    // Defaults return `UnsupportedCapability`.
    // ------------------------------------------------------------------

    /// Insert a new A2A Task row owned by `task.agent_id`.
    async fn a2a_task_insert(
        &self,
        _task: &crate::storage::a2a_tasks::A2aTaskRow,
    ) -> StoreResult<()> {
        Err(StoreError::UnsupportedCapability {
            capability: "A2A_TASK_INSERT".to_string(),
        })
    }

    /// Fetch one task owned by `agent_id`; `None` for an unknown id AND for
    /// another caller's id.
    async fn a2a_task_get(
        &self,
        _agent_id: &str,
        _id: &str,
    ) -> StoreResult<Option<crate::storage::a2a_tasks::A2aTaskRow>> {
        Err(StoreError::UnsupportedCapability {
            capability: "A2A_TASK_GET".to_string(),
        })
    }

    /// List the caller's tasks (newest update first) plus the match total.
    async fn a2a_task_list(
        &self,
        _agent_id: &str,
        _filter: &crate::storage::a2a_tasks::A2aTaskFilter,
    ) -> StoreResult<crate::storage::a2a_tasks::A2aTaskPage> {
        Err(StoreError::UnsupportedCapability {
            capability: "A2A_TASK_LIST".to_string(),
        })
    }

    /// Atomic compare-and-set state transition; `true` for the one winner.
    async fn a2a_task_transition(
        &self,
        _agent_id: &str,
        _id: &str,
        _from_states: &[&str],
        _to_state: &str,
        _update: &crate::storage::a2a_tasks::A2aTaskUpdate,
    ) -> StoreResult<bool> {
        Err(StoreError::UnsupportedCapability {
            capability: "A2A_TASK_TRANSITION".to_string(),
        })
    }

    /// #8444 r2 - every A2A task row of every agent (content-free: ids only,
    /// message content stays in the inbox memories), oldest first, for the
    /// export surfaces.
    ///
    /// Default returns `UnsupportedCapability`.
    async fn a2a_task_export(&self) -> StoreResult<Vec<crate::storage::a2a_tasks::A2aTaskRow>> {
        Err(StoreError::UnsupportedCapability {
            capability: "A2A_TASK_EXPORT".to_string(),
        })
    }

    /// #8444 - `notify` plus caller-built system metadata stamped onto the
    /// inbox memory AT FORMATION (the A2A standard binding stamps
    /// `content_principal` / `a2a_role` here so the provenance is part of the
    /// first write, not a later patch). `system_metadata == None` is exactly
    /// [`MemoryStore::notify`].
    ///
    /// Default returns `UnsupportedCapability`.
    async fn notify_stamped(
        &self,
        _ctx: &CallerContext,
        _target_agent: &str,
        _title: &str,
        _payload: &str,
        _priority: Option<i32>,
        _tier: Option<&Tier>,
        _why_trace: Option<&str>,
        _system_metadata: Option<&serde_json::Map<String, serde_json::Value>>,
    ) -> StoreResult<String> {
        Err(StoreError::UnsupportedCapability {
            capability: "NOTIFY_STAMPED".to_string(),
        })
    }

    /// #8487 — [`MemoryStore::notify`] with the optional sender idempotency
    /// key. `idempotency_key` is the already-validated (trimmed) key; the
    /// sender is `ctx.agent_id`, never a request field. With `None` this is
    /// exactly `notify`. With a key the probe, the inbox insert and the
    /// `notify_dedup` insert share one transaction: a retry with the same
    /// content returns the original id with `dedup_hit: true` and writes
    /// nothing; the same key with different content is
    /// [`StoreError::Conflict`] carrying the original id; any probe or insert
    /// error is a typed store error with nothing written and the quota
    /// refunded (fail closed).
    ///
    /// Default delegates to `notify` for `None` and returns
    /// `UnsupportedCapability` for a key (an adapter that cannot dedup must
    /// not pretend to).
    #[allow(clippy::too_many_arguments)]
    async fn notify_outcome(
        &self,
        ctx: &CallerContext,
        target_agent: &str,
        title: &str,
        payload: &str,
        priority: Option<i32>,
        tier: Option<&Tier>,
        why_trace: Option<&str>,
        idempotency_key: Option<&str>,
    ) -> StoreResult<NotifyOutcome> {
        if idempotency_key.is_some() {
            return Err(StoreError::UnsupportedCapability {
                capability: "NOTIFY_IDEMPOTENCY_KEY".to_string(),
            });
        }
        let id = self
            .notify(ctx, target_agent, title, payload, priority, tier, why_trace)
            .await?;
        Ok(NotifyOutcome {
            id,
            dedup_hit: false,
        })
    }

    // ==================================================================
    // v0.7.0 Wave-3 Continuation 3 — full governance pipeline (Phase 20).
    //
    // Closes the parity gap on multi-vote consensus + approver_type
    // variations + inheritance-chain walk on writes. The trait method
    // below encapsulates the full state machine so handlers can stay
    // backend-blind. Both adapters override.
    // ==================================================================

    /// Build the namespace inheritance chain top-down (`["*", root, ...,
    /// leaf]`). Adapters must:
    /// 1. Always start with the global standard `*`.
    /// 2. Walk explicit `namespace_meta.parent_namespace` ancestors
    ///    (bounded by 8 hops, cycle-safe).
    /// 3. Append `/`-derived hierarchical ancestors top-down.
    ///
    /// Default returns `[namespace.to_string()]` so adapters that
    /// haven't wired the namespace_meta walk degrade to a single-level
    /// chain.
    async fn build_namespace_chain(&self, namespace: &str) -> StoreResult<Vec<String>> {
        Ok(vec![namespace.to_string()])
    }

    /// Resolve the governance policy that gates writes in `namespace`.
    /// Walks the inheritance chain leaf-first; returns the most-specific
    /// policy. When no policy is found in the chain, returns `None`.
    ///
    /// Default returns `None` so adapters that haven't wired the walk
    /// surface "no governance configured" (the v0.6.x default).
    async fn resolve_governance_policy(
        &self,
        _namespace: &str,
    ) -> StoreResult<Option<crate::models::GovernancePolicy>> {
        Ok(None)
    }

    /// v0.7.0 L1-8 / #4357 — resolve the namespace's
    /// `governance.require_approval_above_depth` threshold, leaf-first, with
    /// the SAME walk semantics on every backend (the per-level decision is the
    /// shared [`crate::storage::approval_depth_level_decision`]). `Ok(None)`
    /// means no gate is configured; `Ok(Some(t))` means a reflection whose
    /// proposed depth exceeds `t` must be parked for approval, never written.
    ///
    /// Default returns `UnsupportedCapability` — NOT `Ok(None)`: an adapter
    /// that has not wired the walk must fail the reflect loudly rather than
    /// silently skip an approval gate the operator configured (fail closed).
    async fn resolve_require_approval_above_depth(
        &self,
        _namespace: &str,
    ) -> StoreResult<Option<u32>> {
        Err(StoreError::UnsupportedCapability {
            capability: "REFLECT_APPROVAL_GATE".to_string(),
        })
    }

    /// Apply an approval vote against a pending action with full
    /// approver_type semantics:
    /// - `Human`: any caller approves; transitions to `approved`.
    /// - `Agent(required)`: only `required` can approve.
    /// - `Consensus(quorum)`: voter must be a registered agent; vote
    ///   is recorded; threshold transitions to `approved`.
    ///
    /// Returns the resolved [`ApproveOutcome`] so the caller can
    /// surface the appropriate wire envelope (Approved / Pending /
    /// Rejected).
    ///
    /// Default returns `UnsupportedCapability` so backends that don't
    /// yet wire the consensus state machine fail loudly rather than
    /// silently downgrade to single-vote approval.
    async fn governance_approve_with_consensus(
        &self,
        _ctx: &CallerContext,
        _pending_id: &str,
        _approver_agent_id: &str,
    ) -> StoreResult<ApproveOutcome> {
        Err(StoreError::UnsupportedCapability {
            capability: "GOVERNANCE_CONSENSUS".to_string(),
        })
    }

    /// True iff `agent_id` is registered in the adapter's `_agents`
    /// namespace. Used by the consensus state machine to gate
    /// otherwise-anonymous voters.
    ///
    /// Default returns `Ok(false)` so adapters that haven't wired the
    /// agent registry default to "unregistered" (the safe-by-default
    /// posture for the consensus path).
    async fn is_registered_agent(&self, _agent_id: &str) -> StoreResult<bool> {
        Ok(false)
    }

    /// Enforce governance for a write/delete/promote action against the
    /// resolved policy. Returns the decision per the same contract as
    /// `db::enforce_governance`:
    /// - `Allow` — action proceeds.
    /// - `Deny(reason)` — action blocked.
    /// - `Pending(pending_id)` — action queued; caller must surface
    ///   the pending id and wait for approval.
    ///
    /// Default returns `Allow` so adapters that haven't wired the walk
    /// surface the v0.6.x posture (no governance) — consistent with
    /// `resolve_governance_policy`'s default.
    ///
    /// v0.9.0 G10.1 (#1827) — `capability` is the edge-parsed macaroon
    /// token (usually `CallerContext::capability.as_ref()`). Inside the
    /// adapter gates a verified in-caveat token flips a base
    /// `Deny`/`Pending` to `Allow`
    /// (`governance::capability::apply_at_gate`); `None` is
    /// byte-identical legacy. Threading it through the trait signature
    /// (rather than a call-site wrapper) means NO caller can be missed —
    /// the compiler enforces exhaustiveness.
    async fn enforce_governance_action(
        &self,
        _action: GovernedAction,
        _namespace: &str,
        _agent_id: &str,
        _memory_id: Option<&str>,
        _memory_owner: Option<&str>,
        _payload: &serde_json::Value,
        _capability: Option<&crate::governance::capability::CapabilityToken>,
    ) -> StoreResult<crate::models::GovernanceDecision> {
        Ok(crate::models::GovernanceDecision::Allow)
    }

    // ==================================================================
    // v0.7.0 Wave-3 Continuation 6 — quota + verify-link parity.
    //
    // The three trait methods below close the F7 cert-harness gaps for
    // S52 (link verify), S61 (quota status), and S65 (find-paths over
    // HTTP). All three adapters implement; the default returns
    // `UnsupportedCapability` so backends that haven't wired them yet
    // fail loudly rather than silently no-op.
    // ==================================================================

    /// Read the agent's quota row, auto-inserting a default row when
    /// none exists. Mirrors `crate::quotas::get_aggregate_status` on
    /// the SQLite path (v0.7.0 #1156 — returns the agent-wide
    /// aggregate, summing counters across every namespace the agent
    /// has written into so the pre-#1156 single-row response shape is
    /// preserved at the SAL boundary).
    ///
    /// Default returns `UnsupportedCapability`.
    async fn quota_status(&self, _agent_id: &str) -> StoreResult<QuotaStatus> {
        Err(StoreError::UnsupportedCapability {
            capability: "QUOTA_STATUS".to_string(),
        })
    }

    /// v0.7.0 #1156 — read the agent's quota row for one specific
    /// namespace, auto-inserting a default row when none exists.
    /// Drives the namespace-scoped form of `memory_quota_status` /
    /// `POST /api/v1/quota/status {agent_id, namespace}`.
    ///
    /// Default returns `UnsupportedCapability`.
    async fn quota_status_ns(&self, _agent_id: &str, _namespace: &str) -> StoreResult<QuotaStatus> {
        Err(StoreError::UnsupportedCapability {
            capability: "QUOTA_STATUS_NS".to_string(),
        })
    }

    /// #1795 — ENFORCE the per-agent daily memory-count quota for a
    /// pending tenant write of `additional_count` memories (`additional_bytes`
    /// total payload). Returns `StoreError::QuotaExceeded` (→ HTTP 429) when
    /// the day-rolled `current_memories_today + additional_count` would exceed
    /// `max_memories_per_day`, or the storage cap would be exceeded.
    ///
    /// This is the postgres TENANT-handler enforcement seam: `store` /
    /// `store_batch` / `consolidate` only RECORD usage (they never reject),
    /// and the sqlite path enforces at the handler via
    /// `quotas::check_and_record`. The 3 postgres tenant handlers
    /// (`create_memory_postgres`, the `bulk_create` postgres branch, the
    /// `consolidate_memories` postgres branch) call this BEFORE their store
    /// write; the EXEMPT paths (federation-receive, migrate, CLI, curator)
    /// never call it, so they are uncharged by construction.
    ///
    /// Default is a no-op (`Ok(())`) for adapters that do not enforce quotas
    /// at all (in-memory/test doubles). BOTH production adapters override it:
    /// `PostgresStore` since #1795, and `SqliteStore` since #3181 — the
    /// sqlite handler-layer enforcement (`quotas::check_and_record`) is real
    /// but does NOT cover a trait-routed caller, so inheriting the no-op meant
    /// the SAL surface had no quota gate on the default backend.
    async fn check_memory_quota(
        &self,
        _ctx: &CallerContext,
        _namespace: &str,
        _additional_count: i64,
        _additional_bytes: i64,
    ) -> StoreResult<()> {
        Ok(())
    }

    /// FBL-12 residual (#2378) — charge the positive storage-byte GROWTH
    /// of an in-place `memory_update` against the row `owner`'s
    /// per-namespace storage cap BEFORE the write lands. The update
    /// funnels historically bypassed the storage-bytes quota entirely
    /// (only `insert` charged it), so an agent could grow each stored row
    /// toward `MAX_CONTENT_SIZE` while its `current_storage_bytes` counter
    /// reflected only the store-time bytes — an unbounded-growth bypass of
    /// the per-agent storage cap. FBL-12 fixed the MCP twin + the sqlite
    /// HTTP branch inline via `crate::quotas::charge_update_growth`; this
    /// trait method closes the gap on the postgres network surface.
    ///
    /// `old_bytes` / `new_bytes` are the `(title + content + serialized
    /// metadata)` byte counts before / after the update
    /// (`crate::quotas::coordination_payload_bytes`). A shrink / no-op
    /// (`new_bytes <= old_bytes`) or an empty `owner` charges nothing and
    /// returns `Ok(0)`. A positive growth that would breach
    /// `max_storage_bytes` returns [`StoreError::QuotaExceeded`] (→ HTTP
    /// 429) and the caller MUST refuse the update (fail-closed). On a
    /// successful charge the returned delta is what the caller refunds if
    /// the subsequent update itself fails.
    ///
    /// Default returns `UnsupportedCapability`; `SqliteStore` delegates to
    /// `crate::quotas::charge_update_growth` and `PostgresStore` charges
    /// via a single TOCTOU-free conditional `agent_quotas` UPDATE.
    async fn charge_update_growth(
        &self,
        _ctx: &CallerContext,
        _owner: &str,
        _ns: &str,
        _old_bytes: i64,
        _new_bytes: i64,
    ) -> StoreResult<i64> {
        Err(StoreError::UnsupportedCapability {
            capability: "CHARGE_UPDATE_GROWTH".to_string(),
        })
    }

    /// List every quota row in the substrate, sorted ascending by
    /// `(agent_id, namespace)`. Operator-facing surface that backs
    /// `quota_status`'s "no agent_id supplied" path.
    ///
    /// Default returns `UnsupportedCapability`.
    async fn quota_status_list(&self) -> StoreResult<Vec<QuotaStatus>> {
        Err(StoreError::UnsupportedCapability {
            capability: "QUOTA_STATUS_LIST".to_string(),
        })
    }

    /// v0.7.0 #1156 — list every quota row in one namespace, sorted
    /// ascending by `agent_id`. Drives the namespace-scoped form of
    /// the operator-facing list path (`POST /api/v1/quota/status
    /// {namespace}` with admin-gate).
    ///
    /// Default returns `UnsupportedCapability`.
    async fn quota_status_list_ns(&self, _namespace: &str) -> StoreResult<Vec<QuotaStatus>> {
        Err(StoreError::UnsupportedCapability {
            capability: "QUOTA_STATUS_LIST_NS".to_string(),
        })
    }

    /// Verify a single link by `(source_id, target_id?)` or by
    /// `link_id`. Returns the resolved [`VerifyLinkReport`] including
    /// `verified`, `attest_level`, `signature_present`, and
    /// `observed_by`. Returns [`StoreError::NotFound`] when the filter
    /// resolves no row, and [`StoreError::InvalidInput`] when the
    /// filter does not specify either a `source_id` or a `link_id`.
    ///
    /// Default returns `UnsupportedCapability`.
    async fn verify_link(&self, _filter: VerifyFilter) -> StoreResult<VerifyLinkReport> {
        Err(StoreError::UnsupportedCapability {
            capability: "VERIFY_LINK".to_string(),
        })
    }

    /// #3064 lane L-PGP family F3 — the Form-5 calibration sweep
    /// (`memory_calibrate_confidence`).
    ///
    /// Reads `confidence_shadow_observations` over the trailing `days`
    /// window and returns the per-(namespace, source) baselines. `now` is a
    /// parameter, not a clock read, so the window boundary is deterministic
    /// and both adapters compute the SAME `since` cutoff.
    ///
    /// The sweep is READ-ONLY over the report's inputs; the one write any
    /// adapter may perform is the `recall_outcome` backfill from the
    /// `recall_observations` ledger, which is a maintenance enrichment of
    /// `consumption_utility` / `consume_access_divergence` and is skipped —
    /// never forced — when it cannot run (absent ledger, or a stopped record
    /// plane on the postgres adapter). The baselines themselves never depend
    /// on it, so a skipped backfill DEGRADES the report's optional evidence
    /// fields to `None` and never yields a wrong number.
    ///
    /// # Caller gate (v1.0.0 #3507 — CLOSED on both adapters)
    ///
    /// The #3064 port shipped with NO caller gate on either adapter, because
    /// the sqlite sweep it was lifted from had none: the aggregation spanned
    /// every namespace and the baselines disclosed per-namespace names plus
    /// aggregate confidence statistics to any caller that reached the route.
    /// #3507 closes that on BOTH adapters together, through `ctx`:
    ///
    /// * `ctx.bypass_visibility` (the admin / operator posture the HTTP
    ///   admin allow-list admits, `CallerContext::for_admin_checked`) keeps
    ///   the GLOBAL aggregate, byte-identical to the pre-#3507 report;
    /// * every other context is CALLER-SCOPED to
    ///   [`CallerContext::effective_principal`] — the sweep joins `memories`
    ///   and applies the store's own visibility predicate (#1921 subtree
    ///   scopes, #1720 owner-keyed private), the #3348 substrate exclusion
    ///   and the fail-closed lifecycle allow-list, so a baseline can only
    ///   name a namespace the caller can read;
    /// * an UNUSABLE principal (empty / shape-invalid / a synthetic
    ///   `anonymous:` sentinel) is REFUSED with
    ///   [`StoreError::InvalidInput`] rather than silently widened — the
    ///   fail-closed direction, since "no caller" must never mean "every
    ///   row".
    ///
    /// Both adapters derive the audience through the SAME
    /// [`CallerContext::calibration_audience`] helper, so a future edit
    /// cannot gate one backend and leave the other open — the cross-backend
    /// divergence this method exists to prevent.
    ///
    /// # Errors
    ///
    /// [`StoreError::InvalidInput`] when `days` is outside `0..=36500` (the
    /// bounded-window refusal) or the caller cannot be resolved, or a
    /// backend error. Default returns `UnsupportedCapability`.
    async fn calibrate_confidence_report(
        &self,
        _ctx: &CallerContext,
        _days: i64,
        _now: chrono::DateTime<chrono::Utc>,
    ) -> StoreResult<crate::confidence::calibrate::CalibrationReport> {
        Err(StoreError::UnsupportedCapability {
            capability: "CALIBRATE_CONFIDENCE".to_string(),
        })
    }

    /// #3064 batch B — inbound `reflects_on` dependents of `memory_id`
    /// (MCP `memory_dependents_of_invalidated` direct list). Read-only.
    /// Default returns `UnsupportedCapability`.
    async fn list_dependents_of_invalidated(
        &self,
        _memory_id: &str,
    ) -> StoreResult<Vec<InvalidationDependent>> {
        Err(StoreError::UnsupportedCapability {
            capability: "LIST_DEPENDENTS_OF_INVALIDATED".to_string(),
        })
    }

    /// #3064 batch C — outbound `reflects_on` edges from `memory_id`
    /// (MCP `memory_export_reflection` provenance list). Read-only.
    /// Default returns `UnsupportedCapability`.
    async fn list_outbound_reflects_on(
        &self,
        _memory_id: &str,
    ) -> StoreResult<Vec<OutboundReflectsOn>> {
        Err(StoreError::UnsupportedCapability {
            capability: "LIST_OUTBOUND_REFLECTS_ON".to_string(),
        })
    }

    /// #10142 — load a reflection and its outbound `reflects_on` edges inside
    /// ONE consistent read snapshot, refusing any visible sealed reflection or
    /// sealed `reflects_on` source with [`StoreError::SealedExportRefused`]
    /// BEFORE any at-rest decryption, and hiding invisible rows (plain or
    /// sealed) as [`StoreError::NotFound`] (no sealed-or-not oracle).
    /// Default returns `UnsupportedCapability` (fail closed).
    async fn load_reflection_for_export(
        &self,
        _ctx: &CallerContext,
        _memory_id: &str,
    ) -> StoreResult<ReflectionExportBundle> {
        Err(StoreError::UnsupportedCapability {
            capability: "LOAD_REFLECTION_FOR_EXPORT".to_string(),
        })
    }

    /// #3064 batch D — I4 transcript-union walk (`memory_replay`).
    /// Read-only. Default returns `UnsupportedCapability`.
    async fn replay_transcript_union(
        &self,
        _memory_id: &str,
        _depth: Option<u32>,
    ) -> StoreResult<Vec<ReplayTranscriptEntry>> {
        Err(StoreError::UnsupportedCapability {
            capability: "REPLAY_TRANSCRIPT_UNION".to_string(),
        })
    }

    /// #3064 batch D — decompress one `memory_transcripts` blob.
    /// Read-only. Default returns `UnsupportedCapability`.
    async fn fetch_transcript_content(&self, _transcript_id: &str) -> StoreResult<Option<String>> {
        Err(StoreError::UnsupportedCapability {
            capability: "FETCH_TRANSCRIPT_CONTENT".to_string(),
        })
    }

    /// #3064 batch D — persist a zstd-3 transcript blob. Default
    /// returns `UnsupportedCapability`.
    async fn store_transcript(
        &self,
        _namespace: &str,
        _content: &str,
    ) -> StoreResult<crate::transcripts::storage::Transcript> {
        Err(StoreError::UnsupportedCapability {
            capability: "STORE_TRANSCRIPT".to_string(),
        })
    }

    /// #3064 batch D — I2 `memory_transcript_links` edge. Default
    /// returns `UnsupportedCapability`.
    async fn link_memory_transcript(
        &self,
        _memory_id: &str,
        _transcript_id: &str,
        _span_start: Option<i64>,
        _span_end: Option<i64>,
    ) -> StoreResult<()> {
        Err(StoreError::UnsupportedCapability {
            capability: "LINK_MEMORY_TRANSCRIPT".to_string(),
        })
    }

    /// v0.7 J7 / Continuation 6 — enumerate up to `max_results` paths
    /// between two memories, bounded by `max_depth`. Mirrors the
    /// adapter-specific `find_paths` call but lifted to the trait
    /// surface so handlers can stay backend-blind.
    ///
    /// #910 (SAL-level enforcement, 2026-05-19): the `ctx` argument
    /// supplies the calling principal so adapters can drop any path
    /// whose node set traverses a scope=private memory the caller
    /// does not own. The fail-closed posture matches the canonical
    /// `is_visible_to_caller` contract — if the predicate cannot
    /// resolve a node, that path is dropped (defense in depth against
    /// race conditions between traversal and fetch).
    ///
    /// Default returns `UnsupportedCapability`.
    async fn find_paths(
        &self,
        _ctx: &CallerContext,
        _source_id: &str,
        _target_id: &str,
        _max_depth: Option<usize>,
        _max_results: Option<usize>,
    ) -> StoreResult<Vec<Vec<String>>> {
        Err(StoreError::UnsupportedCapability {
            capability: "FIND_PATHS".to_string(),
        })
    }

    // ==================================================================
    // v0.7.0 ARCH-2 followup (FX-C2-batch3) — read-only trait
    // completions. Each closes a "Missing-trait" handler reach so the
    // SAL becomes the canonical read surface for these probes.
    // Defaults return `UnsupportedCapability` so adapters that don't
    // implement the probe fail loudly rather than silently returning
    // empty results.
    // ==================================================================

    /// Enumerate live (non-expired) namespaces with their memory counts.
    /// Closes `db::list_namespaces` (handler reach at `power.rs:411`).
    ///
    /// Ordering: descending by count, then ascending by name for stable
    /// tie-breaking. The result excludes namespaces whose entire content
    /// has expired but does NOT cascade through TTL semantics for
    /// individual rows (callers requesting that should use `list` with a
    /// namespace filter).
    ///
    /// # Errors
    ///
    /// Returns `Backend` when the underlying store reports an error.
    async fn list_namespaces(&self) -> StoreResult<Vec<crate::models::NamespaceCount>> {
        Err(StoreError::UnsupportedCapability {
            capability: "LIST_NAMESPACES".to_string(),
        })
    }

    /// Hierarchical namespace taxonomy. Closes `db::get_taxonomy`
    /// (handler reach at `power.rs:620`).
    ///
    /// `namespace_prefix` filters the tree root; `max_depth` caps how
    /// many `/`-separated segments are surfaced below the prefix;
    /// `limit` caps the number of `(namespace, count)` rows walked.
    /// Adapters MUST clamp `max_depth` and `limit` to safe bounds so
    /// pathological callers cannot exhaust memory.
    ///
    /// Returned [`Taxonomy::total_count`] reflects the FULL prefix
    /// total (not the truncated walk) and [`Taxonomy::truncated`] is
    /// set when `limit` dropped rows so callers can warn the user.
    ///
    /// # Errors
    ///
    /// Returns `Backend` when the underlying store reports an error.
    async fn get_taxonomy(
        &self,
        _namespace_prefix: Option<&str>,
        _max_depth: usize,
        _limit: usize,
    ) -> StoreResult<crate::models::Taxonomy> {
        Err(StoreError::UnsupportedCapability {
            capability: "GET_TAXONOMY".to_string(),
        })
    }

    /// Enumerate registered agents in the `_agents` namespace. Closes
    /// `db::list_agents` (handler reaches at `subscriptions.rs:454`,
    /// `admin.rs:280`).
    ///
    /// Ordering: ascending by `registered_at` so audit consumers can
    /// observe stable enrollment chronology. Each [`AgentRegistration`]
    /// projects `agent_id`, `agent_type`, `capabilities`,
    /// `registered_at`, `last_seen_at` parsed out of the underlying
    /// memory row's metadata blob.
    ///
    /// # Errors
    ///
    /// Returns `Backend` when the underlying store reports an error or
    /// when metadata fails to parse as JSON.
    async fn list_agents(&self) -> StoreResult<Vec<AgentRegistration>> {
        Err(StoreError::UnsupportedCapability {
            capability: "LIST_AGENTS".to_string(),
        })
    }

    /// Enumerate pending governance actions with optional status
    /// filter. Closes `db::list_pending_actions` (handler reaches at
    /// `governance.rs:130`, `approvals.rs:277` indirectly).
    ///
    /// `status` filters by the exact status string (`"pending"`,
    /// `"approved"`, `"rejected"`, `"expired"`). `None` returns every
    /// row regardless of status. `limit` caps row count; callers MUST
    /// pass a positive value (zero behaves as "no rows" by SQL
    /// convention).
    ///
    /// Ordering: descending by `requested_at` so the freshest entries
    /// surface first, matching the legacy `db::list_pending_actions`
    /// shape.
    ///
    /// # Errors
    ///
    /// Returns `Backend` when the underlying store reports an error.
    async fn list_pending_actions(
        &self,
        _status: Option<&str>,
        _limit: usize,
    ) -> StoreResult<Vec<crate::models::PendingAction>> {
        Err(StoreError::UnsupportedCapability {
            capability: "LIST_PENDING_ACTIONS".to_string(),
        })
    }

    /// Resolve a knowledge-graph entity by alias (case-sensitive
    /// match). Closes `db::entity_get_by_alias` (handler reach at
    /// `kg.rs:468`).
    ///
    /// `namespace`, when set, restricts the alias resolution to a
    /// specific tenant. When `None`, the most-recently-created
    /// matching entity wins (deterministic disambiguation if the same
    /// alias was registered in multiple namespaces).
    ///
    /// Returns `Ok(None)` if no entity claims this alias; returns the
    /// full alias set for the resolved entity otherwise.
    ///
    /// # Errors
    ///
    /// Returns `Backend` when the underlying store reports an error.
    async fn entity_get_by_alias(
        &self,
        _alias: &str,
        _namespace: Option<&str>,
    ) -> StoreResult<Option<crate::models::EntityRecord>> {
        Err(StoreError::UnsupportedCapability {
            capability: "ENTITY_GET_BY_ALIAS".to_string(),
        })
    }

    /// LIVENESS check — the underlying store is reachable and its
    /// full-text index (or postgres equivalent) answers.
    /// Closes `db::health_check` (handler reach in `transport.rs::health`).
    ///
    /// Returns `Ok(true)` on success.
    ///
    /// **v1.0.0 #2579 — this contract CHANGED.** It previously read
    /// "implementations SHOULD perform a cheap write-side probe (e.g.
    /// SQLite FTS integrity-check)". That advice was wrong twice over: the
    /// FTS5 `'integrity-check'` command is not cheap (it re-tokenizes the
    /// whole corpus — O(corpus), measured 22-30 us/row) and not a probe
    /// (SQLite prepares it as a WRITER, so it holds the WAL write lock for
    /// its whole duration). Following it put O(corpus) work on the endpoint
    /// orchestrators scrape on a fixed interval, which kills HEALTHY pods
    /// once the probe exceeds its timeout.
    ///
    /// Implementations MUST now keep this method O(1) in corpus size and
    /// MUST NOT take a write lock. Verifying that a derived index AGREES
    /// with its content is a MAINTENANCE operation: on sqlite it runs on
    /// the paced [`crate::background::fts_integrity`] cadence and `/health`
    /// renders the cached verdict; a cached failure still answers `503`, so
    /// the fail-closed posture is preserved, not dropped.
    ///
    /// # Errors
    ///
    /// Returns `Backend` when the underlying store is unreachable or
    /// the FTS / index probe fails.
    async fn health_check(&self) -> StoreResult<bool> {
        Err(StoreError::UnsupportedCapability {
            capability: "HEALTH_CHECK".to_string(),
        })
    }

    /// Aggregate database statistics — total rows, per-tier counts,
    /// per-namespace counts, expiring-soon count, link count, on-disk
    /// size, dim violations, HNSW evictions. Closes `db::stats`
    /// (handler reaches at `transport.rs:876`, `admin.rs:505`).
    ///
    /// Adapters SHOULD populate every field they can; missing fields
    /// (e.g. `db_size_bytes` on Postgres where path-based sizing isn't
    /// meaningful) default to zero so the response shape stays
    /// constant across backends.
    ///
    /// # Errors
    ///
    /// Returns `Backend` when the underlying store reports an error.
    async fn stats(&self) -> StoreResult<crate::models::Stats> {
        Err(StoreError::UnsupportedCapability {
            capability: "STATS".to_string(),
        })
    }

    /// Resolve a memory id by `(title, namespace)` — used by the
    /// `on_conflict=error` path during `memory_store` to surface a
    /// `409 CONFLICT` envelope citing the colliding row's id. Closes
    /// `db::find_by_title_namespace` (handler reach at
    /// `create.rs:187`).
    ///
    /// Returns `Ok(None)` when no live row matches the tuple.
    ///
    /// #3696 — `viewer` is the caller's READ-visibility identity (the value
    /// the read lanes resolve; `None` = single-tenant trust-all): the probe
    /// answers only with an occupant the viewer may read on BOTH axes
    /// (`crate::visibility::title_slot_admission`), so the `409` it feeds
    /// never names another agent's `scope=private` row or a hidden one.
    ///
    /// # Errors
    ///
    /// Returns `Backend` when the underlying store reports an error.
    async fn find_by_title_namespace(
        &self,
        _title: &str,
        _namespace: &str,
        _viewer: Option<&str>,
    ) -> StoreResult<Option<String>> {
        Err(StoreError::UnsupportedCapability {
            capability: "FIND_BY_TITLE_NAMESPACE".to_string(),
        })
    }

    /// Fetch a memory's stored embedding vector by id, or `None` when the
    /// row is missing or has no embedding (keyword-tier / never-embedded /
    /// store-time-skipped). A backend-agnostic read of the *stored* vector —
    /// the curator's `ConsolidationPass` reads this (NOT a live re-embed) so
    /// its cosine gate matches the live `autonomy::find_consolidation_clusters`
    /// embedding source exactly (#1741/#1743). SQLite delegates to
    /// `crate::db::get_embedding`; Postgres reads its pgvector `embedding`
    /// column.
    ///
    /// # Errors
    ///
    /// Returns `Backend` when the underlying store reports an error.
    async fn get_embedding(
        &self,
        _ctx: &CallerContext,
        _id: &str,
    ) -> StoreResult<Option<Vec<f32>>> {
        Err(StoreError::UnsupportedCapability {
            capability: "GET_EMBEDDING".to_string(),
        })
    }

    /// v1.0.0 #2167 (#2181) — [`Self::get_embedding`] plus the row's
    /// `embedding_space` provenance token (`None` = SQL NULL / unverified).
    ///
    /// The curator `ConsolidationPass` reads this so a destructive
    /// near-duplicate MERGE is never decided on a cross-space cosine: two
    /// stored vectors are comparable only when both carry the SAME non-NULL
    /// space (a same-dim model swap, or a NULL-provenance legacy row, must
    /// block the merge — the #1774 missing-embedding-blocks-merge posture
    /// extended to mismatched-space-blocks-merge).
    ///
    /// The default impl delegates to [`Self::get_embedding`] and reports the
    /// space as `None` (unverified) — a backend that does not override this
    /// therefore blocks every merge, the fail-closed (degrade-never-corrupt)
    /// default. `SqliteStore` and `PostgresStore` override it to return the
    /// real stored space.
    ///
    /// # Errors
    ///
    /// Returns `Backend` when the underlying store reports an error.
    async fn get_embedding_with_space(
        &self,
        ctx: &CallerContext,
        id: &str,
    ) -> StoreResult<Option<(Vec<f32>, Option<String>)>> {
        Ok(self.get_embedding(ctx, id).await?.map(|v| (v, None)))
    }

    /// Pick a title that does not collide with an existing
    /// `(title, namespace)` row by appending `(2)`, `(3)`, ... up to
    /// the substrate's hard cap. Used by `on_conflict='version'`.
    /// Closes `db::next_versioned_title` (handler reach at
    /// `create.rs:210`).
    ///
    /// Returns the original title when no row claims it; otherwise
    /// the first available `"<base> (N)"` suffix. Errors with the
    /// substrate's `UniqueConflict` envelope when the cap is exhausted.
    ///
    /// # Errors
    ///
    /// Returns `Backend` on store errors; `UniqueConflict` when the
    /// substrate cap is exhausted.
    async fn next_versioned_title(
        &self,
        _base_title: &str,
        _namespace: &str,
    ) -> StoreResult<String> {
        Err(StoreError::UnsupportedCapability {
            capability: "NEXT_VERSIONED_TITLE".to_string(),
        })
    }

    /// Detect potential contradictions: memories in the same
    /// namespace with FTS-similar titles. Closes
    /// `db::find_contradictions` (handler reach at `create.rs:1025`).
    ///
    /// Returns up to 5 candidates ranked by FTS score (no embedding
    /// pass). Used by the autonomous-hooks fan-out to seed the
    /// contradiction-detection LLM with deterministic candidates
    /// before pricing the cosine pass.
    ///
    /// # Errors
    ///
    /// Returns `Backend` when the underlying store reports an error.
    async fn find_contradictions(
        &self,
        _title: &str,
        _namespace: &str,
    ) -> StoreResult<Vec<Memory>> {
        Err(StoreError::UnsupportedCapability {
            capability: "FIND_CONTRADICTIONS".to_string(),
        })
    }

    /// Mark a KG link as superseded by setting its `valid_until`
    /// column. Closes `db::invalidate_link` (handler reach at
    /// `kg.rs:932`); the Postgres branch routes through the inherent
    /// `PostgresStore::kg_invalidate` method which preserves the
    /// AGE↔CTE dual-path discipline.
    ///
    /// Returns a [`KgInvalidateRow`] carrying `found = false` when the
    /// `(source_id, target_id, relation)` triple does not match an
    /// existing link, matching the SQLite-side `Ok(None)` contract
    /// projected into the SAL row shape.
    ///
    /// Idempotent: calling repeatedly overwrites the prior
    /// `valid_until` (the prior value is returned in
    /// `previous_valid_until` so callers can detect the overwrite).
    ///
    /// `actor` is the ACTING principal, stamped as the `agent_id` of the
    /// `memory_link.invalidated` audit leaf both adapters append when they
    /// clear a signed row's signing surface (#3203). Pre-#3203 that leaf was
    /// attributed to the edge's ORIGINAL attester, so an audit replay named
    /// the peer that signed the edge as the actor of an invalidation it never
    /// performed. Pass the authenticated caller; `None` records the `system`
    /// sentinel for a substrate path that has no principal — never another
    /// principal's identity.
    ///
    /// # Errors
    ///
    /// Returns `Backend` when the underlying store reports an error.
    async fn invalidate_link(
        &self,
        _source_id: &str,
        _target_id: &str,
        _relation: &str,
        _valid_until: Option<&str>,
        _actor: Option<&str>,
    ) -> StoreResult<KgInvalidateRow> {
        Err(StoreError::UnsupportedCapability {
            capability: "INVALIDATE_LINK".to_string(),
        })
    }

    /// Content-hash + embedding-cosine duplicate detector. Closes
    /// `db::check_duplicate_with_text` (handler reach at
    /// `power.rs:825`).
    ///
    /// Phase 1 SHA-256-matches the canonical `title content` text
    /// against every live, namespace-matching candidate; an exact
    /// match short-circuits at `similarity=1.0`. Phase 2 falls
    /// through to the embedding-based nearest-neighbor scan so
    /// near-but-not-exact hits still surface a closest-existing
    /// signal.
    ///
    /// `query_text` MUST be the exact string used to produce
    /// `query_embedding` (typically `crate::embeddings::embedding_document(title, content)`).
    ///
    /// # Errors
    ///
    /// Returns `Backend` when the underlying store reports an error.
    async fn check_duplicate_with_text(
        &self,
        _query_embedding: &[f32],
        _query_text: &str,
        _namespace: Option<&str>,
        _threshold: f32,
    ) -> StoreResult<crate::models::DuplicateCheck> {
        Err(StoreError::UnsupportedCapability {
            capability: "CHECK_DUPLICATE_WITH_TEXT".to_string(),
        })
    }

    // ==================================================================
    // v0.7.0 ARCH-2 followup (FX-C2-batch5) — final 6 trait additions
    // that close the last "Missing-trait" handler reaches on the
    // governance + KG + archive surfaces. Each default returns
    // `UnsupportedCapability` so backends that don't wire the operation
    // fail loudly rather than silently returning empty / stale results.
    // ==================================================================

    /// v0.7.0 ARCH-2 FX-C2-batch5 — approver_type-aware approve. Mirrors
    /// the canonical sqlite primitive `db::approve_with_approver_type`
    /// (see `src/storage/mod.rs::approve_with_approver_type`); closes
    /// the missing-trait reach at `governance.rs:306` / `approvals.rs:280`.
    ///
    /// Wire-shape contract: identical to
    /// [`MemoryStore::governance_approve_with_consensus`] — both fan in
    /// to the same `ApproveOutcome` enum, both enforce the same
    /// Human / Agent(required) / Consensus(quorum) state machine. The
    /// two names are the same operation; this alias exists so the
    /// handler-side routing stays nominally aligned with the SQLite
    /// primitive name (`db::approve_with_approver_type`) the audit doc
    /// cites and so future backends can override either method.
    ///
    /// Default forwards to
    /// [`MemoryStore::governance_approve_with_consensus`] so adapters
    /// only have to wire one entry point. Override either if the
    /// adapter wants nominally-distinct implementations.
    async fn approve_with_approver_type(
        &self,
        ctx: &CallerContext,
        pending_id: &str,
        approver_agent_id: &str,
    ) -> StoreResult<ApproveOutcome> {
        self.governance_approve_with_consensus(ctx, pending_id, approver_agent_id)
            .await
    }

    /// v0.7.0 ARCH-2 FX-C2-batch5 — decide a pending action (approve /
    /// reject). Closes the missing-trait reach at `governance.rs:480` /
    /// `approvals.rs:328` / `federation_receive.rs:941`.
    ///
    /// Wire-shape contract: identical to
    /// [`MemoryStore::pending_decide`] (same `(id, approve, decided_by)`
    /// signature, same `bool` return semantics — `true` when the row
    /// transitioned from `pending`, `false` otherwise). The two names
    /// are the same operation; this alias preserves nominal parity with
    /// the SQLite primitive name (`db::decide_pending_action`) the
    /// audit doc cites.
    ///
    /// Default forwards to [`MemoryStore::pending_decide`].
    async fn decide_pending_action(
        &self,
        ctx: &CallerContext,
        id: &str,
        approve: bool,
        decided_by: &str,
    ) -> StoreResult<bool> {
        self.pending_decide(ctx, id, approve, decided_by).await
    }

    /// v0.7.0 ARCH-2 FX-C2-batch5 — outbound knowledge-graph traversal.
    /// Closes the missing-trait reach at `kg.rs:1359`.
    ///
    /// Returns up to `limit` reachable nodes from `source_id`, walking
    /// the link graph up to `max_depth` hops. `include_invalidated`
    /// lifts the default `valid_until` filter so callers can see the
    /// full historical edge graph (S45's `as_of=past` semantics). The
    /// Postgres adapter resolves AGE vs the CTE fallback at adapter
    /// connect time; SQLite uses the recursive CTE in
    /// `db::kg_query`.
    ///
    /// Default returns `UnsupportedCapability`.
    ///
    /// # Errors
    ///
    /// Returns `InvalidInput` when `max_depth` is zero or exceeds the
    /// adapter's supported ceiling. Returns `Backend` for storage errors.
    async fn kg_query(
        &self,
        _source_id: &str,
        _max_depth: usize,
        _include_invalidated: bool,
    ) -> StoreResult<Vec<KgQueryRow>> {
        Err(StoreError::UnsupportedCapability {
            capability: "KG_QUERY".to_string(),
        })
    }

    /// v0.9.0 G13-mem (#1859) — the lineage ANCESTORS of `id`: the older
    /// memories `id` was derived from, transitively, by walking the
    /// provenance edge set P = {`derived_from`, `reflects_on`,
    /// `derives_from`} source -> target up to `max_depth`. Tombstoned
    /// ancestors ARE included (a conserved lineage is the point).
    ///
    /// Default returns `UnsupportedCapability`.
    ///
    /// # Errors
    ///
    /// Returns `Backend` on storage errors; `InvalidInput` for
    /// `max_depth` outside the supported range.
    async fn lineage_ancestors(
        &self,
        _id: &str,
        _max_depth: usize,
    ) -> StoreResult<Vec<crate::models::LineageNode>> {
        Err(StoreError::UnsupportedCapability {
            capability: "LINEAGE_ANCESTORS".to_string(),
        })
    }

    /// v0.9.0 G13-mem (#1859) — the lineage DESCENDANTS of `id`: the exact
    /// reverse of [`Self::lineage_ancestors`], walking P edges target ->
    /// source to reach the newer memories derived FROM `id`.
    ///
    /// Default returns `UnsupportedCapability`.
    ///
    /// # Errors
    ///
    /// Returns `Backend` on storage errors; `InvalidInput` for
    /// `max_depth` outside the supported range.
    async fn lineage_descendants(
        &self,
        _id: &str,
        _max_depth: usize,
    ) -> StoreResult<Vec<crate::models::LineageNode>> {
        Err(StoreError::UnsupportedCapability {
            capability: "LINEAGE_DESCENDANTS".to_string(),
        })
    }

    /// v0.7.0 ARCH-2 FX-C2-batch5 — knowledge-graph timeline scan.
    /// Closes the missing-trait reach at `kg.rs:735`.
    ///
    /// Returns outbound link assertions from `source_id` ordered by
    /// `valid_from` ASC (most recent → oldest scan via tie-broken
    /// `created_at`). `since` / `until` constrain the window;
    /// `limit` caps row count. Adapters MUST drop rows whose
    /// `valid_from` is NULL — the timeline is anchored on the
    /// authoritative validity timestamp.
    ///
    /// Default returns `UnsupportedCapability`.
    ///
    /// # Errors
    ///
    /// Returns `Backend` for storage errors.
    async fn kg_timeline(
        &self,
        _source_id: &str,
        _since: Option<&str>,
        _until: Option<&str>,
        _limit: Option<usize>,
    ) -> StoreResult<Vec<KgTimelineRow>> {
        Err(StoreError::UnsupportedCapability {
            capability: "KG_TIMELINE".to_string(),
        })
    }

    /// v0.7.0 ARCH-2 FX-C2-batch5 — register a knowledge-graph entity.
    /// Closes the missing-trait reach at `kg.rs:311` (drift — postgres
    /// adapter previously bypassed the trait via a bespoke handler-side
    /// store + alias-union walk).
    ///
    /// Idempotent on `(canonical_name, namespace)`: on first call
    /// inserts an entity-tagged Memory row; on subsequent calls unions
    /// the new aliases into the existing row's
    /// `metadata.aliases` array. Returns the resolved
    /// [`crate::models::EntityRegistration`] so callers can surface
    /// `entity_id` + the post-union alias set + the `created` flag.
    ///
    /// Default returns `UnsupportedCapability`.
    ///
    /// # Errors
    ///
    /// Returns `Conflict` (mapped to 409) when a non-entity memory
    /// already claims the `(canonical_name, namespace)` tuple.
    /// Returns `Backend` for storage errors.
    async fn entity_register(
        &self,
        _ctx: &CallerContext,
        _canonical_name: &str,
        _namespace: &str,
        _aliases: &[String],
        _extra_metadata: &serde_json::Value,
        _agent_id: Option<&str>,
    ) -> StoreResult<crate::models::EntityRegistration> {
        Err(StoreError::UnsupportedCapability {
            capability: "ENTITY_REGISTER".to_string(),
        })
    }

    /// v0.7.0 ARCH-2 FX-C2-batch5 — list archived memories. Closes the
    /// archive-list reach currently going through the
    /// `list_archived_via_store` downcast hatch (`archive.rs:85`); the
    /// SAL trait method makes the read backend-blind.
    ///
    /// Returns up to `limit` archived rows skipping `offset`, ordered
    /// descending by `archived_at` (newest first). `namespace`, when
    /// set, restricts the projection to a single tenant. The wire
    /// shape mirrors `db::list_archived` on the SQLite path and
    /// `PostgresStore::list_archived` on the Postgres path — a
    /// JSON-shaped row per archived memory carrying every column on the
    /// `archived_memories` table, including the v49 14-column expansion
    /// for round-trip restore parity.
    ///
    /// Default returns `UnsupportedCapability`.
    ///
    /// # Errors
    ///
    /// Returns `Backend` for storage errors. Returns `InvalidInput`
    /// when the adapter's `limit` clamp rejects the supplied value.
    async fn list_archived(
        &self,
        _namespace: Option<&str>,
        _limit: usize,
        _offset: usize,
    ) -> StoreResult<Vec<serde_json::Value>> {
        Err(StoreError::UnsupportedCapability {
            capability: "LIST_ARCHIVED".to_string(),
        })
    }

    /// #9946 — Paged full-row read of `archived_memories` for cross-backend
    /// migration.
    ///
    /// Returns up to `limit` rows skipping `offset`, ordered deterministically
    /// by `(archived_at ASC, id ASC)` so OFFSET paging over a static source is
    /// skip- and duplicate-free (unlike display-only [`Self::list_archived`],
    /// which returns clamped JSON and omits durable columns). When `namespace`
    /// is `Some(ns)`, only rows whose `namespace = ns` are returned.
    ///
    /// Both `SqliteStore` and `PostgresStore` implement this method; neither
    /// production adapter may leave the default `UnsupportedCapability`.
    ///
    /// # Errors
    ///
    /// Returns `Backend` or `IntegrityFailed` on storage / decryption errors.
    async fn export_archived_page(
        &self,
        _namespace: Option<&str>,
        _limit: usize,
        _offset: usize,
    ) -> StoreResult<Vec<crate::portability::read::ArchivedMemoryRow>> {
        Err(StoreError::UnsupportedCapability {
            capability: "EXPORT_ARCHIVED_PAGE".to_string(),
        })
    }

    /// #9946 — Idempotent full-row write of `archived_memories` rows for
    /// cross-backend migration.
    ///
    /// Inserts each row verbatim into `archived_memories` (never into live
    /// `memories`) using primary-key conflict-ignore (`ON CONFLICT (id) DO
    /// NOTHING`) so re-runs are idempotent: an existing id is counted in
    /// `skipped` and is never overwritten or duplicated. On `Ok`,
    /// `written + skipped == rows.len()`.
    ///
    /// Both `SqliteStore` and `PostgresStore` implement this method; neither
    /// production adapter may leave the default `UnsupportedCapability`.
    ///
    /// # Errors
    ///
    /// Returns `InvalidInput`, `IntegrityFailed`, or `Backend` on validation,
    /// encryption-seal, or storage failure.
    async fn import_archived(
        &self,
        _rows: &[crate::portability::read::ArchivedMemoryRow],
    ) -> StoreResult<ArchiveImportOutcome> {
        Err(StoreError::UnsupportedCapability {
            capability: "IMPORT_ARCHIVED".to_string(),
        })
    }

    async fn archive_stats(&self) -> StoreResult<serde_json::Value> {
        Err(StoreError::UnsupportedCapability {
            capability: "ARCHIVE_STATS".to_string(),
        })
    }
}

/// #9945 (GA standard 1) — the serve loop holds `Arc<dyn MemoryStore>`.
impl dyn MemoryStore + '_ {
    /// One maintenance-loop archive retention pass.
    ///
    /// `retention` is the resolved `[storage].archive_max_days`
    /// ([`crate::config::AppConfig::archive_retention`]). `None` (the key
    /// unset, zero, negative or past [`crate::validate::MAX_DURATION_DAYS`])
    /// deletes NOTHING and returns `Ok(0)` without calling the store; a
    /// bound deletes only rows archived strictly before `now - retention`.
    /// The loop can never reach [`MemoryStore::archive_purge_all`]: this
    /// is the `PostgreSQL` twin of the `SQLite` loop's
    /// [`crate::storage::auto_purge_archive`].
    ///
    /// # Errors
    ///
    /// The error of [`MemoryStore::archive_purge`] when a bound is set.
    pub async fn retention_purge(
        &self,
        ctx: &CallerContext,
        retention: Option<crate::validate::RetentionDays>,
    ) -> StoreResult<usize> {
        match retention {
            Some(days) => self.archive_purge(ctx, days).await,
            None => Ok(0),
        }
    }
}

/// #9946 — Per-batch outcome returned by [`MemoryStore::import_archived`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ArchiveImportOutcome {
    /// Rows newly inserted into `archived_memories`.
    pub written: usize,
    /// Rows skipped because an archived row with the same `id` already existed.
    pub skipped: usize,
}

/// v0.7.0 Wave-3 Continuation 3 (Phase 20) — action class threaded
/// through the governance enforce surface. Mirrors
/// `crate::models::GovernedAction` but lives at the SAL layer so the
/// trait isn't forced to import the models crate's enum at every site.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GovernedAction {
    Store,
    Delete,
    Promote,
    /// v0.7.0 L1-8: `memory_reflect` approval gate.
    Reflect,
}

impl GovernedAction {
    /// Stable lowercase tag for the `pending_actions.action_type`
    /// column + log lines.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Store => "store",
            Self::Delete => "delete",
            Self::Promote => "promote",
            Self::Reflect => "reflect",
        }
    }
}

impl From<crate::models::GovernedAction> for GovernedAction {
    fn from(value: crate::models::GovernedAction) -> Self {
        match value {
            crate::models::GovernedAction::Store => Self::Store,
            crate::models::GovernedAction::Delete => Self::Delete,
            crate::models::GovernedAction::Promote => Self::Promote,
            crate::models::GovernedAction::Reflect => Self::Reflect,
        }
    }
}

/// v0.7.0 Wave-3 Continuation 3 (Phase 20) — outcome of a single
/// governance approval call. Mirrors the legacy
/// `crate::db::ApproveOutcome` so the trait surface and the sqlite
/// `db::*` free-function path can share a wire shape.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ApproveOutcome {
    /// The action transitioned to `approved` and is ready for the
    /// caller to execute its payload.
    Approved,
    /// The action remains `pending` (Consensus quorum not yet met).
    /// `votes` is the count of unique voters; `quorum` is the target.
    Pending { votes: usize, quorum: u32 },
    /// The vote was rejected. `reason` is human-readable.
    Rejected(String),
}

/// v1.0.0 #3448 — outcome of a single governance REJECT (veto) call.
///
/// Mirrors [`crate::storage::RejectOutcome`] (#3388) so the trait surface and
/// the sqlite `db::*` free-function path share a wire shape, exactly as
/// [`ApproveOutcome`] does for approve. `Refused` is about the CALLER (not an
/// eligible approver — the row is untouched and still `pending`); `Rejected`
/// is about the ACTION (vetoed, now `rejected`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RejectOutcome {
    /// No `pending` row with this id (absent, or already decided). Surfaces as
    /// the 404 "not found or already decided" envelope, NOT as a refusal.
    NotFound,
    /// The caller is not an eligible approver under this action's namespace
    /// policy; the pending action is UNCHANGED.
    Refused(String),
    /// The pending action was vetoed and is now `rejected`.
    Rejected,
}

/// Partial-update payload. `None` means "leave this field alone" —
/// serde `Option<Option<T>>` gymnastics are out of scope for v0.6.0.0.
#[derive(Debug, Default, Clone)]
pub struct UpdatePatch {
    pub title: Option<String>,
    pub content: Option<String>,
    pub tier: Option<Tier>,
    pub namespace: Option<String>,
    pub tags: Option<Vec<String>>,
    pub priority: Option<i32>,
    pub confidence: Option<f64>,
    pub metadata: Option<serde_json::Value>,
    /// v0.7.0 Provenance Gap 2 (#906) — opt-in source_uri patch.
    /// `None` leaves the stored value untouched (COALESCE semantics
    /// on the SQL layer). `Some("scheme:payload")` rewrites the row's
    /// `source_uri` verbatim (rename / scheme migration / bad-data
    /// correction). Validated via `crate::validate::validate_source_uri`
    /// before reaching the storage layer; the storage layer trusts the
    /// patch as already-validated.
    pub source_uri: Option<String>,
    /// v1.0.0 #1834 — opt-in claim-bitemporal `valid_until` patch. `None`
    /// leaves the stored value untouched (COALESCE on the SQL layer); `Some(v)`
    /// closes or moves the claim's VALID interval. `valid_from` is IMMUTABLE
    /// (never in this patch — the genesis assertion instant). Validated via
    /// `crate::validate::validate_valid_at` before reaching storage.
    pub valid_until: Option<String>,
    /// v0.7.0 #1423 — opt-in expires_at patch. Pre-#1423 the postgres
    /// PUT handler silently dropped `body.expires_at` because this
    /// field didn't exist on the patch — `UpdateMemory.expires_at`
    /// flowed in from the wire, the postgres `app.store.update`
    /// branch built an `UpdatePatch` without it, and the SQL UPDATE
    /// never touched the `expires_at` column. `None` leaves stored
    /// value untouched (COALESCE semantics on the SQL layer);
    /// `Some(s)` where `s` is an RFC3339 timestamp string rewrites
    /// it. Validated by the handler / caller before reaching storage.
    pub expires_at: Option<String>,
    /// v0.8.0 Pillar 2 (#1726) — opt-in lifecycle transition target.
    /// `None` leaves the stored `lifecycle_state` untouched; `Some(state)`
    /// requests the transition, enforced against the stored state via
    /// [`crate::models::LifecycleState::can_transition_to`] in the adapter
    /// update path (an illegal edge — e.g. `open → done`, or a move out of
    /// a terminal — surfaces as [`StoreError::InvalidTransition`] → HTTP
    /// 409). A request equal to the stored state is an idempotent no-op.
    pub lifecycle_state: Option<crate::models::LifecycleState>,
}

/// #1727 (v0.8.0) — stable action label for the
/// [`MemoryStore::undo_in_place_edit`] governance / `PermissionDenied`
/// envelope. Single SSOT so the sqlite + postgres adapters cannot drift
/// (and the hardcoded-literal gate stays green).
pub const UNDO_IN_PLACE_EDIT_ACTION: &str = "undo_in_place_edit";

/// v1.0.0 #3175 — the `action` an [`StoreError::PermissionDenied`]
/// envelope names when [`MemoryStore::execute_pending_action`] refuses an
/// approver-on-behalf laundering attempt (S5-H4).
pub const EXECUTE_PENDING_ACTION: &str = "execute_pending_action";

/// #4023 — the `action` an [`StoreError::PermissionDenied`] envelope names when
/// [`MemoryStore::merge_inbound_authorized`] refuses a federation merge whose
/// locked row sits outside the pushing peer's namespace scope.
pub const FEDERATION_MERGE_INBOUND: &str = "federation_merge_inbound";
/// #9140 — capability tag of the default (refusing)
/// [`MemoryStore::federation_nonce_claim`].
pub const FEDERATION_NONCE_CLAIM_CAPABILITY: &str = "FEDERATION_NONCE_CLAIM";

/// #4447 — the `action` of the [`StoreError::PermissionDenied`] envelope the
/// `apply_remote_*_authorized` methods return when the in-transaction re-check
/// refuses a federation by-id write (one per lane).
pub const FEDERATION_APPLY_DELETION: &str = "federation_apply_deletion";
/// See [`FEDERATION_APPLY_DELETION`] (`archives[]`).
pub const FEDERATION_APPLY_ARCHIVE: &str = "federation_apply_archive";
/// See [`FEDERATION_APPLY_DELETION`] (`restores[]`).
pub const FEDERATION_APPLY_RESTORE: &str = "federation_apply_restore";
/// See [`FEDERATION_APPLY_DELETION`] (`links[]`).
pub const FEDERATION_APPLY_LINK: &str = "federation_apply_link";

/// #1727 (v0.8.0) — outcome of an [`MemoryStore::undo_in_place_edit`]
/// call: enough before/after detail to render a dry-run diff and to
/// confirm an applied undo.
///
/// `applied` is `true` only when the live row was actually re-written
/// from the `in_place_edit` snapshot. It is `false` for a dry-run
/// preview (the diff is populated, nothing is written) AND for the
/// "no snapshot to undo" case (the before/after fields then mirror the
/// live row unchanged — see [`MemoryStore::undo_in_place_edit`]).
///
/// `after_version` is `Some(before_version + 1)` on an applied undo
/// (the in-place update path bumps `version` monotonically) and `None`
/// otherwise.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UndoOutcome {
    /// `true` iff the live row was re-written from the snapshot.
    pub applied: bool,
    /// The memory id the undo targeted.
    pub id: String,
    /// `version` of the live row BEFORE the undo (the value the apply
    /// asserts as `expected_version`).
    pub before_version: i64,
    /// `version` of the live row AFTER an applied undo
    /// (`before_version + 1`), or `None` on a dry-run / no-op.
    pub after_version: Option<i64>,
    /// Live row's title BEFORE the undo.
    pub before_title: String,
    /// Title the undo restores (from the snapshot); equal to
    /// `before_title` when there is no snapshot.
    pub after_title: String,
    /// Live row's content BEFORE the undo.
    pub before_content: String,
    /// Content the undo restores (from the snapshot); equal to
    /// `before_content` when there is no snapshot.
    pub after_content: String,
}

/// Report produced by `verify`.
///
/// **Important**: as of v0.6.0 neither the SQLite nor the Postgres
/// adapter performs cryptographic signature verification. `verify()`
/// is a structural-integrity check only (empty fields / missing
/// metadata keys / schema-level sanity). The \`signature_verified\`
/// flag reports whether real signature verification was performed —
/// always \`false\` today; will flip to \`true\` once Task 1.4 (signed
/// memories) lands. Callers MUST NOT treat \`integrity_ok: true\`
/// as a trust signal; only \`signature_verified: true\` carries that
/// weight. (#302 item 5.)
#[derive(Debug, Clone)]
pub struct VerifyReport {
    pub memory_id: String,
    pub integrity_ok: bool,
    pub findings: Vec<String>,
    /// True iff the adapter performed a real cryptographic signature
    /// verification and it passed. `SQLite` (#10040 NOTICE 4c / E-3, #10111):
    /// the in-row seal verifies against the owner's out-of-database anchored
    /// key (current or retired within its validity window) AND the one
    /// row-attestation verifier finds no defect in the store. `PostgreSQL`
    /// reports false until its attestation funnel lands (#10040 C-9).
    pub signature_verified: bool,
    /// v0.9.0 G8 (#1825) — `Some(true)` when the row's `cid` was verified
    /// against its stored `cid_genesis` pre-image and matched; `Some(false)`
    /// when the recomputed BLAKE3 address did NOT match (partial corruption
    /// of `cid` or `cid_genesis`); `None` when no cid check ran (`cid IS
    /// NULL`, or `cid_genesis IS NULL` — e.g. a forgotten row's erased
    /// pre-image). This is PARTIAL-corruption detection only, NOT
    /// at-rest forgery-evidence (a consistent re-forge of both columns
    /// passes — see [`crate::identity::cid`]).
    pub cid_ok: Option<bool>,
    /// v0.9.0 G8 (#1825) — a human-readable `stored … recomputed …`
    /// description when `cid_ok == Some(false)`, else `None`.
    pub cid_mismatch: Option<String>,
}

/// v0.7.0 Continuation 6 — filter shape for [`MemoryStore::verify_link`].
///
/// Mirrors the wire shape of `POST /api/v1/links/verify`: callers can
/// scope the verify by `(source_id, target_id)` (the canonical link
/// composite key minus relation, which is rarely known up-front), or by
/// the rowid-style `link_id` when the cert harness already has it. At
/// least one of `(source_id, target_id)` OR `link_id` MUST be set —
/// adapters return [`StoreError::InvalidInput`] otherwise.
///
/// `target_id` is optional even when `source_id` is set: an unset
/// `target_id` requests the first outbound link from `source_id`,
/// matching the cert harness's "verify a link this memory authored"
/// posture.
#[derive(Debug, Clone, Default)]
pub struct VerifyFilter {
    /// Source memory id. Required unless `link_id` is set.
    pub source_id: Option<String>,
    /// Target memory id. Optional when `source_id` is set — the adapter
    /// resolves the first outbound link from `source_id`.
    pub target_id: Option<String>,
    /// Internal link rowid. When set, takes precedence over
    /// `(source_id, target_id)`. Format is adapter-specific.
    pub link_id: Option<String>,
}

/// v0.7.0 Continuation 6 — report produced by [`MemoryStore::verify_link`].
///
/// Wire shape mirrors what the cert harness expects from
/// `POST /api/v1/links/verify`: `{verified, attest_level,
/// signature_present, observed_by}`. `verified` is `true` iff the link
/// row was found AND, when a signature is present, the adapter ran a
/// real cryptographic verify against the enrolled peer public key.
/// `attest_level` is the link's stored level (`unsigned` |
/// `self_signed` | `peer_attested`) — same vocabulary as the SQLite
/// `db::create_link_signed` write path. `signature_present` is `true`
/// when the link carries a signature blob; `observed_by` is the agent
/// id that signed (or `None` for unsigned).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VerifyLinkReport {
    /// Source memory id of the link that was verified.
    pub source_id: String,
    /// Target memory id of the link that was verified.
    pub target_id: String,
    /// Relation tag (e.g. `"related_to"`).
    pub relation: String,
    /// True when the link exists AND, if a signature is present, the
    /// signature verifies against the enrolled peer key. False when the
    /// link is missing OR the signature is present but does not verify.
    pub verified: bool,
    /// Attest level stored on the row: `unsigned` | `self_signed` |
    /// `peer_attested`.
    pub attest_level: String,
    /// True when the row carries a signature blob.
    pub signature_present: bool,
    /// Agent id that signed the row, or `None` for unsigned links.
    pub observed_by: Option<String>,
    /// #3064 — `valid_from` of the link row, surfaced as MCP
    /// `memory_verify.signed_at` on a successful *cryptographic*
    /// re-verify (`verified && signature_present`). `None` when the row
    /// is unsigned / unverified (matches the sqlite MCP handler).
    /// `serde(default)` so older JSON without the field still
    /// deserializes (PERF-15 / additive Option).
    #[serde(default)]
    pub signed_at: Option<String>,
    /// Diagnostic findings — non-fatal observations populated by the
    /// adapter (e.g. "signature blob present but no enrolled peer key
    /// for observed_by"). Empty on a clean verify.
    pub findings: Vec<String>,
}

/// #3064 batch B — one inbound `reflects_on` dependent of an
/// invalidated reflection. Wire `{id, namespace}` on MCP/HTTP
/// `memory_dependents_of_invalidated`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InvalidationDependent {
    /// Dependent memory id (the `source_id` of the `reflects_on` edge).
    pub id: String,
    /// Namespace of that dependent row.
    pub namespace: String,
}

/// #3064 batch C — one outbound `reflects_on` edge for export.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutboundReflectsOn {
    /// Target memory id of the `reflects_on` edge.
    pub target_id: String,
    /// Stored `attest_level` (`unsigned` when the column is NULL).
    pub attest_level: String,
    /// Edge `created_at` (canonical micros+Z on postgres).
    pub created_at: String,
}

/// #10142 — a reflection memory and its outbound `reflects_on` edges, both
/// proven visible and unsealed inside ONE read snapshot before any at-rest
/// decryption.
#[derive(Debug, Clone)]
pub struct ReflectionExportBundle {
    /// The verified unsealed reflection memory.
    pub reflection: Memory,
    /// Outbound `reflects_on` edges whose target memories were verified visible
    /// and unsealed in the same read snapshot.
    pub edges: Vec<OutboundReflectsOn>,
}

/// #3064 batch D — one I4 replay union row (link + transcript
/// metadata, no decompressed blob). HTTP fetches content via
/// [`MemoryStore::fetch_transcript_content`] under the verbose rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReplayTranscriptEntry {
    /// Memory id the I2 link was discovered through.
    pub memory_id: String,
    /// Transcript row id.
    pub transcript_id: String,
    /// Transcript namespace (K9 permission scope).
    pub namespace: String,
    /// Transcript `created_at` (sqlite TEXT rfc3339; postgres
    /// TIMESTAMPTZ rendered with `DateTime::to_rfc3339`, matching
    /// sqlite `transcripts::store` — not `render_canonical_utc`).
    pub created_at: String,
    /// Compressed blob size in bytes.
    pub compressed_size: i64,
    /// Decompressed size in bytes.
    pub original_size: i64,
    /// Optional span start into the decompressed transcript.
    pub span_start: Option<i64>,
    /// Optional span end into the decompressed transcript.
    pub span_end: Option<i64>,
}

/// #1579 A4 — SAL-level embedding-backfill sweep. Drains every row the
/// adapter reports as unembedded ([`MemoryStore::list_unembedded`]) in
/// bounded `batch_size` chunks: embed via [`crate::embeddings::Embed::embed_batch`],
/// persist via [`MemoryStore::set_embeddings_batch`] (one transaction
/// per chunk — F5.6 bounded-batch semantics), repeat until the scan
/// comes back empty. Returns the total number of rows written.
///
/// This is the serve-daemon twin of the MCP-boot
/// [`crate::mcp::run_embedding_backfill_with_batch_size`] (which is
/// rusqlite-`Connection`-bound and therefore never ran on
/// postgres-backed daemons — the #1579 A4 root cause). v1.0.0 #2639:
/// both production adapters implement the scan (`PostgresStore` and
/// `SqliteStore`); the trait default REFUSES (`UnsupportedCapability`)
/// rather than answering empty. Spawning this on `serve` boot is the
/// HTTP-sqlite backfill path that the MCP-stdio sweep never covered.
///
/// **Failure semantics** mirror the MCP twin: a per-chunk embedder or
/// writer fault is logged and the sweep STOPS (rather than skipping —
/// a failed chunk would be re-scanned by the next pass and spin the
/// loop forever); the remaining rows are retried on the next daemon
/// boot. A zero-progress pass also terminates the loop defensively.
/// Nothing propagates — the sweep must never block daemon readiness.
pub async fn run_embedding_backfill_on_store(
    store: &dyn MemoryStore,
    ctx: &CallerContext,
    emb: &dyn crate::embeddings::Embed,
    batch_size: usize,
) -> usize {
    // Defensive: a zero chunk size would make the scan a no-op loop.
    // Same coercion as the MCP twin (`chunks(0)` panics there; here a
    // `LIMIT 0` scan would return empty and silently skip the sweep).
    let batch_size = if batch_size == 0 {
        crate::mcp::DEFAULT_EMBED_BACKFILL_BATCH_SIZE
    } else {
        batch_size
    };

    let mut total = 0usize;
    loop {
        let chunk = match store.list_unembedded(ctx, batch_size).await {
            Ok(rows) => rows,
            Err(e) => {
                tracing::warn!("embedding backfill: unembedded scan failed: {e} (sweep stopped)");
                break;
            }
        };
        if chunk.is_empty() {
            break;
        }

        let texts: Vec<String> = chunk
            .iter()
            .map(|(_, t, c)| crate::embeddings::embedding_document(t, c))
            .collect();
        let text_refs: Vec<&str> = texts.iter().map(String::as_str).collect();
        let embeddings = match emb.embed_batch(&text_refs) {
            Ok(v) => v,
            Err(e) => {
                tracing::warn!(
                    "embedding backfill: embed_batch failed for chunk of {} rows: {e} \
                     (sweep stopped; remaining rows retry on next boot)",
                    chunk.len()
                );
                break;
            }
        };
        // Defensive: a well-behaved embedder returns one vector per
        // input. Misalignment would pair ids with the wrong vectors —
        // stop rather than corrupt semantic recall.
        if embeddings.len() != chunk.len() {
            tracing::warn!(
                "embedding backfill: embed_batch returned {} vectors for {} inputs (sweep stopped)",
                embeddings.len(),
                chunk.len()
            );
            break;
        }

        let entries: Vec<(String, Vec<f32>)> = chunk
            .iter()
            .zip(embeddings)
            .map(|((id, _, _), v)| (id.clone(), v))
            .collect();
        // #2167 — stamp every backfilled vector with the LIVE embedder's space.
        let space = emb.space_fingerprint();
        let written = match store.set_embeddings_batch(ctx, &entries, &space).await {
            Ok(n) => n,
            Err(e) => {
                tracing::warn!(
                    "embedding backfill: set_embeddings_batch failed for chunk of {} rows: {e} \
                     (sweep stopped; remaining rows retry on next boot)",
                    entries.len()
                );
                break;
            }
        };
        total += written;
        tracing::info!(
            "embedding backfill: wrote {written}/{} embeddings this pass ({total} total)",
            entries.len()
        );
        if written == 0 {
            // Zero-progress guard: the same rows would be re-scanned
            // forever. Terminate; next boot retries.
            tracing::warn!(
                "embedding backfill: zero-progress pass on {} candidate row(s); sweep stopped",
                chunk.len()
            );
            break;
        }
    }
    total
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn caller_context_builder_defaults() {
        let ctx = CallerContext::for_agent("alice");
        assert_eq!(ctx.agent_id, "alice");
        assert!(ctx.as_agent.is_none());
        assert!(ctx.request_id.is_none());
        // v0.9.0 G10.1 (#1827) — byte-identical legacy default: no
        // capability token unless the edge attached one.
        assert!(ctx.capability.is_none());
        assert!(
            CallerContext::for_admin("op").capability.is_none(),
            "admin contexts carry no implicit capability"
        );
        assert!(
            CallerContext::for_admin_checked("t", false)
                .capability
                .is_none(),
            "checked constructor defaults capability to None on both arms"
        );
    }

    #[test]
    fn caller_context_with_capability_attaches_and_detaches() {
        // v0.9.0 G10.1 (#1827) — builder round trip. The token content
        // is irrelevant here; construct a minimal one directly.
        let tok = crate::governance::capability::CapabilityToken {
            v: crate::governance::capability::CAPABILITY_VERSION,
            issuer: "ai:iss".to_string(),
            root_id: "rid".to_string(),
            root_caveats: Vec::new(),
            root_sig: vec![0u8; 64],
            ext_caveats: Vec::new(),
            tag: vec![0u8; 32],
        };
        let ctx = CallerContext::for_agent("alice").with_capability(Some(tok.clone()));
        assert_eq!(ctx.capability.as_ref(), Some(&tok));
        let ctx2 = ctx.with_capability(None);
        assert!(ctx2.capability.is_none(), "None is the identity");
    }

    #[test]
    fn pool_config_default_equals_named_constants() {
        let d = PoolConfig::default();
        assert_eq!(d.max_connections, DEFAULT_MAX_CONNECTIONS);
        assert_eq!(d.min_connections, DEFAULT_MIN_CONNECTIONS);
        assert_eq!(d.acquire_timeout_secs, DEFAULT_ACQUIRE_TIMEOUT_SECS);
        // Documented compiled defaults (ARCHITECTURE_REFERENCE.md env table + enterprise
        // deployment §5.6): min=2, max=16, acquire-timeout=30s.
        assert_eq!(d.max_connections, 16);
        assert_eq!(d.min_connections, 2);
        assert_eq!(d.acquire_timeout_secs, 30);
    }

    #[test]
    fn capabilities_bitflags_compose() {
        let caps = Capabilities::TRANSACTIONS | Capabilities::DURABLE;
        assert!(caps.contains(Capabilities::TRANSACTIONS));
        assert!(caps.contains(Capabilities::DURABLE));
        assert!(!caps.contains(Capabilities::NATIVE_VECTOR));
    }

    #[test]
    fn store_error_display_is_human_readable() {
        let err = StoreError::NotFound {
            id: "abc".to_string(),
        };
        assert_eq!(err.to_string(), "memory not found: abc");
        let err = StoreError::PermissionDenied {
            action: "read".to_string(),
            target: "memory/abc".to_string(),
            reason: "row-level ACL".to_string(),
        };
        assert!(err.to_string().contains("read"));
        assert!(err.to_string().contains("row-level ACL"));
    }

    #[test]
    fn default_begin_transaction_errors() {
        // The default trait method returns UnsupportedCapability;
        // adapters that actually support txns override it. This is
        // checked indirectly — adapters without an override will
        // surface the error via this variant when called.
        let err = StoreError::UnsupportedCapability {
            capability: "TRANSACTIONS".to_string(),
        };
        assert!(err.to_string().contains("TRANSACTIONS"));
    }

    #[test]
    fn filter_defaults_are_empty() {
        let f = Filter::default();
        assert!(f.namespace.is_none());
        assert!(f.tier.is_none());
        assert!(f.tags_any.is_empty());
    }

    #[test]
    fn kg_backend_serializes_snake_case() {
        // Wire-shape contract: `kg_backend` is always projected as the
        // lowercase tag so the capabilities surface, doctor report, and
        // log lines can never drift from the enum.
        let cte = serde_json::to_string(&KgBackend::Cte).unwrap();
        let age = serde_json::to_string(&KgBackend::Age).unwrap();
        assert_eq!(cte, "\"cte\"");
        assert_eq!(age, "\"age\"");

        // Round-trip via deserialize so the same strings parse back.
        let cte_round: KgBackend = serde_json::from_str("\"cte\"").unwrap();
        let age_round: KgBackend = serde_json::from_str("\"age\"").unwrap();
        assert_eq!(cte_round, KgBackend::Cte);
        assert_eq!(age_round, KgBackend::Age);
    }

    #[test]
    fn kg_backend_as_str_matches_display() {
        // `Display` and `as_str` must agree — log lines and the doctor
        // report use whichever is closer to hand and must produce the
        // same bytes.
        assert_eq!(KgBackend::Cte.as_str(), "cte");
        assert_eq!(KgBackend::Age.as_str(), "age");
        assert_eq!(format!("{}", KgBackend::Cte), "cte");
        assert_eq!(format!("{}", KgBackend::Age), "age");
    }

    // ---------------------------------------------------------------------
    // L0.7-6 Tier E coverage — pin every trait-default method to the
    // documented `UnsupportedCapability` / fallthrough behavior via a
    // minimal mock adapter that only implements the trait-required
    // methods. Without these tests the default-method bodies are
    // unreachable from any cargo-test path.
    // ---------------------------------------------------------------------

    use crate::models::{AgentRegistration, Memory, MemoryLink, Tier};
    use async_trait::async_trait;

    /// Minimal mock adapter that implements only the trait-required
    /// methods. Every default-bodied method on `MemoryStore` is exercised
    /// through this adapter so the default bodies have coverage.
    struct MinimalStore;

    fn dummy_memory(id: &str) -> Memory {
        Memory {
            cid: None,
            valid_from: None,
            valid_until: None,
            id: id.to_string(),
            tier: Tier::Mid,
            namespace: "mock".to_string(),
            title: "mock title".to_string(),
            content: "mock content".to_string(),
            tags: vec![],
            priority: 5,
            confidence: 1.0,
            source: "mock".to_string(),
            access_count: 0,
            created_at: chrono::Utc::now().to_rfc3339(),
            updated_at: chrono::Utc::now().to_rfc3339(),
            last_accessed_at: None,
            expires_at: None,
            metadata: serde_json::json!({"agent_id": "alice"}),
            reflection_depth: 0,
            memory_kind: crate::models::MemoryKind::Observation,
            entity_id: None,
            persona_version: None,
            citations: Vec::new(),
            source_uri: None,
            source_span: None,
            confidence_source: crate::models::ConfidenceSource::CallerProvided,
            confidence_signals: None,
            confidence_decayed_at: None,
            version: 1,
            lifecycle_state: crate::models::LifecycleState::Open,
        }
    }

    #[async_trait]
    impl MemoryStore for MinimalStore {
        async fn read_atom_columns(
            &self,
            _ctx: &crate::store::CallerContext,
            _ids: &[String],
        ) -> crate::store::StoreResult<Vec<crate::portability::dto::AtomColumnsDto>> {
            Err(crate::store::StoreError::UnsupportedCapability {
                capability: "READ_ATOM_COLUMNS".to_string(),
            })
        }

        async fn apply_atom_columns(
            &self,
            _ctx: &crate::store::CallerContext,
            _entries: &[crate::portability::dto::AtomColumnsDto],
        ) -> crate::store::StoreResult<crate::portability::atom_columns::AtomColumnsApplied>
        {
            Err(crate::store::StoreError::UnsupportedCapability {
                capability: "APPLY_ATOM_COLUMNS".to_string(),
            })
        }

        async fn import_rows(
            &self,
            _ctx: &crate::store::CallerContext,
            _req: crate::store::AdminImportRequest,
        ) -> crate::store::StoreResult<crate::store::AdminImportOutcome> {
            Err(crate::store::StoreError::UnsupportedCapability {
                capability: "IMPORT_ROWS".to_string(),
            })
        }

        fn capabilities(&self) -> Capabilities {
            Capabilities::DURABLE
        }
        async fn store(&self, _ctx: &CallerContext, mem: &Memory) -> StoreResult<String> {
            Ok(mem.id.clone())
        }
        async fn get(&self, _ctx: &CallerContext, id: &str) -> StoreResult<Memory> {
            if id == "exists" {
                Ok(dummy_memory(id))
            } else {
                Err(StoreError::NotFound { id: id.to_string() })
            }
        }
        async fn update(
            &self,
            _ctx: &CallerContext,
            _id: &str,
            _patch: UpdatePatch,
        ) -> StoreResult<()> {
            Ok(())
        }
        async fn delete(&self, _ctx: &CallerContext, _id: &str) -> StoreResult<()> {
            Ok(())
        }
        async fn list(&self, _ctx: &CallerContext, _filter: &Filter) -> StoreResult<Vec<Memory>> {
            Ok(vec![dummy_memory("listed")])
        }
        async fn search(
            &self,
            _ctx: &CallerContext,
            _query: &str,
            _filter: &Filter,
        ) -> StoreResult<Vec<Memory>> {
            Ok(vec![dummy_memory("searched")])
        }
        async fn verify(&self, _ctx: &CallerContext, id: &str) -> StoreResult<VerifyReport> {
            Ok(VerifyReport {
                memory_id: id.to_string(),
                integrity_ok: true,
                findings: vec![],
                signature_verified: false,
                cid_ok: None,
                cid_mismatch: None,
            })
        }
        async fn link(&self, _ctx: &CallerContext, _link: &MemoryLink) -> StoreResult<()> {
            Ok(())
        }
        async fn list_links(&self, _ns: Option<&str>) -> StoreResult<Vec<MemoryLink>> {
            Ok(vec![])
        }
        async fn register_agent(
            &self,
            _ctx: &CallerContext,
            _agent: &AgentRegistration,
        ) -> StoreResult<()> {
            Ok(())
        }
    }

    #[tokio::test]
    async fn default_schema_version_returns_zero() {
        let s = MinimalStore;
        assert_eq!(s.schema_version().await.expect("schema_version"), 0);
    }

    /// v1.0.0 #2638 (was: `default_store_with_embedding_falls_through_to_store`)
    /// — the default no longer forwards to `store` while DROPPING `embedding`
    /// + `space`. Reporting SUCCESS for a write that discarded a data-bearing
    /// argument is the #2444 false-success class; an adapter that cannot
    /// persist the vector must refuse so the vector cannot be lost.
    #[tokio::test]
    async fn default_store_with_embedding_refuses_rather_than_dropping_the_vector_2638() {
        let s = MinimalStore;
        let ctx = CallerContext::for_agent("alice");
        let mem = dummy_memory("with-emb");
        match s
            .store_with_embedding(&ctx, &mem, Some(&[0.1_f32, 0.2, 0.3]), Some("test#none"))
            .await
        {
            Err(StoreError::UnsupportedCapability { capability }) => {
                assert_eq!(capability, "STORE_WITH_EMBEDDING");
            }
            Err(other) => panic!("expected UnsupportedCapability, got: {other}"),
            Ok(id) => panic!("returned success ({id}) while discarding the embedding"),
        }
    }

    /// v1.0.0 #2638 — the batch default no longer loops `store`, which
    /// silently downgraded the documented ALL-OR-NOTHING contract to
    /// PARTIALLY-APPLIED under an unchanged response shape.
    #[tokio::test]
    async fn default_store_batch_refuses_rather_than_approximating_atomicity_2638() {
        let s = MinimalStore;
        let ctx = CallerContext::for_agent("alice");
        let batch = [dummy_memory("batch-a"), dummy_memory("batch-b")];
        match s.store_batch(&ctx, &batch).await {
            Err(StoreError::UnsupportedCapability { capability }) => {
                assert_eq!(capability, "STORE_BATCH");
            }
            Err(other) => panic!("expected UnsupportedCapability, got: {other}"),
            Ok(ids) => panic!(
                "returned success ({} id(s)) for a contract it cannot honour",
                ids.len()
            ),
        }
    }

    #[tokio::test]
    async fn default_update_embedding_refuses_rather_than_dropping_the_vector_3242() {
        let s = MinimalStore;
        let ctx = CallerContext::for_agent("alice");
        match s
            .update_embedding(
                &ctx,
                "any",
                Some(&[0.5_f32]),
                &crate::embeddings::embedding_space_fingerprint("test-space"),
            )
            .await
        {
            Err(StoreError::UnsupportedCapability { capability }) => {
                assert_eq!(capability, "UPDATE_EMBEDDING");
            }
            Err(other) => panic!("expected UnsupportedCapability, got: {other}"),
            Ok(()) => panic!("returned success while discarding the embedding"),
        }
    }

    #[tokio::test]
    async fn default_execute_pending_action_unsupported() {
        let s = MinimalStore;
        let ctx = CallerContext::for_agent("alice");
        let err = s.execute_pending_action(&ctx, "any").await.unwrap_err();
        assert!(matches!(err, StoreError::UnsupportedCapability { .. }));
    }

    #[tokio::test]
    async fn default_lineage_walks_unsupported_1859() {
        // v0.9.0 G13-mem (#1859) — adapters that don't implement the
        // lineage-DAG walk surface report UnsupportedCapability from the
        // trait defaults (sqlite + postgres both override).
        let s = MinimalStore;
        let err = s.lineage_ancestors("any", 3).await.unwrap_err();
        assert!(matches!(err, StoreError::UnsupportedCapability { .. }));
        let err = s.lineage_descendants("any", 3).await.unwrap_err();
        assert!(matches!(err, StoreError::UnsupportedCapability { .. }));
    }

    #[tokio::test]
    async fn default_undo_in_place_edit_unsupported() {
        // #1727 — adapters that don't implement the undo surface (in-memory /
        // test mocks) return UnsupportedCapability from the default body.
        let s = MinimalStore;
        let ctx = CallerContext::for_agent("alice");
        let err = s.undo_in_place_edit(&ctx, "any", false).await.unwrap_err();
        assert!(matches!(err, StoreError::UnsupportedCapability { .. }));
    }

    #[tokio::test]
    async fn default_begin_transaction_returns_unsupported() {
        let s = MinimalStore;
        let ctx = CallerContext::for_agent("alice");
        // Box<dyn Transaction> is not Debug; map_err to a Debug-friendly
        // String first so we can call expect_err / matches! cleanly.
        let result = s.begin_transaction(&ctx).await.map(|_| "got txn");
        let err = match result {
            Ok(_) => panic!("expected UnsupportedCapability"),
            Err(e) => e,
        };
        assert!(matches!(err, StoreError::UnsupportedCapability { .. }));
    }

    #[tokio::test]
    async fn default_link_signed_forwards_and_reports_unsigned() {
        let s = MinimalStore;
        let ctx = CallerContext::for_agent("alice");
        let link = MemoryLink {
            source_id: "a".to_string(),
            target_id: "b".to_string(),
            relation: crate::models::MemoryLinkRelation::RelatedTo,
            created_at: chrono::Utc::now().to_rfc3339(),
            valid_from: None,
            valid_until: None,
            observed_by: None,
            signature: None,
            attest_level: None,
            source_cid: None,
            target_cid: None,
        };
        let level = s
            .link_signed(&ctx, &link, None)
            .await
            .expect("default link_signed");
        assert_eq!(level, "unsigned");
    }

    #[tokio::test]
    async fn default_apply_remote_memory_unsupported() {
        let s = MinimalStore;
        let ctx = CallerContext::for_agent("alice");
        let err = s
            .apply_remote_memory(&ctx, &dummy_memory("rem"))
            .await
            .unwrap_err();
        assert!(matches!(err, StoreError::UnsupportedCapability { .. }));
    }

    #[tokio::test]
    async fn default_list_memories_updated_since_unsupported() {
        let s = MinimalStore;
        let err = s.list_memories_updated_since(None, 10).await.unwrap_err();
        assert!(matches!(err, StoreError::UnsupportedCapability { .. }));
    }

    #[tokio::test]
    async fn default_v07_v08_capability_methods_report_documented_defaults() {
        // #1709 SHIP-HARDEN — pin the SAL default bodies for the v0.7.x +
        // v0.8.0 capability methods a minimal in-memory adapter does not
        // implement: unsupported reads/writes surface `UnsupportedCapability`,
        // while the recall-ledger writes are permissive no-ops (`Ok(0)` /
        // `Ok(None)`) so a non-ledger adapter round-trips cleanly.
        let s = MinimalStore;
        let ctx = CallerContext::for_agent("alice");

        // Unsupported-capability read/write defaults.
        assert!(matches!(
            s.get_links_for_anchor("anchor").await.unwrap_err(),
            StoreError::UnsupportedCapability { .. }
        ));
        assert!(matches!(
            s.get_reflection_origin("rid").await.unwrap_err(),
            StoreError::UnsupportedCapability { .. }
        ));
        assert!(matches!(
            s.list_recall_observations(
                crate::observations::ObservationScope::All,
                None,
                None,
                None,
                None,
                10
            )
            .await
            .unwrap_err(),
            StoreError::UnsupportedCapability { .. }
        ));
        assert!(matches!(
            s.revoke_agent_pubkey(&ctx, "agent").await.unwrap_err(),
            StoreError::UnsupportedCapability { .. }
        ));
        assert!(matches!(
            s.lease_sweep_expired(0).await.unwrap_err(),
            StoreError::UnsupportedCapability { .. }
        ));
        // v0.9.0 G13 (#1828) — identity-lineage defaults are LOUD
        // (Unsupported), never silently-dropped successions.
        let genesis = crate::identity::lineage::LineageRecord::genesis(
            "agent",
            "k0-b64",
            None,
            "2026-06-30T00:00:00+00:00",
        );
        assert!(matches!(
            s.append_lineage_record(&ctx, "agent", &genesis, &[0u8; 64])
                .await
                .unwrap_err(),
            StoreError::UnsupportedCapability { .. }
        ));
        assert!(matches!(
            s.read_lineage("agent").await.unwrap_err(),
            StoreError::UnsupportedCapability { .. }
        ));
        assert!(matches!(
            s.lineage_witness_hashes("agent").await.unwrap_err(),
            StoreError::UnsupportedCapability { .. }
        ));
        assert!(matches!(
            s.current_authoritative_key("agent").await.unwrap_err(),
            StoreError::UnsupportedCapability { .. }
        ));

        // Permissive defaults.
        assert_eq!(s.agent_pubkey("agent").await.expect("agent_pubkey"), None);
        assert_eq!(
            s.record_recall_observation("rid", &[], None, None)
                .await
                .expect("record_recall_observation default"),
            0
        );
        assert_eq!(
            s.mark_recall_consumed("rid", &[], "alice", None)
                .await
                .expect("mark_recall_consumed default"),
            0
        );
        assert_eq!(
            s.recall_observation_gc(7)
                .await
                .expect("recall_observation_gc default"),
            0
        );
    }

    #[tokio::test]
    async fn default_apply_remote_link_forwards_to_link() {
        let s = MinimalStore;
        let ctx = CallerContext::for_agent("alice");
        let link = MemoryLink {
            source_id: "a".to_string(),
            target_id: "b".to_string(),
            relation: crate::models::MemoryLinkRelation::RelatedTo,
            created_at: chrono::Utc::now().to_rfc3339(),
            valid_from: None,
            valid_until: None,
            observed_by: None,
            signature: None,
            attest_level: None,
            source_cid: None,
            target_cid: None,
        };
        // Default forwards to link(); MinimalStore::link returns Ok.
        s.apply_remote_link(&ctx, &link, "unsigned")
            .await
            .expect("apply_remote_link default");
    }

    #[tokio::test]
    async fn default_apply_remote_deletion_true_on_ok_false_on_notfound() {
        let s = MinimalStore;
        let ctx = CallerContext::for_agent("alice");
        // MinimalStore::delete returns Ok regardless → true.
        let gone = s
            .apply_remote_deletion(&ctx, "any")
            .await
            .expect("delete ok");
        assert!(gone, "Ok delete must surface as true");
        // Use the NotFound branch — wrap MinimalStore in a delegating
        // adapter that surfaces NotFound from delete().
        struct NotFoundDeleter;
        #[async_trait]
        impl MemoryStore for NotFoundDeleter {
            async fn read_atom_columns(
                &self,
                _ctx: &crate::store::CallerContext,
                _ids: &[String],
            ) -> crate::store::StoreResult<Vec<crate::portability::dto::AtomColumnsDto>>
            {
                Err(crate::store::StoreError::UnsupportedCapability {
                    capability: "READ_ATOM_COLUMNS".to_string(),
                })
            }

            async fn apply_atom_columns(
                &self,
                _ctx: &crate::store::CallerContext,
                _entries: &[crate::portability::dto::AtomColumnsDto],
            ) -> crate::store::StoreResult<crate::portability::atom_columns::AtomColumnsApplied>
            {
                Err(crate::store::StoreError::UnsupportedCapability {
                    capability: "APPLY_ATOM_COLUMNS".to_string(),
                })
            }

            async fn import_rows(
                &self,
                _ctx: &crate::store::CallerContext,
                _req: crate::store::AdminImportRequest,
            ) -> crate::store::StoreResult<crate::store::AdminImportOutcome> {
                Err(crate::store::StoreError::UnsupportedCapability {
                    capability: "IMPORT_ROWS".to_string(),
                })
            }

            fn capabilities(&self) -> Capabilities {
                Capabilities::DURABLE
            }
            async fn store(&self, _: &CallerContext, m: &Memory) -> StoreResult<String> {
                Ok(m.id.clone())
            }
            async fn get(&self, _: &CallerContext, id: &str) -> StoreResult<Memory> {
                Err(StoreError::NotFound { id: id.to_string() })
            }
            async fn update(&self, _: &CallerContext, _: &str, _: UpdatePatch) -> StoreResult<()> {
                Ok(())
            }
            async fn delete(&self, _: &CallerContext, id: &str) -> StoreResult<()> {
                Err(StoreError::NotFound { id: id.to_string() })
            }
            async fn list(&self, _: &CallerContext, _: &Filter) -> StoreResult<Vec<Memory>> {
                Ok(vec![])
            }
            async fn search(
                &self,
                _: &CallerContext,
                _: &str,
                _: &Filter,
            ) -> StoreResult<Vec<Memory>> {
                Ok(vec![])
            }
            async fn verify(&self, _: &CallerContext, id: &str) -> StoreResult<VerifyReport> {
                Ok(VerifyReport {
                    memory_id: id.to_string(),
                    integrity_ok: true,
                    findings: vec![],
                    signature_verified: false,
                    cid_ok: None,
                    cid_mismatch: None,
                })
            }
            async fn link(&self, _: &CallerContext, _: &MemoryLink) -> StoreResult<()> {
                Ok(())
            }
            async fn list_links(&self, _: Option<&str>) -> StoreResult<Vec<MemoryLink>> {
                Ok(vec![])
            }
            async fn register_agent(
                &self,
                _: &CallerContext,
                _: &AgentRegistration,
            ) -> StoreResult<()> {
                Ok(())
            }
        }
        let n = NotFoundDeleter;
        let still = n
            .apply_remote_deletion(&ctx, "missing")
            .await
            .expect("notfound branch");
        assert!(!still, "NotFound must surface as false");
    }

    #[tokio::test]
    async fn default_recall_hybrid_falls_back_to_search() {
        let s = MinimalStore;
        let ctx = CallerContext::for_agent("alice");
        let filter = Filter::default();
        let scored = s
            .recall_hybrid(&ctx, "q", None, &filter)
            .await
            .expect("default recall_hybrid");
        // MinimalStore::search returns 1 row; recall_hybrid scores it.
        assert_eq!(scored.len(), 1);
        assert!(scored[0].1 > 0.0);
    }

    #[tokio::test]
    async fn default_touch_after_recall_is_ok_for_any_ids() {
        let s = MinimalStore;
        s.touch_after_recall(&["a".to_string(), "b".to_string()])
            .await
            .expect("touch default ok");
    }

    #[tokio::test]
    async fn default_fold_recall_accesses_is_noop_zero() {
        // #1869 P0-1 — third-party adapters inherit a no-op fold
        // (documented deferral: their access counts freeze).
        let s = MinimalStore;
        assert_eq!(s.fold_recall_accesses().await.expect("fold default ok"), 0);
    }

    #[tokio::test]
    async fn default_governance_methods_unsupported_or_safe_default() {
        let s = MinimalStore;
        let ctx = CallerContext::for_agent("alice");

        // pending_decide → UnsupportedCapability
        let err = s
            .pending_decide(&ctx, "any", true, "alice")
            .await
            .unwrap_err();
        assert!(matches!(err, StoreError::UnsupportedCapability { .. }));

        // get_pending → UnsupportedCapability
        let err = s.get_pending(&ctx, "any").await.unwrap_err();
        assert!(matches!(err, StoreError::UnsupportedCapability { .. }));

        // set_namespace_standard → UnsupportedCapability
        let err = s
            .set_namespace_standard(&ctx, "ns", "sid", None)
            .await
            .unwrap_err();
        assert!(matches!(err, StoreError::UnsupportedCapability { .. }));

        // clear_namespace_standard → UnsupportedCapability
        let err = s.clear_namespace_standard(&ctx, "ns").await.unwrap_err();
        assert!(matches!(err, StoreError::UnsupportedCapability { .. }));

        // get_namespace_standard → UnsupportedCapability
        let err = s.get_namespace_standard(&ctx, "ns").await.unwrap_err();
        assert!(matches!(err, StoreError::UnsupportedCapability { .. }));

        // governance_approve_with_consensus → UnsupportedCapability
        let err = s
            .governance_approve_with_consensus(&ctx, "pid", "alice")
            .await
            .unwrap_err();
        assert!(matches!(err, StoreError::UnsupportedCapability { .. }));

        // is_registered_agent → default false
        let yes = s.is_registered_agent("alice").await.expect("default");
        assert!(!yes);

        // enforce_governance_action → default Allow
        let decision = s
            .enforce_governance_action(
                GovernedAction::Store,
                "ns",
                "alice",
                None,
                None,
                &serde_json::json!({}),
                None,
            )
            .await
            .expect("default Allow");
        assert!(matches!(decision, crate::models::GovernanceDecision::Allow));

        // build_namespace_chain → single-element default
        let chain = s.build_namespace_chain("leaf").await.expect("chain");
        assert_eq!(chain, vec!["leaf".to_string()]);

        // resolve_governance_policy → None
        let policy = s.resolve_governance_policy("ns").await.expect("policy");
        assert!(policy.is_none());
    }

    #[tokio::test]
    async fn default_lifecycle_methods_unsupported() {
        let s = MinimalStore;
        let ctx = CallerContext::for_agent("alice");

        assert!(matches!(
            s.forget(&ctx, Some("ns"), None, None, false)
                .await
                .unwrap_err(),
            StoreError::UnsupportedCapability { .. }
        ));
        assert!(matches!(
            s.consolidate(&ctx, &[], "t", "s", "ns", &Tier::Mid, "src", "alice")
                .await
                .unwrap_err(),
            StoreError::UnsupportedCapability { .. }
        ));
        assert!(matches!(
            s.run_gc(false).await.unwrap_err(),
            StoreError::UnsupportedCapability { .. }
        ));
        assert!(matches!(
            s.archive_restore(&ctx, "id").await.unwrap_err(),
            StoreError::UnsupportedCapability { .. }
        ));
        assert!(matches!(
            s.archive_purge(&ctx, crate::validate::RetentionDays::new(1).unwrap())
                .await
                .unwrap_err(),
            StoreError::UnsupportedCapability { .. }
        ));
        assert!(matches!(
            s.archive_purge_all(&ctx).await.unwrap_err(),
            StoreError::UnsupportedCapability { .. }
        ));
        assert!(matches!(
            s.archive_by_ids(&ctx, &[], None).await.unwrap_err(),
            StoreError::UnsupportedCapability { .. }
        ));
        assert!(matches!(
            s.export_memories().await.unwrap_err(),
            StoreError::UnsupportedCapability { .. }
        ));
        assert!(matches!(
            s.export_links().await.unwrap_err(),
            StoreError::UnsupportedCapability { .. }
        ));
        assert!(matches!(
            s.notify(&ctx, "agent", "t", "p", None, None, None)
                .await
                .unwrap_err(),
            StoreError::UnsupportedCapability { .. }
        ));
    }

    #[tokio::test]
    async fn default_quota_and_verify_methods_unsupported() {
        let s = MinimalStore;
        assert!(matches!(
            s.quota_status("agent").await.unwrap_err(),
            StoreError::UnsupportedCapability { .. }
        ));
        assert!(matches!(
            s.quota_status_list().await.unwrap_err(),
            StoreError::UnsupportedCapability { .. }
        ));
        assert!(matches!(
            s.verify_link(VerifyFilter::default()).await.unwrap_err(),
            StoreError::UnsupportedCapability { .. }
        ));
        let ctx = CallerContext::for_agent("alice");
        assert!(matches!(
            s.find_paths(&ctx, "a", "b", None, None).await.unwrap_err(),
            StoreError::UnsupportedCapability { .. }
        ));
    }

    #[test]
    fn default_as_any_is_unit() {
        let s: Box<dyn MemoryStore> = Box::new(MinimalStore);
        let any = s.as_any();
        // Default returns a unit reference; downcast must fail.
        assert!(any.downcast_ref::<()>().is_some());
    }

    #[test]
    fn arch_15_as_any_for_postgres_alias_delegates_to_as_any() {
        // FX-C4-batch2 ARCH-15: the legacy `as_any_for_postgres` shim
        // must delegate to `as_any` so existing callers keep working
        // until v0.8.0 removes the alias.
        let s: Box<dyn MemoryStore> = Box::new(MinimalStore);
        #[allow(deprecated)]
        let any_legacy = s.as_any_for_postgres();
        let any_new = s.as_any();
        // Both surfaces return the same default unit reference.
        assert!(any_legacy.downcast_ref::<()>().is_some());
        assert!(any_new.downcast_ref::<()>().is_some());
    }

    #[test]
    fn governed_action_string_round_trip() {
        // Trait surface uses GovernedAction::as_str for log lines + the
        // pending_actions.action_type column. Drift is caught here.
        assert_eq!(GovernedAction::Store.as_str(), "store");
        assert_eq!(GovernedAction::Delete.as_str(), "delete");
        assert_eq!(GovernedAction::Promote.as_str(), "promote");
        assert_eq!(GovernedAction::Reflect.as_str(), "reflect");
    }

    #[test]
    fn governed_action_from_models_matches_local_enum() {
        // Conversion from the models::GovernedAction (used by the legacy
        // db:: path) to the SAL-layer GovernedAction must preserve every
        // variant. A missed variant would silently change behavior at
        // the SAL boundary.
        assert!(matches!(
            GovernedAction::from(crate::models::GovernedAction::Store),
            GovernedAction::Store
        ));
        assert!(matches!(
            GovernedAction::from(crate::models::GovernedAction::Delete),
            GovernedAction::Delete
        ));
        assert!(matches!(
            GovernedAction::from(crate::models::GovernedAction::Promote),
            GovernedAction::Promote
        ));
        assert!(matches!(
            GovernedAction::from(crate::models::GovernedAction::Reflect),
            GovernedAction::Reflect
        ));
    }

    #[test]
    fn store_error_invalid_input_and_integrity_displays() {
        // Pin the Display impl for every variant the test surface has
        // not yet exercised. Wire shape: HTTP error envelopes interpolate
        // these strings — silent drift is a compatibility break.
        let e = StoreError::InvalidInput {
            detail: "missing source_id".to_string(),
        };
        assert!(e.to_string().contains("missing source_id"));
        let e = StoreError::IntegrityFailed {
            detail: "checksum mismatch".to_string(),
        };
        assert!(e.to_string().contains("checksum mismatch"));
        let e = StoreError::Conflict {
            id: "dup-id".to_string(),
        };
        assert!(e.to_string().contains("dup-id"));
        let e = StoreError::UnsupportedCapability {
            capability: "FOO".to_string(),
        };
        assert!(e.to_string().contains("FOO"));
        let e = StoreError::BackendUnavailable {
            backend: "postgres".to_string(),
            sqlstate: None,
            detail: "connection refused".to_string(),
        };
        assert!(e.to_string().contains("postgres"));
        assert!(e.to_string().contains("connection refused"));
        let e = StoreError::Backend(BoxBackendError::new("raw"));
        assert!(e.to_string().contains("raw"));
    }

    #[test]
    fn box_backend_error_display_round_trips() {
        let e = BoxBackendError::new("a custom error");
        assert!(format!("{e}").contains("a custom error"));
    }

    #[test]
    fn approve_outcome_variants_distinct() {
        let a = ApproveOutcome::Approved;
        let p = ApproveOutcome::Pending {
            votes: 1,
            quorum: 3,
        };
        let r = ApproveOutcome::Rejected("nope".to_string());
        assert!(a != p);
        assert!(p != r);
        assert!(a != r);
    }

    #[test]
    fn verify_filter_default_fields_unset() {
        let f = VerifyFilter::default();
        assert!(f.source_id.is_none());
        assert!(f.target_id.is_none());
        assert!(f.link_id.is_none());
    }

    #[test]
    fn verify_report_construction_round_trip() {
        let r = VerifyReport {
            memory_id: "id".to_string(),
            integrity_ok: true,
            findings: vec!["finding".to_string()],
            signature_verified: false,
            cid_ok: None,
            cid_mismatch: None,
        };
        assert_eq!(r.memory_id, "id");
        assert!(r.integrity_ok);
        assert_eq!(r.findings.len(), 1);
        assert!(!r.signature_verified);
    }

    // ===========================================================================
    // FX-F1 (2026-05-27) — coverage uplift for the FX-C2 batch3+batch5
    // trait additions. The pre-FX-F1 tests covered ~70% of the default
    // impls; FX-F1 walks every remaining default body so the
    // store/mod.rs floor (92%) holds against the 21-method trait
    // expansion. Each default returns `UnsupportedCapability` or
    // forwards to another method that does — both arms are pinned
    // below.
    // ===========================================================================

    /// FX-F1 — covers `health_check`, `stats`, `find_by_title_namespace`,
    /// `next_versioned_title`, `find_contradictions`,
    /// `check_duplicate_with_text` defaults. Each returns the
    /// `UnsupportedCapability` envelope so handlers can surface
    /// `BACKEND_UNAVAILABLE` to the wire rather than silently degrading
    /// to "everything's fine" / "no candidates".
    #[tokio::test]
    async fn default_probe_methods_unsupported() {
        let s = MinimalStore;
        assert!(matches!(
            s.health_check().await.unwrap_err(),
            StoreError::UnsupportedCapability { .. }
        ));
        assert!(matches!(
            s.stats().await.unwrap_err(),
            StoreError::UnsupportedCapability { .. }
        ));
        assert!(matches!(
            s.find_by_title_namespace("t", "ns", None)
                .await
                .unwrap_err(),
            StoreError::UnsupportedCapability { .. }
        ));
        assert!(matches!(
            s.next_versioned_title("t", "ns").await.unwrap_err(),
            StoreError::UnsupportedCapability { .. }
        ));
        assert!(matches!(
            s.find_contradictions("t", "ns").await.unwrap_err(),
            StoreError::UnsupportedCapability { .. }
        ));
        assert!(matches!(
            s.check_duplicate_with_text(&[0.1_f32, 0.2], "title content", Some("ns"), 0.9)
                .await
                .unwrap_err(),
            StoreError::UnsupportedCapability { .. }
        ));
    }

    /// FX-F1 — covers the FX-C2-batch5 KG / archive default surface:
    /// `kg_query`, `kg_timeline`, `entity_register`, `list_archived`,
    /// `invalidate_link`. Each MUST surface `UnsupportedCapability`
    /// rather than silently returning empty rows.
    #[tokio::test]
    async fn default_kg_archive_methods_unsupported() {
        let s = MinimalStore;
        let ctx = CallerContext::for_agent("alice");
        assert!(matches!(
            s.kg_query("src", 2, false).await.unwrap_err(),
            StoreError::UnsupportedCapability { .. }
        ));
        assert!(matches!(
            s.kg_timeline("src", None, None, Some(10))
                .await
                .unwrap_err(),
            StoreError::UnsupportedCapability { .. }
        ));
        assert!(matches!(
            s.entity_register(
                &ctx,
                "Acme",
                "ns",
                &["acme".to_string()],
                &serde_json::json!({}),
                Some("alice")
            )
            .await
            .unwrap_err(),
            StoreError::UnsupportedCapability { .. }
        ));
        assert!(matches!(
            s.list_archived(Some("ns"), 10, 0).await.unwrap_err(),
            StoreError::UnsupportedCapability { .. }
        ));
        assert!(matches!(
            s.invalidate_link(
                "src",
                "tgt",
                "related_to",
                Some("2026-01-01T00:00:00Z"),
                None
            )
            .await
            .unwrap_err(),
            StoreError::UnsupportedCapability { .. }
        ));
    }

    /// FX-F1 — covers the FX-C2-batch3 read-only probe defaults:
    /// `list_namespaces`, `get_taxonomy`, `list_agents`,
    /// `list_pending_actions`, `entity_get_by_alias`.
    #[tokio::test]
    async fn default_listing_methods_unsupported() {
        let s = MinimalStore;
        assert!(matches!(
            s.list_namespaces().await.unwrap_err(),
            StoreError::UnsupportedCapability { .. }
        ));
        assert!(matches!(
            s.get_taxonomy(Some("ns"), 5, 100).await.unwrap_err(),
            StoreError::UnsupportedCapability { .. }
        ));
        assert!(matches!(
            s.list_agents().await.unwrap_err(),
            StoreError::UnsupportedCapability { .. }
        ));
        assert!(matches!(
            s.list_pending_actions(Some("pending"), 50)
                .await
                .unwrap_err(),
            StoreError::UnsupportedCapability { .. }
        ));
        assert!(matches!(
            s.entity_get_by_alias("acme", Some("ns")).await.unwrap_err(),
            StoreError::UnsupportedCapability { .. }
        ));
    }

    /// FX-F1 — covers the v0.7.0 #1156 namespace-scoped quota defaults
    /// (`quota_status_ns`, `quota_status_list_ns`). The non-NS forms
    /// are pinned in `default_quota_and_verify_methods_unsupported`
    /// above; this test pins the per-namespace siblings.
    #[tokio::test]
    async fn default_quota_namespace_scoped_unsupported() {
        let s = MinimalStore;
        assert!(matches!(
            s.quota_status_ns("alice", "ns").await.unwrap_err(),
            StoreError::UnsupportedCapability { .. }
        ));
        assert!(matches!(
            s.quota_status_list_ns("ns").await.unwrap_err(),
            StoreError::UnsupportedCapability { .. }
        ));
    }

    /// FX-F1 — `approve_with_approver_type` forwards to
    /// `governance_approve_with_consensus` (the alias preserves
    /// nominal parity with the SQLite primitive name). Pins the
    /// forwarding-default arm.
    #[tokio::test]
    async fn default_approve_with_approver_type_forwards_to_consensus() {
        let s = MinimalStore;
        let ctx = CallerContext::for_agent("alice");
        // MinimalStore doesn't override governance_approve_with_consensus,
        // so the trait default fires and returns UnsupportedCapability.
        let err = s
            .approve_with_approver_type(&ctx, "pid", "alice")
            .await
            .unwrap_err();
        assert!(matches!(err, StoreError::UnsupportedCapability { .. }));
    }

    /// FX-F1 — `decide_pending_action` forwards to `pending_decide`.
    /// MinimalStore takes the default `pending_decide` path which
    /// returns `UnsupportedCapability`; the forwarding default
    /// surfaces the same envelope. Pins the alias contract.
    #[tokio::test]
    async fn default_decide_pending_action_forwards_to_pending_decide() {
        let s = MinimalStore;
        let ctx = CallerContext::for_agent("alice");
        let err = s
            .decide_pending_action(&ctx, "any", true, "alice")
            .await
            .unwrap_err();
        assert!(matches!(err, StoreError::UnsupportedCapability { .. }));
    }

    /// FX-F1 — pin the `link_signed` forwarding contract: when no
    /// signature is supplied the default reports `"unsigned"` while
    /// still calling through to `link()`. The existing
    /// `default_link_signed_forwards_and_reports_unsigned` test pins
    /// the no-signature arm; this test pins the supplied-signature
    /// arm, which still routes through the same default body
    /// (signature is forwarded onto the link insertion via
    /// `MemoryLink::signature`).
    #[tokio::test]
    async fn default_link_signed_with_signature_still_forwards() {
        let s = MinimalStore;
        let ctx = CallerContext::for_agent("alice");
        let link = MemoryLink {
            source_id: "a".to_string(),
            target_id: "b".to_string(),
            relation: crate::models::MemoryLinkRelation::RelatedTo,
            created_at: chrono::Utc::now().to_rfc3339(),
            valid_from: None,
            valid_until: None,
            observed_by: None,
            signature: Some(b"sig-bytes".to_vec()),
            attest_level: Some("ed25519".to_string()),
            source_cid: None,
            target_cid: None,
        };
        // The default body forwards to link() and reports the
        // (caller-supplied) attest_level when no signature override
        // was passed to link_signed. MinimalStore::link returns Ok,
        // so this is the success path.
        let level = s
            .link_signed(&ctx, &link, None)
            .await
            .expect("default link_signed forwards");
        // The default body returns "unsigned" because no signing key
        // is supplied to link_signed; the link row's pre-baked
        // signature is preserved through the forward but the
        // attestation level reported is "unsigned" (the trait default
        // does not introspect the link's own signature column —
        // adapters that do override).
        assert_eq!(level, "unsigned");
    }

    /// FX-F1 — pin the `verify_link` default behaviour with
    /// non-default filters so the default body exercises every
    /// non-`None` filter field. Covers the same default as
    /// `default_quota_and_verify_methods_unsupported` but with a
    /// populated `VerifyFilter`, hitting a code path llvm-cov may
    /// have flagged unreachable when only the default filter was
    /// passed.
    #[tokio::test]
    async fn default_verify_link_with_populated_filter_unsupported() {
        let s = MinimalStore;
        let filter = VerifyFilter {
            source_id: Some("src".to_string()),
            target_id: Some("tgt".to_string()),
            link_id: Some("lid".to_string()),
        };
        let err = s.verify_link(filter).await.unwrap_err();
        assert!(matches!(err, StoreError::UnsupportedCapability { .. }));
    }

    /// FX-F1 — pin the `schema_version` default behaviour: returns
    /// zero. The existing `default_schema_version_returns_zero` test
    /// covers the same body; this re-pin adds a second-shot guarantee
    /// that the default body lands at zero so a future drift to (say)
    /// returning `i64::MIN` is caught immediately.
    #[tokio::test]
    async fn default_schema_version_zero_invariant() {
        let s = MinimalStore;
        let v = s.schema_version().await.expect("default schema_version");
        assert_eq!(v, 0, "default body MUST return 0");
    }

    // ------------------------------------------------------------------
    // #1579 A4 — serve-boot embedding-backfill sweep
    // (`run_embedding_backfill_on_store`) loop-termination pins. The
    // sweep re-scans `list_unembedded` until empty, so every "stop"
    // arm (zero-progress, embedder fault, vector-count misalignment)
    // is load-bearing against an infinite boot-task loop.
    // ------------------------------------------------------------------

    /// Configurable backfill double for the sweep loop-termination
    /// pins: `list_unembedded` always reports `rows` candidate rows
    /// (a stalled scan — the pathological re-scan-forever shape), and
    /// `set_embeddings_batch` reports `written_per_chunk` rows
    /// actually updated (0 models every row vanishing between scan
    /// and write).
    struct StalledBackfillStore {
        rows: usize,
        written_per_chunk: usize,
    }

    #[async_trait]
    impl MemoryStore for StalledBackfillStore {
        async fn read_atom_columns(
            &self,
            _ctx: &crate::store::CallerContext,
            _ids: &[String],
        ) -> crate::store::StoreResult<Vec<crate::portability::dto::AtomColumnsDto>> {
            Err(crate::store::StoreError::UnsupportedCapability {
                capability: "READ_ATOM_COLUMNS".to_string(),
            })
        }

        async fn apply_atom_columns(
            &self,
            _ctx: &crate::store::CallerContext,
            _entries: &[crate::portability::dto::AtomColumnsDto],
        ) -> crate::store::StoreResult<crate::portability::atom_columns::AtomColumnsApplied>
        {
            Err(crate::store::StoreError::UnsupportedCapability {
                capability: "APPLY_ATOM_COLUMNS".to_string(),
            })
        }

        async fn import_rows(
            &self,
            _ctx: &crate::store::CallerContext,
            _req: crate::store::AdminImportRequest,
        ) -> crate::store::StoreResult<crate::store::AdminImportOutcome> {
            Err(crate::store::StoreError::UnsupportedCapability {
                capability: "IMPORT_ROWS".to_string(),
            })
        }

        fn capabilities(&self) -> Capabilities {
            Capabilities::DURABLE
        }
        async fn store(&self, _: &CallerContext, m: &Memory) -> StoreResult<String> {
            Ok(m.id.clone())
        }
        async fn get(&self, _: &CallerContext, id: &str) -> StoreResult<Memory> {
            Err(StoreError::NotFound { id: id.to_string() })
        }
        async fn update(&self, _: &CallerContext, _: &str, _: UpdatePatch) -> StoreResult<()> {
            Ok(())
        }
        async fn delete(&self, _: &CallerContext, _: &str) -> StoreResult<()> {
            Ok(())
        }
        async fn list(&self, _: &CallerContext, _: &Filter) -> StoreResult<Vec<Memory>> {
            Ok(vec![])
        }
        async fn search(&self, _: &CallerContext, _: &str, _: &Filter) -> StoreResult<Vec<Memory>> {
            Ok(vec![])
        }
        async fn verify(&self, _: &CallerContext, id: &str) -> StoreResult<VerifyReport> {
            Ok(VerifyReport {
                memory_id: id.to_string(),
                integrity_ok: true,
                findings: vec![],
                signature_verified: false,
                cid_ok: None,
                cid_mismatch: None,
            })
        }
        async fn link(&self, _: &CallerContext, _: &MemoryLink) -> StoreResult<()> {
            Ok(())
        }
        async fn list_links(&self, _: Option<&str>) -> StoreResult<Vec<MemoryLink>> {
            Ok(vec![])
        }
        async fn register_agent(
            &self,
            _: &CallerContext,
            _: &AgentRegistration,
        ) -> StoreResult<()> {
            Ok(())
        }
        async fn list_unembedded(
            &self,
            _ctx: &CallerContext,
            limit: usize,
        ) -> StoreResult<Vec<(String, String, String)>> {
            Ok((0..self.rows.min(limit))
                .map(|i| {
                    (
                        format!("stalled-{i}"),
                        format!("title {i}"),
                        format!("content {i}"),
                    )
                })
                .collect())
        }
        async fn set_embeddings_batch(
            &self,
            _ctx: &CallerContext,
            _entries: &[(String, Vec<f32>)],
            _space: &str,
        ) -> StoreResult<usize> {
            Ok(self.written_per_chunk)
        }
    }

    /// v1.0.0 #2639 (was: #1579 A4 "sqlite serve surface unchanged") — an
    /// adapter that does NOT implement `list_unembedded` no longer answers
    /// `Ok(vec![])`. The sweep therefore stops on the ERROR arm (WARN,
    /// zero rows written) instead of reading an empty first scan as
    /// end-of-corpus and reporting a clean pass over a corpus it never
    /// looked at. `SqliteStore` now implements the scan, so the real sqlite
    /// `serve` surface gains the backfill rather than losing anything.
    #[tokio::test]
    async fn backfill_sweep_stops_loudly_on_unsupported_list_unembedded_2639() {
        let s = MinimalStore;
        let ctx = CallerContext::for_admin(crate::identity::sentinels::EMBEDDING_BACKFILL);
        // The scan refuses before the embedder is consulted.
        match s.list_unembedded(&ctx, 8).await {
            Err(StoreError::UnsupportedCapability { capability }) => {
                assert_eq!(capability, "LIST_UNEMBEDDED");
            }
            Err(other) => panic!("expected UnsupportedCapability, got: {other}"),
            Ok(rows) => panic!(
                "an adapter with no scan must refuse, not report {} row(s)",
                rows.len()
            ),
        }
        let emb = crate::embeddings::test_support::MockEmbedder::new_ollama();
        let written = run_embedding_backfill_on_store(&s, &ctx, &emb, 8).await;
        assert_eq!(
            written, 0,
            "an unsupported scan writes nothing (and logs the refusal)"
        );
    }

    /// #3242 item 6 — the default `set_embeddings_batch` loops
    /// `update_embedding`, which now refuses. An adapter that implements
    /// neither must not report a fully-written batch.
    #[tokio::test]
    async fn default_set_embeddings_batch_refuses_when_update_embedding_is_unimplemented_3242() {
        let s = MinimalStore;
        let ctx = CallerContext::for_agent("alice");
        let entries = vec![
            ("a".to_string(), vec![0.1_f32]),
            ("b".to_string(), vec![0.2_f32]),
        ];
        match s
            .set_embeddings_batch(
                &ctx,
                &entries,
                &crate::embeddings::embedding_space_fingerprint("test-space"),
            )
            .await
        {
            Err(StoreError::UnsupportedCapability { capability }) => {
                assert_eq!(capability, "UPDATE_EMBEDDING");
            }
            Err(other) => panic!("expected UnsupportedCapability, got: {other}"),
            Ok(n) => panic!("reported {n} written rows while dropping the vectors"),
        }
    }

    /// #1579 A4 — zero-progress guard: a scan that keeps reporting the
    /// same candidate rows while the batch write lands 0 of them (rows
    /// deleted between scan and write, or a pathological adapter) MUST
    /// terminate the sweep instead of re-scanning forever. Also passes
    /// `batch_size = 0` to pin the zero→default chunk-size coercion
    /// (a `LIMIT 0` scan would otherwise silently skip the sweep). The
    /// timeout converts a guard regression into a test failure rather
    /// than a hung suite.
    #[tokio::test]
    async fn backfill_sweep_zero_progress_guard_terminates() {
        let s = StalledBackfillStore {
            rows: 3,
            written_per_chunk: 0,
        };
        let ctx = CallerContext::for_admin(crate::identity::sentinels::EMBEDDING_BACKFILL);
        let emb = crate::embeddings::test_support::MockEmbedder::new_ollama();
        let written = tokio::time::timeout(
            std::time::Duration::from_secs(10),
            run_embedding_backfill_on_store(&s, &ctx, &emb, 0),
        )
        .await
        .expect("zero-progress sweep must terminate, not loop forever");
        assert_eq!(written, 0, "zero-progress pass writes nothing");
    }

    /// #1579 A4 — embedder/scan misalignment guard: when `embed_batch`
    /// returns a different number of vectors than inputs, pairing ids
    /// with the wrong vectors would corrupt semantic recall. The sweep
    /// must stop WITHOUT writing the misaligned chunk (and without
    /// spinning on the unchanged scan).
    #[tokio::test]
    async fn backfill_sweep_stops_on_embedder_vector_count_mismatch() {
        /// Trait-only fake: always returns ONE vector regardless of
        /// input count (the `MockEmbedder` is documented never to
        /// misalign, so the guard arm needs this fake to be reachable).
        struct MisalignedEmbedder;
        impl crate::embeddings::Embed for MisalignedEmbedder {
            fn embed(&self, _text: &str) -> anyhow::Result<Vec<f32>> {
                Ok(vec![0.0_f32])
            }
            fn embed_batch(&self, _texts: &[&str]) -> anyhow::Result<Vec<Vec<f32>>> {
                Ok(vec![vec![0.0_f32]])
            }
        }

        let s = StalledBackfillStore {
            rows: 3,
            // Would-be progress if the misaligned chunk were written —
            // the guard must stop BEFORE the write, so the sweep still
            // returns 0.
            written_per_chunk: 3,
        };
        let ctx = CallerContext::for_admin(crate::identity::sentinels::EMBEDDING_BACKFILL);
        let written = tokio::time::timeout(
            std::time::Duration::from_secs(10),
            run_embedding_backfill_on_store(&s, &ctx, &MisalignedEmbedder, 8),
        )
        .await
        .expect("misaligned sweep must terminate, not loop forever");
        assert_eq!(written, 0, "misaligned chunk must be dropped, not written");
    }

    // -----------------------------------------------------------------
    // Coverage lift (per-module floor): exercise the default trait
    // method body, the remaining StoreError display arms, and the
    // Track-J row shapes' serde derives — all previously untested.
    // -----------------------------------------------------------------

    /// Minimal adapter that implements only the required trait methods
    /// and deliberately does NOT override `begin_transaction`, so the
    /// default-impl body in the trait definition is actually executed
    /// (the older `default_begin_transaction_errors` test only
    /// constructed the error variant by hand).
    struct DefaultImplProbeStore;

    #[async_trait::async_trait]
    impl MemoryStore for DefaultImplProbeStore {
        async fn read_atom_columns(
            &self,
            _ctx: &crate::store::CallerContext,
            _ids: &[String],
        ) -> crate::store::StoreResult<Vec<crate::portability::dto::AtomColumnsDto>> {
            Err(crate::store::StoreError::UnsupportedCapability {
                capability: "READ_ATOM_COLUMNS".to_string(),
            })
        }

        async fn apply_atom_columns(
            &self,
            _ctx: &crate::store::CallerContext,
            _entries: &[crate::portability::dto::AtomColumnsDto],
        ) -> crate::store::StoreResult<crate::portability::atom_columns::AtomColumnsApplied>
        {
            Err(crate::store::StoreError::UnsupportedCapability {
                capability: "APPLY_ATOM_COLUMNS".to_string(),
            })
        }

        async fn import_rows(
            &self,
            _ctx: &crate::store::CallerContext,
            _req: crate::store::AdminImportRequest,
        ) -> crate::store::StoreResult<crate::store::AdminImportOutcome> {
            Err(crate::store::StoreError::UnsupportedCapability {
                capability: "IMPORT_ROWS".to_string(),
            })
        }

        fn capabilities(&self) -> Capabilities {
            Capabilities::empty()
        }

        async fn store(&self, _ctx: &CallerContext, _memory: &Memory) -> StoreResult<String> {
            Err(StoreError::UnsupportedCapability {
                capability: "store".to_string(),
            })
        }

        async fn get(&self, _ctx: &CallerContext, id: &str) -> StoreResult<Memory> {
            Err(StoreError::NotFound { id: id.to_string() })
        }

        async fn update(
            &self,
            _ctx: &CallerContext,
            id: &str,
            _patch: UpdatePatch,
        ) -> StoreResult<()> {
            Err(StoreError::NotFound { id: id.to_string() })
        }

        async fn delete(&self, _ctx: &CallerContext, id: &str) -> StoreResult<()> {
            Err(StoreError::NotFound { id: id.to_string() })
        }

        async fn list(&self, _ctx: &CallerContext, _filter: &Filter) -> StoreResult<Vec<Memory>> {
            Ok(Vec::new())
        }

        async fn search(
            &self,
            _ctx: &CallerContext,
            _query: &str,
            _filter: &Filter,
        ) -> StoreResult<Vec<Memory>> {
            Ok(Vec::new())
        }

        async fn verify(&self, _ctx: &CallerContext, id: &str) -> StoreResult<VerifyReport> {
            Ok(VerifyReport {
                memory_id: id.to_string(),
                integrity_ok: true,
                findings: Vec::new(),
                signature_verified: false,
                cid_ok: None,
                cid_mismatch: None,
            })
        }

        async fn link(&self, _ctx: &CallerContext, _link: &MemoryLink) -> StoreResult<()> {
            Ok(())
        }

        async fn list_links(&self, _namespace: Option<&str>) -> StoreResult<Vec<MemoryLink>> {
            Ok(vec![])
        }

        async fn register_agent(
            &self,
            _ctx: &CallerContext,
            _agent: &AgentRegistration,
        ) -> StoreResult<()> {
            Ok(())
        }
    }

    /// Pins the default-impl contract: an adapter that does not
    /// override `begin_transaction` surfaces `UnsupportedCapability`
    /// naming TRANSACTIONS, so upper layers can downgrade to
    /// sequential ops (design principle 3 from the PR #222 red-team).
    #[test]
    fn default_begin_transaction_default_impl_returns_unsupported() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .build()
            .expect("runtime");
        let store = DefaultImplProbeStore;
        let ctx = CallerContext::for_agent("test-agent");
        match rt.block_on(store.begin_transaction(&ctx)) {
            Err(StoreError::UnsupportedCapability { capability }) => {
                assert_eq!(capability, "TRANSACTIONS");
            }
            Err(other) => panic!("expected UnsupportedCapability, got: {other}"),
            Ok(_) => panic!("default begin_transaction must error"),
        }
    }

    /// #4351 (#4045 vote item 1) — the trait default of
    /// `consolidate_with_expected_versions` FAILS CLOSED: a store that does
    /// not override it must refuse a version-checked merge rather than drop
    /// the versions and forward to the unchecked `consolidate`. `None`
    /// keeps the ordinary contract (it reaches `consolidate`, whose own
    /// default refuses with the Consolidate capability, proving the forward).
    #[test]
    fn issue_4351_default_version_checked_consolidate_fails_closed() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .build()
            .expect("runtime");
        let store = DefaultImplProbeStore;
        let ctx = CallerContext::for_agent("test-agent");
        let ids = vec!["a".to_string(), "b".to_string()];
        let call = |versions: Option<&[i64]>| {
            rt.block_on(store.consolidate_with_expected_versions(
                &ctx,
                &ids,
                "t",
                "s",
                "ns",
                &Tier::Mid,
                "src",
                "agent",
                versions,
            ))
        };
        match call(Some(&[1, 1])) {
            Err(StoreError::UnsupportedCapability { capability }) => {
                assert_eq!(capability, "version-checked consolidation");
            }
            other => panic!("Some(versions) must fail closed, got: {other:?}"),
        }
        match call(None) {
            Err(StoreError::UnsupportedCapability { capability }) => {
                assert_eq!(
                    capability,
                    crate::revisions::RecordKind::Consolidate.as_str(),
                    "None must forward to the unchecked consolidate"
                );
            }
            other => panic!("None must reach consolidate, got: {other:?}"),
        }
    }

    /// #2044 (v1.0.0, #2032-A) — pins the trait-default contract for the
    /// per-agent api-key accessors so an adapter that does NOT override them
    /// behaves as "no per-agent keys enrolled + provisioning unsupported":
    /// `bind_agent_api_key` fails loudly with `UnsupportedCapability`
    /// (mirrors `bind_agent_pubkey`), while `agent_id_for_api_key` /
    /// `list_agent_api_keys` round-trip cleanly as the inert single-operator
    /// posture (so the HTTP identity gate stays inert on such an adapter).
    #[test]
    fn default_agent_api_key_impls_are_inert_and_bind_is_unsupported() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .build()
            .expect("runtime");
        let store = DefaultImplProbeStore;
        let ctx = CallerContext::for_agent("test-agent");

        // bind default → UnsupportedCapability naming the capability.
        match rt.block_on(store.bind_agent_api_key(&ctx, "alice", "deadbeef")) {
            Err(StoreError::UnsupportedCapability { capability }) => {
                assert_eq!(capability, "BIND_AGENT_API_KEY");
            }
            Err(other) => panic!("expected UnsupportedCapability, got: {other}"),
            Ok(_) => panic!("default bind_agent_api_key must error, got an Ok outcome"),
        }

        // resolve default → Ok(None): no per-agent keys enrolled.
        assert_eq!(
            rt.block_on(store.agent_id_for_api_key("deadbeef"))
                .expect("resolve default is infallible"),
            None
        );

        // list default → Ok(empty): the boot-seed sees no enrolled keys.
        assert!(
            rt.block_on(store.list_agent_api_keys())
                .expect("list default is infallible")
                .is_empty()
        );

        // #2095 — revoke default → UnsupportedCapability (fail loud, mirrors bind).
        match rt.block_on(store.revoke_agent_api_key(&ctx, "alice")) {
            Err(StoreError::UnsupportedCapability { capability }) => {
                assert_eq!(capability, "REVOKE_AGENT_API_KEY");
            }
            Err(other) => panic!("expected UnsupportedCapability, got: {other}"),
            Ok(_) => panic!("default revoke_agent_api_key must error"),
        }
    }

    /// Companion to the api-key default probe: pins the SAME
    /// fail-loud-vs-inert contract for the adjacent #626 Layer-3 agent-PUBKEY
    /// default impls on an adapter that does not override key provisioning.
    /// `bind`/`revoke` fail loudly with `UnsupportedCapability` (an operator
    /// who believes a key is bound/revoked gets an error, not a silent drop);
    /// `agent_pubkey` returns `Ok(None)` (no attestable key), so the write-gate
    /// disposition decides an unsigned write's fate.
    #[test]
    fn default_agent_pubkey_impls_are_inert_and_provisioning_is_unsupported() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .build()
            .expect("runtime");
        let store = DefaultImplProbeStore;
        let ctx = CallerContext::for_agent("test-agent");

        // #3464 — the two challenge defaults must fail LOUD, never hand back a
        // challenge no `consume` will honour (or a `None` that looks like a
        // legitimately refused bind).
        match rt.block_on(store.issue_pubkey_bind_challenge(&ctx, "alice", "cHVia2V5", "d")) {
            Err(StoreError::UnsupportedCapability { capability }) => {
                assert_eq!(capability, "ISSUE_PUBKEY_BIND_CHALLENGE");
            }
            Err(other) => panic!("expected UnsupportedCapability, got: {other}"),
            Ok(_) => panic!("default issue_pubkey_bind_challenge must error"),
        }
        match rt.block_on(store.consume_pubkey_bind_challenge(&ctx, "alice", "nonce")) {
            Err(StoreError::UnsupportedCapability { capability }) => {
                assert_eq!(capability, "CONSUME_PUBKEY_BIND_CHALLENGE");
            }
            Err(other) => panic!("expected UnsupportedCapability, got: {other}"),
            Ok(_) => panic!("default consume_pubkey_bind_challenge must error"),
        }

        // A `PossessionProof` cannot be constructed without a store that can
        // issue and consume a challenge — which is the whole point — so mint a
        // real one against an in-memory database to drive the default
        // `bind_agent_pubkey` below.
        let probe_kp = crate::identity::keypair::generate("alice").expect("gen");
        let probe_sk = probe_kp.private.as_ref().expect("generated private key");
        let probe_conn =
            crate::db::open(std::path::Path::new(":memory:")).expect("in-memory db for proof");
        let probe_proof =
            crate::storage::prove_possession_with_conn(&probe_conn, "alice", probe_sk)
                .expect("prove possession against a real challenge table");
        match rt.block_on(store.bind_agent_pubkey(&ctx, "alice", "cHVia2V5", probe_proof)) {
            Err(StoreError::UnsupportedCapability { capability }) => {
                assert_eq!(capability, "BIND_AGENT_PUBKEY");
            }
            Err(other) => panic!("expected UnsupportedCapability, got: {other}"),
            Ok(()) => panic!("default bind_agent_pubkey must error"),
        }

        match rt.block_on(store.revoke_agent_pubkey(&ctx, "alice")) {
            Err(StoreError::UnsupportedCapability { capability }) => {
                assert_eq!(capability, "REVOKE_AGENT_PUBKEY");
            }
            Err(other) => panic!("expected UnsupportedCapability, got: {other}"),
            Ok(()) => panic!("default revoke_agent_pubkey must error"),
        }

        assert_eq!(
            rt.block_on(store.agent_pubkey("alice"))
                .expect("agent_pubkey default is infallible"),
            None
        );
    }

    /// FBL-12 residual (#2378) — pins the trait-default contract for the
    /// new `charge_update_growth` seam: an adapter that does NOT override
    /// it MUST fail closed with `UnsupportedCapability` naming
    /// CHARGE_UPDATE_GROWTH, never silently `Ok(0)`.
    ///
    /// A silent-zero default would be a data-integrity hole, not a
    /// convenience: a substrate that has not wired storage-growth
    /// accounting would accept unbounded in-place growth while its
    /// `current_storage_bytes` counter stayed flat — exactly the
    /// per-agent storage-cap bypass FBL-12 closed. Loud refusal is the
    /// only safe default (degrade, never corrupt).
    #[test]
    fn default_charge_update_growth_returns_unsupported_capability_2378() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .build()
            .expect("runtime");
        let store = DefaultImplProbeStore;
        let ctx = CallerContext::for_agent("test-agent");

        let err = rt
            .block_on(store.charge_update_growth(&ctx, "alice", "global", 100, 250))
            .expect_err("default charge_update_growth must refuse, not silently allow");
        assert!(
            matches!(&err, StoreError::UnsupportedCapability { capability }
                if capability == "CHARGE_UPDATE_GROWTH"),
            "expected UnsupportedCapability{{CHARGE_UPDATE_GROWTH}}, got: {err}"
        );

        // A shrink-shaped call takes the SAME refusal path: the cheap
        // `new_bytes <= old_bytes` / empty-owner short-circuits live in the
        // ADAPTER impls, not in the trait default, so an unwired adapter
        // cannot be coaxed into a silent success by shrinking or by an
        // anonymous owner.
        let shrink = rt
            .block_on(store.charge_update_growth(&ctx, "alice", "global", 250, 100))
            .expect_err("default refuses regardless of delta sign");
        assert!(
            matches!(&shrink, StoreError::UnsupportedCapability { capability }
                if capability == "CHARGE_UPDATE_GROWTH"),
            "shrink must not reach a silent Ok(0) on the default, got: {shrink}"
        );
        let anon = rt
            .block_on(store.charge_update_growth(&ctx, "", "global", 0, 4096))
            .expect_err("default refuses an empty owner too");
        assert!(
            matches!(&anon, StoreError::UnsupportedCapability { capability }
                if capability == "CHARGE_UPDATE_GROWTH"),
            "empty owner must not reach a silent Ok(0) on the default, got: {anon}"
        );
    }

    /// #10388 / #10393 (3-agent vote (71472661) T-1) — an adapter that does
    /// NOT override `restore_link` fails closed with `UnsupportedCapability`
    /// naming RESTORE_LINK, never a silent fallback to a re-stamped `link`,
    /// and its tally and warnings stay untouched.
    #[test]
    fn default_restore_link_returns_unsupported_capability_10388() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .build()
            .expect("runtime");
        let store = DefaultImplProbeStore;
        let ctx = CallerContext::for_agent("test-agent");
        let link = MemoryLink {
            source_id: "a".into(),
            target_id: "b".into(),
            relation: crate::models::MemoryLinkRelation::RelatedTo,
            created_at: chrono::Utc::now().to_rfc3339(),
            valid_from: None,
            valid_until: None,
            observed_by: Some("ai:peer".into()),
            signature: Some(vec![7; 64]),
            attest_level: Some(
                crate::models::AttestLevel::PeerAttested
                    .as_str()
                    .to_string(),
            ),
            source_cid: None,
            target_cid: None,
        };
        let mut tally = crate::portability::link_restore::LinkAdmission::default();
        let mut warnings = Vec::new();
        let err = rt
            .block_on(store.restore_link(
                &ctx,
                &link,
                crate::portability::link_restore::LinkRestoreGates::Import,
                &mut tally,
                &mut warnings,
            ))
            .expect_err("default restore_link must refuse");
        assert!(
            matches!(&err, StoreError::UnsupportedCapability { capability }
                if capability == "RESTORE_LINK"),
            "expected UnsupportedCapability{{RESTORE_LINK}}, got: {err}"
        );
        assert_eq!((tally.lowered, tally.forged_skipped), (0, 0));
        assert!(
            warnings.is_empty(),
            "the refusal writes no warning: {warnings:?}"
        );
    }

    /// Coverage-floor headroom companion to the probe above (#2378).
    ///
    /// `store/mod.rs` was clearing its 90% floor by 0.02pp before FBL-12
    /// added the `charge_update_growth` default body — one 4-line default
    /// arm was enough to trip the gate. Restoring that 0.02pp would leave
    /// the next unrelated commit one line from the same trip, so this
    /// probes the largest cluster of default arms that had NO test at all:
    /// the Pillar-1 agent-coordination substrate (`action_*` DAG,
    /// `lease_*` mutual exclusion, `signal_*` messaging).
    ///
    /// The contract it pins is a data-integrity one, not a coverage
    /// artefact: every coordination primitive MUST fail closed with
    /// `UnsupportedCapability` on an adapter that has not wired it. These
    /// are the primitives fleets use to divide work — a default that
    /// FABRICATED an answer would be worse than useless. `lease_acquire`
    /// returning a synthetic lease would let two agents both believe they
    /// hold exclusive rights to one action; `action_next` returning
    /// `Ok(None)` would silently report "nothing to do" and stall a
    /// fleet; `signal_ack` returning `Ok(true)` would mark a message
    /// acknowledged that was never stored. Loud refusal lets the caller
    /// degrade; a fabricated success corrupts coordination state.
    #[test]
    fn default_coordination_substrate_impls_fail_closed_2378() {
        use crate::models::{ActionState, EdgeType};

        let rt = tokio::runtime::Builder::new_current_thread()
            .build()
            .expect("runtime");
        let store = DefaultImplProbeStore;
        let ctx = CallerContext::for_agent("test-agent");
        let now = 1_700_000_000_i64;

        let unsupported = |err: &StoreError, cap: &str| {
            assert!(
                matches!(err, StoreError::UnsupportedCapability { capability }
                    if capability == cap),
                "expected UnsupportedCapability{{{cap}}}, got: {err}"
            );
        };

        // --- action DAG: read, transition, and frontier all refuse ---
        unsupported(
            &rt.block_on(store.action_get(&ctx, "a1"))
                .expect_err("action_get default must refuse"),
            "ACTIONS",
        );
        unsupported(
            &rt.block_on(store.action_transition(
                &ctx,
                "a1",
                ActionState::Done,
                Some("holder"),
                now,
            ))
            .expect_err("action_transition default must refuse"),
            "ACTIONS",
        );
        unsupported(
            &rt.block_on(store.action_transition_cas(
                &ctx,
                "a1",
                ActionState::Pending,
                ActionState::Claimed,
                Some("holder"),
                now,
            ))
            .expect_err("action_transition_cas default must refuse"),
            "ACTIONS",
        );
        unsupported(
            &rt.block_on(store.action_list(&ctx, Some("ns"), Some(ActionState::Pending), 10))
                .expect_err("action_list default must refuse"),
            "ACTIONS",
        );
        unsupported(
            &rt.block_on(store.action_add_edge(&ctx, "a1", "a2", EdgeType::Requires, now))
                .expect_err("action_add_edge default must refuse"),
            "ACTIONS",
        );
        unsupported(
            &rt.block_on(store.action_edges_for(&ctx, "a1"))
                .expect_err("action_edges_for default must refuse"),
            "ACTIONS",
        );
        unsupported(
            &rt.block_on(store.action_frontier(&ctx, "ns", 10))
                .expect_err("action_frontier default must refuse"),
            "ACTIONS",
        );
        // A fabricated Ok(None) here would read as "the fleet has nothing
        // to do" — the refusal is what lets a caller distinguish an empty
        // frontier from an unwired substrate.
        unsupported(
            &rt.block_on(store.action_next(&ctx, "ns", Some("agent-1")))
                .expect_err("action_next default must refuse"),
            "ACTIONS",
        );
        unsupported(
            &rt.block_on(store.sweep_pending_action_timeouts(60))
                .expect_err("sweep_pending_action_timeouts default must refuse"),
            "GOVERNANCE_PENDING_TIMEOUT",
        );

        // --- leases: the mutual-exclusion primitive ---
        unsupported(
            &rt.block_on(store.lease_acquire(&ctx, "a1", "holder", now, now + 60))
                .expect_err("lease_acquire default must refuse"),
            "LEASES",
        );
        unsupported(
            &rt.block_on(store.lease_renew(&ctx, "a1", "holder", now, now + 120))
                .expect_err("lease_renew default must refuse"),
            "LEASES",
        );
        unsupported(
            &rt.block_on(store.lease_release(&ctx, "a1", "holder"))
                .expect_err("lease_release default must refuse"),
            "LEASES",
        );
        unsupported(
            &rt.block_on(store.lease_get(&ctx, "a1"))
                .expect_err("lease_get default must refuse"),
            "LEASES",
        );

        // --- signals: inter-agent messaging ---
        unsupported(
            &rt.block_on(store.signal_get(&ctx, "s1"))
                .expect_err("signal_get default must refuse"),
            "SIGNALS",
        );
        unsupported(
            &rt.block_on(store.signal_inbox(&ctx, "ns", Some("agent-1"), 10))
                .expect_err("signal_inbox default must refuse"),
            "SIGNALS",
        );
        unsupported(
            &rt.block_on(store.signal_thread(&ctx, "corr-1"))
                .expect_err("signal_thread default must refuse"),
            "SIGNALS",
        );
        unsupported(
            &rt.block_on(store.signal_ack(&ctx, "s1", now))
                .expect_err("signal_ack default must refuse"),
            "SIGNALS",
        );
    }

    /// Pins the human-readable Display contract for the StoreError
    /// variants the original display test skipped (Conflict /
    /// BackendUnavailable / InvalidInput / UnsupportedCapability /
    /// IntegrityFailed / Backend-via-BoxBackendError).
    #[test]
    fn store_error_remaining_variants_display_their_detail() {
        let conflict = StoreError::Conflict {
            id: "dup-1".to_string(),
        };
        assert_eq!(conflict.to_string(), "identifier conflict on insert: dup-1");

        let unavailable = StoreError::BackendUnavailable {
            backend: "postgres".to_string(),
            sqlstate: None,
            detail: "connection refused".to_string(),
        };
        assert!(unavailable.to_string().contains("postgres"));
        assert!(unavailable.to_string().contains("connection refused"));

        let invalid = StoreError::InvalidInput {
            detail: "empty title".to_string(),
        };
        assert_eq!(invalid.to_string(), "invalid input: empty title");

        let integrity = StoreError::IntegrityFailed {
            detail: "missing agent_id".to_string(),
        };
        assert!(integrity.to_string().contains("missing agent_id"));

        // BoxBackendError is the escape hatch — `new` + From wiring
        // must preserve the underlying message verbatim.
        let boxed: StoreError = BoxBackendError::new("native driver oops").into();
        assert_eq!(
            boxed.to_string(),
            "underlying backend error: native driver oops"
        );
    }

    /// Wire-shape pin for `KgQueryRow` (Track J substrate): the shared
    /// projection both KG backends emit must round-trip through serde
    /// without renaming or dropping fields.
    #[test]
    fn kg_query_row_serde_round_trips() {
        let row = KgQueryRow {
            target_id: "mem-2".to_string(),
            relation: "related_to".to_string(),
            depth: 2,
            path: "mem-0->mem-1->mem-2".to_string(),
            // #3424 — the five display fields the documented wire shape carries.
            title: "the second memory".to_string(),
            target_namespace: "team/alpha".to_string(),
            valid_from: Some("2026-01-01T00:00:00+00:00".to_string()),
            valid_until: None,
            observed_by: Some("ai:alice".to_string()),
        };
        let json = serde_json::to_string(&row).unwrap();
        assert!(json.contains("\"target_id\":\"mem-2\""));
        assert!(json.contains("\"depth\":2"));
        // #3424 — the display fields round-trip too.
        assert!(json.contains("\"title\":\"the second memory\""));
        assert!(json.contains("\"target_namespace\":\"team/alpha\""));
        assert!(json.contains("\"observed_by\":\"ai:alice\""));
        let back: KgQueryRow = serde_json::from_str(&json).unwrap();
        assert_eq!(back, row);
    }

    /// Wire-shape pin for `KgTimelineRow` (J3): optional
    /// `valid_until` / `observed_by` must survive a round-trip in both
    /// the Some and None forms — the SQL fallback emits NULLs for
    /// legacy rows that predate observability tracking.
    #[test]
    fn kg_timeline_row_serde_round_trips_with_and_without_optionals() {
        let full = KgTimelineRow {
            target_id: "mem-9".to_string(),
            relation: "supersedes".to_string(),
            valid_from: "2026-01-01T00:00:00Z".to_string(),
            valid_until: Some("2026-02-01T00:00:00Z".to_string()),
            observed_by: Some("agent-a".to_string()),
            title: "Title".to_string(),
            target_namespace: "ns".to_string(),
        };
        let back: KgTimelineRow =
            serde_json::from_str(&serde_json::to_string(&full).unwrap()).unwrap();
        assert_eq!(back, full);

        let legacy = KgTimelineRow {
            valid_until: None,
            observed_by: None,
            ..full
        };
        let back: KgTimelineRow =
            serde_json::from_str(&serde_json::to_string(&legacy).unwrap()).unwrap();
        assert_eq!(back, legacy);
    }

    /// Wire-shape pin for `KgInvalidateRow` (J4): the no-match outcome
    /// is `found: false` with an empty `valid_until` — a no-op, not an
    /// error — matching the SQLite dispatcher contract.
    #[test]
    fn kg_invalidate_row_serde_round_trips_both_outcomes() {
        let matched = KgInvalidateRow {
            found: true,
            valid_until: "2026-03-01T00:00:00Z".to_string(),
            previous_valid_until: Some("2026-02-01T00:00:00Z".to_string()),
        };
        let back: KgInvalidateRow =
            serde_json::from_str(&serde_json::to_string(&matched).unwrap()).unwrap();
        assert_eq!(back, matched);

        let missed = KgInvalidateRow {
            found: false,
            valid_until: String::new(),
            previous_valid_until: None,
        };
        let back: KgInvalidateRow =
            serde_json::from_str(&serde_json::to_string(&missed).unwrap()).unwrap();
        assert_eq!(back, missed);
    }

    /// Pins the #302-item-5 contract on `VerifyReport`: adapters that
    /// perform no cryptographic verification MUST report
    /// `signature_verified: false` even when `integrity_ok` is true —
    /// and the struct's Clone/Debug derives keep that flag intact.
    #[test]
    fn verify_report_signature_flag_is_independent_of_integrity() {
        let report = VerifyReport {
            memory_id: "mem-7".to_string(),
            integrity_ok: true,
            findings: vec!["structural check only".to_string()],
            signature_verified: false,
            cid_ok: None,
            cid_mismatch: None,
        };
        let cloned = report.clone();
        assert!(cloned.integrity_ok);
        assert!(!cloned.signature_verified);
        let dbg = format!("{report:?}");
        assert!(dbg.contains("signature_verified: false"), "got: {dbg}");
    }

    /// Pins the UpdatePatch "None means leave alone" default: a
    /// default-constructed patch must not name any field.
    #[test]
    fn update_patch_default_touches_nothing() {
        let patch = UpdatePatch::default();
        assert!(patch.title.is_none());
        assert!(patch.content.is_none());
        assert!(patch.tier.is_none());
        assert!(patch.namespace.is_none());
        assert!(patch.tags.is_none());
        assert!(patch.priority.is_none());
        assert!(patch.confidence.is_none());
        assert!(patch.metadata.is_none());
    }

    /// Drives the `DefaultImplProbeStore` happy paths through the trait object
    /// surface so the trait's vtable dispatch (and the test double's
    /// own arms) execute: `dyn MemoryStore` is exactly how the upper
    /// layers consume adapters.
    #[test]
    fn minimal_store_dispatches_through_dyn_trait_object() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .build()
            .expect("runtime");
        let store: Box<dyn MemoryStore> = Box::new(DefaultImplProbeStore);
        let ctx = CallerContext::for_agent("test-agent");
        assert_eq!(store.capabilities(), Capabilities::empty());
        let listed = rt
            .block_on(store.list(&ctx, &Filter::default()))
            .expect("list");
        assert!(listed.is_empty());
        let report = rt.block_on(store.verify(&ctx, "mem-1")).expect("verify");
        assert_eq!(report.memory_id, "mem-1");
        assert!(report.integrity_ok);
        let err = rt.block_on(store.get(&ctx, "missing")).unwrap_err();
        assert!(matches!(err, StoreError::NotFound { id } if id == "missing"));
    }
    #[test]
    fn integrity_findings_union_checks_1624() {
        // #1624 — one checker for both adapters: the union of the two
        // pre-fix sets, with malformed created_at as a FINDING (the
        // postgres adapter used to hard-error; sqlite silently passed).
        let now = chrono::Utc::now().to_rfc3339();
        let mut mem = Memory {
            id: "v-1624".to_string(),
            tier: Tier::Mid,
            namespace: "ns".to_string(),
            title: "  ".to_string(),
            content: String::new(),
            tags: vec![],
            priority: 5,
            confidence: 1.0,
            source: "test".to_string(),
            access_count: 0,
            created_at: "not-a-timestamp".to_string(),
            updated_at: now,
            last_accessed_at: None,
            expires_at: None,
            metadata: serde_json::json!({}),
            ..Memory::default()
        };
        let findings = integrity_findings(&mem);
        assert!(
            findings.iter().any(|f| f == "title is empty"),
            "{findings:?}"
        );
        assert!(
            findings.iter().any(|f| f == "content is empty"),
            "{findings:?}"
        );
        assert!(
            findings.iter().any(|f| f == "metadata.agent_id missing"),
            "{findings:?}"
        );
        assert!(
            findings
                .iter()
                .any(|f| f.starts_with("created_at is not RFC3339")),
            "{findings:?}"
        );
        // A clean row yields zero findings.
        mem.title = "t".to_string();
        mem.content = "c".to_string();
        mem.metadata = serde_json::json!({"agent_id": "alice"});
        mem.created_at = chrono::Utc::now().to_rfc3339();
        assert!(integrity_findings(&mem).is_empty());
    }
    #[test]
    fn for_admin_checked_constructor_cov() {
        // for_admin_checked(.., true) yields a bypass-visibility admin
        // ctx; (.., false) does not. Pins the #1062 constructor arms.
        let admin = CallerContext::for_admin_checked("ops:admin", true);
        assert!(admin.bypass_visibility, "is_admin=true ⇒ bypass");
        let not_admin = CallerContext::for_admin_checked("ops:admin", false);
        assert!(!not_admin.bypass_visibility, "is_admin=false ⇒ no bypass");
    }

    /// Track-J SAL row shapes — exercise the serde derives the cov
    /// scan flagged (the derive code only runs on (de)serialize).
    #[test]
    fn track_j_row_shapes_serde_roundtrip_cov() {
        let tl = KgTimelineRow {
            target_id: "t".into(),
            relation: "related_to".into(),
            valid_from: "2026-01-01T00:00:00Z".into(),
            valid_until: None,
            observed_by: Some("ai:obs".into()),
            title: "ti".into(),
            target_namespace: "ns".into(),
        };
        let j = serde_json::to_string(&tl).expect("ser KgTimelineRow");
        let back: KgTimelineRow = serde_json::from_str(&j).expect("de KgTimelineRow");
        assert_eq!(back, tl);
    }
    /// Coverage (per-module floor): drive the existing test-mod mock
    /// adapters through their FULL method surface. The backfill tests
    /// only call `list_unembedded` + `set_embeddings_batch` on
    /// `StalledBackfillStore`, and only `begin_transaction` on
    /// `DefaultImplProbeStore`, leaving their other stub bodies (and
    /// the inherited trait defaults they expose) unexercised. A
    /// conformance sweep covers them and pins that the mocks behave as
    /// documented — cheap, real, and zero new mock surface.
    #[tokio::test]
    async fn mock_adapters_method_surface_conformance_cov() {
        let ctx = CallerContext::for_agent("cov-agent");
        let mem = {
            let now = chrono::Utc::now().to_rfc3339();
            Memory {
                id: "cov-mem".into(),
                tier: Tier::Mid,
                namespace: "cov".into(),
                title: "t".into(),
                content: "c".into(),
                tags: vec![],
                priority: 5,
                confidence: 1.0,
                source: "test".into(),
                access_count: 0,
                created_at: now.clone(),
                updated_at: now,
                last_accessed_at: None,
                expires_at: None,
                metadata: serde_json::json!({}),
                ..Memory::default()
            }
        };
        let link = MemoryLink {
            source_id: "a".into(),
            target_id: "b".into(),
            relation: crate::models::MemoryLinkRelation::RelatedTo,
            created_at: chrono::Utc::now().to_rfc3339(),
            valid_from: None,
            valid_until: None,
            observed_by: None,
            signature: None,
            attest_level: None,
            source_cid: None,
            target_cid: None,
        };
        let reg = AgentRegistration {
            agent_id: "ai:cov".into(),
            agent_type: "nhi".into(),
            capabilities: vec![],
            registered_at: chrono::Utc::now().to_rfc3339(),
            last_seen_at: chrono::Utc::now().to_rfc3339(),
        };
        let filter = Filter::default();

        // --- StalledBackfillStore: exercise the methods the backfill
        // tests never call.
        let sb = StalledBackfillStore {
            rows: 1,
            written_per_chunk: 1,
        };
        assert!(!sb.capabilities().is_empty());
        assert_eq!(sb.store(&ctx, &mem).await.unwrap(), mem.id);
        assert!(sb.get(&ctx, "x").await.is_err());
        sb.update(&ctx, "x", UpdatePatch::default()).await.unwrap();
        sb.delete(&ctx, "x").await.unwrap();
        assert!(sb.list(&ctx, &filter).await.unwrap().is_empty());
        assert!(sb.search(&ctx, "q", &filter).await.unwrap().is_empty());
        assert!(sb.verify(&ctx, "x").await.unwrap().integrity_ok);
        sb.link(&ctx, &link).await.unwrap();
        assert!(sb.list_links(None).await.unwrap().is_empty());
        sb.register_agent(&ctx, &reg).await.unwrap();

        // --- DefaultImplProbeStore: exercise every stub + the inherited
        // trait defaults it does NOT override (list_by_namespace_prefix
        // now surfaces UnsupportedCapability per #1625).
        let dp = DefaultImplProbeStore;
        assert!(dp.capabilities().is_empty());
        assert!(dp.store(&ctx, &mem).await.is_err());
        assert!(dp.get(&ctx, "x").await.is_err());
        assert!(dp.update(&ctx, "x", UpdatePatch::default()).await.is_err());
        assert!(dp.delete(&ctx, "x").await.is_err());
        assert!(dp.list(&ctx, &filter).await.unwrap().is_empty());
        assert!(dp.search(&ctx, "q", &filter).await.unwrap().is_empty());
        assert!(dp.verify(&ctx, "x").await.unwrap().integrity_ok);
        dp.link(&ctx, &link).await.unwrap();
        assert!(dp.list_links(None).await.unwrap().is_empty());
        dp.register_agent(&ctx, &reg).await.unwrap();
        // Inherited defaults (no override on DefaultImplProbeStore):
        assert!(
            matches!(
                dp.list_by_namespace_prefix(&ctx, "x", 10).await,
                Err(StoreError::UnsupportedCapability { .. })
            ),
            "#1625: default surfaces UnsupportedCapability"
        );
        // v1.0.0 #2638 — the store_with_embedding / store_batch defaults now
        // REFUSE with UnsupportedCapability instead of silently dropping the
        // vector / approximating the all-or-nothing batch contract.
        assert!(
            matches!(
                dp.store_with_embedding(&ctx, &mem, Some(&[0.1]), Some("test#none"))
                    .await,
                Err(StoreError::UnsupportedCapability { .. })
            ),
            "#2638: the default must refuse, not drop the vector"
        );
        assert!(
            matches!(
                dp.store_batch(&ctx, std::slice::from_ref(&mem)).await,
                Err(StoreError::UnsupportedCapability { .. })
            ),
            "#2638: the default must refuse, not approximate atomicity"
        );
        // v1.0.0 #2639 — the list_unembedded default REFUSES rather than
        // answering `Ok(vec![])`: "nothing to embed" and "I never looked" must
        // not be the same value, or the backfill sweep reads an unimplemented
        // scan as end-of-corpus and reports a clean pass.
        assert!(
            matches!(
                dp.list_unembedded(&ctx, 8).await,
                Err(StoreError::UnsupportedCapability { .. })
            ),
            "#2639: the default must refuse, not claim an empty corpus"
        );
        // v1.0.0 #3242 item 6 — update_embedding default REFUSES rather
        // than Ok(()) dropping the vector (same #2444 / #2638 class as
        // store_with_embedding). DefaultImplProbeStore does not override.
        assert!(
            matches!(
                dp.update_embedding(
                    &ctx,
                    "x",
                    Some(&[0.5_f32]),
                    &crate::embeddings::embedding_space_fingerprint("test-space"),
                )
                .await,
                Err(StoreError::UnsupportedCapability { .. })
            ),
            "#3242: the default must refuse, not drop the vector"
        );
    }
}
