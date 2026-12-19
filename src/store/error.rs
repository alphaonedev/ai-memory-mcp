// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Typed SAL error variants and result alias.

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
