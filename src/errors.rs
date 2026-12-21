// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

use axum::Json;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use serde::Serialize;

// ---------------------------------------------------------------------------
// ARCH-9 (FX-C4-batch2, 2026-05-26) — canonical stable error slugs.
//
// Single source of truth for the `&'static str` error slugs returned
// by `MemoryError::code()`, `StorageError::code()`, and
// `StoreError::code()`. Hoisting the literal slugs into shared
// `const`s lets cross-surface parity tests (HTTP / MCP / CLI) assert
// byte-equal slug strings without re-spelling them at each call
// site. Any future slug rename touches one constant rather than
// scattered string literals across three enum bodies and N handler
// branches.
//
// Slug convention: SCREAMING_SNAKE_CASE matching the legacy
// `MemoryError::code()` output so downstream consumers' string-match
// expectations carry through.
// ---------------------------------------------------------------------------

#[allow(dead_code)]
pub mod error_codes {
    // ---- MemoryError-side (handler-facing) ----------------------------------
    pub const NOT_FOUND: &str = "NOT_FOUND";
    pub const VALIDATION_FAILED: &str = "VALIDATION_FAILED";
    pub const DATABASE_ERROR: &str = "DATABASE_ERROR";
    pub const CONFLICT: &str = "CONFLICT";
    pub const REFLECTION_DEPTH_EXCEEDED: &str = "REFLECTION_DEPTH_EXCEEDED";
    pub const SYNTHESIS_DEPTH_EXCEEDED: &str = "SYNTHESIS_DEPTH_EXCEEDED";
    pub const REFLECTION_CYCLE_DETECTED: &str = "REFLECTION_CYCLE_DETECTED";
    pub const GOVERNANCE_REFUSED: &str = "GOVERNANCE_REFUSED";
    /// v0.7.0 multi-agent literal-sweep (scanner B finding F-B5.x) —
    /// per-agent / per-namespace K8 quota exceeded. Emitted by the
    /// HTTP create-handler (`src/handlers/create.rs`) and the
    /// equivalent MCP store path when `agent_quotas` enforcement
    /// trips before the canonical `db::insert` write. Was previously
    /// a scattered string literal at 4 production sites; centralised
    /// here as the canonical shared slug.
    pub const QUOTA_EXCEEDED: &str = "QUOTA_EXCEEDED";
    /// #626 Layer-3 (C7) — agent-attestation gate rejection on the write
    /// path. Emitted (403 FORBIDDEN) by the HTTP create-handler
    /// (`src/handlers/create.rs`) when a presented Ed25519 signature fails
    /// to verify against the agent's bound public key, or when
    /// attestation is required — the v0.9 default (#1751), unless the
    /// operator set the `AI_MEMORY_REQUIRE_AGENT_ATTESTATION=0` opt-out —
    /// and the write is unsigned / the agent has no bound key. The MCP
    /// store path surfaces the same condition as a plain error string.
    pub const ATTESTATION_FAILED: &str = "ATTESTATION_FAILED";
    /// #9554 — a signed write requested `on_conflict=version` on an existing
    /// `(title, namespace)` slot where renaming the title would invalidate the
    /// caller's Ed25519 write signature (409 CONFLICT).
    pub const SIGNED_CONFLICT_RENAME_REFUSED: &str = "SIGNED_CONFLICT_RENAME_REFUSED";
    /// #9555 — a signed write failed closed because the signing process ran a
    /// less-strict `AI_MEMORY_SECRET_SCREEN_MODE` than the daemon (403 FORBIDDEN,
    /// naming both modes with zero secret bytes).
    pub const SECRET_SCREEN_MODE_MISMATCH: &str = "SECRET_SCREEN_MODE_MISMATCH";
    /// #2550 — a create-family write whose caller-supplied `agent_id` /
    /// `metadata.agent_id` disagrees with the authenticated principal (403).
    /// Pre-#2550 the single-create surface returned this refusal untyped and
    /// the bulk surface OVERWROTE the disagreeing claim silently.
    pub const AGENT_ID_MISMATCH: &str = "AGENT_ID_MISMATCH";
    /// #2552 / #2588 — a bulk row whose write could not be replicated to the
    /// configured quorum. The LOCAL commit already landed (ADR-0001 never
    /// rolls back on a quorum miss), so this rides the bulk envelope's
    /// `warnings[]` channel rather than `errors[]`.
    pub const REPLICATION_UNAVAILABLE: &str = "REPLICATION_UNAVAILABLE";
    /// #2552 — the safe fallback class for a bulk row failure whose raw text
    /// matched no allowlisted classifier arm. Paired with the #851 sanitized
    /// `"internal error"` label so no raw substrate text reaches the wire.
    pub const INTERNAL_ERROR: &str = "INTERNAL_ERROR";
    /// #3713 — the three FOREIGN-CLASS `MemoryError` variants (a filesystem
    /// op, an LLM / curator call, a codec) whose payload is OPERATOR-ONLY
    /// detail: the MCP funnel renders each as a constant, never its text.
    pub const FILESYSTEM_ERROR: &str = "FILESYSTEM_ERROR";
    pub const LLM_ERROR: &str = "LLM_ERROR";
    pub const CODEC_ERROR: &str = "CODEC_ERROR";
    /// #3713 — an own-vocabulary refusal that already carries its wire slug
    /// in its text (`ATTESTATION_FAILED: …`, a governance deny message, an
    /// offload integrity verdict). Passes through every surface verbatim.
    pub const REFUSED: &str = "REFUSED";

    // ---- StorageError-side (substrate-facing) -------------------------------
    pub const PENDING_ACTION_NOT_FOUND: &str = "PENDING_ACTION_NOT_FOUND";
    pub const AMBIGUOUS_ID_PREFIX: &str = "AMBIGUOUS_ID_PREFIX";
    pub const INVALID_ARGUMENT: &str = "INVALID_ARGUMENT";
    pub const PENDING_ACTION_STATE_INVALID: &str = "PENDING_ACTION_STATE_INVALID";
    pub const LINK_PERMISSION_DENIED: &str = "LINK_PERMISSION_DENIED";
    pub const LINK_REFLECTION_CYCLE: &str = "LINK_REFLECTION_CYCLE";
    pub const APPROVER_LAUNDERING: &str = "APPROVER_LAUNDERING";
    pub const UNIQUE_CONFLICT: &str = "UNIQUE_CONFLICT";
    pub const ARCHIVE_RESTORE_COLLISION: &str = "ARCHIVE_RESTORE_COLLISION";
    pub const ARCHIVE_SUPERSEDE_FAILED: &str = "ARCHIVE_SUPERSEDE_FAILED";
    pub const SQLCIPHER_MISSING_PASSPHRASE: &str = "SQLCIPHER_MISSING_PASSPHRASE";
    /// v1.0.0 #3426 — the ONE closed-vocabulary slug every cross-owner
    /// authorization refusal on the HTTP surface carries (memory update /
    /// delete / promote, link create / delete, kg timeline / invalidate),
    /// rendered by `handlers::parity::owner_gate_refusal`. A refusal body is
    /// `{error, code, caller, <id>}` and NEVER names the owning agent: the
    /// owner is a server-side `AUTHZ_TRACE_TARGET` concern (TIER 2 audience),
    /// not a wire concern — pre-#3426 the `"owner"` field was a cross-tenant
    /// identity oracle for any caller holding a row id it was not entitled to.
    pub const NOT_OWNER: &str = "NOT_OWNER";

    /// v1.0.0 #3775 — a write that would store the caller as the durable
    /// OWNER of a resource (a webhook subscription) was refused because no
    /// identity was asserted: the per-request `anonymous:req-<uuid8>`
    /// principal is fresh on every request and could never satisfy the
    /// owner gate (#3407 `NOT_OWNER`) on the row it would create. Distinct
    /// from `NOT_OWNER`: no row exists, and no owner is being compared.
    pub const IDENTITY_REQUIRED: &str = "IDENTITY_REQUIRED";

    /// v1.0.0 #3196 — a `find_paths` traversal was refused because it would
    /// exceed the materialised-prefix budget
    /// ([`crate::storage::FIND_PATHS_MAX_PREFIXES`]). Shared slug for the SAL
    /// [`crate::store::StoreError::TraversalBudgetExceeded`] and the
    /// `db::`-funnel
    /// [`crate::storage::StorageError::TraversalBudgetExceeded`] so the
    /// HTTP / MCP / CLI surfaces emit one canonical code across both
    /// backends.
    pub const TRAVERSAL_BUDGET_EXCEEDED: &str = "TRAVERSAL_BUDGET_EXCEEDED";

    // ---- StoreError-side (SAL trait-facing) ---------------------------------
    pub const STORE_BACKEND_UNAVAILABLE: &str = "BACKEND_UNAVAILABLE";
    pub const STORE_UNSUPPORTED_CAPABILITY: &str = "UNSUPPORTED_CAPABILITY";
    pub const STORE_OPERATION_FAILED: &str = "STORE_OPERATION_FAILED";
    pub const STORE_DATABASE_ERROR: &str = "DATABASE_ERROR";
    pub const STORE_NOT_FOUND: &str = "NOT_FOUND";
    pub const STORE_VALIDATION_FAILED: &str = "VALIDATION_FAILED";
    pub const STORE_GOVERNANCE_REFUSED: &str = "GOVERNANCE_REFUSED";
    pub const STORE_VERSION_CONFLICT: &str = "VERSION_CONFLICT";

    /// #1955 [P1][R45] — a mutating write refused because the substrate
    /// record-stop actuator is engaged. Shared slug for the SAL
    /// [`crate::store::StoreError::Stopped`] and the `db::`-funnel
    /// [`crate::storage::StorageError::RecordStopped`] so the HTTP / MCP /
    /// CLI surfaces emit one canonical code.
    pub const RECORD_STOPPED: &str = "RECORD_STOPPED";

    /// #3877 — the record-stop state could not be read from the audit chain, so
    /// a mutating write was refused FAIL-CLOSED (vote `4d3ea1c5` = B). DISTINCT
    /// from [`RECORD_STOPPED`]: this asserts "cannot determine", not "stopped";
    /// the de-latch makes the next write re-probe, so it is a transient/retry code.
    pub const RECORD_STOP_INDETERMINATE: &str = "RECORD_STOP_INDETERMINATE";

    /// #4400 — a mutating write refused because this process's flat audit
    /// trail failed and `AI_MEMORY_REQUIRE_AUDIT_TRAIL` is set. Retryable (503):
    /// the gate clears itself once the trail records again.
    pub const AUDIT_TRAIL_UNAVAILABLE: &str = "AUDIT_TRAIL_UNAVAILABLE";

    /// v1.0.0 #2445 — this database's schema is AHEAD of the running binary's
    /// migration ladder, so the substrate refuses to operate it rather than
    /// write rows an older code path shapes wrongly. Un-prefixed (the
    /// [`RECORD_STOPPED`] precedent): like the record-stop this is a
    /// deliberate refusal STATE shared across surfaces, not a backend fault,
    /// so a `STORE_`-prefixed constant with a different wire value would be
    /// misleading.
    pub const SCHEMA_AHEAD_OF_BINARY: &str = "SCHEMA_AHEAD_OF_BINARY";

    /// v1.0.0 #2564 — this database's recorded `schema_version` is zero,
    /// negative or absent while the database provably holds durable rows from a
    /// post-v2 schema, so the substrate refuses to operate it rather than
    /// replay the ENTIRE migration ladder over live data with the
    /// pre-migration safety snapshot suppressed. Un-prefixed for the same
    /// reason as [`SCHEMA_AHEAD_OF_BINARY`]: a deliberate refusal STATE shared
    /// across surfaces, not a backend fault. It is a SEPARATE slug because the
    /// operator action is the opposite one ("your stamp row was destroyed",
    /// not "run a newer binary").
    pub const SCHEMA_STAMP_INVALID: &str = "SCHEMA_STAMP_INVALID";

    /// v1.0.0 #2555 — this database's recorded `schema_version` is ABOVE the
    /// maximum any real migration ladder can reach, i.e. a fabricated /
    /// corrupted stamp (an unconstrained integer let one be written). The
    /// substrate refuses to operate it rather than trip the schema-ahead DENY
    /// on every daemon reading the (shared postgres) ledger with no in-product
    /// recovery. Un-prefixed for the same reason as [`SCHEMA_AHEAD_OF_BINARY`]:
    /// a deliberate refusal STATE shared across surfaces, not a backend fault.
    /// A SEPARATE slug because the operator action differs ("restamp the
    /// poisoned ledger", not "run a newer binary").
    pub const SCHEMA_VERSION_POISONED: &str = "SCHEMA_VERSION_POISONED";

    /// v1.0.0 #3411 / #3434 — a read-only verb (`boot`, `doctor`) opened a
    /// database whose schema stamp is STRICTLY BEHIND this binary. A writer
    /// (`db::open`, the daemon) would migrate;
    /// these verbs must not. Un-prefixed for the same reason as
    /// [`SCHEMA_AHEAD_OF_BINARY`]: a deliberate refusal STATE shared across
    /// surfaces, not a backend fault. A SEPARATE slug because the operator
    /// action is the opposite of ahead ("migrate this database / start the
    /// daemon", not "run a newer binary").
    pub const SCHEMA_BEHIND_READ_ONLY_REFUSAL: &str = "SCHEMA_BEHIND_READ_ONLY_REFUSAL";

    /// v1.0.0 #3288 — `GET /api/v1/export` without paging parameters over a
    /// corpus larger than the page ceiling. Refused rather than truncated: a
    /// client that predates paging would store a partial body as a complete
    /// backup. The remedy is `?limit=N` and following `next_cursor`.
    pub const EXPORT_PAGING_REQUIRED: &str = "EXPORT_PAGING_REQUIRED";

    /// v1.0.0 #3288 — an export `cursor` this server could not have minted.
    pub const EXPORT_CURSOR_INVALID: &str = "EXPORT_CURSOR_INVALID";

    /// v1.0.0 #3288 — an export `limit` outside `1..=max_page_size`. Refused
    /// rather than clamped so the caller learns the real ceiling.
    pub const EXPORT_LIMIT_OUT_OF_RANGE: &str = "EXPORT_LIMIT_OUT_OF_RANGE";

    /// v1.0.0 #10028 / #10032 / #10033 — an export over a store that holds a
    /// row sealed at rest (`encrypted_envelope` set). No export format carries
    /// the envelope, so the export is refused (409) and nothing is written,
    /// rather than the row being decrypted into the artifact (3-agent vote
    /// 71472661 V3-STD4-SCOPE C-3).
    pub const SEALED_EXPORT_REFUSED: &str = "SEALED_EXPORT_REFUSED";
}

// ---------------------------------------------------------------------------
// #1558 batch 5 wave 2 — canonical wire-visible error prose.
//
// Single source of truth for duplicated human-readable error messages
// emitted across the HTTP / MCP / CLI surfaces. Hoisting the spellings
// into shared `const`s (and tiny `format!` helpers for the templated
// shapes) means a future wording change touches one definition rather
// than dozens of scattered string literals — and the no-hardcoded-
// literals ratchet (`scripts/check-hardcoded-literals.sh`) can burn
// the baseline down. Every value below is BYTE-IDENTICAL to the
// literal it replaced; this module never rewords.
//
// `Display`-impl `write!` bodies and `#[error(...)]` attributes keep
// their literal spellings (the format string must be a literal there);
// those irreducible sites stay below the ratchet's 3-site threshold.
// ---------------------------------------------------------------------------

pub(crate) mod auth_messages;
pub(crate) mod governance_refusal;
pub(crate) mod import_messages;
mod messages;
pub mod quota_error;
pub mod version_conflict;
pub use messages::msg;
pub(crate) mod session_signer_funnel;
pub(crate) mod storage_dtos;
pub(crate) mod storage_error;

#[allow(dead_code)]
#[derive(Debug, Serialize)]
pub struct ApiError {
    pub code: &'static str,
    pub message: String,
}

#[allow(dead_code)]
#[derive(Debug)]
pub enum MemoryError {
    NotFound(String),
    ValidationFailed(String),
    DatabaseError(String),
    Conflict(String),
    /// v0.7.0 recursive-learning Task 4/8 (issue #655) — emitted by the
    /// `memory_reflect` write path when the proposed reflection's depth
    /// exceeds the resolved namespace
    /// [`crate::models::GovernancePolicy::effective_max_reflection_depth`]
    /// cap. The variant carries the structured triple so Task 5/8 can
    /// match on it without parsing a string, then emit a `signed_events`
    /// audit row for the refusal decision.
    ///
    /// Wire shape (HTTP): `409 CONFLICT` with code `REFLECTION_DEPTH_EXCEEDED`.
    ReflectionDepthExceeded {
        attempted: u32,
        cap: u32,
        namespace: String,
    },
    /// Issue #1240 (HIGH) — emitted by the `memory_store` write path when
    /// the synthesis-pass recursion depth (post-store hooks that fire
    /// further `memory_store` calls, e.g. via curator chain-fire) exceeds
    /// the compiled-in cap of 3. Mirrors the
    /// [`Self::ReflectionDepthExceeded`] variant so audit + wire shape
    /// stay symmetric across the two recursive-write primitives.
    ///
    /// Wire shape (HTTP): `409 CONFLICT` with code `SYNTHESIS_DEPTH_EXCEEDED`.
    SynthesisDepthExceeded {
        attempted: u32,
        cap: u32,
        namespace: String,
    },
    /// v0.7.0 L1-2 (issue #659) — emitted by the `memory_link` write path
    /// when adding a `reflects_on` edge would close a cycle in the
    /// reflection graph. Carries `source`, `target`, and the reconstructed
    /// `cycle_path` (ordered `source → … → source`) for the audit row and
    /// the operator-readable error message.
    ///
    /// Wire shape (HTTP / MCP): surfaced as a `String` error at the MCP
    /// layer with code `REFLECTION_CYCLE_DETECTED`.
    ReflectionCycleDetected {
        source: String,
        target: String,
        cycle_path: Vec<String>,
    },
    /// v0.7.0 L1-6 Deliverable E (issue #691) — emitted by
    /// [`crate::storage::insert`], [`crate::storage::insert_with_conflict`],
    /// and [`crate::storage::insert_if_newer`] when the optional
    /// [`crate::storage::GOVERNANCE_PRE_WRITE`] hook returns `Err(reason)`.
    /// The hook is installed once at daemon `serve` boot and consults the
    /// substrate's signed `governance_rules` table via
    /// `governance::agent_action::check_agent_action` against a synthetic
    /// `Custom { custom_kind = "memory_write" }` action; a `Refuse`
    /// decision short-circuits the SQL `INSERT` cleanly (no row written,
    /// no partial state).
    ///
    /// The hook is NOT installed in CLI one-shot mode — operator-direct
    /// CLI invocations stay unimpeded by design (operator standing
    /// directive: rules gate AGENT writes, not the operator's own
    /// hands-on substrate ops).
    ///
    /// Wire shape (HTTP): `403 FORBIDDEN` with code `GOVERNANCE_REFUSED`.
    /// Carries the operator-authored `reason` from the matching
    /// `governance_rules.reason` column verbatim.
    RefusedByGovernance(String),
    /// #963 Phase 2 — substrate gate-evaluator refusal
    /// ([`crate::storage::enforce_governance`] /
    /// `Store::enforce_governance_action`). Distinguished from
    /// [`Self::RefusedByGovernance`] (the substrate pre-write hook) by
    /// carrying the typed [`crate::governance::GovernanceRefusal`]
    /// envelope so handlers can surface
    /// `denied_level` / `namespace` / `owner` in HTTP / MCP / CLI
    /// responses without re-parsing the wire message.
    ///
    /// Wire shape (HTTP): `403 FORBIDDEN` with code `GOVERNANCE_REFUSED`.
    /// The `message()` is the canonical envelope `Display`
    /// (`"<action> denied by governance: <reason>"`), byte-identical to
    /// the pre-#963 free-form `Deny(String)` wire shape.
    RefusedByGovernanceGate(crate::models::governance_refusal::GovernanceRefusal),
    /// #3713 — a `std::fs` / `std::io` failure (skill import/export,
    /// transcript reads). The payload is the io error's text and is
    /// OPERATOR-ONLY: the MCP funnel (`crate::mcp::error_text`) renders this
    /// variant as a constant, because an io message can name the operator's
    /// resolved path.
    Filesystem(String),
    /// #3713 — an LLM / curator round-trip failed (auto-tag, consolidate
    /// summarisation, atomise). The payload is BOUNDED OWN text, not foreign:
    /// the LLM client never retains a provider body or an arbitrary
    /// downstream error source (#3648, `llm::ProviderError`), and the curator
    /// wraps only that client's text or a serde line/column diagnostic. So
    /// the MCP funnel passes it through — a caller told "provider X: http
    /// 401" can act on it; a constant would be a flatten (property 3).
    Llm(String),
    /// #3713 — a codec failure (zstd, serde). OPERATOR-ONLY payload.
    Codec(String),
    /// #3713 — an OWN-VOCABULARY refusal whose text already carries its wire
    /// slug (`ATTESTATION_FAILED: …`, `<action> denied by governance: …`, an
    /// offload integrity / signature verdict). It exists so a refusal that
    /// used to ride an `anyhow` chain as a bare string has a TYPED ROOT the
    /// `From<anyhow>` classifier can see — otherwise the MCP funnel would
    /// flatten it to the storage constant (property 3 of the #3713 ruling).
    /// Build one with [`refusal`].
    Refused(String),
    /// #3713 — a per-agent quota refusal (`QuotaCheckError::Quota`). OUR OWN
    /// closed vocabulary: the caller needs the limit name and the numbers, so
    /// the MCP funnel passes it through unchanged (wire slug
    /// `QUOTA_EXCEEDED`, the same code the HTTP 429 envelope carries).
    QuotaExceeded(crate::errors::quota_error::QuotaError),
    /// #4400 — a mutating operation refused while this process's flat audit
    /// trail is not recording (`AI_MEMORY_REQUIRE_AUDIT_TRAIL`). Our own text,
    /// passed through unchanged; HTTP 503 because it clears itself.
    AuditTrailUnavailable(String),
    /// v1.0.0 #5035 — a mutating operation refused because the database schema
    /// moved AHEAD of this binary after the connection was opened. Our own
    /// path-free text (`schema_guard::LIVE_TARGET_LABEL`), passed through
    /// unchanged; HTTP 503 with wire slug `SCHEMA_AHEAD_OF_BINARY`, the same
    /// envelope the SAL `StoreError::SchemaAheadOfBinary` maps to.
    SchemaAheadOfBinary(String),
    /// #8487 — a `memory_notify` idempotency key was reused with DIFFERENT
    /// content. Carries the id of the delivery the key already names so the
    /// sender can reconcile. Our own text; the key itself is never echoed.
    NotifyIdempotencyConflict {
        /// The inbox row the first delivery under this key created.
        original_id: String,
    },
}

impl MemoryError {
    /// #3713 — is this a FOREIGN-CLASS variant, i.e. one whose payload is a
    /// driver / io / codec `Display` that belongs to the OPERATOR and must
    /// never be rendered to a caller? The other variants — including `Llm`,
    /// whose text is bounded at the client boundary (#3648) — carry our own
    /// closed vocabulary and pass through the MCP funnel unchanged.
    #[must_use]
    pub fn is_foreign_class(&self) -> bool {
        matches!(
            self,
            Self::DatabaseError(_) | Self::Filesystem(_) | Self::Codec(_)
        )
    }

    pub fn code(&self) -> &'static str {
        // ARCH-9 (FX-C4-batch2, 2026-05-26): each arm returns a slug
        // from the shared `error_codes` const set so cross-surface
        // (HTTP / MCP / CLI) parity tests can assert byte-equal slug
        // strings against the same source of truth.
        match self {
            Self::NotFound(_) => error_codes::NOT_FOUND,
            Self::ValidationFailed(_) => error_codes::VALIDATION_FAILED,
            Self::DatabaseError(_) => error_codes::DATABASE_ERROR,
            Self::Conflict(_) | Self::NotifyIdempotencyConflict { .. } => error_codes::CONFLICT,
            Self::ReflectionDepthExceeded { .. } => error_codes::REFLECTION_DEPTH_EXCEEDED,
            Self::SynthesisDepthExceeded { .. } => error_codes::SYNTHESIS_DEPTH_EXCEEDED,
            Self::ReflectionCycleDetected { .. } => error_codes::REFLECTION_CYCLE_DETECTED,
            Self::RefusedByGovernance(_) | Self::RefusedByGovernanceGate(_) => {
                error_codes::GOVERNANCE_REFUSED
            }
            Self::Filesystem(_) => error_codes::FILESYSTEM_ERROR,
            Self::Llm(_) => error_codes::LLM_ERROR,
            Self::Codec(_) => error_codes::CODEC_ERROR,
            Self::QuotaExceeded(_) => error_codes::QUOTA_EXCEEDED,
            Self::Refused(_) => error_codes::REFUSED,
            Self::AuditTrailUnavailable(_) => error_codes::AUDIT_TRAIL_UNAVAILABLE,
            Self::SchemaAheadOfBinary(_) => error_codes::SCHEMA_AHEAD_OF_BINARY,
        }
    }

    pub fn status(&self) -> StatusCode {
        match self {
            Self::NotFound(_) => StatusCode::NOT_FOUND,
            Self::ValidationFailed(_) => StatusCode::BAD_REQUEST,
            Self::DatabaseError(_) | Self::Filesystem(_) | Self::Llm(_) | Self::Codec(_) => {
                StatusCode::INTERNAL_SERVER_ERROR
            }
            // The substrate refusal is a policy-conflict (caller asked
            // for an action the configured cap forbids); CONFLICT matches
            // the rest of governance-style refusals.
            Self::Conflict(_)
            | Self::NotifyIdempotencyConflict { .. }
            | Self::ReflectionDepthExceeded { .. }
            | Self::SynthesisDepthExceeded { .. }
            | Self::ReflectionCycleDetected { .. } => StatusCode::CONFLICT,
            // L1-6 Deliverable E — a pre-write hook refusal is a typed
            // authorization-style denial: the caller's request was
            // well-formed but the operator-signed governance ruleset
            // explicitly refuses it. 403 FORBIDDEN matches the HTTP
            // semantic the rest of the substrate exposes for "the
            // server understood but refuses to authorize".
            Self::RefusedByGovernance(_) | Self::RefusedByGovernanceGate(_) => {
                StatusCode::FORBIDDEN
            }
            Self::QuotaExceeded(_) => StatusCode::TOO_MANY_REQUESTS,
            Self::Refused(_) => StatusCode::FORBIDDEN,
            Self::AuditTrailUnavailable(_) | Self::SchemaAheadOfBinary(_) => {
                StatusCode::SERVICE_UNAVAILABLE
            }
        }
    }

    pub fn message(&self) -> String {
        match self {
            Self::NotFound(m)
            | Self::ValidationFailed(m)
            | Self::DatabaseError(m)
            | Self::Conflict(m)
            | Self::Filesystem(m)
            | Self::Llm(m)
            | Self::Codec(m)
            | Self::Refused(m)
            | Self::AuditTrailUnavailable(m)
            | Self::SchemaAheadOfBinary(m) => m.clone(),
            Self::ReflectionDepthExceeded {
                attempted,
                cap,
                namespace,
            } => format!(
                "reflection depth {attempted} would exceed namespace \
                 max_reflection_depth {cap} (namespace='{namespace}')"
            ),
            Self::SynthesisDepthExceeded {
                attempted,
                cap,
                namespace,
            } => format!(
                "synthesis depth {attempted} would exceed compiled \
                 max_synthesis_depth {cap} (namespace='{namespace}')"
            ),
            Self::ReflectionCycleDetected {
                source,
                target,
                cycle_path,
            } => format!(
                "adding reflects_on edge {source} → {target} would create a cycle: {}",
                cycle_path.join(" → ")
            ),
            Self::RefusedByGovernance(reason) => {
                format!("write refused by substrate governance: {reason}")
            }
            // #963 Phase 2 — the gate-evaluator refusal carries the
            // canonical Display via `GovernanceRefusal::Display`, which
            // is byte-identical to the pre-#963 `Deny(String)` shape:
            // `"<action> denied by governance: <reason>"`. Surface that
            // directly so the HTTP / MCP / CLI surfaces emit the same
            // wire string they did before the typed envelope landed.
            Self::RefusedByGovernanceGate(refusal) => refusal.to_string(),
            Self::QuotaExceeded(q) => q.to_string(),
            Self::NotifyIdempotencyConflict { original_id } => format!(
                "idempotency key already used with different content; original id {original_id}"
            ),
        }
    }
}

impl IntoResponse for MemoryError {
    fn into_response(self) -> Response {
        let body = ApiError {
            code: self.code(),
            message: self.message(),
        };
        (self.status(), Json(body)).into_response()
    }
}

impl std::fmt::Display for MemoryError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "[{}] {}", self.code(), self.message())
    }
}

/// #3713 — give an own-vocabulary refusal a TYPED ROOT on an `anyhow` chain.
///
/// `anyhow::anyhow!("ATTESTATION_FAILED: …")` produces a string error the
/// [`MemoryError`] classifier cannot tell from a driver's text, so the MCP
/// funnel would flatten it. `Err(refusal("…"))` keeps the same `Display`
/// (`{e}` and `{e:#}` are byte-identical) and classifies as
/// [`MemoryError::Refused`], which passes through verbatim.
pub fn refusal(msg: impl Into<String>) -> anyhow::Error {
    anyhow::Error::new(OwnText::Refusal(msg.into()))
}

/// #3713 — the [`refusal`] twin for the caller's OWN bad input
/// (`INVALID_INPUT: …`): classifies as [`MemoryError::ValidationFailed`].
pub fn invalid_input(msg: impl Into<String>) -> anyhow::Error {
    anyhow::Error::new(OwnText::InvalidInput(msg.into()))
}

/// #3713 — the typed root [`refusal`] / [`invalid_input`] plant on an `anyhow`
/// chain. Its `Display` is the bare message, so a chain that used to be
/// `anyhow!("…")` renders byte-identically everywhere it is still rendered
/// as text (CLI, logs); only the classifier below reads the variant.
#[derive(Debug)]
pub enum OwnText {
    /// An own-vocabulary refusal → [`MemoryError::Refused`].
    Refusal(String),
    /// The caller's own bad input → [`MemoryError::ValidationFailed`].
    InvalidInput(String),
}

impl std::fmt::Display for OwnText {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Refusal(m) | Self::InvalidInput(m) => f.write_str(m),
        }
    }
}

impl std::error::Error for OwnText {}

/// #4622 - the typed root a "reflection (or source member) is hidden or
/// missing" refusal plants on an `anyhow` chain. Its `Display` is
/// byte-identical to the text the chain carried before (`reflection not
/// found: <id>`), so every text consumer (CLI, logs, the MCP wire message)
/// is unchanged. The HTTP skill-promote route reads the TYPE by downcast to
/// answer 404, instead of matching the words "not found" in the text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReflectionNotFound {
    reflection_id: String,
}

impl ReflectionNotFound {
    /// Build the verdict keyed only to the requested reflection id, so a
    /// hidden member and a missing one stay indistinguishable (#3551).
    #[must_use]
    pub fn new(reflection_id: impl Into<String>) -> Self {
        Self {
            reflection_id: reflection_id.into(),
        }
    }
}

impl std::fmt::Display for ReflectionNotFound {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "reflection not found: {}", self.reflection_id)
    }
}

impl std::error::Error for ReflectionNotFound {}

/// #10012 — the session write-seal funnel refuses inside a SQL trigger, so
/// its refusal arrives as a driver error. Map it back to our own refusal.
fn funnel_refusal_of(e: &rusqlite::Error) -> Option<String> {
    match e {
        rusqlite::Error::SqliteFailure(_, Some(text)) => {
            session_signer_funnel::funnel_refusal(text)
        }
        rusqlite::Error::UserFunctionError(inner) => {
            session_signer_funnel::funnel_refusal(&inner.to_string())
        }
        _ => None,
    }
}

impl From<anyhow::Error> for MemoryError {
    fn from(e: anyhow::Error) -> Self {
        if let Some(refusal) = e
            .chain()
            .find_map(|cause| cause.downcast_ref::<rusqlite::Error>())
            .and_then(funnel_refusal_of)
        {
            return Self::Refused(refusal);
        }
        // #3713 — a chain whose root was planted by `refusal` /
        // `invalid_input` is our own text; nothing to classify.
        if let Some(own) = e.downcast_ref::<OwnText>() {
            return match own {
                OwnText::Refusal(m) => Self::Refused(m.clone()),
                OwnText::InvalidInput(m) => Self::ValidationFailed(m.clone()),
            };
        }
        // #4622 - a hidden or missing reflection / source member is our own
        // typed root. It stays a refusal (JSON-RPC `REFUSED`, text unchanged)
        // so the wire code does not move; the HTTP route reads the type.
        if let Some(rnf) = e.downcast_ref::<ReflectionNotFound>() {
            return Self::Refused(rnf.to_string());
        }
        // #8832 - a skill-register metadata refusal is our own typed root,
        // one fixed message per class. It stays a refusal with its text
        // unchanged; the HTTP register route downcasts the type first.
        if let Some(r) = e.downcast_ref::<storage_dtos::RegisterMetadataRefusal>() {
            return Self::Refused(r.message().to_owned());
        }
        // #10061 - a sealed-at-rest export refusal is our own typed root
        // (table, count and first id only, never content): it reaches the
        // MCP caller as itself, `SEALED_EXPORT_REFUSED: ...`, not as the
        // foreign storage constant.
        if let Some(r) = e.downcast_ref::<storage_dtos::SealedExportRefused>() {
            return Self::Refused(r.to_string());
        }
        // #3713 — the optimistic-concurrency conflict (`memory_update`'s
        // `expected_version`) is our own typed root; keep its text.
        if let Some(vc) = e.downcast_ref::<crate::errors::version_conflict::VersionConflict>() {
            return Self::Conflict(vc.to_string());
        }
        // #3713 — the offload store's typed verdicts (`anyhow!(OffloadError)`
        // keeps the concrete type downcastable): not-found stays a
        // not-found, the policy cap is the caller's input, and a failed
        // integrity / signature check is a refusal — all our own text.
        if let Some(oe) = e.downcast_ref::<crate::errors::governance_refusal::OffloadError>() {
            use crate::errors::governance_refusal::OffloadError as OE;
            return match oe {
                OE::NotFound { .. } => Self::NotFound(oe.to_string()),
                OE::SizeLimitExceeded { .. } => Self::ValidationFailed(oe.to_string()),
                OE::IntegrityFailed { .. } | OE::SignatureFailed { .. } => {
                    Self::Refused(oe.to_string())
                }
            };
        }
        // v0.7.0 L1-6 Deliverable E — promote a substrate-layer
        // `GovernanceRefusal` wrapped in `anyhow::Error` (the shape
        // emitted by `storage::insert*` when the pre-write hook fires)
        // into the typed `RefusedByGovernance` variant so HTTP handlers
        // get the right 403 status + `GOVERNANCE_REFUSED` code without
        // every callsite having to downcast manually. Kept as a
        // generic fall-through to `DatabaseError` for all other
        // anyhow chains so this conversion stays additive.
        if let Some(refusal) =
            e.downcast_ref::<crate::errors::governance_refusal::GovernanceRefusal>()
        {
            return Self::RefusedByGovernance(refusal.reason.clone());
        }
        // #963 Phase 2 — the gate-evaluator refusal envelope (typed
        // `crate::models::governance_refusal::GovernanceRefusal`, re-exported as
        // `crate::governance::GovernanceRefusal`). Distinct from the
        // pre-write hook refusal above (`crate::errors::governance_refusal::GovernanceRefusal`),
        // even though they share a struct name in different modules. The
        // canonical Display is preserved through `RefusedByGovernanceGate`
        // (see `message()` arm), and the typed fields survive the round
        // trip via the variant's payload so downstream handlers can
        // surface `denied_level`/`namespace`/`owner` in JSON.
        if let Some(refusal) =
            e.downcast_ref::<crate::models::governance_refusal::GovernanceRefusal>()
        {
            return Self::RefusedByGovernanceGate(refusal.clone());
        }
        // #962 — typed substrate-layer error envelope. Each
        // `StorageError` variant maps to its canonical HTTP status by
        // selecting the right `MemoryError` discriminant; the
        // user-facing message is the variant's `Display` impl so the
        // wire shape stays byte-identical to the pre-#962 `bail!()`
        // strings (preserves `.to_string().starts_with(...)` consumers).
        if let Some(se) = e.downcast_ref::<storage_error::StorageError>() {
            use storage_error::StorageError as SE;
            return match se {
                SE::MemoryNotFound { .. } | SE::PendingActionNotFound { .. } => {
                    Self::NotFound(se.to_string())
                }
                SE::AmbiguousIdPrefix { .. } | SE::InvalidArgument { .. } => {
                    Self::ValidationFailed(se.to_string())
                }
                SE::PendingActionStateInvalid { .. }
                | SE::UniqueConflict { .. }
                | SE::ArchiveRestoreCollision { .. }
                | SE::LinkReflectionCycle { .. } => Self::Conflict(se.to_string()),
                SE::LinkPermissionDenied { .. }
                | SE::ApproverLaundering { .. }
                | SE::PendingReplayAdmissionDenied { .. }
                // #1955 R45 — a record-stop refusal is a substrate
                // refusal (the Stopper role froze the record plane); it
                // surfaces in the governance-refusal family (403 +
                // clear "record plane stopped" message).
                | SE::RecordStopped { .. } => Self::RefusedByGovernance(se.to_string()),
                // #3877 — RecordStopIndeterminate is a fail-closed refusal caused by
                // a transient audit-read failure; it is retry-appropriate (the de-latch
                // re-probes), so it joins the DatabaseError family, NOT the 403
                // RefusedByGovernance family RecordStopped uses.
                SE::ArchiveSupersedeFailed { .. }
                | SE::SqlcipherMissingPassphrase
                | SE::RecordStopIndeterminate { .. } => Self::DatabaseError(se.to_string()),
                // #3196 — a find_paths traversal-budget refusal is a
                // caller-triggerable 400 (the request is too broad to serve
                // within budget), matching the SAL twin's BAD_REQUEST and the
                // depth-ceiling InvalidArgument it sits beside.
                SE::TraversalBudgetExceeded => Self::ValidationFailed(se.to_string()),
                // #4400 — retryable and self-clearing: its own 503 variant.
                SE::AuditTrailUnavailable { .. } => Self::AuditTrailUnavailable(se.to_string()),
                // #5035 — the lifetime schema-ahead refusal: its own 503 variant.
                SE::SchemaAheadOfBinary { .. } => Self::SchemaAheadOfBinary(se.to_string()),
            };
        }
        Self::DatabaseError(e.to_string())
    }
}

impl From<rusqlite::Error> for MemoryError {
    fn from(e: rusqlite::Error) -> Self {
        if let Some(refusal) = funnel_refusal_of(&e) {
            return Self::Refused(refusal);
        }
        Self::DatabaseError(e.to_string())
    }
}

/// #3713 — a filesystem failure lands in the OPERATOR-ONLY `Filesystem`
/// class (never `DatabaseError`, so the MCP funnel's constant names the
/// right subsystem and an io message can never be mistaken for a store one).
impl From<std::io::Error> for MemoryError {
    fn from(e: std::io::Error) -> Self {
        Self::Filesystem(e.to_string())
    }
}

/// #3713 — a serde failure is a codec failure (OPERATOR-ONLY class).
impl From<serde_json::Error> for MemoryError {
    fn from(e: serde_json::Error) -> Self {
        Self::Codec(e.to_string())
    }
}

/// #3713 — a quota check splits into OUR refusal (pass-through) and the
/// substrate read that failed underneath it (foreign, classified like any
/// other `anyhow` chain).
impl From<crate::errors::quota_error::QuotaCheckError> for MemoryError {
    fn from(e: crate::errors::quota_error::QuotaCheckError) -> Self {
        match e {
            crate::errors::quota_error::QuotaCheckError::Quota(q) => Self::QuotaExceeded(q),
            crate::errors::quota_error::QuotaCheckError::Sql(inner) => Self::from(inner),
        }
    }
}

/// #3713 — a content-patch shape error is the CALLER'S own input rejected in
/// our own words (`Empty` / `MultipleOps` / `ReplaceIncomplete`).
impl From<crate::content_patch::PatchError> for MemoryError {
    fn from(e: crate::content_patch::PatchError) -> Self {
        Self::ValidationFailed(e.to_string())
    }
}

#[cfg(test)]
mod arch_9_slug_tests;
#[cfg(test)]
mod core_tests;
