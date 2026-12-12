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

#[allow(dead_code)]
pub mod msg {
    // ---- sanitized 500 body (issue #851 canonical envelope) -----------------
    pub const INTERNAL_SERVER_ERROR: &str = "internal server error";

    // ---- not-found family ----------------------------------------------------
    pub const MEMORY_NOT_FOUND: &str = "memory not found";
    pub const NOT_FOUND_IN_ARCHIVE: &str = "not found in archive";
    pub const SKILL_NOT_FOUND: &str = "skill not found";
    pub const SOURCE_MEMORY_NOT_FOUND: &str = "source memory not found";
    pub const PENDING_ACTION_NOT_FOUND_OR_DECIDED: &str =
        "pending action not found or already decided";

    // ---- quota -----------------------------------------------------------------
    /// Sanitized 500 body when the quota substrate read/charge itself fails
    /// (distinct from a `QUOTA_EXCEEDED` 429). #1788 hoisted this to a const
    /// after the bulk + consolidate charge sites pushed it past 3 production
    /// occurrences (the pm-v3.1 hardcoded-literal ratchet).
    pub const QUOTA_CHECK_FAILED: &str = "quota check failed";

    // ---- skills jail caller text (issue #3762) ----------------------------------
    /// #3762 — which skills jail a caller-facing message talks about.
    ///
    /// The skills IMPORT jail (read side, `AI_MEMORY_SKILLS_IMPORT_ROOT`) and
    /// the skills EXPORT jail (write side, `AI_MEMORY_SKILLS_EXPORT_ROOT`)
    /// render caller-facing refusals from the ONE renderer
    /// ([`skills_root_label`]) so the MCP tool surface and the HTTP surface
    /// say the same thing. A configured ABSOLUTE path is operator detail: it
    /// goes to the operator log at the refusal site, never into the returned
    /// text (the #3713 "std::fs resolved path crossing to a caller" shape).
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum SkillsJail {
        Export,
        Import,
    }

    /// #3762 — the closed-vocabulary label for a skills jail root.
    ///
    /// Returns a stable `'static` label (`"skills-export root"` /
    /// `"skills-import root"`), never the configured absolute path. Shared by
    /// the MCP tools (`src/mcp/tools/skill_export.rs`,
    /// `src/mcp/tools/skill_register.rs`); the HTTP handlers
    /// (`src/handlers/skills.rs`) forward the same text, so both surfaces
    /// stay byte-identical.
    #[must_use]
    pub const fn skills_root_label(jail: SkillsJail) -> &'static str {
        match jail {
            SkillsJail::Export => "skills-export root",
            SkillsJail::Import => "skills-import root",
        }
    }

    /// #3762 — stable caller-facing word for a filesystem failure class
    /// inside a skills jail.
    ///
    /// A `std::io::Error`'s `Display` carries the OS message for the
    /// operator's absolute path, so it must never be interpolated into
    /// caller-facing text. Render the class instead; the refusal site logs
    /// the full error plus the absolute path for the operator. Keyed by
    /// [`std::io::ErrorKind`] so the text is stable across platforms and OS
    /// versions.
    #[must_use]
    pub fn skills_io_kind(kind: std::io::ErrorKind) -> &'static str {
        if kind == std::io::ErrorKind::NotFound {
            "not found"
        } else if kind == std::io::ErrorKind::PermissionDenied {
            "permission denied"
        } else if kind == std::io::ErrorKind::AlreadyExists {
            "already exists"
        } else {
            "input/output error"
        }
    }

    // ---- governance ------------------------------------------------------------
    pub const GOVERNANCE_REQUIRES_APPROVAL: &str = "governance requires approval";
    pub const GOVERNANCE_CHECK_FAILED: &str = "governance check failed";
    pub const CONSENSUS_NOT_REACHED: &str = "consensus threshold not yet reached";
    pub const DECISION_WRITE_FAILED: &str = "decision write failed";
    /// #1787 — the requester of a Human-gated pending action may not approve
    /// it themselves (enforced only under the multi-tenant opt-in).
    pub const SELF_APPROVAL_REFUSED: &str =
        "self-approval refused: the requester cannot approve their own Human-gated pending action";
    /// #3394 — `remember='forever'` cannot be honoured durably (process-local
    /// `SYNTHETIC_RULES` only; durable store is #3580). Shared by MCP
    /// `memory_pending_approve`/`reject` and HTTP `POST /api/v1/approvals/{id}`.
    pub const REMEMBER_FOREVER_UNHONOURABLE: &str = "remember='forever' cannot be honoured durably (process-local only; durable store is #3580). Use remember='session' for this process, or omit remember";

    // ---- ownership / identity ---------------------------------------------------
    pub const CALLER_NOT_SOURCE_MEMORY_OWNER: &str = "caller does not own this source memory";
    pub const CALLER_NOT_NAMESPACE_STANDARD_OWNER: &str =
        "caller does not own this namespace standard";
    pub const AGENT_ID_BODY_MISMATCH: &str =
        "agent_id body parameter does not match authenticated caller";
    pub const AGENT_ID_QUERY_MISMATCH: &str =
        "agent_id query parameter does not match authenticated caller";
    pub const INVALID_OR_MISSING_SIGNATURE: &str = "invalid or missing X-AI-Memory-Signature";
    /// v1.0.0 #3464 — the ONE refusal string every proof-of-possession bind
    /// failure returns. Deliberately opaque and shared across every failure
    /// mode (unknown / expired / consumed nonce, tuple mismatch, invalid
    /// signature, or an anchored identity requiring a signed-lineage
    /// transition): the wire must not report WHICH check failed, or it becomes
    /// an oracle for challenge or identity state.
    pub const BIND_PROOF_REFUSED: &str = "pubkey bind refused: binding authorization failed";

    /// Stable detail for a bind attempted before the target identity exists.
    #[must_use]
    pub fn pubkey_bind_agent_not_registered(agent_id: impl std::fmt::Display) -> String {
        format!("cannot bind pubkey: agent '{agent_id}' is not registered (register it first)")
    }

    /// v1.0.0 #3535 — the ONE refusal text for `ai-memory agents
    /// bind-api-key` when the supplied token's digest is already enrolled to a
    /// DIFFERENT agent, shared by the sqlite arm and the SAL (`--store-url`)
    /// arm so the two writers cannot describe the same refusal differently.
    ///
    /// It names the agent the operator ASKED for and never the incumbent: the
    /// digest is the primary key of `agent_api_keys`, so reporting who else
    /// holds it would turn a paste error into a lookup of whose credential a
    /// token is.
    #[must_use]
    pub fn api_key_digest_bound_to_another_agent(agent_id: impl std::fmt::Display) -> String {
        format!(
            "cannot bind api-key for agent '{agent_id}': that token is already enrolled to a \
             different agent, and nothing was changed. Re-pointing a live bearer credential at \
             another principal is never an enrolment — mint a fresh token for this agent, or \
             revoke the existing binding first."
        )
    }

    /// Stable internal context for a proof or lineage refusal. Public HTTP
    /// surfaces replace this detail with [`BIND_PROOF_REFUSED`].
    #[must_use]
    pub fn pubkey_bind_refused(error: impl std::fmt::Display) -> String {
        format!("refusing to bind: {error}")
    }
    /// #1786 — MCP mutation owner-gate refusal (delete / update / promote /
    /// link). The single SSOT so the gate message is one named const across all
    /// four MCP mutation handlers (the HTTP twin lives in
    /// `handlers::parity::require_caller_owns_memory`).
    pub const CALLER_DOES_NOT_OWN_MEMORY: &str = "caller does not own this memory";
    /// #8771 / #8772 / #8774 / #8775 / #8557 / #8790 — the ONE owner-gate
    /// refusal for a mutation of a stored non-memory object (skill lineage,
    /// routine, agent roster entry, entity alias set, action DAG edge) by a
    /// resolved caller that is not its recorded owner. Raised only by
    /// `identity::object_owner::authorize_owner_mutation_on`;
    /// names neither the caller nor the owner (the #3407 precedent).
    pub const CALLER_DOES_NOT_OWN_OBJECT: &str = "caller does not own this object";
    /// #3193 / #7596 - the archive-verb refusal reason for a live row with
    /// no `agent_id` stamp. The one SSOT both SAL adapters
    /// (`archive_by_ids`) refuse with; refusing leaves the row live.
    pub const REASON_UNSTAMPED_TENANT_ARCHIVE: &str =
        "memory has no agent_id stamp; tenant archives refused (use admin path)";
    /// #939 / #3426 — the symmetric link-DELETE owner-gate refusal (either
    /// endpoint's owner may sever an edge; a caller owning neither is
    /// refused). Hoisted from the two `DELETE /api/v1/links` branches so the
    /// wire string is one named const, byte-identical on both backends.
    pub const CALLER_NOT_LINK_ENDPOINT_OWNER: &str =
        "caller does not own either endpoint of this link";
    /// #3407 — the namespace-standard owner-gate refusal (SET and CLEAR, both
    /// backends, MCP and HTTP). Names NEITHER the caller NOR the recorded
    /// owner: the pre-#3407 text interpolated `(caller=…, owner=…)` /
    /// `(owner: …)`, which handed a refused caller the owning agent id — the
    /// identity oracle #3426 closed for memories and left open here. The
    /// owner belongs in the `AUTHZ_TRACE_TARGET` warn line at the gate.
    pub const CALLER_DOES_NOT_OWN_NAMESPACE_STANDARD: &str =
        "caller does not own this namespace standard";
    /// #3407 / #2542 — the declared-parent graft refusal; same rule, distinct
    /// text so the two SET-path refusals stay operator-actionable.
    pub const CALLER_DOES_NOT_OWN_PARENT_NAMESPACE_STANDARD: &str =
        "caller does not own this declared parent namespace standard";
    /// #3407 — `DELETE /api/v1/subscriptions` on a row another agent
    /// created. Both backends answer with this const inside the
    /// `handlers::parity::owner_gate_refusal` shape (403 `NOT_OWNER`); the
    /// sqlite arm used to answer `200 {"removed": false}` for the same act.
    pub const CALLER_DOES_NOT_OWN_SUBSCRIPTION: &str = "caller does not own this subscription";
    /// #3775 — the `error` text beside `error_codes::IDENTITY_REQUIRED` on the
    /// anonymous-subscribe refusal (403), byte-identical on both backends.
    pub const SUBSCRIBE_REQUIRES_IDENTITY: &str =
        "subscribe requires an asserted caller identity: set the X-Agent-Id header";

    // ---- validation -------------------------------------------------------------
    pub const FORGET_FILTER_REQUIRED: &str =
        "at least one of namespace, pattern, or tier is required";
    /// #1849 (CWE-862) — an admin bulk `memory_forget` with the namespace
    /// OMITTED would span a namespace carrying a non-`Any` `delete` governance
    /// level, bypassing the per-namespace / per-memory delete gate. Refuse the
    /// cross-namespace forget and direct the operator at the gated path.
    pub const FORGET_GOVERNED_NAMESPACE_REQUIRES_SCOPED_DELETE: &str = "bulk forget without a namespace would touch a delete-governed namespace; \
         scope the forget to that namespace or use per-memory delete so governance applies";
    pub const MAX_DEPTH_MIN: &str = "max_depth must be >= 1";
    pub const VERIFY_LINK_ARGS_REQUIRED: &str = "verify_link requires either source_id or link_id";
    /// MCP `memory_verify` / HTTP `POST /api/v1/memory_verify` — caller
    /// supplied neither the composite `link_id` nor a source+target pair.
    pub const MEMORY_VERIFY_ARGS_REQUIRED: &str = "link_id or source_id+target_id is required";
    /// MCP/HTTP/CLI `memory_export_reflection` — `format` was not md/json.
    pub fn unsupported_export_format(other: &str) -> String {
        format!("unsupported export format '{other}' (expected 'md' or 'json')")
    }
    pub const ENTITY_ID_EMPTY: &str = "entity_id cannot be empty";
    pub const MEMORY_ID_EMPTY: &str = "memory_id cannot be empty";

    // ---- "<field> is required" family --------------------------------------------
    pub const ID_REQUIRED: &str = "id is required";
    pub const CONTENT_REQUIRED: &str = "content is required";
    pub const TITLE_REQUIRED: &str = "title is required";
    /// #9018 — consolidate with no caller summary and no LLM wired. One
    /// text for MCP and HTTP, so neither transport writes a placeholder.
    pub const CONSOLIDATE_SUMMARY_REQUIRED: &str =
        "summary is required (or use smart/autonomous tier for auto-summarization)";
    /// #9018 — prefix of the consolidate refusal when the LLM summary fails
    /// (transport error, timeout, truncated, empty or malformed reply).
    pub const CONSOLIDATE_LLM_SUMMARY_FAILED: &str = "LLM summarization failed";
    pub const MEMORY_ID_REQUIRED: &str = "memory_id is required";
    pub const NAMESPACE_REQUIRED: &str = "namespace is required";
    pub const SOURCE_ID_REQUIRED: &str = "source_id is required";
    pub const TARGET_ID_REQUIRED: &str = "target_id is required";
    pub const QUERY_REQUIRED: &str = "query is required";
    pub const CONTEXT_REQUIRED: &str = "context is required";

    // ---- shared sqlx/rusqlite context label (postgres adapter + schema-init) -----
    pub const READ_SCHEMA_VERSION: &str = "read schema_version";

    // ---- templated shapes ----------------------------------------------------
    /// `"invalid {field}: {e}"` — the canonical invalid-parameter prose.
    #[must_use]
    pub fn invalid(field: &str, e: impl std::fmt::Display) -> String {
        format!("invalid {field}: {e}")
    }

    /// `"error: {e}"` — the canonical CLI stderr error line.
    #[must_use]
    pub fn error_line(e: impl std::fmt::Display) -> String {
        format!("error: {e}")
    }

    /// `"memory not found: {id}"`.
    #[must_use]
    pub fn memory_not_found(id: impl std::fmt::Display) -> String {
        format!("{MEMORY_NOT_FOUND}: {id}")
    }

    /// `"skill not found: {skill_id}"`.
    #[must_use]
    pub fn skill_not_found(skill_id: impl std::fmt::Display) -> String {
        format!("{SKILL_NOT_FOUND}: {skill_id}")
    }

    /// v1.0.0 #8834 — the prefix of every skill verify-on-read failure.
    pub const SKILL_INTEGRITY_FAILED: &str = "skill integrity check failed";

    /// v1.0.0 #8834 — the fixed skill-level verify-on-read text the HTTP read
    /// routes render for a resource-level failure (no stored path echoed).
    #[must_use]
    pub fn skill_integrity_failed(skill_id: impl std::fmt::Display) -> String {
        format!("{SKILL_INTEGRITY_FAILED}: skill {skill_id}")
    }

    /// `memory_skill_resource` / `GET /skill/{id}/resource` with no path.
    pub const SKILL_RESOURCE_PATH_REQUIRED: &str = "memory_skill_resource requires 'resource_path'";

    /// The prefix of [`skill_resource_not_found`].
    pub const SKILL_RESOURCE_NOT_FOUND: &str = "resource not found";

    /// `"resource not found: skill_id={skill_id} path={path}"`.
    #[must_use]
    pub fn skill_resource_not_found(
        skill_id: impl std::fmt::Display,
        path: impl std::fmt::Display,
    ) -> String {
        format!("{SKILL_RESOURCE_NOT_FOUND}: skill_id={skill_id} path={path}")
    }

    /// `"resource '{path}' has no inline content (reference-only)"`.
    #[must_use]
    pub fn skill_resource_reference_only(path: impl std::fmt::Display) -> String {
        format!("resource '{path}' has no inline content (reference-only)")
    }

    /// v1.0.0 #8834 — the recomputed skill digest differs from the stored one.
    #[must_use]
    pub fn skill_digest_mismatch(skill_id: impl std::fmt::Display) -> String {
        format!("{SKILL_INTEGRITY_FAILED}: digest mismatch for skill {skill_id}")
    }

    /// v1.0.0 #8834 — a resource's content hashes to a different digest.
    #[must_use]
    pub fn skill_resource_digest_mismatch(
        path: impl std::fmt::Display,
        skill_id: impl std::fmt::Display,
    ) -> String {
        format!("{SKILL_INTEGRITY_FAILED}: resource '{path}' digest mismatch for skill {skill_id}")
    }

    /// v1.0.0 #8834 — a resource carries inline content but no stored digest.
    #[must_use]
    pub fn skill_resource_digest_missing(
        path: impl std::fmt::Display,
        skill_id: impl std::fmt::Display,
    ) -> String {
        format!(
            "{SKILL_INTEGRITY_FAILED}: resource '{path}' has no stored digest for skill {skill_id}"
        )
    }

    /// v1.0.0 #8834 — the stored signature does not verify over the digest.
    #[must_use]
    pub fn skill_signature_invalid(skill_id: impl std::fmt::Display) -> String {
        format!("{SKILL_INTEGRITY_FAILED}: signature invalid for skill {skill_id}")
    }

    /// v1.0.0 #8834 — a signed skill whose signer has no enrolled public key.
    #[must_use]
    pub fn skill_signer_key_unavailable(skill_id: impl std::fmt::Display) -> String {
        format!("{SKILL_INTEGRITY_FAILED}: signer public key unavailable for skill {skill_id}")
    }

    /// v1.0.0 #8834 — a row names a signing agent but carries no signature
    /// (a stripped signature or a self-asserted signer, never a signed row).
    #[must_use]
    pub fn skill_signature_missing(skill_id: impl std::fmt::Display) -> String {
        format!(
            "{SKILL_INTEGRITY_FAILED}: signing agent named without a signature for skill {skill_id}"
        )
    }

    /// v1.0.0 #8832 — `memory_skill_register` refuses caller-supplied metadata
    /// that carries a key in the substrate-reserved `_` namespace other than
    /// the top-level scope binding (any other substrate-stamped state, or a
    /// binding nested below the top level). The key itself is not echoed: it
    /// is caller input.
    pub const SKILL_RESERVED_METADATA_KEY: &str = "memory_skill_register refused: metadata carries a reserved key (keys beginning with '_' are stamped by the substrate, never supplied by the caller; only a top-level '_visibility' binding exported for the registering principal is accepted)";

    /// v1.0.0 #8832 — the top-level `_visibility` binding is not exactly the
    /// shape `memory_skill_promote_from_reflection` stamps.
    pub const SKILL_VISIBILITY_BINDING_MALFORMED: &str = "memory_skill_register refused: metadata '_visibility' must be exactly {\"scope\": <private|team|unit|org|collective>, \"agent_id\": <registering principal>} with no other key";

    /// v1.0.0 #8832 — the `_visibility` binding names a principal other than
    /// the registering one. Names the remedy (drop the binding and register
    /// the skill as your own, whose digest then differs from the exported
    /// one); never echoes either principal.
    pub const SKILL_VISIBILITY_BINDING_FOREIGN: &str = "memory_skill_register refused: metadata '_visibility' is bound to a different principal; remove the '_visibility' binding and register the skill as your own (its digest then differs from the exported digest), or register it as the principal that promoted it";

    /// v1.0.0 #8832 (B-9) — the binding scope is not a canonical scope token
    /// (an unknown, differently-cased or legacy-broad token).
    pub const SKILL_VISIBILITY_SCOPE_INVALID: &str = "memory_skill_register refused: metadata '_visibility' scope must be exactly one of private, team, unit, org, collective; unknown and legacy scope tokens are not accepted";

    /// v1.0.0 #8832 (B-9) — the binding scope is one the registering
    /// principal itself is not a member of in the skill's namespace.
    pub const SKILL_VISIBILITY_SCOPE_NOT_MEMBER: &str = "memory_skill_register refused: metadata '_visibility' scope is one the registering principal is not a member of in this namespace; bind a scope you can read, or remove the binding";

    /// v1.0.0 #8832 (B-10) — a binding needs a resolved principal: an
    /// anonymous, host-default or reserved identity cannot own one.
    pub const SKILL_VISIBILITY_PRINCIPAL_UNRESOLVED: &str = "memory_skill_register refused: metadata '_visibility' requires an authenticated agent identity (an anonymous, host-default or reserved identity cannot own a binding); register as your own agent id, or remove the binding";

    /// v1.0.0 #8832 (B-12) — a bound register may not supersede a current
    /// skill of the same namespace and name that is not bound to the same
    /// principal (it would hide that skill from its readers).
    pub const SKILL_VISIBILITY_SHADOWS_EXISTING: &str = "memory_skill_register refused: a current skill with this namespace and name is not bound to the registering principal, and a '_visibility' binding may not supersede it; register under another name, or remove the binding";

    /// `"already decided: status={status}"` — the refusal an approve surface
    /// returns for a pending action that is no longer `pending`. #4025: one
    /// builder for the approve surface and the federated approve-then-effect
    /// unit on both backends.
    #[must_use]
    pub fn pending_already_decided(status: impl std::fmt::Display) -> String {
        format!("already decided: status={status}")
    }

    /// `"pending action not found: {pending_id}"`.
    #[must_use]
    pub fn pending_action_not_found(pending_id: impl std::fmt::Display) -> String {
        format!("pending action not found: {pending_id}")
    }

    /// `"not found: {id}"` — the CLI stderr not-found line.
    #[must_use]
    pub fn not_found(id: impl std::fmt::Display) -> String {
        format!("not found: {id}")
    }

    /// `"approve rejected: {reason}"`.
    #[must_use]
    pub fn approve_rejected(reason: impl std::fmt::Display) -> String {
        format!("approve rejected: {reason}")
    }

    /// v1.0.0 #3388 — `"reject refused: {reason}"`.
    ///
    /// The CALLER was refused, not the pending action: the row is untouched
    /// and still `pending`. Deliberately distinct from
    /// [`approve_rejected`] and from the operational
    /// "pending action not found or already decided" text, so an operator can
    /// tell an eligibility refusal from a no-op.
    #[must_use]
    pub fn reject_refused(reason: impl std::fmt::Display) -> String {
        format!("reject refused: {reason}")
    }

    /// `"older_than_days must be non-negative (got {days})"`.
    #[must_use]
    pub fn older_than_days_negative(days: impl std::fmt::Display) -> String {
        format!("older_than_days must be non-negative (got {days})")
    }

    /// `"signature verify failed: {e}"`.
    #[must_use]
    pub fn signature_verify_failed(e: impl std::fmt::Display) -> String {
        format!("signature verify failed: {e}")
    }

    /// Prefix shared by every stored-blob decode failure (`"zstd decompress "`).
    /// #8834 — the HTTP skill read routes classify the family by this prefix
    /// and never echo the rest (a resource variant names a stored path).
    pub const ZSTD_DECOMPRESS_PREFIX: &str = "zstd decompress ";

    /// `"zstd decompress body: {e}"`.
    #[must_use]
    pub fn zstd_decompress_body(e: impl std::fmt::Display) -> String {
        format!("{ZSTD_DECOMPRESS_PREFIX}body: {e}")
    }

    /// #9174 R2 — the caller text of a stored skill body that does not
    /// decode; the decoder message goes to the operator log only.
    pub const SKILL_BODY_UNDECODABLE: &str = "zstd decompress body: stored blob does not decode";

    /// #9174 R2 — the caller text of a stored skill resource that does not
    /// decode; the decoder message and the stored resource path go to the
    /// operator log only.
    pub const SKILL_RESOURCE_UNDECODABLE: &str =
        "zstd decompress resource: stored blob does not decode";

    /// `"zstd decompress resource '{path}': {e}"`.
    #[must_use]
    pub fn zstd_decompress_resource(path: &str, e: impl std::fmt::Display) -> String {
        format!("{ZSTD_DECOMPRESS_PREFIX}resource '{path}': {e}")
    }

    /// `"network: {e}"`.
    #[must_use]
    pub fn network(e: impl std::fmt::Display) -> String {
        format!("network: {e}")
    }

    /// `"unsubscribe: {e}"`.
    #[must_use]
    pub fn unsubscribe(e: impl std::fmt::Display) -> String {
        format!("unsubscribe: {e}")
    }

    /// `"notify: {e}"` — CLI notify identity/write refusal (#3433).
    #[must_use]
    pub fn notify(e: impl std::fmt::Display) -> String {
        format!("notify: {e}")
    }

    /// `"subscribe: {e}"` — CLI subscribe identity/registration refusal (#3433).
    #[must_use]
    pub fn subscribe(e: impl std::fmt::Display) -> String {
        format!("subscribe: {e}")
    }

    /// `"list-subscriptions: {e}"` — CLI list-subscriptions owner-gate (#3433).
    #[must_use]
    pub fn list_subscriptions(e: impl std::fmt::Display) -> String {
        format!("list-subscriptions: {e}")
    }

    /// `"inbox: {e}"` — CLI inbox owner-gate (#3433).
    #[must_use]
    pub fn inbox(e: impl std::fmt::Display) -> String {
        format!("inbox: {e}")
    }

    /// `"opening {path}"` — fs-open `.with_context` label (#1558 batch 6).
    #[must_use]
    pub fn opening(path: impl std::fmt::Display) -> String {
        format!("opening {path}")
    }

    /// `"reading {path}"` — fs-read `.with_context` label (#1558 batch 6).
    #[must_use]
    pub fn reading(path: impl std::fmt::Display) -> String {
        format!("reading {path}")
    }

    /// `"writing {path}"` — fs-write `.with_context` label (#1558 batch 6).
    #[must_use]
    pub fn writing(path: impl std::fmt::Display) -> String {
        format!("writing {path}")
    }
}

#[cfg(test)]
mod arch_9_slug_tests {
    use super::error_codes::*;

    #[test]
    fn arch_9_canonical_slugs_have_stable_string_values() {
        // ARCH-9 — pin the wire string values for the canonical
        // shared slugs (NOT_FOUND, VALIDATION_FAILED, etc.) so a
        // future rename in `error_codes` fails this test loudly.
        // The `STORE_*` prefixed constants have wire values
        // distinct from their constant names (e.g.
        // `STORE_BACKEND_UNAVAILABLE` resolves to the wire slug
        // `"BACKEND_UNAVAILABLE"`); their stability is pinned by
        // the round-trip tests below.
        assert_eq!(NOT_FOUND, "NOT_FOUND");
        assert_eq!(VALIDATION_FAILED, "VALIDATION_FAILED");
        assert_eq!(DATABASE_ERROR, "DATABASE_ERROR");
        assert_eq!(CONFLICT, "CONFLICT");
        assert_eq!(GOVERNANCE_REFUSED, "GOVERNANCE_REFUSED");
        assert_eq!(REFLECTION_DEPTH_EXCEEDED, "REFLECTION_DEPTH_EXCEEDED");
        assert_eq!(SYNTHESIS_DEPTH_EXCEEDED, "SYNTHESIS_DEPTH_EXCEEDED");
        assert_eq!(REFLECTION_CYCLE_DETECTED, "REFLECTION_CYCLE_DETECTED");
        assert_eq!(AMBIGUOUS_ID_PREFIX, "AMBIGUOUS_ID_PREFIX");
        assert_eq!(INVALID_ARGUMENT, "INVALID_ARGUMENT");
        assert_eq!(LINK_PERMISSION_DENIED, "LINK_PERMISSION_DENIED");
        assert_eq!(NOT_OWNER, "NOT_OWNER");
        assert_eq!(LINK_REFLECTION_CYCLE, "LINK_REFLECTION_CYCLE");
        assert_eq!(UNIQUE_CONFLICT, "UNIQUE_CONFLICT");
        // STORE_-prefixed constants — wire values intentionally
        // strip the `STORE_` prefix because the wire is
        // backend-agnostic.
        assert_eq!(STORE_BACKEND_UNAVAILABLE, "BACKEND_UNAVAILABLE");
        assert_eq!(STORE_UNSUPPORTED_CAPABILITY, "UNSUPPORTED_CAPABILITY");
        assert_eq!(STORE_OPERATION_FAILED, "STORE_OPERATION_FAILED");
        assert_eq!(STORE_VERSION_CONFLICT, "VERSION_CONFLICT");
        // #2445 — un-prefixed, like RECORD_STOPPED: a deliberate refusal state
        // shared across surfaces, not a backend fault.
        assert_eq!(SCHEMA_AHEAD_OF_BINARY, "SCHEMA_AHEAD_OF_BINARY");
        // #2564 — the low-end twin of the #2445 refusal, same un-prefixed
        // convention.
        assert_eq!(SCHEMA_STAMP_INVALID, "SCHEMA_STAMP_INVALID");
        // #3196 — un-prefixed like RECORD_STOPPED: a deliberate, caller-
        // triggerable refusal shared across both backends, not a fault.
        assert_eq!(TRAVERSAL_BUDGET_EXCEEDED, "TRAVERSAL_BUDGET_EXCEEDED");
    }

    // FX-E1 (2026-05-27) — `crate::store` is gated behind
    // `#[cfg(feature = "sal")]` in `src/lib.rs:336`. Without this
    // matching gate the test fails to compile under the default
    // feature set (the `cargo build --tests` invocation used by
    // `token-budget.yml`, `mobile-cross-compile`, etc.), which
    // cascaded into the Per-Module Coverage / CI Check x3 / Postgres
    // gate failures observed on `release/v0.7.0`. The SAL-feature
    // gating is intentional — the round-trip test exercises
    // `StoreError::code()` which only exists when the SAL trait
    // surface is compiled in.
    #[cfg(feature = "sal")]
    #[test]
    fn arch_9_store_error_slug_round_trip() {
        use crate::store::{BoxBackendError, StoreError};
        let variants = [
            StoreError::NotFound { id: "x".into() },
            StoreError::Conflict { id: "x".into() },
            StoreError::PermissionDenied {
                action: "a".into(),
                target: "t".into(),
                reason: "r".into(),
            },
            StoreError::BackendUnavailable {
                backend: "b".into(),
                sqlstate: None,
                detail: "d".into(),
            },
            StoreError::InvalidInput { detail: "d".into() },
            StoreError::LinkRefused { detail: "d".into() },
            StoreError::UnsupportedCapability {
                capability: "c".into(),
            },
            StoreError::IntegrityFailed { detail: "d".into() },
            StoreError::InvalidTransition { detail: "d".into() },
            StoreError::Stopped {
                issued_by: "ai:operator".into(),
                scope: "record-plane".into(),
            },
            StoreError::SchemaAheadOfBinary { detail: "d".into() },
            StoreError::SchemaStampInvalid { detail: "d".into() },
            StoreError::SchemaVersionPoisoned { detail: "d".into() },
            StoreError::TraversalBudgetExceeded { detail: "d".into() },
            StoreError::AuditTrailUnavailable { reason: "r".into() },
            StoreError::SealedExportRefused(crate::export_sealed::SealedExportRefused {
                table: crate::export_sealed::tables::MEMORIES,
                count: 1,
                first_id: "x".into(),
            }),
            StoreError::Backend(BoxBackendError::new("boom")),
        ];
        let expected = [
            NOT_FOUND,
            CONFLICT,
            GOVERNANCE_REFUSED,
            STORE_BACKEND_UNAVAILABLE,
            VALIDATION_FAILED,
            CONFLICT,
            STORE_UNSUPPORTED_CAPABILITY,
            STORE_OPERATION_FAILED,
            CONFLICT,
            RECORD_STOPPED,
            SCHEMA_AHEAD_OF_BINARY,
            SCHEMA_STAMP_INVALID,
            SCHEMA_VERSION_POISONED,
            TRAVERSAL_BUDGET_EXCEEDED,
            AUDIT_TRAIL_UNAVAILABLE,
            SEALED_EXPORT_REFUSED,
            DATABASE_ERROR,
        ];
        // #2445 — `zip` TRUNCATES to the shorter side, so a variant added to
        // one array and not the other would be silently un-exercised (the
        // whole point of this test). Pin the lengths first.
        assert_eq!(
            variants.len(),
            expected.len(),
            "ARCH-9 arrays out of step — a new StoreError variant was added to \
             only one of them, so `zip` would silently skip it"
        );
        for (got, want) in variants.iter().zip(expected.iter()) {
            assert_eq!(got.code(), *want, "ARCH-9 StoreError code drift");
        }
    }

    #[test]
    fn arch_9_storage_error_slug_round_trip() {
        // Walk every StorageError variant and confirm `code()` returns
        // one of the canonical slugs from the const set.
        use crate::storage::{LinkEnd, StorageError};
        let variants = [
            StorageError::MemoryNotFound {
                id: "x".into(),
                role: None,
            },
            StorageError::MemoryNotFound {
                id: "x".into(),
                role: Some(LinkEnd::Source),
            },
            StorageError::PendingActionNotFound {
                pending_id: "p".into(),
            },
            StorageError::AmbiguousIdPrefix {
                prefix: "x".into(),
                candidates: vec!["a".into(), "b".into()],
            },
            StorageError::InvalidArgument { reason: "r".into() },
            StorageError::PendingActionStateInvalid {
                pending_id: "p".into(),
                status: "s".into(),
            },
            StorageError::LinkPermissionDenied { reason: "r".into() },
            StorageError::LinkReflectionCycle {
                source_id: "s".into(),
                target_id: "t".into(),
            },
            StorageError::ApproverLaundering {
                pending_id: "p".into(),
                claimed: "a".into(),
                requester: "b".into(),
            },
            StorageError::PendingReplayAdmissionDenied {
                pending_id: "p".into(),
                namespace: "ns".into(),
                reason: "r".into(),
            },
            StorageError::UniqueConflict { reason: "r".into() },
            StorageError::ArchiveRestoreCollision { id: "x".into() },
            StorageError::ArchiveSupersedeFailed {
                archived_id: "x".into(),
            },
            StorageError::SqlcipherMissingPassphrase,
            StorageError::RecordStopped {
                issued_by: "ai:operator".into(),
                scope: "record-plane".into(),
            },
            StorageError::RecordStopIndeterminate { reason: "r".into() },
            StorageError::TraversalBudgetExceeded,
            StorageError::AuditTrailUnavailable { reason: "r".into() },
            StorageError::SchemaAheadOfBinary { detail: "d".into() },
        ];
        let expected = [
            NOT_FOUND,
            NOT_FOUND,
            PENDING_ACTION_NOT_FOUND,
            AMBIGUOUS_ID_PREFIX,
            INVALID_ARGUMENT,
            PENDING_ACTION_STATE_INVALID,
            LINK_PERMISSION_DENIED,
            LINK_REFLECTION_CYCLE,
            APPROVER_LAUNDERING,
            GOVERNANCE_REFUSED,
            UNIQUE_CONFLICT,
            ARCHIVE_RESTORE_COLLISION,
            ARCHIVE_SUPERSEDE_FAILED,
            SQLCIPHER_MISSING_PASSPHRASE,
            RECORD_STOPPED,
            RECORD_STOP_INDETERMINATE,
            TRAVERSAL_BUDGET_EXCEEDED,
            AUDIT_TRAIL_UNAVAILABLE,
            SCHEMA_AHEAD_OF_BINARY,
        ];
        // #3196 — pin the lengths so a variant added to only one array is a
        // loud failure, not a silently `zip`-truncated skip.
        assert_eq!(
            variants.len(),
            expected.len(),
            "ARCH-9 StorageError arrays out of step — a new variant was added \
             to only one of them"
        );
        for (got, want) in variants.iter().zip(expected.iter()) {
            assert_eq!(got.code(), *want, "ARCH-9 StorageError code drift");
        }
    }
}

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
    RefusedByGovernanceGate(crate::governance::GovernanceRefusal),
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
    QuotaExceeded(crate::quotas::QuotaError),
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
            crate::identity::session_signer::funnel_refusal(text)
        }
        rusqlite::Error::UserFunctionError(inner) => {
            crate::identity::session_signer::funnel_refusal(&inner.to_string())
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
        if let Some(r) = e.downcast_ref::<crate::mcp::RegisterMetadataRefusal>() {
            return Self::Refused(r.message().to_owned());
        }
        // #10061 - a sealed-at-rest export refusal is our own typed root
        // (table, count and first id only, never content): it reaches the
        // MCP caller as itself, `SEALED_EXPORT_REFUSED: ...`, not as the
        // foreign storage constant.
        if let Some(r) = e.downcast_ref::<crate::export_sealed::SealedExportRefused>() {
            return Self::Refused(r.to_string());
        }
        // #3713 — the optimistic-concurrency conflict (`memory_update`'s
        // `expected_version`) is our own typed root; keep its text.
        if let Some(vc) = e.downcast_ref::<crate::storage::VersionConflict>() {
            return Self::Conflict(vc.to_string());
        }
        // #3713 — the offload store's typed verdicts (`anyhow!(OffloadError)`
        // keeps the concrete type downcastable): not-found stays a
        // not-found, the policy cap is the caller's input, and a failed
        // integrity / signature check is a refusal — all our own text.
        if let Some(oe) = e.downcast_ref::<crate::offload::OffloadError>() {
            use crate::offload::OffloadError as OE;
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
        if let Some(refusal) = e.downcast_ref::<crate::storage::GovernanceRefusal>() {
            return Self::RefusedByGovernance(refusal.reason.clone());
        }
        // #963 Phase 2 — the gate-evaluator refusal envelope (typed
        // `crate::governance::GovernanceRefusal`). Distinct from the
        // pre-write hook refusal above (`crate::storage::GovernanceRefusal`),
        // even though they share a struct name in different modules. The
        // canonical Display is preserved through `RefusedByGovernanceGate`
        // (see `message()` arm), and the typed fields survive the round
        // trip via the variant's payload so downstream handlers can
        // surface `denied_level`/`namespace`/`owner` in JSON.
        if let Some(refusal) = e.downcast_ref::<crate::governance::GovernanceRefusal>() {
            return Self::RefusedByGovernanceGate(refusal.clone());
        }
        // #962 — typed substrate-layer error envelope. Each
        // `StorageError` variant maps to its canonical HTTP status by
        // selecting the right `MemoryError` discriminant; the
        // user-facing message is the variant's `Display` impl so the
        // wire shape stays byte-identical to the pre-#962 `bail!()`
        // strings (preserves `.to_string().starts_with(...)` consumers).
        if let Some(se) = e.downcast_ref::<crate::storage::StorageError>() {
            use crate::storage::StorageError as SE;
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
impl From<crate::quotas::QuotaCheckError> for MemoryError {
    fn from(e: crate::quotas::QuotaCheckError) -> Self {
        match e {
            crate::quotas::QuotaCheckError::Quota(q) => Self::QuotaExceeded(q),
            crate::quotas::QuotaCheckError::Sql(inner) => Self::from(inner),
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
mod tests {
    use super::*;

    #[test]
    fn error_codes() {
        assert_eq!(MemoryError::NotFound("x".into()).code(), "NOT_FOUND");
        assert_eq!(
            MemoryError::ValidationFailed("x".into()).code(),
            "VALIDATION_FAILED"
        );
        assert_eq!(
            MemoryError::DatabaseError("x".into()).code(),
            "DATABASE_ERROR"
        );
        assert_eq!(MemoryError::Conflict("x".into()).code(), "CONFLICT");
    }

    #[test]
    fn error_status_codes() {
        assert_eq!(
            MemoryError::NotFound("x".into()).status(),
            StatusCode::NOT_FOUND
        );
        assert_eq!(
            MemoryError::ValidationFailed("x".into()).status(),
            StatusCode::BAD_REQUEST
        );
        assert_eq!(
            MemoryError::DatabaseError("x".into()).status(),
            StatusCode::INTERNAL_SERVER_ERROR
        );
        assert_eq!(
            MemoryError::Conflict("x".into()).status(),
            StatusCode::CONFLICT
        );
    }

    #[test]
    fn error_messages() {
        assert_eq!(
            MemoryError::NotFound("not here".into()).message(),
            "not here"
        );
        assert_eq!(
            MemoryError::ValidationFailed("bad input".into()).message(),
            "bad input"
        );
    }

    #[test]
    fn error_display() {
        let err = MemoryError::NotFound("memory xyz".into());
        let display = format!("{err}");
        assert!(display.contains("NOT_FOUND"));
        assert!(display.contains("memory xyz"));
    }

    #[test]
    fn from_anyhow() {
        let err: MemoryError = anyhow::anyhow!("db broke").into();
        assert_eq!(err.code(), "DATABASE_ERROR");
        assert!(err.message().contains("db broke"));
    }

    /// #963 Phase 2 — a typed `crate::governance::GovernanceRefusal`
    /// wrapped in `anyhow::Error` MUST downcast through
    /// `From<anyhow::Error>` into the new `RefusedByGovernanceGate`
    /// variant (NOT the pre-write-hook `RefusedByGovernance`), preserve
    /// the canonical Display in `message()`, surface
    /// `GOVERNANCE_REFUSED` + 403, and keep the typed fields readable
    /// for downstream JSON projection.
    #[test]
    fn from_anyhow_downcasts_governance_gate_refusal() {
        use crate::governance::GovernanceRefusal;
        use crate::models::{GovernanceLevel, GovernedAction};

        let refusal = GovernanceRefusal::new(
            GovernedAction::Store,
            GovernanceLevel::Owner,
            "ai:bob",
            "caller 'ai:bob' is not the owner ('ai:alice')",
        )
        .with_namespace("team/prod")
        .with_owner("ai:alice");
        let anyhow_err = anyhow::Error::new(refusal.clone());

        let mem_err: MemoryError = anyhow_err.into();
        assert_eq!(mem_err.code(), "GOVERNANCE_REFUSED");
        assert_eq!(mem_err.status(), StatusCode::FORBIDDEN);
        assert_eq!(
            mem_err.message(),
            "store denied by governance: caller 'ai:bob' is not the owner ('ai:alice')",
        );

        match &mem_err {
            MemoryError::RefusedByGovernanceGate(r) => {
                assert_eq!(r.action, GovernedAction::Store);
                assert_eq!(r.denied_level, GovernanceLevel::Owner);
                assert_eq!(r.namespace.as_deref(), Some("team/prod"));
                assert_eq!(r.owner.as_deref(), Some("ai:alice"));
                assert_eq!(r.agent_id, "ai:bob");
                assert_eq!(r, &refusal);
            }
            other => {
                panic!("typed envelope must downcast to RefusedByGovernanceGate; got {other:?}")
            }
        }
    }

    /// The substrate pre-write hook refusal
    /// (`crate::storage::GovernanceRefusal`, a *different type* with the
    /// same name in a different module) still downcasts into the legacy
    /// `RefusedByGovernance(String)` variant. Pins the disambiguation —
    /// the new `From<anyhow::Error>` arm for the gate-evaluator refusal
    /// MUST NOT cannibalise the pre-write-hook path.
    #[test]
    fn from_anyhow_preserves_pre_write_hook_refusal_variant() {
        let hook_refusal = crate::storage::GovernanceRefusal {
            reason: "rule R1 denies write".to_string(),
        };
        let anyhow_err = anyhow::Error::new(hook_refusal);

        let mem_err: MemoryError = anyhow_err.into();
        assert_eq!(mem_err.code(), "GOVERNANCE_REFUSED");
        assert_eq!(mem_err.status(), StatusCode::FORBIDDEN);
        // The pre-write-hook path wraps with "write refused by substrate
        // governance: " — distinct prefix from the gate-evaluator path
        // ("<action> denied by governance: ").
        assert_eq!(
            mem_err.message(),
            "write refused by substrate governance: rule R1 denies write",
        );
        assert!(
            matches!(mem_err, MemoryError::RefusedByGovernance(_)),
            "pre-write-hook refusal must map to RefusedByGovernance, not the new gate variant",
        );
    }

    #[test]
    fn api_error_serializes() {
        let api_err = ApiError {
            code: "TEST",
            message: "test msg".into(),
        };
        let json = serde_json::to_value(&api_err).unwrap();
        assert_eq!(json["code"], "TEST");
        assert_eq!(json["message"], "test msg");
    }

    // -----------------------------------------------------------------
    // W12-H — variant-by-variant display + into_response coverage
    // -----------------------------------------------------------------

    #[test]
    fn error_display_validation() {
        let err = MemoryError::ValidationFailed("bad input".into());
        let s = format!("{err}");
        assert!(s.contains("VALIDATION_FAILED"));
        assert!(s.contains("bad input"));
    }

    #[test]
    fn error_display_database() {
        let err = MemoryError::DatabaseError("conn refused".into());
        let s = format!("{err}");
        assert!(s.contains("DATABASE_ERROR"));
        assert!(s.contains("conn refused"));
    }

    #[test]
    fn error_display_conflict() {
        let err = MemoryError::Conflict("dup".into());
        let s = format!("{err}");
        assert!(s.contains("CONFLICT"));
        assert!(s.contains("dup"));
    }

    #[test]
    fn error_message_database_and_conflict() {
        assert_eq!(MemoryError::DatabaseError("oops".into()).message(), "oops");
        assert_eq!(MemoryError::Conflict("c".into()).message(), "c");
    }

    #[test]
    fn from_rusqlite_error_maps_to_database() {
        let rusqlite_err = rusqlite::Error::InvalidQuery;
        let err: MemoryError = rusqlite_err.into();
        assert_eq!(err.code(), "DATABASE_ERROR");
    }

    #[test]
    fn into_response_carries_status_and_body() {
        use axum::response::IntoResponse;
        let err = MemoryError::NotFound("missing".into());
        let resp = err.into_response();
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);
    }

    #[test]
    fn into_response_validation_status() {
        use axum::response::IntoResponse;
        let err = MemoryError::ValidationFailed("v".into());
        let resp = err.into_response();
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    }

    #[test]
    fn into_response_database_status() {
        use axum::response::IntoResponse;
        let err = MemoryError::DatabaseError("d".into());
        let resp = err.into_response();
        assert_eq!(resp.status(), StatusCode::INTERNAL_SERVER_ERROR);
    }

    #[test]
    fn into_response_conflict_status() {
        use axum::response::IntoResponse;
        let err = MemoryError::Conflict("c".into());
        let resp = err.into_response();
        assert_eq!(resp.status(), StatusCode::CONFLICT);
    }

    // -----------------------------------------------------------------
    // L0.7-2 Tier A — ReflectionDepthExceeded variant coverage
    // (Layer 0 Task 4/8 added the variant; no tests followed)
    // -----------------------------------------------------------------

    #[test]
    fn reflection_depth_exceeded_code() {
        let err = MemoryError::ReflectionDepthExceeded {
            attempted: 4,
            cap: 3,
            namespace: "ns/x".into(),
        };
        assert_eq!(err.code(), "REFLECTION_DEPTH_EXCEEDED");
    }

    #[test]
    fn reflection_depth_exceeded_status_is_conflict() {
        let err = MemoryError::ReflectionDepthExceeded {
            attempted: 5,
            cap: 3,
            namespace: "ns/y".into(),
        };
        assert_eq!(err.status(), StatusCode::CONFLICT);
    }

    #[test]
    fn reflection_depth_exceeded_message_contains_triple() {
        let err = MemoryError::ReflectionDepthExceeded {
            attempted: 7,
            cap: 3,
            namespace: "ai-memory/research".into(),
        };
        let msg = err.message();
        assert!(msg.contains("7"));
        assert!(msg.contains("3"));
        assert!(msg.contains("ai-memory/research"));
        assert!(msg.contains("max_reflection_depth"));
    }

    #[test]
    fn reflection_depth_exceeded_display() {
        let err = MemoryError::ReflectionDepthExceeded {
            attempted: 4,
            cap: 3,
            namespace: "ns".into(),
        };
        let s = format!("{err}");
        assert!(s.contains("REFLECTION_DEPTH_EXCEEDED"));
        assert!(s.contains("max_reflection_depth"));
    }

    #[test]
    fn reflection_depth_exceeded_into_response_is_conflict() {
        use axum::response::IntoResponse;
        let err = MemoryError::ReflectionDepthExceeded {
            attempted: 4,
            cap: 3,
            namespace: "ns".into(),
        };
        let resp = err.into_response();
        assert_eq!(resp.status(), StatusCode::CONFLICT);
    }

    // -----------------------------------------------------------------
    // Issue #1240 — SynthesisDepthExceeded variant coverage. Mirrors
    // the ReflectionDepthExceeded contract above so the two recursive-
    // write primitives stay symmetric across audit + wire surfaces.
    // -----------------------------------------------------------------

    #[test]
    fn synthesis_depth_exceeded_code() {
        let err = MemoryError::SynthesisDepthExceeded {
            attempted: 4,
            cap: 3,
            namespace: "ns/x".into(),
        };
        assert_eq!(err.code(), "SYNTHESIS_DEPTH_EXCEEDED");
    }

    #[test]
    fn synthesis_depth_exceeded_status_is_conflict() {
        let err = MemoryError::SynthesisDepthExceeded {
            attempted: 5,
            cap: 3,
            namespace: "ns/y".into(),
        };
        assert_eq!(err.status(), StatusCode::CONFLICT);
    }

    #[test]
    fn synthesis_depth_exceeded_message_contains_triple() {
        let err = MemoryError::SynthesisDepthExceeded {
            attempted: 7,
            cap: 3,
            namespace: "ai-memory/research".into(),
        };
        let msg = err.message();
        assert!(msg.contains("7"));
        assert!(msg.contains("3"));
        assert!(msg.contains("ai-memory/research"));
        assert!(msg.contains("max_synthesis_depth"));
    }

    #[test]
    fn synthesis_depth_exceeded_display() {
        let err = MemoryError::SynthesisDepthExceeded {
            attempted: 4,
            cap: 3,
            namespace: "ns".into(),
        };
        let s = format!("{err}");
        assert!(s.contains("SYNTHESIS_DEPTH_EXCEEDED"));
        assert!(s.contains("max_synthesis_depth"));
    }

    // -----------------------------------------------------------------
    // L1-2 — ReflectionCycleDetected variant coverage
    // (anti-self-reflection cycle check on memory_link)
    // -----------------------------------------------------------------

    #[test]
    fn reflection_cycle_detected_code() {
        let err = MemoryError::ReflectionCycleDetected {
            source: "uuid-A".into(),
            target: "uuid-B".into(),
            cycle_path: vec!["uuid-B".into(), "uuid-C".into(), "uuid-A".into()],
        };
        assert_eq!(err.code(), "REFLECTION_CYCLE_DETECTED");
    }

    #[test]
    fn reflection_cycle_detected_status_is_conflict() {
        let err = MemoryError::ReflectionCycleDetected {
            source: "src".into(),
            target: "dst".into(),
            cycle_path: vec!["dst".into(), "src".into()],
        };
        assert_eq!(err.status(), StatusCode::CONFLICT);
    }

    #[test]
    fn reflection_cycle_detected_message_contains_path() {
        let err = MemoryError::ReflectionCycleDetected {
            source: "uuid-A".into(),
            target: "uuid-B".into(),
            cycle_path: vec!["uuid-B".into(), "uuid-C".into(), "uuid-A".into()],
        };
        let msg = err.message();
        assert!(
            msg.contains("uuid-A"),
            "expected source UUID in message, got: {msg}"
        );
        assert!(
            msg.contains("uuid-B"),
            "expected target UUID in message, got: {msg}"
        );
        assert!(
            msg.contains("uuid-C"),
            "expected cycle path intermediate in message, got: {msg}"
        );
        assert!(
            msg.contains("cycle"),
            "expected cycle context in message, got: {msg}"
        );
    }

    #[test]
    fn reflection_cycle_detected_display_includes_code() {
        let err = MemoryError::ReflectionCycleDetected {
            source: "s".into(),
            target: "t".into(),
            cycle_path: vec!["t".into(), "s".into()],
        };
        let s = format!("{err}");
        assert!(
            s.contains("REFLECTION_CYCLE_DETECTED"),
            "Display should include code prefix; got: {s}"
        );
        assert!(
            s.contains("cycle"),
            "Display should describe the cycle; got: {s}"
        );
    }

    #[test]
    fn reflection_cycle_detected_into_response_is_conflict() {
        use axum::response::IntoResponse;
        let err = MemoryError::ReflectionCycleDetected {
            source: "s".into(),
            target: "t".into(),
            cycle_path: vec!["t".into(), "s".into()],
        };
        let resp = err.into_response();
        assert_eq!(resp.status(), StatusCode::CONFLICT);
    }

    // -----------------------------------------------------------------
    // L1-6 Deliverable E — RefusedByGovernance variant coverage
    // (storage::insert pre-write hook refusal path)
    // -----------------------------------------------------------------

    #[test]
    fn refused_by_governance_code() {
        let err = MemoryError::RefusedByGovernance("blocked".into());
        assert_eq!(err.code(), "GOVERNANCE_REFUSED");
    }

    #[test]
    fn refused_by_governance_status_is_forbidden() {
        let err = MemoryError::RefusedByGovernance("blocked".into());
        assert_eq!(err.status(), StatusCode::FORBIDDEN);
    }

    #[test]
    fn refused_by_governance_message_contains_reason() {
        let err = MemoryError::RefusedByGovernance("secrets namespace is read-only".into());
        let msg = err.message();
        assert!(
            msg.contains("secrets namespace is read-only"),
            "expected reason in message, got: {msg}"
        );
        assert!(
            msg.contains("substrate governance"),
            "expected refusal context in message, got: {msg}"
        );
    }

    #[test]
    fn refused_by_governance_display_includes_code_and_reason() {
        let err = MemoryError::RefusedByGovernance("rule R042 fired".into());
        let s = format!("{err}");
        assert!(s.contains("GOVERNANCE_REFUSED"));
        assert!(s.contains("rule R042 fired"));
    }

    #[test]
    fn refused_by_governance_into_response_is_forbidden() {
        use axum::response::IntoResponse;
        let err = MemoryError::RefusedByGovernance("nope".into());
        let resp = err.into_response();
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    }

    #[test]
    fn from_anyhow_promotes_governance_refusal() {
        // A `GovernanceRefusal` wrapped in `anyhow::Error` round-trips
        // back to the typed `RefusedByGovernance` variant — that's the
        // contract the pre-write hook callers rely on for the 403
        // status mapping.
        let refusal = crate::storage::GovernanceRefusal {
            reason: "test reason".to_string(),
        };
        let any_err: anyhow::Error = anyhow::Error::new(refusal);
        let mapped: MemoryError = any_err.into();
        match mapped {
            MemoryError::RefusedByGovernance(r) => assert_eq!(r, "test reason"),
            other => panic!("expected RefusedByGovernance, got {other:?}"),
        }
    }

    #[test]
    fn from_anyhow_unrelated_falls_through_to_database_error() {
        // Defence-in-depth: a non-governance anyhow chain must still
        // collapse to DatabaseError (we are NOT widening this conversion).
        let any_err = anyhow::anyhow!("plain old db failure");
        let mapped: MemoryError = any_err.into();
        assert_eq!(mapped.code(), "DATABASE_ERROR");
    }

    // ---------------------------------------------------------------
    // #962 — typed StorageError downcast coverage. Pins that every
    // variant lands on the right HTTP status discriminant; the wire
    // body is the variant's Display impl (preserves byte-identical
    // pre-#962 bail!() strings).
    // ---------------------------------------------------------------

    fn map_storage(se: crate::storage::StorageError) -> MemoryError {
        let any_err: anyhow::Error = anyhow::Error::new(se);
        MemoryError::from(any_err)
    }

    #[test]
    fn from_anyhow_storage_memory_not_found_maps_to_notfound() {
        let mapped = map_storage(crate::storage::StorageError::MemoryNotFound {
            id: "m1".into(),
            role: None,
        });
        assert_eq!(mapped.code(), "NOT_FOUND");
        assert_eq!(mapped.status(), StatusCode::NOT_FOUND);
        assert!(mapped.message().contains("memory not found"));
    }

    #[test]
    fn from_anyhow_storage_pending_action_not_found_maps_to_notfound() {
        let mapped = map_storage(crate::storage::StorageError::PendingActionNotFound {
            pending_id: "pa-1".into(),
        });
        assert_eq!(mapped.status(), StatusCode::NOT_FOUND);
        assert!(mapped.message().contains("pending action not found"));
    }

    #[test]
    fn from_anyhow_storage_ambiguous_id_prefix_maps_to_validation() {
        let mapped = map_storage(crate::storage::StorageError::AmbiguousIdPrefix {
            prefix: "ab".into(),
            candidates: vec!["abc1".into(), "abc2".into()],
        });
        assert_eq!(mapped.code(), "VALIDATION_FAILED");
        assert_eq!(mapped.status(), StatusCode::BAD_REQUEST);
        // Wire body must contain the legacy prefix so consumers that
        // string-match `.contains("ambiguous ID prefix")` keep working.
        assert!(mapped.message().contains("ambiguous ID prefix"));
    }

    #[test]
    fn from_anyhow_storage_invalid_argument_maps_to_validation() {
        let mapped = map_storage(crate::storage::StorageError::InvalidArgument {
            reason: "max_depth must be >= 1".into(),
        });
        assert_eq!(mapped.status(), StatusCode::BAD_REQUEST);
        assert_eq!(mapped.message(), "max_depth must be >= 1");
    }

    #[test]
    fn from_anyhow_storage_pending_action_state_invalid_maps_to_conflict() {
        let mapped = map_storage(crate::storage::StorageError::PendingActionStateInvalid {
            pending_id: "pa-9".into(),
            status: "rejected".into(),
        });
        assert_eq!(mapped.code(), "CONFLICT");
        assert_eq!(mapped.status(), StatusCode::CONFLICT);
    }

    #[test]
    fn from_anyhow_storage_unique_conflict_maps_to_conflict() {
        let mapped = map_storage(crate::storage::StorageError::UniqueConflict {
            reason: "title 'X' already exists".into(),
        });
        assert_eq!(mapped.status(), StatusCode::CONFLICT);
    }

    #[test]
    fn from_anyhow_storage_archive_restore_collision_maps_to_conflict() {
        let mapped =
            map_storage(crate::storage::StorageError::ArchiveRestoreCollision { id: "m1".into() });
        assert_eq!(mapped.status(), StatusCode::CONFLICT);
        assert!(mapped.message().contains("already exists in active table"));
    }

    #[test]
    fn from_anyhow_storage_link_reflection_cycle_maps_to_conflict() {
        let mapped = map_storage(crate::storage::StorageError::LinkReflectionCycle {
            source_id: "a".into(),
            target_id: "b".into(),
        });
        // The link handler maps reflects_on cycles to 409 CONFLICT —
        // the graph state conflicts with the new edge.
        assert_eq!(mapped.status(), StatusCode::CONFLICT);
        assert!(
            mapped
                .message()
                .starts_with(crate::storage::LINK_CYCLE_ERR_PREFIX),
            "wire body must preserve the canonical cycle prefix"
        );
    }

    #[test]
    fn from_anyhow_storage_link_permission_denied_maps_to_governance() {
        let mapped = map_storage(crate::storage::StorageError::LinkPermissionDenied {
            reason: "rule R7".into(),
        });
        assert_eq!(mapped.code(), "GOVERNANCE_REFUSED");
        assert_eq!(mapped.status(), StatusCode::FORBIDDEN);
        // `MemoryError::message()` for `RefusedByGovernance` wraps the
        // reason with `"write refused by substrate governance: "`, so we
        // assert containment (not `starts_with`) of the canonical prefix
        // — the typed prefix survives the layered wrap, and the
        // `handlers/links.rs` 403 path that bypasses `MemoryError`
        // serialises `StorageError::Display` directly (see the dedicated
        // unit test in `src/storage/error.rs`).
        assert!(
            mapped
                .message()
                .contains(crate::storage::LINK_PERMISSION_DENIED_ERR_PREFIX),
            "wire body must preserve the canonical denial prefix as a substring"
        );
    }

    #[test]
    fn from_anyhow_storage_approver_laundering_maps_to_governance() {
        let mapped = map_storage(crate::storage::StorageError::ApproverLaundering {
            pending_id: "pa-1".into(),
            claimed: "x".into(),
            requester: "y".into(),
        });
        assert_eq!(mapped.status(), StatusCode::FORBIDDEN);
        assert!(mapped.message().contains("approver-on-behalf laundering"));
    }

    #[test]
    fn from_anyhow_storage_archive_supersede_failed_maps_to_database_error() {
        let mapped = map_storage(crate::storage::StorageError::ArchiveSupersedeFailed {
            archived_id: "arch-1".into(),
        });
        assert_eq!(mapped.code(), "DATABASE_ERROR");
        assert_eq!(mapped.status(), StatusCode::INTERNAL_SERVER_ERROR);
    }

    #[test]
    fn from_anyhow_storage_sqlcipher_missing_passphrase_maps_to_database_error() {
        let mapped = map_storage(crate::storage::StorageError::SqlcipherMissingPassphrase);
        assert_eq!(mapped.code(), "DATABASE_ERROR");
        assert!(mapped.message().contains("AI_MEMORY_DB_PASSPHRASE"));
    }

    // ---------------------------------------------------------------
    // #1558 batch 5 wave 2 — `msg::` canonical wire-prose helpers.
    // Every templated `format!` helper is pinned byte-exact (against
    // the sibling const where one exists) so a future wording change
    // fails loudly here instead of drifting the HTTP / MCP / CLI wire
    // surfaces apart. Also restores the errors.rs per-module coverage
    // floor (99%) after the helpers landed under-covered (GA-drive
    // 2026-06-09, HEAD 90929dfd: 98.13% < 99%).
    // ---------------------------------------------------------------

    #[test]
    fn msg_invalid_and_error_line_shapes() {
        assert_eq!(msg::invalid("limit", "boom"), "invalid limit: boom");
        assert_eq!(msg::error_line("boom"), "error: boom");
    }

    #[test]
    fn msg_not_found_family_shapes() {
        assert_eq!(
            msg::memory_not_found("m-1"),
            format!("{}: m-1", msg::MEMORY_NOT_FOUND)
        );
        assert_eq!(
            msg::skill_not_found("sk-1"),
            format!("{}: sk-1", msg::SKILL_NOT_FOUND)
        );
        assert_eq!(
            msg::pending_action_not_found("pa-1"),
            "pending action not found: pa-1"
        );
        assert_eq!(msg::not_found("x-9"), "not found: x-9");
    }

    #[test]
    fn msg_governance_and_quota_shapes() {
        assert_eq!(
            msg::approve_rejected("consensus pending"),
            "approve rejected: consensus pending"
        );
        assert_eq!(
            msg::older_than_days_negative(-3),
            "older_than_days must be non-negative (got -3)"
        );
    }

    #[test]
    fn msg_pubkey_bind_shapes() {
        assert_eq!(
            msg::pubkey_bind_agent_not_registered("ai:missing"),
            "cannot bind pubkey: agent 'ai:missing' is not registered (register it first)"
        );
        assert_eq!(
            msg::pubkey_bind_refused("stale challenge"),
            "refusing to bind: stale challenge"
        );
    }

    #[test]
    fn msg_transport_error_shapes() {
        assert_eq!(
            msg::signature_verify_failed("bad sig"),
            "signature verify failed: bad sig"
        );
        assert_eq!(
            msg::zstd_decompress_body("truncated"),
            "zstd decompress body: truncated"
        );
        assert_eq!(msg::network("timeout"), "network: timeout");
        assert_eq!(msg::unsubscribe("missing id"), "unsubscribe: missing id");
    }

    #[test]
    fn msg_fs_context_label_shapes() {
        assert_eq!(msg::opening("/a/b.toml"), "opening /a/b.toml");
        assert_eq!(msg::reading("/a/b.toml"), "reading /a/b.toml");
        assert_eq!(msg::writing("/a/b.toml"), "writing /a/b.toml");
    }

    #[test]
    fn from_anyhow_storage_governance_refusal_still_wins_when_chained() {
        // The original substrate `GovernanceRefusal` mapping is checked
        // first; pinning here so a future refactor can't silently move
        // it past the new StorageError branch and demote a refusal to
        // an internal DB error.
        let refusal = crate::storage::GovernanceRefusal {
            reason: "policy".into(),
        };
        let mapped: MemoryError = anyhow::Error::new(refusal).into();
        assert_eq!(mapped.code(), "GOVERNANCE_REFUSED");
    }
}
