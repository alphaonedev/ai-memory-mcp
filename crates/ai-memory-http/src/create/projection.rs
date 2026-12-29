// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Typed create-funnel refusals, caller resolution, canonical
//! `CreateMemory` → [`Memory`] projection, and shared request helpers.

use axum::{
    Json,
    http::{HeaderMap, StatusCode},
    response::IntoResponse,
};
use chrono::Utc;
use serde_json::json;
use uuid::Uuid;

use crate::handlers::identity_binding::IdentityHeaders;
use crate::models::{CreateMemory, Memory};

/// #2550 — a typed, per-field create-funnel refusal.
///
/// The single-create handler renders one of these as its whole HTTP response;
/// `bulk_create` renders it as ONE ROW's entry in the response `errors[]`
/// array. Before #2550 the two surfaces had no shared refusal vocabulary at
/// all, which is precisely why the bulk path silently DROPPED the fields the
/// single path validates (`scope`) or stamps (`kind_provenance`) — there was
/// nothing to drop them *into*.
///
/// `field` is a SERVER-AUTHORED identifier from a closed set (never caller
/// text) and `code` is a `crate::errors::error_codes` slug, so both are safe
/// to echo to an unauthenticated caller; `message` is the human-readable
/// reason and is sanitized before it reaches a bulk `errors[]` entry.
pub(crate) struct CreateFieldError {
    pub(crate) status: StatusCode,
    pub(crate) code: &'static str,
    pub(crate) field: &'static str,
    pub(crate) message: String,
}

impl CreateFieldError {
    /// #2552 — project this typed refusal into the bulk `errors[]` class
    /// DIRECTLY, rather than round-tripping its message through the substring
    /// classifier.
    ///
    /// The funnel already KNOWS the exact status and code; re-deriving them
    /// from prose would be a lossy inference over a value we hold — and it
    /// fails concretely: `AGENT_ID_BODY_MISMATCH` matches no classifier arm,
    /// so a permanent 403 identity refusal would classify as a RETRYABLE
    /// `500 internal error` and a fleet loader would retry a request that can
    /// never succeed.
    pub(crate) fn as_bulk_class(&self) -> crate::handlers::errors::BulkRowErrorClass {
        crate::handlers::errors::BulkRowErrorClass {
            code: self.code,
            // #851 — the wire label stays inside the sanitized allowlist.
            label: if self.status == StatusCode::FORBIDDEN {
                "forbidden"
            } else {
                crate::handlers::errors::VALIDATION_FAILED_LABEL
            },
            status: self.status,
            retryable: false,
        }
    }

    pub(super) fn into_response(self) -> axum::response::Response {
        (
            self.status,
            Json(json!({ "code": self.code, "error": self.message })),
        )
            .into_response()
    }
}

/// #2550 — resolve the authenticated caller for a create-family write.
///
/// Split out of `resolve_create_agent_id` so `bulk_create` resolves the
/// principal EXACTLY once for the whole batch (its historical behaviour) while
/// still sharing the per-row field resolution below.
pub(crate) fn resolve_create_caller(headers: &HeaderMap) -> Result<String, CreateFieldError> {
    // #907 (security-high, 2026-05-19) — sibling of #874/#901/#905.
    // The pre-#907 path preferred caller-supplied
    // `body.agent_id` / `metadata.agent_id` over the authenticated
    // `X-Agent-Id` header on the WRITE-path provenance stamp. An
    // attacker authenticated as `bob` could call
    // `POST /api/v1/memories` with `body.agent_id="alice"` (or
    // `metadata.agent_id="alice"`) and the new row would land with
    // `metadata.agent_id="alice"` — a provenance LIE that
    // permanently fakes attribution (NHI design contract:
    // `metadata.agent_id` is preserved across update/dedup/import).
    // Header-only authentication now; caller-supplied claims (if
    // present) must MATCH the authenticated caller else 403. The
    // metadata stamp is forced to the resolved caller below.
    // #9616 — the one header reader refuses a non-UTF-8 or repeated
    // header with the same named message as a malformed one.
    crate::handlers::caller_identity::resolve_caller(headers, None).map_err(|refusal| {
        CreateFieldError {
            status: StatusCode::BAD_REQUEST,
            code: crate::errors::error_codes::VALIDATION_FAILED,
            field: crate::handlers::caller_identity::AGENT_ID_FIELD,
            message: refusal.message().to_string(),
        }
    })
}

/// #2550 — the #907 metadata-claim refusal message, hoisted so the single
/// and bulk funnels cannot drift (pm-v3.1 literal de-dup).
pub(crate) const METADATA_AGENT_ID_MISMATCH: &str =
    "metadata.agent_id does not match authenticated caller";

/// #2550 — THE canonical `CreateMemory` -> [`Memory`] projection for every
/// create-family write funnel.
///
/// Every field the wire accepts is resolved HERE, once. Pre-#2550 there were
/// FOUR hand-maintained copies of this struct literal (single-create sqlite +
/// postgres, bulk sqlite + postgres) and the two bulk copies had already
/// drifted: they omitted the `kind_provenance` stamp entirely, so a
/// bulk-written row carried a NULL provenance column while the byte-identical
/// body posted to `/memories` carried `declared`. Collapsing them means a
/// field can no longer be honoured on one funnel and dropped on another.
///
/// Callers supply the stage outputs that are NOT pure functions of `body`:
/// the conflict-resolved `title`, the auto-tag-merged `tags`, the resolved
/// `expires_at`, and the canonical `metadata` from `resolve_create_metadata`.
pub(crate) fn build_create_memory(
    body: &CreateMemory,
    metadata: serde_json::Value,
    title: String,
    tags: Vec<String>,
    expires_at: Option<String>,
    now: &chrono::DateTime<Utc>,
) -> Memory {
    let mut mem = Memory {
        id: Uuid::new_v4().to_string(),
        tier: body.tier.clone(),
        namespace: body.namespace.clone(),
        title,
        content: body.content.clone(),
        tags,
        priority: body.priority.clamp(1, 10),
        // #1591 — omitted confidence resolves to the compiled default with
        // truthful `confidence_source = "default"` provenance.
        confidence: body.resolved_confidence().clamp(0.0, 1.0),
        source: body.source.clone(),
        access_count: 0,
        created_at: now.to_rfc3339(),
        updated_at: now.to_rfc3339(),
        last_accessed_at: None,
        expires_at,
        metadata,
        reflection_depth: 0,
        // #1385 — honour caller-supplied `kind`; unknown / absent falls
        // through to `Observation` (forward-compat with future variants),
        // matching the MCP `memory_store` contract.
        memory_kind: body
            .kind
            .as_deref()
            .and_then(crate::models::MemoryKind::from_str)
            .unwrap_or_default(),
        entity_id: None,
        persona_version: None,
        // #1411 — Form 4 fact provenance threaded through from the body.
        citations: body.citations.clone(),
        source_uri: body.source_uri.clone(),
        source_span: body.source_span,
        confidence_source: body.resolved_confidence_source(),
        confidence_signals: None,
        confidence_decayed_at: None,
        version: 1,
        lifecycle_state: crate::models::LifecycleState::Open,
        // v0.9.0 G8 (#1825) — stamped by the persist layer.
        cid: None,
        // #2258 / #1834 — claim-bitemporal VALID-time bounds (validated in
        // `validate::validate_create`). Both backends keep `valid_from`
        // immutably on upsert and COALESCE `valid_until`.
        valid_from: body.valid_from.clone(),
        valid_until: body.valid_until.clone(),
        authority_origin: body.authority_origin.unwrap_or_default(),
        falsifiers: body.falsifiers.clone(),
    };
    // v1.0.0 (#1945, spec §4) — epistemic-typing provenance: a caller-supplied
    // `kind` is `declared`; caller silence (the system default) is
    // `channel_derived`. HTTP does not run the auto-classify hook (MCP-only).
    if body.kind.is_some() {
        crate::models::KindProvenance::Declared.stamp(&mut mem.metadata);
    } else {
        crate::models::KindProvenance::ChannelDerived.stamp(&mut mem.metadata);
    }
    mem
}

/// Parse `body.on_conflict` (default `"error"`) via the single
/// [`crate::mcp::tools::OnConflictMode::parse`] SSOT.
pub(super) fn parse_on_conflict_mode(
    body: &CreateMemory,
) -> Result<crate::mcp::tools::OnConflictMode, axum::response::Response> {
    let on_conflict_str = body.on_conflict.as_deref().unwrap_or("error");
    crate::mcp::tools::OnConflictMode::parse(on_conflict_str)
        .map_err(|msg| (StatusCode::BAD_REQUEST, Json(json!({ "error": msg }))).into_response())
}

/// Whether `body.signature` carries a non-blank detached signature.
pub(super) fn has_presented_signature(body: &CreateMemory) -> bool {
    body.signature
        .as_deref()
        .map(str::trim)
        .is_some_and(|s| !s.is_empty())
}

/// #9555 — when a signed write arrives from a process advertising a
/// less-strict secret-screen mode and the daemon's `Refuse` screen
/// rejects it, return a typed 403 naming both modes with zero secret text.
pub(super) fn screen_mode_mismatch_on_validate(
    headers: &IdentityHeaders,
    body: &CreateMemory,
) -> Option<axum::response::Response> {
    let daemon_mode = crate::secret_screen::screen_mode();
    if has_presented_signature(body)
        && daemon_mode == crate::secret_screen::SecretScreenMode::Refuse
        && let Some(signer_mode) =
            crate::identity::signed_store_policy::parse_signer_screen_mode(headers)
        && signer_mode.strictness() < daemon_mode.strictness()
        && crate::secret_screen::screen_for_caller(body.title.trim())
            .and_then(|()| crate::secret_screen::screen_for_caller(&body.content))
            .is_err()
    {
        return Some(
            crate::identity::signed_store_policy::screen_mode_mismatch_response(
                signer_mode,
                daemon_mode,
            ),
        );
    }
    None
}

/// Controls whether quota payload byte-count saturation logs a warning.
pub(super) enum OverflowLog<'a> {
    Warn(&'a str),
    #[cfg(feature = "sal")]
    Silent,
}

/// Compute quota payload byte count (`title + content + serialized metadata`),
/// saturating at `i64::MAX`.
pub(super) fn memory_payload_bytes(mem: &Memory, overflow_log: OverflowLog<'_>) -> i64 {
    let raw_payload_bytes = mem.title.len()
        + mem.content.len()
        + serde_json::to_string(&mem.metadata)
            .map(|s| s.len())
            .unwrap_or(0);
    match i64::try_from(raw_payload_bytes) {
        Ok(v) => v,
        Err(_) => {
            match overflow_log {
                OverflowLog::Warn(agent_id) => {
                    // M10 (v0.7.0 round-2) — saturating cast surfaced. usize
                    // overflowed i64 (rare; would require >9 EiB of metadata
                    // on a 64-bit host). Operators need to see this in logs
                    // because the quota row gets clamped to the maximum,
                    // which makes that single store look unbounded from the
                    // dashboard's perspective until they investigate.
                    tracing::warn!(
                        agent_id = %agent_id,
                        raw_bytes = raw_payload_bytes,
                        "quota byte-count saturated at i64::MAX for agent={}; \
                         metadata may be excessively large",
                        if agent_id.is_empty() {
                            "<anonymous>"
                        } else {
                            agent_id
                        }
                    );
                }
                #[cfg(feature = "sal")]
                OverflowLog::Silent => {}
            }
            i64::MAX
        }
    }
}
