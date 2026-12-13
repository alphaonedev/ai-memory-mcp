// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! HTTP error-sanitization helpers — issue #851 (Wave-2 Tier-A3 SECURITY).
//!
//! HTTP handler responses were echoing raw db/serde/federation error strings
//! to unauthenticated callers, exposing SQL fragments, constraint names,
//! peer URLs, agent_ids, and user-supplied ids paired with internal error
//! detail. The 3 helpers below replace the prior inline patterns at every
//! leak site (15 fixed, 3 deferred to operator review per the audit
//! finding doc).
//!
//! `sanitize_bulk_row_error` is invoked at per-row bulk-endpoint failure
//! sites (POST /import, POST /memories/bulk) where each row's error
//! previously surfaced verbatim in an `errors[]` array. It maps the raw
//! string to one of five allowlisted classification labels (validation /
//! conflict / not found / forbidden / replication unavailable) so the
//! caller still learns the failure CATEGORY (validation vs conflict vs
//! internal) without echoing the raw inner detail. The full detail is
//! always logged via `tracing::warn!` so operators can debug.
//!
//! `internal_error_response` is the analogue for top-level 5xx responses:
//! it logs the raw error at `error` level and returns the canonical
//! "internal server error" JSON body. Used at sites where the prior code
//! pushed an `e.to_string()` straight into the response body.
//!
//! `bad_request_opaque` is the 400 analogue for sites that previously
//! forwarded an `mcp::handle_*` `Result<_, String>` error verbatim, where
//! the inner string includes raw rusqlite text from
//! `db::insert(...).map_err(|e| e.to_string())` calls inside the MCP
//! handler.
//!
//! Wire compatibility is preserved: response shape stays
//! `{"error": "<message>"}` and HTTP status codes are unchanged. Only the
//! CONTENT of the message is hardened.

use axum::{Json, http::StatusCode, response::IntoResponse};
use serde_json::json;

/// The #851 sanitized, allowlisted wire label for a validation failure
/// (the `VALIDATION_FAILED` / HTTP 400 class). Defined once and referenced
/// by name at every classification site so the label cannot drift between
/// the bulk-row classifier, the identity/create funnel, and the
/// `StoreError` mapping — the canonical mapping being
/// `VALIDATION_FAILED => (VALIDATION_FAILED_LABEL, 400, non-retryable)`.
pub(crate) const VALIDATION_FAILED_LABEL: &str = "validation failed";

/// Sanitize a per-row error message that originated in a bulk endpoint
/// (`bulk_create`, `import_memories`, federation fanout). Returns a short
/// classification string safe to echo to an unauthenticated caller.
///
/// The classifier matches on stable substrings produced by `validate::*`,
/// `db::*`, and `crate::federation::*`. Anything that doesn't match falls
/// back to `"internal error"`, which is the safe default.
///
/// Public (rather than `pub(crate)`) so the issue #851 regression test
/// crate (`tests/handler_error_sanitization.rs`) can pin the
/// classifier's allowlist directly without going through the router.
#[must_use]
pub fn sanitize_bulk_row_error(raw: &str) -> &'static str {
    classify_bulk_row_error(raw).label
}

/// #10400 — Shared per-row admin-import diagnostic formatters (one SSOT across
/// `handlers::admin`, `store::sqlite`, and `store::postgres::import_10400`).
#[cfg(feature = "sal")]
pub(crate) fn import_pubkey_stripped_warning(id: &str) -> String {
    format!(
        "{id}: warning — imported agent_pubkey binding stripped; admin role is not target-agent key possession"
    )
}

#[cfg(feature = "sal")]
pub(crate) fn import_key_history_unavailable_msg() -> String {
    "import refused: destination key history unavailable".to_string()
}

#[cfg(feature = "sal")]
pub(crate) fn import_attest_refused_msg(cause: &dyn std::fmt::Display) -> String {
    format!("import refused: {cause}")
}

#[cfg(feature = "sal")]
pub(crate) fn import_pre_governance_refusal_msg(id: &str, reason: &str) -> String {
    format!("{id}: {reason}")
}

#[cfg(feature = "sal")]
pub(crate) fn import_governance_error_msg(id: &str, err: &dyn std::fmt::Display) -> String {
    format!("{id}: governance error: {err}")
}

/// #2552 / #2588 — the typed classification of a per-row bulk failure.
///
/// `label` is the #851 sanitized, allowlisted string echoed to the caller;
/// `code` is the machine-readable [`crate::errors::error_codes`] slug a fleet
/// loader switches on to decide retry-vs-backoff-vs-quarantine; `retryable`
/// drives the whole-request status precedence when NOTHING was persisted (a
/// retryable cause must win over a permanent one, so a batch that was half
/// quota-rejected and half invalid reports the retryable 429 rather than
/// telling the fleet "never retry" and permanently dropping the writable
/// rows).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BulkRowErrorClass {
    /// Machine-readable slug from [`crate::errors::error_codes`].
    pub code: &'static str,
    /// #851 sanitized human label — the historical `errors[]` string.
    pub label: &'static str,
    /// HTTP status this cause maps to on the single-row surface.
    pub status: StatusCode,
    /// Whether re-submitting the same row could succeed later.
    pub retryable: bool,
}

/// #2552 / #2588 — classify a raw per-row bulk failure into its typed class.
///
/// The classifier matches on stable substrings produced by `validate::*`,
/// `crate::quotas::*`, `db::*`, and `crate::federation::*`. Anything that
/// doesn't match falls back to the safe `"internal error"` default.
///
/// **#2588 — the quota arm is FIRST and load-bearing.** Pre-#2588 there was no
/// quota arm at all, so `"QUOTA_EXCEEDED: agent qtest namespace q hit
/// memories_per_day (current=5, max=5)"` matched nothing and fell through to
/// `"internal error"`. A corpus load that lost 31,000 rows to the per-agent
/// write quota was reported as `200 {"created":0,"errors":["internal error",
/// …]}` with no server-side log line — a silent, unintentional loss of durable
/// writes and the single most severe defect in this cluster. Classifying it
/// costs no confidentiality: the IDENTICAL text is already returned verbatim
/// to the same caller by the single-row `429 QUOTA_EXCEEDED` envelope
/// (`handlers::create`). The match is on the `quota_exceeded` slug rather than
/// a bare `"quota"` so the SUBSTRATE-failure message
/// (`crate::errors::msg::QUOTA_CHECK_FAILED` = `"quota check failed"`) keeps
/// classifying as an internal error — a failed quota READ is not a quota
/// BREACH, and telling a loader to back off when the substrate is broken would
/// be the wrong instruction.
#[must_use]
pub fn classify_bulk_row_error(raw: &str) -> BulkRowErrorClass {
    let lower = raw.to_ascii_lowercase();
    // #3419 — the admit-once replay refusal FIRST. It must never fall through
    // to the retryable INTERNAL_ERROR default at the tail of this function: a
    // refused REPLAY reported to the fleet as a retryable server fault arms
    // retry middleware to re-submit exactly the envelope the guard just
    // rejected. It is a 409 CONFLICT (the signature is valid — it has simply
    // been spent) and it is NOT retryable; the caller must re-sign.
    if lower.contains("attested_write_replay") {
        return BulkRowErrorClass {
            code: crate::identity::attest::ATTESTED_WRITE_REPLAY_CODE,
            label: "conflict: signed write envelope already used",
            status: StatusCode::CONFLICT,
            retryable: false,
        };
    }
    // #9554 — signed write refused because on_conflict=version would rename a signed title.
    if lower.contains("on_conflict=version") && lower.contains("signed write refused") {
        return BulkRowErrorClass {
            code: crate::errors::error_codes::SIGNED_CONFLICT_RENAME_REFUSED,
            label: "conflict: signed write cannot be renamed by on_conflict=version",
            status: StatusCode::CONFLICT,
            retryable: false,
        };
    }
    // #9555 — signed write refused because signer/daemon secret_screen_mode differed.
    if lower.contains("secret_screen_mode mismatch") {
        return BulkRowErrorClass {
            code: crate::errors::error_codes::SECRET_SCREEN_MODE_MISMATCH,
            label: "forbidden: secret_screen_mode mismatch between signer and daemon",
            status: StatusCode::FORBIDDEN,
            retryable: false,
        };
    }
    // #3419 — a ledger fault is a genuine, transient backend condition: the
    // envelope was NOT admitted (the INSERT failed), so re-submitting the same
    // signed body is safe and correct once the ledger is reachable again.
    if lower.contains("attested_write_ledger_unavailable") {
        return BulkRowErrorClass {
            code: crate::errors::error_codes::ATTESTATION_FAILED,
            label: "attestation ledger unavailable",
            status: StatusCode::SERVICE_UNAVAILABLE,
            retryable: true,
        };
    }
    // #4400 — the audit-trail latch: the refusal names its knob. Retryable
    // 503: the gate clears itself once the trail records again.
    if lower.contains(&crate::audit::REQUIRE_AUDIT_TRAIL_ENV.to_ascii_lowercase()) {
        return BulkRowErrorClass {
            code: crate::errors::error_codes::AUDIT_TRAIL_UNAVAILABLE,
            label: "audit trail unavailable",
            status: StatusCode::SERVICE_UNAVAILABLE,
            retryable: true,
        };
    }
    // #2588 — quota FIRST: retryable, typed, and already caller-visible on
    // the single-row surface.
    if lower.contains("quota_exceeded") {
        return BulkRowErrorClass {
            code: crate::errors::error_codes::QUOTA_EXCEEDED,
            label: "quota exceeded",
            status: StatusCode::TOO_MANY_REQUESTS,
            retryable: true,
        };
    }
    // Validation errors are template strings the caller's input can
    // synthesise on the client side; they don't carry DB/path/peer
    // state. Keep them informative.
    if lower.contains("cannot be empty")
        || lower.contains("exceeds max")
        || lower.contains("invalid characters")
        || lower.contains("invalid control characters")
        || lower.contains("must be")
        || lower.contains("required")
    {
        return BulkRowErrorClass {
            code: crate::errors::error_codes::VALIDATION_FAILED,
            label: VALIDATION_FAILED_LABEL,
            status: StatusCode::BAD_REQUEST,
            retryable: false,
        };
    }
    if lower.contains("already exists in namespace") || lower.contains("unique constraint") {
        return BulkRowErrorClass {
            code: crate::errors::error_codes::CONFLICT,
            label: "conflict: already exists",
            status: StatusCode::CONFLICT,
            retryable: false,
        };
    }
    if lower.contains("not found") {
        return BulkRowErrorClass {
            code: crate::errors::error_codes::NOT_FOUND,
            label: "not found",
            status: StatusCode::NOT_FOUND,
            retryable: false,
        };
    }
    if lower.contains("denied by governance") || lower.contains("permission") {
        return BulkRowErrorClass {
            code: crate::errors::error_codes::GOVERNANCE_REFUSED,
            label: "forbidden",
            status: StatusCode::FORBIDDEN,
            retryable: false,
        };
    }
    if lower.contains("quorum") || lower.contains("fanout") || lower.contains("peer") {
        return BulkRowErrorClass {
            code: crate::errors::error_codes::REPLICATION_UNAVAILABLE,
            label: "replication unavailable",
            status: StatusCode::SERVICE_UNAVAILABLE,
            retryable: true,
        };
    }
    BulkRowErrorClass {
        code: crate::errors::error_codes::INTERNAL_ERROR,
        label: "internal error",
        status: StatusCode::INTERNAL_SERVER_ERROR,
        retryable: true,
    }
}

/// Standard 500 response used at sites where the prior code leaked the
/// raw error into the body. Logs the underlying `err` at `error` level
/// (with the optional `context` tag) and returns a constant JSON body.
///
/// Currently used by the regression test scaffolding and reserved for
/// future remediation patches that need to swap a bespoke 500 site to
/// the canonical sanitized path; production call sites already use the
/// inline log-then-respond pattern that predated this helper.
#[allow(dead_code)]
pub(crate) fn internal_error_response(
    context: &'static str,
    err: &dyn std::fmt::Display,
) -> axum::response::Response {
    tracing::error!("{context}: {err}");
    (
        StatusCode::INTERNAL_SERVER_ERROR,
        Json(json!({"error": crate::errors::msg::INTERNAL_SERVER_ERROR})),
    )
        .into_response()
}

/// #1558 batch 5 wave 2 — the canonical "handler error" 500 path.
///
/// Replaces the 37 inline `tracing::error!("handler error: {e}")` +
/// sanitized-body 500 sites across the handler modules with one
/// definition. Log line and response body are BYTE-IDENTICAL to the
/// prior inline pattern; only the spelling is centralised.
/// #3707 (reviewer-f2r F2, option b) — ONE spelling for the quota-exceeded body.
///
/// This JSON was copy-pasted at four handler sites, each spelling
/// `qe.to_string()` into `"error"`. `QuotaError` is OUR OWN typed value and its
/// Display is a closed vocabulary, so the text is safe -- but four hand-rolled
/// copies are four places a future edit can start interpolating something that
/// is not. One helper removes the SHAPE the #3707 pin scans for, so there is
/// nothing to exempt and nothing for the pin to learn to ignore.
/// #3707 — ONE spelling for each caller-facing failure body. The literal gate
/// (`check-const-name-literals`) counts repeated string literals against a
/// baseline; four copies of `"action_get failed"` is four places the wording
/// can drift, and the whole point of routing these through one place was that
/// there be one place. Name it once.
pub(crate) const ACTION_GET_FAILED: &str = "action_get failed";
pub(crate) const ACTION_TRANSITION_FAILED: &str = "action_transition failed";
pub(crate) const ATTESTATION_FAILED_MSG: &str = "attestation failed";
pub(crate) const CHECKPOINT_RESOLVE_FAILED: &str = "checkpoint resolve failed";
/// The `error` of the transport-auth `401` (`api_key_auth`): no key, or a key
/// that is neither the shared key nor an enrolled per-agent key. The MCP
/// forwarder matches it to name a refused per-agent key (#9367 K-5).
pub(crate) const API_KEY_REFUSED_ERROR: &str = "missing or invalid API key";
/// The `error` of the per-agent key binding `403` (`api_key_auth`, #2044):
/// the `X-Agent-Id` differs from the agent the key is bound to. Matched by the
/// MCP forwarder alongside [`API_KEY_REFUSED_ERROR`] (#9367 K-5).
pub(crate) const IDENTITY_BINDING_MISMATCH_ERROR: &str = "identity_binding_mismatch";

pub(crate) fn quota_exceeded_response(qe: &crate::quotas::QuotaError) -> axum::response::Response {
    (
        StatusCode::TOO_MANY_REQUESTS,
        Json(json!({
            "code": crate::errors::error_codes::QUOTA_EXCEEDED,
            "error": qe.to_string(),
            "limit": qe.limit.as_str(),
            "current": qe.current,
            "max": qe.max,
            "agent_id": qe.agent_id,
        })),
    )
        .into_response()
}

/// #3707 (f2r F2, option b) — ONE spelling for the record-stop gate's 503.
/// The gate's errors are our own typed refusals (closed vocabulary), rendered
/// here once instead of at each handler site spelling `e.to_string()`.
/// #4400 — the code is the error's OWN slug, not a fixed `RECORD_STOPPED`:
/// the gate also refuses with `RECORD_STOP_INDETERMINATE` (#3877) and
/// `AUDIT_TRAIL_UNAVAILABLE` (#4400), and a client must be able to tell an
/// operator's stop from a retryable condition.
///
/// #3707 — the body carries a FIXED caller message per code, never the
/// error's `Display`: `RecordStopIndeterminate` wraps a raw chain-read error
/// (foreign text). The full error goes to a `tracing` line for the operator.
pub(crate) fn record_stopped_response(
    e: &crate::storage::StorageError,
) -> axum::response::Response {
    let code = e.code();
    tracing::warn!(code, detail = %e, "record-stop gate refused a mutating request");
    (
        StatusCode::SERVICE_UNAVAILABLE,
        Json(json!({
            "code": code,
            "error": crate::storage::record_stop::caller_message(e),
        })),
    )
        .into_response()
}

pub(crate) fn handler_error_500(e: &dyn std::fmt::Display) -> axum::response::Response {
    tracing::error!("handler error: {e}");
    (
        StatusCode::INTERNAL_SERVER_ERROR,
        Json(json!({"error": crate::errors::msg::INTERNAL_SERVER_ERROR})),
    )
        .into_response()
}

/// #10681 — downcast an `anyhow::Error` from a SQLite mutation handler for
/// typed record-stop / audit-trail 503 refusals before falling back to
/// [`handler_error_500`].
///
/// SQLite mutation helpers (`db::insert_as`, `db::update_*`, `db::delete*`,
/// `db::promote_memory`) propagate `StorageError::{RecordStopped,
/// RecordStopIndeterminate, AuditTrailUnavailable}` wrapped in `anyhow::Error`.
/// Routing those `Err` arms through this helper guarantees `503` +
/// `{"code": "RECORD_STOPPED" | "RECORD_STOP_INDETERMINATE" | "AUDIT_TRAIL_UNAVAILABLE", "error": ...}`
/// instead of leaking a generic `500 Internal Server Error`.
pub(crate) fn anyhow_error_response(e: &anyhow::Error) -> axum::response::Response {
    if let Some(
        se @ (crate::storage::StorageError::RecordStopped { .. }
        | crate::storage::StorageError::RecordStopIndeterminate { .. }
        | crate::storage::StorageError::AuditTrailUnavailable { .. }),
    ) = e.downcast_ref::<crate::storage::StorageError>()
    {
        return record_stopped_response(se);
    }
    handler_error_500(e)
}

/// #3014 — map a no-signature memory-creating surface refusal
/// (`entity_register` / `reflect` / `consolidate` under global-strict
/// attestation) to the SAME `403 ATTESTATION_FAILED` envelope the store path
/// returns (`src/handlers/create.rs`), keyed on the stable
/// [`crate::errors::error_codes::ATTESTATION_FAILED`] slug carried by
/// [`crate::identity::attest::ATTESTATION_REFUSED_UNSIGNED_SURFACE`]. Returns
/// `None` for any other error so the caller's existing mapping (500 / typed
/// `StoreError`) runs unchanged. The refusal string is caller-synthesisable
/// (no DB/path/peer state), so echoing it does not regress issue #851.
pub(crate) fn attestation_refused_response(err_msg: &str) -> Option<axum::response::Response> {
    if err_msg.contains(crate::errors::error_codes::ATTESTATION_FAILED) {
        Some(
            (
                StatusCode::FORBIDDEN,
                Json(json!({
                    "code": crate::errors::error_codes::ATTESTATION_FAILED,
                    "error": err_msg,
                })),
            )
                .into_response(),
        )
    } else {
        None
    }
}

/// #1558 batch 5 wave 2 — the canonical governance-consultation 500
/// path: logs `"governance error: {e}"` and returns the sanitized
/// `"governance check failed"` envelope. Byte-identical to the prior
/// inline pattern at the create / update / bulk-update sites.
pub(crate) fn governance_error_500(e: &dyn std::fmt::Display) -> axum::response::Response {
    tracing::error!("governance error: {e}");
    (
        StatusCode::INTERNAL_SERVER_ERROR,
        Json(json!({"error": crate::errors::msg::GOVERNANCE_CHECK_FAILED})),
    )
        .into_response()
}

/// Standard 400 response for an opaque caller-side failure (mirror of
/// [`internal_error_response`] for sites that previously echoed an
/// arbitrary `String` error from an MCP handler back to the wire). The
/// raw error is logged at `warn` level (the request is the caller's
/// fault, not the server's) and a constant safe message is returned.
pub(crate) fn bad_request_opaque(
    context: &'static str,
    err: &dyn std::fmt::Display,
) -> axum::response::Response {
    tracing::warn!("{context}: {err}");
    (
        StatusCode::BAD_REQUEST,
        Json(json!({"error": "invalid request"})),
    )
        .into_response()
}

/// #869 (2026-05-18) — serialise a value to `serde_json::Value` and,
/// on failure, return a 500 envelope instead of the silent
/// `unwrap_or_default()` that would have masked the error as
/// `Value::Null` (or worse, an empty `{}` body paired with a 201
/// Created envelope).
///
/// Returns:
/// - `Ok(value)` — the serialised JSON value; the caller wraps it in
///   the success status code of its choice.
/// - `Err(response)` — a 500 response the caller MUST return verbatim;
///   the error has already been logged at `error` level with the
///   `context` tag so operators can diagnose the encode failure.
///
/// `Memory` and most response structs derive `Serialize` over owned
/// `String`/`Vec`/`HashMap` fields and only fail on the adversarial
/// inputs that produce non-string map keys, NaN/Inf floats, or
/// recursion past `serde_json`'s recursion limit. For typed structs
/// the failure is therefore vanishingly rare in production — but the
/// silent `unwrap_or_default` returning `201 Created {}` was a true
/// correctness bug (#869), so a typed 500 envelope is the right
/// surface for the rare failure case.
pub(crate) fn to_value_or_500<T: serde::Serialize + ?Sized>(
    context: &'static str,
    value: &T,
) -> Result<serde_json::Value, axum::response::Response> {
    serde_json::to_value(value).map_err(|e| {
        tracing::error!("{context}: serialise to JSON failed: {e}");
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({"error": "internal server error: response serialisation failed"})),
        )
            .into_response()
    })
}

#[cfg(test)]
mod tests {
    //! Coverage for the handler error-sanitization helpers. Each branch
    //! of `sanitize_bulk_row_error` is pinned, and each response builder
    //! is driven through `IntoResponse` so the status + sanitized body
    //! are verified end-to-end (the bodies must NEVER echo the raw inner
    //! error string).

    use super::{
        VALIDATION_FAILED_LABEL, anyhow_error_response, bad_request_opaque, governance_error_500,
        handler_error_500, internal_error_response, record_stopped_response,
        sanitize_bulk_row_error, to_value_or_500,
    };
    use axum::http::StatusCode;

    async fn body_string(resp: axum::response::Response) -> (StatusCode, String) {
        let status = resp.status();
        let bytes = axum::body::to_bytes(resp.into_body(), 64 * 1024)
            .await
            .expect("collect body");
        (status, String::from_utf8_lossy(&bytes).to_string())
    }

    #[test]
    fn sanitize_classifies_each_allowlisted_bucket() {
        // Validation family — every trigger substring maps to the same label.
        for raw in [
            "title cannot be empty",
            "content exceeds max length",
            "id has invalid characters",
            "tag has invalid control characters",
            "priority must be 1-10",
            "namespace is required",
        ] {
            assert_eq!(
                sanitize_bulk_row_error(raw),
                VALIDATION_FAILED_LABEL,
                "validation trigger {raw:?} must classify as validation failed"
            );
        }
        assert_eq!(
            sanitize_bulk_row_error("title already exists in namespace alpha"),
            "conflict: already exists"
        );
        assert_eq!(
            sanitize_bulk_row_error("UNIQUE constraint failed: memories.id"),
            "conflict: already exists"
        );
        assert_eq!(
            sanitize_bulk_row_error("memory abc123 not found"),
            "not found"
        );
        assert_eq!(
            sanitize_bulk_row_error("write denied by governance policy"),
            "forbidden"
        );
        assert_eq!(
            sanitize_bulk_row_error("permission check failed"),
            "forbidden"
        );
        assert_eq!(
            sanitize_bulk_row_error("quorum not met for namespace"),
            "replication unavailable"
        );
        assert_eq!(
            sanitize_bulk_row_error("fanout to peer host:bob failed"),
            "replication unavailable"
        );
        assert_eq!(
            sanitize_bulk_row_error("peer host:bob unreachable"),
            "replication unavailable"
        );
        // Unmatched → safe default; must NOT echo the raw SQL/path detail.
        let raw = "near \"SELECT\": syntax error in /var/db/ai-memory.db";
        let label = sanitize_bulk_row_error(raw);
        assert_eq!(label, "internal error");
        assert!(
            !label.contains("SELECT") && !label.contains("/var/db"),
            "default label must not leak the raw inner detail"
        );
    }

    /// #3707 (on #4400) — the record-stop gate's 503 body is a fixed caller
    /// message per code: the stop keeps its pre-#3707 text built from its own
    /// fields, the indeterminate refusal never echoes its foreign `reason`, and
    /// the audit-trail latch renders the one canonical refusal text.
    #[tokio::test]
    async fn record_stop_gate_bodies_never_render_the_error_display_3707() {
        use crate::storage::StorageError as SE;
        let (status, body) = body_string(record_stopped_response(&SE::RecordStopped {
            issued_by: "ai:operator".into(),
            scope: "record-plane".into(),
        }))
        .await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        let v: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(v["code"], crate::errors::error_codes::RECORD_STOPPED);
        assert_eq!(
            v["error"],
            "substrate record plane stopped by ai:operator (scope=record-plane); \
             mutating operations refused until resume"
        );

        let secret = "/var/lib/ai-memory/db.sqlite: database disk image is malformed";
        let (status, body) = body_string(record_stopped_response(&SE::RecordStopIndeterminate {
            reason: secret.into(),
        }))
        .await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert!(
            !body.contains(secret),
            "the foreign reason must not reach the caller"
        );
        let v: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(
            v["code"],
            crate::errors::error_codes::RECORD_STOP_INDETERMINATE
        );

        let (status, body) = body_string(record_stopped_response(&SE::AuditTrailUnavailable {
            reason: "anything".into(),
        }))
        .await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        let v: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(
            v["code"],
            crate::errors::error_codes::AUDIT_TRAIL_UNAVAILABLE
        );
        assert_eq!(v["error"], crate::audit::audit_trail_refusal_message());
        assert!(!body.contains("anything"));
    }

    #[tokio::test]
    async fn internal_error_response_is_sanitized_500() {
        let resp = internal_error_response("ctx", &"raw sql leak DROP TABLE memories");
        let (status, body) = body_string(resp).await;
        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
        assert!(!body.contains("DROP TABLE"), "body must not echo raw error");
        assert!(body.contains("error"));
    }

    #[tokio::test]
    async fn handler_error_500_is_sanitized() {
        let resp = handler_error_500(&"rusqlite: database is locked at /secret/path.db");
        let (status, body) = body_string(resp).await;
        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
        assert!(!body.contains("/secret/path"));
    }

    /// #10681 — `anyhow_error_response` downcasts wrapped `StorageError`
    /// record-stop / audit-trail variants to `503` with their canonical
    /// `{code, error}` envelope while keeping generic errors sanitized `500`.
    #[tokio::test]
    async fn anyhow_error_response_maps_record_stop_to_503_and_other_to_500_10681() {
        use crate::storage::StorageError as SE;

        let stopped = anyhow::Error::new(SE::RecordStopped {
            issued_by: "ai:operator".into(),
            scope: "record-plane".into(),
        });
        let (status, body) = body_string(anyhow_error_response(&stopped)).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        let v: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(v["code"], crate::errors::error_codes::RECORD_STOPPED);

        let indet = anyhow::Error::new(SE::RecordStopIndeterminate {
            reason: "/secret/db.sqlite: disk error".into(),
        });
        let (status, body) = body_string(anyhow_error_response(&indet)).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert!(!body.contains("/secret/db.sqlite"));
        let v: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(
            v["code"],
            crate::errors::error_codes::RECORD_STOP_INDETERMINATE
        );

        let audit = anyhow::Error::new(SE::AuditTrailUnavailable {
            reason: "internal detail".into(),
        });
        let (status, body) = body_string(anyhow_error_response(&audit)).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        let v: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(
            v["code"],
            crate::errors::error_codes::AUDIT_TRAIL_UNAVAILABLE
        );

        let generic = anyhow::anyhow!("rusqlite: locked at /secret/internal.db");
        let (status, body) = body_string(anyhow_error_response(&generic)).await;
        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
        assert!(!body.contains("/secret/internal.db"));
    }

    #[tokio::test]
    async fn governance_error_500_is_sanitized() {
        let resp = governance_error_500(&"rule provider timeout details");
        let (status, body) = body_string(resp).await;
        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
        assert!(!body.contains("timeout details"));
        assert!(body.contains("error"));
    }

    #[tokio::test]
    async fn bad_request_opaque_is_400_and_opaque() {
        let resp = bad_request_opaque("ctx", &"INSERT INTO memories raw text");
        let (status, body) = body_string(resp).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert!(!body.contains("INSERT INTO"));
        assert_eq!(body, r#"{"error":"invalid request"}"#);
    }

    #[test]
    fn to_value_or_500_ok_on_serializable() {
        let v = to_value_or_500("ctx", &serde_json::json!({"k": 1})).expect("serializes");
        assert_eq!(v["k"], 1);
    }

    #[tokio::test]
    async fn to_value_or_500_err_on_non_string_map_key() {
        use std::collections::HashMap;
        // serde_json fails to serialise a map with non-string keys.
        let mut m: HashMap<Vec<u8>, i32> = HashMap::new();
        m.insert(vec![1, 2, 3], 9);
        let err = to_value_or_500("ctx", &m).expect_err("non-string key must fail");
        let (status, body) = body_string(err).await;
        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
        assert!(body.contains("serialisation failed"));
    }
}

/// #2588 — classify a TYPED SAL error into its bulk row class by its
/// canonical `code()` slug rather than by its prose.
///
/// The postgres bulk branch rejects rows with `StoreError`, which already
/// carries the same `crate::errors::error_codes` slug the single-row surface
/// maps to a status. Round-tripping it through
/// [`classify_bulk_row_error`]'s substring matcher was a lossy inference over
/// a value we hold — and it FAILED concretely: `StoreError::QuotaExceeded`
/// renders as `"quota exceeded for <a> in <ns>: memories_per_day 5/5"`, which
/// matches no allowlisted arm and so classified as a retryable
/// `500 internal error`. That is the #2588 defect on the postgres branch
/// specifically: a quota rollback that dropped the whole batch reported an
/// opaque internal failure, so the sqlite and postgres backends disagreed
/// about the SAME condition on the SAME request.
#[cfg(feature = "sal")]
#[must_use]
pub fn classify_store_err(e: &crate::store::StoreError) -> BulkRowErrorClass {
    use crate::errors::error_codes as codes;
    let code = e.code();
    let (label, status, retryable) = if code == codes::QUOTA_EXCEEDED {
        ("quota exceeded", StatusCode::TOO_MANY_REQUESTS, true)
    } else if code == codes::CONFLICT {
        ("conflict: already exists", StatusCode::CONFLICT, false)
    } else if code == codes::NOT_FOUND {
        ("not found", StatusCode::NOT_FOUND, false)
    } else if code == codes::GOVERNANCE_REFUSED {
        ("forbidden", StatusCode::FORBIDDEN, false)
    } else if code == codes::VALIDATION_FAILED {
        (VALIDATION_FAILED_LABEL, StatusCode::BAD_REQUEST, false)
    } else if code == codes::STORE_BACKEND_UNAVAILABLE
        || code == codes::RECORD_STOPPED
        // #4400 — clears itself once the audit trail records again.
        || code == codes::AUDIT_TRAIL_UNAVAILABLE
        || code == codes::SCHEMA_AHEAD_OF_BINARY
        // #2564 — the low-end schema refusal is the same operational shape:
        // the node is temporarily un-writable until the operator fixes the
        // posture, so a fleet loader should back off, not quarantine the rows.
        || code == codes::SCHEMA_STAMP_INVALID
    {
        // Reachable again once the operator resolves the posture, so a fleet
        // loader SHOULD back off and retry rather than quarantine the rows.
        (
            "replication unavailable",
            StatusCode::SERVICE_UNAVAILABLE,
            true,
        )
    } else {
        ("internal error", StatusCode::INTERNAL_SERVER_ERROR, true)
    };
    BulkRowErrorClass {
        code,
        label,
        status,
        retryable,
    }
}

/// #3419 (security-high) — map the admit-once attested-write outcome onto the
/// wire, returning `None` when the write may proceed.
///
/// ONE response shape for every direct signed-write surface
/// (`POST /api/v1/memories`, `/memories/bulk`), so a client cannot tell the
/// funnels apart and a future surface cannot invent a softer refusal:
///
/// * [`AttestedWriteAdmission::Fresh`] → `None`; the caller stores the row.
/// * [`AttestedWriteAdmission::Replay`] → `409 CONFLICT` with
///   `code = "ATTESTED_WRITE_REPLAY"`. A conflict, not a 403: the signature is
///   perfectly valid — it has simply already been spent.
/// * ledger fault (`Err`) → `503 SERVICE UNAVAILABLE` with
///   `code = "ATTESTATION_FAILED"`. Fail CLOSED: an unconsultable ledger cannot
///   distinguish a first submission from a captured replay, so the write is
///   refused rather than admitted on trust.
///
/// [`AttestedWriteAdmission::Fresh`]: crate::identity::attest::AttestedWriteAdmission::Fresh
/// [`AttestedWriteAdmission::Replay`]: crate::identity::attest::AttestedWriteAdmission::Replay
#[must_use]
pub fn attested_write_admission_response(
    outcome: &Result<crate::identity::attest::AttestedWriteAdmission, String>,
) -> Option<axum::response::Response> {
    use crate::identity::attest::AttestedWriteAdmission;
    match outcome {
        Ok(AttestedWriteAdmission::Fresh) => None,
        Ok(AttestedWriteAdmission::Replay) => Some(
            (
                StatusCode::CONFLICT,
                Json(json!({
                    "code": crate::identity::attest::ATTESTED_WRITE_REPLAY_CODE,
                    "error": crate::identity::attest::ATTESTED_WRITE_REPLAY_REFUSAL,
                })),
            )
                .into_response(),
        ),
        Err(msg) => Some(
            (
                StatusCode::SERVICE_UNAVAILABLE,
                Json(json!({
                    "code": crate::errors::error_codes::ATTESTATION_FAILED,
                    "error": msg,
                })),
            )
                .into_response(),
        ),
    }
}
