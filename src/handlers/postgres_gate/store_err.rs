// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

#![allow(clippy::too_many_lines)]

#[cfg(feature = "sal")]
use axum::{
    Json,
    http::StatusCode,
    response::{IntoResponse, Response},
};
#[cfg(feature = "sal")]
use serde_json::json;

/// v0.7.0 Wave-3 — translate a [`crate::store::StoreError`] into the
/// daemon's standard HTTP error envelope. Centralised so every
/// trait-routed handler reports backend errors with the same shape.
///
/// v0.7.0 M12 — every variant whose `to_string()` may carry adapter-
/// originating payload (connection strings, file paths, raw sqlx
/// diagnostics) is routed through [`sanitize_store_err_message`]
/// before landing in the HTTP envelope. The raw error is still
/// captured to the structured tracing log for operators; the wire
/// surface only carries the scrubbed message so an authenticated
/// client cannot exfiltrate the postgres URL by triggering a typed
/// error path.
#[cfg(feature = "sal")]
#[must_use]
pub fn store_err_to_response_for(
    e: crate::store::StoreError,
    visibility: crate::handlers::parity::RowVisibility,
) -> Response {
    use crate::handlers::parity::{RefusedResource, RowVisibility, not_visible_refusal};
    use crate::store::StoreError;
    // #8994 — the adapter's owner gate decides on the RAW row, so it
    // refuses a row the caller cannot even read with the same
    // `PermissionDenied` it uses for a visible row of another owner. A
    // handler that knows (from its visibility-scoped lookup) the row is not
    // visible renders that refusal as the route's not-found shape, so a
    // private id answers byte-identically to an id that names no row.
    //
    // PR 9390 M1 — EVERY refusal reason on a row the caller cannot read is
    // rendered as not-found, not only the two owner reasons: the adapter's
    // unstamped-row refusal (#1628 "memory has no agent_id stamp") named a
    // hidden unstamped row with a 403 while an absent id answered 404.
    if visibility == RowVisibility::NotVisible
        && let StoreError::PermissionDenied { target, reason, .. } = &e
    {
        if reason == crate::errors::msg::CALLER_NOT_SOURCE_MEMORY_OWNER {
            return not_visible_refusal(RefusedResource::SourceMemory(target));
        }
        return not_visible_refusal(RefusedResource::Memory(target));
    }
    store_err_to_response(e)
}

/// Map a [`crate::store::StoreError`] to its HTTP response (the
/// visibility-blind form; see [`store_err_to_response_for`] for a route
/// that knows whether the caller can read the addressed row).
#[cfg(feature = "sal")]
#[must_use]
pub fn store_err_to_response(e: crate::store::StoreError) -> Response {
    use crate::store::StoreError;
    // #4400 — the audit-trail latch: a retryable 503 that carries its own
    // code, byte-parity with the sqlite chokepoint's `record_stopped_response`
    // body (`{code, error}`), so a client tells it from an operator's stop.
    // The message names only the knob, so it is emitted unsanitised.
    // #10033 — the sealed-row export refusal: 409 with its own code, the
    // same body the sqlite admin export returns (one builder). The message
    // names a table, a count and a row id, never content.
    if let StoreError::SealedExportRefused(refused) = &e {
        return crate::export_sealed::refusal_response(refused);
    }
    if let StoreError::AuditTrailUnavailable { .. } = &e {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({
                "code": crate::errors::error_codes::AUDIT_TRAIL_UNAVAILABLE,
                "error": e.to_string(),
            })),
        )
            .into_response();
    }
    // #10681 — byte-parity with the SQLite chokepoint's `record_stopped_response`
    // (`503` + `{"code": "RECORD_STOPPED", "error": ...}`), so Postgres and
    // SQLite HTTP write handlers return the identical 503 envelope when
    // record-stop is engaged.
    if let StoreError::Stopped { issued_by, scope } = &e {
        let err = crate::storage::StorageError::RecordStopped {
            issued_by: issued_by.clone(),
            scope: scope.clone(),
        };
        return crate::handlers::errors::record_stopped_response(&err);
    }
    // #1795 — over-quota tenant write → 429 with the full QUOTA_EXCEEDED
    // envelope (code/limit/current/max/agent_id), byte-parity with the
    // sqlite handler path's quota breach (src/handlers/create.rs).
    if let StoreError::QuotaExceeded {
        agent_id,
        namespace: _,
        limit,
        current,
        max,
    } = &e
    {
        return (
            StatusCode::TOO_MANY_REQUESTS,
            Json(json!({
                "code": crate::errors::error_codes::QUOTA_EXCEEDED,
                "error": e.to_string(),
                "limit": limit,
                "current": current,
                "max": max,
                "agent_id": agent_id,
            })),
        )
            .into_response();
    }
    // #3426 — the cross-owner owner-gate refusals, rendered in the SAME
    // leak-resistant envelope the sqlite handler branch returns via
    // `parity::owner_gate_refusal`, so the `error` + `code` a client
    // matches on are byte-identical whichever backend served the request.
    // Pre-fix the generic arm below rendered `PermissionDenied`'s `Display`
    // (`"caller lacks permission for {action} on {target}: {reason}"`) whose
    // reason NAMED THE ROW OWNER — `sanitize_store_err_message` redacts URLs
    // and filesystem paths, never principals.
    //
    // Anchored on the SSOT consts, which are the ONLY reason strings the SAL
    // adapters emit for these gates (`assert_caller_owns_for_mutation` for a
    // memory, the postgres link gate for a link source), not on a substring
    // sniff. Any other `PermissionDenied` falls through to the generic arm,
    // which is leak-free as well now that no refusal reason interpolates an
    // owner.
    if let StoreError::PermissionDenied { target, reason, .. } = &e {
        if reason == crate::errors::msg::CALLER_DOES_NOT_OWN_MEMORY {
            return crate::handlers::parity::owner_gate_refusal(
                crate::errors::msg::CALLER_DOES_NOT_OWN_MEMORY,
                None,
                crate::handlers::parity::RefusedResource::Memory(target),
            );
        }
        if reason == crate::errors::msg::CALLER_NOT_SOURCE_MEMORY_OWNER {
            return crate::handlers::parity::owner_gate_refusal(
                crate::errors::msg::CALLER_NOT_SOURCE_MEMORY_OWNER,
                None,
                crate::handlers::parity::RefusedResource::SourceMemory(target),
            );
        }
        // #3407 — the namespace-standard CLEAR gate (`store::
        // authorize_clear_namespace_standard`, both adapters). Pre-#3407 its
        // reason interpolated `(owner: …)` and fell through to the generic
        // arm below, so `DELETE /api/v1/namespaces` on postgres named the
        // owning agent to the refused caller; the reason is the bare SSOT
        // const now and lands in the ONE closed shape.
        // #8557 / #8790 — the stored-object owner gate
        // (`identity::object_owner`); the only HTTP-reachable producer is
        // entity_register, whose target is the caller-supplied namespace.
        if reason == crate::errors::msg::CALLER_DOES_NOT_OWN_OBJECT {
            return crate::handlers::parity::owner_gate_refusal(
                crate::errors::msg::CALLER_DOES_NOT_OWN_OBJECT,
                None,
                crate::handlers::parity::RefusedResource::Namespace(target),
            );
        }
        if reason == crate::errors::msg::CALLER_DOES_NOT_OWN_NAMESPACE_STANDARD {
            return crate::handlers::parity::owner_gate_refusal(
                crate::errors::msg::CALLER_DOES_NOT_OWN_NAMESPACE_STANDARD,
                None,
                crate::handlers::parity::RefusedResource::Namespace(target),
            );
        }
    }
    let (status, msg) = match &e {
        StoreError::NotFound { .. } => (StatusCode::NOT_FOUND, "not found".to_string()),
        StoreError::Conflict { .. } => (
            StatusCode::CONFLICT,
            sanitize_store_err_message(&e.to_string()),
        ),
        StoreError::PermissionDenied { .. } => (
            StatusCode::FORBIDDEN,
            sanitize_store_err_message(&e.to_string()),
        ),
        StoreError::InvalidInput { .. } => (
            StatusCode::BAD_REQUEST,
            sanitize_store_err_message(&e.to_string()),
        ),
        // #1568 — pre-link gate refusal (reflects_on cycle). 409
        // CONFLICT with the canonical LINK_CYCLE_ERR_PREFIX message,
        // byte-parity with the sqlite branch in handlers/links.rs.
        StoreError::LinkRefused { .. } => (
            StatusCode::CONFLICT,
            sanitize_store_err_message(&e.to_string()),
        ),
        // #1726 — an illegal lifecycle transition is a state conflict (409),
        // byte-parity with the sqlite branch's `InvalidTransition` mapping in
        // handlers/memories.rs.
        StoreError::InvalidTransition { .. } => (
            StatusCode::CONFLICT,
            sanitize_store_err_message(&e.to_string()),
        ),
        StoreError::UnsupportedCapability { capability } => (
            StatusCode::NOT_IMPLEMENTED,
            format!("backend does not support capability: {capability}"),
        ),
        StoreError::IntegrityFailed { .. } | StoreError::BackendUnavailable { .. } => {
            tracing::error!("store backend error: {e}");
            (
                StatusCode::SERVICE_UNAVAILABLE,
                "storage backend unavailable".to_string(),
            )
        }
        // #1955 R45 — the record plane is stopped: mutating writes refuse
        // with 503 (the substrate is deliberately in a stopped state);
        // reads are unaffected. The message is caller-safe (no adapter
        // internals) so no sanitisation is needed.
        StoreError::Stopped { .. } => (StatusCode::SERVICE_UNAVAILABLE, e.to_string()),
        // #4400 — this process's audit trail is not recording and the operator
        // required one: 503 (it clears itself once the trail records again).
        // The message names only the knob, so it is emitted unsanitised.
        StoreError::AuditTrailUnavailable { .. } => {
            (StatusCode::SERVICE_UNAVAILABLE, e.to_string())
        }
        // v1.0.0 #3196 — a find_paths traversal-budget refusal. 400, not 503:
        // the caller asked for a traversal too broad to serve within the
        // materialised-prefix budget, and the actionable fix is on the
        // caller's side (lower max_depth, or a less-connected pair). The
        // message is caller-safe (it names only the budget constant, no
        // adapter internals) so it is emitted unsanitised, matching the
        // depth-ceiling InvalidInput refusal it sits beside.
        StoreError::TraversalBudgetExceeded { .. } => (StatusCode::BAD_REQUEST, e.to_string()),
        // v1.0.0 #2445 — the database is newer than this binary. 503, not 500:
        // this is not OUR fault and not a transient backend fault, it is a
        // deliberate refusal that persists until an operator upgrades the
        // binary — the same disposition as `Stopped` above, and the shape an
        // orchestrator needs so it parks the node instead of crash-looping it.
        // The message carries two integers and a version string (no URL, no
        // path, no adapter internals), so it is emitted unsanitised.
        StoreError::SchemaAheadOfBinary { .. } => (StatusCode::SERVICE_UNAVAILABLE, e.to_string()),
        // v1.0.0 #2564 — the LOW-end twin: this database's `schema_version`
        // stamp is zero / negative / deleted while the database provably holds
        // durable rows, so operating it would replay the ENTIRE v1 -> tip
        // ladder over live data with the pre-migration safety snapshot
        // suppressed. Same disposition as the schema-ahead arm above and for
        // the same reason: not our fault, not transient, persists until an
        // operator repairs the stamp — 503 so an orchestrator PARKS the node
        // rather than crash-looping it into the replay. The message carries
        // two integers and a store label (no DSN, no credentials), so it is
        // emitted unsanitised like its twin.
        StoreError::SchemaStampInvalid { .. } => (StatusCode::SERVICE_UNAVAILABLE, e.to_string()),
        // v1.0.0 #2555 — a POISONED ledger (a `schema_version` stamp above the
        // maximum any real ladder can reach). Same disposition as the two
        // schema-drift arms above: not our fault, not transient, persists until
        // an operator restamps the ledger — 503 so an orchestrator PARKS the
        // node rather than crash-looping it. The message carries integers and a
        // store label (no DSN, no credentials), so it is emitted unsanitised
        // like its twins.
        StoreError::SchemaVersionPoisoned { .. } => {
            (StatusCode::SERVICE_UNAVAILABLE, e.to_string())
        }
        // #1795 — UNREACHABLE in practice: the `if let` above returns the full
        // 429 QUOTA_EXCEEDED envelope before this match runs. Named here only
        // because #2445 replaced the `_` wildcard with an exhaustive terminal
        // arm; the status mirrors the early return so the two can never
        // disagree if that guard is ever refactored away.
        StoreError::QuotaExceeded { .. } => (StatusCode::TOO_MANY_REQUESTS, e.to_string()),
        // #10033 — UNREACHABLE in practice (the early return above sends the
        // full 409 body); named so the match stays exhaustive and the status
        // cannot drift from the early return.
        StoreError::SealedExportRefused(_) => (StatusCode::CONFLICT, e.to_string()),
        // v1.0.0 #2445 — EXPLICIT terminal arm, not `_`. A bare wildcard let
        // every FUTURE `StoreError` variant land silently in a generic 500;
        // naming the variant makes the next one a compile error instead.
        StoreError::Backend(_) => {
            tracing::error!("store backend error: {e}");
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                crate::errors::msg::INTERNAL_SERVER_ERROR.to_string(),
            )
        }
        // #10749 Wave 3: `StoreError` is `#[non_exhaustive]` across the
        // `ai-memory-sal` crate boundary; handle any future variant fail-closed.
        _ => {
            tracing::error!("unhandled store error variant: {e}");
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                crate::errors::msg::INTERNAL_SERVER_ERROR.to_string(),
            )
        }
    };
    (status, Json(json!({"error": msg}))).into_response()
}

/// v0.7.0 M12 — scrub adapter-originating payload from a
/// [`crate::store::StoreError`]'s display string before it lands in an
/// HTTP response. The redaction targets three families of leakage the
/// M12 audit found in real sqlx + filesystem error paths:
///
/// 1. **Connection-string-like fragments** — anything matching the
///    `scheme://user:pass@host[:port]/db` shape. The entire run from
///    the scheme through the next whitespace / quote / brace boundary
///    is replaced with `[redacted-url]` so an authenticated caller
///    cannot read the postgres URL out of a wrapped
///    `sqlx::Error::Configuration("invalid url postgres://…")` (or any
///    other variant whose Display interpolates the connection target).
/// 2. **Absolute filesystem paths** — anything starting with `/` and
///    running through a typical path charset gets replaced with
///    `[redacted-path]`. Closes the
///    `sqlx::Error::Io("/var/lib/postgresql/…")` family.
///
/// The function is deliberately textual (byte scan) rather than
/// variant-aware: the cost of a missed leak (PII / credential
/// exposure) far outweighs the cost of over-sanitization (a slightly
/// less specific error message). Operators who need the raw
/// diagnostic still get it via the structured tracing log emitted at
/// the call site.
/// #1558 batch 5 wave 3 — sanitizer sentinel substituted for a leaked
/// URL run (`scheme://…`) by [`sanitize_store_err_message`].
#[cfg(feature = "sal")]
pub(super) const REDACTED_URL_SENTINEL: &str = "[redacted-url]";

/// #1558 batch 5 wave 3 — sanitizer sentinel substituted for a leaked
/// absolute filesystem path by [`sanitize_store_err_message`].
#[cfg(feature = "sal")]
pub(super) const REDACTED_PATH_SENTINEL: &str = "[redacted-path]";

#[cfg(feature = "sal")]
#[must_use]
pub fn sanitize_store_err_message(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let bytes = raw.as_bytes();
    let mut i = 0usize;

    while i < bytes.len() {
        // Look for "://" — strong signal of a URL.
        if i + 2 < bytes.len() && &bytes[i..i + 3] == b"://" {
            // Walk backward through any scheme characters we already
            // emitted, then pop them from `out` and replace the whole
            // run with the sentinel.
            let mut scheme_start = i;
            while scheme_start > 0 {
                let c = bytes[scheme_start - 1];
                if c.is_ascii_alphanumeric() || c == b'+' || c == b'-' || c == b'.' {
                    scheme_start -= 1;
                } else {
                    break;
                }
            }
            let pop = i - scheme_start;
            out.truncate(out.len().saturating_sub(pop));
            out.push_str(REDACTED_URL_SENTINEL);
            // Skip past "://" plus the rest of the URL run (anything
            // not whitespace/quote/brace/paren/comma/semicolon/angle).
            i += 3;
            while i < bytes.len() {
                let c = bytes[i];
                if c.is_ascii_whitespace()
                    || c == b'"'
                    || c == b'\''
                    || c == b'`'
                    || c == b'{'
                    || c == b'}'
                    || c == b'('
                    || c == b')'
                    || c == b','
                    || c == b';'
                    || c == b'<'
                    || c == b'>'
                {
                    break;
                }
                i += 1;
            }
            continue;
        }

        // Absolute paths — require a separator/boundary before the '/'
        // so we don't gut "1/2" inside an unrelated diagnostic.
        if bytes[i] == b'/'
            && (i == 0
                || matches!(
                    bytes[i - 1],
                    b' ' | b'\t' | b'\n' | b'"' | b'\'' | b'(' | b'[' | b'=' | b':'
                ))
            && i + 1 < bytes.len()
            && (bytes[i + 1].is_ascii_alphanumeric()
                || bytes[i + 1] == b'_'
                || bytes[i + 1] == b'.')
        {
            out.push_str(REDACTED_PATH_SENTINEL);
            i += 1;
            while i < bytes.len() {
                let c = bytes[i];
                if c.is_ascii_alphanumeric() || c == b'/' || c == b'.' || c == b'_' || c == b'-' {
                    i += 1;
                } else {
                    break;
                }
            }
            continue;
        }

        // #1896 — push the WHOLE UTF-8 scalar, not `bytes[i] as char`.
        // A `u8 as char` cast reinterprets every byte >= 0x80 (each
        // lead/continuation byte of a multibyte sequence) as the Latin-1
        // scalar U+0080..U+00FF and re-encodes it as different UTF-8,
        // mangling non-ASCII text (mojibake) — and Conflict /
        // PermissionDenied / InvalidInput / LinkRefused messages routed
        // here can interpolate user-controlled memory titles / namespaces
        // that legitimately contain non-ASCII. `i` is always on a char
        // boundary at this point (the URL / path sentinels above only ever
        // match and advance across single-byte ASCII), so decode the
        // scalar at `i` and advance by its encoded length.
        let ch = raw[i..]
            .chars()
            .next()
            .unwrap_or(char::REPLACEMENT_CHARACTER);
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}
