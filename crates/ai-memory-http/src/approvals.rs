// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! v0.7.0 K10 — Approval API (HTTP + SSE).
//!
//! `POST /api/v1/approvals/{pending_id}` — approve / deny a pending row.
//! Body: `{"decision":"approve|deny","remember":"once|session"}`.
//! `remember='forever'` is refused (#3394) before any backend work.
//! Gated behind the K7 server-wide HMAC: caller MUST present
//! `X-AI-Memory-Signature: sha256=<hex>` keyed on
//! `SHA256([hooks.subscription].hmac_secret)` over the canonical
//! `<timestamp>.<METHOD>.<n>:<pending_id>@<m>:<X-Agent-Id>.<body>` string
//! (signature layout v2, #8495; `<n>`, `<m>` = decimal byte lengths, #8546):
//! the method, the pending-row id and the
//! approver are all bound, so a signature cannot be replayed against a
//! different row or re-attributed to a different approver; see
//! `verify_approver_bound_hmac`. Missing or invalid signature → 401; a v1
//! signature (`<pending_id>` without the approver) → 401
//! `legacy_unbound_approver`.
//!
//! `GET /api/v1/approvals/stream` — long-lived SSE stream that fans out
//! every `approval_requested` and `approval_decided` event from the
//! process-wide [`crate::approvals`] broadcast bus to every attached
//! subscriber.
//!
//! The SSE endpoint is intentionally unauthenticated beyond the
//! existing `api_key_auth` middleware: SSE re-key handshakes are clunky
//! and the K7 HMAC is a *write*-side gate. Read-side gating piggybacks
//! on the api-key middleware that wraps every other route.
//!
//! Extracted from `src/handlers/mod.rs` as part of the issue #650
//! file-architecture cleanup.

#[path = "approvals/decide.rs"]
mod decide;
#[path = "approvals/sse.rs"]
mod sse;

pub use decide::ApprovalRequestBody;
pub(crate) use decide::{APPROVED_BUT_EXECUTION_FAILED, run_http_signed_gate};
pub use sse::{approvals_sse, sse_event_visible_to};

#[cfg(feature = "sal")]
use super::StorageBackend;
use super::transport::{AppState, constant_time_eq};
use crate::handlers::identity_binding::IdentityHeaders;
use crate::models::field_names;
use crate::validate;
use axum::{
    Json,
    extract::{Path, State},
    http::{HeaderMap, StatusCode},
    response::IntoResponse,
};
use chrono::Utc;
use serde_json::json;

/// Maximum age (in seconds) the `X-AI-Memory-Timestamp` header may
/// claim before we treat the request as a replay. v0.7.0 K10 review
/// #628 (blocker C1): without an upper bound on timestamp age, any
/// captured signed request can be re-issued indefinitely.
///
/// 300s mirrors the AWS SigV4 / Stripe webhook windows — long enough
/// to absorb client-side retry jitter, short enough that an exfiltrated
/// signature expires before an attacker can weaponise it.
pub(crate) const APPROVAL_HMAC_MAX_AGE_SECS: i64 = 300;

/// Maximum future-skew (in seconds) the `X-AI-Memory-Timestamp` header
/// may claim ahead of the server clock. NTP drift is real and we don't
/// want to 401 a legitimate signer whose clock is 30s fast; 60s is the
/// industry-standard tolerance.
pub(crate) const APPROVAL_HMAC_MAX_SKEW_SECS: i64 = 60;

/// HMAC-verify an inbound approval request.
///
/// Keyed like the K7 outbound construction: signature value is
/// `sha256=<hex>` where `<hex>` = `HMAC-SHA256(SHA256(secret),
/// "<timestamp>.<METHOD>.<pending_id>.<body>")` (the canonical string is
/// defined below). Returns `Ok(())` on a valid signature;
/// `Err(StatusCode)` (always 401) on any failure mode (missing
/// header, missing timestamp, stale timestamp, bad encoding,
/// mismatch).
///
/// **Replay-window enforcement (review #628 blocker C1)**: the
/// `X-AI-Memory-Timestamp` header is parsed as a Unix epoch in
/// seconds and rejected if it is older than
/// [`APPROVAL_HMAC_MAX_AGE_SECS`] OR newer than
/// [`APPROVAL_HMAC_MAX_SKEW_SECS`]. A captured-and-replayed signed
/// request becomes unusable after the 5-minute window expires.
///
/// The caller MUST send the body verbatim — even a single
/// reformatted byte invalidates the signature, which is the whole
/// point of HMAC. We compare in constant time via `constant_time_eq`
/// to avoid timing oracles on the hex digest.
///
/// **Canonical request (#628 P1, agent-4 finding)**: the signed
/// payload binds **method + URL path + body**, not just `<ts>.<body>`.
/// Without the path binding, a captured signature for pending row A
/// could be replayed against pending row B by simply changing the URL
/// — a row-substitution attack inside the 300s replay window. The
/// canonical is now:
///
/// ```text
/// canonical = "<unix_ts>.<METHOD>.<pending_id>.<body>"
/// ```
///
/// Both signer and verifier MUST use the exact same join. Callers
/// that previously signed `<ts>.<body>` will now hard-fail (401), so
/// any in-tree test fixture or external client must be updated in
/// lockstep with this change.
///
/// This is the subject-generic verifier: the caller chooses `subject`.
/// The agent api-key approval route passes `approval_subject` (`<n>:<pending_id>@<m>:<approver>`); the
/// K10 decide surfaces go through [`verify_approver_bound_hmac`] (#8495),
/// which builds that subject from `X-Agent-Id` itself.
pub(crate) fn verify_approval_hmac(
    headers: &HeaderMap,
    body: &[u8],
    method: &str,
    pending_id: &str,
) -> Result<(), StatusCode> {
    let envelope = parse_signed_envelope(headers, body)?;
    // P1 (#628 agent-4): bind method + pending_id so a captured
    // signature can't be redirected to a different approval row.
    if !envelope.signs(method, pending_id) {
        return Err(StatusCode::UNAUTHORIZED);
    }
    envelope.consume_nonce()
}

/// #8495 — version of the signed-subject layout the decide surfaces
/// (`POST /api/v1/approvals/{id}`, `POST /api/v1/pending/{id}/approve|reject`)
/// require.
///
/// * v1 (`<ts>.<METHOD>.<pending_id>.<body>`) committed to the row but not
///   to the approver: `X-Agent-Id` sat beside the signed bytes, so a signed
///   decide could be re-attributed and one secret holder could vote under N
///   names.
/// * v2 (`<ts>.<METHOD>.<n>:<pending_id>@<m>:<approver>.<body>`, `<n>` and
///   `<m>` the decimal byte lengths of the two ids, #8546) puts the approver
///   inside the signed subject, the layout
///   [`super::agent_api_key::approval_subject`] already uses. The lengths
///   make the subject injective: a pending id may hold `@` and an approver
///   may hold `.`, so without them two different `(pending_id, approver,
///   body)` triples could sign the same bytes.
///
/// A v1 signature that still verifies is reported as
/// [`LEGACY_UNBOUND_APPROVER`] and refused; it is never counted as a bound
/// approval.
pub const APPROVAL_SIGNATURE_LAYOUT_VERSION: u32 = 2;

/// #8495 — wire error for a decide signed under the v1 layout (approver
/// outside the signed bytes).
pub const LEGACY_UNBOUND_APPROVER: &str = "legacy_unbound_approver";

/// #8495 — operator-facing description of the v2 decide signature. Named so
/// the refusal and the docs cannot drift apart.
pub const APPROVER_BOUND_SIGNATURE_HINT: &str = "approval decides require signature layout v2: \
     X-AI-Memory-Signature: sha256=<HMAC-SHA256(SHA256(secret), \
     \"<ts>.<METHOD>.<n>:<pending_id>@<m>:<X-Agent-Id>.<body>\")> (<n>, <m> = \
     the decimal byte lengths of the two ids) with \
     X-AI-Memory-Timestamp: <unix-epoch-secs>. The approver named by \
     X-Agent-Id is inside the signed subject; a v1 signature over \
     <ts>.<METHOD>.<pending_id>.<body> does not bind the approver and is refused.";

/// Why [`verify_approver_bound_hmac`] refused a decide.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ApproverHmacRefusal {
    /// Missing, malformed, stale, replayed or non-matching signature.
    Invalid,
    /// The signature verifies only under the v1 layout, which does not name
    /// the approver.
    LegacyUnboundApprover,
}

impl ApproverHmacRefusal {
    /// The 401 response for this refusal, shared by every decide surface so
    /// the wire shape cannot drift between them.
    pub(crate) fn into_response(self) -> axum::response::Response {
        let error = match self {
            Self::Invalid => crate::errors::msg::INVALID_OR_MISSING_SIGNATURE,
            Self::LegacyUnboundApprover => LEGACY_UNBOUND_APPROVER,
        };
        (
            StatusCode::UNAUTHORIZED,
            Json(json!({
                "error": error,
                "hint": APPROVER_BOUND_SIGNATURE_HINT,
                "signature_layout_version": APPROVAL_SIGNATURE_LAYOUT_VERSION,
            })),
        )
            .into_response()
    }

    /// The forensic `reason` label of this refusal (#8547). It names only the
    /// refusal class, never the signature or the secret.
    pub(crate) const fn reason(self) -> &'static str {
        match self {
            Self::Invalid => SIGNATURE_REFUSAL_INVALID,
            Self::LegacyUnboundApprover => LEGACY_UNBOUND_APPROVER,
        }
    }

    /// #8547 — write one `refuse` row on the signed forensic chain for this
    /// refusal, then return the shared 401. Every decide surface calls this
    /// one function, so a refused signature is never silent on any of them.
    pub(crate) fn refuse(
        self,
        headers: &HeaderMap,
        pending_id: &str,
        endpoint: &'static str,
    ) -> axum::response::Response {
        audit_signature_refusal(headers, pending_id, endpoint, self.reason());
        self.into_response()
    }
}

/// Forensic `kind` of a refused decide signature (#8547).
pub const APPROVAL_DECIDE_SIGNATURE_KIND: &str = "approval_decide_signature";
/// Forensic `reason` of a missing, malformed, stale, replayed or
/// non-matching decide signature (#8547).
pub const SIGNATURE_REFUSAL_INVALID: &str = "invalid_signature";
/// Forensic `reason` of a non-empty governance decide body that is not JSON
/// (#8563).
pub const NON_JSON_BODY_REFUSAL: &str = "non_json_body";
/// Forensic `endpoint` label of `POST /api/v1/approvals/{id}/decide`.
pub const APPROVAL_DECIDE_ENDPOINT: &str = "approval_decide";
/// Forensic `endpoint` label of `POST /api/v1/pending/{id}/approve`.
pub const APPROVE_PENDING_ENDPOINT: &str = "approve_pending";
/// Forensic `endpoint` label of `POST /api/v1/pending/{id}/reject`.
pub const REJECT_PENDING_ENDPOINT: &str = "reject_pending";

/// #8547 — record one refused decide signature on the forensic chain.
///
/// The actor is the presented `X-Agent-Id` (the anonymous sentinel when it
/// is absent or invalid); the payload names the pending row, the endpoint
/// and the refusal class. The signature, the timestamp and the secret are
/// not parameters here, so they cannot reach the audit spine.
pub(crate) fn audit_signature_refusal(
    headers: &HeaderMap,
    pending_id: &str,
    endpoint: &'static str,
    reason: &'static str,
) {
    let actor = crate::handlers::caller_identity::audit_actor(headers);
    crate::governance::audit::record_decision(
        &actor,
        "refuse",
        APPROVAL_DECIDE_SIGNATURE_KIND,
        "",
        crate::governance::audit::ForensicPayload::new()
            .ident_or_commit(field_names::PENDING_ID, pending_id)
            .label("endpoint", endpoint)
            .label("reason", reason),
    );
}

/// #8546 — refuse a non-empty decide body that is not JSON with `400`.
///
/// The governance decide verbs read their body best-effort, so before #8546
/// a body that was not JSON was read as "nothing presented" AFTER its
/// signature had been checked and spent. Called BEFORE the HMAC check, so a
/// malformed body never consumes a nonce and never reaches the verifier.
///
/// #8563 — the refusal writes one forensic `refuse` row through
/// [`audit_signature_refusal`] (reason [`NON_JSON_BODY_REFUSAL`]), like every
/// other decide refusal, so a malformed-body probe is never silent. The body
/// bytes are not passed to the audit helper, so they cannot reach the chain.
pub(crate) fn refuse_non_json_body(
    headers: &HeaderMap,
    body: &[u8],
    pending_id: &str,
    endpoint: &'static str,
) -> Option<axum::response::Response> {
    if body.trim_ascii().is_empty() {
        return None;
    }
    let e = Json::<serde::de::IgnoredAny>::from_bytes(body).err()?;
    audit_signature_refusal(headers, pending_id, endpoint, NON_JSON_BODY_REFUSAL);
    Some(
        (
            StatusCode::BAD_REQUEST,
            Json(json!({"error": crate::errors::msg::invalid("body", e.body_text())})),
        )
            .into_response(),
    )
}

/// #8495 — HMAC-verify a decide under the approver-bound v2 layout.
///
/// `approver` is the raw `X-Agent-Id` the handler will record as the
/// decider (after the api-key middleware has rebound it for an enrolled
/// per-agent key). The signature must commit to exactly that value. With no
/// approver there is nothing to bind, so only the v1 probe runs and the
/// decide is refused either way (fail closed, per ERRORS-02).
///
/// A v1 match is refused as [`ApproverHmacRefusal::LegacyUnboundApprover`]
/// WITHOUT consuming the nonce: the request did nothing, and the legacy
/// signer gets an actionable refusal instead of a replay 401.
pub(crate) fn verify_approver_bound_hmac(
    headers: &HeaderMap,
    body: &[u8],
    method: &str,
    pending_id: &str,
    approver: Option<&str>,
) -> Result<(), ApproverHmacRefusal> {
    let envelope =
        parse_signed_envelope(headers, body).map_err(|_| ApproverHmacRefusal::Invalid)?;
    if let Some(approver) = approver.filter(|a| !a.is_empty()) {
        let subject = super::agent_api_key::approval_subject(pending_id, approver);
        if envelope.signs(method, &subject) {
            return envelope
                .consume_nonce()
                .map_err(|_| ApproverHmacRefusal::Invalid);
        }
    }
    if envelope.signs(method, pending_id) {
        tracing::warn!(
            "K10 approval rejected: signature layout v1 does not bind the approver \
             ({LEGACY_UNBOUND_APPROVER}); re-sign under layout v{APPROVAL_SIGNATURE_LAYOUT_VERSION}"
        );
        return Err(ApproverHmacRefusal::LegacyUnboundApprover);
    }
    Err(ApproverHmacRefusal::Invalid)
}

/// The parsed, time-checked K10 signature headers of one request.
struct SignedEnvelope<'a> {
    key_hash: String,
    sig_hex: &'a str,
    timestamp: &'a str,
    ts_secs: i64,
    body_str: &'a str,
}

impl SignedEnvelope<'_> {
    /// Constant-time check that the presented signature is the HMAC of
    /// `<ts>.<METHOD>.<subject>.<body>`, honoring `AI_MEMORY_HASH_ALGORITHM`:
    /// - accepts tagged `sha256=<hex>` / `sha384=<hex>` / `sha512=<hex>` when
    ///   algorithm strength >= active floor (`#10521` Phase 3), and
    /// - accepts legacy bare 64-hex SHA-256 only when the active floor is `Sha256`.
    fn signs(&self, method: &str, subject: &str) -> bool {
        let canonical = format!("{}.{method}.{subject}.{}", self.timestamp, self.body_str);
        let min_alg = ai_memory_security::identity::hash_alg::active_hash_algorithm();
        if self.sig_hex.contains('=') {
            return crate::subscriptions::verify_webhook_signature(
                self.sig_hex,
                &self.key_hash,
                &canonical,
                min_alg,
            )
            .is_ok();
        }
        if min_alg != ai_memory_security::identity::hash_alg::HashAlgorithm::Sha256 {
            return false;
        }
        let expected = crate::subscriptions::hmac_sha256_hex(&self.key_hash, &canonical);
        constant_time_eq(expected.as_bytes(), self.sig_hex.as_bytes())
    }

    /// P2 (#628 agent-4): nonce-cache enforces single-use within the
    /// 300s window. Without this, a captured signature could be
    /// replayed N times against the same row before the timestamp
    /// staled out — rendering the row-already-decided check the only
    /// line of defence. The cache keys on the signature hex itself
    /// (which already commits to ts + method + path + body + secret),
    /// so any change to any field produces a new key.
    fn consume_nonce(&self) -> Result<(), StatusCode> {
        if !record_hmac_nonce(self.sig_hex, self.ts_secs) {
            tracing::warn!(
                "K10 approval rejected: signature replay (sig={}…)",
                &self.sig_hex[..16.min(self.sig_hex.len())]
            );
            return Err(StatusCode::UNAUTHORIZED);
        }
        Ok(())
    }
}

/// Parse the K10 signature headers and enforce the replay window. Every
/// failure is a 401.
fn parse_signed_envelope<'a>(
    headers: &'a HeaderMap,
    body: &'a [u8],
) -> Result<SignedEnvelope<'a>, StatusCode> {
    let Some(secret) = crate::config::active_hooks_hmac_secret() else {
        // No server-wide HMAC configured → the K10 contract is
        // strict by default: reject every inbound approval. This
        // is the safe posture (better to refuse a write than to
        // accept an unauthenticated one) and matches the spec
        // header "HMAC signing per K7's pattern".
        tracing::warn!("K10 approval rejected: no [hooks.subscription].hmac_secret configured");
        return Err(StatusCode::UNAUTHORIZED);
    };
    let sig_header = headers
        .get(crate::HEADER_AI_MEMORY_SIGNATURE)
        .and_then(|v| v.to_str().ok())
        .ok_or(StatusCode::UNAUTHORIZED)?;
    let sig_hex = sig_header
        .strip_prefix("sha256=")
        .ok_or(StatusCode::UNAUTHORIZED)?;
    let timestamp = headers
        .get(crate::HEADER_AI_MEMORY_TIMESTAMP)
        .and_then(|v| v.to_str().ok())
        .ok_or(StatusCode::UNAUTHORIZED)?;
    // Replay-window check: the timestamp MUST parse as a Unix epoch
    // (seconds) and fall inside the [now-300s, now+60s] window. Any
    // failure here is a hard 401 — we log a diagnostic so operators
    // can tell a stale-replay attempt apart from a torn signature.
    let ts_secs: i64 = timestamp.parse().map_err(|_| {
        tracing::warn!(
            "K10 approval rejected: X-AI-Memory-Timestamp not a Unix epoch integer: {timestamp:?}"
        );
        StatusCode::UNAUTHORIZED
    })?;
    let now_secs = Utc::now().timestamp();
    let delta = now_secs.saturating_sub(ts_secs);
    if delta > APPROVAL_HMAC_MAX_AGE_SECS {
        tracing::warn!(
            "K10 approval rejected: stale signature (age {delta}s > {APPROVAL_HMAC_MAX_AGE_SECS}s window)"
        );
        return Err(StatusCode::UNAUTHORIZED);
    }
    if delta < -APPROVAL_HMAC_MAX_SKEW_SECS {
        tracing::warn!(
            "K10 approval rejected: future-dated signature (skew {}s > {APPROVAL_HMAC_MAX_SKEW_SECS}s tolerance)",
            delta.saturating_neg()
        );
        return Err(StatusCode::UNAUTHORIZED);
    }
    let body_str = std::str::from_utf8(body).map_err(|_| StatusCode::UNAUTHORIZED)?;
    Ok(SignedEnvelope {
        key_hash: crate::subscriptions::sha256_hex(&secret),
        sig_hex,
        timestamp,
        ts_secs,
        body_str,
    })
}

/// Process-wide replay cache for verified K10 HMAC signatures. Entries
/// expire after `APPROVAL_HMAC_MAX_AGE_SECS * 2` (twice the legitimate
/// window — safe upper bound including future-skew tolerance).
fn record_hmac_nonce(sig_hex: &str, ts_secs: i64) -> bool {
    use std::collections::HashMap;
    use std::sync::OnceLock;
    static CACHE: OnceLock<std::sync::Mutex<HashMap<String, i64>>> = OnceLock::new();
    let cache = CACHE.get_or_init(|| std::sync::Mutex::new(HashMap::new()));
    let mut guard = cache.lock().unwrap_or_else(|p| p.into_inner());
    let now = Utc::now().timestamp();
    let ttl = APPROVAL_HMAC_MAX_AGE_SECS.saturating_mul(2);
    // Opportunistic eviction. The cache is bounded by traffic × ttl,
    // typically < 10K entries even on a busy daemon — cheap to scan.
    guard.retain(|_, t| now.saturating_sub(*t) < ttl);
    if guard.contains_key(sig_hex) {
        return false;
    }
    guard.insert(sig_hex.to_string(), ts_secs);
    true
}

/// `POST /api/v1/approvals/{pending_id}` — K10's HMAC-gated approval
/// endpoint. See module-level comment above for the full contract.
pub async fn approval_decide(
    State(app): State<AppState>,
    headers: IdentityHeaders,
    Path(id): Path<String>,
    body_bytes: axum::body::Bytes,
) -> impl IntoResponse {
    // #9616 — the approver header through the one reader: a non-UTF-8
    // or repeated header is the named 400, never "no approver".
    let approver_header = match crate::handlers::caller_identity::header_agent_id(&headers) {
        Ok(header) => header,
        Err(refusal) => return refusal.into_response(),
    };
    if let Err(refusal) =
        verify_approver_bound_hmac(&headers, &body_bytes, "POST", &id, approver_header)
    {
        return refusal.refuse(&headers, &id, APPROVAL_DECIDE_ENDPOINT);
    }
    // #8495: under `identity_mode = enforce` the approver the signature
    // names must also be the principal the credential is bound to, so one
    // shared secret cannot cast every vote of a consensus quorum.
    if let Some(resp) = crate::handlers::identity_binding::enforce_idor_identity(
        &app.enrolled_agent_keys,
        app.http_identity_mode,
        &headers,
        "approval_decide",
    ) {
        return resp;
    }
    let body: ApprovalRequestBody = match Json::<ApprovalRequestBody>::from_bytes(&body_bytes) {
        Ok(Json(b)) => b,
        Err(e) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({"error": format!("invalid body: {}", e.body_text())})),
            )
                .into_response();
        }
    };
    if let Err(e) = validate::validate_id(&id) {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"error": e.to_string()})),
        )
            .into_response();
    }
    let agent_id = match crate::handlers::caller_identity::http_caller(&headers) {
        Ok(caller) => caller,
        Err(refusal) => return refusal,
    };
    // #3394 — refuse `remember='forever'` before any sqlite/postgres work
    // so a false-success cannot land a decision (or a synthetic rule).
    if let Err(msg) = crate::approvals::honourable_remember(body.remember) {
        return (StatusCode::BAD_REQUEST, Json(json!({"error": msg}))).into_response();
    }

    // #913 + #2634 / CB-24 — admin governance audit. Pre-fix, this
    // surface recorded the CALLER'S REQUESTED decision UNCONDITIONALLY
    // here, BEFORE the `approve_with_approver_type` / consensus gate ran —
    // so an approval that the gate then REFUSED (self-approval /
    // unregistered approver, #2643) was chained as "allow", a
    // tamper-evident audit lying about the outcome. The verdict is now
    // recorded at the outcome points below via `audit_decide_verdict`:
    // approved / vote-accepted → "allow" (emitted BEFORE the downstream
    // execution write so #913's decider-identity capture survives an
    // execution error), a refused approval OR an explicit deny → "refuse".
    // An operational error (NotFound 404 / consensus 500) reaches no
    // verdict and records no verdict row.

    // #1618 — postgres-backed daemons dispatch through the SAL trait.
    // Pre-#1618 this handler unconditionally locked `app.db`, which on
    // a postgres daemon is the empty in-memory scratch sqlite that
    // `bootstrap_serve` opens — every HMAC-valid approval was refused
    // as "not found" and never touched the real store, even though the
    // endpoint is allow-listed in `postgres_endpoint_supported`
    // (postgres_gate.rs `approvals_decide_path`). Mirrors the
    // governance `approve_pending` postgres branch
    // (src/handlers/governance.rs): approve routes through
    // `governance_approve_with_consensus` + `execute_pending_action`;
    // deny routes through `reject_with_approver_type` (#3448).
    #[cfg(feature = "sal")]
    if matches!(app.storage_backend, StorageBackend::Postgres) {
        return decide::approval_decide_postgres(&app, &id, &agent_id, &body).await;
    }

    decide::approval_decide_sqlite(&app, &id, &agent_id, &body).await
}
