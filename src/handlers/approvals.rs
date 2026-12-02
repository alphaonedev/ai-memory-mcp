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

use super::fed_fanout::Produced;
use crate::handlers::identity_binding::IdentityHeaders;
use crate::models::field_names;
use axum::{
    Json,
    extract::{Path, State},
    http::{HeaderMap, StatusCode},
    response::IntoResponse,
};
use chrono::Utc;
use serde::Deserialize;
use serde_json::json;

use super::transport::{AppState, constant_time_eq};
#[cfg(feature = "sal")]
use super::{StorageBackend, store_err_to_response};
use crate::db;
use crate::validate;

/// Wire message for the approve-succeeded-but-execute-failed 500 path.
/// Shared by the sqlite + postgres branches of [`approval_decide`] and
/// the legacy governance `approve_pending` handler (#1618) so the
/// surfaces stay byte-identical without scattering the literal
/// (pm-v3.1 no-hardcoded-literals discipline).
pub(crate) const APPROVED_BUT_EXECUTION_FAILED: &str = "approved but execution failed";

/// Body of `POST /api/v1/approvals/{pending_id}`.
#[derive(Debug, Deserialize)]
pub struct ApprovalRequestBody {
    /// `"approve"` or `"deny"`.
    pub decision: crate::approvals::Decision,
    /// `"once"` (default) or `"session"`. `"forever"` deserializes so
    /// the refusal can name it, then [`crate::approvals::honourable_remember`]
    /// rejects the request (#3394).
    #[serde(default = "default_remember")]
    pub remember: crate::approvals::Remember,
    /// #2355 — R40 approver signatures presented on the HTTP wire:
    /// `[{"pubkey":"<b64>","signature":"<b64>"}, …]`. Absent (the default
    /// `Null`) for an ordinary, non-escalated approve. Consulted by the shared
    /// [`crate::approvals::signed::evaluate_signed_approval_gate`] chokepoint.
    #[serde(default)]
    pub approvals: serde_json::Value,
}

fn default_remember() -> crate::approvals::Remember {
    crate::approvals::Remember::Once
}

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
    let header_agent_id = headers
        .get(crate::HEADER_AGENT_ID)
        .and_then(|v| v.to_str().ok());
    let actor = crate::identity::resolve_http_agent_id(None, header_agent_id)
        .unwrap_or_else(|_| crate::identity::sentinels::ANONYMOUS_INVALID.to_string());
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
    let e = serde_json::from_slice::<serde::de::IgnoredAny>(body).err()?;
    audit_signature_refusal(headers, pending_id, endpoint, NON_JSON_BODY_REFUSAL);
    Some(
        (
            StatusCode::BAD_REQUEST,
            Json(json!({"error": crate::errors::msg::invalid("body", e)})),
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
    /// `<ts>.<METHOD>.<subject>.<body>`.
    fn signs(&self, method: &str, subject: &str) -> bool {
        let canonical = format!("{}.{method}.{subject}.{}", self.timestamp, self.body_str);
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

/// #2634 / CB-24 — record the TRUE governance verdict of a K10 approval
/// decision at the point the authorization gate produced it. The forensic
/// `kind` reflects the REQUESTED decision (approve / deny) while the
/// `verdict` token is the real outcome (`"allow"` / `"refuse"`). Kept in
/// one place so the sqlite + postgres branches emit identical rows.
fn audit_decide_verdict(
    agent_id: &str,
    id: &str,
    requested: crate::approvals::Decision,
    verdict: &str,
) {
    let kind = match requested {
        crate::approvals::Decision::Approve => "approval_decide_approve",
        crate::approvals::Decision::Deny => "approval_decide_deny",
    };
    crate::governance::audit::record_decision(
        agent_id,
        verdict,
        kind,
        "",
        crate::governance::audit::ForensicPayload::new().ident(field_names::PENDING_ID, id),
    );
}

/// #2355 — run the ONE R40 signed-approval chokepoint on an HTTP approve
/// funnel, strictly ABOVE the backend finalizer. Shared by all four HTTP
/// branches (`approval_decide` sqlite + pg, `approve_pending` sqlite + pg) so
/// the gate is enforced identically on every wire surface.
///
/// Returns:
/// - `Ok(guard)` — the gate did not block. `guard` is `Some` only when a signed
///   quorum was MET; the funnel MUST hold it across `execute_pending_action` so
///   the already-approved write is exempt from L1-6 re-escalation exactly once.
/// - `Err(resp)` — a TERMINAL response the funnel returns verbatim: `403`
///   fail-closed when signed approval is required-but-missing / forged /
///   unenrolled, or `202` pending when the quorum is not yet met.
///
/// `namespace_requires` is term (2) of the requirement predicate: sqlite
/// funnels re-derive it from the live rule engine
/// ([`crate::approvals::signed::namespace_requires_signed_approval`]); pg
/// funnels pass `false` and rely on the server-side stored escalation flag
/// (term 1), which fully gates the escalated pending on both backends.
/// `record_quorum_event` chains on the met path here, on EVERY surface —
/// closing the §5.4 audit-spine HTTP hole.
pub(crate) fn run_http_signed_gate<F: Fn(&str)>(
    stored_payload: &serde_json::Value,
    pending_id: &str,
    presented_json: &serde_json::Value,
    namespace_requires: bool,
    audit_verdict: F,
) -> Result<Option<crate::approvals::signed::ExemptionGuard>, axum::response::Response> {
    use crate::approvals::signed::{self, GateVerdict};
    let presented = signed::parse_presented_approvals(presented_json);
    match signed::evaluate_signed_approval_gate(
        stored_payload,
        pending_id,
        crate::approvals::Decision::Approve,
        &presented,
        namespace_requires,
    ) {
        GateVerdict::NotRequired => Ok(None),
        GateVerdict::Approved(quorum) => {
            signed::record_quorum_event(pending_id, crate::approvals::Decision::Approve, &quorum);
            Ok(signed::exemption_guard_for_pending(
                pending_id,
                stored_payload,
            ))
        }
        GateVerdict::Pending {
            distinct,
            threshold,
        } => {
            // #2634 — signatures accepted so far, awaiting quorum.
            audit_verdict("allow");
            Err((
                StatusCode::ACCEPTED,
                Json(json!({
                    "approved": false,
                    "status": "pending",
                    "id": pending_id,
                    (signed::SIGNED_VOTES_FIELD): distinct,
                    (signed::SIGNED_QUORUM_FIELD): threshold,
                    "reason": signed::SIGNED_QUORUM_NOT_YET_MET,
                })),
            )
                .into_response())
        }
        GateVerdict::Refused(e) => {
            // #2634 / #2643 — a rejected signature quorum is a fail-closed refusal.
            audit_verdict("refuse");
            Err((
                StatusCode::FORBIDDEN,
                Json(json!({ "error": signed::signed_approval_rejected(&e) })),
            )
                .into_response())
        }
    }
}

/// `POST /api/v1/approvals/{pending_id}` — K10's HMAC-gated approval
/// endpoint. See module-level comment above for the full contract.
#[allow(clippy::too_many_lines)]
pub async fn approval_decide(
    State(app): State<AppState>,
    headers: IdentityHeaders,
    Path(id): Path<String>,
    body_bytes: axum::body::Bytes,
) -> impl IntoResponse {
    if let Err(refusal) = verify_approver_bound_hmac(
        &headers,
        &body_bytes,
        "POST",
        &id,
        headers
            .get(crate::HEADER_AGENT_ID)
            .and_then(|v| v.to_str().ok()),
    ) {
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
    let body: ApprovalRequestBody = match serde_json::from_slice(&body_bytes) {
        Ok(b) => b,
        Err(e) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({"error": format!("invalid body: {e}")})),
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
    let header_agent_id = headers
        .get(crate::HEADER_AGENT_ID)
        .and_then(|v| v.to_str().ok());
    let agent_id = match crate::identity::resolve_http_agent_id(None, header_agent_id) {
        Ok(a) => a,
        Err(e) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({"error": crate::errors::msg::invalid("agent_id", e)})),
            )
                .into_response();
        }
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
        return approval_decide_postgres(&app, &id, &agent_id, &body).await;
    }

    let lock = app.db.lock().await;
    // Snapshot the pending row before deciding so we can synthesise a
    // permission rule even after the row transitions.
    let pending_snapshot = db::get_pending_action(&lock.0, &id).ok().flatten();
    // #8741 (#9152) — the finalised decision (approved?, produced memory)
    // this request must deliver to the peers after the lock drops.
    let mut decided: Option<(bool, Produced)> = None;
    let outcome = match body.decision {
        crate::approvals::Decision::Approve => {
            // #2355 — R40 signed-approval chokepoint, strictly ABOVE the
            // approver-type finalizer. Term (2) re-derives from the live rule
            // engine on this sqlite conn.
            let stored_payload = pending_snapshot
                .as_ref()
                .map_or(serde_json::Value::Null, |pa| pa.payload.clone());
            let namespace_requires = pending_snapshot.as_ref().is_some_and(|pa| {
                crate::approvals::signed::namespace_requires_signed_approval(
                    &lock.0,
                    &pa.requested_by,
                    &pa.namespace,
                )
            });
            let _exemption_guard = match run_http_signed_gate(
                &stored_payload,
                &id,
                &body.approvals,
                namespace_requires,
                |v| audit_decide_verdict(&agent_id, &id, body.decision, v),
            ) {
                Ok(g) => g,
                Err(resp) => return resp,
            };
            // #1796 (5-agent vote 4d3ea1c5) — HTTP approve surface enforces the
            // Human-arm self-approval gate UNCONDITIONALLY regardless of backend
            // (multi-tenant; no process AI_MEMORY_AGENT_ID to key the opt-in on).
            match db::approve_with_approver_type(&lock.0, &id, &agent_id, db::ApproveSurface::Http)
            {
                Ok(crate::db::ApproveOutcome::Approved) => {
                    // #2634 — record "allow" BEFORE the execute write below.
                    audit_decide_verdict(&agent_id, &id, body.decision, "allow");
                    let executed = db::execute_pending_action(&lock.0, &id);
                    match executed {
                        Ok(memory_id) => {
                            // #8741 round 1 (F3) — a failed read-back is
                            // Unread (the exact 202), never "nothing produced".
                            let produced = memory_id
                                .as_deref()
                                .filter(|_| Produced::leaves_row(pending_snapshot.as_ref()))
                                .map_or(Produced::Nothing, |mid| {
                                    Produced::from_read(mid, db::get(&lock.0, mid))
                                });
                            decided = Some((true, produced));
                            json!({
                            "approved": true,
                            "id": id,
                            (field_names::DECIDED_BY): agent_id,
                            "executed": true,
                            "memory_id": memory_id,
                            "remember": format!("{:?}", body.remember).to_lowercase(),
                            })
                        }
                        Err(e) => {
                            tracing::error!("execute pending error: {e}");
                            return (
                                StatusCode::INTERNAL_SERVER_ERROR,
                                Json(json!({"error": APPROVED_BUT_EXECUTION_FAILED})),
                            )
                                .into_response();
                        }
                    }
                }
                Ok(crate::db::ApproveOutcome::Pending { votes, quorum }) => {
                    // #2634 — the approval vote was accepted (awaiting quorum).
                    audit_decide_verdict(&agent_id, &id, body.decision, "allow");
                    json!({
                        "approved": false,
                        "status": "pending",
                        "id": id,
                        "votes": votes,
                        "quorum": quorum,
                        "remember": format!("{:?}", body.remember).to_lowercase(),
                    })
                }
                // #1620 — missing pending id is 404 (was 403 via the
                // collapsed Rejected arm; postgres already 404'd).
                Ok(crate::db::ApproveOutcome::NotFound) => {
                    return (
                        axum::http::StatusCode::NOT_FOUND,
                        Json(json!({
                            "error": crate::errors::msg::pending_action_not_found(&id),
                        })),
                    )
                        .into_response();
                }
                Ok(crate::db::ApproveOutcome::Rejected(reason)) => {
                    // #2634 / #2643 — governed refusal chains "refuse", not "allow".
                    audit_decide_verdict(&agent_id, &id, body.decision, "refuse");
                    return (
                        StatusCode::FORBIDDEN,
                        Json(json!({"error": crate::errors::msg::approve_rejected(reason)})),
                    )
                        .into_response();
                }
                Err(e) => {
                    return crate::handlers::errors::handler_error_500(&e);
                }
            }
        }
        crate::approvals::Decision::Deny => {
            // v1.0.0 #3448 — approver gate on the deny arm, mirroring the
            // approve arm's `db::approve_with_approver_type(.., Http)` above.
            // Pre-fix this reached the raw structural transition, so an
            // HMAC-valid caller could veto ANY tenant's pending action —
            // including their own, which approve refuses.
            match db::reject_with_approver_type(&lock.0, &id, &agent_id, db::ApproveSurface::Http) {
                Ok(db::RejectOutcome::Rejected) => {
                    // #2634 — explicit deny chains "refuse".
                    audit_decide_verdict(&agent_id, &id, body.decision, "refuse");
                    decided = Some((false, Produced::Nothing));
                    json!({
                        "rejected": true,
                        "id": id,
                        (field_names::DECIDED_BY): agent_id,
                        "remember": format!("{:?}", body.remember).to_lowercase(),
                    })
                }
                Ok(db::RejectOutcome::NotFound) => {
                    return (
                        StatusCode::NOT_FOUND,
                        Json(json!({"error": crate::errors::msg::PENDING_ACTION_NOT_FOUND_OR_DECIDED})),
                    )
                        .into_response();
                }
                // #3448 — ineligible caller; the pending row is untouched.
                // 403, mirroring the approve arm's `Rejected` response.
                Ok(db::RejectOutcome::Refused(reason)) => {
                    audit_decide_verdict(&agent_id, &id, body.decision, "refuse");
                    return (
                        StatusCode::FORBIDDEN,
                        Json(json!({"error": crate::errors::msg::reject_refused(reason)})),
                    )
                        .into_response();
                }
                Err(e) => {
                    return crate::handlers::errors::handler_error_500(&e);
                }
            }
        }
    };
    drop(lock);

    // #9996 — the decision is admitted against the pending action's namespace.
    let pending_ns = pending_snapshot
        .as_ref()
        .map(|p| p.namespace.clone())
        .unwrap_or_default();
    publish_decision_event(
        &id,
        &agent_id,
        body.decision,
        body.remember,
        pending_snapshot,
    );
    deliver_decision(&app, &id, &agent_id, &pending_ns, decided, outcome).await
}

/// #8741 (#9152) — the K10 decide route finalises the same decision as
/// `approve_pending` / `reject_pending`, so it delivers the same effects
/// through the ONE funnel on both backends: `200` with the quorum fields,
/// or the exact `202 quorum_met false`. A vote still awaiting consensus
/// (`decided == None`) finalises nothing and fans out nothing, as on the
/// governance route.
async fn deliver_decision(
    app: &AppState,
    id: &str,
    agent_id: &str,
    namespace: &str,
    decided: Option<(bool, Produced)>,
    mut outcome: serde_json::Value,
) -> axum::response::Response {
    if let Some((approved, produced)) = decided {
        let decision = crate::models::PendingDecision {
            id: id.to_string(),
            approved,
            decider: agent_id.to_string(),
        };
        if let Err(resp) =
            super::fed_fanout::fanout_decision(app, &decision, namespace, &produced, &mut outcome)
                .await
        {
            return resp;
        }
    }
    Json(outcome).into_response()
}

/// #1618 — postgres branch of [`approval_decide`]. Routes the K10
/// decision through the SAL trait so it lands on the real postgres
/// store instead of the scratch sqlite. Mirrors the governance
/// `approve_pending` postgres branch (src/handlers/governance.rs):
/// approve = `governance_approve_with_consensus` +
/// `execute_pending_action`; deny = `reject_with_approver_type`
/// (#3448 — the deny arm is approver-gated exactly like approve; it was
/// `pending_decide(false)`, which asks nothing about who is deciding).
///
/// Response shapes are byte-identical to the sqlite K10 path (same
/// fields, same status codes) — the storage backend is an
/// implementation detail the K10 wire contract does not expose.
#[cfg(feature = "sal")]
async fn approval_decide_postgres(
    app: &AppState,
    id: &str,
    agent_id: &str,
    body: &ApprovalRequestBody,
) -> axum::response::Response {
    let ctx = crate::store::CallerContext::for_agent(agent_id.to_string());
    // Snapshot the pending row before deciding so we can synthesise a
    // permission rule even after the row transitions (same rationale
    // as the sqlite branch).
    let pending_snapshot = app.store.get_pending(&ctx, id).await.ok().flatten();
    let remember_label = format!("{:?}", body.remember).to_lowercase();
    let mut decided: Option<(bool, Produced)> = None;
    let outcome = match body.decision {
        crate::approvals::Decision::Approve => {
            // #2355 — R40 signed-approval chokepoint, strictly ABOVE the pg
            // consensus finalizer. Term (2) passes `false` — the pg funnel has
            // no rusqlite rules conn; the server-side stored escalation flag
            // (term 1, read from `get_pending`) fully gates the escalated
            // pending on both backends.
            let stored_payload = pending_snapshot
                .as_ref()
                .map_or(serde_json::Value::Null, |pa| pa.payload.clone());
            let _exemption_guard =
                match run_http_signed_gate(&stored_payload, id, &body.approvals, false, |v| {
                    audit_decide_verdict(agent_id, id, body.decision, v)
                }) {
                    Ok(g) => g,
                    Err(resp) => return resp,
                };
            match app
                .store
                .governance_approve_with_consensus(&ctx, id, agent_id)
                .await
            {
                Ok(crate::store::ApproveOutcome::Approved) => {
                    // #2634 — record "allow" BEFORE the execute write below.
                    audit_decide_verdict(agent_id, id, body.decision, "allow");
                    match app.store.execute_pending_action(&ctx, id).await {
                        Ok(memory_id) => {
                            // #8741 round 1 (F3 / sec-F2) — unfiltered read
                            // (not the approver's visibility), failure is Unread.
                            let produced = match memory_id
                                .as_deref()
                                .filter(|_| Produced::leaves_row(pending_snapshot.as_ref()))
                            {
                                Some(mid) => Produced::from_read(
                                    mid,
                                    super::consolidate_federation::store_get_any(&*app.store, mid)
                                        .await,
                                ),
                                None => Produced::Nothing,
                            };
                            decided = Some((true, produced));
                            json!({
                                "approved": true,
                                "id": id,
                                (field_names::DECIDED_BY): agent_id,
                                "executed": true,
                                "memory_id": memory_id,
                                "remember": remember_label,
                            })
                        }
                        Err(e) => {
                            tracing::error!("approval_decide(postgres): execute pending: {e}");
                            return (
                                StatusCode::INTERNAL_SERVER_ERROR,
                                Json(json!({"error": APPROVED_BUT_EXECUTION_FAILED})),
                            )
                                .into_response();
                        }
                    }
                }
                Ok(crate::store::ApproveOutcome::Pending { votes, quorum }) => {
                    // #2634 — the approval vote was accepted (awaiting quorum).
                    audit_decide_verdict(agent_id, id, body.decision, "allow");
                    json!({
                        "approved": false,
                        "status": "pending",
                        "id": id,
                        "votes": votes,
                        "quorum": quorum,
                        "remember": remember_label,
                    })
                }
                Ok(crate::store::ApproveOutcome::Rejected(reason)) => {
                    // #2634 / #2643 — governed refusal chains "refuse", not "allow".
                    audit_decide_verdict(agent_id, id, body.decision, "refuse");
                    return (
                        StatusCode::FORBIDDEN,
                        Json(json!({"error": crate::errors::msg::approve_rejected(reason)})),
                    )
                        .into_response();
                }
                Err(e) => return store_err_to_response(e),
            }
        }
        crate::approvals::Decision::Deny => {
            // v1.0.0 #3448 — approver gate on the postgres deny arm, the twin
            // of the sqlite branch and of the approve arm above. Pre-fix this
            // reached the raw structural `pending_decide(.., false, ..)`, so
            // any HMAC-valid `X-Agent-Id` principal could veto ANY tenant's
            // pending action — including their own, which approve refuses.
            match app
                .store
                .reject_with_approver_type(&ctx, id, agent_id)
                .await
            {
                Ok(crate::store::RejectOutcome::Rejected) => {
                    // #2634 — explicit deny chains "refuse".
                    audit_decide_verdict(agent_id, id, body.decision, "refuse");
                    decided = Some((false, Produced::Nothing));
                    json!({
                        "rejected": true,
                        "id": id,
                        (field_names::DECIDED_BY): agent_id,
                        "remember": remember_label,
                    })
                }
                Ok(crate::store::RejectOutcome::NotFound) => {
                    return (
                        StatusCode::NOT_FOUND,
                        Json(
                            json!({"error": crate::errors::msg::PENDING_ACTION_NOT_FOUND_OR_DECIDED}),
                        ),
                    )
                        .into_response();
                }
                // #3448 — ineligible caller; the pending row is untouched.
                Ok(crate::store::RejectOutcome::Refused(reason)) => {
                    audit_decide_verdict(agent_id, id, body.decision, "refuse");
                    return (
                        StatusCode::FORBIDDEN,
                        Json(json!({"error": crate::errors::msg::reject_refused(reason)})),
                    )
                        .into_response();
                }
                Err(e) => return store_err_to_response(e),
            }
        }
    };
    let pending_ns = pending_snapshot
        .as_ref()
        .map(|p| p.namespace.clone())
        .unwrap_or_default();
    publish_decision_event(id, agent_id, body.decision, body.remember, pending_snapshot);
    deliver_decision(app, id, agent_id, &pending_ns, decided, outcome).await
}

/// Shared post-decision fan-out for both storage-backend branches of
/// [`approval_decide`]: publish the `ApprovalDecided` event on the
/// process-wide broadcast bus and (for `remember=session`) record the
/// synthetic permission rule. `forever` never reaches here (#3394).
fn publish_decision_event(
    id: &str,
    agent_id: &str,
    decision: crate::approvals::Decision,
    remember: crate::approvals::Remember,
    pending_snapshot: Option<crate::models::PendingAction>,
) {
    let decision_label = match decision {
        crate::approvals::Decision::Approve => "approve",
        crate::approvals::Decision::Deny => "deny",
    };
    let remember_label = match remember {
        crate::approvals::Remember::Once => "once",
        crate::approvals::Remember::Session => "session",
        crate::approvals::Remember::Forever => "forever",
    };
    // Capture the namespace + original requester from the snapshot so
    // the published `ApprovalDecided` event carries enough metadata for
    // the SSE handler's tenant filter (review #628 blocker C2).
    //
    // #869 audit (Category B — safe default): `pending_snapshot` is
    // `None` when the row was decided before we could snapshot it
    // (rare race window). Empty `String` for namespace / requested_by
    // is a documented sentinel the SSE tenant filter treats as
    // "no-tenant" — degrades event visibility, not correctness.
    let evt_namespace = pending_snapshot
        .as_ref()
        .map(|p| p.namespace.clone())
        .unwrap_or_default();
    let evt_requested_by = pending_snapshot
        .as_ref()
        .map(|p| p.requested_by.clone())
        .unwrap_or_default();
    crate::approvals::publish(crate::approvals::ApprovalEvent::ApprovalDecided {
        pending_id: id.to_string(),
        decision: decision_label.to_string(),
        decided_by: agent_id.to_string(),
        remember: remember_label.to_string(),
        namespace: evt_namespace,
        requested_by: evt_requested_by,
    });
    if matches!(remember, crate::approvals::Remember::Session)
        && let Some(snap) = pending_snapshot
    {
        crate::approvals::record_synthetic_rule(crate::approvals::SyntheticPermissionRule {
            action_type: snap.action_type,
            namespace: snap.namespace,
            agent_id: Some(snap.requested_by),
            decision: decision_label.to_string(),
            recorded_at: Utc::now().to_rfc3339(),
        });
    }
}

/// Predicate: should the SSE subscriber identified by
/// `subscriber_agent` receive the given approval event?
///
/// Review #628 blocker C2: the K10 broadcast channel is
/// process-wide, so without a receive-side filter every authenticated
/// subscriber sees every other tenant's pending rows — a critical
/// cross-tenant leak.
///
/// Visibility rules:
///   1. The subscriber sees events that originated from their own
///      `agent_id` (the original requester for an `ApprovalRequested`,
///      or the requester whose pending row was decided for an
///      `ApprovalDecided`).
///   2. The subscriber sees events whose `namespace` is reachable by
///      a K9 [`PermissionRule`] entry whose `agent_pattern` matches
///      the subscriber. This lets a designated approver agent watch
///      the rows it is actually allowed to act on, without needing
///      to share an `agent_id` with the requester.
///   3. The historical "anonymous" subscriber (agent_id empty) sees
///      nothing — opt-in is the safe default for a privileged feed.
///   4. A subscriber agent id starting with `host:` sees NOTHING. `host:`
///      is the server-side fallback id from `identity::resolve_agent_id`
///      and is never a legitimate self-asserted subscriber; the SSE
///      handshake already treats such a value as anonymous, and this
///      predicate refuses it as defence in depth (#628). An operator who
///      needs a "see all events" feed adds an explicit K9 `Allow` rule
///      for an administrative agent id (rule 2).
#[must_use]
pub fn sse_event_visible_to(
    subscriber_agent: &str,
    event: &crate::approvals::ApprovalEvent,
) -> bool {
    if subscriber_agent.is_empty() {
        return false;
    }
    // Security (#628 P1, agent-4 finding): the prior `host:` prefix
    // bypass let any client passing `X-Agent-Id: host:anything` see
    // every tenant's events. `host:` is meant to be the *server-side*
    // fallback identifier from `identity::resolve_agent_id` — it is
    // never a legitimate self-asserted subscriber agent_id. The
    // `approvals_sse` handler now rejects `host:`-prefixed values at
    // the handshake; this defence-in-depth check ensures the
    // visibility predicate cannot leak cross-tenant even if a future
    // refactor admits `host:` past the handshake gate. Operators who
    // need a privileged "see all events" subscription must add an
    // explicit K9 `Allow` rule for their administrative agent_id +
    // namespace pattern.
    if subscriber_agent.starts_with("host:") {
        return false;
    }
    let event_agent = event.tenant_agent_id();
    if !event_agent.is_empty() && event_agent == subscriber_agent {
        return true;
    }
    let event_namespace = event.tenant_namespace();
    if event_namespace.is_empty() {
        // No namespace hint on the event → fall back to the strict
        // agent-id match above; we will not leak cross-agent.
        return false;
    }
    let rules = crate::permissions::active_permission_rules();
    // #8760: the same agent matcher as `Permissions::evaluate`, so an
    // unclassifiable subscriber id or pattern never widens visibility.
    let principal = crate::governance::agent_match::AgentPrincipal::classify(subscriber_agent);
    rules.iter().any(|r| {
        matches!(r.decision, crate::permissions::RuleDecision::Allow)
            && principal.matches(&r.agent_pattern, r.decision)
            && crate::permissions::glob_matches(&r.namespace_pattern, event_namespace)
    })
}

/// `GET /api/v1/approvals/stream` — SSE endpoint streaming
/// `approval_requested` and `approval_decided` events from the
/// process-wide broadcast bus.
///
/// Returns the axum SSE response. Each event is a JSON-encoded
/// [`crate::approvals::ApprovalEvent`] payload tagged with `event:
/// approval_requested` (or `_decided`) per the SSE spec. A keepalive
/// comment line fires every 15 s to prevent intermediary timeouts.
///
/// **Tenant isolation (review #628 blocker C2)**: the subscriber's
/// `agent_id` is captured at subscribe time from the `X-Agent-Id`
/// header (HMAC is impractical on a long-lived empty-body GET) and
/// every event is filtered through [`sse_event_visible_to`] before
/// fan-out. Cross-tenant events are silently dropped — the
/// subscriber sees only their own pending rows and decisions, plus
/// rows in namespaces an active K9 `Allow` rule grants them.
pub async fn approvals_sse(
    State(app): State<AppState>,
    headers: IdentityHeaders,
) -> axum::response::Response {
    use axum::response::sse::{Event, KeepAlive, Sse};
    use futures_core::Stream;
    use std::pin::Pin;
    use std::task::{Context, Poll};
    use std::time::Duration as StdDuration;
    use tokio_stream::wrappers::BroadcastStream;
    use tokio_stream::wrappers::errors::BroadcastStreamRecvError;

    // #2154 (#2032-A / H1 IDOR, SSE lane) — per-agent-key identity gate at
    // STREAM OPEN, BEFORE the broadcast subscription is filtered by the
    // self-asserted `subscriber_agent`. This is the SSE cousin of the gated
    // request/response reads (`get_memory` in `memories.rs`, `get_inbox`,
    // `list_pending`): `X-Agent-Id` is a SELF-ASSERTED principal while the
    // `api_key` is only a SHARED transport credential, so under `enforce` a
    // shared-global-key caller (`is_global` → skips the #2044 middleware
    // binding block) forging `X-Agent-Id: <victim>` would otherwise stream the
    // victim's `ApprovalEvent` metadata via `sse_event_visible_to`. The gate
    // refuses such a `Claimed` named principal with `403
    // attested_identity_required` at open (same status/semantics as the
    // sibling routes); it is fully inert under zero-enrollment / advisory /
    // off, so a legitimate subscriber sees no behaviour change.
    //
    // The identity decision is made ONCE here (the connection is long-lived).
    // Below, `subscriber_agent` is read from the (middleware-bound) `X-Agent-Id`
    // header: an enrolled per-agent key has already been rebound to its
    // key-derived principal by `api_key_auth`, and under `enforce` this gate
    // has already refused any merely-`Claimed` named principal — so the value
    // that reaches `sse_event_visible_to` is the BOUND principal, never a
    // still-honored forged header. There is no per-event re-resolution of a
    // mutable id after open.
    if let Some(resp) = crate::handlers::identity_binding::enforce_idor_identity(
        &app.enrolled_agent_keys,
        app.http_identity_mode,
        &headers,
        "approvals_stream",
    ) {
        return resp;
    }

    // Resolve the subscriber's agent_id from the `X-Agent-Id` header
    // (the K10 SSE endpoint sits behind `api_key_auth`; HMAC signing
    // is impractical on a long-lived GET stream with an empty body).
    // An unidentified subscriber gets an empty agent_id and
    // `sse_event_visible_to` refuses all events (fail-closed).
    //
    // Security (#628 P1, agent-4 finding): reject self-asserted
    // `host:`-prefixed agent_ids. `host:` is the server-side fallback
    // produced by `identity::resolve_agent_id` when no agent_id is
    // supplied; it must never be accepted from an external client
    // (which would otherwise gain a privilege-escalation path through
    // the historical `host:` bypass in `sse_event_visible_to`). A
    // client passing `X-Agent-Id: host:…` is treated as anonymous
    // (empty subscriber_agent → fail-closed).
    let subscriber_agent = headers
        .get(crate::HEADER_AGENT_ID)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.starts_with("host:"))
        .unwrap_or("")
        .to_string();

    /// Bridges a `BroadcastStream<ApprovalEvent>` into the
    /// `Stream<Item = Result<Event, Infallible>>` axum's `Sse` requires.
    /// We swallow `Lagged` by emitting a synthetic `lagged` SSE event
    /// so subscribers can re-sync via `GET /api/v1/pending` instead of
    /// silently missing frames; channel `Closed` ends the stream.
    /// Cross-tenant events are silently dropped via the
    /// `subscriber_agent` filter so a noisy neighbour cannot leak
    /// metadata into a different tenant's SSE feed.
    struct ApprovalSseStream {
        inner: BroadcastStream<crate::approvals::ApprovalEvent>,
        subscriber_agent: String,
    }

    impl Stream for ApprovalSseStream {
        type Item = Result<Event, std::convert::Infallible>;

        fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
            loop {
                match Pin::new(&mut self.inner).poll_next(cx) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(None) => return Poll::Ready(None),
                    Poll::Ready(Some(Ok(evt))) => {
                        if !sse_event_visible_to(&self.subscriber_agent, &evt) {
                            // Cross-tenant: skip without surfacing
                            // anything to this subscriber. Loop to
                            // poll the next frame.
                            continue;
                        }
                        let (event_name, json_value) = match &evt {
                            crate::approvals::ApprovalEvent::ApprovalRequested { .. } => (
                                crate::subscriptions::webhook_events::APPROVAL_REQUESTED,
                                serde_json::to_value(&evt),
                            ),
                            crate::approvals::ApprovalEvent::ApprovalDecided { .. } => {
                                ("approval_decided", serde_json::to_value(&evt))
                            }
                        };
                        // #869 — silently degrading to `Value::Null`
                        // (the prior `unwrap_or_default()`) would have
                        // surfaced an SSE frame with an empty body that
                        // looked indistinguishable from a malformed
                        // event. Log + emit a typed `error` event so
                        // subscribers can re-sync via REST instead of
                        // mis-parsing the stream.
                        let data = match json_value {
                            Ok(v) => serde_json::to_string(&v).unwrap_or_else(|_| "{}".into()),
                            Err(e) => {
                                tracing::error!(
                                    "approvals_sse: serialise ApprovalEvent failed: {e}"
                                );
                                return Poll::Ready(Some(Ok(Event::default()
                                    .event("error")
                                    .data(r#"{"error":"event_serialise_failed"}"#))));
                            }
                        };
                        return Poll::Ready(Some(Ok(Event::default()
                            .event(event_name)
                            .data(data))));
                    }
                    Poll::Ready(Some(Err(BroadcastStreamRecvError::Lagged(_n)))) => {
                        // P4 (#628 agent-4): the lagged-event count `n`
                        // reflects cross-tenant traffic volume — leaking
                        // it lets a noisy-neighbour fingerprint other
                        // tenants' approval rates. Surface only "we
                        // lagged"; subscribers re-sync via
                        // GET /api/v1/pending and don't need the count.
                        let body = serde_json::json!({"lagged": true}).to_string();
                        return Poll::Ready(Some(Ok(Event::default().event("lagged").data(body))));
                    }
                }
            }
        }
    }

    let rx = crate::approvals::subscribe();
    let stream = ApprovalSseStream {
        inner: BroadcastStream::new(rx),
        subscriber_agent,
    };
    Sse::new(stream)
        .keep_alive(KeepAlive::new().interval(StdDuration::from_secs(15)))
        .into_response()
}
