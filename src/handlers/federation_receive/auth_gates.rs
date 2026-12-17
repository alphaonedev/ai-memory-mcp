// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

#![allow(clippy::too_many_lines)]

use axum::{
    Json,
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
};
use serde_json::json;

use crate::federation::peer_attestation::{AttestError, PEER_ID_HEADER};

use crate::handlers::AppState;

use super::wire_types::{ATTESTATION_TRACE_TARGET, SyncPushBody};

/// v0.7.0 federation security — extract the peer's self-claimed
/// `x-peer-id` header. Lowercase form per HTTP/2 wire convention;
/// axum's `HeaderMap` lookup is case-insensitive so callers can send
/// the canonical `X-Peer-Id`.
///
/// v0.7.0 #1049 (Agent-5 #9) — validates the header value through
/// `validate::validate_agent_id` before returning so the raw header
/// content cannot inject CRLF/terminal-escape sequences into
/// downstream tracing log files or be smuggled into the
/// `FederationNonceCache` key (where exotic bytes would create
/// per-peer cache fragmentation an attacker could weaponise to
/// flood-evict legitimate peer entries). Returns `None` for any
/// header that fails the agent_id shape check — same observable
/// outcome as the header being absent.
pub(in crate::handlers) fn extract_peer_id(headers: &HeaderMap) -> Option<&str> {
    let raw = headers.get(PEER_ID_HEADER).and_then(|v| v.to_str().ok())?;
    // Reject anything that fails the agent_id shape per ARCHITECTURE_REFERENCE.md
    // §"Agent Identity": `^[A-Za-z0-9_\-:@./]{1,128}$`. The strict
    // shape is the load-bearing property — no whitespace, no nulls,
    // no control chars (CRLF), no shell metacharacters.
    if crate::validate::validate_agent_id(raw).is_err() {
        tracing::warn!(
            target: "federation::peer_id",
            "extract_peer_id: dropped malformed X-Peer-Id header (#1049 validation gate)"
        );
        return None;
    }
    Some(raw)
}

/// Operator guidance for an `enforce`-mode refusal of a client cert that
/// carries no operator binding. One const per note (pm-v3.1
/// no-scattered-literals discipline); both are rendered by
/// [`unbound_cert_refusal_response`].
const CERT_BINDING_UNBOUND_NOTE: &str = crate::handlers::federation_wire_notes::wire::CERT_UNBOUND;

/// Operator guidance for an `enforce`-mode refusal of a bound cert that
/// asserted no `X-Peer-Id` header.
const CERT_BINDING_NO_HEADER_NOTE: &str =
    crate::handlers::federation_wire_notes::wire::CERT_NO_HEADER;

/// Render the `401 peer_id_cert_unbound` envelope for an `enforce`-mode
/// refusal where the cross-check could not run at all (unbound cert /
/// missing header), as distinct from `peer_id_cert_mismatch` where it ran
/// and disagreed.
fn unbound_cert_refusal_response(note: &'static str) -> Response {
    (
        StatusCode::UNAUTHORIZED,
        Json(json!({
            "error": "peer_id_cert_unbound",
            "note": note,
        })),
    )
        .into_response()
}

/// #2045 L6 — cross-check the mTLS client cert's operator-bound peer
/// identity against the `X-Peer-Id` the request asserts. Returns
/// `Some(Response)` (a `401 peer_id_cert_mismatch`) to short-circuit the
/// handler when the posture is `enforce` and the asserted id does not match
/// the cert binding; `None` to proceed.
///
/// Degradations that ALWAYS proceed (never brick a working federation):
///   - posture `off`;
///   - no [`crate::tls::ClientCertPeerId`] extension (plain HTTP, or no
///     `AI_MEMORY_FED_CERT_PEER_BINDING_MAP` configured so the peer-binding
///     acceptor was not installed).
///
/// # FAIL-CLOSED under `enforce` (behaviour change, security fix)
///
/// Two further degradations used to proceed in EVERY posture, including
/// `enforce`:
///
///   - the presenting cert's fingerprint carries no binding ("legacy" cert —
///     which, because [`crate::tls::ClientCertPeerId`] is `None` both for an
///     unmapped fingerprint AND for a connection that presented no client
///     cert at all, also covers a non-mTLS request arriving over the
///     peer-binding acceptor);
///   - the request asserts no `X-Peer-Id`.
///
/// Both are now refused under `enforce` (they still proceed under `warn` /
/// `off`). The doc for this gate calls it "the compensating control for the
/// `FED_REQUIRE_SIG=0` window" — a control that any holder of an UNBOUND
/// TLS-accepted cert could skip by simply not being in the binding map (or
/// by omitting the header) was not a control at all: it left that window
/// with header-asserted, forgeable identity. `warn` remains the default and
/// the documented rollout posture for reaching `enforce` without bricking.
///
/// A mismatch under `warn` logs and proceeds; under `enforce` it is refused.
/// This is INDEPENDENT of `AI_MEMORY_FED_REQUIRE_SIG` — it is the
/// compensating control for the `FED_REQUIRE_SIG=0` window (#2032 L6).
pub(in crate::handlers) fn enforce_cert_peer_binding(
    cert_peer: Option<&crate::tls::ClientCertPeerId>,
    asserted_peer_id: Option<&str>,
) -> Option<Response> {
    let mode = crate::tls::cert_peer_binding_mode();
    if mode == crate::tls::CertPeerBindingMode::Off {
        return None;
    }
    let enforce = mode == crate::tls::CertPeerBindingMode::Enforce;
    // No extension at all ⇒ the request did not arrive over the peer-binding
    // mTLS acceptor (plain HTTP / no binding map) — nothing to cross-check.
    let cert_peer = cert_peer?;
    let Some(bound) = cert_peer.0.as_deref() else {
        // mTLS cert present but its fingerprint carries NO operator binding
        // (a "legacy" cert).
        if enforce {
            tracing::warn!(
                target: ATTESTATION_TRACE_TARGET,
                asserted_peer_id = asserted_peer_id.unwrap_or(""),
                remediation = crate::handlers::federation_wire_notes::remediation::CERT_PEER_BINDING,
                "cert↔x-peer-id: presenting client cert has NO operator binding \
                 (legacy) — refusing (AI_MEMORY_FED_CERT_PEER_BINDING=enforce)"
            );
            return Some(unbound_cert_refusal_response(CERT_BINDING_UNBOUND_NOTE));
        }
        tracing::debug!(
            target: ATTESTATION_TRACE_TARGET,
            asserted_peer_id = asserted_peer_id.unwrap_or(""),
            "cert↔x-peer-id: presenting client cert has no operator binding \
             (legacy) — cross-check skipped, never bricks (#2045)"
        );
        return None;
    };
    // A bound cert with no asserted peer-id has nothing to contradict —
    // but under `enforce` an absent header is the same forgeable-identity
    // hole as an unbound cert: the cross-check simply does not run.
    let Some(asserted) = asserted_peer_id else {
        if enforce {
            tracing::warn!(
                target: ATTESTATION_TRACE_TARGET,
                bound_peer_id = %bound,
                remediation = crate::handlers::federation_wire_notes::remediation::CERT_PEER_BINDING,
                "cert↔x-peer-id: bound client cert presented WITHOUT an x-peer-id \
                 header — refusing (AI_MEMORY_FED_CERT_PEER_BINDING=enforce)"
            );
            return Some(unbound_cert_refusal_response(CERT_BINDING_NO_HEADER_NOTE));
        }
        return None;
    };
    if asserted == bound {
        return None;
    }
    if mode == crate::tls::CertPeerBindingMode::Enforce {
        tracing::warn!(
            target: ATTESTATION_TRACE_TARGET,
            bound_peer_id = %bound,
            asserted_peer_id = %asserted,
            remediation = crate::handlers::federation_wire_notes::remediation::CERT_PEER_BINDING,
            "cert↔x-peer-id mismatch — refusing (AI_MEMORY_FED_CERT_PEER_BINDING=enforce, #2045)"
        );
        return Some(
            (
                StatusCode::UNAUTHORIZED,
                Json(json!({
                    "error": "peer_id_cert_mismatch",
                    "note": crate::handlers::federation_wire_notes::wire::CERT_MISMATCH,
                })),
            )
                .into_response(),
        );
    }
    tracing::warn!(
        target: ATTESTATION_TRACE_TARGET,
        bound_peer_id = %bound,
        asserted_peer_id = %asserted,
        "cert↔x-peer-id mismatch — allowing (AI_MEMORY_FED_CERT_PEER_BINDING=warn; set =enforce to \
         refuse, #2045)"
    );
    None
}

/// v0.7.0 #238 — render a 403 envelope when the body-claimed
/// `sender_agent_id` does not attest to the wire-level `x-peer-id`
/// header. Surfaces both values so the operator can diff exactly
/// what the peer claimed against what the substrate expected.
pub(super) fn attestation_refusal_response(err: &AttestError) -> Response {
    tracing::warn!(
        target: ATTESTATION_TRACE_TARGET,
        remediation = crate::handlers::federation_wire_notes::remediation::TRUST_BODY_AGENT_ID,
        "sync_push: body sender_agent_id does not attest to x-peer-id — refusing (#238)"
    );
    let (claimed, peer_header) = match err {
        AttestError::HeaderMissing => (String::new(), String::new()),
        AttestError::Mismatch {
            claimed,
            peer_header,
        } => (claimed.clone(), peer_header.clone()),
    };
    (
        StatusCode::FORBIDDEN,
        Json(json!({
            "error": err.tag(),
            "claimed": claimed,
            "peer_header": peer_header,
            "note": crate::handlers::federation_wire_notes::wire::SENDER_ATTESTATION,
        })),
    )
        .into_response()
}

/// FED-RQ-03 — bounded-retry budget for the local governance policy read.
/// Three attempts with a linear 10/20 ms backoff bounds the added latency at
/// ~30 ms on the fault path and zero on the happy path, well under the 2 s
/// daemon p99 SLO.
const POLICY_READ_ATTEMPTS: u32 = 3;

/// Base backoff between policy-read attempts, in milliseconds (multiplied by
/// the attempt index for a linear ramp).
const POLICY_READ_BACKOFF_MS: u64 = 10;

/// FED-RQ-03 — closed-set error tag for a push refused because the LOCAL
/// governance policy could not be read (as distinct from
/// [`crate::federation::receive_auth::STALE_POLICY_ERROR_TAG`], where it was
/// read and the sender was behind).
const POLICY_READ_UNAVAILABLE_TAG: &str = "policy_read_unavailable";

/// Render the `503` fail-closed refusal for a push whose staleness could not
/// be determined because the local governance policy read kept failing.
///
/// `503` (not `409`) is deliberate: the condition is transient and the peer
/// SHOULD retry, so a genuine fault degrades to a retry rather than a
/// dropped write.
fn policy_read_unavailable_response() -> Response {
    tracing::warn!(
        target: ATTESTATION_TRACE_TARGET,
        remediation = crate::handlers::federation_wire_notes::remediation::REQUIRE_POLICY_CURRENT,
        "sync_push: local governance policy read failed after bounded retry — refusing (FED-RQ-03)"
    );
    (
        StatusCode::SERVICE_UNAVAILABLE,
        Json(json!({
            "error": POLICY_READ_UNAVAILABLE_TAG,
            // Fable HIGH (#3133): never echo the raw rusqlite/IO error to a
            // federation PEER. The detail is already logged at
            // ATTESTATION_TRACE_TARGET at the call site; the wire carries
            // only the closed-set tag + the operator-facing retry note.
            "note": crate::handlers::federation_wire_notes::wire::POLICY_READ_UNAVAILABLE,
        })),
    )
        .into_response()
}

/// FED-RQ-03 (#1947, 5-agent vote wd8wtmg0n) — render the receive-path refusal
/// for a push governed by a STALE governance `policy_version`. A `409 CONFLICT`
/// (the sender's governance state conflicts with / is behind the receiver's
/// committed policy) with a typed error tag + the two sequences so the peer
/// can see exactly how far behind it is, plus the `=0` opt-out for a
/// deliberate heterogeneous-policy rollout window.
fn stale_policy_refusal_response(sender_seq: i64, local_seq: i64) -> Response {
    tracing::warn!(
        target: ATTESTATION_TRACE_TARGET,
        remediation = crate::handlers::federation_wire_notes::remediation::REQUIRE_POLICY_CURRENT,
        "sync_push: stale governance policy_version — refusing (FED-RQ-03)"
    );
    (
        StatusCode::CONFLICT,
        Json(json!({
            "error": crate::federation::receive_auth::STALE_POLICY_ERROR_TAG,
            (crate::models::field_names::SENDER_POLICY_SEQ): sender_seq,
            "local_policy_seq": local_seq,
            "note": crate::handlers::federation_wire_notes::wire::STALE_POLICY,
        })),
    )
        .into_response()
}

/// FED-RQ-03 (#1947) — the cross-node policy_version REFUSE-STALE gate, shared
/// by BOTH backends (invoked before the postgres dispatch in [`sync_push`], so
/// a stale push is refused reject-before-apply on sqlite AND postgres and
/// never touches any `MemoryStore` apply path — postgres-clean, independent of
/// #1990). Returns `Some(response)` to refuse, `None` to continue.
///
/// The local committed policy is read from the sqlite governance connection
/// (`app.db`) — the sole rules store on every backend (amendment 7); on a node
/// with no governance tables `current_policy_version` degrades to the `seq=0`
/// sentinel, under which nothing is ever strictly-lower, so the gate is a
/// natural no-op (fail-OPEN).
///
/// # FAIL-CLOSED on a policy-read fault (behaviour change, security fix)
///
/// A policy-read ERROR used to be fail-OPEN: the `Err` was swallowed and the
/// push ACCEPTED. That let a peer ride out the gate by inducing a transient
/// governance-read fault (e.g. `SQLITE_BUSY` from concurrent pushes it
/// generates itself) and apply under a stale policy — an authority gate that
/// maps `Err` → accept (ERRORS-19/ERRORS-06).
///
/// The read is now retried with a short bounded backoff; if every attempt
/// fails the push is refused `503` (retryable — the peer re-sends once the
/// fault clears, so a genuine transient fault degrades to a retry rather than
/// data loss). The documented operator opt-out is UNCHANGED: with
/// Wave-2 B5 — sqlite `/sync/push` write-dispatch record-stop CHOKEPOINT.
/// Returns `Some(503)` (code `RECORD_STOPPED`, or `RECORD_STOP_INDETERMINATE` /
/// `AUDIT_TRAIL_UNAVAILABLE` for the gate's other refusals, #4400) when the
/// record plane is stopped so
/// every receive write in this request is fenced at one call site
/// (ERRORS-09). `None` means the write-dispatch may proceed.
pub(super) fn refuse_if_record_stopped(conn: &rusqlite::Connection) -> Option<Response> {
    match crate::storage::record_stop::gate_storage_conn(conn) {
        Ok(()) => None,
        Err(e) => Some(crate::handlers::errors::record_stopped_response(&e)),
    }
}

/// `AI_MEMORY_FED_REQUIRE_POLICY_CURRENT=0` the gate is disabled and a read
/// fault still accepts, exactly as before.
pub(super) async fn refuse_if_stale_policy(
    app: &AppState,
    body: &SyncPushBody,
) -> Option<Response> {
    use crate::federation::receive_auth::{
        PolicyFreshnessVerdict, evaluate_inbound_policy_freshness, require_policy_current_enabled,
    };
    let require = require_policy_current_enabled();
    // Short-lived lock: read the local committed governance policy version,
    // then release before the (independently-locked) apply loops run.
    //
    // Bounded retry (SQLITE_BUSY and friends are transient by construction).
    // Each attempt re-acquires the lock so a competing writer can make
    // progress between tries.
    //
    // The retry budget applies ONLY when the gate is enabled: with
    // `AI_MEMORY_FED_REQUIRE_POLICY_CURRENT=0` a read fault still accepts, so
    // retrying would add latency a peer could amplify for nothing.
    let attempts = if require { POLICY_READ_ATTEMPTS } else { 1 };
    let mut last_err: Option<String> = None;
    let mut local = None;
    for attempt in 0..attempts {
        {
            let lock = app.db.lock().await;
            match crate::governance::policy_version::current_policy_version(&lock.0) {
                Ok(pv) => {
                    local = Some(pv);
                    break;
                }
                Err(e) => last_err = Some(e.to_string()),
            }
        }
        if attempt + 1 < attempts {
            tokio::time::sleep(std::time::Duration::from_millis(
                POLICY_READ_BACKOFF_MS * u64::from(attempt + 1),
            ))
            .await;
        }
    }
    let Some(local) = local else {
        let error = last_err.unwrap_or_default();
        if !require {
            tracing::warn!(
                target: ATTESTATION_TRACE_TARGET,
                error = %error,
                "sync_push: FED-RQ-03 local policy read failed — accepting because the \
                 gate is disabled (AI_MEMORY_FED_REQUIRE_POLICY_CURRENT=0)"
            );
            return None;
        }
        tracing::error!(
            target: ATTESTATION_TRACE_TARGET,
            sender = %body.sender_agent_id,
            error = %error,
            attempts,
            "sync_push: FED-RQ-03 local policy read failed after bounded retry — \
             REFUSING 503 (fail-closed: staleness is undeterminable, so the push \
             must not be applied under an unknown policy)"
        );
        return Some(policy_read_unavailable_response());
    };
    match evaluate_inbound_policy_freshness(body.sender_policy_seq, local.seq, require) {
        PolicyFreshnessVerdict::Accept => None,
        PolicyFreshnessVerdict::RefuseStale {
            sender_seq,
            local_seq,
        } => {
            tracing::warn!(
                target: ATTESTATION_TRACE_TARGET,
                sender = %body.sender_agent_id,
                sender_policy_seq = sender_seq,
                local_policy_seq = local_seq,
                local_policy_digest = %local.digest_hex(),
                sender_policy_digest = %body.sender_policy_digest_hex.as_deref().unwrap_or(""),
                "sync_push: refusing inbound push governed by a STALE governance policy_version \
                 (FED-RQ-03 #1947) — advance the sender's governance policy to the current version"
            );
            Some(stale_policy_refusal_response(sender_seq, local_seq))
        }
    }
}

// ---------------------------------------------------------------------------
// Phase 3 foundation (issue #224) — HTTP sync endpoints.
//
// These shipped in v0.6.0 GA as SKELETONS running a timestamp-aware merge
// (`db::insert_if_newer`). v0.8.0 Pillar-3 (#1709) WIRED the #224
// field-level CRDT-lite merge: the reconciliation site below now routes
// through `db::merge_inbound`, which field-merges a divergent same-`id`
// inbound row via `crate::models::merge_memory` (tags union, max-merge on
// the counters, metadata deep-merge, agent_id/governance immutable-to-
// local) and falls through to `insert_if_newer` for fresh / dedup rows.
// Streaming, resume-on-interrupt, and per-peer auth tokens remain v0.8.0+
// targets.
// ---------------------------------------------------------------------------

/// v0.7.0 S6-LOW2 — log a warning when the sender's claimed wall-clock
/// is more than this many seconds ahead of the receiver's. Threshold is
/// deliberately permissive: ~1 minute of skew is normal for hosts with
/// NTP drift after a sleep cycle. Anything beyond that is operator-
/// signal that the cluster's clocks need attention.
const CLOCK_SKEW_WARN_THRESHOLD_SECS: i64 = 60;

/// v0.7.0 S6-LOW2 — observability-only clock-skew check. Compares the
/// sender's reported wall-clock (or the highest entry in
/// `sender_clock.entries` when the wall-clock field is absent) against
/// the receiver's `chrono::Utc::now()`. When the delta exceeds
/// [`CLOCK_SKEW_WARN_THRESHOLD_SECS`] in either direction, emits a
/// `tracing::warn!` so operators can spot a misconfigured peer. NEVER
/// rejects the push — federation must be tolerant of clock drift; the
/// log is the entire enforcement surface.
pub(in crate::handlers) fn check_sender_clock_skew(sender_agent_id: &str, body: &SyncPushBody) {
    let sender_ts_str: Option<&str> = body
        .sender_wall_clock
        .as_deref()
        .or_else(|| body.sender_clock.entries.values().max().map(String::as_str));
    let Some(ts_str) = sender_ts_str else {
        return; // No clock signal at all → nothing to compare.
    };
    let Ok(sender_at) = chrono::DateTime::parse_from_rfc3339(ts_str) else {
        tracing::debug!(
            sender = %sender_agent_id,
            sender_ts = %ts_str,
            "sync_push: sender clock not RFC3339; skipping skew check"
        );
        return;
    };
    let now = chrono::Utc::now();
    let skew_secs = sender_at
        .with_timezone(&chrono::Utc)
        .signed_duration_since(now)
        .num_seconds();
    if skew_secs.abs() > CLOCK_SKEW_WARN_THRESHOLD_SECS {
        tracing::warn!(
            target: "federation::clock_skew",
            sender = %sender_agent_id,
            skew_secs,
            sender_ts = %ts_str,
            receiver_ts = %now.to_rfc3339(),
            "sync_push: sender_clock skew exceeds {CLOCK_SKEW_WARN_THRESHOLD_SECS}s threshold \
             (observability-only; push accepted)",
        );
    }
}
