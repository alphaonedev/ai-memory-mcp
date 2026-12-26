// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Inbound federation `/sync/push` receive path, authentication/binding gates,
//! content attestation, pending-action namespace scope enforcement, and
//! SQLite apply stages.
//!
//! Wire compatibility preserved via `pub use federation_receive::*` in [`super`].

#![allow(clippy::too_many_lines)]

mod attestation;
mod auth_gates;
mod pending_scope;
mod push_coordination;
mod push_memories;
mod push_mutations;
mod push_types;
mod wire_types;

#[cfg(feature = "sal")]
pub(crate) use attestation::historical_author_key_or_warn;
#[cfg(any(feature = "sal", test))]
pub use attestation::maybe_quarantine_unattributed;
pub(crate) use attestation::rejections_in_wire_order;
#[cfg(feature = "sal")]
pub(crate) use attestation::{
    InboundAttestationRejection, normalise_inbound_node_local_overlay_or_warn,
    report_inbound_attestation_rejection, strip_federated_pubkey_binding_or_warn,
};
#[cfg(feature = "sal")]
pub(super) use attestation::{
    apply_inbound_write_attestation, attest_dequarantine_target, inbound_claim_is_write_attested,
    resolve_inbound_attribution, resolve_inbound_decider, row_is_agent_attested,
    signal_author_authorized, signal_wire_signature_forged,
};
pub use attestation::{resolve_author_bound_key, resolve_author_bound_key_in};

pub(super) use auth_gates::{check_sender_clock_skew, enforce_cert_peer_binding, extract_peer_id};

pub(super) use pending_scope::next_utc_midnight;
#[cfg(feature = "sal")]
pub(super) use pending_scope::{
    PENDING_STATUS_PENDING, ProbedNamespace, TransitionTally, pending_author_authorized,
    pending_namespaces_authorized_resolved, pending_scope_by_id_targets,
    pending_scope_needs_by_id_probe, tally_remote_transition, verified_op_identity,
    warn_on_severed_out_of_scope_parent_resolved, warn_severed_parent_unreadable,
};

pub(crate) use wire_types::ATTESTATION_TRACE_TARGET;
pub use wire_types::{SyncPushBody, SyncSinceQuery};
pub(super) use wire_types::{body_has_only_fleet_control, fleet_control_only_response};

use axum::{
    Json,
    body::Bytes,
    extract::State,
    http::{HeaderMap, StatusCode},
    response::IntoResponse,
};
use serde_json::json;

use crate::db;
use crate::federation::peer_attestation::{self, PeerAttestationConfig};
use crate::validate;

use crate::handlers::AppState;
#[cfg(feature = "sal")]
use crate::handlers::StorageBackend;
#[cfg(feature = "sal")]
use crate::handlers::federation_signing_check::sync_push_via_store;
use crate::handlers::federation_signing_check::{
    GetSignatureOutcome, verify_push_signature_or_reject,
};

use self::auth_gates::{
    attestation_refusal_response, refuse_if_record_stopped, refuse_if_stale_policy,
};
use self::pending_scope::spawn_deferred_embedding_refresh;
use self::push_coordination::apply_inbound_coordination;
use self::push_memories::{PushMemoryHalt, apply_inbound_memories};
use self::push_mutations::apply_inbound_mutations;
use self::push_types::{
    CoordinationLanes, MemoryLanes, MutationLanes, SyncPushApplyContext, SyncPushCounters,
    apply_inbound_lineage_records_sqlite,
};

/// v0.7.0 Wave-3 Continuation 2 — postgres-backed federation push.
///
/// Dispatches each `Memory` row through `app.store.apply_remote_memory`
/// (idempotent insert-if-newer) and each link / deletion through the
/// matching trait method. Other subcollections (pendings, archives,
/// restores, namespace_meta, pending_decisions) are governance- /
/// archive-state-machine concerns whose write paths live on tables
/// not yet trait-covered; they surface as skipped with a structured
/// `unsupported_on_postgres` count in the response envelope so a
/// heterogeneous (sqlite ↔ postgres) federation degrades gracefully
/// without silent drops.
///
/// Heterogeneous federation contract: a sqlite peer's push of N
/// memories + M links + K deletions reaches steady-state on the
/// postgres receiver via the trait calls. Audit emission for every
/// accepted federation push fires through `audit::emit` regardless
/// of backend (Phase 9).
pub async fn sync_push(
    State(app): State<AppState>,
    headers: HeaderMap,
    cert_peer: Option<axum::Extension<crate::tls::ClientCertPeerId>>,
    body_bytes: Bytes,
) -> impl IntoResponse {
    let response = sync_push_write(State(app.clone()), headers, cert_peer, body_bytes)
        .await
        .into_response();
    crate::handlers::write_receipt::complete(
        &app,
        response,
        crate::handlers::write_receipt::WriterConnection::Legacy,
    )
    .await
}

#[allow(clippy::too_many_lines)]
async fn sync_push_write(
    State(app): State<AppState>,
    headers: HeaderMap,
    cert_peer: Option<axum::Extension<crate::tls::ClientCertPeerId>>,
    body_bytes: Bytes,
) -> impl IntoResponse {
    // v0.7.0 #791 — verify the per-message signature BEFORE
    // deserialising the body. Keeps the verifier's input identical
    // to the wire bytes (signer + verifier MUST agree byte-for-byte).
    let peer_header_owned = extract_peer_id(&headers).map(str::to_string);

    // #2045 L6 — bind the presenting mTLS client cert to the asserted
    // `X-Peer-Id`. Refuses (`enforce`) / warns (`warn`) on a cert↔peer-id
    // mismatch; a no-op when the posture is `off`, no binding map is
    // configured, or the request did not arrive over the peer-binding mTLS
    // acceptor. Runs BEFORE the postgres dispatch so both backends gate.
    if let Some(rejection) = enforce_cert_peer_binding(
        cert_peer.as_ref().map(|e| &e.0),
        peer_header_owned.as_deref(),
    ) {
        return rejection;
    }

    // v0.7.0 #1056 (Agent-2 #6) — TOFU spoofing guard. The
    // (no sig, no enrolled key) arm of `verify_signature_or_reject`
    // allows the request through with a WARN ("strict enforcement
    // skipped") so an unenrolled federation pair stays operational.
    // That permissive posture lets an attacker who knows a legitimate
    // peer's id but has NOT yet been enrolled (heterogeneous rollout
    // window — operator enrols half the mesh) impersonate the
    // unenrolled half. Close the window by refusing any push whose
    // claimed `x-peer-id` is NOT in the operator-configured peer
    // allowlist (`AI_MEMORY_FED_PEER_ATTESTATION`). When NO allowlist
    // is configured (the default zero-config state), this gate is a
    // no-op and the legacy posture stands — so the security uplift
    // only fires when the operator has explicitly enrolled peers.
    if let Some(peer_id) = peer_header_owned.as_deref() {
        let attest_cfg = peer_attestation::PeerAttestationConfig::from_env();
        if attest_cfg.has_allowlist() && attest_cfg.scope_for(peer_id).is_none() {
            tracing::warn!(
                target: ATTESTATION_TRACE_TARGET,
                peer_id = %peer_id,
                remediation = crate::handlers::federation_wire_notes::remediation::PEER_ATTESTATION,
                "sync_push: x-peer-id is not in operator allowlist — refusing (#1056 TOFU guard)"
            );
            return (
                StatusCode::UNAUTHORIZED,
                Json(json!({
                    "error": "x_peer_id_not_in_allowlist",
                    "note": crate::handlers::federation_wire_notes::wire::PEER_NOT_IN_ALLOWLIST,
                })),
            )
                .into_response();
        }
    }
    // v0.7.0 #922 — chained nonce-freshness check after signature verifies.
    let sig_outcome = match verify_push_signature_or_reject(
        &headers,
        &body_bytes,
        peer_header_owned.as_deref(),
        &crate::handlers::federation_signing_check::NonceAuthority::for_app(&app),
    )
    .await
    {
        Ok(outcome) => outcome,
        Err(rejection) => return rejection,
    };
    // #10830 (`STD2-NHI-P1-7`) — anti-eclipse: only a cryptographically
    // authenticated peer (verified Ed25519 push signature or operator-bound
    // mTLS client certificate) may have reputation violations attributed to it.
    let authenticated_peer: Option<String> = match sig_outcome {
        GetSignatureOutcome::Verified => peer_header_owned.clone(),
        _ => cert_peer
            .as_ref()
            .and_then(|e| e.0.0.as_deref())
            .filter(|bound| peer_header_owned.as_deref().is_none_or(|hdr| hdr == *bound))
            .map(str::to_string),
    };

    // Deserialise the body now that the signature has been verified.
    let mut body: SyncPushBody = match Json::<SyncPushBody>::from_bytes(&body_bytes) {
        Ok(Json(b)) => b,
        Err(e) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({"error": format!("malformed sync_push body: {}", e.body_text())})),
            )
                .into_response();
        }
    };
    // #8443: a peer may DEMOTE content (a valid foreign `content_principal`
    // replicates faithfully) but never promote it: an `owner` or malformed
    // claim is dropped before any backend sees the row.
    // A claim naming the row's own agent is replaced by the authenticated peer.
    for memory in &mut body.memories {
        crate::role_grounding::sanitize_inbound_principal(
            &mut memory.metadata,
            peer_header_owned.as_deref(),
        );
    }

    let state = app.db.clone();

    // v0.7.0 #238 — body-claimed sender_agent_id MUST attest against
    // the wire-level `x-peer-id` header (or be the unauthored-push
    // legacy shape). Backwards-compat via
    // `AI_MEMORY_FED_TRUST_BODY_AGENT_ID=1`. Runs BEFORE the
    // postgres-dispatch branch so both backends share the same
    // refusal posture. See `src/federation/peer_attestation.rs`.
    // (peer_header_owned already extracted above for signature check)
    let attest_cfg = PeerAttestationConfig::from_env();
    if !peer_attestation::trust_body_agent_id_bypass() {
        if let Err(e) = peer_attestation::attest_sender(
            peer_header_owned.as_deref(),
            Some(body.sender_agent_id.as_str()),
            &attest_cfg,
        ) {
            tracing::warn!(
                target: ATTESTATION_TRACE_TARGET,
                tag = e.tag(),
                claimed = %body.sender_agent_id,
                peer_header = %peer_header_owned.as_deref().unwrap_or(""),
                "sync_push: sender_agent_id failed attestation against x-peer-id header"
            );
            return attestation_refusal_response(&e);
        }
    } else {
        // Bypass set — log once per request at WARN so the operator
        // can see the legacy posture is in effect.
        tracing::warn!(
            target: ATTESTATION_TRACE_TARGET,
            "sync_push: AI_MEMORY_FED_TRUST_BODY_AGENT_ID=1 — bypassing #238 \
             sender_agent_id attestation (legacy compat)"
        );
    }

    // FED-RQ-03 (#1947, 5-agent vote wd8wtmg0n) — cross-node governance
    // policy_version REFUSE-STALE gate. Runs BEFORE the postgres-dispatch
    // branch (and before any apply loop) so a push governed by a stale
    // governance policy is refused reject-before-apply IDENTICALLY on sqlite
    // and postgres, never reaching a `MemoryStore` verbatim-apply path
    // (postgres-clean, independent of #1990). Fail-OPEN on absent / opt-out /
    // read-error; refuses only a DETECTED-stale sender epoch (see
    // `receive_auth::evaluate_inbound_policy_freshness` for the rollout-safety
    // ordering).
    if let Some(refusal) = refuse_if_stale_policy(&app, &body).await {
        return refusal;
    }

    // v0.7.0 Wave-3 Continuation 2 — postgres-backed federation
    // dispatches through the SAL trait for memories / deletions /
    // links. Pendings / archives / restores / namespace_meta /
    // pending_decisions remain sqlite-only (governance write paths
    // and archive-state-machine state sit on tables not yet covered
    // by the trait surface — those subcollections, when present in a
    // push from a sqlite peer, surface in `skipped` with a structured
    // note in the response envelope).
    #[cfg(feature = "sal")]
    if matches!(app.storage_backend, StorageBackend::Postgres) {
        return sync_push_via_store(app, headers, body, authenticated_peer).await;
    }

    if let Err(e) = validate::validate_agent_id(&body.sender_agent_id) {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"error": format!("invalid sender_agent_id: {e}")})),
        )
            .into_response();
    }
    // Cap memories per push, matching the bulk-create limit. Without
    // this a malicious peer with a valid mTLS cert could flood the
    // receiver and bottleneck the shared SQLite Mutex (red-team #242).
    if body.memories.len() > app.max_page_size {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({
                "error": format!("sync_push limited to {} memories per request", app.max_page_size)
            })),
        )
            .into_response();
    }
    // #1566 / #1579 B1 — the shipped-vector array is bounded by the
    // same cap as its sibling subcollections (red-team #242 posture:
    // vectors are the LARGEST per-element payload on this surface, so
    // an unbounded array would be the cheapest flood vector).
    if body.embeddings.len() > app.max_page_size {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({
                "error": format!(
                    "sync_push limited to {} embeddings per request",
                    app.max_page_size
                )
            })),
        )
            .into_response();
    }
    if body.deletions.len() > app.max_page_size {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({
                "error": format!("sync_push limited to {} deletions per request", app.max_page_size)
            })),
        )
            .into_response();
    }
    if body.archives.len() > app.max_page_size {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({
                "error": format!("sync_push limited to {} archives per request", app.max_page_size)
            })),
        )
            .into_response();
    }
    if body.restores.len() > app.max_page_size {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({
                "error": format!("sync_push limited to {} restores per request", app.max_page_size)
            })),
        )
            .into_response();
    }
    if body.pendings.len() > app.max_page_size {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({
                "error": format!("sync_push limited to {} pendings per request", app.max_page_size)
            })),
        )
            .into_response();
    }
    if body.signals.len() > app.max_page_size {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({
                "error": format!("sync_push limited to {} signals per request", app.max_page_size)
            })),
        )
            .into_response();
    }
    if body.action_transitions.len() > app.max_page_size {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({
                "error": format!(
                    "sync_push limited to {} action_transitions per request",
                    app.max_page_size
                )
            })),
        )
            .into_response();
    }
    if body.checkpoints.len() > app.max_page_size {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({
                "error": format!(
                    "sync_push limited to {} checkpoints per request",
                    app.max_page_size
                )
            })),
        )
            .into_response();
    }
    if body.pending_decisions.len() > app.max_page_size {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({
                "error": format!(
                    "sync_push limited to {} pending_decisions per request",
                    app.max_page_size
                )
            })),
        )
            .into_response();
    }
    if body.namespace_meta.len() > app.max_page_size {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({
                "error": format!(
                    "sync_push limited to {} namespace_meta per request",
                    app.max_page_size
                )
            })),
        )
            .into_response();
    }
    if body.namespace_meta_clears.len() > app.max_page_size {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({
                "error": format!(
                    "sync_push limited to {} namespace_meta_clears per request",
                    app.max_page_size
                )
            })),
        )
            .into_response();
    }
    // #1556 — `links` was the sole subcollection missing this cap. The link
    // loop below does a synchronous insert (and an Ed25519 verify when the
    // link carries signature+observed_by) per element while holding the shared
    // write Mutex; without a bound a peer could send ~15-20k links per 2 MiB
    // body (15-20x every sibling cap) to saturate the lock — the red-team #242
    // DoS the other caps exist to prevent. Checked pre-lock like its siblings.
    if body.links.len() > app.max_page_size {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({
                "error": format!(
                    "sync_push limited to {} links per request",
                    app.max_page_size
                )
            })),
        )
            .into_response();
    }
    // `#10830` (`SEC-P0-1`) — cap fleet control arrays pre-lock like sibling lanes.
    if body.fleet_record_stops.len() > app.max_page_size {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({
                "error": format!(
                    "sync_push limited to {} fleet_record_stops per request",
                    app.max_page_size
                )
            })),
        )
            .into_response();
    }
    if body.rewind_intents.len() > app.max_page_size {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({
                "error": format!(
                    "sync_push limited to {} rewind_intents per request",
                    app.max_page_size
                )
            })),
        )
            .into_response();
    }
    if body.lineage_records.len() > app.max_page_size {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({
                "error": format!(
                    "sync_push limited to {} lineage_records per request",
                    app.max_page_size
                )
            })),
        )
            .into_response();
    }
    // Receiver's local identity — default to the caller-supplied header,
    // fall back to the anonymous placeholder. Recorded in sync_state rows.
    let local_agent_id = match crate::handlers::caller_identity::http_caller(&headers) {
        Ok(caller) => caller,
        Err(refusal) => return refusal,
    };

    // v0.7.0 S6-LOW2 — observability-only sender_clock skew detection.
    // Logs a warn when the sender's clock claim is >60s out from ours;
    // does not gate the push. Federation must be tolerant of drift.
    check_sender_clock_skew(&body.sender_agent_id, &body);

    // `#10830` (`SEC-P0-1`) — verify all fleet control-plane Ed25519 signatures
    // BEFORE acquiring the SQLite write mutex so forged/flooded control arrays
    // cannot stall the writer lock.
    let mut verified_stops = Vec::with_capacity(body.fleet_record_stops.len());
    let mut stops_rejected = 0usize;
    for stop in &body.fleet_record_stops {
        if let Err(e) = crate::federation::rewind_intent::verify_fleet_record_stop_from_peer(
            stop,
            peer_header_owned.as_deref(),
        ) {
            const M_STOP_REJ: &str = "federation: rejected SignedFleetRecordStop";
            tracing::warn!(stop_id = %stop.stop_id, origin = %stop.origin_node_id, error = %e, "{M_STOP_REJ}");
            stops_rejected += 1;
        } else {
            verified_stops.push(stop);
        }
    }
    let mut verified_intents = Vec::with_capacity(body.rewind_intents.len());
    let mut rewind_rejected = 0usize;
    for intent in &body.rewind_intents {
        if let Err(e) = crate::federation::rewind_intent::verify_rewind_intent_from_peer(
            intent,
            peer_header_owned.as_deref(),
        ) {
            const M_RW_REJ: &str = "federation: rejected SignedRewindIntent";
            tracing::warn!(intent_id = %intent.intent_id, origin = %intent.origin_node_id, error = %e, "{M_RW_REJ}");
            rewind_rejected += 1;
        } else {
            verified_intents.push(intent);
        }
    }

    let lock = state.lock().await;

    let mut stops_failed = 0usize;
    let mut rewind_failed = 0usize;

    // #10646 (`G-02` Wave 2A) / #10830 (`SEC-P0-1`) — process signed fleet
    // control-plane lanes BEFORE `refuse_if_record_stopped`. Order is strictly
    // `Lift` stops -> `rewind_intents` -> `Engage` stops so a mixed batch
    // resumes and quarantines before locking the record plane.
    if !body.fleet_record_stops.is_empty() || !body.rewind_intents.is_empty() {
        let require_push_ns_scope =
            crate::federation::receive_auth::require_push_namespace_scope_enabled();
        let by_id_needs_stored = crate::federation::receive_auth::peer_declares_namespace_scope(
            peer_header_owned.as_deref(),
            &attest_cfg,
        );
        let mut stops_applied = 0usize;
        let mut stops_noop = 0usize;
        let mut rewind_applied = 0usize;
        let mut rewind_noop = 0usize;

        let mut actuate_stop = |stop: &crate::federation::rewind_intent::SignedFleetRecordStop| {
            if body.dry_run {
                stops_noop += 1;
                return;
            }
            match crate::federation::rewind_intent::is_control_applied_sqlite(
                &lock.0,
                crate::federation::rewind_intent::CONTROL_KIND_FLEET_RECORD_STOP,
                &stop.stop_id,
            ) {
                Ok(true) => {
                    stops_noop += 1;
                    return;
                }
                Ok(false) => {}
                Err(e) => {
                    const M_STOP_LED: &str =
                        "federation: fleet_control_ledger check failed for stop";
                    tracing::warn!(stop_id = %stop.stop_id, error = %e, "{M_STOP_LED}");
                    stops_failed += 1;
                    return;
                }
            }
            let engage = matches!(
                stop.action,
                crate::federation::rewind_intent::FleetRecordStopAction::Engage
            );
            let scope = if engage && stop.freeze_reads {
                crate::storage::record_stop::SCOPE_RECORD_AND_READ_PLANE
            } else {
                crate::storage::record_stop::SCOPE_RECORD_PLANE
            };
            let issued_by = format!("fleet:{}", stop.origin_node_id);
            match crate::storage::record_stop::actuate_sqlite(&lock.0, engage, &issued_by, scope) {
                Ok(_) => {
                    // Claim-after-apply (`SEC-P0-1`): record durable claim ONLY
                    // after local actuation succeeded; surface claim errors as
                    // retryable non-ack rather than swallowing them.
                    match serde_json::to_string(stop)
                        .map_err(anyhow::Error::from)
                        .and_then(|json| {
                            crate::federation::rewind_intent::record_applied_control_sqlite(
                                &lock.0,
                                crate::federation::rewind_intent::CONTROL_KIND_FLEET_RECORD_STOP,
                                &stop.stop_id,
                                &stop.issued_at,
                                None,
                                &json,
                            )
                        }) {
                        Ok(_) => {
                            if let Err(e) = crate::federation::rewind_intent::record_outbound_fleet_record_stop_sqlite(&lock.0, stop) {
                                    tracing::warn!(stop_id = %stop.stop_id, error = %e, "federation: failed to record outbound stop on sqlite");
                                }
                            stops_applied += 1;
                        }
                        Err(e) => {
                            tracing::warn!(stop_id = %stop.stop_id, error = %e, "federation: failed to persist applied stop claim on sqlite");
                            stops_failed += 1;
                        }
                    }
                }
                Err(e) => {
                    const M_STOP_ACT: &str = "federation: failed to actuate SignedFleetRecordStop on sqlite; leaving unclaimed";
                    tracing::warn!(stop_id = %stop.stop_id, error = %e, "{M_STOP_ACT}");
                    stops_failed += 1;
                }
            }
        };

        for stop in verified_stops.iter().copied().filter(|s| {
            matches!(
                s.action,
                crate::federation::rewind_intent::FleetRecordStopAction::Lift
            )
        }) {
            actuate_stop(stop);
        }

        for intent in &verified_intents {
            if body.dry_run {
                rewind_noop += 1;
                continue;
            }
            match crate::federation::rewind_intent::is_control_applied_sqlite(
                &lock.0,
                crate::federation::rewind_intent::CONTROL_KIND_REWIND_INTENT,
                &intent.intent_id,
            ) {
                Ok(true) => {
                    rewind_noop += 1;
                    continue;
                }
                Ok(false) => {}
                Err(e) => {
                    const M_RW_LED: &str =
                        "federation: fleet_control_ledger check failed for intent";
                    tracing::warn!(intent_id = %intent.intent_id, error = %e, "{M_RW_LED}");
                    rewind_failed += 1;
                    continue;
                }
            }
            let stored_ns = match crate::storage::namespace_by_id(&lock.0, &intent.root_id) {
                Ok(Some(ns)) => ns,
                Ok(None) => {
                    // Root has not replicated yet: leave UNCLAIMED so a retry
                    // succeeds once the root lands (`SEC-P0-1`).
                    rewind_noop += 1;
                    continue;
                }
                Err(e) => {
                    const M_RW_NS: &str =
                        "federation: namespace lookup failed for SignedRewindIntent root";
                    tracing::warn!(intent_id = %intent.intent_id, root_id = %intent.root_id, error = %e, "{M_RW_NS}");
                    rewind_failed += 1;
                    continue;
                }
            };
            if !crate::federation::receive_auth::inbound_by_id_namespace_authorized(
                crate::federation::receive_auth::LANE_REWIND_INTENTS,
                &intent.root_id,
                by_id_needs_stored.then_some(stored_ns.as_str()),
                &attest_cfg,
                peer_header_owned.as_deref(),
                require_push_ns_scope,
            ) {
                rewind_rejected += 1;
                continue;
            }
            let depth = intent.max_depth.clamp(1, crate::storage::LINEAGE_MAX_DEPTH);
            let issued_by = format!("fleet:{}", intent.origin_node_id);
            match crate::storage::swarm_rewind(
                &lock.0,
                &intent.root_id,
                depth,
                &issued_by,
                crate::mcp::REWIND_TARGET_KIND_MEMORY,
                &[],
                false,
            ) {
                Ok(_) => {
                    match serde_json::to_string(intent)
                        .map_err(anyhow::Error::from)
                        .and_then(|json| {
                            crate::federation::rewind_intent::record_applied_control_sqlite(
                                &lock.0,
                                crate::federation::rewind_intent::CONTROL_KIND_REWIND_INTENT,
                                &intent.intent_id,
                                &intent.issued_at,
                                Some(&stored_ns),
                                &json,
                            )
                        }) {
                        Ok(_) => {
                            if let Err(e) = crate::federation::rewind_intent::record_outbound_rewind_intent_sqlite(
                                &lock.0,
                                intent,
                                Some(&stored_ns),
                            ) {
                                tracing::warn!(intent_id = %intent.intent_id, error = %e, "federation: failed to record outbound intent on sqlite");
                            }
                            rewind_applied += 1;
                        }
                        Err(e) => {
                            tracing::warn!(intent_id = %intent.intent_id, error = %e, "federation: failed to persist applied intent claim on sqlite");
                            rewind_failed += 1;
                        }
                    }
                }
                Err(e) => {
                    const M_RW_ACT: &str = "federation: SignedRewindIntent execution failed on sqlite; leaving unclaimed";
                    tracing::warn!(intent_id = %intent.intent_id, root_id = %intent.root_id, error = %e, "{M_RW_ACT}");
                    rewind_failed += 1;
                }
            }
        }

        for stop in verified_stops.iter().copied().filter(|s| {
            matches!(
                s.action,
                crate::federation::rewind_intent::FleetRecordStopAction::Engage
            )
        }) {
            actuate_stop(stop);
        }

        if body_has_only_fleet_control(&body) {
            return fleet_control_only_response(
                rewind_applied,
                rewind_rejected,
                rewind_noop,
                rewind_failed,
                stops_applied,
                stops_rejected,
                stops_noop,
                stops_failed,
            );
        }
    }

    // Wave-2 B5 — ONE record-stop CHOKEPOINT at the sqlite `/sync/push`
    // write-dispatch entry. Every receive write below (memories, links,
    // actions, lifecycle, embeddings, namespace_meta, sync_state) is
    // fenced here so a new funnel cannot slip past a per-op miss
    // (ERRORS-09). Reads stay live; this is the write fence.
    if let Some(refusal) = refuse_if_record_stopped(&lock.0) {
        return refusal;
    }

    // #2447 (CWE-284) — loop-invariant inputs to the inbound-WRITE namespace
    // scope gate. `ns_scope_needs_existing` also short-circuits the per-memory
    // existing-row probe below: when Layer 1 is not armed for this peer the
    // stored namespace cannot change the verdict, so zero-config deployments
    // pay ZERO extra reads on the federation hot path.
    let require_push_ns_scope =
        crate::federation::receive_auth::require_push_namespace_scope_enabled();
    let ns_scope_needs_existing =
        crate::federation::receive_auth::inbound_write_needs_existing_namespace(
            peer_header_owned.as_deref(),
            &attest_cfg,
        );
    // #3582: every mutation reaches authorization when scope is required,
    // including when no allowlist is configured. Probe elision is independent.
    let ns_gate_enabled = crate::federation::receive_auth::inbound_namespace_gate_enabled(
        &attest_cfg,
        require_push_ns_scope,
    );

    let apply_ctx = SyncPushApplyContext {
        app: &app,
        body: &body,
        peer_header_owned: peer_header_owned.as_deref(),
        authenticated_peer: authenticated_peer.as_deref(),
        attest_cfg: &attest_cfg,
        local_agent_id: &local_agent_id,
        require_push_ns_scope,
        ns_scope_needs_existing,
        ns_gate_enabled,
        db_path: &lock.1,
    };
    let mut counters = SyncPushCounters::default();
    // #10830 (`NHI-P1-6`) — apply signed `lineage_records[]` BEFORE `memories[]`
    // so rotated agent keys are bound before verifying `memories[]` in the same
    // push; retry any `DeferredUnregistered` records once after `memories[]`.
    let sorted_lineage = crate::identity::lineage::sort_wire_lineage_records(&body.lineage_records);
    let deferred_lineage = apply_inbound_lineage_records_sqlite(
        &lock.0,
        authenticated_peer.as_deref(),
        &sorted_lineage,
        body.dry_run,
        &mut counters,
        true,
    );
    let memory_lanes = MemoryLanes {
        memories: &body.memories,
        embeddings: &body.embeddings,
    };
    let mut halt_refusal =
        apply_inbound_memories(&lock.0, &apply_ctx, &memory_lanes, &mut counters);
    // v0.7.0 S6-M2 / #10830 (`STD2-NHI-P1-7`) — quota or SwarmGuard refusal
    // short-circuit. Rows applied BEFORE the refusal are committed; index
    // their stored shipped vectors and defer the rest before emitting 429.
    if let Some(halt) = halt_refusal.take() {
        drop(lock);
        if !counters.hnsw_updates.is_empty() {
            let mut idx_lock = app.vector_index.write().await;
            if let Some(idx) = idx_lock.as_mut() {
                // #2167 §3.3 layer 2 — explicit insert-time space gate (see the
                // success-path loop below): index only claimed == active.
                let active_space = crate::embeddings::active_embedding_space();
                for (id, vec, claimed) in counters.hnsw_updates {
                    if active_space
                        .as_deref()
                        .is_some_and(|a| a != claimed.as_str())
                    {
                        continue;
                    }
                    idx.remove(&id);
                    idx.insert(id, vec);
                }
            }
        }
        spawn_deferred_embedding_refresh(&app, counters.deferred_embed);
        return match halt {
            PushMemoryHalt::Quota(q) => {
                let reset_at = next_utc_midnight();
                (
                    StatusCode::TOO_MANY_REQUESTS,
                    [
                        ("x-quota-reset-at", reset_at.as_str()),
                        ("x-quota-limit", q.limit.as_str()),
                    ],
                    Json(json!({
                        "error": "QUOTA_EXCEEDED",
                        "limit": q.limit.as_str(),
                        "current": q.current,
                        "max": q.max,
                        "agent_id": q.agent_id,
                        "applied_before_refusal": counters.applied,
                        (crate::handlers::MERGE_BARRIER_DROPPED_FIELD): counters.merge_barrier_dropped,
                        (crate::handlers::QUOTA_REFUSED_FIELD): counters.quota_refused,
                        (crate::handlers::ATTESTATION_REJECTIONS_FIELD): rejections_in_wire_order(&counters.attestation_rejections),
                        "reset_at": reset_at,
                    })),
                )
                    .into_response()
            }
            PushMemoryHalt::SwarmGuard(snap) => (
                StatusCode::TOO_MANY_REQUESTS,
                Json(crate::swarm_guard::tripped_http_error_body(&snap)),
            )
                .into_response(),
        };
    }

    if !deferred_lineage.is_empty() {
        let _ = apply_inbound_lineage_records_sqlite(
            &lock.0,
            authenticated_peer.as_deref(),
            &deferred_lineage,
            body.dry_run,
            &mut counters,
            false,
        );
    }

    let mutation_lanes = MutationLanes {
        deletions: &body.deletions,
        archives: &body.archives,
        restores: &body.restores,
        links: &body.links,
        pendings: &body.pendings,
        pending_decisions: &body.pending_decisions,
    };
    apply_inbound_mutations(&lock.0, &apply_ctx, &mutation_lanes, &mut counters);
    let coordination_lanes = CoordinationLanes {
        signals: &body.signals,
        action_transitions: &body.action_transitions,
        checkpoints: &body.checkpoints,
        namespace_meta: &body.namespace_meta,
        namespace_meta_clears: &body.namespace_meta_clears,
    };
    apply_inbound_coordination(&lock.0, &apply_ctx, &coordination_lanes, &mut counters);
    // Receiver's current clock, returned so the sender can learn which
    // peers the receiver has seen. Phase 3 Task 3a.1 will use this to
    // short-circuit redundant pushes.
    let receiver_clock = db::sync_state_load(&lock.0, &local_agent_id)
        .unwrap_or_else(|_| crate::models::VectorClock::default());

    // Release DB lock before touching the HNSW index — the vector index
    // has its own mutex and holding both serializes unrelated writers.
    drop(lock);
    if !counters.hnsw_updates.is_empty() {
        let mut idx_lock = app.vector_index.write().await;
        if let Some(idx) = idx_lock.as_mut() {
            // #2167 §3.3 layer 2 — explicit insert-time space gate: index a
            // federated vector ONLY when its claimed space equals the active
            // space. Skip only when the active space is KNOWN and differs (a
            // foreign row stays stored + keyword-recallable, never scored); an
            // unseeded active space trusts the upstream #2168 receive gate, so
            // this never regresses indexing.
            let active_space = crate::embeddings::active_embedding_space();
            for (id, vec, claimed) in counters.hnsw_updates {
                if active_space
                    .as_deref()
                    .is_some_and(|a| a != claimed.as_str())
                {
                    continue;
                }
                idx.remove(&id);
                idx.insert(id, vec);
            }
        }
    }

    // #1566 / #1579 B1 — ack-after-commit: hand the rows that still
    // need a locally-computed vector to the detached background task.
    // The HTTP response (the sender's quorum ack) returns immediately.
    spawn_deferred_embedding_refresh(&app, counters.deferred_embed);

    (
        StatusCode::OK,
        Json(json!({
            "applied": counters.applied,
            "deleted": counters.deleted,
            "archived": counters.archived,
            "restored": counters.restored,
            "links_applied": counters.links_applied,
            "pendings_applied": counters.pendings_applied,
            "pending_decisions_applied": counters.pending_decisions_applied,
            "signals_applied": counters.signals_applied,
            "action_transitions_applied": counters.action_transitions_applied,
            "checkpoints_applied": counters.checkpoints_applied,
            "checkpoints_conflicted": counters.checkpoints_conflicted,
            "lineage_records_applied": counters.lineage_records_applied,
            "lineage_records_noop": counters.lineage_records_noop,
            "lineage_records_rejected": counters.lineage_records_rejected,
            "namespace_meta_applied": counters.namespace_meta_applied,
            "namespace_meta_cleared": counters.namespace_meta_cleared,
            // #2479 — additive; see the declaration for why this is not folded
            // into `skipped`.
            "namespace_meta_refused": counters.namespace_meta_refused,
            "noop": counters.noop,
            (crate::handlers::MERGE_BARRIER_DROPPED_FIELD): counters.merge_barrier_dropped,
            (crate::handlers::SKIPPED_FIELD): counters.skipped,
            (crate::handlers::QUOTA_REFUSED_FIELD): counters.quota_refused,
            (crate::handlers::ATTESTATION_REJECTIONS_FIELD): rejections_in_wire_order(&counters.attestation_rejections),
            (crate::models::field_names::REWIND_INTENTS_FAILED): rewind_failed,
            (crate::models::field_names::FLEET_RECORD_STOPS_FAILED): stops_failed,
            "dry_run": body.dry_run,
            "receiver_agent_id": local_agent_id,
            "receiver_clock": receiver_clock,
        })),
    )
        .into_response()
}

#[cfg(test)]
mod tests;

#[cfg(any(test, feature = "test-support"))]
pub use attestation::attest_inbound_pull_memory_with_policy;

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn attest_inbound_pull_memory_with_policy_for_test(
    mem: &mut crate::models::Memory,
    resolved_pubkeys: Option<&crate::storage::AttestationPubkeyAt>,
    require_write_sig: bool,
) -> bool {
    let attest_cfg = PeerAttestationConfig::default();
    crate::federation::inbound_attest::attest_inbound_pull_memory_with_policy(
        mem,
        "test-pull-peer",
        &attest_cfg,
        resolved_pubkeys,
        require_write_sig,
    )
}

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn maybe_quarantine_unattributed_for_test(mem: &mut crate::models::Memory, quarantine: bool) {
    attestation::maybe_quarantine_unattributed(mem, quarantine);
}
