// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Federation `/sync/since` GET endpoint (receive-side pull).
//!
//! Extracted from [`super::federation_receive`] under issue #650
//! (handler cap ≤1200 LOC). Handler body unchanged; only the module
//! surface moved. Wire compatibility preserved via
//! `pub use federation_sync_since::*` in [`super`].

#![allow(clippy::too_many_lines)]

use crate::models::field_names;
use axum::{
    Json,
    extract::{OriginalUri, Query, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
};
use serde_json::json;

use crate::db;
use crate::federation::outbound_scope_serve::{
    AuthenticatedPullPeer, SCOPE_STATUS_OUTBOUND_DENY, SignatureProof, admit_rows,
    note_pull_refused, resolve_pull_scope,
};
use crate::federation::peer_attestation::{self, PeerAttestationConfig};
use crate::models::Memory;
use crate::validate;

use super::AppState;
use super::federation_receive::{SyncSinceQuery, extract_peer_id};
use super::federation_signing_check::{GetSignatureOutcome, verify_get_signature_or_reject};

/// `scope_status` of a pull refused because the attestation map has no
/// scope row for the peer.
const SCOPE_STATUS_NO_ALLOWLIST: &str = "no_allowlist_default_deny";
#[cfg(feature = "sal")]
use super::{StorageBackend, store_err_to_response};

/// WARN text logged when `/sync/since` refuses a peer that has no scope
/// allowlist row. It must name the consequence of the trust-peer bypass and
/// must not present it as a normal remedy (#8290).
const SYNC_SINCE_NO_SCOPE_REFUSAL: &str = "sync_since: no scope allowlist for peer; refusing to return rows. \
     Enroll the peer in AI_MEMORY_FED_PEER_ATTESTATION. \
     AI_MEMORY_FED_SYNC_TRUST_PEER=1 disables the scope allowlist for this endpoint, leaving mTLS \
     as the only guarantee, and the enterprise posture check reports it as a weakening; use it \
     only for a legacy-peer migration window.";

/// #9996 / #10037 — the empty page of a refused pull. `scope_status` names
/// which gate refused it; no arm that returns this page reads the store.
fn refused_page(limit: usize, since: Option<String>, scope_status: &str) -> Response {
    (
        StatusCode::OK,
        Json(json!({
            "count": 0,
            "limit": limit,
            (field_names::UPDATED_SINCE): since,
            (field_names::EARLIEST_UPDATED_AT): serde_json::Value::Null,
            (field_names::LATEST_UPDATED_AT): serde_json::Value::Null,
            // #2441 — this arm never reads the DB, so there is no
            // examined row set to derive a cursor from. `null` is the
            // honest answer: `scope_status` says the pull was refused, so
            // a pinned cursor here is a correct refusal, not a silent stall.
            (field_names::NEXT_SINCE): serde_json::Value::Null,
            "memories": Vec::<Memory>::new(),
            (field_names::EXCLUDED_FOR_SCOPE): 0,
            (field_names::EXCLUDED_FOR_SCOPE_PRIVATE): 0,
            (field_names::SCOPE_STATUS): scope_status,
        })),
    )
        .into_response()
}

/// #9596 — `error` tag of the refusal a clock-writing pull gets when its
/// `?peer=` or `X-Agent-Id` names a principal other than the authenticated
/// peer.
const SYNC_SINCE_PEER_MISMATCH: &str = "sync_since_peer_mismatch";
/// #9596 — `note` carried by that refusal.
const SYNC_SINCE_PEER_MISMATCH_NOTE: &str = "a /sync/since pull may record only its own sync clock: \
     `peer` and `X-Agent-Id`, when present, must equal the authenticated peer id";

/// #9665 — `error` tag of the 400 a `/sync/since` request gets when its
/// `X-Agent-Id` header cannot be read as exactly one value.
const SYNC_SINCE_AGENT_ID_UNREADABLE: &str = "sync_since_agent_id_unreadable";
/// #9665 — `note` carried by that refusal.
const SYNC_SINCE_AGENT_ID_UNREADABLE_NOTE: &str = "send X-Agent-Id at most once, as visible ASCII; \
     an empty value counts as absent";
/// #9665 — `reason` of that refusal: the header was sent more than once.
const AGENT_ID_REASON_REPEATED: &str = "repeated";
/// #9665 — `reason` of that refusal: the value is not visible ASCII.
const AGENT_ID_REASON_NOT_VISIBLE_ASCII: &str = "not_visible_ascii";

/// #9665 / #9596 — the ONE reader of `X-Agent-Id` on this route, shared by
/// the clock-field check and the visibility caller ladder so the two can
/// never read different values.
///
/// - absent, or one empty value: `Ok(None)`. An empty value counts as
///   absent, exactly as `identity::resolve_http_agent_id` treats it
///   (#9656 owns the fleet-wide empty-header question).
/// - one visible-ASCII value: `Ok(Some(value))`.
/// - a repeated header, or a value that is not visible ASCII: a 400 with
///   the exact `sync_since_agent_id_unreadable` tag. Pre-fix the raw
///   `get(..).to_str().ok()` read silently dropped such a value (or kept
///   only the first copy), so the request was served as if the header
///   said something it did not.
fn read_agent_id_header(headers: &HeaderMap) -> Result<Option<&str>, axum::response::Response> {
    let mut values = headers.get_all(crate::HEADER_AGENT_ID).iter();
    let Some(first) = values.next() else {
        return Ok(None);
    };
    if values.next().is_some() {
        return Err(agent_id_unreadable(AGENT_ID_REASON_REPEATED));
    }
    let Ok(text) = first.to_str() else {
        return Err(agent_id_unreadable(AGENT_ID_REASON_NOT_VISIBLE_ASCII));
    };
    Ok((!text.is_empty()).then_some(text))
}

fn agent_id_unreadable(reason: &'static str) -> axum::response::Response {
    tracing::warn!(
        target: crate::federation::SCOPE_TRACE_TARGET,
        reason,
        "sync_since: refusing a pull whose X-Agent-Id cannot be read as one value (#9665)"
    );
    (
        StatusCode::BAD_REQUEST,
        Json(json!({
            "error": SYNC_SINCE_AGENT_ID_UNREADABLE,
            "reason": reason,
            "note": SYNC_SINCE_AGENT_ID_UNREADABLE_NOTE,
        })),
    )
        .into_response()
}

/// #9596 — the peer a `/sync/since` request is authenticated as for clock
/// recording. Built only by [`authenticated_pull_peer`], so holding one proves
/// the id came from a verified signature or a cert binding, never from a bare
/// request field.
#[derive(Debug, Clone, PartialEq, Eq)]
struct ClockAuthenticatedPeer(String);

impl ClockAuthenticatedPeer {
    fn as_str(&self) -> &str {
        &self.0
    }
}

/// #9596 — resolve the authenticated peer of a pull, or `None`.
///
/// The asserted `X-Peer-Id` is authenticated when the GET signature gate
/// verified `X-Memory-Sig` against that peer's enrolled key, or when the
/// mTLS client certificate is bound to exactly that id. Every other request
/// (signature not required, unenrolled-peer rollout arm, no header, a cert
/// bound to a different id or to none) has no authenticated peer, and the
/// handler then records no durable clock row for it.
fn authenticated_pull_peer(
    cert_peer: Option<&crate::tls::ClientCertPeerId>,
    sig_outcome: GetSignatureOutcome,
    peer_header: Option<&str>,
) -> Option<ClockAuthenticatedPeer> {
    let asserted = peer_header?;
    let cert_bound = cert_peer
        .and_then(|c| c.0.as_deref())
        .is_some_and(|bound| bound == asserted);
    (sig_outcome == GetSignatureOutcome::Verified || cert_bound)
        .then(|| ClockAuthenticatedPeer(asserted.to_string()))
}

/// #9596 — the refusal for an authenticated pull whose clock fields name
/// another principal, or `None` when the request may proceed. A pull with
/// no `?peer=` asks for no clock and is never refused here.
fn clock_field_mismatch(
    authn: Option<&ClockAuthenticatedPeer>,
    peer_param: Option<&str>,
    agent_header: Option<&str>,
) -> Option<axum::response::Response> {
    let authn = authn?;
    peer_param?;
    let named_other = |field: Option<&str>| field.is_some_and(|v| v != authn.as_str());
    if !named_other(peer_param) && !named_other(agent_header) {
        return None;
    }
    tracing::warn!(
        target: crate::federation::SCOPE_TRACE_TARGET,
        authenticated_peer = authn.as_str(),
        "sync_since: refusing a pull whose clock fields name another principal (#9596)"
    );
    Some(
        (
            StatusCode::FORBIDDEN,
            Json(json!({
                "error": SYNC_SINCE_PEER_MISMATCH,
                "authenticated_peer": authn.as_str(),
                "note": SYNC_SINCE_PEER_MISMATCH_NOTE,
            })),
        )
            .into_response(),
    )
}

/// v1.1.0 `CV-B5` (#10765): collect the set of memory IDs in `rows` denied by
/// the shared `E1` sovereign export gate, reading persisted `memories.sovereign_class`
/// in ONE batched query from the active backend (SQLite or PostgreSQL).
async fn denied_sync_since_e1_ids_async(
    app: &AppState,
    rows: &[Memory],
    pulling_peer_id: &str,
) -> std::collections::HashSet<String> {
    if rows.is_empty() {
        return std::collections::HashSet::new();
    }
    let fallback_origin = app
        .federation
        .as_ref()
        .as_ref()
        .map_or("local", |f| f.sender_agent_id.as_str());
    let env_active = crate::federation::sovereign_gate_e1::sovereign_e1_env_configured();
    let ids: Vec<String> = rows.iter().map(|m| m.id.clone()).collect();
    #[cfg(feature = "sal-postgres")]
    let classes: std::collections::HashMap<
        String,
        (
            ai_memory_core::models::sovereign_class::ClassificationLevel,
            bool,
        ),
    > = if matches!(app.storage_backend, StorageBackend::Postgres)
        && let Some(pg) = app
            .store
            .as_any()
            .downcast_ref::<crate::store::postgres::PostgresStore>()
    {
        pg.memory_sovereign_classifications_batch(&ids)
            .await
            .unwrap_or_default()
    } else {
        crate::handlers::transport::db_op(app.db.clone(), move |lock| {
            ai_memory_store_sqlite::storage::cv_b2_b5_b6::memory_sovereign_classifications_batch(
                &lock.0, &ids,
            )
            .unwrap_or_default()
        })
        .await
        .unwrap_or_default()
    };
    #[cfg(not(feature = "sal-postgres"))]
    let classes = crate::handlers::transport::db_op(app.db.clone(), move |lock| {
        ai_memory_store_sqlite::storage::cv_b2_b5_b6::memory_sovereign_classifications_batch(
            &lock.0, &ids,
        )
        .unwrap_or_default()
    })
    .await
    .unwrap_or_default();
    if !env_active
        && !rows
            .iter()
            .any(crate::federation::sovereign_gate_e1::has_explicit_sovereign_classification)
        && classes.values().all(|(_, explicit)| !*explicit)
    {
        return std::collections::HashSet::new();
    }
    rows.iter()
        .filter(|mem| {
            let (db_class, persisted_explicit) = classes.get(&mem.id).copied().unwrap_or((
                ai_memory_core::models::sovereign_class::ClassificationLevel::Restricted,
                false,
            ));
            !crate::federation::sovereign_gate_e1::sync_since_row_e1_allowed(
                mem,
                pulling_peer_id,
                fallback_origin,
                db_class,
                persisted_explicit,
            )
        })
        .map(|m| m.id.clone())
        .collect()
}

/// Synchronous SQLite batch evaluator returning the set of memory IDs in `rows`
/// denied by [`sync_since_row_e1_allowed`] in ONE batched `IN (...)` lookup
/// when the caller already holds the SQLite connection lock.
fn denied_sync_since_e1_ids_sqlite(
    conn: &rusqlite::Connection,
    app: &AppState,
    rows: &[Memory],
    pulling_peer_id: &str,
) -> std::collections::HashSet<String> {
    if rows.is_empty() {
        return std::collections::HashSet::new();
    }
    let fallback_origin = app
        .federation
        .as_ref()
        .as_ref()
        .map_or("local", |f| f.sender_agent_id.as_str());
    let env_active = crate::federation::sovereign_gate_e1::sovereign_e1_env_configured();
    let ids: Vec<String> = rows.iter().map(|m| m.id.clone()).collect();
    let classes =
        ai_memory_store_sqlite::storage::cv_b2_b5_b6::memory_sovereign_classifications_batch(
            conn, &ids,
        )
        .unwrap_or_default();
    if !env_active
        && !rows
            .iter()
            .any(crate::federation::sovereign_gate_e1::has_explicit_sovereign_classification)
        && classes.values().all(|(_, explicit)| !*explicit)
    {
        return std::collections::HashSet::new();
    }
    rows.iter()
        .filter(|mem| {
            let (db_class, persisted_explicit) = classes.get(&mem.id).copied().unwrap_or((
                ai_memory_core::models::sovereign_class::ClassificationLevel::Restricted,
                false,
            ));
            !crate::federation::sovereign_gate_e1::sync_since_row_e1_allowed(
                mem,
                pulling_peer_id,
                fallback_origin,
                db_class,
                persisted_explicit,
            )
        })
        .map(|m| m.id.clone())
        .collect()
}

/// The `scope_status` value of a `/sync/since` response: `legacy_bypass`
/// when the trust-peer bypass served the rows, else `scoped`.
fn scope_status(allow_all_legacy: bool) -> &'static str {
    if allow_all_legacy {
        "legacy_bypass"
    } else {
        "scoped"
    }
}
/// #2441 — compute the honest PULL CURSOR for one `/sync/since` page.
///
/// `examined` is the row set the SQL `LIMIT` returned, **before** the
/// per-peer namespace allowlist and the `scope=private` visibility
/// filter run in memory. Both backends order it `updated_at ASC`
/// (`db::memories_updated_since` / `MemoryStore::list_memories_updated_since`,
/// both `#1476`-sargable with a strict `updated_at > since` predicate),
/// so the last element carries the largest timestamp examined.
///
/// Why the cursor must come from EXAMINED rows: the `LIMIT` is applied
/// in SQL and the two filters run after it, so a window composed
/// entirely of out-of-scope rows projects `count: 0`. A puller that
/// derives its next `since` from the PROJECTED rows therefore never
/// advances, re-requests the identical window forever, and never
/// converges — a permanent, silent, unbounded replica divergence that
/// answers HTTP 200 and reads as "in sync".
///
/// Tie-group safety (the reason this is not simply `examined.last()`):
/// the cursor predicate is strict `>`, so advancing to a timestamp that
/// several rows share SKIPS every sharer that fell beyond the `LIMIT`.
/// When the page came back FULL (`raw_count >= limit`) it may have been
/// cut mid-tie-group, so the trailing tie group is dropped and the
/// cursor lands on the largest strictly-smaller timestamp examined;
/// those rows are simply re-examined on the next pull (idempotent — the
/// receiver applies `insert_if_newer`). A short page cannot have been
/// cut, so it advances to the last row. A FULL page whose rows ALL share
/// one timestamp yields `None`: refusing to advance stalls (loudly, at
/// the call site), whereas advancing would silently drop rows — DEGRADE,
/// never lose data.
///
/// #2718 / CB-14 / F7 — truncation is tested against `raw_count`, the
/// number of rows the SQL `LIMIT` returned BEFORE the mapper dropped any
/// undecryptable row (#2383), NOT the post-drop `examined.len()`. Both
/// backends drop undecryptable rows, so a full page containing even one
/// such row has `examined.len() < raw_count == limit`; keying truncation
/// off `examined.len()` made that full page look short and advanced the
/// watermark over a straddling tie group, silently dropping the boundary
/// timestamp's other members that fell beyond the `LIMIT`. The walk-back
/// still operates over `examined` (the delivered rows): every row with a
/// timestamp strictly below `examined.last()` is fully contained in the
/// page (they precede the boundary row in `updated_at ASC` order), so
/// landing on the newest such timestamp is safe regardless of drops.
///
/// Residual, documented rather than hidden: the postgres SAL adapter
/// additionally clamps its own `LIMIT` internally, so an operator who
/// raises `AI_MEMORY_MAX_PAGE_SIZE` above that clamp can make a
/// genuinely-cut page look short here and re-open the tie hazard on
/// that backend. That is the pre-#2441 behaviour of every puller, so it
/// is not a regression; the guard simply does not extend to it.
fn next_since_watermark(examined: &[Memory], raw_count: usize, limit: usize) -> Option<String> {
    let last = examined.last()?;
    if raw_count < limit {
        // Page was not truncated: the SQL `LIMIT` returned fewer rows than
        // `limit`, so no row beyond the page can share `last`.
        return Some(last.updated_at.clone());
    }
    // Page may have been cut mid-tie-group. Walk back to the newest
    // strictly-older timestamp; `None` when the whole page is one group.
    examined
        .iter()
        .rev()
        .find(|m| m.updated_at != last.updated_at)
        .map(|m| m.updated_at.clone())
}

/// #2441 — the ONE case [`next_since_watermark`] cannot advance without
/// risking row loss: a FULL page whose every row shares one
/// `updated_at`. The puller will re-request the identical window, so the
/// stall is real and must be loud rather than silent — raise
/// `?limit=` (or `AI_MEMORY_MAX_PAGE_SIZE`) past the size of that
/// timestamp's tie group and the pull converges on the next cycle.
fn warn_if_cursor_pinned(next_since: Option<&str>, raw_count: usize, limit: usize) {
    // #2718 / F7 — "full page" is measured by `raw_count` (pre-drop SQL
    // rows), matching `next_since_watermark`, so a full page held by a
    // single-timestamp tie group still WARNs even when undecryptable rows
    // shrank the delivered set below `limit`.
    if next_since.is_none() && raw_count > 0 && raw_count >= limit {
        tracing::warn!(
            target: crate::federation::SCOPE_TRACE_TARGET,
            examined = raw_count,
            limit,
            "sync_since: every row in a FULL page shares one updated_at; the pull \
             cursor cannot advance without skipping rows, so it is held. The peer \
             will re-request this window until `limit` exceeds that tie group."
        );
    }
}

/// v1.0.0 #9082 — parse the raw `after_seq` query value. Absent means the
/// legacy `since` path; a present value must be a decimal `i64 >= 0`, and
/// anything else (empty, negative, non-numeric, overflowing) is refused with
/// an exact 400 so a malformed cursor never silently walks from 0.
fn parse_after_seq(raw: Option<&str>) -> Result<Option<i64>, axum::response::Response> {
    let Some(raw) = raw else {
        return Ok(None);
    };
    match raw.parse::<i64>() {
        Ok(v) if v >= 0 => Ok(Some(v)),
        _ => Err((
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": SYNC_SINCE_BAD_AFTER_SEQ })),
        )
            .into_response()),
    }
}

/// The exact 400 text for a malformed `after_seq` (#9082).
pub const SYNC_SINCE_BAD_AFTER_SEQ: &str =
    "invalid `after_seq` parameter — expected a decimal integer >= 0";

/// v1.0.0 #9082 — read one page of the sequence walk from whichever backend
/// serves this node. The `next_seq` it carries is computed from the rows the
/// SQL `LIMIT` EXAMINED, before the namespace and visibility filters run.
async fn read_seq_page(
    app: &AppState,
    after_seq: i64,
    limit: usize,
) -> Result<crate::storage::sync_seq::SeqPage, axum::response::Response> {
    #[cfg(feature = "sal")]
    if matches!(app.storage_backend, StorageBackend::Postgres) {
        return app
            .store
            .list_memories_after_seq(after_seq, limit)
            .await
            .map_err(store_err_to_response);
    }
    let lock = app.db.lock().await;
    crate::storage::sync_seq::memories_after_seq(&lock.0, after_seq, limit).map_err(|e| {
        tracing::error!("sync_since: seq walk: {e}");
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({"error": crate::errors::msg::INTERNAL_SERVER_ERROR})),
        )
            .into_response()
    })
}

/// `#10830` (`NHI-P1-6`) — load signed `agent_lineage` records created at or
/// after `since` (capped by `limit`) for `/sync/since` pull replication.
async fn load_lineage_records_since(
    app: &AppState,
    since: Option<&str>,
    limit: usize,
) -> Vec<crate::identity::lineage::WireLineageRecord> {
    #[cfg(feature = "sal")]
    if matches!(app.storage_backend, StorageBackend::Postgres) {
        return match app.store.list_lineage_records_since(since, limit).await {
            Ok(v) => v,
            Err(e) => {
                tracing::warn!(error = %e, "sync_since (postgres): list_lineage_records_since failed");
                Vec::new()
            }
        };
    }
    let lock = app.db.lock().await;
    match db::read_lineage_since(&lock.0, since, limit) {
        Ok(v) => v,
        Err(e) => {
            tracing::warn!(error = %e, "sync_since (sqlite): read_lineage_since failed");
            Vec::new()
        }
    }
}

/// `#10830` (`SEC-P0-1`) — load durable recent `rewind_intents` scoped to the
/// authenticated peer's `ServeScope` + inbound `allowed` namespace predicate,
/// plus durable recent `fleet_record_stops`.
async fn load_scoped_fleet_control(
    app: &AppState,
    since: Option<&str>,
    serve_scope: &crate::federation::outbound_scope_serve::ServeScope,
    allow_all_legacy: bool,
    allowed: &(impl Fn(&str) -> bool + ?Sized),
) -> (
    Vec<crate::federation::rewind_intent::SignedRewindIntent>,
    Vec<crate::federation::rewind_intent::SignedFleetRecordStop>,
) {
    let (raw_intents, stops) = {
        #[cfg(feature = "sal")]
        if matches!(app.storage_backend, StorageBackend::Postgres) {
            let intents = crate::federation::rewind_intent::recent_rewind_intents_store(
                app.store.as_ref(),
                since,
            )
            .await;
            let stops = crate::federation::rewind_intent::recent_fleet_record_stops_store(
                app.store.as_ref(),
                since,
            )
            .await;
            (intents, stops)
        } else {
            let lock = app.db.lock().await;
            let intents =
                crate::federation::rewind_intent::recent_rewind_intents_sqlite(&lock.0, since);
            let stops =
                crate::federation::rewind_intent::recent_fleet_record_stops_sqlite(&lock.0, since);
            (intents, stops)
        }
        #[cfg(not(feature = "sal"))]
        {
            let lock = app.db.lock().await;
            let intents =
                crate::federation::rewind_intent::recent_rewind_intents_sqlite(&lock.0, since);
            let stops =
                crate::federation::rewind_intent::recent_fleet_record_stops_sqlite(&lock.0, since);
            (intents, stops)
        }
    };
    let scoped_intents = raw_intents
        .into_iter()
        .filter(|(_, root_ns)| match root_ns.as_deref() {
            Some(ns) => serve_scope.scope().allows(ns) && allowed(ns),
            None => serve_scope.scope().is_all() && allow_all_legacy,
        })
        .map(|(intent, _)| intent)
        .collect();
    (scoped_intents, stops)
}

pub async fn sync_since(
    State(app): State<AppState>,
    headers: HeaderMap,
    cert_peer: Option<axum::Extension<crate::tls::ClientCertPeerId>>,
    cert_agent: Option<axum::Extension<crate::mtls_agent_binding::ClientCertAgentBinding>>,
    OriginalUri(original_uri): OriginalUri,
    Query(q): Query<SyncSinceQuery>,
) -> impl IntoResponse {
    let state = app.db.clone();

    // v0.7.0 #1031 (Agent-5 #2) — gate `/sync/since` behind the same
    // per-message Ed25519 signature posture `/sync/push` enforces.
    // Pre-#1031 the handler accepted X-Peer-Id verbatim with NO sig
    // check, so an attacker spoofing the header bypassed the visibility
    // gate (`is_visible_to_caller`) and projected every
    // `federation_share=true` row plus every `scope=private` row owned
    // by the spoofed peer. Sign canonical bytes that bind to the
    // request shape (method + path + query) so byte-equal replays
    // cannot be re-used under a different peer-id.
    let peer_header_for_sig = extract_peer_id(&headers).map(str::to_string);
    // #2045 L6 — mTLS client cert ↔ asserted `X-Peer-Id` cross-check
    // (same compensating control as `/sync/push`; see
    // `federation_receive::enforce_cert_peer_binding`).
    if let Some(rejection) = super::federation_receive::enforce_cert_peer_binding(
        cert_peer.as_ref().map(|e| &e.0),
        peer_header_for_sig.as_deref(),
    ) {
        return rejection;
    }
    let sig_outcome = match verify_get_signature_or_reject(
        "GET",
        original_uri.path(),
        original_uri.query().unwrap_or(""),
        &headers,
        peer_header_for_sig.as_deref(),
        &super::federation_signing_check::NonceAuthority::for_app(&app),
    )
    .await
    {
        Ok(outcome) => outcome,
        Err(rejection) => return rejection,
    };
    let signature_verified = sig_outcome == GetSignatureOutcome::Verified;
    // #9596 — the durable sync clock this pull may record is keyed on the
    // AUTHENTICATED peer only. A clock-writing request whose `?peer=` or
    // `X-Agent-Id` names anyone else is refused here, before either backend
    // runs, never silently re-keyed. #9665 — the header is read once, fail
    // closed, by `read_agent_id_header`.
    let header_agent_id = match read_agent_id_header(&headers) {
        Ok(value) => value,
        Err(refusal) => return refusal,
    };
    // #9616 — validate any present `X-Agent-Id` header through the single
    // caller reader BEFORE outbound-scope early return so a malformed header
    // always returns the named 400.
    if let Err(refusal) = crate::handlers::caller_identity::http_caller(&headers) {
        return refusal;
    }
    let authn_peer = authenticated_pull_peer(
        cert_peer.as_ref().map(|e| &e.0),
        sig_outcome,
        peer_header_for_sig.as_deref(),
    );
    if let Some(refusal) =
        clock_field_mismatch(authn_peer.as_ref(), q.peer.as_deref(), header_agent_id)
    {
        return refusal;
    }
    // Validate `since` parses as RFC 3339 BEFORE hitting the DB so a
    // garbage timestamp returns a clear 400 instead of a 200 with the
    // entire database (red-team #247).
    if let Some(ref s) = q.since
        && !s.is_empty()
        && chrono::DateTime::parse_from_rfc3339(s).is_err()
    {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({
                "error": "invalid `since` parameter — expected RFC 3339 timestamp"
            })),
        )
            .into_response();
    }
    // #9082 — the sequence cursor is validated with the same up-front 400
    // discipline as `since`.
    let after_seq = match parse_after_seq(q.after_seq.as_deref()) {
        Ok(v) => v,
        Err(rejection) => return rejection,
    };
    // #1932 (CWE-770) — clamp the outbound page to the SAME
    // `app.max_page_size` (default 1000) the inbound `/sync/push` path
    // enforces, instead of a hard-coded 10_000. Pre-fix a hostile peer
    // could request `?limit=10000` and drive up to ~640 MB of transient
    // Vec+JSON allocation (10k rows × 64 KiB `content`) before the
    // response CompressionLayer runs — an asymmetric, peer-triggered
    // memory-amplification vector. The pull page now matches the push cap.
    // #8743 — the default is the one constant both pull loops use to tell a
    // full page (more rows may share its newest timestamp) from a short one.
    let limit = q
        .limit
        .unwrap_or(crate::federation::pull_cursor::SYNC_SINCE_DEFAULT_LIMIT)
        .min(app.max_page_size);
    // #9996 / #10037 — the outbound namespace scope of the AUTHENTICATED
    // peer bounds every row this pull hands out, exactly as it bounds the
    // push lanes. The peer is the id bound to the mTLS client certificate,
    // else an `X-Peer-Id` whose signature verified; a bare header selects
    // nothing. An unauthenticated pull, an id no entry names and an unset
    // or malformed config all resolve to Deny, which returns before the
    // attestation check and before any store read. The trust-peer bypass
    // below can widen the attestation test only, never this scope.
    let auth_peer = cert_peer
        .as_ref()
        .and_then(|e| AuthenticatedPullPeer::tls_bound(&e.0))
        .or_else(|| {
            if signature_verified {
                peer_header_for_sig.as_deref().and_then(|h| {
                    AuthenticatedPullPeer::signature_verified(
                        h,
                        SignatureProof::mint_after_signature_check(),
                    )
                })
            } else {
                None
            }
        });
    let serve_scope = resolve_pull_scope(auth_peer.as_ref());
    if serve_scope.is_deny() {
        note_pull_refused(&serve_scope);
        return refused_page(limit, q.since, SCOPE_STATUS_OUTBOUND_DENY);
    }

    // v0.7.0 #239 — per-peer namespace allowlist. Read the
    // `x-peer-id` header + the operator-configured attestation map
    // BEFORE the DB hit so the projection size cap (`limit`) is
    // applied against the post-filter row set. Default-deny on
    // missing peer-id / missing scope row unless the operator opts
    // in via `AI_MEMORY_FED_SYNC_TRUST_PEER=1` (legacy compat).
    let peer_header = extract_peer_id(&headers).map(str::to_string);
    let attest_cfg = PeerAttestationConfig::from_env();
    let trust_bypass = peer_attestation::sync_trust_peer_bypass();

    // v0.7.0 #948 — federation-pull visibility gate. Pre-#948 the
    // namespace allowlist was the ONLY filter, which meant rows in an
    // allowlisted namespace with `metadata.scope == "private"` and a
    // `metadata.agent_id` belonging to an agent that has NOT consented
    // to share with this peer were still projected. The fix resolves
    // a federation "caller" identity from the peer-attestation
    // headers and post-filters every projected row through the
    // canonical `crate::visibility::is_visible_to_caller` helper
    // (landed in commit 4d30dd638 / #951).
    //
    // Caller resolution ladder (federation contract):
    //   1. `X-Peer-Id` (the syncing peer's wire-attested identity —
    //      the same value that already drives `scope_for(...)` above).
    //   2. `X-Agent-Id` (the daemon principal of the syncing process).
    //      This read-side ladder is unchanged by #9596; the durable clock
    //      write below is keyed on the authenticated peer, never on it.
    //   3. Empty string ("") — opaque/unknown caller; the visibility
    //      helper denies every scope=private row to a blank caller,
    //      including owner-less and target-less rows (#9356: a blank
    //      caller is no principal and never matches), which is the
    //      correct default-deny posture.
    //   0. #8357 — when the mTLS client certificate is bound to an agent
    //      by `AI_MEMORY_MTLS_AGENT_BINDING_MAP`, THAT agent is the caller
    //      (a certificate cannot pull as an id it is not bound to).
    //   #9616 — the `X-Agent-Id` header through the one reader: a
    //      non-UTF-8 or repeated header is the named 400, never read as
    //      absent or as its first value.
    let header_agent_id = match crate::handlers::caller_identity::header_agent_id(&headers) {
        Ok(header) => header,
        Err(refusal) => return refusal.into_response(),
    };
    // #9616 — validate any present `X-Agent-Id` header through the single
    // caller reader so a malformed header returns the named 400.
    if let Err(refusal) = crate::handlers::caller_identity::http_caller(&headers) {
        return refusal;
    }
    let federation_caller: String = cert_agent
        .as_ref()
        .and_then(|e| e.0.effective_agent_id())
        .or_else(|| peer_header.as_deref().filter(|s| !s.is_empty()))
        .or_else(|| header_agent_id.filter(|s| !s.is_empty()))
        .unwrap_or("")
        .to_string();

    // #8261 — private-row visibility (`is_readable_on_query`) is non-bypassable
    // on EVERY federation projection path. Neither `metadata.federation_share`
    // nor `AI_MEMORY_FED_SYNC_TRUST_PEER=1` may ever project a `scope=private`
    // row (explicit, absent-scope default, or unrecognised scope token) to a
    // non-owner / non-inbox-target peer.
    fn federation_projectable(mem: &Memory, federation_caller: &str) -> bool {
        crate::visibility::is_readable_on_query(
            mem,
            Some(federation_caller),
            Some(mem.namespace.as_str()),
        )
    }

    // Pre-resolved scope row: `Some(&PeerScope)` means filter by its
    // namespace allowlist; genuine zero-config (`!has_allowlist()`) + bypass
    // means "legacy namespace allowlist bypass" (still subject to private-row
    // visibility below); configured allowlist without a row for this peer or
    // no bypass means "default-deny → empty page".
    let scope = peer_header.as_deref().and_then(|p| attest_cfg.scope_for(p));
    let allow_all_legacy = scope.is_none() && !attest_cfg.has_allowlist() && trust_bypass;

    let visibility_ok = |mem: &Memory| -> bool {
        // #8261 — `is_readable_on_query` is non-bypassable even under
        // `allow_all_legacy` (`AI_MEMORY_FED_SYNC_TRUST_PEER=1`). Legacy
        // namespace bypass widens only the namespace allowlist for an
        // unconfigured peer, never private-row visibility.
        federation_projectable(mem, &federation_caller)
    };
    if scope.is_none() && !allow_all_legacy {
        // Default-deny: short-circuit to an empty envelope with WARN
        // so an unauthorised peer cannot exfiltrate the DB. The
        // `excluded_for_scope` field is honest about the partial view.
        tracing::warn!(
            target: crate::federation::SCOPE_TRACE_TARGET,
            peer = %peer_header.as_deref().unwrap_or(""),
            "{SYNC_SINCE_NO_SCOPE_REFUSAL}"
        );
        return refused_page(limit, q.since, SCOPE_STATUS_NO_ALLOWLIST);
    }

    // Helper closure: namespace test for the resolved scope.
    let allowed = |ns: &str| -> bool {
        if allow_all_legacy {
            return true;
        }
        match scope {
            Some(s) => s
                .allowed_namespaces
                .iter()
                .any(|p| crate::federation::peer_attestation::namespace_allowed_test_glob(p, ns)),
            None => false,
        }
    };

    // v1.0.0 #9082 — the sequence walk. With `after_seq` present the server
    // filters by the serving-assigned `sync_seq` ONLY (never by the row's own
    // `updated_at`), so a row that reached this node below a puller's
    // timestamp cursor is still served. `next_seq` comes from the rows the
    // SQL `LIMIT` examined, before the two filters below; an empty page
    // echoes the effective `after_seq`, never the counter head.
    // decision (#9176 F8): no `sync_state_observe` on this path over
    // recording a watermark because the seq walk has no timestamp watermark
    // to record (`next_since` is null) and the puller owns its cursor
    // (`sync_pull_seq`); `receiver_clock` keeps reflecting the since path and
    // /sync/push only. Pinned by
    // `seq_pull_records_no_serving_sync_state_9176`.
    if let Some(after_seq) = after_seq {
        // #9176 S4 / F3: the clamp is scoped to the seq walk, so `limit=0`
        // makes the same progress on both backends there (a page of one
        // row) while the since path keeps `limit=0` -> 0 rows.
        let limit = crate::storage::sync_seq::clamp_seq_limit(limit);
        let page = match read_seq_page(&app, after_seq, limit).await {
            Ok(p) => p,
            Err(rejection) => return rejection,
        };
        // #9176 S5: a row this node cannot decrypt is passed (`next_seq`
        // moves past it) and recorded here with its seq, id and reason, the
        // same refused-and-passed shape the puller ledger uses. Stopping
        // `next_seq` before it would stall every puller behind one row.
        for (seq, id) in &page.undecryptable {
            tracing::warn!(
                target: crate::federation::peer::FED_LOG_TARGET,
                sync_seq = *seq,
                memory_id = %id,
                reason = crate::storage::sync_seq::SEQ_ROW_UNDECRYPTABLE,
                "/sync/since seq walk passed a row it cannot decrypt; a later \
                 write re-offers it (#9176)"
            );
        }
        let total = page.memories.len();
        let ns_filtered: Vec<Memory> = page
            .memories
            .into_iter()
            .filter(|m| allowed(&m.namespace))
            .collect();
        let after_ns = ns_filtered.len();
        let excluded = total.saturating_sub(after_ns);
        let mut filtered: Vec<Memory> = ns_filtered.into_iter().filter(visibility_ok).collect();
        let excluded_for_scope_private = after_ns.saturating_sub(filtered.len());
        let pulling_peer = peer_header.as_deref().unwrap_or(&federation_caller);
        let e1_denied = denied_sync_since_e1_ids_async(&app, &filtered, pulling_peer).await;
        if !e1_denied.is_empty() {
            filtered.retain(|m| !e1_denied.contains(&m.id));
        }
        let earliest_updated_at = filtered.first().map(|m| m.updated_at.clone());
        let latest_updated_at = filtered.last().map(|m| m.updated_at.clone());
        let (scoped_intents, fleet_stops) = load_scoped_fleet_control(
            &app,
            q.since.as_deref(),
            &serve_scope,
            allow_all_legacy,
            &allowed,
        )
        .await;
        let lineage_records = if serve_scope.scope().allows(crate::models::AGENTS_NAMESPACE)
            && allowed(crate::models::AGENTS_NAMESPACE)
        {
            load_lineage_records_since(&app, q.since.as_deref(), limit).await
        } else {
            Vec::new()
        };
        return (
            StatusCode::OK,
            Json(json!({
                "count": filtered.len(),
                "limit": limit,
                (field_names::UPDATED_SINCE): q.since,
                (field_names::EARLIEST_UPDATED_AT): earliest_updated_at,
                (field_names::LATEST_UPDATED_AT): latest_updated_at,
                (field_names::NEXT_SINCE): serde_json::Value::Null,
                (crate::federation::pull_seq::AFTER_SEQ): page.effective_after,
                (crate::federation::pull_seq::NEXT_SEQ): page.next_seq,
                (crate::federation::pull_seq::SEQ_EPOCH): page.head.epoch,
                "memories": filtered,
                (crate::federation::receive_auth::LANE_REWIND_INTENTS): scoped_intents,
                (crate::federation::receive_auth::LANE_FLEET_RECORD_STOPS): fleet_stops,
                (crate::federation::receive_auth::LANE_LINEAGE_RECORDS): lineage_records,
                (field_names::EXCLUDED_FOR_SCOPE): excluded,
                (field_names::EXCLUDED_FOR_SCOPE_PRIVATE): excluded_for_scope_private,
                (field_names::SCOPE_STATUS): scope_status(allow_all_legacy),
            })),
        )
            .into_response();
    }

    // v0.7.0 Wave-3 Continuation 2 — dispatch through the SAL trait
    // when postgres-backed. Heterogeneous federation (sqlite ↔ postgres)
    // rides on this single code path so the wire shape is byte-blind
    // to the underlying store.
    #[cfg(feature = "sal")]
    if matches!(app.storage_backend, StorageBackend::Postgres) {
        // #9176 S4 / F3: `limit=0` serves 0 rows on every backend. The
        // sqlite path below sends `LIMIT 0` to the database; the SAL adapters
        // floor their limit at 1, so the postgres path would serve one row.
        let (mems, raw_count) = if limit == 0 {
            (Vec::new(), 0)
        } else {
            match app
                .store
                .list_memories_updated_since_counted(q.since.as_deref(), limit)
                .await
            {
                Ok(v) => v,
                Err(e) => return store_err_to_response(e),
            }
        };
        let total = mems.len();
        // #2441 — derive the pull cursor from rows EXAMINED, before the
        // two in-memory filters below shrink the page (possibly to zero).
        // #2718 / F7 — truncation is measured by the RAW pre-drop count,
        // not `total` (post-drop), so an undecryptable row cannot advance
        // the watermark over a straddling tie group.
        let next_since = next_since_watermark(&mems, raw_count, limit);
        warn_if_cursor_pinned(next_since.as_deref(), raw_count, limit);
        // #9996 / #10037 — the one admission funnel: outbound scope AND
        // attestation allowlist, each row left out counted per peer.
        let mut filtered = admit_rows(mems, &serve_scope, allowed);
        let after_ns = filtered.len();
        let excluded = total.saturating_sub(after_ns);
        // #948 visibility post-filter (see `federation_caller`
        // resolution above): drop any scope=private row whose owner /
        // inbox-target does NOT match the federation caller. The
        // canonical helper centralises the predicate so future scope
        // semantics change once and land everywhere.
        filtered.retain(visibility_ok);
        let excluded_for_scope_private = after_ns.saturating_sub(filtered.len());
        let pulling_peer = peer_header.as_deref().unwrap_or(&federation_caller);
        let e1_denied =
            denied_sync_since_e1_ids_async(&app, filtered.as_slice(), pulling_peer).await;
        if !e1_denied.is_empty() {
            filtered.retain(|m| !e1_denied.contains(&m.id));
        }
        let earliest_updated_at = filtered.first().map(|m| m.updated_at.clone());
        let latest_updated_at = filtered.last().map(|m| m.updated_at.clone());
        let (scoped_intents, fleet_stops) = load_scoped_fleet_control(
            &app,
            q.since.as_deref(),
            &serve_scope,
            allow_all_legacy,
            &allowed,
        )
        .await;
        let lineage_records = if serve_scope.scope().allows(crate::models::AGENTS_NAMESPACE)
            && allowed(crate::models::AGENTS_NAMESPACE)
        {
            load_lineage_records_since(&app, q.since.as_deref(), limit).await
        } else {
            Vec::new()
        };
        return (
            StatusCode::OK,
            Json(json!({
                "count": filtered.len(),
                "limit": limit,
                (field_names::UPDATED_SINCE): q.since,
                (field_names::EARLIEST_UPDATED_AT): earliest_updated_at,
                (field_names::LATEST_UPDATED_AT): latest_updated_at,
                (field_names::NEXT_SINCE): next_since,
                "memories": filtered,
                (crate::federation::receive_auth::LANE_REWIND_INTENTS): scoped_intents,
                (crate::federation::receive_auth::LANE_FLEET_RECORD_STOPS): fleet_stops,
                (crate::federation::receive_auth::LANE_LINEAGE_RECORDS): lineage_records,
                (field_names::EXCLUDED_FOR_SCOPE): excluded,
                (field_names::EXCLUDED_FOR_SCOPE_PRIVATE): excluded_for_scope_private,
                (field_names::SCOPE_STATUS): scope_status(allow_all_legacy),
            })),
        )
            .into_response();
    }

    let lock = state.lock().await;
    // #2718 / F7 — counted read: `raw_count` is the pre-drop SQL row count
    // used for the tie-group truncation guard below.
    let (mems, raw_count) =
        match db::memories_updated_since_counted(&lock.0, q.since.as_deref(), limit) {
            Ok(v) => v,
            Err(e) => {
                tracing::error!("sync_since: {e}");
                return (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(json!({"error": crate::errors::msg::INTERNAL_SERVER_ERROR})),
                )
                    .into_response();
            }
        };

    // v0.7.0 #239 — apply per-peer namespace scope filter. Rows
    // outside the operator-configured allowlist are EXCLUDED from
    // the response (callers see a partial view + an honest
    // `excluded_for_scope` count).
    let total = mems.len();
    // #2441 — derive the pull cursor from rows EXAMINED, before the two
    // in-memory filters below shrink the page (possibly to zero). This
    // value is ALSO what the server records as the peer's observed
    // watermark below, so a fully-filtered window advances both sides.
    // #2718 / F7 — truncation is measured by the RAW pre-drop count, not
    // `total` (post-drop), so an undecryptable row cannot advance the
    // watermark over a straddling tie group.
    let next_since = next_since_watermark(&mems, raw_count, limit);
    warn_if_cursor_pinned(next_since.as_deref(), raw_count, limit);
    // #9996 / #10037 — the one admission funnel (see the postgres arm).
    let mut mems = admit_rows(mems, &serve_scope, allowed);
    let excluded = total.saturating_sub(mems.len());

    // v0.7.0 #948 — scope=private visibility post-filter. The
    // canonical `crate::visibility::is_visible_to_caller` helper
    // (commit 4d30dd638 / #951) enforces the NHI visibility contract:
    // a scope=private row is projected only when the resolved
    // federation caller is either the owner (`metadata.agent_id`) or
    // the inbox target (`metadata.target_agent_id`). Rows that flunk
    // this check are EXCLUDED from the response (separate from the
    // namespace-allowlist count so operators can tell the two
    // filtering modes apart).
    let after_ns = mems.len();
    mems.retain(visibility_ok);
    let excluded_for_scope_private = after_ns.saturating_sub(mems.len());
    let pulling_peer = peer_header.as_deref().unwrap_or(&federation_caller);
    let e1_denied = denied_sync_since_e1_ids_sqlite(&lock.0, &app, mems.as_slice(), pulling_peer);
    if !e1_denied.is_empty() {
        mems.retain(|m| !e1_denied.contains(&m.id));
    }

    // Record the puller as a peer so subsequent incremental push/pull
    // pairs have a durable clock entry. Best-effort; don't fail the
    // response if the side-effect write fails.
    //
    // #9596 — both key columns are the authenticated peer: the row is that
    // peer's own clock, `(P, P)`. `clock_field_mismatch` above already
    // refused a `?peer=` / `X-Agent-Id` naming anyone else, and a pull with
    // no authenticated peer records nothing, so no request field can write
    // or advance another principal's row (the server's own catch-up cursor
    // rows `(local_id, peer)` included).
    // #2441 — the durable per-peer clock entry must advance on rows
    // EXAMINED, exactly like the wire cursor. Pre-fix this used
    // `mems.last()` (post namespace + visibility filter), so a window
    // that filtered to empty left the server's own record of the peer's
    // watermark pinned as well — the stall was recorded on BOTH sides.
    if let Some(peer) = authn_peer.as_ref().map(ClockAuthenticatedPeer::as_str)
        && q.peer.as_deref() == Some(peer)
        && validate::validate_agent_id(peer).is_ok()
        && let Some(watermark) = next_since.as_deref()
        && let Err(e) = db::sync_state_observe(&lock.0, peer, peer, watermark)
    {
        // #9596 — WARN, like the `/sync/push` and catch-up clock writes: the
        // pull is served, but the durable record of it is missing.
        tracing::warn!("sync_since: sync_state_observe failed: {e}");
    }

    // S39 diagnostic echo (v0.6.2). The testbook scenario writes 6 rows
    // while peer-3 is suspended then queries `/sync/since?since=<ckpt>`
    // and expects the 6 back. When the count comes back 0, the scenario
    // can't tell whether:
    //   a) the server parsed `since` differently than expected,
    //   b) `limit` silently truncated, or
    //   c) the returned timestamps don't actually cover the expected range.
    // Echoing `updated_since` (what the server parsed, verbatim) plus
    // earliest / latest `updated_at` from the result set lets the
    // scenario pin the failure mode without changing any behavior. Fields
    // are additive — no existing caller assertion regresses.
    let earliest_updated_at = mems.first().map(|m| m.updated_at.clone());
    let latest_updated_at = mems.last().map(|m| m.updated_at.clone());
    let raw_intents =
        crate::federation::rewind_intent::recent_rewind_intents_sqlite(&lock.0, q.since.as_deref());
    let scoped_intents: Vec<crate::federation::rewind_intent::SignedRewindIntent> = raw_intents
        .into_iter()
        .filter(|(_, root_ns)| match root_ns.as_deref() {
            Some(ns) => serve_scope.scope().allows(ns) && allowed(ns),
            None => serve_scope.scope().is_all() && allow_all_legacy,
        })
        .map(|(intent, _)| intent)
        .collect();
    let fleet_stops = crate::federation::rewind_intent::recent_fleet_record_stops_sqlite(
        &lock.0,
        q.since.as_deref(),
    );
    let lineage_records = if serve_scope.scope().allows(crate::models::AGENTS_NAMESPACE)
        && allowed(crate::models::AGENTS_NAMESPACE)
    {
        match db::read_lineage_since(&lock.0, q.since.as_deref(), limit) {
            Ok(v) => v,
            Err(e) => {
                tracing::warn!(error = %e, "sync_since (sqlite): read_lineage_since failed");
                Vec::new()
            }
        }
    } else {
        Vec::new()
    };

    (
        StatusCode::OK,
        Json(json!({
            "count": mems.len(),
            "limit": limit,
            (field_names::UPDATED_SINCE): q.since,
            (field_names::EARLIEST_UPDATED_AT): earliest_updated_at,
            (field_names::LATEST_UPDATED_AT): latest_updated_at,
            (field_names::NEXT_SINCE): next_since,
            "memories": mems,
            (crate::federation::receive_auth::LANE_REWIND_INTENTS): scoped_intents,
            (crate::federation::receive_auth::LANE_FLEET_RECORD_STOPS): fleet_stops,
            (crate::federation::receive_auth::LANE_LINEAGE_RECORDS): lineage_records,
            (field_names::EXCLUDED_FOR_SCOPE): excluded,
            (field_names::EXCLUDED_FOR_SCOPE_PRIVATE): excluded_for_scope_private,
            (field_names::SCOPE_STATUS): scope_status(allow_all_legacy),
        })),
    )
        .into_response()
}

#[cfg(test)]
mod next_since_watermark_tests {
    use super::next_since_watermark;
    use crate::models::Memory;

    fn mem_at(ts: &str) -> Memory {
        Memory {
            updated_at: ts.to_string(),
            ..Memory::default()
        }
    }

    /// A short page (raw_count < limit) advances to the last row: it
    /// cannot have been cut, so no tie-group hazard.
    #[test]
    fn short_page_advances_to_last() {
        let examined = vec![
            mem_at("2026-06-01T00:00:00Z"),
            mem_at("2026-06-02T00:00:00Z"),
        ];
        // raw_count == examined.len() == 2 < limit 10.
        assert_eq!(
            next_since_watermark(&examined, 2, 10).as_deref(),
            Some("2026-06-02T00:00:00Z")
        );
    }

    /// A FULL page cut mid-tie-group walks back to the newest strictly-
    /// older timestamp (never advances over the straddling group).
    #[test]
    fn full_page_walks_back_over_tie_group() {
        let examined = vec![
            mem_at("2026-06-01T00:00:00Z"),
            mem_at("2026-06-02T00:00:00Z"),
            mem_at("2026-06-02T00:00:00Z"),
        ];
        // Full page (raw_count == limit == 3), trailing tie group at
        // 06-02 may have members beyond LIMIT → walk back to 06-01.
        assert_eq!(
            next_since_watermark(&examined, 3, 3).as_deref(),
            Some("2026-06-01T00:00:00Z")
        );
    }

    /// #2718 / F7 — THE bug: a FULL page whose LAST row was dropped as
    /// undecryptable. `examined.len()` is post-drop (2) and would falsely
    /// read as short vs limit 3, advancing the watermark to the delivered
    /// last row (06-02) and SKIPPING the straddling tie group that shares
    /// 06-03 beyond the LIMIT. Keying off `raw_count` (3, the pre-drop SQL
    /// count) correctly treats the page as FULL and walks back to 06-01.
    #[test]
    fn full_page_with_dropped_undecryptable_last_row_does_not_skip_tie_group() {
        // Raw SQL returned 3 rows [06-01, 06-02, 06-03]; the 06-03 row was
        // undecryptable and dropped, so `examined` holds only 2 rows and
        // its last is 06-02 (a possibly-straddling tie boundary too).
        let examined = vec![
            mem_at("2026-06-01T00:00:00Z"),
            mem_at("2026-06-02T00:00:00Z"),
        ];
        let raw_count = 3; // pre-drop SQL row count == limit
        let limit = 3;
        // Correct behavior: treat as FULL, walk back below the delivered
        // last row (06-02) to the newest strictly-older ts (06-01).
        assert_eq!(
            next_since_watermark(&examined, raw_count, limit).as_deref(),
            Some("2026-06-01T00:00:00Z"),
            "raw-count guard must treat a drop-shortened full page as truncated"
        );
        // Contrast: the OLD post-drop-length logic (examined.len()==2 < 3)
        // would have advanced to 06-02, skipping the 06-03 tie group.
    }

    /// A FULL page whose every delivered row shares one timestamp yields
    /// `None` — refuse to advance (DEGRADE, never drop rows).
    #[test]
    fn full_single_timestamp_page_holds_cursor() {
        let examined = vec![
            mem_at("2026-06-02T00:00:00Z"),
            mem_at("2026-06-02T00:00:00Z"),
        ];
        assert_eq!(next_since_watermark(&examined, 2, 2), None);
    }

    /// A full page where ALL rows were dropped (empty delivered set) holds
    /// the cursor — never advances past undelivered rows.
    #[test]
    fn full_page_all_dropped_holds_cursor() {
        let examined: Vec<Memory> = Vec::new();
        assert_eq!(next_since_watermark(&examined, 5, 5), None);
    }
}

#[cfg(test)]
mod refusal_hint_8290_tests {
    use super::SYNC_SINCE_NO_SCOPE_REFUSAL;

    /// #8290: the refusal text must name the consequence of the trust-peer
    /// bypass (mTLS becomes the only guarantee, the posture check flags it)
    /// and must not present the flag as a normal opt-out.
    #[test]
    fn refusal_hint_does_not_endorse_trust_peer_bypass_8290() {
        let text = SYNC_SINCE_NO_SCOPE_REFUSAL;
        assert!(
            !text.contains("opt out"),
            "hint must not recommend the bypass"
        );
        assert!(
            text.contains("disables"),
            "hint must name the consequence: {text}"
        );
        assert!(
            text.contains("mTLS"),
            "hint must name the remaining guarantee: {text}"
        );
        assert!(
            text.contains("posture"),
            "hint must mention the posture finding: {text}"
        );
    }
}

#[cfg(test)]
mod authenticated_pull_peer_9596_tests {
    use super::{
        ClockAuthenticatedPeer, GetSignatureOutcome, SYNC_SINCE_PEER_MISMATCH,
        authenticated_pull_peer, clock_field_mismatch,
    };
    use crate::tls::ClientCertPeerId;
    use axum::http::StatusCode;

    const ASSERTED: &str = "ai:peer-alice";
    const OTHER: &str = "ai:peer-victim";

    fn bound(id: &str) -> ClientCertPeerId {
        ClientCertPeerId(Some(id.to_string()))
    }

    /// Every (cert, signature outcome, header) combination and the peer it
    /// authenticates; only a verified signature or a cert bound to exactly
    /// the asserted id yields one.
    #[test]
    fn authenticated_pull_peer_table_9596() {
        let unbound = ClientCertPeerId(None);
        let same = bound(ASSERTED);
        let other = bound(OTHER);
        let cases: &[(
            Option<&ClientCertPeerId>,
            GetSignatureOutcome,
            Option<&str>,
            Option<&str>,
        )] = &[
            (
                None,
                GetSignatureOutcome::Verified,
                Some(ASSERTED),
                Some(ASSERTED),
            ),
            (None, GetSignatureOutcome::Unverified, Some(ASSERTED), None),
            (None, GetSignatureOutcome::Verified, None, None),
            (
                Some(&same),
                GetSignatureOutcome::Unverified,
                Some(ASSERTED),
                Some(ASSERTED),
            ),
            (
                Some(&other),
                GetSignatureOutcome::Unverified,
                Some(ASSERTED),
                None,
            ),
            (
                Some(&unbound),
                GetSignatureOutcome::Unverified,
                Some(ASSERTED),
                None,
            ),
            (Some(&same), GetSignatureOutcome::Unverified, None, None),
            (
                Some(&other),
                GetSignatureOutcome::Verified,
                Some(ASSERTED),
                Some(ASSERTED),
            ),
        ];
        for (case, &(cert, outcome, header, want)) in cases.iter().enumerate() {
            let got = authenticated_pull_peer(cert, outcome, header);
            assert_eq!(
                got.as_ref().map(ClockAuthenticatedPeer::as_str),
                want,
                "#9596 case {case}: authenticated_pull_peer outcome={outcome:?}"
            );
        }
    }

    /// The refusal fires exactly when an authenticated clock-writing pull
    /// names another principal in `?peer=` or `X-Agent-Id`.
    #[test]
    fn clock_field_mismatch_table_9596() {
        let authn = ClockAuthenticatedPeer(ASSERTED.to_string());
        let cases: &[(bool, Option<&str>, Option<&str>, bool)] = &[
            (true, Some(ASSERTED), None, false),
            (true, Some(ASSERTED), Some(ASSERTED), false),
            (true, Some(OTHER), None, true),
            (true, Some(OTHER), Some(ASSERTED), true),
            (true, Some(ASSERTED), Some(OTHER), true),
            (true, None, Some(OTHER), false),
            (false, Some(OTHER), Some(OTHER), false),
        ];
        for (case, &(authenticated, peer, agent, refused)) in cases.iter().enumerate() {
            let a = authenticated.then_some(&authn);
            let got = clock_field_mismatch(a, peer, agent);
            assert_eq!(
                got.as_ref().map(axum::response::Response::status),
                refused.then_some(StatusCode::FORBIDDEN),
                "#9596 case {case}: the clock-field mismatch verdict must match the table"
            );
        }
        assert_eq!(SYNC_SINCE_PEER_MISMATCH, "sync_since_peer_mismatch");
    }
}

#[cfg(test)]
mod read_agent_id_header_9665_tests {
    use super::{
        AGENT_ID_REASON_NOT_VISIBLE_ASCII, AGENT_ID_REASON_REPEATED,
        SYNC_SINCE_AGENT_ID_UNREADABLE, read_agent_id_header,
    };
    use axum::http::{HeaderMap, HeaderValue, StatusCode};

    const P: &str = "ai:peer-alice";
    const Q: &str = "ai:peer-victim";
    /// A long value: the reader is one pass over the header list, so a
    /// header far past any agent-id length is read once, never rescanned.
    const LONG_VALUE_LEN: usize = 100_000;
    const BODY_CAP: usize = 64 * 1024;
    /// `é` in UTF-8: readable bytes, but not visible ASCII.
    const NON_ASCII: &[u8] = b"\xc3\xa9";

    fn headers(values: &[&[u8]]) -> HeaderMap {
        let mut map = HeaderMap::new();
        for v in values {
            map.append(
                crate::HEADER_AGENT_ID,
                HeaderValue::from_bytes(v).expect("header value"),
            );
        }
        map
    }

    /// Every accepted shape and the value the route reads from it.
    #[test]
    fn accepted_agent_id_header_shapes_9665() {
        let long = "a".repeat(LONG_VALUE_LEN);
        let padded = format!(" {P} ");
        let cases: &[(&[&[u8]], Option<&str>)] = &[
            (&[], None),
            // #9656: empty counts as absent, as in resolve_http_agent_id.
            (&[b""], None),
            (&[P.as_bytes()], Some(P)),
            // read verbatim; a padded value never equals the trimmed id,
            // so the clock check refuses it rather than re-keying it.
            (&[padded.as_bytes()], Some(padded.as_str())),
            (&[long.as_bytes()], Some(long.as_str())),
        ];
        for (case, &(values, want)) in cases.iter().enumerate() {
            let map = headers(values);
            let got = read_agent_id_header(&map);
            assert_eq!(
                got.as_ref().ok().copied(),
                Some(want),
                "#9665 case {case}: a readable agent id must be accepted verbatim"
            );
        }
    }

    /// Every unreadable shape is a 400 with the exact tag and reason.
    #[tokio::test]
    async fn unreadable_agent_id_header_is_refused_9665() {
        let cases: &[(&[&[u8]], &str)] = &[
            (&[P.as_bytes(), P.as_bytes()], AGENT_ID_REASON_REPEATED),
            (&[P.as_bytes(), Q.as_bytes()], AGENT_ID_REASON_REPEATED),
            (&[Q.as_bytes(), P.as_bytes()], AGENT_ID_REASON_REPEATED),
            (&[b"", P.as_bytes()], AGENT_ID_REASON_REPEATED),
            (&[NON_ASCII], AGENT_ID_REASON_NOT_VISIBLE_ASCII),
        ];
        for (case, &(values, reason)) in cases.iter().enumerate() {
            let map = headers(values);
            let Err(resp) = read_agent_id_header(&map) else {
                panic!("#9665 case {case}: an unreadable agent id must be refused");
            };
            assert_eq!(
                resp.status(),
                StatusCode::BAD_REQUEST,
                "#9665 case {case}: an unreadable agent id must be refused"
            );
            let bytes = axum::body::to_bytes(resp.into_body(), BODY_CAP)
                .await
                .expect("body");
            let body: serde_json::Value = serde_json::from_slice(&bytes).expect("json body");
            assert_eq!(
                body["error"].as_str(),
                Some(SYNC_SINCE_AGENT_ID_UNREADABLE),
                "#9665 case {case}: the refusal body must carry the expected tag and reason"
            );
            assert_eq!(
                body["reason"].as_str(),
                Some(reason),
                "#9665 case {case}: the refusal body must carry the expected tag and reason"
            );
        }
        assert_eq!(
            SYNC_SINCE_AGENT_ID_UNREADABLE,
            "sync_since_agent_id_unreadable"
        );
    }
}
