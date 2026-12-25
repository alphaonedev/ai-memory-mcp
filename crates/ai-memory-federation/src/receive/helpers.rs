// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Shared catch-up HTTP helpers, response caps, signing, namespace admission,
//! and URL builders for federation `/sync/since` pull loops.

use crate::pull_cursor::RefusalReason;

// ---------------------------------------------------------------------------
// #1558 batch 5 wave 2 — file-local catchup log helpers.
//
// The three catchup variants (`catchup_once_with_store`,
// `catchup_once_legacy`, `catchup_once_for_tests`) previously spelled
// each of these tracing templates inline, tripling every wording. The
// helpers below are the single spelling; message bytes are IDENTICAL
// to the prior inline macros (`tracing` level per helper unchanged).
// ---------------------------------------------------------------------------

// #3654 — each outcome helper ALSO records the outcome against the peer's
// pull freshness (`super::freshness`). A single failure stays at DEBUG here;
// the freshness registry escalates a sustained streak to a rate-limited WARN
// and logs the recovery, so the three variants cannot disagree about when a
// peer is "down".

pub fn log_catchup_http_skip(peer_id: &str, status: reqwest::StatusCode) {
    tracing::debug!("catchup: peer {peer_id} returned HTTP {status} — skipping this tick");
    crate::freshness::record(
        peer_id,
        crate::freshness::Direction::Pull,
        crate::freshness::Observation::Failure(crate::freshness::FailureClass::from_http_status(
            status.as_u16(),
        )),
    );
}

/// #3710 — takes the `reqwest::Error` itself and logs its CLASS: the
/// error's Display names the full request URL (`for url (…)`), and a peer
/// URL may carry a credential.
pub fn log_catchup_unreachable(peer_id: &str, e: &reqwest::Error) {
    let class = crate::url_display::TransportFailure::classify(e);
    tracing::debug!("catchup: peer {peer_id} unreachable: {class}");
    crate::freshness::record(
        peer_id,
        crate::freshness::Direction::Pull,
        crate::freshness::Observation::Failure(crate::freshness::FailureClass::Unreachable),
    );
}

pub fn log_catchup_unparseable_body(peer_id: &str, e: impl std::fmt::Display) {
    tracing::warn!("catchup: peer {peer_id} returned unparseable body: {e}");
    crate::freshness::record(
        peer_id,
        crate::freshness::Direction::Pull,
        crate::freshness::Observation::Failure(crate::freshness::FailureClass::BadResponse),
    );
}

/// #3654 — a 2xx whose envelope has no `memories` array. Pre-#3654 this was
/// a silent `continue`; it is a malformed response and now counts as one.
pub fn log_catchup_missing_memories(peer_id: &str) {
    tracing::debug!("catchup: peer {peer_id} returned a sync envelope with no memories array");
    crate::freshness::record(
        peer_id,
        crate::freshness::Direction::Pull,
        crate::freshness::Observation::Failure(crate::freshness::FailureClass::BadResponse),
    );
}

pub fn log_catchup_pull_ok(peer_id: &str, rows: usize) {
    // #3654 — structured fields so the success line is queryable without
    // parsing prose; the message bytes are unchanged (pinned by
    // `tests/federation_catchup_api_key.rs`).
    tracing::info!(
        peer_id = %peer_id,
        rows,
        "catchup: pull: {peer_id} ok ({rows} row(s) returned)"
    );
    crate::freshness::record(
        peer_id,
        crate::freshness::Direction::Pull,
        crate::freshness::Observation::Success,
    );
}

/// #3654 — ONE classifier for the catch-up answer, shared by all three
/// pullers (the SAL `serve` loop, the sqlite-only `serve` loop and the
/// `catchup_once_for_tests` probe). A transport failure, a non-2xx, an
/// unparseable body and a 2xx envelope with no `memories` array each record
/// exactly one pull failure on the peer's freshness row; only a well-formed
/// envelope returns. The probe used to carry its own copy that read a
/// missing array as an EMPTY window and stamped a success, so the pin that
/// drives it could not see the arm the two production loops already had —
/// three copies of one classification is how that happens.
pub async fn fetch_catchup_envelope(
    peer_id: &str,
    req: reqwest::RequestBuilder,
) -> Option<(serde_json::Value, Vec<serde_json::Value>)> {
    let resp = match req.send().await {
        Ok(r) => accept_catchup_response(peer_id, r)?,
        Err(e) => {
            log_catchup_unreachable(peer_id, &e);
            return None;
        }
    };
    let body: serde_json::Value = match read_capped_sync_json(resp).await {
        Ok(v) => v,
        Err(e) => {
            log_catchup_unparseable_body(peer_id, e);
            return None;
        }
    };
    let memories = match body.get("memories").and_then(|v| v.as_array()) {
        Some(arr) => arr.clone(),
        None => {
            log_catchup_missing_memories(peer_id);
            return None;
        }
    };
    Some((body, memories))
}

/// #3654 — take a catch-up response: record the peer's clock offset from its
/// `Date` header (any response, success or not, carries the peer's clock),
/// then keep it only when it is a 2xx. The single spelling for the three
/// catch-up variants.
pub fn accept_catchup_response(
    peer_id: &str,
    resp: reqwest::Response,
) -> Option<reqwest::Response> {
    crate::freshness::record_response_clock(peer_id, resp.headers());
    if resp.status().is_success() {
        Some(resp)
    } else {
        log_catchup_http_skip(peer_id, resp.status());
        None
    }
}

/// Rows a catch-up pull refused at the shared validation (#4373): counted and
/// logged at WARN with the row id, never skipped silently.
static CATCHUP_VALIDATION_REFUSED: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(0);

/// Validate a pulled row; on refusal count it and WARN with the peer, the row
/// id and the cause (e.g. an out-of-bound replicated `version`). `false` means
/// skip the row.
pub fn catchup_row_valid(peer_id: &str, mem: &crate::models::Memory) -> bool {
    match crate::validate::validate_memory(mem) {
        Ok(()) => true,
        Err(e) => {
            let total = CATCHUP_VALIDATION_REFUSED
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed)
                .saturating_add(1);
            tracing::warn!(
                peer = %peer_id,
                memory_id = %mem.id,
                refused_total = total,
                "catchup: refusing a pulled memory that failed validation ({e}); skipping the row (#4373)"
            );
            false
        }
    }
}

pub fn log_catchup_unparseable_memory(peer_id: &str, e: impl std::fmt::Display) {
    tracing::warn!("catchup: unparseable memory from peer {peer_id}: {e}");
}

pub fn log_catchup_ns_probe_failed(peer_id: &str, memory_id: &str, e: impl std::fmt::Display) {
    tracing::warn!(
        target: crate::wire_consts::ATTESTATION_TRACE_TARGET,
        memory_id = %memory_id,
        "catchup: namespace-scope pre-resolve failed for {memory_id} from peer {peer_id}: {e}; \
         refusing the write (#3195 fail-closed, halt watermark — transient probe error)"
    );
}

/// #3195 — apply a stored-namespace probe result.
/// `Ok` proceeds. `Err` is transient: skip the row AND hold the cursor below
/// it (#8743 `deferred`) so the next tick re-pulls.
pub fn catchup_take_ns_probe<T, E: std::fmt::Display>(
    result: Result<T, E>,
    peer_id: &str,
    memory_id: &str,
    tracker: &mut crate::pull_cursor::PullCursorTracker,
    row_ts: &str,
) -> Option<T> {
    match result {
        Ok(v) => Some(v),
        Err(e) => {
            log_catchup_ns_probe_failed(peer_id, memory_id, e);
            tracker.deferred(row_ts, memory_id);
            None
        }
    }
}

/// #8788 / #8789 — record a delivered row the receiver refuses (logged,
/// counted, listed in the window outcome); the cursor may pass it.
pub fn catchup_refuse(
    tracker: &mut crate::pull_cursor::PullCursorTracker,
    raw: &serde_json::Value,
    peer_id: &str,
    row_ts: &str,
    reason: RefusalReason,
) {
    let id = raw
        .get("id")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("<missing>");
    tracker.refused(peer_id, id, Some(row_ts), reason);
}

/// #8788 + #9198 — every namespace-scope refusal in catch-up settles the
/// delivered row as `RefusalReason::NamespaceScope` (recording one
/// `RefusedRow`, bumping `federation_pull_rows_refused_total{reason="namespace_scope"}`,
/// leaving receiver & sender rows untouched, and advancing the pull cursor past
/// the refused row so a single unauthorized row never stalls catch-up).
pub fn record_catchup_namespace_refusal(
    tracker: &mut crate::pull_cursor::PullCursorTracker,
    raw: &serde_json::Value,
    peer_id: &str,
    row_ts: &str,
) {
    catchup_refuse(tracker, raw, peer_id, row_ts, RefusalReason::NamespaceScope);
}
/// #8743 — the page size the peer applied to this window: its advertised
/// `limit`, never above the default the catch-up request relies on.
pub fn catchup_page_limit(body: &serde_json::Value) -> usize {
    body.get("limit")
        .and_then(serde_json::Value::as_u64)
        .and_then(|l| usize::try_from(l).ok())
        .map_or(crate::pull_cursor::SYNC_SINCE_DEFAULT_LIMIT, |l| {
            l.min(crate::pull_cursor::SYNC_SINCE_DEFAULT_LIMIT)
        })
}

/// #8743 — admit one delivered row by its raw `updated_at`. `Some(ts)` when
/// it may proceed to the apply gates; `None` when the tracker deferred or
/// rejected it (already counted and logged).
pub fn catchup_admit_row(
    tracker: &mut crate::pull_cursor::PullCursorTracker,
    raw: &serde_json::Value,
    peer_id: &str,
) -> Option<String> {
    let ts = raw
        .get(crate::models::field_names::UPDATED_AT)
        .and_then(serde_json::Value::as_str);
    let id = raw
        .get("id")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("<missing>");
    match tracker.admit(ts, peer_id, id) {
        crate::pull_cursor::RowAdmission::Admit => ts.map(str::to_string),
        crate::pull_cursor::RowAdmission::FutureSkew
        | crate::pull_cursor::RowAdmission::Rejected => None,
    }
}

/// #8743 — the one log line for a finished catch-up window: the canonical
/// `ok` line (and a freshness success) when complete, else a WARN with the
/// counts. The peer answered either way, so freshness records a success.
pub fn log_catchup_window(peer_id: &str, outcome: &crate::pull_cursor::PullOutcome) {
    if outcome.is_complete() {
        log_catchup_pull_ok(peer_id, outcome.returned);
    } else {
        crate::pull_cursor::log_pull_outcome("catchup", peer_id, outcome);
        crate::freshness::record(
            peer_id,
            crate::freshness::Direction::Pull,
            crate::freshness::Observation::Success,
        );
    }
}

/// #3195 — sqlite stored-namespace probe for the catch-up Layer-1 gate.
/// `Ok(None)` means the read was elided OR there is provably no live row.
/// `Err` is UNRESOLVABLE: the caller MUST skip AND halt the watermark.
pub fn catchup_probe_existing_ns_sqlite(
    conn: &rusqlite::Connection,
    memory_id: &str,
    needs: bool,
) -> anyhow::Result<Option<String>> {
    if !needs {
        return Ok(None);
    }
    crate::db::namespace_by_id(conn, memory_id)
}

pub fn log_catchup_sync_state_observe_failed(peer_id: &str, e: impl std::fmt::Display) {
    tracing::warn!("catchup: sync_state_observe failed for {peer_id}: {e}");
}

/// #3655 — the durable contact stamp could not be written. The pull itself
/// succeeded; only the offline evidence of it is missing, so WARN and go on.
pub fn log_catchup_contact_stamp_failed(peer_id: &str, e: impl std::fmt::Display) {
    tracing::warn!("catchup: sync_peer_record_contact failed for {peer_id}: {e}");
}

/// Gate 1 / #2480 / #3195 — may this catchup-pulled memory be applied from `peer_id`?
///
/// Admin `CallerContext` bypasses SAL *visibility* so the peer snapshot can
/// round-trip; it must **not** bypass `AI_MEMORY_FED_PEER_ATTESTATION` namespace
/// scope. Accept-scope reuses the same operator-authored `allowed_namespaces`
/// as push (bidirectional decision: one list, both directions).
///
/// Shared choke with `/sync/push` `memories[]` so dispositions cannot fork.
/// Pre-#3195 this helper hardcoded `existing_namespace: None`, so the
/// Layer-1 stored-namespace probe the push lane runs fail-closed
/// (`federation_receive.rs` `#2447`) was structurally absent on PULL —
/// a `public/*`-scoped peer could relocate/clobber an out-of-scope
/// `secure/ops` row by serving its id under an in-scope claimed
/// namespace. Callers MUST pass the stored namespace when
/// [`inbound_write_needs_existing_namespace`] is true, and `None` only
/// when that predicate elides the read (zero-config / no declared
/// scope — ZERO extra reads).
///
/// An absent allowlist fails closed when namespace scope is required; only
/// the explicit Standard require-scope opt-out permits that case (#3582).
#[must_use]
pub fn catchup_memory_namespace_authorized(
    attest_cfg: &crate::peer_attestation::PeerAttestationConfig,
    require_push_ns_scope: bool,
    peer_id: &str,
    mem: &crate::models::Memory,
    existing_namespace: Option<&str>,
) -> bool {
    crate::receive_auth::inbound_write_namespace_authorized(
        crate::receive_auth::LANE_MEMORIES,
        &mem.id,
        &mem.namespace,
        existing_namespace,
        attest_cfg,
        Some(peer_id),
        require_push_ns_scope,
    )
}

/// #2290 — sign an outbound `/sync/since` catch-up GET so an ENROLLED peer
/// accepts the pull under the default `AI_MEMORY_FED_REQUIRE_SIG=1` posture.
///
/// The inbound `/sync/since` receiver (`verify_get_signature`) refuses an
/// enrolled peer's request that omits `X-Memory-Sig` with
/// `401 x_memory_sig_missing`, but pre-#2290 NO outbound catch-up client
/// signed the GET — so the MOST-secure (fully enrolled, default-strict)
/// mesh got the WORST catch-up (structurally 401'd every tick). This mirrors
/// the `/sync/push` client signing EXACTLY (`X-Memory-Sig` + `X-Memory-Nonce`
/// over the shared canonical GET bytes). When no daemon signing key is on
/// disk the request stays unsigned (byte-identical to the pre-#2290 wire),
/// preserving the permissive / unenrolled `AI_MEMORY_FED_REQUIRE_SIG=0`
/// posture; #9996 / #10037: such a pull authenticates no peer (unless the
/// mTLS client certificate binds one), so the receiver's outbound scope
/// resolves to Deny and it serves an empty `outbound_scope_deny` page.
/// `url` is parsed exactly as `reqwest` will send it, so the signed
/// path+query match the receiver's `OriginalUri` byte-for-byte.
pub fn sign_catchup_get(
    mut req: reqwest::RequestBuilder,
    signing_key: Option<&ed25519_dalek::SigningKey>,
    url: &str,
) -> reqwest::RequestBuilder {
    if let Some((sig, nonce)) = crate::signing::sign_get_url(signing_key, url) {
        req = req
            .header(crate::signing::SIGNATURE_HEADER, sig)
            .header(crate::signing::NONCE_HEADER, nonce);
    }
    // #10691 — attach this node's CA-issued credential (and intermediate chain
    // when present) so zero-touch CA receivers can verify our embedded
    // `serve --catchup-interval-secs` /sync/since GET signature against their
    // trust bundle without static per-peer `.pub` files (mirroring outbound
    // /sync/push in `federation::sync` and standalone sync-daemon in #10687).
    if let Some(cred) = crate::identity_fed::outbound::current() {
        match cred.to_header_value() {
            Ok(value) => {
                req = req.header(crate::identity_fed::credential::CREDENTIAL_HEADER, value);
            }
            Err(e) => {
                tracing::warn!(
                    target: crate::constants::SIGNING_TRACE_TARGET,
                    error = %e,
                    "catchup: failed to encode outbound federation credential header; omitting"
                );
            }
        }
        let intermediates = crate::identity_fed::outbound::current_intermediates();
        match crate::identity_fed::chain::intermediates_to_header_value(&intermediates) {
            Ok(Some(value)) => {
                req = req.header(crate::identity_fed::chain::CHAIN_HEADER, value);
            }
            Ok(None) => {}
            Err(e) => {
                tracing::warn!(
                    target: crate::constants::SIGNING_TRACE_TARGET,
                    error = %e,
                    "catchup: failed to encode outbound federation chain header; omitting"
                );
            }
        }
    }
    req
}

/// #1928 (CWE-770) — hard ceiling on a federation catchup/sync response body.
/// reqwest's `.json()` buffers the ENTIRE body into RAM before parsing with no
/// length bound, so a hostile-but-enrolled peer answering `/sync/since` with a
/// multi-gigabyte body could drive the daemon to OOM (the federation client
/// sets only a wall-clock timeout, NOT a byte bound). #4033 — the value and the
/// accumulator now live in [`super::capped_body`], the ONE capped reader every
/// federation response body (pull AND push) goes through.
#[cfg(any(test, feature = "test-support"))]
pub const MAX_SYNC_RESPONSE_BYTES: usize = crate::capped_body::MAX_SYNC_RESPONSE_BYTES;

/// #1928 — buffer a federation catchup response, aborting as soon as the
/// accumulated body would exceed the `/sync/since` cap, then parse JSON.
/// Replaces the unbounded `resp.json().await` at every `/sync/since` pull.
pub(super) async fn read_capped_sync_json(
    resp: reqwest::Response,
) -> anyhow::Result<serde_json::Value> {
    read_capped_sync_json_inner(resp, crate::capped_body::sync_response_cap()).await
}

/// Cap-parameterised core of [`read_capped_sync_json`], split out so a unit
/// test can exercise the rejection against a tiny `cap` without streaming a
/// real 64 MiB body. #4033 — delegates the byte accounting to the shared
/// [`crate::capped_body::read_body_capped`].
pub async fn read_capped_sync_json_inner(
    resp: reqwest::Response,
    cap: usize,
) -> anyhow::Result<serde_json::Value> {
    let buf = crate::capped_body::read_body_capped(resp, cap)
        .await
        .map_err(|e| anyhow::anyhow!("federation sync response: {e}"))?;
    serde_json::from_slice(&buf)
        .map_err(|e| anyhow::anyhow!("parsing federation sync response: {e}"))
}

/// Build the outbound `/api/v1/sync/since` catch-up URL for `base`
/// (the peer base URL with the push suffix already trimmed): optional
/// `since` vector-clock cursor, optional #9082 `after_seq` sequence cursor
/// + the local peer id. ONE builder so the three catch-up paths
/// (store-backed, legacy, test harness) cannot drift on the query shape
/// (#1558 batch 4).
pub fn sync_since_url(
    base: &str,
    local_id: &str,
    since: Option<&str>,
    after_seq: Option<i64>,
) -> String {
    let mut url = format!("{base}{}?peer={local_id}", crate::wire_consts::SYNC_SINCE);
    if let Some(s) = since {
        url.push_str("&since=");
        url.push_str(&urlencoding_encode(s));
    }
    if let Some(seq) = after_seq {
        url.push('&');
        url.push_str(crate::pull_seq::AFTER_SEQ);
        url.push('=');
        url.push_str(&seq.to_string());
    }
    url
}

// Minimal RFC 3986 percent-encoder for the `since` timestamp. Only covers
// what RFC 3339 + our namespace/id charsets can produce. We intentionally
// avoid pulling in a url-encoding crate for a 12-character string.
pub fn urlencoding_encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 6);
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char);
            }
            _ => {
                use std::fmt::Write;
                let _ = write!(out, "%{b:02X}");
            }
        }
    }
    out
}

/// `#10830` (`NHI-P1-6`) — extract `lineage_records[]` from a `/sync/since`
/// response body, capped at `catchup_page_limit(body)` to bound deserialization.
#[must_use]
pub fn extract_pulled_lineage_records(
    body: &serde_json::Value,
) -> Vec<crate::identity::lineage::WireLineageRecord> {
    let cap = catchup_page_limit(body);
    let Some(items) = body
        .get(crate::receive_auth::LANE_LINEAGE_RECORDS)
        .and_then(serde_json::Value::as_array)
    else {
        return Vec::new();
    };
    items
        .iter()
        .take(cap)
        .filter_map(|v| serde_json::from_value(v.clone()).ok())
        .collect()
}

/// `#10830` (`NHI-P1-6`) — apply pulled `lineage_records[]` on SQLite,
/// returning `DeferredUnregistered` records when `collect_deferred` is true.
pub fn apply_pulled_lineage_sqlite<'a>(
    conn: &rusqlite::Connection,
    peer_id: &str,
    records: &[&'a crate::identity::lineage::WireLineageRecord],
    collect_deferred: bool,
) -> Vec<&'a crate::identity::lineage::WireLineageRecord> {
    let mut deferred = Vec::new();
    for rec in records {
        match crate::db::apply_inbound_lineage_record(conn, rec) {
            Ok(crate::identity::lineage::InboundLineageOutcome::Applied) => {
                tracing::info!(peer_id, agent_id = %rec.agent_id, epoch = rec.epoch, "catchup (sqlite): applied federated lineage record");
            }
            Ok(crate::identity::lineage::InboundLineageOutcome::Noop) => {}
            Ok(crate::identity::lineage::InboundLineageOutcome::DeferredUnregistered) => {
                if collect_deferred {
                    deferred.push(*rec);
                }
            }
            Ok(crate::identity::lineage::InboundLineageOutcome::Rejected(reason)) => {
                crate::peer_reputation::global_peer_reputation().record_violation(
                    peer_id,
                    crate::peer_reputation::ViolationKind::ForgedSignature,
                );
                tracing::warn!(peer_id, agent_id = %rec.agent_id, epoch = rec.epoch, reason = %reason, "catchup (sqlite): rejected federated lineage record");
            }
            Err(e) => {
                tracing::warn!(peer_id, agent_id = %rec.agent_id, epoch = rec.epoch, error = %e, "catchup (sqlite): lineage apply error");
            }
        }
    }
    deferred
}

/// `#10830` (`NHI-P1-6`) — apply pulled `lineage_records[]` via SAL store,
/// returning `DeferredUnregistered` records when `collect_deferred` is true.
#[cfg(feature = "sal")]
pub async fn apply_pulled_lineage_store<'a>(
    store: &dyn crate::store::MemoryStore,
    ctx: &crate::store::CallerContext,
    peer_id: &str,
    records: &[&'a crate::identity::lineage::WireLineageRecord],
    collect_deferred: bool,
) -> Vec<&'a crate::identity::lineage::WireLineageRecord> {
    let mut deferred = Vec::new();
    for rec in records {
        match store.apply_inbound_lineage_record(ctx, rec).await {
            Ok(crate::identity::lineage::InboundLineageOutcome::Applied) => {
                tracing::info!(peer_id, agent_id = %rec.agent_id, epoch = rec.epoch, "catchup (SAL): applied federated lineage record");
            }
            Ok(crate::identity::lineage::InboundLineageOutcome::Noop) => {}
            Ok(crate::identity::lineage::InboundLineageOutcome::DeferredUnregistered) => {
                if collect_deferred {
                    deferred.push(*rec);
                }
            }
            Ok(crate::identity::lineage::InboundLineageOutcome::Rejected(reason)) => {
                crate::peer_reputation::global_peer_reputation().record_violation(
                    peer_id,
                    crate::peer_reputation::ViolationKind::ForgedSignature,
                );
                tracing::warn!(peer_id, agent_id = %rec.agent_id, epoch = rec.epoch, reason = %reason, "catchup (SAL): rejected federated lineage record");
            }
            Err(e) => {
                tracing::warn!(peer_id, agent_id = %rec.agent_id, epoch = rec.epoch, error = %e, "catchup (SAL): lineage apply error");
            }
        }
    }
    deferred
}

/// `#10830` (`STD2-NHI-P1-7`) — record a pull-path forged-signature violation
/// and settle the delivered row as `RefusalReason::Attestation`.
pub(super) fn catchup_refuse_forged_attest(
    tracker: &mut crate::pull_cursor::PullCursorTracker,
    raw: &serde_json::Value,
    peer_id: &str,
    row_ts: &str,
) {
    crate::peer_reputation::global_peer_reputation().record_violation(
        peer_id,
        crate::peer_reputation::ViolationKind::ForgedSignature,
    );
    catchup_refuse(tracker, raw, peer_id, row_ts, RefusalReason::Attestation);
}

/// `#10830` (`STD2-NHI-P1-7`) — disarm SwarmGuard probe and emit SQLite trip audit if tripped.
pub(super) fn pull_commit_swarm_guard_sqlite(
    conn: &rusqlite::Connection,
    mut probe: crate::swarm_guard::ProbeGuard<'_>,
    namespace: &str,
    tokens: u64,
) {
    probe.disarm();
    if let Some(snap) = crate::swarm_guard::global_guard().record_write(namespace, tokens) {
        crate::storage::swarm_guard_stop::emit_trip_audit_sqlite(conn, &snap);
    }
}
