// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Governed outbound peer POST builder, single-retry transport, response-cap
//! draining, and push-DLQ failure landing for federation sync.

use super::ack::{
    AckOutcome, DEADLINE_EXCEEDED_REASON, FANOUT_RETRY_BACKOFF, UNPARSEABLE_SUCCESS_BODY_REASON,
    http_status_reason, success_report_non_ack_reason,
};
use crate::config_fed::{FederationConfig, PeerEndpoint};
use crate::identity_fed::chain::CHAIN_HEADER;
use crate::identity_fed::credential::CREDENTIAL_HEADER;
use crate::identity_fed::outbound;
use crate::models::field_names;
use crate::replication::AckTracker;

/// #3148 — the wire header marking a batched S40 catch-up POST, so the
/// receiver can tell an idempotent catch-up replay from a per-row fanout.
/// One named const (pm-v3.1 no-scattered-literals discipline).
pub(super) const CATCHUP_HEADER: &str = "X-Catchup";
/// [`CATCHUP_HEADER`] value for the `bulk_catchup_push` batch lane.
pub(super) const CATCHUP_HEADER_VALUE_BULK: &str = "bulk";

/// #3148 — the SINGLE governed outbound-POST builder shared by EVERY
/// federation egress lane in this module (`post_once`'s per-row fanout AND
/// `bulk_catchup_push`'s S40 catch-up batch).
///
/// ## Why this exists (the defect it closes)
///
/// The `NetworkRequest` governance egress gate and the FED-P3a/P4d identity
/// headers were open-coded inside `post_once` only. `bulk_catchup_push` built
/// its own `client.post(&url)…` — so an operator `refuse` rule for a peer host
/// blocked the per-row fanout while the catch-up lane still shipped FULL
/// memory batches to that host, with no `governance.check` `signed_events` row
/// (an audit asymmetry) and without the credential/chain headers. Ungoverned
/// egress of memory content is a fail-OPEN defect: a gate that only covers
/// some of the sinks does not cover the data. Every lane now builds its
/// request HERE, so a new lane cannot forget the gate — the only way to get a
/// `RequestBuilder` for a peer is to pass through the gate first.
///
/// ## What it does, in order
///
/// 1. **Gate.** Resolves the target host/scheme and consults the
///    `NetworkRequest` wire-point ([`crate::governance::wire_check::check_governed`]).
///    A refusal short-circuits with the operator-authored reason and NO bytes
///    leave the process. The daemon-side hook emits the `governance.check`
///    `signed_events` row, so a refused catch-up is now auditable exactly like
///    a refused per-row push.
/// 2. **Serialise once** so the signature covers the exact wire bytes the
///    receiver sees (#791).
/// 3. Attaches, in the `post_once` order: content-type + body, the
///    operator-configured `x-api-key` (#702), the Ed25519 signature + nonce
///    (#791/#922), `x-peer-id` from the body's `sender_agent_id` (#238), and
///    the FED-P3a credential + FED-P4d intermediate-chain headers.
///
/// Lane-specific headers (`Idempotency-Key` on the per-row lane, the
/// [`CATCHUP_HEADER`] marker on the batch lane) are attached by the caller on
/// the returned builder.
///
/// # Errors
///
/// Returns the caller-facing failure reason string when the governance gate
/// refuses the egress, or when the body cannot be serialised. Both are
/// terminal for that peer: the caller maps the string into its own
/// non-ack/error shape.
pub(super) fn build_governed_peer_post(
    client: &reqwest::Client,
    url: &str,
    body: &serde_json::Value,
    api_key: Option<&str>,
    signing_key: Option<&ed25519_dalek::SigningKey>,
) -> std::result::Result<reqwest::RequestBuilder, String> {
    // v0.7.0 (issue #691 fold-1) — wire the NetworkRequest governance gate
    // BEFORE any outbound HTTPS POST. A refuse rule
    // (`{"host":"evil.example.com"}` etc.) short-circuits the egress for that
    // peer with the refusal reason. Callers map that into a peer-miss
    // (`AckOutcome::Fail` / a catch-up error row), so a refusal never crashes
    // the broadcast and the remaining peers can still reach quorum. The audit
    // chain records the refusal via the `governance.check` signed_events row
    // emitted on the daemon side.
    let parsed = reqwest::Url::parse(url).ok();
    let host = parsed
        .as_ref()
        .and_then(crate::governance::host::egress_host)
        .unwrap_or_else(|| url.to_string());
    let scheme = parsed.map(|u| u.scheme().to_string()).unwrap_or_default();
    let net_action = crate::governance::agent_action::AgentAction::NetworkRequest {
        host: host.clone(),
        scheme,
    };
    if let Err(refusal) = crate::governance::wire_check::check_governed(&net_action) {
        return Err(format!(
            "governance refused outbound to {host}: {}",
            refusal.reason
        ));
    }
    // v0.7.0 #791 — serialise the body ONCE so the signature input matches the
    // wire bytes the receiver sees. Sending via `.body(bytes)` + explicit
    // content-type bypasses reqwest's re-serialisation (which could perturb
    // whitespace / key order across versions and break the signature).
    let body_bytes = serde_json::to_vec(body).map_err(|e| format!("serialise body: {e}"))?;
    let mut req = client
        .post(url)
        .header(crate::HEADER_CONTENT_TYPE, crate::MIME_JSON)
        .body(body_bytes.clone());
    // v0.7.0 fold-A2A1.4 (#702) — forward the operator-configured
    // `[api] api_key` on every outbound federation POST. Peers that
    // themselves run with api-key auth otherwise reject with 401 and
    // cross-host quorum can never converge. Backwards-compatible:
    // `None` means no header attached.
    if let Some(key) = api_key {
        req = req.header(crate::HEADER_API_KEY, key);
    }
    // v0.7.0 #791 + #922 — Ed25519 signature header + nonce header
    // bound into signature input so byte-for-byte replays are refused.
    if let Some(sk) = signing_key {
        let nonce = uuid::Uuid::new_v4().to_string();
        let sig_header = crate::signing::sign_body_with_nonce_header(sk, &body_bytes, &nonce);
        req = req
            .header(crate::signing::SIGNATURE_HEADER, sig_header)
            .header(crate::signing::NONCE_HEADER, nonce);
    }
    // v0.7.0 #238 — attach `x-peer-id` carrying the body's
    // `sender_agent_id` so the receiver's attestation step can
    // cross-check the body claim against an explicit wire-level
    // peer-id. The body's `sender_agent_id` is the canonical source
    // (already in the payload); the header just lifts it to a
    // request-shape position the receiver reads BEFORE deserialising
    // the JSON envelope. Backwards-compatible: a missing field
    // results in no header attached + the receiver enforces via the
    // body field alone.
    if let Some(peer_id) = body
        .get(field_names::SENDER_AGENT_ID)
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
    {
        req = req.header(crate::peer_attestation::PEER_ID_HEADER, peer_id);
    }
    // FED-P3a — attach this node's CA-issued credential so the receiver
    // can verify our per-message signature against the trust bundle
    // instead of a manually enrolled `.pub` (the sender half of the
    // receiver swap in `federation_signing_check::resolve_peer_verifying_key`).
    // Held-credential absence is the normal pre-enrollment state; a
    // malformed-encode is logged and skipped, never fatal — the wire
    // still carries the legacy signature, so this degrades to per-peer.
    if let Some(cred) = outbound::current() {
        match cred.to_header_value() {
            Ok(value) => req = req.header(CREDENTIAL_HEADER, value),
            Err(e) => {
                tracing::warn!(target: crate::constants::SIGNING_TRACE_TARGET, error = %e,
                    "failed to encode outbound federation credential header; omitting");
            }
        }
        // FED-P4d — when the leaf is signed by an intermediate rather than a
        // root, also attach the anchor-first intermediate chain so a peer
        // holding only the root in its trust bundle can verify the full
        // chain. A node holding no intermediates (the P2/P3 one-level case)
        // emits no chain header, so the wire stays byte-identical to pre-P4.
        let intermediates = outbound::current_intermediates();
        match crate::identity_fed::chain::intermediates_to_header_value(&intermediates) {
            Ok(Some(value)) => req = req.header(CHAIN_HEADER, value),
            Ok(None) => {}
            Err(e) => {
                tracing::warn!(target: crate::constants::SIGNING_TRACE_TARGET, error = %e,
                    "failed to encode outbound federation chain header; omitting");
            }
        }
    }
    Ok(req)
}

/// Single-attempt POST to a peer, classifying the response into an
/// `AckOutcome`. No retries — callers that want retry-on-transient-fail
/// should use [`post_and_classify`].
///
/// `api_key` (v0.7.0 fold-A2A1.4, #702) is the operator-configured
/// `[api] api_key` from the local daemon's `AppConfig`. When `Some`,
/// an `x-api-key: <value>` header is attached so peers that themselves
/// run with api-key auth accept the outbound POST. When `None`, no
/// header is attached — backwards-compatible with mTLS-only and
/// no-auth deployments.
/// POST one `/sync/push` body to `peer` and classify the answer.
///
/// #3654 — takes the whole [`PeerEndpoint`] rather than its URL so every
/// attempt is recorded against the peer's push freshness
/// (`super::freshness`). Every outbound push of the `serve` daemon's
/// federation client — the thirteen fan-out lanes via [`post_and_classify`]
/// and the DLQ replayer — goes through here, so a push that is not observed
/// cannot be written without changing this signature. Not covered: the
/// `ai-memory sync-daemon` lane (`daemon_runtime::sync_cycle_once`) posts
/// with its own client and records no freshness yet (#3682).
pub(crate) async fn post_once(
    client: &reqwest::Client,
    peer: &PeerEndpoint,
    body: &crate::outbound_scope::policy::ScopedOutbound,
    expected_id: &str,
    idempotency_key: Option<&str>,
    api_key: Option<&str>,
    signing_key: Option<&ed25519_dalek::SigningKey>,
) -> AckOutcome {
    let outcome = post_once_unobserved(
        client,
        &peer.sync_push_url,
        body.body(),
        expected_id,
        idempotency_key,
        api_key,
        signing_key,
    )
    .await;
    crate::freshness::record_push_outcome(&peer.id, &outcome);
    outcome
}

async fn post_once_unobserved(
    client: &reqwest::Client,
    url: &str,
    body: &serde_json::Value,
    expected_id: &str,
    idempotency_key: Option<&str>,
    api_key: Option<&str>,
    signing_key: Option<&ed25519_dalek::SigningKey>,
) -> AckOutcome {
    // Ultrareview #346: attach an idempotency key so peers can dedupe
    // on retry. If a tokio::timeout fires locally but the HTTP POST
    // already reached the peer, the peer applies the write once; a
    // subsequent catchup sync carrying the same memory.id will be a
    // no-op via `insert_if_newer`. The key is set from the outgoing
    // memory id by default, which is stable across retries.
    //
    // #3148 — the governance egress gate, the body serialisation and the
    // api-key / signature / peer-id / credential / chain headers all live in
    // the shared `build_governed_peer_post` builder, so this lane and the
    // `bulk_catchup_push` batch lane are gated and headed IDENTICALLY.
    let mut req = match build_governed_peer_post(client, url, body, api_key, signing_key) {
        Ok(req) => req,
        Err(reason) => return AckOutcome::Fail(reason),
    };
    if let Some(key) = idempotency_key {
        req = req.header("Idempotency-Key", key);
    }
    match req.send().await {
        Ok(resp) if resp.status().is_success() => {
            // #4033 (SEC, CWE-770) — the receiver's report is read through the
            // ONE capped reader, never `resp.json()` (which buffers an
            // unbounded body). An OVERSIZE body is a typed non-ack: it must
            // NOT fall through the legacy "unparseable 2xx = ack" arm below,
            // or a hostile peer's oversize reply would meet quorum and retire
            // push-DLQ rows on a report this node never read.
            let body = match crate::capped_body::read_body_capped(
                resp,
                crate::capped_body::push_response_cap(),
            )
            .await
            {
                Ok(bytes) => Ok(bytes),
                Err(e @ crate::capped_body::BodyReadError::TooLarge { .. }) => {
                    return AckOutcome::Fail(push_response_too_large_reason(&e));
                }
                Err(crate::capped_body::BodyReadError::Transport(_)) => Err(()),
            };
            match body.and_then(|bytes| {
                serde_json::from_slice::<serde_json::Value>(&bytes).map_err(|_| ())
            }) {
                Ok(v) => {
                    // sync_push responses don't echo per-memory ids; any
                    // success on a 1-memory push is treated as an ack
                    // unless the response carries an explicit `ids` array
                    // whose content disagrees.
                    if let Some(ids) = v.get("ids").and_then(|v| v.as_array())
                        && !ids.is_empty()
                        && !ids.iter().any(|x| x.as_str() == Some(expected_id))
                    {
                        return AckOutcome::IdDrift;
                    }
                    // #2341 (W1A2-01/02) — a 2xx is NOT proof of application.
                    // Read the receiver's structured report: items the peer
                    // SKIPPED (validation / attestation / namespace-scope
                    // refusals) or counted `unsupported_on_postgres` (the
                    // FED-RQ-01 honest-count subcollections a pg receiver
                    // cannot apply) were NEVER applied, so counting the 2xx
                    // as an ack met W-of-N quorum and retired push-DLQ rows
                    // for writes that do not exist on the peer. Idempotent
                    // no-ops land in the receiver's `noop` counter (never
                    // `skipped`), so replays of already-converged state
                    // still ack cleanly.
                    if let Some(reason) = success_report_non_ack_reason(&v) {
                        return AckOutcome::Fail(reason);
                    }
                    AckOutcome::Ack
                }
                // #9996 (vote V2-9996 C-2) — a 2xx whose body cannot be read is
                // no proof the write was applied: it is a transient non-ack,
                // retried and bounded by `MAX_REPLAY_ATTEMPTS`, never an ack.
                Err(_) => AckOutcome::Fail(
                    crate::dlq_class::DlqErrorClass::PeerRefused
                        .stamp(UNPARSEABLE_SUCCESS_BODY_REASON),
                ),
            }
        }
        Ok(resp) => {
            // #1579 B5 — drain the error body before classifying the
            // failure so hyper can return the pooled connection to the
            // keep-alive pool. Dropping a `Response` with an unread
            // body tears the connection down, and the next POST to the
            // same peer pays a fresh mTLS handshake (~4.3×RTT measured
            // on do-1461 — the mechanism behind the 0.3s/row serial
            // DLQ-replay floor during error regimes like the #1578
            // 429 era). #4033 — the drain is BOUNDED: an honest error
            // envelope is small and drains in microseconds, but a hostile
            // peer's endless error body stops at the push-response cap (the
            // connection is then dropped rather than pooled — the correct
            // trade against unbounded allocation).
            let status = resp.status();
            drain_push_response_capped(resp).await;
            // #1544 — classify a 429 as a retryable THROTTLE (status-precise,
            // not a string-match on the reason) so the push-DLQ replayer can
            // avoid burning a quarantine attempt on a quota window that resets
            // on its own. Every other non-2xx stays a `Fail`.
            let reason = http_status_reason(status);
            if status == reqwest::StatusCode::TOO_MANY_REQUESTS {
                AckOutcome::Throttled(reason)
            } else {
                AckOutcome::Fail(reason)
            }
        }
        // #2672 — a transport failure carries no HTTP status; class it
        // structurally as `network` rather than letting the reqwest error's
        // text (which can embed a port number like `:4001`) be substring-read
        // as a `400`-class permanent failure. #3710 — the reqwest error is
        // CLASSIFIED at this origin (`timeout` / `connect` / `http_<n>` / …)
        // and never rendered: its Display names the full request URL, and
        // this string reaches 28 log lines and the stored
        // `federation_push_dlq.last_error`.
        Err(e) => AckOutcome::Fail(
            crate::dlq_class::DlqErrorClass::Network
                .stamp(&crate::url_display::network_failure(&e)),
        ),
    }
}

/// #4033 — the typed non-ack reason for a push response that exceeded the
/// capped reader's bound. Stamped `Other` (a retryable-then-quarantined
/// class): the peer answered, but with a body this node refuses to hold.
pub(super) fn push_response_too_large_reason(e: &crate::capped_body::BodyReadError) -> String {
    crate::dlq_class::DlqErrorClass::Other.stamp(&e.to_string())
}

/// #4033 — drain a non-2xx push response for keep-alive reuse, holding at
/// most the push-response cap. The body is discarded either way; a
/// transport or oversize error simply ends the drain.
pub(super) async fn drain_push_response_capped(resp: reqwest::Response) {
    // DISCARD (ERRORS-19): the body is diagnostic-only; the verdict is the
    // status line the caller already took.
    let _ =
        crate::capped_body::read_body_capped(resp, crate::capped_body::push_response_cap()).await;
}

/// POST to a peer with a single retry on transient failure.
///
/// v0.6.2 Patch 2 (S40): v3r26 hermes-tls scenario-40 had node-2 see
/// 499/500 bulk rows. Same scenario on ironclaw-tls passed 500/500/500.
/// Root cause: under W=2/N=4 quorum the leader returns 200 once two peers
/// ack. The third peer's POST runs in the post-quorum detach task. If
/// that POST fails (transient network flap, peer 5xx under concurrent
/// SQLite-mutex contention, TLS handshake reset), it was previously
/// fire-and-forget — the row stayed permanently missing on that peer
/// until a sync-daemon caught it up. The harness runs no sync daemon,
/// so one missed POST = one permanently missing row.
///
/// Fix: retry once on `AckOutcome::Fail`. The Idempotency-Key header
/// ensures a partial-apply race (peer received the first POST but the
/// response was lost) deduplicates to a no-op on the peer side via
/// `insert_if_newer`. `IdDrift` is NOT retried — it indicates the peer
/// semantically disagreed about the id, not a transient failure, so
/// retrying would just observe the same disagreement.
///
/// Quorum contract is unchanged: callers still observe a single
/// `AckOutcome` per peer, now reflecting the best of two attempts.
pub(crate) async fn post_and_classify(
    client: &reqwest::Client,
    peer: &PeerEndpoint,
    body: &crate::outbound_scope::policy::ScopedOutbound,
    expected_id: &str,
    idempotency_key: Option<&str>,
    api_key: Option<&str>,
    signing_key: Option<&ed25519_dalek::SigningKey>,
) -> AckOutcome {
    match post_once(
        client,
        peer,
        body,
        expected_id,
        idempotency_key,
        api_key,
        signing_key,
    )
    .await
    {
        AckOutcome::Ack => AckOutcome::Ack,
        AckOutcome::IdDrift => AckOutcome::IdDrift,
        // #1544 — a throttle (429) is not a transient network flap; a
        // 250ms retry won't clear a quota window. Pass it straight
        // through (like `IdDrift`) so the DLQ replayer handles the
        // back-off-until-window-rolls semantics instead.
        AckOutcome::Throttled(reason) => AckOutcome::Throttled(reason),
        AckOutcome::Fail(first_reason) => {
            tokio::time::sleep(FANOUT_RETRY_BACKOFF).await;
            match post_once(
                client,
                peer,
                body,
                expected_id,
                idempotency_key,
                api_key,
                signing_key,
            )
            .await
            {
                AckOutcome::Ack => {
                    tracing::debug!(
                        "federation: peer POST retry succeeded for {expected_id} (first attempt: {first_reason})"
                    );
                    crate::metrics::registry()
                        .federation_fanout_retry_total
                        .with_label_values(&["ok"])
                        .inc();
                    AckOutcome::Ack
                }
                AckOutcome::IdDrift => {
                    crate::metrics::registry()
                        .federation_fanout_retry_total
                        .with_label_values(&["id_drift"])
                        .inc();
                    AckOutcome::IdDrift
                }
                AckOutcome::Fail(retry_reason) => {
                    crate::metrics::registry()
                        .federation_fanout_retry_total
                        .with_label_values(&["fail"])
                        .inc();
                    // v1.0.0 #2672 — RE-STAMP so the typed class tag stays
                    // LEADING. Concatenating two already-stamped reasons
                    // buried both tags mid-string, which would have made the
                    // combined row read as UNTAGGED and fall through to the
                    // legacy substring classifier — re-opening the exact
                    // peer-steering surface this fix closes (a 2xx non-ack
                    // reason carries the peer's own count). The RETRY's class
                    // is the most recent observation and therefore the row's
                    // class; both human details are preserved verbatim.
                    let class = crate::dlq_class::class_of(&retry_reason);
                    AckOutcome::Fail(class.stamp(&format!(
                        "first: {}; retry: {}",
                        crate::dlq_class::detail_of(&first_reason),
                        crate::dlq_class::detail_of(&retry_reason)
                    )))
                }
                // #1544 — the retry surfaced a throttle (429); propagate it
                // as `Throttled` so the DLQ replayer applies back-off rather
                // than burning a quarantine attempt.
                AckOutcome::Throttled(retry_reason) => {
                    crate::metrics::registry()
                        .federation_fanout_retry_total
                        .with_label_values(&["throttled"])
                        .inc();
                    AckOutcome::Throttled(retry_reason)
                }
            }
        }
    }
}

/// #2667 — the SINGLE implementation of the federation push-DLQ landing pass,
/// the #933 (store) / #2498 (delete) pattern now applied to EVERY fanout lane.
/// For each dispatched peer that did NOT ack inside the deadline (explicit
/// `Fail`/`Throttled` outcomes AND deadline-evicted tasks whose outcome was
/// never observed), enqueue a `federation_push_dlq` row keyed on `dlq_key` so
/// `replay_federation_push_dlq` re-POSTs `body` when the peer recovers.
///
/// Pre-#2667 ONLY the store + delete lanes did this; the other 11
/// `broadcast_*_quorum` lanes emitted a lone `tracing::warn!` and then dropped
/// the failure — permanent, silent replica divergence, including governance
/// (`namespace_meta`) and authority (`pending` / `pending_decision` /
/// checkpoint-resolution / action-transition) state that the anti-entropy
/// catch-up loop — which pulls MEMORY rows only — never reconciles.
///
/// ## DLQ key contract (`dlq_key` → `federation_push_dlq.memory_id`)
///
/// The DLQ row upserts on `(memory_id, peer_id)` (last-failure-wins) and the
/// replay worker's #2716 restore-race guard consults `row.memory_id` as a
/// LIVE-memory lookup ONLY for delete-shaped payloads (`payload_is_delete`):
///
/// - `store` + `delete` pass the BARE memory id: the delete lane's guard needs
///   the real id, and their documented store-then-delete last-wins collision is
///   deliberate (the newer delete supersedes a superseded pending store).
/// - every OTHER lane passes a LANE-PREFIXED key (`archive:{id}`,
///   `link:{s}:{t}:{rel}`, `namespace_meta:{ns}`,
///   `action_transition:{id}:{to}:{ts}`, …). The `:`-bearing prefix can NEVER
///   collide with a bare memory UUID (a store/delete row) nor with another
///   lane's rows, so distinct pending ops on the same subject never clobber
///   each other's `payload_json`. It is also load-bearing for `consolidate`:
///   its legacy-mode body carries `deletions[]`, so a BARE `new_mem.id` key
///   would trip `payload_is_delete`, the guard would find `new_mem.id` LIVE,
///   and the whole consolidation would be SUPERSEDED (never replayed). The
///   prefix makes the guard's lookup miss → the replay proceeds.
///
/// Best-effort: a sink error NEVER propagates — the local write already
/// committed and the quorum verdict is already computed. `expected_id` on the
/// replay POST is inert for these subcollection lanes (a `sync_push` 200 body
/// carries no per-item `ids` echo), so a synthetic `dlq_key` is safe there.
pub(crate) async fn land_push_failures(
    config: &FederationConfig,
    tracker: &AckTracker,
    plan: &crate::outbound_scope::dispatch::DispatchPlan,
    explicit_failures: Vec<(String, String)>,
    dlq_key: &str,
    lane: &str,
) {
    let Some(sink) = config.dlq_sink.as_ref() else {
        return;
    };
    let acked = tracker.acked_peer_ids();
    let explicit_map: std::collections::HashMap<String, String> =
        explicit_failures.into_iter().collect();
    // #9996 — only admitted peers can have a row, and only with the body cut
    // to their scope.
    for (peer, scoped) in plan.admitted() {
        let peer_id = &peer.id;
        if acked.contains(peer_id) {
            continue;
        }
        // #2672 — DELIBERATELY left untagged. A deadline eviction is a fixed
        // LOCAL literal with no peer-derived bytes and no digits, so it can
        // never satisfy the legacy `LIKE '%429%'` arm nor any digit-keyed
        // classifier token. What the class tag must cover is every reason that
        // can EMBED peer-supplied data (the HTTP status line, the 2xx
        // non-ack counts, the transport error) — those are stamped at the
        // point they are minted, in `post_once` /
        // `success_report_non_ack_reason`. Keeping this literal verbatim also
        // preserves the exact-match `last_error == "deadline_exceeded"`
        // contract the #2498 / #2667 lane suites pin.
        let reason = explicit_map
            .get(peer_id)
            .cloned()
            .unwrap_or_else(|| DEADLINE_EXCEEDED_REASON.to_string());
        if let Err(e) = sink
            .enqueue_push_failure(dlq_key, peer_id, scoped.stored(), &reason)
            .await
        {
            const M_DLQ_ERR: &str = "federation: failed to enqueue push-failure DLQ row";
            tracing::warn!(target: crate::constants::PUSH_DLQ_TRACE_TARGET, dlq_key = %dlq_key, peer_id = %peer_id, lane = %lane, error = %e, "{M_DLQ_ERR}");
        } else {
            const M_DLQ_OK: &str = "federation: enqueued push-failure DLQ row";
            tracing::info!(target: crate::constants::PUSH_DLQ_TRACE_TARGET, dlq_key = %dlq_key, peer_id = %peer_id, reason = %reason, lane = %lane, "{M_DLQ_OK}");
        }
    }
}

/// Build per-peer single-key DLQ payload entries from a [`DispatchPlan`].
pub(crate) fn single_key_dlq_entries(
    plan: &crate::outbound_scope::dispatch::DispatchPlan,
    dlq_key: &str,
) -> std::collections::HashMap<String, Vec<(String, serde_json::Value)>> {
    plan.admitted()
        .map(|(peer, scoped)| {
            (
                peer.id.clone(),
                vec![(dlq_key.to_string(), scoped.stored().clone())],
            )
        })
        .collect()
}

async fn enqueue_dlq_entries_for_peer(
    sink: &dyn crate::push_dlq::sink::FederationDlqSink,
    peer_id: &str,
    entries: &[(String, serde_json::Value)],
    reason: &str,
    lane: &str,
) {
    for (dlq_key, payload) in entries {
        if let Err(e) = sink
            .enqueue_push_failure(dlq_key, peer_id, payload, reason)
            .await
        {
            const M_DLQ_ERR: &str = "federation: failed to enqueue push-failure DLQ row";
            tracing::warn!(target: crate::constants::PUSH_DLQ_TRACE_TARGET, dlq_key = %dlq_key, peer_id = %peer_id, lane = %lane, error = %e, "{M_DLQ_ERR}");
        } else {
            const M_DLQ_OK: &str = "federation: enqueued push-failure DLQ row";
            tracing::info!(target: crate::constants::PUSH_DLQ_TRACE_TARGET, dlq_key = %dlq_key, peer_id = %peer_id, reason = %reason, lane = %lane, "{M_DLQ_OK}");
        }
    }
}

/// `#10830` (`PERF-P0-4`) — unified bounded quorum fan-out and post-quorum
/// drain helper shared by every `broadcast_*_quorum` lane and control-plane
/// broadcast (`rewind_intent`, `fleet_record_stop`).
///
/// Guarantees:
/// 1. Each peer POST acquires a non-blocking permit from its per-peer
///    [`super::fanout_control::FanoutControl`] `Semaphore`; saturated peers
///    divert directly to the push DLQ without spawning unbounded tasks.
/// 2. When quorum is met early, still-in-flight healthy stragglers are NOT
///    pre-enqueued into the push DLQ; instead, a `TaskTracker`-tracked drainer
///    awaits them and enqueues to DLQ ONLY on actual failure, post-quorum
///    timeout, or `SIGTERM`/`SIGINT` shutdown cancellation.
/// 3. When the quorum deadline expires before quorum is met, timed-out peers
///    land `deadline_exceeded` in the push DLQ synchronously before return
///    (preserving the `#2498`/`#2667` contract) while any remaining tasks are
///    still tracked and cancelled cleanly on shutdown.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn execute_quorum_fanout(
    config: &FederationConfig,
    plan: &crate::outbound_scope::dispatch::DispatchPlan,
    expected_id: &str,
    idempotency_key: Option<&str>,
    mut dlq_entries_by_peer: std::collections::HashMap<String, Vec<(String, serde_json::Value)>>,
    lane: &str,
    emit_drop_metrics: bool,
) -> Result<AckTracker, crate::replication::QuorumError> {
    use std::collections::HashSet;
    use std::sync::Arc;
    use std::time::{Duration, Instant};

    use super::ack::TRACKER_ARC_STILL_REFERENCED;
    use super::fanout_control::{
        FanoutControl, PEER_FANOUT_SATURATED_REASON, SHUTDOWN_INTERRUPTED_REASON,
    };
    use crate::peer_tasks::PeerTasks;
    use crate::replication::QuorumError;

    let control = FanoutControl::current();
    let now = Instant::now();
    let tracker = Arc::new(tokio::sync::Mutex::new(AckTracker::new(
        config.policy.clone(),
        now,
    )));
    {
        let mut guard = tracker.lock().await;
        guard.record_local();
        plan.record_quorum_scope(&mut guard, lane);
    }

    let mut joins: PeerTasks<(String, AckOutcome)> = PeerTasks::new();
    let mut explicit_failures: Vec<(String, String)> = Vec::new();
    let mut in_flight_peers: HashSet<String> = HashSet::new();

    for (peer, scoped) in plan.admitted() {
        let Some(permit) = control.try_acquire_peer_permit(&peer.id) else {
            const M_SAT: &str = "federation: per-peer outbound fanout semaphore saturated; diverting directly to push DLQ";
            tracing::warn!(target: crate::constants::SYNC_TRACE_TARGET, peer_id = %peer.id, lane = %lane, expected_id = %expected_id, "{M_SAT}");
            explicit_failures.push((peer.id.clone(), PEER_FANOUT_SATURATED_REASON.to_string()));
            continue;
        };
        let client = config.client.clone();
        let endpoint = peer.clone();
        let peer_id = peer.id.clone();
        let payload = scoped.clone();
        let target = expected_id.to_string();
        let idem = idempotency_key.map(str::to_string);
        let api_key = config.api_key.clone();
        let signing_key = config.signing_key.clone();
        in_flight_peers.insert(peer.id.clone());
        joins.spawn(peer.id.clone(), async move {
            let _permit = permit;
            let outcome = post_and_classify(
                &client,
                &endpoint,
                &payload,
                &target,
                idem.as_deref(),
                api_key.as_deref(),
                signing_key.as_deref(),
            )
            .await;
            (peer_id, outcome)
        });
    }

    let deadline = now + config.policy.ack_timeout;
    let mut exited_early_on_quorum = false;
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            break;
        }
        match tokio::time::timeout(remaining, joins.join_next()).await {
            Ok(Some(Ok((peer_id, AckOutcome::Ack)))) => {
                in_flight_peers.remove(&peer_id);
                dlq_entries_by_peer.remove(&peer_id);
                tracker.lock().await.record_peer_ack(peer_id);
            }
            Ok(Some(Ok((peer_id, AckOutcome::IdDrift)))) => {
                in_flight_peers.remove(&peer_id);
                explicit_failures.push((
                    peer_id.clone(),
                    crate::dlq_class::DlqErrorClass::IdDrift
                        .stamp("fanout observed id_drift on peer ack"),
                ));
                tracker.lock().await.record_id_drift(peer_id);
            }
            Ok(Some(Ok((peer_id, AckOutcome::Fail(reason) | AckOutcome::Throttled(reason))))) => {
                in_flight_peers.remove(&peer_id);
                const M_PEER_FAIL: &str = "federation: peer failed during quorum fanout";
                tracing::warn!(peer_id = %peer_id, lane = %lane, expected_id = %expected_id, reason = %reason, "{M_PEER_FAIL}");
                explicit_failures.push((peer_id, reason));
            }
            Ok(Some(Err(e))) => {
                in_flight_peers.remove(&e.peer_id);
                const M_JOIN_ERR: &str = "federation: peer join error during quorum fanout";
                tracing::warn!(lane = %lane, error = %e, "{M_JOIN_ERR}");
                explicit_failures.push((e.peer_id, "task_failed".to_string()));
            }
            Ok(None) | Err(_) => break,
        }
        if tracker.lock().await.is_quorum_met(Instant::now()) {
            exited_early_on_quorum = true;
            break;
        }
    }

    let tracker = Arc::try_unwrap(tracker)
        .map_err(|_| QuorumError::LocalWriteFailed {
            detail: TRACKER_ARC_STILL_REFERENCED.to_string(),
        })?
        .into_inner();

    // Always land failures already observed inside the quorum window.
    if let Some(sink) = config.dlq_sink.as_ref() {
        for (peer_id, reason) in explicit_failures {
            if let Some(entries) = dlq_entries_by_peer.remove(&peer_id) {
                enqueue_dlq_entries_for_peer(sink.as_ref(), &peer_id, &entries, &reason, lane)
                    .await;
            }
        }
        // When quorum timed out (not an early quorum exit), land `deadline_exceeded`
        // synchronously before returning so callers/tests observe durable DLQ rows.
        if !exited_early_on_quorum {
            for peer_id in &in_flight_peers {
                if let Some(entries) = dlq_entries_by_peer.remove(peer_id) {
                    enqueue_dlq_entries_for_peer(
                        sink.as_ref(),
                        peer_id,
                        &entries,
                        DEADLINE_EXCEEDED_REASON,
                        lane,
                    )
                    .await;
                }
            }
        }
    }

    // Track remaining post-quorum stragglers on the `TaskTracker` so shutdown
    // drains them cleanly and DLQ rows are enqueued ONLY on actual failure,
    // post-quorum timeout, or shutdown cancellation.
    if !joins.is_empty() {
        let dlq_sink = config.dlq_sink.clone();
        let pending_dlq: std::collections::HashMap<String, Vec<(String, serde_json::Value)>> =
            if exited_early_on_quorum {
                dlq_entries_by_peer
                    .into_iter()
                    .filter(|(peer_id, _)| in_flight_peers.contains(peer_id))
                    .collect()
            } else {
                std::collections::HashMap::new()
            };
        let cancel = control.cancel_token().clone();
        let drain_budget = config.policy.ack_timeout.max(Duration::from_secs(5));
        let lane_owned = lane.to_string();
        let target_owned = expected_id.to_string();
        let _drain_handle = control.tracker().spawn(async move {
            let mut pending_dlq = pending_dlq;
            let drain_deadline = Instant::now() + drain_budget;
            let mut terminal_reason: Option<&'static str> = None;
            loop {
                if joins.is_empty() {
                    break;
                }
                let remaining = drain_deadline.saturating_duration_since(Instant::now());
                if remaining.is_zero() {
                    joins.abort_all();
                    terminal_reason = Some(DEADLINE_EXCEEDED_REASON);
                    break;
                }
                tokio::select! {
                    biased;
                    () = cancel.cancelled() => {
                        joins.abort_all();
                        terminal_reason = Some(SHUTDOWN_INTERRUPTED_REASON);
                        break;
                    }
                    res = tokio::time::timeout(remaining, joins.join_next()) => {
                        match res {
                            Ok(Some(Ok((peer_id, AckOutcome::Ack)))) => {
                                pending_dlq.remove(&peer_id);
                                tracing::debug!(peer_id = %peer_id, lane = %lane_owned, "federation: post-quorum ack");
                            }
                            Ok(Some(Ok((peer_id, AckOutcome::IdDrift)))) => {
                                const M_PQ_DRIFT: &str = "federation: post-quorum id-drift";
                                tracing::warn!(peer_id = %peer_id, lane = %lane_owned, "{M_PQ_DRIFT}");
                                if emit_drop_metrics {
                                    crate::metrics::registry()
                                        .federation_fanout_dropped_total
                                        .with_label_values(&["id_drift"])
                                        .inc();
                                }
                                if let Some(sink) = dlq_sink.as_ref()
                                    && let Some(entries) = pending_dlq.remove(&peer_id)
                                {
                                    let reason = crate::dlq_class::DlqErrorClass::IdDrift
                                        .stamp("post-quorum id_drift on peer ack");
                                    enqueue_dlq_entries_for_peer(sink.as_ref(), &peer_id, &entries, &reason, &lane_owned).await;
                                }
                            }
                            Ok(Some(Ok((peer_id, AckOutcome::Fail(reason) | AckOutcome::Throttled(reason))))) => {
                                const M_PQ_FAIL: &str = "federation: post-quorum peer did not ack";
                                tracing::warn!(peer_id = %peer_id, lane = %lane_owned, expected_id = %target_owned, reason = %reason, "{M_PQ_FAIL}");
                                if emit_drop_metrics {
                                    crate::metrics::registry()
                                        .federation_fanout_dropped_total
                                        .with_label_values(&["peer_fail"])
                                        .inc();
                                }
                                if let Some(sink) = dlq_sink.as_ref()
                                    && let Some(entries) = pending_dlq.remove(&peer_id)
                                {
                                    enqueue_dlq_entries_for_peer(sink.as_ref(), &peer_id, &entries, &reason, &lane_owned).await;
                                }
                            }
                            Ok(Some(Err(e))) => {
                                const M_PQ_JOIN: &str = "federation: post-quorum join error";
                                tracing::warn!(lane = %lane_owned, expected_id = %target_owned, error = %e, "{M_PQ_JOIN}");
                                if emit_drop_metrics {
                                    crate::metrics::registry()
                                        .federation_fanout_dropped_total
                                        .with_label_values(&["join_error"])
                                        .inc();
                                }
                                if let Some(sink) = dlq_sink.as_ref()
                                    && let Some(entries) = pending_dlq.remove(&e.peer_id)
                                {
                                    enqueue_dlq_entries_for_peer(sink.as_ref(), &e.peer_id, &entries, "task_failed", &lane_owned).await;
                                }
                            }
                            Ok(None) => break,
                            Err(_) => {
                                joins.abort_all();
                                terminal_reason = Some(DEADLINE_EXCEEDED_REASON);
                                break;
                            }
                        }
                    }
                }
            }
            if let (Some(reason), Some(sink)) = (terminal_reason, dlq_sink.as_ref()) {
                for (peer_id, entries) in pending_dlq {
                    enqueue_dlq_entries_for_peer(
                        sink.as_ref(),
                        &peer_id,
                        &entries,
                        reason,
                        &lane_owned,
                    )
                    .await;
                }
            }
        });
    }

    Ok(tracker)
}
