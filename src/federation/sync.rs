// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Quorum-broadcast fan-out logic: post_once, post_and_classify,
//! broadcast_*_quorum, bulk_catchup_push.

use crate::models::field_names;
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::sync::Mutex;

use crate::federation::identity::chain::CHAIN_HEADER;
use crate::federation::identity::credential::CREDENTIAL_HEADER;
use crate::federation::identity::outbound;
use crate::models::{Memory, MemoryLink, NamespaceMetaEntry, PendingAction, PendingDecision};
use crate::replication::{AckTracker, QuorumError};

use super::peer_tasks::PeerTasks;
use super::{FederationConfig, PeerEndpoint};

/// #1558 batch 5 wave 2 — `QuorumError::LocalWriteFailed` detail used
/// at every `Arc::try_unwrap(tracker)` finalise point in this file
/// (one per fanout variant). File-local const; byte-identical detail.
const TRACKER_ARC_STILL_REFERENCED: &str = "tracker arc still referenced at finalise";

#[derive(Debug)]
pub(super) enum AckOutcome {
    Ack,
    IdDrift,
    Fail(String),
    /// #1544 — the peer refused with a retryable THROTTLE (HTTP 429),
    /// e.g. a per-agent / federation quota window that resets on its
    /// own. Distinct from [`AckOutcome::Fail`] so the push-DLQ replayer
    /// does NOT burn a `MAX_REPLAY_ATTEMPTS` quarantine attempt on a
    /// transient throttle — the row stays pending and converges once the
    /// window rolls. For quorum/fanout purposes a throttle is a non-ack,
    /// handled identically to `Fail` (the row is enqueued to the DLQ).
    Throttled(String),
}

/// #9996 (vote V2-9996 C-2) — the reason detail stamped when a peer answers
/// 2xx with a body that is not JSON. One named constant so the tests pin it.
pub const UNPARSEABLE_SUCCESS_BODY_REASON: &str =
    "peer 2xx with an unparseable body (not proof of apply)";

/// Canonical `AckOutcome` reason for a non-2xx peer response. One named
/// helper so the `"http {status}"` shape lives in exactly one place
/// (pm-v3.1 no-scattered-literals discipline).
///
/// v1.0.0 #2672 — the string is now prefixed with the TYPED
/// [`DlqErrorClass`](super::dlq_class::DlqErrorClass) tag derived from the
/// REAL status line, so the push-DLQ retry/label logic reads a structural
/// discriminant instead of grepping this prose for `429`/`400`/`401`. The
/// human text is unchanged and follows the tag verbatim.
fn http_status_reason(status: reqwest::StatusCode) -> String {
    super::dlq_class::DlqErrorClass::from_http_status(status.as_u16())
        .stamp(&format!("http {status}"))
}

/// #3148 — the wire header marking a batched S40 catch-up POST, so the
/// receiver can tell an idempotent catch-up replay from a per-row fanout.
/// One named const (pm-v3.1 no-scattered-literals discipline).
const CATCHUP_HEADER: &str = "X-Catchup";
/// [`CATCHUP_HEADER`] value for the `bulk_catchup_push` batch lane.
const CATCHUP_HEADER_VALUE_BULK: &str = "bulk";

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
fn build_governed_peer_post(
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
        let sig_header =
            crate::federation::signing::sign_body_with_nonce_header(sk, &body_bytes, &nonce);
        req = req
            .header(crate::federation::signing::SIGNATURE_HEADER, sig_header)
            .header(crate::federation::signing::NONCE_HEADER, nonce);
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
        req = req.header(crate::federation::peer_attestation::PEER_ID_HEADER, peer_id);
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
                tracing::warn!(target: super::SIGNING_TRACE_TARGET, error = %e,
                    "failed to encode outbound federation credential header; omitting");
            }
        }
        // FED-P4d — when the leaf is signed by an intermediate rather than a
        // root, also attach the anchor-first intermediate chain so a peer
        // holding only the root in its trust bundle can verify the full
        // chain. A node holding no intermediates (the P2/P3 one-level case)
        // emits no chain header, so the wire stays byte-identical to pre-P4.
        let intermediates = outbound::current_intermediates();
        match crate::federation::identity::chain::intermediates_to_header_value(&intermediates) {
            Ok(Some(value)) => req = req.header(CHAIN_HEADER, value),
            Ok(None) => {}
            Err(e) => {
                tracing::warn!(target: super::SIGNING_TRACE_TARGET, error = %e,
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
pub(super) async fn post_once(
    client: &reqwest::Client,
    peer: &PeerEndpoint,
    body: &super::outbound_scope::ScopedOutbound,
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
    super::freshness::record_push_outcome(&peer.id, &outcome);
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
            let body = match super::capped_body::read_body_capped(
                resp,
                super::capped_body::push_response_cap(),
            )
            .await
            {
                Ok(bytes) => Ok(bytes),
                Err(e @ super::capped_body::BodyReadError::TooLarge { .. }) => {
                    return AckOutcome::Fail(push_response_too_large_reason(&e));
                }
                Err(super::capped_body::BodyReadError::Transport(_)) => Err(()),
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
                    super::dlq_class::DlqErrorClass::PeerRefused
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
            super::dlq_class::DlqErrorClass::Network
                .stamp(&crate::url_display::network_failure(&e)),
        ),
    }
}

/// #4033 — the typed non-ack reason for a push response that exceeded the
/// capped reader's bound. Stamped `Other` (a retryable-then-quarantined
/// class): the peer answered, but with a body this node refuses to hold.
fn push_response_too_large_reason(e: &super::capped_body::BodyReadError) -> String {
    super::dlq_class::DlqErrorClass::Other.stamp(&e.to_string())
}

/// #4033 — drain a non-2xx push response for keep-alive reuse, holding at
/// most the push-response cap. The body is discarded either way; a
/// transport or oversize error simply ends the drain.
async fn drain_push_response_capped(resp: reqwest::Response) {
    // DISCARD (ERRORS-19): the body is diagnostic-only; the verdict is the
    // status line the caller already took.
    let _ =
        super::capped_body::read_body_capped(resp, super::capped_body::push_response_cap()).await;
}

/// #2341 (W1A2-01/02) — inspect a 2xx receiver report and return the
/// non-ack reason when the peer's own envelope says items were NOT applied.
///
/// Non-ack triggers (fail-closed on the receiver's own admission):
/// - `unsupported_on_postgres > 0` — the FED-RQ-01 postgres receiver
///   honestly counts subcollections it cannot apply
///   (archives/restores/pendings/decisions/namespace-meta/checkpoints);
///   a 2xx carrying that count is a structural non-apply for this peer.
/// - `skipped > 0` — the receiver refused items (validation failure,
///   per-write attestation refusal, #1934 namespace-scope refusal, or a
///   substrate error). Idempotent replays land `noop`, never `skipped`: that
///   includes a re-delivery of an APPLIED action transition (#4204: its
///   durably recorded identity, bound to the op by a digest of its signed
///   bytes, makes it an acked noop that re-applies nothing). An action
///   TRANSITION whose CAS misses is `skipped` (#4024: a miss does not prove
///   the op was applied, so it must stay un-acked and be retried), and so is
///   one whose `(action_id, signer, nonce)` identity is recorded for a DIFFERENT op
///   (an identity collision, never a noop) or whose nonce is not 16 bytes.
///
/// Everything else stays an ack: absent counters (legacy peers / plain
/// 2xx bodies) keep the backward-compatible posture, and
/// `checkpoints_conflicted` (first-resolution-wins convergence — the
/// local resolution is KEPT by design) is deliberately not a non-ack.
/// The 429 quota leg never reaches this function (`Throttled` is
/// classified status-precise before the body parse).
pub(super) fn success_report_non_ack_reason(v: &serde_json::Value) -> Option<String> {
    let count = |key: &str| v.get(key).and_then(serde_json::Value::as_u64).unwrap_or(0);
    let unsupported = count(crate::handlers::UNSUPPORTED_ON_POSTGRES_FIELD);
    let skipped = count(crate::handlers::SKIPPED_FIELD);
    // v1.0.0 #2672 — `unsupported` and `skipped` are integers the PEER
    // chooses, read verbatim out of its own response body. Pre-fix they were
    // interpolated into a bare prose string that `reset_throttled_quarantine`
    // (`LIKE '%429%'`) and `classify_quarantine_cause` (`contains("429")`)
    // then read as CONTROL SIGNALS — so `{"skipped": 429}` on an HTTP 200
    // reset the row's attempt budget forever and defeated the #1544
    // quarantine ceiling. The counts stay in the DIAGNOSTIC text (they are
    // genuinely useful), but the retry/label decision now comes from the
    // typed class tag written FIRST, which no peer byte can reach.
    if unsupported > 0 {
        return Some(
            super::dlq_class::DlqErrorClass::PeerUnsupported.stamp(&format!(
                "peer 2xx but {unsupported} item(s) {} (not applied on this peer)",
                crate::handlers::UNSUPPORTED_ON_POSTGRES_FIELD
            )),
        );
    }
    if skipped > 0 {
        return Some(super::dlq_class::DlqErrorClass::PeerRefused.stamp(&format!(
            "peer 2xx but {skipped} item(s) skipped (refused/not applied by receiver)"
        )));
    }
    None
}

/// Backoff before the single retry attempt in [`post_and_classify`].
/// Short enough to fit both attempts inside the default 2s ack deadline
/// plus the per-request client timeout; long enough to let a transient
/// peer-side SQLite-mutex contention or network flap clear.
pub(super) const FANOUT_RETRY_BACKOFF: Duration = Duration::from_millis(250);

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
pub(super) async fn post_and_classify(
    client: &reqwest::Client,
    peer: &PeerEndpoint,
    body: &super::outbound_scope::ScopedOutbound,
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
                    let class = super::dlq_class::class_of(&retry_reason);
                    AckOutcome::Fail(class.stamp(&format!(
                        "first: {}; retry: {}",
                        super::dlq_class::detail_of(&first_reason),
                        super::dlq_class::detail_of(&retry_reason)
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

/// #2667 — reason stamped on a `federation_push_dlq` row when a peer never
/// acked inside the deadline and no explicit per-peer failure was observed
/// (the task was deadline-evicted before it reported an outcome).
pub(super) const DEADLINE_EXCEEDED_REASON: &str = "deadline_exceeded";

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
pub(super) async fn land_push_failures(
    config: &FederationConfig,
    tracker: &AckTracker,
    plan: &super::outbound_scope::DispatchPlan,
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
            tracing::warn!(
                target: super::push_dlq::PUSH_DLQ_TRACE_TARGET,
                dlq_key = %dlq_key,
                peer_id = %peer_id,
                lane = %lane,
                "federation: failed to enqueue {lane} push-failure DLQ row for peer \
                 {peer_id} on {dlq_key}: {e}",
            );
        } else {
            tracing::info!(
                target: super::push_dlq::PUSH_DLQ_TRACE_TARGET,
                dlq_key = %dlq_key,
                peer_id = %peer_id,
                reason = %reason,
                lane = %lane,
                "federation: enqueued {lane} push-failure DLQ row for peer {peer_id} \
                 on {dlq_key} (reason: {reason})",
            );
        }
    }
}

/// Fan out a just-committed memory to every configured peer. Returns
/// an `AckTracker` whose `finalise()` you then call against the
/// deadline to get the quorum outcome.
///
/// The local node's commit is recorded as soon as this function is
/// called — callers pass in a memory that has already been persisted
/// locally. Roll-back semantics on quorum failure are handled by the
/// caller (see `handlers::create_memory` for the HTTP path contract).
pub async fn broadcast_store_quorum(
    config: &FederationConfig,
    mem: &Memory,
) -> Result<AckTracker, QuorumError> {
    broadcast_store_quorum_with_embedding(config, mem, None).await
}

/// #1566 / #1579 B1 — [`broadcast_store_quorum`] variant that ships
/// the source-side embedding vector alongside the memory row
/// (embed-once-replicate-vector). When `shipped` is `Some`, the push
/// body carries an `embeddings: [ShippedEmbedding]` array INSIDE the
/// signed payload so dim-matching receivers store the vector directly
/// instead of re-embedding (~1s/row via ollama, paid up to 9× across
/// the fleet pre-#1566). `None` preserves the exact pre-#1566 wire
/// bytes (no `embeddings` key at all) — older peers and embedder-less
/// senders are unaffected.
///
/// # Errors
///
/// Returns `QuorumError::LocalWriteFailed` if the internal tracker Arc
/// cannot be unwrapped (only occurs under a pathological detach race).
pub async fn broadcast_store_quorum_with_embedding(
    config: &FederationConfig,
    mem: &Memory,
    shipped: Option<&super::ShippedEmbedding>,
) -> Result<AckTracker, QuorumError> {
    // #931 (v0.7.0 Track D, 2026-05-20) — entry-line debug + info
    // logs so the silent-bypass case where this function is never
    // called (e.g. `app.federation` resolves to `None` on a path
    // where the handler thought it was `Some`) is immediately
    // distinguishable from "function called but every peer fails".
    // Pre-#931 NO log fired on the happy path at all (only at
    // tracing::warn on a per-peer failure), so the Track D Docker
    // probe couldn't tell whether the broadcast path was even
    // exercised. The wire wording `federation::broadcast: store
    // <mem-id> -> N peer(s)` is pinned by the regression test in
    // `tests/federation_x_api_key.rs::*`. Info-level (not debug) so
    // operators tailing `docker logs alice | grep federation` see
    // it without flipping `RUST_LOG=debug`.
    tracing::info!(
        target: super::SYNC_TRACE_TARGET,
        memory_id = %mem.id,
        namespace = %mem.namespace,
        peer_count = config.peers.len(),
        quorum_w = config.policy.w,
        "federation::broadcast: store {} -> {} peer(s) (quorum W={})",
        mem.id,
        config.peers.len(),
        config.policy.w,
    );
    let now = Instant::now();
    let tracker = Arc::new(Mutex::new(AckTracker::new(config.policy.clone(), now)));
    tracker.lock().await.record_local();

    // #9099 / #3928 — when `AI_MEMORY_FED_SKIP_PRIVATE_PUSH=1`, never push
    // `scope = 'private'` rows outbound to peers.
    if super::peer_reputation::skip_private_push_enabled()
        && super::peer_reputation::is_private_scope(mem)
    {
        tracing::info!(
            target: super::SYNC_TRACE_TARGET,
            memory_id = %mem.id,
            namespace = %mem.namespace,
            "federation::broadcast: skipping outbound push of scope=private memory (#9099)"
        );
        return Ok(Arc::try_unwrap(tracker)
            .expect("tracker has no spawned peer tasks when skipping private push")
            .into_inner());
    }

    let mut body = serde_json::json!({
        (field_names::SENDER_AGENT_ID): config.sender_agent_id,
        "memories": [mem],
        "dry_run": false,
    });
    // #1566 / #1579 B1 — attach the shipped vector inside the signed
    // body. Conditional insertion keeps the wire bytes IDENTICAL to
    // the pre-#1566 shape when no vector is available.
    if let Some(se) = shipped {
        body[field_names::EMBEDDINGS] = serde_json::json!([se]);
    }

    let mut joins: PeerTasks<(String, AckOutcome)> = PeerTasks::new();
    // v0.7.0 Track D #933 — collect the set of peer ids that were
    // dispatched so the DLQ landing pass at the bottom of this
    // function can compute "configured ∖ acked = silently-failed"
    // independent of whether each task reported a Fail outcome
    // (deadline-evicted tasks never report; pre-#933 they were
    // silently lost).
    // #2678 — always collect; the DLQ landing pass below is no longer sal-gated.
    // #9996 — only peers whose outbound scope admits this push get a
    // request, each with the body cut to its scope.
    let plan = super::outbound_scope::DispatchPlan::new(config, &body, "store");
    plan.record_quorum_scope(&mut *tracker.lock().await, "store");
    for (peer, scoped) in plan.admitted() {
        let client = config.client.clone();
        let endpoint = peer.clone();
        let id = peer.id.clone();
        let mem_id = mem.id.clone();
        let payload = scoped.clone();
        let api_key = config.api_key.clone();
        let signing_key = config.signing_key.clone();
        joins.spawn(peer.id.clone(), async move {
            let outcome = post_and_classify(
                &client,
                &endpoint,
                &payload,
                &mem_id,
                Some(&mem_id),
                api_key.as_deref(),
                signing_key.as_deref(),
            )
            .await;
            (id, outcome)
        });
    }

    // v0.7.0 Track D #933 — track per-peer outcomes observed inside
    // the deadline so the DLQ landing pass at the bottom can tell
    // (a) acked peers (skip), (b) explicit-fail peers (DLQ with the
    // failure reason), and (c) deadline-evicted peers (no outcome
    // observed; DLQ with "deadline" as the failure reason). Pre-#933
    // the (c) bucket was silently lost.
    let mut explicit_failures: Vec<(String, String)> = Vec::new();

    // Deadline is computed ONCE here and never re-derived inside the
    // loop. The tracker carries the same deadline internally — passing
    // a single `Instant` through avoids the few-millisecond disagreement
    // that previously caused `finalise()` to reject quorums met 1-2 ms
    // earlier. (#299 item 1.)
    let deadline = now + config.policy.ack_timeout;
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            break;
        }
        match tokio::time::timeout(remaining, joins.join_next()).await {
            Ok(Some(Ok((peer_id, AckOutcome::Ack)))) => {
                tracker.lock().await.record_peer_ack(peer_id);
            }
            Ok(Some(Ok((peer_id, AckOutcome::IdDrift)))) => {
                tracker.lock().await.record_id_drift(peer_id);
            }
            Ok(Some(Ok((peer_id, AckOutcome::Fail(reason) | AckOutcome::Throttled(reason))))) => {
                tracing::warn!("federation: peer {peer_id} failed for {}: {reason}", mem.id);
                explicit_failures.push((peer_id, reason));
            }
            Ok(Some(Err(e))) => {
                tracing::warn!("federation: peer join error: {e}");
            }
            Ok(None) | Err(_) => break, // joinset drained or timed out
        }
        // Early-exit once the tracker says quorum is met — we don't
        // need to wait for stragglers.
        if tracker.lock().await.is_quorum_met(Instant::now()) {
            break;
        }
    }

    // v0.6.0 correctness fix: once quorum is met, DETACH the remaining
    // fanouts into a background task so they complete naturally rather
    // than being aborted mid-flight. Ship-gate run 14 showed each peer
    // receiving only ~50% of burst writes under W=2/N=3 — cause: when
    // peer-B won the ack race, `joins.shutdown().await` aborted the
    // in-flight POST to peer-C, which often reached reqwest's connect
    // phase but never delivered the memory. Net effect: every write
    // landed on leader + exactly one peer, leaving the other peer
    // permanently behind until a sync-daemon (not running in the phase-2
    // harness) caught it up.
    //
    // The spawned fanout tasks do NOT hold the tracker Arc (they only
    // capture client/url/payload/id), so letting them outlive this
    // function does not block the `Arc::try_unwrap` below. Errors inside
    // the detached tasks are logged but otherwise ignored — the caller
    // has already met quorum by the time we detach.
    if !joins.is_empty() {
        // Ultrareview #343: emit a metric on detach-task failures so
        // mesh divergence is observable. The detach task itself is
        // still fire-and-forget — a full shutdown-drain would require
        // plumbing a shared JoinSet into AppState; tracked separately.
        let mem_id = mem.id.clone();
        tokio::spawn(async move {
            while let Some(res) = joins.join_next().await {
                match res {
                    Ok((peer_id, AckOutcome::Ack)) => {
                        tracing::debug!("federation: post-quorum ack from {peer_id}");
                    }
                    Ok((peer_id, AckOutcome::IdDrift)) => {
                        tracing::warn!(
                            "federation: post-quorum id-drift from {peer_id} (peer rewrote id)"
                        );
                        crate::metrics::registry()
                            .federation_fanout_dropped_total
                            .with_label_values(&["id_drift"])
                            .inc();
                    }
                    Ok((peer_id, AckOutcome::Fail(reason) | AckOutcome::Throttled(reason))) => {
                        tracing::warn!(
                            "federation: post-quorum peer {peer_id} did not ack for {mem_id}: {reason}"
                        );
                        crate::metrics::registry()
                            .federation_fanout_dropped_total
                            .with_label_values(&["peer_fail"])
                            .inc();
                    }
                    Err(e) => {
                        tracing::warn!("federation: post-quorum join error for {mem_id}: {e}");
                        crate::metrics::registry()
                            .federation_fanout_dropped_total
                            .with_label_values(&["join_error"])
                            .inc();
                    }
                }
            }
        });
    }

    let tracker = Arc::try_unwrap(tracker)
        .map_err(|_| QuorumError::LocalWriteFailed {
            detail: TRACKER_ARC_STILL_REFERENCED.to_string(),
        })?
        .into_inner();
    // H9 (v0.7.0 round-2) — partial-quorum WARN. When the leader returns
    // success (quorum met) but some configured peers never ack-ed inside
    // the deadline, operators need to see the gap in logs before a
    // follow-up sync cycle catches the lagging peer up. This is the
    // canonical observation point: the tracker is finalised, the peer
    // set is known, and the configured-vs-acked subtraction surfaces
    // exactly which urls fell behind.
    if tracker.finalise(Instant::now()).is_ok() {
        let acked = tracker.acked_peer_ids();
        let mut missing: Vec<String> = plan
            .admitted()
            .map(|(p, _)| p)
            .filter(|p| !acked.contains(&p.id))
            // #3667/#3711 — a log line is a sink: the peer renders as its
            // origin + path (#3675 identity), never its userinfo or query.
            .map(|p| crate::url_display::url_origin_and_path(&p.sync_push_url))
            .collect();
        if !missing.is_empty() {
            missing.sort();
            tracing::warn!(
                memory_id = %mem.id,
                n_missing = missing.len(),
                peer_urls = ?missing,
                "federation: quorum met but {} peer(s) did not ack: {:?}",
                missing.len(),
                missing,
            );
            crate::metrics::registry()
                .federation_partial_quorum_total
                .inc();
        }
    }

    // v0.7.0 Track D #933 — federation push DLQ landing. For every
    // configured peer that did NOT ack inside the deadline (including
    // explicit Fail outcomes AND deadline-evicted tasks whose outcome
    // was never observed), insert a `federation_push_dlq` row so the
    // `replay_federation_push_dlq` worker can re-attempt the push on
    // peer recovery. Pre-#933 these failures were silently lost — see
    // the issue body for the full RCA + reproduction.
    //
    // Best-effort: a sink error never propagates because the local
    // commit already succeeded and the quorum verdict is already
    // computed. Operators observe sink-side errors via the
    // tracing::warn line below + the gauge.
    //
    // #2678 — ungated. Pre-#2678 this branch was sal-only, so the default
    // shipped binary preserved pre-#933 "silently lost" behaviour while
    // migrations created the table and metrics advertised depth=0 healthy.
    // #2667 — via the shared landing pass. Store keeps the BARE memory-id key
    // (documented store-then-delete last-wins collision with the delete lane).
    land_push_failures(config, &tracker, &plan, explicit_failures, &mem.id, "store").await;
    Ok(tracker)
}

/// Fan out a tombstone for `id` to every configured peer via the extended
/// `sync_push` body (`deletions: [id]`). Same quorum contract as
/// `broadcast_store_quorum`: local delete is recorded immediately, peer acks
/// counted against `policy.write_quorum`, deadline enforced, stragglers
/// detached.
///
/// #2498 — every dispatched peer that does not ack inside the deadline also
/// lands a `federation_push_dlq` row (the #933 landing pass, mirrored onto
/// this lane) so a failed erasure is durably recorded and retried instead of
/// vanishing after one `tracing::warn`. See the landing pass at the bottom of
/// this function for the (memory_id, peer_id) upsert-collision analysis.
///
/// # Errors
///
/// Returns `QuorumError::LocalWriteFailed` if the internal tracker Arc cannot
/// be unwrapped (only occurs under a pathological detach race).
pub async fn broadcast_delete_quorum(
    config: &FederationConfig,
    id: &str,
    namespaces: &super::outbound_scope::ItemNamespaces,
) -> Result<AckTracker, QuorumError> {
    delete_quorum(config, std::slice::from_ref(&id), namespaces, Some(id)).await
}

/// Detail of the `LocalWriteFailed` a batched delete returns when the
/// caller hands it more ids than one `sync_push` body may carry (the
/// receiver refuses a `deletions` list above its page size, default
/// [`crate::handlers::MAX_BULK_SIZE`]). The funnel chunks before calling,
/// so this is the fail-closed backstop, never a silent truncation.
pub const DELETE_BATCH_TOO_LARGE: &str = "DELETE_BATCH_TOO_LARGE";

/// One `sync_push` deletion body (the shipped `deletions` array form).
fn deletion_body(config: &FederationConfig, ids: &[&str]) -> serde_json::Value {
    serde_json::json!({
        (field_names::SENDER_AGENT_ID): config.sender_agent_id,
        "memories": [],
        "deletions": ids,
        "dry_run": false,
    })
}

/// #8741 (F4) — fan out up to [`crate::handlers::MAX_BULK_SIZE`] tombstones
/// in ONE `sync_push.deletions` body per peer, with the quorum contract of
/// [`broadcast_delete_quorum`]. A peer that does not ack the chunk gets one
/// DLQ row PER id, each carrying that id's own single-deletion body under the
/// bare memory-id key, so the #2716 restore-race guard and the
/// store-then-delete collision analysis above hold exactly as for the
/// single-id lane. No Idempotency-Key rides on a chunk (the
/// [`bulk_catchup_push`] batched precedent); a replayed deletion is
/// idempotent on the receiver.
/// `decision: chunked tombstone bodies over per-id pushes because N ids x
/// peers round trips is unbounded; per-id DLQ landing keeps the bare-id key`.
///
/// # Errors
///
/// `LocalWriteFailed` naming [`DELETE_BATCH_TOO_LARGE`] for an oversized
/// chunk, or as [`broadcast_delete_quorum`].
pub async fn broadcast_delete_batch_quorum(
    config: &FederationConfig,
    ids: &[String],
    namespaces: &super::outbound_scope::ItemNamespaces,
) -> Result<AckTracker, QuorumError> {
    if ids.len() > crate::handlers::MAX_BULK_SIZE {
        return Err(QuorumError::LocalWriteFailed {
            detail: DELETE_BATCH_TOO_LARGE.to_string(),
        });
    }
    let ids: Vec<&str> = ids.iter().map(String::as_str).collect();
    delete_quorum(config, &ids, namespaces, None).await
}

/// Shared body of the single-id and chunked delete lanes.
async fn delete_quorum(
    config: &FederationConfig,
    ids: &[&str],
    namespaces: &super::outbound_scope::ItemNamespaces,
    idempotency_key: Option<&str>,
) -> Result<AckTracker, QuorumError> {
    let now = Instant::now();
    let tracker = Arc::new(Mutex::new(AckTracker::new(config.policy.clone(), now)));
    tracker.lock().await.record_local();
    let Some(first_id) = ids.first().copied() else {
        // Nothing to erase: the local record is the whole verdict.
        return Arc::try_unwrap(tracker)
            .map_err(|_| QuorumError::LocalWriteFailed {
                detail: TRACKER_ARC_STILL_REFERENCED.to_string(),
            })
            .map(Mutex::into_inner);
    };
    let id = if ids.len() == 1 {
        first_id.to_string()
    } else {
        format!("{first_id} (+{} more)", ids.len() - 1)
    };
    let idempotency_key = idempotency_key.map(str::to_string);
    let mut body = deletion_body(config, ids);
    // #9996 (vote V2-9996 C-1) — the erased ids' namespaces ride the body
    // so each peer's outbound scope is admitted against them.
    namespaces.subset(ids.iter().copied()).annotate(&mut body);

    let mut joins: PeerTasks<(String, AckOutcome)> = PeerTasks::new();
    // #2498 — mirror of the #933 store-lane bookkeeping. Snapshot the
    // dispatched peer ids BEFORE the fanout so the DLQ landing pass at
    // the bottom can compute "dispatched ∖ acked = did-not-converge"
    // independent of whether each task reported an outcome inside the
    // deadline (a deadline-evicted task never reports). Pre-#2498 EVERY
    // delete-lane failure — peer down, deadline elapsed, or a receiver
    // refusal surfaced as `skipped > 0` inside an HTTP 200 and converted
    // to a non-ack by #2341's `success_report_non_ack_reason` — was
    // `tracing::warn`-only and then vanished: nothing retried it, so the
    // replica kept a row the origin erased, permanently and silently,
    // and could later LWW-resurrect it.
    // #2717 — always collect; the delete-lane DLQ landing pass below is no
    // longer sal-gated (mirrors the #2678/#2681 store-lane un-gating).
    // #9996 — only peers whose outbound scope admits this push get a
    // request, each with the body cut to its scope.
    let plan = super::outbound_scope::DispatchPlan::new(config, &body, "delete");
    plan.record_quorum_scope(&mut *tracker.lock().await, "delete");
    for (peer, scoped) in plan.admitted() {
        let client = config.client.clone();
        let endpoint = peer.clone();
        let peer_id = peer.id.clone();
        let payload = scoped.clone();
        let target_id = first_id.to_string();
        let key = idempotency_key.clone();
        let api_key = config.api_key.clone();
        let signing_key = config.signing_key.clone();
        joins.spawn(peer.id.clone(), async move {
            let outcome = post_and_classify(
                &client,
                &endpoint,
                &payload,
                &target_id,
                key.as_deref(),
                api_key.as_deref(),
                signing_key.as_deref(),
            )
            .await;
            (peer_id, outcome)
        });
    }

    // #2498 — per-peer outcomes observed INSIDE the deadline, so the
    // landing pass below can distinguish (a) acked peers (skip), (b)
    // explicit-fail peers (DLQ with the peer's own failure reason), and
    // (c) deadline-evicted peers whose task never reported (DLQ with
    // `deadline_exceeded`). Byte-identical bookkeeping to the store lane.
    let mut explicit_failures: Vec<(String, String)> = Vec::new();

    let deadline = now + config.policy.ack_timeout;
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            break;
        }
        match tokio::time::timeout(remaining, joins.join_next()).await {
            Ok(Some(Ok((peer_id, AckOutcome::Ack)))) => {
                tracker.lock().await.record_peer_ack(peer_id);
            }
            Ok(Some(Ok((peer_id, AckOutcome::IdDrift)))) => {
                tracker.lock().await.record_id_drift(peer_id);
            }
            Ok(Some(Ok((peer_id, AckOutcome::Fail(reason) | AckOutcome::Throttled(reason))))) => {
                tracing::warn!("federation: delete peer {peer_id} failed for {id}: {reason}");
                explicit_failures.push((peer_id, reason));
            }
            Ok(Some(Err(e))) => {
                tracing::warn!("federation: delete peer join error: {e}");
            }
            Ok(None) | Err(_) => break,
        }
        if tracker.lock().await.is_quorum_met(Instant::now()) {
            break;
        }
    }

    if !joins.is_empty() {
        tokio::spawn(async move {
            while let Some(res) = joins.join_next().await {
                if let Ok((peer_id, AckOutcome::Fail(reason) | AckOutcome::Throttled(reason))) = res
                {
                    tracing::debug!(
                        "federation: post-quorum delete peer {peer_id} did not ack: {reason}"
                    );
                }
            }
        });
    }

    let tracker = Arc::try_unwrap(tracker)
        .map_err(|_| QuorumError::LocalWriteFailed {
            detail: TRACKER_ARC_STILL_REFERENCED.to_string(),
        })?
        .into_inner();

    // #2498 — federation push DLQ landing for the DELETE lane, mirroring
    // the #933 store-lane pass. For every dispatched peer that did NOT
    // ack inside the deadline (explicit `Fail`/`Throttled` outcomes AND
    // deadline-evicted tasks whose outcome was never observed), insert a
    // `federation_push_dlq` row so `replay_federation_push_dlq` re-POSTs
    // the erasure when the peer recovers or its config is fixed.
    //
    // The enqueued `payload_json` is the delete body built above
    // (`{sender_agent_id, memories: [], deletions: [id], dry_run: false}`),
    // so the existing replay worker re-POSTs a correct deletion with NO
    // replay-side change: `replay_once` passes `row.memory_id` as both
    // `expected_id` and the idempotency key, and `expected_id` only ever
    // matters for the `ids` echo in `post_once`, which a delete response
    // does not carry.
    //
    // Best-effort: a sink error NEVER propagates — the local erasure
    // already committed and the quorum verdict is already computed.
    //
    // #2717 — UN-GATED on the default build. This pass was previously
    // `#[cfg(feature = "sal")]` on the stated rationale that the sink trait
    // was a sal-only surface, so the default `cargo install` / Homebrew-from
    // -source / iOS+Android static-lib binaries kept the pre-#2498 behaviour
    // where a federated DELETE miss was a `tracing::warn!`-only event and was
    // then silently dropped — the higher-integrity erasure lane leaking the
    // very GDPR-erased content a down peer could later LWW-resurrect. That
    // rationale was invalidated when #2681 made async-trait non-optional and
    // #2678/#2681 un-gated the STORE-lane equivalent, leaving the DELETE lane
    // the lone still-gated survivor of the same class. `dlq_sink`, the sink
    // trait, and the `push_dlq` types are all available on the default build,
    // so this pass now compiles and runs on every shipped artifact.
    //
    // ## Data-integrity note — the (memory_id, peer_id) upsert key
    //
    // `enqueue_push_failure` upserts on `(memory_id, peer_id)` with
    // `DO UPDATE SET payload_json = excluded.payload_json`, so store-lane
    // and delete-lane rows for the same memory+peer COLLIDE, last-failure
    // -wins. Two orderings matter:
    //
    // 1. **store-then-delete** — a pending STORE row is overwritten by the
    //    DELETE payload. This is CORRECT and deliberate: the delete is the
    //    newer intent for the same key, replaying the superseded store
    //    body would resurrect a row the origin erased, and the peer
    //    converges to "absent", which is exactly the origin's state.
    //
    // 2. **delete-then-restore (KNOWN BOUNDED RESIDUAL, #2498)** — a
    //    pending DELETE row that replays AFTER the same id was legitimately
    //    restored locally (`db::restore_archived` reuses the archived id
    //    verbatim) and re-replicated to that peer would DESTROY the
    //    restored replica row. It is reachable because nothing supersedes
    //    a pending row on a SUCCESSFUL push: the store/restore lanes
    //    enqueue only on FAILURE, and there is no "clear pending row for
    //    (memory_id, peer_id)" sink verb. The exposure is bounded — the
    //    replay tick drains a pending row on the first healthy peer tick
    //    (default 30s cadence), the origin's durable TEXT is untouched, and
    //    the replica re-converges on the next anti-entropy catchup — but it
    //    is NOT closed here: closing it needs a new `FederationDlqSink`
    //    verb (a public-trait change, so a 5-agent vote per CLAUDE.md T1),
    //    which is deliberately out of scope for this fix. Do NOT "fix" it
    //    by giving the delete lane a distinct upsert key: that leaves case
    //    2 exactly as reachable AND regresses case 1 into a transient
    //    resurrection. The counterfactual — no delete DLQ at all — is the
    //    graver integrity failure it replaces: a permanent, silent replica
    //    divergence where the peer keeps GDPR-erased content forever and
    //    can LWW-resurrect it into the mesh.
    //
    // The #1821/G30 `forget_tombstones` guard does NOT cover case 2: it is
    // consulted on inbound WRITES (`db::insert_if_newer`) and the
    // `restores[]` receive chokepoint against the RECEIVER's own
    // tombstones, and it never gates the inbound DELETE lane. In case 2
    // the peer never applied the delete, so it holds no tombstone for that
    // id, and an operator-initiated `restore_archived` deliberately
    // bypasses the tombstone gate as an authorized un-forget.
    // #2667 — via the shared landing pass. Delete keeps the BARE memory-id key
    // (the #2716 restore-race guard reads `row.memory_id` as a live-memory
    // lookup for delete-shaped payloads; the store-then-delete last-wins
    // collision analysis above is unchanged).
    // #8741 (F4) — a chunk lands one row PER id with that id's own
    // single-deletion body, so every row keeps the bare memory-id key.
    if ids.len() == 1 {
        land_push_failures(
            config,
            &tracker,
            &plan,
            explicit_failures,
            first_id,
            "delete",
        )
        .await;
    } else {
        for one in ids {
            land_push_failures(
                config,
                &tracker,
                &plan.rescoped(&{
                    let mut one_body = deletion_body(config, std::slice::from_ref(one));
                    namespaces.subset([*one]).annotate(&mut one_body);
                    one_body
                }),
                explicit_failures.clone(),
                one,
                "delete",
            )
            .await;
        }
    }
    Ok(tracker)
}

/// v0.6.2 (S29): fan out a just-archived memory id to every peer. Payload
/// rides on `sync_push` via `archives: [id]`, mirroring the shape used
/// by `broadcast_delete_quorum` for deletions. On the receiving peer,
/// `sync_push` calls `db::archive_memory` to move the row into
/// `archived_memories` — unlike the delete path this is a soft removal
/// (the row remains queryable via `/api/v1/archive`).
///
/// Same quorum contract as `broadcast_store_quorum` / `broadcast_delete_quorum`.
///
/// # Errors
///
/// Returns `QuorumError::LocalWriteFailed` if the internal tracker Arc cannot
/// be unwrapped (only occurs under a pathological detach race).
pub async fn broadcast_archive_quorum(
    config: &FederationConfig,
    id: &str,
    namespaces: &super::outbound_scope::ItemNamespaces,
) -> Result<AckTracker, QuorumError> {
    let now = Instant::now();
    let tracker = Arc::new(Mutex::new(AckTracker::new(config.policy.clone(), now)));
    tracker.lock().await.record_local();

    let mut body = serde_json::json!({
        (field_names::SENDER_AGENT_ID): config.sender_agent_id,
        "memories": [],
        "archives": [id],
        "dry_run": false,
    });
    // #9996 (vote V2-9996 C-1) — the namespaces of the ids this push
    // names; an id with none goes only to an all-namespaces peer.
    namespaces.annotate(&mut body);

    // #2667 — DLQ landing bookkeeping (mirrors the store/delete lanes).
    // #9996 — only peers whose outbound scope admits this push get a
    // request, each with the body cut to its scope.
    let plan = super::outbound_scope::DispatchPlan::new(config, &body, "archive");
    plan.record_quorum_scope(&mut *tracker.lock().await, "archive");
    let mut explicit_failures: Vec<(String, String)> = Vec::new();

    let mut joins: PeerTasks<(String, AckOutcome)> = PeerTasks::new();
    for (peer, scoped) in plan.admitted() {
        let client = config.client.clone();
        let endpoint = peer.clone();
        let peer_id = peer.id.clone();
        let payload = scoped.clone();
        let target_id = id.to_string();
        let api_key = config.api_key.clone();
        let signing_key = config.signing_key.clone();
        joins.spawn(peer.id.clone(), async move {
            let outcome = post_and_classify(
                &client,
                &endpoint,
                &payload,
                &target_id,
                Some(&target_id),
                api_key.as_deref(),
                signing_key.as_deref(),
            )
            .await;
            (peer_id, outcome)
        });
    }

    let deadline = now + config.policy.ack_timeout;
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            break;
        }
        match tokio::time::timeout(remaining, joins.join_next()).await {
            Ok(Some(Ok((peer_id, AckOutcome::Ack)))) => {
                tracker.lock().await.record_peer_ack(peer_id);
            }
            Ok(Some(Ok((peer_id, AckOutcome::IdDrift)))) => {
                tracker.lock().await.record_id_drift(peer_id);
            }
            Ok(Some(Ok((peer_id, AckOutcome::Fail(reason) | AckOutcome::Throttled(reason))))) => {
                tracing::warn!("federation: archive peer {peer_id} failed for {id}: {reason}");
                explicit_failures.push((peer_id, reason));
            }
            Ok(Some(Err(e))) => {
                tracing::warn!("federation: archive peer join error: {e}");
            }
            Ok(None) | Err(_) => break,
        }
        if tracker.lock().await.is_quorum_met(Instant::now()) {
            break;
        }
    }

    if !joins.is_empty() {
        tokio::spawn(async move {
            while let Some(res) = joins.join_next().await {
                if let Ok((peer_id, AckOutcome::Fail(reason) | AckOutcome::Throttled(reason))) = res
                {
                    tracing::debug!(
                        "federation: post-quorum archive peer {peer_id} did not ack: {reason}"
                    );
                }
            }
        });
    }

    let tracker = Arc::try_unwrap(tracker)
        .map_err(|_| QuorumError::LocalWriteFailed {
            detail: TRACKER_ARC_STILL_REFERENCED.to_string(),
        })?
        .into_inner();
    land_push_failures(
        config,
        &tracker,
        &plan,
        explicit_failures,
        &format!("archive:{id}"),
        "archive",
    )
    .await;
    Ok(tracker)
}

/// v0.6.2 (S29): fan out a just-restored memory id to every peer. Payload
/// rides on `sync_push` via `restores: [id]`, mirroring the shape used by
/// `broadcast_archive_quorum`. On the receiving peer, `sync_push` moves
/// the row from `archived_memories` back into `memories` via
/// `db::restore_archived`. If the peer never saw the archive or the row
/// isn't in its archive table, the sync call no-ops (same missing-on-peer
/// posture used for archives and deletions).
///
/// Same quorum contract as `broadcast_store_quorum` / `broadcast_archive_quorum`.
///
/// # Errors
///
/// Returns `QuorumError::LocalWriteFailed` if the internal tracker Arc cannot
/// be unwrapped (only occurs under a pathological detach race).
pub async fn broadcast_restore_quorum(
    config: &FederationConfig,
    id: &str,
    namespaces: &super::outbound_scope::ItemNamespaces,
) -> Result<AckTracker, QuorumError> {
    let now = Instant::now();
    let tracker = Arc::new(Mutex::new(AckTracker::new(config.policy.clone(), now)));
    tracker.lock().await.record_local();

    let mut body = serde_json::json!({
        (field_names::SENDER_AGENT_ID): config.sender_agent_id,
        "memories": [],
        "restores": [id],
        "dry_run": false,
    });
    // #9996 (vote V2-9996 C-1) — the namespaces of the ids this push
    // names; an id with none goes only to an all-namespaces peer.
    namespaces.annotate(&mut body);

    // #2667 — DLQ landing bookkeeping (mirrors the store/delete lanes).
    // #9996 — only peers whose outbound scope admits this push get a
    // request, each with the body cut to its scope.
    let plan = super::outbound_scope::DispatchPlan::new(config, &body, "restore");
    plan.record_quorum_scope(&mut *tracker.lock().await, "restore");
    let mut explicit_failures: Vec<(String, String)> = Vec::new();

    let mut joins: PeerTasks<(String, AckOutcome)> = PeerTasks::new();
    for (peer, scoped) in plan.admitted() {
        let client = config.client.clone();
        let endpoint = peer.clone();
        let peer_id = peer.id.clone();
        let payload = scoped.clone();
        let target_id = id.to_string();
        let api_key = config.api_key.clone();
        let signing_key = config.signing_key.clone();
        joins.spawn(peer.id.clone(), async move {
            let outcome = post_and_classify(
                &client,
                &endpoint,
                &payload,
                &target_id,
                Some(&target_id),
                api_key.as_deref(),
                signing_key.as_deref(),
            )
            .await;
            (peer_id, outcome)
        });
    }

    let deadline = now + config.policy.ack_timeout;
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            break;
        }
        match tokio::time::timeout(remaining, joins.join_next()).await {
            Ok(Some(Ok((peer_id, AckOutcome::Ack)))) => {
                tracker.lock().await.record_peer_ack(peer_id);
            }
            Ok(Some(Ok((peer_id, AckOutcome::IdDrift)))) => {
                tracker.lock().await.record_id_drift(peer_id);
            }
            Ok(Some(Ok((peer_id, AckOutcome::Fail(reason) | AckOutcome::Throttled(reason))))) => {
                tracing::warn!("federation: restore peer {peer_id} failed for {id}: {reason}");
                explicit_failures.push((peer_id, reason));
            }
            Ok(Some(Err(e))) => {
                tracing::warn!("federation: restore peer join error: {e}");
            }
            Ok(None) | Err(_) => break,
        }
        if tracker.lock().await.is_quorum_met(Instant::now()) {
            break;
        }
    }

    if !joins.is_empty() {
        tokio::spawn(async move {
            while let Some(res) = joins.join_next().await {
                if let Ok((peer_id, AckOutcome::Fail(reason) | AckOutcome::Throttled(reason))) = res
                {
                    tracing::debug!(
                        "federation: post-quorum restore peer {peer_id} did not ack: {reason}"
                    );
                }
            }
        });
    }

    let tracker = Arc::try_unwrap(tracker)
        .map_err(|_| QuorumError::LocalWriteFailed {
            detail: TRACKER_ARC_STILL_REFERENCED.to_string(),
        })?
        .into_inner();
    land_push_failures(
        config,
        &tracker,
        &plan,
        explicit_failures,
        &format!("restore:{id}"),
        "restore",
    )
    .await;
    Ok(tracker)
}

/// v0.6.2 (#325): fan out a just-committed memory link to every peer.
/// Payload rides on `sync_push` via `links: [link]`. Same quorum contract
/// as `broadcast_store_quorum`.
///
/// # Errors
///
/// Returns `QuorumError::LocalWriteFailed` if the internal tracker Arc cannot
/// be unwrapped (only occurs under a pathological detach race).
pub async fn broadcast_link_quorum(
    config: &FederationConfig,
    link: &MemoryLink,
    namespaces: &super::outbound_scope::ItemNamespaces,
) -> Result<AckTracker, QuorumError> {
    let now = Instant::now();
    let tracker = Arc::new(Mutex::new(AckTracker::new(config.policy.clone(), now)));
    tracker.lock().await.record_local();

    let mut body = serde_json::json!({
        (field_names::SENDER_AGENT_ID): config.sender_agent_id,
        "memories": [],
        "links": [link],
        "dry_run": false,
    });
    // #9996 (vote V2-9996 C-1) — the namespaces of the ids this push
    // names; an id with none goes only to an all-namespaces peer.
    namespaces.annotate(&mut body);
    let log_id = format!("{}→{}", link.source_id, link.target_id);

    // #2667 — DLQ landing bookkeeping (mirrors the store/delete lanes).
    // #9996 — only peers whose outbound scope admits this push get a
    // request, each with the body cut to its scope.
    let plan = super::outbound_scope::DispatchPlan::new(config, &body, "link");
    plan.record_quorum_scope(&mut *tracker.lock().await, "link");
    let mut explicit_failures: Vec<(String, String)> = Vec::new();

    let mut joins: PeerTasks<(String, AckOutcome)> = PeerTasks::new();
    for (peer, scoped) in plan.admitted() {
        let client = config.client.clone();
        let endpoint = peer.clone();
        let peer_id = peer.id.clone();
        let payload = scoped.clone();
        let log_id = log_id.clone();
        let api_key = config.api_key.clone();
        let signing_key = config.signing_key.clone();
        joins.spawn(peer.id.clone(), async move {
            let outcome = post_and_classify(
                &client,
                &endpoint,
                &payload,
                &log_id,
                Some(&log_id),
                api_key.as_deref(),
                signing_key.as_deref(),
            )
            .await;
            (peer_id, outcome)
        });
    }

    let deadline = now + config.policy.ack_timeout;
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            break;
        }
        match tokio::time::timeout(remaining, joins.join_next()).await {
            Ok(Some(Ok((peer_id, AckOutcome::Ack)))) => {
                tracker.lock().await.record_peer_ack(peer_id);
            }
            Ok(Some(Ok((peer_id, AckOutcome::IdDrift)))) => {
                tracker.lock().await.record_id_drift(peer_id);
            }
            Ok(Some(Ok((peer_id, AckOutcome::Fail(reason) | AckOutcome::Throttled(reason))))) => {
                tracing::warn!("federation: link peer {peer_id} failed for {log_id}: {reason}");
                explicit_failures.push((peer_id, reason));
            }
            Ok(Some(Err(e))) => {
                tracing::warn!("federation: link peer join error: {e}");
            }
            Ok(None) | Err(_) => break,
        }
        if tracker.lock().await.is_quorum_met(Instant::now()) {
            break;
        }
    }

    if !joins.is_empty() {
        tokio::spawn(async move {
            while let Some(res) = joins.join_next().await {
                if let Ok((peer_id, AckOutcome::Fail(reason) | AckOutcome::Throttled(reason))) = res
                {
                    tracing::debug!(
                        "federation: post-quorum link peer {peer_id} did not ack: {reason}"
                    );
                }
            }
        });
    }

    let tracker = Arc::try_unwrap(tracker)
        .map_err(|_| QuorumError::LocalWriteFailed {
            detail: TRACKER_ARC_STILL_REFERENCED.to_string(),
        })?
        .into_inner();
    land_push_failures(
        config,
        &tracker,
        &plan,
        explicit_failures,
        &format!(
            "link:{}:{}:{}",
            link.source_id,
            link.target_id,
            link.relation.as_str()
        ),
        "link",
    )
    .await;
    Ok(tracker)
}

/// v0.6.2 (#326): fan out a consolidation in a single `sync_push` so peers
/// reach the SAME terminal state as the originator. Mirrors the local
/// disposition of `db::consolidate`:
///
/// - **`deletions`** — the legacy hard-DELETE disposition: source ids the peer
///   must reap (populated only when `consolidate_tombstone_sources` is OFF).
/// - **`tombstoned_sources`** — #2860: the RETAINED, `lifecycle_state`-flipped
///   source rows under the v1.0.0-default TOMBSTONE disposition. Riding the
///   normal `memories[]` lane, they converge via the receiver's LWW
///   `insert_if_newer`/`merge_inbound` (the `SignableWrite` envelope excludes
///   `lifecycle_state` + `content` is unchanged, so each source's original
///   `write_signature` still verifies). Peers thus RETAIN + tombstone the
///   sources instead of hard-deleting them — closing the divergence where the
///   origin tombstoned while the `deletions[]` lane made peers hard-delete.
/// - **`derived_edges`** — #2860: the navigable `C -> source` `derived_from`
///   lineage edges, riding the existing `links[]` lane so the lineage DAG
///   converges (the `deletions[]` legacy path emits none — cascade would reap
///   them; `metadata.derived_from` carries provenance there instead).
///
/// # Errors
///
/// Returns `QuorumError::LocalWriteFailed` on pathological detach race.
pub async fn broadcast_consolidate_quorum(
    config: &FederationConfig,
    new_mem: &Memory,
    deletions: &[String],
    tombstoned_sources: &[Memory],
    derived_edges: &[MemoryLink],
) -> Result<AckTracker, QuorumError> {
    let now = Instant::now();
    let tracker = Arc::new(Mutex::new(AckTracker::new(config.policy.clone(), now)));
    tracker.lock().await.record_local();

    // #2860 — the consolidated row FIRST, then any tombstoned source rows, so a
    // strict-write-sig peer applies the (self-relayed, agent-attested)
    // consolidation and converges the sources' tombstone state in one push.
    let mut memories: Vec<&Memory> = Vec::with_capacity(1 + tombstoned_sources.len());
    memories.push(new_mem);
    memories.extend(tombstoned_sources.iter());

    let mut body = serde_json::json!({
        (field_names::SENDER_AGENT_ID): config.sender_agent_id,
        "memories": memories,
        "deletions": deletions,
        "links": derived_edges,
        "dry_run": false,
    });
    // #9996 (vote V2-9996 C-1) — the id-only items (`links`, `deletions`) are
    // admitted against the namespaces of the rows the push carries: the
    // consolidated row and the tombstoned sources. A legacy hard-delete id
    // whose row is not in the push stays unresolved, so a narrowed peer is
    // never sent it (counted under the unresolved label).
    let mut namespaces = super::outbound_scope::ItemNamespaces::new();
    for m in &memories {
        namespaces.insert(&m.id, &m.namespace);
    }
    namespaces.annotate(&mut body);

    // #2667 — DLQ landing bookkeeping (mirrors the store/delete lanes).
    // #9996 — only peers whose outbound scope admits this push get a
    // request, each with the body cut to its scope.
    let plan =
        super::outbound_scope::DispatchPlan::new(config, &body, crate::audit::OP_CONSOLIDATE);
    plan.record_quorum_scope(&mut *tracker.lock().await, crate::audit::OP_CONSOLIDATE);
    let mut explicit_failures: Vec<(String, String)> = Vec::new();

    let mut joins: PeerTasks<(String, AckOutcome)> = PeerTasks::new();
    for (peer, scoped) in plan.admitted() {
        let client = config.client.clone();
        let endpoint = peer.clone();
        let peer_id = peer.id.clone();
        let payload = scoped.clone();
        let target_id = new_mem.id.clone();
        let api_key = config.api_key.clone();
        let signing_key = config.signing_key.clone();
        joins.spawn(peer.id.clone(), async move {
            let outcome = post_and_classify(
                &client,
                &endpoint,
                &payload,
                &target_id,
                Some(&target_id),
                api_key.as_deref(),
                signing_key.as_deref(),
            )
            .await;
            (peer_id, outcome)
        });
    }

    let deadline = now + config.policy.ack_timeout;
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            break;
        }
        match tokio::time::timeout(remaining, joins.join_next()).await {
            Ok(Some(Ok((peer_id, AckOutcome::Ack)))) => {
                tracker.lock().await.record_peer_ack(peer_id);
            }
            Ok(Some(Ok((peer_id, AckOutcome::IdDrift)))) => {
                tracker.lock().await.record_id_drift(peer_id);
            }
            Ok(Some(Ok((peer_id, AckOutcome::Fail(reason) | AckOutcome::Throttled(reason))))) => {
                tracing::warn!(
                    "federation: consolidate peer {peer_id} failed for {}: {reason}",
                    new_mem.id
                );
                explicit_failures.push((peer_id, reason));
            }
            Ok(Some(Err(e))) => {
                tracing::warn!("federation: consolidate peer join error: {e}");
            }
            Ok(None) | Err(_) => break,
        }
        if tracker.lock().await.is_quorum_met(Instant::now()) {
            break;
        }
    }

    if !joins.is_empty() {
        tokio::spawn(async move {
            while let Some(res) = joins.join_next().await {
                if let Ok((peer_id, AckOutcome::Fail(reason) | AckOutcome::Throttled(reason))) = res
                {
                    tracing::debug!(
                        "federation: post-quorum consolidate peer {peer_id} did not ack: {reason}"
                    );
                }
            }
        });
    }

    let tracker = Arc::try_unwrap(tracker)
        .map_err(|_| QuorumError::LocalWriteFailed {
            detail: TRACKER_ARC_STILL_REFERENCED.to_string(),
        })?
        .into_inner();
    // #2667 — PREFIXED key: the legacy-mode body carries `deletions[]`, so a
    // bare `new_mem.id` key would trip `payload_is_delete` and the replay
    // restore-race guard would supersede the whole consolidation (new_mem is
    // live). The `consolidate:` prefix makes the guard's lookup miss → replay.
    land_push_failures(
        config,
        &tracker,
        &plan,
        explicit_failures,
        &format!("{}:{}", crate::audit::OP_CONSOLIDATE, new_mem.id),
        crate::audit::OP_CONSOLIDATE,
    )
    .await;
    Ok(tracker)
}

/// v0.6.2 (S34): fan out a just-created pending-action row to every peer
/// via `sync_push.pendings`. Callers pass the fully-hydrated `PendingAction`
/// read from their local `pending_actions` table so peers can upsert it
/// with the same id / status / approvals tuple the originator has. Mirrors
/// the quorum semantics of `broadcast_store_quorum` — local pending row
/// is already persisted at call time; peer acks are counted against
/// `policy.write_quorum`.
///
/// # Errors
///
/// Returns `QuorumError::LocalWriteFailed` on pathological detach race.
pub async fn broadcast_pending_quorum(
    config: &FederationConfig,
    pending: &PendingAction,
) -> Result<AckTracker, QuorumError> {
    let now = Instant::now();
    let tracker = Arc::new(Mutex::new(AckTracker::new(config.policy.clone(), now)));
    tracker.lock().await.record_local();

    let body = serde_json::json!({
        (field_names::SENDER_AGENT_ID): config.sender_agent_id,
        "memories": [],
        "pendings": [pending],
        "dry_run": false,
    });

    // #2667 — DLQ landing bookkeeping (mirrors the store/delete lanes).
    // #9996 — only peers whose outbound scope admits this push get a
    // request, each with the body cut to its scope.
    let plan = super::outbound_scope::DispatchPlan::new(config, &body, "pending");
    plan.record_quorum_scope(&mut *tracker.lock().await, "pending");
    let mut explicit_failures: Vec<(String, String)> = Vec::new();

    let mut joins: PeerTasks<(String, AckOutcome)> = PeerTasks::new();
    for (peer, scoped) in plan.admitted() {
        let client = config.client.clone();
        let endpoint = peer.clone();
        let peer_id = peer.id.clone();
        let payload = scoped.clone();
        let target_id = pending.id.clone();
        let api_key = config.api_key.clone();
        let signing_key = config.signing_key.clone();
        joins.spawn(peer.id.clone(), async move {
            let outcome = post_and_classify(
                &client,
                &endpoint,
                &payload,
                &target_id,
                Some(&target_id),
                api_key.as_deref(),
                signing_key.as_deref(),
            )
            .await;
            (peer_id, outcome)
        });
    }

    let deadline = now + config.policy.ack_timeout;
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            break;
        }
        match tokio::time::timeout(remaining, joins.join_next()).await {
            Ok(Some(Ok((peer_id, AckOutcome::Ack)))) => {
                tracker.lock().await.record_peer_ack(peer_id);
            }
            Ok(Some(Ok((peer_id, AckOutcome::IdDrift)))) => {
                tracker.lock().await.record_id_drift(peer_id);
            }
            Ok(Some(Ok((peer_id, AckOutcome::Fail(reason) | AckOutcome::Throttled(reason))))) => {
                tracing::warn!(
                    "federation: pending peer {peer_id} failed for {}: {reason}",
                    pending.id
                );
                explicit_failures.push((peer_id, reason));
            }
            Ok(Some(Err(e))) => {
                tracing::warn!("federation: pending peer join error: {e}");
            }
            Ok(None) | Err(_) => break,
        }
        if tracker.lock().await.is_quorum_met(Instant::now()) {
            break;
        }
    }

    if !joins.is_empty() {
        tokio::spawn(async move {
            while let Some(res) = joins.join_next().await {
                if let Ok((peer_id, AckOutcome::Fail(reason) | AckOutcome::Throttled(reason))) = res
                {
                    tracing::debug!(
                        "federation: post-quorum pending peer {peer_id} did not ack: {reason}"
                    );
                }
            }
        });
    }

    let tracker = Arc::try_unwrap(tracker)
        .map_err(|_| QuorumError::LocalWriteFailed {
            detail: TRACKER_ARC_STILL_REFERENCED.to_string(),
        })?
        .into_inner();
    land_push_failures(
        config,
        &tracker,
        &plan,
        explicit_failures,
        &format!("pending:{}", pending.id),
        "pending",
    )
    .await;
    Ok(tracker)
}

/// v0.6.2 (S34): fan out a pending-action decision (approve/reject) to
/// peers via `sync_push.pending_decisions`. Without this, an approve on
/// node-2 leaves the row in `status='pending'` on node-1 and the caller
/// sees inconsistent governance state across the cluster. Peers apply
/// via `db::decide_pending_action` which is a no-op on already-decided
/// rows — replay-safe.
///
/// # Errors
///
/// Returns `QuorumError::LocalWriteFailed` on pathological detach race.
pub async fn broadcast_pending_decision_quorum(
    config: &FederationConfig,
    decision: &PendingDecision,
    namespaces: &super::outbound_scope::ItemNamespaces,
) -> Result<AckTracker, QuorumError> {
    /// The surface name this broadcast records in scope rows and failure lanes.
    const SURFACE: &str = "pending_decision";
    let now = Instant::now();
    let tracker = Arc::new(Mutex::new(AckTracker::new(config.policy.clone(), now)));
    tracker.lock().await.record_local();

    let mut body = serde_json::json!({
        (field_names::SENDER_AGENT_ID): config.sender_agent_id,
        "memories": [],
        "pending_decisions": [decision],
        "dry_run": false,
    });
    // #9996 (vote V2-9996 C-1) — the namespaces of the ids this push
    // names; an id with none goes only to an all-namespaces peer.
    namespaces.annotate(&mut body);

    // #2667 — DLQ landing bookkeeping (mirrors the store/delete lanes).
    // #9996 — only peers whose outbound scope admits this push get a
    // request, each with the body cut to its scope.
    let plan = super::outbound_scope::DispatchPlan::new(config, &body, SURFACE);
    plan.record_quorum_scope(&mut *tracker.lock().await, SURFACE);
    let mut explicit_failures: Vec<(String, String)> = Vec::new();

    let mut joins: PeerTasks<(String, AckOutcome)> = PeerTasks::new();
    for (peer, scoped) in plan.admitted() {
        let client = config.client.clone();
        let endpoint = peer.clone();
        let peer_id = peer.id.clone();
        let payload = scoped.clone();
        let target_id = decision.id.clone();
        let api_key = config.api_key.clone();
        let signing_key = config.signing_key.clone();
        joins.spawn(peer.id.clone(), async move {
            let outcome = post_and_classify(
                &client,
                &endpoint,
                &payload,
                &target_id,
                Some(&target_id),
                api_key.as_deref(),
                signing_key.as_deref(),
            )
            .await;
            (peer_id, outcome)
        });
    }

    let deadline = now + config.policy.ack_timeout;
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            break;
        }
        match tokio::time::timeout(remaining, joins.join_next()).await {
            Ok(Some(Ok((peer_id, AckOutcome::Ack)))) => {
                tracker.lock().await.record_peer_ack(peer_id);
            }
            Ok(Some(Ok((peer_id, AckOutcome::IdDrift)))) => {
                tracker.lock().await.record_id_drift(peer_id);
            }
            Ok(Some(Ok((peer_id, AckOutcome::Fail(reason) | AckOutcome::Throttled(reason))))) => {
                tracing::warn!(
                    "federation: pending-decision peer {peer_id} failed for {}: {reason}",
                    decision.id
                );
                explicit_failures.push((peer_id, reason));
            }
            Ok(Some(Err(e))) => {
                tracing::warn!("federation: pending-decision peer join error: {e}");
            }
            Ok(None) | Err(_) => break,
        }
        if tracker.lock().await.is_quorum_met(Instant::now()) {
            break;
        }
    }

    if !joins.is_empty() {
        tokio::spawn(async move {
            while let Some(res) = joins.join_next().await {
                if let Ok((peer_id, AckOutcome::Fail(reason) | AckOutcome::Throttled(reason))) = res
                {
                    tracing::debug!(
                        "federation: post-quorum pending-decision peer {peer_id} did not ack: {reason}"
                    );
                }
            }
        });
    }

    let tracker = Arc::try_unwrap(tracker)
        .map_err(|_| QuorumError::LocalWriteFailed {
            detail: TRACKER_ARC_STILL_REFERENCED.to_string(),
        })?
        .into_inner();
    land_push_failures(
        config,
        &tracker,
        &plan,
        explicit_failures,
        &format!("pending_decision:{}", decision.id),
        SURFACE,
    )
    .await;
    Ok(tracker)
}

/// #1718 — wire element for a federated action-state TRANSITION, carried on
/// the `/sync/push` envelope's `action_transitions` subcollection. Commit B
/// (this) broadcasts it; Commit A receives + applies it idempotently.
///
/// `from_state` is the CAS guard — the receiver applies the transition only
/// when the local action is still in `from_state` — and `vector_clock`
/// carries causal ordering, so a delayed re-broadcast of a stale transition
/// is dropped rather than re-applied. This is load-bearing because the
/// action state machine is **not monotonic** (`Claimed → Pending` release is
/// legal), so the target state alone is not a safe idempotency key (#1718
/// hazard H1). The end-to-end author-attestation fields (signature / signer
/// / nonce) are added by Commit A as `#[serde(default)]` extensions (#1052
/// permissive-deserialize forward-compat), so a peer omitting them decodes
/// byte-identically.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct ActionTransitionOp {
    /// Target action id.
    pub action_id: String,
    /// Expected current state (compare-and-swap guard, H1).
    pub from_state: crate::models::action::ActionState,
    /// New state to transition into.
    pub to_state: crate::models::action::ActionState,
    /// Attested actor that drove the transition (Commit A binds this to an
    /// enrolled key; carried here so the wire shape is fixed once).
    #[serde(default)]
    pub claimed_by: Option<String>,
    /// Causal-ordering clock for the non-monotonic state machine (H1).
    #[serde(default)]
    pub vector_clock: serde_json::Value,
    /// Epoch seconds of the transition.
    pub updated_at: i64,
    /// #1718 H2 — Ed25519 signature over the canonical [`SignableTransition`]
    /// surface (`action_id`/`namespace`/`from_state`/`to_state`/`claimed_by`/
    /// `nonce`/`created_at`). Empty for an unsigned op. The receiver
    /// (`authorize_remote_transition`) verifies this against the *enrolled* key
    /// of the attested actor (`claimed_by`), not against `signer_pubkey`, so a
    /// captured signature cannot authorize a transition for an actor whose
    /// private key the sender does not hold.
    ///
    /// [`SignableTransition`]: crate::identity::sign::SignableTransition
    #[serde(default)]
    pub signature: Vec<u8>,
    /// #1718 H2 — the 32-byte Ed25519 public key the producer signed with.
    /// Carried for diagnostics / non-enrolled verification; the *authoritative*
    /// verify uses the locally looked-up enrolled key, so a mismatch between
    /// this and the enrolled key surfaces as a refused (forged) transition.
    #[serde(default)]
    pub signer_pubkey: Vec<u8>,
    /// #1718 H2 — per-delivery anti-replay nonce bound into the signed surface
    /// so a captured `(transition, signature)` pair cannot be replayed under a
    /// fresh delivery without the private key.
    #[serde(default)]
    pub nonce: Vec<u8>,
}

/// #1718 Commit B — fan out an action-state transition to peers via the
/// `/sync/push` envelope's `action_transitions` subcollection and collect
/// W-of-N acks. Mirrors [`broadcast_pending_quorum`] exactly (reusing
/// `AckTracker` + `finalise_quorum`); only the subcollection key + target id
/// differ. Wired into the action-transition write path by Commit C.
///
/// # Errors
///
/// Returns `QuorumError::LocalWriteFailed` on the pathological detach race
/// where the tracker `Arc` is still referenced after fan-out.
pub async fn broadcast_action_transition_quorum(
    config: &FederationConfig,
    op: &ActionTransitionOp,
    namespaces: &super::outbound_scope::ItemNamespaces,
) -> Result<AckTracker, QuorumError> {
    /// The surface name this broadcast records in scope rows and failure lanes.
    const SURFACE: &str = "action_transition";
    let now = Instant::now();
    let tracker = Arc::new(Mutex::new(AckTracker::new(config.policy.clone(), now)));
    tracker.lock().await.record_local();

    let mut body = serde_json::json!({
        (field_names::SENDER_AGENT_ID): config.sender_agent_id,
        "memories": [],
        "action_transitions": [op],
        "dry_run": false,
    });
    // #9996 (vote V2-9996 C-1) — the namespaces of the ids this push
    // names; an id with none goes only to an all-namespaces peer.
    namespaces.annotate(&mut body);

    // #2667 — DLQ landing bookkeeping (mirrors the store/delete lanes).
    // #9996 — only peers whose outbound scope admits this push get a
    // request, each with the body cut to its scope.
    let plan = super::outbound_scope::DispatchPlan::new(config, &body, SURFACE);
    plan.record_quorum_scope(&mut *tracker.lock().await, SURFACE);
    let mut explicit_failures: Vec<(String, String)> = Vec::new();

    let mut joins: PeerTasks<(String, AckOutcome)> = PeerTasks::new();
    for (peer, scoped) in plan.admitted() {
        let client = config.client.clone();
        let endpoint = peer.clone();
        let peer_id = peer.id.clone();
        let payload = scoped.clone();
        let target_id = op.action_id.clone();
        let api_key = config.api_key.clone();
        let signing_key = config.signing_key.clone();
        joins.spawn(peer.id.clone(), async move {
            let outcome = post_and_classify(
                &client,
                &endpoint,
                &payload,
                &target_id,
                Some(&target_id),
                api_key.as_deref(),
                signing_key.as_deref(),
            )
            .await;
            (peer_id, outcome)
        });
    }

    let deadline = now + config.policy.ack_timeout;
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            break;
        }
        match tokio::time::timeout(remaining, joins.join_next()).await {
            Ok(Some(Ok((peer_id, AckOutcome::Ack)))) => {
                tracker.lock().await.record_peer_ack(peer_id);
            }
            Ok(Some(Ok((peer_id, AckOutcome::IdDrift)))) => {
                tracker.lock().await.record_id_drift(peer_id);
            }
            Ok(Some(Ok((peer_id, AckOutcome::Fail(reason) | AckOutcome::Throttled(reason))))) => {
                tracing::warn!(
                    "federation: action-transition peer {peer_id} failed for {}: {reason}",
                    op.action_id
                );
                explicit_failures.push((peer_id, reason));
            }
            Ok(Some(Err(e))) => {
                tracing::warn!("federation: action-transition peer join error: {e}");
            }
            Ok(None) | Err(_) => break,
        }
        if tracker.lock().await.is_quorum_met(Instant::now()) {
            break;
        }
    }

    if !joins.is_empty() {
        tokio::spawn(async move {
            while let Some(res) = joins.join_next().await {
                if let Ok((peer_id, AckOutcome::Fail(reason) | AckOutcome::Throttled(reason))) = res
                {
                    tracing::debug!(
                        "federation: post-quorum action-transition peer {peer_id} did not ack: {reason}"
                    );
                }
            }
        });
    }

    let tracker = Arc::try_unwrap(tracker)
        .map_err(|_| QuorumError::LocalWriteFailed {
            detail: TRACKER_ARC_STILL_REFERENCED.to_string(),
        })?
        .into_inner();
    // #2667 — PER-TRANSITION key: the action state machine is NON-monotonic
    // (CAS-guarded on `from_state`), so a last-wins `action_id` key would drop
    // an intermediate transition and strand a peer whose CAS then never matches.
    // Keying on (action_id, to_state, updated_at) preserves every distinct
    // transition while idempotently coalescing retries of the same one.
    land_push_failures(
        config,
        &tracker,
        &plan,
        explicit_failures,
        &format!(
            "action_transition:{}:{}:{}",
            op.action_id,
            op.to_state.as_str(),
            op.updated_at
        ),
        SURFACE,
    )
    .await;
    Ok(tracker)
}

/// FED-RQ-01 (#1936) — fan out a resolved commit-checkpoint to peers via the
/// `/sync/push` envelope's `checkpoints` subcollection and collect W-of-N acks.
/// Mirrors [`broadcast_action_transition_quorum`] exactly (reusing `AckTracker`
/// + `finalise_quorum`); only the subcollection key + target id differ. The
/// `Checkpoint` model already carries its Ed25519 resolution `signature` +
/// `resolver_pubkey`, so the receiver
/// (`receive_auth::authorize_remote_checkpoint_resolution`) can verify the
/// resolution's authorship against the resolver's enrolled key end-to-end;
/// checkpoints dedupe on their id under the first-resolution-wins apply
/// (`checkpoints::apply_inbound_resolution`). The `EpochAdvance` epoch-freeze
/// checkpoint rides this transport (§25.2). Format spine votes: `4d3ea1c5` +
/// #1947 decision `00d599ec`.
///
/// # Errors
///
/// Returns `QuorumError::LocalWriteFailed` on the pathological detach race
/// where the tracker `Arc` is still referenced after fan-out.
pub async fn broadcast_checkpoint_resolution_quorum(
    config: &FederationConfig,
    checkpoint: &crate::models::Checkpoint,
) -> Result<AckTracker, QuorumError> {
    /// The surface name this broadcast records in scope rows and failure lanes.
    const SURFACE: &str = "checkpoint_resolution";
    let now = Instant::now();
    let tracker = Arc::new(Mutex::new(AckTracker::new(config.policy.clone(), now)));
    tracker.lock().await.record_local();

    let body = serde_json::json!({
        (field_names::SENDER_AGENT_ID): config.sender_agent_id,
        "memories": [],
        "checkpoints": [checkpoint],
        "dry_run": false,
    });

    // #2667 — DLQ landing bookkeeping (mirrors the store/delete lanes).
    // #9996 — only peers whose outbound scope admits this push get a
    // request, each with the body cut to its scope.
    let plan = super::outbound_scope::DispatchPlan::new(config, &body, SURFACE);
    plan.record_quorum_scope(&mut *tracker.lock().await, SURFACE);
    let mut explicit_failures: Vec<(String, String)> = Vec::new();

    let mut joins: PeerTasks<(String, AckOutcome)> = PeerTasks::new();
    for (peer, scoped) in plan.admitted() {
        let client = config.client.clone();
        let endpoint = peer.clone();
        let peer_id = peer.id.clone();
        let payload = scoped.clone();
        let target_id = checkpoint.id.clone();
        let api_key = config.api_key.clone();
        let signing_key = config.signing_key.clone();
        joins.spawn(peer.id.clone(), async move {
            let outcome = post_and_classify(
                &client,
                &endpoint,
                &payload,
                &target_id,
                Some(&target_id),
                api_key.as_deref(),
                signing_key.as_deref(),
            )
            .await;
            (peer_id, outcome)
        });
    }

    let deadline = now + config.policy.ack_timeout;
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            break;
        }
        match tokio::time::timeout(remaining, joins.join_next()).await {
            Ok(Some(Ok((peer_id, AckOutcome::Ack)))) => {
                tracker.lock().await.record_peer_ack(peer_id);
            }
            Ok(Some(Ok((peer_id, AckOutcome::IdDrift)))) => {
                tracker.lock().await.record_id_drift(peer_id);
            }
            Ok(Some(Ok((peer_id, AckOutcome::Fail(reason) | AckOutcome::Throttled(reason))))) => {
                tracing::warn!(
                    "federation: checkpoint-resolution peer {peer_id} failed for {}: {reason}",
                    checkpoint.id
                );
                explicit_failures.push((peer_id, reason));
            }
            Ok(Some(Err(e))) => {
                tracing::warn!("federation: checkpoint-resolution peer join error: {e}");
            }
            Ok(None) | Err(_) => break,
        }
        if tracker.lock().await.is_quorum_met(Instant::now()) {
            break;
        }
    }

    if !joins.is_empty() {
        tokio::spawn(async move {
            while let Some(res) = joins.join_next().await {
                if let Ok((peer_id, AckOutcome::Fail(reason) | AckOutcome::Throttled(reason))) = res
                {
                    tracing::debug!(
                        "federation: post-quorum checkpoint-resolution peer {peer_id} did not ack: {reason}"
                    );
                }
            }
        });
    }

    let tracker = Arc::try_unwrap(tracker)
        .map_err(|_| QuorumError::LocalWriteFailed {
            detail: TRACKER_ARC_STILL_REFERENCED.to_string(),
        })?
        .into_inner();
    land_push_failures(
        config,
        &tracker,
        &plan,
        explicit_failures,
        &format!("checkpoint:{}", checkpoint.id),
        SURFACE,
    )
    .await;
    Ok(tracker)
}

/// #1718 Commit B — fan out a freshly-created signal to peers via the
/// `/sync/push` envelope's `signals` subcollection and collect W-of-N acks.
/// Mirrors [`broadcast_pending_quorum`] exactly. The `Signal` model already
/// carries its Ed25519 `signature` + `sender_pubkey`, so the receiver
/// (Commit A) can verify authorship end-to-end; signals dedupe on their
/// UUID `id` (idempotent `INSERT … ON CONFLICT(id) DO NOTHING`). Wired into
/// the `signal_send` write path by Commit C.
///
/// # Errors
///
/// Returns `QuorumError::LocalWriteFailed` on the pathological detach race.
pub async fn broadcast_signal_create_quorum(
    config: &FederationConfig,
    signal: &crate::models::signal::Signal,
) -> Result<AckTracker, QuorumError> {
    /// The surface name this broadcast records in scope rows and failure lanes.
    const SURFACE: &str = "signal";
    let now = Instant::now();
    let tracker = Arc::new(Mutex::new(AckTracker::new(config.policy.clone(), now)));
    tracker.lock().await.record_local();

    let body = serde_json::json!({
        (field_names::SENDER_AGENT_ID): config.sender_agent_id,
        "memories": [],
        "signals": [signal],
        "dry_run": false,
    });

    // #2667 — DLQ landing bookkeeping (mirrors the store/delete lanes).
    // #9996 — only peers whose outbound scope admits this push get a
    // request, each with the body cut to its scope.
    let plan = super::outbound_scope::DispatchPlan::new(config, &body, SURFACE);
    plan.record_quorum_scope(&mut *tracker.lock().await, SURFACE);
    let mut explicit_failures: Vec<(String, String)> = Vec::new();

    let mut joins: PeerTasks<(String, AckOutcome)> = PeerTasks::new();
    for (peer, scoped) in plan.admitted() {
        let client = config.client.clone();
        let endpoint = peer.clone();
        let peer_id = peer.id.clone();
        let payload = scoped.clone();
        let target_id = signal.id.clone();
        let api_key = config.api_key.clone();
        let signing_key = config.signing_key.clone();
        joins.spawn(peer.id.clone(), async move {
            let outcome = post_and_classify(
                &client,
                &endpoint,
                &payload,
                &target_id,
                Some(&target_id),
                api_key.as_deref(),
                signing_key.as_deref(),
            )
            .await;
            (peer_id, outcome)
        });
    }

    let deadline = now + config.policy.ack_timeout;
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            break;
        }
        match tokio::time::timeout(remaining, joins.join_next()).await {
            Ok(Some(Ok((peer_id, AckOutcome::Ack)))) => {
                tracker.lock().await.record_peer_ack(peer_id);
            }
            Ok(Some(Ok((peer_id, AckOutcome::IdDrift)))) => {
                tracker.lock().await.record_id_drift(peer_id);
            }
            Ok(Some(Ok((peer_id, AckOutcome::Fail(reason) | AckOutcome::Throttled(reason))))) => {
                tracing::warn!(
                    "federation: signal peer {peer_id} failed for {}: {reason}",
                    signal.id
                );
                explicit_failures.push((peer_id, reason));
            }
            Ok(Some(Err(e))) => {
                tracing::warn!("federation: signal peer join error: {e}");
            }
            Ok(None) | Err(_) => break,
        }
        if tracker.lock().await.is_quorum_met(Instant::now()) {
            break;
        }
    }

    if !joins.is_empty() {
        tokio::spawn(async move {
            while let Some(res) = joins.join_next().await {
                if let Ok((peer_id, AckOutcome::Fail(reason) | AckOutcome::Throttled(reason))) = res
                {
                    tracing::debug!(
                        "federation: post-quorum signal peer {peer_id} did not ack: {reason}"
                    );
                }
            }
        });
    }

    let tracker = Arc::try_unwrap(tracker)
        .map_err(|_| QuorumError::LocalWriteFailed {
            detail: TRACKER_ARC_STILL_REFERENCED.to_string(),
        })?
        .into_inner();
    land_push_failures(
        config,
        &tracker,
        &plan,
        explicit_failures,
        &format!("signal:{}", signal.id),
        SURFACE,
    )
    .await;
    Ok(tracker)
}

/// v0.6.2 (S35): fan out a `namespace_meta` row (the `(namespace,
/// standard_id, parent_namespace)` tuple set by `set_namespace_standard`)
/// to peers via `sync_push.namespace_meta`. Without this, peers see the
/// standard memory (already fanned out via `broadcast_store_quorum`) but
/// not the meta row tying it to a namespace + parent — so the
/// parent-chain walk on the peer falls through to `auto_detect_parent`
/// and can return a different ancestor than the originator.
///
/// # Errors
///
/// Returns `QuorumError::LocalWriteFailed` on pathological detach race.
pub async fn broadcast_namespace_meta_quorum(
    config: &FederationConfig,
    entry: &NamespaceMetaEntry,
) -> Result<AckTracker, QuorumError> {
    /// The surface name this broadcast records in scope rows and failure lanes.
    const SURFACE: &str = "namespace_meta";
    let now = Instant::now();
    let tracker = Arc::new(Mutex::new(AckTracker::new(config.policy.clone(), now)));
    tracker.lock().await.record_local();

    let body = serde_json::json!({
        (field_names::SENDER_AGENT_ID): config.sender_agent_id,
        "memories": [],
        "namespace_meta": [entry],
        "dry_run": false,
    });

    let target_id = entry.namespace.clone();
    // #2667 — DLQ landing bookkeeping (mirrors the store/delete lanes).
    // #9996 — only peers whose outbound scope admits this push get a
    // request, each with the body cut to its scope.
    let plan = super::outbound_scope::DispatchPlan::new(config, &body, SURFACE);
    plan.record_quorum_scope(&mut *tracker.lock().await, SURFACE);
    let mut explicit_failures: Vec<(String, String)> = Vec::new();

    let mut joins: PeerTasks<(String, AckOutcome)> = PeerTasks::new();
    for (peer, scoped) in plan.admitted() {
        let client = config.client.clone();
        let endpoint = peer.clone();
        let peer_id = peer.id.clone();
        let payload = scoped.clone();
        let target = target_id.clone();
        let api_key = config.api_key.clone();
        let signing_key = config.signing_key.clone();
        joins.spawn(peer.id.clone(), async move {
            let outcome = post_and_classify(
                &client,
                &endpoint,
                &payload,
                &target,
                Some(&target),
                api_key.as_deref(),
                signing_key.as_deref(),
            )
            .await;
            (peer_id, outcome)
        });
    }

    let deadline = now + config.policy.ack_timeout;
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            break;
        }
        match tokio::time::timeout(remaining, joins.join_next()).await {
            Ok(Some(Ok((peer_id, AckOutcome::Ack)))) => {
                tracker.lock().await.record_peer_ack(peer_id);
            }
            Ok(Some(Ok((peer_id, AckOutcome::IdDrift)))) => {
                tracker.lock().await.record_id_drift(peer_id);
            }
            Ok(Some(Ok((peer_id, AckOutcome::Fail(reason) | AckOutcome::Throttled(reason))))) => {
                tracing::warn!(
                    "federation: namespace_meta peer {peer_id} failed for {}: {reason}",
                    entry.namespace
                );
                explicit_failures.push((peer_id, reason));
            }
            Ok(Some(Err(e))) => {
                tracing::warn!("federation: namespace_meta peer join error: {e}");
            }
            Ok(None) | Err(_) => break,
        }
        if tracker.lock().await.is_quorum_met(Instant::now()) {
            break;
        }
    }

    if !joins.is_empty() {
        tokio::spawn(async move {
            while let Some(res) = joins.join_next().await {
                if let Ok((peer_id, AckOutcome::Fail(reason) | AckOutcome::Throttled(reason))) = res
                {
                    tracing::debug!(
                        "federation: post-quorum namespace_meta peer {peer_id} did not ack: {reason}"
                    );
                }
            }
        });
    }

    let tracker = Arc::try_unwrap(tracker)
        .map_err(|_| QuorumError::LocalWriteFailed {
            detail: TRACKER_ARC_STILL_REFERENCED.to_string(),
        })?
        .into_inner();
    land_push_failures(
        config,
        &tracker,
        &plan,
        explicit_failures,
        &format!("namespace_meta:{}", entry.namespace),
        SURFACE,
    )
    .await;
    Ok(tracker)
}

/// v0.6.2 (S35 follow-up): fan out a namespace-standard *clear* to peers
/// via `sync_push.namespace_meta_clears`. PR #363 shipped set-side fanout
/// via `broadcast_namespace_meta_quorum` but left the clear path local-only
/// — alice clearing on node-1 didn't propagate to bob on node-2, so the
/// scenario-35 cross-peer clear assertion failed.
///
/// Same quorum contract as the set broadcast: local-write pre-counted, one
/// POST per peer, `sync_push` bodies stuffed with the list of cleared
/// namespaces, first W-of-N acks win.
///
/// # Errors
///
/// Returns `QuorumError::LocalWriteFailed` on pathological detach race.
pub async fn broadcast_namespace_meta_clear_quorum(
    config: &FederationConfig,
    namespaces: &[String],
) -> Result<AckTracker, QuorumError> {
    /// The surface name this broadcast records in scope rows and failure lanes.
    const SURFACE: &str = "namespace_meta_clear";
    let now = Instant::now();
    let tracker = Arc::new(Mutex::new(AckTracker::new(config.policy.clone(), now)));
    tracker.lock().await.record_local();

    let body = serde_json::json!({
        (field_names::SENDER_AGENT_ID): config.sender_agent_id,
        "memories": [],
        "namespace_meta_clears": namespaces,
        "dry_run": false,
    });

    // Use the joined namespace list as the ack-classifier's `target_id` so
    // post-quorum logs carry enough context to trace back to the operation.
    let target_id = namespaces.join(",");
    // #2667 — DLQ landing bookkeeping (mirrors the store/delete lanes).
    // #9996 — only peers whose outbound scope admits this push get a
    // request, each with the body cut to its scope.
    let plan = super::outbound_scope::DispatchPlan::new(config, &body, SURFACE);
    plan.record_quorum_scope(&mut *tracker.lock().await, SURFACE);
    let mut explicit_failures: Vec<(String, String)> = Vec::new();

    let mut joins: PeerTasks<(String, AckOutcome)> = PeerTasks::new();
    for (peer, scoped) in plan.admitted() {
        let client = config.client.clone();
        let endpoint = peer.clone();
        let peer_id = peer.id.clone();
        let payload = scoped.clone();
        let target = target_id.clone();
        let api_key = config.api_key.clone();
        let signing_key = config.signing_key.clone();
        joins.spawn(peer.id.clone(), async move {
            let outcome = post_and_classify(
                &client,
                &endpoint,
                &payload,
                &target,
                Some(&target),
                api_key.as_deref(),
                signing_key.as_deref(),
            )
            .await;
            (peer_id, outcome)
        });
    }

    let deadline = now + config.policy.ack_timeout;
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            break;
        }
        match tokio::time::timeout(remaining, joins.join_next()).await {
            Ok(Some(Ok((peer_id, AckOutcome::Ack)))) => {
                tracker.lock().await.record_peer_ack(peer_id);
            }
            Ok(Some(Ok((peer_id, AckOutcome::IdDrift)))) => {
                tracker.lock().await.record_id_drift(peer_id);
            }
            Ok(Some(Ok((peer_id, AckOutcome::Fail(reason) | AckOutcome::Throttled(reason))))) => {
                tracing::warn!(
                    "federation: namespace_meta_clear peer {peer_id} failed for [{}]: {reason}",
                    target_id
                );
                explicit_failures.push((peer_id, reason));
            }
            Ok(Some(Err(e))) => {
                tracing::warn!("federation: namespace_meta_clear peer join error: {e}");
            }
            Ok(None) | Err(_) => break,
        }
        if tracker.lock().await.is_quorum_met(Instant::now()) {
            break;
        }
    }

    if !joins.is_empty() {
        tokio::spawn(async move {
            while let Some(res) = joins.join_next().await {
                if let Ok((peer_id, AckOutcome::Fail(reason) | AckOutcome::Throttled(reason))) = res
                {
                    tracing::debug!(
                        "federation: post-quorum namespace_meta_clear peer {peer_id} did not ack: {reason}"
                    );
                }
            }
        });
    }

    let tracker = Arc::try_unwrap(tracker)
        .map_err(|_| QuorumError::LocalWriteFailed {
            detail: TRACKER_ARC_STILL_REFERENCED.to_string(),
        })?
        .into_inner();
    land_push_failures(
        config,
        &tracker,
        &plan,
        explicit_failures,
        &format!("namespace_meta_clear:{target_id}"),
        SURFACE,
    )
    .await;
    Ok(tracker)
}

/// v0.6.2 Patch 2 (S40): post-fanout catchup for `bulk_create`.
///
/// After the per-row `broadcast_store_quorum` fanouts complete, issue a
/// single batched `sync_push` per peer with *every* row the leader just
/// committed. Peer-side `insert_if_newer` is idempotent, so rows that
/// already landed via the per-row fanout are no-ops on the peer; rows
/// that a peer missed (post-quorum detach failure + retry both failed,
/// or post-quorum detach timed out on that peer) are applied.
///
/// ## Why a catchup batch in addition to retry-once?
///
/// v3r26 hermes-tls S40 and v3r27 ironclaw-off S40 both showed a
/// single row missing on one specific peer (499/500) despite the
/// retry-once fix in [`post_and_classify`]. Retry-once is a probability
/// improver, not a guarantee: a peer under sustained SQLite-mutex
/// contention can drop two consecutive POSTs inside the ~250ms retry
/// window. A terminal batched catchup closes that last gap at O(1)
/// extra POST per peer instead of O(N) retries per row.
///
/// ## Safety
///
/// - Idempotent: peer's `insert_if_newer` matches on `id` + `updated_at`
///   and no-ops on already-applied rows.
/// - Quorum contract unchanged: the catchup runs AFTER quorum has been
///   met and the HTTP response shape decided. It cannot weaken any
///   guarantee; it only strengthens eventual consistency.
/// - Non-blocking for caller semantics: errors are logged and returned
///   but the leader still returns 200 to the client. The `bulk_create`
///   HTTP contract only promises local commit + W-1 peer acks, and
///   those have already landed by the time this is called.
///
/// Returns a map of `peer_id -> error string` for peers where the
/// catchup POST itself failed (logged by the caller). A successful
/// catchup POST appears in the map as an empty string or is omitted.
pub async fn bulk_catchup_push(
    config: &FederationConfig,
    memories: &[Memory],
) -> Vec<(String, String)> {
    if memories.is_empty() || config.peers.is_empty() {
        return Vec::new();
    }
    let body = serde_json::json!({
        (field_names::SENDER_AGENT_ID): config.sender_agent_id,
        "memories": memories,
        "dry_run": false,
    });
    // #9996 — catch-up obeys the same outbound scope as the live lanes.
    let plan = super::outbound_scope::DispatchPlan::new(config, &body, "bulk_catchup");
    let mut joins: PeerTasks<(String, Result<(), String>)> = PeerTasks::new();
    for (peer, scoped) in plan.admitted() {
        let client = config.client.clone();
        let url = peer.sync_push_url.clone();
        let id = peer.id.clone();
        let payload = scoped.body().clone();
        let api_key = config.api_key.clone();
        let signing_key = config.signing_key.clone();
        joins.spawn(peer.id.clone(), async move {
            // #3148 — the catch-up batch is a FULL memory-content egress, so
            // it goes through the SAME `build_governed_peer_post` builder the
            // per-row fanout uses: the `NetworkRequest` governance gate runs
            // BEFORE any byte leaves the process (an operator refuse-rule for
            // this peer host now blocks the batch lane too, and the daemon
            // hook emits the `governance.check` signed_events row), and the
            // FED-P3a credential / FED-P4d chain headers ride along with the
            // signature / nonce / api-key / peer-id set. Pre-fix this lane
            // open-coded its own request and honoured NEITHER.
            let mut req = match build_governed_peer_post(
                &client,
                &url,
                &payload,
                api_key.as_deref(),
                signing_key.as_deref(),
            ) {
                Ok(req) => req,
                Err(reason) => {
                    // #3654 — a local refusal before any byte left is still a
                    // failed push to this peer.
                    super::freshness::record(
                        &id,
                        super::freshness::Direction::Push,
                        super::freshness::Observation::Failure(
                            super::freshness::FailureClass::Other,
                        ),
                    );
                    return (id, Err(reason));
                }
            };
            // No Idempotency-Key on the batch — the batch is itself an
            // idempotent replay, and the peer's `insert_if_newer`
            // dedupes per row by (id, updated_at).
            req = req.header(CATCHUP_HEADER, CATCHUP_HEADER_VALUE_BULK);
            use super::freshness::{FailureClass, Observation};
            let (outcome, observation) = match req.send().await {
                Ok(resp) if resp.status().is_success() => {
                    // #1579 B5 — drain the (success) body so the
                    // connection returns to the keep-alive pool.
                    // #3654 — and read the receiver's own report while doing
                    // so: the peer's push freshness counts a batch as a
                    // success only when the peer applied it (#2341). #9996
                    // (vote V2-9996 C-2) — an unreadable 2xx body is no proof
                    // of apply, as in `post_once`, so it is not a success.
                    // #4033 — through the ONE capped reader. An OVERSIZE
                    // report is a failed push to this peer.
                    match super::capped_body::read_body_capped(
                        resp,
                        super::capped_body::push_response_cap(),
                    )
                    .await
                    {
                        Err(e @ super::capped_body::BodyReadError::TooLarge { .. }) => (
                            Err(push_response_too_large_reason(&e)),
                            Observation::Failure(FailureClass::NotApplied),
                        ),
                        read => {
                            let applied = read
                                .ok()
                                .and_then(|bytes| {
                                    serde_json::from_slice::<serde_json::Value>(&bytes).ok()
                                })
                                .is_some_and(|v| success_report_non_ack_reason(&v).is_none());
                            let observation = if applied {
                                Observation::Success
                            } else {
                                Observation::Failure(FailureClass::NotApplied)
                            };
                            (Ok(()), observation)
                        }
                    }
                }
                Ok(resp) => {
                    // #1579 B5 — same drain on the error arm; see
                    // `post_once` for the fresh-handshake rationale.
                    let status = resp.status();
                    drain_push_response_capped(resp).await;
                    // #3148 — reuse the canonical `http {status}` shape helper
                    // rather than re-inlining the literal (pm-v3.1).
                    (
                        Err(http_status_reason(status)),
                        Observation::Failure(FailureClass::from_http_status(status.as_u16())),
                    )
                }
                Err(e) => (
                    Err(crate::url_display::network_failure(&e)),
                    Observation::Failure(FailureClass::Unreachable),
                ),
            };
            super::freshness::record(&id, super::freshness::Direction::Push, observation);
            (id, outcome)
        });
    }
    let mut errors = Vec::new();
    while let Some(res) = joins.join_next().await {
        match res {
            Ok((peer_id, Err(err))) => {
                tracing::warn!("bulk_catchup_push: peer {peer_id} failed: {err}");
                errors.push((peer_id, err));
            }
            Ok((_, Ok(()))) => {}
            Err(e) => {
                // #3654 — the failed task keeps its peer (pre-#3654 this
                // pushed the literal "unknown").
                tracing::warn!("bulk_catchup_push: join error: {e}");
                let reason = e.error.to_string();
                errors.push((e.peer_id, reason));
            }
        }
    }
    errors
}
