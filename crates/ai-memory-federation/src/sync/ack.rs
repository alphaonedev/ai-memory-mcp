// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Shared acknowledgement outcomes, response-report classification, retry/DLQ
//! constants, and [`ActionTransitionOp`] wire payload for federation sync.
//!
//! Leaf module with only `dlq_class` dependency so `freshness` and `push_dlq`
//! can import [`AckOutcome`] without forming a cycle with `sync`.

use std::time::Duration;

/// #1558 batch 5 wave 2 — `QuorumError::LocalWriteFailed` detail used
/// at every `Arc::try_unwrap(tracker)` finalise point in this file
/// (one per fanout variant). File-local const; byte-identical detail.
pub(super) const TRACKER_ARC_STILL_REFERENCED: &str = "tracker arc still referenced at finalise";

#[derive(Debug)]
pub(crate) enum AckOutcome {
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
/// [`DlqErrorClass`](crate::dlq_class::DlqErrorClass) tag derived from the
/// REAL status line, so the push-DLQ retry/label logic reads a structural
/// discriminant instead of grepping this prose for `429`/`400`/`401`. The
/// human text is unchanged and follows the tag verbatim.
pub(super) fn http_status_reason(status: reqwest::StatusCode) -> String {
    crate::dlq_class::DlqErrorClass::from_http_status(status.as_u16())
        .stamp(&format!("http {status}"))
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
pub(crate) fn success_report_non_ack_reason(v: &serde_json::Value) -> Option<String> {
    let count = |key: &str| v.get(key).and_then(serde_json::Value::as_u64).unwrap_or(0);
    let unsupported = count(crate::wire_consts::UNSUPPORTED_ON_POSTGRES_FIELD);
    let skipped = count(crate::wire_consts::SKIPPED_FIELD);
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
            crate::dlq_class::DlqErrorClass::PeerUnsupported.stamp(&format!(
                "peer 2xx but {unsupported} item(s) {} (not applied on this peer)",
                crate::wire_consts::UNSUPPORTED_ON_POSTGRES_FIELD
            )),
        );
    }
    if skipped > 0 {
        return Some(crate::dlq_class::DlqErrorClass::PeerRefused.stamp(&format!(
            "peer 2xx but {skipped} item(s) skipped (refused/not applied by receiver)"
        )));
    }
    let rewind_failed = count(crate::models::field_names::REWIND_INTENTS_FAILED);
    let stops_failed = count(crate::models::field_names::FLEET_RECORD_STOPS_FAILED);
    if rewind_failed > 0 || stops_failed > 0 {
        return Some(crate::dlq_class::DlqErrorClass::Other.stamp(&format!(
            "peer 2xx but fleet control actuation failed (rewinds={rewind_failed}, stops={stops_failed})"
        )));
    }
    None
}

/// Backoff before the single retry attempt in [`post_and_classify`].
/// Short enough to fit both attempts inside the default 2s ack deadline
/// plus the per-request client timeout; long enough to let a transient
/// peer-side SQLite-mutex contention or network flap clear.
pub(crate) const FANOUT_RETRY_BACKOFF: Duration = Duration::from_millis(250);

/// #2667 — reason stamped on a `federation_push_dlq` row when a peer never
/// acked inside the deadline and no explicit per-peer failure was observed
/// (the task was deadline-evicted before it reported an outcome).
pub(crate) const DEADLINE_EXCEEDED_REASON: &str = "deadline_exceeded";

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
