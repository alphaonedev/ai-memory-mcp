// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Push-DLQ replay constants, batch-size knobs, depth-warning state, and
//! quarantine-cause taxonomy (#1544, #1579, #2442, #2672, #9996).

use std::sync::atomic::AtomicI64;

use crate::federation::constants::PUSH_DLQ_TRACE_TARGET;

/// Baseline batch size for one replay tick — also the floor of the
/// #1579 B5 adaptive batch below. Tuned high enough to drain a
/// steady-state backlog quickly (a peer down for an hour with a
/// 100/min ingest rate accumulates ~6000 rows) but low enough that a
/// single tick won't monopolise the runtime if every replay attempt
/// itself succeeds against a peer that's now healthy.
pub const REPLAY_BATCH_SIZE: usize = 64;

/// #1579 B5 — env knob naming the upper cap of the adaptive replay
/// batch. The fixed 64-row tick gave a drain ceiling of 128 rows/min/
/// peer at the 30s cadence — a 62k-row backlog (the #1578 event) took
/// 8+ hours to drain. The worker now scales the per-tick take to
/// `backlog.clamp(REPLAY_BATCH_SIZE, cap)`; this env var overrides the
/// compiled cap ([`DEFAULT_REPLAY_MAX_BATCH`]). Zero / garbage values
/// fall through to the default (house style — a stray `0` can never
/// wedge the drain). Quarantine semantics (`MAX_REPLAY_ATTEMPTS`, the
/// #1578 `attempt_count` take-exclusion) are unchanged.
pub const ENV_FED_DLQ_REPLAY_MAX_BATCH: &str = "AI_MEMORY_FED_DLQ_REPLAY_MAX_BATCH";

/// #1579 B5 — compiled default for the adaptive replay-batch cap.
/// 2048 rows/tick at the default 30s cadence = ~4096 rows/min/peer
/// bulk-drain ceiling (vs the fixed-64 ceiling of 128/min), while
/// bounding per-tick memory: DLQ payloads are single-memory push
/// bodies (KB-scale), so a full cap-sized take stays in the low tens
/// of MB even on a 62k-row backlog.
pub const DEFAULT_REPLAY_MAX_BATCH: usize = 2048;

/// #1579 B5 — resolve the adaptive replay-batch cap: env override
/// ([`ENV_FED_DLQ_REPLAY_MAX_BATCH`]) > compiled default. Values that
/// fail to parse, are zero, or undercut the [`REPLAY_BATCH_SIZE`]
/// floor fall through to the default with a warn — the cap may never
/// shrink the worker below its historical fixed batch.
#[must_use]
pub fn replay_max_batch() -> usize {
    match std::env::var(ENV_FED_DLQ_REPLAY_MAX_BATCH) {
        Ok(raw) => match raw.trim().parse::<usize>() {
            Ok(v) if v >= REPLAY_BATCH_SIZE => v,
            _ => {
                tracing::warn!(
                    target: PUSH_DLQ_TRACE_TARGET,
                    raw = %raw,
                    "ignoring {ENV_FED_DLQ_REPLAY_MAX_BATCH}={raw} (must be an integer >= \
                     {REPLAY_BATCH_SIZE}); using default {DEFAULT_REPLAY_MAX_BATCH}"
                );
                DEFAULT_REPLAY_MAX_BATCH
            }
        },
        Err(_) => DEFAULT_REPLAY_MAX_BATCH,
    }
}

/// #1032 (HIGH, 2026-05-21) — quarantine threshold for DLQ rows.
///
/// Pre-#1032 the replay worker retried every pending row forever. A
/// row that systematically rejects (peer-side schema validation
/// refusal, leader-side key rotation invalidating the signature, or
/// per-row size cap mismatch) would accumulate `attempt_count`
/// indefinitely while the worker kept re-issuing HTTP POSTs to the
/// peer every tick (network amplification) AND the `pending_dlq_count`
/// gauge would never settle. Once `attempt_count >= MAX_REPLAY_ATTEMPTS`
/// the row is *quarantined*: the take query EXCLUDES it (#1578 — the
/// pre-fix exclusion happened only in-loop, so once a full batch of
/// oldest rows hit the ceiling they starved the take set and the
/// queue wedged), the `federation_push_dlq_quarantined` Prometheus
/// counter increments, and the operator gets a tracing::warn line.
/// No CLI drain ships at v0.7.0; the data-layer drain procedure is
/// documented in docs/TROUBLESHOOTING.md §federation-push-DLQ.
///
/// 100 attempts at ~30-second tick cadence = ~50 minutes of retries
/// before quarantine. That's generous for legitimate transient
/// failures (peer restart, network blip) and tight enough to surface
/// systematic-rejection footguns quickly.
pub const MAX_REPLAY_ATTEMPTS: i32 = 100;

/// #9996 — the most pending rows one peer may hold. An enqueue of a
/// non-delete payload for a NEW `(memory_id, peer_id)` pair past this bound
/// is refused with [`REASON_DLQ_PEER_CAP`] and counted per peer in
/// [`super::push_dlq_cap`] (review #10026 C-F3); a refresh of an existing
/// pending row still lands. Nothing is deleted: the refused write stays
/// reachable through the peer's `/sync/since` catch-up. A deletion-class
/// payload (a non-empty `deletions` array) is exempt: a deletion is not
/// recoverable through catch-up, and its rows are bounded by the corpus
/// size. Concurrent enqueues on Postgres can pass the bound by at most the
/// number of writers in flight.
pub const MAX_PENDING_DLQ_ROWS_PER_PEER: i64 = 50_000;

/// #9996 — the error text of an enqueue refused by
/// [`MAX_PENDING_DLQ_ROWS_PER_PEER`].
pub const REASON_DLQ_PEER_CAP: &str = "push DLQ: per-peer pending-row cap reached";

/// #9996 — the lane name the replay worker reports refusals under.
pub(super) const REPLAY_LANE: &str = "dlq_replay";

/// #9624 — retention window for acknowledged (`replayed_at IS NOT NULL`)
/// push-DLQ rows before the replay worker prunes them (7 days).
pub const REPLAYED_DLQ_RETENTION_SECS: i64 = crate::SECS_PER_WEEK;

/// #9624 — maximum acknowledged push-DLQ rows pruned in one replay tick so a
/// large historical backlog drains smoothly without holding SQLite's WAL lock
/// or starving PostgreSQL autovacuum.
pub const REPLAYED_DLQ_PRUNE_BATCH_LIMIT: usize = 1024;

/// #1544 — env knob for the federation push-DLQ depth WARN threshold.
pub(super) const FED_DLQ_DEPTH_WARN_THRESHOLD_ENV: &str = "AI_MEMORY_FED_DLQ_DEPTH_WARN_THRESHOLD";
/// Compiled default depth at which the rising-edge WARN fires.
pub(super) const DEFAULT_FED_DLQ_DEPTH_WARN_THRESHOLD: i64 = 1000;

/// Resolve the depth-WARN threshold (env > compiled default). A
/// non-positive / unparseable value falls through to the default.
pub(super) fn dlq_depth_warn_threshold() -> i64 {
    std::env::var(FED_DLQ_DEPTH_WARN_THRESHOLD_ENV)
        .ok()
        .and_then(|v| v.trim().parse::<i64>().ok())
        .filter(|n| *n > 0)
        .unwrap_or(DEFAULT_FED_DLQ_DEPTH_WARN_THRESHOLD)
}

/// #1544 — rising-edge tracker so the DLQ-depth WARN fires ONCE when the
/// depth crosses up through the threshold (and an INFO once on recovery
/// below it), not every replay tick — a per-tick WARN at 80k rows would
/// drown the very signal it is meant to be. `0` = below, `1` = at/over.
pub(super) static DLQ_DEPTH_OVER_THRESHOLD: AtomicI64 = AtomicI64::new(0);

use crate::federation::receive_auth::lanes::{
    CAUSE_NAMESPACE_PROBE_UNRESOLVABLE, CAUSE_UNENROLLED_AUTHOR_STRICT,
};

/// #2442 — marker prefixed onto `last_error` when a DLQ row is found to carry
/// a pre-#2442 POSITIONAL routing key.
///
/// Deliberately NOT fed to [`classify_quarantine_cause`]. That classifier is
/// an ORDERED SUBSTRING matcher over `last_error`, and while no peer-supplied
/// TEXT reaches that string (every producer formats only counts, a status
/// code, or a local error), a peer-supplied INTEGER does:
/// `sync::success_report_non_ack_reason` interpolates the receiver's own
/// `skipped` count via `as_u64`. A peer answering 200 with `{"skipped": 429}`
/// therefore mints a `last_error` containing `429` — which already matches
/// this classifier's FIRST arm (`quota`) and `reset_throttled_quarantine`'s
/// `LIKE '%429%'` on both backends, resetting `attempt_count = 0` forever and
/// defeating the quarantine ceiling (#2672). Adding an arm keyed on a token in
/// this string would widen that same laundering surface. It would ALSO
/// override the row's real quarantine cause: a legacy-keyed row that was
/// already failing `http 400` is still a `permanent` row, and the routing key
/// is the secondary fact. The legacy condition is decided from the SHAPE of
/// `row.peer_id` — structured input a peer cannot influence — and surfaced on
/// its own counter (`ai_memory_federation_push_dlq_legacy_positional_total`),
/// never by string-matching an error message.
pub(super) const LEGACY_PEER_ID_MARKER: &str = "[#2442 legacy positional peer_id]";

/// #2442 — has this row's `last_error` already been annotated with
/// [`LEGACY_PEER_ID_MARKER`]?
///
/// Re-annotating on every tick would append the marker ~100 times before the
/// row quarantines and grow `last_error` without bound. Annotating exactly
/// once keeps the ORIGINAL enqueue reason — the forensic record of why the
/// write was undelivered in the first place — verbatim and permanent inside
/// the string.
pub(super) fn already_marked_legacy(last_error: &str) -> bool {
    // #2672 — the marker leads the DIAGNOSTIC half; the typed class tag (when
    // present) leads the whole string and must stay in front of it.
    crate::federation::dlq_class::detail_of(last_error).starts_with(LEGACY_PEER_ID_MARKER)
}

/// #2442 — fires the operator-facing WARN once per process rather than once
/// per row per tick. A large legacy backlog would otherwise emit the same
/// paragraph thousands of times a minute and drown the signal it exists to
/// raise — the same reasoning as the edge-triggered depth alarm above.
pub(super) static LEGACY_PEER_ID_WARNED: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

/// #9996 (vote V2-9996 C-3) — the quarantine cause label of a row the sender
/// refused to send because it is outside the peer's outbound scope. The row
/// is kept (never deleted); [`redrive_out_of_scope_once`] re-admits it at the
/// next replay-worker start, so widening the scope and restarting re-drives it.
pub const CAUSE_OUTBOUND_SCOPE: &str = "outbound_scope";

/// #1544 — map a free-text DLQ `last_error` to a CLOSED-set quarantine
/// cause label so the Prometheus label cardinality is bounded by
/// construction (never the raw string). `quota` is operator-actionable
/// (raise `AI_MEMORY_MAX_MEMORIES_PER_DAY` / wait for the daily reset);
/// `permanent` is a broken row needing a manual drain.
pub(super) fn classify_quarantine_cause(last_error: &str) -> &'static str {
    // v1.0.0 #2672 — a row minted by THIS binary carries a typed, leading
    // class tag decided from the real HTTP status / the local call site, so
    // its label comes from a DISCRIMINANT, never from grepping prose for
    // digits a peer chose. The two receiver-cause tokens below are ALPHABETIC
    // and can therefore never be produced by the only peer-supplied inputs
    // (`skipped` / `unsupported_on_postgres`, both parsed with `as_u64`), so
    // they remain a safe refinement of the class label. Should a future
    // receiver wire change echo a cause in its 200 body, it MUST arrive as a
    // typed field — never as text folded into this string.
    if let Some((class, detail)) = crate::federation::dlq_class::parse(last_error) {
        if detail.contains(CAUSE_UNENROLLED_AUTHOR_STRICT) {
            return CAUSE_UNENROLLED_AUTHOR_STRICT;
        }
        if detail.contains(CAUSE_NAMESPACE_PROBE_UNRESOLVABLE) {
            return CAUSE_NAMESPACE_PROBE_UNRESOLVABLE;
        }
        // #9996 — the sender's own scope check stamped this token (never a
        // peer), so it is a trusted refinement of the class label.
        if detail.starts_with(CAUSE_OUTBOUND_SCOPE) {
            return CAUSE_OUTBOUND_SCOPE;
        }
        return class.quarantine_cause();
    }
    classify_quarantine_cause_legacy(last_error)
}

/// #2672 — the PRE-#2672 substring classifier, retained ONLY for rows written
/// by an older binary (no class tag).
///
/// Kept verbatim so an in-flight upgrade backlog keeps its historical labels
/// rather than all collapsing to `other`.
///
/// It cannot launder peer input: EVERY reason that can carry peer-derived
/// bytes (the HTTP status line, the 2xx non-ack counts, the transport error,
/// and the retry concatenation of any two of those) is class-stamped at the
/// point it is minted, so a peer-chosen count always lands in a TAGGED row.
/// The only untagged reasons this binary still writes are fixed LOCAL literals
/// with no digits (`deadline_exceeded`, the erasure-outbox queue markers),
/// which no digit-keyed arm here can match.
pub(super) fn classify_quarantine_cause_legacy(last_error: &str) -> &'static str {
    use crate::federation::dlq_class::{
        CAUSE_ID_DRIFT, CAUSE_OTHER, CAUSE_PEER_REMOVED, CAUSE_PERMANENT, CAUSE_QUOTA,
        CAUSE_UNENROLLED_PEER,
    };
    if last_error.contains("429") {
        CAUSE_QUOTA
    } else if last_error.contains(CAUSE_UNENROLLED_AUTHOR_STRICT) {
        // #1801→#1954 item 7 — a honored third-party relayed write refused
        // under the v1.0.0 write-sig flip because the ORIGIN author has no
        // locally-enrolled key. Distinct from `unenrolled_peer` (the transport
        // peer): here the PEER is enrolled but the attributed AUTHOR is not.
        // Operator-actionable — enroll the author's key at the receiving node
        // (the manual substitute for the deferred TOFU key distribution).
        CAUSE_UNENROLLED_AUTHOR_STRICT
    } else if last_error.contains(CAUSE_NAMESPACE_PROBE_UNRESOLVABLE) {
        // #2488 — the receiver could not RESOLVE the target row's namespace, so
        // the federated-delete scope gate failed closed. Distinct from a scope
        // refusal: the peer's config is fine and the row is un-erasable until
        // the read succeeds. Operator-actionable at the RECEIVER's storage, not
        // at the sender's allowlist.
        //
        // STILL DORMANT after #2498. The delete lane now DOES enqueue, so the
        // refused deletion reaches the DLQ and is retried — but this specific
        // LABEL remains unreachable, and #2498 did not change that. The
        // receiver emits the `namespace_probe_unresolvable` token ONLY as a
        // `tracing` field (`src/handlers/federation_receive.rs:892,2168,2494,
        // 2600`; `src/handlers/federation_signing_check.rs:671`) and never in
        // the HTTP 200 response body — the body carries only the `skipped`
        // counter — so the sender's `last_error` is #2341's
        // `success_report_non_ack_reason` text ("peer 2xx but N item(s)
        // skipped …") and can never contain the token. The remaining
        // precondition is a RECEIVER-side wire change that echoes the cause in
        // the 200 body (a wire-shape change needing its own vote, #2498 §3 of
        // the issue). Classified here so the closed label set is already
        // correct when that lands, and so the token has exactly one meaning
        // across the substrate.
        CAUSE_NAMESPACE_PROBE_UNRESOLVABLE
    } else if last_error.contains("401") || last_error.contains("403") {
        // The replay last_error is the `http {status}` shape, so 401/403
        // is the enrolment/auth signal (the peer's JSON `peer_not_enrolled`
        // body is not carried in last_error).
        CAUSE_UNENROLLED_PEER
    } else if last_error.contains(CAUSE_ID_DRIFT) {
        CAUSE_ID_DRIFT
    } else if last_error.contains("no longer in FederationConfig") {
        CAUSE_PEER_REMOVED
    } else if last_error.contains("400")
        || last_error.contains("422")
        || last_error.contains("signature")
        || last_error.contains("schema")
        // #2341 — a 2xx whose receiver report counted the push
        // `unsupported_on_postgres` is structurally un-appliable on that
        // peer (FED-RQ-01 subcollection gap), not a transient flap.
        || last_error.contains(crate::federation::wire_consts::UNSUPPORTED_ON_POSTGRES_FIELD)
    {
        CAUSE_PERMANENT
    } else {
        CAUSE_OTHER
    }
}

/// #9996 — the `LIKE` prefix of a row quarantined by the sender's outbound
/// scope check: the permanent class tag, then `outbound_scope: `. The class
/// tag is sender-minted and opens the column, so a peer's reason text can
/// never take this form. Review #10026 L3: the stamp is LIKE-escaped (`\`
/// is the escape character, `ESCAPE '\'` on both backends) so its `_` and
/// any `%` match only themselves; the one wildcard is the trailing `%`.
#[must_use]
pub fn out_of_scope_like_prefix() -> String {
    let stamp = crate::federation::dlq_class::DlqErrorClass::Permanent
        .stamp(&format!("{CAUSE_OUTBOUND_SCOPE}: "));
    let mut p = crate::storage::escape_like_pattern(&stamp);
    p.push('%');
    p
}
