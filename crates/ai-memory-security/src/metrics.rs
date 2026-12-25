// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! v0.6.0.0 Prometheus metrics. Exposed at `GET /metrics` by the daemon.
//!
//! Minimal, non-invasive instrumentation — the process has a single
//! default `Registry`, a handful of global counters and a couple of
//! histograms. Callers increment via the typed helpers (`record_store`,
//! `record_recall`) rather than poking the registry directly so a future
//! metrics-backend swap stays internal.

use std::sync::OnceLock;
use std::sync::atomic::{AtomicU64, Ordering};

use prometheus::{
    Encoder, HistogramVec, IntCounter, IntCounterVec, IntGauge, IntGaugeVec, Registry, TextEncoder,
};

// =====================================================================
// pm-v3.1 PR8 (issue #1174) — HNSW eviction observability.
//
// Pre-PR8 lived as two free `static AtomicU64`s at the top of
// `src/hnsw.rs`. Class A "SHOULD" extraction: the counters are
// metrics-bound (surfaced in `/metrics`, `memory_capabilities`,
// `memory_stats`) so the metrics registry is the natural owner.
//
// The Prometheus handles (`hnsw_evictions_total` IntCounter +
// `hnsw_last_eviction_at_nanos` IntGauge in `Metrics`) carry the
// scrape-side wiring. The atomics below carry the read-side logic
// (`evicted_recently` 60s window) AND the test-only reset path that
// prometheus's monotonic-counter discipline does not support. Both
// kept-in-lockstep by the `record_hnsw_eviction` sink and the
// `reset_hnsw_eviction_counters_for_test` resetter.
//
// Process-local. The counters reset on restart because the index
// itself resets on restart. Both atomics are touched only on the
// eviction edge (rare: requires >100k vectors), so there is no
// measurable hot-path cost.
// =====================================================================

static HNSW_EVICTIONS_TOTAL: AtomicU64 = AtomicU64::new(0);
static HNSW_LAST_EVICTION_AT_NANOS: AtomicU64 = AtomicU64::new(0);

/// Record one HNSW eviction event. Bumps the process-local cumulative
/// counter by `count`, sets the last-eviction wall-clock nanos to
/// `now_nanos`, and mirrors both onto the Prometheus registry handles
/// so `/metrics` scrapes see the same signal without a separate
/// observer thread.
pub fn record_hnsw_eviction(count: u64, now_nanos: u64) {
    HNSW_EVICTIONS_TOTAL.fetch_add(count, Ordering::Relaxed);
    HNSW_LAST_EVICTION_AT_NANOS.store(now_nanos, Ordering::Relaxed);
    let r = registry();
    r.hnsw_evictions_total.inc_by(count);
    // IntGauge value is i64; nanos can exceed i64::MAX in ~292 years
    // past the UNIX epoch — saturating clamp keeps the gauge in range
    // for any plausible operator timeline.
    #[allow(clippy::cast_possible_wrap)]
    let nanos_i64 = i64::try_from(now_nanos).unwrap_or(i64::MAX);
    r.hnsw_last_eviction_at_nanos.set(nanos_i64);
}

/// Cumulative HNSW oldest-eviction count since process start. Reads
/// from the process-local atomic; the same value is scrape-visible at
/// `/metrics` as `ai_memory_hnsw_evictions_total`.
#[must_use]
pub fn hnsw_evictions_total() -> u64 {
    HNSW_EVICTIONS_TOTAL.load(Ordering::Relaxed)
}

/// Wall-clock UNIX nanoseconds of the most recent HNSW eviction (0 if
/// none have occurred this process). Reads from the process-local
/// atomic; the same value is scrape-visible at `/metrics` as
/// `ai_memory_hnsw_last_eviction_at_nanos`.
#[must_use]
pub fn hnsw_last_eviction_at_nanos() -> u64 {
    HNSW_LAST_EVICTION_AT_NANOS.load(Ordering::Relaxed)
}

/// Reset the HNSW eviction counters. Test-only: production callers
/// must never reach into the counter directly. The Prometheus
/// monotonic-counter discipline does NOT permit decrement, so the
/// scrape-side `ai_memory_hnsw_evictions_total` retains its
/// cumulative value across the reset — only the process-local
/// atomics (used by `hnsw_evictions_total()`, `evicted_recently`,
/// and `memory_stats`) drop back to zero. This asymmetry is
/// deliberate: `/metrics` scrapes are time-series consumers that
/// expect monotonic counters; the in-process reset is a unit-test
/// affordance.
#[doc(hidden)]
pub fn reset_hnsw_eviction_counters_for_test() {
    HNSW_EVICTIONS_TOTAL.store(0, Ordering::Relaxed);
    HNSW_LAST_EVICTION_AT_NANOS.store(0, Ordering::Relaxed);
    // Mirror the gauge reset so scrape-side `last_eviction_at_nanos`
    // also flips back to 0 (gauges, unlike counters, may decrement).
    registry().hnsw_last_eviction_at_nanos.set(0);
}

/// Handles to the registered metric families. Built once on first access
/// via `registry()`.
///
/// Fields are public so call sites in `handlers.rs`, future
/// `subscriptions.rs`, and the test module can `.inc()` / `.observe()` /
/// `.set()` directly. `#[allow(dead_code)]` covers the handles that
/// aren't wired to a caller yet — they surface in `/metrics` output
/// (see the `render_includes_registered_names` test) and will be
/// instrumented as sibling features land (hnsw gauge via the HNSW
/// module, subscriptions gauge via the webhook PR, webhook counters
/// via the dispatch path, etc.).
#[allow(dead_code)]
mod collectors;
mod recorders;
mod registration;
mod registration_ext;

#[cfg(test)]
mod metrics_tests;

pub use collectors::LOG_WRITE_FAILURES_TOTAL;
pub use recorders::*;

pub struct Metrics {
    pub registry: Registry,
    /// `#10830` (`SRE-P1-2`) — per-route HTTP request counter (Rate & Errors),
    /// labeled by normalized HTTP `method`, Axum `MatchedPath` `route`
    /// template (or `<unmatched>`), and numeric `status` code.
    pub http_requests_total: IntCounterVec,
    /// `#10830` (`SRE-P1-2`) — per-route HTTP request duration histogram
    /// (Duration), labeled by normalized `method` and `MatchedPath` `route`.
    pub http_request_duration_seconds: HistogramVec,
    /// `#10830` (`SRE-P1-2`) — scalar counter of HTTP requests terminated by
    /// the per-request wall-clock timeout middleware (504 Gateway Timeout).
    pub http_timeouts_total: IntCounter,
    /// `#10830` (`SRE-P1-2`) — PostgreSQL hash-chain sequence allocation
    /// retries, labeled by closed `chain` (`signed_events` | `memory_revisions`).
    pub chain_append_retries_total: IntCounterVec,
    /// `#10830` (`SRE-P1-2`) — PostgreSQL hash-chain appends that exhausted
    /// their retry budget and failed closed, labeled by `chain`.
    pub chain_append_exhausted_total: IntCounterVec,
    /// `#10830` (`SRE-P1-2`) — PostgreSQL hash-chain appends that escalated
    /// to `pg_advisory_xact_lock`, labeled by `chain`.
    pub chain_append_lock_escalations_total: IntCounterVec,
    pub store_total: IntCounterVec,
    pub recall_total: IntCounterVec,
    pub recall_latency_seconds: HistogramVec,
    pub autonomy_hook_total: IntCounterVec,
    pub contradiction_detected_total: IntCounter,
    pub webhook_dispatched_total: IntCounter,
    pub webhook_failed_total: IntCounter,
    /// #3659 — `subscription_events.delivery_status` transitions that
    /// reached the database. The persistence twin of the wire counters
    /// above: "delivered" and "history persisted" are different claims.
    pub webhook_audit_status_persisted_total: IntCounter,
    /// #3659 — delivery-audit bookkeeping failures by stage (`open` |
    /// `status_update` | `status_no_row` | `dispatch_counter`; closed set,
    /// pre-touched to 0). Any increment means the persisted delivery
    /// history disagrees with the wire outcome for some correlation id.
    pub webhook_audit_update_failed_total: IntCounterVec,
    /// #3659 — unix seconds of the last bookkeeping failure; `0` = none.
    pub webhook_audit_last_failure_at_seconds: IntGauge,
    pub memories_gauge: IntGauge,
    /// v1.0.0 #2583 — UNIX seconds at which `memories_gauge` was last
    /// recomputed; `0` = never. Published in lockstep with the count by
    /// [`crate::background::memories_gauge::publish`].
    ///
    /// This is NOT decoration. Once the corpus count is pre-computed rather
    /// than recomputed per scrape, a refresher that dies would otherwise
    /// freeze `ai_memory_memories` at a plausible-looking value forever —
    /// including straight through a mass deletion — while Prometheus `up`
    /// stays 1. That is the #2444 "reports success while doing nothing"
    /// shape. Alert on `time() - ai_memory_memories_refreshed_at_seconds`.
    pub memories_gauge_refreshed_at: IntGauge,
    pub hnsw_size_gauge: IntGauge,
    pub subscriptions_active_gauge: IntGauge,
    pub curator_cycles_total: IntCounter,
    pub curator_operations_total: IntCounterVec,
    pub curator_cycle_duration_seconds: HistogramVec,
    /// Ultrareview #343: count of post-quorum fanout tasks whose
    /// outcome could not be observed (shutdown, panic, or the
    /// spawned task erred). Non-zero indicates mesh divergence risk.
    pub federation_fanout_dropped_total: IntCounterVec,
    /// S40 (v0.6.2 Patch 2): count of peer POST retries, labeled by
    /// final outcome. `ok` = retry recovered the row; `fail` = both
    /// attempts failed (peer likely truly down); `id_drift` = retry
    /// observed the same peer id-drift as attempt 1.
    pub federation_fanout_retry_total: IntCounterVec,
    /// H9 (v0.7.0 round-2): count of quorum writes that the leader
    /// returned `200` for (W met) but where at least one configured
    /// peer did NOT ack inside the deadline. Operators alert on
    /// non-zero rate to detect mesh-divergence drift early — before a
    /// follow-up catchup sync surfaces the gap.
    pub federation_partial_quorum_total: IntCounter,
    /// #3654 — configured federation membership (the census): `1` per
    /// configured peer. `peer` is the minted `peer-h1…` id (or a hashed
    /// label for an id of unknown shape — see `federation::freshness`).
    pub federation_peer_configured: IntGaugeVec,
    /// #3654 — unix seconds (local clock) of the last attempted exchange
    /// with a peer, per `direction` (`pull` catch-up / `push` fan-out).
    /// Absent until the first attempt.
    pub federation_peer_last_attempt_timestamp_seconds: IntGaugeVec,
    /// #3654 — unix seconds (local clock) of the last SUCCESSFUL exchange
    /// with a peer, per `direction`. A push only counts when the peer's own
    /// report says it applied the items (#2341). Absent until the first
    /// success.
    pub federation_peer_last_success_timestamp_seconds: IntGaugeVec,
    /// #3654 — failed attempts since the last success, per peer and
    /// `direction`.
    pub federation_peer_consecutive_failures: IntGaugeVec,
    /// #3654 — failed attempts per peer, `direction` and closed-set `class`.
    pub federation_peer_failures_total: IntCounterVec,
    /// #8788 / #8789 — delivered `/sync/since` rows the receiver refused and
    /// recorded (the cursor passes them), by closed-set `reason`.
    pub federation_pull_rows_refused_total: IntCounterVec,
    /// #3654 — peer clock minus local clock, whole seconds, from the peer's
    /// HTTP `Date` header on the last catch-up response.
    pub federation_peer_clock_skew_seconds: IntGaugeVec,
    /// #3654 — pending push-DLQ rows per peer, refreshed each replay tick.
    pub federation_peer_push_dlq_depth: IntGaugeVec,
    /// #3654 — unix seconds of the oldest pending push-DLQ failure per peer.
    /// Absent when the peer's backlog is empty.
    pub federation_peer_push_dlq_oldest_failed_timestamp_seconds: IntGaugeVec,
    /// #3654 — the configured catch-up interval in seconds. A label-less
    /// vector, not a scalar gauge: a vector exports nothing until a child
    /// exists, so the series is ABSENT on a node that runs no catch-up loop
    /// (a registered scalar would export `0`, which reads as "the interval is
    /// zero seconds" and silently disarms the stall alert built on it). The
    /// child exists exactly while a loop holds a
    /// [`crate::federation::freshness::CatchupIntervalGuard`].
    pub federation_catchup_interval_seconds: IntGaugeVec,
    /// Cluster-A COR-3 (v0.7.0): count of memory rows whose Form 4
    /// fact-provenance JSON columns (`citations`, `source_span`,
    /// `confidence_signals`, or pre-Form-4 `metadata`) failed to parse
    /// and were silently defaulted by `row_to_memory`. Non-zero
    /// indicates schema drift, writer-side corruption, or a
    /// migration that left malformed JSON in the column. Labeled by
    /// column name (`citations` | `source_span` | `confidence_signals`
    /// | `metadata`).
    pub corrupt_provenance_rows_total: IntCounterVec,
    /// v0.7-polish SEC-15 / COR-11 (issue #780): count of
    /// `post_reflect.auto_export` detached worker invocations whose
    /// outcome was a panic or a returned `Err`. Non-zero means an
    /// operator-opted-in namespace had a reflection that did NOT
    /// land on the filesystem and the failure would otherwise be
    /// silent (the worker thread is detached; the reflection itself
    /// already committed). The capabilities-v3 surface mirrors this
    /// counter so operator dashboards can alert without scraping
    /// `/metrics` directly.
    pub auto_export_spawn_failed_total: IntCounter,
    /// v0.7.0 Track D #933 — current depth of the federation push
    /// DLQ (`federation_push_dlq` table, `WHERE replayed_at IS NULL`).
    /// Refreshed on every tick of the `replay_federation_push_dlq`
    /// worker spawned alongside the catchup loop. Operators alert on
    /// non-zero sustained depth — a healthy mesh should drain back
    /// to 0 within one replay interval after the peer recovers.
    pub federation_push_dlq_depth: IntGauge,

    /// v1.0.0 #3164 — the deferred-audit drainer supervisor's TERMINAL state:
    /// `0` = running (or exited gracefully on a fully-drained queue), `1` =
    /// the sink stayed unresolved and exhausted its restart budget, `2` = the
    /// sink panicked and exhausted its restart budget.
    ///
    /// Pre-#3164 the supervisor `panic!`ed on exhaustion. A panic in a
    /// `tokio::spawn`ed task kills only THAT task, so the daemon kept serving
    /// while the audit drainer was permanently dead — and nothing observed it
    /// until the shutdown path awaited the `JoinHandle`, possibly days later.
    /// A NON-ZERO value here means governance refusals are no longer reaching
    /// `signed_events` on this node: alert on it, and treat the node as
    /// audit-degraded. It is monotonic-by-first-writer, so the ORIGINAL cause
    /// survives.
    pub deferred_audit_drainer_terminal_state: IntGauge,

    /// #1032 (HIGH, 2026-05-21) — monotonic counter for DLQ rows the
    /// replay worker has marked as quarantined (`attempt_count >=
    /// MAX_REPLAY_ATTEMPTS`). Pre-#1032 the replay loop retried
    /// poison messages forever; now rows past the ceiling are
    /// skipped + this counter increments per quarantined row per
    /// tick (the row stays in the DLQ until an operator drains it
    /// via `ai-memory federation dlq drain --quarantined`). Operators
    /// alert on non-zero increment rate — a healthy mesh should have
    /// zero rows reaching the quarantine threshold.
    pub federation_push_dlq_quarantined: IntCounter,

    /// #1544 — cause-labeled sibling of `federation_push_dlq_quarantined`.
    /// One closed-set `cause` label
    /// (`quota`|`unenrolled_peer`|`id_drift`|`permanent`|`peer_removed`|`other`)
    /// so operators can tell an operator-actionable stall (e.g. `quota` →
    /// raise `AI_MEMORY_MAX_MEMORIES_PER_DAY`) from a genuinely-broken row
    /// (`permanent`). Label cardinality is bounded by construction (the
    /// classifier maps the free-text `last_error` to one of the six
    /// values), never the raw string.
    pub federation_push_dlq_quarantined_by_cause: IntCounterVec,
    /// #9996 — outbound pushes the sender did not send because the
    /// peer's outbound namespace scope (`AI_MEMORY_FED_PEER_OUTBOUND_SCOPE`)
    /// admitted no item of the body. Permanent by construction: no
    /// queue row is written for these.
    pub federation_outbound_scope_refused: IntCounter,
    /// #9996 (vote V2-9996 C-6) — items the sender filtered out of a push
    /// or a served `/sync/since` page, labeled by the stable peer id and
    /// the item namespace. The series set is capped
    /// (`outbound_scope::MAX_FILTERED_SERIES`); past the cap the namespace
    /// label is `outbound_scope::FILTERED_OVERFLOW_LABEL`.
    pub federation_outbound_scope_filtered: IntCounterVec,
    /// v1.0.0 #3124 — caller-scoped mutations ADMITTED on an UNSTAMPED
    /// (legacy-unowned) row under `AI_MEMORY_UNSTAMPED_MUTATION=warn`,
    /// labeled by `backend` (`sqlite`|`postgres`) and `funnel` (the closed
    /// `identity::owner_stamp::funnel` set). Non-zero means rows the
    /// operator must re-own before flipping the knob to `refuse`.
    pub unstamped_mutation_allowed_total: IntCounterVec,
    /// #2442 — push-DLQ rows skipped because their durable routing key is a
    /// pre-#2442 POSITIONAL peer id (`peer-0`, `peer-1`, …) that no longer
    /// resolves to any configured peer.
    ///
    /// Deliberately its own counter rather than a new `cause` label on
    /// [`Self::federation_push_dlq_quarantined_by_cause`]: that label is
    /// derived by ordered substring matching over `last_error`, which a
    /// peer-supplied INTEGER can reach (the receiver's own `skipped` count is
    /// interpolated into the failure reason, so `{"skipped": 429}` mints a
    /// `429` substring — see #2672), whereas the legacy condition is decided
    /// from the SHAPE of `peer_id`, which a peer cannot influence. Keeping
    /// them separate also stops the routing-key fact from overriding a row's
    /// REAL quarantine cause.
    ///
    /// Increments once per affected row per replay pass, so this is a rate,
    /// not a population count. A non-zero rate after an upgrade means legacy
    /// rows are still present — see `docs/TROUBLESHOOTING.md`
    /// §federation-push-DLQ. It should fall to zero and stay there.
    pub federation_push_dlq_legacy_positional: IntCounter,

    /// #2716 (CB-12) — cumulative count of pending federated ERASURES /
    /// DELETES that the replay worker SUPERSEDED instead of propagating,
    /// because the target id is LIVE again locally with an `updated_at`
    /// that POST-DATES the queued erasure (an authorized archive restore /
    /// re-store). Incremented at BOTH supersede sites: the erasure-sentinel
    /// expansion guard (F10) and the replay-POST-path restore-race guard
    /// (F9). A supersede CANCELS an operator-requested erasure, so it is
    /// never silent — this counter is the observable companion to the loud
    /// WARN. A non-zero rate is expected on any mesh that restores archived
    /// rows; a SUSTAINED rate may mean an erasure keeps being undone by a
    /// resurrection whose clock leads the eraser and warrants an operator
    /// re-issue. Increments once per superseded row per pass (a rate, not a
    /// population).
    pub federation_erasure_superseded: IntCounter,

    /// #2966 (L6 5-agent vote `4d3ea1c5`) — monotonic count of inbound
    /// relayed memories QUARANTINED by the route-IN provenance gate
    /// (`AI_MEMORY_FED_QUARANTINE_UNATTRIBUTED`, env #123): an
    /// unattributed (`attest_level != agent_attested`) row stored with
    /// `lifecycle_state=quarantined` and structurally hidden from every
    /// local read/egress lane. Pairs with one `tracing::warn!` per
    /// quarantined row under target `federation.quarantine.unattributed`
    /// (a quarantine is a discrete security event, logged each time).
    /// **Always zero when the
    /// quarantine knob is OFF (the `singleton`/`team` shapes unless set; the
    /// `federated`, `hive` and `production` shapes force it on)** — the counter only moves on
    /// an actual quarantine, so a non-zero value means a peer relayed
    /// provenance-less content that this node is now black-holing until
    /// dequarantine. Closes the #2444 silent-hide anti-pattern (the
    /// quarantine used to emit nothing while `/sync/push` returned 200).
    pub federation_quarantined_unattributed: IntCounter,

    /// v1.0.0 #4199 — monotonic count of process starts whose forensic
    /// audit sink was unavailable (its chain tail could not be established),
    /// so the process ran WITHOUT it instead of forking the chain at genesis.
    pub forensic_sink_unavailable: IntCounter,

    /// v1.0.0 #4304 — monotonic count of forensic appends made WITHOUT the
    /// cross-process `forensic.lock` (it could not be opened or locked).
    pub forensic_lock_unavailable: IntCounter,

    /// #9192 (C3) - monotonic count of federation nonce claims refused because
    /// the authoritative claims store could not answer (503, nothing admitted).
    pub federation_nonce_store_unavailable: IntCounter,

    /// #10646 G-01 — monotonic count of automated swarm circuit breaker trips.
    pub swarm_guard_trips_total: IntCounter,

    /// #10646 G-01 — highest current swarm circuit breaker state across tracked
    /// namespaces (`0` = closed, `1` = half_open, `2` = tripped).
    pub swarm_guard_state: IntGauge,

    /// #7281 (ERRORS-19) - monotonic count of audit anchors dropped unrecorded
    /// because their append ran in a raw transaction with no `WriteTxn` frame.
    /// Under-emission only, never a false verdict; non-zero names a caller
    /// that must move onto `WriteTxn`.
    pub audit_anchor_frameless_drop: IntCounter,

    /// #7676 / #7604 - monotonic count of audit watermark emissions skipped
    /// because the genesis db-id read failed (the append still succeeded, so
    /// the chain is unanchored until the read recovers). Non-zero means a
    /// delayed truncation anchor; check the genesis row and the db-id.
    pub audit_watermark_genesis_read_skips: IntCounter,

    /// v1.0.0 #3699 (5-agent vote 4d3ea1c5) — monotonic count of inbound
    /// federated memories folded into a LOCAL row of a DIFFERENT id by the
    /// newer-wins `(title, namespace)` merge (the inbound id was never
    /// created here). Legitimate for two nodes that independently stored
    /// the same title; a non-zero rate on a fleet that consolidates is the
    /// signature of out-of-CAUSAL-order delivery (a new memory arriving
    /// before the tombstone that freed its title), which the receive loop's
    /// causal ordering closes within one push body and NOT across pushes.
    /// Paired with a per-merge WARN naming both ids at the merge site, so
    /// the divergence is never silent inside an HTTP 200.
    pub federation_cross_id_title_merge: IntCounter,

    /// #9147 C5 — inbound federated upserts DROPPED by the receiver merge
    /// barrier (nothing written), labeled by `barrier` (the closed
    /// [`crate::storage::ReceiverMergeBarrier::as_str`] tag set). A drop is
    /// never counted as applied; the receive response reports the same count
    /// as `merge_barrier_dropped`.
    pub federation_merge_barrier_dropped: IntCounterVec,

    /// v1.0.0 #2402 — the route-OUT twin of
    /// [`Self::federation_quarantined_unattributed`]: monotonic count of
    /// quarantined rows an OPERATOR released through
    /// `ai-memory quarantine release` / `POST /api/v1/admin/quarantine/{id}/release`.
    /// A human overriding a containment decision is exactly the action a fleet
    /// must be able to watch as a rate, not only reconstruct from the signed
    /// chain after the fact. Incremented once per row actually released; a
    /// no-op release (the id is not quarantined) never increments.
    pub operator_dequarantined: IntCounter,

    /// pm-v3.1 PR8 (issue #1174) — cumulative HNSW oldest-eviction
    /// count since process start. Replaces the prior process-global
    /// `AtomicU64` `INDEX_EVICTIONS_TOTAL` in `src/hnsw.rs`.
    /// Non-zero means the in-memory vector index has hit
    /// `MAX_ENTRIES` and dropped older embeddings; recall quality
    /// may have degraded for evicted ids until they are re-inserted
    /// (e.g. on next access via the `recall` touch path). Surfaces in
    /// `memory_capabilities` (`hnsw.evictions_total`), `/metrics`
    /// (`ai_memory_hnsw_evictions_total`), and `memory_stats`.
    pub hnsw_evictions_total: IntCounter,

    /// pm-v3.1 PR8 (issue #1174) — wall-clock UNIX nanoseconds of the
    /// most recent HNSW eviction (0 if none have occurred). Replaces
    /// the prior process-global `AtomicU64` `LAST_EVICTION_AT_NANOS`
    /// in `src/hnsw.rs`. Capabilities derives `hnsw.evicted_recently`
    /// from this with a 60s rolling window. Surfaced as an `IntGauge`
    /// so the value is also readable via Prometheus scraping.
    pub hnsw_last_eviction_at_nanos: IntGauge,

    /// #1253 (MED, 2026-05-25) — monotonic counter for subscription
    /// DLQ insert attempts that were refused because the per-
    /// subscription DLQ depth had already hit
    /// [`crate::subscriptions::MAX_SUBSCRIPTION_DLQ_ROWS`]. Non-zero
    /// means a hostile (or simply-broken) webhook target is failing
    /// every delivery and would otherwise fill the operator's disk
    /// with quarantined rows. Each refused insert pairs with a
    /// `tracing::warn!` so operators see the subscription id + correlation
    /// id of the dropped row.
    pub subscription_dlq_overflow_total: IntCounter,

    /// v1.0.0 #2592 — subscription-dispatch ticks whose subscriber scan hit
    /// `SUBSCRIPTION_DISPATCH_LIMIT` and was therefore
    /// TRUNCATED. Non-zero means subscribers sorting after the ceiling did
    /// not receive that event and never will: the scan is ordered and
    /// cursor-less, so the same tail is cut on every write. Each truncated
    /// tick also emits a `tracing::warn!` and appends a
    /// `subscription_dlq` row under
    /// [`crate::subscriptions::DISPATCH_SCAN_TRUNCATED_SUB_ID`], so the loss
    /// is durable and inspectable rather than inferred from a missing
    /// webhook.
    pub subscription_dispatch_truncated_total: IntCounter,

    /// FED-P4-e (federation-identity-at-scale §8) — federation
    /// credential-verification outcomes on the receiver path, labeled
    /// `result` (`ok` | `fail`). The verify-failure-rate SLO is
    /// `fail / (ok + fail)`. A non-zero sustained fail rate means peers
    /// are presenting credentials the local trust bundle cannot verify
    /// — an expired leaf, a revoked issuer, a clock-skew window, or a
    /// chain that fails to anchor. Healthy meshes hold this at 0 once
    /// every peer's issuer key is enrolled in the bundle.
    pub federation_cred_verify_total: IntCounterVec,

    /// FED-P4-e (federation-identity-at-scale §8) — inbound federation
    /// requests bucketed by whether they presented a signed credential
    /// at all, labeled `presence` (`signed` | `unsigned`). The
    /// signed-vs-unsigned-ratio SLO is `signed / (signed + unsigned)`.
    /// During a rollout this climbs from 0 toward 1 as peers upgrade to
    /// credential-presenting builds; operators gate the flip of
    /// `AI_MEMORY_FED_REQUIRE_PEER_ENROLLMENT` to the secure default on
    /// this ratio reaching 1.0 across the fleet.
    pub federation_inbound_cred_total: IntCounterVec,

    /// FED-P4-e (federation-identity-at-scale §8) — age in seconds of
    /// the local outbound leaf credential (now − `issued_at`),
    /// refreshed on every renewal tick. The max-cred-age SLO alerts
    /// when this approaches the leaf TTL
    /// ([`crate::federation::identity::issuer::DEFAULT_CREDENTIAL_TTL_SECS`])
    /// — a credential that ages past its TTL without a renewal means
    /// the refresh worker has stalled and outbound sync will start
    /// failing peer verification.
    pub federation_cred_max_age_seconds: IntGauge,

    /// FED-P4-e (federation-identity-at-scale §8) — seconds since the
    /// last successful outbound-credential renewal (now − last-renew
    /// wall clock), refreshed on every renewal tick. The renewal-lag
    /// SLO alerts when this exceeds the configured refresh interval by
    /// a safety margin: a healthy worker re-renews well inside the leaf
    /// TTL, so a lag larger than the interval means renewals are
    /// silently failing (bad CA reachability, key-load fault) even
    /// though the worker thread is still alive.
    pub federation_renewal_lag_seconds: IntGauge,

    /// #1733 (Pillar-4 4.A) — monotonic counter of HTTP requests shed by
    /// the admission-control layer because the in-flight-request cap
    /// (`AI_MEMORY_MAX_INFLIGHT_REQUESTS`) was already saturated. Each
    /// increment pairs with a sampled `tracing::warn!`. Non-zero means
    /// the daemon is actively load-shedding — operators alert on a
    /// sustained increment rate to size the cap (or the fleet) up. Zero
    /// on every deployment that has not opted into admission control
    /// (the cap defaults to disabled).
    pub admission_shed_total: IntCounter,
    /// #8625 (Campaign P P2e/P2f) — current number of in-flight HTTP requests
    /// holding an admission-control semaphore permit. Updated through an RAII
    /// guard in `compose_admission_control` so normal completion, timeout,
    /// panic unwind, and future cancellation all decrement it back to 0.
    /// Deliberately label-free (no tenant strings).
    pub admission_inflight: IntGauge,
    /// #2502 — monotonic count of HTTP transport-auth failures
    /// (missing/unknown `x-api-key`, shared-key and per-agent-key paths).
    /// Deliberately label-free: a per-source label would hand an attacker
    /// unbounded series cardinality. Non-zero means someone is presenting
    /// bad credentials — a misconfigured client or a guesser; pair with the
    /// edge-triggered `http::auth` WARN to tell them apart.
    pub auth_failures_total: IntCounter,
    /// #2502 (amend F5) — backoff episodes begun since boot: times one
    /// source's auth failures crossed the threshold into 429 refusal.
    /// A monotonic count, not a live set: a source that crosses and never
    /// returns stays counted after its window expires, and a later success
    /// does not decrement. Non-zero means the backoff has refused someone.
    pub auth_backoff_episodes_total: IntCounter,

    /// #2577 — monotonic count of recalls whose query embedding could not
    /// be produced within [`crate::embeddings::ENV_RECALL_EMBED_BUDGET_MS`]
    /// (or failed outright), so the recall degraded to keyword/FTS.
    ///
    /// This is the operator's ONLY numeric view of the #2577 fail-open. A
    /// degrade nobody can see is operationally indistinguishable from a
    /// lie: the results are honest (`mode:keyword` on the wire) but a
    /// sustained non-zero rate means the fleet's semantic recall is
    /// silently off. Alert on the RATE, not the value — a handful of trips
    /// is a provider hiccup; a sustained rate means the budget is
    /// mis-sized for this deployment's provider or the provider is sick.
    ///
    /// Always zero on keyword-tier deployments and on any deployment whose
    /// provider stays inside the budget.
    ///
    /// **Scope caveat:** MCP stdio serves no `/metrics` endpoint, so on
    /// that surface the stderr WARN (`recall.embed.degraded`) is the only
    /// channel.
    pub recall_embed_degraded_total: IntCounter,

    /// #2608 — monotonic count of autonomous-tier recalls whose cross-encoder
    /// rerank was skipped by the pre-flight `AI_MEMORY_RERANK_BUDGET_MS`
    /// admission gate (degraded to the pre-rerank hybrid ordering). MCP stdio
    /// serves no `/metrics`, so on that surface the `rerank.budget.degraded`
    /// WARN is the only channel.
    pub rerank_budget_degraded_total: IntCounter,

    /// #4089 — monotonic count of HTTP-path embed / rerank tasks that ran on
    /// the blocking pool and did not complete (the closure panicked or the
    /// runtime was shutting down), labeled by the closed `surface` set
    /// ([`EMBED_TASK_SURFACES`]). Every such request DEGRADES exactly as an
    /// embed failure does (vectorless write, keyword recall, pre-rerank
    /// ordering, keyword routing) or fails closed (`check_duplicate` 503);
    /// the counter plus the `embed.task.failed` WARN make it observable.
    pub embed_task_failed_total: IntCounterVec,

    /// #2577 — monotonic count of recall query embeddings served from the
    /// process-local cache instead of a remote round trip. Rising with
    /// traffic is the healthy shape (agent fleets repeat queries heavily);
    /// a flat zero under repeated traffic means the cache is disabled
    /// (`AI_MEMORY_QUERY_EMBED_CACHE_ENTRIES=0`) or every query is unique.
    pub query_embed_cache_hits_total: IntCounter,

    /// #2587 — monotonic count of `auto_tag` jobs successfully `try_send`
    /// onto the bounded background queue after a durable
    /// `POST /api/v1/memories` write (autonomous-tier, untagged, eligible
    /// content). Rising with traffic is healthy; a flat zero on an
    /// autonomous-tier deployment with an LLM configured suggests
    /// `AI_MEMORY_AUTONOMOUS_HOOKS` is off or no write has been eligible.
    pub autotag_enqueued_total: IntCounter,

    /// #2587 — monotonic count of eligible `auto_tag` jobs DROPPED because
    /// the bounded queue (`AI_MEMORY_AUTOTAG_QUEUE_CAPACITY`) was full, or
    /// no worker was wired. The durable write always succeeds regardless —
    /// this is a DEGRADE (no tags for that write), never a write failure.
    /// A sustained non-zero rate means the queue is under-sized for the
    /// write burst; alert on the RATE.
    pub autotag_dropped_total: IntCounter,

    /// #2587 — monotonic count of `auto_tag` jobs the background worker
    /// applied successfully (tags landed on the row via a merge, never a
    /// blind overwrite).
    pub autotag_applied_total: IntCounter,

    /// #2587 — monotonic count of `auto_tag` jobs the background worker
    /// gave up on (LLM error, LLM call exceeded `llm_call_timeout`, the
    /// row was deleted before the job drained, or — sqlite only — the row
    /// lost an optimistic-concurrency race to a concurrent caller edit
    /// twice in a row). A DEGRADE (no tags applied), never data
    /// corruption; the durable write this job followed already succeeded.
    pub autotag_degraded_total: IntCounter,

    /// #2986 — monotonic count of auto-atomise jobs enqueued onto the
    /// bounded single-consumer background worker after a durable write.
    pub atomise_enqueued_total: IntCounter,

    /// #2986 — monotonic count of auto-atomise jobs DROPPED because the
    /// bounded queue (`AI_MEMORY_ATOMISE_QUEUE_CAPACITY`) was full or no
    /// worker was wired. The durable write always succeeds regardless —
    /// a DEGRADE (no atoms for that write; `memory_atomise` recovers it),
    /// never a write failure. Alert on the RATE.
    pub atomise_dropped_total: IntCounter,

    /// #2986 — monotonic count of auto-atomise passes that landed atoms
    /// (either the synchronous MCP path or a drained background job).
    pub atomise_applied_total: IntCounter,

    /// #2986 — monotonic count of auto-atomise passes that failed
    /// (curator error, db-open failure). A DEGRADE, never data loss —
    /// the durable source row is untouched on every failure arm.
    pub atomise_degraded_total: IntCounter,

    /// #2985 — monotonic count of writes whose namespace standard
    /// REQUESTED `auto_atomise` on a daemon with NO curator (no LLM
    /// wired, or inference egress refused). A non-zero value is a
    /// MISCONFIGURATION signal, not load: the knob is set and
    /// structurally dead. `ai-memory doctor` names the same condition.
    pub atomise_no_curator_total: IntCounter,

    /// #3877 — monotonic count of record-stop gate FAIL-CLOSED refusals: the
    /// audit chain could not be read, so a mutating write was refused rather
    /// than proceeding (vote `4d3ea1c5` = B). Bumped on the cold error branch
    /// only, so there is no hot-path cost. The loud per-occurrence signal is
    /// the paired `signed_events`-target WARN; this is the RATE an operator
    /// alerts on. A sustained non-zero rate means the chain is unreadable
    /// and every gated write is being refused (#3915: rendered, not hidden).
    pub record_stop_gate_indeterminate_total: IntCounter,

    /// #3818 — monotonic count of `governance.check` audit appends SUPPRESSED
    /// under an engaged record-stop: the read-side check still answers, the
    /// audit row is skipped and a WARN names it. Non-zero only while a stop
    /// is engaged; a rising rate after the stop is released is a defect.
    pub governance_check_audit_suppressed_total: IntCounter,

    /// #3818 — monotonic count of capability-expansion audit appends
    /// SUPPRESSED under an engaged record-stop (the expansion itself still
    /// resolves). Same contract as `governance_check_audit_suppressed_total`.
    pub capability_expansion_audit_suppressed_total: IntCounter,

    /// #1735 (Pillar-4 4.C) — current depth of the `kg_projection_outbox`
    /// (pending AGE projections not yet drained: `projected_at IS NULL`).
    /// Refreshed each cold-drainer tick. Sustained non-zero depth means the
    /// AGE graph is lagging the relational `memory_links` truth (AGE down,
    /// drainer stalled, or quarantined rows); operators alert on it as the
    /// relational↔graph drift signal. Always 0 when
    /// `AI_MEMORY_AGE_PROJECTION_MODE=sync` (the default — nothing enqueued).
    pub age_projection_pending_depth: IntGauge,

    /// #1735 (Pillar-4 4.C) — monotonic count of deferred AGE-projection
    /// drain attempts that errored (the MERGE failed; the row's
    /// `attempt_count` was bumped and it will be retried until quarantine).
    pub age_projection_failed_total: IntCounter,

    /// #1735 (Pillar-4 4.C) — monotonic count of `kg_projection_outbox` rows
    /// that reached the [`crate::store::postgres`] attempt ceiling and were
    /// quarantined (left pending, excluded from the drain take-query).
    /// Non-zero means a poison projection an operator must investigate; the
    /// relational edge exists but will never reach the AGE graph until the
    /// row is repaired/re-enqueued.
    pub age_projection_quarantined_total: IntCounter,

    /// #3323 (G-12) — total tracked tokens (written + recalled) across all
    /// metered namespaces. Scalar gauge (zero tenant/namespace labels) so
    /// `/metrics` carries no high-cardinality or cross-tenant label leakage.
    pub cost_tokens_total: IntGauge,

    /// #3323 (G-12) — total rows present in `token_cost_counters`.
    pub cost_rows_total: IntGauge,

    /// #3323 (G-12) — total metered namespaces with non-empty cost rollups.
    pub cost_namespaces_total: IntGauge,

    /// #3323 (G-12) — total advisory cost in micro-USD (`$1e-6`) derived from
    /// deterministic `cl100k_base` content-token metering.
    pub cost_advisory_micro_usd_total: IntGauge,

    /// #3323 (G-12) — total caller-reported LLM spend in micro-USD (`$1e-6`)
    /// aggregated from optional `metadata.cost_attribution.estimated_usd_micros`
    /// (`0` when only content-token metering is present).
    pub cost_estimated_usd_micros_total: IntGauge,

    /// #3323 (G-12) — UNIX seconds at which the cost gauges were last
    /// refreshed (`0` = never). Pairs with the cost gauges so operators can
    /// distinguish a fresh zero from a stalled refresher (#2444 / #2583).
    pub cost_gauge_refreshed_at: IntGauge,
}

/// Lazily-built process-global metrics handle.
pub fn registry() -> &'static Metrics {
    static HANDLE: OnceLock<Metrics> = OnceLock::new();
    HANDLE.get_or_init(Metrics::new_or_panic)
}

// #3917 — ONE fallible registration helper per collector kind. Each constructs
// AND registers, so this module carries a single structurally-unreachable `?`
// Err path per HELPER (a compile-time-named metric cannot fail to construct or
// collide against the fresh per-call `Registry`) instead of two per metric.
// Every `try_new` site calls one of these; no metric name, help text, or
// behaviour changes. See `coverage/thresholds.toml` and issue #3917.

/// #2966 (L6 5-agent vote `4d3ea1c5`) — record one inbound relayed memory
/// QUARANTINED by the route-IN provenance gate. Pairs with a per-quarantine
/// `federation.quarantine.unattributed` WARN at the call site
/// (`crate::handlers::federation_receive::maybe_quarantine_unattributed`).
/// Incremented once per row actually quarantined; never fires when the
/// quarantine knob (`AI_MEMORY_FED_QUARANTINE_UNATTRIBUTED`) is off.
pub fn inc_fed_quarantined_unattributed() {
    registry().federation_quarantined_unattributed.inc();
}

#[must_use]
/// Render the current registry state to the Prometheus text exposition
/// format. Ignores errors from the encoder (unreachable in practice) and
/// returns an empty string — the scrape returns 200 with a possibly-empty
/// body rather than a 5xx, which Prometheus handles gracefully.
pub fn render() -> String {
    let encoder = TextEncoder::new();
    let mut buf = Vec::new();
    let _ = encoder.encode(&registry().registry.gather(), &mut buf);
    String::from_utf8(buf).unwrap_or_default()
}

/// `#10830` (`SRE-P1-2`) — record one completed HTTP request's RED metrics
/// (Rate, Errors, Duration). `method` is normalized to a closed set so hostile
/// custom HTTP verbs cannot explode series cardinality; `route` MUST be a
/// `MatchedPath` template or `<unmatched>`.
pub fn record_http_request(method: &str, route: &str, status: &str, duration_seconds: f64) {
    let norm_method = match method {
        "GET" | "POST" | "PUT" | "DELETE" | "PATCH" | "HEAD" | "OPTIONS" => method,
        _ => "OTHER",
    };
    let r = registry();
    r.http_requests_total
        .with_label_values(&[norm_method, route, status])
        .inc();
    r.http_request_duration_seconds
        .with_label_values(&[norm_method, route])
        .observe(duration_seconds);
}

/// `#10830` (`SRE-P1-2`) — record one HTTP request terminated by the timeout
/// middleware (504 Gateway Timeout).
pub fn record_http_timeout() {
    registry().http_timeouts_total.inc();
}

/// `#10830` (`SRE-P1-2`) — collect scrape-time scalar metric families
/// (`LogPipelineCollector`, `AuditTrailCollector`, `PgPoolCollector`) for the
/// metadata-only `/api/v1/monitoring/metrics` surface. Zero tenant labels and
/// zero URLs by construction.
#[must_use]
pub fn collect_monitoring_dynamic_families() -> Vec<prometheus::proto::MetricFamily> {
    use prometheus::core::Collector as _;
    let mut families = Vec::new();
    if let Ok(log_c) = collectors::LogPipelineCollector::new() {
        families.extend(log_c.collect());
    }
    if let Ok(audit_c) = collectors::AuditTrailCollector::new() {
        families.extend(audit_c.collect());
    }
    if let Ok(pg_c) = collectors::PgPoolCollector::new() {
        families.extend(pg_c.collect());
    }
    families
}

/// Convenience: record a store, labeled by tier.
#[allow(dead_code)]
pub fn record_store(tier: &str, ok: bool) {
    let result = if ok { "ok" } else { "err" };
    registry()
        .store_total
        .with_label_values(&[tier, result])
        .inc();
}

/// Convenience: record a recall, labeled by mode + latency.
///
/// SCOPE (#1839): called from the HTTP recall path only (both backends) —
/// MCP-stdio recalls populate NEITHER `ai_memory_recall_total` NOR
/// `ai_memory_recall_latency_seconds` (a stdio daemon exposes no `/metrics`
/// endpoint, so the scraped HTTP surface is the one instrumented; both
/// series share this one funnel and therefore the same HTTP-only scope).
#[allow(dead_code)]
pub fn record_recall(mode: &str, latency_seconds: f64) {
    registry().recall_total.with_label_values(&[mode]).inc();
    registry()
        .recall_latency_seconds
        .with_label_values(&[mode])
        .observe(latency_seconds);
}

/// Convenience: record an autonomy-hook invocation.
#[allow(dead_code)]
pub fn record_autonomy_hook(kind: &str, ok: bool) {
    let result = if ok { "ok" } else { "err" };
    registry()
        .autonomy_hook_total
        .with_label_values(&[kind, result])
        .inc();
}

/// Convenience: record a completed curator cycle (v0.6.1).
#[allow(dead_code)]
pub fn curator_cycle_completed(
    operations_attempted: usize,
    auto_tagged: usize,
    contradictions_found: usize,
    errors: usize,
) {
    let r = registry();
    r.curator_cycles_total.inc();
    if auto_tagged > 0 {
        r.curator_operations_total
            .with_label_values(&["auto_tag", "ok"])
            .inc_by(auto_tagged as u64);
    }
    if contradictions_found > 0 {
        r.curator_operations_total
            .with_label_values(&["contradiction", "ok"])
            .inc_by(contradictions_found as u64);
    }
    let failed = operations_attempted.saturating_sub(auto_tagged + contradictions_found);
    if failed > 0 || errors > 0 {
        r.curator_operations_total
            .with_label_values(&["any", "err"])
            .inc_by(errors as u64);
    }
}
