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

use prometheus::core::{Collector, Desc};
use prometheus::proto::MetricFamily;
use prometheus::{
    Encoder, HistogramOpts, HistogramVec, IntCounter, IntCounterVec, IntGauge, IntGaugeVec,
    Registry, TextEncoder,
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
pub struct Metrics {
    pub registry: Registry,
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
fn int_counter(
    registry: &Registry,
    name: &str,
    help: &str,
    err: &mut Option<prometheus::Error>,
) -> IntCounter {
    match IntCounter::new(name, help) {
        Ok(c) => {
            if let Err(e) = registry.register(Box::new(c.clone())) {
                err.get_or_insert(e);
            }
            c
        }
        // Construct is infallible for the compile-time-constant metric names
        // this module passes (only an invalid name errors); diverge with a
        // message naming the metric and the error. The sole caller
        // `try_new().expect(...)` already panics on any registry-init failure,
        // so this arm changes no behaviour — it only reads honestly.
        Err(e) => unreachable!("int_counter metric {name}: {e}"),
    }
}

fn int_gauge(
    registry: &Registry,
    name: &str,
    help: &str,
    err: &mut Option<prometheus::Error>,
) -> IntGauge {
    match IntGauge::new(name, help) {
        Ok(g) => {
            if let Err(e) = registry.register(Box::new(g.clone())) {
                err.get_or_insert(e);
            }
            g
        }
        Err(e) => unreachable!("int_gauge metric {name}: {e}"),
    }
}

fn int_counter_vec(
    registry: &Registry,
    name: &str,
    help: &str,
    labels: &[&str],
    err: &mut Option<prometheus::Error>,
) -> IntCounterVec {
    match IntCounterVec::new(prometheus::Opts::new(name, help), labels) {
        Ok(c) => {
            if let Err(e) = registry.register(Box::new(c.clone())) {
                err.get_or_insert(e);
            }
            c
        }
        Err(e) => unreachable!("int_counter_vec metric {name}: {e}"),
    }
}

fn int_gauge_vec(
    registry: &Registry,
    name: &str,
    help: &str,
    labels: &[&str],
    err: &mut Option<prometheus::Error>,
) -> IntGaugeVec {
    match IntGaugeVec::new(prometheus::Opts::new(name, help), labels) {
        Ok(g) => {
            if let Err(e) = registry.register(Box::new(g.clone())) {
                err.get_or_insert(e);
            }
            g
        }
        Err(e) => unreachable!("int_gauge_vec metric {name}: {e}"),
    }
}

fn histogram_vec(
    registry: &Registry,
    name: &str,
    help: &str,
    buckets: Vec<f64>,
    labels: &[&str],
    err: &mut Option<prometheus::Error>,
) -> HistogramVec {
    match HistogramVec::new(HistogramOpts::new(name, help).buckets(buckets), labels) {
        Ok(h) => {
            if let Err(e) = registry.register(Box::new(h.clone())) {
                err.get_or_insert(e);
            }
            h
        }
        Err(e) => unreachable!("histogram_vec metric {name}: {e}"),
    }
}

impl Metrics {
    fn new_or_panic() -> Self {
        // Registration can only fail on duplicate-name conflict; with a
        // fresh registry that's unreachable. Panic is acceptable because
        // the metrics subsystem is a daemon-startup concern — a failure
        // here means a programming bug, not a runtime condition.
        Self::try_new().expect("prometheus registry init failed")
    }

    // COVERAGE: #3917 — every collector is constructed AND registered through
    //           one of the five module-level helpers (`int_counter`,
    //           `int_gauge`, `int_counter_vec`, `int_gauge_vec`,
    //           `histogram_vec`), so the ONLY structurally-unreachable `?`
    //           Err-arms in this file are the single construct + register pair
    //           inside each helper — no longer two per metric inlined here.
    //           Every `try_new` site below propagates the helper's `Result`
    //           with one `?` on the covered `Ok` path.
    //
    //           The helper Err-arms are unreachable in production:
    //           1. `try_new` builds a fresh `Registry::new()` per call (no
    //              shared state); registration can only fail on a duplicate
    //              name, and every name registered here is unique.
    //           2. Every metric + label name is a compile-time string literal
    //              already matching the Prometheus regex
    //              `[a-zA-Z_:][a-zA-Z0-9_:]*`, so construction cannot fail on
    //              name validation.
    //           They exist only because the prometheus crate's constructors
    //           return `Result`. See coverage/thresholds.toml and issue #3917;
    //           documented per L0.7 playbook §3c.
    #[allow(clippy::too_many_lines)]
    pub(crate) fn try_new() -> prometheus::Result<Self> {
        let registry = Registry::new();
        // #3917 follow-up — a SINGLE error slot threaded through every helper;
        // the first construct-or-register failure lands here and is surfaced
        // ONCE at the end of try_new, so no per-metric call site carries `?`.
        let mut err: Option<prometheus::Error> = None;

        let store_total = int_counter_vec(
            &registry,
            "ai_memory_store_total",
            "Total memory_store calls, labeled by tier and result.",
            &["tier", "result"],
            &mut err,
        );

        let recall_total = int_counter_vec(
            &registry,
            "ai_memory_recall_total",
            "Total memory_recall calls, labeled by mode.",
            &["mode"],
            &mut err,
        );

        let recall_latency_seconds = histogram_vec(
            &registry,
            "ai_memory_recall_latency_seconds",
            "Recall latency in seconds, labeled by mode.",
            vec![
                0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0,
            ],
            &["mode"],
            &mut err,
        );

        let autonomy_hook_total = int_counter_vec(
            &registry,
            "ai_memory_autonomy_hook_total",
            "Post-store autonomy hook invocations, labeled by kind and result.",
            &["kind", "result"],
            &mut err,
        );

        let contradiction_detected_total = int_counter(
            &registry,
            "ai_memory_contradiction_detected_total",
            "Count of contradictions the LLM hook confirmed.",
            &mut err,
        );

        let webhook_dispatched_total = int_counter(
            &registry,
            "ai_memory_webhook_dispatched_total",
            "Total webhook deliveries attempted.",
            &mut err,
        );

        let webhook_failed_total = int_counter(
            &registry,
            "ai_memory_webhook_failed_total",
            "Webhook deliveries that failed after all retries.",
            &mut err,
        );

        // #3659 — delivery-audit persistence evidence.
        let webhook_audit_status_persisted_total = int_counter(
            &registry,
            "ai_memory_webhook_audit_status_persisted_total",
            "Webhook delivery-audit status transitions (ack/failed) that \
             reached subscription_events since boot.",
            &mut err,
        );
        let webhook_audit_update_failed_total = int_counter_vec(
            &registry,
            "ai_memory_webhook_audit_update_failed_total",
            "Webhook delivery-audit bookkeeping failures since boot, by \
                 stage (open | status_update | status_no_row | \
                 dispatch_counter). Any increment means the persisted \
                 delivery history disagrees with the wire outcome.",
            &["stage"],
            &mut err,
        );
        for stage in crate::subscriptions::audit_status::AuditStage::ALL {
            webhook_audit_update_failed_total
                .with_label_values(&[stage.as_str()])
                .reset();
        }
        let webhook_audit_last_failure_at_seconds = int_gauge(
            &registry,
            "ai_memory_webhook_audit_last_failure_at_seconds",
            "Unix seconds of the last webhook delivery-audit bookkeeping \
             failure; 0 = none since boot.",
            &mut err,
        );

        let memories_gauge = int_gauge(
            &registry,
            "ai_memory_memories",
            "Current count of non-archived memories.",
            &mut err,
        );

        let memories_gauge_refreshed_at = int_gauge(
            &registry,
            "ai_memory_memories_refreshed_at_seconds",
            "UNIX time at which ai_memory_memories was last recomputed (0 = never).",
            &mut err,
        );

        let hnsw_size_gauge = int_gauge(
            &registry,
            "ai_memory_hnsw_size",
            "Current HNSW vector index population.",
            &mut err,
        );

        let subscriptions_active_gauge = int_gauge(
            &registry,
            "ai_memory_subscriptions_active",
            "Current count of active webhook subscriptions.",
            &mut err,
        );

        let curator_cycles_total = int_counter(
            &registry,
            "ai_memory_curator_cycles_total",
            "Total curator sweep cycles completed.",
            &mut err,
        );

        let curator_operations_total = int_counter_vec(
            &registry,
            "ai_memory_curator_operations_total",
            "Curator operations, labeled by kind (auto_tag|contradiction|persist) and result.",
            &["kind", "result"],
            &mut err,
        );

        let curator_cycle_duration_seconds = histogram_vec(
            &registry,
            "ai_memory_curator_cycle_duration_seconds",
            "Curator sweep cycle wall-clock duration, labeled by dry_run.",
            vec![
                0.1,
                0.5,
                1.0,
                5.0,
                15.0,
                60.0,
                300.0,
                900.0,
                crate::SECS_PER_HOUR as f64,
            ],
            &["dry_run"],
            &mut err,
        );

        let federation_fanout_dropped_total = int_counter_vec(
            &registry,
            "ai_memory_federation_fanout_dropped_total",
            "Post-quorum fanout tasks whose outcome could not be observed. \
                 reason=shutdown|panic|join_error. Non-zero indicates mesh divergence risk.",
            &["reason"],
            &mut err,
        );

        let federation_fanout_retry_total = int_counter_vec(
            &registry,
            "ai_memory_federation_fanout_retry_total",
            "Peer POSTs that hit a transient failure on first attempt and \
                 were retried once via the Idempotency-Key path. \
                 outcome=ok|fail|id_drift. Non-zero ok indicates the retry \
                 recovered a row that would otherwise be missing on a peer.",
            &["outcome"],
            &mut err,
        );

        // H9 (v0.7.0 round-2) — partial-quorum observability.
        let federation_partial_quorum_total = int_counter(
            &registry,
            "ai_memory_federation_partial_quorum_total",
            "Quorum writes that succeeded (W met) but where at least one \
             configured peer did not ack inside the deadline.",
            &mut err,
        );

        // #3654 — per-peer federation freshness. The `peer` label is bounded
        // by configured membership and never carries a URL.
        let federation_peer_configured = int_gauge_vec(
            &registry,
            "ai_memory_federation_peer_configured",
            "1 for every peer in this node's configured federation membership (#3654).",
            &["peer"],
            &mut err,
        );
        let federation_peer_last_attempt_timestamp_seconds = int_gauge_vec(
            &registry,
            "ai_memory_federation_peer_last_attempt_timestamp_seconds",
            "Unix seconds (local clock) of the last attempted exchange with a peer. \
                 direction=pull|push. Absent until the first attempt (#3654).",
            &["peer", "direction"],
            &mut err,
        );
        let federation_peer_last_success_timestamp_seconds = int_gauge_vec(
            &registry,
            "ai_memory_federation_peer_last_success_timestamp_seconds",
            "Unix seconds (local clock) of the last successful exchange with a peer; \
                 a push counts only when the peer applied it. direction=pull|push. \
                 Absent until the first success (#3654).",
            &["peer", "direction"],
            &mut err,
        );
        let federation_peer_consecutive_failures = int_gauge_vec(
            &registry,
            "ai_memory_federation_peer_consecutive_failures",
            "Failed attempts since the last success with a peer. direction=pull|push (#3654).",
            &["peer", "direction"],
            &mut err,
        );
        let federation_peer_failures_total = int_counter_vec(
            &registry,
            "ai_memory_federation_peer_failures_total",
            "Failed exchanges with a peer. direction=pull|push; class=unauthorized|\
                 throttled|rejected|server_error|unreachable|bad_response|not_applied|\
                 task_failed|other (#3654).",
            &["peer", "direction", "class"],
            &mut err,
        );
        let federation_pull_rows_refused_total = int_counter_vec(
            &registry,
            "ai_memory_federation_pull_rows_refused_total",
            "Delivered /sync/since rows refused and recorded by the receiver; the pull \
                 cursor passes them. reason=unparseable_ts|unparseable_body|invalid_memory|\
                 namespace_scope|content_attestation|hold_stalled|permanent_apply \
                 (#8788/#8789/#10407).",
            &["reason"],
            &mut err,
        );
        let federation_peer_clock_skew_seconds = int_gauge_vec(
            &registry,
            "ai_memory_federation_peer_clock_skew_seconds",
            "Peer clock minus local clock in whole seconds, from the peer's HTTP Date \
                 header on the last catch-up response (#3654).",
            &["peer"],
            &mut err,
        );
        let federation_peer_push_dlq_depth = int_gauge_vec(
            &registry,
            "ai_memory_federation_peer_push_dlq_depth",
            "Pending federation_push_dlq rows per peer, refreshed each replay tick (#3654).",
            &["peer"],
            &mut err,
        );
        let federation_peer_push_dlq_oldest_failed_timestamp_seconds = int_gauge_vec(
            &registry,
            "ai_memory_federation_peer_push_dlq_oldest_failed_timestamp_seconds",
            "Unix seconds of the oldest pending federation_push_dlq failure per peer; \
                 absent when the peer's backlog is empty (#3654).",
            &["peer"],
            &mut err,
        );
        let federation_catchup_interval_seconds = int_gauge_vec(
            &registry,
            "ai_memory_federation_catchup_interval_seconds",
            "Configured federation catch-up interval in seconds; absent when the \
                 catch-up loop is not running (#3654).",
            &[],
            &mut err,
        );

        // Cluster-A COR-3 (v0.7.0) — corrupt-provenance observability.
        let corrupt_provenance_rows_total = int_counter_vec(
            &registry,
            "ai_memory_corrupt_provenance_rows_total",
            "Memory rows whose Form 4 fact-provenance JSON columns \
                 failed to deserialise and were silently defaulted. \
                 Non-zero indicates schema drift, writer-side corruption, \
                 or a migration leaving malformed JSON.",
            &["column"],
            &mut err,
        );

        // v0.7-polish SEC-15 / COR-11 (issue #780) — auto-export
        // detached-worker failure observability.
        let auto_export_spawn_failed_total = int_counter(
            &registry,
            "ai_memory_auto_export_spawn_failed_total",
            "Detached post_reflect.auto_export worker invocations whose \
             outcome was a panic or returned Err. Non-zero means at \
             least one reflection was committed to the DB but its \
             on-disk markdown/json artefact did not land — operators \
             use this to alert on otherwise-silent disk-write failures.",
            &mut err,
        );

        // v0.7.0 Track D #933 — federation push DLQ depth gauge.
        let federation_push_dlq_depth = int_gauge(
            &registry,
            "ai_memory_federation_push_dlq_depth",
            "Current count of pending federation_push_dlq rows \
             (replayed_at IS NULL). Refreshed on every replay tick. \
             Non-zero sustained depth indicates one or more peers are \
             persistently unreachable; healthy meshes drain back to 0 \
             within one replay interval after peer recovery.",
            &mut err,
        );

        // v1.0.0 #3164 — deferred-audit drainer terminal-state gauge.
        let deferred_audit_drainer_terminal_state = int_gauge(
            &registry,
            "ai_memory_deferred_audit_drainer_terminal_state",
            "Terminal state of the deferred-audit drainer supervisor: 0 = \
             running/graceful, 1 = sink unresolved past max_restarts, 2 = \
             sink panicked past max_restarts. Non-zero means governance \
             refusals are NO LONGER reaching signed_events on this node; the \
             daemon keeps serving but is audit-degraded until restarted.",
            &mut err,
        );

        // #9996 (C-6) — per-peer, per-namespace sender-side filter counter.
        let federation_outbound_scope_filtered = int_counter_vec(
            &registry,
            "ai_memory_federation_outbound_scope_filtered_total",
            "Monotonic counter of federation items the sender did not send \
             to a peer because the item's namespace is outside that peer's \
             outbound namespace scope, labeled by stable peer id and \
             namespace (series capped; overflow namespace label \
             _overflow).",
            &["peer_id", "namespace"],
            &mut err,
        );

        // #9996 — outbound scope refusals (never queued).
        let federation_outbound_scope_refused = int_counter(
            &registry,
            "ai_memory_federation_outbound_scope_refused_total",
            "Monotonic counter of federation pushes not sent to a peer \
             because the peer's outbound namespace scope admitted no item \
             of the push (or the peer has no outbound scope). Nothing is \
             sent; a replayed DLQ row refused this way is quarantined with \
             cause outbound_scope, never deleted.",
            &mut err,
        );

        // #1032 (HIGH, 2026-05-21) — federation push DLQ quarantine counter.
        let federation_push_dlq_quarantined = int_counter(
            &registry,
            "ai_memory_federation_push_dlq_quarantined_total",
            "Monotonic counter of federation_push_dlq rows the replay \
             worker has skipped because their attempt_count exceeded \
             MAX_REPLAY_ATTEMPTS (currently 100). Non-zero sustained \
             rate indicates poison-message rows that need operator \
             intervention via `ai-memory federation dlq drain \
             --quarantined`. Pre-#1032 the worker retried these \
             forever, amplifying network load against rejecting peers.",
            &mut err,
        );

        // #1544 — cause-labeled quarantine counter (closed-set label).
        let federation_push_dlq_quarantined_by_cause = int_counter_vec(
            &registry,
            "ai_memory_federation_push_dlq_quarantined_by_cause_total",
            // #2442 — the enumeration below had drifted TWO causes behind
            // `classify_quarantine_cause` (it was missing
            // `unenrolled_author_strict` from #1464/#1801 and
            // `namespace_probe_unresolvable` from #2488, both of which
            // docs/federation.md already carried). Re-synced here; this
            // HELP string, `classify_quarantine_cause`, and
            // docs/federation.md are the three mirrors of one closed set.
            "Federation push-DLQ rows quarantined, labeled by the \
                 classified cause (quota|unenrolled_peer|\
                 unenrolled_author_strict|namespace_probe_unresolvable|\
                 id_drift|permanent|peer_removed|other). `quota` is \
                 operator-actionable (raise AI_MEMORY_MAX_MEMORIES_PER_DAY or \
                 wait for the daily reset); `permanent` is a broken row \
                 needing a manual drain. #1544.",
            &["cause"],
            &mut err,
        );

        // v1.0.0 #3124 — unstamped-row mutation admissions (closed labels).
        let unstamped_mutation_allowed_total = int_counter_vec(
            &registry,
            "ai_memory_unstamped_mutation_allowed_total",
            "Caller-scoped mutations admitted on an UNSTAMPED \
                 (legacy-unowned, no metadata.agent_id) memory row under \
                 AI_MEMORY_UNSTAMPED_MUTATION=warn, labeled by backend and \
                 funnel. Non-zero means rows to re-own (ai-memory reown) \
                 before setting the knob to refuse.",
            &["backend", "funnel"],
            &mut err,
        );

        // #2442 — legacy positional peer-id skips. Kept OFF the `cause` label
        // set above on purpose: see the field doc on
        // `federation_push_dlq_legacy_positional`.
        let federation_push_dlq_legacy_positional = int_counter(
            &registry,
            "ai_memory_federation_push_dlq_legacy_positional_total",
            "Federation push-DLQ rows skipped because their durable routing \
             key is a pre-#2442 POSITIONAL peer id (the --quorum-peers flag \
             index) that resolves to no configured peer. Written by binaries \
             older than #2442. These rows are NEVER auto-remapped — \
             `peer-N` -> peers[N] is only correct if the peer list never \
             changed, and guessing would deliver the write to the wrong host. \
             Payloads are retained, not deleted. Non-zero after an upgrade \
             means legacy rows remain; see docs/TROUBLESHOOTING.md \
             §federation-push-DLQ for the operator-gated re-key. #2442.",
            &mut err,
        );

        // #2716 (CB-12) — federated erasure/delete supersede observability.
        let federation_erasure_superseded = int_counter(
            &registry,
            "ai_memory_federation_erasure_superseded_total",
            "Federation pending erasures/deletes SUPERSEDED (not propagated) \
             because the target id is LIVE again locally with an updated_at \
             that post-dates the queued erasure (an authorized restore / \
             re-store). Counts both the erasure-sentinel expansion guard and \
             the replay-POST-path restore-race guard. A supersede cancels an \
             operator-requested erasure; a sustained rate may mean an erasure \
             is being undone by a resurrection and warrants a re-issue. #2716.",
            &mut err,
        );

        // v1.0.0 #4304 — a forensic append ran without the cross-process lock.
        let forensic_lock_unavailable = int_counter(
            &registry,
            "ai_memory_forensic_lock_unavailable_total",
            "Monotonic count of forensic-log appends made without the cross-process \
             forensic.lock (it could not be opened or locked). The tail is then \
             re-read for every row, but two unlocked appenders can still interleave \
             and fork the chain (#4304).",
            &mut err,
        );

        // #9192 (C3) - a federation nonce claim the store could not decide.
        let federation_nonce_store_unavailable = int_counter(
            &registry,
            "ai_memory_federation_nonce_store_unavailable_total",
            "Monotonic count of signed federation requests refused with 503 \
             nonce_store_unavailable because the nonce claims store could not \
             answer; nothing was admitted or cached (#9192).",
            &mut err,
        );

        let audit_anchor_frameless_drop = int_counter(
            &registry,
            "ai_memory_audit_anchor_frameless_drop_total",
            "Monotonic count of audit anchors dropped unrecorded because the append \
             ran in a raw transaction with no WriteTxn frame (#7281). The next due \
             append re-anchors the head; non-zero names a caller to move onto WriteTxn.",
            &mut err,
        );

        let audit_watermark_genesis_read_skips = int_counter(
            &registry,
            "ai_memory_audit_watermark_genesis_read_skips_total",
            "Monotonic count of audit watermark emissions skipped because the genesis \
             db-id could not be read (#7604). The append succeeded without a truncation \
             anchor; the next emission-due append retries. Non-zero means the chain is \
             unanchored: check the signed_events genesis row and the database id.",
            &mut err,
        );

        // v1.0.0 #4199 — the forensic sink was unavailable at boot (no fork).
        let forensic_sink_unavailable = int_counter(
            &registry,
            "ai_memory_forensic_sink_unavailable_total",
            "Monotonic count of forensic-log integrity events at process start: \
             the chain tail could not be established (an I/O error, or no parseable \
             row in any non-empty file), so the process ran WITHOUT the sink instead \
             of forking the signed chain at genesis (#4199); or a forensic file dated \
             after today was found and skipped (#4203); or the sink cannot append (a \
             read-only directory or daily file at start-up, or a failed open or append \
             that dropped a row at run time, #4302). Any non-zero value needs an \
             operator.",
            &mut err,
        );

        // #2966 (L6 5-agent vote 4d3ea1c5) — route-IN quarantine
        // observability. The provenance gate used to flip a row to
        // lifecycle_state=quarantined and emit NOTHING while /sync/push
        // returned 200 (the #2444 silent-hide shape); this counter + a
        // per-quarantine WARN at the quarantine site make the black-hole
        // visible.
        let federation_quarantined_unattributed = int_counter(
            &registry,
            "ai_memory_fed_quarantined_unattributed_total",
            "Monotonic count of inbound relayed memories quarantined by the \
             route-IN provenance gate (AI_MEMORY_FED_QUARANTINE_UNATTRIBUTED): \
             an unattributed row stored with lifecycle_state=quarantined and \
             hidden from every local read/egress lane until dequarantine. \
             Always zero when the quarantine knob is off (the singleton and team shapes unless set; the federated, hive and production shapes force it on); a \
             non-zero rate means a peer is relaying provenance-less content \
             this node is black-holing. #2966.",
            &mut err,
        );

        let swarm_guard_trips_total = int_counter(
            &registry,
            "ai_memory_swarm_guard_trips_total",
            "Monotonic count of automated swarm circuit breaker trips (#10646 G-01).",
            &mut err,
        );

        let swarm_guard_state = int_gauge(
            &registry,
            "ai_memory_swarm_guard_state",
            "Highest current automated swarm circuit breaker state across namespaces \
             (0=closed, 1=half_open, 2=tripped; #10646 G-01).",
            &mut err,
        );

        // #9147 C5 — receiver merge-barrier drops (closed `barrier` labels).
        let federation_merge_barrier_dropped = int_counter_vec(
            &registry,
            "ai_memory_fed_merge_barrier_dropped_total",
            "Inbound federated upserts dropped by the receiver merge barrier \
             (the target id is tombstoned, archived with no live row, or held \
             in quarantine / contamination), labeled by barrier. Nothing is \
             written and the row is never counted as applied; the receive \
             response reports the same drops as merge_barrier_dropped.",
            &["barrier"],
            &mut err,
        );

        // #3699 (5-agent vote 4d3ea1c5) — cross-id title-merge observability.
        let federation_cross_id_title_merge = int_counter(
            &registry,
            "ai_memory_fed_cross_id_title_merge_total",
            "Monotonic count of inbound federated memories folded into a local \
             row of a DIFFERENT id by the newer-wins (title, namespace) merge \
             (the inbound id was never created on this node). Legitimate for \
             two nodes that independently stored the same title; on a fleet \
             that consolidates, a non-zero rate is the signature of a memory \
             delivered before the tombstone that freed its title (#3699). Each \
             increment pairs with a WARN naming both ids.",
            &mut err,
        );

        // v1.0.0 #2402 — the route-OUT counter. #1948 advertised "operator
        // dequarantine" as the way out of quarantine and shipped no caller, so
        // there was nothing to count; now that the verb exists, releasing a
        // contained row must be as visible as containing one.
        let operator_dequarantined = int_counter(
            &registry,
            "ai_memory_operator_dequarantined_total",
            "Monotonic count of quarantined memories released by an OPERATOR \
             through `ai-memory quarantine release` or \
             `POST /api/v1/admin/quarantine/{id}/release` (#2402). The route-OUT \
             twin of ai_memory_fed_quarantined_unattributed_total. Each increment \
             also appends a `memory.dequarantined` signed-chain row naming the \
             authenticated caller, in the same transaction as the state change. A \
             no-op release (the id is not quarantined) does not increment.",
            &mut err,
        );

        // pm-v3.1 PR8 (issue #1174) — HNSW eviction observability moved
        // from process-global atomics in `src/hnsw.rs` into the metrics
        // registry. The counter mirrors `INDEX_EVICTIONS_TOTAL`; the
        // gauge mirrors `LAST_EVICTION_AT_NANOS` as a UNIX-nanosecond
        // wall-clock timestamp (0 if no eviction has occurred). Both
        // are surfaced at `/metrics` so the eviction signal is
        // scrape-visible without going through `memory_stats`.
        let hnsw_evictions_total = int_counter(
            &registry,
            "ai_memory_hnsw_evictions_total",
            "Cumulative HNSW oldest-eviction count since process start. \
             Non-zero indicates the in-memory vector index has hit \
             MAX_ENTRIES and dropped older embeddings; recall quality \
             may have degraded for evicted ids until they are \
             re-inserted on next access.",
            &mut err,
        );

        let hnsw_last_eviction_at_nanos = int_gauge(
            &registry,
            "ai_memory_hnsw_last_eviction_at_nanos",
            "Wall-clock UNIX nanoseconds of the most recent HNSW \
             eviction (0 if none). Capabilities derives \
             hnsw.evicted_recently from this with a 60s rolling window.",
            &mut err,
        );

        // #1253 (MED, 2026-05-25) — subscription DLQ overflow counter.
        let subscription_dlq_overflow_total = int_counter(
            &registry,
            "ai_memory_subscription_dlq_overflow_total",
            "Monotonic counter of subscription_dlq inserts refused \
             because the per-subscription DLQ depth had already hit \
             MAX_SUBSCRIPTION_DLQ_ROWS (10_000). Non-zero indicates a \
             hostile or persistently-broken webhook target that would \
             otherwise fill the operator's disk with quarantined rows. \
             Operators drain the queue via `ai-memory subscription dlq \
             drain <subscription_id>` before resetting.",
            &mut err,
        );

        // v1.0.0 #2592 — truncated subscription-dispatch scans.
        let subscription_dispatch_truncated_total = int_counter(
            &registry,
            "ai_memory_subscription_dispatch_truncated_total",
            "Monotonic counter of subscription-dispatch ticks whose \
             subscriber scan hit SUBSCRIPTION_DISPATCH_LIMIT (1000) and was \
             truncated. Non-zero means subscribers past the ceiling silently \
             received NO event; the scan is ordered and cursor-less, so the \
             same tail is cut on every write. Reduce the subscription \
             population or split the deployment.",
            &mut err,
        );

        // FED-P4-e (federation-identity-at-scale §8) — federation
        // identity SLO surfaces: verify-failure-rate, signed-vs-unsigned
        // ratio, max cred age, renewal lag.
        let federation_cred_verify_total = int_counter_vec(
            &registry,
            "ai_memory_federation_cred_verify_total",
            "Federation credential-verification outcomes on the \
                 receiver path, labeled result (ok|fail). \
                 verify-failure-rate SLO = fail / (ok + fail). Non-zero \
                 sustained fail rate means peers present credentials the \
                 local trust bundle cannot verify (expired leaf, revoked \
                 issuer, clock skew, or a chain that fails to anchor).",
            &["result"],
            &mut err,
        );

        let federation_inbound_cred_total = int_counter_vec(
            &registry,
            "ai_memory_federation_inbound_cred_total",
            "Inbound federation requests bucketed by whether they \
                 presented a signed credential, labeled presence \
                 (signed|unsigned). signed-vs-unsigned-ratio SLO = \
                 signed / (signed + unsigned). Climbs toward 1.0 as \
                 peers upgrade to credential-presenting builds.",
            &["presence"],
            &mut err,
        );

        let federation_cred_max_age_seconds = int_gauge(
            &registry,
            "ai_memory_federation_cred_max_age_seconds",
            "Age in seconds of the local outbound leaf credential \
             (now - issued_at), refreshed on every renewal tick. \
             max-cred-age SLO alerts when this approaches the leaf TTL \
             — a credential aging past its TTL without a renewal means \
             the refresh worker has stalled and outbound sync will \
             start failing peer verification.",
            &mut err,
        );

        let federation_renewal_lag_seconds = int_gauge(
            &registry,
            "ai_memory_federation_renewal_lag_seconds",
            "Seconds since the last successful outbound-credential \
             renewal (now - last-renew wall clock), refreshed on every \
             renewal tick. renewal-lag SLO alerts when this exceeds the \
             configured refresh interval by a safety margin: a lag \
             larger than the interval means renewals are silently \
             failing even though the worker thread is still alive.",
            &mut err,
        );

        let admission_shed_total = int_counter(
            &registry,
            "ai_memory_admission_shed_total",
            "Monotonic counter of HTTP requests shed by the admission-control \
             layer because the in-flight-request cap \
             (AI_MEMORY_MAX_INFLIGHT_REQUESTS) was already saturated. Non-zero \
             means the daemon is load-shedding with a typed 503; operators \
             alert on a sustained increment rate to size the cap or the fleet \
             up. Always zero on deployments that have not opted into admission \
             control (the cap defaults to disabled).",
            &mut err,
        );

        let admission_inflight = int_gauge(
            &registry,
            "ai_memory_admission_inflight",
            "Current number of in-flight HTTP requests holding an \
             admission-control semaphore permit (#8625). Returns to 0 when \
             all requests complete, time out, or cancel.",
            &mut err,
        );

        let auth_failures_total = int_counter(
            &registry,
            "ai_memory_auth_failures_total",
            "Total HTTP transport-auth failures (missing or unknown API key) since boot, all sources, no per-source label.",
            &mut err,
        );

        let auth_backoff_episodes_total = int_counter(
            &registry,
            "ai_memory_auth_backoff_episodes_total",
            "Backoff episodes begun since boot: times one source's auth failures crossed the threshold into 429 refusal (edge-triggered; a later success does not decrement).",
            &mut err,
        );

        let recall_embed_degraded_total = int_counter(
            &registry,
            "ai_memory_recall_embed_degraded_total",
            "Monotonic counter of recalls that fell back to keyword/FTS because \
             the query-embedding call failed or exceeded \
             AI_MEMORY_RECALL_EMBED_BUDGET_MS (#2577). The results are honest \
             (the response reports mode:keyword) but semantic ranking is OFF for \
             those requests. Alert on a sustained increment rate: a few trips is \
             a provider hiccup, a sustained rate means the budget is mis-sized \
             for this deployment's embedding provider or the provider is \
             unhealthy. Always zero on keyword-tier deployments.",
            &mut err,
        );

        let rerank_budget_degraded_total = int_counter(
            &registry,
            "ai_memory_rerank_budget_degraded_total",
            "Monotonic counter of autonomous-tier recalls whose cross-encoder \
             rerank was SKIPPED because its estimated forward cost exceeded \
             AI_MEMORY_RERANK_BUDGET_MS (#2608). The recall stays HYBRID \
             (FTS/semantic-ranked, no neural re-ranking) and the configured \
             score floor still applies — a DEGRADE, never a wrong result. \
             Alert on a sustained increment rate: a few trips is a \
             long-content tail, a sustained rate means the budget is \
             mis-sized for this corpus. Always zero when the budget is \
             disabled (=0) or on non-neural reranker deployments.",
            &mut err,
        );

        let embed_task_failed_total = int_counter_vec(
            &registry,
            "ai_memory_embed_task_failed_total",
            "HTTP-path embed/rerank tasks run on the blocking pool that did \
             not complete (panicked, or the runtime was shutting down), \
             labeled by surface (#4089). Each such request degraded exactly as \
             an embed failure does (vectorless write, keyword recall, \
             pre-rerank ordering, keyword family routing) or failed closed \
             (check_duplicate 503); never a wrong result. Any increment is a \
             bug to investigate: the embedder or reranker panicked.",
            &["surface"],
            &mut err,
        );

        let query_embed_cache_hits_total = int_counter(
            &registry,
            "ai_memory_query_embed_cache_hits_total",
            "Monotonic counter of recall query embeddings served from the \
             process-local bounded cache instead of a remote round trip \
             (#2577). Zero under repeated traffic means the cache is disabled \
             (AI_MEMORY_QUERY_EMBED_CACHE_ENTRIES=0) or every query is unique.",
            &mut err,
        );

        let autotag_enqueued_total = int_counter(
            &registry,
            "ai_memory_autotag_enqueued_total",
            "Monotonic counter of auto_tag jobs successfully enqueued onto \
             the bounded background worker after a durable HTTP create-memory \
             write (#2587). Rising with autonomous-tier write traffic is the \
             healthy shape.",
            &mut err,
        );

        let autotag_dropped_total = int_counter(
            &registry,
            "ai_memory_autotag_dropped_total",
            "Monotonic counter of auto_tag jobs DROPPED because the bounded \
             queue (AI_MEMORY_AUTOTAG_QUEUE_CAPACITY) was full, or no worker \
             was wired (#2587). The durable write always succeeds regardless \
             — a DEGRADE (no tags), never a write failure. Alert on a \
             sustained increment rate: the queue is under-sized for the \
             write burst.",
            &mut err,
        );

        let autotag_applied_total = int_counter(
            &registry,
            "ai_memory_autotag_applied_total",
            "Monotonic counter of auto_tag jobs the background worker applied \
             successfully — tags merged onto the row, never a blind \
             overwrite (#2587).",
            &mut err,
        );

        let autotag_degraded_total = int_counter(
            &registry,
            "ai_memory_autotag_degraded_total",
            "Monotonic counter of auto_tag jobs the background worker gave up \
             on — LLM error, LLM call exceeded llm_call_timeout, the row was \
             deleted before the job drained, or (sqlite) an optimistic- \
             concurrency race lost twice in a row (#2587). A DEGRADE, never \
             data corruption — the durable write this job followed already \
             succeeded.",
            &mut err,
        );

        let atomise_enqueued_total = int_counter(
            &registry,
            "ai_memory_atomise_enqueued_total",
            "Monotonic counter of auto-atomise jobs enqueued onto the bounded \
             single-consumer background worker after a durable write (#2986).",
            &mut err,
        );

        let atomise_dropped_total = int_counter(
            &registry,
            "ai_memory_atomise_dropped_total",
            "Monotonic counter of auto-atomise jobs DROPPED because the bounded \
             queue (AI_MEMORY_ATOMISE_QUEUE_CAPACITY) was full or no worker was \
             wired (#2986). The durable write always succeeds regardless — a \
             DEGRADE (no atoms; `memory_atomise` recovers it), never a write \
             failure. Alert on a sustained increment rate.",
            &mut err,
        );

        let atomise_applied_total = int_counter(
            &registry,
            "ai_memory_atomise_applied_total",
            "Monotonic counter of auto-atomise passes that landed atoms — the \
             synchronous MCP path or a drained background job (#2986).",
            &mut err,
        );

        let atomise_degraded_total = int_counter(
            &registry,
            "ai_memory_atomise_degraded_total",
            "Monotonic counter of auto-atomise passes that FAILED (curator \
             error, db-open failure) (#2986). A DEGRADE, never data loss — the \
             durable source row is untouched on every failure arm.",
            &mut err,
        );

        let atomise_no_curator_total = int_counter(
            &registry,
            "ai_memory_atomise_no_curator_total",
            "Monotonic counter of writes whose namespace standard REQUESTED \
             auto_atomise on a daemon with NO curator — no LLM wired, or \
             inference egress refused (#2985). Non-zero means a \
             MISCONFIGURATION, not load: the knob is set and structurally \
             dead. `ai-memory doctor` names the same condition.",
            &mut err,
        );

        let record_stop_gate_indeterminate_total = int_counter(
            &registry,
            "ai_memory_record_stop_gate_indeterminate_total",
            "Monotonic counter of record-stop gate FAIL-CLOSED refusals: the \
             audit chain could not be read, so the mutating write was \
             refused rather than proceeding (#3877, vote 4d3ea1c5). Alert \
             on a sustained rate: every gated write is being refused.",
            &mut err,
        );

        let governance_check_audit_suppressed_total = int_counter(
            &registry,
            "ai_memory_governance_check_audit_suppressed_total",
            "Monotonic counter of governance.check audit appends SUPPRESSED \
             under an engaged record-stop (#3818): the check still answers, \
             the audit row is skipped and a WARN names it.",
            &mut err,
        );

        let capability_expansion_audit_suppressed_total = int_counter(
            &registry,
            "ai_memory_capability_expansion_audit_suppressed_total",
            "Monotonic counter of capability-expansion audit appends \
             SUPPRESSED under an engaged record-stop (#3818); the expansion \
             itself still resolves.",
            &mut err,
        );

        let age_projection_pending_depth = int_gauge(
            &registry,
            "ai_memory_age_projection_pending_depth",
            "Current depth of the kg_projection_outbox (pending deferred AGE \
             projections, projected_at IS NULL), refreshed each cold-drainer \
             tick. Sustained non-zero = AGE graph lagging the relational \
             memory_links truth (Pillar-4 4.C, #1735). Non-zero in SYNC mode \
             too: an inline projection failure records a pending row here and \
             the drainer reconciles it, so this is NOT always 0 in sync mode \
             (#3883).",
            &mut err,
        );

        let age_projection_failed_total = int_counter(
            &registry,
            "ai_memory_age_projection_failed_total",
            "Monotonic count of deferred AGE-projection drain attempts that \
             errored (MERGE failed; row attempt_count bumped, retried until \
             quarantine). Pillar-4 4.C (#1735).",
            &mut err,
        );

        let age_projection_quarantined_total = int_counter(
            &registry,
            "ai_memory_age_projection_quarantined_total",
            "Monotonic count of kg_projection_outbox rows that hit the \
             drain attempt ceiling and were quarantined (relational edge \
             exists but never reached the AGE graph). Pillar-4 4.C (#1735).",
            &mut err,
        );

        let cost_tokens_total = int_gauge(
            &registry,
            "ai_memory_cost_tokens_total",
            "Total tracked tokens (written + recalled) across all metered \
             namespaces (#3323). Scalar gauge with no tenant labels.",
            &mut err,
        );

        let cost_rows_total = int_gauge(
            &registry,
            "ai_memory_cost_rows_total",
            "Total counter rows present in token_cost_counters (#3323).",
            &mut err,
        );

        let cost_namespaces_total = int_gauge(
            &registry,
            "ai_memory_cost_namespaces_total",
            "Total metered namespaces with non-empty cost rollups (#3323).",
            &mut err,
        );

        let cost_advisory_micro_usd_total = int_gauge(
            &registry,
            "ai_memory_cost_advisory_micro_usd_total",
            "Total advisory cost in micro-USD ($1e-6) derived from \
             deterministic cl100k_base content-token metering (#3323).",
            &mut err,
        );

        let cost_estimated_usd_micros_total = int_gauge(
            &registry,
            "ai_memory_cost_estimated_usd_micros_total",
            "Total caller-reported LLM spend in micro-USD ($1e-6) aggregated \
             from optional memory metadata.cost_attribution (#3323; 0 when \
             no caller-reported spend attribution is present).",
            &mut err,
        );

        let cost_gauge_refreshed_at = int_gauge(
            &registry,
            "ai_memory_cost_refreshed_at_seconds",
            "UNIX time at which the ai_memory_cost_* gauges were last \
             recomputed (0 = never; #3323).",
            &mut err,
        );

        // #3917 follow-up — the ONE surface point: if any helper recorded a
        // failure, return it here (the single `?`-equivalent for the whole fn).
        if let Some(e) = err {
            return Err(e);
        }

        // #3651 — the operational log pipeline, read at scrape time.
        registry.register(Box::new(LogPipelineCollector::new()?))?;
        // #3975 — the flat audit trail's delivery, read at scrape time.
        registry.register(Box::new(AuditTrailCollector::new()?))?;

        Ok(Self {
            registry,
            store_total,
            recall_total,
            recall_latency_seconds,
            autonomy_hook_total,
            contradiction_detected_total,
            webhook_dispatched_total,
            webhook_failed_total,
            webhook_audit_status_persisted_total,
            webhook_audit_update_failed_total,
            webhook_audit_last_failure_at_seconds,
            memories_gauge,
            memories_gauge_refreshed_at,
            hnsw_size_gauge,
            subscriptions_active_gauge,
            curator_cycles_total,
            curator_operations_total,
            curator_cycle_duration_seconds,
            federation_fanout_dropped_total,
            federation_fanout_retry_total,
            federation_partial_quorum_total,
            federation_peer_configured,
            federation_peer_last_attempt_timestamp_seconds,
            federation_peer_last_success_timestamp_seconds,
            federation_peer_consecutive_failures,
            federation_peer_failures_total,
            federation_pull_rows_refused_total,
            federation_peer_clock_skew_seconds,
            federation_peer_push_dlq_depth,
            federation_peer_push_dlq_oldest_failed_timestamp_seconds,
            federation_catchup_interval_seconds,
            corrupt_provenance_rows_total,
            auto_export_spawn_failed_total,
            federation_push_dlq_depth,
            deferred_audit_drainer_terminal_state,
            federation_push_dlq_quarantined,
            federation_push_dlq_quarantined_by_cause,
            federation_outbound_scope_refused,
            federation_outbound_scope_filtered,
            unstamped_mutation_allowed_total,
            federation_push_dlq_legacy_positional,
            federation_erasure_superseded,
            federation_quarantined_unattributed,
            forensic_sink_unavailable,
            forensic_lock_unavailable,
            federation_nonce_store_unavailable,
            swarm_guard_trips_total,
            swarm_guard_state,
            audit_anchor_frameless_drop,
            audit_watermark_genesis_read_skips,
            federation_cross_id_title_merge,
            federation_merge_barrier_dropped,
            operator_dequarantined,
            hnsw_evictions_total,
            hnsw_last_eviction_at_nanos,
            subscription_dlq_overflow_total,
            subscription_dispatch_truncated_total,
            federation_cred_verify_total,
            federation_inbound_cred_total,
            federation_cred_max_age_seconds,
            federation_renewal_lag_seconds,
            admission_shed_total,
            admission_inflight,
            auth_failures_total,
            auth_backoff_episodes_total,
            recall_embed_degraded_total,
            rerank_budget_degraded_total,
            embed_task_failed_total,
            query_embed_cache_hits_total,
            autotag_enqueued_total,
            autotag_dropped_total,
            autotag_applied_total,
            autotag_degraded_total,
            atomise_enqueued_total,
            atomise_dropped_total,
            atomise_applied_total,
            atomise_degraded_total,
            atomise_no_curator_total,
            record_stop_gate_indeterminate_total,
            governance_check_audit_suppressed_total,
            capability_expansion_audit_suppressed_total,
            age_projection_pending_depth,
            age_projection_failed_total,
            age_projection_quarantined_total,
            cost_tokens_total,
            cost_rows_total,
            cost_namespaces_total,
            cost_advisory_micro_usd_total,
            cost_estimated_usd_micros_total,
            cost_gauge_refreshed_at,
        })
    }
}

/// #1253 (MED, 2026-05-25) — record one subscription_dlq insert that
/// was refused because the per-subscription DLQ already held
/// [`crate::subscriptions::MAX_SUBSCRIPTION_DLQ_ROWS`] rows. Pairs
/// with a `tracing::warn!` at the call site so operators see the
/// subscription id + correlation id of the dropped row.
pub fn record_subscription_dlq_overflow() {
    registry().subscription_dlq_overflow_total.inc();
}

/// #1253 (MED, 2026-05-25) — read the current value of the
/// subscription DLQ overflow counter. Test-only accessor for the
/// regression that pins this cap.
#[must_use]
pub fn subscription_dlq_overflow_count() -> u64 {
    registry().subscription_dlq_overflow_total.get()
}

/// v1.0.0 #2592 — record one subscription-dispatch tick whose subscriber
/// scan was TRUNCATED at `SUBSCRIPTION_DISPATCH_LIMIT`.
/// Pairs with a `tracing::warn!` and a `subscription_dlq` row at the call
/// site so the undelivered tail is durable, not just counted.
pub fn record_subscription_dispatch_truncated() {
    registry().subscription_dispatch_truncated_total.inc();
}

/// v1.0.0 #2592 — read the current value of the truncated-dispatch counter.
/// Test-only accessor for the regression that pins the cliff.
#[must_use]
pub fn subscription_dispatch_truncated_count() -> u64 {
    registry().subscription_dispatch_truncated_total.get()
}

/// FED-P4-e (federation-identity-at-scale §8) — record one federation
/// credential-verification outcome on the receiver path. `ok = true`
/// means the presented credential (or chain leaf) verified against the
/// local trust bundle; `ok = false` means it was rejected. Feeds the
/// verify-failure-rate SLO.
pub fn record_federation_cred_verify(ok: bool) {
    let result = if ok { "ok" } else { "fail" };
    registry()
        .federation_cred_verify_total
        .with_label_values(&[result])
        .inc();
}

/// FED-P4-e — read the federation credential-verify counter for a given
/// outcome (`ok` | `fail`). Test-only accessor for the SLO regression.
#[must_use]
pub fn federation_cred_verify_count(result: &str) -> u64 {
    registry()
        .federation_cred_verify_total
        .with_label_values(&[result])
        .get()
}

/// FED-P4-e (federation-identity-at-scale §8) — record one inbound
/// federation request bucketed by whether it presented a signed
/// credential. `signed = true` means a credential header was present
/// (regardless of verify outcome); `false` means the peer sent no
/// credential. Feeds the signed-vs-unsigned-ratio SLO.
pub fn record_federation_inbound_cred(signed: bool) {
    let presence = if signed { "signed" } else { "unsigned" };
    registry()
        .federation_inbound_cred_total
        .with_label_values(&[presence])
        .inc();
}

/// FED-P4-e — read the inbound-credential presence counter for a given
/// bucket (`signed` | `unsigned`). Test-only accessor for the SLO
/// regression.
#[must_use]
pub fn federation_inbound_cred_count(presence: &str) -> u64 {
    registry()
        .federation_inbound_cred_total
        .with_label_values(&[presence])
        .get()
}

/// FED-P4-e (federation-identity-at-scale §8) — set the age in seconds
/// of the local outbound leaf credential (now − `issued_at`). Called on
/// every renewal tick. Feeds the max-cred-age SLO.
pub fn set_federation_cred_max_age_seconds(secs: i64) {
    registry().federation_cred_max_age_seconds.set(secs);
}

/// FED-P4-e (federation-identity-at-scale §8) — set the seconds elapsed
/// since the last successful outbound-credential renewal. Called on
/// every renewal tick. Feeds the renewal-lag SLO.
pub fn set_federation_renewal_lag_seconds(secs: i64) {
    registry().federation_renewal_lag_seconds.set(secs);
}

/// Cluster-A COR-3 (v0.7.0) — record a single corrupt-provenance row
/// observation. `column` is the offending JSON column name
/// (`citations` / `source_span` / `confidence_signals` / `metadata`).
/// Pairs with a `tracing::warn!` at the call site so operators see the
/// row id + parse error.
pub fn record_corrupt_provenance(column: &str) {
    registry()
        .corrupt_provenance_rows_total
        .with_label_values(&[column])
        .inc();
}

/// v0.7-polish SEC-15 / COR-11 (issue #780) — record one detached
/// `auto_export` worker failure (panic OR returned `Err`). Pairs with
/// a `tracing::warn!` at the call site so operators see the
/// reflection id + failure mode. The counter is also mirrored onto the
/// capabilities-v3 `hooks.auto_export_spawn_failed_total` field so
/// dashboards that consume `memory_capabilities` (vs `/metrics`) see
/// the same signal.
pub fn record_auto_export_spawn_failed() {
    registry().auto_export_spawn_failed_total.inc();
}

/// #2966 (L6 5-agent vote `4d3ea1c5`) — record one inbound relayed memory
/// QUARANTINED by the route-IN provenance gate. Pairs with a per-quarantine
/// `federation.quarantine.unattributed` WARN at the call site
/// (`crate::handlers::federation_receive::maybe_quarantine_unattributed`).
/// Incremented once per row actually quarantined; never fires when the
/// quarantine knob (`AI_MEMORY_FED_QUARANTINE_UNATTRIBUTED`) is off.
pub fn inc_fed_quarantined_unattributed() {
    registry().federation_quarantined_unattributed.inc();
}

/// v1.0.0 #4199 — record that this process runs without the forensic audit
/// sink (its chain tail could not be established). Pairs with the ERROR, the
/// doctor Critical and the signed `audit.forensic_sink_unavailable` row.
pub fn inc_forensic_sink_unavailable() {
    registry().forensic_sink_unavailable.inc();
}

/// v1.0.0 #4304 — a forensic append ran without the cross-process lock.
pub fn inc_forensic_lock_unavailable() {
    registry().forensic_lock_unavailable.inc();
}

/// #9192 (C3) - record one federation nonce claim the store could not decide.
pub fn inc_federation_nonce_store_unavailable() {
    registry().federation_nonce_store_unavailable.inc();
}

/// #10646 G-01 — increment the automated swarm circuit breaker trip counter.
pub fn inc_swarm_guard_trips() {
    registry().swarm_guard_trips_total.inc();
}

/// #10646 G-01 — read the automated swarm circuit breaker trip counter.
#[must_use]
pub fn swarm_guard_trips_total_count() -> u64 {
    registry().swarm_guard_trips_total.get()
}

/// #10646 G-01 — update the swarm circuit breaker state gauge (0/1/2).
pub fn set_swarm_guard_state(state: i64) {
    registry().swarm_guard_state.set(state);
}

/// #10646 G-01 — read the swarm circuit breaker state gauge.
#[must_use]
pub fn swarm_guard_state_value() -> i64 {
    registry().swarm_guard_state.get()
}

/// #9192 (C3) - read [`inc_federation_nonce_store_unavailable`]'s counter.
#[must_use]
pub fn federation_nonce_store_unavailable_count() -> u64 {
    registry().federation_nonce_store_unavailable.get()
}

/// #7281 - an audit anchor was dropped unrecorded (frameless raw transaction).
pub fn inc_audit_anchor_frameless_drop() {
    registry().audit_anchor_frameless_drop.inc();
}

/// #7676 - an audit watermark emission was skipped on a genesis read error.
pub fn inc_audit_watermark_genesis_read_skips() {
    registry().audit_watermark_genesis_read_skips.inc();
}

/// v1.0.0 #4304 — read [`inc_forensic_lock_unavailable`]'s counter.
#[must_use]
pub fn forensic_lock_unavailable_count() -> u64 {
    registry().forensic_lock_unavailable.get()
}

/// v1.0.0 #4199 — read [`inc_forensic_sink_unavailable`]'s counter.
#[must_use]
pub fn forensic_sink_unavailable_count() -> u64 {
    registry().forensic_sink_unavailable.get()
}

/// v1.0.0 #3124 — record `rows` caller-scoped mutations admitted on
/// UNSTAMPED rows (`AI_MEMORY_UNSTAMPED_MUTATION=warn`). Pairs with the
/// `authz.unstamped` WARN at the call site
/// ([`crate::identity::owner_stamp::admit_unstamped_rows`]).
pub fn inc_unstamped_mutation_allowed(backend: &str, funnel: &str, rows: u64) {
    registry()
        .unstamped_mutation_allowed_total
        .with_label_values(&[backend, funnel])
        .inc_by(rows);
}

/// v1.0.0 #3124 — read the unstamped-admission counter for one label pair.
/// Test-only accessor pinning the observability wiring.
#[must_use]
pub fn unstamped_mutation_allowed_count(backend: &str, funnel: &str) -> u64 {
    registry()
        .unstamped_mutation_allowed_total
        .with_label_values(&[backend, funnel])
        .get()
}

/// #2966 — read the current value of the route-IN quarantine counter.
/// Test-only accessor for the regression that pins the observability wiring.
#[must_use]
pub fn fed_quarantined_unattributed_count() -> u64 {
    registry().federation_quarantined_unattributed.get()
}

/// v1.0.0 #3699 — record ONE inbound federated memory folded into a local
/// row of a different id by the `(title, namespace)` newer-wins merge. The
/// caller emits the paired WARN naming both ids (`federation.cross_id_merge`).
pub fn inc_fed_cross_id_title_merge() {
    registry().federation_cross_id_title_merge.inc();
}

/// #9147 C5 — record ONE inbound federated upsert dropped by the receiver
/// merge barrier named by `barrier` (a
/// [`crate::storage::ReceiverMergeBarrier::as_str`] tag). Called only by
/// [`crate::storage::InboundMergeOutcome::dropped`], so every backend and
/// funnel counts a drop exactly once.
pub fn inc_fed_merge_barrier_dropped(barrier: &str) {
    registry()
        .federation_merge_barrier_dropped
        .with_label_values(&[barrier])
        .inc();
}

/// #9147 C5 — read the merge-barrier drop counter for one `barrier` label
/// (test accessor).
#[must_use]
pub fn fed_merge_barrier_dropped_count(barrier: &str) -> u64 {
    registry()
        .federation_merge_barrier_dropped
        .with_label_values(&[barrier])
        .get()
}

/// #3699 — read the cross-id title-merge counter (test accessor).
#[must_use]
pub fn fed_cross_id_title_merge_count() -> u64 {
    registry().federation_cross_id_title_merge.get()
}

/// v1.0.0 #2402 — record one quarantined memory released by an OPERATOR
/// (`ai-memory quarantine release` / the admin HTTP twin, on either backend).
/// Pairs with the `memory.dequarantined` signed-chain row and the
/// `quarantine.operator_release` WARN emitted at the same site — the counter
/// is the fleet-watchable rate, the chain row is the forensic record.
pub fn inc_operator_dequarantined() {
    registry().operator_dequarantined.inc();
}

/// v1.0.0 #2402 — read the current value of the operator route-OUT counter.
/// Test-only accessor pinning the observability wiring.
#[must_use]
pub fn operator_dequarantined_count() -> u64 {
    registry().operator_dequarantined.get()
}

/// v1.0.0 #2577 — record one recall that degraded to keyword/FTS because
/// the query embedding was unavailable within
/// [`crate::embeddings::ENV_RECALL_EMBED_BUDGET_MS`]. Pairs with the
/// `recall.embed.degraded` WARN at the call site, which is the only
/// channel on MCP stdio (no `/metrics` endpoint there).
pub fn inc_recall_embed_degraded() {
    registry().recall_embed_degraded_total.inc();
}

/// v1.0.0 #2608 — record one autonomous-tier recall whose cross-encoder
/// rerank was skipped by the pre-flight `AI_MEMORY_RERANK_BUDGET_MS`
/// admission gate (degraded to the pre-rerank hybrid ordering). Pairs with
/// the `rerank.budget.degraded` WARN at the call site, which is the only
/// channel on MCP stdio (no `/metrics` endpoint there).
pub fn inc_rerank_budget_degraded() {
    registry().rerank_budget_degraded_total.inc();
}

/// #4089 — the closed label set of `ai_memory_embed_task_failed_total`.
/// Bounded by construction: callers pass one of these constants, never a
/// caller-supplied string.
pub const EMBED_TASK_SURFACES: &[&str] = &[
    EMBED_SURFACE_BULK,
    EMBED_SURFACE_CREATE,
    EMBED_SURFACE_UPDATE,
    EMBED_SURFACE_CHECK_DUPLICATE,
    EMBED_SURFACE_RECALL,
    EMBED_SURFACE_RERANK,
    EMBED_SURFACE_SMART_LOAD,
    EMBED_SURFACE_REFLECT,
];
/// `POST /api/v1/memories/bulk` (both backends).
pub const EMBED_SURFACE_BULK: &str = "bulk";
/// `POST /api/v1/memories` (both backends).
pub const EMBED_SURFACE_CREATE: &str = "create";
/// `PUT /api/v1/memories/{id}` embedding regeneration (sqlite).
pub const EMBED_SURFACE_UPDATE: &str = "update";
/// `check_duplicate` (both backends).
pub const EMBED_SURFACE_CHECK_DUPLICATE: &str = "check_duplicate";
/// Recall query embedding (both backends).
pub const EMBED_SURFACE_RECALL: &str = "recall";
/// Recall cross-encoder rerank (both backends).
pub const EMBED_SURFACE_RERANK: &str = "rerank";
/// `memory_smart_load` family pick (both backends).
pub const EMBED_SURFACE_SMART_LOAD: &str = "smart_load";
/// `memory_reflect` reflection embedding (sqlite).
pub const EMBED_SURFACE_REFLECT: &str = "reflect";

/// #4089 — record one blocking-pool embed/rerank task that did not
/// complete on `surface` (one of [`EMBED_TASK_SURFACES`]). Pairs with the
/// `embed.task.failed` WARN emitted by
/// [`crate::embeddings::report_embed_task_failure`].
pub fn inc_embed_task_failed(surface: &'static str) {
    registry()
        .embed_task_failed_total
        .with_label_values(&[surface])
        .inc();
}

/// #4089 — read the counter for one surface. Test-only accessor pinning
/// the observability wiring.
#[must_use]
pub fn embed_task_failed_count(surface: &'static str) -> u64 {
    registry()
        .embed_task_failed_total
        .with_label_values(&[surface])
        .get()
}

/// v1.0.0 #2577 — record one recall query embedding served from the
/// process-local bounded cache instead of a remote round trip.
pub fn inc_query_embed_cache_hit() {
    registry().query_embed_cache_hits_total.inc();
}

/// v1.0.0 #2587 — record one `auto_tag` job successfully enqueued onto the
/// bounded background worker after a durable HTTP create-memory write.
pub fn inc_autotag_enqueued() {
    registry().autotag_enqueued_total.inc();
}

/// v1.0.0 #2587 — record one `auto_tag` job dropped because the bounded
/// queue was full or no worker was wired. Pairs with the
/// `autotag.queue.dropped` / `autotag.queue.absent` WARN at the call site.
pub fn inc_autotag_dropped() {
    registry().autotag_dropped_total.inc();
}

/// v1.0.0 #2587 — record one `auto_tag` job the background worker applied
/// successfully.
pub fn inc_autotag_applied() {
    registry().autotag_applied_total.inc();
}

/// v1.0.0 #2587 — record one `auto_tag` job the background worker gave up
/// on (LLM error/timeout, row gone, or a lost optimistic-concurrency
/// race). Pairs with the `autotag.worker.*` WARN at the call site.
pub fn inc_autotag_degraded() {
    registry().autotag_degraded_total.inc();
}

/// v1.0.0 #2986 — record one auto-atomise job enqueued onto the bounded
/// single-consumer background worker after a durable write.
pub fn inc_atomise_enqueued() {
    registry().atomise_enqueued_total.inc();
}

/// v1.0.0 #2986 — record one auto-atomise job dropped because the bounded
/// queue was full or no worker was wired. Pairs with the
/// `atomise.queue.dropped` WARN at the call site (the only channel on MCP
/// stdio, which serves no `/metrics`).
pub fn inc_atomise_dropped() {
    registry().atomise_dropped_total.inc();
}

/// v1.0.0 #2986 — record one auto-atomise pass that landed atoms.
pub fn inc_atomise_applied() {
    registry().atomise_applied_total.inc();
}

/// v1.0.0 #2986 — record one auto-atomise pass that failed (curator error
/// or db-open failure). The durable source row is untouched.
pub fn inc_atomise_degraded() {
    registry().atomise_degraded_total.inc();
}

/// v1.0.0 #2985 — record one write whose namespace standard requested
/// `auto_atomise` on a curator-less daemon. Pairs with the
/// `pre_store.auto_atomise` WARN and the `ai-memory doctor` section.
pub fn inc_atomise_no_curator() {
    registry().atomise_no_curator_total.inc();
}

/// #3877 — count one record-stop gate FAIL-CLOSED refusal (the audit chain
/// could not be read, so the mutating write was refused). Cold error branch
/// only. Rendered on `/api/v1/monitoring/metrics` (#3915).
pub fn inc_record_stop_gate_indeterminate() {
    registry().record_stop_gate_indeterminate_total.inc();
}

/// #3818 — count one `governance.check` audit append suppressed under an
/// engaged record-stop. Rendered on `/api/v1/monitoring/metrics` (#3915).
pub fn inc_governance_check_audit_suppressed() {
    registry().governance_check_audit_suppressed_total.inc();
}

/// #3818 — count one capability-expansion audit append suppressed under an
/// engaged record-stop. Rendered on `/api/v1/monitoring/metrics` (#3915).
pub fn inc_capability_expansion_audit_suppressed() {
    registry().capability_expansion_audit_suppressed_total.inc();
}

/// v0.7-polish SEC-15 / COR-11 (issue #780) — read the current value
/// of the auto-export spawn-failure counter. Used by the
/// capabilities-v3 builder to mirror the metric onto the
/// `hooks.auto_export_spawn_failed_total` field without scraping
/// `/metrics`.
#[must_use]
pub fn auto_export_spawn_failed_count() -> u64 {
    registry().auto_export_spawn_failed_total.get()
}

/// #3651 — failed writes and flushes of the operational log sink. Named by
/// the sink's stderr diagnostic so an operator can go from one to the other.
pub const LOG_WRITE_FAILURES_TOTAL: &str = "ai_memory_log_write_failures_total";

/// #3651 — the operational log pipeline's state and delivery counters. They
/// are owned by the worker-side writer in [`crate::logging`], so this
/// collector reads a snapshot at scrape time rather than mirroring them into
/// separately-updated metrics that could drift. The counters are emitted only
/// while a pipeline is active: a number nothing measured is never exposed as
/// zero.
struct LogPipelineCollector {
    active: IntGauge,
    delivered: IntCounter,
    write_failures: IntCounter,
    queue_dropped: IntCounter,
    last_delivery: IntGauge,
    // Serialises scrapes: a counter is reset and re-set per collect.
    scrape: std::sync::Mutex<()>,
}

impl LogPipelineCollector {
    fn new() -> prometheus::Result<Self> {
        Ok(Self {
            active: IntGauge::new(
                "ai_memory_log_pipeline_active",
                "1 when the configured operational log sink is installed and \
                 receiving events; 0 when logging is disabled. A sink that fails at \
                 boot refuses the boot, so a running daemon never reports a failed \
                 sink here; `ai-memory doctor` does (#3651).",
            )?,
            delivered: IntCounter::new(
                "ai_memory_log_records_delivered_total",
                "Log records written to the configured sink without error (#3651).",
            )?,
            write_failures: IntCounter::new(
                LOG_WRITE_FAILURES_TOTAL,
                "Failed writes and flushes of the configured log sink; each lost at \
                 least one record (#3651).",
            )?,
            queue_dropped: IntCounter::new(
                "ai_memory_log_queue_dropped_total",
                "Log records dropped because the sink's worker queue was full (#3651).",
            )?,
            last_delivery: IntGauge::new(
                "ai_memory_log_last_delivery_seconds",
                "UNIX time of the most recent successful log delivery. Absent until \
                 the first delivery: there is no time to report yet (#3651).",
            )?,
            scrape: std::sync::Mutex::new(()),
        })
    }
}

impl Collector for LogPipelineCollector {
    fn desc(&self) -> Vec<&Desc> {
        [
            self.active.desc(),
            self.delivered.desc(),
            self.write_failures.desc(),
            self.queue_dropped.desc(),
            self.last_delivery.desc(),
        ]
        .into_iter()
        .flatten()
        .collect()
    }

    fn collect(&self) -> Vec<MetricFamily> {
        self.families_for(&crate::logging::log_pipeline_status())
    }
}

impl LogPipelineCollector {
    /// Render `status` as metric families. A value nothing measured is
    /// omitted, never rendered as `0`: absence is how a series says
    /// "unknown", and a consumer does arithmetic on any number it sees.
    fn families_for(&self, status: &crate::logging::LogPipelineStatus) -> Vec<MetricFamily> {
        let _serialised = self
            .scrape
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let is_active = status.state == crate::logging::LogPipelineState::Active;
        self.active.set(i64::from(is_active));
        let mut families = self.active.collect();
        if !is_active {
            return families;
        }
        for (counter, value) in [
            (&self.delivered, status.records_delivered),
            (&self.write_failures, status.write_failures),
            (&self.queue_dropped, status.queue_dropped),
        ] {
            let Some(value) = value else { continue };
            counter.reset();
            counter.inc_by(value);
            families.extend(counter.collect());
        }
        // No series until the first successful delivery. A `0` here would be
        // 1970-01-01, so `time() - ai_memory_log_last_delivery_seconds > 300`
        // would fire on every fresh node and then be muted.
        if let Some(ms) = status.last_delivery_unix_ms {
            self.last_delivery
                .set(i64::try_from(ms / 1000).unwrap_or(i64::MAX));
            families.extend(self.last_delivery.collect());
        }
        families
    }
}

/// #3975 — the flat audit trail's state and delivery counters. Like the #3651
/// log collector, it reads a snapshot at scrape time from the counters the
/// writer owns (`RuntimeContext::audit.delivery`), so nothing can drift, and a
/// value nothing measured is omitted rather than rendered as `0`.
struct AuditTrailCollector {
    active: IntGauge,
    written: IntCounter,
    write_failures: IntCounter,
    last_write: IntGauge,
    latched: IntGauge,
    // Serialises scrapes: a counter is reset and re-set per collect.
    scrape: std::sync::Mutex<()>,
}

impl AuditTrailCollector {
    fn new() -> prometheus::Result<Self> {
        Ok(Self {
            active: IntGauge::new(
                "ai_memory_audit_trail_active",
                "1 when the flat audit trail ([audit].enabled) is recording in this \
                 process; 0 when auditing is off. An enabled trail that cannot \
                 initialise refuses the boot (#3651), so a running daemon reports \
                 0 only when auditing is off (#3975).",
            )?,
            written: IntCounter::new(
                "ai_memory_audit_records_written_total",
                "Audit events written and flushed without error (#3975).",
            )?,
            write_failures: IntCounter::new(
                crate::audit::AUDIT_WRITE_FAILURES_TOTAL,
                "Audit writes or flushes that failed; each may be a lost event. A \
                 failed flush whose line reached the file leaves no gap, so run \
                 `ai-memory audit verify` for the actual gaps (#3975).",
            )?,
            last_write: IntGauge::new(
                "ai_memory_audit_last_write_seconds",
                "UNIX time of the most recent successful audit write. Absent until \
                 the first write: there is no time to report yet (#3975).",
            )?,
            latched: IntGauge::new(
                crate::audit::AUDIT_TRAIL_LATCHED_GAUGE,
                "1 while this process refuses mutating operations because its audit \
                 trail failed under AI_MEMORY_REQUIRE_AUDIT_TRAIL; 0 otherwise. \
                 Exported only when that mode is on (#4400).",
            )?,
            scrape: std::sync::Mutex::new(()),
        })
    }

    /// Render `status` as metric families; a value nothing measured is
    /// omitted, never rendered as `0`.
    fn families_for(&self, status: &crate::audit::AuditTrailStatus) -> Vec<MetricFamily> {
        let _serialised = self
            .scrape
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let is_active = status.state == crate::audit::AuditTrailState::Active;
        self.active.set(i64::from(is_active));
        let mut families = self.active.collect();
        // #4400 — the latch is meaningful only when the mode is on.
        if status.fail_closed {
            self.latched.set(i64::from(status.latched));
            families.extend(self.latched.collect());
        }
        if !is_active {
            return families;
        }
        for (counter, value) in [
            (&self.written, status.records_written),
            (&self.write_failures, status.write_failures),
        ] {
            let Some(value) = value else { continue };
            counter.reset();
            counter.inc_by(value);
            families.extend(counter.collect());
        }
        if let Some(ms) = status.last_write_unix_ms {
            self.last_write
                .set(i64::try_from(ms / 1000).unwrap_or(i64::MAX));
            families.extend(self.last_write.collect());
        }
        families
    }
}

impl Collector for AuditTrailCollector {
    fn desc(&self) -> Vec<&Desc> {
        [
            self.active.desc(),
            self.written.desc(),
            self.write_failures.desc(),
            self.last_write.desc(),
            self.latched.desc(),
        ]
        .into_iter()
        .flatten()
        .collect()
    }

    fn collect(&self) -> Vec<MetricFamily> {
        self.families_for(&crate::audit::audit_trail_status())
    }
}

/// Render the current registry state to the Prometheus text exposition
/// format. Ignores errors from the encoder (unreachable in practice) and
/// returns an empty string — the scrape returns 200 with a possibly-empty
/// body rather than a 5xx, which Prometheus handles gracefully.
#[must_use]
pub fn render() -> String {
    let encoder = TextEncoder::new();
    let mut buf = Vec::new();
    let _ = encoder.encode(&registry().registry.gather(), &mut buf);
    String::from_utf8(buf).unwrap_or_default()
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::Tier;

    /// #3651: an active pipeline that has not delivered yet exports NO
    /// last-delivery series (a `0` would read as 1970-01-01), and a counter
    /// nothing measured is omitted rather than rendered as `0`.
    #[test]
    fn log_pipeline_omits_values_nothing_measured_3651() {
        use crate::logging::{LogPipelineState, LogPipelineStatus};
        const LAST: &str = "ai_memory_log_last_delivery_seconds";
        let names = |families: &[MetricFamily]| -> Vec<String> {
            families.iter().map(|f| f.get_name().to_string()).collect()
        };
        let collector = LogPipelineCollector::new().expect("collector");
        let mut status = LogPipelineStatus {
            state: LogPipelineState::Active,
            sink: None,
            records_delivered: Some(0),
            write_failures: Some(0),
            queue_dropped: None,
            last_delivery_unix_ms: None,
            failure: None,
        };

        let before = names(&collector.families_for(&status));
        assert!(
            !before.iter().any(|n| n == LAST),
            "no delivery yet: {before:?}"
        );
        assert!(
            !before
                .iter()
                .any(|n| n == "ai_memory_log_queue_dropped_total"),
            "an unmeasured counter is omitted: {before:?}"
        );
        assert!(
            before
                .iter()
                .any(|n| n == "ai_memory_log_records_delivered_total")
        );

        status.last_delivery_unix_ms = Some(1_757_000_000_123);
        let after = collector.families_for(&status);
        let family = after
            .iter()
            .find(|f| f.get_name() == LAST)
            .expect("the series appears after the first delivery");
        let secs = family.get_metric()[0].get_gauge().get_value();
        assert!(
            (secs - 1_757_000_000.0).abs() < 0.5,
            "whole seconds, got {secs}"
        );

        status.state = LogPipelineState::NotConfigured;
        assert_eq!(
            names(&collector.families_for(&status)),
            vec!["ai_memory_log_pipeline_active".to_string()],
            "a disabled pipeline reports only that it is not active"
        );
    }

    /// #3975: an active trail that has not written yet exports NO last-write
    /// series (a `0` would read as 1970-01-01); a disabled trail reports only
    /// that it is not active; a failure count is exported as measured.
    #[test]
    fn audit_trail_omits_values_nothing_measured_3975() {
        use crate::audit::{AuditTrailState, AuditTrailStatus};
        const LAST: &str = "ai_memory_audit_last_write_seconds";
        let names = |families: &[MetricFamily]| -> Vec<String> {
            families.iter().map(|f| f.get_name().to_string()).collect()
        };
        let collector = AuditTrailCollector::new().expect("collector");
        let mut status = AuditTrailStatus {
            state: AuditTrailState::Active,
            records_written: Some(0),
            write_failures: Some(3),
            last_write_unix_ms: None,
            fail_closed: false,
            latched: false,
        };
        let before = collector.families_for(&status);
        assert!(!names(&before).iter().any(|n| n == LAST), "no write yet");
        let failures = before
            .iter()
            .find(|f| f.get_name() == crate::audit::AUDIT_WRITE_FAILURES_TOTAL)
            .expect("the failure counter is exported while active");
        assert!((failures.get_metric()[0].get_counter().get_value() - 3.0).abs() < f64::EPSILON);

        status.last_write_unix_ms = Some(1_757_000_000_123);
        let after = collector.families_for(&status);
        let family = after
            .iter()
            .find(|f| f.get_name() == LAST)
            .expect("the series appears after the first write");
        let secs = family.get_metric()[0].get_gauge().get_value();
        assert!(
            (secs - 1_757_000_000.0).abs() < 0.5,
            "whole seconds, got {secs}"
        );

        status.state = AuditTrailState::NotActive;
        assert_eq!(
            names(&collector.families_for(&status)),
            vec!["ai_memory_audit_trail_active".to_string()],
            "a disabled trail reports only that it is not active"
        );
    }

    #[test]
    fn registry_is_singleton() {
        let r1 = registry();
        let r2 = registry();
        // Same instance — no double-registration.
        assert!(std::ptr::eq(std::ptr::from_ref(r1), std::ptr::from_ref(r2)));
    }

    /// #7676 - the genesis read-skip counter (Option B's only detection
    /// control, #7604) is exported on `/metrics` and increments when the audit
    /// watermark skips an emission because the genesis db-id read failed.
    #[test]
    fn audit_watermark_genesis_read_skips_series_is_exported_7676() {
        const SERIES: &str = "ai_memory_audit_watermark_genesis_read_skips_total";
        fn sample() -> u64 {
            render()
                .lines()
                .find_map(|l| {
                    l.strip_prefix(SERIES)
                        .and_then(|v| v.trim().parse::<u64>().ok())
                })
                .unwrap_or(0)
        }
        let before = sample();
        // #7746 - the counter bumps when the skip's append commits.
        crate::governance::audit::PendingAuditAnchor::genesis_skip(0).emit_after_commit();
        let text = render();
        assert!(
            text.contains(&format!("# TYPE {SERIES} counter")),
            "/metrics missing the {SERIES} series\n\n{text}"
        );
        assert!(
            sample() > before,
            "{SERIES} did not increment: {before} -> {}",
            sample()
        );
    }

    #[test]
    fn render_includes_registered_names() {
        // Tickle every series so each one has ≥1 sample.
        record_store(Tier::Short.as_str(), true);
        record_recall("hybrid", 0.042);
        record_autonomy_hook("auto_tag", true);
        registry().contradiction_detected_total.inc();
        registry().webhook_dispatched_total.inc();
        registry().memories_gauge.set(42);
        registry().memories_gauge_refreshed_at.set(1);
        registry().hnsw_size_gauge.set(42);
        registry().subscriptions_active_gauge.set(3);
        registry().federation_push_dlq_depth.set(0);
        // FED-P4-e — federation identity SLO surfaces.
        record_federation_cred_verify(true);
        record_federation_inbound_cred(true);
        set_federation_cred_max_age_seconds(0);
        set_federation_renewal_lag_seconds(0);

        let text = render();
        for name in [
            "ai_memory_store_total",
            "ai_memory_recall_total",
            "ai_memory_recall_latency_seconds",
            "ai_memory_autonomy_hook_total",
            "ai_memory_contradiction_detected_total",
            "ai_memory_webhook_dispatched_total",
            "ai_memory_webhook_failed_total",
            // #3659 — delivery-audit persistence evidence.
            "ai_memory_webhook_audit_status_persisted_total",
            "ai_memory_webhook_audit_update_failed_total{stage=\"open\"}",
            "ai_memory_webhook_audit_update_failed_total{stage=\"status_no_row\"}",
            "ai_memory_webhook_audit_last_failure_at_seconds",
            "ai_memory_memories",
            // v1.0.0 #2583 — the freshness twin of the pre-computed count.
            "ai_memory_memories_refreshed_at_seconds",
            "ai_memory_hnsw_size",
            "ai_memory_subscriptions_active",
            // v0.7.0 Track D #933 — federation push DLQ depth gauge.
            "ai_memory_federation_push_dlq_depth",
            // FED-P4-e — federation identity SLO surfaces (§8).
            "ai_memory_federation_cred_verify_total",
            "ai_memory_federation_inbound_cred_total",
            "ai_memory_federation_cred_max_age_seconds",
            "ai_memory_federation_renewal_lag_seconds",
            // #2502 — per-source auth-failure backoff surfaces.
            "ai_memory_auth_failures_total",
            "ai_memory_auth_backoff_episodes_total",
            // #3323 (G-12) — live cost observability scalar gauges.
            "ai_memory_cost_tokens_total",
            "ai_memory_cost_rows_total",
            "ai_memory_cost_namespaces_total",
            "ai_memory_cost_advisory_micro_usd_total",
            "ai_memory_cost_estimated_usd_micros_total",
            "ai_memory_cost_refreshed_at_seconds",
        ] {
            assert!(text.contains(name), "/metrics missing {name}\n\n{text}");
        }
    }

    #[test]
    fn federation_cred_verify_labels_outcome() {
        let before_ok = federation_cred_verify_count("ok");
        let before_fail = federation_cred_verify_count("fail");
        record_federation_cred_verify(true);
        record_federation_cred_verify(false);
        assert!(federation_cred_verify_count("ok") >= before_ok + 1);
        assert!(federation_cred_verify_count("fail") >= before_fail + 1);
        let text = render();
        assert!(text.contains("ai_memory_federation_cred_verify_total{result=\"ok\"}"));
        assert!(text.contains("ai_memory_federation_cred_verify_total{result=\"fail\"}"));
    }

    #[test]
    fn federation_inbound_cred_labels_presence() {
        let before_signed = federation_inbound_cred_count("signed");
        let before_unsigned = federation_inbound_cred_count("unsigned");
        record_federation_inbound_cred(true);
        record_federation_inbound_cred(false);
        assert!(federation_inbound_cred_count("signed") >= before_signed + 1);
        assert!(federation_inbound_cred_count("unsigned") >= before_unsigned + 1);
    }

    #[test]
    fn federation_cred_age_and_lag_gauges_settable() {
        set_federation_cred_max_age_seconds(1234);
        set_federation_renewal_lag_seconds(56);
        assert_eq!(registry().federation_cred_max_age_seconds.get(), 1234);
        assert_eq!(registry().federation_renewal_lag_seconds.get(), 56);
    }

    #[test]
    fn record_store_labels_tier() {
        record_store(Tier::Long.as_str(), true);
        let text = render();
        assert!(text.contains("ai_memory_store_total{result=\"ok\",tier=\"long\"}"));
    }

    // ---- Wave 3 (Closer T): tests for curator_cycle_completed (L263-287)
    // and webhook_dispatched/_failed counter labels.

    #[test]
    fn curator_cycle_completed_increments_total() {
        // Other tests running in parallel may bump the same singleton
        // counter; what we own is the +1 contributed by *this* call.
        let before = registry().curator_cycles_total.get();
        curator_cycle_completed(0, 0, 0, 0);
        let after = registry().curator_cycles_total.get();
        assert!(
            after >= before + 1,
            "curator_cycles_total did not advance (before={before}, after={after})"
        );
    }

    #[test]
    fn curator_cycle_completed_records_auto_tag_ok() {
        curator_cycle_completed(5, 3, 0, 0);
        let text = render();
        assert!(
            text.contains("ai_memory_curator_operations_total"),
            "curator_operations_total counter missing from /metrics output"
        );
    }

    #[test]
    fn curator_cycle_completed_records_contradiction_ok() {
        curator_cycle_completed(2, 0, 2, 0);
        let text = render();
        assert!(text.contains("ai_memory_curator_operations_total"));
    }

    #[test]
    fn curator_cycle_completed_records_errors() {
        // operations_attempted=5, auto_tagged=2, contradictions=1 → failed=2
        // plus errors=1 → the err counter is exercised.
        curator_cycle_completed(5, 2, 1, 1);
        let text = render();
        assert!(text.contains("ai_memory_curator_operations_total"));
    }

    #[test]
    fn curator_cycle_completed_with_zero_args_is_safe() {
        // No labels emitted, no panic — a zero cycle is valid (empty DB).
        let before = registry().curator_cycles_total.get();
        curator_cycle_completed(0, 0, 0, 0);
        let after = registry().curator_cycles_total.get();
        // Same race-tolerant assertion as above.
        assert!(after >= before + 1);
    }

    // -----------------------------------------------------------------
    // W12-H — additional helpers + render shape pinning
    // -----------------------------------------------------------------

    #[test]
    fn record_store_err_path() {
        record_store(Tier::Short.as_str(), false);
        let text = render();
        assert!(text.contains("ai_memory_store_total{result=\"err\",tier=\"short\""));
    }

    #[test]
    fn record_recall_emits_latency_histogram() {
        record_recall("keyword", 0.5);
        let text = render();
        assert!(text.contains("ai_memory_recall_total{mode=\"keyword\""));
        assert!(text.contains("ai_memory_recall_latency_seconds"));
    }

    #[test]
    fn record_autonomy_hook_err_path() {
        record_autonomy_hook("contradiction", false);
        let text = render();
        assert!(
            text.contains("ai_memory_autonomy_hook_total{kind=\"contradiction\",result=\"err\"")
        );
    }

    #[test]
    fn render_emits_help_and_type_lines() {
        // Tickle one series, then render and assert prom-format HELP/TYPE lines.
        record_store(Tier::Mid.as_str(), true);
        let text = render();
        assert!(text.contains("# HELP ai_memory_store_total"));
        assert!(text.contains("# TYPE ai_memory_store_total counter"));
    }

    #[test]
    fn fanout_dropped_counter_increments() {
        registry()
            .federation_fanout_dropped_total
            .with_label_values(&["shutdown"])
            .inc();
        let text = render();
        assert!(text.contains("ai_memory_federation_fanout_dropped_total{reason=\"shutdown\""));
    }

    #[test]
    fn fanout_retry_counter_outcome_labels() {
        // All three outcome labels exercised — `ok`, `fail`, `id_drift`.
        for outcome in ["ok", "fail", "id_drift"] {
            registry()
                .federation_fanout_retry_total
                .with_label_values(&[outcome])
                .inc();
        }
        let text = render();
        assert!(text.contains("ai_memory_federation_fanout_retry_total"));
    }

    #[test]
    fn curator_cycle_duration_histogram_buckets() {
        // Just observe — confirms registry accepts the value and surfaces
        // the histogram in /metrics output.
        registry()
            .curator_cycle_duration_seconds
            .with_label_values(&["false"])
            .observe(0.42);
        let text = render();
        assert!(text.contains("ai_memory_curator_cycle_duration_seconds"));
    }

    // -----------------------------------------------------------------
    // L0.7-2 Tier A — exercise try_new() directly so the metric-builder
    // happy paths (lines 88-210) get covered. The process singleton
    // registry() builds once on first access; we need a second pass for
    // line coverage of every metric registration in the try_new body.
    // -----------------------------------------------------------------

    #[test]
    fn try_new_builds_a_fresh_metrics_handle() {
        // Build a second instance on top of an independent registry —
        // hits every metric-construction line in `try_new` even when
        // another test has already initialised the process-wide
        // singleton. Each call uses a fresh Registry, so register()
        // cannot collide.
        let m = super::Metrics::try_new().expect("fresh registry must succeed");
        // The handle must expose every metric family — touch each to
        // exercise the assignment side of the struct literal.
        m.store_total
            .with_label_values(&[Tier::Short.as_str(), "ok"])
            .inc();
        m.recall_total.with_label_values(&["hybrid"]).inc();
        m.recall_latency_seconds
            .with_label_values(&["hybrid"])
            .observe(0.001);
        m.autonomy_hook_total.with_label_values(&["x", "ok"]).inc();
        m.contradiction_detected_total.inc();
        m.webhook_dispatched_total.inc();
        m.webhook_failed_total.inc();
        m.memories_gauge.set(1);
        m.hnsw_size_gauge.set(1);
        m.subscriptions_active_gauge.set(1);
        m.curator_cycles_total.inc();
        m.curator_operations_total
            .with_label_values(&["auto_tag", "ok"])
            .inc();
        m.curator_cycle_duration_seconds
            .with_label_values(&["true"])
            .observe(1.0);
        m.federation_fanout_dropped_total
            .with_label_values(&["panic"])
            .inc();
        m.federation_fanout_retry_total
            .with_label_values(&["ok"])
            .inc();
        m.federation_partial_quorum_total.inc();
        m.auto_export_spawn_failed_total.inc();
    }

    #[test]
    fn try_new_can_build_two_isolated_registries() {
        // Two consecutive try_new() calls succeed because each builds
        // its own Registry — no name collision.
        let a = super::Metrics::try_new().expect("first");
        let b = super::Metrics::try_new().expect("second");
        // Tickle a counter on each so the family surfaces in gather().
        a.store_total
            .with_label_values(&[Tier::Short.as_str(), "ok"])
            .inc();
        b.store_total
            .with_label_values(&[Tier::Short.as_str(), "ok"])
            .inc();
        let mut buf_a = Vec::new();
        let mut buf_b = Vec::new();
        let enc = TextEncoder::new();
        enc.encode(&a.registry.gather(), &mut buf_a).unwrap();
        enc.encode(&b.registry.gather(), &mut buf_b).unwrap();
        assert!(String::from_utf8_lossy(&buf_a).contains("ai_memory_store_total"));
        assert!(String::from_utf8_lossy(&buf_b).contains("ai_memory_store_total"));
    }

    /// #3654 D1 — the catch-up cadence series must not exist on a node that
    /// runs no catch-up loop. A fresh registry (a process that never spawned
    /// one) renders no sample at all; the series appears only while a child
    /// exists and disappears again when the child is removed.
    #[test]
    fn catchup_interval_series_is_absent_until_a_loop_owns_it_3654() {
        const NAME: &str = "ai_memory_federation_catchup_interval_seconds";
        fn rendered(m: &super::Metrics) -> String {
            let mut buf = Vec::new();
            TextEncoder::new()
                .encode(&m.registry.gather(), &mut buf)
                .expect("encode");
            String::from_utf8(buf).expect("utf8")
        }
        let m = super::Metrics::try_new().expect("fresh registry");
        assert!(
            !rendered(&m).contains(NAME),
            "a node with no catch-up loop must not export the cadence (not even 0)"
        );
        m.federation_catchup_interval_seconds
            .with_label_values(&[])
            .set(47);
        let sample = rendered(&m)
            .lines()
            .find_map(|l| l.strip_prefix(NAME).map(str::trim).map(str::to_owned));
        assert_eq!(sample.as_deref(), Some("47"));
        m.federation_catchup_interval_seconds
            .remove_label_values(&[])
            .expect("the child exists");
        assert!(!rendered(&m).contains(NAME));
    }

    #[test]
    fn record_auto_export_spawn_failed_increments_singleton() {
        // v0.7-polish #780 — record_auto_export_spawn_failed() must
        // monotonically advance the process-wide counter that the
        // capabilities-v3 builder mirrors onto
        // `hooks.auto_export_spawn_failed_total`.
        let before = auto_export_spawn_failed_count();
        record_auto_export_spawn_failed();
        let after = auto_export_spawn_failed_count();
        assert!(
            after >= before + 1,
            "auto_export_spawn_failed_total did not advance \
             (before={before}, after={after})"
        );
        // The render text must mention the metric name so /metrics
        // scrapers see it.
        let text = render();
        assert!(
            text.contains("ai_memory_auto_export_spawn_failed_total"),
            "/metrics output missing auto_export counter\n\n{text}"
        );
    }

    #[test]
    fn curator_cycle_completed_no_progress_branch_skips_err_increment() {
        // operations_attempted=0, auto_tagged=0, contradictions=0,
        // errors=0 → failed = 0.saturating_sub(0+0) = 0 → the `if
        // failed > 0 || errors > 0` block does NOT execute. Pins the
        // negative branch.
        let before = registry().curator_cycles_total.get();
        curator_cycle_completed(0, 0, 0, 0);
        let after = registry().curator_cycles_total.get();
        assert!(after >= before + 1);
    }
}
