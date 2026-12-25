// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

use prometheus::{
    HistogramOpts, HistogramVec, IntCounter, IntCounterVec, IntGauge, IntGaugeVec, Registry,
};

use super::Metrics;
use super::collectors::{AuditTrailCollector, LogPipelineCollector, PgPoolCollector};
use super::registration_ext::register_extended;

pub(super) fn int_counter(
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

pub(super) fn int_gauge(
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

pub(super) fn int_counter_vec(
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

pub(super) fn int_gauge_vec(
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

pub(super) fn histogram_vec(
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
    pub(super) fn new_or_panic() -> Self {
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
    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn try_new_for_test() -> prometheus::Result<Self> {
        Self::try_new()
    }

    #[allow(clippy::too_many_lines)]
    pub fn try_new() -> prometheus::Result<Self> {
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
        for stage in crate::models::audit_stage::AuditStage::ALL {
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

        let ext = register_extended(&registry, &mut err);

        // #3917 follow-up — the ONE surface point: if any helper recorded a
        // failure, return it here (the single `?`-equivalent for the whole fn).
        if let Some(e) = err {
            return Err(e);
        }

        // #3651 — the operational log pipeline, read at scrape time.
        registry.register(Box::new(LogPipelineCollector::new()?))?;
        // #3975 — the flat audit trail's delivery, read at scrape time.
        registry.register(Box::new(AuditTrailCollector::new()?))?;
        // #10830 (SRE-P1-2) — live PostgreSQL pool metrics, read at scrape time.
        registry.register(Box::new(PgPoolCollector::new()?))?;

        Ok(Self {
            registry,
            http_requests_total: ext.http_requests_total,
            http_request_duration_seconds: ext.http_request_duration_seconds,
            http_timeouts_total: ext.http_timeouts_total,
            chain_append_retries_total: ext.chain_append_retries_total,
            chain_append_exhausted_total: ext.chain_append_exhausted_total,
            chain_append_lock_escalations_total: ext.chain_append_lock_escalations_total,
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
            federation_quarantined_unattributed: ext.federation_quarantined_unattributed,
            forensic_sink_unavailable: ext.forensic_sink_unavailable,
            forensic_lock_unavailable,
            federation_nonce_store_unavailable,
            swarm_guard_trips_total: ext.swarm_guard_trips_total,
            swarm_guard_state: ext.swarm_guard_state,
            audit_anchor_frameless_drop,
            audit_watermark_genesis_read_skips,
            federation_cross_id_title_merge: ext.federation_cross_id_title_merge,
            federation_merge_barrier_dropped: ext.federation_merge_barrier_dropped,
            operator_dequarantined: ext.operator_dequarantined,
            hnsw_evictions_total: ext.hnsw_evictions_total,
            hnsw_last_eviction_at_nanos: ext.hnsw_last_eviction_at_nanos,
            subscription_dlq_overflow_total: ext.subscription_dlq_overflow_total,
            subscription_dispatch_truncated_total: ext.subscription_dispatch_truncated_total,
            federation_cred_verify_total: ext.federation_cred_verify_total,
            federation_inbound_cred_total: ext.federation_inbound_cred_total,
            federation_cred_max_age_seconds: ext.federation_cred_max_age_seconds,
            federation_renewal_lag_seconds: ext.federation_renewal_lag_seconds,
            admission_shed_total: ext.admission_shed_total,
            admission_inflight: ext.admission_inflight,
            auth_failures_total: ext.auth_failures_total,
            auth_backoff_episodes_total: ext.auth_backoff_episodes_total,
            recall_embed_degraded_total: ext.recall_embed_degraded_total,
            rerank_budget_degraded_total: ext.rerank_budget_degraded_total,
            embed_task_failed_total: ext.embed_task_failed_total,
            query_embed_cache_hits_total: ext.query_embed_cache_hits_total,
            autotag_enqueued_total: ext.autotag_enqueued_total,
            autotag_dropped_total: ext.autotag_dropped_total,
            autotag_applied_total: ext.autotag_applied_total,
            autotag_degraded_total: ext.autotag_degraded_total,
            atomise_enqueued_total: ext.atomise_enqueued_total,
            atomise_dropped_total: ext.atomise_dropped_total,
            atomise_applied_total: ext.atomise_applied_total,
            atomise_degraded_total: ext.atomise_degraded_total,
            atomise_no_curator_total: ext.atomise_no_curator_total,
            record_stop_gate_indeterminate_total: ext.record_stop_gate_indeterminate_total,
            governance_check_audit_suppressed_total: ext.governance_check_audit_suppressed_total,
            capability_expansion_audit_suppressed_total: ext
                .capability_expansion_audit_suppressed_total,
            age_projection_pending_depth: ext.age_projection_pending_depth,
            age_projection_failed_total: ext.age_projection_failed_total,
            age_projection_quarantined_total: ext.age_projection_quarantined_total,
            cost_tokens_total: ext.cost_tokens_total,
            cost_rows_total: ext.cost_rows_total,
            cost_namespaces_total: ext.cost_namespaces_total,
            cost_advisory_micro_usd_total: ext.cost_advisory_micro_usd_total,
            cost_estimated_usd_micros_total: ext.cost_estimated_usd_micros_total,
            cost_gauge_refreshed_at: ext.cost_gauge_refreshed_at,
        })
    }
}
