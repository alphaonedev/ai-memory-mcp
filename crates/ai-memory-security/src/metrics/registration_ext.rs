// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

use prometheus::{HistogramVec, IntCounter, IntCounterVec, IntGauge, Registry};

use super::registration::{histogram_vec, int_counter, int_counter_vec, int_gauge};

pub(super) struct ExtendedMetrics {
    pub(super) http_requests_total: IntCounterVec,
    pub(super) http_request_duration_seconds: HistogramVec,
    pub(super) http_timeouts_total: IntCounter,
    pub(super) chain_append_retries_total: IntCounterVec,
    pub(super) chain_append_exhausted_total: IntCounterVec,
    pub(super) chain_append_lock_escalations_total: IntCounterVec,
    pub(super) forensic_sink_unavailable: IntCounter,
    pub(super) federation_quarantined_unattributed: IntCounter,
    pub(super) swarm_guard_trips_total: IntCounter,
    pub(super) swarm_guard_state: IntGauge,
    pub(super) federation_merge_barrier_dropped: IntCounterVec,
    pub(super) federation_cross_id_title_merge: IntCounter,
    pub(super) operator_dequarantined: IntCounter,
    pub(super) hnsw_evictions_total: IntCounter,
    pub(super) hnsw_last_eviction_at_nanos: IntGauge,
    pub(super) subscription_dlq_overflow_total: IntCounter,
    pub(super) subscription_dispatch_truncated_total: IntCounter,
    pub(super) federation_cred_verify_total: IntCounterVec,
    pub(super) federation_inbound_cred_total: IntCounterVec,
    pub(super) federation_cred_max_age_seconds: IntGauge,
    pub(super) federation_renewal_lag_seconds: IntGauge,
    pub(super) admission_shed_total: IntCounter,
    pub(super) admission_inflight: IntGauge,
    pub(super) auth_failures_total: IntCounter,
    pub(super) auth_backoff_episodes_total: IntCounter,
    pub(super) recall_embed_degraded_total: IntCounter,
    pub(super) rerank_budget_degraded_total: IntCounter,
    pub(super) embed_task_failed_total: IntCounterVec,
    pub(super) query_embed_cache_hits_total: IntCounter,
    pub(super) autotag_enqueued_total: IntCounter,
    pub(super) autotag_dropped_total: IntCounter,
    pub(super) autotag_applied_total: IntCounter,
    pub(super) autotag_degraded_total: IntCounter,
    pub(super) atomise_enqueued_total: IntCounter,
    pub(super) atomise_dropped_total: IntCounter,
    pub(super) atomise_applied_total: IntCounter,
    pub(super) atomise_degraded_total: IntCounter,
    pub(super) atomise_no_curator_total: IntCounter,
    pub(super) record_stop_gate_indeterminate_total: IntCounter,
    pub(super) governance_check_audit_suppressed_total: IntCounter,
    pub(super) capability_expansion_audit_suppressed_total: IntCounter,
    pub(super) age_projection_pending_depth: IntGauge,
    pub(super) age_projection_failed_total: IntCounter,
    pub(super) age_projection_quarantined_total: IntCounter,
    pub(super) cost_tokens_total: IntGauge,
    pub(super) cost_rows_total: IntGauge,
    pub(super) cost_namespaces_total: IntGauge,
    pub(super) cost_advisory_micro_usd_total: IntGauge,
    pub(super) cost_estimated_usd_micros_total: IntGauge,
    pub(super) cost_gauge_refreshed_at: IntGauge,
}

#[allow(clippy::too_many_lines)]
pub(super) fn register_extended(
    registry: &Registry,
    err: &mut Option<prometheus::Error>,
) -> ExtendedMetrics {
    // #10830 (SRE-P1-2) — per-route HTTP RED metrics (bounded by Axum
    // MatchedPath route templates; never raw URI paths) + request timeouts.
    let http_requests_total = int_counter_vec(
        registry,
        "ai_memory_http_requests_total",
        "Total HTTP requests handled, labeled by normalized method, matched route template, and status code (#10830 SRE-P1-2).",
        &["method", "route", "status"],
        err,
    );
    let http_request_duration_seconds = histogram_vec(
        registry,
        "ai_memory_http_request_duration_seconds",
        "HTTP request latency in seconds, labeled by normalized method and matched route template (#10830 SRE-P1-2).",
        vec![
            0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0, 30.0, 60.0,
        ],
        &["method", "route"],
        err,
    );
    let http_timeouts_total = int_counter(
        registry,
        "ai_memory_http_timeouts_total",
        "Total HTTP requests aborted by the per-request wall-clock timeout middleware (504 Gateway Timeout; #10830 SRE-P1-2).",
        err,
    );

    // #10830 (SRE-P1-2) — PostgreSQL hash-chain sequence allocation contention
    // counters, labeled by closed chain name (`signed_events` | `memory_revisions`).
    let chain_append_retries_total = int_counter_vec(
        registry,
        "ai_memory_chain_append_retries_total",
        "PostgreSQL hash-chain sequence allocation retries after losing a concurrent sequence race, labeled by chain (#10830 SRE-P1-2).",
        &["chain"],
        err,
    );
    let chain_append_exhausted_total = int_counter_vec(
        registry,
        "ai_memory_chain_append_exhausted_total",
        "PostgreSQL hash-chain appends that exhausted the sequence retry budget and failed closed, labeled by chain (#10830 SRE-P1-2).",
        &["chain"],
        err,
    );
    let chain_append_lock_escalations_total = int_counter_vec(
        registry,
        "ai_memory_chain_append_lock_escalations_total",
        "PostgreSQL hash-chain appends that escalated to pg_advisory_xact_lock under contention, labeled by chain (#10830 SRE-P1-2).",
        &["chain"],
        err,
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
        err,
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
        err,
    );

    let swarm_guard_trips_total = int_counter(
        &registry,
        "ai_memory_swarm_guard_trips_total",
        "Monotonic count of automated swarm circuit breaker trips (#10646 G-01).",
        err,
    );

    let swarm_guard_state = int_gauge(
        &registry,
        "ai_memory_swarm_guard_state",
        "Highest current automated swarm circuit breaker state across namespaces \
         (0=closed, 1=half_open, 2=tripped; #10646 G-01).",
        err,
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
        err,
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
        err,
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
        err,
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
        err,
    );

    let hnsw_last_eviction_at_nanos = int_gauge(
        &registry,
        "ai_memory_hnsw_last_eviction_at_nanos",
        "Wall-clock UNIX nanoseconds of the most recent HNSW \
         eviction (0 if none). Capabilities derives \
         hnsw.evicted_recently from this with a 60s rolling window.",
        err,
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
        err,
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
        err,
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
        err,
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
        err,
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
        err,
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
        err,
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
        err,
    );

    let admission_inflight = int_gauge(
        &registry,
        "ai_memory_admission_inflight",
        "Current number of in-flight HTTP requests holding an \
         admission-control semaphore permit (#8625). Returns to 0 when \
         all requests complete, time out, or cancel.",
        err,
    );

    let auth_failures_total = int_counter(
        &registry,
        "ai_memory_auth_failures_total",
        "Total HTTP transport-auth failures (missing or unknown API key) since boot, all sources, no per-source label.",
        err,
    );

    let auth_backoff_episodes_total = int_counter(
        &registry,
        "ai_memory_auth_backoff_episodes_total",
        "Backoff episodes begun since boot: times one source's auth failures crossed the threshold into 429 refusal (edge-triggered; a later success does not decrement).",
        err,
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
        err,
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
        err,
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
        err,
    );

    let query_embed_cache_hits_total = int_counter(
        &registry,
        "ai_memory_query_embed_cache_hits_total",
        "Monotonic counter of recall query embeddings served from the \
         process-local bounded cache instead of a remote round trip \
         (#2577). Zero under repeated traffic means the cache is disabled \
         (AI_MEMORY_QUERY_EMBED_CACHE_ENTRIES=0) or every query is unique.",
        err,
    );

    let autotag_enqueued_total = int_counter(
        &registry,
        "ai_memory_autotag_enqueued_total",
        "Monotonic counter of auto_tag jobs successfully enqueued onto \
         the bounded background worker after a durable HTTP create-memory \
         write (#2587). Rising with autonomous-tier write traffic is the \
         healthy shape.",
        err,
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
        err,
    );

    let autotag_applied_total = int_counter(
        &registry,
        "ai_memory_autotag_applied_total",
        "Monotonic counter of auto_tag jobs the background worker applied \
         successfully — tags merged onto the row, never a blind \
         overwrite (#2587).",
        err,
    );

    let autotag_degraded_total = int_counter(
        &registry,
        "ai_memory_autotag_degraded_total",
        "Monotonic counter of auto_tag jobs the background worker gave up \
         on — LLM error, LLM call exceeded llm_call_timeout, \
         the row was deleted before the job drained, or (sqlite) an optimistic- \
         concurrency race lost twice in a row (#2587). A DEGRADE, never \
         data corruption — the durable write this job followed already \
         succeeded.",
        err,
    );

    let atomise_enqueued_total = int_counter(
        &registry,
        "ai_memory_atomise_enqueued_total",
        "Monotonic counter of auto-atomise jobs enqueued onto the bounded \
         single-consumer background worker after a durable write (#2986).",
        err,
    );

    let atomise_dropped_total = int_counter(
        &registry,
        "ai_memory_atomise_dropped_total",
        "Monotonic counter of auto-atomise jobs DROPPED because the bounded \
         queue (AI_MEMORY_ATOMISE_QUEUE_CAPACITY) was full or no worker was \
         wired (#2986). The durable write always succeeds regardless — a \
         DEGRADE (no atoms; `memory_atomise` recovers it), never a write \
         failure. Alert on a sustained increment rate.",
        err,
    );

    let atomise_applied_total = int_counter(
        &registry,
        "ai_memory_atomise_applied_total",
        "Monotonic counter of auto-atomise passes that landed atoms — the \
         synchronous MCP path or a drained background job (#2986).",
        err,
    );

    let atomise_degraded_total = int_counter(
        &registry,
        "ai_memory_atomise_degraded_total",
        "Monotonic counter of auto-atomise passes that FAILED (curator \
         error, db-open failure) (#2986). A DEGRADE, never data loss — the \
         durable source row is untouched on every failure arm.",
        err,
    );

    let atomise_no_curator_total = int_counter(
        &registry,
        "ai_memory_atomise_no_curator_total",
        "Monotonic counter of writes whose namespace standard REQUESTED \
         auto_atomise on a daemon with NO curator — no LLM wired, or \
         inference egress refused (#2985). Non-zero means a \
         MISCONFIGURATION, not load: the knob is set and structurally \
         dead. `ai-memory doctor` names the same condition.",
        err,
    );

    let record_stop_gate_indeterminate_total = int_counter(
        &registry,
        "ai_memory_record_stop_gate_indeterminate_total",
        "Monotonic counter of record-stop gate FAIL-CLOSED refusals: the \
         audit chain could not be read, so the mutating write was \
         refused rather than proceeding (#3877, vote 4d3ea1c5). Alert \
         on a sustained rate: every gated write is being refused.",
        err,
    );

    let governance_check_audit_suppressed_total = int_counter(
        &registry,
        "ai_memory_governance_check_audit_suppressed_total",
        "Monotonic counter of governance.check audit appends SUPPRESSED \
         under an engaged record-stop (#3818): the check still answers, \
         the audit row is skipped and a WARN names it.",
        err,
    );

    let capability_expansion_audit_suppressed_total = int_counter(
        &registry,
        "ai_memory_capability_expansion_audit_suppressed_total",
        "Monotonic counter of capability-expansion audit appends \
         SUPPRESSED under an engaged record-stop (#3818); the expansion \
         itself still resolves.",
        err,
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
        err,
    );

    let age_projection_failed_total = int_counter(
        &registry,
        "ai_memory_age_projection_failed_total",
        "Monotonic count of deferred AGE-projection drain attempts that \
         errored (MERGE failed; row attempt_count bumped, retried until \
         quarantine). Pillar-4 4.C (#1735).",
        err,
    );

    let age_projection_quarantined_total = int_counter(
        &registry,
        "ai_memory_age_projection_quarantined_total",
        "Monotonic count of kg_projection_outbox rows that hit the \
         drain attempt ceiling and were quarantined (relational edge \
         exists but never reached the AGE graph). Pillar-4 4.C (#1735).",
        err,
    );

    let cost_tokens_total = int_gauge(
        &registry,
        "ai_memory_cost_tokens_total",
        "Total tracked tokens (written + recalled) across all metered \
         namespaces (#3323). Scalar gauge with no tenant labels.",
        err,
    );

    let cost_rows_total = int_gauge(
        &registry,
        "ai_memory_cost_rows_total",
        "Total counter rows present in token_cost_counters (#3323).",
        err,
    );

    let cost_namespaces_total = int_gauge(
        &registry,
        "ai_memory_cost_namespaces_total",
        "Total metered namespaces with non-empty cost rollups (#3323).",
        err,
    );

    let cost_advisory_micro_usd_total = int_gauge(
        &registry,
        "ai_memory_cost_advisory_micro_usd_total",
        "Total advisory cost in micro-USD ($1e-6) derived from \
         deterministic cl100k_base content-token metering (#3323).",
        err,
    );

    let cost_estimated_usd_micros_total = int_gauge(
        &registry,
        "ai_memory_cost_estimated_usd_micros_total",
        "Total caller-reported LLM spend in micro-USD ($1e-6) aggregated \
         from optional memory metadata.cost_attribution (#3323; 0 when \
         no caller-reported spend attribution is present).",
        err,
    );

    let cost_gauge_refreshed_at = int_gauge(
        &registry,
        "ai_memory_cost_refreshed_at_seconds",
        "UNIX time at which the ai_memory_cost_* gauges were last \
         recomputed (0 = never; #3323).",
        err,
    );

    ExtendedMetrics {
        http_requests_total,
        http_request_duration_seconds,
        http_timeouts_total,
        chain_append_retries_total,
        chain_append_exhausted_total,
        chain_append_lock_escalations_total,
        forensic_sink_unavailable,
        federation_quarantined_unattributed,
        swarm_guard_trips_total,
        swarm_guard_state,
        federation_merge_barrier_dropped,
        federation_cross_id_title_merge,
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
    }
}
