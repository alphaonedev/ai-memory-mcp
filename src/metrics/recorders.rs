// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

use super::registry;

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
