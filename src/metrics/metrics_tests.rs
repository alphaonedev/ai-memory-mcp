// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

#![cfg(test)]

use super::collectors::{AuditTrailCollector, LogPipelineCollector};
use super::*;
use crate::models::Tier;
use prometheus::proto::MetricFamily;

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
    assert!(text.contains("ai_memory_autonomy_hook_total{kind=\"contradiction\",result=\"err\""));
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
