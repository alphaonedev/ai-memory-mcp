// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

#![cfg(test)]

use super::*;

/// A watermark gap costs exactly one extra read, and contiguity is never
/// claimed across a real gap.
#[test]
fn the_seq_tracker_reports_a_gap_but_never_false_contiguity_3470() {
    let mut t = SeqTracker::default();
    // The session's welcome already forced a read, so the first wake
    // establishes a baseline rather than claiming a gap of `seq`.
    assert_eq!(t.observe(100), 0);
    assert_eq!(t.observe(101), 0, "contiguous wakes need no extra read");
    assert_eq!(t.observe(105), 3, "three wakes were demonstrably missed");
    assert_eq!(t.last(), Some(105));
    // A reordered or duplicated watermark must never rewind the baseline
    // into claiming a later gap that is not one.
    assert_eq!(t.observe(103), 0);
    assert_eq!(t.last(), Some(105));
    assert_eq!(t.observe(106), 0);
}

/// #4125 — a rebased watermark (restart / eviction jumps to a wall-clock
/// base, a ~10^12 difference) is reported as a clamped gap, never as a
/// huge or wrapped count; contiguity is still never claimed.
#[test]
fn a_rebased_watermark_clamps_missed_and_never_wraps_4125() {
    let mut t = SeqTracker::default();
    assert_eq!(t.observe(100), 0);
    assert_eq!(t.observe(1_000_000_000_000), MAX_REPORTED_MISSED);
    assert_eq!(t.observe(u64::MAX), MAX_REPORTED_MISSED);
    assert_eq!(t.last(), Some(u64::MAX));
    assert_eq!(t.observe(0), 0, "a backwards value is never a gap");
    // A genuine small gap is exact.
    let mut g = SeqTracker::default();
    g.observe(10);
    assert_eq!(g.observe(14), 3);
    // At the ceiling the value is still > 0, so the gap signal survives.
    let mut c = SeqTracker::default();
    c.observe(1);
    assert!(c.observe(MAX_REPORTED_MISSED + 3) > 0);
}

/// The normative ceiling is REFUSED, not clamped: a client that silently
/// polled slower than the plane's contract would be reporting a guarantee
/// it does not provide.
#[test]
fn a_poll_interval_over_the_backstop_is_refused_3470() {
    let mut cfg = WakeClientConfig::default();
    cfg.validate().expect("the default is the ceiling itself");
    assert_eq!(cfg.poll_interval, BACKSTOP_POLL_MAX);

    cfg.poll_interval = BACKSTOP_POLL_MAX + Duration::from_secs(1);
    let err = cfg.validate().expect_err("over the normative bound");
    assert!(format!("{err:#}").contains("normative maximum"), "{err:#}");

    cfg.poll_interval = Duration::ZERO;
    assert!(cfg.validate().is_err(), "a zero interval is a hot loop");

    cfg.poll_interval = Duration::from_secs(1);
    cfg.validate().expect("a tighter poll is always allowed");
}

/// The reconnect ladder is bounded by the backstop: waiting longer than
/// the interval a client polls at anyway buys nothing.
#[test]
fn the_reconnect_ladder_is_capped_at_the_backstop_3470() {
    let base = WakeClientConfig::default().reconnect_base;
    assert!(backoff_for(base, 1) < BACKSTOP_POLL_MAX);
    assert_eq!(backoff_for(base, 30), BACKSTOP_POLL_MAX);
    assert!(
        HEALTHY_SESSION < BACKSTOP_POLL_MAX,
        "a session must be able to count as healthy inside one backstop window"
    );
    for _ in 0..32 {
        assert!(jitter(Duration::from_millis(50)) <= Duration::from_millis(50));
    }
    assert_eq!(jitter(Duration::ZERO), Duration::ZERO);
}

/// A full channel coalesces rather than loses: the queued read will see
/// every row the dropped signal referred to, and the drop is counted.
#[tokio::test]
async fn a_full_hand_off_coalesces_and_is_counted_3470() {
    let metrics = ClientMetrics::default();
    let (tx, rx) = mpsc::channel::<WakeSignal>(1);
    assert!(offer(&tx, WakeSignal::bare(WakeReason::Wake), &metrics));
    assert!(offer(&tx, WakeSignal::bare(WakeReason::Wake), &metrics));
    let snap = metrics.snapshot();
    assert_eq!(snap.signals, 1);
    assert_eq!(snap.coalesced, 1, "the drop must be visible to an operator");
    drop(rx);
    assert!(
        !offer(&tx, WakeSignal::bare(WakeReason::Wake), &metrics),
        "a departed consumer stops the listener rather than spinning"
    );
}

/// Reasons are reported, and the hub-driven / poll-driven split is
/// legible: a backstop silently replacing hub delivery is exactly what a
/// broken wake plane looks like.
#[test]
fn every_reason_has_a_stable_label_3470() {
    for (reason, label, hub_driven) in [
        (WakeReason::Welcome, "welcome", true),
        (WakeReason::Lagged, "lagged", true),
        (WakeReason::Wake, "wake", true),
        (WakeReason::Gap, "gap", true),
        (WakeReason::Backstop, "backstop", false),
    ] {
        assert_eq!(reason.label(), label);
        assert_eq!(reason.to_string(), label);
        assert_eq!(reason.is_hub_driven(), hub_driven);
    }
}

/// With no hub configured the backstop IS the delivery mechanism, and it
/// still fires — the documented degraded mode, not an error.
#[tokio::test(start_paused = true)]
async fn with_no_hub_the_backstop_still_delivers_3470() {
    let cfg = WakeClientConfig {
        poll_interval: Duration::from_secs(5),
        ..WakeClientConfig::default()
    };
    let mut stream = WakeStream::start(cfg, None).expect("start");
    let signal = stream.next().await.expect("the backstop must fire");
    assert_eq!(signal.reason, WakeReason::Backstop);
    assert!(signal.meta.is_none(), "a poll names no single row");

    // A catch-up read restarts the clock rather than leaving a fixed
    // schedule that fires again immediately.
    stream.note_read();
    let again = stream.next().await.expect("and keeps firing");
    assert_eq!(again.reason, WakeReason::Backstop);
    assert!(stream.metrics().snapshot().signals >= 2);
}
