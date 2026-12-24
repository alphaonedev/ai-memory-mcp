// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! ID-drift, single-retry, post-quorum detach, response-envelope classification,
//! and `AckTracker` unit tests.

#![cfg(test)]

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use axum::Router;
use axum::extract::Json as AxumJson;
use axum::http::StatusCode;
use axum::routing::post;

use super::{
    MockBehaviour, build_config, sample_decision, sample_link, sample_memory,
    sample_namespace_meta, sample_pending, spawn_id_drift_peer, spawn_mock_peer,
};
use crate::config_fed::{FederationConfig, PeerEndpoint};
use crate::quorum::{QuorumNotMetPayload, finalise_quorum};
use crate::replication::{AckTracker, QuorumError, QuorumFailureReason, QuorumPolicy};
use crate::sync::ack::AckOutcome;
use crate::sync::transport::post_and_classify;
use crate::sync::{
    broadcast_archive_quorum, broadcast_consolidate_quorum, broadcast_delete_quorum,
    broadcast_link_quorum, broadcast_namespace_meta_clear_quorum, broadcast_namespace_meta_quorum,
    broadcast_pending_decision_quorum, broadcast_pending_quorum, broadcast_restore_quorum,
    broadcast_store_quorum, bulk_catchup_push,
};

#[tokio::test]
async fn id_drift_peer_does_not_count_as_ack() {
    // Two peers, both return 200 but with `ids: [other-id]`. Quorum
    // can't be met because neither counts as a peer ack — only the
    // local commit registers.
    let url1 = spawn_id_drift_peer().await;
    let url2 = spawn_id_drift_peer().await;
    let cfg = build_config(vec![url1, url2], 2, 1000);
    let tracker = broadcast_store_quorum(&cfg, &sample_memory())
        .await
        .unwrap();
    let result = finalise_quorum(&tracker);
    // With W=2, N=3 (local + 2 peers), local + 0 peer-acks = 1 < 2.
    let err = result.unwrap_err();
    match err {
        QuorumError::QuorumNotMet {
            got,
            needed,
            reason,
        } => {
            assert_eq!(got, 1, "only local should count");
            assert_eq!(needed, 2);
            // IdDrift / Timeout / InFlight are all valid here. The
            // tracker classifies based on whether ANY peer reported a
            // drift (IdDrift), the deadline elapsed first (Timeout),
            // or all peers reported but the deadline still hadn't
            // passed when finalise was called (InFlight). The
            // important invariant is just "peer with drifted ids does
            // NOT count toward quorum".
            assert!(
                matches!(
                    reason,
                    QuorumFailureReason::IdDrift
                        | QuorumFailureReason::Timeout
                        | QuorumFailureReason::InFlight
                ),
                "expected IdDrift / Timeout / InFlight, got {reason:?}"
            );
        }
        other => panic!("expected QuorumNotMet, got {other:?}"),
    }
}

// -----------------------------------------------------------------
// W12-G (v0.6.3) — federation.rs remaining edges (89.87% → 94%+).
//
// Targets the residual uncovered surface after W3 + W9 F9:
//   - post_and_classify direct: persistent retry-fail and id-drift
//     skip-retry paths.
//   - bulk_catchup_push edge cases not previously reached
//     (no-peers shortcut, mixed pass+fail outcomes).
//   - Quorum-policy edges: W=1 single-peer-ack already returns,
//     QuorumPolicy::majority convenience constructor, FederationConfig
//     duplicate detection on trailing-slash and case differences.
//   - Each broadcast_*_quorum has only the all-Ack and all-Fail
//     paths — exercise the `Hang` (timeout-mid-loop) classification
//     for the remaining variants so the inner `Ok(None) | Err(_)`
//     break arm is hit on every flavour.
//   - catchup_once: 5xx classified as "Ok(r) where !success" arm
//     (F9 covers it once but with peer.id == "peer-0"; the
//     ServerError + non-empty body path is already covered).
//     New: peer URL whose `sync_push_url` does NOT carry the
//     `/api/v1/sync/push` suffix — the trim_end_matches no-ops
//     and the `since` URL is built from the raw base.
//   - QuorumNotMetPayload: `from_err` on a peer-acks-empty result
//     after the deadline (Unreachable variant via real broadcast).
//
// All tests reuse the in-process axum mock-peer infrastructure
// (`spawn_mock_peer`, `spawn_since_peer`) and do not require disk.
// -----------------------------------------------------------------

/// #3654 — `post_once` / `post_and_classify` take the whole peer so every
/// attempt is recorded against its freshness; the direct tests below wrap
/// a bare URL in a throwaway endpoint.
///
/// #9730 — `post_once` reaches the `check_governed` outbound sink, which
/// fails closed while no wire-action hook is installed. Under `cargo test`
/// a sibling that went through `build_config` installed it for the whole
/// process; under nextest (one process per test) a direct caller sees an
/// empty hook. This is the only way the direct tests obtain a peer, so it
/// seeds the hook itself (the same call `build_config` makes, #3515).
fn test_peer(url: &str) -> PeerEndpoint {
    crate::governance::wire_check::ensure_installed_for_test();
    PeerEndpoint {
        id: format!("peer-test-{}", uuid::Uuid::new_v4()),
        sync_push_url: url.to_string(),
        outbound_scope: crate::outbound_scope::policy::PeerOutboundScope::all_explicit(),
    }
}

/// #9730 — the class guard: obtaining a direct-test peer installs the
/// wire-action hook, so a test that sends through `test_peer` cannot
/// depend on a sibling having installed it. Red alone in a fresh process
/// (nextest) when `test_peer` skips the install.
#[test]
fn test_peer_seeds_the_wire_action_gate_9730() {
    let _peer = test_peer("http://127.0.0.1:1/api/v1/sync/push");
    assert!(
        crate::governance::wire_check::GOVERNANCE_PRE_ACTION
            .get()
            .is_some(),
        "test_peer must install the wire-action hook (#9730)"
    );
}

/// W12-G #1: `post_and_classify` returns `Fail` after retry also fails,
/// and the failure string carries BOTH attempts' reasons (`first:` /
/// `retry:` prefixes). Hits the `Fail(format!("first: {}; retry: {}"))`
/// arm at lines ~437-440 directly — the outer broadcast tests only
/// assert that quorum-not-met surfaces, not the format of the error.
#[tokio::test]
async fn post_and_classify_persistent_fail_concatenates_both_reasons() {
    let (url, count) = spawn_mock_peer(MockBehaviour::Fail).await;
    let client = crate::test_support::tls_test_client(Duration::from_millis(2000));
    let body = scoped_test_body();
    let target = format!("{url}/api/v1/sync/push");

    let outcome = post_and_classify(
        &client,
        &test_peer(&target),
        &body,
        "mem-x",
        Some("mem-x"),
        None,
        None,
    )
    .await;
    match outcome {
        AckOutcome::Fail(reason) => {
            assert!(
                reason.contains("first:") && reason.contains("retry:"),
                "expected both attempts in reason, got {reason:?}"
            );
            // 5xx → both attempts should have classified as `http 500`.
            assert!(
                reason.contains("http 500"),
                "expected 5xx in reason, got {reason:?}"
            );
        }
        other => panic!("expected AckOutcome::Fail, got {other:?}"),
    }
    assert_eq!(
        count.load(Ordering::Relaxed),
        2,
        "first attempt + one retry = exactly two POSTs"
    );
}

/// W12-G #2: `post_and_classify` does NOT retry on `IdDrift`. A peer
/// that semantically disagrees on the id is not a transient failure;
/// retrying would just observe the same disagreement. Hits the
/// outer-match `IdDrift => IdDrift` arm at line ~410 (no inner retry
/// dispatch) — distinct from the `Fail` arm that performs the retry.
#[tokio::test]
async fn post_and_classify_id_drift_does_not_retry() {
    // #7259 — the governance pre-action hook is a process-wide one-shot; a fresh process
    // (nextest) has none and the fan-out fails closed. Install the test hook (#3515).
    crate::governance::wire_check::ensure_installed_for_test();
    // Hand-rolled mock that always 200's with a divergent id.
    let count = Arc::new(AtomicUsize::new(0));
    let cnt_clone = count.clone();
    let app = Router::new().route(
        "/api/v1/sync/push",
        post(move |AxumJson(_b): AxumJson<serde_json::Value>| {
            let c = cnt_clone.clone();
            async move {
                c.fetch_add(1, Ordering::Relaxed);
                (
                    StatusCode::OK,
                    AxumJson(serde_json::json!({"ids":["other-id"],"applied":1})),
                )
            }
        }),
    );
    // #3705 — the mock speaks TLS (test PKI); plaintext peers are refused.
    let base = crate::test_support::spawn_tls_mock(app).await;
    let url = format!("{base}/api/v1/sync/push");

    let client = crate::test_support::tls_test_client(Duration::from_millis(2000));
    let body = scoped_test_body();
    let outcome = post_and_classify(
        &client,
        &test_peer(&url),
        &body,
        "mem-x",
        Some("mem-x"),
        None,
        None,
    )
    .await;
    assert!(
        matches!(outcome, AckOutcome::IdDrift),
        "expected IdDrift, got {outcome:?}"
    );
    assert_eq!(
        count.load(Ordering::Relaxed),
        1,
        "IdDrift must NOT trigger the retry path (only one POST)"
    );
}

// ---- #2341 (W1A2-01/02) — 2xx receiver-report ack classification ----

/// Spawn a mock peer that always 200s with the given response envelope.
async fn spawn_envelope_peer(envelope: serde_json::Value) -> String {
    // #7259 — every peer POST fails closed while the one-shot governance
    // hook is unset; under cargo-nextest (one process per test) no sibling
    // test installs it, so seed it here like `build_config` does (#3515).
    crate::governance::wire_check::ensure_installed_for_test();
    let app = Router::new().route(
        "/api/v1/sync/push",
        post(move |AxumJson(_b): AxumJson<serde_json::Value>| {
            let env = envelope.clone();
            async move { (StatusCode::OK, AxumJson(env)) }
        }),
    );
    // #3705 — the mock speaks TLS (test PKI); plaintext peers are refused.
    let base = crate::test_support::spawn_tls_mock(app).await;
    format!("{base}/api/v1/sync/push")
}

/// #9996 — a one-memory body admitted for an all-namespaces peer; the
/// transport only accepts a body the outbound scope admitted.
fn scoped_test_body() -> crate::outbound_scope::policy::ScopedOutbound {
    let raw = serde_json::json!({
        "sender_agent_id": "ai:test",
        "memories": [{"id": "mem-x", "namespace": "transport-test"}],
    });
    crate::outbound_scope::policy::admit(
        &crate::outbound_scope::policy::PeerOutboundScope::all_explicit(),
        &raw,
    )
    .expect("an all-namespaces peer admits a one-memory body")
}

async fn classify_against_envelope(envelope: serde_json::Value) -> AckOutcome {
    let url = spawn_envelope_peer(envelope).await;
    let client = crate::test_support::tls_test_client(Duration::from_millis(2000));
    let body = scoped_test_body();
    crate::sync::transport::post_once(
        &client,
        &test_peer(&url),
        &body,
        "mem-x",
        Some("mem-x"),
        None,
        None,
    )
    .await
}

/// #2341 — a postgres receiver's 200 carrying `unsupported_on_postgres`
/// items (the FED-RQ-01 honest count of subcollections it cannot apply)
/// must NOT count as an applied-ack: quorum would be met and push-DLQ
/// rows retired for writes the peer never landed.
#[tokio::test]
async fn success_with_unsupported_on_postgres_is_not_ack() {
    let outcome = classify_against_envelope(serde_json::json!({
        "applied": 0, "skipped": 0, "unsupported_on_postgres": 1
    }))
    .await;
    match outcome {
        AckOutcome::Fail(reason) => assert!(
            reason.contains("unsupported_on_postgres"),
            "reason must name the unsupported count: {reason}"
        ),
        other => panic!("expected Fail, got {other:?}"),
    }
}

/// #2341 — a receiver's 200 that SKIPPED items (validation / attestation
/// / namespace-scope refusal) must NOT count as an applied-ack.
#[tokio::test]
async fn success_with_skipped_items_is_not_ack() {
    let outcome = classify_against_envelope(serde_json::json!({
        "applied": 0, "skipped": 1
    }))
    .await;
    match outcome {
        AckOutcome::Fail(reason) => assert!(
            reason.contains("skipped"),
            "reason must name the skipped count: {reason}"
        ),
        other => panic!("expected Fail, got {other:?}"),
    }
}

/// #2341 — a fully-applied 200 stays an ack, and so does a legacy /
/// counter-less 2xx body (backward compatibility with peers that do not
/// emit the structured report). Idempotent replays land in `noop` on the
/// receiver, never `skipped`, so a converged no-op push also stays Ack.
#[tokio::test]
async fn success_with_clean_or_absent_report_stays_ack() {
    for envelope in [
        serde_json::json!({"applied": 1, "skipped": 0, "unsupported_on_postgres": 0}),
        serde_json::json!({"applied": 0, "noop": 1, "skipped": 0}),
        serde_json::json!({"status": "ok"}),
    ] {
        let outcome = classify_against_envelope(envelope.clone()).await;
        assert!(
            matches!(outcome, AckOutcome::Ack),
            "expected Ack for {envelope}, got {outcome:?}"
        );
    }
}

/// #2341 — pure-classifier arms (no HTTP): the exact before/after pin.
/// Before the fix ANY 2xx classified Ack; after, the receiver's own
/// report gates the ack.
#[test]
fn success_report_non_ack_reason_arms() {
    use crate::sync::ack::success_report_non_ack_reason;
    // Non-ack: unsupported wins the reason even when skipped is also set.
    let both = serde_json::json!({"skipped": 2, "unsupported_on_postgres": 3});
    let reason = success_report_non_ack_reason(&both).expect("non-ack");
    assert!(reason.contains("3 item(s) unsupported_on_postgres"));
    // Non-ack: skipped alone.
    let skipped = serde_json::json!({"skipped": 2});
    let reason = success_report_non_ack_reason(&skipped).expect("non-ack");
    assert!(reason.contains("2 item(s) skipped"));
    // Non-ack: mixed `/sync/push` 200 OK carrying failed fleet control directives (#10830).
    let mixed_rw = serde_json::json!({
        "applied": 1,
        "skipped": 0,
        "rewind_intents_failed": 1,
        "fleet_record_stops_failed": 0,
    });
    let reason = success_report_non_ack_reason(&mixed_rw).expect("mixed rewind fail non-ack");
    assert!(reason.contains("rewinds=1"));
    let mixed_stop = serde_json::json!({
        "applied": 1,
        "skipped": 0,
        "rewind_intents_failed": 0,
        "fleet_record_stops_failed": 2,
    });
    let reason = success_report_non_ack_reason(&mixed_stop).expect("mixed stop fail non-ack");
    assert!(reason.contains("stops=2"));
    assert!(
        success_report_non_ack_reason(&serde_json::json!({
            "applied": 1,
            "rewind_intents_failed": 0,
            "fleet_record_stops_failed": 0,
        }))
        .is_none()
    );
    // Ack: clean report, absent counters, non-numeric garbage.
    assert!(success_report_non_ack_reason(&serde_json::json!({"skipped": 0})).is_none());
    assert!(success_report_non_ack_reason(&serde_json::json!({})).is_none());
    assert!(
        success_report_non_ack_reason(&serde_json::json!({"skipped": "weird"})).is_none(),
        "non-numeric counters fall back to the legacy ack posture"
    );
}

/// W12-G #3: `bulk_catchup_push` with no peers returns immediately
/// without spawning. Hits the `if memories.is_empty() || config.peers
/// .is_empty()` shortcut — the existing
/// `bulk_catchup_push_empty_inputs_are_noop` covers `memories.is_empty()`
/// only.
#[tokio::test]
async fn bulk_catchup_push_no_peers_is_noop() {
    let client = crate::test_support::tls_test_client(Duration::from_millis(500));
    let cfg = FederationConfig {
        policy: QuorumPolicy::new(1, 1, Duration::from_millis(500), Duration::from_secs(30))
            .unwrap(),
        peers: Vec::new(),
        client,
        sender_agent_id: "ai:no-peers".to_string(),
        api_key: None,
        signing_key: None,
        dlq_sink: None,
    };
    // Non-empty memories list — the shortcut should still fire because
    // the peer list is empty.
    let mems = vec![sample_memory()];
    let errors = bulk_catchup_push(&cfg, &mems).await;
    assert!(
        errors.is_empty(),
        "no-peers catchup must return empty error vec immediately, got {errors:?}"
    );
}

/// W12-G #4: `bulk_catchup_push` with mixed peer outcomes (one Ack,
/// one Fail). The Ack peer must NOT appear in the error vec; the
/// Fail peer MUST appear with its `peer.id` and an http-500 reason.
/// Validates the per-peer error propagation more precisely than the
/// existing `bulk_catchup_push_reports_peer_failures` — that test
/// uses two failing peers.
#[tokio::test]
async fn bulk_catchup_push_mixed_outcomes_only_failing_peer_in_errors() {
    let (url1, count1) = spawn_mock_peer(MockBehaviour::Ack).await;
    let (url2, count2) = spawn_mock_peer(MockBehaviour::Fail).await;
    let cfg = build_config(vec![url1, url2], 2, 2000);
    let mems = vec![sample_memory()];
    let errors = bulk_catchup_push(&cfg, &mems).await;
    assert_eq!(
        errors.len(),
        1,
        "exactly one failing peer should be in errors, got {errors:?}"
    );
    let (peer_id, reason) = &errors[0];
    // build_config assigns `peer-0:<url>` and `peer-1:<url>`. The
    // failing peer is the second one we registered.
    assert!(
        peer_id.starts_with("peer-1"),
        "failing peer should be peer-1, got {peer_id}"
    );
    assert!(
        reason.contains("http 500"),
        "expected http 500 reason, got {reason}"
    );
    // Both peers were called regardless.
    assert_eq!(count1.load(Ordering::Relaxed), 1);
    assert_eq!(count2.load(Ordering::Relaxed), 1);
}

/// W12-G #5: W=1 quorum is met by the local commit alone — no peer
/// ack needed. Even when every peer fails, the broadcast still
/// returns Ok and `finalise_quorum` returns `Ok(1)`. Exercises the
/// `is_quorum_met` early-exit path with `acks.len() == 0`.
#[tokio::test]
async fn quorum_w1_local_commit_alone_is_sufficient() {
    let (url1, _) = spawn_mock_peer(MockBehaviour::Fail).await;
    let (url2, _) = spawn_mock_peer(MockBehaviour::Fail).await;
    // W=1, N=3 — local commit is enough on its own.
    let cfg = build_config(vec![url1, url2], 1, 1000);
    let tracker = broadcast_store_quorum(&cfg, &sample_memory())
        .await
        .unwrap();
    let count = finalise_quorum(&tracker).expect("W=1 must succeed on local commit alone");
    assert_eq!(count, 1, "W=1 quorum returns local-only count");
}

/// W12-G #10: archive_quorum classifies a hanging peer as
/// non-acking — the existing tests for archive_quorum use Ack and
/// Fail only. With Hang behaviour and a tight 200ms timeout, the
/// `Ok(None) | Err(_) => break` arm fires in the inner timeout
/// match. (Ditto for restore/link/consolidate — covered together
/// via a sweep below to keep this test focused.)
#[tokio::test]
async fn archive_quorum_hanging_peer_times_out_to_break_arm() {
    let (url1, _) = spawn_mock_peer(MockBehaviour::Hang).await;
    let (url2, _) = spawn_mock_peer(MockBehaviour::Hang).await;
    // W=2 with two hanging peers + 200ms timeout. The local commit
    // is the only source of acks; quorum cannot be met.
    let cfg = build_config(vec![url1, url2], 2, 200);
    let start = Instant::now();
    let tracker = broadcast_archive_quorum(
        &cfg,
        "mem-arch-id",
        &crate::outbound_scope::policy::ItemNamespaces::new(),
    )
    .await
    .unwrap();
    let elapsed = start.elapsed();
    // Loop must give up at the deadline, not hang for the full 10s
    // peer sleep.
    assert!(
        elapsed < Duration::from_secs(2),
        "archive_quorum must exit at deadline, took {elapsed:?}"
    );
    let err = finalise_quorum(&tracker).unwrap_err();
    assert!(
        matches!(err, QuorumError::QuorumNotMet { .. }),
        "expected QuorumNotMet, got {err:?}"
    );
}

/// W12-G #11: `QuorumNotMetPayload::from_err` round-trip on a real
/// `Unreachable` outcome from the broadcast loop. Existing direct
/// tests build the QuorumError by hand; this end-to-end path has
/// the broadcast actually classify the failure reason.
#[tokio::test]
async fn quorum_not_met_payload_unreachable_round_trip_from_broadcast() {
    // Two peers both Fail (not Hang) — we want the deadline to
    // elapse with zero peer acks. The broadcast finalises with
    // `Unreachable` because acks.is_empty() AND past deadline.
    let (url1, _) = spawn_mock_peer(MockBehaviour::Fail).await;
    let (url2, _) = spawn_mock_peer(MockBehaviour::Fail).await;
    // Tight timeout so the deadline beats the 250ms backoff retry.
    let cfg = build_config(vec![url1, url2], 2, 100);
    let tracker = broadcast_store_quorum(&cfg, &sample_memory())
        .await
        .unwrap();
    // Wait past the deadline before finalising — this guarantees
    // `now > deadline` in finalise() so the Unreachable branch is
    // selected (rather than InFlight).
    tokio::time::sleep(Duration::from_millis(150)).await;
    let err = finalise_quorum(&tracker).unwrap_err();
    let payload = QuorumNotMetPayload::from_err(&err);
    assert_eq!(payload.error, "quorum_not_met");
    assert_eq!(payload.got, 1, "only local commit");
    assert_eq!(payload.needed, 2);
    assert!(
        payload.reason == "unreachable" || payload.reason == "timeout",
        "expected unreachable/timeout, got {}",
        payload.reason
    );
}

/// W12-G #14: `AckTracker::record_peer_ack` is idempotent — recording
/// the same peer id twice does not double-count. Exercised
/// indirectly by the broadcast layer (the tracker is a HashSet under
/// the hood) but never asserted directly.
#[test]
fn ack_tracker_record_peer_ack_is_idempotent() {
    let policy =
        QuorumPolicy::new(3, 2, Duration::from_secs(1), Duration::from_secs(30)).expect("policy");
    let mut t = AckTracker::new(policy, Instant::now());
    t.record_local();
    t.record_peer_ack("peer-a");
    t.record_peer_ack("peer-a"); // dup — must dedupe
    // 2 acks (local + 1 distinct peer) = 2 = W → quorum met.
    assert!(t.is_quorum_met(Instant::now()));
    // Adding a third distinct peer does not regress quorum.
    t.record_peer_ack("peer-b");
    assert!(t.is_quorum_met(Instant::now()));
}

/// W12-G #16: id-drift on `broadcast_delete_quorum` exercises the
/// `IdDrift => record_id_drift` arm at line ~591 (the existing
/// `id_drift_peer_does_not_count_as_ack` only hits the store path).
#[tokio::test]
async fn delete_quorum_id_drift_peer_records_drift_not_ack() {
    let url1 = spawn_id_drift_peer().await;
    let url2 = spawn_id_drift_peer().await;
    let cfg = build_config(vec![url1, url2], 2, 1000);
    let tracker = broadcast_delete_quorum(
        &cfg,
        "mem-del-x",
        &crate::outbound_scope::policy::ItemNamespaces::new(),
    )
    .await
    .unwrap();
    // local + 0 peer acks = 1 < W=2 → not met.
    let err = finalise_quorum(&tracker).unwrap_err();
    assert!(
        matches!(err, QuorumError::QuorumNotMet { got: 1, .. }),
        "expected QuorumNotMet got=1, got {err:?}"
    );
    // Both peers reported drift.
    assert_eq!(
        tracker.id_drift_count(),
        2,
        "both peers should be recorded as drift"
    );
}

/// W12-G #17: id-drift on `broadcast_archive_quorum` exercises the
/// IdDrift arm at line ~679.
#[tokio::test]
async fn archive_quorum_id_drift_peer_records_drift_not_ack() {
    let url1 = spawn_id_drift_peer().await;
    let cfg = build_config(vec![url1], 2, 1000);
    let tracker = broadcast_archive_quorum(
        &cfg,
        "mem-arch-x",
        &crate::outbound_scope::policy::ItemNamespaces::new(),
    )
    .await
    .unwrap();
    let err = finalise_quorum(&tracker).unwrap_err();
    assert!(matches!(err, QuorumError::QuorumNotMet { .. }));
    assert_eq!(tracker.id_drift_count(), 1);
}

/// W12-G #18: id-drift on `broadcast_restore_quorum` exercises the
/// IdDrift arm at line ~768.
#[tokio::test]
async fn restore_quorum_id_drift_peer_records_drift_not_ack() {
    let url1 = spawn_id_drift_peer().await;
    let cfg = build_config(vec![url1], 2, 1000);
    let tracker = broadcast_restore_quorum(
        &cfg,
        "mem-res-x",
        &crate::outbound_scope::policy::ItemNamespaces::new(),
    )
    .await
    .unwrap();
    let err = finalise_quorum(&tracker).unwrap_err();
    assert!(matches!(err, QuorumError::QuorumNotMet { .. }));
    assert_eq!(tracker.id_drift_count(), 1);
}

/// W12-G #19: id-drift on `broadcast_link_quorum` exercises the
/// IdDrift arm at line ~851.
#[tokio::test]
async fn link_quorum_id_drift_peer_records_drift_not_ack() {
    let url1 = spawn_id_drift_peer().await;
    let cfg = build_config(vec![url1], 2, 1000);
    let tracker = broadcast_link_quorum(
        &cfg,
        &sample_link(),
        &crate::outbound_scope::policy::ItemNamespaces::new(),
    )
    .await
    .unwrap();
    let err = finalise_quorum(&tracker).unwrap_err();
    assert!(matches!(err, QuorumError::QuorumNotMet { .. }));
    assert_eq!(tracker.id_drift_count(), 1);
}

/// W12-G #20: id-drift on `broadcast_consolidate_quorum` exercises
/// the IdDrift arm at line ~935.
#[tokio::test]
async fn consolidate_quorum_id_drift_peer_records_drift_not_ack() {
    let url1 = spawn_id_drift_peer().await;
    let cfg = build_config(vec![url1], 2, 1000);
    let new_mem = sample_memory();
    let tracker = broadcast_consolidate_quorum(&cfg, &new_mem, &[], &[], &[])
        .await
        .unwrap();
    let err = finalise_quorum(&tracker).unwrap_err();
    assert!(matches!(err, QuorumError::QuorumNotMet { .. }));
    assert_eq!(tracker.id_drift_count(), 1);
}

/// W12-G #21: id-drift on `broadcast_pending_quorum` exercises the
/// IdDrift arm at line ~1024.
#[tokio::test]
async fn pending_quorum_id_drift_peer_records_drift_not_ack() {
    let url1 = spawn_id_drift_peer().await;
    let cfg = build_config(vec![url1], 2, 1000);
    let tracker = broadcast_pending_quorum(&cfg, &sample_pending())
        .await
        .unwrap();
    let err = finalise_quorum(&tracker).unwrap_err();
    assert!(matches!(err, QuorumError::QuorumNotMet { .. }));
    assert_eq!(tracker.id_drift_count(), 1);
}

/// W12-G #22: id-drift on `broadcast_pending_decision_quorum`
/// exercises the IdDrift arm at line ~1112.
#[tokio::test]
async fn pending_decision_quorum_id_drift_peer_records_drift_not_ack() {
    let url1 = spawn_id_drift_peer().await;
    let cfg = build_config(vec![url1], 2, 1000);
    let tracker = broadcast_pending_decision_quorum(
        &cfg,
        &sample_decision(),
        &crate::outbound_scope::policy::ItemNamespaces::new(),
    )
    .await
    .unwrap();
    let err = finalise_quorum(&tracker).unwrap_err();
    assert!(matches!(err, QuorumError::QuorumNotMet { .. }));
    assert_eq!(tracker.id_drift_count(), 1);
}

/// W12-G #23: id-drift on `broadcast_namespace_meta_quorum`
/// exercises the IdDrift arm at line ~1201.
#[tokio::test]
async fn namespace_meta_quorum_id_drift_peer_records_drift_not_ack() {
    let url1 = spawn_id_drift_peer().await;
    let cfg = build_config(vec![url1], 2, 1000);
    let tracker = broadcast_namespace_meta_quorum(&cfg, &sample_namespace_meta())
        .await
        .unwrap();
    let err = finalise_quorum(&tracker).unwrap_err();
    assert!(matches!(err, QuorumError::QuorumNotMet { .. }));
    assert_eq!(tracker.id_drift_count(), 1);
}

/// W12-G #24: id-drift on `broadcast_namespace_meta_clear_quorum`
/// exercises the IdDrift arm at line ~1294.
#[tokio::test]
async fn namespace_meta_clear_quorum_id_drift_peer_records_drift_not_ack() {
    let url1 = spawn_id_drift_peer().await;
    let cfg = build_config(vec![url1], 2, 1000);
    let namespaces = vec!["app/team".to_string()];
    let tracker = broadcast_namespace_meta_clear_quorum(&cfg, &namespaces)
        .await
        .unwrap();
    let err = finalise_quorum(&tracker).unwrap_err();
    assert!(matches!(err, QuorumError::QuorumNotMet { .. }));
    assert_eq!(tracker.id_drift_count(), 1);
}

/// W12-G #25: post-quorum detach for `broadcast_delete_quorum`
/// fanout exercises the post-quorum spawn block at lines 608-616
/// (the `if !joins.is_empty()` arm). With W=2 N=3 and one peer
/// hanging, quorum is met by the two ack peers and the detached
/// task drains the still-running join.
#[tokio::test]
async fn delete_quorum_post_quorum_detach_drains_remaining_peer() {
    let (url1, count1) = spawn_mock_peer(MockBehaviour::Ack).await;
    let (url2, count2) = spawn_mock_peer(MockBehaviour::Ack).await;
    let (url3, count3) = spawn_mock_peer(MockBehaviour::Fail).await;
    let cfg = build_config(vec![url1, url2, url3], 2, 2000);
    let _tracker = broadcast_delete_quorum(
        &cfg,
        "mem-detach",
        &crate::outbound_scope::policy::ItemNamespaces::new(),
    )
    .await
    .unwrap();
    // Wait long enough for the detached failing peer to finish its
    // first attempt + 250ms backoff + retry.
    for _ in 0..100 {
        if count1.load(Ordering::Relaxed) >= 1
            && count2.load(Ordering::Relaxed) >= 1
            && count3.load(Ordering::Relaxed) >= 1
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    // Failing peer must have been called by the detach (it
    // wouldn't have been if the detach was aborted on quorum-met).
    assert!(
        count3.load(Ordering::Relaxed) >= 1,
        "failing peer must be reached by the detached fanout"
    );
}

/// W12-G #15: `AckTracker::finalise` returns `InFlight` when called
/// pre-deadline with insufficient acks. Distinct from Timeout
/// (post-deadline w/ partial) and Unreachable (post-deadline w/ none).
/// Validates the third reason variant directly.
#[test]
fn ack_tracker_finalise_pre_deadline_returns_in_flight() {
    // Long timeout so we are pre-deadline at finalise().
    let policy =
        QuorumPolicy::new(3, 2, Duration::from_secs(60), Duration::from_secs(30)).expect("policy");
    let now = Instant::now();
    let mut t = AckTracker::new(policy, now);
    t.record_local();
    // No peer acks yet — finalise pre-deadline should be InFlight.
    let err = t.finalise(now).unwrap_err();
    match err {
        QuorumError::QuorumNotMet {
            got,
            needed,
            reason,
        } => {
            assert_eq!(got, 1);
            assert_eq!(needed, 2);
            assert_eq!(
                reason,
                QuorumFailureReason::InFlight,
                "pre-deadline insufficient-ack must classify as InFlight"
            );
        }
        other => panic!("expected QuorumNotMet, got {other:?}"),
    }
}

// ---------------------------------------------------------------------
// L0.7-4 Tier C — broadcast_*_quorum IdDrift + transient-retry coverage
// ---------------------------------------------------------------------
//
// The existing tests cover broadcast_store_quorum's IdDrift/retry
// paths but not the equivalents in archive/delete/restore/link/
// consolidate/pending/decision/namespace-meta. Each broadcast
// function duplicates the post-quorum detach logic so the
// IdDrift / join-error / partial-quorum WARN branches are unique
// per function — closing the gap requires hitting each one.

#[tokio::test]
async fn delete_quorum_transient_peer_failure_retried_once() {
    let (url1, count1) = spawn_mock_peer(MockBehaviour::Ack).await;
    let (url2, count2) = spawn_mock_peer(MockBehaviour::FailThenAck { fail_until: 1 }).await;
    let cfg = build_config(vec![url1, url2], 2, 2000);
    let _tracker = broadcast_delete_quorum(
        &cfg,
        "mem-del-retry",
        &crate::outbound_scope::policy::ItemNamespaces::new(),
    )
    .await
    .unwrap();
    for _ in 0..200 {
        if count1.load(Ordering::Relaxed) >= 1 && count2.load(Ordering::Relaxed) >= 2 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(
        count2.load(Ordering::Relaxed),
        2,
        "transient failure must retry"
    );
}

#[tokio::test]
async fn archive_quorum_transient_peer_failure_retried_once() {
    let (url1, count1) = spawn_mock_peer(MockBehaviour::Ack).await;
    let (url2, count2) = spawn_mock_peer(MockBehaviour::FailThenAck { fail_until: 1 }).await;
    let cfg = build_config(vec![url1, url2], 2, 2000);
    let _tracker = broadcast_archive_quorum(
        &cfg,
        "mem-arc-retry",
        &crate::outbound_scope::policy::ItemNamespaces::new(),
    )
    .await
    .unwrap();
    for _ in 0..200 {
        if count1.load(Ordering::Relaxed) >= 1 && count2.load(Ordering::Relaxed) >= 2 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(count2.load(Ordering::Relaxed), 2);
}

#[tokio::test]
async fn restore_quorum_transient_peer_failure_retried_once() {
    let (url1, count1) = spawn_mock_peer(MockBehaviour::Ack).await;
    let (url2, count2) = spawn_mock_peer(MockBehaviour::FailThenAck { fail_until: 1 }).await;
    let cfg = build_config(vec![url1, url2], 2, 2000);
    let _tracker = broadcast_restore_quorum(
        &cfg,
        "mem-res-retry",
        &crate::outbound_scope::policy::ItemNamespaces::new(),
    )
    .await
    .unwrap();
    for _ in 0..200 {
        if count1.load(Ordering::Relaxed) >= 1 && count2.load(Ordering::Relaxed) >= 2 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(count2.load(Ordering::Relaxed), 2);
}

#[tokio::test]
async fn link_quorum_transient_peer_failure_retried_once() {
    let (url1, count1) = spawn_mock_peer(MockBehaviour::Ack).await;
    let (url2, count2) = spawn_mock_peer(MockBehaviour::FailThenAck { fail_until: 1 }).await;
    let cfg = build_config(vec![url1, url2], 2, 2000);
    let _tracker = broadcast_link_quorum(
        &cfg,
        &sample_link(),
        &crate::outbound_scope::policy::ItemNamespaces::new(),
    )
    .await
    .unwrap();
    for _ in 0..200 {
        if count1.load(Ordering::Relaxed) >= 1 && count2.load(Ordering::Relaxed) >= 2 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(count2.load(Ordering::Relaxed), 2);
}

#[tokio::test]
async fn consolidate_quorum_transient_peer_failure_retried_once() {
    let (url1, count1) = spawn_mock_peer(MockBehaviour::Ack).await;
    let (url2, count2) = spawn_mock_peer(MockBehaviour::FailThenAck { fail_until: 1 }).await;
    let cfg = build_config(vec![url1, url2], 2, 2000);
    let mem = sample_memory();
    let sources = vec!["src-1".to_string(), "src-2".to_string()];
    let _tracker = broadcast_consolidate_quorum(&cfg, &mem, &sources, &[], &[])
        .await
        .unwrap();
    for _ in 0..200 {
        if count1.load(Ordering::Relaxed) >= 1 && count2.load(Ordering::Relaxed) >= 2 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(count2.load(Ordering::Relaxed), 2);
}

#[tokio::test]
async fn pending_quorum_transient_peer_failure_retried_once() {
    let (url1, count1) = spawn_mock_peer(MockBehaviour::Ack).await;
    let (url2, count2) = spawn_mock_peer(MockBehaviour::FailThenAck { fail_until: 1 }).await;
    let cfg = build_config(vec![url1, url2], 2, 2000);
    let _tracker = broadcast_pending_quorum(&cfg, &sample_pending())
        .await
        .unwrap();
    for _ in 0..200 {
        if count1.load(Ordering::Relaxed) >= 1 && count2.load(Ordering::Relaxed) >= 2 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(count2.load(Ordering::Relaxed), 2);
}

#[tokio::test]
async fn pending_decision_quorum_transient_peer_failure_retried_once() {
    let (url1, count1) = spawn_mock_peer(MockBehaviour::Ack).await;
    let (url2, count2) = spawn_mock_peer(MockBehaviour::FailThenAck { fail_until: 1 }).await;
    let cfg = build_config(vec![url1, url2], 2, 2000);
    let _tracker = broadcast_pending_decision_quorum(
        &cfg,
        &sample_decision(),
        &crate::outbound_scope::policy::ItemNamespaces::new(),
    )
    .await
    .unwrap();
    for _ in 0..200 {
        if count1.load(Ordering::Relaxed) >= 1 && count2.load(Ordering::Relaxed) >= 2 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(count2.load(Ordering::Relaxed), 2);
}

#[tokio::test]
async fn namespace_meta_quorum_transient_peer_failure_retried_once() {
    let (url1, count1) = spawn_mock_peer(MockBehaviour::Ack).await;
    let (url2, count2) = spawn_mock_peer(MockBehaviour::FailThenAck { fail_until: 1 }).await;
    let cfg = build_config(vec![url1, url2], 2, 2000);
    let _tracker = broadcast_namespace_meta_quorum(&cfg, &sample_namespace_meta())
        .await
        .unwrap();
    for _ in 0..200 {
        if count1.load(Ordering::Relaxed) >= 1 && count2.load(Ordering::Relaxed) >= 2 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(count2.load(Ordering::Relaxed), 2);
}

#[tokio::test]
async fn namespace_meta_clear_quorum_transient_peer_failure_retried_once() {
    let (url1, count1) = spawn_mock_peer(MockBehaviour::Ack).await;
    let (url2, count2) = spawn_mock_peer(MockBehaviour::FailThenAck { fail_until: 1 }).await;
    let cfg = build_config(vec![url1, url2], 2, 2000);
    let namespaces = vec!["ns/x".to_string()];
    let _tracker = broadcast_namespace_meta_clear_quorum(&cfg, &namespaces)
        .await
        .unwrap();
    for _ in 0..200 {
        if count1.load(Ordering::Relaxed) >= 1 && count2.load(Ordering::Relaxed) >= 2 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(count2.load(Ordering::Relaxed), 2);
}

// ---- IdDrift variants for non-store broadcast functions ----

#[tokio::test]
async fn delete_quorum_id_drift_does_not_count_as_ack() {
    let url1 = spawn_id_drift_peer().await;
    let url2 = spawn_id_drift_peer().await;
    let cfg = build_config(vec![url1, url2], 2, 1000);
    let tracker = broadcast_delete_quorum(
        &cfg,
        "mem-del-drift",
        &crate::outbound_scope::policy::ItemNamespaces::new(),
    )
    .await
    .unwrap();
    let err = finalise_quorum(&tracker).unwrap_err();
    match err {
        QuorumError::QuorumNotMet { got, .. } => assert_eq!(got, 1),
        other => panic!("expected QuorumNotMet, got {other:?}"),
    }
}

#[tokio::test]
async fn archive_quorum_id_drift_does_not_count_as_ack() {
    let url1 = spawn_id_drift_peer().await;
    let url2 = spawn_id_drift_peer().await;
    let cfg = build_config(vec![url1, url2], 2, 1000);
    let tracker = broadcast_archive_quorum(
        &cfg,
        "mem-arc-drift",
        &crate::outbound_scope::policy::ItemNamespaces::new(),
    )
    .await
    .unwrap();
    let err = finalise_quorum(&tracker).unwrap_err();
    assert!(matches!(err, QuorumError::QuorumNotMet { .. }));
}

#[tokio::test]
async fn link_quorum_id_drift_does_not_count_as_ack() {
    let url1 = spawn_id_drift_peer().await;
    let url2 = spawn_id_drift_peer().await;
    let cfg = build_config(vec![url1, url2], 2, 1000);
    let tracker = broadcast_link_quorum(
        &cfg,
        &sample_link(),
        &crate::outbound_scope::policy::ItemNamespaces::new(),
    )
    .await
    .unwrap();
    let err = finalise_quorum(&tracker).unwrap_err();
    assert!(matches!(err, QuorumError::QuorumNotMet { .. }));
}
