// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Quorum broadcast happy-path, partition, timeout, and per-lane unit tests.

#![cfg(test)]

use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use super::{
    MockBehaviour, build_config, sample_action_transition, sample_decision, sample_link,
    sample_memory, sample_namespace_meta, sample_pending, sample_signal, spawn_id_drift_peer,
    spawn_mock_peer,
};
use crate::config_fed::FederationConfig;
use crate::quorum::{QuorumNotMetPayload, finalise_quorum};
use crate::replication::{QuorumError, QuorumFailureReason};
use crate::sync::{
    broadcast_action_transition_quorum, broadcast_archive_quorum, broadcast_consolidate_quorum,
    broadcast_delete_quorum, broadcast_link_quorum, broadcast_namespace_meta_clear_quorum,
    broadcast_namespace_meta_quorum, broadcast_pending_decision_quorum, broadcast_pending_quorum,
    broadcast_restore_quorum, broadcast_signal_create_quorum, broadcast_store_quorum,
    bulk_catchup_push,
};

#[tokio::test]
async fn happy_path_two_peers_quorum_met() {
    let (url1, count1) = spawn_mock_peer(MockBehaviour::Ack).await;
    let (url2, count2) = spawn_mock_peer(MockBehaviour::Ack).await;
    let cfg = build_config(vec![url1, url2], 2, 2000);
    let tracker = broadcast_store_quorum(&cfg, &sample_memory())
        .await
        .unwrap();
    let result = finalise_quorum(&tracker);
    assert!(result.is_ok(), "expected quorum met");
    // At least one peer called before quorum returned. With v0.6.0's
    // post-quorum detach, additional fan-outs complete in the
    // background and may or may not have landed by the time this
    // assertion runs — the synchronous contract is only "≥ 1 peer
    // acked before return".
    let calls = count1.load(Ordering::Relaxed) + count2.load(Ordering::Relaxed);
    assert!(calls >= 1);
}

/// #931 (v0.7.0 Track D, 2026-05-20) — `broadcast_store_quorum`
/// MUST emit an info-level entry-line log on every call so the
/// silent-bypass case (function never invoked) is immediately
/// distinguishable from "function called but every peer failed".
/// Pre-#931 there was no entry log; the only federation tracing
/// was per-peer warn lines on a per-peer failure, so the Track D
/// Docker probe couldn't tell whether `app.federation` was
/// `None` (handler bypassed the call) or every peer 401'd.
///
/// This test pins the wire wording `federation::broadcast: store`
/// and the structured fields. Any refactor that drops the log or
/// changes the phrase MUST update the Track D docker probe in
/// lockstep.
#[tokio::test]
async fn broadcast_emits_entry_line_log_for_track_d_grep() {
    use tracing_subscriber::Registry;
    use tracing_subscriber::layer::SubscriberExt;

    #[derive(Clone, Default)]
    struct CaptureLayer(Arc<std::sync::Mutex<Vec<String>>>);
    impl<S: tracing::Subscriber> tracing_subscriber::Layer<S> for CaptureLayer {
        fn on_event(
            &self,
            event: &tracing::Event<'_>,
            _ctx: tracing_subscriber::layer::Context<'_, S>,
        ) {
            struct Visit<'a>(&'a mut Vec<String>);
            impl tracing::field::Visit for Visit<'_> {
                fn record_debug(
                    &mut self,
                    field: &tracing::field::Field,
                    value: &dyn std::fmt::Debug,
                ) {
                    if field.name() == "message" {
                        self.0.push(format!("{value:?}"));
                    }
                }
                fn record_str(&mut self, field: &tracing::field::Field, value: &str) {
                    if field.name() == "message" {
                        self.0.push(value.to_string());
                    }
                }
            }
            let mut local: Vec<String> = Vec::new();
            event.record(&mut Visit(&mut local));
            if let Ok(mut buf) = self.0.lock() {
                buf.extend(local);
            }
        }
    }

    let (url1, _) = spawn_mock_peer(MockBehaviour::Ack).await;
    let cfg = build_config(vec![url1], 1, 1000);

    let layer = CaptureLayer::default();
    let messages = layer.0.clone();
    let dispatch = tracing::Dispatch::new(Registry::default().with(layer));

    // Bind the subscriber for the duration of the broadcast call.
    // `set_default` is per-thread; the broadcast lives inside the
    // current task, but spawned peer-fanout tasks may run on
    // other tokio workers — we only need the entry-line log
    // which fires on the calling thread before any spawn.
    {
        let _guard = tracing::dispatcher::set_default(&dispatch);
        let _ = broadcast_store_quorum(&cfg, &sample_memory())
            .await
            .expect("broadcast must succeed");
    }

    let captured = messages.lock().unwrap().clone();
    let joined = captured.join("\n");
    assert!(
        joined.contains("federation::broadcast: store"),
        "expected entry-line log `federation::broadcast: store ... -> 1 peer(s)`; got:\n{joined}"
    );
}

#[tokio::test]
async fn post_quorum_fanout_reaches_all_peers() {
    // Contract: once quorum is met, the background detach must still
    // deliver the write to every peer. Ship-gate run 14 uncovered the
    // prior abort-on-quorum regression that left one peer permanently
    // missing ~50% of burst writes under W=2/N=3.
    let (url1, count1) = spawn_mock_peer(MockBehaviour::Ack).await;
    let (url2, count2) = spawn_mock_peer(MockBehaviour::Ack).await;
    let cfg = build_config(vec![url1, url2], 2, 2000);
    let _tracker = broadcast_store_quorum(&cfg, &sample_memory())
        .await
        .unwrap();
    // Give the detached fanout a slow path to complete. Mock handlers
    // are in-process, so 200ms is comfortable without being flaky.
    for _ in 0..20 {
        if count1.load(Ordering::Relaxed) == 1 && count2.load(Ordering::Relaxed) == 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(
        count1.load(Ordering::Relaxed),
        1,
        "peer-1 must receive the write post-quorum"
    );
    assert_eq!(
        count2.load(Ordering::Relaxed),
        1,
        "peer-2 must receive the write post-quorum"
    );
}

#[tokio::test]
async fn transient_peer_failure_is_retried_once() {
    // S40 regression guard: a transient 5xx from a peer on the
    // first POST must be retried exactly once. Previously the post
    // was fire-and-forget — one peer that 5xx'd a single bulk row
    // left that row permanently missing on that peer (v3r26
    // hermes-tls scenario-40: node-2 saw 499/500).
    let (url1, count1) = spawn_mock_peer(MockBehaviour::Ack).await;
    let (url2, count2) = spawn_mock_peer(MockBehaviour::FailThenAck { fail_until: 1 }).await;
    let cfg = build_config(vec![url1, url2], 2, 2000);
    let _tracker = broadcast_store_quorum(&cfg, &sample_memory())
        .await
        .unwrap();
    // Retry backoff is 250ms + retry round-trip; poll up to 2s.
    for _ in 0..200 {
        if count1.load(Ordering::Relaxed) >= 1 && count2.load(Ordering::Relaxed) >= 2 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(
        count1.load(Ordering::Relaxed),
        1,
        "peer-1 acked first time, no retry"
    );
    assert_eq!(
        count2.load(Ordering::Relaxed),
        2,
        "peer-2 must see exactly two attempts (first fail, retry ack)"
    );
}

#[tokio::test]
async fn persistent_peer_failure_stops_after_one_retry() {
    // Retry policy is exactly one retry — a peer that stays down
    // must NOT be called more than twice per row (no infinite
    // backoff, no thundering herd on a wedged peer).
    let (url1, _) = spawn_mock_peer(MockBehaviour::Ack).await;
    let (url2, count2) = spawn_mock_peer(MockBehaviour::Fail).await;
    let cfg = build_config(vec![url1, url2], 2, 2000);
    let _tracker = broadcast_store_quorum(&cfg, &sample_memory())
        .await
        .unwrap();
    // Wait long enough that any further retries would have fired.
    tokio::time::sleep(Duration::from_millis(800)).await;
    assert_eq!(
        count2.load(Ordering::Relaxed),
        2,
        "persistently-failing peer must be called exactly twice (1 + 1 retry)"
    );
}

#[tokio::test]
async fn bulk_catchup_push_hits_every_peer_once() {
    // S40 catchup: verify the terminal batch POST reaches every
    // peer exactly once, with the full row set in a single request.
    let (url1, count1) = spawn_mock_peer(MockBehaviour::Ack).await;
    let (url2, count2) = spawn_mock_peer(MockBehaviour::Ack).await;
    let cfg = build_config(vec![url1, url2], 2, 2000);
    let mems = vec![sample_memory(), sample_memory(), sample_memory()];
    let errors = bulk_catchup_push(&cfg, &mems).await;
    assert!(
        errors.is_empty(),
        "catchup must succeed on healthy peers, got {errors:?}"
    );
    assert_eq!(
        count1.load(Ordering::Relaxed),
        1,
        "peer-1 must receive exactly one catchup batch"
    );
    assert_eq!(
        count2.load(Ordering::Relaxed),
        1,
        "peer-2 must receive exactly one catchup batch"
    );
}

#[tokio::test]
async fn bulk_catchup_push_reports_peer_failures() {
    // Catchup errors must be surfaced to the caller for logging —
    // quorum was already met upstream, so the HTTP contract holds,
    // but the leader should record which peers fell behind.
    let (url1, _) = spawn_mock_peer(MockBehaviour::Ack).await;
    let (url2, _) = spawn_mock_peer(MockBehaviour::Fail).await;
    let cfg = build_config(vec![url1, url2], 2, 2000);
    let mems = vec![sample_memory()];
    let errors = bulk_catchup_push(&cfg, &mems).await;
    assert_eq!(errors.len(), 1, "exactly one peer failed the catchup");
    assert!(
        errors[0].1.contains("500") || errors[0].1.contains("http"),
        "error must name the HTTP failure, got {:?}",
        errors[0]
    );
}

#[tokio::test]
async fn bulk_catchup_push_empty_inputs_are_noop() {
    // No rows + no peers → no work, no panics, no POSTs.
    let cfg = build_config(vec![], 1, 500);
    assert!(bulk_catchup_push(&cfg, &[]).await.is_empty());

    let (url1, count1) = spawn_mock_peer(MockBehaviour::Ack).await;
    let cfg = build_config(vec![url1], 1, 500);
    assert!(bulk_catchup_push(&cfg, &[]).await.is_empty());
    assert_eq!(
        count1.load(Ordering::Relaxed),
        0,
        "no catchup POST must fire when the row set is empty"
    );
}

#[tokio::test]
async fn partition_minority_fails_quorum() {
    // N = 3, W = 3. Two peers fail → cannot meet quorum.
    let (url1, _) = spawn_mock_peer(MockBehaviour::Fail).await;
    let (url2, _) = spawn_mock_peer(MockBehaviour::Fail).await;
    let cfg = build_config(vec![url1, url2], 3, 500);
    let tracker = broadcast_store_quorum(&cfg, &sample_memory())
        .await
        .unwrap();
    let err = finalise_quorum(&tracker).unwrap_err();
    match err {
        QuorumError::QuorumNotMet { got, needed, .. } => {
            assert_eq!(got, 1, "local commit only");
            assert_eq!(needed, 3);
        }
        other => panic!("expected QuorumNotMet, got {other:?}"),
    }
}

#[tokio::test]
async fn timeout_on_hanging_peer_classified_timeout() {
    // N = 2, W = 2. One hanging peer → timeout before ack.
    let (url1, _) = spawn_mock_peer(MockBehaviour::Hang).await;
    let cfg = build_config(vec![url1], 2, 200);
    let tracker = broadcast_store_quorum(&cfg, &sample_memory())
        .await
        .unwrap();
    // Ensure the deadline passed.
    tokio::time::sleep(Duration::from_millis(50)).await;
    let err = finalise_quorum(&tracker).unwrap_err();
    match err {
        QuorumError::QuorumNotMet { reason, .. } => {
            assert!(
                matches!(
                    reason,
                    QuorumFailureReason::Timeout | QuorumFailureReason::Unreachable
                ),
                "unexpected reason {reason:?}"
            );
        }
        other => panic!("expected QuorumNotMet, got {other:?}"),
    }
}

#[tokio::test]
async fn majority_quorum_tolerates_one_peer_down() {
    // N = 3, W = 2 (majority). One fails, one acks → quorum met.
    let (url_up, _) = spawn_mock_peer(MockBehaviour::Ack).await;
    let (url_down, _) = spawn_mock_peer(MockBehaviour::Fail).await;
    let cfg = build_config(vec![url_up, url_down], 2, 2000);
    let tracker = broadcast_store_quorum(&cfg, &sample_memory())
        .await
        .unwrap();
    let result = finalise_quorum(&tracker);
    assert!(result.is_ok(), "majority should tolerate 1 peer down");
}

#[test]
fn config_build_disabled_when_w_zero() {
    let cfg = FederationConfig::build(
        0,
        &["https://example.com".to_string()],
        Duration::from_millis(500),
        None,
        None,
        None,
        "ai:test".to_string(),
        None,
    )
    .unwrap();
    assert!(cfg.is_none());
}

#[test]
fn config_build_disabled_when_peers_empty() {
    let cfg = FederationConfig::build(
        2,
        &[],
        Duration::from_millis(500),
        None,
        None,
        None,
        "ai:test".to_string(),
        None,
    )
    .unwrap();
    assert!(cfg.is_none());
}

#[test]
fn quorum_not_met_payload_from_err() {
    let err = QuorumError::QuorumNotMet {
        got: 1,
        needed: 3,
        reason: QuorumFailureReason::Timeout,
    };
    let payload = QuorumNotMetPayload::from_err(&err);
    assert_eq!(payload.error, "quorum_not_met");
    assert_eq!(payload.got, 1);
    assert_eq!(payload.needed, 3);
    assert_eq!(payload.reason, "timeout");
}

// --- broadcast_archive_quorum tests (S29) ---

#[tokio::test]
async fn archive_quorum_two_peers_ack_meets_quorum() {
    let (url1, count1) = spawn_mock_peer(MockBehaviour::Ack).await;
    let (url2, count2) = spawn_mock_peer(MockBehaviour::Ack).await;
    let cfg = build_config(vec![url1, url2], 2, 2000);
    let tracker = broadcast_archive_quorum(
        &cfg,
        "mem-s29",
        &crate::outbound_scope::policy::ItemNamespaces::new(),
    )
    .await
    .unwrap();
    let result = finalise_quorum(&tracker);
    assert!(result.is_ok(), "expected quorum met");
    // Let detached fanout complete so both peers are observed.
    for _ in 0..20 {
        if count1.load(Ordering::Relaxed) == 1 && count2.load(Ordering::Relaxed) == 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(count1.load(Ordering::Relaxed), 1);
    assert_eq!(count2.load(Ordering::Relaxed), 1);
}

#[tokio::test]
async fn archive_quorum_partition_minority_fails() {
    // N = 3, W = 3. Two peers fail → archive quorum cannot be met.
    let (url1, _) = spawn_mock_peer(MockBehaviour::Fail).await;
    let (url2, _) = spawn_mock_peer(MockBehaviour::Fail).await;
    let cfg = build_config(vec![url1, url2], 3, 500);
    let tracker = broadcast_archive_quorum(
        &cfg,
        "mem-s29",
        &crate::outbound_scope::policy::ItemNamespaces::new(),
    )
    .await
    .unwrap();
    let err = finalise_quorum(&tracker).unwrap_err();
    match err {
        QuorumError::QuorumNotMet { got, needed, .. } => {
            assert_eq!(got, 1);
            assert_eq!(needed, 3);
        }
        other => panic!("expected QuorumNotMet, got {other:?}"),
    }
}

// --- broadcast_delete_quorum tests (Wave 3) ---
//
// The delete fanout mirrors the store fanout but rides a `deletions: [id]`
// payload instead of memory bodies. These two cases hit the entire
// function body — happy ack loop, deadline check, post-quorum detach,
// tracker unwrap.

#[tokio::test]
async fn delete_quorum_two_peers_ack_meets_quorum() {
    let (url1, count1) = spawn_mock_peer(MockBehaviour::Ack).await;
    let (url2, count2) = spawn_mock_peer(MockBehaviour::Ack).await;
    let cfg = build_config(vec![url1, url2], 2, 2000);
    let tracker = broadcast_delete_quorum(
        &cfg,
        "mem-del",
        &crate::outbound_scope::policy::ItemNamespaces::new(),
    )
    .await
    .unwrap();
    assert!(finalise_quorum(&tracker).is_ok());
    for _ in 0..20 {
        if count1.load(Ordering::Relaxed) == 1 && count2.load(Ordering::Relaxed) == 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(count1.load(Ordering::Relaxed), 1);
    assert_eq!(count2.load(Ordering::Relaxed), 1);
}

#[tokio::test]
async fn delete_quorum_partition_minority_fails() {
    let (url1, _) = spawn_mock_peer(MockBehaviour::Fail).await;
    let (url2, _) = spawn_mock_peer(MockBehaviour::Fail).await;
    let cfg = build_config(vec![url1, url2], 3, 500);
    let tracker = broadcast_delete_quorum(
        &cfg,
        "mem-del",
        &crate::outbound_scope::policy::ItemNamespaces::new(),
    )
    .await
    .unwrap();
    let err = finalise_quorum(&tracker).unwrap_err();
    match err {
        QuorumError::QuorumNotMet { got, needed, .. } => {
            assert_eq!(got, 1);
            assert_eq!(needed, 3);
        }
        other => panic!("expected QuorumNotMet, got {other:?}"),
    }
}

// --- broadcast_restore_quorum tests (Wave 3) ---

#[tokio::test]
async fn restore_quorum_two_peers_ack_meets_quorum() {
    let (url1, count1) = spawn_mock_peer(MockBehaviour::Ack).await;
    let (url2, count2) = spawn_mock_peer(MockBehaviour::Ack).await;
    let cfg = build_config(vec![url1, url2], 2, 2000);
    let tracker = broadcast_restore_quorum(
        &cfg,
        "mem-restore",
        &crate::outbound_scope::policy::ItemNamespaces::new(),
    )
    .await
    .unwrap();
    assert!(finalise_quorum(&tracker).is_ok());
    for _ in 0..20 {
        if count1.load(Ordering::Relaxed) == 1 && count2.load(Ordering::Relaxed) == 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(count1.load(Ordering::Relaxed), 1);
    assert_eq!(count2.load(Ordering::Relaxed), 1);
}

#[tokio::test]
async fn restore_quorum_partition_minority_fails() {
    let (url1, _) = spawn_mock_peer(MockBehaviour::Fail).await;
    let (url2, _) = spawn_mock_peer(MockBehaviour::Fail).await;
    let cfg = build_config(vec![url1, url2], 3, 500);
    let tracker = broadcast_restore_quorum(
        &cfg,
        "mem-restore",
        &crate::outbound_scope::policy::ItemNamespaces::new(),
    )
    .await
    .unwrap();
    let err = finalise_quorum(&tracker).unwrap_err();
    assert!(matches!(err, QuorumError::QuorumNotMet { .. }));
}

#[tokio::test]
async fn link_quorum_two_peers_ack_meets_quorum() {
    let (url1, count1) = spawn_mock_peer(MockBehaviour::Ack).await;
    let (url2, count2) = spawn_mock_peer(MockBehaviour::Ack).await;
    let cfg = build_config(vec![url1, url2], 2, 2000);
    let tracker = broadcast_link_quorum(
        &cfg,
        &sample_link(),
        &crate::outbound_scope::policy::ItemNamespaces::new(),
    )
    .await
    .unwrap();
    assert!(finalise_quorum(&tracker).is_ok());
    for _ in 0..20 {
        if count1.load(Ordering::Relaxed) == 1 && count2.load(Ordering::Relaxed) == 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(count1.load(Ordering::Relaxed), 1);
    assert_eq!(count2.load(Ordering::Relaxed), 1);
}

#[tokio::test]
async fn link_quorum_partition_minority_fails() {
    let (url1, _) = spawn_mock_peer(MockBehaviour::Fail).await;
    let (url2, _) = spawn_mock_peer(MockBehaviour::Fail).await;
    let cfg = build_config(vec![url1, url2], 3, 500);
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

// --- broadcast_consolidate_quorum tests (Wave 3) ---

#[tokio::test]
async fn consolidate_quorum_two_peers_ack_meets_quorum() {
    let (url1, count1) = spawn_mock_peer(MockBehaviour::Ack).await;
    let (url2, count2) = spawn_mock_peer(MockBehaviour::Ack).await;
    let cfg = build_config(vec![url1, url2], 2, 2000);
    let new_mem = sample_memory();
    let sources = vec!["src-a".to_string(), "src-b".to_string()];
    let tracker = broadcast_consolidate_quorum(&cfg, &new_mem, &sources, &[], &[])
        .await
        .unwrap();
    assert!(finalise_quorum(&tracker).is_ok());
    for _ in 0..20 {
        if count1.load(Ordering::Relaxed) == 1 && count2.load(Ordering::Relaxed) == 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(count1.load(Ordering::Relaxed), 1);
    assert_eq!(count2.load(Ordering::Relaxed), 1);
}

#[tokio::test]
async fn consolidate_quorum_partition_minority_fails() {
    let (url1, _) = spawn_mock_peer(MockBehaviour::Fail).await;
    let (url2, _) = spawn_mock_peer(MockBehaviour::Fail).await;
    let cfg = build_config(vec![url1, url2], 3, 500);
    let new_mem = sample_memory();
    let tracker = broadcast_consolidate_quorum(&cfg, &new_mem, &[], &[], &[])
        .await
        .unwrap();
    let err = finalise_quorum(&tracker).unwrap_err();
    assert!(matches!(err, QuorumError::QuorumNotMet { .. }));
}

#[tokio::test]
async fn pending_quorum_two_peers_ack_meets_quorum() {
    let (url1, count1) = spawn_mock_peer(MockBehaviour::Ack).await;
    let (url2, count2) = spawn_mock_peer(MockBehaviour::Ack).await;
    let cfg = build_config(vec![url1, url2], 2, 2000);
    let tracker = broadcast_pending_quorum(&cfg, &sample_pending())
        .await
        .unwrap();
    assert!(finalise_quorum(&tracker).is_ok());
    for _ in 0..20 {
        if count1.load(Ordering::Relaxed) == 1 && count2.load(Ordering::Relaxed) == 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(count1.load(Ordering::Relaxed), 1);
    assert_eq!(count2.load(Ordering::Relaxed), 1);
}

#[tokio::test]
async fn pending_quorum_partition_minority_fails() {
    let (url1, _) = spawn_mock_peer(MockBehaviour::Fail).await;
    let (url2, _) = spawn_mock_peer(MockBehaviour::Fail).await;
    let cfg = build_config(vec![url1, url2], 3, 500);
    let tracker = broadcast_pending_quorum(&cfg, &sample_pending())
        .await
        .unwrap();
    let err = finalise_quorum(&tracker).unwrap_err();
    assert!(matches!(err, QuorumError::QuorumNotMet { .. }));
}

#[tokio::test]
async fn action_transition_quorum_two_peers_ack_meets_quorum() {
    let (url1, count1) = spawn_mock_peer(MockBehaviour::Ack).await;
    let (url2, count2) = spawn_mock_peer(MockBehaviour::Ack).await;
    let cfg = build_config(vec![url1, url2], 2, 2000);
    let tracker = broadcast_action_transition_quorum(
        &cfg,
        &sample_action_transition(),
        &crate::outbound_scope::policy::ItemNamespaces::new(),
    )
    .await
    .unwrap();
    assert!(finalise_quorum(&tracker).is_ok());
    for _ in 0..20 {
        if count1.load(Ordering::Relaxed) == 1 && count2.load(Ordering::Relaxed) == 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(count1.load(Ordering::Relaxed), 1);
    assert_eq!(count2.load(Ordering::Relaxed), 1);
}

#[tokio::test]
async fn action_transition_quorum_partition_minority_fails() {
    let (url1, _) = spawn_mock_peer(MockBehaviour::Fail).await;
    let (url2, _) = spawn_mock_peer(MockBehaviour::Fail).await;
    let cfg = build_config(vec![url1, url2], 3, 500);
    let tracker = broadcast_action_transition_quorum(
        &cfg,
        &sample_action_transition(),
        &crate::outbound_scope::policy::ItemNamespaces::new(),
    )
    .await
    .unwrap();
    let err = finalise_quorum(&tracker).unwrap_err();
    assert!(matches!(err, QuorumError::QuorumNotMet { .. }));
}

#[tokio::test]
async fn signal_create_quorum_two_peers_ack_meets_quorum() {
    let (url1, count1) = spawn_mock_peer(MockBehaviour::Ack).await;
    let (url2, count2) = spawn_mock_peer(MockBehaviour::Ack).await;
    let cfg = build_config(vec![url1, url2], 2, 2000);
    let tracker = broadcast_signal_create_quorum(&cfg, &sample_signal())
        .await
        .unwrap();
    assert!(finalise_quorum(&tracker).is_ok());
    for _ in 0..20 {
        if count1.load(Ordering::Relaxed) == 1 && count2.load(Ordering::Relaxed) == 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(count1.load(Ordering::Relaxed), 1);
    assert_eq!(count2.load(Ordering::Relaxed), 1);
}

#[tokio::test]
async fn signal_create_quorum_partition_minority_fails() {
    let (url1, _) = spawn_mock_peer(MockBehaviour::Fail).await;
    let (url2, _) = spawn_mock_peer(MockBehaviour::Fail).await;
    let cfg = build_config(vec![url1, url2], 3, 500);
    let tracker = broadcast_signal_create_quorum(&cfg, &sample_signal())
        .await
        .unwrap();
    let err = finalise_quorum(&tracker).unwrap_err();
    assert!(matches!(err, QuorumError::QuorumNotMet { .. }));
}

/// #1718 — id-drift on `broadcast_action_transition_quorum` exercises the
/// `IdDrift => record_id_drift` arm (coverage parity with the memory-op
/// broadcasts).
#[tokio::test]
async fn action_transition_quorum_id_drift_peer_records_drift_not_ack() {
    let url1 = spawn_id_drift_peer().await;
    let url2 = spawn_id_drift_peer().await;
    let cfg = build_config(vec![url1, url2], 2, 1000);
    let tracker = broadcast_action_transition_quorum(
        &cfg,
        &sample_action_transition(),
        &crate::outbound_scope::policy::ItemNamespaces::new(),
    )
    .await
    .unwrap();
    let err = finalise_quorum(&tracker).unwrap_err();
    assert!(matches!(err, QuorumError::QuorumNotMet { got: 1, .. }));
    assert_eq!(tracker.id_drift_count(), 2);
}

/// #1718 — id-drift on `broadcast_signal_create_quorum` exercises the
/// `IdDrift` arm.
#[tokio::test]
async fn signal_create_quorum_id_drift_peer_records_drift_not_ack() {
    let url1 = spawn_id_drift_peer().await;
    let cfg = build_config(vec![url1], 2, 1000);
    let tracker = broadcast_signal_create_quorum(&cfg, &sample_signal())
        .await
        .unwrap();
    let err = finalise_quorum(&tracker).unwrap_err();
    assert!(matches!(err, QuorumError::QuorumNotMet { got: 1, .. }));
    assert_eq!(tracker.id_drift_count(), 1);
}

/// #1718 — quorum met (W=1) by the fast peer while a slow-failing peer is
/// still in-flight exercises the post-quorum DETACH-stragglers block of
/// `broadcast_action_transition_quorum` END-TO-END: the outer `if
/// !joins.is_empty() { tokio::spawn(...) }` AND the detached task's
/// `while`-loop processing the straggler's eventual `Fail` outcome. The
/// post-broadcast sleep gives the detached task time to drain the
/// `SlowFail` peer. Keeps `federation/sync.rs` above its coverage floor as
/// the broadcast family grows.
#[tokio::test]
async fn action_transition_quorum_met_with_straggler_detaches() {
    let (url_fast, _) = spawn_mock_peer(MockBehaviour::Ack).await;
    let (url_slow, _) = spawn_mock_peer(MockBehaviour::SlowFail).await;
    let cfg = build_config(vec![url_fast, url_slow], 1, 2000);
    let tracker = broadcast_action_transition_quorum(
        &cfg,
        &sample_action_transition(),
        &crate::outbound_scope::policy::ItemNamespaces::new(),
    )
    .await
    .unwrap();
    // local + the fast peer's ack meet W=1; the slow-fail peer is detached.
    assert!(finalise_quorum(&tracker).is_ok());
    // Let the detached task drain the SlowFail peer (covers the inner arm).
    tokio::time::sleep(Duration::from_millis(150)).await;
}

/// #1718 — same end-to-end detach-stragglers coverage for
/// `broadcast_signal_create_quorum`.
#[tokio::test]
async fn signal_create_quorum_met_with_straggler_detaches() {
    let (url_fast, _) = spawn_mock_peer(MockBehaviour::Ack).await;
    let (url_slow, _) = spawn_mock_peer(MockBehaviour::SlowFail).await;
    let cfg = build_config(vec![url_fast, url_slow], 1, 2000);
    let tracker = broadcast_signal_create_quorum(&cfg, &sample_signal())
        .await
        .unwrap();
    assert!(finalise_quorum(&tracker).is_ok());
    tokio::time::sleep(Duration::from_millis(150)).await;
}

#[tokio::test]
async fn pending_decision_quorum_two_peers_ack_meets_quorum() {
    let (url1, count1) = spawn_mock_peer(MockBehaviour::Ack).await;
    let (url2, count2) = spawn_mock_peer(MockBehaviour::Ack).await;
    let cfg = build_config(vec![url1, url2], 2, 2000);
    let tracker = broadcast_pending_decision_quorum(
        &cfg,
        &sample_decision(),
        &crate::outbound_scope::policy::ItemNamespaces::new(),
    )
    .await
    .unwrap();
    assert!(finalise_quorum(&tracker).is_ok());
    for _ in 0..20 {
        if count1.load(Ordering::Relaxed) == 1 && count2.load(Ordering::Relaxed) == 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(count1.load(Ordering::Relaxed), 1);
    assert_eq!(count2.load(Ordering::Relaxed), 1);
}

#[tokio::test]
async fn pending_decision_quorum_partition_minority_fails() {
    let (url1, _) = spawn_mock_peer(MockBehaviour::Fail).await;
    let (url2, _) = spawn_mock_peer(MockBehaviour::Fail).await;
    let cfg = build_config(vec![url1, url2], 3, 500);
    let tracker = broadcast_pending_decision_quorum(
        &cfg,
        &sample_decision(),
        &crate::outbound_scope::policy::ItemNamespaces::new(),
    )
    .await
    .unwrap();
    let err = finalise_quorum(&tracker).unwrap_err();
    assert!(matches!(err, QuorumError::QuorumNotMet { .. }));
}

#[tokio::test]
async fn namespace_meta_quorum_two_peers_ack_meets_quorum() {
    let (url1, count1) = spawn_mock_peer(MockBehaviour::Ack).await;
    let (url2, count2) = spawn_mock_peer(MockBehaviour::Ack).await;
    let cfg = build_config(vec![url1, url2], 2, 2000);
    let tracker = broadcast_namespace_meta_quorum(&cfg, &sample_namespace_meta())
        .await
        .unwrap();
    assert!(finalise_quorum(&tracker).is_ok());
    for _ in 0..20 {
        if count1.load(Ordering::Relaxed) == 1 && count2.load(Ordering::Relaxed) == 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(count1.load(Ordering::Relaxed), 1);
    assert_eq!(count2.load(Ordering::Relaxed), 1);
}

#[tokio::test]
async fn namespace_meta_quorum_partition_minority_fails() {
    let (url1, _) = spawn_mock_peer(MockBehaviour::Fail).await;
    let (url2, _) = spawn_mock_peer(MockBehaviour::Fail).await;
    let cfg = build_config(vec![url1, url2], 3, 500);
    let tracker = broadcast_namespace_meta_quorum(&cfg, &sample_namespace_meta())
        .await
        .unwrap();
    let err = finalise_quorum(&tracker).unwrap_err();
    assert!(matches!(err, QuorumError::QuorumNotMet { .. }));
}

// --- broadcast_namespace_meta_clear_quorum tests (Wave 3) ---

#[tokio::test]
async fn namespace_meta_clear_quorum_two_peers_ack_meets_quorum() {
    let (url1, count1) = spawn_mock_peer(MockBehaviour::Ack).await;
    let (url2, count2) = spawn_mock_peer(MockBehaviour::Ack).await;
    let cfg = build_config(vec![url1, url2], 2, 2000);
    let namespaces = vec!["app/team".to_string(), "app/other".to_string()];
    let tracker = broadcast_namespace_meta_clear_quorum(&cfg, &namespaces)
        .await
        .unwrap();
    assert!(finalise_quorum(&tracker).is_ok());
    for _ in 0..20 {
        if count1.load(Ordering::Relaxed) == 1 && count2.load(Ordering::Relaxed) == 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(count1.load(Ordering::Relaxed), 1);
    assert_eq!(count2.load(Ordering::Relaxed), 1);
}

#[tokio::test]
async fn namespace_meta_clear_quorum_partition_minority_fails() {
    let (url1, _) = spawn_mock_peer(MockBehaviour::Fail).await;
    let (url2, _) = spawn_mock_peer(MockBehaviour::Fail).await;
    let cfg = build_config(vec![url1, url2], 3, 500);
    let namespaces = vec!["app/team".to_string()];
    let tracker = broadcast_namespace_meta_clear_quorum(&cfg, &namespaces)
        .await
        .unwrap();
    let err = finalise_quorum(&tracker).unwrap_err();
    assert!(matches!(err, QuorumError::QuorumNotMet { .. }));
}

#[tokio::test]
async fn e1_denied_peer_never_enters_dlq_or_receives_post() {
    use crate::push_dlq::sink::PeerDlqBacklog;
    use crate::push_dlq::{FederationDlqSink, FederationPushDlqRow, SentinelExpansion};
    use crate::sovereign_gate_e1::{E1ExportContext, PeerSovereignTarget};
    use crate::sync::broadcast_store_quorum_with_sovereign_context;
    use ai_memory_core::models::sovereign_class::ClassificationLevel;
    use tokio::sync::Mutex;

    #[derive(Default)]
    struct RecordingDlqSink {
        rows: Mutex<Vec<(String, String)>>,
    }

    #[async_trait::async_trait]
    impl FederationDlqSink for RecordingDlqSink {
        async fn enqueue_push_failure(
            &self,
            memory_id: &str,
            peer_id: &str,
            _payload_json: &serde_json::Value,
            _last_error: &str,
        ) -> Result<(), String> {
            self.rows
                .lock()
                .await
                .push((memory_id.to_string(), peer_id.to_string()));
            Ok(())
        }
        async fn take_pending_dlq_rows(
            &self,
            _limit: usize,
        ) -> Result<Vec<FederationPushDlqRow>, String> {
            Ok(Vec::new())
        }
        async fn mark_dlq_row_replayed(&self, _id: i64, _expected: i32) -> Result<bool, String> {
            Ok(false)
        }
        async fn bump_dlq_attempt(&self, _id: i64, _last_error: &str) -> Result<(), String> {
            Ok(())
        }
        async fn quarantine_dlq_row(&self, _id: i64, _last_error: &str) -> anyhow::Result<()> {
            Ok(())
        }
        async fn pending_dlq_count(&self) -> Result<i64, String> {
            Ok(0)
        }
        async fn pending_dlq_backlog_by_peer(&self) -> Result<Vec<PeerDlqBacklog>, String> {
            Ok(Vec::new())
        }
        async fn note_dlq_throttled(&self, _id: i64, _last_error: &str) -> Result<(), String> {
            Ok(())
        }
        async fn reset_throttled_quarantine(&self) -> Result<u64, String> {
            Ok(0)
        }
        async fn redrive_out_of_scope_quarantine(&self, _prefix: &str) -> Result<u64, String> {
            Ok(0)
        }
        async fn expand_erasure_sentinel(
            &self,
            _row_id: i64,
            _expected: i32,
            _memory_id: &str,
            _peer_ids: &[String],
            _payload: &serde_json::Value,
            _last_error: &str,
        ) -> Result<SentinelExpansion, String> {
            Ok(SentinelExpansion::SupersededByLiveRow)
        }
        async fn erasure_delete_superseded_by_restore(
            &self,
            _memory_id: &str,
            _erasure_failed_at: &str,
        ) -> Result<bool, String> {
            Ok(false)
        }
        async fn erased_memory_ids(&self, _memory_ids: &[String]) -> Result<Vec<String>, String> {
            Ok(Vec::new())
        }
    }

    let (url_allowed, count_allowed) = spawn_mock_peer(MockBehaviour::Fail).await;
    let (url_denied, count_denied) = spawn_mock_peer(MockBehaviour::Fail).await;
    let mut cfg = build_config(vec![url_allowed, url_denied], 2, 500);
    let peer_a_id = cfg.peers[0].id.clone();
    let peer_b_id = cfg.peers[1].id.clone();
    let dlq = Arc::new(RecordingDlqSink::default());
    cfg.dlq_sink = Some(dlq.clone());

    let mut mem = sample_memory();
    mem.metadata = serde_json::json!({
        "sovereign_class": "public", // attempt downgrade; persisted=Restricted MUST win (W2R2-S2)
        "jurisdiction": "org:acme",
    });

    let targets = [
        PeerSovereignTarget {
            peer_id: &peer_a_id,
            target_domain: "org:acme",
            target_clearance: ClassificationLevel::Restricted,
            verified_d11_grant: None,
        },
        PeerSovereignTarget {
            peer_id: &peer_b_id,
            target_domain: "org:external",
            target_clearance: ClassificationLevel::Public,
            verified_d11_grant: None,
        },
    ];
    let ctx = E1ExportContext {
        origin_domain: "org:acme",
        persisted_sovereign_class: ClassificationLevel::Restricted,
        now_epoch_secs: 1_800_000_000,
        peer_targets: &targets,
    };

    let _tracker = broadcast_store_quorum_with_sovereign_context(&cfg, &mem, None, Some(&ctx))
        .await
        .unwrap();

    assert!(
        count_allowed.load(Ordering::Relaxed) >= 1,
        "peer_a must be attempted"
    );
    assert_eq!(
        count_denied.load(Ordering::Relaxed),
        0,
        "E1-denied peer_b must never be POSTed"
    );

    let rows = dlq.rows.lock().await;
    assert!(
        rows.iter().any(|(_, pid)| pid == &peer_a_id),
        "allowed-but-failed peer_a should enter DLQ"
    );
    assert!(
        !rows.iter().any(|(_, pid)| pid == &peer_b_id),
        "E1-denied peer_b must NEVER enter federation_push_dlq (W2R2-S1/C1)"
    );
}
