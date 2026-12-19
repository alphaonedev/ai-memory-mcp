// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

use super::support_tests::*;
use super::*;

#[test]
fn from_refusal_returns_some_for_refuse() {
    let event =
        DeferredAuditEvent::from_refusal("agent:alice", &refusal_action(), &refusal_decision())
            .expect("must be Some for Refuse verdict");
    assert_eq!(event.agent_id, "agent:alice");
    assert_eq!(event.rule_id(), Some("R001"));
    assert_eq!(event.reason(), Some("no writes to secrets/*"));
}

#[test]
fn from_refusal_returns_some_for_escalate() {
    let event =
        DeferredAuditEvent::from_refusal("agent:alice", &refusal_action(), &escalation_decision())
            .expect("must be Some for Escalate verdict");
    assert_eq!(event.agent_id, "agent:alice");
    assert_eq!(event.rule_id(), Some("E001"));
    assert_eq!(event.reason(), Some("operator approval required"));
}

#[test]
fn from_refusal_returns_none_for_allow() {
    let event =
        DeferredAuditEvent::from_refusal("agent:alice", &refusal_action(), &Decision::Allow);
    assert!(event.is_none(), "Allow verdict must not enqueue an event");
}

#[test]
fn from_refusal_returns_none_for_warn() {
    let warn = Decision::Warn {
        rule_id: "W001".to_string(),
        reason: "warning only".to_string(),
    };
    let event = DeferredAuditEvent::from_refusal("agent:alice", &refusal_action(), &warn);
    assert!(event.is_none(), "Warn verdict must not enqueue a refusal");
}

#[test]
fn canonical_bytes_includes_rule_and_action() {
    let event =
        DeferredAuditEvent::from_refusal("agent:alice", &refusal_action(), &refusal_decision())
            .unwrap();
    let bytes = event.canonical_bytes().unwrap();
    let s = std::str::from_utf8(&bytes).unwrap();
    assert!(s.contains("R001"), "canonical payload must include rule_id");
    assert!(
        s.contains("memory_write"),
        "canonical payload must include action kind"
    );
    assert!(
        s.contains("agent:alice"),
        "canonical payload must include agent id"
    );
}

#[test]
fn rule_id_returns_none_for_non_refusal() {
    let event = DeferredAuditEvent {
        occurrence_id: Some(uuid::Uuid::new_v4().to_string()),
        agent_id: "x".into(),
        action: refusal_action(),
        decision: Decision::Allow,
        timestamp: chrono::Utc::now(),
    };
    assert!(event.rule_id().is_none());
    assert!(event.reason().is_none());
}

// -----------------------------------------------------------------
// DeferredAuditQueue submit + non-blocking semantics
// -----------------------------------------------------------------

#[tokio::test]
async fn queue_new_returns_open_handle() {
    let (queue, _rx) = DeferredAuditQueue::new();
    assert!(queue.is_open());
    assert_eq!(queue.metrics().submitted_count(), 0);
}

#[tokio::test]
async fn submit_with_receiver_attached_succeeds() {
    let (queue, mut rx) = DeferredAuditQueue::new();
    let event = DeferredAuditEvent::from_refusal("agent:t", &refusal_action(), &refusal_decision())
        .unwrap();
    assert!(queue.submit(event.clone()));
    assert_eq!(queue.metrics().submitted_count(), 1);
    let received = rx.recv().await.unwrap();
    assert_eq!(received.agent_id, event.agent_id);
    assert_eq!(received.rule_id(), Some("R001"));
}

#[tokio::test]
async fn submit_after_receiver_dropped_records_send_failure() {
    let (queue, rx) = DeferredAuditQueue::new();
    drop(rx);
    // sender knows its peer is gone
    assert!(!queue.is_open());
    let event = DeferredAuditEvent::from_refusal("agent:t", &refusal_action(), &refusal_decision())
        .unwrap();
    let ok = queue.submit(event);
    assert!(!ok, "submit must return false when receiver is closed");
    assert_eq!(queue.metrics().submitted_count(), 1);
    assert_eq!(queue.metrics().send_failure_count(), 1);
}

#[tokio::test]
async fn submit_refusal_helper_skips_non_refusals() {
    let (queue, mut rx) = DeferredAuditQueue::new();
    // Allow does NOT enqueue
    let enq = queue.submit_refusal("agent:t", &refusal_action(), &Decision::Allow);
    assert!(!enq);
    // Try receiving — should timeout (channel empty)
    let recv = tokio::time::timeout(std::time::Duration::from_millis(50), rx.recv()).await;
    assert!(recv.is_err(), "no event should have been enqueued");
    // Refusal DOES enqueue
    let enq2 = queue.submit_refusal("agent:t", &refusal_action(), &refusal_decision());
    assert!(enq2);
    let event = rx.recv().await.unwrap();
    assert_eq!(event.agent_id, "agent:t");
}

#[tokio::test]
async fn queue_clone_shares_underlying_channel() {
    let (queue, mut rx) = DeferredAuditQueue::new();
    let clone = queue.clone();
    let event1 =
        DeferredAuditEvent::from_refusal("agent:a", &refusal_action(), &refusal_decision())
            .unwrap();
    let event2 =
        DeferredAuditEvent::from_refusal("agent:b", &refusal_action(), &refusal_decision())
            .unwrap();
    queue.submit(event1);
    clone.submit(event2);
    let r1 = rx.recv().await.unwrap();
    let r2 = rx.recv().await.unwrap();
    let agents: Vec<_> = vec![r1.agent_id, r2.agent_id];
    assert!(agents.contains(&"agent:a".to_string()));
    assert!(agents.contains(&"agent:b".to_string()));
    // Both sides share the same metrics handle
    assert_eq!(queue.metrics().submitted_count(), 2);
    assert_eq!(clone.metrics().submitted_count(), 2);
}

// -----------------------------------------------------------------
// Drainer task behavior with mock sink
// -----------------------------------------------------------------

#[tokio::test]
async fn drainer_appends_every_submitted_event() {
    let (queue, rx) = DeferredAuditQueue::new();
    let metrics = queue.metrics();
    let sink = MockSink::default();
    let recorded = sink.recorded.clone();
    let handle = spawn_drainer_task(rx, sink, metrics.clone());

    for i in 0..5 {
        let mut event = DeferredAuditEvent::from_refusal(
            &format!("agent:{i}"),
            &refusal_action(),
            &refusal_decision(),
        )
        .unwrap();
        event.timestamp = chrono::Utc::now();
        queue.submit(event);
    }

    // Drop the queue (sender) to terminate the drainer.
    drop(queue);
    let _returned_rx = handle.await.unwrap();

    let recorded = recorded.lock().unwrap();
    assert_eq!(recorded.len(), 5);
    for (i, ev) in recorded.iter().enumerate() {
        assert_eq!(ev.agent_id, format!("agent:{i}"));
    }
    assert_eq!(metrics.appended_count(), 5);
}

#[tokio::test]
async fn bare_drainer_stops_at_sink_error_without_processing_suffix() {
    // The bare test drainer has no sink factory or retry budget, so it
    // must terminate visibly rather than let a suffix overtake an
    // unresolved prefix occurrence.
    let (queue, rx) = DeferredAuditQueue::new();
    let metrics = queue.metrics();
    let mut sink = MockSink::default();
    sink.error_on = Some(1);
    let recorded = sink.recorded.clone();
    let handle = spawn_drainer_task(rx, sink, metrics.clone());

    for i in 0..3 {
        let event = DeferredAuditEvent::from_refusal(
            &format!("agent:{i}"),
            &refusal_action(),
            &refusal_decision(),
        )
        .unwrap();
        queue.submit(event);
    }
    drop(queue);
    let error = handle
        .await
        .expect_err("unresolved sink error must terminate");
    assert!(error.is_panic());
    // Event 0 landed, event 1 failed, and event 2 was never attempted.
    let recorded = recorded.lock().unwrap();
    assert_eq!(recorded.len(), 1);
    assert_eq!(recorded[0].agent_id, "agent:0");
    assert_eq!(metrics.appended_count(), 1);
    assert_eq!(metrics.append_failure_count(), 1);
}

#[tokio::test]
async fn supervisor_retries_soft_error_without_reordering_suffix() {
    let (queue, rx) = DeferredAuditQueue::new();
    let metrics = queue.metrics();
    let recorded = Arc::new(Mutex::new(Vec::new()));
    let call_count = Arc::new(AtomicU64::new(0));
    let recorded_for_factory = recorded.clone();
    let call_count_for_factory = call_count.clone();
    let supervisor = spawn_supervised_drainer(
        rx,
        move || MockSink {
            recorded: recorded_for_factory.clone(),
            error_on: Some(0),
            call_count: call_count_for_factory.clone(),
            ..MockSink::default()
        },
        metrics.clone(),
        SUPERVISOR_MAX_RETRIES,
    );
    for agent_id in ["agent:first", "agent:second"] {
        queue.submit(
            DeferredAuditEvent::from_refusal(agent_id, &refusal_action(), &refusal_decision())
                .unwrap(),
        );
    }
    drop(queue);
    supervisor
        .await
        .expect("supervisor join")
        .expect("#3164: a drained queue must exit with Ok, not a terminal state");

    let agents: Vec<_> = recorded
        .lock()
        .unwrap()
        .iter()
        .map(|event| event.agent_id.clone())
        .collect();
    assert_eq!(agents, ["agent:first", "agent:second"]);
    assert_eq!(call_count.load(Ordering::SeqCst), 3);
    assert_eq!(metrics.append_failure_count(), 1);
    assert_eq!(metrics.appended_count(), 2);
}

#[tokio::test]
async fn supervisor_soft_error_exhaustion_never_attempts_suffix() {
    let (queue, rx) = DeferredAuditQueue::new();
    let metrics = queue.metrics();
    let attempts = Arc::new(Mutex::new(Vec::new()));
    let attempts_for_factory = attempts.clone();
    let supervisor = spawn_supervised_drainer(
        rx,
        move || AlwaysErrorSink {
            attempts: attempts_for_factory.clone(),
        },
        metrics.clone(),
        SUPERVISOR_MAX_RETRIES,
    );
    for agent_id in ["agent:blocked", "agent:suffix"] {
        queue.submit(
            DeferredAuditEvent::from_refusal(agent_id, &refusal_action(), &refusal_decision())
                .unwrap(),
        );
    }
    drop(queue);
    let error = supervisor
        .await
        .expect("supervisor join")
        .expect_err("retry exhaustion must terminate visibly");
    // #3164 — visible as a TYPED terminal state rather than a panic that
    // only this task could observe.
    assert!(
        matches!(error, DrainError::SinkUnresolved { .. }),
        "{error:?}"
    );
    assert_eq!(
        metrics.terminal_state(),
        Some(DrainTerminalState::SinkUnresolved)
    );
    assert_eq!(attempts.lock().unwrap().as_slice(), ["agent:blocked"; 4]);
    assert_eq!(metrics.append_failure_count(), 4);
    assert_eq!(metrics.appended_count(), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn shutdown_timeout_does_not_await_uncancellable_sync_sink() {
    let (queue, receiver) = DeferredAuditQueue::new();
    let entered = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let release = Arc::new((Mutex::new(false), std::sync::Condvar::new()));
    let sink = BlockingSink {
        entered: Arc::clone(&entered),
        release: Arc::clone(&release),
    };
    let (close, shutdown) = oneshot::channel();
    let supervisor = spawn_supervised_drainer_inner(
        receiver,
        move || sink.clone(),
        queue.metrics(),
        0,
        Some(shutdown),
    );
    assert!(queue.submit_refusal("agent:block", &refusal_action(), &refusal_decision()));
    while !entered.load(Ordering::SeqCst) {
        tokio::task::yield_now().await;
    }

    let outcome = DeferredAuditShutdown {
        close: Some(close),
        supervisor,
    }
    .close_and_flush(std::time::Duration::from_millis(20))
    .await
    .unwrap();
    assert!(!outcome, "blocked synchronous sink must report timeout");

    let (lock, condition) = &*release;
    *lock.lock().unwrap() = true;
    condition.notify_all();
}

// -----------------------------------------------------------------
// Supervisor: panic recovery + graceful shutdown
// -----------------------------------------------------------------

#[tokio::test]
async fn supervisor_records_panic_metric_on_drainer_panic() {
    // The first sink panics on its first call. The supervisor must
    // retain the receiver, rebuild the sink, retry that event, and
    // then drain an event submitted after recovery.
    let (queue, rx) = DeferredAuditQueue::new();
    let metrics = queue.metrics();
    let recorded: Arc<Mutex<Vec<DeferredAuditEvent>>> = Arc::new(Mutex::new(Vec::new()));
    let recorded_for_factory = recorded.clone();
    let call_count = Arc::new(AtomicU64::new(0));
    let call_count_for_factory = call_count.clone();
    let supervisor = spawn_supervised_drainer(
        rx,
        move || MockSink {
            recorded: recorded_for_factory.clone(),
            panic_on: Some(0),
            error_on: None,
            call_count: call_count_for_factory.clone(),
        },
        metrics.clone(),
        1,
    );

    for agent_id in ["agent:panic", "agent:after-restart"] {
        let event =
            DeferredAuditEvent::from_refusal(agent_id, &refusal_action(), &refusal_decision())
                .unwrap();
        assert!(queue.submit(event));
    }

    close_and_flush(queue, supervisor)
        .await
        .expect("supervisor must recover and drain after one allowed restart");
    assert_eq!(
        metrics.panic_count(),
        1,
        "supervisor must record exactly one drainer panic"
    );
    assert_eq!(metrics.appended_count(), 2);
    assert_eq!(call_count.load(Ordering::SeqCst), 3);
    let recorded = recorded.lock().unwrap();
    assert_eq!(recorded.len(), 2);
    assert_eq!(recorded[0].agent_id, "agent:panic");
    assert_eq!(recorded[1].agent_id, "agent:after-restart");
}

#[tokio::test]
async fn supervisor_exhaustion_makes_close_and_flush_fail() {
    let (queue, rx) = DeferredAuditQueue::new();
    let metrics = queue.metrics();
    let supervisor = spawn_supervised_drainer(rx, || AlwaysPanicSink, metrics.clone(), 0);
    let event =
        DeferredAuditEvent::from_refusal("agent:exhaust", &refusal_action(), &refusal_decision())
            .unwrap();
    assert!(queue.submit(event));

    let err = close_and_flush(queue, supervisor)
        .await
        .expect_err("restart exhaustion must not report a complete drain");
    // #3164 — a TYPED terminal state, not an opaque panic payload.
    match err {
        DrainFlushError::Drain(DrainError::SinkPanicked { max_restarts }) => {
            assert_eq!(max_restarts, 0);
        }
        other => panic!("expected a typed SinkPanicked terminal state, got {other:?}"),
    }
    assert_eq!(
        metrics.terminal_state(),
        Some(DrainTerminalState::SinkPanicked),
        "#3164: the terminal state must be observable on the shared metrics"
    );
    assert_eq!(metrics.panic_count(), 1);
    assert_eq!(metrics.append_failure_count(), 1);
    assert_eq!(metrics.appended_count(), 0);
}

#[tokio::test(flavor = "current_thread")]
async fn persistent_sink_panic_yields_to_runtime_between_retries() {
    let (queue, rx) = DeferredAuditQueue::new();
    let metrics = queue.metrics();
    let supervisor = spawn_supervised_drainer(rx, || AlwaysPanicSink, metrics.clone(), u32::MAX);
    let event = DeferredAuditEvent::from_refusal(
        "agent:persistent-panic",
        &refusal_action(),
        &refusal_decision(),
    )
    .unwrap();
    assert!(queue.submit(event));

    tokio::time::timeout(std::time::Duration::from_secs(1), async {
        while metrics.panic_count() < 2 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("persistent panic retries must not starve timers or sibling tasks");

    drop(queue);
    supervisor.abort();
    let err = supervisor
        .await
        .expect_err("aborted supervisor must cancel");
    assert!(err.is_cancelled());
}

#[tokio::test]
async fn supervisor_retry_after_commit_is_exactly_once() {
    let dir = fresh_tempdir();
    let db_path = dir.path().join("def-audit-panic-after-commit.db");
    let _ = crate::db::open(&db_path).expect("init db");
    let (queue, rx) = DeferredAuditQueue::new();
    let metrics = queue.metrics();
    let calls = Arc::new(AtomicU64::new(0));
    let calls_for_factory = calls.clone();
    let db_for_factory = db_path.clone();
    let supervisor = spawn_supervised_drainer(
        rx,
        move || PanicAfterCommitSqliteSink {
            inner: SqliteSignedEventsSink::new(db_for_factory.clone()),
            calls: calls_for_factory.clone(),
        },
        metrics.clone(),
        1,
    );
    let event = DeferredAuditEvent::from_refusal(
        "agent:post-commit",
        &refusal_action(),
        &refusal_decision(),
    )
    .unwrap();
    assert!(queue.submit(event));

    close_and_flush(queue, supervisor)
        .await
        .expect("post-commit panic retry must drain successfully");
    assert_eq!(metrics.panic_count(), 1);
    assert_eq!(metrics.appended_count(), 1);
    assert_eq!(calls.load(Ordering::SeqCst), 2);

    let conn = crate::db::open(&db_path).expect("reopen db");
    let count: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM signed_events WHERE event_type = ?1 AND agent_id = ?2",
            rusqlite::params![GOVERNANCE_REFUSAL_EVENT_TYPE, "agent:post-commit"],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(count, 1, "post-commit retry must not duplicate chain row");
}

#[tokio::test]
async fn precommit_panic_does_not_collapse_prior_identical_occurrence() {
    let dir = fresh_tempdir();
    let db_path = dir.path().join("def-audit-panic-before-commit.db");
    let _ = crate::db::open(&db_path).expect("init db");
    let event = DeferredAuditEvent::from_refusal(
        "agent:pre-commit",
        &refusal_action(),
        &refusal_decision(),
    )
    .unwrap();
    let mut first_sink = SqliteSignedEventsSink::new(db_path.clone());
    assert_eq!(first_sink.append(&event).unwrap(), AppendOutcome::Appended);

    let (queue, rx) = DeferredAuditQueue::new();
    let metrics = queue.metrics();
    let calls = Arc::new(AtomicU64::new(0));
    let calls_for_factory = calls.clone();
    let db_for_factory = db_path.clone();
    let supervisor = spawn_supervised_drainer(
        rx,
        move || PanicBeforeCommitSqliteSink {
            inner: SqliteSignedEventsSink::new(db_for_factory.clone()),
            calls: calls_for_factory.clone(),
        },
        metrics.clone(),
        1,
    );
    assert!(queue.submit(event.clone()));

    close_and_flush(queue, supervisor)
        .await
        .expect("pre-commit panic retry must drain successfully");
    assert_eq!(metrics.panic_count(), 1);
    assert_eq!(metrics.appended_count(), 1);

    let conn = crate::db::open(&db_path).expect("reopen db");
    let count: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM signed_events WHERE event_type = ?1 AND agent_id = ?2",
            rusqlite::params![GOVERNANCE_REFUSAL_EVENT_TYPE, "agent:pre-commit"],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(
        count, 2,
        "both identical occurrences must advance the chain"
    );
}

#[tokio::test]
async fn supervisor_graceful_shutdown_drains_buffered_events() {
    let (queue, rx) = DeferredAuditQueue::new();
    let metrics = queue.metrics();
    let recorded: Arc<Mutex<Vec<DeferredAuditEvent>>> = Arc::new(Mutex::new(Vec::new()));
    let recorded_for_factory = recorded.clone();
    let supervisor = spawn_supervised_drainer(
        rx,
        move || MockSink {
            recorded: recorded_for_factory.clone(),
            panic_on: None,
            error_on: None,
            call_count: Arc::new(AtomicU64::new(0)),
        },
        metrics.clone(),
        u32::MAX,
    );

    // Submit 50 events.
    for i in 0..50 {
        let event = DeferredAuditEvent::from_refusal(
            &format!("agent:{i}"),
            &refusal_action(),
            &refusal_decision(),
        )
        .unwrap();
        queue.submit(event);
    }

    // Initiate shutdown — close_and_flush drops the queue and
    // awaits the supervisor.
    close_and_flush(queue, supervisor)
        .await
        .expect("supervisor must terminate cleanly");

    let recorded = recorded.lock().unwrap();
    assert_eq!(
        recorded.len(),
        50,
        "shutdown must drain every buffered event"
    );
    assert_eq!(metrics.appended_count(), 50);
}

// -----------------------------------------------------------------
// drain_pending — shutdown drain that does NOT require the senders to
// be dropped (the daemon's governance hooks hold OnceLock-resident
// sender clones that live for the whole process, so the channel never
// closes — `close_and_flush` would block forever; `drain_pending`
// polls the metrics instead).
// -----------------------------------------------------------------

#[tokio::test]
async fn drain_pending_completes_without_closing_channel() {
    let (queue, rx) = DeferredAuditQueue::new();
    let metrics = queue.metrics();
    let recorded: Arc<Mutex<Vec<DeferredAuditEvent>>> = Arc::new(Mutex::new(Vec::new()));
    let recorded_for_factory = recorded.clone();
    let supervisor = spawn_supervised_drainer(
        rx,
        move || MockSink {
            recorded: recorded_for_factory.clone(),
            panic_on: None,
            error_on: None,
            call_count: Arc::new(AtomicU64::new(0)),
        },
        metrics.clone(),
        u32::MAX,
    );

    for i in 0..50 {
        let event = DeferredAuditEvent::from_refusal(
            &format!("agent:{i}"),
            &refusal_action(),
            &refusal_decision(),
        )
        .unwrap();
        queue.submit(event);
    }

    // Simulate the daemon's OnceLock-held sender by keeping a clone
    // alive across the drain — the channel MUST stay open the whole
    // time (this is exactly the scenario that wedges close_and_flush).
    let hook_held_sender = queue.clone();

    let drained = drain_pending(&metrics, std::time::Duration::from_secs(5)).await;
    assert!(
        drained,
        "drain_pending must complete while the channel is open"
    );
    assert!(
        hook_held_sender.is_open(),
        "channel must still be open — drain_pending must not depend on sender drop"
    );
    assert_eq!(metrics.appended_count(), 50);
    assert_eq!(recorded.lock().unwrap().len(), 50);

    // Cleanup: drop both producer handles so the drainer can exit.
    drop(hook_held_sender);
    drop(queue);
    let _ = supervisor.await;
}

#[tokio::test]
async fn drain_pending_times_out_when_drainer_absent() {
    // No drainer spawned: submitted events sit in the channel buffer
    // forever, so the metrics never advance and drain_pending must
    // report a timeout (false) rather than hang.
    let (queue, _rx) = DeferredAuditQueue::new();
    let metrics = queue.metrics();
    for i in 0..3 {
        let event = DeferredAuditEvent::from_refusal(
            &format!("agent:{i}"),
            &refusal_action(),
            &refusal_decision(),
        )
        .unwrap();
        queue.submit(event);
    }
    let drained = drain_pending(&metrics, std::time::Duration::from_millis(100)).await;
    assert!(
        !drained,
        "drain_pending must return false when events never get accounted"
    );
    assert_eq!(metrics.submitted_count(), 3);
    assert_eq!(metrics.appended_count(), 0);
}

#[tokio::test]
async fn drain_pending_returns_immediately_when_already_drained() {
    let (queue, _rx) = DeferredAuditQueue::new();
    let metrics = queue.metrics();
    // Nothing submitted → already drained → returns true at once.
    let drained = drain_pending(&metrics, std::time::Duration::from_secs(5)).await;
    assert!(drained);
}

#[tokio::test]
async fn drain_pending_does_not_count_unresolved_failure_as_complete() {
    let (queue, rx) = DeferredAuditQueue::new();
    let metrics = queue.metrics();
    let supervisor = spawn_supervised_drainer(
        rx,
        move || MockSink {
            recorded: Arc::new(Mutex::new(Vec::new())),
            panic_on: None,
            error_on: Some(0),
            call_count: Arc::new(AtomicU64::new(0)),
        },
        metrics.clone(),
        0,
    );
    let event =
        DeferredAuditEvent::from_refusal("agent:err", &refusal_action(), &refusal_decision())
            .unwrap();
    queue.submit(event);
    let hook_held = queue.clone();
    let drained = drain_pending(&metrics, std::time::Duration::from_millis(100)).await;
    assert!(
        !drained,
        "an unresolved occurrence must never make the queue look drained"
    );
    assert_eq!(metrics.append_failure_count(), 1);
    drop(hook_held);
    drop(queue);
    // #3164 — exhaustion is a TYPED terminal state now, not a panic; the
    // fail-loud property (the supervisor stops, visibly) is unchanged.
    let terminal = supervisor
        .await
        .expect("supervisor join")
        .expect_err("an unresolved occurrence must terminate the supervisor");
    assert!(matches!(terminal, DrainError::SinkUnresolved { .. }));
    assert_eq!(
        metrics.terminal_state(),
        Some(DrainTerminalState::SinkUnresolved)
    );
}

#[tokio::test]
async fn close_and_flush_works_with_zero_events() {
    let (queue, rx) = DeferredAuditQueue::new();
    let metrics = queue.metrics();
    let supervisor =
        spawn_supervised_drainer(rx, move || MockSink::default(), metrics.clone(), u32::MAX);
    close_and_flush(queue, supervisor).await.unwrap();
    assert_eq!(metrics.appended_count(), 0);
    assert_eq!(metrics.submitted_count(), 0);
}

// -----------------------------------------------------------------
// High-volume / backpressure-edge — drainer slow, many submits
// queued, all drain eventually
// -----------------------------------------------------------------

/// Slow sink: artificial 1 ms delay per append to simulate a
/// busy fsync path.
struct SlowSink {
    recorded: Arc<Mutex<Vec<DeferredAuditEvent>>>,
}

impl DeferredAuditSink for SlowSink {
    fn append(&mut self, event: &DeferredAuditEvent) -> Result<AppendOutcome> {
        std::thread::sleep(std::time::Duration::from_millis(1));
        self.recorded.lock().unwrap().push(event.clone());
        Ok(AppendOutcome::Appended)
    }
}

#[tokio::test]
async fn unbounded_queue_handles_burst_no_drops() {
    let (queue, rx) = DeferredAuditQueue::new();
    let metrics = queue.metrics();
    let recorded: Arc<Mutex<Vec<DeferredAuditEvent>>> = Arc::new(Mutex::new(Vec::new()));
    let recorded_for_factory = recorded.clone();
    let supervisor = spawn_supervised_drainer(
        rx,
        move || SlowSink {
            recorded: recorded_for_factory.clone(),
        },
        metrics.clone(),
        u32::MAX,
    );

    // Burst 200 events (drainer is ~1 ms/event so this will
    // accumulate before draining).
    for i in 0..200 {
        let event = DeferredAuditEvent::from_refusal(
            &format!("agent:{i}"),
            &refusal_action(),
            &refusal_decision(),
        )
        .unwrap();
        assert!(
            queue.submit(event),
            "unbounded queue must never refuse a submit"
        );
    }
    assert_eq!(metrics.submitted_count(), 200);
    assert_eq!(metrics.send_failure_count(), 0);

    close_and_flush(queue, supervisor).await.unwrap();
    let recorded = recorded.lock().unwrap();
    assert_eq!(recorded.len(), 200);
    assert_eq!(metrics.appended_count(), 200);
}
